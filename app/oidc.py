"""OpenID Connect authorization-code + PKCE client for Authentik and other IdPs."""
from __future__ import annotations

import base64
import hashlib
import logging
import secrets
import threading
import time
from typing import Any
from urllib.parse import urlencode, urljoin, urlparse

import httpx
import jwt
from jwt import PyJWK

from .config import Settings

log = logging.getLogger("fleet.oidc")

DISCOVERY_TTL_SECONDS = 3600
HTTP_TIMEOUT = 10.0
ALLOWED_ALGS = ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512")


class OidcError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def normalize_issuer(issuer: str) -> str:
    return (issuer or "").strip().rstrip("/")


def discovery_urls(issuer: str) -> list[str]:
    """Return candidate discovery URLs, handling trailing slashes cleanly."""
    raw = (issuer or "").strip()
    if not raw:
        return []
    stripped = raw.rstrip("/")
    urls = [
        stripped + "/.well-known/openid-configuration",
        raw.rstrip("/") + "/.well-known/openid-configuration",
    ]
    if raw.endswith("/"):
        urls.append(raw + ".well-known/openid-configuration")
    parsed = urlparse(stripped)
    if parsed.path and parsed.path != "/":
        origin = f"{parsed.scheme}://{parsed.netloc}"
        urls.append(origin + "/.well-known/openid-configuration" + parsed.path)
        urls.append(urljoin(origin + "/", ".well-known/openid-configuration"))
    seen: set[str] = set()
    ordered: list[str] = []
    for url in urls:
        if url not in seen:
            seen.add(url)
            ordered.append(url)
    return ordered


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def extract_groups(claims: dict | None) -> list[str]:
    if not isinstance(claims, dict):
        return []
    raw = claims.get("groups")
    if raw is None:
        raw = claims.get("group")
    values: list[str] = []
    if isinstance(raw, str):
        values = [part.strip() for part in raw.replace(";", ",").split(",") if part.strip()]
    elif isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, str) and item.strip():
                values.append(item.strip())
            elif isinstance(item, dict):
                name = item.get("name") or item.get("group") or item.get("displayName")
                if isinstance(name, str) and name.strip():
                    values.append(name.strip())
    return values


def map_role(groups: list[str], admin_groups: tuple[str, ...], viewer_groups: tuple[str, ...]) -> str | None:
    lowered = {g.casefold() for g in groups}
    if any(name.casefold() in lowered for name in admin_groups):
        return "admin"
    if any(name.casefold() in lowered for name in viewer_groups):
        return "viewer"
    return None


def username_hint(claims: dict) -> str:
    for key in ("preferred_username", "nickname", "email", "name", "sub"):
        value = claims.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "user"


def extract_paychex_employee_id(claims: dict | None) -> str | None:
    """Read an optional Paychex employee ID from Authentik ID-token or userinfo claims."""
    if not isinstance(claims, dict):
        return None
    for key in ("paychex_employee_id", "employeeId", "employee_id"):
        value = claims.get(key)
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, int):
            text = str(value)
        elif isinstance(value, str):
            text = value.strip()
        else:
            continue
        if text:
            return text
    return None


def identity_complete(claims: dict) -> bool:
    return bool(claims.get("sub")) and bool(
        claims.get("preferred_username") or claims.get("email") or claims.get("nickname")
    )


class OidcClient:
    def __init__(self, settings: Settings, http: httpx.Client | None = None):
        self.settings = settings
        self._http = http
        self._owns_http = http is None
        self._lock = threading.Lock()
        self._discovery: dict | None = None
        self._discovery_loaded_at = 0.0
        self._jwks: dict | None = None
        self._jwks_loaded_at = 0.0

    @property
    def http(self) -> httpx.Client:
        if self._http is None:
            self._http = httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=True)
            self._owns_http = True
        return self._http

    def close(self) -> None:
        if self._owns_http and self._http is not None:
            self._http.close()
            self._http = None

    def discover(self, refresh: bool = False) -> dict:
        now = time.monotonic()
        with self._lock:
            if (
                not refresh
                and self._discovery is not None
                and now - self._discovery_loaded_at < DISCOVERY_TTL_SECONDS
            ):
                return self._discovery
        issuer = self.settings.oidc_issuer or ""
        last_error = "OIDC discovery failed."
        document = None
        for url in discovery_urls(issuer):
            try:
                response = self.http.get(url)
            except httpx.HTTPError as exc:
                last_error = f"OIDC discovery request failed: {exc}"
                continue
            if response.status_code != 200:
                last_error = f"OIDC discovery returned HTTP {response.status_code}."
                continue
            try:
                payload = response.json()
            except ValueError:
                last_error = "OIDC discovery returned invalid JSON."
                continue
            if isinstance(payload, dict) and payload.get("authorization_endpoint") and payload.get("token_endpoint"):
                document = payload
                break
            last_error = "OIDC discovery document is missing required endpoints."
        if document is None:
            raise OidcError(last_error, 502)
        discovered_issuer = str(document.get("issuer") or "")
        if discovered_issuer and normalize_issuer(discovered_issuer) != normalize_issuer(issuer):
            # Global issuer mode still publishes discovery under the application path.
            log.info("OIDC discovery issuer %s differs from configured issuer %s", discovered_issuer, issuer)
        with self._lock:
            self._discovery = document
            self._discovery_loaded_at = time.monotonic()
            self._jwks = None
        return document

    def jwks(self, refresh: bool = False) -> dict:
        now = time.monotonic()
        with self._lock:
            if not refresh and self._jwks is not None and now - self._jwks_loaded_at < DISCOVERY_TTL_SECONDS:
                return self._jwks
        discovery = self.discover()
        jwks_uri = discovery.get("jwks_uri")
        if not jwks_uri:
            raise OidcError("OIDC provider did not publish a JWKS URI.", 502)
        try:
            response = self.http.get(jwks_uri)
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise OidcError(f"Could not load OIDC signing keys: {exc}", 502) from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("keys"), list):
            raise OidcError("OIDC JWKS document is invalid.", 502)
        with self._lock:
            self._jwks = payload
            self._jwks_loaded_at = time.monotonic()
        return payload

    def authorization_url(self, *, redirect_uri: str, state: str, nonce: str, challenge: str) -> str:
        discovery = self.discover()
        endpoint = discovery.get("authorization_endpoint")
        if not endpoint:
            raise OidcError("OIDC provider did not publish an authorization endpoint.", 502)
        params = {
            "response_type": "code",
            "client_id": self.settings.oidc_client_id,
            "redirect_uri": redirect_uri,
            "scope": self.settings.oidc_scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        return endpoint + ("&" if "?" in endpoint else "?") + urlencode(params)

    def exchange_code(self, *, code: str, redirect_uri: str, code_verifier: str) -> dict:
        discovery = self.discover()
        token_endpoint = discovery.get("token_endpoint")
        if not token_endpoint:
            raise OidcError("OIDC provider did not publish a token endpoint.", 502)
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": self.settings.oidc_client_id,
            "client_secret": self.settings.oidc_client_secret,
            "code_verifier": code_verifier,
        }
        methods = discovery.get("token_endpoint_auth_methods_supported") or []
        auth = None
        if methods and "client_secret_post" not in methods and "client_secret_basic" in methods:
            auth = (self.settings.oidc_client_id or "", self.settings.oidc_client_secret or "")
            data.pop("client_secret", None)
        try:
            response = self.http.post(token_endpoint, data=data, auth=auth)
        except httpx.HTTPError as exc:
            raise OidcError(f"OIDC token exchange failed: {exc}", 502) from exc
        if response.status_code != 200:
            raise OidcError("OIDC token exchange was rejected by the identity provider.", 401)
        try:
            payload = response.json()
        except ValueError as exc:
            raise OidcError("OIDC token endpoint returned invalid JSON.", 502) from exc
        if not isinstance(payload, dict) or not payload.get("id_token"):
            raise OidcError("OIDC token response did not include an ID token.", 401)
        return payload

    def verify_id_token(self, id_token: str, nonce: str) -> dict:
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError as exc:
            raise OidcError("OIDC ID token is malformed.", 401) from exc
        alg = header.get("alg")
        if alg not in ALLOWED_ALGS:
            raise OidcError("OIDC ID token uses an unsupported signing algorithm.", 401)
        key = self._key_for_header(header)
        discovery = self.discover()
        issuer = str(discovery.get("issuer") or self.settings.oidc_issuer or "")
        try:
            claims = jwt.decode(
                id_token,
                key=key,
                algorithms=[alg],
                audience=self.settings.oidc_client_id,
                options={"require": ["exp", "iat", "sub"], "verify_iss": False},
            )
        except jwt.PyJWTError as exc:
            raise OidcError("OIDC ID token failed signature or claims verification.", 401) from exc
        token_iss = str(claims.get("iss") or "")
        if normalize_issuer(token_iss) not in {normalize_issuer(issuer), normalize_issuer(self.settings.oidc_issuer or "")}:
            raise OidcError("OIDC ID token issuer mismatch.", 401)
        if claims.get("nonce") != nonce:
            raise OidcError("OIDC ID token nonce mismatch.", 401)
        azp = claims.get("azp")
        if azp and azp != self.settings.oidc_client_id:
            raise OidcError("OIDC ID token authorized party mismatch.", 401)
        return claims

    def fetch_userinfo(self, access_token: str | None) -> dict:
        if not access_token:
            return {}
        discovery = self.discover()
        endpoint = discovery.get("userinfo_endpoint")
        if not endpoint:
            return {}
        try:
            response = self.http.get(endpoint, headers={"Authorization": f"Bearer {access_token}"})
        except httpx.HTTPError as exc:
            raise OidcError(f"OIDC userinfo request failed: {exc}", 502) from exc
        if response.status_code != 200:
            raise OidcError("OIDC userinfo request was rejected.", 401)
        try:
            payload = response.json()
        except ValueError as exc:
            raise OidcError("OIDC userinfo returned invalid JSON.", 502) from exc
        return payload if isinstance(payload, dict) else {}

    def resolve_claims(self, token_payload: dict, nonce: str) -> dict:
        claims = self.verify_id_token(token_payload["id_token"], nonce)
        groups = extract_groups(claims)
        if not groups or not identity_complete(claims) or not extract_paychex_employee_id(claims):
            userinfo = self.fetch_userinfo(token_payload.get("access_token"))
            if userinfo:
                if userinfo.get("sub") and claims.get("sub") and userinfo.get("sub") != claims.get("sub"):
                    raise OidcError("OIDC userinfo subject mismatch.", 401)
                merged = dict(claims)
                for key, value in userinfo.items():
                    if key not in merged or merged.get(key) in (None, "", []):
                        merged[key] = value
                if not extract_groups(merged) and extract_groups(userinfo):
                    merged["groups"] = userinfo.get("groups")
                claims = merged
        return claims

    def end_session_url(self, post_logout_redirect_uri: str) -> str | None:
        try:
            discovery = self.discover()
        except OidcError:
            return None
        endpoint = discovery.get("end_session_endpoint")
        if not endpoint:
            return None
        params = {
            "client_id": self.settings.oidc_client_id or "",
            "post_logout_redirect_uri": post_logout_redirect_uri,
        }
        return endpoint + ("&" if "?" in endpoint else "?") + urlencode(params)

    def _key_for_header(self, header: dict) -> Any:
        jwks = self.jwks()
        kid = header.get("kid")
        keys = jwks.get("keys") or []
        candidates = [k for k in keys if not kid or k.get("kid") == kid]
        if not candidates and kid:
            jwks = self.jwks(refresh=True)
            keys = jwks.get("keys") or []
            candidates = [k for k in keys if k.get("kid") == kid]
        if not candidates:
            candidates = keys
        last_error: Exception | None = None
        for item in candidates:
            try:
                return PyJWK.from_dict(item).key
            except Exception as exc:  # pragma: no cover - invalid JWK material
                last_error = exc
        raise OidcError("OIDC signing key was not found.", 401) from last_error
