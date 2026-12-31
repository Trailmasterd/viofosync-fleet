"""In-memory OIDC provider used by pytest."""
from __future__ import annotations

import base64
import hashlib
import json
import time
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm


ISSUER = "https://idp.example/application/o/dashcams/"
CLIENT_ID = "fleet-portal"
CLIENT_SECRET = "test-client-secret"


def _b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class FakeOidcProvider:
    def __init__(self, issuer: str = ISSUER, include_groups_in_id_token: bool = True):
        self.issuer = issuer
        self.include_groups_in_id_token = include_groups_in_id_token
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "test-key-1"
        self.codes: dict[str, dict] = {}
        self.userinfo_by_sub: dict[str, dict] = {}
        self.discovery_hits: list[str] = []
        self.token_requests: list[dict] = []
        self.userinfo_hits = 0
        self.fail_discovery = False
        self.tamper_nonce = False
        self.default_user = {
            "sub": "user-1",
            "preferred_username": "alex",
            "email": "alex@example.com",
            "email_verified": False,
            "groups": ["Office"],
            "name": "Alex Office",
        }

    @property
    def stripped_issuer(self) -> str:
        return self.issuer.rstrip("/")

    def jwk(self) -> dict:
        public = self.private_key.public_key()
        data = json.loads(RSAAlgorithm.to_jwk(public))
        data["kid"] = self.kid
        data["use"] = "sig"
        data["alg"] = "RS256"
        return data

    def discovery_document(self) -> dict:
        base = self.stripped_issuer
        return {
            "issuer": self.issuer,
            "authorization_endpoint": base + "/authorize/",
            "token_endpoint": base + "/token/",
            "userinfo_endpoint": base + "/userinfo/",
            "jwks_uri": base + "/jwks/",
            "end_session_endpoint": base + "/end-session/",
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
            "id_token_signing_alg_values_supported": ["RS256"],
        }

    def issue_code(self, *, nonce: str, challenge: str, redirect_uri: str, user: dict | None = None) -> str:
        code = f"code-{len(self.codes) + 1}"
        self.codes[code] = {
            "nonce": nonce,
            "challenge": challenge,
            "redirect_uri": redirect_uri,
            "user": dict(user or self.default_user),
        }
        return code

    def make_id_token(self, user: dict, nonce: str, audience: str = CLIENT_ID) -> str:
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "aud": audience,
            "sub": user["sub"],
            "iat": now,
            "exp": now + 300,
            "nonce": "tampered" if self.tamper_nonce else nonce,
            "preferred_username": user.get("preferred_username"),
            "email": user.get("email"),
            "email_verified": user.get("email_verified", False),
            "name": user.get("name"),
        }
        if self.include_groups_in_id_token:
            claims["groups"] = user.get("groups") or []
        for key, value in user.items():
            if key.startswith("_"):
                continue
            if key == "groups" and not self.include_groups_in_id_token:
                continue
            if key in {"paychex_employee_id", "employeeId", "employee_id"} and user.get("_userinfo_only_employee_id"):
                continue
            if key not in claims and value is not None:
                claims[key] = value
        return jwt.encode(claims, self.private_key, algorithm="RS256", headers={"kid": self.kid})

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        path = urlparse(url).path
        if path.endswith("/.well-known/openid-configuration") or path.endswith(".well-known/openid-configuration"):
            self.discovery_hits.append(url)
            if self.fail_discovery:
                return httpx.Response(500, json={"error": "unavailable"})
            return httpx.Response(200, json=self.discovery_document())
        if path.endswith("/jwks/") or path.endswith("/jwks"):
            return httpx.Response(200, json={"keys": [self.jwk()]})
        if path.endswith("/token/") or path.endswith("/token"):
            form = {k: v[0] for k, v in parse_qs(request.content.decode("utf-8")).items()}
            self.token_requests.append(form)
            pending = self.codes.get(form.get("code") or "")
            if pending is None:
                return httpx.Response(400, json={"error": "invalid_grant"})
            verifier = form.get("code_verifier") or ""
            digest = hashlib.sha256(verifier.encode("ascii")).digest()
            challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
            if challenge != pending["challenge"]:
                return httpx.Response(400, json={"error": "invalid_grant"})
            if form.get("redirect_uri") != pending["redirect_uri"]:
                return httpx.Response(400, json={"error": "invalid_grant"})
            if form.get("client_id") != CLIENT_ID or form.get("client_secret") != CLIENT_SECRET:
                return httpx.Response(401, json={"error": "invalid_client"})
            user = pending["user"]
            self.userinfo_by_sub[user["sub"]] = dict(user)
            return httpx.Response(
                200,
                json={
                    "access_token": "access-" + user["sub"],
                    "token_type": "Bearer",
                    "id_token": self.make_id_token(user, pending["nonce"]),
                },
            )
        if path.endswith("/userinfo/") or path.endswith("/userinfo"):
            self.userinfo_hits += 1
            auth = request.headers.get("authorization") or ""
            sub = auth.replace("Bearer access-", "")
            user = self.userinfo_by_sub.get(sub)
            if not user:
                return httpx.Response(401, json={"error": "invalid_token"})
            return httpx.Response(200, json=user)
        return httpx.Response(404, json={"error": "not_found"})

    def http_client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler), follow_redirects=True)
