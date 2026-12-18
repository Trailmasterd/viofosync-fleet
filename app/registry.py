"""Lightweight registry digest checks (OCI / Docker Registry v2).

Used to decide whether a newer viofosync image exists upstream without
pulling it. Only manifest metadata is requested (HEAD, falling back to GET).
"""
from __future__ import annotations

import logging
import re
import threading
import time
from dataclasses import dataclass

import httpx

log = logging.getLogger("fleet.registry")

MANIFEST_ACCEPT = ", ".join([
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
])

DOCKER_HUB_HOSTS = {"docker.io", "index.docker.io", "registry-1.docker.io"}


class RegistryError(RuntimeError):
    pass


@dataclass
class ImageRef:
    registry: str      # host used in URLs, e.g. registry-1.docker.io
    repository: str    # e.g. robxyz/viofosync
    reference: str     # tag or digest
    scheme: str = "https"


def parse_image_ref(image: str) -> ImageRef:
    """Parse a Docker image reference into registry host, repository and tag.

    robxyz/viofosync       -> registry-1.docker.io / robxyz/viofosync / latest
    robxyz/viofosync:latest -> registry-1.docker.io / robxyz/viofosync / latest
    ghcr.io/org/app:v2     -> ghcr.io / org/app / v2
    ubuntu:24.04           -> registry-1.docker.io / library/ubuntu / 24.04
    """
    ref = (image or "").strip()
    if not ref:
        raise RegistryError("Empty image reference")
    scheme = "https"
    had_scheme = "://" in ref
    if had_scheme:
        scheme, ref = ref.split("://", 1)
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    parts = ref.split("/")
    first = parts[0]
    if len(parts) > 1 and ("." in first or ":" in first or first == "localhost"):
        registry = first
        repository = "/".join(parts[1:])
    else:
        registry = "docker.io"
        repository = ref
        if "/" not in repository:
            repository = "library/" + repository
    if not repository:
        raise RegistryError(f"Invalid image reference: {image}")
    tag = "latest"
    last = repository.rsplit("/", 1)[-1]
    if ":" in last:
        repository, tag = repository.rsplit(":", 1)
    reference = digest or tag or "latest"
    host = "registry-1.docker.io" if registry in DOCKER_HUB_HOSTS else registry
    if not had_scheme and host.split(":")[0] in ("localhost", "127.0.0.1"):
        scheme = "http"
    return ImageRef(registry=host, repository=repository, reference=reference, scheme=scheme)


def parse_www_authenticate(header: str) -> dict[str, str]:
    """Parse a Bearer challenge header into its parameters."""
    out: dict[str, str] = {}
    if not header:
        return out
    scheme, _, rest = header.strip().partition(" ")
    out["scheme"] = scheme.lower()
    for m in re.finditer(r'(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))', rest):
        out[m.group(1).lower()] = m.group(2) if m.group(2) is not None else m.group(3)
    return out


def fetch_remote_digest(image: str, timeout: float = 10.0, client: httpx.Client | None = None) -> str:
    """Return the registry manifest digest (sha256:...) for an image tag."""
    ref = parse_image_ref(image)
    url = f"{ref.scheme}://{ref.registry}/v2/{ref.repository}/manifests/{ref.reference}"
    own = client is None
    client = client or httpx.Client(timeout=timeout, follow_redirects=True)
    try:
        headers = {"Accept": MANIFEST_ACCEPT}

        def request(method: str):
            return client.request(method, url, headers=headers)

        resp = request("HEAD")
        if resp.status_code == 401:
            challenge = parse_www_authenticate(resp.headers.get("www-authenticate", ""))
            if challenge.get("scheme") != "bearer" or not challenge.get("realm"):
                raise RegistryError(
                    "Unsupported registry authentication: " + repr(resp.headers.get("www-authenticate", ""))
                )
            params = {}
            if challenge.get("service"):
                params["service"] = challenge["service"]
            params["scope"] = challenge.get("scope") or f"repository:{ref.repository}:pull"
            tok = client.get(challenge["realm"], params=params)
            if tok.status_code != 200:
                raise RegistryError(f"Registry token request failed: HTTP {tok.status_code}")
            data = tok.json()
            token = data.get("token") or data.get("access_token")
            if not token:
                raise RegistryError("Registry token response did not include a token")
            headers["Authorization"] = f"Bearer {token}"
            resp = request("HEAD")

        digest = resp.headers.get("docker-content-digest")
        if resp.status_code == 405 or (resp.status_code == 200 and not digest):
            resp = request("GET")
            digest = resp.headers.get("docker-content-digest")
            if not digest and resp.status_code == 200:
                import hashlib

                digest = "sha256:" + hashlib.sha256(resp.content).hexdigest()
        if resp.status_code == 429:
            raise RegistryError("Registry rate limit reached (HTTP 429)")
        if resp.status_code != 200:
            raise RegistryError(f"Registry returned HTTP {resp.status_code}")
        if not digest:
            raise RegistryError("Registry response had no Docker-Content-Digest header")
        return digest.strip()
    except httpx.HTTPError as exc:
        raise RegistryError(f"Registry unreachable: {exc.__class__.__name__}: {exc}") from exc
    except ValueError as exc:
        raise RegistryError(f"Invalid registry response: {exc}") from exc
    finally:
        if own:
            client.close()


def digest_suffix(value: str) -> str:
    """'robxyz/viofosync@sha256:abc' -> 'sha256:abc'."""
    value = (value or "").strip()
    return value.rsplit("@", 1)[-1]


class ImageUpdateChecker:
    """Cached comparison of the remote registry digest vs. the local image."""

    def __init__(self, image: str, ttl: float = 10800.0, timeout: float = 10.0,
                 fetcher=None, enabled: bool = True):
        self.image = image
        self.ttl = float(ttl)
        self.timeout = timeout
        self.fetcher = fetcher or (lambda img: fetch_remote_digest(img, timeout=self.timeout))
        self.enabled = enabled
        self._lock = threading.Lock()
        self._checked_monotonic: float | None = None
        self._remote_digest: str | None = None
        self._checked_at: str | None = None
        self._error: str | None = None
        self._running = False

    def _stale(self) -> bool:
        return self._checked_monotonic is None or (time.monotonic() - self._checked_monotonic) > self.ttl

    def check_now(self) -> None:
        digest = None
        error = None
        try:
            digest = self.fetcher(self.image)
        except Exception as exc:  # never propagate: callers are UI endpoints
            error = str(exc) or exc.__class__.__name__
            log.info("Image update check failed: %s", error)
        from .store import utcnow_iso

        with self._lock:
            self._checked_monotonic = time.monotonic()
            self._checked_at = utcnow_iso()
            self._error = error
            # Keep the last known digest if a refresh fails so a transient
            # outage doesn't flip state; the error is still reported.
            if digest:
                self._remote_digest = digest
            self._running = False

    def check_in_background(self) -> None:
        if not self.enabled:
            return
        with self._lock:
            if self._running:
                return
            self._running = True
        threading.Thread(target=self.check_now, daemon=True, name="image-update-check").start()

    def invalidate(self, background: bool = True) -> None:
        with self._lock:
            self._checked_monotonic = None
        if background:
            self.check_in_background()

    def remote_state(self, refresh_if_stale: bool = True) -> dict:
        if self.enabled and refresh_if_stale and self._stale():
            self.check_in_background()
        with self._lock:
            return {
                "remote_digest": self._remote_digest if self.enabled else None,
                "checked_at": self._checked_at,
                "error": self._error,
                "checking": self.enabled and (self._running or self._checked_monotonic is None),
            }
