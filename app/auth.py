"""Signed session cookies, login rate limiting, and FastAPI auth dependencies."""
from __future__ import annotations

import os
import secrets
import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request, Response, WebSocket
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from .users import UserStore, normalize_username

SESSION_COOKIE = "fleet_session"
SESSION_SALT = "viofosync-fleet-session-v1"
OIDC_COOKIE = "fleet_oidc"
OIDC_SALT = "viofosync-fleet-oidc-v1"
OIDC_COOKIE_MAX_AGE = 600
DEFAULT_MAX_AGE = 14 * 86400


def load_or_create_secret(path: str) -> str:
    """Persist a random signing secret at path (mode 0600)."""
    try:
        with open(path, encoding="utf-8") as f:
            secret = f.read().strip()
        if len(secret) >= 32:
            return secret
    except FileNotFoundError:
        pass
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    secret = secrets.token_hex(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(secret + "\n")
    finally:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return secret


class LoginRateLimiter:
    """Simple sliding-window per-IP rate limiter for failed logins."""

    def __init__(self, max_attempts: int = 10, window_seconds: float = 300.0):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._attempts: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, dq: deque[float], now: float) -> None:
        cutoff = now - self.window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()

    def check(self, key: str) -> float | None:
        """Return Retry-After seconds if limited, otherwise None."""
        now = time.monotonic()
        with self._lock:
            dq = self._attempts[key]
            self._prune(dq, now)
            if len(dq) >= self.max_attempts:
                return max(1.0, self.window_seconds - (now - dq[0]))
            return None

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            dq = self._attempts[key]
            self._prune(dq, now)
            dq.append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._attempts.pop(key, None)


class AuthManager:
    def __init__(
        self,
        users: UserStore,
        secret_path: str,
        max_age: int = DEFAULT_MAX_AGE,
        rate_limit_max: int = 10,
        rate_limit_window: float = 300.0,
    ):
        self.users = users
        self.secret_path = secret_path
        self.max_age = int(max_age)
        self._secret: str | None = None
        self._serializer: URLSafeTimedSerializer | None = None
        self._oidc_serializer: URLSafeTimedSerializer | None = None
        self._secret_lock = threading.Lock()
        self.limiter = LoginRateLimiter(max_attempts=rate_limit_max, window_seconds=rate_limit_window)

    def _ensure_secret(self) -> str:
        if self._secret is None:
            with self._secret_lock:
                if self._secret is None:
                    self._secret = load_or_create_secret(self.secret_path)
        return self._secret

    @property
    def serializer(self) -> URLSafeTimedSerializer:
        if self._serializer is None:
            secret = self._ensure_secret()
            with self._secret_lock:
                if self._serializer is None:
                    self._serializer = URLSafeTimedSerializer(secret, salt=SESSION_SALT)
        return self._serializer

    @property
    def oidc_serializer(self) -> URLSafeTimedSerializer:
        if self._oidc_serializer is None:
            secret = self._ensure_secret()
            with self._secret_lock:
                if self._oidc_serializer is None:
                    self._oidc_serializer = URLSafeTimedSerializer(secret, salt=OIDC_SALT)
        return self._oidc_serializer

    def sign(self, username: str, role: str, method: str = "local") -> str:
        auth_method = "oidc" if method == "oidc" else "local"
        return self.serializer.dumps({"u": normalize_username(username), "r": role, "m": auth_method})

    def verify(self, token: str | None) -> dict | None:
        if not token:
            return None
        try:
            payload = self.serializer.loads(token, max_age=self.max_age)
        except (BadSignature, SignatureExpired):
            return None
        if not isinstance(payload, dict) or not payload.get("u"):
            return None
        user = self.users.get(payload["u"])
        if user is None or user.get("active") is False:
            return None
        user = dict(user)
        user["auth_method"] = "oidc" if payload.get("m") == "oidc" else "local"
        return user

    def set_cookie(
        self,
        response: Response,
        username: str,
        role: str,
        secure: bool = False,
        method: str = "local",
    ) -> None:
        token = self.sign(username, role, method=method)
        response.set_cookie(
            key=SESSION_COOKIE,
            value=token,
            max_age=self.max_age,
            httponly=True,
            samesite="lax",
            secure=secure,
            path="/",
        )

    def clear_cookie(self, response: Response) -> None:
        response.delete_cookie(key=SESSION_COOKIE, path="/")

    def sign_oidc_state(self, payload: dict) -> str:
        return self.oidc_serializer.dumps(payload)

    def load_oidc_state(self, token: str | None) -> dict | None:
        if not token:
            return None
        try:
            payload = self.oidc_serializer.loads(token, max_age=OIDC_COOKIE_MAX_AGE)
        except (BadSignature, SignatureExpired):
            return None
        return payload if isinstance(payload, dict) else None

    def set_oidc_cookie(self, response: Response, payload: dict, secure: bool = False) -> None:
        response.set_cookie(
            key=OIDC_COOKIE,
            value=self.sign_oidc_state(payload),
            max_age=OIDC_COOKIE_MAX_AGE,
            httponly=True,
            samesite="lax",
            secure=secure,
            path="/",
        )

    def clear_oidc_cookie(self, response: Response) -> None:
        response.delete_cookie(key=OIDC_COOKIE, path="/")

    def user_from_request(self, request: Request) -> dict | None:
        return self.verify(request.cookies.get(SESSION_COOKIE))

    def user_from_websocket(self, websocket: WebSocket) -> dict | None:
        return self.verify(websocket.cookies.get(SESSION_COOKIE))


def client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def forwarded_proto(request: Request) -> str:
    raw = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    if raw in ("http", "https"):
        return raw
    return (request.url.scheme or "http").lower()


def forwarded_host(request: Request) -> str:
    raw = (request.headers.get("x-forwarded-host") or "").split(",")[0].strip()
    if raw:
        return raw
    host = (request.headers.get("host") or "").strip()
    if host:
        return host
    return request.url.netloc


def request_is_https(request: Request) -> bool:
    return forwarded_proto(request) == "https"


def public_base_url(request: Request) -> str:
    return f"{forwarded_proto(request)}://{forwarded_host(request)}"


def require_user(request: Request) -> dict:
    user = request.app.state.auth.user_from_request(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return user


def require_admin(request: Request) -> dict:
    user = require_user(request)
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin role required.")
    return user
