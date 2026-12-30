"""Service-key authentication for the OHW Employees provisioning API."""
from __future__ import annotations

import hashlib
import hmac

from fastapi import HTTPException, Request

PROVISIONING_KEY_ENV = "OHW_EMPLOYEES_API_KEY"


def configured_provisioning_key(settings) -> str:
    return (getattr(settings, "ohw_employees_api_key", None) or "").strip()


def extract_api_key(request: Request) -> str:
    auth = (request.headers.get("authorization") or "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    header_key = request.headers.get("x-api-key")
    if header_key:
        return header_key.strip()
    return ""


def keys_match(provided: str, expected: str) -> bool:
    """Constant-time compare that tolerates unequal key lengths."""
    return hmac.compare_digest(
        hashlib.sha256(provided.encode("utf-8")).digest(),
        hashlib.sha256(expected.encode("utf-8")).digest(),
    )


def require_provisioning_key(request: Request) -> None:
    expected = configured_provisioning_key(request.app.state.settings)
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="Employee provisioning API is not configured.",
        )
    provided = extract_api_key(request)
    if not provided or not keys_match(provided, expected):
        raise HTTPException(status_code=401, detail="Invalid API key.")
