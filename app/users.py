"""Persistent multi-user store backed by /data/users.json."""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading

import bcrypt

from .store import utcnow_iso

USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,39}$")
VALID_ROLES = {"admin", "viewer"}
MIN_PASSWORD_LEN = 8


class UserError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def normalize_username(username: str) -> str:
    return (username or "").strip().lower()


def validate_username(username: str) -> str:
    raw = (username or "").strip()
    if not USERNAME_RE.match(raw):
        raise UserError(
            "Username must be 2–40 characters (letters, numbers, dot, dash, underscore) "
            "and start with a letter or number.",
            422,
        )
    return raw


def validate_password(password: str) -> str:
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LEN:
        raise UserError(f"Password must be at least {MIN_PASSWORD_LEN} characters.", 422)
    return password


def validate_role(role: str) -> str:
    r = (role or "").strip().lower()
    if r not in VALID_ROLES:
        raise UserError("Role must be 'admin' or 'viewer'.", 422)
    return r


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    if not password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


def public_user(record: dict) -> dict:
    has_local_password = bool(record.get("password_hash"))
    provider = (record.get("auth_provider") or ("local" if has_local_password else "oidc")).strip().lower()
    return {
        "username": record["username"],
        "role": record["role"],
        "created_at": record.get("created_at"),
        "updated_at": record.get("updated_at"),
        "auth_provider": provider,
        "has_local_password": has_local_password,
        "email": record.get("email") or None,
    }


def sanitize_oidc_username(raw: str) -> str:
    """Turn an OIDC identity hint into a valid local username."""
    text = (raw or "").strip()
    if "@" in text:
        text = text.split("@", 1)[0]
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "-", text).strip(".-_")
    if not cleaned:
        cleaned = "user"
    if not cleaned[0].isalnum():
        cleaned = "u" + cleaned
    cleaned = cleaned[:40]
    if len(cleaned) < 2:
        cleaned = (cleaned + "user")[:2]
    if not USERNAME_RE.match(cleaned):
        cleaned = "user"
    return cleaned


class UserStore:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.RLock()
        self._users: dict[str, dict] = {}
        self.load()

    def load(self) -> None:
        with self._lock:
            try:
                with open(self.path, encoding="utf-8") as f:
                    raw = json.load(f)
            except FileNotFoundError:
                raw = {"version": 1, "users": {}}
            except (json.JSONDecodeError, OSError):
                try:
                    os.replace(self.path, self.path + ".corrupt")
                except OSError:
                    pass
                raw = {"version": 1, "users": {}}
            users = raw.get("users", {}) if isinstance(raw, dict) else {}
            if isinstance(users, list):
                users = {normalize_username(u["username"]): u for u in users if isinstance(u, dict) and "username" in u}
            self._users = {normalize_username(k): dict(v) for k, v in users.items() if isinstance(v, dict)}

    def _save(self) -> None:
        directory = os.path.dirname(self.path) or "."
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".users-", suffix=".json", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"version": 1, "users": self._users}, f, indent=2, sort_keys=True)
                f.write("\n")
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def count(self) -> int:
        with self._lock:
            return len(self._users)

    def has_local_users(self) -> bool:
        with self._lock:
            return any(bool(u.get("password_hash")) for u in self._users.values())

    def admin_count(self) -> int:
        with self._lock:
            return sum(1 for u in self._users.values() if u.get("role") == "admin")

    def local_admin_count(self) -> int:
        with self._lock:
            return sum(
                1
                for u in self._users.values()
                if u.get("role") == "admin" and bool(u.get("password_hash"))
            )

    def list(self) -> list[dict]:
        with self._lock:
            return [public_user(u) for _, u in sorted(self._users.items())]

    def get(self, username: str) -> dict | None:
        key = normalize_username(username)
        with self._lock:
            u = self._users.get(key)
            return public_user(u) if u else None

    def authenticate(self, username: str, password: str) -> dict | None:
        key = normalize_username(username)
        with self._lock:
            u = self._users.get(key)
            if u is None:
                return None
            pw_hash = u.get("password_hash") or ""
        if not pw_hash:
            return None
        if verify_password(password, pw_hash):
            return public_user(u)
        return None

    def create(self, username: str, password: str, role: str = "viewer") -> dict:
        display = validate_username(username)
        validate_password(password)
        role = validate_role(role)
        key = normalize_username(display)
        pw_hash = hash_password(password)
        now = utcnow_iso()
        with self._lock:
            if key in self._users:
                raise UserError(f"User '{display}' already exists.", 409)
            rec = {
                "username": display,
                "password_hash": pw_hash,
                "role": role,
                "auth_provider": "local",
                "created_at": now,
                "updated_at": now,
            }
            self._users[key] = rec
            self._save()
            return public_user(rec)

    def setup_initial_admin(self, username: str, password: str) -> dict:
        display = validate_username(username)
        validate_password(password)
        key = normalize_username(display)
        pw_hash = hash_password(password)
        now = utcnow_iso()
        with self._lock:
            if any(bool(u.get("password_hash")) for u in self._users.values()):
                raise UserError("Initial setup has already been completed.", 403)
            if key in self._users:
                raise UserError(f"User '{display}' already exists.", 409)
            rec = {
                "username": display,
                "password_hash": pw_hash,
                "role": "admin",
                "auth_provider": "local",
                "created_at": now,
                "updated_at": now,
            }
            self._users[key] = rec
            self._save()
            return public_user(rec)

    def update(self, username: str, role: str | None = None, password: str | None = None) -> dict:
        key = normalize_username(username)
        new_role = validate_role(role) if role is not None else None
        new_hash = hash_password(validate_password(password)) if password is not None else None
        with self._lock:
            u = self._users.get(key)
            if u is None:
                raise UserError(f"User '{username}' not found.", 404)
            if new_role is not None and u.get("role") == "admin" and new_role != "admin":
                self._guard_last_admin(u, action="demote")
                u["role"] = new_role
            elif new_role is not None:
                u["role"] = new_role
            if new_hash is not None:
                u["password_hash"] = new_hash
                if not u.get("auth_provider"):
                    u["auth_provider"] = "local"
            u["updated_at"] = utcnow_iso()
            self._save()
            return public_user(u)

    def change_password(self, username: str, current_password: str, new_password: str) -> dict:
        key = normalize_username(username)
        validate_password(new_password)
        with self._lock:
            u = self._users.get(key)
            if u is None:
                raise UserError("User not found.", 404)
            if not u.get("password_hash"):
                raise UserError("Password changes are not available for SSO accounts.", 403)
            if not verify_password(current_password, u.get("password_hash") or ""):
                raise UserError("Current password is incorrect.", 403)
            u["password_hash"] = hash_password(new_password)
            u["updated_at"] = utcnow_iso()
            self._save()
            return public_user(u)

    def delete(self, username: str) -> dict:
        key = normalize_username(username)
        with self._lock:
            u = self._users.get(key)
            if u is None:
                raise UserError(f"User '{username}' not found.", 404)
            if u.get("role") == "admin":
                self._guard_last_admin(u, action="delete")
            del self._users[key]
            self._save()
            return {"username": u["username"], "deleted": True}

    def _guard_last_admin(self, record: dict, action: str) -> None:
        verb = "demote" if action == "demote" else "delete"
        if record.get("password_hash") and self.local_admin_count() <= 1:
            raise UserError(f"Cannot {verb} the last remaining local admin.", 409)
        if self.admin_count() <= 1:
            raise UserError(f"Cannot {verb} the last remaining admin.", 409)

    def find_by_oidc_sub(self, sub: str) -> dict | None:
        needle = (sub or "").strip()
        if not needle:
            return None
        with self._lock:
            for u in self._users.values():
                if (u.get("oidc_sub") or "") == needle:
                    return dict(u)
        return None

    def find_by_email(self, email: str) -> dict | None:
        needle = (email or "").strip().lower()
        if not needle:
            return None
        with self._lock:
            for u in self._users.values():
                if (u.get("email") or "").strip().lower() == needle:
                    return dict(u)
        return None

    def upsert_oidc_user(
        self,
        *,
        sub: str,
        username_hint: str,
        email: str | None,
        role: str,
    ) -> dict:
        sub = (sub or "").strip()
        if not sub:
            raise UserError("OIDC subject is missing.", 401)
        role = validate_role(role)
        email_norm = (email or "").strip() or None
        now = utcnow_iso()
        with self._lock:
            existing = None
            for u in self._users.values():
                if (u.get("oidc_sub") or "") == sub:
                    existing = u
                    break
            if existing is None and email_norm:
                for u in self._users.values():
                    if (u.get("email") or "").strip().lower() == email_norm.lower():
                        existing = u
                        break
            if existing is None:
                hint_key = normalize_username(sanitize_oidc_username(username_hint or email_norm or sub))
                candidate = self._users.get(hint_key)
                if candidate is not None and not candidate.get("oidc_sub"):
                    existing = candidate
            if existing is not None:
                if existing.get("role") == "admin" and role != "admin":
                    try:
                        self._guard_last_admin(existing, action="demote")
                    except UserError:
                        role = "admin"
                existing["role"] = role
                existing["oidc_sub"] = sub
                existing["auth_provider"] = "oidc" if not existing.get("password_hash") else existing.get("auth_provider") or "local"
                if email_norm:
                    existing["email"] = email_norm
                existing["updated_at"] = now
                self._save()
                return public_user(existing)

            username = self._allocate_username(username_hint or email_norm or sub)
            rec = {
                "username": username,
                "role": role,
                "auth_provider": "oidc",
                "oidc_sub": sub,
                "email": email_norm,
                "created_at": now,
                "updated_at": now,
            }
            self._users[normalize_username(username)] = rec
            self._save()
            return public_user(rec)

    def _allocate_username(self, hint: str) -> str:
        base = sanitize_oidc_username(hint)
        candidate = base
        n = 2
        while normalize_username(candidate) in self._users:
            suffix = f"-{n}"
            candidate = (base[: 40 - len(suffix)] + suffix) if len(base) + len(suffix) > 40 else base + suffix
            n += 1
            if n > 1000:
                raise UserError("Could not allocate a unique username for the SSO account.", 500)
        return candidate
