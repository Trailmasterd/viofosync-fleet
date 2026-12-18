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
    return {
        "username": record["username"],
        "role": record["role"],
        "created_at": record.get("created_at"),
        "updated_at": record.get("updated_at"),
    }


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

    def admin_count(self) -> int:
        with self._lock:
            return sum(1 for u in self._users.values() if u.get("role") == "admin")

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
            if len(self._users) > 0:
                raise UserError("Initial setup has already been completed.", 403)
            rec = {
                "username": display,
                "password_hash": pw_hash,
                "role": "admin",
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
                if self.admin_count() <= 1:
                    raise UserError("Cannot demote the last remaining admin.", 409)
                u["role"] = new_role
            elif new_role is not None:
                u["role"] = new_role
            if new_hash is not None:
                u["password_hash"] = new_hash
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
            if u.get("role") == "admin" and self.admin_count() <= 1:
                raise UserError("Cannot delete the last remaining admin.", 409)
            del self._users[key]
            self._save()
            return {"username": u["username"], "deleted": True}
