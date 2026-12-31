"""Persistent multi-user store backed by /data/users.json."""
from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
import threading

import bcrypt

from .store import utcnow_iso

USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,39}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PAYCHEX_EMPLOYEE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
VALID_ROLES = {"admin", "viewer"}
MIN_PASSWORD_LEN = 8
MAX_NAME_LEN = 120
MAX_EMAIL_LEN = 254
MAX_PAYCHEX_EMPLOYEE_ID_LEN = 64


class UserError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def normalize_username(username: str) -> str:
    return (username or "").strip().lower()


def normalize_email(email: str | None) -> str:
    return (email or "").strip().lower()


def normalize_paychex_employee_id(value: str | int | None) -> str:
    if value is None or isinstance(value, bool):
        return ""
    if isinstance(value, int):
        return str(value)
    return str(value).strip()


def is_active_record(record: dict | None) -> bool:
    """Existing records without an `active` flag are treated as active."""
    if not record:
        return False
    return record.get("active", True) is not False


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


def validate_email(email: str | None) -> str | None:
    if email is None:
        return None
    raw = email.strip()
    if raw == "":
        return None
    if len(raw) > MAX_EMAIL_LEN or not EMAIL_RE.match(raw):
        raise UserError("Email must be a valid address.", 422)
    return raw.lower()


def validate_name(name: str | None) -> str | None:
    if name is None:
        return None
    raw = " ".join(name.split())
    if raw == "":
        return None
    if len(raw) > MAX_NAME_LEN:
        raise UserError(f"Name must be at most {MAX_NAME_LEN} characters.", 422)
    return raw


def validate_paychex_employee_id(value: str | int | None) -> str | None:
    """Return a normalized Paychex employee ID, or None when omitted/blank."""
    if value is None or isinstance(value, bool):
        if isinstance(value, bool):
            raise UserError("Paychex employee ID must be a string.", 422)
        return None
    if isinstance(value, int):
        raw = str(value)
    elif isinstance(value, str):
        raw = value.strip()
    else:
        raise UserError("Paychex employee ID must be a string.", 422)
    if raw == "":
        return None
    if len(raw) > MAX_PAYCHEX_EMPLOYEE_ID_LEN or not PAYCHEX_EMPLOYEE_ID_RE.match(raw):
        raise UserError(
            "Paychex employee ID must be 1–64 characters "
            "(letters, numbers, dot, dash, underscore) and start with a letter or number.",
            422,
        )
    return raw


def record_paychex_employee_id(record: dict | None) -> str | None:
    if not record:
        return None
    raw = normalize_paychex_employee_id(record.get("paychex_employee_id"))
    return raw or None


def username_from_email(email: str) -> str:
    """Derive a portal username from an email local-part."""
    local = (email or "").split("@", 1)[0]
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", ".", local)
    cleaned = cleaned.strip("._-")
    if not cleaned:
        cleaned = "user"
    if not cleaned[0].isalnum():
        cleaned = "u" + cleaned
    if len(cleaned) < 2:
        cleaned = (cleaned + "user")[:2]
    return cleaned[:40]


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
    active = is_active_record(record)
    username = record["username"]
    has_local_password = bool(record.get("password_hash"))
    provider = (record.get("auth_provider") or ("local" if has_local_password else "oidc")).strip().lower()
    return {
        "id": username,
        "username": username,
        "email": record.get("email") or None,
        "name": record.get("name") or username,
        "role": record["role"],
        "active": active,
        "status": "active" if active else "disabled",
        "created_at": record.get("created_at"),
        "updated_at": record.get("updated_at"),
        "auth_provider": provider,
        "has_local_password": has_local_password,
        "paychex_employee_id": record_paychex_employee_id(record),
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
        """Count active admins so a disabled admin cannot be the last remaining admin."""
        with self._lock:
            return sum(
                1
                for u in self._users.values()
                if u.get("role") == "admin" and is_active_record(u)
            )

    def local_admin_count(self) -> int:
        with self._lock:
            return sum(
                1
                for u in self._users.values()
                if u.get("role") == "admin" and bool(u.get("password_hash")) and is_active_record(u)
            )

    def list(self) -> list[dict]:
        with self._lock:
            return [public_user(u) for _, u in sorted(self._users.items())]

    def _lookup_unlocked(self, ident: str) -> dict | None:
        raw = (ident or "").strip()
        if not raw:
            return None
        key = normalize_username(raw)
        found = self._users.get(key)
        if found is not None:
            return found
        email_key = normalize_email(raw)
        if "@" not in email_key:
            return None
        for u in self._users.values():
            if normalize_email(u.get("email")) == email_key:
                return u
        return None

    def _email_owner_unlocked(self, email: str | None, exclude_key: str | None = None) -> dict | None:
        email_key = normalize_email(email)
        if not email_key:
            return None
        for key, u in self._users.items():
            if exclude_key is not None and key == exclude_key:
                continue
            if normalize_email(u.get("email")) == email_key:
                return u
        return None

    def _paychex_owner_unlocked(
        self, paychex_employee_id: str | None, exclude_key: str | None = None
    ) -> dict | None:
        needle = normalize_paychex_employee_id(paychex_employee_id)
        if not needle:
            return None
        for key, u in self._users.items():
            if exclude_key is not None and key == exclude_key:
                continue
            if normalize_paychex_employee_id(u.get("paychex_employee_id")) == needle:
                return u
        return None

    def _assign_paychex_employee_id_unlocked(self, record: dict, paychex_employee_id: str) -> None:
        key = normalize_username(record["username"])
        owner = self._paychex_owner_unlocked(paychex_employee_id, exclude_key=key)
        if owner is not None:
            raise UserError(
                f"Paychex employee ID '{paychex_employee_id}' is already assigned to another user.",
                409,
            )
        record["paychex_employee_id"] = paychex_employee_id

    def _unique_username_unlocked(self, base: str) -> str:
        candidate = validate_username(base)
        key = normalize_username(candidate)
        if key not in self._users:
            return candidate
        stem = candidate[:36]
        for n in range(2, 1000):
            suffix = str(n)
            trimmed = stem[: 40 - len(suffix)]
            if not trimmed[0].isalnum():
                trimmed = "u" + trimmed[1:]
            next_name = f"{trimmed}{suffix}"
            if normalize_username(next_name) not in self._users:
                return validate_username(next_name)
        raise UserError("Could not allocate a unique username.", 409)

    def get(self, username: str) -> dict | None:
        key = normalize_username(username)
        with self._lock:
            u = self._users.get(key)
            return public_user(u) if u else None

    def find(self, ident: str) -> dict | None:
        with self._lock:
            u = self._lookup_unlocked(ident)
            return public_user(u) if u else None

    def authenticate(self, username: str, password: str) -> dict | None:
        key = normalize_username(username)
        with self._lock:
            u = self._users.get(key)
            if u is None or not is_active_record(u):
                return None
            pw_hash = u.get("password_hash") or ""
        if not pw_hash:
            return None
        if verify_password(password, pw_hash):
            return public_user(u)
        return None

    def create(
        self,
        username: str,
        password: str,
        role: str = "viewer",
        name: str | None = None,
        email: str | None = None,
    ) -> dict:
        display = validate_username(username)
        validate_password(password)
        role = validate_role(role)
        name = validate_name(name)
        email = validate_email(email)
        key = normalize_username(display)
        pw_hash = hash_password(password)
        now = utcnow_iso()
        with self._lock:
            if key in self._users:
                raise UserError(f"User '{display}' already exists.", 409)
            if self._email_owner_unlocked(email) is not None:
                raise UserError(f"Email '{email}' is already in use.", 409)
            rec = {
                "username": display,
                "password_hash": pw_hash,
                "role": role,
                "name": name,
                "email": email,
                "active": True,
                "auth_provider": "local",
                "paychex_employee_id": None,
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
                "name": None,
                "email": None,
                "active": True,
                "auth_provider": "local",
                "paychex_employee_id": None,
                "created_at": now,
                "updated_at": now,
            }
            self._users[key] = rec
            self._save()
            return public_user(rec)

    def update(
        self,
        username: str,
        role: str | None = None,
        password: str | None = None,
        name: str | None = None,
        email: str | None = None,
    ) -> dict:
        key = normalize_username(username)
        new_role = validate_role(role) if role is not None else None
        new_hash = hash_password(validate_password(password)) if password is not None else None
        new_name = validate_name(name) if name is not None else None
        new_email = validate_email(email) if email is not None else None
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
                if not u.get("password_hash") and (u.get("auth_provider") or "") == "oidc":
                    raise UserError("Password changes are not available for SSO accounts.", 403)
                u["password_hash"] = new_hash
                if not u.get("auth_provider"):
                    u["auth_provider"] = "local"
            if name is not None:
                u["name"] = new_name
            if email is not None:
                owner = self._email_owner_unlocked(new_email, exclude_key=key)
                if owner is not None:
                    raise UserError(f"Email '{new_email}' is already in use.", 409)
                u["email"] = new_email
            u["updated_at"] = utcnow_iso()
            self._save()
            return public_user(u)

    def upsert(
        self,
        username: str | None = None,
        email: str | None = None,
        name: str | None = None,
        role: str | None = None,
        password: str | None = None,
        paychex_employee_id: str | int | None = None,
    ) -> tuple[dict, bool]:
        """Create or update a user. Returns (public_user, created)."""
        email = validate_email(email)
        name = validate_name(name)
        display = validate_username(username) if username else None
        new_role = validate_role(role) if role is not None else None
        paychex = validate_paychex_employee_id(paychex_employee_id)
        if password is not None:
            validate_password(password)

        if not display and not email and not paychex:
            raise UserError("Provide a username, email, or Paychex employee ID.", 422)

        with self._lock:
            by_paychex = self._paychex_owner_unlocked(paychex) if paychex else None
            by_username = self._users.get(normalize_username(display)) if display else None
            by_email = self._email_owner_unlocked(email) if email else None
            matched = [u for u in (by_paychex, by_username, by_email) if u is not None]
            unique_keys = {normalize_username(u["username"]) for u in matched}
            if len(unique_keys) > 1:
                raise UserError(
                    "Paychex employee ID, username, and email refer to different users.",
                    409,
                )

            existing = by_paychex or by_username or by_email
            now = utcnow_iso()

            if existing is None:
                if display is None and not email:
                    raise UserError("Provide a username or email.", 422)
                if display is None:
                    display = self._unique_username_unlocked(username_from_email(email or ""))
                key = normalize_username(display)
                assigned_role = new_role or "viewer"
                raw_password = password if password is not None else secrets.token_urlsafe(24)
                rec = {
                    "username": display,
                    "password_hash": hash_password(raw_password),
                    "role": assigned_role,
                    "name": name,
                    "email": email,
                    "active": True,
                    "auth_provider": "local",
                    "paychex_employee_id": paychex,
                    "created_at": now,
                    "updated_at": now,
                }
                self._users[key] = rec
                self._save()
                return public_user(rec), True

            key = normalize_username(existing["username"])
            oidc_only = not existing.get("password_hash") and (existing.get("auth_provider") or "") == "oidc"
            if display is not None and normalize_username(display) != key:
                raise UserError("Username does not match the existing user for that email or employee ID.", 409)
            if email is not None:
                owner = self._email_owner_unlocked(email, exclude_key=key)
                if owner is not None:
                    raise UserError(f"Email '{email}' is already in use.", 409)
                existing["email"] = email
            if name is not None:
                existing["name"] = name
            if new_role is not None:
                if existing.get("role") == "admin" and new_role != "admin":
                    self._guard_last_admin(existing, action="demote")
                existing["role"] = new_role
            if password is not None:
                if oidc_only:
                    raise UserError("Password changes are not available for SSO accounts.", 403)
                existing["password_hash"] = hash_password(password)
                if not existing.get("auth_provider"):
                    existing["auth_provider"] = "local"
            if paychex is not None:
                self._assign_paychex_employee_id_unlocked(existing, paychex)
            existing["active"] = True
            existing["updated_at"] = now
            self._save()
            return public_user(existing), False

    def set_paychex_employee_id(self, ident: str, paychex_employee_id: str | int | None) -> dict:
        """Update only the Paychex employee ID for an existing user."""
        paychex = validate_paychex_employee_id(paychex_employee_id)
        if paychex is None:
            raise UserError("Provide a Paychex employee ID.", 422)
        with self._lock:
            u = self._lookup_unlocked(ident)
            if u is None:
                raise UserError(f"User '{ident}' not found.", 404)
            self._assign_paychex_employee_id_unlocked(u, paychex)
            u["updated_at"] = utcnow_iso()
            self._save()
            return public_user(u)

    def deactivate(self, ident: str) -> dict:
        """Disable a user in place so history is kept and login is blocked."""
        with self._lock:
            u = self._lookup_unlocked(ident)
            if u is None:
                raise UserError(f"User '{ident}' not found.", 404)
            if u.get("role") == "admin" and is_active_record(u):
                self._guard_last_admin(u, action="deactivate")
            if is_active_record(u):
                u["active"] = False
                u["updated_at"] = utcnow_iso()
                self._save()
            return public_user(u)

    def change_password(self, username: str, current_password: str, new_password: str) -> dict:
        key = normalize_username(username)
        validate_password(new_password)
        with self._lock:
            u = self._users.get(key)
            if u is None or not is_active_record(u):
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
        if action == "demote":
            verb = "demote"
        elif action == "deactivate":
            verb = "deactivate"
        else:
            verb = "delete"
        if not is_active_record(record):
            return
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
        paychex_employee_id: str | int | None = None,
    ) -> dict:
        """Create or update an OIDC-managed account.

        Local password accounts are never linked or overwritten. Matching is
        strictly by ``oidc_sub`` on accounts that have no local password.
        """
        sub = (sub or "").strip()
        if not sub:
            raise UserError("OIDC subject is missing.", 401)
        role = validate_role(role)
        email_norm = (email or "").strip() or None
        try:
            paychex = validate_paychex_employee_id(paychex_employee_id)
        except UserError:
            # Ignore malformed Authentik claims so SSO login still succeeds.
            paychex = None
        now = utcnow_iso()
        with self._lock:
            existing = None
            for u in self._users.values():
                if (u.get("oidc_sub") or "") == sub and not u.get("password_hash"):
                    existing = u
                    break
            if existing is not None:
                if not is_active_record(existing):
                    raise UserError("This account has been deactivated.", 403)
                # Group mapping is authoritative: a viewer login must never keep admin.
                existing["role"] = role
                existing["oidc_sub"] = sub
                existing["auth_provider"] = "oidc"
                if email_norm:
                    existing["email"] = email_norm
                if paychex is not None:
                    owner = self._paychex_owner_unlocked(
                        paychex, exclude_key=normalize_username(existing["username"])
                    )
                    if owner is None:
                        existing["paychex_employee_id"] = paychex
                existing["updated_at"] = now
                self._save()
                return public_user(existing)

            username = self._allocate_username(username_hint or email_norm or sub)
            assigned_paychex = None
            if paychex is not None and self._paychex_owner_unlocked(paychex) is None:
                assigned_paychex = paychex
            rec = {
                "username": username,
                "role": role,
                "auth_provider": "oidc",
                "oidc_sub": sub,
                "email": email_norm,
                "active": True,
                "paychex_employee_id": assigned_paychex,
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
