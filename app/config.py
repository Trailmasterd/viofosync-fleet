"""Environment-driven configuration for the Fleet Portal."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _bool(value: str | None, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _int(value: str | None, default: int) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _csv(value: str | None, default: str) -> tuple[str, ...]:
    raw = default if value is None or str(value).strip() == "" else str(value)
    items = tuple(part.strip() for part in raw.split(",") if part.strip())
    return items or tuple(part.strip() for part in default.split(",") if part.strip())


def _optional(value: str | None) -> str | None:
    text = (value or "").strip()
    return text or None


@dataclass
class Settings:
    data_dir: str = "/data"
    recordings_dir: str = "/recordings"
    host_data_dir: str | None = None
    host_recordings_dir: str | None = None
    portal_container_name: str | None = None
    hostname: str | None = None
    fleet_network: str = "viofosync-fleet"
    viofo_image: str = "robxyz/viofosync:latest"
    port_range_start: int = 8101
    port_range_end: int = 8999
    patch_nvenc_probe: bool = True
    tz: str = "America/New_York"
    puid: int = 1000
    pgid: int = 1000
    probe_timeout: float = 3.0
    storage_cache_ttl: float = 120.0
    image_check_interval: float = 10800.0
    image_check_enabled: bool = True
    registry_timeout: float = 10.0
    expose_truck_ports: bool = False
    session_max_age: int = 14 * 86400
    ohw_employees_api_key: str = ""
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = None
    oidc_redirect_uri: str | None = None
    oidc_scopes: str = "openid profile email groups"
    oidc_admin_groups: tuple[str, ...] = ("Admins",)
    oidc_viewer_groups: tuple[str, ...] = ("Office",)
    oidc_provider_name: str = "SSO"
    oidc_allow_local_login: bool = True
    extra: dict = field(default_factory=dict)

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id and self.oidc_client_secret)

    @property
    def allow_local_login(self) -> bool:
        if not self.oidc_enabled:
            return True
        return self.oidc_allow_local_login

    @property
    def fleet_file(self) -> str:
        return os.path.join(self.data_dir, "fleet.json")

    @property
    def patches_dir(self) -> str:
        return os.path.join(self.data_dir, "patches")

    @property
    def users_file(self) -> str:
        return os.path.join(self.data_dir, "users.json")

    @property
    def session_secret_file(self) -> str:
        return os.path.join(self.data_dir, ".session_secret")

    @classmethod
    def from_env(cls, env: dict | None = None) -> "Settings":
        e = os.environ if env is None else env
        return cls(
            data_dir=e.get("DATA_DIR", "/data"),
            recordings_dir=e.get("RECORDINGS_DIR", "/recordings"),
            host_data_dir=(e.get("HOST_DATA_DIR") or "").strip() or None,
            host_recordings_dir=(e.get("HOST_RECORDINGS_DIR") or "").strip() or None,
            portal_container_name=(e.get("PORTAL_CONTAINER_NAME") or "").strip() or None,
            hostname=(e.get("HOSTNAME") or "").strip() or None,
            fleet_network=(e.get("FLEET_NETWORK") or "viofosync-fleet").strip(),
            viofo_image=(e.get("VIOFO_IMAGE") or "robxyz/viofosync:latest").strip(),
            port_range_start=_int(e.get("PORT_RANGE_START"), 8101),
            port_range_end=_int(e.get("PORT_RANGE_END"), 8999),
            patch_nvenc_probe=_bool(e.get("PATCH_NVENC_PROBE"), True),
            tz=(e.get("TZ") or "America/New_York").strip(),
            puid=_int(e.get("PUID"), 1000),
            pgid=_int(e.get("PGID"), 1000),
            probe_timeout=float(e.get("PROBE_TIMEOUT", "3") or 3),
            storage_cache_ttl=float(e.get("STORAGE_CACHE_TTL", "120") or 120),
            image_check_interval=float(e.get("IMAGE_CHECK_INTERVAL_SECONDS", "10800") or 10800),
            image_check_enabled=_bool(e.get("IMAGE_CHECK_ENABLED"), True),
            registry_timeout=float(e.get("REGISTRY_TIMEOUT", "10") or 10),
            expose_truck_ports=_bool(e.get("EXPOSE_TRUCK_PORTS"), False),
            session_max_age=_int(e.get("SESSION_MAX_AGE"), 14 * 86400),
            ohw_employees_api_key=(e.get("OHW_EMPLOYEES_API_KEY") or "").strip(),
            oidc_issuer=_optional(e.get("OIDC_ISSUER")),
            oidc_client_id=_optional(e.get("OIDC_CLIENT_ID")),
            oidc_client_secret=_optional(e.get("OIDC_CLIENT_SECRET")),
            oidc_redirect_uri=_optional(e.get("OIDC_REDIRECT_URI")),
            oidc_scopes=(e.get("OIDC_SCOPES") or "openid profile email groups").strip()
            or "openid profile email groups",
            oidc_admin_groups=_csv(e.get("OIDC_ADMIN_GROUPS"), "Admins"),
            oidc_viewer_groups=_csv(e.get("OIDC_VIEWER_GROUPS"), "Office"),
            oidc_provider_name=(e.get("OIDC_PROVIDER_NAME") or "SSO").strip() or "SSO",
            oidc_allow_local_login=_bool(e.get("OIDC_ALLOW_LOCAL_LOGIN"), True),
        )
