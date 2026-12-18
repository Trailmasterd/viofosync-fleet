"""All Docker Engine API access for the Fleet Portal.

Everything goes through :class:`DockerManager` so tests can substitute a
fake implementation without a real Docker daemon.
"""
from __future__ import annotations

import io
import logging
import os
import tarfile
from typing import Any

log = logging.getLogger("fleet.docker")

LABEL_MANAGED = "viofosync.fleet.managed"
LABEL_SLUG = "viofosync.fleet.slug"
LABEL_NAME = "viofosync.fleet.name"
LABEL_PORT = "viofosync.fleet.port"
LABEL_GPU = "viofosync.fleet.gpu"
LABEL_PATCH = "viofosync.fleet.patch"

EXPORTER_PATH = "/web/services/exporter.py"


class DockerUnavailable(RuntimeError):
    pass


class DockerManager:
    """Thin wrapper around docker-py."""

    def __init__(self, client: Any | None = None):
        self._client = client

    @property
    def client(self):
        if self._client is None:
            try:
                import docker

                self._client = docker.from_env(timeout=60)
            except Exception as exc:  # pragma: no cover - depends on host
                raise DockerUnavailable(f"Cannot connect to Docker: {exc}") from exc
        return self._client

    def _errors(self):
        import docker.errors

        return docker.errors

    def ping(self) -> bool:
        try:
            return bool(self.client.ping())
        except Exception:
            return False

    # ---- containers -------------------------------------------------
    def get_container(self, name_or_id: str):
        try:
            return self.client.containers.get(name_or_id)
        except self._errors().NotFound:
            return None

    def list_managed(self) -> list:
        return self.client.containers.list(
            all=True, filters={"label": f"{LABEL_MANAGED}=true"}
        )

    def list_all(self) -> list:
        return self.client.containers.list(all=True)

    def create_container(self, **kwargs):
        return self.client.containers.create(**kwargs)

    def remove_container(self, container, force: bool = True) -> None:
        try:
            container.remove(force=force)
        except self._errors().NotFound:
            pass

    def container_logs(self, container, tail: int = 200) -> str:
        data = container.logs(tail=tail, timestamps=True, stdout=True, stderr=True)
        if isinstance(data, bytes):
            return data.decode("utf-8", errors="replace")
        return "".join(
            c.decode("utf-8", errors="replace") if isinstance(c, bytes) else str(c)
            for c in data
        )

    def published_host_ports(self) -> set[int]:
        """Host ports currently published by any container."""
        ports: set[int] = set()
        for c in self.list_all():
            bindings = (c.attrs.get("HostConfig") or {}).get("PortBindings") or {}
            for binds in bindings.values():
                for b in binds or []:
                    hp = (b or {}).get("HostPort")
                    if hp and str(hp).isdigit():
                        ports.add(int(hp))
            ns = (c.attrs.get("NetworkSettings") or {}).get("Ports") or {}
            for binds in ns.values():
                for b in binds or []:
                    hp = (b or {}).get("HostPort")
                    if hp and str(hp).isdigit():
                        ports.add(int(hp))
        return ports

    # ---- networks ---------------------------------------------------
    def ensure_network(self, name: str):
        try:
            return self.client.networks.get(name)
        except self._errors().NotFound:
            log.info("Creating docker network %s", name)
            return self.client.networks.create(name, driver="bridge")

    def connect_network(self, network, container) -> None:
        network.reload()
        attached = {c.id for c in (network.containers or [])}
        if container.id in attached:
            return
        try:
            network.connect(container)
        except self._errors().APIError as exc:
            if "already exists" not in str(exc).lower():
                raise

    def container_networks(self, container) -> list[str]:
        nets = (container.attrs.get("NetworkSettings") or {}).get("Networks") or {}
        return list(nets.keys())

    # ---- images -----------------------------------------------------
    def get_image(self, ref: str):
        try:
            return self.client.images.get(ref)
        except self._errors().ImageNotFound:
            return None

    def pull_image(self, ref: str):
        return self.client.images.pull(ref)

    def ensure_image(self, ref: str):
        img = self.get_image(ref)
        if img is None:
            log.info("Pulling image %s", ref)
            img = self.pull_image(ref)
        return img

    def read_file_from_image(self, ref: str, path: str) -> bytes:
        """Extract a file from an image without starting it."""
        container = self.client.containers.create(ref, command=["true"], entrypoint="")
        try:
            stream, _stat = container.get_archive(path)
            buf = io.BytesIO()
            for chunk in stream:
                buf.write(chunk)
            buf.seek(0)
            with tarfile.open(fileobj=buf) as tar:
                member = next((m for m in tar.getmembers() if m.isfile()), None)
                if member is None:
                    raise FileNotFoundError(path)
                f = tar.extractfile(member)
                return f.read() if f else b""
        finally:
            try:
                container.remove(force=True)
            except Exception:  # pragma: no cover
                pass


def short_image_id(image_id: str) -> str:
    iid = image_id or ""
    if iid.startswith("sha256:"):
        iid = iid[7:]
    return iid[:12]


def map_container_state(container) -> tuple[str, dict]:
    """Map a docker container to one of the portal's badge states."""
    if container is None:
        return "missing", {}
    try:
        container.reload()
    except Exception:
        return "missing", {}
    state = container.attrs.get("State") or {}
    status = (state.get("Status") or container.status or "").lower()
    info = {
        "docker_status": status,
        "exit_code": state.get("ExitCode"),
        "started_at": state.get("StartedAt"),
        "health": ((state.get("Health") or {}).get("Status")),
        "error": state.get("Error") or None,
        "restart_count": container.attrs.get("RestartCount"),
    }
    if status == "running":
        mapped = "running"
    elif status == "restarting":
        mapped = "restarting"
    elif status == "created":
        mapped = "starting"
    elif status in ("exited", "paused", "removing"):
        mapped = "error" if (state.get("ExitCode") not in (0, None) and status == "exited") else "stopped"
    elif status == "dead":
        mapped = "error"
    else:
        mapped = status or "error"
    return mapped, info


def host_paths_from_mounts(mounts: list[dict]) -> dict[str, str | None]:
    """Find host sources backing the portal's /data and /recordings."""
    found: dict[str, str | None] = {"data": None, "recordings": None}
    for m in mounts or []:
        dest = (m.get("Destination") or "").rstrip("/") or "/"
        src = m.get("Source")
        if dest == "/data" and src:
            found["data"] = src
        elif dest == "/recordings" and src:
            found["recordings"] = src
    return found


def safe_chown(path: str, uid: int, gid: int) -> bool:
    try:
        os.chown(path, uid, gid)
        return True
    except (PermissionError, OSError, AttributeError):
        return False
