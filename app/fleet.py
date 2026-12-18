"""Fleet orchestration: truck lifecycle, host paths, ports, reconcile."""
from __future__ import annotations

import asyncio
import logging
import json
import os
import secrets
import tempfile
import shutil
import socket
import threading

import httpx

from . import __version__
from .config import Settings
from .docker_manager import (
    LABEL_GPU,
    LABEL_MANAGED,
    LABEL_NAME,
    LABEL_PATCH,
    LABEL_PORT,
    LABEL_SLUG,
    DockerUnavailable,
    host_paths_from_mounts,
    map_container_state,
    safe_chown,
    short_image_id,
)
from .nvenc import NvencPatcher
from .registry import ImageUpdateChecker, digest_suffix
from .slugs import SlugError, slugify, validate_slug
from .storage import StorageCache
from .store import FleetStore, utcnow_iso
from .users import hash_password

log = logging.getLogger("fleet")

BUILTIN_NETWORKS = {"bridge", "host", "none"}


class FleetError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def container_name(slug: str) -> str:
    return f"viofosync-{slug}"


def internal_url(slug: str) -> str:
    return f"http://{container_name(slug)}:8080"


def write_default_truck_config(config_dir: str, name: str, slug: str, puid: int, pgid: int) -> bool:
    """Pre-seed viofosync config.json so new trucks skip setup and login.

    Uses exact RobXYZ/viofosync settings_schema keys:
    - WEB_PASSWORD_DISABLED: True (disables per-truck password login)
    - WEB_PASSWORD_HASH: non-empty bcrypt hash (viofosync's is_unconfigured is
      'not WEB_PASSWORD_HASH', so a hash is required to bypass /setup)
    - SESSION_SECRET: random 64-char hex secret
    - INSTANCE_NAME: truck name (max 40 chars per settings_schema)
    """
    path = os.path.join(config_dir, "config.json")
    if os.path.exists(path):
        return False
    instance_name = ((name or slug).strip() or slug)[:40]
    payload = {
        "INSTANCE_NAME": instance_name,
        "SESSION_SECRET": secrets.token_hex(32),
        "WEB_PASSWORD_DISABLED": True,
        "WEB_PASSWORD_HASH": hash_password(secrets.token_hex(24)),
    }
    os.makedirs(config_dir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".config-", suffix=".json", dir=config_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, sort_keys=True)
            f.write("\n")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        safe_chown(tmp, puid, pgid)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    safe_chown(path, puid, pgid)
    return True


class FleetService:
    def __init__(self, settings: Settings, docker, store: FleetStore | None = None, update_checker=None):
        self.s = settings
        self.docker = docker
        self.store = store or FleetStore(settings.fleet_file)
        self.storage = StorageCache(settings.recordings_dir, settings.storage_cache_ttl)
        self.patcher = NvencPatcher(
            docker, settings.patches_dir, settings.viofo_image, settings.patch_nvenc_probe
        )
        self._lock = threading.RLock()
        self._host_paths: dict | None = None
        self._network_name: str | None = None
        self._self_container = None
        self.last_pull: dict | None = None
        self.updates = update_checker or ImageUpdateChecker(
            settings.viofo_image,
            ttl=settings.image_check_interval,
            timeout=settings.registry_timeout,
            enabled=settings.image_check_enabled,
        )

    # ------------------------------------------------------------------
    # Discovery
    # ------------------------------------------------------------------
    def find_self_container(self):
        candidates = [self.s.portal_container_name, self.s.hostname, socket.gethostname()]
        for cand in candidates:
            if not cand:
                continue
            c = self.docker.get_container(cand)
            if c is not None:
                return c
        return None

    def host_paths(self, refresh: bool = False) -> dict:
        """Resolve host paths backing /data and /recordings.

        Env overrides (HOST_DATA_DIR / HOST_RECORDINGS_DIR) win; otherwise
        the portal container's own mounts are inspected.
        """
        if self._host_paths is not None and not refresh:
            return self._host_paths
        detected = {"data": None, "recordings": None}
        source = {"data": None, "recordings": None}
        try:
            me = self.find_self_container()
            self._self_container = me
            if me is not None:
                detected = host_paths_from_mounts(me.attrs.get("Mounts") or [])
        except DockerUnavailable:
            me = None
        result = {}
        for key, override in (("data", self.s.host_data_dir), ("recordings", self.s.host_recordings_dir)):
            if override:
                result[key] = override
                source[key] = "env"
            elif detected.get(key):
                result[key] = detected[key]
                source[key] = "mount"
        errors = []
        if not result.get("data"):
            errors.append(
                "Could not detect the host path for /data. Mount ./data:/data on the portal "
                "or set HOST_DATA_DIR."
            )
        if not result.get("recordings"):
            errors.append(
                "Could not detect the host path for /recordings. Mount /mnt/dashcams:/recordings "
                "on the portal or set HOST_RECORDINGS_DIR."
            )
        out = {
            "host_data_dir": result.get("data"),
            "host_recordings_dir": result.get("recordings"),
            "sources": source,
            "portal_container": getattr(me, "name", None),
            "ok": not errors,
            "errors": errors,
        }
        self._host_paths = out
        return out

    def network_name(self) -> str:
        """Shared network for portal + trucks.

        Uses FLEET_NETWORK when explicitly configured (default
        'viofosync-fleet'); trucks are attached to it and the portal joins it.
        """
        return self.s.fleet_network or "viofosync-fleet"

    def ensure_network(self):
        name = self.network_name()
        net = self.docker.ensure_network(name)
        me = self._self_container or self.find_self_container()
        self._self_container = me
        if me is not None:
            try:
                self.docker.connect_network(net, me)
            except Exception as exc:  # pragma: no cover
                log.warning("Could not attach portal to network %s: %s", name, exc)
        return net

    # ------------------------------------------------------------------
    # Ports
    # ------------------------------------------------------------------
    def _docker_ports(self, exclude_slug: str | None = None) -> set[int]:
        try:
            ports = set(self.docker.published_host_ports())
        except Exception:
            ports = set()
        if exclude_slug:
            c = self.docker.get_container(container_name(exclude_slug))
            if c is not None:
                for p in _container_host_ports(c):
                    ports.discard(p)
        return ports

    def next_port(self, extra_used: set[int] | None = None) -> int:
        used = self.store.used_ports() | self._docker_ports() | (extra_used or set())
        used.add(8090)
        for port in range(self.s.port_range_start, self.s.port_range_end + 1):
            if port not in used:
                return port
        raise FleetError("No free ports left in the configured range.", 409)

    def check_port(self, port: int, exclude_slug: str | None = None) -> int:
        if not isinstance(port, int) or port < 1 or port > 65535:
            raise FleetError("Port must be between 1 and 65535.", 422)
        if port == 8090:
            raise FleetError("Port 8090 is used by the Fleet Portal itself.", 409)
        if port in self.store.used_ports(exclude=exclude_slug):
            raise FleetError(f"Port {port} is already assigned to another truck.", 409)
        if port in self._docker_ports(exclude_slug=exclude_slug):
            raise FleetError(f"Port {port} is already published by another container.", 409)
        return port

    # ------------------------------------------------------------------
    # Container spec
    # ------------------------------------------------------------------
    def build_container_kwargs(self, truck: dict, host: dict, patch_host_path: str | None) -> dict:
        slug = truck["slug"]
        env = {
            "PUID": str(self.s.puid),
            "PGID": str(self.s.pgid),
            "TZ": self.s.tz,
        }
        labels = {
            LABEL_MANAGED: "true",
            LABEL_SLUG: slug,
            LABEL_NAME: truck.get("name") or slug,
            LABEL_GPU: "true" if truck.get("gpu", True) else "false",
        }
        if self.s.expose_truck_ports and truck.get("port"):
            labels[LABEL_PORT] = str(truck["port"])
        volumes = {
            os.path.join(host["host_data_dir"], "trucks", slug, "config"): {"bind": "/config", "mode": "rw"},
            os.path.join(host["host_recordings_dir"], slug): {"bind": "/recordings", "mode": "rw"},
        }
        if patch_host_path:
            volumes[patch_host_path] = {"bind": "/web/services/exporter.py", "mode": "ro"}
            labels[LABEL_PATCH] = os.path.basename(patch_host_path)
        kwargs: dict = {
            "image": self.s.viofo_image,
            "name": container_name(slug),
            "detach": True,
            "environment": env,
            "labels": labels,
            "restart_policy": {"Name": "unless-stopped"},
            "volumes": volumes,
            "network": self.network_name(),
        }
        if self.s.expose_truck_ports and truck.get("port"):
            kwargs["ports"] = {"8080/tcp": int(truck["port"])}
        if truck.get("gpu", True):
            import docker.types

            env["NVIDIA_VISIBLE_DEVICES"] = "all"
            env["NVIDIA_DRIVER_CAPABILITIES"] = "compute,video,utility"
            kwargs["device_requests"] = [
                docker.types.DeviceRequest(driver="nvidia", count=-1, capabilities=[["gpu", "video"]])
            ]
        return kwargs

    def _patch_host_path(self, truck: dict, host: dict, pull: bool = False) -> tuple[str | None, dict | None]:
        if not truck.get("gpu", True) or not self.s.patch_nvenc_probe:
            return None, None
        res = self.patcher.ensure(pull=pull)
        if res.needed and res.path:
            return os.path.join(host["host_data_dir"], "patches", os.path.basename(res.path)), res.as_dict()
        return None, res.as_dict()

    def prepare_dirs(self, slug: str, name: str | None = None) -> None:
        cfg = os.path.join(self.s.data_dir, "trucks", slug, "config")
        os.makedirs(cfg, exist_ok=True)
        safe_chown(cfg, self.s.puid, self.s.pgid)
        safe_chown(os.path.dirname(cfg), self.s.puid, self.s.pgid)
        write_default_truck_config(cfg, name or slug, slug, self.s.puid, self.s.pgid)
        rec = os.path.join(self.s.recordings_dir, slug)
        try:
            os.makedirs(rec, exist_ok=True)
        except OSError as exc:
            raise FleetError(f"Could not create recordings folder {rec}: {exc}", 500) from exc
        safe_chown(rec, self.s.puid, self.s.pgid)

    def _create_container(self, truck: dict):
        host = self.host_paths()
        if not host["ok"]:
            raise FleetError(" ".join(host["errors"]), 500)
        self.prepare_dirs(truck["slug"], truck.get("name"))
        self.ensure_network()
        try:
            self.docker.ensure_image(self.s.viofo_image)
        except Exception as exc:
            raise FleetError(f"Could not pull {self.s.viofo_image}: {exc}", 502) from exc
        patch_host, patch_info = self._patch_host_path(truck, host)
        kwargs = self.build_container_kwargs(truck, host, patch_host)
        c = None
        try:
            c = self.docker.create_container(**kwargs)
            c.start()
        except Exception as exc:
            if c is not None:
                try:
                    self.docker.remove_container(c, force=True)
                except Exception:
                    pass
            if truck.get("gpu", True) and _is_gpu_error(exc):
                raise FleetError(
                    f"Docker could not start the container with the NVIDIA GPU: {exc}. "
                    "Edit the truck and disable GPU acceleration, or check the NVIDIA Container Toolkit.",
                    500,
                ) from exc
            raise FleetError(f"Docker error creating {container_name(truck['slug'])}: {exc}", 500) from exc
        truck["patch"] = patch_info
        truck["image_id"] = _image_id_of(c)
        return c

    # ------------------------------------------------------------------
    # CRUD
    # ------------------------------------------------------------------
    def create_truck(self, name: str, slug: str | None = None, notes: str = "", driver: str = "",
                     gpu: bool = True, port: int | None = None) -> dict:
        name = (name or "").strip()
        if not name:
            raise FleetError("Truck name is required.", 422)
        slug = (slug or "").strip() or slugify(name)
        try:
            slug = validate_slug(slug)
        except SlugError as exc:
            raise FleetError(str(exc), 422) from exc
        with self._lock:
            if self.store.get(slug) is not None:
                raise FleetError(f"A truck with slug '{slug}' already exists.", 409)
            if self.docker.get_container(container_name(slug)) is not None:
                raise FleetError(
                    f"A container named '{container_name(slug)}' already exists. "
                    "Remove it or choose a different slug.", 409)
            if self.s.expose_truck_ports:
                port = self.next_port() if port in (None, 0) else self.check_port(int(port))
            else:
                port = None
            truck = {
                "slug": slug,
                "name": name,
                "driver": (driver or "").strip(),
                "notes": (notes or "").strip(),
                "gpu": bool(gpu),
                "port": port,
                "created_at": utcnow_iso(),
                "updated_at": utcnow_iso(),
            }
            c = self._create_container(truck)
            truck["container_id"] = c.id
            self.store.put(truck)
            return truck

    def _get_or_404(self, slug: str) -> dict:
        t = self.store.get(slug)
        if t is None:
            raise FleetError(f"Truck '{slug}' not found.", 404)
        return t

    def update_truck(self, slug: str, **fields) -> dict:
        with self._lock:
            t = self._get_or_404(slug)
            recreate = False
            changes: dict = {}
            for key in ("name", "driver", "notes"):
                if fields.get(key) is not None:
                    changes[key] = str(fields[key]).strip()
            if changes.get("name") == "":
                raise FleetError("Truck name cannot be empty.", 422)
            if fields.get("gpu") is not None and bool(fields["gpu"]) != bool(t.get("gpu", True)):
                changes["gpu"] = bool(fields["gpu"])
                recreate = True
            if self.s.expose_truck_ports and fields.get("port") not in (None, 0) and int(fields["port"]) != (int(t["port"]) if t.get("port") else 0):
                changes["port"] = self.check_port(int(fields["port"]), exclude_slug=slug)
                recreate = True
            if "name" in changes and changes["name"] != t.get("name"):
                recreate = True  # refresh the name label
            t.update(changes)
            if recreate or fields.get("recreate"):
                self._recreate_locked(t)
            else:
                self.store.put(t)
            return self.store.get(slug) or t

    def _recreate_locked(self, t: dict) -> None:
        c = self.docker.get_container(container_name(t["slug"]))
        if c is not None:
            self.docker.remove_container(c, force=True)
        new = self._create_container(t)
        t["container_id"] = new.id
        t["updated_at"] = utcnow_iso()
        self.store.put(t)

    def recreate_truck(self, slug: str) -> dict:
        with self._lock:
            t = self._get_or_404(slug)
            self._recreate_locked(t)
            self.refresh_update_status(background=False)
            return self.store.get(slug) or t

    def delete_truck(self, slug: str, delete_recordings: bool = False, delete_config: bool = True) -> dict:
        with self._lock:
            t = self._get_or_404(slug)
            c = self.docker.get_container(container_name(slug))
            if c is not None:
                try:
                    c.stop(timeout=20)
                except Exception:
                    pass
                self.docker.remove_container(c, force=True)
            self.store.delete(slug)
            removed = {"container": c is not None, "config": False, "recordings": False}
            if delete_config:
                cfg_parent = os.path.join(self.s.data_dir, "trucks", slug)
                if os.path.isdir(cfg_parent):
                    shutil.rmtree(cfg_parent, ignore_errors=True)
                    removed["config"] = True
            rec = os.path.join(self.s.recordings_dir, slug)
            if delete_recordings and os.path.isdir(rec):
                shutil.rmtree(rec)
                removed["recordings"] = True
            self.storage.forget(slug)
            return {"slug": slug, "deleted": True, "removed": removed,
                    "recordings_preserved": not delete_recordings}

    def action(self, slug: str, action: str) -> dict:
        with self._lock:
            t = self._get_or_404(slug)
            c = self.docker.get_container(container_name(slug))
            if c is None:
                if action == "start":
                    # Container was removed outside the portal: recreate it.
                    self._recreate_locked(t)
                    return {"slug": slug, "action": "recreated"}
                raise FleetError(f"Container {container_name(slug)} is missing.", 409)
            try:
                if action == "start":
                    c.start()
                elif action == "stop":
                    c.stop(timeout=20)
                elif action == "restart":
                    c.restart(timeout=20)
                else:
                    raise FleetError(f"Unknown action '{action}'.", 400)
            except FleetError:
                raise
            except Exception as exc:
                raise FleetError(f"Docker error on {action}: {exc}", 500) from exc
            return {"slug": slug, "action": action}

    def logs(self, slug: str, tail: int = 200) -> str:
        self._get_or_404(slug)
        c = self.docker.get_container(container_name(slug))
        if c is None:
            raise FleetError(f"Container {container_name(slug)} is missing.", 404)
        tail = max(1, min(int(tail or 200), 5000))
        return self.docker.container_logs(c, tail=tail)

    # ------------------------------------------------------------------
    # Reconcile / adopt
    # ------------------------------------------------------------------
    def reconcile(self) -> dict:
        report = {"adopted": [], "updated": [], "missing": []}
        try:
            containers = self.docker.list_managed()
        except Exception as exc:
            log.warning("Reconcile skipped: %s", exc)
            return {"error": str(exc)}
        seen = set()
        with self._lock:
            for c in containers:
                labels = (c.attrs.get("Config") or {}).get("Labels") or {}
                slug = labels.get(LABEL_SLUG) or (c.name[len("viofosync-"):] if c.name.startswith("viofosync-") else "")
                try:
                    slug = validate_slug(slug)
                except SlugError:
                    continue
                seen.add(slug)
                port = labels.get(LABEL_PORT)
                try:
                    port = int(port) if port else None
                except ValueError:
                    port = None
                if port is None:
                    hp = _container_host_ports(c)
                    port = hp[0] if hp else None
                existing = self.store.get(slug)
                if existing is None:
                    if port is None and self.s.expose_truck_ports:
                        port = self.next_port()
                    self.store.put({
                        "slug": slug,
                        "name": labels.get(LABEL_NAME) or slug,
                        "driver": "",
                        "notes": "",
                        "gpu": labels.get(LABEL_GPU, "true") != "false",
                        "port": port,
                        "container_id": c.id,
                        "adopted": True,
                        "created_at": utcnow_iso(),
                        "updated_at": utcnow_iso(),
                    })
                    report["adopted"].append(slug)
                else:
                    changes = {}
                    if existing.get("container_id") != c.id:
                        changes["container_id"] = c.id
                    if port and int(existing.get("port") or 0) != port:
                        changes["port"] = port
                    if changes:
                        self.store.update(slug, **changes)
                        report["updated"].append(slug)
            for t in self.store.list():
                if t["slug"] not in seen:
                    report["missing"].append(t["slug"])
        log.info("Reconcile: %s", report)
        return report

    # ------------------------------------------------------------------
    # Image updates
    # ------------------------------------------------------------------
    def pull_latest(self) -> dict:
        try:
            before = self.docker.get_image(self.s.viofo_image)
            before_id = before.id if before is not None else None
            img = self.docker.pull_image(self.s.viofo_image)
        except Exception as exc:
            raise FleetError(f"Could not pull {self.s.viofo_image}: {exc}", 502) from exc
        after_id = img.id
        patch = self.patcher.ensure(pull=False).as_dict() if self.s.patch_nvenc_probe else None
        outdated = self.outdated_trucks(after_id)
        self.last_pull = {
            "image": self.s.viofo_image,
            "previous_id": short_image_id(before_id) if before_id else None,
            "current_id": short_image_id(after_id),
            "updated": before_id != after_id,
            "patch": patch,
            "outdated_trucks": outdated,
            "at": utcnow_iso(),
        }
        self.refresh_update_status(background=True)
        self.last_pull["image_update"] = self.image_update_status(refresh_if_stale=False)
        return self.last_pull

    def refresh_update_status(self, background: bool = True) -> None:
        """Drop the cached registry result and re-check (after pull/recreate)."""
        try:
            self.updates.invalidate(background=background)
        except Exception as exc:  # pragma: no cover
            log.debug("update status refresh failed: %s", exc)

    def local_repo_digests(self) -> tuple[bool, list[str]]:
        try:
            img = self.docker.get_image(self.s.viofo_image)
        except Exception:
            return False, []
        if img is None:
            return False, []
        digests = (getattr(img, "attrs", None) or {}).get("RepoDigests") or []
        return True, [digest_suffix(d) for d in digests if d]

    def image_update_status(self, refresh_if_stale: bool = True) -> dict:
        remote = self.updates.remote_state(refresh_if_stale=refresh_if_stale)
        local_present, local_digests = self.local_repo_digests()
        remote_digest = remote.get("remote_digest")
        remote_available = bool(remote_digest) and (not local_present or remote_digest not in local_digests)
        try:
            outdated = self.outdated_trucks()
        except Exception:
            outdated = []
        return {
            "remote_update_available": remote_available,
            "outdated_trucks": outdated,
            "update_available": remote_available or len(outdated) > 0,
            "remote_digest": remote_digest,
            "local_digests": local_digests,
            "local_image_present": local_present,
            "checked_at": remote.get("checked_at"),
            "checking": remote.get("checking", False),
            "error": remote.get("error"),
            "check_interval_seconds": self.s.image_check_interval,
        }

    def outdated_trucks(self, image_id: str | None = None) -> list[str]:
        if image_id is None:
            img = self.docker.get_image(self.s.viofo_image)
            if img is None:
                return []
            image_id = img.id
        out = []
        for t in self.store.list():
            c = self.docker.get_container(container_name(t["slug"]))
            if c is None:
                continue
            cid = (c.attrs.get("Image") or "")
            if cid and cid != image_id:
                out.append(t["slug"])
        return out

    def recreate_all(self, only_outdated: bool = False) -> dict:
        targets = self.outdated_trucks() if only_outdated else [t["slug"] for t in self.store.list()]
        done, failed = [], {}
        for slug in targets:
            try:
                self.recreate_truck(slug)
                done.append(slug)
            except FleetError as exc:
                failed[slug] = exc.message
        self.refresh_update_status(background=False)
        return {"recreated": done, "failed": failed, "image_update": self.image_update_status(refresh_if_stale=False)}

    # ------------------------------------------------------------------
    # Views
    # ------------------------------------------------------------------
    def truck_view(self, t: dict, latest_image_id: str | None = None) -> dict:
        c = None
        try:
            c = self.docker.get_container(container_name(t["slug"]))
        except DockerUnavailable:
            raise
        state, info = map_container_state(c)
        image_id = (c.attrs.get("Image") if c is not None else None) or None
        labels = ((c.attrs.get("Config") or {}).get("Labels") or {}) if c is not None else {}
        return {
            **t,
            "container_name": container_name(t["slug"]),
            "internal_url": internal_url(t["slug"]),
            "proxy_url": f"/t/{t['slug']}/",
            "state": state,
            "container": info,
            "image_id": short_image_id(image_id) if image_id else None,
            "update_available": bool(latest_image_id and image_id and image_id != latest_image_id),
            "nvenc_patch": labels.get(LABEL_PATCH),
            "storage": self.storage.get(t["slug"]),
        }

    def list_trucks(self) -> list[dict]:
        latest = None
        try:
            img = self.docker.get_image(self.s.viofo_image)
            latest = img.id if img is not None else None
        except Exception:
            pass
        trucks = sorted(self.store.list(), key=lambda t: _natural_key(t.get("name") or t["slug"]))
        return [self.truck_view(t, latest) for t in trucks]

    def system_info(self) -> dict:
        docker_ok = False
        image_id = None
        try:
            docker_ok = self.docker.ping()
            img = self.docker.get_image(self.s.viofo_image) if docker_ok else None
            image_id = short_image_id(img.id) if img is not None else None
        except Exception:
            pass
        host = {}
        try:
            host = self.host_paths(refresh=True)
        except Exception as exc:
            host = {"ok": False, "errors": [str(exc)]}
        return {
            "version": __version__,
            "docker_ok": docker_ok,
            "viofo_image": self.s.viofo_image,
            "viofo_image_id": image_id,
            "network": self.network_name(),
            "patch_nvenc_probe": self.s.patch_nvenc_probe,
            "patch": self.patcher.last.as_dict() if self.patcher.last else None,
            "port_range_start": self.s.port_range_start,
            "expose_truck_ports": self.s.expose_truck_ports,
            "tz": self.s.tz,
            "host_paths": host,
            "last_pull": self.last_pull,
            "truck_count": len(self.store.list()),
            "image_update": self.image_update_status(),
        }


def _container_host_ports(c) -> list[int]:
    out = []
    bindings = (c.attrs.get("HostConfig") or {}).get("PortBindings") or {}
    for binds in bindings.values():
        for b in binds or []:
            hp = (b or {}).get("HostPort")
            if hp and str(hp).isdigit():
                out.append(int(hp))
    return out


def _image_id_of(c) -> str | None:
    try:
        return c.attrs.get("Image")
    except Exception:
        return None


def _is_gpu_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return any(k in msg for k in ("nvidia", "gpu", "could not select device driver", "capabilities"))


def _natural_key(text: str):
    import re

    return [int(p) if p.isdigit() else p.lower() for p in re.split(r"(\d+)", text)]


# ----------------------------------------------------------------------
# Live reachability probes
# ----------------------------------------------------------------------
async def probe_truck(client: httpx.AsyncClient, slug: str) -> dict:
    """Check whether a truck's viofosync web UI responds on the fleet network."""
    url = internal_url(slug) + "/"
    try:
        r = await client.get(url)
    except httpx.TimeoutException:
        return {"reachable": False, "live": "timeout", "http_status": None}
    except httpx.HTTPError as exc:
        return {"reachable": False, "live": "unreachable", "http_status": None,
                "detail": exc.__class__.__name__}
    location = r.headers.get("location", "")
    if r.status_code in (301, 302, 303, 307, 308) and "/setup" in location:
        live = "setup"
    elif r.status_code >= 500:
        live = "error"
    else:
        live = "online"
    return {"reachable": True, "live": live, "http_status": r.status_code}


async def probe_all(trucks: list[dict], timeout: float = 3.0) -> None:
    """Fill in 'live' status for each truck view in place."""
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        async def one(t: dict):
            if t.get("state") != "running":
                t["live"] = {"reachable": False, "live": t.get("state") or "stopped", "http_status": None}
                return
            t["live"] = await probe_truck(client, t["slug"])

        await asyncio.gather(*(one(t) for t in trucks))
