"""Persistent fleet registry stored in ``/data/fleet.json``."""
from __future__ import annotations

import json
import os
import tempfile
import threading
from datetime import datetime, timezone


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class FleetStore:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.RLock()
        self._data: dict = {"version": 1, "trucks": {}}
        self.load()

    def load(self) -> None:
        with self._lock:
            try:
                with open(self.path, encoding="utf-8") as f:
                    raw = json.load(f)
            except FileNotFoundError:
                raw = {"version": 1, "trucks": {}}
            except (json.JSONDecodeError, OSError):
                # Keep a copy of the broken file instead of silently losing it.
                try:
                    os.replace(self.path, self.path + ".corrupt")
                except OSError:
                    pass
                raw = {"version": 1, "trucks": {}}
            trucks = raw.get("trucks", {}) if isinstance(raw, dict) else {}
            if isinstance(trucks, list):  # tolerate list form
                trucks = {t["slug"]: t for t in trucks if isinstance(t, dict) and "slug" in t}
            self._data = {"version": 1, "trucks": dict(trucks)}

    def _save(self) -> None:
        directory = os.path.dirname(self.path) or "."
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".fleet-", suffix=".json", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self._data, f, indent=2, sort_keys=True)
                f.write("\n")
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def list(self) -> list[dict]:
        with self._lock:
            return [dict(t) for t in self._data["trucks"].values()]

    def get(self, slug: str) -> dict | None:
        with self._lock:
            t = self._data["trucks"].get(slug)
            return dict(t) if t else None

    def put(self, truck: dict) -> dict:
        with self._lock:
            self._data["trucks"][truck["slug"]] = dict(truck)
            self._save()
            return dict(truck)

    def update(self, slug: str, **fields) -> dict | None:
        with self._lock:
            t = self._data["trucks"].get(slug)
            if t is None:
                return None
            t.update(fields)
            t["updated_at"] = utcnow_iso()
            self._save()
            return dict(t)

    def delete(self, slug: str) -> dict | None:
        with self._lock:
            t = self._data["trucks"].pop(slug, None)
            if t is not None:
                self._save()
            return dict(t) if t else None

    def used_ports(self, exclude: str | None = None) -> set[int]:
        with self._lock:
            return {
                int(t["port"])
                for s, t in self._data["trucks"].items()
                if s != exclude and t.get("port")
            }
