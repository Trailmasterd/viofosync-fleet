"""Background, cached disk-usage calculation for truck recording folders."""
from __future__ import annotations

import os
import threading
import time


def dir_size(path: str) -> tuple[int, int]:
    """Return (bytes, file_count) under path without following symlinks."""
    total = 0
    count = 0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                            count += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return total, count


class StorageCache:
    def __init__(self, recordings_dir: str, ttl: float = 120.0):
        self.recordings_dir = recordings_dir
        self.ttl = ttl
        self._cache: dict[str, dict] = {}
        self._pending: set[str] = set()
        self._lock = threading.Lock()

    def path_for(self, slug: str) -> str:
        return os.path.join(self.recordings_dir, slug)

    def refresh(self, slug: str) -> dict:
        path = self.path_for(slug)
        exists = os.path.isdir(path)
        size, files = dir_size(path) if exists else (0, 0)
        entry = {"bytes": size, "files": files, "exists": exists, "updated_at": time.time(), "calculating": False}
        with self._lock:
            self._cache[slug] = entry
            self._pending.discard(slug)
        return dict(entry)

    def _refresh_async(self, slug: str) -> None:
        with self._lock:
            if slug in self._pending:
                return
            self._pending.add(slug)
        threading.Thread(target=self.refresh, args=(slug,), daemon=True, name=f"du-{slug}").start()

    def get(self, slug: str) -> dict:
        """Return cached usage immediately; schedule a refresh when stale."""
        now = time.time()
        with self._lock:
            entry = self._cache.get(slug)
            pending = slug in self._pending
        if entry is None:
            self._refresh_async(slug)
            return {"bytes": None, "files": None, "exists": None, "updated_at": None, "calculating": True}
        stale = now - (entry.get("updated_at") or 0) > self.ttl
        if stale:
            self._refresh_async(slug)
        out = dict(entry)
        out["calculating"] = stale or pending
        return out

    def forget(self, slug: str) -> None:
        with self._lock:
            self._cache.pop(slug, None)
