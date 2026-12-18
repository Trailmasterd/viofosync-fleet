"""Automatic workaround for viofosync's 64x64 NVENC probe bug.

viofosync tests each hardware encoder with a 64x64 synthetic frame.
NVIDIA's h264_nvenc requires a minimum width of 145 px, so the probe
always fails and viofosync falls back to software encoding even when an
NVIDIA GPU is passed through. Replacing the probe size with 256x256
fixes detection. The patch is generated per viofosync image ID and is
skipped automatically if upstream removes the 64x64 probe.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass

from .docker_manager import EXPORTER_PATH, short_image_id

log = logging.getLogger("fleet.nvenc")

BUGGY = "color=size=64x64"
FIXED = "color=size=256x256"


@dataclass
class PatchResult:
    image_id: str
    short_id: str
    needed: bool
    path: str | None
    status: str  # "patched" | "cached" | "not-needed" | "disabled" | "error"
    detail: str = ""

    def as_dict(self) -> dict:
        return {
            "image_id": self.image_id,
            "short_id": self.short_id,
            "needed": self.needed,
            "path": self.path,
            "status": self.status,
            "detail": self.detail,
        }


def patch_exporter_source(source: str) -> tuple[str, bool]:
    """Return (possibly patched source, whether a patch was needed)."""
    if BUGGY in source:
        return source.replace(BUGGY, FIXED), True
    return source, False


class NvencPatcher:
    def __init__(self, docker, patches_dir: str, image_ref: str, enabled: bool = True):
        self.docker = docker
        self.patches_dir = patches_dir
        self.image_ref = image_ref
        self.enabled = enabled
        self.last: PatchResult | None = None

    def patch_path(self, short_id: str) -> str:
        return os.path.join(self.patches_dir, f"exporter-{short_id}.py")

    def ensure(self, pull: bool = False) -> PatchResult:
        """Make sure a patch for the current viofosync image exists if needed."""
        try:
            image = self.docker.pull_image(self.image_ref) if pull else self.docker.ensure_image(self.image_ref)
            image_id = image.id
        except Exception as exc:
            res = PatchResult("", "", False, None, "error", f"viofosync image unavailable: {exc}")
            self.last = res
            return res
        short = short_image_id(image_id)
        if not self.enabled:
            res = PatchResult(image_id, short, False, None, "disabled")
            self.last = res
            return res

        path = self.patch_path(short)
        marker = path + ".notneeded"
        if os.path.isfile(path):
            res = PatchResult(image_id, short, True, path, "cached")
            self.last = res
            return res
        if os.path.isfile(marker) and not pull:
            res = PatchResult(image_id, short, False, None, "not-needed", "upstream probe already fixed")
            self.last = res
            return res

        try:
            raw = self.docker.read_file_from_image(image_id, EXPORTER_PATH)
            source = raw.decode("utf-8")
        except Exception as exc:
            res = PatchResult(image_id, short, False, None, "error", f"could not read {EXPORTER_PATH}: {exc}")
            self.last = res
            return res

        patched, needed = patch_exporter_source(source)
        os.makedirs(self.patches_dir, exist_ok=True)
        if not needed:
            with open(marker, "w", encoding="utf-8") as f:
                f.write("no 64x64 probe found\n")
            res = PatchResult(image_id, short, False, None, "not-needed", "upstream probe already fixed")
        else:
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(patched)
            os.chmod(tmp, 0o644)
            os.replace(tmp, path)
            if os.path.exists(marker):
                os.remove(marker)
            res = PatchResult(image_id, short, True, path, "patched", "replaced 64x64 probe with 256x256")
        log.info("NVENC patch for %s: %s", short, res.status)
        self.last = res
        return res
