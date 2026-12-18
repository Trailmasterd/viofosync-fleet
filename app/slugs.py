"""Truck slug generation and validation."""
from __future__ import annotations

import re
import unicodedata

SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$")
MAX_SLUG_LEN = 40


class SlugError(ValueError):
    pass


def slugify(name: str) -> str:
    """Turn a truck name into a URL/Docker-safe slug.

    "Truck 12" -> "truck-12", "Dave's F-250" -> "daves-f-250".
    """
    text = unicodedata.normalize("NFKD", name or "")
    text = text.encode("ascii", "ignore").decode("ascii").lower()
    text = text.replace("'", "")
    text = re.sub(r"[^a-z0-9]+", "-", text)
    text = re.sub(r"-{2,}", "-", text).strip("-")
    return text[:MAX_SLUG_LEN].strip("-")


def validate_slug(slug: str) -> str:
    slug = (slug or "").strip()
    if not slug:
        raise SlugError("Slug is empty; use letters, numbers and dashes.")
    if len(slug) > MAX_SLUG_LEN:
        raise SlugError(f"Slug must be at most {MAX_SLUG_LEN} characters.")
    if not SLUG_RE.match(slug):
        raise SlugError(
            "Slug may only contain lowercase letters, numbers and single "
            "dashes, and must start and end with a letter or number."
        )
    return slug
