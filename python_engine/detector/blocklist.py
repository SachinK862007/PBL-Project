"""Local blocklist / allowlist handling.

Matching is exact on the host and its registrable domain — never substring —
so ``my-example.com`` cannot inherit the fate of ``example.com`` and an
innocent ``notpaypal.com`` is not blocked by a ``paypal`` entry.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path

from .url_normalizer import registrable_domain

# The canonical lists live inside the extension package because Chrome's
# declarativeNetRequest rules can only be generated from files the extension
# itself can read. The Python engine reads the same files so both sides always
# agree on what is blocked.
#
# Tests point SECUREBROWSE_DATA_DIR at their own fixtures, so sample indicators
# never ship in the production lists.
DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent.parent / "extension" / "data"


def data_dir() -> Path:
    override = os.environ.get("SECUREBROWSE_DATA_DIR")
    return Path(override) if override else DEFAULT_DATA_DIR

_cache: dict[str, object] = {"mtime": 0.0, "blocklist": {}, "allowlist": {}}


@dataclass(frozen=True)
class ListMatch:
    matched: bool
    kind: str  # "block" | "allow" | "none"
    entry: str | None = None
    source: str | None = None
    reason: str | None = None
    added_at: str | None = None
    match_type: str | None = None  # "host" | "domain"

    def as_dict(self) -> dict:
        return {
            "matched": self.matched,
            "kind": self.kind,
            "entry": self.entry,
            "source": self.source,
            "reason": self.reason,
            "added_at": self.added_at,
            "match_type": self.match_type,
        }


NO_MATCH = ListMatch(matched=False, kind="none")


def _load_entries(path: Path, key: str) -> dict[str, dict]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    entries = raw.get(key, [])
    result: dict[str, dict] = {}
    if not isinstance(entries, list):
        return {}
    for entry in entries:
        if isinstance(entry, str):
            host = entry.strip().lower().rstrip(".")
            if host:
                result[host] = {"reason": "Listed locally", "source": "local", "added_at": None}
            continue
        if not isinstance(entry, dict):
            continue
        host = str(entry.get("host", "")).strip().lower().rstrip(".")
        if not host or not _is_plausible_host(host):
            continue
        result[host] = {
            "reason": str(entry.get("reason", "Listed locally"))[:200],
            "source": str(entry.get("source", "local"))[:60],
            "added_at": entry.get("added_at"),
        }
    return result


def _is_plausible_host(host: str) -> bool:
    if len(host) > 253 or " " in host or "/" in host:
        return False
    return "." in host or host == "localhost"


def _refresh_cache() -> None:
    directory = data_dir()
    blocklist_file = directory / "local_blocklist.json"
    allowlist_file = directory / "local_allowlist.json"
    mtimes = []
    for path in (blocklist_file, allowlist_file):
        try:
            mtimes.append(path.stat().st_mtime)
        except OSError:
            mtimes.append(0.0)
    newest = max(mtimes) if mtimes else 0.0
    if _cache["mtime"] == newest and _cache.get("loaded"):
        return
    _cache["blocklist"] = _load_entries(blocklist_file, "blocklist")
    _cache["allowlist"] = _load_entries(allowlist_file, "allowlist")
    _cache["mtime"] = newest
    _cache["loaded"] = True


def _match(host: str, table: dict[str, dict]) -> tuple[str, dict, str] | None:
    host = (host or "").lower().rstrip(".")
    if not host:
        return None
    if host in table:
        return host, table[host], "host"
    registrable = registrable_domain(host)
    if registrable and registrable != host and registrable in table:
        return registrable, table[registrable], "domain"
    return None


def check(host: str) -> ListMatch:
    """Return the blocklist/allowlist decision for a host."""
    _refresh_cache()
    block_table = _cache["blocklist"]  # type: ignore[assignment]
    allow_table = _cache["allowlist"]  # type: ignore[assignment]

    blocked = _match(host, block_table)
    if blocked:
        entry, meta, match_type = blocked
        return ListMatch(
            matched=True,
            kind="block",
            entry=entry,
            source=meta.get("source"),
            reason=meta.get("reason"),
            added_at=meta.get("added_at"),
            match_type=match_type,
        )
    allowed = _match(host, allow_table)
    if allowed:
        entry, meta, match_type = allowed
        return ListMatch(
            matched=True,
            kind="allow",
            entry=entry,
            source=meta.get("source"),
            reason=meta.get("reason"),
            added_at=meta.get("added_at"),
            match_type=match_type,
        )
    return NO_MATCH


def summary() -> dict:
    """Counts and timestamps only — never the full lists over the wire unless asked."""
    _refresh_cache()
    return {
        "blocklist_entries": len(_cache["blocklist"]),  # type: ignore[arg-type]
        "allowlist_entries": len(_cache["allowlist"]),  # type: ignore[arg-type]
        "loaded_at": _cache.get("mtime"),
        "checked_at": time.time(),
    }


def all_entries() -> dict:
    """Full local lists, for the Full Details page."""
    _refresh_cache()
    return {
        "blocklist": [
            {"host": host, **meta}  # type: ignore[arg-type]
            for host, meta in sorted(_cache["blocklist"].items())  # type: ignore[union-attr]
        ],
        "allowlist": [
            {"host": host, **meta}  # type: ignore[arg-type]
            for host, meta in sorted(_cache["allowlist"].items())  # type: ignore[union-attr]
        ],
    }
