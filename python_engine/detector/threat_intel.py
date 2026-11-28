"""Local threat-intelligence dataset built from public phishing feeds.

What this module is
-------------------
A small, offline-first store of **phishing domain indicators** that the existing
detection engine consults on every analysis. It is *not* a second scanner: it
does not score URLs, it only answers one question — "is this host listed in the
last validated public feed download?" — and the normal risk scorer decides what
that means.

Sources (no API key, documented access)
---------------------------------------
* Phishing Army       https://phishing.army/download/phishing-army-domains.txt
  One normalised domain per line, regenerated every few hours. The project
  states the feed is free for personal and individual use and asks for
  attribution to it and its upstream sources.
* OpenPhish Community https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt
  Active phishing URLs, plain text, refreshed every 12 hours, free community
  feed for non-commercial use, attribution required.

Neither feed accepts or needs a key, both publish their terms publicly, and both
are plain-text downloads — so a normal project install works without paid
access, accounts or configuration.

Safety rules
------------
* Updates are attempted at most every :data:`REFRESH_AFTER_HOURS` hours by the
  extension, never per navigation.
* Every download is bounded by a timeout and a byte ceiling.
* A download is validated and normalised before it can replace the dataset.
* A failed, empty or corrupt download never deletes the last valid dataset.
* Only threat data is downloaded. No URL the user visits is ever sent anywhere.

The dataset is a JSON file with two parts: the indicator table and the metadata
needed to explain where it came from. It is written atomically (temp file then
``os.replace``) so a crash cannot leave a half-written dataset behind.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .url_normalizer import registrable_domain, unicode_to_punycode

ENGINE_THREAT_VERSION = "1.0.0"

DATASET_FILENAME = "threat_intel.json"
STATUS_FILENAME = "threat_status.json"
DATASET_VERSION = 1

# ---------------------------------------------------------------------------
# Reserved test namespace
# ---------------------------------------------------------------------------
# Security Test Lab indicators live in their own file, are consulted only while
# test mode is enabled, and can only ever name the reserved, non-routable host
# below (RFC 2606 reserves ``.invalid``). Nothing here can be written into the
# production feed dataset: ``update()`` replaces ``threat_intel.json`` from the
# feeds alone, so a test indicator can never leak into real protection.
TEST_DATASET_FILENAME = "test_indicators.json"
TEST_DATASET_VERSION = 1
TEST_HOST = "securebrowse-test.invalid"
TEST_SOURCE_ID = "test_mode"
TEST_SOURCE_NAME = "SecureBrowse Test Mode (reserved test indicator)"
TEST_NOTE = (
    "Reserved test indicator stored in the temporary test dataset. "
    "It is never part of a public feed or the production dataset."
)

#: Refresh when the dataset is older than this.
REFRESH_AFTER_HOURS = 6.0
#: Report the dataset as stale after this. Stale indicators are still used:
#: a domain that was serving a phishing page yesterday is not safe today.
STALE_AFTER_HOURS = 24.0

FETCH_TIMEOUT_SECONDS = 12
MAX_BYTES_PER_SOURCE = 6 * 1024 * 1024
MAX_INDICATORS = 200_000
MAX_PER_SOURCE = 160_000
# A download that parses to almost nothing is treated as truncated or
# corrupted, not as a legitimate tiny feed, so it cannot replace a large one.
MIN_ENTRIES_PER_SOURCE = 3

USER_AGENT = "SecureBrowse-ThreatIntel/1.0 (local browser extension; threat data only)"

@dataclass(frozen=True)
class Source:
    id: str
    name: str
    url: str
    format: str  # "domains" | "urls"
    homepage: str
    licence: str
    attribution: str


SOURCES: tuple[Source, ...] = (
    Source(
        id="phishing_army",
        name="Phishing Army",
        url="https://phishing.army/download/phishing-army-domains.txt",
        format="domains",
        homepage="https://phishing.army/",
        licence="Free for personal and individual use; attribution required",
        attribution="Phishing Army (phishing.army) and its upstream sources",
    ),
    Source(
        id="openphish",
        name="OpenPhish Community Feed",
        url="https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
        format="urls",
        homepage="https://openphish.com/phishing_feeds.html",
        licence="Free community feed; non-commercial use only",
        attribution="OpenPhish (openphish.com)",
    ),
)

SOURCE_BY_ID = {source.id: source for source in SOURCES}

# Reserved / internal suffixes that must never appear in a threat dataset: a
# feed line like ``example.test`` is test data, not a live indicator.
_RESERVED_TLDS = {
    "test", "example", "invalid", "localhost", "local", "arpa", "onion", "internal",
}

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


@dataclass(frozen=True)
class FetchResult:
    """A downloaded feed plus the transport facts needed to report on it.

    A custom fetcher may still return a plain string; ``update()`` accepts both,
    so the transport details are optional rather than required.
    """

    text: str
    status: int | None = None
    bytes: int = 0


class FeedError(Exception):
    """A source download was unusable (network, status, size or content)."""

    def __init__(
        self,
        message: str,
        *,
        http_status: int | None = None,
        bytes_read: int | None = None,
    ) -> None:
        super().__init__(message)
        self.http_status = http_status
        self.bytes_read = bytes_read


# ---------------------------------------------------------------------------
# Paths and cached dataset
# ---------------------------------------------------------------------------

_cache: dict[str, object] = {"mtime": -1.0, "dataset": None}


def threat_dir() -> Path:
    """One directory for every process that can read it.

    The packaged host, a host started from the source tree
    (``python -m python_engine.native_host``) and the dashboard all resolve the
    same location, so a dataset downloaded by one is seen by the others.

    They used to differ — source runs inside the repository's resources folder,
    packaged runs under LOCALAPPDATA — which meant a host registered from source
    never saw the dataset the packaged host had downloaded and reported every
    URL as "no threat dataset stored" (Low Risk). A single store removes that
    whole class of mismatch.
    """
    override = os.environ.get("SECUREBROWSE_THREAT_DIR")
    if override:
        return Path(override)
    base = os.environ.get("LOCALAPPDATA")
    if base and (getattr(sys, "frozen", False) or sys.platform == "win32"):
        return Path(base) / "SecureBrowse" / "threat_intel"
    if sys.platform == "win32":
        return Path.home() / "AppData" / "Local" / "SecureBrowse" / "threat_intel"
    return Path.home() / ".securebrowse" / "threat_intel"


def _dataset_path() -> Path:
    return threat_dir() / DATASET_FILENAME


def _status_path() -> Path:
    return threat_dir() / STATUS_FILENAME


def test_dataset_path() -> Path:
    """Temporary test-indicator store — separate from the production dataset."""
    return threat_dir() / TEST_DATASET_FILENAME


def reset_cache() -> None:
    """Drop the in-memory dataset so the next read hits disk (tests, refresh)."""
    _cache["mtime"] = -1.0
    _cache["dataset"] = None


def _read_json(path: Path) -> dict:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {}
    return raw if isinstance(raw, dict) else {}


def load_dataset() -> dict:
    """Return the last validated dataset, or ``{}`` when none exists."""
    path = _dataset_path()
    try:
        mtime = path.stat().st_mtime
    except OSError:
        mtime = 0.0
    if _cache["dataset"] is not None and _cache["mtime"] == mtime:
        return _cache["dataset"]  # type: ignore[return-value]

    dataset = _read_json(path)
    indicators = dataset.get("indicators")
    if not isinstance(indicators, dict):
        dataset = {}
    _cache["dataset"] = dataset
    _cache["mtime"] = mtime
    return dataset


def load_status() -> dict:
    return _read_json(_status_path())


# ---------------------------------------------------------------------------
# Temporary test mode (Security Test Lab)
# ---------------------------------------------------------------------------


def _load_test_store() -> dict:
    """Read the temporary store, tolerating a missing or corrupt file.

    A damaged test file must never block a page analysis or report a match, so
    anything that is not the expected shape is treated as "test mode off".
    """
    raw = _read_json(test_dataset_path())
    indicators = raw.get("indicators")
    if not isinstance(indicators, dict):
        return {}
    return raw


def normalize_test_host(value: object) -> str | None:
    """Return a host inside the reserved test namespace, or ``None``.

    Deliberately stricter than :func:`normalize_indicator`: only
    ``securebrowse-test.invalid`` and its subdomains are accepted, so the test
    store can never hold a real, routable domain.
    """
    if not isinstance(value, str):
        return None
    token = value.strip().lower()
    if not token:
        return None
    if "://" in token:
        try:
            token = urlsplit(token).hostname or ""
        except ValueError:
            return None
    else:
        token = token.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        token = token.split(":", 1)[0]
    token = token.rstrip(".")
    if not token or len(token) > 253 or "@" in token or " " in token:
        return None
    labels = token.split(".")
    if not all(_LABEL_RE.fullmatch(label) for label in labels):
        return None
    if token != TEST_HOST and not token.endswith("." + TEST_HOST):
        return None
    return token


def test_mode_state() -> dict:
    """Current temporary test-mode state, safe to call at any time."""
    store = _load_test_store()
    enabled = store.get("enabled") is True
    indicators = store.get("indicators") if isinstance(store.get("indicators"), dict) else {}
    hosts = sorted(str(host) for host in indicators) if enabled else []
    return {
        "enabled": enabled,
        "host": TEST_HOST,
        "isolated": True,
        "source_id": TEST_SOURCE_ID,
        "source_name": TEST_SOURCE_NAME,
        "indicators": hosts,
        "count": len(hosts),
        "created_at": store.get("created_at"),
        "updated_at": store.get("updated_at"),
        "dataset": TEST_DATASET_FILENAME,
        "production_dataset": DATASET_FILENAME,
    }


def enable_test_mode(host: str = TEST_HOST, now: float | None = None) -> dict:
    """Add the reserved host to the temporary store and switch test mode on.

    The production dataset, its status sidecar and every other local store are
    left untouched. An unwritable directory is reported instead of pretending
    the mode is active.
    """
    value = normalize_test_host(host or TEST_HOST)
    if value is None:
        return {
            "ok": False,
            "error": "invalid_test_host",
            "message": (
                f"Test indicators must be {TEST_HOST} or one of its subdomains. "
                "No other host can be added to the temporary test store."
            ),
        }

    now_ts = time.time() if now is None else float(now)
    stamp = _iso(now_ts)
    previous = _load_test_store()
    payload = {
        "version": TEST_DATASET_VERSION,
        "mode": "test",
        "enabled": True,
        "host": TEST_HOST,
        "created_at": previous.get("created_at") or stamp,
        "updated_at": stamp,
        "indicators": {value: {"source": TEST_SOURCE_ID, "added_at": stamp}},
    }
    try:
        _atomic_write(test_dataset_path(), payload)
    except OSError as exc:
        return {
            "ok": False,
            "error": "storage_failed",
            "message": f"The temporary test store could not be written ({type(exc).__name__}).",
        }
    return {"ok": True, **test_mode_state()}


def disable_test_mode(*, remove: bool = False) -> dict:
    """Switch test mode off; ``remove`` also deletes the temporary store."""
    path = test_dataset_path()
    if remove:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            return {
                "ok": False,
                "error": "storage_failed",
                "message": f"The temporary test store could not be deleted ({type(exc).__name__}).",
            }
        return {"ok": True, "removed": True, **test_mode_state()}

    previous = _load_test_store()
    stamp = _iso(time.time())
    try:
        _atomic_write(
            path,
            {
                "version": TEST_DATASET_VERSION,
                "mode": "test",
                "enabled": False,
                "host": TEST_HOST,
                "created_at": previous.get("created_at") or stamp,
                "updated_at": stamp,
                "indicators": {},
            },
        )
    except OSError as exc:
        return {
            "ok": False,
            "error": "storage_failed",
            "message": f"Test mode could not be switched off ({type(exc).__name__}).",
        }
    return {"ok": True, "removed": False, **test_mode_state()}


def _test_match(value: str, now_ts: float) -> dict | None:
    """Match a host against the temporary store while test mode is enabled."""
    state = test_mode_state()
    if not state["enabled"]:
        return None

    store = _load_test_store()
    indicators = store.get("indicators") or {}
    indicator = None
    match_type = None
    if value in indicators:
        indicator, match_type = value, "host"
    else:
        for candidate in indicators:
            name = str(candidate)
            if value.endswith("." + name):
                indicator, match_type = name, "domain"
                break
    if indicator is None:
        return None

    updated = store.get("updated_at")
    updated_ts = _parse_iso(updated)
    age = None if updated_ts is None else round(max(0.0, (now_ts - updated_ts) / 3600.0), 2)
    return {
        "matched": True,
        "indicator": indicator,
        "source": TEST_SOURCE_ID,
        "source_name": TEST_SOURCE_NAME,
        "match_type": match_type,
        "updated_at": updated,
        "age_hours": age,
        "stale": False,
        "test_mode": True,
        "note": TEST_NOTE,
        "reason_code": "matched",
        # The temporary store is the only coverage here; the production dataset
        # is reported separately so a test match never inflates its counts.
        "coverage": {
            "dataset_available": True,
            "dataset_indicators": len(indicators),
            "dataset_updated_at": updated,
            "dataset_age_hours": age,
            "dataset_stale": False,
            "checked": True,
            "reason": "matched",
            "test_mode": True,
        },
    }


def _atomic_write(path: Path, payload: dict) -> None:
    directory = path.parent
    directory.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8",
    )
    os.replace(temp, path)


def _write_status(status: dict) -> bool:
    try:
        _atomic_write(_status_path(), status)
        return True
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Validation and normalisation
# ---------------------------------------------------------------------------


def normalize_indicator(value: str) -> str | None:
    """Return a canonical lower-case host, or ``None`` if it is not one.

    Feed lines arrive as bare domains (Phishing Army) or full URLs
    (OpenPhish). Anything that is not a public DNS name is discarded rather
    than guessed: an indicator we cannot match exactly is worse than none.
    """
    token = (value or "").strip().strip("\"',;")
    if not token:
        return None
    if token.startswith(("#", "!", "//", ";", "[")):
        return None

    if "://" in token:
        try:
            token = urlsplit(token).hostname or ""
        except ValueError:
            return None
    else:
        token = token.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        token = token.split(":", 1)[0]

    token = token.strip().lower().rstrip(".")
    # A wildcard means "every subdomain" in DNS lists. Flattening it to its
    # registrable domain would block a possibly legitimate parent, so it is
    # rejected instead of guessed.
    if token.startswith("*"):
        return None
    if token.startswith("www."):
        token = token[4:]
    if not token or len(token) > 253 or "@" in token or " " in token:
        return None
    if _IPV4_RE.fullmatch(token):
        # Block rules are domain-scoped (requestDomains); an IP literal cannot
        # be represented that way, so it is not stored as a domain indicator.
        return None

    labels = token.split(".")
    if len(labels) < 2:
        return None
    if not all(_LABEL_RE.fullmatch(label) for label in labels):
        return None

    tld = labels[-1]
    if not tld.isalpha() or len(tld) < 2 or tld in _RESERVED_TLDS:
        return None
    if not registrable_domain(token):
        return None
    return token


def parse_feed(text: str) -> list[str]:
    """Extract deduplicated, normalised hosts from a plain-text feed."""
    hosts: list[str] = []
    seen: set[str] = set()
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "//", "[")):
            continue
        for token in line.split():
            host = normalize_indicator(token)
            if not host or host in seen:
                continue
            seen.add(host)
            hosts.append(host)
            if len(hosts) >= MAX_PER_SOURCE:
                return hosts
    return hosts


# ---------------------------------------------------------------------------
# Download
# ---------------------------------------------------------------------------


def _default_fetch(url: str, timeout: int, max_bytes: int) -> FetchResult:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/plain,text/*;q=0.9,*/*;q=0.1",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = getattr(response, "status", None) or 200
            raw = response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        # The status is kept so the dashboard can show what the server said.
        raise FeedError(f"HTTP {exc.code}", http_status=exc.code) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise FeedError(f"network error: {type(exc).__name__}") from exc
    if status != 200:
        raise FeedError(f"HTTP {status}", http_status=status, bytes_read=len(raw))
    if len(raw) > max_bytes:
        raise FeedError("response exceeded the size limit", http_status=status, bytes_read=len(raw))
    if not raw:
        raise FeedError("empty response", http_status=status, bytes_read=0)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FeedError(
            "response was not valid UTF-8 text", http_status=status, bytes_read=len(raw)
        ) from exc
    return FetchResult(text=text, status=status, bytes=len(raw))


Fetcher = Callable[[str, int, int], "str | FetchResult"]


# One download at a time. Automatic refreshes run on a daemon thread so an
# analysis request never waits behind a feed download; a manual update takes the
# same lock and therefore also cannot overlap.
_update_lock = threading.Lock()
_update_state: dict[str, object] = {"running": False}
_refresh_thread: threading.Thread | None = None


def is_updating() -> bool:
    running = bool(_update_state.get("running"))
    if running:
        return True
    return _refresh_thread is not None and _refresh_thread.is_alive()


def refresh_in_background(fetcher: Fetcher | None = None) -> dict:
    """Start an automatic refresh without blocking the message loop."""
    global _refresh_thread
    if is_updating() or (_refresh_thread is not None and _refresh_thread.is_alive()):
        return {"started": False, "updating": True, "reason": "already_running"}

    def run() -> None:
        # A refresh must never kill the host; the failure is recorded in the
        # status sidecar by update() itself.
        with contextlib.suppress(Exception):
            update(fetcher=fetcher)

    thread = threading.Thread(target=run, name="sb-threat-refresh", daemon=True)
    _refresh_thread = thread
    thread.start()
    return {"started": True, "updating": True, "reason": None}


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _parse_iso(value: object) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return None


def _age_hours(dataset: dict, now_ts: float) -> float | None:
    updated = _parse_iso(dataset.get("updated_at"))
    if updated is None:
        return None
    return round(max(0.0, (now_ts - updated) / 3600.0), 2)


# ---------------------------------------------------------------------------
# Update
# ---------------------------------------------------------------------------


def update(fetcher: Fetcher | None = None, now: float | None = None) -> dict:
    """Download, validate and store the threat dataset (blocking).

    Returns a plain dict describing the real outcome. On any failure the
    previous dataset is kept untouched and ``preserved`` says so.
    """
    with _update_lock:
        _update_state["running"] = True
        try:
            return _run_update(fetcher=fetcher, now=now)
        finally:
            _update_state["running"] = False


def _merge_source_health(previous: object, attempts: list[dict]) -> dict[str, dict]:
    """Combine this round's per-source results with the earlier history.

    The status sidecar keeps one record per feed so the dashboard can show a
    real HTTP status, byte count and parse count for each source even when only
    one of them was reachable in the latest attempt.
    """
    merged: dict[str, dict] = dict(previous) if isinstance(previous, dict) else {}
    for item in attempts:
        source_id = item.get("id")
        if not isinstance(source_id, str):
            continue
        record = dict(merged.get(source_id) or {})
        record["last_attempt_at"] = item.get("at")
        record["last_ok"] = bool(item.get("ok"))
        record["http_status"] = item.get("http_status")
        record["downloaded"] = item.get("lines")
        record["parsed"] = item.get("parsed")
        record["error"] = item.get("error")
        if item.get("ok"):
            record["last_ok_at"] = item.get("at")
            record["error_at"] = None
            # Keep the last successful download's own numbers so a later failed
            # attempt cannot erase what the feed actually delivered before.
            record["last_success_http_status"] = item.get("http_status")
            record["last_success_downloaded"] = item.get("lines")
            record["last_success_parsed"] = item.get("parsed")
        else:
            record["error_at"] = item.get("at")
        merged[source_id] = record
    return merged


def _run_update(fetcher: Fetcher | None = None, now: float | None = None) -> dict:
    now_ts = time.time() if now is None else float(now)
    fetch = fetcher or _default_fetch
    previous = load_dataset()
    previous_indicators = previous.get("indicators") or {}
    if not isinstance(previous_indicators, dict):
        previous_indicators = {}

    # Start from the previous table so a source that fails this round keeps its
    # last known indicators instead of silently shrinking coverage.
    combined: dict[str, str] = {
        str(host): str(source) for host, source in previous_indicators.items()
    }
    attempts: list[dict] = []
    succeeded: set[str] = set()

    for source in SOURCES:
        previous_count = sum(1 for owner in combined.values() if owner == source.id)
        http_status: int | None = None
        byte_count: int | None = None
        lines = 0
        try:
            raw = fetch(source.url, FETCH_TIMEOUT_SECONDS, MAX_BYTES_PER_SOURCE)
            if isinstance(raw, FetchResult):
                text = raw.text
                http_status = raw.status
                byte_count = raw.bytes
            elif isinstance(raw, str):
                text = raw
                byte_count = len(raw.encode("utf-8"))
            else:
                raise FeedError("response was not text")
            if not text.strip():
                raise FeedError(
                    "empty response", http_status=http_status, bytes_read=byte_count
                )
            lines = sum(1 for line in text.splitlines() if line.strip())
            hosts = parse_feed(text)
            if len(hosts) < MIN_ENTRIES_PER_SOURCE:
                raise FeedError(
                    f"only {len(hosts)} usable indicator(s); the response was rejected",
                    http_status=http_status,
                    bytes_read=byte_count,
                )
        except (FeedError, TimeoutError, OSError, ValueError, UnicodeError) as exc:
            attempts.append(
                {
                    "id": source.id,
                    "name": source.name,
                    "ok": False,
                    "entries": 0,
                    "parsed": 0,
                    "kept_entries": previous_count,
                    "http_status": getattr(exc, "http_status", http_status),
                    "bytes": getattr(exc, "bytes_read", byte_count),
                    "lines": lines or None,
                    "at": _iso(now_ts),
                    "error": str(exc)[:200] or "download failed",
                }
            )
            continue
        except Exception as exc:  # defensive: a source must never break an update
            attempts.append(
                {
                    "id": source.id,
                    "name": source.name,
                    "ok": False,
                    "entries": 0,
                    "parsed": 0,
                    "kept_entries": previous_count,
                    "http_status": http_status,
                    "bytes": byte_count,
                    "lines": lines or None,
                    "at": _iso(now_ts),
                    "error": f"unexpected error: {type(exc).__name__}",
                }
            )
            continue

        succeeded.add(source.id)
        for host in [entry for entry, owner in combined.items() if owner == source.id]:
            del combined[host]
        for host in hosts:
            combined.setdefault(host, source.id)
        attempts.append(
            {
                "id": source.id,
                "name": source.name,
                "ok": True,
                "entries": len(hosts),
                "parsed": len(hosts),
                "kept_entries": 0,
                "http_status": http_status,
                "bytes": byte_count,
                "lines": lines,
                "at": _iso(now_ts),
                "error": None,
            }
        )

    previous_status = load_status()
    source_health = _merge_source_health(previous_status.get("sources"), attempts)

    if not succeeded:
        status = {
            "last_attempt": {
                "at": _iso(now_ts),
                "ok": False,
                "sources": attempts,
                "message": "No threat-intelligence source could be updated.",
            },
            "last_success_at": previous_status.get("last_success_at"),
            # Per-source history survives a failed round, so one dead feed does
            # not erase when the other one last succeeded.
            "sources": source_health,
        }
        _write_status(status)
        return {
            "ok": False,
            "error": "all_sources_failed",
            "message": (
                "No threat-intelligence source could be updated. "
                + (
                    "The last validated dataset is still in use."
                    if previous_indicators
                    else "No local threat dataset is available yet."
                )
            ),
            "preserved": bool(previous_indicators),
            "sources": attempts,
            "status": summary(now=now_ts),
        }

    truncated = False
    if len(combined) > MAX_INDICATORS:
        keep = sorted(combined)[:MAX_INDICATORS]
        combined = {host: combined[host] for host in keep}
        truncated = True

    dataset = {
        "version": DATASET_VERSION,
        "engine_version": ENGINE_THREAT_VERSION,
        "updated_at": _iso(now_ts),
        "sources": [source.id for source in SOURCES],
        "source_meta": [
            {
                "id": source.id,
                "name": source.name,
                "url": source.url,
                "homepage": source.homepage,
                "licence": source.licence,
                "attribution": source.attribution,
            }
            for source in SOURCES
        ],
        "attempts": attempts,
        "truncated": truncated,
        "indicators": combined,
    }

    try:
        _atomic_write(_dataset_path(), dataset)
    except OSError as exc:
        return {
            "ok": False,
            "error": "storage_failed",
            "message": f"The dataset could not be written to disk ({type(exc).__name__}).",
            "preserved": bool(previous_indicators),
            "sources": attempts,
            "status": summary(now=now_ts),
        }

    reset_cache()
    added = sum(1 for host in combined if host not in previous_indicators)
    removed = sum(1 for host in previous_indicators if host not in combined)
    status = {
        "last_attempt": {
            "at": _iso(now_ts),
            "ok": True,
            "sources": attempts,
            "message": f"{len(combined)} indicators stored from {len(succeeded)} source(s).",
        },
        "last_success_at": _iso(now_ts),
        "sources": source_health,
    }
    _write_status(status)

    return {
        "ok": True,
        "updated_at": dataset["updated_at"],
        "indicators": len(combined),
        "added": added,
        "removed": removed,
        "truncated": truncated,
        "sources": attempts,
        "status": summary(now=now_ts),
    }


# ---------------------------------------------------------------------------
# Lookup
# ---------------------------------------------------------------------------


def no_match(reason: str | None = None, code: str = "not_listed") -> dict:
    """Uniform shape for "not listed" so callers never see a missing key.

    ``reason_code`` distinguishes "looked it up and it is not listed" from "no
    dataset was available to look it up in", so the UI never presents a missing
    feed as a clean no-match.
    """
    return {
        "matched": False,
        "indicator": None,
        "source": None,
        "source_name": None,
        "match_type": None,
        "updated_at": None,
        "age_hours": None,
        "stale": None,
        "note": reason,
        "reason_code": code,
        "coverage": None,
    }


def coverage(dataset: dict | None = None, now: float | None = None) -> dict:
    """What the local feed lookup could actually cover, without inventing data."""
    now_ts = time.time() if now is None else float(now)
    data = load_dataset() if dataset is None else dataset
    indicators = data.get("indicators") if isinstance(data.get("indicators"), dict) else {}
    count = len(indicators or {})
    age = _age_hours(data, now_ts) if count else None
    stale = None if not count else bool(age is None or age > STALE_AFTER_HOURS)
    return {
        "dataset_available": bool(count),
        "dataset_indicators": count,
        "dataset_updated_at": data.get("updated_at") if count else None,
        "dataset_age_hours": age,
        "dataset_stale": stale,
        "checked": bool(count),
        "reason": "not_listed" if count else "no_dataset",
    }


def normalize_host_input(value: str) -> str:
    """Reduce what a caller supplies to the bare host that the feeds store.

    Tolerates a full URL, a port, a trailing dot, mixed case and a Unicode name,
    so the same entry matches no matter which form reached the engine.
    """
    token = (value or "").strip()
    if not token:
        return ""
    if token.startswith("["):
        # IPv6 literal — never a feed indicator.
        return ""
    if "://" in token:
        try:
            token = urlsplit(token).hostname or ""
        except ValueError:
            return ""
    else:
        token = token.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in token:
            token = token.rsplit("@", 1)[1]
        token = token.split(":", 1)[0]
    token = token.strip().lower().rstrip(".")
    if not token.isascii():
        token = unicode_to_punycode(token) or token
    return token


def check(host: str, now: float | None = None) -> dict:
    """Return the confirmed-threat decision for one host.

    Matches the host exactly, or its registrable domain — never a substring —
    so ``evil.example.com`` cannot inherit an entry for ``example.com`` and
    ``notpaypal.com`` cannot match ``paypal.com``. The result always states the
    feed coverage it was decided against.
    """
    value = normalize_host_input(host)
    if not value:
        return no_match("No host was supplied.", code="bad_host")

    now_ts = time.time() if now is None else float(now)
    # The temporary test store is consulted first and only while test mode is
    # enabled. It is a separate file, so it can never shadow a production entry
    # or require a production dataset to exist.
    test = _test_match(value, now_ts)
    if test is not None:
        return test

    dataset = load_dataset()
    indicators = dataset.get("indicators")
    if not isinstance(indicators, dict) or not indicators:
        result = no_match(
            "No validated threat dataset is stored on this device, so this host "
            "was not checked against any phishing feed.",
            code="no_dataset",
        )
        result["coverage"] = coverage({}, now_ts)
        return result

    age = _age_hours(dataset, now_ts)
    stale = bool(age is None or age > STALE_AFTER_HOURS)
    match_type = None
    indicator = None
    if value in indicators:
        indicator, match_type = value, "host"
    else:
        registrable = registrable_domain(value)
        if registrable and registrable != value and registrable in indicators:
            indicator, match_type = registrable, "domain"
        else:
            # An entry covers its own subdomains, the same semantics as Chrome's
            # declarativeNetRequest ``requestDomains``. Every candidate is cut
            # at a label dot, so ``notfixture.example.com`` can never inherit
            # ``fixture.example.com``.
            labels = value.split(".")
            for index in range(1, len(labels) - 1):
                candidate = ".".join(labels[index:])
                if candidate in indicators:
                    indicator, match_type = candidate, "parent_domain"
                    break

    if indicator is None:
        result = no_match(
            f"Not listed in the {len(indicators)} feed indicator(s) stored on this "
            f"device{' — the local dataset is stale' if stale else ''}.",
            code="stale_dataset" if stale else "not_listed",
        )
        result["coverage"] = coverage(dataset, now_ts)
        return result

    source_id = str(indicators.get(indicator) or "")
    source = SOURCE_BY_ID.get(source_id)
    result = {
        "matched": True,
        "indicator": indicator,
        "source": source_id or None,
        "source_name": source.name if source else (source_id or None),
        "match_type": match_type,
        "updated_at": dataset.get("updated_at"),
        "age_hours": age,
        "stale": stale,
        "note": None,
        "reason_code": "matched",
        "coverage": coverage(dataset, now_ts),
    }
    result["coverage"]["reason"] = "matched"
    return result


def check_many(hosts: list[str], now: float | None = None) -> dict[str, dict]:
    """Bound the work for a batch of hosts (used to prune installed rules)."""
    result: dict[str, dict] = {}
    for host in (hosts or [])[:500]:
        if isinstance(host, str) and host:
            result[host] = check(host, now=now)
    return result


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------


def _first_present(record: dict, attempt: dict, key: str, fallback: str | None = None):
    """Value from the persisted per-source record, else this round's attempt."""
    if record.get(key) is not None:
        return record[key]
    return attempt.get(fallback or key)


def _sources_state(dataset: dict, status: dict, now_ts: float) -> list[dict]:
    """Per-feed health: what was downloaded, parsed, when, and what failed."""
    last_attempt = status.get("last_attempt") or {}
    attempt_by_id = {
        item.get("id"): item
        for item in (last_attempt.get("sources") or [])
        if isinstance(item, dict)
    }
    history = status.get("sources") if isinstance(status.get("sources"), dict) else {}
    indicators = dataset.get("indicators") or {}
    counts: dict[str, int] = {}
    for owner in indicators.values():
        counts[str(owner)] = counts.get(str(owner), 0) + 1

    state = []
    for source in SOURCES:
        attempt = attempt_by_id.get(source.id) or {}
        record = history.get(source.id) if isinstance(history.get(source.id), dict) else {}

        last_ok_at = record.get("last_ok_at")
        if last_ok_at is None and attempt.get("ok") is True:
            # A dataset downloaded by an older build has no per-source history,
            # but its last attempt still proves when the feed last worked. The
            # old sidecar stored the timestamp on the attempt, not per source.
            last_ok_at = attempt.get("at") or last_attempt.get("at")
        last_success_http = record.get("last_success_http_status")
        last_success_downloaded = record.get("last_success_downloaded")
        last_success_parsed = record.get("last_success_parsed")
        if last_success_http is None and attempt.get("ok") is True:
            last_success_http = attempt.get("http_status")
            last_success_downloaded = attempt.get("lines")
            last_success_parsed = attempt.get("parsed", attempt.get("entries"))
        ok_ts = _parse_iso(last_ok_at)
        source_age = None if ok_ts is None else round(max(0.0, (now_ts - ok_ts) / 3600.0), 2)
        if source_age is None:
            source_state = "never"
        elif source_age > STALE_AFTER_HOURS:
            source_state = "stale"
        else:
            source_state = "fresh"

        state.append(
            {
                "id": source.id,
                "name": source.name,
                "url": source.url,
                "homepage": source.homepage,
                "licence": source.licence,
                "attribution": source.attribution,
                "indicators": counts.get(source.id, 0),
                "last_ok": _first_present(record, attempt, "last_ok", "ok"),
                "last_error": _first_present(record, attempt, "error"),
                "last_entries": _first_present(record, attempt, "parsed", "entries"),
                "http_status": _first_present(record, attempt, "http_status"),
                "downloaded": _first_present(record, attempt, "downloaded", "lines"),
                "parsed": _first_present(record, attempt, "parsed", "entries"),
                "bytes": _first_present(record, attempt, "bytes"),
                "last_attempt_at": _first_present(record, attempt, "last_attempt_at", "at")
                or last_attempt.get("at"),
                "last_ok_at": last_ok_at,
                "last_error_at": record.get("error_at"),
                "last_success_http_status": last_success_http,
                "last_success_downloaded": last_success_downloaded,
                "last_success_parsed": last_success_parsed,
                "age_hours": source_age,
                "state": source_state,
                "fresh": source_state == "fresh",
                "stale": source_state != "fresh",
            }
        )
    return state


def summary(now: float | None = None) -> dict:
    """Everything the Detection Engine panel needs, with no invented values."""
    now_ts = time.time() if now is None else float(now)
    dataset = load_dataset()
    status = load_status()
    indicators = dataset.get("indicators") or {}
    count = len(indicators) if isinstance(indicators, dict) else 0
    updated_at = dataset.get("updated_at")
    age = _age_hours(dataset, now_ts)

    if not count:
        state = "unavailable"
    elif age is None or age > STALE_AFTER_HOURS:
        state = "stale"
    else:
        state = "active"

    sources = _sources_state(dataset, status, now_ts)
    coverage_state = coverage(dataset, now_ts)

    return {
        "version": ENGINE_THREAT_VERSION,
        "available": bool(count),
        "status": state,
        "indicators": count,
        "updated_at": updated_at,
        "age_hours": age,
        "stale": state == "stale" and bool(count),
        "needs_refresh": age is None or age >= REFRESH_AFTER_HOURS,
        "refresh_after_hours": REFRESH_AFTER_HOURS,
        "stale_after_hours": STALE_AFTER_HOURS,
        "truncated": bool(dataset.get("truncated")),
        "updating": is_updating(),
        "sources": sources,
        "feeds": {
            "total": len(sources),
            "fresh": sum(1 for item in sources if item["fresh"]),
            "stale": sum(1 for item in sources if item["state"] == "stale"),
            "never_updated": sum(1 for item in sources if item["state"] == "never"),
            "failing": sum(1 for item in sources if item["last_ok"] is False),
        },
        "coverage": coverage_state,
        "last_attempt": status.get("last_attempt"),
        "last_success_at": status.get("last_success_at") or updated_at,
        "attribution": [source.attribution for source in SOURCES],
        # Temporary Security Test Lab state. Never counted in ``indicators``.
        "test_mode": test_mode_state(),
    }


__all__ = [
    "MAX_INDICATORS",
    "REFRESH_AFTER_HOURS",
    "SOURCES",
    "STALE_AFTER_HOURS",
    "TEST_HOST",
    "TEST_SOURCE_ID",
    "FeedError",
    "FetchResult",
    "check",
    "check_many",
    "coverage",
    "disable_test_mode",
    "enable_test_mode",
    "is_updating",
    "load_dataset",
    "load_status",
    "no_match",
    "normalize_host_input",
    "normalize_indicator",
    "normalize_test_host",
    "parse_feed",
    "refresh_in_background",
    "reset_cache",
    "summary",
    "test_dataset_path",
    "test_mode_state",
    "threat_dir",
    "update",
]
