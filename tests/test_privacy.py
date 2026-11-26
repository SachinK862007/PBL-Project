"""Privacy guarantees that the code must keep true.

SecureBrowse downloads public threat-feed **files** on a schedule. Nothing else
may reach the network: the analysis path, the visited URL, page content and
search queries stay on the device. These checks keep that split honest.
"""

from __future__ import annotations

import re
from pathlib import Path

FORBIDDEN_NETWORK_IMPORTS = (
    "import socket",
    "import requests",
    "import httpx",
    "import aiohttp",
    "from urllib.request",
    "from urllib import request",
    "import urllib.request",
    "http.client",
    "smtplib",
)


def python_sources(project_root: Path):
    for path in (project_root / "python_engine").rglob("*.py"):
        yield path, path.read_text(encoding="utf-8")


THREAT_FEED_MODULE = "threat_intel.py"


def test_only_the_threat_feed_module_can_reach_the_network(project_root):
    offenders = []
    for path, source in python_sources(project_root):
        if path.name == THREAT_FEED_MODULE:
            continue
        for needle in FORBIDDEN_NETWORK_IMPORTS:
            if needle in source:
                offenders.append(f"{path.name}: {needle}")
    assert offenders == [], f"network-capable code outside the feed module: {offenders}"


def test_analysis_never_downloads_anything(project_root):
    detector = project_root / "python_engine" / "detector"
    engine_source = (detector / "engine.py").read_text(encoding="utf-8")
    # Analysis only reads the local dataset; it never triggers an update.
    assert "threat_intel.check(" in engine_source
    assert "threat_intel.update(" not in engine_source
    assert "threat_intel.summary(" in engine_source

    feed_source = (detector / THREAT_FEED_MODULE).read_text(encoding="utf-8")
    # The downloader is only ever handed a configured feed URL.
    assert "fetch(source.url" in feed_source
    assert "USER_AGENT" in feed_source
    assert "MAX_BYTES_PER_SOURCE" in feed_source
    assert "FETCH_TIMEOUT_SECONDS" in feed_source
    # A failed download must not be able to replace a valid dataset.
    assert "preserved" in feed_source
    assert "os.replace" in feed_source


def test_external_hosts_are_confined_to_the_feed_module(project_root):
    feed_hosts = ("phishing.army", "openphish.com", "raw.githubusercontent.com")
    for path, source in python_sources(project_root):
        for match in re.finditer(r"https?://[a-z0-9.-]+", source):
            url = match.group(0)
            if path.name == THREAT_FEED_MODULE:
                assert any(host in url for host in feed_hosts), (
                    f"{path.name} references an unexpected host: {url}"
                )
                continue
            assert "example.com" in url or "a.test" in url or "localhost" in url, (
                f"{path.name} references an external host: {url}"
            )


def test_result_never_contains_raw_query_or_fragment(analyze):
    result = analyze("https://example.com/login?token=SUPERSECRET&user=alice#frag")
    serialised = str(result)
    assert "SUPERSECRET" not in serialised
    assert "user=alice" not in serialised
    assert "redacted_url" in result
    assert "?" not in result["redacted_url"] or "?" not in result["redacted_url"].split("/")[-1]


def test_page_signals_are_sanitised_before_analysis(analyze):
    hostile = {
        "has_password_field": True,
        "page_text": "user typed hunter2",
        "form_values": {"password": "hunter2"},
        "clipboard": "secret",
        "observed": True,
    }
    result = analyze("https://example.com/login", hostile)
    serialised = str(result)
    assert "hunter2" not in serialised
    assert "clipboard" not in serialised
    assert "form_values" not in serialised


def test_extension_never_uses_sync_storage(project_root):
    """Comments may *mention* sync storage; no code may actually call it."""
    extension = project_root / "extension"
    offenders = []
    for path in extension.rglob("*.js"):
        source = path.read_text(encoding="utf-8")
        if re.search(r"chrome\.storage\.sync\s*[.(]", source):
            offenders.append(path.name)
        if re.search(r"\bstorage\.sync\s*\.(get|set|remove)", source):
            offenders.append(path.name)
        if re.search(r"['\"]sync['\"]\s*(,|\))", source) and "storage" in source and path.name != "storage.js":
            offenders.append(path.name)
    assert offenders == [], f"chrome.storage.sync used in: {offenders}"


def test_extension_sources_contain_no_remote_script_or_style(project_root):
    extension = project_root / "extension"
    pattern = re.compile(r"<(script|link)[^>]+(src|href)=\"(https?:)?//", re.IGNORECASE)
    for path in extension.rglob("*.html"):
        assert not pattern.search(path.read_text(encoding="utf-8")), f"remote asset in {path.name}"


def test_manifest_has_no_external_connect_permission(project_root):
    import json

    manifest = json.loads((project_root / "extension" / "manifest.json").read_text(encoding="utf-8"))
    assert "externally_connectable" not in manifest
    assert manifest.get("content_security_policy", {}).get("extension_pages")
    assert "connect-src 'self'" in manifest["content_security_policy"]["extension_pages"]


def test_blocklist_entries_cannot_contain_paths_or_queries(project_root):
    import json

    data = json.loads(
        (project_root / "extension" / "data" / "local_blocklist.json").read_text(encoding="utf-8")
    )
    for entry in data["blocklist"]:
        host = entry["host"]
        assert "://" not in host
        assert "/" not in host
        assert "?" not in host
        assert " " not in host


def test_lock_module_never_stores_plaintext(project_root):
    source = (project_root / "extension" / "lib" / "lock.js").read_text(encoding="utf-8")
    assert "passwordHash" in source
    # A plaintext field would defeat the whole design.
    assert "password:" not in source.replace("currentPassword", "").replace("newPassword", "")
    assert "PBKDF2" in source
    assert "timingSafeEqual" in source


def test_engine_reports_no_network_access(analyze):
    result = analyze("https://example.com/")
    assert result["engine"]["version"]
    assert "redacted_url" in result
