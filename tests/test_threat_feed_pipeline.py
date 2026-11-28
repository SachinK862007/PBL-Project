"""The production threat-intelligence pipeline, end to end.

The feeds are represented by an isolated fixture built from IANA's reserved
``example.com``/``example.net`` namespace. Nothing here touches the network,
resolves a host or visits a URL, and the fixture is written only to a temporary
data directory — never to the real feed dataset.

These tests exercise the existing production code: :func:`threat_intel.update`,
:func:`threat_intel.parse_feed`, :func:`threat_intel.check` and
:func:`engine.analyze_url`. No second detection engine is created here.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from python_engine import native_host
from python_engine.detector import threat_intel
from python_engine.detector.engine import analyze_url
from python_engine.detector.threat_intel import FetchResult

ROOT = Path(__file__).resolve().parent.parent
PA = threat_intel.SOURCES[0].url
OP = threat_intel.SOURCES[1].url

#: Harmless, reserved hostnames. Never visited, never resolved.
FIXTURE_HOSTS = (
    "fixture.example.com",
    "payment-check.example.com",
    "pad-one.example.net",
    "pad-two.example.net",
    "xn--bcher-kva.example.com",
)

FIXTURE_FEED = (
    "# isolated production-parser fixture\n"
    + "\n".join(FIXTURE_HOSTS)
    + "\npayment-check.example.com\nnot a domain\n127.0.0.1\n"
)

OP_FIXTURE = "\n".join(
    (
        "https://fixture.example.com/login",
        "https://pad-three.example.net/x?y=1",
        "https://pad-four.example.net/",
    )
) + "\n"


def fixture_fetcher(payloads: dict, status: int = 200):
    """A fetcher that returns the real ``FetchResult`` shape the host produces."""

    def fetch(url: str, timeout: int, max_bytes: int) -> FetchResult:
        assert timeout == threat_intel.FETCH_TIMEOUT_SECONDS
        assert max_bytes == threat_intel.MAX_BYTES_PER_SOURCE
        if url not in payloads:
            raise AssertionError(f"unexpected source url {url}")
        value = payloads[url]
        if isinstance(value, BaseException):
            raise value
        return FetchResult(text=value, status=status, bytes=len(value.encode("utf-8")))

    return fetch


def load_fixture() -> dict:
    return threat_intel.update(fetcher=fixture_fetcher({PA: FIXTURE_FEED, OP: OP_FIXTURE}))


@pytest.fixture()
def isolated(tmp_path, monkeypatch):
    directory = tmp_path / "threat"
    monkeypatch.setenv("SECUREBROWSE_THREAT_DIR", str(directory))
    threat_intel.reset_cache()
    yield directory
    threat_intel.reset_cache()


def _real_dataset_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    if base:
        return Path(base) / "SecureBrowse" / "threat_intel"
    return Path.home() / ".securebrowse" / "threat_intel"


# ------------------------------------------------------------ the real path


def test_fixture_feed_flows_through_the_real_parser_and_blocking_pipeline(isolated):
    result = load_fixture()
    assert result["ok"] is True

    dataset = threat_intel.load_dataset()
    for host in FIXTURE_HOSTS:
        assert host in dataset["indicators"]

    match = threat_intel.check("fixture.example.com")
    assert match["matched"] is True
    assert match["source"] == "phishing_army"
    assert match["coverage"]["checked"] is True

    analysis = analyze_url("https://fixture.example.com/account/verify?token=1")
    assert analysis["level"] == "blocked"
    assert analysis["label"] == "Blocked"
    assert analysis["blocked"] is True
    assert analysis["threat_intel"]["indicator"] == "fixture.example.com"
    assert "confirmed" in analysis["explanation"]["summary"].lower()

    # The fixture went to the isolated directory only.
    assert (isolated / threat_intel.DATASET_FILENAME).exists()


@pytest.mark.parametrize(
    "value",
    [
        "fixture.example.com",
        "FIXTURE.EXAMPLE.COM",
        "https://fixture.example.com/login?a=1",
        "http://fixture.example.com",
        "www.fixture.example.com",
        "fixture.example.com.",
        "fixture.example.com:8443",
        "login.fixture.example.com",
        "a.b.fixture.example.com",
    ],
)
def test_hostname_forms_all_resolve_to_the_same_indicator(isolated, value):
    load_fixture()
    match = threat_intel.check(value)
    assert match["matched"] is True
    assert match["indicator"] == "fixture.example.com"


def test_idn_and_punycode_are_equivalent(isolated):
    load_fixture()
    assert threat_intel.check("xn--bcher-kva.example.com")["matched"] is True
    assert threat_intel.check("bücher.example.com")["matched"] is True
    assert threat_intel.check("BÜCHER.example.com")["matched"] is True


@pytest.mark.parametrize(
    "value",
    [
        "notfixture.example.com",
        "xfixture.example.com",
        "fixture.example.com.evil-cdn.com",
        "example.com",
        "example.net",
    ],
)
def test_hostname_boundaries_reject_substring_lookalikes(isolated, value):
    load_fixture()
    assert threat_intel.check(value)["matched"] is False


# ---------------------------------------------------------------- feed health


def test_feed_health_reports_http_status_lines_and_parsed_counts(isolated):
    pa_lines = sum(1 for line in FIXTURE_FEED.splitlines() if line.strip())
    result = load_fixture()

    sources = {item["id"]: item for item in result["status"]["sources"]}
    pa = sources["phishing_army"]
    assert pa["http_status"] == 200
    assert pa["downloaded"] == pa_lines
    assert pa["parsed"] == len(FIXTURE_HOSTS)
    assert pa["last_ok"] is True
    assert pa["last_ok_at"]
    assert pa["state"] == "fresh"
    assert pa["fresh"] is True

    op_source = sources["openphish"]
    assert op_source["http_status"] == 200
    assert op_source["parsed"] == 3
    assert op_source["indicators"] >= 1


def test_failed_attempt_reports_the_error_and_keeps_the_last_success(isolated):
    load_fixture()
    failed = threat_intel.update(
        fetcher=fixture_fetcher({PA: OSError("connection reset"), OP: OP_FIXTURE})
    )
    assert failed["ok"] is True  # one source still updated

    sources = {item["id"]: item for item in threat_intel.summary()["sources"]}
    pa = sources["phishing_army"]
    assert pa["last_ok"] is False
    assert "connection reset" in (pa["last_error"] or "")
    assert pa["last_ok_at"]  # history survives the failure
    assert pa["last_success_parsed"] == len(FIXTURE_HOSTS)
    assert pa["last_success_http_status"] == 200

    # The previous indicators were kept, so the fixture is still blocked.
    assert threat_intel.check("fixture.example.com")["matched"] is True


def test_dataset_written_by_an_older_build_still_shows_fresh_feed_health(isolated):
    load_fixture()
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    (isolated / threat_intel.STATUS_FILENAME).write_text(
        json.dumps(
            {
                "last_attempt": {
                    "at": stamp,
                    "ok": True,
                    "sources": [
                        {
                            "id": "phishing_army",
                            "name": "Phishing Army",
                            "ok": True,
                            "entries": 5,
                            "kept_entries": 0,
                            "error": None,
                        },
                        {
                            "id": "openphish",
                            "name": "OpenPhish Community Feed",
                            "ok": True,
                            "entries": 3,
                            "kept_entries": 0,
                            "error": None,
                        },
                    ],
                    "message": "8 indicators stored",
                },
                "last_success_at": stamp,
            }
        ),
        encoding="utf-8",
    )

    sources = {
        item["id"]: item for item in threat_intel.summary(now=time.time() + 1)["sources"]
    }
    pa = sources["phishing_army"]
    assert pa["state"] == "fresh"
    assert pa["last_ok_at"] == stamp
    assert pa["last_success_parsed"] == 5


def test_empty_and_malformed_downloads_never_report_success(isolated):
    result = threat_intel.update(
        fetcher=fixture_fetcher({PA: "   \n", OP: "<html>blocked</html>"})
    )
    assert result["ok"] is False
    assert result["error"] == "all_sources_failed"
    for item in result["sources"]:
        assert item["ok"] is False
        assert item["error"]

    summary = threat_intel.summary()
    assert summary["status"] == "unavailable"
    assert summary["feeds"]["failing"] == 2
    # HTTP itself succeeded; parsing did not. The real values are reported.
    assert all(item["http_status"] == 200 for item in summary["sources"])


def test_missing_dataset_is_disclosed_instead_of_looking_like_a_clean_result(isolated):
    match = threat_intel.check("fixture.example.com")
    assert match["matched"] is False
    assert match["reason_code"] == "no_dataset"
    assert match["coverage"]["checked"] is False

    analysis = analyze_url("https://fixture.example.com/")
    assert analysis["level"] == "low"  # no feed evidence, so no invented block
    signal = {item["id"]: item for item in analysis["explanation"]["signals"]}["threat_intel"]
    assert "not checked" in signal["detail"].lower()
    assert any(
        "no threat-intelligence dataset" in line.lower()
        for line in analysis["explanation"]["limitations"]
    )


def test_clean_no_match_states_the_feed_coverage(isolated):
    load_fixture()
    analysis = analyze_url("https://unrelatedsite.example.org/")
    assert analysis["level"] == "low"
    assert analysis["threat_intel"]["matched"] is False
    assert analysis["threat_intel"]["reason_code"] == "not_listed"

    signal = {item["id"]: item for item in analysis["explanation"]["signals"]}["threat_intel"]
    assert "not found in" in signal["detail"].lower()
    assert signal["tone"] == "success"
    limitations = " ".join(analysis["explanation"]["limitations"])
    assert "not being listed" in limitations


def test_stale_dataset_is_disclosed_as_a_limitation(isolated):
    old = time.time() - 72 * 3600
    threat_intel.update(
        fetcher=fixture_fetcher({PA: FIXTURE_FEED, OP: OP_FIXTURE}), now=old
    )

    analysis = analyze_url("https://unrelatedsite.example.org/")
    coverage = analysis["threat_intel"]["coverage"]
    assert coverage["checked"] is True
    assert coverage["dataset_stale"] is True

    signal = {item["id"]: item for item in analysis["explanation"]["signals"]}["threat_intel"]
    assert signal["tone"] == "warning"
    assert "stale" in signal["detail"].lower()
    assert "stale" in " ".join(analysis["explanation"]["limitations"]).lower()


# ------------------------------------------------------- real downloaded feed


def test_real_downloaded_dataset_matches_without_visiting_any_domain(monkeypatch):
    directory = _real_dataset_dir()
    dataset_file = directory / threat_intel.DATASET_FILENAME
    if not dataset_file.exists():
        pytest.skip("no real feed dataset has been downloaded on this machine")

    monkeypatch.setenv("SECUREBROWSE_THREAT_DIR", str(directory))
    monkeypatch.delenv("SECUREBROWSE_DATA_DIR", raising=False)
    threat_intel.reset_cache()
    try:
        indicators = threat_intel.load_dataset().get("indicators") or {}
        assert indicators, "a dataset file exists but holds no indicators"
        sample = next(iter(indicators))

        match = threat_intel.check(sample)
        assert match["matched"] is True
        assert match["indicator"] == sample
        assert match["coverage"]["checked"] is True

        # The same string is analysed only — no request is made to the host.
        analysis = analyze_url(f"https://{sample}/")
        assert analysis["level"] == "blocked"
        assert analysis["threat_intel"]["source"] == indicators[sample]
    finally:
        threat_intel.reset_cache()


@pytest.mark.skipif(sys.platform != "win32", reason="LOCALAPPDATA layout is Windows-specific")
def test_packaged_and_source_hosts_use_the_same_data_directory(tmp_path, monkeypatch):
    monkeypatch.delenv("SECUREBROWSE_THREAT_DIR", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))

    monkeypatch.setattr(threat_intel.sys, "frozen", True, raising=False)
    packaged = threat_intel.threat_dir()
    monkeypatch.setattr(threat_intel.sys, "frozen", False, raising=False)
    source = threat_intel.threat_dir()

    assert packaged == source == tmp_path / "SecureBrowse" / "threat_intel"


def test_native_host_exposes_per_source_health(isolated, monkeypatch):
    monkeypatch.setattr(
        threat_intel, "_default_fetch", fixture_fetcher({PA: FIXTURE_FEED, OP: OP_FIXTURE})
    )

    updated = native_host.handle({"type": "threat_update", "id": "u1"})
    assert updated["ok"] is True
    assert updated["payload"]["ok"] is True

    status = native_host.handle({"type": "threat_status", "id": "s1"})["payload"]
    pa = {item["id"]: item for item in status["sources"]}["phishing_army"]
    assert pa["http_status"] == 200
    assert pa["parsed"] == len(FIXTURE_HOSTS)
    assert pa["last_ok_at"]
    assert status["feeds"]["fresh"] >= 1


# ------------------------------------------------------------- dashboard JS


def test_dashboard_helpers_invalidate_cache_when_the_dataset_changes(tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")

    module = (ROOT / "extension" / "lib" / "threat_health.js").as_uri()
    script = tmp_path / "threat_health_check.mjs"
    script.write_text(
        f"""
import assert from 'node:assert/strict';
import {{
  cacheEntryIsCurrent,
  feedHealthLine,
  feedStateText,
  formatCount,
  needsCacheInvalidation,
  threatIntelSummary,
}} from {json.dumps(module)};

// Cache invalidation is driven by the real dataset timestamp.
assert.equal(needsCacheInvalidation(null, {{ updated_at: 'A' }}), true);
assert.equal(needsCacheInvalidation({{ updatedAt: 'A' }}, {{ updated_at: 'A' }}), false);
assert.equal(needsCacheInvalidation({{ updatedAt: 'A' }}, {{ updated_at: 'B' }}), true);
assert.equal(needsCacheInvalidation({{ updatedAt: 'A' }}, null), false);
assert.equal(cacheEntryIsCurrent({{ threatUpdatedAt: 'A' }}, {{ updatedAt: 'B' }}), false);
assert.equal(cacheEntryIsCurrent({{ threatUpdatedAt: 'B' }}, {{ updatedAt: 'B' }}), true);

// Feed health never invents a status.
assert.equal(feedStateText({{ state: 'never' }}), 'never downloaded');
assert.equal(feedStateText({{ state: 'fresh' }}), 'fresh');
assert.equal(feedStateText({{}}), 'never downloaded');
const line = feedHealthLine({{ http_status: 200, downloaded: 146833, parsed: 145038 }});
assert.ok(line.includes('HTTP 200'));
assert.ok(line.includes('146,833') || line.includes('146833'));

// Lost feed, clean no-match and confirmed match read differently.
assert.ok(
  threatIntelSummary({{
    matched: false,
    coverage: {{ checked: true, dataset_indicators: 7, dataset_updated_at: '2026-11-28T10:25:57Z' }},
  }}).includes('not found in 7'),
);
assert.ok(
  threatIntelSummary({{
    matched: false,
    reason_code: 'no_dataset',
    coverage: {{ checked: false, reason: 'no_dataset' }},
  }}).includes('not checked'),
);
assert.ok(threatIntelSummary({{ matched: true, indicator: 'fixture.example.com' }}).includes('match'));

assert.equal(formatCount(null), '—');
console.log('threat_health helpers OK');
""",
        encoding="utf-8",
    )

    completed = subprocess.run(
        [node, str(script)], capture_output=True, text=True, timeout=60, check=False
    )
    assert completed.returncode == 0, completed.stderr
    assert "threat_health helpers OK" in completed.stdout


def test_service_worker_warms_a_cold_host_before_deciding_not_to_refresh():
    """Regression guard for the LOW RISK root cause.

    The packaged host needs ~10 s for its first reply while the status read used
    to allow 3 s, so the refresh decision always timed out on a cold service
    worker and no feed was ever downloaded.
    """
    source = (ROOT / "extension" / "background" / "service_worker.js").read_text(encoding="utf-8")
    start = source.index("async function maybeUpdateThreats()")
    end = source.index("function blockEntryFor")
    body = source[start:end]

    assert "ping(LIMITS.threatWarmTimeoutMs)" in body
    assert "threatRefresh(LIMITS.threatWarmTimeoutMs)" in body
    assert "threatRefresh()" not in body
