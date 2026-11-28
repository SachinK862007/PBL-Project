"""Threat-intelligence behaviour: validation, preservation, freshness, matches.

Every test injects its own fetcher, so nothing here touches the network and no
result depends on a real feed being reachable.
"""

from __future__ import annotations

import json
import time

import pytest

from python_engine import native_host
from python_engine.detector import threat_intel
from python_engine.detector.engine import analyze_url
from python_engine.message_protocol import ProtocolError

PA = threat_intel.SOURCES[0].url
OP = threat_intel.SOURCES[1].url

PAD = ("pad-one.example.net", "pad-two.example.net")


def feed(*lines: str, prefix: str = "") -> str:
    return prefix + "\n".join(lines) + "\n"


PA_FEED = """# Phishing Army
# Generated for a test run
Evil-Example.COM
https://WWW.Login-Secure.biz/verify?token=1
paypa1-verify.info
pad-one.example.net
pad-two.example.net
paypa1-verify.info
not a domain
127.0.0.1
*.wildcard.example.com
0-1-2.test
"""

OP_FEED = """https://new-phish.top/path/one
https://evil-example.com/duplicate
https://clean-site.com/
https://pad-three.example.net/
https://pad-four.example.net/
"""


def feeder(payloads, calls=None):
    def fetch(url, timeout, max_bytes):
        assert timeout == threat_intel.FETCH_TIMEOUT_SECONDS
        assert max_bytes == threat_intel.MAX_BYTES_PER_SOURCE
        if calls is not None:
            calls.append(url)
        value = payloads.get(url)
        if value is None:
            raise AssertionError(f"unexpected source url {url}")
        if isinstance(value, BaseException):
            raise value
        return value

    return fetch


@pytest.fixture()
def intel(tmp_path, monkeypatch):
    directory = tmp_path / "threat"
    monkeypatch.setenv("SECUREBROWSE_THREAT_DIR", str(directory))
    threat_intel.reset_cache()
    yield directory
    threat_intel.reset_cache()


# ------------------------------------------------------------------ updates


def test_valid_update_normalises_deduplicates_and_stores(intel):
    result = threat_intel.update(fetcher=feeder({PA: PA_FEED, OP: OP_FEED}))

    assert result["ok"] is True
    assert result["indicators"] == 9
    assert (intel / threat_intel.DATASET_FILENAME).exists()
    assert (intel / threat_intel.STATUS_FILENAME).exists()

    dataset = threat_intel.load_dataset()
    assert dataset["updated_at"]
    hosts = set(dataset["indicators"])
    assert {
        "evil-example.com",
        "login-secure.biz",
        "paypa1-verify.info",
        "new-phish.top",
        "clean-site.com",
        "pad-one.example.net",
        "pad-two.example.net",
        "pad-three.example.net",
        "pad-four.example.net",
    } == hosts

    # Reserved TLDs, IP literals, wildcards and non-domains were rejected.
    assert "0-1-2.test" not in hosts
    assert "127.0.0.1" not in hosts
    assert "wildcard.example.com" not in hosts
    assert not any(host.startswith("*") for host in hosts)

    summary = threat_intel.summary()
    assert summary["status"] == "active"
    assert summary["stale"] is False
    assert summary["indicators"] == 9
    assert summary["sources"][0]["last_ok"] is True


def test_both_sources_are_downloaded_once_per_update(intel):
    calls = []
    threat_intel.update(fetcher=feeder({PA: PA_FEED, OP: OP_FEED}, calls))
    assert calls == [PA, OP]


def test_host_and_registrable_domain_matches(intel):
    threat_intel.update(fetcher=feeder({PA: PA_FEED, OP: OP_FEED}))

    exact = threat_intel.check("evil-example.com")
    assert exact["matched"] is True
    assert exact["match_type"] == "host"
    assert exact["source_name"] == "Phishing Army"

    subdomain = threat_intel.check("login.evil-example.com")
    assert subdomain["matched"] is True
    assert subdomain["match_type"] == "domain"
    assert subdomain["indicator"] == "evil-example.com"

    assert threat_intel.check("not-evil-example.com")["matched"] is False
    assert threat_intel.check("example.com")["matched"] is False


def test_duplicate_entries_are_stored_once_with_the_first_source(intel):
    threat_intel.update(
        fetcher=feeder(
            {
                PA: feed("paypa1-verify.info", "paypa1-verify.info", *PAD),
                OP: feed("https://paypa1-verify.info/login", "https://pad-three.example.net/", "https://pad-four.example.net/"),
            }
        )
    )
    dataset = threat_intel.load_dataset()
    assert list(dataset["indicators"]).count("paypa1-verify.info") == 1
    assert dataset["indicators"]["paypa1-verify.info"] == "phishing_army"


def test_feed_unavailable_keeps_the_previous_dataset(intel):
    threat_intel.update(fetcher=feeder({PA: PA_FEED, OP: OP_FEED}))
    before = threat_intel.load_dataset()["indicators"]

    failed = threat_intel.update(
        fetcher=feeder(
            {
                PA: OSError("connection reset"),
                OP: TimeoutError("timed out"),
            }
        )
    )

    assert failed["ok"] is False
    assert failed["error"] == "all_sources_failed"
    assert failed["preserved"] is True
    assert threat_intel.load_dataset()["indicators"] == before
    assert threat_intel.check("evil-example.com")["matched"] is True

    status = threat_intel.load_status()
    assert status["last_attempt"]["ok"] is False
    assert len(status["last_attempt"]["sources"]) == 2
    assert all(source["ok"] is False for source in status["last_attempt"]["sources"])
    # The real failure per source is reported, not thrown away.
    errors = " ".join((source["error"] or "") for source in status["last_attempt"]["sources"])
    assert "connection reset" in errors and "timed out" in errors


def test_invalid_feed_data_is_rejected_without_erasing_good_data(intel):
    threat_intel.update(fetcher=feeder({PA: PA_FEED, OP: OP_FEED}))
    before = threat_intel.summary()["indicators"]

    garbage = threat_intel.update(
        fetcher=feeder(
            {
                PA: "this is not a feed\n<xml>boom</xml>\n127.0.0.1\n",
                OP: b"\xff\xfe\x00",
            }
        )
    )
    assert garbage["ok"] is False
    assert garbage["preserved"] is True
    assert threat_intel.summary()["indicators"] == before

    for payload in ("", "   \n\n", 42, None):
        threat_intel.reset_cache()
        result = threat_intel.update(fetcher=feeder({PA: payload, OP: payload}))
        assert result["ok"] is False
        assert threat_intel.summary()["indicators"] == before


def test_corrupt_and_empty_responses_are_reported_per_source(intel):
    result = threat_intel.update(fetcher=feeder({PA: "   ", OP: "<html>blocked</html>"}))
    assert result["ok"] is False
    errors = {item["id"]: item["error"] for item in result["sources"]}
    assert "empty" in errors["phishing_army"].lower()
    assert "rejected" in errors["openphish"].lower() or "usable" in errors["openphish"].lower()


def test_one_source_failure_keeps_that_sources_previous_indicators(intel):
    threat_intel.update(
        fetcher=feeder(
            {
                PA: feed("alpha-phish.com", *PAD),
                OP: feed("https://beta-phish.top/x", "https://pad-three.example.net/", "https://pad-four.example.net/"),
            }
        )
    )
    assert threat_intel.check("beta-phish.top")["matched"] is True

    result = threat_intel.update(
        fetcher=feeder({PA: feed("gamma-phish.info", "pad-five.example.net", "pad-six.example.net"), OP: OSError("offline")})
    )
    assert result["ok"] is True
    hosts = set(threat_intel.load_dataset()["indicators"])
    assert {"gamma-phish.info", "beta-phish.top"} <= hosts
    # A source whose download succeeded replaces its own entries.
    assert "alpha-phish.com" not in hosts
    assert threat_intel.check("beta-phish.top")["source"] == "openphish"


def test_freshness_and_stale_reporting(intel):
    updated_at = time.time() - 30 * 3600
    threat_intel.update(fetcher=feeder({PA: PA_FEED, OP: OP_FEED}), now=updated_at)

    fresh = threat_intel.summary(now=updated_at + 60)
    assert fresh["status"] == "active"
    assert fresh["stale"] is False
    assert fresh["needs_refresh"] is False

    stale = threat_intel.summary(now=updated_at + 30 * 3600)
    assert stale["status"] == "stale"
    assert stale["stale"] is True
    assert stale["needs_refresh"] is True
    assert stale["age_hours"] >= 29

    assert threat_intel.check("evil-example.com", now=updated_at + 30 * 3600)["stale"] is True


def test_background_refresh_is_non_blocking_and_never_overlaps(intel):
    import threading

    started = threading.Event()
    release = threading.Event()

    def slow_fetch(url, timeout, max_bytes):
        started.set()
        release.wait(5)
        return PA_FEED if url == PA else OP_FEED

    try:
        first = threat_intel.refresh_in_background(fetcher=slow_fetch)
        assert first["started"] is True
        assert started.wait(5)

        second = threat_intel.refresh_in_background(fetcher=slow_fetch)
        assert second["started"] is False
        assert second["reason"] == "already_running"
        assert threat_intel.summary()["updating"] is True

        # A status read and an analysis lookup happen while the download runs,
        # so the host's message loop is not blocked behind it.
        assert threat_intel.summary()["updating"] is True
        assert threat_intel.check("evil-example.com")["matched"] is False
    finally:
        release.set()

    for _ in range(200):
        if not threat_intel.is_updating():
            break
        time.sleep(0.02)
    assert threat_intel.is_updating() is False
    assert threat_intel.check("evil-example.com")["matched"] is True


def test_manual_update_refuses_to_overlap_a_running_refresh(intel):
    import threading

    release = threading.Event()

    def slow_fetch(url, timeout, max_bytes):
        release.wait(5)
        return PA_FEED if url == PA else OP_FEED

    threat_intel.refresh_in_background(fetcher=slow_fetch)
    try:
        response = native_host.handle({"type": "threat_update", "id": "m1"})
        assert response["ok"] is False
        assert response["error"]["code"] == "update_in_progress"
    finally:
        release.set()

    for _ in range(200):
        if not threat_intel.is_updating():
            break
        time.sleep(0.02)


def test_packaged_host_keeps_the_dataset_outside_the_temp_bundle(tmp_path, monkeypatch):
    monkeypatch.delenv("SECUREBROWSE_THREAT_DIR", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(threat_intel.sys, "frozen", True, raising=False)

    directory = threat_intel.threat_dir()
    assert directory == tmp_path / "SecureBrowse" / "threat_intel"
    assert "_MEI" not in str(directory)


def test_no_dataset_means_no_match_and_unavailable_status(intel):
    assert threat_intel.summary()["status"] == "unavailable"
    assert threat_intel.summary()["indicators"] == 0
    assert threat_intel.check("evil-example.com")["matched"] is False


# ------------------------------------------------------- engine integration


def test_confirmed_threat_match_becomes_blocked_not_low_risk(intel):
    # A structurally clean URL: heuristics and the model would call it low risk.
    threat_intel.update(
        fetcher=feeder(
            {
                PA: feed("clean-site.com", *PAD),
                OP: feed("https://clean-site.com/", "https://pad-three.example.net/", "https://pad-four.example.net/"),
            }
        )
    )

    result = analyze_url("https://clean-site.com/")
    assert result["level"] == "blocked"
    assert result["label"] == "Blocked"
    assert result["blocked"] is True
    assert result["score"] == 0
    assert result["threat_intel"]["matched"] is True
    assert result["threat_intel"]["indicator"] == "clean-site.com"
    assert "confirmed" in result["explanation"]["summary"].lower()
    assert "confirmed threat" in result["explanation"]["recommendation"].lower()
    assert result["risk"]["confirmed_threat"] is True
    signals = {signal["id"]: signal for signal in result["explanation"]["signals"]}
    assert signals["threat_intel"]["tone"] == "destructive"


def test_no_threat_match_keeps_normal_scoring(intel):
    threat_intel.update(
        fetcher=feeder(
            {
                PA: PA_FEED,
                OP: feed("https://new-phish.top/", "https://pad-three.example.net/", "https://pad-four.example.net/"),
            }
        )
    )
    result = analyze_url("https://clean-site.com/")
    assert result["level"] == "low"
    assert result["threat_intel"]["matched"] is False
    assert result["blocked"] is False


def _small_dataset(intel):
    threat_intel.update(
        fetcher=feeder(
            {
                PA: feed("clean-site.com", *PAD),
                OP: feed("https://clean-site.com/", "https://pad-three.example.net/", "https://pad-four.example.net/"),
            }
        )
    )


def test_allowlist_cannot_downgrade_a_confirmed_threat(intel, tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "local_blocklist.json").write_text(
        json.dumps({"blocklist": []}), encoding="utf-8"
    )
    (data_dir / "local_allowlist.json").write_text(
        json.dumps(
            {
                "allowlist": [
                    {
                        "host": "clean-site.com",
                        "reason": "Test fixture allowlist entry.",
                        "source": "test",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("SECUREBROWSE_DATA_DIR", str(data_dir))

    _small_dataset(intel)
    result = analyze_url("https://clean-site.com/")

    assert result["level"] == "blocked"
    assert result["risk"]["allowlisted"] is True
    assert result["risk"]["downgraded_by_allowlist"] is False
    assert any("allowlist was not applied" in note for note in result["risk"]["notes"])


def test_stale_dataset_still_blocks_and_says_so(intel, monkeypatch):
    old = time.time() - 72 * 3600
    threat_intel.update(
        fetcher=feeder(
            {
                PA: feed("clean-site.com", *PAD),
                OP: feed("https://clean-site.com/", "https://pad-three.example.net/", "https://pad-four.example.net/"),
            }
        ),
        now=old,
    )
    result = analyze_url("https://clean-site.com/")
    assert result["level"] == "blocked"
    assert result["threat_intel"]["stale"] is True
    assert "stale" in result["explanation"]["summary"].lower() or any(
        "stale" in note.lower() for note in result["risk"]["notes"]
    )


# --------------------------------------------------------------- native host


def test_native_host_reports_status_and_performs_a_real_update(intel, monkeypatch):
    monkeypatch.setattr(
        threat_intel,
        "_default_fetch",
        feeder({PA: PA_FEED, OP: OP_FEED}),
    )

    status = native_host.handle({"type": "threat_status", "id": "t1"})
    assert status["ok"] is True
    assert status["payload"]["status"] == "unavailable"
    assert "sources" in status["payload"]

    updated = native_host.handle({"type": "threat_update", "id": "t2"})
    assert updated["ok"] is True
    assert updated["payload"]["ok"] is True
    assert updated["payload"]["indicators"] >= 5
    assert updated["payload"]["status"]["status"] == "active"

    after = native_host.handle({"type": "threat_status", "id": "t3"})
    assert after["payload"]["indicators"] == updated["payload"]["indicators"]


def test_native_host_threat_check_is_bounded_and_typed(intel, monkeypatch):
    threat_intel.update(fetcher=feeder({PA: PA_FEED, OP: OP_FEED}))
    response = native_host.handle(
        {
            "type": "threat_check",
            "id": "t4",
            "hosts": ["evil-example.com", "clean.example.org"],
        }
    )
    assert response["ok"] is True
    hosts = response["payload"]["hosts"]
    assert hosts["evil-example.com"]["matched"] is True
    assert hosts["clean.example.org"]["matched"] is False

    # The protocol rejects a host list that is not a list of strings. The
    # request loop turns this into an error frame; handle() raises it.
    with pytest.raises(ProtocolError) as excinfo:
        native_host.handle({"type": "threat_check", "id": "t5", "hosts": "nope"})
    assert excinfo.value.code == "bad_hosts"


# ------------------------------------------------------------------ protocol


@pytest.mark.parametrize(
    "value",
    [
        "",
        "not a domain",
        "127.0.0.1",
        "*.wildcard.example.com",
        "0-1-2.test",
        "http://",
        "x" * 300 + ".com",
        "example",
        "bad_domain.com",
    ],
)
def test_indicator_validation_rejects_non_domains(value):
    assert threat_intel.normalize_indicator(value) is None


@pytest.mark.parametrize(
    "value,expected",
    [
        ("Example.COM", "example.com"),
        ("https://WWW.Example.com/a?b=1", "example.com"),
        ("  evil.example.net.  ", "evil.example.net"),
        ("sub.evil.example.net:8443", "sub.evil.example.net"),
    ],
)
def test_indicator_validation_normalises(value, expected):
    assert threat_intel.normalize_indicator(value) == expected
