"""Security Test Lab: temporary indicators, the real pipeline, and isolation.

The reserved host is ``securebrowse-test.invalid`` (RFC 2606 reserves
``.invalid``). These tests check that enabling test mode writes only the
temporary store, that the normal detection engine returns BLOCKED through its
usual entry point, and that nothing about the production dataset changes.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from python_engine import native_host
from python_engine.detector import threat_intel
from python_engine.detector.engine import analyze_url, engine_info
from python_engine.message_protocol import ProtocolError, parse_message

TEST_HOST = threat_intel.TEST_HOST
PA = threat_intel.SOURCES[0].url
OP = threat_intel.SOURCES[1].url


@pytest.fixture()
def intel(tmp_path, monkeypatch):
    directory = tmp_path / "threat"
    directory.mkdir()
    monkeypatch.setenv("SECUREBROWSE_THREAT_DIR", str(directory))
    threat_intel.reset_cache()
    yield directory
    threat_intel.reset_cache()


def write_production(directory, hosts=("evil-example.com",)):
    """A minimal production dataset, written the way update() would write it."""
    now = datetime.now(timezone.utc).isoformat()
    dataset = {
        "version": threat_intel.DATASET_VERSION,
        "engine_version": threat_intel.ENGINE_THREAT_VERSION,
        "updated_at": now,
        "sources": [source.id for source in threat_intel.SOURCES],
        "indicators": {host: "phishing_army" for host in hosts},
    }
    (directory / threat_intel.DATASET_FILENAME).write_text(
        json.dumps(dataset), encoding="utf-8"
    )
    threat_intel.reset_cache()
    return dataset


def feeds():
    return {
        PA: "evil-example.com\npaypa1-verify.info\npad-one.example.net\n",
        OP: (
            "https://new-phish.top/one\n"
            "https://pad-two.example.net/\n"
            "https://pad-three.example.net/\n"
        ),
    }


def feeder(payloads):
    def fetch(url, timeout, max_bytes):
        return payloads[url]

    return fetch


# ------------------------------------------------------------------ defaults


def test_test_mode_is_disabled_by_default_and_creates_no_store(intel):
    state = threat_intel.test_mode_state()

    assert state["enabled"] is False
    assert state["count"] == 0
    assert state["indicators"] == []
    assert (intel / threat_intel.TEST_DATASET_FILENAME).exists() is False
    assert threat_intel.check(TEST_HOST)["matched"] is False


def test_enable_writes_only_the_reserved_host(intel):
    result = threat_intel.enable_test_mode(TEST_HOST)

    assert result["ok"] is True
    assert result["enabled"] is True
    assert result["indicators"] == [TEST_HOST]

    store = json.loads((intel / threat_intel.TEST_DATASET_FILENAME).read_text(encoding="utf-8"))
    assert store["enabled"] is True
    assert list(store["indicators"]) == [TEST_HOST]
    # The production dataset is a different file and was not created.
    assert (intel / threat_intel.DATASET_FILENAME).exists() is False


# ---------------------------------------------------------- real detection path


def test_real_pipeline_returns_blocked_for_the_reserved_host(intel):
    threat_intel.enable_test_mode(TEST_HOST)

    result = analyze_url(f"https://{TEST_HOST}/login")

    assert result["analysis_complete"] is True
    assert result["level"] == "blocked"
    assert result["label"] == "Blocked"
    assert result["score"] == 0
    assert result["blocked"] is True
    assert result["risk"]["confirmed_threat"] is True
    assert result["threat_intel"]["matched"] is True
    assert result["threat_intel"]["source"] == threat_intel.TEST_SOURCE_ID
    assert result["threat_intel"]["test_mode"] is True
    assert result["threat_intel"]["indicator"] == TEST_HOST
    assert "test" in (result["explanation"]["summary"] or "").lower()


def test_allowlist_cannot_downgrade_a_test_indicator(intel):
    threat_intel.enable_test_mode(TEST_HOST)

    result = analyze_url(f"https://{TEST_HOST}/")

    # The scorer's documented rule: a confirmed match outranks every signal.
    assert result["level"] == "blocked"
    assert result["risk"]["confirmed_threat"] is True


def test_subdomains_of_the_reserved_host_match(intel):
    threat_intel.enable_test_mode(TEST_HOST)

    match = threat_intel.check(f"login.{TEST_HOST}")

    assert match["matched"] is True
    assert match["test_mode"] is True
    assert match["match_type"] == "domain"
    assert match["indicator"] == TEST_HOST


# ------------------------------------------------------------------ isolation


def test_enabling_test_mode_does_not_touch_the_production_dataset(intel):
    write_production(intel, hosts=("evil-example.com", "paypa1-verify.info"))
    before_bytes = (intel / threat_intel.DATASET_FILENAME).read_bytes()
    before_summary = threat_intel.summary()

    threat_intel.enable_test_mode(TEST_HOST)

    after_bytes = (intel / threat_intel.DATASET_FILENAME).read_bytes()
    after_summary = threat_intel.summary()

    assert after_bytes == before_bytes, "the production dataset was rewritten"
    assert after_summary["indicators"] == before_summary["indicators"] == 2
    assert after_summary["test_mode"]["count"] == 1
    # The test host is not part of the production indicator table.
    assert TEST_HOST not in threat_intel.load_dataset()["indicators"]


def test_production_matches_keep_their_real_source_while_test_mode_is_on(intel):
    write_production(intel)
    threat_intel.enable_test_mode(TEST_HOST)

    real = analyze_url("https://evil-example.com/login")
    clean = analyze_url("https://totally-clean.example.org/")

    assert real["level"] == "blocked"
    assert real["threat_intel"]["source"] == "phishing_army"
    assert real["threat_intel"].get("test_mode") is not True
    assert clean["level"] != "blocked"
    assert clean["threat_intel"]["matched"] is False


def test_feed_update_never_absorbs_the_test_indicator(intel):
    threat_intel.enable_test_mode(TEST_HOST)

    result = threat_intel.update(fetcher=feeder(feeds()))

    assert result["ok"] is True
    stored = threat_intel.load_dataset()["indicators"]
    assert TEST_HOST not in stored
    assert "evil-example.com" in stored
    # Test mode is still a separate store after a real download.
    assert threat_intel.test_mode_state()["enabled"] is True
    assert threat_intel.check("evil-example.com")["source"] == "phishing_army"


# --------------------------------------------------------------- restriction


def test_only_the_reserved_namespace_can_be_added(intel):
    for host in ("example.com", "securebrowse-test.invalid.evil.com", "evil.invalid", "127.0.0.1"):
        result = threat_intel.enable_test_mode(host)
        assert result["ok"] is False, host
        assert result["error"] == "invalid_test_host", host

    assert threat_intel.test_mode_state()["enabled"] is False
    assert (intel / threat_intel.TEST_DATASET_FILENAME).exists() is False


def test_removing_test_data_keeps_the_production_dataset(intel):
    write_production(intel)
    dataset_bytes = (intel / threat_intel.DATASET_FILENAME).read_bytes()
    threat_intel.enable_test_mode(TEST_HOST)

    result = threat_intel.disable_test_mode(remove=True)

    assert result["ok"] is True
    assert result["enabled"] is False
    assert result["count"] == 0
    assert (intel / threat_intel.TEST_DATASET_FILENAME).exists() is False
    assert (intel / threat_intel.DATASET_FILENAME).read_bytes() == dataset_bytes
    assert threat_intel.check(TEST_HOST)["matched"] is False
    assert threat_intel.check("evil-example.com")["matched"] is True


def test_disable_stops_matching_without_deleting_the_store(intel):
    threat_intel.enable_test_mode(TEST_HOST)
    assert threat_intel.check(TEST_HOST)["matched"] is True

    result = threat_intel.disable_test_mode()

    assert result["ok"] is True
    assert result["enabled"] is False
    assert result["indicators"] == []
    assert threat_intel.check(TEST_HOST)["matched"] is False


# --------------------------------------------------------- failure handling


def test_a_corrupt_test_store_is_off_and_never_matches(intel):
    path = intel / threat_intel.TEST_DATASET_FILENAME
    path.write_text("{not valid json", encoding="utf-8")
    threat_intel.reset_cache()

    state = threat_intel.test_mode_state()
    match = threat_intel.check(TEST_HOST)

    assert state["enabled"] is False
    assert state["count"] == 0
    assert match["matched"] is False


def test_an_unwritable_store_is_reported_instead_of_activated(intel, monkeypatch):
    def explode(path, payload):
        raise OSError("disk full")

    monkeypatch.setattr(threat_intel, "_atomic_write", explode)

    result = threat_intel.enable_test_mode(TEST_HOST)

    assert result["ok"] is False
    assert result["error"] == "storage_failed"
    assert threat_intel.test_mode_state()["enabled"] is False
    assert threat_intel.check(TEST_HOST)["matched"] is False


# ------------------------------------------------------------------ protocol


def test_test_mode_messages_are_validated():
    assert parse_message({"type": "test_mode_status", "id": "1"}).type == "test_mode_status"

    enable = parse_message({"type": "test_mode_enable", "id": "1", "host": TEST_HOST})
    assert enable.host == TEST_HOST

    disable = parse_message({"type": "test_mode_disable", "id": "1", "remove": True})
    assert disable.remove is True

    for bad in (
        {"type": "test_mode_enable", "id": "1", "host": "example.com", "url": "https://x.test"},
        {"type": "test_mode_disable", "id": "1", "remove": "yes"},
        {"type": "test_mode_enable", "id": "1", "host": "two words"},
    ):
        with pytest.raises(ProtocolError):
            parse_message(bad)


def test_native_host_answers_test_mode_messages(intel):
    enabled = native_host.handle({"type": "test_mode_enable", "id": "a"})
    assert enabled["ok"] is True
    assert enabled["payload"]["enabled"] is True

    status = native_host.handle({"type": "test_mode_status", "id": "b"})
    assert status["payload"]["enabled"] is True
    assert status["payload"]["indicators"] == [TEST_HOST]

    disabled = native_host.handle({"type": "test_mode_disable", "id": "c", "remove": True})
    assert disabled["ok"] is True
    assert disabled["payload"]["enabled"] is False
    assert disabled["payload"]["count"] == 0

    rejected = native_host.handle(
        {"type": "test_mode_enable", "id": "d", "host": "example.com"}
    )
    assert rejected["ok"] is False
    assert rejected["error"]["code"] == "invalid_test_host"


def test_engine_info_reports_test_mode_separately(intel):
    write_production(intel)
    threat_intel.enable_test_mode(TEST_HOST)

    info = engine_info()

    assert info["threat_intel"]["indicators"] == 1
    assert info["threat_intel"]["test_mode"]["enabled"] is True
    assert info["threat_intel"]["test_mode"]["count"] == 1
    assert info["threat_intel"]["test_mode"]["isolated"] is True
