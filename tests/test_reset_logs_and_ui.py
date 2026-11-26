"""Reset-log behaviour and wiring checks for the blocking / threat-intel UI.

The storage harness runs the real `extension/lib/storage.js` against a fake
chrome.storage.local, so the reset, failure and race behaviour is executed
rather than inferred from source text. The remaining checks are static: they
fail if a control stops being connected to the message it claims to send.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
EXTENSION = ROOT / "extension"


def _read(relative: str) -> str:
    return (EXTENSION / relative).read_text(encoding="utf-8")


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is not installed")
def test_reset_logs_only_clears_the_event_store():
    completed = subprocess.run(
        [
            shutil.which("node"),
            str(ROOT / "tests" / "fixtures" / "storage_events_harness.cjs"),
            str(EXTENSION / "lib" / "storage.js"),
        ],
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)

    # Logs present → they are gone, and the store is genuinely empty.
    assert payload["populated"] == 3
    assert payload["cleared"]["ok"] is True
    assert payload["afterClear"] == 0

    # Nothing else was touched: blocklist, threat rules, account, settings.
    assert payload["otherData"]["blocklist"] == 1
    assert payload["otherData"]["threatRules"] == 1
    assert payload["otherData"]["lock"] is True
    assert payload["otherData"]["settings"] == {
        "storeHistory": True,
        "protectionEnabled": True,
        "theme": "dark",
    }

    # Logs empty → reset still succeeds and stays empty.
    assert payload["emptyReset"]["ok"] is True
    assert payload["afterEmptyReset"] == 0

    # An event created before the reset cannot reappear afterwards.
    assert payload["staleWrite"]["stored"] is False
    assert payload["staleWrite"]["reason"] == "cleared-by-reset"
    assert payload["afterStale"] == []

    # A storage failure is reported and deletes nothing.
    assert payload["failure"]["ok"] is False
    assert payload["failure"]["error"] == "storage-error"
    assert payload["afterFailure"] == payload["beforeFailure"] == ["fresh"]

    # A reset racing an in-flight write leaves no old entry behind.
    assert "race-old" not in payload["afterRace"]
    assert "e1" not in payload["afterRace"]
    assert "e2" not in payload["afterRace"]
    assert "e3" not in payload["afterRace"]

    # Normal logging resumes after a reset.
    assert payload["afterPostReset"] == ["post-reset"]


def test_reset_logs_button_is_wired_through_the_service_worker():
    details_html = _read("details/details.html")
    assert 'id="activity-reset-logs"' in details_html
    assert "Reset logs" in details_html
    # The old filter button is relabelled so it can no longer be mistaken for
    # a log deletion control.
    assert 'id="activity-reset">Clear filters' in details_html

    details_js = _read("details/details.js")
    assert "async function resetLogs()" in details_js
    assert "type: 'sb:resetEvents'" in details_js
    assert "$('activity-reset-logs').addEventListener('click', resetLogs)" in details_js
    assert "$('privacy-clear-history').addEventListener('click', resetLogs)" in details_js
    # The view is rebuilt from storage after the reset.
    assert "state.events = await getEvents()" in details_js
    assert "renderActivity();" in details_js
    assert "Security log cleared" in details_js
    # A confirmation dialog is required before anything is deleted.
    assert "openConfirm({" in details_js
    assert "Reset the security log?" in details_js
    # No direct store deletion from the page any more: one writer per store.
    assert "clearEvents" not in details_js

    worker = _read("background/service_worker.js")
    assert "case 'sb:resetEvents'" in worker
    assert "const cleared = await clearEvents()" in worker
    assert "channel: 'sb:events', reset: true" in worker
    assert "message?.channel === 'sb:events' && message.reset" in details_js


def test_block_control_has_real_states_and_verified_labels():
    popup_html = _read("popup/popup.html")
    for element in ("block-site", "unblock-site", "block-title", "block-scope", "block-spinner"):
        assert f'id="{element}"' in popup_html

    popup_js = _read("popup/popup.js")
    rendered = popup_html + popup_js
    for label in (
        "Block Website",
        "Unblock Website",
        "Updating Protection…",
        "Could Not Block",
        "Blocked",
    ):
        assert label in rendered, f"missing block state label {label}"
    # "Blocked" is only shown from the state the service worker verified.
    assert "block.status === 'blocked'" in popup_js
    assert "response.removable" in popup_js or "kind" in popup_js
    assert "Blocks <strong>" in popup_js and "subdomains" in popup_js

    css = _read("popup/popup.css")
    for rule in (".block-card", ".btn-block-site.is-error", ".btn-block-site.is-loading", ".spinner"):
        assert rule in css
    assert "focus-visible" in css
    # The oversized/neon treatment is gone.
    assert ".block-actions" not in css
    assert "neon" not in css.lower()


def test_dashboard_uses_the_same_terminology_and_real_rule_counts():
    details = _read("details/details.js")
    assert "Unblock Website" in details
    assert "Block Website" in details
    assert "Could Not Block" in details
    assert "Updating Protection…" in details
    assert "state.health?.rulesReady" in details
    # A blocked page is not counted as a scanned page.
    assert "event.action !== 'Blocked'" in details


def test_threat_intel_panel_reports_real_state_and_updates():
    html = _read("details/details.html")
    for element in (
        "threat-badge",
        "threat-status",
        "threat-indicators",
        "threat-updated",
        "threat-freshness",
        "threat-sources",
        "threat-attempt",
        "threat-rules",
        "threat-update",
        "threat-update-text",
        "threat-spinner",
    ):
        assert f'id="{element}"' in html, f"missing threat-intel control {element}"
    assert "Update Threat Intelligence" in html
    assert 'data-setting="threatFeedEnabled"' in html
    assert 'id="engine-heuristic"' in html
    assert 'id="engine-installed-rules"' in html

    js = _read("details/details.js")
    assert "type: 'sb:threatUpdate'" in js
    assert "type: 'sb:threatStatus'" in js
    # The button reports the real outcome and the last failure.
    assert "Threat intelligence updated" in js
    assert "errorNode.textContent = response?.message" in js
    assert "display_status" in js
    assert "stale" in js and "last_attempt" in js


def test_confirmed_threat_rules_are_installed_verified_and_not_overridable():
    worker = _read("background/service_worker.js")
    assert "async function ensureThreatRule" in worker
    assert "THREAT_RULE_BASE" in worker
    assert "priority: 2" in worker
    assert "rule_limit" in worker
    assert "confirmed_threat" in worker
    # Success is only reported after Chrome returns the rule.
    assert "function ensureThreatRule" in worker
    assert "getDynamicRules" in worker
    assert "installed: true" in worker
    # Confirmed threats outrank allowlists and overrides in both places.
    assert "case 'sb:grantOverride'" in worker
    assert "threat_intel?.matched" in worker
    assert "Confirmed threat-intelligence matches cannot be overridden." in worker
    assert "requestDomains" in worker
    assert "urlFilter" not in worker
    # The dataset is refreshed on a schedule, not per navigation.
    assert "'sb:threat'" in worker
    assert "needs_refresh" in worker
    assert "threatFeedEnabled === false" in worker
    # Feed updates never run while protection state is irrelevant to scanning:
    # detection itself remains local.
    assert "threatUpdate()" in worker


def test_search_labels_use_unified_results_with_freshness():
    source = _read("content/search_labels.js")
    assert "result.blocked" in source
    assert "LABELS[result.level]" in source
    assert "result.explanation?.summary" in source, "labels must use the engine's own explanation"
    assert "Assessed locally" in source, "labels must state how fresh an assessment is"


def test_warning_page_distinguishes_confirmed_threats():
    source = _read("warning/warning.js")
    assert "confirmedThreat" in source
    assert "threat_intel?.matched" in source
    assert "Confirmed threat" in source
    assert "LEVEL.BLOCKED" in source
