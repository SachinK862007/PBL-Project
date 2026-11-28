"""Security Test Lab UI wiring, rule verification and storage isolation.

The Node harness runs the real `lib/test_mode.js` and `lib/storage.js` against a
fake chrome.declarativeNetRequest and chrome.storage.local. The static checks
guard the two failures a screenshot cannot catch: a control wired to nothing, and
a PASS badge that is not derived from a verified value.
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


@pytest.fixture(scope="module")
def harness():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is not installed")

    completed = subprocess.run(
        [
            node,
            str(ROOT / "tests" / "fixtures" / "test_mode_harness.cjs"),
            str(EXTENSION / "lib" / "test_mode.js"),
            str(EXTENSION / "lib" / "storage.js"),
        ],
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


# ------------------------------------------------------------- rule behaviour


def test_temporary_rule_is_main_frame_only_and_in_its_own_range(harness):
    assert harness["ruleInTestRange"] is True
    assert harness["mainFrameOnly"] is True
    assert harness["blocksReservedHost"] is True
    assert harness["rule"]["condition"]["requestDomains"] == ["securebrowse-test.invalid"]
    assert harness["rule"]["id"] >= 900000
    # Production ids start at 1000 and 20000; the test range cannot collide.
    assert harness["rule"]["id"] not in (1000, 20000)


def test_temporary_rule_refuses_real_hosts_and_production_ids(harness):
    assert harness["rejectsProductionHost"] is True
    assert harness["rejectsProductionId"] is True
    assert harness["subdomainsAreTestHosts"] is True


def test_rule_installation_and_read_back_are_verified(harness):
    assert harness["install"]["ok"] is True
    assert harness["readBack"]["present"] is True
    assert harness["readBack"]["matches"] is True
    assert harness["idsAfterInstall"] == [1000, harness["rule"]["id"]]

    # A rejected update is reported, and no rule is claimed.
    assert harness["installFailure"]["ok"] is False
    assert "rejected" in harness["installFailure"]["error"]
    assert harness["readBackAfterFailure"]["present"] is False
    assert harness["readBackAfterFailure"]["matches"] is False

    # Present but wrong condition is not a pass.
    assert harness["mismatchedReadBack"]["present"] is True
    assert harness["mismatchedReadBack"]["matches"] is False


def test_cleanup_removes_only_the_temporary_rule(harness):
    assert harness["remove"]["ok"] is True
    assert harness["idsAfterRemove"] == [1000]


def test_restart_recovery_clears_test_rules_and_keeps_production_rules(harness):
    assert harness["recovery"]["remaining"] == 0
    assert harness["recoveryIds"] == [1000, 20000]
    assert harness["emptyRecovery"]["removed"] == 0
    assert harness["emptyRecoveryIds"] == [1000]


def test_navigation_blocking_is_only_passed_for_a_real_block(harness):
    blocked = harness["classify"]["blocked"]
    assert blocked["blocked"] is True
    assert blocked["outcome"] == "blocked"
    assert blocked["errorCode"] == "net::ERR_BLOCKED_BY_CLIENT"

    # `.invalid` never resolves, so a DNS error proves the rule did NOT apply.
    resolved = harness["classify"]["resolved"]
    assert resolved["blocked"] is False
    assert "did not apply" in resolved["detail"]

    assert harness["classify"]["completed"]["blocked"] is False
    assert harness["classify"]["timeout"]["blocked"] is False
    assert "could not be verified" in harness["classify"]["timeout"]["detail"]


# -------------------------------------------------------------- key isolation


def test_test_mode_defaults_off_and_uses_separate_storage_keys(harness):
    assert harness["defaultMode"]["enabled"] is False
    assert harness["storedMode"]["enabled"] is True
    assert harness["resultsAfterAdd"] == ["run-1"]
    assert "sb.testMode" in harness["keysWithTestData"]
    assert "sb.testResults" in harness["keysWithTestData"]


def test_removing_test_data_keeps_every_production_store(harness):
    assert harness["cleared"]["ok"] is True
    assert harness["modeAfterClear"]["enabled"] is False
    assert harness["resultsAfterClear"] == []
    assert "sb.testMode" not in harness["keysAfterClear"]
    assert "sb.testResults" not in harness["keysAfterClear"]

    assert harness["otherData"] == {
        "settings": {"protectionEnabled": True, "storeHistory": True, "theme": "dark"},
        "events": 1,
        "blocklist": 1,
        "threatRules": 1,
        "lock": True,
    }


def test_clearing_results_only_deletes_test_results(harness):
    assert harness["clearResults"]["ok"] is True
    assert harness["resultsAfterClearOnly"] == []
    assert "sb.events" in harness["keysAfterClear"]


# ------------------------------------------------------------------ wiring


def test_dashboard_has_the_security_test_lab_controls():
    html = _read("details/details.html")

    for element in (
        "test-mode-banner",
        "test-status-badge",
        "test-mode-state",
        "test-indicator-count",
        "test-rule-count",
        "test-engine-state",
        "test-last-run",
        "test-toggle",
        "test-run-detection",
        "test-run-blocking",
        "test-clear-results",
        "test-remove-data",
        "test-results",
        "test-results-empty",
        "test-error",
        "test-progress",
        "test-progress-text",
        "test-diag-badge",
        "test-diag-sw",
        "test-diag-host",
        "test-diag-permission",
        "test-diag-rules",
        "test-diag-extension",
        "test-diag-note",
    ):
        assert f'id="{element}"' in html, f"missing test-lab control {element}"

    assert "Security Test Lab" in html
    assert "TEST MODE ACTIVE" in html
    assert "securebrowse-test.invalid" in html
    # The buttons the specification names.
    for label in (
        "Enable Test Mode",
        "Run Detection Test",
        "Run Blocking Test",
        "Remove Test Data",
        "Clear Test Results",
    ):
        assert label in html, f"missing button label {label}"

    js = _read("details/details.js")
    assert "testlab: ['Security Test Lab'" in js
    for message in (
        "sb:testStatus",
        "sb:testEnable",
        "sb:testDisable",
        "sb:testRunDetection",
        "sb:testRunBlocking",
        "sb:testRemoveData",
        "sb:testClearResults",
    ):
        assert message in js, f"dashboard never sends {message}"

    assert "$('test-toggle').addEventListener('click', toggleTestMode)" in js
    assert "$('test-run-detection').addEventListener('click', () => runLabTest('detection'))" in js
    assert "$('test-run-blocking').addEventListener('click', () => runLabTest('blocking'))" in js
    assert "$('test-remove-data').addEventListener('click', removeTestData)" in js
    assert "$('test-clear-results').addEventListener('click', clearTestResults)" in js
    # Timestamps and both result kinds are rendered.
    assert "formatDateTime(run" in js
    assert "Risk classification:" in js
    assert "Detection reason:" in js
    assert "Temporary rule:" in js

    # A failed message must show the real reason, not an empty toast.
    assert "chrome.runtime.lastError" in js
    assert "Could not reach the extension background" in js
    assert "unknown_message_type" in js
    assert "renderTestDiagnostics" in js
    assert "setTestProgress" in js


def test_native_timeouts_cover_the_packaged_host_cold_start():
    # Measured on this machine: the packaged one-file host took ~22-28 s to
    # answer its first ping. A 3 s budget made the first Enable/Run always fail.
    constants = _read("lib/constants.js")
    assert "testModeTimeoutMs: 30000" in constants
    assert "testAnalysisTimeoutMs: 30000" in constants

    native = _read("lib/native.js")
    assert "return request(MESSAGE.TEST_MODE_STATUS, {}, LIMITS.testModeTimeoutMs);" in native
    assert "return request(MESSAGE.TEST_MODE_ENABLE, host ? { host } : {}, LIMITS.testModeTimeoutMs);" in native
    assert "export function isConnected()" in native
    assert "analyzeUrl(url, pageSignals, timeoutMs = LIMITS.scanTimeoutMs)" in native

    worker = _read("background/service_worker.js")
    assert "analyzeUrl(url, undefined, LIMITS.testAnalysisTimeoutMs)" in worker
    assert "function nativeFailureMessage(" in worker
    assert "function collectTestLabDiagnostics(" in worker
    assert "navigationPermission: permission" in worker
    assert "console.error('[SecureBrowse] message failed'" in worker


def test_service_worker_handles_every_test_lab_message():
    worker = _read("background/service_worker.js")
    for case in (
        "case 'sb:testStatus'",
        "case 'sb:testEnable'",
        "case 'sb:testDisable'",
        "case 'sb:testRunDetection'",
        "case 'sb:testRunBlocking'",
        "case 'sb:testRemoveData'",
        "case 'sb:testClearResults'",
    ):
        assert case in worker, f"missing handler {case}"


def test_pass_badges_are_derived_from_verified_values():
    worker = _read("background/service_worker.js")

    # Detection: the real pipeline result decides.
    assert "result.level === LEVEL.BLOCKED" in worker
    assert "intel.source === TEST_MODE.SOURCE" in worker
    assert "intel.test_mode === true" in worker
    assert "result.risk?.confirmed_threat === true" in worker

    # Blocking: install acceptance, read-back, a real navigation event, cleanup.
    assert "const install = await installTestRule(" in worker
    assert "const readBack = install.ok" in worker
    assert "readBack.matches === true" in worker
    assert "navigation.blocked === true" in worker
    assert "const productionAfter = await captureProductionRules();" in worker
    assert "missing.length === 0" in worker
    assert "observeTestNavigation(details)" in worker
    assert "chrome.webNavigation.onCompleted.addListener" in worker
    assert "net::ERR_BLOCKED_BY_CLIENT" in worker
    # The old failure mode: treating a submitted rule as success is absent.
    assert "testCheck('navigation', true" not in worker


def test_test_indicators_never_reach_production_rules_or_logs():
    worker = _read("background/service_worker.js")

    # A dedicated guard inside the production rule installer.
    assert "if (isTestHost(value))" in worker
    assert "never installed as production blocking rules" in worker
    # Test verdicts never trigger the warning page or a security event.
    assert "if (result.threat_intel?.test_mode) return;" in worker
    # Temporary verdicts are never cached and become stale after a reset.
    assert "async function putCacheSafely" in worker
    assert "result?.threat_intel?.source === TEST_MODE.SOURCE" in worker
    # The reserved host never enters the user blocklist path.
    assert "if (!currentSettings.protectionEnabled)" in worker
    assert "addUserBlock({" in worker
    assert "addUserBlock({\n          host: TEST_HOST" not in worker


def test_restart_recovery_and_removal_are_wired():
    worker = _read("background/service_worker.js")

    assert "async function startupTestReset()" in worker
    assert "await testModeDisable(true);" in worker
    assert "await clearTestData();" in worker
    assert "startupTestReset().finally(() => bootstrap())" in worker
    assert "async function clearLeftoverTestRules()" in worker
    assert "await clearLeftoverTestRules();" in worker
    # Remove Test Data deletes the rules before the keys.
    assert "const cleanup = await cleanupTemporaryRules();" in worker
    assert "rulesRemoved: cleanup.removed" in worker

    # The destructive action asks first.
    assert "Remove all Security Test Lab data?" in _read("details/details.js")
    assert 'id="test-remove-data"' in _read("details/details.html")
