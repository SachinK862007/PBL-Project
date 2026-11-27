"""End-to-end Security Test Lab run against the real service worker.

`tests/fixtures/service_worker_harness.cjs` imports the actual
`extension/background/service_worker.js` with fake Chrome APIs and calls the
same `sb:test*` messages the dashboard sends. That is the layer the previous
source-text checks could not reach: a handler that was never reached, a wrong
payload key or a check that passed without evidence all fail here.

Chrome itself is faked, so this does not prove that a real browser blocks the
navigation; it proves the extension's own flow and evidence rules.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HARNESS = ROOT / "tests" / "fixtures" / "service_worker_harness.cjs"
WORKER = ROOT / "extension" / "background" / "service_worker.js"


@pytest.fixture(scope="module")
def lab():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is not installed")

    completed = subprocess.run(
        [node, str(HARNESS), str(WORKER)],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


def _checks(run):
    return {check["id"]: check for check in run["checks"]}


def test_status_reports_real_diagnostics_and_is_off_by_default(lab):
    initial = lab["initial"]
    assert initial["ok"] is True
    assert initial["enabled"] is False
    assert initial["indicators"] == 0
    assert initial["testRules"] == 0
    assert initial["results"] == []

    diagnostics = initial["diagnostics"]
    assert diagnostics["extensionId"]
    assert diagnostics["navigationPermission"] is True
    assert diagnostics["nativePortOpen"] is True
    assert diagnostics["testRules"] == 0


def test_enable_turns_the_banner_data_on_with_one_indicator(lab):
    enable = lab["enable"]
    assert enable["ok"] is True
    assert enable["enabled"] is True
    assert enable["indicators"] == 1
    assert enable["engine"]["indicators"] == ["securebrowse-test.invalid"]
    # Enabling the test store must not install a Chrome rule.
    assert enable["testRules"] == 0
    assert lab["rulesAfterEnable"] == [1000, 1001, 20000]

    status = lab["statusAfterEnable"]
    assert status["enabled"] is True
    assert status["indicators"] == 1


def test_detection_run_uses_the_pipeline_verdict_and_passes(lab):
    run = lab["detection"]["run"]
    assert lab["detectionPassed"] is True
    assert lab["detectionAllPassed"] is True
    assert lab["detectionChecks"] == ["detection", "classification"]

    checks = _checks(run)
    assert checks["detection"]["passed"] is True
    assert checks["classification"]["passed"] is True
    assert lab["detectionClassification"] == "Blocked (blocked) — score 0"
    assert "Test Mode" in lab["detectionSource"]
    assert run["productionUnchanged"] is True
    assert run["productionIndicatorsBefore"] == run["productionIndicatorsAfter"]


def test_blocking_run_verifies_install_read_back_navigation_and_cleanup(lab):
    run = lab["blocking"]["run"]
    assert lab["blockingPassed"] is True
    assert lab["blockingAllPassed"] is True
    assert lab["blockingChecks"] == ["install", "readback", "navigation", "cleanup"]

    checks = _checks(run)
    assert "900001" in checks["install"]["detail"]
    assert "main_frame" in checks["install"]["detail"]
    assert "getDynamicRules()" in checks["readback"]["detail"]
    # The pass comes from a browser event, not from rule submission.
    assert lab["errorCode"] == "net::ERR_BLOCKED_BY_CLIENT"
    assert "ERR_BLOCKED_BY_CLIENT" in checks["navigation"]["detail"]
    assert "intact" in checks["cleanup"]["detail"]

    assert run["ruleId"] == 900001
    assert lab["testRulesAfterBlocking"] == 0
    # Cleanup restored the production rule set exactly.
    assert lab["rulesAfterBlocking"] == [1000, 1001, 20000]


def test_a_rejected_rule_fails_honestly_and_leaves_no_test_rule(lab):
    assert lab["rejectedPassed"] is False
    checks = {check["id"]: check for check in lab["rejectedChecks"]}
    assert checks["install"]["passed"] is False
    assert "Chrome rejected the temporary rule" in checks["install"]["detail"]
    assert checks["readback"]["passed"] is False
    assert checks["navigation"]["detail"].startswith("Not attempted")
    assert lab["rulesAfterRejected"] == [1000, 1001, 20000]


def test_remove_test_data_keeps_production_stores_and_rules(lab):
    removed = lab["remove"]
    assert removed["ok"] is True
    assert removed["enabled"] is False
    assert removed["indicators"] == 0
    assert removed["results"] == []
    assert removed["storeOk"] is True
    assert lab["removedResults"] == 0
    assert lab["rulesAfterRemove"] == [1000, 1001, 20000]

    assert "sb.testMode" not in lab["keysAfterRemove"]
    assert "sb.testResults" not in lab["keysAfterRemove"]
    assert lab["productionStores"]["settings"] == {
        "protectionEnabled": True,
        "storeHistory": True,
        "theme": "dark",
    }
    assert lab["productionStores"]["events"] == 1
    assert lab["productionStores"]["blocklist"] == 1
    assert lab["productionStores"]["threatRules"] == 1
