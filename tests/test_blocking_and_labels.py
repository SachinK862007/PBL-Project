"""Behavioural checks for search-result labels and real blocking.

The URL resolver is executed with Node against the same file the content script
loads, so Google's redirect format is tested as code rather than by reading it.
The remaining assertions are static wiring checks: they fail if the block action
stops being connected to declarativeNetRequest or loses its verification step.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

EXTENSION = Path(__file__).resolve().parent.parent / "extension"


def _read(relative: str) -> str:
    return (EXTENSION / relative).read_text(encoding="utf-8")


# --------------------------------------------------------------------- labels

RESOLUTION_CASES = [
    (
        "/url?q=https%3A%2F%2Fwww.python.org%2F&sa=U&ved=abc",
        "https://www.google.co.in/search?q=python",
        "https://www.python.org/",
    ),
    (
        "https://www.google.com/url?q=https://example.com/page%3Fa%3D1&sa=U",
        "https://www.google.com/search?q=example",
        "https://example.com/page?a=1",
    ),
    (
        "https://developer.mozilla.org/en-US/",
        "https://www.google.com/search?q=mdn",
        "https://developer.mozilla.org/en-US/",
    ),
    (
        "https://www.google.com/search?q=more+results",
        "https://www.google.com/search?q=example",
        None,
    ),
    ("https://accounts.google.com/ServiceLogin", "https://www.google.com/search?q=x", None),
    ("https://support.google.com/websearch", "https://www.google.com/search?q=x", None),
    ("https://www.google.com/url?q=%2Fsearch%3Fq%3Dloop", "https://www.google.com/search?q=x", None),
    ("#fragment", "https://www.google.com/search?q=x", None),
    ("javascript:void(0)", "https://www.google.com/search?q=x", None),
    (
        "/l/?uddg=https%3A%2F%2Fexample.org%2Fpath",
        "https://duckduckgo.com/?q=example",
        "https://example.org/path",
    ),
    (
        "https://www.bing.com/ck/a?u=a1aHR0cHM6Ly9leGFtcGxlLm5ldC8&ntb=1",
        "https://www.bing.com/search?q=example",
        "https://example.net/",
    ),
    ("http://example.com/plain", "https://www.google.com/search?q=x", "http://example.com/plain"),
]


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is not installed")
def test_google_result_urls_resolve_to_real_destinations(tmp_path):
    helper = EXTENSION / "lib" / "search_result_url.js"
    script = tmp_path / "resolve.cjs"
    script.write_text(
        "const helpers = require(process.argv[2]);\n"
        "const cases = JSON.parse(process.argv[3]);\n"
        "process.stdout.write(JSON.stringify(cases.map(([href, page]) => "
        "helpers.resolveDestination(href, page))));\n",
        encoding="utf-8",
    )

    completed = subprocess.run(
        [
            shutil.which("node"),
            str(script),
            str(helper),
            json.dumps([[href, page] for href, page, _ in RESOLUTION_CASES]),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == [expected for _, _, expected in RESOLUTION_CASES]


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is not installed")
@pytest.mark.parametrize("mode", ["on", "off"])
def test_search_label_script_labels_each_result_once(mode):
    harness = Path(__file__).resolve().parent / "fixtures" / "search_labels_dom.cjs"
    completed = subprocess.run(
        [
            shutil.which("node"),
            str(harness),
            str(EXTENSION / "lib" / "search_result_url.js"),
            str(EXTENSION / "content" / "search_labels.js"),
            mode,
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)

    if mode == "off":
        assert payload["firstRun"]["count"] == 0, "protection OFF must not label results"
        assert payload["firstRun"]["notice"] is not None
        assert "OFF" in payload["firstRun"]["notice"]["text"]
        return

    labels = payload["firstRun"]["labels"]
    assert payload["firstRun"]["count"] == 3, "one label per eligible result"
    assert [label["text"] for label in labels] == ["LOW RISK", "BLOCKED", "UNKNOWN"]
    assert all(label["level"] for label in labels)
    assert all(label["aria"] and "undefined" not in label["aria"] for label in labels)
    assert all("not" in label["aria"].lower() or "block" in label["aria"].lower() for label in labels)
    # A later page mutation re-runs the scan but must reuse the labels.
    assert payload["afterCount"] == 3


def test_manifest_runs_labels_on_google_regions_and_nothing_new():
    manifest = json.loads(_read("manifest.json"))
    search = next(
        entry for entry in manifest["content_scripts"] if "content/search_labels.js" in entry["js"]
    )
    assert search["js"][0] == "lib/search_result_url.js", "resolver must load before the label script"
    assert "https://*.google.com/*" in search["matches"]
    assert "https://*.google.co.in/*" in search["matches"]
    assert search["all_frames"] is False
    assert search["run_at"] == "document_idle"
    # No permission was widened for labels or blocking.
    assert set(manifest["permissions"]) == {
        "storage",
        "tabs",
        "nativeMessaging",
        "declarativeNetRequest",
        "alarms",
        "webNavigation",
        "downloads",
    }
    assert manifest["host_permissions"] == ["http://*/*", "https://*/*"]


def test_labels_use_real_results_dedupe_and_observe_dynamic_pages():
    source = _read("content/search_labels.js")
    assert "MutationObserver" in source
    assert "sb:searchResults" in source
    assert "request_url" in source
    assert "data-sb-label" in source
    assert "protectionEnabled" in source, "off state must be respected"
    assert "BLOCKED" in source and "MEDIUM RISK" in source and "UNKNOWN" in source
    # One label per result: an existing label is reused, never appended twice.
    assert "existingLabel" in source
    assert "appendChild(el)" in source and "insertAdjacentElement('afterend', el)" in source


# -------------------------------------------------------------------- blocking

def test_block_action_is_wired_to_dnr_and_verified():
    source = _read("background/service_worker.js")
    for message in ("sb:blockSite", "sb:unblockSite", "sb:getBlocklist", "sb:isBlocked"):
        assert f"case '{message}'" in source, f"missing handler {message}"
    # The rule is added to the same dynamic rule set the browser enforces.
    assert "chrome.declarativeNetRequest.updateDynamicRules" in source
    assert "chrome.declarativeNetRequest.getDynamicRules" in source
    # Success is only returned after Chrome reports the rule.
    assert "rule_not_installed" in source
    assert "removeUserBlock(host)" in source, "a rejected rule must be rolled back"
    # User blocks merge with the bundled list and stay domain-scoped.
    assert "loadMergedBlocklist" in source
    assert "addUserBlock" in source and "getUserBlocklist" in source
    assert "requestDomains" in source
    assert "urlFilter" not in source


def test_block_policy_is_shared_by_popup_and_search_labels():
    source = _read("background/service_worker.js")
    assert "function applyBlockPolicy" in source
    assert source.count("applyBlockPolicy(") >= 5
    assert "paused: true" in source, "search labels must stop when protection is off"


def test_blocking_controls_exist_in_the_ui():
    popup = _read("popup/popup.html")
    assert 'id="block-site"' in popup and 'id="unblock-site"' in popup
    details = _read("details/details.html")
    assert 'id="blocklist-rules"' in details
    js = _read("details/details.js")
    assert "sb:unblockSite" in js and "sb:blockSite" in js


def test_override_grants_are_tab_scoped_and_single_use():
    storage = _read("lib/storage.js")
    worker = _read("background/service_worker.js")
    assert "export async function consumeOverride(key, tabId)" in storage
    assert "grant.tabId !== tabId" in storage
    assert "consumeOverride(cacheKeyFor(details.url), details.tabId)" in worker
    assert "tabId: payload.tabId" in worker


# ------------------------------------------------------------ connection vs risk

def test_http_is_not_malicious_and_https_is_not_a_guarantee():
    from python_engine.detector.engine import analyze_url

    plain = analyze_url("http://example.com/")
    encrypted = analyze_url("https://example.com/")
    lookalike = analyze_url("https://paypa1-verify.test/login")

    # Missing HTTPS is a connection observation, never a verdict on its own.
    assert plain["level"] == "low"
    finding_labels = [finding["label"] for finding in plain["heuristics"]["findings"]]
    assert "No HTTPS" in finding_labels

    # HTTPS does not make a site safe: strong indicators still reach High Risk.
    assert encrypted["scheme"] == "https"
    assert "not a verdict" in encrypted["explanation"]["summary"].lower()
    assert lookalike["scheme"] == "https"
    assert lookalike["level"] == "high"


# --------------------------------------------------------------------- engine

def test_batch_results_keep_their_input_position_after_sorting():
    from python_engine import native_host

    response = native_host.handle(
        {
            "type": "analyze_batch",
            "id": "labels-1",
            "urls": ["https://paypa1-verify.test/login", "https://wikipedia.org/"],
        }
    )
    assert response["ok"] is True
    results = response["payload"]["results"]
    assert sorted(item["request_index"] for item in results) == [0, 1]
    # Sorted by risk: the low-risk result is the second input, and says so.
    assert results[0]["level"] == "low"
    assert results[0]["request_index"] == 1
