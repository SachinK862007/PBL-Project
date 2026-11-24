"""Static wiring checks for the extension UI.

Chrome cannot be driven from the test environment, so these tests catch the two
failure modes that would otherwise only show up as a silent dead button:

1. a script looks up an element id that its HTML does not define;
2. a page sends a message type the service worker never handles.
"""

from __future__ import annotations

import json
import re

from conftest import ROOT

EXTENSION = ROOT / "extension"

PAGES = [
    ("popup/popup.js", "popup/popup.html"),
    ("details/details.js", "details/details.html"),
    ("warning/warning.js", "warning/warning.html"),
]


def _ids_in_html(html: str) -> set[str]:
    return set(re.findall(r'\bid="([^"]+)"', html))


def _ids_looked_up(js: str) -> set[str]:
    return set(re.findall(r"getElementById\(\s*['\"]([^'\"]+)['\"]\s*\)", js))


def test_every_looked_up_id_exists_in_its_page():
    problems = []
    for js_rel, html_rel in PAGES:
        js = (EXTENSION / js_rel).read_text(encoding="utf-8")
        html = (EXTENSION / html_rel).read_text(encoding="utf-8")
        ids = _ids_in_html(html)
        missing = sorted(_ids_looked_up(js) - ids)
        if missing:
            problems.append(f"{js_rel} -> missing ids in {html_rel}: {missing}")
    assert problems == [], problems


def test_no_duplicate_element_ids():
    for _, html_rel in PAGES:
        html = (EXTENSION / html_rel).read_text(encoding="utf-8")
        found = re.findall(r'\bid="([^"]+)"', html)
        duplicates = {value for value in found if found.count(value) > 1}
        assert duplicates == set(), f"{html_rel} has duplicate ids: {duplicates}"


def _service_worker_messages() -> set[str]:
    source = (EXTENSION / "background" / "service_worker.js").read_text(encoding="utf-8")
    return set(re.findall(r"['\"](sb:[a-zA-Z]+)['\"]", source))


def _sent_messages() -> dict[str, set[str]]:
    sent: dict[str, set[str]] = {}
    for path in EXTENSION.rglob("*.js"):
        if path.parent.name == "background":
            continue
        source = path.read_text(encoding="utf-8")
        found = set(re.findall(r"type:\s*['\"](sb:[a-zA-Z]+)['\"]", source))
        # content scripts post through a helper that takes the type as an argument
        found |= set(re.findall(r"send\(\s*['\"](sb:[a-zA-Z]+)['\"]", source))
        if found:
            sent[str(path.relative_to(EXTENSION))] = found
    return sent


def test_every_sent_message_type_is_handled():
    handled = _service_worker_messages()
    assert handled, "no message types found in the service worker"
    unhandled = {
        where: sorted(types - handled) for where, types in _sent_messages().items() if types - handled
    }
    assert unhandled == {}, f"sent but not handled: {unhandled}"


def test_service_worker_handles_core_actions():
    handled = _service_worker_messages()
    for required in (
        "sb:getState",
        "sb:scan",
        "sb:analyzeLink",
        "sb:setProtection",
        "sb:events",
        "sb:grantOverride",
        "sb:backToSafety",
        "sb:pageSignals",
        "sb:health",
    ):
        assert required in handled, f"missing handler for {required}"


def test_manifest_assets_exist_on_disk():
    manifest = json.loads((EXTENSION / "manifest.json").read_text(encoding="utf-8"))
    referenced = []
    referenced += manifest.get("background", {}).get("service_worker", "").split()
    for entry in manifest.get("content_scripts", []):
        referenced += entry.get("js", [])
        referenced += entry.get("css", [])
    referenced += [icon for icon in manifest.get("icons", {}).values()]
    referenced += list(manifest.get("action", {}).get("default_icon", {}).values())
    referenced += [manifest["action"].get("default_popup", "")]
    referenced += [manifest.get("options_page", "") or ""]

    missing = [rel for rel in referenced if rel and not (EXTENSION / rel).is_file()]
    assert missing == [], f"manifest references missing files: {missing}"


def test_web_accessible_resources_exist():
    manifest = json.loads((EXTENSION / "manifest.json").read_text(encoding="utf-8"))
    for entry in manifest.get("web_accessible_resources", []):
        for rel in entry.get("resources", []):
            if not rel.startswith("assets/"):
                continue
            if "*" in rel:
                # Manifest entries may be globs, e.g. assets/icons/*.png
                assert any(EXTENSION.glob(rel)), f"WAR glob {rel} matches nothing"
            else:
                assert (EXTENSION / rel).is_file(), f"missing WAR asset {rel}"


def test_full_details_opens_as_a_page_not_in_the_popup():
    """The spec requires Full Details in its own tab, not inside the 380px popup."""
    popup_js = (EXTENSION / "popup" / "popup.js").read_text(encoding="utf-8")
    assert "openDetailsPage" in popup_js or "tabs.create" in popup_js
    assert "details/details.html" in popup_js
    popup_html = (EXTENSION / "popup" / "popup.html").read_text(encoding="utf-8")
    assert "details/details.html" not in popup_html, "popup must open Details as a tab"
    manifest = json.loads((EXTENSION / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["action"]["default_popup"] == "popup/popup.html"
