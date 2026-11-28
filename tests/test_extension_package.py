"""Static validation of the Chrome extension package.

These checks catch the failures a browser would otherwise report at load time:
missing files, a broken manifest, a badge that cannot be set, or a popup that
does not expose the required three tabs.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

EXTENSION = Path(__file__).resolve().parent.parent / "extension"

REQUIRED_PERMISSIONS = {
    "storage",
    "tabs",
    "nativeMessaging",
    "declarativeNetRequest",
    "alarms",
    "webNavigation",
    "downloads",
}


@pytest.fixture(scope="module")
def manifest() -> dict:
    return json.loads((EXTENSION / "manifest.json").read_text(encoding="utf-8"))


def test_manifest_is_mv3(manifest):
    assert manifest["manifest_version"] == 3
    assert manifest["name"] == "SecureBrowse"
    assert re.fullmatch(r"\d+\.\d+\.\d+", manifest["version"])
    assert manifest["background"]["type"] == "module"


def test_manifest_has_no_default_locale_without_locales(manifest):
    if "default_locale" in manifest:
        assert (EXTENSION / "_locales").is_dir(), "default_locale requires _locales/"
    else:
        assert "default_locale" not in manifest


def test_all_required_permissions_declared(manifest):
    assert REQUIRED_PERMISSIONS.issubset(set(manifest["permissions"]))


def test_action_wires_toolbar_icon_and_popup(manifest):
    action = manifest["action"]
    assert action["default_popup"] == "popup/popup.html"
    assert set(action["default_icon"]) == {"16", "32", "48", "128"}
    for path in action["default_icon"].values():
        assert (EXTENSION / path).is_file(), path


def test_icon_files_are_real_pngs(manifest):
    for path in manifest["icons"].values():
        data = (EXTENSION / path).read_bytes()
        assert data[:8] == b"\x89PNG\r\n\x1a\n", f"{path} is not a PNG"


@pytest.mark.parametrize(
    "relative",
    [
        "popup/popup.html",
        "popup/popup.css",
        "popup/popup.js",
        "details/details.html",
        "details/details.css",
        "details/details.js",
        "warning/warning.html",
        "warning/warning.css",
        "warning/warning.js",
        "background/service_worker.js",
        "content/page_analyzer.js",
        "content/search_labels.js",
        "lib/constants.js",
        "lib/storage.js",
        "lib/lock.js",
        "lib/native.js",
        "lib/url.js",
        "lib/theme.js",
        "assets/theme.css",
        "data/local_blocklist.json",
        "data/local_allowlist.json",
        "assets/fonts/DMSans.woff2",
        "assets/fonts/SpaceGrotesk.woff2",
        "assets/fonts/GeistMono.woff2",
    ],
)
def test_required_file_present(relative):
    assert (EXTENSION / relative).is_file(), relative


def test_content_scripts_declared(manifest):
    scripts = manifest["content_scripts"]
    declared = [js for entry in scripts for js in entry["js"]]
    assert "content/page_analyzer.js" in declared
    assert "content/search_labels.js" in declared
    search = next(
        entry for entry in scripts if any("search_labels.js" in js for js in entry["js"])
    )
    assert any("google" in pattern for pattern in search["matches"])
    # The analyzer must run on ordinary http/https pages.
    analyzer = next(
        entry for entry in scripts if any("page_analyzer.js" in js for js in entry["js"])
    )
    assert "http://*/*" in analyzer["matches"] and "https://*/*" in analyzer["matches"]


def test_popup_is_compact_with_three_counters_and_navigation():
    html = (EXTENSION / "popup" / "popup.html").read_text(encoding="utf-8")
    # One compact view: three genuine counters, the blocked one clickable.
    assert 'id="stat-scans"' in html
    assert 'id="stat-cautions"' in html
    assert 'id="stat-blocked"' in html
    assert 'id="stat-blocked-value"' in html
    assert 'id="protection-switch"' in html
    for element in ("open-details", "open-scanner", "open-activity"):
        assert f'id="{element}"' in html
    # The dashboard opens as a real tab, never inside the popup.
    assert "details/details.html" not in html


def test_badge_colours_defined_for_every_level():
    source = (EXTENSION / "lib" / "constants.js").read_text(encoding="utf-8")
    for level in ("low", "caution", "high", "unavailable"):
        assert f"{level}:" in source
    assert "LEVEL.BADGE" in source.replace("LEVEL_BADGE", "LEVEL_BADGE") or "LEVEL_BADGE" in source


def test_service_worker_sets_badge_and_reuses_action_api():
    source = (EXTENSION / "background" / "service_worker.js").read_text(encoding="utf-8")
    assert "chrome.action.setBadgeText" in source
    assert "chrome.action.setBadgeBackgroundColor" in source
    assert "declarativeNetRequest.updateDynamicRules" in source
    assert "requestDomains" in source


def test_warning_page_requires_password_and_secret_key():
    source = (EXTENSION / "warning" / "warning.js").read_text(encoding="utf-8")
    assert "verifyCredentials" in source
    assert 'id="w-secret"' in source or "w-secret" in source
    assert "blocklisted" in source
    assert "sb:overrideDenied" in source
    html = (EXTENSION / "warning" / "warning.html").read_text(encoding="utf-8")
    assert "SecureBrowse Security Warning" in html
    # Exactly the three requested actions.
    assert "Back to Search Page" in html
    assert "Continue Anyway" in html
    assert "Back to SecureBrowse" in html


def test_details_page_has_sidebar_sections_and_secret_key_account():
    html = (EXTENSION / "details" / "details.html").read_text(encoding="utf-8")
    # Sidebar navigation: the theme shortcut and Settings live in the footer,
    # so Appearance and a separate Settings nav entry are not duplicated.
    for section in (
        "overview",
        "blocked",
        "scanner",
        "activity",
        "engine",
        "account",
        "privacy",
        "about",
    ):
        assert f'data-section="{section}"' in html
        assert f'data-panel="{section}"' in html
    assert 'data-panel="settings"' in html
    assert 'data-section="settings"' not in html
    assert 'data-panel="appearance"' not in html
    assert 'id="sidebar-theme"' in html
    # One large master protection control, not two switches for the same thing.
    assert html.count('id="overview-protection-switch"') == 1
    assert 'id="protection-switch"' not in html
    for element in ("acct-username", "acct-password", "acct-secret", "acct-secret-2", "acct-create"):
        assert f'id="{element}"' in html
    for form in ("username", "password", "secret"):
        assert f'data-account-form="{form}"' in html
    assert 'data-account-form="reset"' not in html
    assert 'id="account-remove"' in html
    js = (EXTENSION / "details" / "details.js").read_text(encoding="utf-8")
    for symbol in ("createLock", "changePassword", "changeSecretKey", "changeUsername"):
        assert symbol in js
    assert "resetAccount" not in js


def test_production_lists_ship_no_sample_entries():
    """Phase 2: sample indicators live only in tests/fixtures/data."""
    blocklist = json.loads((EXTENSION / "data" / "local_blocklist.json").read_text(encoding="utf-8"))
    allowlist = json.loads((EXTENSION / "data" / "local_allowlist.json").read_text(encoding="utf-8"))
    assert blocklist["blocklist"] == []
    assert allowlist["allowlist"] == []


def test_lock_requires_current_password_before_change():
    source = (EXTENSION / "lib" / "lock.js").read_text(encoding="utf-8")
    assert "export async function changePassword" in source
    assert "checkPasswordAgainst(record, currentPassword)" in source
    assert source.count("checkPasswordAgainst(record, currentPassword)") >= 3


def test_extension_pages_load_no_remote_assets():
    """Every loaded asset must be local. Sample URLs in text/attributes are fine."""
    remote_asset = re.compile(
        r"<(script|link|img|iframe|source)[^>]*\b(?:src|href)\s*=\s*[\"']?(?:https?:)?//",
        re.IGNORECASE,
    )
    insecure_asset = re.compile(
        r"<(script|link|img|iframe|source)[^>]*\b(?:src|href)\s*=\s*[\"']http://",
        re.IGNORECASE,
    )
    for path in EXTENSION.rglob("*.html"):
        html = path.read_text(encoding="utf-8")
        assert not remote_asset.search(html), f"remote asset loaded in {path.name}"
        assert not insecure_asset.search(html), f"insecure asset in {path.name}"
        assert "<script>" not in html, f"inline script in {path.name}"


def test_declarative_net_request_rules_are_host_scoped():
    source = (EXTENSION / "background" / "service_worker.js").read_text(encoding="utf-8")
    assert "urlFilter" not in source, "substring matching must not be used for blocking"
    assert "resourceTypes: ['main_frame', 'sub_frame']" in source


def test_no_inline_scripts_in_extension_pages():
    for path in EXTENSION.rglob("*.html"):
        html = path.read_text(encoding="utf-8")
        assert "<script>" not in html, f"inline script in {path.name} (blocked by MV3 CSP)"
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), path.name
