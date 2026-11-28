"""Sanitises DOM observations reported by the extension's content script.

The content script is the only place that touches page structure, and it sends
booleans and small counts — never page text, form values, cookies or URLs with
query strings. This module enforces that contract on the Python side too: any
unexpected field, wrong type or oversized value is dropped rather than trusted.
"""

from __future__ import annotations

from typing import Any

MAX_SIGNAL_FIELDS = 24
MAX_HOST_LENGTH = 253

_BOOL_FIELDS = (
    "observed",
    "has_password_field",
    "has_login_form",
    "has_payment_field",
    "external_form_action",
    "right_click_blocked",
    "countdown_timer",
)

_INT_FIELDS = {
    "cross_host_iframes": 50,
    "hidden_iframes": 50,
    "form_count": 50,
    "iframe_count": 50,
}

_STR_FIELDS = {"external_form_host": MAX_HOST_LENGTH, "page_title_hash": 32}


def sanitize(page_signals: dict[str, Any] | None) -> dict[str, Any]:
    """Return a bounded, typed copy of the supplied page signals."""
    if not isinstance(page_signals, dict):
        return {"observed": False}
    if len(page_signals) > MAX_SIGNAL_FIELDS:
        return {"observed": False}

    clean: dict[str, Any] = {}
    for field in _BOOL_FIELDS:
        value = page_signals.get(field)
        if isinstance(value, bool):
            clean[field] = value
    for field, maximum in _INT_FIELDS.items():
        value = page_signals.get(field)
        if isinstance(value, int) and not isinstance(value, bool):
            clean[field] = max(0, min(maximum, value))
    for field, maximum in _STR_FIELDS.items():
        value = page_signals.get(field)
        if isinstance(value, str):
            text = value.strip().lower()[:maximum]
            # A host only: no scheme, path, query or credentials may survive.
            if "/" in text or "@" in text or "?" in text:
                continue
            if text:
                clean[field] = text

    clean.setdefault("observed", False)
    return clean


def describe(signals: dict[str, Any]) -> list[str]:
    """Short human descriptions of the collected page signals."""
    notes: list[str] = []
    if not signals.get("observed"):
        return notes
    if signals.get("has_password_field"):
        notes.append("A password field is present on the page.")
    if signals.get("has_login_form"):
        notes.append("A login form is present on the page.")
    if signals.get("has_payment_field"):
        notes.append("Card/payment fields are present on the page.")
    if signals.get("external_form_action"):
        host = signals.get("external_form_host") or "an unrelated host"
        notes.append(f"A form submits to {host}.")
    if signals.get("cross_host_iframes"):
        notes.append(f"{signals['cross_host_iframes']} frame(s) load content from other hosts.")
    if signals.get("hidden_iframes"):
        notes.append(f"{signals['hidden_iframes']} hidden frame(s) were found.")
    if signals.get("right_click_blocked"):
        notes.append("The page blocks the right-click menu.")
    if signals.get("countdown_timer"):
        notes.append("An urgency countdown is displayed.")
    return notes
