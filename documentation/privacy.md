# Privacy — implementation notes

The user-facing policy is [`/PRIVACY.md`](../PRIVACY.md). This page records *how*
the guarantees are enforced in code, so a reviewer can verify them.

## 1. "No data leaves the device" — how it is enforced

| Layer | Enforcement |
|---|---|
| Manifest | `content_security_policy.extension_pages` is `connect-src 'self'`; no `externally_connectable`; no remote scripts |
| Detection engine | No `socket`, `requests`, `httpx`, `aiohttp`, `urllib.request` or `http.client` import anywhere under `python_engine/` |
| Tests | `tests/test_privacy.py` scans the source for those imports and for external hosts, and fails the build if one appears |
| UI | No analytics, no telemetry, no third-party fonts or scripts — fonts are bundled `.woff2` files |

Verification command:

```powershell
.venv\Scripts\python.exe -m pytest tests\test_privacy.py -q
```

## 2. What the content script may read

`extension/content/page_analyzer.js` collects exactly these fields:

```
observed, has_password_field, has_login_form, has_payment_field,
external_form_action, external_form_host, cross_host_iframes,
hidden_iframes, form_count, iframe_count, right_click_blocked, countdown_timer
```

`external_form_host` is the **hostname** of a form's `action`, with any `/`, `@`
or `?` stripped — never a path or query. `python_engine/detector/page_signals.py`
re-sanitises the dictionary server-side and drops anything not on that list, so a
compromised content script cannot smuggle free text into the engine.

## 3. What the log may contain

`redact_for_storage()` removes the query string and fragment and truncates the
path to 120 characters before an event is created. The event schema has no field
for page text, headers, cookies or form values. A low-risk navigation is not
logged at all.

Example stored value for `https://example.com/login?token=SECRET#x`:

```
https://example.com/login
```

## 4. Credentials

The password and secret key are verified with WebCrypto **inside the warning
page**, an extension page. They are never placed in a `chrome.runtime.sendMessage` payload,
never posted to the native host, and never written to `sb.events`.

Stored material for each factor: `{salt, iterations, hash}` — a PBKDF2-SHA256
verifier only. Comparison is constant-time and length-independent.

## 5. Retention and deletion

- `retentionDays` (default 30) is applied on startup and on demand: events older
  than the window are removed.
- `LIMITS.maxEvents` (500) caps the log.
- **Delete all local data** clears `chrome.storage.local` entirely, including the
  lock. Nothing is retained elsewhere, because nothing ever left the device.

## 6. Audit checklist

- [ ] `.venv/`, `data/private/`, `data/raw/`, `.env*`, `*.key` are git-ignored
- [ ] `chrome.storage.sync` appears nowhere in `extension/`
- [ ] No `fetch(`/`XMLHttpRequest` in the service worker except
      `chrome.runtime.getURL(...)` for bundled JSON
- [ ] The exported JSON contains `redactedUrl`, not `url`
- [ ] The engine's result object omits the raw query string
