# Architecture

## 1. Shape of the system

```text
┌──────────────────────────── Chrome ────────────────────────────┐
│                                                                │
│  page_analyzer.js ──┐                                          │
│  (structure only)   │   chrome.runtime.sendMessage             │
│  search_labels.js ──┼──────────────┐                           │
│                     │              ▼                           │
│  popup/  ───────────┼──────► service_worker.js                 │
│  details/ ──────────┤              │  ▲                        │
│  warning/ ──────────┘              │  │ badge, DNR, storage    │
│                                    │  ▼                        │
│                          chrome.storage.local                  │
│                                    │                           │
└────────────────────────────────────┼───────────────────────────┘
                                     │ chrome.runtime.connectNative
                                     │ (OS pipe — not a socket)
┌────────────────────────────────────▼───────────────────────────┐
│ python_engine/native_host.py  →  detector/engine.py            │
│   url_validator → normalizer → feature_extractor               │
│      → heuristic_engine (22 rules)                             │
│      → brand_detector (bundled list, edit distance)            │
│      → threat_intel (local dataset lookup, no network here)    │
│      → blocklist (exact host / registrable domain)             │
│      → ml_detector (Random Forest, SHA-256 verified)           │
│      → risk_scorer → explanation_engine                        │
└────────────────────────────────────────────────────────────────┘
```

**This analysis path makes no network request.** The only network traffic in the
product is the browser's own navigation and the scheduled download of public
threat-feed files by `threat_intel.py` (Phishing Army + OpenPhish). That download
sends no visited URL, page content or search query, and can be disabled in
Settings.

## 2. Why two processes

Chrome extensions cannot run Python. Native Messaging is the supported bridge: an
OS-level pipe where each message is a 4-byte little-endian length followed by
UTF-8 JSON, with stdout reserved for protocol frames and stderr for diagnostics.

The port is held open (`connectNative` once, reused) so the host process stays
warm. First-connect cost is ~200–400 ms (interpreter start); subsequent scans
return in single-digit milliseconds.

## 3. Protection mechanisms (they are different things)

| Mechanism | Timing | Coverage |
|---|---|---|
| `declarativeNetRequest` dynamic rules | **Before the request** | Domains in `extension/data/local_blocklist.json` only |
| Post-navigation assessment | Immediately after `tabs.onUpdated` | Everything else |
| Link interception (content script) | Before a user-initiated click navigates | Clicked links when `interceptLinks` is on |

Chrome provides no pre-request hook for arbitrary navigations. The project does
**not** claim unknown phishing pages are blocked before they load. When a click is
intercepted, it is paused for at most 900 ms; if the engine does not answer, the
navigation proceeds rather than trapping the user.

## 4. Data flow for one navigation

1. `tabs.onUpdated` fires → service worker calls `analyzeTab`.
2. Protection off or a restricted scheme → badge cleared, nothing stored.
3. Fresh cache hit (< 10 min, cache key = scheme + host) → badge from cache.
4. Otherwise `analyze_url` is posted to the host with a 2.5 s hard timeout.
5. Result → badge updated, broadcast to any open popup, cached.
6. Policy: blocklist match or level `high` → warning page via
   `chrome.tabs.update`; caution → logged; low → not logged at all.
7. The content script later reports DOM signals once; the analysis is re-run with
   them, but a warning is **not** re-triggered (the navigation already happened).
8. Transport failure → level `unavailable`, grey badge, explicit banner, logged as
   `ANALYSIS_FAILED`. Never treated as safe.

## 5. Storage model

| Key | Contents |
|---|---|
| `sb.settings` | Feature flags, retention days |
| `sb.events` | Security events (bounded to 500, pruned by retention) |
| `sb.lock` | Salted PBKDF2 verifiers, timestamps, failure counter |
| `sb.scanCache` | Redacted key → result, TTL 10 min, bounded to 300 |
| `sb.override` | One-time override grants, 90-second expiry |
| `sb.health` | Last known engine/model state |

All of it is `chrome.storage.local`. No `sync`.

## 6. The score, precisely

```python
score = clamp(100 − Σ heuristic_penalty − page_penalty ± model_shift, 0, 100)
```

- `heuristic_penalty` — sum of every fired rule's weight.
- `page_penalty` — DOM observations, capped at 30.
- `model_shift` — applied only when the heuristic total sits in 35–75; it is
  `((ml_safety − 50) / 50) × 15`, so at most ±15 points.

Then, in order: blocklist → High Risk, score ≤ 8. Allowlist → at most Caution.
Heavy finding (≥12) → never Low Risk. Decisive indicator → High Risk, score ≤ 30.

The result object states `"score_kind": "indicator_index"` and
`"calibrated_probability": false`, and the UI repeats that in words.

## 7. Local protection lock

```text
create:  username ──► password   (PBKDF2, 310k, 16-byte salt)
                  └─► secret key (PBKDF2, 310k, 16-byte salt)

override: username + password + secret key → constant-time compare of all three
          → 5 failures ⇒ 60 s cooldown, doubling to 5 min
          → success ⇒ SW issues a single-use grant keyed by scheme+host, 90 s
          → the grant is consumed by the next matching navigation
```

Changing the password, the secret key or the username all require the **current
password** first. A wrong username, password or secret key returns the same
message, so the prompt gives no signal about which field was wrong.

Blocklist matches keep the **Continue Anyway** action visible but disabled, and
the service worker refuses an override grant for them.

## 8. Failure behaviour

| Failure | Behaviour |
|---|---|
| Host not registered | `unavailable` level, grey `?` badge, banner: "pages are reported as Analysis Unavailable, never as safe" |
| Host crashes mid-scan | Timeout → same as above; port is recreated on the next request |
| Model missing or hash mismatch | `ml.available: false`; heuristics still run; model row says "heuristic only" |
| Blocklist file missing | DNR rules cleared; analysis continues |
| Malformed native message | `ProtocolError` → structured error frame; the session continues |
| Popup opened with no analysis | "Not analysed" state, never a fabricated score |
