# SecureBrowse

**A local-first Chrome security extension that explains why a link looks risky —
without sending your browsing data anywhere.**

SecureBrowse is a VTU 3rd-semester AIML PBL project. It pairs a Manifest V3
Chrome extension with a Python detection engine that runs on your own computer
and is reached over Chrome Native Messaging.

> **Status:** functional implementation. Every risk value, model status and log
> entry shown in the UI comes from the running engine. There is no demo mode and
> no mock data in the shipped UI.
>
> The earlier draft in this repository planned a Flask web app with PhishTank /
> URLhaus / OpenPhish / Safe Browsing integrations. That design was **replaced**
> by the local-only extension described here, because the project requirement is
> that no URL, page information or browsing log is ever transmitted.

---

## What it actually does

| Capability | How it works |
|---|---|
| Toolbar shield with a live risk badge | Green / amber / red / grey badge kept in sync with the current tab |
| Compact popup | Protection toggle, real Scanned / Cautions / Blocked counters (Blocked is clickable), current-tab result, shortcuts into the dashboard |
| Full Details dashboard | Opens as a full browser tab with a fixed sidebar: Overview, Blocked Websites, URL Scanner, Security Activity, Detection Engine, Local Account & Security, Privacy & Data, About. One large ON/OFF control on Overview; theme and settings shortcuts sit at the bottom of the sidebar |
| URL analysis | Local threat-intelligence lookup → 26 structural features → 21 heuristic rules (+ a stacking rule) + a local Random Forest + a local blocklist |
| Threat intelligence | Phishing Army + OpenPhish community feeds downloaded on a schedule, validated, deduplicated and stored locally; confirmed matches become Blocked and cannot be downgraded by the model or an allowlist |
| Explainable results | Every deducted point maps to a named finding with the concrete value that triggered it |
| Warning page | Extension-hosted, cannot be spoofed by a website; exactly three actions, and an authenticated one-time override for non-blocklist results |
| Local account | Username + password + secret key, PBKDF2-SHA256, escalating cooldown, constant-time comparison; stored separately from the protection toggle |
| Themes | Persistent Light and Dark themes applied to the popup, dashboard and warning page |
| Pre-request blocking | `declarativeNetRequest` rules generated from the local blocklist and from confirmed threat matches (exact `requestDomains`, verified by reading the rule set back) |
| Search-result labels | Labels beside visible results; never re-orders the provider's ranking |
| Security activity | Domain + redacted path only, search, event-type and risk filters, sorting, JSON export |

### What it explicitly does **not** do

- No server, no cloud database, no API keys, no OAuth.
- No external phishing API, no Safe Browsing, no DNS lookups from the detector.
- The only download is public threat-feed data; no visited URL or search query is ever sent.
- No page text, form values, cookies or clipboard contents.
- No `chrome.storage.sync`.
- It will not claim a site is "guaranteed safe".

---

## Requirements

- Windows 10/11 (the setup scripts target Windows; the Python engine itself is cross-platform)
- Python 3.10+ (verified here on 3.14.3)
- Google Chrome 116 or newer

## Quick start

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup_windows.ps1
```

That script checks Python, creates `.venv`, installs pinned dependencies into it,
trains the model if it is missing, generates the icons and builds the native host.

Then:

1. `chrome://extensions` → enable **Developer mode** → **Load unpacked** →
   select the `extension` folder.
2. Copy the 32-character extension ID.
3. ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\register_native_host.ps1 -ExtensionId <YOUR_ID>
   ```
4. Reload the extension, open a website, click the shield.
5. Create your local lock in **Full Details → Local Account & Security**.

Detailed instructions and troubleshooting: [`documentation/installation.md`](documentation/installation.md).

---

## Project structure

```text
PBL-Project/
├── extension/                      # Chrome MV3 extension (no build step)
│   ├── manifest.json
│   ├── background/service_worker.js
│   ├── content/page_analyzer.js    # page structure + link interception
│   ├── content/search_labels.js    # search-result labels
│   ├── popup/  (html, css, js)     # compact popup
│   ├── details/(html, css, js)     # sidebar dashboard + local account
│   ├── warning/(html, css, js)     # extension-hosted warning page
│   ├── lib/    constants, storage, lock, native, url, theme
│   ├── assets/ theme.css + fonts + icons
│   ├── data/   local_blocklist.json, local_allowlist.json
│   └── assets/ icons + woff2 fonts
│
├── python_engine/
│   ├── native_host.py              # stdin/stdout protocol host
│   ├── message_protocol.py         # 4-byte length framing + validation
│   ├── detector/
│   │   ├── url_validator.py        url_normalizer.py
│   │   ├── feature_extractor.py    heuristic_engine.py
│   │   ├── brand_detector.py       blocklist.py
│   │   ├── page_signals.py         ml_detector.py
│   │   ├── risk_scorer.py          explanation_engine.py
│   │   ├── threat_intel.py         # public feed download + local dataset
│   │   └── engine.py               # orchestrator
│   ├── models/                     # trained artifact + SHA-256 metadata
│   └── resources/brands.json
│
├── ml_training/  dataset.py, train_model.py, evaluate_model.py, reports/
├── tests/        9 test modules, 100+ checks
├── scripts/      setup / run_tests / build / register / unregister (.ps1)
├── documentation/ architecture, installation, privacy, third_party_licenses
├── PRIVACY.md  SECURITY.md  THIRD_PARTY_NOTICES.md  requirements.txt
└── frontend/      the original design reference (React + Tailwind, not shipped)
```

---

## How scoring works

The score is a **0–100 indicator index**, not a calibrated probability.

```text
start at 100
 − each heuristic penalty      (e.g. raw IP −25, brand lookalike −35, punitive TLD −10)
 − page-structure penalty      (capped at 30; password field, cross-host form action)
 ± model assistance            (only inside the 35–75 band, capped at ±15 points)
 = score

≥ 70 → Low Risk     40–69 → Caution     < 40 → High Risk
```

A decisive impersonation indicator (brand lookalike, brand name pushed into an
unrelated domain's subdomain, or an `@` hiding the destination) forces High Risk
and caps the score at 30 — a single model probability is never allowed to
overrule explainable evidence. A local blocklist match forces High Risk at ≤ 8
and cannot be overridden.

**The model is trained on synthetic, template-generated URLs.** Its reported
metrics describe that synthetic distribution only; they are *not* a claim of
real-world phishing accuracy.

Measured on a held-out split grouped by domain (1,452 samples, 6,000 generated):
accuracy 0.9938, precision 0.9870, recall 1.0000, F1 0.9935, false-positive rate
1.17%, false-negative rate 0%. Reproduce with `ml_training/train_model.py` and
`ml_training/evaluate_model.py`; raw figures are in
`ml_training/reports/evaluation.json`, and the generator is
`ml_training/dataset.py`.

---

## Privacy and security

Read [`PRIVACY.md`](PRIVACY.md) and [`SECURITY.md`](SECURITY.md).

The two guarantees that matter most:

1. **No browsing-data egress.** Only the threat-feed module may touch the
   network, it downloads feed files only, and tests enforce both.
2. **No stored secrets.** Only salted PBKDF2 verifiers exist; the password and
   the secret key are both required to override a high-risk warning.

---

## Tests

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run_tests.ps1
```

or directly:

```powershell
.venv\Scripts\python.exe -m pytest tests -q
.venv\Scripts\python.exe -m ruff check python_engine ml_training tests scripts
```

The suite covers validation, normalisation, feature extraction, heuristics,
scoring, the ML contract, native messaging framing (including malformed frames),
privacy invariants, end-to-end engine behaviour, threat-feed validation and
preservation, log-reset behaviour, and static validation of the extension
package. Every threat-feed test injects its own fetcher, so no network access and
no live malicious website are required.

---

## Known limitations

- A domain is only covered by a pre-request blocking rule after it is on the
  local blocklist or after a threat match has been seen once. Heuristic-only
  pages are assessed immediately after navigation starts.
- Threat feeds are community lists: coverage is partial, and false positives are
  possible. A confirmed feed match is shown as Blocked and cannot be overridden
  from the interface.
- No certificate inspection or domain-age data: that would require sending each
  visited address to a third party, which this project does not do.
- The local lock protects the override action in SecureBrowse. It is not a
  substitute for OS-level security or full-disk encryption.
- Windows native-host integration requires the registration step; a bare
  `Load unpacked` will report the engine as *Offline* until it is done.

## Licence

Coursework project. Third-party attributions and font/icon licences are in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
