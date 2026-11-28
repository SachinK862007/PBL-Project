# SecureBrowse Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |

## Reporting a vulnerability

Do **not** open a public issue for a security problem. Report it privately to the
project owner (the repository owner on GitHub). Include:

- the affected version and Chrome version
- steps to reproduce
- impact: what an attacker gains
- whether user data, the protection lock, or the native host is involved

Expect an acknowledgement, then a fix window agreed with you. Please do not test
against other people's installations.

---

## Threat model

### In scope

| Threat | Mitigation |
|---|---|
| A malicious page reading or writing SecureBrowse data | Extension pages are isolated; content scripts never receive credentials or logs. MV3 CSP allows only local scripts. |
| A page forging a scan result to look safe | The content script cannot reach the Python host; every analysis request passes through the service worker, and only the service worker sets the badge. |
| Tampering with the trained model to execute code | `joblib` files are pickles. `ml_detector` verifies a recorded SHA-256 **before** unpickling and refuses to load on mismatch. |
| Brute-forcing the override lock | PBKDF2-SHA256 with a unique salt; 5 failures trigger an escalating cooldown (60 s doubling, capped at 5 min). |
| Replaying an override | Overrides are single-use, bound to a redacted URL key, and expire in 90 seconds. |
| Phishing page imitating the warning UI | The warning page is `chrome-extension://…/warning/warning.html`, so a website cannot render it or obtain its token. |
| Unbounded native messages (DoS) | 1 MB frame ceiling, 2 048-character URL limit, 50-URL batch cap, strict field allow-listing. |

### Out of scope (stated honestly)

- **Zero-day phishing that matches no indicator.** A URL-only engine cannot
  detect a brand-new page on a legitimate-looking domain.
- **A fully compromised operating system.** If malware can read your Chrome
  profile, it can read `chrome.storage.local`. The lock protects the *override
  action*, not the storage file.
- **Server-side content.** SecureBrowse does not fetch pages, so it cannot see
  what a site serves to a different client, nor detect malicious redirects that
  happen after load.
- **Guaranteed pre-request blocking of unknown pages.** Only local blocklist
  domains are stopped before the request. Everything else is assessed after the
  navigation starts, as fast as the APIs allow.

---

## Design decisions that matter

1. **No network capability in the detector.** No `socket`, `requests`,
   `urllib.request` or HTTP client is imported anywhere under
   `python_engine/detector`. This is enforced by `tests/test_privacy.py`.
2. **No credential egress.** The password and secret key are verified in an
   extension page with WebCrypto. They are never included in a message to the
   Python host or written to the security log.
3. **No plaintext secrets.** Only salted PBKDF2 verifiers are stored, compared in
   constant time.
4. **Exact-match blocking.** `declarativeNetRequest` uses `requestDomains`
   (domain + subdomain), never substring `urlFilter`, so `notpaypal.com` cannot
   be blocked by a `paypal.com` entry.
5. **A failed analysis is never "safe".** Transport failures produce level
   `unavailable`, a grey badge and an explicit UI banner.
6. **Blocklist beats everything.** A confirmed local blocklist entry forces High
   Risk, caps the score, and offers no override control at all.

---

## Local data safety

- `chrome.storage.local` only; `chrome.storage.sync` is never used.
- Query strings and fragments are stripped before storage.
- The exported JSON contains redacted URLs and no credentials.
- `data/private/`, `data/raw/`, `.env*`, `*.key`, `*.pem` are git-ignored.

## Hardening recommendations

- Keep the blocklist file's entries exact (`host` only, no scheme or path).
- Treat `python_engine/models/*` as executable content: review a diff of any new
  artifact, and never replace `model_meta.json` alongside an unreviewed model.
- Run `scripts/run_tests.ps1` before trusting a modified build.
- Register the native host per-user (the scripts do this); avoid machine-wide
  registration, which would expose the host to every account on the PC.
