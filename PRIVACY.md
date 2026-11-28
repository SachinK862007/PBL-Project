# SecureBrowse Privacy Policy

**Short version:** SecureBrowse analyses websites on your own computer. It has no
server, no account and no analytics. Your browsing data never leaves this device.

Last updated: 2026-11-24 · Applies to SecureBrowse 1.0.0

---

## 1. What SecureBrowse does with a URL

When you open a page or scan an address, the extension sends the URL to the
local Python engine **over Chrome Native Messaging** — an operating-system pipe
between two programs on your machine. It is not a network connection.

The engine returns a risk assessment. The URL, page content and search query are
never sent anywhere: analysis code has no network client and no endpoint to call.

The only network request SecureBrowse makes is downloading public threat-feed
**files** (see section 7). It sends the feed URL, a fixed User-Agent string and
nothing else — no address you visit, no cookie, no identifier.

## 2. What is never collected

SecureBrowse does not collect, transmit or store:

- passwords, form values, keystrokes or clipboard contents
- cookies, authentication tokens or session identifiers
- page text, screenshots, images or document contents
- your full browsing history or a list of every page you visit
- the addresses you open or scan, or the search terms you type
- certificates (it never fetches them), IP geolocation or domain registration data
- any identifier that could link scans across devices

The content script reads only *structural* facts about a page: whether it has a
password field, how many forms and frames it has, whether a form posts to another
host, and whether a countdown element exists. It reports booleans and small
counts. It does not read text.

## 3. What is stored locally

Only security-relevant events are stored, in `chrome.storage.local`:

| Stored | Not stored |
|---|---|
| Domain name (e.g. `secure-bank-login.test`) | Query string (`?token=…`) |
| Path, truncated to 120 characters | Fragment (`#…`) |
| Risk level, score and reasons | Page content |
| Action taken (blocked / warned / scanned / override) | Form input |
| Detection source, model and engine version | Cookies or headers |

A low-risk page that raises no warning is **not** logged at all. Ordinary
browsing therefore produces no history.

The full URL is redacted before it reaches storage: `https://site.example/login`
is kept, `?token=abc` and `#section` are removed. Query strings frequently carry
session tokens, so this is deliberate.

## 4. Your local account

If you create a local account, SecureBrowse stores:

- your chosen local username (plain text — it is a label, not a secret)
- a random 16-byte salt and a PBKDF2-SHA256 verifier for the password
  (310 000 iterations)
- a separate random salt and verifier for the secret key (310 000 iterations)
- timestamps and a failed-attempt counter

Your password and secret key are **never** stored, never written to a log, and
never sent to the Python engine. Turning protection off does not remove the
account. Chrome's own password manager and website logins are completely
separate from it.

## 5. Data you control

In **Full Details → Privacy & Data** and **Security Activity** you can:

- export a sanitised JSON copy of your security events
- reset the security log (confirmation required; it deletes only the event
  store, never your account, blocklists, allowlist, settings or threat data)
- clear the scan cache
- delete all local data (settings, logs and the protection lock)
- set a retention period (7 / 30 / 90 / 365 days); expired events are pruned

Uninstalling the extension removes its `chrome.storage.local` data as well.

## 6. Permissions and why each exists

| Permission | Why |
|---|---|
| `nativeMessaging` | Talk to the local Python engine. No network use. |
| `storage` | Keep settings and security events on this device (`local` only, never `sync`). |
| `tabs` | Read the active tab's address so it can be scored. |
| `declarativeNetRequest` | Block confirmed local-blocklist domains before they load. |
| `webNavigation` | Detect navigations and consume one-time override grants. |
| `alarms` | Keep the engine connection warm so scans stay fast. |
| `downloads` | Save the sanitised JSON export when you click Export. |
| Host permissions (`http`, `https`) | Attach the content script that reports page structure. |

`chrome.storage.sync` is **not** used, so no browser-sync feature can copy your
security events to a Google account.

## 7. Threat-intelligence downloads

To recognise newly reported phishing domains, SecureBrowse downloads two public
plain-text feeds and stores them locally:

| Feed | What is downloaded | Refresh | Terms |
|---|---|---|---|
| Phishing Army | A list of phishing domains, one per line | about every 6 hours | Free for personal and individual use; attribution required |
| OpenPhish Community Feed | A list of active phishing URLs | about every 6 hours (feed itself updates every 12 h) | Free community feed, non-commercial use, attribution required |

Details:

- The download goes **to** the feed, never the other way round. The only data
  sent is the feed request itself; no browsing information is transmitted.
- The dataset is a local JSON file under `python_engine/resources/threat_intel/`
  when run from source, or under your local application data folder when the
  native host is packaged. It contains public feed indicators only, never a page
  you visited.
- Updates are bounded by timeouts and size limits and are validated before they
  replace the local file. A failed, empty or corrupt download keeps the last
  validated dataset.
- You can turn updates off in **Settings → Download public threat feeds**. The
  engine then uses the dataset already on disk (or none at all) and keeps working.

The **Detection Engine** panel shows the indicator count, the last successful
update, per-source status, whether the data is stale, and any update failure.

## 8. Third parties

There are none in the analysis path. No reputation API, no Safe Browsing lookup,
no telemetry, no crash reporting, no advertising. Threat feeds are attributed in
`THIRD_PARTY_NOTICES.md`.

The only outbound navigation SecureBrowse can cause is one **you** click: an
optional "possible official website" link on a scan result, which opens that
brand's site in a new tab. That is an ordinary browser navigation, not a data
transmission by the extension.

## 8. Children and sensitive data

SecureBrowse is a security utility, not a data-collection product. Because it
stores only redacted security events, it retains no special-category data.

## 9. Changes

This policy is versioned with the project. Any change that affects what is
stored will be recorded here before release.

## 10. Contact

This is a VTU 3rd-semester AIML PBL project. For questions, open an issue in the
repository you received it from. Do not include personal browsing data in an
issue.
