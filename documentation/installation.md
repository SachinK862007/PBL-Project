# Installation & Troubleshooting (Windows)

Everything here runs as your normal user. No administrator rights are needed and
no Python package is installed globally.

---

## 1. One-command setup

```powershell
cd "C:\Users\<you>\Project Portfolio\PBL-Project"
powershell -ExecutionPolicy Bypass -File scripts\setup_windows.ps1
```

What it does, in order:

| Step | Action | Failure behaviour |
|---|---|---|
| 1 | Finds Python (`py -3`, then `python`) | Stops with a clear message |
| 2 | Creates `.venv` at the project root | Stops |
| 3 | `pip install -r requirements.txt` **inside `.venv`** | Stops (usually a network issue) |
| 4 | Generates the toolbar icons | Warns, keeps bundled icons |
| 5 | Trains the model if `python_engine/models/model_meta.json` is absent | Warns; engine runs heuristic-only |
| 6 | Builds `dist\securebrowse_host.exe` with PyInstaller | Warns; you can register the script host instead |

## 2. Load the extension

1. Open `chrome://extensions`.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and select the **`extension`** folder (not the project root).
4. Confirm a shield icon appears in the toolbar.
5. Copy the extension ID shown on the SecureBrowse card — 32 characters, letters `a`–`p`.

## 3. Register the native host

**Packaged host** (after step 6 built the .exe):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\register_native_host.ps1 -ExtensionId <YOUR_ID>
```

**Development host** (no PyInstaller, runs straight from `.venv`):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\register_native_host.ps1 -ExtensionId <YOUR_ID> -Dev
```

The script validates the ID shape, writes
`%LOCALAPPDATA%\SecureBrowse\com.securebrowse.host.json`, adds
`HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.securebrowse.host`, and
pings the engine once to confirm it responds.

Then reload the extension on `chrome://extensions`.

## 4. Verify

1. Open any normal website (e.g. `https://wikipedia.org`).
2. Click the shield → **Home** should show the domain, a score and signals.
3. "Python engine" should read **Connected** and "ML model" **Random Forest ready**.
4. Open **Full Details → URL Scanner**, paste `https://paypa1-verify.test/login`,
   press **Scan now**. You should get **High Risk** from the brand-lookalike
   heuristics. (The shipped blocklist is empty by default, so there is no
   blocklist match until you add an entry yourself.)
5. Open **Full Details → Local Account & Security** → create a username, password
   and secret key. Then visit `http://192.0.2.55/webscr` to see the warning page.

## 5. Run the tests

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run_tests.ps1
```

or:

```powershell
.venv\Scripts\python.exe -m pytest tests -q
.venv\Scripts\python.exe -m ruff check python_engine ml_training tests scripts
```

## 6. Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File scripts\unregister_native_host.ps1
```

Then remove the extension from `chrome://extensions`. Your `.venv` and the
project files stay where they are.

---

# Troubleshooting

### "Python not found"

- Install Python 3.10+ from python.org and tick **Add python.exe to PATH**.
- Verify in a new terminal: `py -3 --version`.
- If only `python` works, the scripts fall back to it automatically.

### "Virtual environment missing" / `No .venv found`

- Re-run `scripts\setup_windows.ps1`, or create it manually:
  ```powershell
  py -3 -m venv .venv
  .venv\Scripts\python.exe -m pip install -r requirements.txt
  ```
- Never install into the system Python — the scripts always call
  `.venv\Scripts\python.exe` explicitly.

### Package installation failed

- Symptom: `getaddrinfo failed`, `Connection interrupted`, or a timeout.
  That is the network, not the code.
- Re-run the setup script; pip resumes partial downloads.
- Behind a proxy: set `HTTPS_PROXY` before running.
- Offline copy: on a machine with internet run
  `.venv\Scripts\python.exe -m pip download -r requirements.txt -d wheels`,
  copy `wheels\`, then install with `--no-index --find-links wheels`.

### Native host not registered

- Check the registry key exists:
  ```powershell
  Get-ItemProperty "HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.securebrowse.host"
  ```
- Check `%LOCALAPPDATA%\SecureBrowse\com.securebrowse.host.json` exists and its
  `path` points at a real file.
- Chrome reads the registry **at launch** for native hosts in some versions:
  fully quit Chrome (all windows, tray icon) and reopen.

### Wrong Chrome extension ID

- The manifest's `allowed_origins` must match the ID exactly:
  `chrome-extension://<ID>/`.
- IDs change if you load the unpacked extension from a different folder. Re-run
  `register_native_host.ps1` with the new ID.
- An ID is always 32 characters using only `a`–`p`. Anything else is rejected.

### Model not found

- `python_engine/models/model_meta.json` and `phish_rf.joblib` must both exist.
- Rebuild: `.venv\Scripts\python.exe ml_training\train_model.py`
- A hash mismatch is treated as a *missing* model on purpose (a joblib file is a
  pickle; we will not unpickle an unexpected artifact). Re-training rewrites both
  files and the recorded SHA-256.
- With no model the popup shows **"ML model: Heuristic only"** and analysis still
  works — it is not an error state.

### Chrome messaging failure ("Specified native messaging host not found")

- `chrome.runtime.connectNative` failed. Usually one of:
  - registry key under `HKCU`, not `HKLM`
  - manifest `path` contains spaces and is not quoted correctly
  - the .exe was moved or rebuilt after registration (re-register)
  - Chrome is running elevated but the host is registered per-user
- See the host's stderr: launch Chrome with
  `--enable-logging=stderr --v=1` and watch for `[securebrowse]` lines.
- Chrome itself only surfaces host stderr in that mode; that is why the host
  writes diagnostics to stderr and never to stdout (stdout is the protocol).

### Permission denied / script will not run

- `powershell -ExecutionPolicy Bypass -File <script>` bypasses policy for that one
  invocation without changing machine settings.
- If `Remove-Item` on the registry key is refused, the key may have been created
  by an elevated session. Re-run the unregister script in the same context that
  created it.
- Do not run the scripts as Administrator: per-user registration is intentional.

### Popup shows "Analysis Unavailable" everywhere

- The Python engine is not connected. Fix the native host (above). Meanwhile the
  blocklist rules still apply, and the popup deliberately refuses to label
  anything "safe".

### The warning page offers no "Continue once"

- That is correct for a **local blocklist** match — those are final.
- Otherwise it means no local protection lock exists yet. Create one in
  **Full Details → Local protection lock**.

### "Locked. Try again in 60s"

- Five failed unlock attempts start an escalating cooldown (60 s → 5 min). This is
  stored locally, survives a browser restart, and exists to slow brute force.
- Forgetting the password means removing the profile (requires the password) or
  deleting local data from **Full Details → Privacy & Data**. There is no
  recovery path by design: no server holds a copy.
