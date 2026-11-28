# Third-party licences — reviewer notes

The authoritative record is [`/THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md).
This page summarises the review that was performed and what it concluded.

## Reference repositories

| Repository | Licence | Verdict |
|---|---|---|
| parth15codes/MySitePeak | MIT | Read for study. No code, model or data copied. |
| 0-Anonymous/anti-phish-extension | MIT | Read for study. No code copied. |
| AdityaP700/URLGuard | MIT | Read for study. No code, TFJS bundle or model copied. |
| 0xRaiven/phishGuard | Apache-2.0 | Read for study. No code or dataset copied. |

All four are permissive licences, so reuse *would* have been legally possible with
attribution. It was still declined because:

1. Each stores its model as an opaque binary with no documented provenance — we
   cannot verify what it was trained on, and loading an unreviewed pickle is a
   code-execution risk.
2. Their datasets (Kaggle CSVs, Alexa/Tranco lists) have unclear redistribution
   terms.
3. Copying their modules would have dragged in unwanted behaviour (DNS lookups,
   external threat-intel calls, TensorFlow.js) that contradicts this project's
   privacy requirements.

The result is a clean-room implementation whose only shared ideas are **generic,
uncopyrightable techniques**: edit distance for typosquatting, punycode
inspection, URL-length and hyphen counting, brand-token matching. These are
standard published techniques, not copied expression.

## Included assets

| Asset | Licence | Obligation |
|---|---|---|
| Space Grotesk, DM Sans, Geist Mono (`.woff2`) | SIL OFL 1.1 | Keep the licence notice with redistributed font files; do not sell the fonts on their own |
| Lucide icon paths (inlined SVG) | ISC | Keep the copyright/permission notice |
| Generated shield icons | Original | None |

## Python packages

BSD-3-Clause: numpy, scipy, scikit-learn, joblib, threadpoolctl.
MIT: pytest, ruff.
PyInstaller: GPL-2.0 **with the bootloader exception**, which explicitly permits
distributing executables produced with it. PyInstaller is a build tool only; it is
not imported by anything in `python_engine/`.

No GPL code is linked into the runtime, so the project is not forced into a GPL
licence by its dependencies.

## Data

- `brands.json` — hand-written factual reference (brand name → public domain).
- `local_blocklist.json` / `local_allowlist.json` — shipped empty; synthetic
  `.test` entries used by tests live only in `tests/fixtures/data/`. No
  third-party feed content.
- Training data — generated at runtime by `ml_training/dataset.py`. No scraped or
  purchased corpus, therefore no dataset licence to honour.

## Checklist before publishing this repository publicly

- [ ] Confirm the OFL notice ships with `extension/assets/fonts/*`
- [ ] Confirm the ISC notice ships with the inlined Lucide paths
- [ ] Confirm `REF/` is not committed (it is in `.gitignore`)
- [ ] Confirm no `.env`, key, dataset or local log is staged
- [ ] Confirm `python_engine/models/model_meta.json` still matches the committed
      `phish_rf.joblib` (re-train rather than hand-edit)
