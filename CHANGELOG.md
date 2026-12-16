# Changelog

## 2026-12-13

- Added browser-generated review briefs, an offline example and a JSON download that omits raw logs, filenames and full URLs.
- Reported failed static checks and unfamiliar model input as inconclusive when no other classifier supplied a verdict.
- Consolidated the Windows and tunnel instructions in the README and moved the report and deployment guides to [docs](docs/).
- Documented how to interpret static findings, guest logs and the two model evaluations. Added dataset and browser asset credits.
- Stopped writing a shared screenshot and a second copy of each VM report. Limited downloads to report and capture names.
- Isolated test outputs in temporary directories and excluded local state from Git and Docker builds.
- Removed the built-in guest password. Existing VM installations need a local `VBOX_GUEST_PASS`. The example configuration starts in static mode.

---

## [3.0.0] — 2026-12-10 — EMBER2024 Win64 LightGBM PE Classifier & Workspace Cleanup

### Added
- **Shared PE Feature Extractor (`pe_features.py`)**: Extracts 1,022 EMBER2024-compatible static PE features (`histogram`, `byteentropy`, `strings` + 74 string indicators, COFF/Optional/DOS headers, section & overlay stats, deterministic feature-hashed DLL/API imports & exports, data directories, and authenticode/RichHeader flags) identically for both EMBER2024 JSONL archives and uploaded `.exe`/`.dll` binaries via `pefile`.
- **Large-Scale EMBER2024 Training Pipeline (`train_model.py`, `ember_model.pkl`)**: Parallelized shard extraction across 52 weekly files (`1,040,000` samples: `520,000` benign, `520,000` malicious) from `Win64_train.zip` using disk-backed `lgb.Sequence` streaming, chronological temporal holdout evaluation (`weeks 0..43` -> `weeks 44..51`, ROC-AUC `0.99866`, PR-AUC `0.99873`, Accuracy `98.51%`, TPR@1%FPR `97.71%`), and full-dataset production booster serialization (`ember_model.pkl`).
- **Dual-Model Runtime Integration (`app.py`, `templates/index.html`)**: Automatically classifies uploaded PE binaries with the EMBER2024 LightGBM model (`ember_pe_static` mode when VM telemetry is unavailable, and secondary static signal during `dynamic_vm` execution) while preserving behavioral Random Forest classification (`malware_model.pkl`) for guest VM logs.
- **Automated Tests (`tests/test_app.py`)**: Added unit and end-to-end tests covering `pe_features.py` vectorization, `ember_model.pkl` inference, and `/upload-file` PE static classification (`17 / 17` passing).

### Cleaned
- Cleared stale uploaded test files, old detonation logs, and old PNG captures from `uploads/` (preserving `.gitkeep`).
- Updated `requirements.txt`, `README.md`, `project report.md`, `SITE_OPERATIONS_GUIDE.txt`, and `THIRD_PARTY_NOTICES.md`.

---

## [2.6.0] — 2026-11-28 — Reliability, Validation & Cleanup Release

### Fixed
- **TLS Certificate Verification (`url_scanner.py`)**: Replaced unverified `ssl.CERT_NONE`-only inspection with verified `CERT_REQUIRED` hostname/chain validation before falling back to diagnostic metadata inspection. Self-signed or untrusted HTTPS certificates are now marked invalid and flagged as high risk.
- **SSRF Guard Hardening (`url_scanner.py`)**: Blocked embedded URL credentials (`user:pass@host`), `.local`/`.localhost` hostnames, and private IPv4/IPv6 literals directly, and added runtime `response.server_addr()` private-IP checks inside Playwright.
- **Reverse-Proxy Spoofing Fix (`app.py`)**: Restricted `X-Forwarded-For` / `CF-Connecting-IP` extraction to configured/loopback trusted proxies (`TRUSTED_PROXIES` / `TRUST_PROXY`) so clients cannot bypass rate limits with forged headers.
- **Honest Detonation & Fallback Reporting (`sandbox_controller.py`, `app.py`)**:
  - Removed fabricated fallback telemetry (`T1529` / `MALICIOUS` / score `92`) when VirtualBox log retrieval fails.
  - Prevented `sandbox_controller.py` from overwriting `agent.py`'s `behavior_log.txt` by writing PowerShell process diffs to `ps_behavior_log.txt` and merging both logs on the host.
  - Added environment variable support for `VBOX_VM_NAME`, `VBOX_SNAPSHOT_NAME`, and `VBOX_GUEST_USER`.
  - Removed the PyInstaller manifest false-positive rule (`pyi-windows-manifest-filename`) and replaced naive substring matching with word-boundary regexes.
  - Prevented static-fallback uploads with zero matched indicators from being misclassified by raw filename strings.
- **Frontend Scoring & Transport Status (`templates/index.html`)**:
  - Fixed `secHeaders.score || 70` bug (now uses `secHeaders.score ?? 0`) so `0/100` scores display accurately.
  - Made the top header badge dynamically reflect `LOCAL HTTP` vs `HTTPS SECURED` instead of statically claiming TLS 1.3 over HTTP.
  - Fixed pluralization (`1 form`, `1 script`, `1 link`) and displayed `analysis_mode` (`dynamic_vm` vs `static_fallback`) truthfully.
  - Aligned upload extension allowlist (`.txt`) between frontend and `app.py`, and enforced 60 req/min rate limiting on `/uploads/<filename>`.
- **Classifier Pipeline & Evaluation (`train_model.py`, `dataset.csv`)**: Expanded `dataset.csv` to 155 labeled samples (75 benign, 80 malicious) and added `FeatureUnion` (word + char n-grams) with 5-fold stratified cross-validation and 25% holdout reporting.
- **Project Cleanup**: Removed duplicate `requirement.txt`, cleaned stale/inaccurate documentation references, added `THIRD_PARTY_NOTICES.md`, and added an automated `unittest` suite (`tests/test_app.py`).

---

## [2.5.0] — 2026-10-16 — Security Controls Update

- Added `THREAT_SANDBOX_SECRET` env-var loading with runtime `secrets.token_hex(32)` fallback.
- Added upload extension allowlist, `secure_filename` sanitization, UUID filename prefixes, and 50 MB size checks.
- Implemented double-submit CSRF validation, sliding-window per-IP rate limiting, security response headers, and `validate_url_for_ssrf()`.
- Externalized `VBOX_GUEST_PASS` in `sandbox_controller.py`.

---

## [2.0.0] — 2026-10-03 — Initial Prototype

- Initial Flask + Flask-SocketIO server (`app.py`), Playwright reconnaissance (`url_scanner.py`), VirtualBox controller (`sandbox_controller.py`), TF-IDF + Random Forest classifier (`train_model.py`), and dashboard UI (`templates/index.html`).
