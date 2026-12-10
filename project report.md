# Technical Project Report: Hybrid Threat Sandbox & Web Origin Inspector

**Version:** 3.0.0

**Stack:** Python 3.10, Flask 3.x, Flask-SocketIO, Playwright (Chromium), Oracle VirtualBox (`VBoxManage`), LightGBM, pefile, scikit-learn

---

## 1. Problem Statement & Objectives

Security analysts and developers frequently need to inspect two distinct artifact types without exposing their host workstation:
1. **Untrusted Web URLs:** Examining network origin details, TLS certificate validity, HTTP security headers, browser permission policies, and DOM credential fields safely without visiting the URL in a personal browser.
2. **Suspicious Files & Scripts:** Executing or inspecting binaries and scripts in an isolated snapshot-restored virtual machine and classifying observed process behavior using machine learning.

The objective of this project is to integrate both inspection workflows into a single locally hosted web dashboard protected against common web application risks (SSRF, CSRF, XSS, path traversal, and rate abuse).

---

## 2. System Architecture

The application is organized into five core code modules plus a single-page HTML/JavaScript dashboard:

```text
Browser UI (templates/index.html + Socket.IO v4.0.1)
   │
   ├── REST API + CSRF + Rate Limiting ──► Flask Server (app.py)
   │                                            │
   ├── Web Origin Probe ────────────────────────┼──► url_scanner.py (Playwright + TLS + SSRF Guard)
   │                                            │
   ├── Static PE ML Classification ─────────────┼──► pe_features.py + ember_model.pkl
   │                                            │    (EMBER2024 Win64 LightGBM, 1.04M samples)
   │                                            │
   └── Dynamic Binary Detonation ───────────────┴──► sandbox_controller.py (VirtualBox VBoxManage)
                                                            │
                                                            ▼
                                                     train_model.py / malware_model.pkl
                                                     (Behavioral TF-IDF + Random Forest)
```

### Module Breakdown
- **[app.py](app.py):** Exposes `/` (dashboard), `/upload-file`, `/api/detonation-result/<identifier>`, `/api/analyze-url`, `/uploads/<filename>`, and Socket.IO handlers (`start_url_scan`, `analyze_url`, `start_detonation`). Enforces double-submit CSRF tokens, sliding-window per-IP rate limits, trusted-proxy IP resolution, upload allowlisting (`<= 50 MB`), EMBER2024 LightGBM PE static analysis (`ember_pe_static`), and bounded static heuristic fallback (`static_fallback`) when VirtualBox execution is unavailable.
- **[pe_features.py](pe_features.py):** Shared 1,022-dimensional EMBER2024-compatible PE feature extractor used identically during offline training on JSONL shards and live inference on uploaded `.exe`/`.dll` binaries via `pefile` and `numpy`.
- **[url_scanner.py](url_scanner.py):** Validates target URLs via `validate_url_for_ssrf()` before network contact and inside Playwright's `page.route("**/*", ...)` interceptor, performs verified TLS handshakes via `get_ssl_cert_details()`, evaluates security headers via `grade_security_headers()`, queries W3C browser permission states, inspects DOM forms/scripts/links, and captures viewport PNGs.
- **[sandbox_controller.py](sandbox_controller.py):** Automates Oracle VirtualBox (`Windows10Sandbox` / `CleanState`) via `VBoxManage` without shell interpolation (`subprocess.run([...])`). Injects the uploaded sample via `guestcontrol copyto`, runs a PowerShell process monitor (`ps_behavior_log.txt`), pulls and merges both `agent.py` telemetry (`behavior_log.txt`) and `ps_behavior_log.txt`, and restores the clean snapshot in a `finally` block.
- **[train_model.py](train_model.py):** Trains and evaluates both the EMBER2024 Win64 LightGBM PE classifier (`ember_model.pkl` from `Win64_train.zip`) and the behavioral `FeatureUnion` + 200-tree `RandomForestClassifier` (`malware_model.pkl` from [dataset.csv](dataset.csv)).
- **[templates/index.html](templates/index.html):** Provides tabbed views for URL Inspection, Binary Detonation, and Live SOC Console logs with HTML entity escaping (`escapeHtml`) and Web Audio API feedback.

---

## 3. Security Controls Implemented

| Control | Implementation | Location |
|---|---|---|
| **SSRF Defense** | Rejects private/loopback/link-local/CGNAT/multicast/reserved IPv4 & IPv6 CIDRs, metadata hostnames, non-web ports, embedded credentials, and non-HTTP schemes pre-flight, in Playwright route interception, and at runtime via `response.server_addr()`. | `url_scanner.py` |
| **TLS Verification** | Executes `CERT_REQUIRED` + hostname verification via `ssl.create_default_context()` before collecting diagnostic handshake metadata on untrusted certificates. | `url_scanner.py` |
| **CSRF Defense** | Issues 64-char hex token in `ts_csrf_token` cookie and `<meta name="csrf-token">`; verifies via `secrets.compare_digest()` on mutating POST routes. | `app.py` |
| **Rate Limiting** | Sliding-window per-IP limiter (`10/min` uploads, `20/min` REST scans, `15/min` WS scans, `60/min` artifact downloads) returning HTTP `429` with `Retry-After`. Forwarded headers are honored only from `TRUSTED_PROXIES`. | `app.py` |
| **XSS & Framing Defense** | Escapes `&`, `<`, `>`, `"`, `'` via `escapeHtml()` before DOM insertion; sets `Content-Security-Policy`, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff`. | `app.py`, `templates/index.html` |
| **Upload & Download Safety** | Enforces extension allowlist, `secure_filename`, UUID filename prefixes, canonical `abspath` prefix checks, and `.png`/`.txt`-only artifact downloads. | `app.py` |

---

## 4. Machine Learning Model Evaluation

### 4.1 EMBER2024 Win64 PE LightGBM Classifier (`ember_model.pkl`)
Trained using [train_model.py](train_model.py) and [pe_features.py](pe_features.py) on `C:\ThreatSandbox\EMBER2024\Win64_train.zip` (**52 weekly shards**, **1,040,000 labeled Win64 PE samples**: **520,000 benign**, **520,000 malicious**) across **1,022 static PE features**:

- **Chronological Temporal Holdout Evaluation (Train: Weeks 0–43 / 880,000 samples → Future Test: Weeks 44–51 / 160,000 samples):**
  - ROC-AUC: **0.99866**
  - PR-AUC: **0.99873**
  - LogLoss: **0.04540**
  - Accuracy: **0.9851** (Precision: **0.9873**, Recall: **0.9828**, F1-Score: **0.9851**)
  - Benign (`0`, 80,000 samples): Precision `0.9829`, Recall `0.9874`, F1 `0.9851`
  - Malicious (`1`, 80,000 samples): Precision `0.9873`, Recall `0.9828`, F1 `0.9851`
  - TPR @ 1% FPR: **0.9771** (threshold `0.6361`)
  - TPR @ 0.1% FPR: **0.9023** (threshold `0.9833`)
- **Production Model:** Retrained across all **52 weeks (1,040,000 samples)** for **623 boosting rounds** and serialized to `ember_model.pkl`.

### 4.2 Behavioral Telemetry Classifier (`malware_model.pkl`)
Evaluated on [dataset.csv](dataset.csv) containing **155 labeled behavioral process/command telemetry records** (**75 benign**, **80 malicious**):

- **5-Fold Stratified Cross-Validation:**
  - Accuracy: **0.8129**
  - Precision: **0.8933**
  - Recall: **0.7250**
  - F1-Score: **0.7961**
- **25% Holdout Test Split (39 samples: 19 benign, 20 malicious):**
  - Benign (`0`): Precision `0.7727`, Recall `0.8947`, F1 `0.8293`
  - Malicious (`1`): Precision `0.8824`, Recall `0.7500`, F1 `0.8108`
  - Overall Accuracy: **0.8205**

---

## 5. Automated Verification Results

An automated test suite ([tests/test_app.py](tests/test_app.py)) using Python's `unittest` framework was executed against the final codebase (`python -m unittest discover -s tests -v`), covering 17 test cases:

1. `/` HTTP vs. proxy-terminated HTTPS header and badge behavior
2. CSRF token enforcement (`403` on missing or mismatched tokens)
3. Trusted-proxy vs. untrusted `X-Forwarded-For` IP extraction
4. SSRF blocking for loopback, RFC 1918, cloud metadata, IPv6 mapped loopback, embedded credentials, forbidden schemes, non-web ports, and oversized URLs
5. SSRF allow path for public DNS resolution
6. HTTP security header grading edge cases (`0/F` and `100/A+`)
7. TLS certificate report rejection for untrusted certificates (`cert_verified=False`, `is_valid=False`)
8. `get_ssl_cert_details()` handling of `ssl.SSLCertVerificationError` with fallback cipher inspection
9. Sliding-window rate limiter (`429` + `Retry-After`)
10. Upload extension rejection (`.php`), static fallback pattern matching, and non-triggering on benign PyInstaller manifests
11. `/uploads/` traversal and non-servable extension (`403`) guards
12. `sandbox_controller.py` refusal to fabricate verdicts on `copyfrom` errors
13. `sandbox_controller.py` merging of `agent.py` and `ps_behavior_log.txt` logs
14. End-to-end `/upload-file` + `/api/detonation-result/<id>` static fallback polling
15. Trained Random Forest model inference on benign vs. malicious telemetry
16. EMBER2024 PE feature extraction (`pe_features.py`) and `ember_model.pkl` inference on synthetic records and live Win64 binaries
17. End-to-end `/upload-file` + `/api/detonation-result/<id>` PE binary classification in `ember_pe_static` mode

**Result:** All **17 / 17** tests passed (`OK`), with VirtualBox CLI calls, DNS lookups, and TLS socket errors mocked in unit tests where external infrastructure is required.

---

## 6. Known Limitations & Scope

- **Single-VM Concurrency:** `sandbox_controller.py` controls a single VirtualBox VM instance (`Windows10Sandbox`), so concurrent file uploads contend on the same VM if triggered simultaneously.
- **In-Memory State:** Detonation status cache (`_latest_detonations`, capped at 200 entries) and rate-limit buckets are stored in process memory rather than a persistent database.
- **Behavioral Dataset Scope vs. PE Corpus:** While `ember_model.pkl` is trained on 1,040,000 Win64 PE samples from `EMBER2024`, the dynamic behavioral telemetry dataset ([dataset.csv](dataset.csv), 155 rows) models common Windows LOLBin and system-process strings rather than large-scale enterprise sandbox logs; non-PE scripts analyzed in `static_fallback` without VirtualBox rely on boundary-matched indicator checks rather than execution telemetry.
- **DNS Rebinding Window:** While `validate_url_for_ssrf()` checks DNS pre-flight, Playwright subrequest interception validates URLs, and `on_response` checks `response.server_addr()`, full network-level isolation requires an egress-filtering proxy or isolated network namespace.

---

## 7. References & Third-Party Software

1. Pallets Projects — Flask & Werkzeug (`https://flask.palletsprojects.com/`)
2. Miguel Grinberg — Flask-SocketIO (`https://flask-socketio.readthedocs.io/`)
3. Guillermo Rauch / Socket.IO — `socket.io.min.js` v4.0.1, MIT License (`https://socket.io/`)
4. Microsoft — Playwright for Python (`https://playwright.dev/python/`)
5. Pedregosa et al. — *Scikit-learn: Machine Learning in Python*, JMLR 12, pp. 2825–2830
6. Microsoft — *LightGBM: A Highly Efficient Gradient Boosting Decision Tree* & `pefile` PE Parser
7. EMBER2024 Win64 Dataset (`Win64_train.zip`)
8. Oracle Corporation — Oracle VM VirtualBox `VBoxManage` CLI (`https://www.virtualbox.org/`)
9. The MITRE Corporation — MITRE ATT&CK Enterprise Matrix (`https://attack.mitre.org/`)
