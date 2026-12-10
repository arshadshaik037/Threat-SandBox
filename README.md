# Threat Sandbox & Web Origin Inspector

A security analysis web application built with Flask, Flask-SocketIO, Playwright, LightGBM, and scikit-learn. It combines web-origin reconnaissance with file analysis. Local installations can use Oracle VirtualBox for dynamic detonation when a Windows guest VM is configured; cloud deployments without that VM use static analysis only.

**Live Railway site:** [https://threat-sandbox-production.up.railway.app](https://threat-sandbox-production.up.railway.app)

---

## Core Capabilities

1. **Web Origin & Security Header Inspector (`url_scanner.py`)**
   - **SSRF Protection:** Validates URL length, scheme (`http`/`https` only), embedded credentials, permitted ports (`80`, `443`, `8000`, `8080`, `8443`, `8888`), blocked local/metadata hostnames, and resolved private/reserved IPv4/IPv6 CIDR blocks before launching Chromium and during Playwright subrequest interception.
   - **TLS Certificate Verification:** Performs a verified TLS handshake (`CERT_REQUIRED` with hostname checking) alongside Playwright security metadata to distinguish trusted certificates from self-signed, expired, or mismatched certificates.
   - **HTTP Security Header Grading:** Scores `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options` (or `frame-ancestors`), `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy` on a 0–100 scale (`A+` through `F`).
   - **DOM & Viewport Inspection:** Extracts form counts, password/card input indicators, external scripts/links, cookies, browser `navigator.permissions` states, and a desktop PNG viewport capture (`1280x800`).

2. **Isolated Binary Detonation & Dual-Model ML Classification (`sandbox_controller.py`, `pe_features.py`, `app.py`, `train_model.py`)**
   - **VirtualBox Automation:** Restores the configured VM (`Windows10Sandbox`) to a clean snapshot (`CleanState`), copies the uploaded artifact into the guest desktop via `VBoxManage guestcontrol`, executes it under process monitoring, retrieves both `agent.py` telemetry (`behavior_log.txt`) and PowerShell process-diff logs (`ps_behavior_log.txt`), and powers down/restores the VM afterward.
   - **EMBER2024 Win64 PE Static Classifier (`ember_model.pkl`):** Extracts 1,022 EMBER2024-compatible PE features via `pe_features.py` (byte histogram, byte-entropy histogram, printable string distribution + 74 string indicators, COFF/Optional/DOS headers, section & overlay statistics, hashed DLL/API imports & exports, data directories, and authenticode/RichHeader metadata) and classifies Windows `.exe`/`.dll` binaries using a LightGBM booster trained on all 52 weekly shards (1,040,000 samples) of `EMBER2024` (`Win64_train.zip`).
   - **Static Analysis Mode:** When VirtualBox execution is unavailable or does not return guest logs, PE binaries are classified via `ember_pe_static` (EMBER2024 LightGBM), while non-PE artifacts use `static_fallback` with boundary-matched suspicious command patterns mapped to MITRE ATT&CK identifiers. Static results do not claim runtime behavior was observed. Set `THREAT_SANDBOX_VM_MODE=static` for deployments without a VM; the Railway service uses this mode.
   - **Behavioral Telemetry Classifier (`malware_model.pkl`):** Uses a `FeatureUnion` (`word` 1–2 n-grams + `char_wb` 3–5 n-grams) with a balanced `RandomForestClassifier` trained on `dataset.csv` for dynamic guest VM execution telemetry.

3. **Web Dashboard & Application Defenses (`app.py`, `templates/index.html`)**
   - Double-submit CSRF protection (`ts_csrf_token` cookie + `X-CSRF-Token` header) on `/upload-file` and `/api/analyze-url`.
   - Thread-safe sliding-window per-IP rate limiting with RFC 6585 `429` and `Retry-After` headers.
   - Trusted-proxy handling (`TRUST_PROXY` / `TRUSTED_PROXIES`) so `X-Forwarded-For` cannot be spoofed directly to bypass rate limits.
   - Real-time Socket.IO terminal stream with REST fallback polling (`/api/detonation-result/<identifier>`).

---

## Project Layout

```text
threat-sandbox/
├── app.py                      # Flask + SocketIO server, upload validation, rate limiting, CSRF
├── pe_features.py              # Shared EMBER2024-compatible Win64 PE feature extractor (1,022 dims)
├── url_scanner.py              # SSRF guard, Playwright probe, TLS verifier, header grader
├── sandbox_controller.py       # VirtualBox VBoxManage lifecycle and log extraction
├── train_model.py              # EMBER2024 LightGBM + behavioral RF training & evaluation pipeline
├── dataset.csv                 # Labeled behavioral telemetry dataset (155 rows)
├── ember_model.pkl             # Serialized EMBER2024 Win64 LightGBM PE classifier (1.04M samples)
├── malware_model.pkl           # Serialized behavioral TF-IDF + Random Forest pipeline
├── requirements.txt            # Python dependencies
├── .env.example                # Environment variable template
├── templates/
│   └── index.html              # Web UI dashboard
├── static/
│   ├── favicon.ico
│   └── js/socket.io.min.js     # Bundled Socket.IO v4.0.1 client (MIT License)
├── tests/
│   └── test_app.py             # Automated unittest suite
├── uploads/                    # Runtime artifacts (ignored by git except .gitkeep)
├── start_live.bat              # Local server + Cloudflare Quick Tunnel launcher (Windows)
├── stop_live.bat               # Shutdown script for server and cloudflared
├── Dockerfile                  # Production container for Railway or another Docker host
├── docker-entrypoint.sh        # Gunicorn startup and writable volume setup
├── railway.json                # Railway health-check and restart configuration
├── RAILWAY_DEPLOYMENT.md       # Railway setup, verification, and launch checklist
├── VIRTUALBOX_SETUP_GUIDE.txt  # Guest VM setup instructions and agent.py source
├── SITE_OPERATIONS_GUIDE.txt   # Local and tunnel operation instructions
├── project report.md           # Technical project documentation
├── THIRD_PARTY_NOTICES.md      # Open-source license attributions and references
└── CHANGELOG.md                # Release history
```

---

## Setup & Installation

### Prerequisites
- Python 3.10+
- Playwright Chromium browser binaries (`playwright install chromium`)
- Oracle VM VirtualBox 7.x (optional, required only for dynamic VM detonation)

### Local Installation (Windows PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
playwright install chromium
copy .env.example .env
```

Generate a random Flask secret key and set `THREAT_SANDBOX_SECRET` in `.env`:
```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

### Running the Application
```powershell
.\.venv\Scripts\python.exe app.py
```
Open `http://127.0.0.1:5000` in a browser.

### Hosting on Railway

The production site is deployed at [threat-sandbox-production.up.railway.app](https://threat-sandbox-production.up.railway.app). Railway builds the root `Dockerfile`, runs Gunicorn with Socket.IO and Playwright Chromium, and mounts a persistent volume at `/data`. The service is configured for one replica because rate limits and background result polling use in-process state.

Railway variables required by this deployment:

| Variable | Railway value |
|---|---|
| `THREAT_SANDBOX_SECRET` | Random secret of at least 32 characters; keep it in Railway Variables, never in Git. |
| `THREAT_SANDBOX_UPLOADS` | `/data/uploads` |
| `THREAT_SANDBOX_VM_MODE` | `static` |
| `TRUST_PROXY` | `true` |

Railway supplies `PORT`. The service listens on `0.0.0.0:$PORT`, stores reports and screenshots under `/data/uploads`, and exposes `/healthz` for its deployment check. Railway does not host the local `Windows10Sandbox` VM, so cloud uploads are **not executed**; they receive static analysis only.

To deploy later changes from this checkout, install the Railway CLI, authenticate, link the existing `threat-sandbox` project and production environment, then run `railway up`. This is a CLI-upload deployment; it does not automatically deploy commits from GitHub. See [RAILWAY_DEPLOYMENT.md](RAILWAY_DEPLOYMENT.md) for setup, verification, rollback, and storage details.

The live site is public and has no user accounts. CSRF protection is not authentication: anyone can request scans or upload files. Current per-IP limits are 10 uploads/minute, 20 REST URL scans/minute, and 15 Socket.IO URL scans/minute. Add authentication or an edge challenge before broadly sharing the site; review [RAILWAY_DEPLOYMENT.md](RAILWAY_DEPLOYMENT.md) for launch controls.

Railway warns that `railway.json` configuration-as-code is deprecated. Migrate it to Railway Infrastructure as Code before January 1, 2027.

### Retraining the Models
```powershell
# Retrain both behavioral RF and EMBER2024 Win64 LightGBM models:
.\.venv\Scripts\python.exe train_model.py --ember-zip C:\ThreatSandbox\EMBER2024\Win64_train.zip

# Or retrain only the behavioral RF model:
.\.venv\Scripts\python.exe train_model.py --skip-ember
```

### Running Tests
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

---

## API & WebSocket Endpoints

| Endpoint / Event | Method / Transport | Protection | Purpose |
|---|---|---|---|
| `/` | `GET` HTTP | Security headers | Serves dashboard and sets `ts_csrf_token` cookie |
| `/upload-file` | `POST` HTTP | CSRF + 10 req/min limit | Validates extension/size, hashes file, runs detonation/fallback |
| `/api/detonation-result/<id>` | `GET` HTTP | Bounded cache lookup | Polls status by stored filename or SHA-256 |
| `/api/analyze-url` | `POST` HTTP | CSRF + SSRF guard + 20 req/min limit | Executes synchronous URL inspection |
| `/healthz` | `GET` HTTP | Security headers | Hosting-platform readiness check |
| `/uploads/<filename>` | `GET` HTTP | `.png`/`.txt` allowlist + 60 req/min limit | Serves generated screenshots and telemetry reports |
| `start_url_scan` / `analyze_url` | Socket.IO | SSRF guard + 15 req/min limit | Triggers asynchronous URL inspection |

---

## Third-Party Attributions & Disclaimer

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for license details covering Flask, Werkzeug, Flask-SocketIO, Socket.IO client (`v4.0.1`, MIT), Playwright, scikit-learn, pandas, joblib, numpy, python-dotenv, Oracle VirtualBox, and MITRE ATT&CK identifiers.

This software is intended strictly for educational study, defensive web-posture auditing, and authorized malware analysis in isolated environments.
