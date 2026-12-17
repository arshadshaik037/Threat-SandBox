# Threat Sandbox & Web Origin Inspector

Threat Sandbox is a Flask + Socket.IO security review dashboard for inspecting suspicious URLs and analyzing Windows files. It combines:

1. **Web Origin Inspector** — opens an authorized public HTTPS/HTTP URL in a fresh headless Chromium context, validates every DNS/IP hop against SSRF, inspects TLS certificates, grades six HTTP security headers, inventories forms/scripts/permissions, and captures a 1280 × 800 viewport screenshot.
2. **File Analyzer & Behavioral Classifier** — computes SHA-256 digests, runs a Random Forest behavioral classifier (`malware_model.pkl`) on VirtualBox `behaviour_log.txt` telemetry, and summarizes findings in plain English. File analysis completes only when VirtualBox `behaviour_log.txt` telemetry is collected and classified by the Random Forest model.
3. **VirtualBox Detonation & Before/After System Scan** — detonates Windows executables inside an isolated `Windows10Sandbox` VirtualBox guest (`CleanState` snapshot). The guest agent scans processes, user/temp files, Run registry keys, and TCP connections **before** and **after** executing the file, writes `behaviour_log.txt`, restores the clean snapshot, and reports `system_impact` (what the file does to the system if run).
   > **Documentation:** [Project Report](docs/PROJECT_REPORT.md) · [VirtualBox Setup](docs/VIRTUALBOX_SETUP_GUIDE.txt) · [Private VM Queue](docs/VM_QUEUE.md) · [Third-Party Notices](THIRD_PARTY_NOTICES.md)

---

## Review Brief & Client Output

Every completed review produces a structured brief:

- **Observed:** Concrete response or file evidence (status codes, headers, SHA-256, spawned processes, or guest telemetry).
- **Inferred:** How the header grader, static rules, or ML classifiers interpreted those observations.
- **Still unknown:** Gaps that matter for the next decision (e.g., unexecuted dynamic behavior in static mode).
- **`system_impact` (File Analysis):** A plain-English summary for the client explaining what the file does to the system if run (process spawns, file creations/modifications, registry changes, network connections, or guest disruption), or stating clearly when VirtualBox detonation did not run.
  **Download JSON** exports a sanitized brief (via `static/js/review.js`) containing hostname or SHA-256, timestamp, and brief, while omitting full URLs, query strings, filenames, raw logs, and screenshots.

---

## Quick Start (Windows PowerShell)

Use Python 3.10 or 3.11 in the repository root. The trained behavioral model (`malware_model.pkl`) is included.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m playwright install chromium
$env:THREAT_SANDBOX_VM_MODE = "static"
.\.venv\Scripts\python.exe app.py
```

Open `http://127.0.0.1:5000`. Verify health from another PowerShell window:

```powershell
Invoke-RestMethod http://127.0.0.1:5000/healthz
```

## Expected status: `ok`.

## Environment Variables & Configuration

Copy `.env.example` to `.env` for persistent local settings (never commit `.env` or credentials).
| Variable | Purpose | Default / Notes |
| --- | --- | --- |
| `THREAT_SANDBOX_SECRET` | Flask session & CSRF signing key | Set a 32+ char random hex string in production |
| `THREAT_SANDBOX_VM_MODE` | `static` (skip VM) or `auto` (use VirtualBox) | `static` in hosted/tunnel modes |
| `THREAT_SANDBOX_UPLOADS` | Directory for uploaded samples, reports, and screenshots | `uploads/` |
| `THREAT_SANDBOX_PROXY_HOSTS` | Comma-separated public hostnames allowed via local proxy | Empty (direct inspection) |
| `HTTPS_PROXY` | Local HTTP proxy (`http://127.0.0.1:<port>`) for managed networks | Empty |
| `VBOX_VM_NAME` | VirtualBox VM name | `Windows10Sandbox` |
| `VBOX_SNAPSHOT_NAME` | Clean snapshot name restored before/after detonation | `CleanState` |
| `VBOX_GUEST_USER` | Windows guest username for `VBoxManage guestcontrol` | `vboxuser` |
| `VBOX_GUEST_PASS` | Windows guest password | Required for `auto` mode |

---

## Web Origin Inspector (`url_scanner.py`)

- **Lexical & Brand Impersonation Analysis (`analyze_url_structure`):** Inspects URL length, subdomain depth, special characters, IP-literal hosts, Punycode/IDN homographs, URL shorteners, suspicious phishing keywords, and Levenshtein/fuzzy brand impersonation against verified domains, producing an `authenticity_verdict` (`Likely genuine`, `Suspicious`, or `High risk`).
- **SSRF Guard:** Blocks private, loopback, link-local, CGNAT, and reserved IP ranges, `.localhost`/`.local` hostnames, and non-standard ports before connecting.
- **Asset & Redirect Handling:** Allows public redirects between the target host and its `www.` counterpart. Fetches external HTTPS stylesheets, scripts, fonts, and images directly with SSRF validation, and decompresses `gzip` and `deflate` asset responses (up to 4 MiB per asset).
- **Security Header Grading:** Evaluates HSTS, CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.
- **Proxy Preview Mode:** When `THREAT_SANDBOX_PROXY_HOSTS` and `HTTPS_PROXY` are configured, labels previews **UNVERIFIED** because origin TLS cannot be independently confirmed.

---

## File Analysis & Behavioral Classification (`app.py`, `train_model.py`)

- **Accepted Extensions:** `.exe`, `.dll`, `.bat`, `.ps1`, `.vbs`, `.js`, `.pdf`, `.zip`, `.doc`, `.docx`, `.xls`, `.xlsx`, `.txt` (50 MiB max request size).
- **Report Modes:**
  - `dynamic_vm`: Live VirtualBox guest before/after system scan (`behaviour_log.txt`) analyzed by the server's behavioral Random Forest (`malware_model.pkl`) and telemetry parser. File analysis requires `dynamic_vm` and Random Forest classification to complete; otherwise it returns an error.

---

## VirtualBox Detonation

### Local Dashboard (`auto` mode)

1. Configure `Windows10Sandbox` with Guest Additions and a `CleanState` snapshot (see [VirtualBox Setup](docs/VIRTUALBOX_SETUP_GUIDE.txt)).
2. Set `THREAT_SANDBOX_VM_MODE=auto` and `VBOX_GUEST_PASS` in `.env`.
3. Run `.\start_local.bat --check` for a read-only preflight check, or `.\start_local.bat` to launch the local dashboard on `http://127.0.0.1:5050`.
4. `sandbox_controller.py` restores `CleanState`, boots the VM headless, waits for Guest Additions, copies the sample with retry handling, executes the 60s guest monitor script, collects behavioral logs (`behaviour_log.txt` merged with any resident guest `agent.py` `behavior_log.txt`), and verifies snapshot rollback. If the guest powers off or crashes during execution (`guest_disrupted`, including mid-shutdown transitions where `copyfrom` fails), it records `T1529` shutdown/disruption telemetry so the Random Forest classifier classifies the sample instead of returning `UNKNOWN`.
5. For deeper guest telemetry (process command lines, recursive user/temp/Startup file drops, `Run`/`RunOnce`/`Winlogon` registry persistence, scheduled tasks, and DNS cache lookups), deploy `agent.py` from [VirtualBox Setup](docs/VIRTUALBOX_SETUP_GUIDE.txt) inside the guest before taking `CleanState`.

### Cloudflare Quick Tunnel (`start_live.bat`)

- Run `.\start_live.bat` to expose the dashboard over HTTPS via `%LOCALAPPDATA%\cloudflared.exe` on port `5000` (with `TRUST_PROXY=true`). When VirtualBox preflight passes, `start_live.bat` runs in `auto` mode (supporting live VM detonation); otherwise it falls back to `static` mode. Run `.\stop_live.bat` to stop both the backend and tunnel.

---

## Project Structure

| File / Directory                            | Responsibility                                                                                         |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `app.py`                                    | Flask + Socket.IO server, CSRF/rate limiting, file upload, `/vm` queue routes, `system_impact` summary |
| `url_scanner.py`                            | SSRF-guarded Playwright URL inspector, TLS & header grader, gzip/deflate asset fetcher                 |
| `sandbox_controller.py`                     | VirtualBox `VBoxManage` controller, guest readiness/copyto/monitor, snapshot rollback verification     |
| `train_model.py`                            | Training script for `malware_model.pkl`                                                                |
| `vm_queue.py`, `vm_worker.py`, `vm_keys.py` | Private VM job queue, local operator approval worker, and key management                               |
| `templates/` & `static/`                    | Dashboard UI (`index.html`, `vm.html`, `review.js`, `vm.js`, `vm.css`)                                 |
| `tests/`                                    | Unit, queue, browser preview, and JS privacy tests                                                     |
| `docs/`                                     | Detailed architecture, VirtualBox setup, and VM queue documentation                                    |
| `start_local.bat`, `start_live.bat`, `stop_live.bat` | Windows launchers for local lab mode (`127.0.0.1:5050`) and Cloudflare Quick Tunnel (`5000`) |

---

## Testing & Model Training

Run the Python test suite:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

- To include the offline Chromium browser test (`tests/test_preview_browser.py`), set `$env:TEST_PREVIEW_BROWSER = "1"`.
- With Node.js 18+, run `node --test tests/test_review.js` for the brief and privacy export tests.
  To retrain the behavioral model into a temporary path without overwriting `malware_model.pkl`:

```powershell
.\.venv\Scripts\python.exe train_model.py --skip-ember --model "$env:TEMP\behavior-check.pkl"
```

---

## Storage, Access & Deployment

- **Storage:** `uploads/` is created on demand. Submitted files, reports, and screenshots remain on disk until removed. Results and rate limits live in process memory (keep 1 worker / 1 replica).
- **Access Control:** There is no user account system. Anyone with dashboard access can submit scans, and anyone with a report/screenshot URL can read that artifact. Restrict access before sharing.
- **Cloudflare Quick Tunnel:** `start_live.bat` / `stop_live.bat` launch the dashboard with `%LOCALAPPDATA%\cloudflared.exe` on port `5000` (`auto` mode when VirtualBox preflight passes, `static` otherwise).
  Use this project for authorized defensive security reviews only.
