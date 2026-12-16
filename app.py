"""Serve the Threat Sandbox dashboard, dispatch inspections and track file reports."""

from collections import OrderedDict, defaultdict
from datetime import datetime
import hashlib
import ipaddress
import logging
import os
import re
import secrets
import threading
import time
import uuid

import joblib
import lightgbm as lgb
from flask import Flask, jsonify, make_response, redirect, render_template, request, send_from_directory
from flask_socketio import SocketIO
from werkzeug.utils import secure_filename

import pe_features
import sandbox_controller
import url_scanner
from vm_queue import install_queue

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s -- %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("threat_sandbox")

_secret_key = os.environ.get("THREAT_SANDBOX_SECRET")
if os.environ.get("APP_ENV", "development").strip().lower() == "production":
    if (
        not _secret_key
        or len(_secret_key) < 32
        or _secret_key.lower().startswith("replace_with_")
    ):
        raise RuntimeError(
            "Set THREAT_SANDBOX_SECRET to a random value of at least 32 characters before production startup."
        )
if not _secret_key:
    _secret_key = secrets.token_hex(32)
    logger.warning(
        "THREAT_SANDBOX_SECRET is not set; generated an ephemeral session secret."
    )

app = Flask(__name__)
app.config["SECRET_KEY"] = _secret_key
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

_raw_origins = os.environ.get("ALLOWED_ORIGINS", "").strip()
if _raw_origins == "*":
    _ALLOWED_ORIGINS = "*"
elif not _raw_origins:
    _ALLOWED_ORIGINS = None
else:
    _ALLOWED_ORIGINS = [o.strip() for o in _raw_origins.split(",") if o.strip()]

_TRUST_PROXY = os.environ.get("TRUST_PROXY", "false").lower() in ("1", "true", "yes")
_TRUSTED_PROXIES = {
    ip.strip()
    for ip in os.environ.get("TRUSTED_PROXIES", "127.0.0.1,::1").split(",")
    if ip.strip()
}

socketio = SocketIO(
    app,
    cors_allowed_origins=_ALLOWED_ORIGINS,
    async_mode="threading",
    ping_timeout=30,
    ping_interval=10,
)

ml_model = None
MODEL_PATH = os.path.join(BASE_DIR, "malware_model.pkl")
try:
    if os.path.exists(MODEL_PATH):
        ml_model = joblib.load(MODEL_PATH)
        logger.info("Random Forest behavioral model loaded from %s.", MODEL_PATH)
    else:
        logger.warning("ML model not found at %s.", MODEL_PATH)
except Exception as exc:
    logger.warning("Failed to load malware_model.pkl: %s", exc)

ember_booster = None
ember_metadata = {}
EMBER_MODEL_PATH = os.path.join(BASE_DIR, "ember_model.pkl")
try:
    if os.path.exists(EMBER_MODEL_PATH):
        _ember_bundle = joblib.load(EMBER_MODEL_PATH)
        ember_booster = lgb.Booster(model_str=_ember_bundle["booster_str"])
        ember_metadata = _ember_bundle.get("metrics", {})
        logger.info(
            "EMBER2024 Win64 LightGBM PE model loaded from %s (%s training samples).",
            EMBER_MODEL_PATH,
            f"{ember_metadata.get('samples', 'unknown'):,}"
            if isinstance(ember_metadata.get("samples"), int)
            else "unknown",
        )
    else:
        logger.warning("EMBER2024 PE model not found at %s.", EMBER_MODEL_PATH)
except Exception as exc:
    logger.warning("Failed to load ember_model.pkl: %s", exc)

UPLOADS_DIR = os.path.abspath(
    os.environ.get("THREAT_SANDBOX_UPLOADS", os.path.join(BASE_DIR, "uploads"))
)
os.makedirs(UPLOADS_DIR, exist_ok=True)
STATIC_ONLY_ANALYSIS = (
    os.environ.get("THREAT_SANDBOX_VM_MODE", "auto").strip().lower() == "static"
)
STATIC_VM_NOTICE = (
    "Static mode skipped guest execution. The hosted dashboard cannot access your PC's VirtualBox VM. "
    "For local VM analysis, run start_local.bat on the Windows host."
)

ALLOWED_EXTENSIONS = {
    ".exe",
    ".dll",
    ".bat",
    ".ps1",
    ".vbs",
    ".js",
    ".pdf",
    ".zip",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".txt",
}
ARTIFACT_PREFIXES = {".png": "url_capture_", ".txt": "report_"}
MAX_FILE_SIZE = 50 * 1024 * 1024
_MAX_DETONATION_CACHE = 200
_MAX_STATIC_SCAN_BYTES = 16 * 1024 * 1024

_rate_limit_store: dict[str, list[float]] = defaultdict(list)
_rate_limit_lock = threading.Lock()

_latest_detonations: OrderedDict[str, dict] = OrderedDict()
_detonation_lock = threading.Lock()

# Static fallback indicator patterns using boundary-aware matching (no packer false positives)
_STATIC_PATTERNS: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r"\bvssadmin(?:\.exe)?\b[^\r\n]{0,60}\bdelete\s+shadows\b", re.I), "vssadmin.exe delete shadows", "T1490 -- Inhibit System Recovery (Shadow Copy Deletion)"),
    (re.compile(r"\bwbadmin(?:\.exe)?\b[^\r\n]{0,40}\bdelete\b", re.I), "wbadmin.exe delete catalog -quiet", "T1490 -- Backup Catalog Deletion"),
    (re.compile(r"\bbcdedit(?:\.exe)?\b[^\r\n]{0,60}(?:recoveryenabled\s+no|ignoreallfailures)", re.I), "bcdedit.exe /set recoveryenabled no", "T1490 -- Boot Recovery Tampering"),
    (re.compile(r"\bmimikatz(?:\.exe)?\b|\bsekurlsa::", re.I), "mimikatz.exe sekurlsa::logonpasswords", "T1003 -- OS Credential Dumping"),
    (re.compile(r"\bprocdump(?:\.exe)?\b[^\r\n]{0,40}\blsass\b", re.I), "procdump.exe -ma lsass.exe", "T1003 -- LSASS Memory Dump"),
    (re.compile(r"\bpowershell(?:\.exe)?\b[^\r\n]{0,80}(?:-enc|-encodedcommand|downloadstring|downloadfile|invoke-webrequest|bypass)", re.I), "powershell.exe -ExecutionPolicy Bypass -Command Invoke-WebRequest", "T1059.001 -- Suspicious PowerShell Execution"),
    (re.compile(r"\bcertutil(?:\.exe)?\b[^\r\n]{0,40}-urlcache\b", re.I), "certutil.exe -urlcache -split -f", "T1105 -- Certutil Ingress Tool Transfer"),
    (re.compile(r"\bbitsadmin(?:\.exe)?\b[^\r\n]{0,40}/transfer\b", re.I), "bitsadmin.exe /transfer", "T1197 -- BITS Jobs Transfer"),
    (re.compile(r"\bmshta(?:\.exe)?\b[^\r\n]{0,60}(?:vbscript:|javascript:|http://|https://)", re.I), "mshta.exe vbscript:", "T1218.005 -- MSHTA Proxy Execution"),
    (re.compile(r"\bregsvr32(?:\.exe)?\b[^\r\n]{0,60}scrobj\.dll\b", re.I), "regsvr32.exe /s /u /i: scrobj.dll", "T1218.010 -- Regsvr32 Scriptlet Execution"),
    (re.compile(r"\breg(?:\.exe)?\b[^\r\n]{0,80}\\currentversion\\run\b", re.I), r"reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "T1547.001 -- Registry Run Key Persistence"),
    (re.compile(r"\bschtasks(?:\.exe)?\b[^\r\n]{0,40}/create\b", re.I), "schtasks.exe /create /sc onlogon", "T1053.005 -- Scheduled Task Persistence"),
    (re.compile(r"\btaskkill(?:\.exe)?\b[^\r\n]{0,40}(?:msmpeng|windefend|sqlservr)", re.I), "taskkill.exe /f /im msmpeng.exe", "T1562.001 -- Security Service Termination"),
    (re.compile(r"\bwevtutil(?:\.exe)?\b[^\r\n]{0,30}\bcl\b", re.I), "wevtutil.exe cl Security", "T1070.001 -- Event Log Clearing"),
    (re.compile(r"\bwmic(?:\.exe)?\b[^\r\n]{0,50}(?:process\s+call\s+create|shadowcopy\s+delete)", re.I), "wmic.exe process call create", "T1047 -- Windows Management Instrumentation"),
    (re.compile(r"\bshutdown(?:\.exe)?\b[^\r\n]{0,20}/[sr]\b", re.I), "cmd.exe /c shutdown.exe /s /t 0", "T1529 -- System Shutdown/Reboot Command"),
]


def _is_https_request() -> bool:
    """Return True when the incoming request arrived over TLS directly or via reverse proxy."""
    return request.is_secure or (
        _is_trusted_proxy_request()
        and request.headers.get("X-Forwarded-Proto", "").split(",", 1)[0].strip().lower() == "https"
    )


def _is_trusted_proxy_request() -> bool:
    """Only honor forwarded headers when the immediate peer is a configured proxy."""
    remote = request.remote_addr or "127.0.0.1"
    return _TRUST_PROXY or remote in _TRUSTED_PROXIES


def _get_client_ip() -> str:
    """Extract client IP, trusting forwarded headers only from configured/local proxies."""
    remote = request.remote_addr or "127.0.0.1"
    if _is_trusted_proxy_request():
        cf_ip = request.headers.get("CF-Connecting-IP")
        if cf_ip:
            try:
                ipaddress.ip_address(cf_ip.strip())
                return cf_ip.strip()
            except ValueError:
                pass
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            client_ip = forwarded.split(",")[0].strip()
            try:
                ipaddress.ip_address(client_ip)
                return client_ip
            except ValueError:
                pass
    return remote


def _check_rate_limit(bucket_key: str, limit: int, window: int = 60) -> tuple[bool, int, int]:
    """Thread-safe sliding-window rate limiter returning (limited, remaining, retry_after)."""
    now = time.time()
    with _rate_limit_lock:
        timestamps = [ts for ts in _rate_limit_store[bucket_key] if now - ts < window]
        _rate_limit_store[bucket_key] = timestamps
        if len(timestamps) >= limit:
            retry_after = max(1, int(window - (now - timestamps[0])))
            return True, 0, retry_after

        timestamps.append(now)
        remaining = max(0, limit - len(timestamps))

        if len(_rate_limit_store) > 1000:
            for key in list(_rate_limit_store.keys()):
                pruned = [ts for ts in _rate_limit_store[key] if now - ts < window]
                if pruned:
                    _rate_limit_store[key] = pruned
                else:
                    del _rate_limit_store[key]

        return False, remaining, 0


VM_QUEUE_ENABLED = install_queue(app, _is_https_request, _get_client_ip, _check_rate_limit)
if VM_QUEUE_ENABLED:
    # The public upload handler must never launch a VM, including on a misconfigured host.
    STATIC_ONLY_ANALYSIS = True
    STATIC_VM_NOTICE = "This was a static upload. Request a separate run in the private VM queue."


def _rate_limit_response(message: str, limit: int, retry_after: int):
    """Build an RFC 6585 429 Too Many Requests JSON response."""
    resp = jsonify({
        "status": "error",
        "message": message,
        "code": 429,
        "retry_after": retry_after,
    })
    resp.status_code = 429
    resp.headers["Retry-After"] = str(retry_after)
    resp.headers["X-RateLimit-Limit"] = str(limit)
    resp.headers["X-RateLimit-Remaining"] = "0"
    return resp


def _store_detonation_record(keys: list[str], payload: dict) -> None:
    """Persist detonation state in a bounded LRU cache."""
    with _detonation_lock:
        for key in keys:
            if not key:
                continue
            if key in _latest_detonations:
                _latest_detonations.move_to_end(key)
            _latest_detonations[key] = payload
        while len(_latest_detonations) > _MAX_DETONATION_CACHE:
            _latest_detonations.popitem(last=False)


def _extract_static_indicators(file_path: str, safe_name: str) -> tuple[list[str], list[str]]:
    """Scan bounded binary/script bytes for boundary-matched suspicious commands."""
    chunks = []
    read_total = 0
    with open(file_path, "rb") as fh:
        while read_total < _MAX_STATIC_SCAN_BYTES:
            block = fh.read(min(1024 * 1024, _MAX_STATIC_SCAN_BYTES - read_total))
            if not block:
                break
            chunks.append(block)
            read_total += len(block)

    raw_bytes = b"".join(chunks)
    ascii_text = raw_bytes.decode("ascii", errors="ignore")
    utf16_text = raw_bytes.decode("utf-16le", errors="ignore")
    corpus = f"{safe_name}\n{ascii_text}\n{utf16_text}"

    tokens = []
    techniques = []
    for regex, token_rep, mitre_label in _STATIC_PATTERNS:
        if regex.search(corpus):
            tokens.append(token_rep)
            techniques.append(mitre_label)
    return tokens, techniques


def _classify_pe_artifact(file_path: str) -> dict | None:
    """Extract EMBER2024 PE features and run LightGBM classification for PE binaries."""
    vec, summary = pe_features.extract_pe_features_from_file(file_path)
    if vec is None or not summary.get("is_pe"):
        return None

    techniques: list[str] = []
    if summary.get("high_entropy_sections"):
        techniques.append(
            "T1027 -- Obfuscated/High-Entropy PE Sections ("
            + ", ".join(summary["high_entropy_sections"][:4])
            + ")"
        )
    if summary.get("wx_sections"):
        techniques.append(
            "T1055 -- Writable + Executable (RWX) PE Sections ("
            + ", ".join(summary["wx_sections"][:4])
            + ")"
        )
    if summary.get("suspicious_apis"):
        techniques.append(
            "T1106 -- High-Risk Win32 API Imports ("
            + ", ".join(summary["suspicious_apis"][:5])
            + ")"
        )

    tokens: list[str] = [
        f"arch:{summary.get('machine', 'unknown')}",
        f"entropy:{summary.get('file_entropy', 0.0)}",
        f"sections:{summary.get('num_sections', 0)}",
        f"imports:{summary.get('num_import_funcs', 0)}",
        "signed:yes" if summary.get("has_authenticode") else "signed:no",
    ]
    for api in summary.get("suspicious_apis", [])[:8]:
        tokens.append(api)
    for ind in summary.get("string_indicators", [])[:8]:
        tokens.append(f"str:{ind}")

    result: dict = {
        "is_pe": True,
        "summary": summary,
        "techniques": techniques,
        "tokens": tokens,
        "prediction": "UNKNOWN",
        "confidence": 0.0,
        "mal_prob": None,
        "label": None,
    }

    if ember_booster is not None:
        mal_prob = float(ember_booster.predict(vec.reshape(1, -1))[0]) * 100.0
        benign_prob = 100.0 - mal_prob
        is_malicious = mal_prob >= 50.0
        result.update({
            "prediction": "MALICIOUS" if is_malicious else "BENIGN",
            "confidence": round(mal_prob if is_malicious else benign_prob, 1),
            "mal_prob": round(mal_prob, 2),
            "label": 1 if is_malicious else 0,
        })

    return result


@app.before_request
def handle_security_gate():
    """Enforce reverse-proxy HTTPS redirect and double-submit CSRF checks on POST APIs."""
    if (
        _is_trusted_proxy_request()
        and request.headers.get("X-Forwarded-Proto", "").split(",", 1)[0].strip().lower() == "http"
    ):
        secure_url = request.url.replace("http://", "https://", 1)
        return redirect(secure_url, code=301)

    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        if request.path in ("/upload-file", "/api/analyze-url"):
            token = request.headers.get("X-CSRF-Token")
            if not token and request.form:
                token = request.form.get("csrf_token")
            if not token and request.is_json:
                token = (request.get_json(silent=True) or {}).get("csrf_token")

            cookie_token = request.cookies.get("ts_csrf_token")
            if not token or not cookie_token or not secrets.compare_digest(token, cookie_token):
                logger.warning("CSRF rejected on %s from %s", request.path, _get_client_ip())
                return (
                    jsonify({
                        "status": "error",
                        "message": "CSRF validation failed: Missing or invalid security token.",
                        "code": 403,
                    }),
                    403,
                )


@app.after_request
def set_security_headers(response):
    """Attach security headers and appropriate cache directives."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "accelerometer=(), camera=(), clipboard-read=(), "
        "clipboard-write=(self), geolocation=(), gyroscope=(), "
        "magnetometer=(), microphone=()"
    )

    if _is_https_request():
        response.headers["Strict-Transport-Security"] = (
            "max-age=63072000; includeSubDomains; preload"
        )

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data: blob:; "
        "connect-src 'self' ws: wss: http: https:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none';"
    )
    if request.path == "/vm":
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        )
        response.headers["Referrer-Policy"] = "no-referrer"

    if request.path.startswith("/static/") or request.path == "/favicon.ico":
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    elif request.path.startswith("/uploads/"):
        response.headers["Cache-Control"] = "public, max-age=3600"
    else:
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"

    return response


@app.errorhandler(400)
def err_bad_request(exc):
    logger.warning("400 Bad Request from %s: %s", _get_client_ip(), exc)
    return jsonify({"status": "error", "message": "Bad request.", "code": 400}), 400


@app.errorhandler(404)
def err_not_found(exc):
    return jsonify({"status": "error", "message": "Resource not found.", "code": 404}), 404


@app.errorhandler(413)
def err_payload_too_large(exc):
    logger.warning("413 Payload Too Large from %s", _get_client_ip())
    return (
        jsonify({
            "status": "error",
            "message": "File exceeds the 50 MB maximum upload size.",
            "code": 413,
        }),
        413,
    )


@app.errorhandler(429)
def err_too_many_requests(exc):
    return (
        jsonify({
            "status": "error",
            "message": "Too many requests. Please wait before retrying.",
            "code": 429,
        }),
        429,
    )


@app.errorhandler(500)
def err_internal(exc):
    logger.error("500 Internal Server Error: %s", exc)
    return (
        jsonify({
            "status": "error",
            "message": "An internal server error occurred.",
            "code": 500,
        }),
        500,
    )


def _validate_url(url: str) -> tuple[bool, str, str]:
    """Normalize and validate user-supplied URL against SSRF checks."""
    if not url or not isinstance(url, str):
        return False, "URL must be a non-empty string.", ""

    url = url.strip()
    if not url.startswith("http://") and not url.startswith("https://") and "://" not in url:
        url = "https://" + url

    check = url_scanner.validate_url_for_ssrf(url)
    if not check["valid"]:
        return False, check["reason"], url

    return True, "", url


def emit_status_log(msg: str, level: str = "info", recipient: str | None = None) -> None:
    """Send a timestamped progress message to the requesting socket only."""
    msg_lower = msg.lower()
    if "[error]" in msg_lower or "critical" in msg_lower or "fail" in msg_lower:
        level = "error"
    elif "[success]" in msg_lower:
        level = "success"
    elif "[warning]" in msg_lower or "warn" in msg_lower:
        level = "warning"

    payload = {
        "message": msg,
        "msg": msg,
        "type": level,
        "level": level,
        "timestamp": datetime.now().strftime("%H:%M:%S"),
    }
    if recipient:
        socketio.emit("log", payload, to=recipient)


@app.route("/")
def index():
    """Render dashboard and issue CSRF cookie + meta token."""
    client_ip = _get_client_ip()
    logger.info("GET / from %s", client_ip)

    csrf_token = request.cookies.get("ts_csrf_token")
    if not csrf_token or len(csrf_token) != 64:
        csrf_token = secrets.token_hex(32)

    is_https = _is_https_request()
    resp = make_response(
        render_template(
            "index.html",
            csrf_token=csrf_token,
            is_https=is_https,
            static_only_analysis=STATIC_ONLY_ANALYSIS,
            vm_queue_enabled=VM_QUEUE_ENABLED,
            pe_model_loaded=ember_booster is not None,
            behavior_model_loaded=ml_model is not None,
        )
    )
    resp.set_cookie(
        "ts_csrf_token",
        csrf_token,
        httponly=False,
        samesite="Lax",
        secure=is_https,
        max_age=86400,
    )
    return resp


@app.route("/favicon.ico")
def favicon():
    """Serve application favicon."""
    static_dir = os.path.join(BASE_DIR, "static")
    if os.path.exists(os.path.join(static_dir, "favicon.ico")):
        return send_from_directory(
            static_dir,
            "favicon.ico",
            mimetype="image/vnd.microsoft.icon",
        )
    return "", 204


@app.route("/healthz")
def health_check():
    """Lightweight readiness endpoint for container and hosting platform checks."""
    return jsonify({"status": "ok"}), 200


@app.route("/uploads/<path:filename>")
def serve_upload(filename: str):
    """Serve generated PNG captures and TXT telemetry reports only."""
    client_ip = _get_client_ip()
    limited, _, retry_after = _check_rate_limit(f"uploads_{client_ip}", limit=60, window=60)
    if limited:
        return _rate_limit_response(
            f"Artifact download rate limit exceeded. Wait {retry_after} seconds.",
            limit=60,
            retry_after=retry_after,
        )

    safe_name = secure_filename(filename)
    if not safe_name or safe_name != filename:
        return jsonify({"status": "error", "message": "Invalid filename."}), 400

    _, ext = os.path.splitext(safe_name)
    prefix = ARTIFACT_PREFIXES.get(ext.lower())
    if not prefix or not safe_name.startswith(prefix):
        return (
            jsonify({
                "status": "error",
                "message": "File type not permitted for download.",
            }),
            403,
        )

    target_path = os.path.abspath(os.path.join(UPLOADS_DIR, safe_name))
    if not target_path.startswith(UPLOADS_DIR + os.sep):
        return jsonify({"status": "error", "message": "Access denied."}), 403

    if not os.path.exists(target_path):
        return jsonify({"status": "error", "message": "Artifact not found."}), 404

    return send_from_directory(UPLOADS_DIR, safe_name)


def parse_behavioral_telemetry(log_data: str) -> dict:
    """Parse guest VM or static extraction telemetry into structured categories."""
    telemetry = {
        "processes": [],
        "techniques": [],
        "network_beacons": [],
        "dropped_files": [],
        "registry_keys": [],
        "tokens": [],
        "threat_score": 0,
        "behavioral_verdict": "BENIGN",
        "raw_log": log_data.strip() if log_data else "No telemetry data recorded.",
    }

    if not log_data:
        return telemetry

    for line in log_data.splitlines():
        line_clean = line.strip()
        if not line_clean:
            continue

        if "[PROCESS-SPAWN]" in line_clean:
            telemetry["processes"].append(line_clean.split("[PROCESS-SPAWN]", 1)[1].strip())
        elif "New processes spawned:" in line_clean:
            spawned_part = line_clean.split("New processes spawned:", 1)[1].strip()
            for proc in spawned_part.split():
                telemetry["processes"].append(proc.strip(",;"))
        elif "[SECURITY-ALERT]" in line_clean:
            telemetry["techniques"].append(line_clean.split("[SECURITY-ALERT]", 1)[1].strip())
        elif "[FILE-DROP]" in line_clean or "[FILE-ALERT]" in line_clean:
            file_info = re.sub(r"\[(FILE-DROP|FILE-ALERT)\]\s*", "", line_clean).strip()
            telemetry["dropped_files"].append(file_info)
        elif "[NETWORK-BEACON]" in line_clean:
            telemetry["network_beacons"].append(line_clean.split("[NETWORK-BEACON]", 1)[1].strip())
        elif "[REGISTRY-PERSISTENCE]" in line_clean:
            telemetry["registry_keys"].append(line_clean.split("[REGISTRY-PERSISTENCE]", 1)[1].strip())
        elif "Overall Threat Score:" in line_clean:
            match = re.search(r"Overall Threat Score:\s*(\d+)", line_clean)
            if match:
                telemetry["threat_score"] = int(match.group(1))
        elif "Behavioral Verdict:" in line_clean:
            match = re.search(r"Behavioral Verdict:\s*(\w+)", line_clean)
            if match:
                telemetry["behavioral_verdict"] = match.group(1).upper()
        elif "[BEHAVIORAL-SUMMARY-TOKENS]" in line_clean:
            tokens_str = line_clean.split("[BEHAVIORAL-SUMMARY-TOKENS]", 1)[1].strip()
            telemetry["tokens"] = tokens_str.split()

    def _dedup(seq):
        seen = set()
        return [item for item in seq if not (item in seen or seen.add(item))]

    telemetry["processes"] = _dedup(telemetry["processes"])
    telemetry["techniques"] = _dedup(telemetry["techniques"])
    telemetry["dropped_files"] = _dedup(telemetry["dropped_files"])
    telemetry["network_beacons"] = _dedup(telemetry["network_beacons"])
    telemetry["registry_keys"] = _dedup(telemetry["registry_keys"])

    if not telemetry["tokens"] and log_data:
        words = re.findall(r"\b[a-zA-Z0-9_.\-]{3,}\b", log_data)
        noise = {
            "the", "and", "from", "for", "with", "all", "true", "false",
            "none", "warning", "info", "success", "error", "line", "type",
        }
        telemetry["tokens"] = _dedup([w for w in words if w.lower() not in noise][:20])

    return telemetry


@app.route("/upload-file", methods=["POST"])
def handle_file_upload():
    """Accept an artifact, validate extension/size, hash it, and run detonation + ML analysis."""
    client_ip = _get_client_ip()
    logger.info("POST /upload-file from %s", client_ip)

    limited, _, retry_after = _check_rate_limit(f"upload_{client_ip}", limit=10, window=60)
    if limited:
        return _rate_limit_response(
            f"Upload rate limit exceeded. Please wait {retry_after} seconds before retrying.",
            limit=10,
            retry_after=retry_after,
        )

    if not request.files:
        return jsonify({"status": "error", "message": "No file received by the server."}), 400

    file_key = next(iter(request.files.keys()))
    uploaded = request.files[file_key]
    if not uploaded or not uploaded.filename:
        return jsonify({"status": "error", "message": "No selected file."}), 400

    safe_name = secure_filename(uploaded.filename)
    if not safe_name:
        return jsonify({"status": "error", "message": "Invalid filename."}), 400

    _, ext = os.path.splitext(safe_name)
    if ext.lower() not in ALLOWED_EXTENSIONS:
        return (
            jsonify({
                "status": "error",
                "message": (
                    f"File extension '{ext}' is not permitted. "
                    f"Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}"
                ),
            }),
            400,
        )

    uploaded.seek(0, os.SEEK_END)
    file_size_bytes = uploaded.tell()
    uploaded.seek(0)
    if file_size_bytes > MAX_FILE_SIZE:
        return (
            jsonify({
                "status": "error",
                "message": "File exceeds the 50 MB maximum upload size.",
            }),
            413,
        )

    stored_name = f"{uuid.uuid4().hex}_{safe_name}"
    host_file_path = os.path.abspath(os.path.join(UPLOADS_DIR, stored_name))
    if not host_file_path.startswith(UPLOADS_DIR + os.sep):
        return jsonify({"status": "error", "message": "Invalid file path."}), 400

    uploaded.save(host_file_path)
    logger.info("Saved artifact '%s' (%d bytes) from %s", stored_name, file_size_bytes, client_ip)

    sha256_hash = hashlib.sha256()
    try:
        with open(host_file_path, "rb") as fh:
            for block in iter(lambda: fh.read(4096), b""):
                sha256_hash.update(block)
        file_sha256 = sha256_hash.hexdigest()
        file_size_bytes = os.path.getsize(host_file_path)
    except Exception as exc:
        logger.error("SHA-256 error for '%s': %s", stored_name, exc)
        file_sha256 = "Unknown"
        file_size_bytes = 0

    emit_status_log(f"Artifact deposited: '{safe_name}' ({file_size_bytes} bytes)", "info")
    emit_status_log(f"SHA256: {file_sha256}", "info")
    emit_status_log("Artifact staged. Starting background analysis...", "success")

    initial_payload = {
        "status": "pending",
        "message": (
            "Static file analysis in progress."
            if STATIC_ONLY_ANALYSIS
            else "Detonation and behavioral analysis in progress."
        ),
        "filename": safe_name,
        "stored_filename": stored_name,
        "sha256": file_sha256,
        "size": file_size_bytes,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    _store_detonation_record([file_sha256, stored_name], initial_payload)

    def _run_background_detonation():
        stream_log = emit_status_log

        # Pre-compute EMBER2024 PE static feature analysis when uploaded file is a PE binary
        pe_analysis = None
        try:
            pe_analysis = _classify_pe_artifact(host_file_path)
            if pe_analysis:
                summ = pe_analysis["summary"]
                stream_log(
                    f"[*] PE Binary detected ({summ['machine']}, {summ['num_sections']} sections, "
                    f"entropy {summ['file_entropy']}, {summ['num_import_funcs']} imports).",
                    "info",
                )
                if pe_analysis["label"] == 1:
                    stream_log(
                        f"[CRITICAL] EMBER2024 LightGBM PE classifier: MALICIOUS ({pe_analysis['confidence']:.1f}% probability).",
                        "error",
                    )
                elif pe_analysis["label"] == 0:
                    stream_log(
                        f"[SUCCESS] EMBER2024 LightGBM PE classifier: BENIGN ({pe_analysis['confidence']:.1f}% probability).",
                        "success",
                    )
        except Exception as exc:
            logger.warning("PE static analysis notice for '%s': %s", stored_name, exc)

        vm_result = {"executed": False, "report_path": None, "error": None}
        if STATIC_ONLY_ANALYSIS:
            stream_log(
                "[*] Static mode selected. Skipping VirtualBox execution.",
                "info",
            )
        else:
            try:
                stream_log(f"[*] Attempting VirtualBox detonation for '{safe_name}'...", "info")
                res = sandbox_controller.detonate_file(host_file_path, emit_log=stream_log)
                if isinstance(res, dict):
                    vm_result = res
            except Exception as exc:
                # CLI exceptions can include arguments containing guest credentials.
                logger.warning("VirtualBox controller failed (%s)", type(exc).__name__)
                vm_result["error"] = "VirtualBox controller failed. Check the VM state before trying again."
                stream_log(vm_result["error"], "warning")

        # The controller already writes the guest log to this location.
        persisted_report = os.path.join(UPLOADS_DIR, f"report_{stored_name}.txt")
        report_path = vm_result.get("report_path") or persisted_report
        log_data = ""
        analysis_mode = "dynamic_vm" if vm_result.get("executed") else "static_fallback"

        if vm_result.get("executed") and report_path and os.path.exists(report_path):
            try:
                with open(report_path, "r", encoding="utf-8", errors="ignore") as fh:
                    log_data = fh.read()
            except Exception as exc:
                stream_log(f"[WARNING] Could not read VM telemetry report: {exc}", "warning")

        static_techniques: list[str] = []
        static_indicators_found = False
        static_check_failed = False
        if not log_data:
            analysis_mode = "ember_pe_static" if (pe_analysis and pe_analysis.get("label") is not None) else "static_fallback"
            stream_log(
                "[*] Dynamic VM telemetry unavailable; running static indicator & PE ML analysis...",
                "info",
            )
            try:
                matched_tokens, static_techniques = _extract_static_indicators(host_file_path, safe_name)
                if matched_tokens:
                    static_indicators_found = True

                if pe_analysis:
                    summ = pe_analysis["summary"]
                    pe_alert_lines = [f"[SECURITY-ALERT] {t}" for t in pe_analysis["techniques"]]
                    cmd_alert_lines = [f"[SECURITY-ALERT] {t}" for t in static_techniques]
                    all_alerts = "\n".join(pe_alert_lines + cmd_alert_lines)
                    combined_tokens = list(pe_analysis["tokens"]) + matched_tokens
                    pe_header_block = (
                        f"INFO: EMBER2024 Win64 LightGBM Static PE Analysis (VM telemetry unavailable)\n"
                        f"INFO: Machine={summ['machine']} | Subsystem={summ['subsystem']} | "
                        f"Sections={summ['num_sections']} | Entropy={summ['file_entropy']} | "
                        f"Imports={summ['num_import_dlls']} DLLs ({summ['num_import_funcs']} APIs) | "
                        f"Signed={summ['has_authenticode']} | Overlay={summ['overlay_size']} bytes\n"
                        f"INFO: EMBER2024 Prediction={pe_analysis['prediction']} "
                        f"(Confidence={pe_analysis['confidence']}%, MaliciousProb={pe_analysis['mal_prob']}%)\n"
                    )
                    log_data = (
                        pe_header_block
                        + (f"{all_alerts}\n" if all_alerts else "")
                        + f"[BEHAVIORAL-SUMMARY-TOKENS] {' '.join(combined_tokens)}"
                    )
                    if pe_analysis["techniques"]:
                        static_techniques = list(pe_analysis["techniques"]) + static_techniques
                elif matched_tokens:
                    joined_tokens = " ".join(matched_tokens)
                    alert_lines = "\n".join(f"[SECURITY-ALERT] {t}" for t in static_techniques)
                    log_data = (
                        f"INFO: Static heuristic fallback scan (VM telemetry unavailable)\n"
                        f"{alert_lines}\n"
                        f"[BEHAVIORAL-SUMMARY-TOKENS] {joined_tokens}"
                    )
                    stream_log(
                        f"[WARNING] Static fallback detected {len(matched_tokens)} suspicious command indicator(s).",
                        "warning",
                    )
                else:
                    log_data = (
                        f"INFO: Static heuristic fallback scan (VM telemetry unavailable)\n"
                        f"INFO: No suspicious static command indicators matched for {safe_name}.\n"
                        f"[BEHAVIORAL-SUMMARY-TOKENS] no_static_indicators"
                    )
                    stream_log("[INFO] No suspicious command indicators found in static scan.", "info")
            except Exception as exc:
                static_check_failed = True
                logger.warning("Static pattern check failed for %s: %s", stored_name, exc)
                log_data = "INFO: Static pattern check could not be completed."

        # Classify extracted telemetry using EMBER2024 PE LightGBM and/or Behavioral Random Forest
        classification_result = {
            "status": "completed",
            "prediction": "UNKNOWN",
            "confidence": 0.0,
            "model_source": "Unavailable",
        }
        if analysis_mode == "ember_pe_static" and pe_analysis and pe_analysis.get("label") is not None:
            classification_result = {
                "prediction": pe_analysis["prediction"],
                "confidence": pe_analysis["confidence"],
                "label": pe_analysis["label"],
                "model_source": "EMBER2024_Win64_LightGBM",
            }
        elif static_check_failed:
            stream_log("Static checks failed. No verdict is available.", "warning")
        elif analysis_mode == "static_fallback" and not static_indicators_found:
            classification_result = {
                "prediction": "BENIGN",
                "confidence": 85.0,
                "label": 0,
                "model_source": "Static_Heuristic_Fallback",
            }
            stream_log("[SUCCESS] Static fallback found no suspicious indicators (BENIGN).", "success")
        elif ml_model and log_data:
            token_match = re.search(r"\[BEHAVIORAL-SUMMARY-TOKENS\]\s*(.*)", log_data)
            ml_input = token_match.group(1).strip() if token_match and token_match.group(1).strip() else log_data
            stream_log("[*] Running Random Forest classifier on extracted behavioral tokens...", "info")
            try:
                vectorizer_step = getattr(ml_model, "named_steps", {}).get("features")
                has_known_features = True
                if vectorizer_step is not None:
                    has_known_features = vectorizer_step.transform([ml_input]).nnz > 0

                if not has_known_features:
                    classification_result["no_known_features"] = True
                    stream_log("No familiar features to classify. Verdict unavailable.", "warning")
                else:
                    probs = ml_model.predict_proba([ml_input])[0]
                    prediction = int(ml_model.predict([ml_input])[0])
                    mal_prob = float(probs[1] * 100) if len(probs) > 1 else 0.0
                    benign_prob = float(probs[0] * 100)

                    if prediction == 1:
                        stream_log(
                            f"[CRITICAL] Classifier verdict: MALICIOUS ({mal_prob:.1f}% probability).",
                            "error",
                        )
                        classification_result = {
                            "prediction": "MALICIOUS",
                            "confidence": round(mal_prob, 1),
                            "label": 1,
                            "model_source": "Behavioral_RandomForest",
                        }
                    else:
                        stream_log(
                            f"[SUCCESS] Classifier verdict: BENIGN ({benign_prob:.1f}% probability).",
                            "success",
                        )
                        classification_result = {
                            "prediction": "BENIGN",
                            "confidence": round(benign_prob, 1),
                            "label": 0,
                            "model_source": "Behavioral_RandomForest",
                        }
            except Exception as exc:
                stream_log(f"[ERROR] ML classification failed: {exc}", "error")
                logger.error("ML inference error for '%s': %s", stored_name, exc)
        elif not ml_model:
            stream_log("[WARNING] ML model unavailable; skipping automated classification.", "warning")

        # In dynamic VM mode, also incorporate EMBER2024 PE static verdict if VM observed no malicious behavior
        if (
            analysis_mode == "dynamic_vm"
            and pe_analysis
            and pe_analysis.get("label") == 1
            and classification_result.get("label") != 1
            and float(pe_analysis.get("confidence", 0.0)) >= 70.0
        ):
            stream_log(
                f"[WARNING] Dynamic VM behavior appeared quiet, but EMBER2024 PE classifier flagged MALICIOUS ({pe_analysis['confidence']:.1f}%).",
                "warning",
            )
            classification_result = {
                "prediction": "MALICIOUS",
                "confidence": pe_analysis["confidence"],
                "label": 1,
                "model_source": "EMBER2024_Win64_LightGBM+VM",
            }
            if pe_analysis["techniques"]:
                static_techniques = list(pe_analysis["techniques"]) + static_techniques

        telemetry_details = parse_behavioral_telemetry(log_data)
        if not telemetry_details["techniques"] and static_techniques:
            telemetry_details["techniques"] = static_techniques
        elif static_techniques:
            existing_t = set(telemetry_details["techniques"])
            for t in static_techniques:
                if t not in existing_t:
                    telemetry_details["techniques"].append(t)
                    existing_t.add(t)

        if not telemetry_details.get("threat_score"):
            if classification_result.get("prediction") == "MALICIOUS":
                telemetry_details["threat_score"] = max(50, int(round(classification_result["confidence"])))
                telemetry_details["behavioral_verdict"] = "MALICIOUS"
            elif classification_result.get("prediction") == "BENIGN":
                telemetry_details["threat_score"] = max(1, int(round(100 - classification_result["confidence"])))
                telemetry_details["behavioral_verdict"] = "BENIGN"

        vm_notice = STATIC_VM_NOTICE if STATIC_ONLY_ANALYSIS else vm_result.get("error")
        if log_data and (analysis_mode != "dynamic_vm" or report_path != persisted_report):
            try:
                with open(persisted_report, "w", encoding="utf-8") as fh:
                    if vm_notice:
                        fh.write(f"INFO: VirtualBox - {vm_notice}\n")
                    fh.write(log_data)
            except Exception as exc:
                logger.warning("Failed writing report artifact: %s", exc)

        report_url = f"/uploads/{os.path.basename(persisted_report)}" if os.path.exists(persisted_report) else None

        def _summarize_vm_impact(telemetry: dict, vm_res: dict, mode: str) -> str:
            if mode != "dynamic_vm" or not vm_res.get("executed"):
                return "VirtualBox detonation did not run; system behavior was not observed in a live guest."
            actions = []
            if vm_res.get("guest_disrupted"):
                actions.append("disrupted or shut down the guest system")
            procs = telemetry.get("processes") or []
            if procs:
                actions.append(f"spawned {len(procs)} process(es)")
            files = telemetry.get("files") or []
            if files:
                actions.append(f"created or modified {len(files)} file(s)")
            reg = telemetry.get("registry") or []
            if reg:
                actions.append(f"modified {len(reg)} registry key(s)")
            net = telemetry.get("network") or []
            if net:
                actions.append(f"initiated {len(net)} network connection(s)")
            if not actions:
                return "Executed inside the isolated Windows guest with no observed process, file, registry, or network changes."
            return "When run in the isolated Windows guest, this file " + ", ".join(actions) + "."

        detonation_payload = {
            "status": "completed",
            "analysis_mode": analysis_mode,
            "system_impact": _summarize_vm_impact(telemetry_details, vm_result, analysis_mode),
            "static_check_failed": static_check_failed,
            "guest_disrupted": bool(vm_result.get("guest_disrupted")),
            "vm_error": vm_result.get("error"),
            "vm_notice": vm_notice,
            "vm_executed": bool(vm_result.get("executed")),
            "filename": safe_name,
            "stored_filename": stored_name,
            "sha256": file_sha256,
            "size": file_size_bytes,
            "classification": classification_result,
            "pe_analysis": pe_analysis["summary"] if pe_analysis else None,
            "telemetry": telemetry_details,
            "report_url": report_url,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

        _store_detonation_record([file_sha256, stored_name], detonation_payload)
        # File uploads arrive over HTTP, so there is no reliable socket session to target.
        # The polling API looks up an identifier and does not authenticate users.
        logger.info("Analysis cycle complete for %s", stored_name)

    def background_detonation():
        try:
            _run_background_detonation()
        except Exception as exc:
            logger.exception("Background analysis failed for %s", stored_name)
            failure_payload = {
                **initial_payload,
                "status": "error",
                "message": "Background analysis failed. See the server log for details.",
                "classification": {
                    "prediction": "UNKNOWN",
                    "confidence": 0.0,
                    "model_source": "Unavailable",
                },
            }
            _store_detonation_record([file_sha256, stored_name], failure_payload)

    threading.Thread(target=background_detonation, daemon=True).start()

    return jsonify({
        "status": "success",
        "message": "File uploaded and analysis started.",
        "filename": safe_name,
        "stored_filename": stored_name,
        "sha256": file_sha256,
        "size": file_size_bytes,
    })


@app.route("/api/detonation-result/<identifier>", methods=["GET"])
def api_get_detonation_result(identifier: str):
    """Retrieve detonation status/result by SHA-256 or stored filename."""
    with _detonation_lock:
        res = _latest_detonations.get(identifier)
    if not res:
        return (
            jsonify({
                "status": "pending",
                "message": "Detonation analysis in progress or record not found.",
            }),
            200,
        )
    return jsonify(res), 200


@socketio.on("start_detonation")
def socket_start_detonation(data):
    """Acknowledge client detonation request."""
    filename = data.get("filename") if isinstance(data, dict) else None
    if filename:
        from flask import request as flask_request
        emit_status_log(f"Detonation queue confirmed for payload: {filename}", "info", flask_request.sid)


def run_url_investigation(target_url: str, recipient: str | None = None) -> dict:
    """Validate target URL, run Playwright reconnaissance, and emit results."""
    valid, reason, normalized_url = _validate_url(target_url)
    if not valid:
        logger.warning("URL scan blocked (%s): %s", reason, target_url)
        emit_status_log(f"[ERROR] URL validation failed: {reason}", "error", recipient)
        err_result = {"status": "error", "message": reason, "url": target_url}
        if recipient:
            socketio.emit("url_analysis_result", err_result, to=recipient)
        return err_result

    emit_status_log("Reconnaissance engine initialized.", "info", recipient)
    emit_status_log(f"Scanning target: {normalized_url}", "info", recipient)

    try:
        logger_cb = lambda message, level="info": emit_status_log(message, level, recipient)
        result = url_scanner.inspect_url_deep(normalized_url, emit_log=logger_cb)
        if result.get("status") == "error":
            if recipient:
                socketio.emit("url_analysis_result", result, to=recipient)
            return result
        emit_status_log("[SUCCESS] URL analysis complete.", "success", recipient)
        if recipient:
            socketio.emit("url_analysis_result", result, to=recipient)
            socketio.emit("analysis_complete", {"status": "done", "url": normalized_url}, to=recipient)
        return result
    except Exception as exc:
        emit_status_log(f"[ERROR] Headless reconnaissance failed: {exc}", "error", recipient)
        logger.error("URL investigation exception for %s: %s", normalized_url, exc)
        err_result = {"status": "error", "message": str(exc), "url": normalized_url}
        if recipient:
            socketio.emit("url_analysis_result", err_result, to=recipient)
        return err_result


def _dispatch_ws_url_scan(data, key_order: tuple[str, ...]) -> None:
    """Shared handler for WebSocket URL scan events."""
    client_ip = _get_client_ip()
    limited, _, retry_after = _check_rate_limit(f"ws_scan_{client_ip}", limit=15, window=60)
    if limited:
        from flask import request as flask_request
        recipient = flask_request.sid
        emit_status_log(
            f"[ERROR] Scan rate limit exceeded. Wait {retry_after}s before retrying.",
            "error",
            recipient,
        )
        socketio.emit("url_analysis_result", {
            "status": "error",
            "message": f"Scan rate limit exceeded. Wait {retry_after} seconds before retrying.",
        }, to=recipient)
        return

    payload = data if isinstance(data, dict) else {}
    target_url = next((payload.get(k) for k in key_order if payload.get(k)), None)
    if not target_url:
        emit_status_log("[ERROR] Target URL missing in scan request.", "error", request.sid)
        return

    logger.info("WebSocket URL scan requested for %s from %s", target_url, client_ip)
    threading.Thread(
        target=run_url_investigation,
        args=(target_url, request.sid),
        daemon=True,
    ).start()


@socketio.on("start_url_scan")
def handle_start_url_scan(data):
    """Primary WebSocket event for launching URL scans."""
    _dispatch_ws_url_scan(data, ("target_url", "url", "link"))


@socketio.on("analyze_url")
def handle_analyze_url(data):
    """Backward-compatible WebSocket alias for URL scans."""
    _dispatch_ws_url_scan(data, ("link", "target_url", "url"))


@app.route("/api/analyze-url", methods=["POST"])
def api_analyze_url():
    """REST endpoint for synchronous URL reconnaissance."""
    client_ip = _get_client_ip()
    logger.info("POST /api/analyze-url from %s", client_ip)

    limited, _, retry_after = _check_rate_limit(f"api_{client_ip}", limit=20, window=60)
    if limited:
        return _rate_limit_response(
            f"Rate limit exceeded. Please wait {retry_after} seconds before retrying.",
            limit=20,
            retry_after=retry_after,
        )

    data = request.get_json(silent=True) or request.form.to_dict()
    target_url = data.get("url") or data.get("target_url") or data.get("link")
    if not target_url:
        return jsonify({"status": "error", "message": "No URL provided in request."}), 400

    valid, reason, normalized_url = _validate_url(target_url)
    if not valid:
        logger.warning("api_analyze_url blocked (%s): %s from %s", reason, target_url, client_ip)
        return jsonify({"status": "error", "message": reason}), 400

    try:
        result = url_scanner.inspect_url_deep(normalized_url, emit_log=emit_status_log)
        return jsonify(result)
    except Exception as exc:
        logger.error("api_analyze_url exception for %s: %s", normalized_url, exc)
        err_result = {"status": "error", "message": str(exc), "url": normalized_url}
        return jsonify(err_result), 500


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    logger.info("Starting Threat Sandbox Server on http://%s:%s", host, port)
    socketio.run(
        app,
        debug=False,
        host=host,
        port=port,
        allow_unsafe_werkzeug=True,
    )
