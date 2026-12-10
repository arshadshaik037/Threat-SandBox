"""Web origin reconnaissance, TLS auditing, security header grading, and SSRF guard."""

from datetime import datetime, timezone
from http import HTTPStatus
import ipaddress
import logging
import os
import re
import socket
import ssl
import urllib.parse

from playwright.sync_api import sync_playwright

logger = logging.getLogger("threat_sandbox.url_scanner")

# Private, loopback, link-local, CGNAT, and reserved ranges blocked by SSRF guard
_PRIVATE_RANGES = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.88.99.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.azure.internal",
    "metadata.aws.internal",
    "instance-data",
    "169.254.169.254",
}

_PERMITTED_PORTS = {80, 443, 8080, 8443, 8000, 8888}
_FORBIDDEN_SCHEMES = {
    "file",
    "ftp",
    "javascript",
    "data",
    "blob",
    "vbscript",
    "ldap",
    "dict",
    "gopher",
}
_MAX_URL_LENGTH = 2048

_BROWSER_PERMISSIONS = [
    {"name": "camera", "label": "Camera / Webcam", "risk": "High"},
    {"name": "microphone", "label": "Microphone / Audio", "risk": "High"},
    {"name": "geolocation", "label": "Geolocation / GPS Location", "risk": "High"},
    {"name": "notifications", "label": "Push Notifications", "risk": "Medium"},
    {"name": "clipboard-read", "label": "Clipboard Read Access", "risk": "High"},
    {"name": "clipboard-write", "label": "Clipboard Write Access", "risk": "Low"},
    {"name": "persistent-storage", "label": "Persistent Storage", "risk": "Low"},
    {"name": "accelerometer", "label": "Motion Sensors (Accelerometer)", "risk": "Low"},
    {"name": "gyroscope", "label": "Device Gyroscope", "risk": "Low"},
    {"name": "magnetometer", "label": "Device Magnetometer", "risk": "Low"},
]


def _is_private_ip(ip_str: str) -> bool:
    """Return True if ip_str resolves to a private, loopback, link-local, or reserved IP."""
    if not ip_str:
        return False
    cleaned = ip_str.split("%", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(cleaned)
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        if (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        ):
            return True
        return any(addr in network for network in _PRIVATE_RANGES)
    except ValueError:
        return False


def validate_url_for_ssrf(raw_url: str) -> dict:
    """Validate URL length, scheme, credentials, hostname, port, and resolved IPs against SSRF."""
    if not raw_url or not isinstance(raw_url, str):
        return {"valid": False, "reason": "URL must be a non-empty string.", "resolved_ips": []}

    url = raw_url.strip()
    if len(url) > _MAX_URL_LENGTH:
        return {
            "valid": False,
            "reason": f"URL exceeds maximum allowed length of {_MAX_URL_LENGTH} characters.",
            "resolved_ips": [],
        }

    parsed = urllib.parse.urlparse(url if "://" in url else f"https://{url}")
    scheme = parsed.scheme.lower()
    if scheme in _FORBIDDEN_SCHEMES:
        logger.warning("[SSRF-GUARD] Forbidden scheme rejected: %s", scheme)
        return {
            "valid": False,
            "reason": f"Scheme '{scheme}://' is not permitted. Only http:// and https:// are allowed.",
            "resolved_ips": [],
        }
    if scheme not in ("http", "https"):
        logger.warning("[SSRF-GUARD] Unknown scheme rejected: %s", scheme)
        return {
            "valid": False,
            "reason": f"Unknown scheme '{scheme}://'. Only http:// and https:// are allowed.",
            "resolved_ips": [],
        }

    if parsed.username or parsed.password:
        return {
            "valid": False,
            "reason": "URLs containing embedded credentials are not permitted.",
            "resolved_ips": [],
        }

    hostname = parsed.hostname
    if not hostname:
        return {
            "valid": False,
            "reason": "Could not extract a valid hostname from the URL.",
            "resolved_ips": [],
        }

    hostname_clean = hostname.lower().strip(".")
    if hostname_clean in _BLOCKED_HOSTNAMES or hostname_clean.endswith(".localhost") or hostname_clean.endswith(".local"):
        logger.warning("[SSRF-GUARD] Blocked restricted hostname: %s", hostname)
        return {
            "valid": False,
            "reason": f"Target host '{hostname}' is a restricted local or metadata hostname (SSRF blocked).",
            "resolved_ips": [],
        }

    if _is_private_ip(hostname_clean):
        logger.warning("[SSRF-GUARD] Blocked direct private IP literal: %s", hostname_clean)
        return {
            "valid": False,
            "reason": f"Target IP '{hostname}' belongs to a private or reserved address range (SSRF blocked).",
            "resolved_ips": [hostname_clean],
        }

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return {"valid": False, "reason": "Invalid port specified in URL.", "resolved_ips": []}

    if port not in _PERMITTED_PORTS:
        logger.warning("[SSRF-GUARD] Blocked non-standard port: %d", port)
        return {
            "valid": False,
            "reason": f"Port {port} is not permitted for reconnaissance. Permitted web ports: {sorted(_PERMITTED_PORTS)}.",
            "resolved_ips": [],
        }

    resolved_ips = []
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        seen = set()
        for item in addr_info:
            ip = item[4][0]
            if ip not in seen:
                seen.add(ip)
                resolved_ips.append(ip)
            if _is_private_ip(ip):
                logger.warning("[SSRF-GUARD] Blocked SSRF attempt to private IP: %s -> %s", hostname, ip)
                return {
                    "valid": False,
                    "reason": (
                        f"Target hostname '{hostname}' resolves to a private or loopback address ({ip}). "
                        "Scanning internal infrastructure is prohibited."
                    ),
                    "resolved_ips": resolved_ips,
                }
    except socket.gaierror:
        # Unresolvable external hostnames will report a normal DNS failure during lookup
        pass

    return {"valid": True, "reason": None, "resolved_ips": resolved_ips}


def parse_target_url(raw_url: str) -> dict:
    """Normalize and extract origin metadata from a target URL."""
    url = raw_url.strip()
    if not url:
        raise ValueError("URL cannot be empty.")
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    parsed = urllib.parse.urlparse(url)
    if not parsed.hostname:
        raise ValueError(f"Invalid hostname in URL: {raw_url}")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    origin = f"{parsed.scheme}://{parsed.hostname}"
    if (parsed.scheme == "https" and port != 443) or (parsed.scheme == "http" and port != 80):
        origin += f":{port}"

    return {
        "url": url,
        "scheme": parsed.scheme,
        "hostname": parsed.hostname,
        "port": port,
        "origin": origin,
        "path": parsed.path or "/",
        "query": parsed.query,
    }


def get_dns_and_network_info(hostname: str) -> dict:
    """Resolve A/AAAA DNS records and reverse PTR for hostname."""
    ip_addresses = []
    reverse_dns = "N/A"
    try:
        addr_info = socket.getaddrinfo(hostname, None)
        seen = set()
        for item in addr_info:
            ip = item[4][0]
            if ip not in seen:
                seen.add(ip)
                ip_addresses.append(ip)
    except Exception as exc:
        ip_addresses = [f"DNS resolution failed: {exc}"]

    primary_ip = (
        ip_addresses[0]
        if ip_addresses and not ip_addresses[0].startswith("DNS resolution failed")
        else "Unknown"
    )
    if primary_ip != "Unknown":
        try:
            reverse_dns = socket.gethostbyaddr(primary_ip)[0]
        except Exception:
            reverse_dns = "No PTR record found"

    return {
        "primary_ip": primary_ip,
        "all_ips": ip_addresses,
        "reverse_dns": reverse_dns,
    }


def _extract_x509_name(name_tuples) -> str:
    """Flatten OpenSSL subject/issuer RDN tuple pairs into a readable label."""
    if not name_tuples:
        return "Unknown"
    fields = {}
    for rdn in name_tuples:
        for key, value in rdn:
            fields[key] = value
    return fields.get("commonName") or fields.get("organizationName") or "Unknown"


def _parse_asn1_time(time_str: str) -> datetime | None:
    """Parse OpenSSL ASN.1 certificate timestamp strings into UTC datetimes."""
    if not time_str:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(time_str, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def get_ssl_cert_details(hostname: str, port: int = 443) -> dict:
    """Verify TLS certificate chain and extract cipher, protocol, and validity metadata."""
    verified_ctx = ssl.create_default_context()
    verified_ctx.check_hostname = True
    verified_ctx.verify_mode = ssl.CERT_REQUIRED

    try:
        with socket.create_connection((hostname, port), timeout=6) as sock:
            with verified_ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert(binary_form=False) or {}
                cipher = ssock.cipher()
                tls_version = ssock.version()
                return {
                    "has_ssl": True,
                    "cert_verified": True,
                    "verification_error": None,
                    "cipher": cipher[0] if cipher else "Unknown",
                    "tls_version": tls_version or "Unknown",
                    "issuer": _extract_x509_name(cert.get("issuer")),
                    "subject": _extract_x509_name(cert.get("subject")) or hostname,
                    "not_before": _parse_asn1_time(cert.get("notBefore")),
                    "not_after": _parse_asn1_time(cert.get("notAfter")),
                    "cert_raw": cert,
                }
    except ssl.SSLCertVerificationError as verify_exc:
        verification_error = str(verify_exc)
    except ssl.SSLError as ssl_exc:
        verification_error = str(ssl_exc)
    except Exception as exc:
        return {
            "has_ssl": False,
            "cert_verified": False,
            "verification_error": str(exc),
            "error": str(exc),
        }

    # Inspect unverified handshake details so untrusted certificates still surface diagnostics
    unverified_ctx = ssl.create_default_context()
    unverified_ctx.check_hostname = False
    unverified_ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((hostname, port), timeout=6) as sock:
            with unverified_ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cipher = ssock.cipher()
                tls_version = ssock.version()
                return {
                    "has_ssl": True,
                    "cert_verified": False,
                    "verification_error": verification_error,
                    "cipher": cipher[0] if cipher else "Unknown",
                    "tls_version": tls_version or "Unknown",
                    "issuer": "Untrusted / Unverified Certificate",
                    "subject": hostname,
                    "not_before": None,
                    "not_after": None,
                    "cert_raw": {},
                }
    except Exception as exc:
        return {
            "has_ssl": False,
            "cert_verified": False,
            "verification_error": verification_error or str(exc),
            "error": str(exc),
        }


def parse_permissions_policy_header(header_val: str) -> dict:
    """Parse Permissions-Policy or Feature-Policy header directives."""
    if not header_val:
        return {}

    parsed = {}
    directives = [d.strip() for d in header_val.split(",") if d.strip()]
    for directive in directives:
        match = re.match(r"^([a-zA-Z0-9_-]+)(?:=(.*))?$", directive)
        if not match:
            continue
        feature = match.group(1).lower()
        val = (match.group(2) or "").strip().strip('"')
        if val == "()":
            parsed[feature] = "Blocked / Disabled for all origins"
        elif "self" in val:
            parsed[feature] = "Restricted to same-origin (self)"
        elif val == "*":
            parsed[feature] = "Globally Allowed (*)"
        else:
            parsed[feature] = f"Allowed origins: {val}" if val else "Allowed"
    return parsed


def grade_security_headers(headers: dict) -> dict:
    """Score HTTP response security headers on a 0-100 scale and assign a letter grade."""
    lower_headers = {k.lower(): v for k, v in (headers or {}).items()}
    audit = {}
    score = 0
    max_score = 100

    # 1. HSTS (25 pts)
    hsts = lower_headers.get("strict-transport-security")
    if hsts:
        score += 25
        audit["HSTS"] = {
            "status": "PASS",
            "score": 25,
            "max": 25,
            "value": hsts,
            "info": "Strict-Transport-Security enforces HTTPS and mitigates downgrade attacks.",
        }
    else:
        audit["HSTS"] = {
            "status": "FAIL",
            "score": 0,
            "max": 25,
            "value": "Missing",
            "info": "HSTS header is absent; initial requests may be exposed to downgrade interception.",
        }

    # 2. Content-Security-Policy (25 pts)
    csp = lower_headers.get("content-security-policy")
    if csp:
        score += 25
        audit["CSP"] = {
            "status": "PASS",
            "score": 25,
            "max": 25,
            "value": csp[:120] + ("..." if len(csp) > 120 else ""),
            "info": "Content-Security-Policy constrains allowed script and resource origins.",
        }
    else:
        audit["CSP"] = {
            "status": "WARN",
            "score": 0,
            "max": 25,
            "value": "Missing",
            "info": "No CSP header found to constrain script or frame sources.",
        }

    # 3. X-Frame-Options / frame-ancestors (15 pts)
    xfo = lower_headers.get("x-frame-options")
    if xfo:
        score += 15
        audit["X-Frame-Options"] = {
            "status": "PASS",
            "score": 15,
            "max": 15,
            "value": xfo,
            "info": f"Configured as '{xfo}', mitigating clickjacking via unauthorized framing.",
        }
    elif csp and "frame-ancestors" in csp.lower():
        score += 15
        audit["X-Frame-Options"] = {
            "status": "PASS",
            "score": 15,
            "max": 15,
            "value": "CSP frame-ancestors active",
            "info": "Framing restrictions are enforced via CSP frame-ancestors.",
        }
    else:
        audit["X-Frame-Options"] = {
            "status": "FAIL",
            "score": 0,
            "max": 15,
            "value": "Missing",
            "info": "No clickjacking framing defense detected (X-Frame-Options or CSP frame-ancestors).",
        }

    # 4. X-Content-Type-Options (15 pts)
    xcto = lower_headers.get("x-content-type-options")
    if xcto and "nosniff" in xcto.lower():
        score += 15
        audit["X-Content-Type-Options"] = {
            "status": "PASS",
            "score": 15,
            "max": 15,
            "value": xcto,
            "info": "nosniff enforces strict MIME interpretation.",
        }
    else:
        audit["X-Content-Type-Options"] = {
            "status": "FAIL",
            "score": 0,
            "max": 15,
            "value": xcto or "Missing",
            "info": "Missing 'nosniff'; MIME type sniffing may occur on served responses.",
        }

    # 5. Referrer-Policy (10 pts)
    ref = lower_headers.get("referrer-policy")
    if ref:
        score += 10
        audit["Referrer-Policy"] = {
            "status": "PASS",
            "score": 10,
            "max": 10,
            "value": ref,
            "info": f"Configured as '{ref}', limiting referrer metadata exposure.",
        }
    else:
        audit["Referrer-Policy"] = {
            "status": "WARN",
            "score": 0,
            "max": 10,
            "value": "Default Browser Policy",
            "info": "Explicit Referrer-Policy header is not set.",
        }

    # 6. Permissions-Policy / Feature-Policy (10 pts)
    perm_policy = lower_headers.get("permissions-policy") or lower_headers.get("feature-policy")
    if perm_policy:
        score += 10
        audit["Permissions-Policy"] = {
            "status": "PASS",
            "score": 10,
            "max": 10,
            "value": perm_policy[:100] + ("..." if len(perm_policy) > 100 else ""),
            "info": "Explicitly restricts browser hardware and sensor capabilities.",
        }
    else:
        audit["Permissions-Policy"] = {
            "status": "WARN",
            "score": 0,
            "max": 10,
            "value": "Not configured",
            "info": "Permissions-Policy header absent; browser defaults apply.",
        }

    tech_leak = []
    if lower_headers.get("server"):
        tech_leak.append(f"Server: {lower_headers['server']}")
    if lower_headers.get("x-powered-by"):
        tech_leak.append(f"X-Powered-By: {lower_headers['x-powered-by']}")

    if score >= 90:
        grade = "A+"
    elif score >= 80:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": score,
        "max_score": max_score,
        "grade": grade,
        "audit": audit,
        "tech_leak": tech_leak,
    }


def _build_ssl_report(
    is_https: bool,
    hostname: str,
    security_details: dict,
    direct_tls: dict,
    response_headers: dict,
) -> dict:
    """Combine verified socket TLS checks with Playwright security_details."""
    lower_headers = {k.lower(): v for k, v in (response_headers or {}).items()}
    hsts_enabled = bool(lower_headers.get("strict-transport-security"))

    if not is_https:
        return {
            "is_https": False,
            "issuer": "N/A (Plain HTTP)",
            "subject": hostname,
            "protocol": "HTTP (Unencrypted)",
            "cipher": "None",
            "valid_from": "N/A",
            "valid_to": "N/A",
            "days_remaining": None,
            "is_valid": False,
            "cert_verified": False,
            "verification_error": "Target uses unencrypted HTTP.",
            "hsts_enabled": False,
        }

    valid_from_ts = security_details.get("validFrom") if security_details else None
    valid_to_ts = security_details.get("validTo") if security_details else None

    not_before = direct_tls.get("not_before")
    not_after = direct_tls.get("not_after")

    if valid_from_ts:
        valid_from_str = datetime.fromtimestamp(valid_from_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    elif not_before:
        valid_from_str = not_before.strftime("%Y-%m-%d %H:%M:%S UTC")
    else:
        valid_from_str = "Unknown"

    if valid_to_ts:
        valid_to_str = datetime.fromtimestamp(valid_to_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        days_remaining = int((valid_to_ts - datetime.now(timezone.utc).timestamp()) / 86400)
    elif not_after:
        valid_to_str = not_after.strftime("%Y-%m-%d %H:%M:%S UTC")
        days_remaining = int((not_after.timestamp() - datetime.now(timezone.utc).timestamp()) / 86400)
    else:
        valid_to_str = "Unknown"
        days_remaining = None

    cert_verified = bool(direct_tls.get("cert_verified"))
    verification_error = direct_tls.get("verification_error")
    not_expired = days_remaining is None or days_remaining > 0
    is_valid = bool(direct_tls.get("has_ssl")) and cert_verified and not_expired

    issuer = (
        (security_details or {}).get("issuer")
        or direct_tls.get("issuer")
        or "Unknown CA"
    )
    subject = (
        (security_details or {}).get("subjectName")
        or direct_tls.get("subject")
        or hostname
    )
    protocol = (
        direct_tls.get("tls_version")
        or (security_details or {}).get("protocol")
        or "TLS"
    )

    return {
        "is_https": True,
        "issuer": issuer,
        "subject": subject,
        "protocol": protocol,
        "cipher": direct_tls.get("cipher", "Unknown"),
        "valid_from": valid_from_str,
        "valid_to": valid_to_str,
        "days_remaining": days_remaining,
        "is_valid": is_valid,
        "cert_verified": cert_verified,
        "verification_error": verification_error,
        "hsts_enabled": hsts_enabled,
    }


def inspect_url_deep(raw_url: str, emit_log=None) -> dict:
    """Run SSRF-guarded Playwright reconnaissance, TLS verification, and header grading."""

    def log(msg: str, level: str = "info") -> None:
        if emit_log:
            emit_log(msg, level)
        else:
            print(f"[{level.upper()}] {msg}")

    ssrf_check = validate_url_for_ssrf(raw_url)
    if not ssrf_check["valid"]:
        reason = ssrf_check["reason"]
        log(f"[SECURITY] URL rejected by SSRF guard: {reason}", "error")
        logger.warning("[SSRF-GUARD] Blocked URL %s: %s", raw_url[:200], reason)
        return {
            "status": "error",
            "message": reason,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "security_block": True,
        }

    try:
        url_meta = parse_target_url(raw_url)
    except Exception as exc:
        log(f"Invalid URL target: {exc}", "error")
        return {
            "status": "error",
            "message": str(exc),
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

    target_url = url_meta["url"]
    hostname = url_meta["hostname"]
    port = url_meta["port"]
    origin = url_meta["origin"]
    pinned_ips = ssrf_check.get("resolved_ips") or []
    if not pinned_ips:
        log("DNS resolution returned no public addresses; refusing browser navigation.", "error")
        return {
            "status": "error",
            "message": "Target hostname did not resolve to a public IP address.",
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

    # Pin Chromium's resolver to the address set already checked by the SSRF guard.
    # Requests to other hostnames are blocked below, preventing a second DNS lookup
    # from rebinding the requested host to a private address.
    try:
        is_ip_literal = ipaddress.ip_address(hostname) is not None
    except ValueError:
        is_ip_literal = False
    resolver_rules = ", ".join(
        f"MAP {hostname} {ip}" for ip in pinned_ips
    ) if not is_ip_literal else ""
    if resolver_rules:
        resolver_rules += ", "
    resolver_rules += "EXCLUDE localhost"

    log(f"Initiating reconnaissance on target: {target_url}", "info")
    log(f"Extracted primary origin: {origin} ({hostname}:{port})", "info")

    network_info = get_dns_and_network_info(hostname)
    log(
        f"Resolved origin IP: {network_info['primary_ip']} (Reverse PTR: {network_info['reverse_dns']})",
        "success",
    )

    log("Launching isolated headless Chromium probe...", "info")

    base_dir = os.path.dirname(os.path.abspath(__file__))
    uploads_dir = os.path.abspath(
        os.environ.get("THREAT_SANDBOX_UPLOADS", os.path.join(base_dir, "uploads"))
    )
    os.makedirs(uploads_dir, exist_ok=True)
    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    screenshot_rel = f"url_capture_{timestamp_str}.png"
    screenshot_path = os.path.join(uploads_dir, screenshot_rel)
    latest_screenshot_path = os.path.join(uploads_dir, "url_capture_latest.png")

    redirect_chain = []
    response_headers = {}
    http_status = 0
    http_status_text = "Unavailable"
    security_details = {}
    dom_stats = {}
    browser_permissions = []
    cookies_list = []
    final_url = target_url
    page_title = "Untitled Document"
    private_server_detected = None

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True,
                args=[
                    "--disable-dev-shm-usage",
                    f"--host-resolver-rules={resolver_rules}",
                ],
            )
            context = browser.new_context(
                ignore_https_errors=True,
                viewport={"width": 1280, "height": 800},
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) ThreatSandbox/2.6",
            )
            page = context.new_page()

            def intercept_route(route):
                req_url = route.request.url
                if req_url.startswith("data:") or req_url.startswith("blob:"):
                    route.continue_()
                    return
                try:
                    request_host = urllib.parse.urlparse(req_url).hostname
                except ValueError:
                    request_host = None
                if not request_host or request_host.lower().rstrip(".") != hostname.lower().rstrip("."):
                    logger.warning("[SSRF-INTERCEPT] Aborted request outside pinned target host: %s", req_url[:100])
                    route.abort()
                    return
                chk = validate_url_for_ssrf(req_url)
                if not chk["valid"]:
                    logger.warning("[SSRF-INTERCEPT] Aborted subrequest: %s (%s)", req_url[:100], chk["reason"])
                    route.abort()
                elif set(chk.get("resolved_ips") or []).issubset(set(pinned_ips)):
                    route.continue_()
                else:
                    logger.warning("[SSRF-INTERCEPT] Aborted target whose DNS answers changed: %s", req_url[:100])
                    route.abort()

            page.route("**/*", intercept_route)

            def on_response(response):
                nonlocal private_server_detected
                try:
                    addr = response.server_addr()
                    if addr and _is_private_ip(addr.get("ipAddress", "")):
                        private_server_detected = addr["ipAddress"]
                        logger.warning(
                            "[SSRF-RUNTIME] Server IP resolved privately during fetch: %s",
                            private_server_detected,
                        )
                        # Stop any additional navigation or subrequests immediately.
                        page.context.close()
                        return
                except Exception:
                    pass

                if 300 <= response.status < 400:
                    redirect_chain.append({
                        "url": response.url,
                        "status": response.status,
                        "location": response.headers.get("location", ""),
                    })

            page.on("response", on_response)

            log("Establishing session and inspecting target DOM...", "info")
            main_response = None
            try:
                main_response = page.goto(target_url, wait_until="domcontentloaded", timeout=20000)
                page.wait_for_timeout(1000)
            except Exception as exc:
                log(f"Navigation notice: {exc}", "warning")

            if private_server_detected:
                browser.close()
                return {
                    "status": "error",
                    "message": f"Connection aborted: target resolved to private IP ({private_server_detected}).",
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "security_block": True,
                }

            final_url = page.url
            try:
                page_title = page.title() or "Untitled Document"
            except Exception:
                page_title = hostname

            if main_response:
                http_status = main_response.status
                # HTTP/2 responses often have an empty reason phrase. Keep the
                # report useful by falling back to the standard phrase for the
                # numeric status code instead of displaying "Unavailable".
                response_status_text = (main_response.status_text or "").strip()
                if response_status_text:
                    http_status_text = response_status_text
                else:
                    try:
                        http_status_text = HTTPStatus(http_status).phrase
                    except ValueError:
                        http_status_text = "Unknown Status"
                response_headers = dict(main_response.headers)
                log(
                    f"HTTP Status: {http_status} {http_status_text}",
                    "success" if http_status < 400 else "warning",
                )
                if hasattr(main_response, "security_details") and callable(main_response.security_details):
                    try:
                        sec = main_response.security_details()
                        if sec:
                            security_details = sec
                    except Exception as exc:
                        log(f"Playwright security details notice: {exc}", "warning")

            try:
                page.screenshot(path=screenshot_path, full_page=False)
                page.screenshot(path=latest_screenshot_path, full_page=False)
                log(f"Viewport snapshot saved: {screenshot_rel}", "success")
            except Exception as exc:
                log(f"Screenshot capture notice: {exc}", "warning")

            log("Querying browser permissions API matrix...", "info")
            try:
                browser_permissions = page.evaluate(
                    """async (perms) => {
                        const results = [];
                        for (const item of perms) {
                            try {
                                const status = await navigator.permissions.query({ name: item.name });
                                results.push({
                                    name: item.name,
                                    label: item.label,
                                    risk: item.risk,
                                    state: status.state
                                });
                            } catch (e) {
                                results.push({
                                    name: item.name,
                                    label: item.label,
                                    risk: item.risk,
                                    state: 'not-queried-or-restricted'
                                });
                            }
                        }
                        return results;
                    }""",
                    _BROWSER_PERMISSIONS,
                )
            except Exception as exc:
                log(f"Browser permissions query notice: {exc}", "warning")

            log("Analyzing DOM structure, forms, scripts, and links...", "info")
            try:
                dom_stats = page.evaluate(
                    """() => {
                        const forms = Array.from(document.forms).map(f => ({
                            action: f.action || '',
                            method: (f.method || 'GET').toUpperCase(),
                            hasPassword: !!f.querySelector('input[type="password"]'),
                            inputCount: f.querySelectorAll('input, select, textarea').length
                        }));

                        const passwordInputs = document.querySelectorAll('input[type="password"]').length;
                        const creditCardInputs = document.querySelectorAll(
                            'input[autocomplete="cc-number"], input[name*="card"], input[name*="cc_num"]'
                        ).length;

                        const scripts = Array.from(document.querySelectorAll('script[src]')).map(s => s.src);
                        const externalScripts = scripts.filter(s => {
                            try {
                                const host = new URL(s).hostname;
                                return host && host !== window.location.hostname;
                            } catch (e) { return false; }
                        });

                        const links = Array.from(document.querySelectorAll('a[href]')).map(a => a.href);
                        const externalLinks = links.filter(l => {
                            try {
                                const host = new URL(l).hostname;
                                return host && host !== window.location.hostname;
                            } catch (e) { return false; }
                        });

                        const metaDesc = document.querySelector('meta[name="description"]')?.content ||
                                         document.querySelector('meta[property="og:description"]')?.content || '';

                        return {
                            formsCount: forms.length,
                            forms: forms.slice(0, 5),
                            passwordInputs,
                            creditCardInputs,
                            totalScripts: document.querySelectorAll('script').length,
                            externalScriptsCount: externalScripts.length,
                            sampleExternalScripts: externalScripts.slice(0, 6),
                            totalLinks: links.length,
                            externalLinksCount: externalLinks.length,
                            metaDescription: metaDesc
                        };
                    }"""
                )
            except Exception as exc:
                log(f"DOM evaluation notice: {exc}", "warning")

            try:
                cookies = context.cookies()
                cookies_list = [
                    {
                        "name": c.get("name"),
                        "domain": c.get("domain"),
                        "httpOnly": c.get("httpOnly"),
                        "secure": c.get("secure"),
                        "sameSite": c.get("sameSite"),
                    }
                    for c in cookies[:10]
                ]
            except Exception:
                cookies_list = []

            browser.close()
    except Exception as exc:
        log(f"Headless browser notice: {exc}", "warning")

    if not browser_permissions:
        browser_permissions = [
            {**perm, "state": "prompt"} for perm in _BROWSER_PERMISSIONS
        ]

    lower_headers = {k.lower(): v for k, v in response_headers.items()}
    perm_policy_header = (
        lower_headers.get("permissions-policy", "")
        or lower_headers.get("feature-policy", "")
    )
    policy_directives = parse_permissions_policy_header(perm_policy_header)

    log("Auditing HTTP security headers...", "info")
    headers_audit = grade_security_headers(response_headers)
    log(
        f"Security posture rating: Grade {headers_audit['grade']} ({headers_audit['score']}/100)",
        "success",
    )

    is_https = url_meta["scheme"] == "https"
    direct_tls = get_ssl_cert_details(hostname, port) if is_https else {"has_ssl": False}
    ssl_cert_info = _build_ssl_report(
        is_https=is_https,
        hostname=hostname,
        security_details=security_details,
        direct_tls=direct_tls,
        response_headers=response_headers,
    )

    risk_factors = []
    risk_level = "LOW RISK"
    risk_color = "success"

    if not is_https:
        risk_factors.append("CRITICAL: Unencrypted HTTP connection; traffic is sent in cleartext.")
        risk_level = "HIGH RISK"
        risk_color = "danger"
    elif not ssl_cert_info["is_valid"]:
        err_detail = ssl_cert_info.get("verification_error") or "Certificate validation failed"
        risk_factors.append(f"CRITICAL: TLS certificate failed verification ({err_detail}).")
        risk_level = "HIGH RISK"
        risk_color = "danger"

    if dom_stats.get("passwordInputs", 0) > 0 and not is_https:
        risk_factors.append("CRITICAL: Password input detected over unencrypted HTTP.")
        risk_level = "HIGH RISK"
        risk_color = "danger"
    elif dom_stats.get("passwordInputs", 0) > 0:
        risk_factors.append("INFO: Login/authentication password fields detected on page.")

    if headers_audit["grade"] in ("D", "F"):
        risk_factors.append(
            f"WARNING: Weak security header posture (Grade {headers_audit['grade']})."
        )
        if risk_level != "HIGH RISK":
            risk_level = "MODERATE RISK"
            risk_color = "warning"

    if len(redirect_chain) > 2:
        risk_factors.append(f"NOTICE: Multiple redirection hops detected ({len(redirect_chain)} redirects).")

    if ssl_cert_info.get("days_remaining") is not None and ssl_cert_info["days_remaining"] < 15:
        risk_factors.append("WARNING: SSL certificate expires in fewer than 15 days.")

    if not risk_factors:
        risk_factors.append("Validated TLS certificate chain and standard HTTP security posture.")

    log(
        f"Reconnaissance complete. Risk assessment: {risk_level}",
        "success" if risk_color == "success" else "warning",
    )

    return {
        "status": "success",
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "origin_details": {
            "origin": origin,
            "input_url": target_url,
            "final_url": final_url,
            "scheme": url_meta["scheme"],
            "hostname": hostname,
            "port": port,
            "primary_ip": network_info["primary_ip"],
            "all_ips": network_info["all_ips"],
            "reverse_dns": network_info["reverse_dns"],
            "http_status": http_status,
            "http_status_text": http_status_text,
            "server_software": lower_headers.get("server", "Protected / Hidden"),
            "content_type": lower_headers.get("content-type", "text/html"),
            "redirects_count": len(redirect_chain),
            "redirect_chain": redirect_chain,
        },
        "permissions_matrix": {
            "browser_permissions": browser_permissions,
            "policy_header_directives": policy_directives,
            "raw_policy_header": perm_policy_header or "None (Default browser prompt behavior)",
        },
        "ssl_certificate": ssl_cert_info,
        "security_headers": headers_audit,
        "dom_attack_surface": {
            "title": page_title,
            "meta_description": dom_stats.get("metaDescription", ""),
            "forms_count": dom_stats.get("formsCount", 0),
            "forms": dom_stats.get("forms", []),
            "password_inputs": dom_stats.get("passwordInputs", 0),
            "credit_card_inputs": dom_stats.get("creditCardInputs", 0),
            "total_scripts": dom_stats.get("totalScripts", 0),
            "external_scripts_count": dom_stats.get("externalScriptsCount", 0),
            "sample_external_scripts": dom_stats.get("sampleExternalScripts", []),
            "total_links": dom_stats.get("totalLinks", 0),
            "external_links_count": dom_stats.get("externalLinksCount", 0),
            "cookies": cookies_list,
        },
        "visual_snapshot": {
            "screenshot_url": f"/uploads/{screenshot_rel}",
            "screenshot_filename": screenshot_rel,
        },
        "threat_assessment": {
            "risk_level": risk_level,
            "risk_color": risk_color,
            "risk_factors": risk_factors,
        },
    }
