"""Web origin reconnaissance, TLS auditing, security header grading, and SSRF guard."""

import asyncio
from datetime import datetime, timezone
import http.client
from pathlib import Path
from http import HTTPStatus
import ipaddress
import logging
import os
import re
import socket
import ssl
import urllib.parse
import uuid

from playwright.async_api import Error as BrowserError, TimeoutError as BrowserTimeout, async_playwright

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

    try:
        parsed = urllib.parse.urlparse(url if "://" in url else f"https://{url}")
        if "\\" in url or not parsed.hostname:
            raise ValueError()
    except ValueError:
        return {"valid": False, "reason": "Malformed URL.", "resolved_ips": []}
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
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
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
    if not url.lower().startswith(("http://", "https://")):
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


def get_ssl_cert_details(hostname: str, port: int = 443, *, address: str | None = None) -> dict:
    """Verify TLS certificate chain and extract cipher, protocol, and validity metadata."""
    verified_ctx = ssl.create_default_context()
    verified_ctx.check_hostname = True
    verified_ctx.verify_mode = ssl.CERT_REQUIRED

    try:
        with socket.create_connection((address or hostname, port), timeout=6) as sock:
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
        with socket.create_connection((address or hostname, port), timeout=6) as sock:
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


_ASSET_TYPES = frozenset({"stylesheet", "image", "font", "script"})
_ASSET_HEADERS = frozenset({
    "content-type", "access-control-allow-origin", "cross-origin-resource-policy",
    "timing-allow-origin", "x-content-type-options",
})
_ASSET_LIMIT = 4 * 1024 * 1024


def _public_asset(url: str, tls: ssl.SSLContext) -> tuple[dict, bytes]:
    """Fetch one HTTPS asset with no cookies, ambient proxies or automatic redirects."""
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or parsed.port not in (None, 443)
            or not parsed.hostname or parsed.username is not None or "\\" in url):
        raise ValueError("Invalid asset origin")
    check = validate_url_for_ssrf(url)
    if not check["valid"] or not check["resolved_ips"]:
        raise ValueError("Asset origin did not pass address validation")
    addresses = [ipaddress.ip_address(raw) for raw in check["resolved_ips"]]
    if any(not ip.is_global or _is_private_ip(str(ip)) for ip in addresses):
        raise ValueError("Non-public asset address")
    ip = min(addresses, key=lambda addr: addr.version)
    # Connect to the numeric address only. Keep the DNS name for Host, SNI and certificate checks.
    host = parsed.hostname.encode("idna").decode("ascii")
    path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    conn = http.client.HTTPSConnection(host, 443, timeout=4, context=tls)
    try:
        with socket.create_connection((str(ip), 443), timeout=4) as sock:
            conn.sock = tls.wrap_socket(sock, server_hostname=host)
            conn.request("GET", path, headers={"Accept-Encoding": "identity"})
            response = conn.getresponse()
            encoding = (response.getheader("Content-Encoding") or "identity").strip().lower()
            if response.status != 200 or encoding not in ("identity", "gzip", "deflate"):
                raise ValueError("Unsupported asset response")
            body = response.read(_ASSET_LIMIT + 1)
            if len(body) > _ASSET_LIMIT:
                raise ValueError("Asset is too large")
            if encoding == "gzip":
                import gzip as _gzip
                body = _gzip.decompress(body)
            elif encoding == "deflate":
                import zlib as _zlib
                body = _zlib.decompress(body)
            if len(body) > _ASSET_LIMIT:
                raise ValueError("Asset is too large")
            headers = {k.lower(): v for k, v in response.getheaders() if k.lower() in _ASSET_HEADERS}
            return headers, body
    finally:
        conn.close()


def _chromium_options(executable_path: str) -> dict:
    """Use only the expected Playwright revision when Windows redirects LocalAppData."""
    if os.name != "nt" or os.getenv("PLAYWRIGHT_BROWSERS_PATH") or os.path.isfile(executable_path):
        return {}
    browser = Path(executable_path)
    cache = Path.home() / "AppData" / "Local" / "ms-playwright"
    revision = browser.parent.parent.name
    if re.fullmatch(r"chromium-\d+", revision):
        candidate = cache / revision / browser.parent.name / browser.name
        if candidate.is_file():
            return {"executable_path": str(candidate)}
    return {}


def _browser_pins(host: str, ips: list[str]) -> dict[str, str]:
    """Pin the submitted host and, if public, its conventional www redirect destination."""
    def preferred(addresses):
        return str(min(map(ipaddress.ip_address, addresses), key=lambda ip: ip.version))

    pins = {host: preferred(ips)}
    try:
        ipaddress.ip_address(host)
    except ValueError:
        alias = host[4:] if host.startswith("www.") else "www." + host
        if "." in alias and len(alias) <= 253:
            check = validate_url_for_ssrf(f"https://{alias}/")
            if check["valid"] and check.get("resolved_ips"):
                pins[alias] = preferred(check["resolved_ips"])
    return pins


def _preview_proxy(hostname: str) -> int | None:
    """Only use an operator-approved loopback proxy for explicitly named sites."""
    allowed = {s.strip().lower() for s in os.getenv("THREAT_SANDBOX_PROXY_HOSTS", "").split(",")}
    if hostname not in allowed:
        return None
    proxy = urllib.parse.urlsplit(os.getenv("HTTPS_PROXY", ""))
    if (proxy.scheme != "http" or proxy.hostname != "127.0.0.1" or not proxy.port
            or proxy.username is not None or proxy.path not in ("", "/") or proxy.query or proxy.fragment):
        raise ValueError("Expected a local HTTP proxy with an explicit port.")
    return proxy.port


def _allowed_hop(url: str, pins: dict[str, str], *, proxy_mode: bool = False) -> bool:
    """Check browser-canonical HTTP targets against this scan's fixed resolver map."""
    try:
        parts = urllib.parse.urlsplit(url)
        return (
            parts.scheme in ("http", "https") and parts.hostname in pins
            and (not proxy_mode or (parts.scheme == "https" and parts.port in (None, 443)))
            and parts.username is None and (parts.port is None or parts.port in _PERMITTED_PORTS)
            and "\\" not in url and len(url) <= _MAX_URL_LENGTH
        )
    except ValueError:
        return False


async def _guard_redirects(context, page, pins, *, proxy_mode=False):
    # Playwright route handlers only receive the first request of a redirect chain.
    # Pause redirected requests in Chromium before the network stack sends them.
    session = await context.new_cdp_session(page)

    async def check_hop(event):
        params = {"requestId": event["requestId"]}
        blocked = event.get("redirectedRequestId") and not _allowed_hop(
            event["request"]["url"], pins, proxy_mode=proxy_mode
        )
        try:
            if blocked:
                await session.send("Fetch.failRequest", {**params, "errorReason": "BlockedByClient"})
            else:
                await session.send("Fetch.continueRequest", params)
        except BrowserError:
            if not page.is_closed():
                await context.close()

    session.on("Fetch.requestPaused", check_hop)
    await session.send("Fetch.enable", {"patterns": [{"urlPattern": "http*://*", "requestStage": "Request"}]})


def inspect_url_deep(raw_url: str, emit_log=None) -> dict:
    """Synchronous entry point for the Flask request and Socket.IO workers."""
    return asyncio.run(_inspect_url(raw_url, emit_log))


async def _inspect_url(raw_url: str, emit_log=None) -> dict:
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

    # Match the browser's canonical hostname. Never put untrusted resolver syntax in a flag.
    try:
        ascii_host = hostname.encode("idna").decode("ascii")
        if not re.fullmatch(r"[a-zA-Z0-9._:-]+", ascii_host):
            raise ValueError()
        pins = _browser_pins(ascii_host, pinned_ips)
    except (UnicodeError, ValueError):
        return {"status": "error", "message": "Invalid target hostname."}
    try:
        proxy_port = _preview_proxy(ascii_host)
    except ValueError:
        return {"status": "error", "message": "Check the trusted HTTPS_PROXY configuration on the server."}
    proxy_mode = proxy_port is not None
    if proxy_mode:
        # The proxy resolves the upstream name. Restrict it to a trusted exact host,
        # verified HTTPS, and no external requests or direct asset downloads.
        pins = {ascii_host: pins[ascii_host]}
        if not _allowed_hop(target_url, pins, proxy_mode=True):
            return {"status": "error", "message": "Proxy previews require HTTPS on port 443."}
    # Chromium also applies its resolver rules when connecting to its own proxy.
    # The URL checks above still reject loopback targets and redirected requests.
    rules = ["EXCLUDE 127.0.0.1"] if proxy_mode else []
    for name, address in pins.items():
        mapped = f"[{address}]" if ":" in address else address
        rules.append(f"MAP {name} {mapped}" if ":" not in name else f"EXCLUDE [{name}]")
    resolver_rules = ", ".join([*rules, "MAP * ~NOTFOUND"])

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
    screenshot_rel = None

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
    blocked_assets = 0
    preview_message = None

    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(
                headless=True,
                proxy={"server": f"http://127.0.0.1:{proxy_port}"} if proxy_mode else None,
                **_chromium_options(playwright.chromium.executable_path),
                args=[
                    "--disable-dev-shm-usage",
                    f"--host-resolver-rules={resolver_rules}",
                ],
            )
            context = await browser.new_context(
                ignore_https_errors=not proxy_mode,
                java_script_enabled=not proxy_mode,
                service_workers="block",
                accept_downloads=False,
                viewport={"width": 1280, "height": 800},
            )
            page = await context.new_page()
            asset_tls = ssl.create_default_context()
            slots = asyncio.Semaphore(8)
            remaining_assets = 96
            remaining_bytes = 24 * 1024 * 1024
            deadline = asyncio.get_running_loop().time() + 18

            async def intercept_route(route):
                nonlocal remaining_assets, remaining_bytes, blocked_assets
                req = route.request
                if req.url.startswith(("data:", "blob:")):
                    await route.continue_()
                    return
                try:
                    if (_allowed_hop(req.url, pins, proxy_mode=proxy_mode)
                            and (not proxy_mode or req.method in {"GET", "HEAD"})):
                        await route.continue_()
                        return
                    elif (not proxy_mode and req.method == "GET" and req.resource_type in _ASSET_TYPES
                          and remaining_assets > 0 and remaining_bytes > 0):
                        remaining_assets -= 1
                        async with slots:
                            if asyncio.get_running_loop().time() < deadline and remaining_bytes > 0:
                                headers, body = await asyncio.to_thread(_public_asset, req.url, asset_tls)
                                if len(body) <= remaining_bytes:
                                    remaining_bytes -= len(body)
                                    await route.fulfill(status=200, headers=headers, body=body)
                                    return
                except (OSError, ValueError, http.client.HTTPException):
                    pass
                blocked_assets += 1
                await route.abort()

            await context.route("**/*", intercept_route)
            await _guard_redirects(context, page, pins, proxy_mode=proxy_mode)

            async def on_response(response):
                nonlocal private_server_detected
                try:
                    addr = await response.server_addr()
                    proxy_peer = (proxy_mode and addr and addr.get("ipAddress") == "127.0.0.1"
                                  and addr.get("port") == proxy_port
                                  and _allowed_hop(response.url, pins, proxy_mode=True))
                    if addr and not proxy_peer and _is_private_ip(addr.get("ipAddress", "")):
                        private_server_detected = addr["ipAddress"]
                        logger.warning(
                            "[SSRF-RUNTIME] Server IP resolved privately during fetch: %s",
                            private_server_detected,
                        )
                        # Stop any additional navigation or subrequests immediately.
                        await page.context.close()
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
                main_response = await page.goto(target_url, wait_until="commit", timeout=20000)
                if not main_response:
                    raise ValueError("No document response")
                try:
                    await page.wait_for_load_state("load", timeout=10000)
                except BrowserTimeout:
                    preview_message = "The page took too long to finish loading. This preview may be partial."
                await page.wait_for_timeout(750)
            except Exception as exc:
                logger.warning("Browser navigation failed: %s", str(exc).partition("\n")[0])
                if not private_server_detected:
                    if "ERR_NETWORK_ACCESS_DENIED" in str(exc):
                        return {"status": "error", "message": "Network policy denied Chromium access to this page."}
                    if "ERR_PROXY_CONNECTION_FAILED" in str(exc):
                        return {"status": "error", "message": "Chromium could not connect to the configured HTTPS proxy."}
                    if "ERR_BLOCKED_BY_CLIENT" in str(exc):
                        return {"status": "error", "message": "This page redirected outside the approved hosts or ports. Check the final address before inspecting it separately.", "security_block": True}
                    return {"status": "error", "message": "Chromium could not load this page. Check the address, DNS and redirects."}

            if private_server_detected:
                await browser.close()
                return {
                    "status": "error",
                    "message": f"Connection aborted: target resolved to private IP ({private_server_detected}).",
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "security_block": True,
                }

            final_url = page.url
            if not _allowed_hop(final_url, pins, proxy_mode=proxy_mode):
                return {"status": "error", "message": "No web page was available for preview."}
            try:
                page_title = await page.title() or "Untitled Document"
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
                        sec = await main_response.security_details()
                        if sec:
                            security_details = sec
                    except Exception as exc:
                        log(f"Playwright security details notice: {exc}", "warning")

            try:
                filename = f"url_capture_{uuid.uuid4().hex}.png"
                await page.screenshot(path=os.path.join(uploads_dir, filename), full_page=False, timeout=6000)
                screenshot_rel = filename
                log(f"Viewport snapshot saved: {screenshot_rel}", "success")
            except Exception as exc:
                preview_message = "The page responded, but Chromium could not save a screenshot."
                log(preview_message, "warning")

            log("Querying browser permissions API matrix...", "info")
            try:
                browser_permissions = await page.evaluate(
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
                dom_stats = await page.evaluate(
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
                cookies = await context.cookies()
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

            await browser.close()
    except Exception as exc:
        logger.warning("Preview browser error: %s", exc)
        message = "Browser preview failed. Check the server log and Chromium installation."
        if "Executable doesn't exist" in str(exc):
            message = "Chromium is missing. Run python -m playwright install chromium in the app environment."
        return {"status": "error", "message": message}
    if proxy_mode and screenshot_rel:
        preview_message = " ".join(filter(None, [
            f"HTTP {http_status} via the configured proxy. Only same-host content is shown. Page scripts are disabled.",
            preview_message,
        ]))
    elif blocked_assets and screenshot_rel and not preview_message:
        preview_message = f"{blocked_assets} page requests were blocked or failed. Some content may be missing."
    if http_status in (401, 403) and screenshot_rel:
        preview_message = ("Access denied. This screenshot shows the server's refusal page. "
                           + (preview_message or "")).strip()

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

    final_meta = parse_target_url(final_url)
    final_host = final_meta["hostname"]
    is_https = final_meta["scheme"] == "https"
    if proxy_mode:
        direct_tls = {"has_ssl": True, "cert_verified": False,
                      "verification_error": "The proxy connection does not verify the origin independently."}
    elif is_https:
        direct_tls = get_ssl_cert_details(final_host, final_meta["port"], address=pins[final_host])
    else:
        direct_tls = {"has_ssl": False}
    ssl_cert_info = _build_ssl_report(
        is_https=is_https,
        hostname=final_host,
        security_details=security_details,
        direct_tls=direct_tls,
        response_headers=response_headers,
    )

    risk_factors = []
    risk_level = "LOW RISK"
    risk_color = "success"

    if proxy_mode:
        ssl_cert_info.update(verification_method="proxy", is_valid=None, cert_verified=None)
        risk_factors.append("Proxy response only. Direct origin TLS and headers could not be independently verified.")
        risk_level = "UNVERIFIED"
        risk_color = "warning"
    elif not is_https:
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
        if risk_level != "HIGH RISK" and not proxy_mode:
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
            "screenshot_url": f"/uploads/{screenshot_rel}" if screenshot_rel else None,
            "screenshot_filename": screenshot_rel,
            "message": preview_message,
            "blocked_requests": blocked_assets,
        },
        "threat_assessment": {
            "risk_level": risk_level,
            "risk_color": risk_color,
            "risk_factors": risk_factors,
        },
        "url_analysis": analyze_url_structure(final_url or raw_url),
    }


_URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
})
_SUSPICIOUS_KEYWORDS = frozenset({
    "verify", "login", "signin", "update", "urgent", "secure", "account", "password", "confirm", "wallet",
})
_VERIFIED_BRANDS = {
    "google": "google.com",
    "github": "github.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "paypal": "paypal.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "linkedin": "linkedin.com",
    "dropbox": "dropbox.com",
    "chase": "chase.com",
}


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def analyze_url_structure(url: str) -> dict:
    """Perform lexical, structural, and brand-impersonation analysis on a URL."""
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    parts = [p for p in host.split(".") if p]
    reg_domain = ".".join(parts[-2:]) if len(parts) >= 2 else host
    subdomain_count = max(0, len(parts) - 2)
    special_chars = sum(1 for ch in url if ch in "@-_=?&%")
    is_ip_host = False
    try:
        ipaddress.ip_address(host)
        is_ip_host = True
    except ValueError:
        pass
    is_punycode = "xn--" in host or any(ord(c) > 127 for c in host)
    is_shortener = reg_domain in _URL_SHORTENERS
    lower_url = url.lower()
    keywords = sorted(kw for kw in _SUSPICIOUS_KEYWORDS if kw in lower_url)

    impersonated = []
    reg_label = reg_domain.split(".")[0] if reg_domain else ""
    for brand, official in _VERIFIED_BRANDS.items():
        if reg_domain == official or host.endswith("." + official):
            continue
        if brand in host or brand in parsed.path.lower():
            impersonated.append(f"{brand} (outside {official})")
        elif reg_label and abs(len(reg_label) - len(brand)) <= 2 and _levenshtein(reg_label, brand) == 1:
            impersonated.append(f"{brand} lookalike ({reg_domain})")

    risk_signals = []
    if is_ip_host:
        risk_signals.append("IP address used instead of domain name")
    if is_punycode:
        risk_signals.append("Punycode/IDN homograph indicator")
    if is_shortener:
        risk_signals.append("URL shortener service")
    if subdomain_count >= 3:
        risk_signals.append(f"Deep subdomain nesting ({subdomain_count})")
    if keywords:
        risk_signals.append(f"Suspicious keywords: {', '.join(keywords[:4])}")
    if impersonated:
        risk_signals.append(f"Possible brand impersonation: {', '.join(impersonated[:2])}")

    verdict = "Likely genuine"
    if impersonated or is_ip_host or is_punycode or len(risk_signals) >= 3:
        verdict = "High risk"
    elif risk_signals:
        verdict = "Suspicious"

    return {
        "url_length": len(url),
        "registered_domain": reg_domain,
        "subdomain_count": subdomain_count,
        "special_char_count": special_chars,
        "is_ip_host": is_ip_host,
        "is_punycode": is_punycode,
        "is_shortener": is_shortener,
        "suspicious_keywords": keywords,
        "brand_impersonation": impersonated,
        "risk_signals": risk_signals,
        "authenticity_verdict": verdict,
    }
