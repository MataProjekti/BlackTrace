"""Safe passive website analysis and hypothetical attack simulation.

Security boundaries:
- Only http/https URLs are accepted.
- Every hostname is resolved and must map to public IP addresses only (private,
  loopback, link-local, reserved and multicast ranges are rejected: SSRF guard).
- Redirects are followed manually (max 3) and re-validated at each hop.
- Only a single GET request is made, with a timeout and a response size cap.
- No exploit, payload, authentication bypass or write request is ever sent.
- The attack simulation is a fictional timeline generated from the passive findings.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.core.config import get_settings
from app.models.lab import WebsiteAnalysis
from app.services.authz import Principal, authorize
from app.services.lab_service import LabService

USER_AGENT = "BLACKTRACE-PassiveAnalyzer/1.0 (+passive security header check; no exploitation)"
SECURITY_HEADERS = [
    ("strict-transport-security", "HTTP Strict Transport Security (HSTS)", "high"),
    ("content-security-policy", "Content Security Policy (CSP)", "high"),
    ("x-frame-options", "X-Frame-Options", "medium"),
    ("x-content-type-options", "X-Content-Type-Options", "low"),
    ("referrer-policy", "Referrer-Policy", "low"),
    ("permissions-policy", "Permissions-Policy", "low"),
]
SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}

SANDBOX_PROFILE: dict[str, Any] = {
    "url": "https://sandbox.blacktrace.invalid/demo-shop",
    "hostname": "sandbox.blacktrace.invalid",
    "scheme": "https",
    "status_code": 200,
    "final_url": "https://sandbox.blacktrace.invalid/demo-shop",
    "scope": "Isolated local sandbox profile. No network request was sent.",
    "sandbox": True,
    "headers": {
        "server": "nginx/1.18.0",
        "content-type": "text/html; charset=utf-8",
        "x-powered-by": "PHP/7.4.3",
        "set-cookie": ["session=demo-session-id; Path=/"],
        "strict-transport-security": "max-age=86400",
    },
    "technologies": ["nginx 1.18.0", "PHP 7.4.3", "Bootstrap", "jQuery 1.12"],
}


class ParsedTarget:
    def __init__(self, scheme: str, hostname: str, port: int, path: str) -> None:
        self.scheme = scheme
        self.hostname = hostname
        self.port = port
        self.path = path

    @property
    def normalized(self) -> str:
        default_port = 443 if self.scheme == "https" else 80
        netloc = self.hostname if self.port == default_port else f"{self.hostname}:{self.port}"
        return f"{self.scheme}://{netloc}{self.path}"


def _is_public_ip(raw: str) -> bool:
    ip = ipaddress.ip_address(raw)
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv6Address) and ip.is_site_local)
    )


def parse_target(url: str) -> ParsedTarget:
    candidate = (url or "").strip()
    if not candidate:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Enter a website URL")
    if len(candidate) > 2048:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="URL is too long")
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    parts = urlsplit(candidate)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Only http and https URLs are supported")
    if parts.username or parts.password:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="URLs with embedded credentials are not allowed")
    hostname = (parts.hostname or "").lower().rstrip(".")
    if not hostname or len(hostname) > 253:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="URL must include a valid hostname")
    if "." not in hostname:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Enter a public website hostname, for example https://example.com")
    if hostname.endswith((".local", ".internal", ".localhost", ".invalid", ".home.arpa")):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Local and internal hostnames cannot be analysed")
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid port") from None
    if port not in {80, 443, 8080, 8443}:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Only common web ports (80, 443, 8080, 8443) can be analysed")
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return ParsedTarget(scheme, hostname, port, path)


def assert_public_target(hostname: str, port: int) -> list[str]:
    """Resolve hostname and refuse any non-public address (SSRF protection)."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Could not resolve the target hostname") from None
    addresses = sorted({str(info[4][0]) for info in infos})
    if not addresses:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Could not resolve the target hostname")
    for address in addresses:
        try:
            if not _is_public_ip(address.split("%")[0]):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Target resolves to a private, loopback or reserved address. Only public websites can be analysed.",
                )
        except ValueError:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid target address") from None
    return addresses


def _tls_probe(hostname: str, port: int) -> dict[str, Any]:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=6) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as sock:
                cert = sock.getpeercert() or {}
                version = sock.version() or "unknown"
                cipher = sock.cipher()
        not_after = cert.get("notAfter")
        expires_at = None
        days_left = None
        if not_after:
            try:
                from email.utils import parsedate_to_datetime

                expires_at = parsedate_to_datetime(not_after).astimezone(UTC)
                days_left = (expires_at - datetime.now(UTC)).days
            except Exception:  # noqa: BLE001
                pass
        issuer = {item[0]: item[1] for item in cert.get("issuer", ())}
        subject = {item[0]: item[1] for item in cert.get("subject", ())}
        return {
            "available": True,
            "version": version,
            "cipher": cipher[0] if cipher else None,
            "issuer": issuer.get("organizationName") or issuer.get("commonName") or "unknown",
            "subject": subject.get("commonName") or hostname,
            "expires_at": expires_at.isoformat() if expires_at else None,
            "days_until_expiry": days_left,
            "error": None,
        }
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "error": f"{type(exc).__name__}: {str(exc)[:160]}"}


def fingerprint_technologies(headers: dict[str, str], cookies: list[str], html: str) -> list[str]:
    tech: list[str] = []
    server = headers.get("server", "")
    if server:
        tech.append(server[:80])
    powered = headers.get("x-powered-by")
    if powered:
        tech.append(powered[:80])
    if headers.get("cf-ray") or "cloudflare" in server.lower():
        tech.append("Cloudflare")
    if headers.get("x-nextjs-cache") or "__NEXT_DATA__" in html:
        tech.append("Next.js")
    if headers.get("x-amz-cf-id") or headers.get("x-amz-request-id"):
        tech.append("Amazon CloudFront/Cloud")
    if headers.get("x-vercel-id"):
        tech.append("Vercel")
    if "wp-content" in html or "wp-includes" in html:
        tech.append("WordPress")
    if "drupal" in html.lower() and ("sites/default/files" in html or "drupal" in headers.get("x-generator", "").lower()):
        tech.append("Drupal")
    if "cdn.shopify.com" in html:
        tech.append("Shopify")
    generator = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html, re.I)
    if generator:
        tech.append(generator.group(1)[:80])
    if "react" in html.lower() or "__REACT_DEVTOOLS" in html:
        tech.append("React (markers in HTML)")
    if "jquery" in html.lower():
        tech.append("jQuery (markers in HTML)")
    if "bootstrap" in html.lower():
        tech.append("Bootstrap (markers in HTML)")
    if any("PHPSESSID" in c for c in cookies):
        tech.append("PHP session cookie")
    if any("JSESSIONID" in c for c in cookies):
        tech.append("Java session cookie")
    if any("csrftoken" in c.lower() for c in cookies):
        tech.append("Django/CSRF cookie pattern")
    seen: set[str] = set()
    unique: list[str] = []
    for item in tech:
        key = item.lower()
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique[:20]


def analyze_profile(
    *,
    url: str,
    final_url: str,
    status_code: int | None,
    headers: dict[str, str],
    cookies: list[str],
    html: str,
    tls: dict[str, Any],
    error: str | None = None,
    scope: str,
    sandbox: bool = False,
) -> dict[str, Any]:
    """Pure analysis of an observed HTTP profile. No network access."""
    lower = {k.lower(): v for k, v in headers.items()}
    findings: list[dict[str, Any]] = []
    parts = urlsplit(final_url or url)
    scheme = parts.scheme.lower()

    def add(fid: str, title: str, severity: str, category: str, detail: str, recommendation: str) -> None:
        findings.append(
            {
                "id": fid,
                "title": title,
                "severity": severity,
                "category": category,
                "detail": detail,
                "recommendation": recommendation,
            }
        )

    if error:
        add("fetch_error", "Target did not respond to a passive GET", "medium", "Availability", error, "Verify the URL and that the site is reachable from the public internet.")
    if scheme == "http":
        add("no_https", "Site is served over plain HTTP", "high", "Transport", "Traffic can be read or modified in transit.", "Redirect all HTTP traffic to HTTPS and enable HSTS.")
    elif scheme == "https":
        if tls.get("error"):
            add("tls_error", "TLS handshake check failed", "high", "Transport", str(tls.get("error")), "Review the TLS configuration, certificate chain and supported protocol versions.")
        else:
            version = str(tls.get("version") or "")
            if version in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}:
                add("tls_old", f"Obsolete TLS version negotiated ({version})", "high", "Transport", "Older TLS versions have known weaknesses.", "Disable TLS 1.0/1.1 and require TLS 1.2 or 1.3.")
            days_left = tls.get("days_until_expiry")
            if isinstance(days_left, int):
                if days_left < 0:
                    add("cert_expired", "TLS certificate has expired", "critical", "Transport", f"Certificate expired {abs(days_left)} day(s) ago.", "Renew and deploy the certificate immediately.")
                elif days_left < 14:
                    add("cert_expiring", "TLS certificate expires soon", "high", "Transport", f"Certificate expires in {days_left} day(s).", "Renew the certificate and automate renewal.")
                elif days_left < 30:
                    add("cert_expiring", "TLS certificate expires within 30 days", "medium", "Transport", f"Certificate expires in {days_left} day(s).", "Renew the certificate before expiry.")

    hsts = lower.get("strict-transport-security")
    if scheme == "https":
        if not hsts:
            add("missing_hsts", "HSTS header is missing", "high", "Security headers", "Browsers are not told to enforce HTTPS for this host.", "Send Strict-Transport-Security with max-age of at least 15552000 and includeSubDomains.")
        else:
            match = re.search(r"max-age=(\d+)", hsts)
            max_age = int(match.group(1)) if match else 0
            if max_age < 15552000:
                add("weak_hsts", "HSTS max-age is short", "medium", "Security headers", f"Current max-age is {max_age} seconds.", "Increase max-age to at least 15552000 (180 days).")

    csp = lower.get("content-security-policy")
    if not csp:
        add("missing_csp", "Content-Security-Policy header is missing", "high", "Security headers", "No browser-side restriction on script sources.", "Define a Content-Security-Policy that blocks inline and untrusted scripts.")
    elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        add("weak_csp", "CSP allows unsafe inline or eval scripts", "medium", "Security headers", "Unsafe directives weaken script injection protection.", "Remove 'unsafe-inline' and 'unsafe-eval'; use nonces or hashes.")

    xfo = lower.get("x-frame-options")
    frame_ancestors = csp and "frame-ancestors" in csp.lower()
    if not xfo and not frame_ancestors:
        add("missing_xfo", "Clickjacking protection is missing", "medium", "Security headers", "Neither X-Frame-Options nor CSP frame-ancestors is present.", "Set X-Frame-Options: DENY (or SAMEORIGIN) and/or CSP frame-ancestors.")

    xcto = lower.get("x-content-type-options", "")
    if xcto.lower() != "nosniff":
        add("missing_xcto", "X-Content-Type-Options is missing or not nosniff", "low", "Security headers", "Browsers may sniff content types.", "Set X-Content-Type-Options: nosniff.")

    if not lower.get("referrer-policy"):
        add("missing_referrer_policy", "Referrer-Policy header is missing", "low", "Privacy", "Full referrer URLs may leak to third parties.", "Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.")
    if not lower.get("permissions-policy"):
        add("missing_permissions_policy", "Permissions-Policy header is missing", "low", "Security headers", "Browser features are not restricted.", "Set a Permissions-Policy that disables unused camera, microphone and geolocation access.")

    disclosure_headers = []
    if lower.get("server"):
        disclosure_headers.append(f"Server: {lower['server']}")
    if lower.get("x-powered-by"):
        disclosure_headers.append(f"X-Powered-By: {lower['x-powered-by']}")
    if disclosure_headers:
        add("tech_disclosure", "Server software details are disclosed", "low", "Information disclosure", "; ".join(disclosure_headers), "Remove or genericise Server and X-Powered-By headers.")

    cookies_unsafe = {"secure": 0, "httponly": 0, "samesite": 0}
    for cookie in cookies:
        name = cookie.split("=", 1)[0].strip() or "cookie"
        lowered_cookie = cookie.lower()
        if scheme == "https" and "secure" not in lowered_cookie:
            cookies_unsafe["secure"] += 1
        if "httponly" not in lowered_cookie:
            cookies_unsafe["httponly"] += 1
        if "samesite" not in lowered_cookie:
            cookies_unsafe["samesite"] += 1
        _ = name
    if cookies_unsafe["secure"]:
        add("cookie_insecure", "Cookies set without the Secure flag", "high", "Cookies", f"{cookies_unsafe['secure']} cookie(s) lack Secure.", "Set Secure on all cookies.")
    if cookies_unsafe["httponly"]:
        add("cookie_httponly", "Cookies set without HttpOnly", "medium", "Cookies", f"{cookies_unsafe['httponly']} cookie(s) lack HttpOnly.", "Set HttpOnly on session cookies.")
    if cookies_unsafe["samesite"]:
        add("cookie_samesite", "Cookies set without SameSite", "low", "Cookies", f"{cookies_unsafe['samesite']} cookie(s) lack SameSite.", "Set SameSite=Lax or Strict on cookies.")

    if scheme == "https" and html and re.search(r'(?:src|href)=["\']http://[^"\']+', html, re.I):
        add("mixed_content", "Mixed content references detected", "medium", "Transport", "The page references http:// resources while loaded over HTTPS.", "Serve all resources over HTTPS.")

    score = min(100, sum(SEVERITY_WEIGHT.get(f["severity"], 0) for f in findings))
    if score >= 45:
        risk_level = "high"
    elif score >= 20:
        risk_level = "medium"
    elif score > 0:
        risk_level = "low"
    else:
        risk_level = "minimal"

    header_status = []
    for header, label, importance in SECURITY_HEADERS:
        value = lower.get(header)
        header_status.append(
            {
                "header": header,
                "label": label,
                "importance": importance,
                "present": bool(value),
                "value": (value[:300] if value else None),
            }
        )
    recommendations: list[str] = []
    for finding in findings:
        if finding["recommendation"] not in recommendations:
            recommendations.append(finding["recommendation"])

    technologies = fingerprint_technologies(lower, cookies, html or "")
    return {
        "url": url,
        "final_url": final_url or url,
        "hostname": parts.hostname or "",
        "scheme": scheme,
        "status_code": status_code,
        "analyzed_at": datetime.now(UTC).isoformat(),
        "scope": scope,
        "passive_only": True,
        "sandbox": sandbox,
        "is_simulated": False,
        "risk_score": score,
        "risk_level": risk_level,
        "findings_count": len(findings),
        "severity_counts": {sev: sum(1 for f in findings if f["severity"] == sev) for sev in ("critical", "high", "medium", "low")},
        "findings": findings,
        "security_headers": header_status,
        "headers": {k: v for k, v in lower.items() if k in {"server", "content-type", "x-powered-by", "strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy", "location"}},
        "cookies_count": len(cookies),
        "tls": tls,
        "technologies": technologies,
        "recommendations": recommendations,
        "note": "Passive observation only: one HTTP GET, response headers and TLS metadata. No exploit, authentication bypass or intrusive test was performed.",
    }


def _stage(
    order: int,
    name: str,
    *,
    description: str,
    techniques: list[dict[str, str]],
    attacker_view: str,
    analyst_view: str,
    soc_view: str,
    events: list[str],
    risk_level: str,
    defenses: list[str],
) -> dict[str, Any]:
    return {
        "id": f"stage_{order}",
        "order": order,
        "name": name,
        "description": description,
        "mitre": techniques,
        "attacker_view": attacker_view,
        "analyst_view": analyst_view,
        "soc_view": soc_view,
        "events": events,
        "risk_level": risk_level,
        "defenses": defenses,
        "is_simulated": True,
    }


def build_attack_timeline(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    """Build the 9-stage hypothetical attack storyline from passive findings. No exploitation."""
    host = analysis.get("hostname") or "target"
    findings = analysis.get("findings") or []
    finding_ids = {f["id"] for f in findings}
    tech = ", ".join(analysis.get("technologies") or []) or "no clear fingerprint"
    weakness_bits = [f["title"] for f in findings if f.get("severity") in {"high", "critical"}][:3]
    weakness_summary = "; ".join(weakness_bits) or "no high-severity header weakness observed"
    missing_csp = "missing_csp" in finding_ids or "weak_csp" in finding_ids
    no_https = "no_https" in finding_ids
    weak_cookie = bool({"cookie_insecure", "cookie_httponly"} & finding_ids)

    return [
        _stage(
            1,
            "Reconnaissance",
            description=f"Fictional attacker profiles {host} using public information and the passively observed fingerprint ({tech}).",
            techniques=[{"tactic": "Reconnaissance", "technique": "T1595.002", "name": "Vulnerability Scanning"}, {"tactic": "Reconnaissance", "technique": "T1592", "name": "Gather Victim Host Information"}],
            attacker_view="Runs passive public-source lookups and reads public metadata about the site. Nothing is sent to the target yet.",
            analyst_view="Reviews what an outsider can learn from public DNS, certificate transparency and HTTP response headers.",
            soc_view="No alert yet - reconnaissance is mostly noise in public logs. Watch for published certificate and DNS changes.",
            events=[f"SIM passive lookup: WHOIS/ASN for {host} (fictional)", f"SIM certificate transparency search for {host}", f"SIM technology fingerprint: {tech}"],
            risk_level="low",
            defenses=["Minimise public metadata and remove version banners from headers.", "Monitor certificate transparency and typosquat domains."],
        ),
        _stage(
            2,
            "Target discovery",
            description=f"Scenario maps the public surface of {host}: web paths, response headers and TLS endpoint. Observed weakness summary: {weakness_summary}.",
            techniques=[{"tactic": "Discovery", "technique": "T1046", "name": "Network Service Discovery"}, {"tactic": "Discovery", "technique": "T1590.002", "name": "DNS Lookup"}],
            attacker_view="Enumerates common paths and inspects security headers to choose a low-effort entry path.",
            analyst_view="Uses the passive report to identify which headers and endpoints are missing protection.",
            soc_view="LOW: repetitive 404s from one source against a web tier (simulated pattern).",
            events=[f"SIM GET /robots.txt and /sitemap.xml on {host} (fictional)", "SIM header review: " + ("missing CSP/clickjacking controls" if missing_csp else "basic headers present"), "SIM TLS endpoint noted (see passive TLS section)"],
            risk_level="medium" if findings else "low",
            defenses=["Publish only necessary information and restrict admin paths by IP or VPN.", "Add a consistent security header baseline at the edge."],
        ),
        _stage(
            3,
            "Initial access scenario",
            description=(
                f"Hypothetical initial access against {host} using "
                + ("the absence of HTTPS to intercept or alter traffic." if no_https else "credential phishing or stolen session cookies.")
                + " This is a fictional scenario, not an observed compromise."
            ),
            techniques=[{"tactic": "Initial Access", "technique": "T1566.002", "name": "Spearphishing Link"}, {"tactic": "Initial Access", "technique": "T1078", "name": "Valid Accounts"}],
            attacker_view="Sends a convincing login link to a user, or routes traffic through an on-path position, and reuses captured session cookies.",
            analyst_view="Checks authentication logs for new device/location sign-ins and cookie reuse.",
            soc_view="MEDIUM: successful login from a new device without MFA prompt (simulated).",
            events=[f"SIM credential lure impersonating {host}", "SIM login from new device using a reused session cookie (fictional)", "SIM MFA not requested because the session was already authenticated"],
            risk_level="high" if (weak_cookie or no_https) else "medium",
            defenses=["Enforce phishing-resistant MFA and device-bound sessions.", "Set Secure, HttpOnly and SameSite on all cookies.", "Redirect HTTP to HTTPS with HSTS."],
        ),
        _stage(
            4,
            "Vulnerability exploitation scenario",
            description=(
                "Hypothetical exploitation of an unpatched web component or injection flaw on the site. "
                + ("The simulated path also abuses script injection through missing CSP. " if missing_csp else "")
                + "No real exploit is executed in BLACKTRACE."
            ),
            techniques=[{"tactic": "Execution", "technique": "T1059.007", "name": "JavaScript"}, {"tactic": "Initial Access", "technique": "T1190", "name": "Exploit Public-Facing Application"}],
            attacker_view="Tests input fields and content rendering for injection; comments and search pages are typical targets.",
            analyst_view="Looks for malformed input in WAF logs and unexpected script output in responses.",
            soc_view="HIGH: repeated requests with encoded payloads against a single endpoint (simulated WAF alert).",
            events=[f"SIM injection probe against a form on {host}", "SIM stored script payload rendered to another user (fictional sandbox)", "SIM WAF rule logged but did not block"],
            risk_level="high",
            defenses=["Use parameterised queries, output encoding and an allow-list sanitizer.", "Deploy CSP without unsafe-inline and put WAF rules in blocking mode.", "Track component versions and patch known CVEs."],
        ),
        _stage(
            5,
            "Privilege escalation scenario",
            description="Fictional escalation from a low-privilege account or web process to administrative rights on the hosting platform.",
            techniques=[{"tactic": "Privilege Escalation", "technique": "T1548.003", "name": "Sudo and Sudo Caching"}, {"tactic": "Persistence", "technique": "T1505.003", "name": "Web Shell"}],
            attacker_view="Writes a small web shell and abuses an over-broad service permission to run commands as a higher-privileged user.",
            analyst_view="Compares process, file integrity and privileged command telemetry.",
            soc_view="CRITICAL: web process spawned a shell and an administrator-level command (simulated).",
            events=["SIM web shell file created in a static directory (fictional)", "SIM process uid change to service/admin context (fictional)", "SIM over-broad permission discovered in simulated config"],
            risk_level="high",
            defenses=["Run web workers as unprivileged users with read-only code directories.", "Remove unnecessary sudo/SUID rights and review file permissions.", "Monitor for web processes spawning shells."],
        ),
        _stage(
            6,
            "Simulated internal movement",
            description="Hypothetical pivot from the web tier to an internal database or management network. BLACKTRACE does not scan internal networks; this is a storyboard.",
            techniques=[{"tactic": "Lateral Movement", "technique": "T1021.004", "name": "SSH"}, {"tactic": "Discovery", "technique": "T1046", "name": "Network Service Discovery"}],
            attacker_view="Scans internal peers reachable from the web tier and reuses shared keys or weak service credentials.",
            analyst_view="Maps firewall flows from the DMZ to internal zones and looks for new SSH/database connections.",
            soc_view="HIGH: internet-facing host initiated connections to database ports internally (simulated).",
            events=["SIM internal scan from web tier (fictional, no packets sent)", "SIM reused key login to internal host (fictional)", "SIM default-deny egress would block callback"],
            risk_level="high",
            defenses=["Default-deny segmentation between tiers; only required app ports allowed.", "Unique credentials and keys per host; no shared service accounts.", "Restrict outbound egress from the web tier."],
        ),
        _stage(
            7,
            "Simulated data exposure",
            description="Fictional collection and export of application data from the scenario. No data is read or transferred by BLACKTRACE.",
            techniques=[{"tactic": "Collection", "technique": "T1005", "name": "Data from Local System"}, {"tactic": "Exfiltration", "technique": "T1567.002", "name": "Exfiltration to Cloud Storage"}],
            attacker_view="Archives accessible records and uploads them over an allowed encrypted channel in small chunks.",
            analyst_view="Reviews DLP alerts, proxy egress volume and database read volume anomalies.",
            soc_view="CRITICAL: large upload from production to an unapproved cloud host (simulated).",
            events=["SIM archive of application tables created (fictional)", "SIM chunked HTTPS upload to cloud storage (fictional)", "SIM staging file deleted locally (fictional)"],
            risk_level="high",
            defenses=["Restrict egress to approved destinations and monitor volume anomalies.", "Encrypt sensitive data at rest and use least-privilege database accounts.", "Enable DLP in blocking mode for sensitive data."],
        ),
        _stage(
            8,
            "Impact assessment",
            description="Fictional business impact if this scenario occurred: service disruption, data breach notification and reputational cost.",
            techniques=[{"tactic": "Impact", "technique": "T1486", "name": "Data Encrypted for Impact"}, {"tactic": "Impact", "technique": "T1499", "name": "Endpoint Denial of Service"}],
            attacker_view="Threatens to publish data or deploy destructive actions to pressure the victim.",
            analyst_view="Estimates scope from logs: affected accounts, records and services.",
            soc_view="Impact summary for incident commander: confidentiality high, integrity medium, availability medium (simulated).",
            events=["SIM cost estimate and affected data categories prepared (fictional)", "SIM notification timeline drafted (fictional)", "SIM backup and restore readiness checked"],
            risk_level="high",
            defenses=["Maintain tested offline backups and a documented incident response plan.", "Pre-agree legal, privacy and communications roles for breach response.", "Consider cyber insurance and third-party risk review."],
        ),
        _stage(
            9,
            "Detection and incident response",
            description="Fictional defenders detect and contain the scenario. This stage maps passive findings to practical detection and hardening steps.",
            techniques=[{"tactic": "Defense Evasion", "technique": "T1562.001", "name": "Impair Defenses"}],
            attacker_view="Attempts to clear logs and slow responders; alerting and central logging make this harder.",
            analyst_view="Correlates WAF, proxy, identity and endpoint signals to scope and contain.",
            soc_view=f"Simulated response: isolate web tier, revoke sessions, rotate secrets, deploy headers. Priority fixes: {weakness_summary}.",
            events=["SIM isolation of the web tier and session revocation", "SIM malicious artefacts removed and host rebuilt", "SIM lessons-learned report generated with prioritized fixes"],
            risk_level="low",
            defenses=analysis.get("recommendations") or ["Apply the security header baseline and monitor continuously."],
        ),
    ]


class WebsiteService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def _fetch(self, target: ParsedTarget) -> tuple[int | None, str, dict[str, str], list[str], str, str | None]:
        settings = get_settings()
        timeout = httpx.Timeout(settings.website_analysis_timeout_seconds)
        current = target
        error: str | None = None
        status_code: int | None = None
        final_url = current.normalized
        raw_headers: dict[str, str] = {}
        cookies: list[str] = []
        html = ""
        try:
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, headers={"User-Agent": USER_AGENT}) as client:
                for _hop in range(4):
                    assert_public_target(current.hostname, current.port)
                    async with client.stream("GET", current.normalized) as response:
                        status_code = response.status_code
                        final_url = current.normalized
                        raw_headers = {k.lower(): v for k, v in response.headers.items()}
                        raw_cookies = response.headers.get_list("set-cookie") if hasattr(response.headers, "get_list") else []
                        cookies = [str(item) for item in raw_cookies]
                        if response.status_code in {301, 302, 303, 307, 308} and response.headers.get("location"):
                            next_url = str(response.headers["location"])
                            if next_url.startswith("/"):
                                next_url = f"{current.scheme}://{current.hostname}:{current.port}{next_url}" if current.port not in {80, 443} else f"{current.scheme}://{current.hostname}{next_url}"
                            next_target = parse_target(next_url)
                            if next_target.scheme not in {"http", "https"}:
                                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Redirect to unsupported scheme blocked")
                            current = next_target
                            continue
                        chunks: list[bytes] = []
                        total = 0
                        async for chunk in response.aiter_bytes():
                            chunks.append(chunk)
                            total += len(chunk)
                            if total >= settings.website_analysis_max_bytes:
                                break
                        html = b"".join(chunks)[: settings.website_analysis_max_bytes].decode("utf-8", errors="replace")
                        break
        except HTTPException:
            raise
        except httpx.TimeoutException:
            error = "Request timed out during passive GET."
        except httpx.HTTPError as exc:
            error = f"HTTP error: {type(exc).__name__}: {str(exc)[:160]}"
        return status_code, final_url, raw_headers, cookies, html, error

    async def analyze(self, principal: Principal, *, url: str, request: Any = None) -> dict[str, Any]:
        authorize(principal, "simulator:write")
        target = parse_target(url)
        assert_public_target(target.hostname, target.port)
        status_code, final_url, headers, cookies, html, error = await self._fetch(target)
        tls: dict[str, Any]
        final_parts = urlsplit(final_url)
        if final_parts.scheme == "https":
            tls = await asyncio.to_thread(_tls_probe, final_parts.hostname or target.hostname, final_parts.port or 443)
        else:
            tls = {"available": False, "error": "Site is not served over HTTPS", "version": None}
        analysis = analyze_profile(
            url=target.normalized,
            final_url=final_url,
            status_code=status_code,
            headers=headers,
            cookies=cookies,
            html=html,
            tls=tls,
            error=error,
            scope="Public passive HTTP observation (single GET with SSRF protection). No exploitation.",
        )
        record = WebsiteAnalysis(
            organization_id=principal.organization_id,
            created_by=principal.user_id,
            url=analysis["final_url"],
            hostname=analysis["hostname"] or target.hostname,
            scheme=analysis["scheme"],
            risk_level=analysis["risk_level"],
            risk_score=analysis["risk_score"],
            result=analysis,
            is_simulated=False,
            source="passive_http",
        )
        self.session.add(record)
        await self.session.flush()
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="website_analyzed",
            resource_type="website_analysis",
            resource_id=record.id,
            changes={"hostname": record.hostname, "risk_level": record.risk_level, "risk_score": record.risk_score},
            request=request,
        )
        await self.session.commit()
        return {"analysis_id": str(record.id), "analysis": analysis}

    async def sandbox(self, principal: Principal, *, request: Any = None) -> dict[str, Any]:
        authorize(principal, "simulator:read")
        headers = SANDBOX_PROFILE["headers"]
        tls = {
            "available": True,
            "version": "TLSv1.2",
            "cipher": "ECDHE-RSA-AES256-GCM-SHA384 (simulated)",
            "issuer": "BLACKTRACE Sandbox CA",
            "subject": "sandbox.blacktrace.invalid",
            "expires_at": (datetime.now(UTC).replace(microsecond=0)).isoformat(),
            "days_until_expiry": 12,
            "error": None,
        }
        analysis = analyze_profile(
            url=SANDBOX_PROFILE["url"],
            final_url=SANDBOX_PROFILE["final_url"],
            status_code=200,
            headers=headers,
            cookies=headers["set-cookie"],
            html='<html><head><meta name="generator" content="Bootstrap 4"></head><body><script src="http://sandbox.blacktrace.invalid/app.js"></script><p>Demo shop</p></body></html>',
            tls=tls,
            scope=SANDBOX_PROFILE["scope"],
            sandbox=True,
        )
        analysis["analysis_id"] = None
        return {"analysis_id": None, "analysis": analysis, "sandbox": True}

    async def simulate(
        self,
        principal: Principal,
        *,
        url: str | None = None,
        analysis_id: str | None = None,
        sandbox: bool = False,
        request: Any = None,
    ) -> dict[str, Any]:
        authorize(principal, "simulator:write")
        analysis: dict[str, Any]
        stored_id: str | None = None
        if sandbox:
            result = await self.sandbox(principal, request=request)
            analysis = result["analysis"]
        else:
            if not url and not analysis_id:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Provide a URL or analysis_id")
            if analysis_id:
                import uuid as _uuid

                try:
                    aid = _uuid.UUID(str(analysis_id))
                except ValueError:
                    raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid analysis_id") from None
                record = (
                    await self.session.execute(
                        select_website_analysis(principal.organization_id, aid)
                    )
                ).scalar_one_or_none()
                if record is None or not record.result:
                    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website analysis not found")
                analysis = dict(record.result)
                stored_id = str(record.id)
            else:
                assert url is not None
                result = await self.analyze(principal, url=url, request=request)
                analysis = result["analysis"]
                stored_id = result["analysis_id"]

        stages = build_attack_timeline(analysis)
        hostname = analysis.get("hostname") or "sandbox.local"
        title = f"Website attack simulation - {hostname}"
        defense_score = max(0, 100 - int(analysis.get("risk_score") or 0))
        report = {
            "module": "website_attack",
            "title": title,
            "scenario_id": hostname,
            "category": "Website Attack Simulation",
            "severity": "critical" if analysis.get("risk_level") == "high" else ("high" if analysis.get("risk_level") == "medium" else "medium"),
            "difficulty": "scenario",
            "score": defense_score,
            "max_score": 100,
            "percent": float(defense_score),
            "grade": "SIM",
            "is_simulated": True,
            "source": "simulator",
            "summary": (
                f"Hypothetical 9-stage attack scenario against {hostname}. Passive risk: {analysis.get('risk_level')} "
                f"({analysis.get('risk_score')}/100). No exploitation was performed."
            ),
            "target_url": analysis.get("final_url") or analysis.get("url"),
            "sandbox": bool(analysis.get("sandbox")),
            "analysis": analysis,
            "stages": stages,
            "mitre": [tech for stage in stages for tech in stage["mitre"]],
            "detections": [
                "WAF/IDS: encoded payloads or probing requests against public endpoints (simulated).",
                "Identity: new device or session-cookie reuse without MFA prompt.",
                "Egress: unexpected uploads from the web tier to unapproved destinations.",
                "EDR: web process spawning shells or writing files in web root.",
            ],
            "defenses": analysis.get("recommendations") or ["Maintain security header baseline, patching and monitoring."],
            "learning_objectives": [
                "Read passive website evidence such as headers, TLS and technology fingerprints.",
                "Explain the stages of a hypothetical web attack and the defender view at each stage.",
                "Prioritise mitigations based on observed weaknesses.",
            ],
            "recommendations": analysis.get("recommendations") or ["Apply security header baseline and monitor continuously."],
            "achievements": [],
            "note": "SIMULATED attack scenario. The timeline is fictional and generated from passive findings. No exploit, injection, bypass or modification was performed against any website.",
            "completed_at": datetime.now(UTC).isoformat(),
        }
        row = await LabService(self.session).record_completed(
            principal,
            module="website_attack",
            scenario_id=hostname,
            title=title,
            category="Website Attack Simulation",
            difficulty="scenario",
            score=defense_score,
            max_score=100,
            result=report,
            target_url=report["target_url"],
            request=request,
        )
        return {"session": self._session_dict(row), "analysis": analysis, "stages": stages, "analysis_id": stored_id}

    @staticmethod
    def _session_dict(row: Any) -> dict[str, Any]:
        from app.services.lab_service import session_detail

        return session_detail(row)


def select_website_analysis(organization_id: Any, analysis_id: Any) -> Any:
    from sqlalchemy import select

    from app.models.lab import WebsiteAnalysis as _WA

    return select(_WA).where(_WA.organization_id == organization_id, _WA.id == analysis_id)
