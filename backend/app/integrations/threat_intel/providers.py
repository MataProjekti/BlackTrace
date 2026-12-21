"""Real external lookups for website investigations.

Every function calls a public API and reports its own status. Unavailable or
unconfigured sources return status values instead of invented data.
"""

from __future__ import annotations

import asyncio
import base64
import re
import socket
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

USER_AGENT = "BLACKTRACE-WebsiteIntel/1.0 (passive website investigation)"
DOH_URL = "https://cloudflare-dns.com/dns-query"

PROVIDERS: list[dict[str, Any]] = [
    {
        "key": "safe_browsing",
        "label": "Google Safe Browsing",
        "requires_key": True,
        "env_attr": "safe_browsing_api_key",
        "description": "Google Safe Browsing threatMatches lookup. Needs a Safe Browsing API key.",
        "homepage": "https://developers.google.com/safe-browsing/v4",
    },
    {
        "key": "virustotal",
        "label": "VirusTotal",
        "requires_key": True,
        "env_attr": "virustotal_api_key",
        "description": "VirusTotal URL report lookup (no URL submission). Needs a VirusTotal API key.",
        "homepage": "https://www.virustotal.com/gui/",
    },
    {
        "key": "urlhaus",
        "label": "URLhaus (abuse.ch)",
        "requires_key": False,
        "env_attr": "urlhaus_auth_key",
        "description": "URLhaus host lookup. abuse.ch APIs may require a free Auth-Key.",
        "homepage": "https://urlhaus.abuse.ch/",
    },
    {
        "key": "phishtank",
        "label": "PhishTank",
        "requires_key": False,
        "env_attr": "phishtank_app_key",
        "description": "PhishTank checkurl lookup. An app key is optional.",
        "homepage": "https://www.phishtank.com/",
    },
    {
        "key": "alienvault_otx",
        "label": "AlienVault OTX",
        "requires_key": False,
        "env_attr": "otx_api_key",
        "description": "OTX domain reputation and pulse count. An API key is optional.",
        "homepage": "https://otx.alienvault.com/",
    },
    {
        "key": "abuseipdb",
        "label": "AbuseIPDB",
        "requires_key": True,
        "env_attr": "abuseipdb_api_key",
        "description": "AbuseIPDB abuse confidence score for the resolved IP address. Needs an API key.",
        "homepage": "https://www.abuseipdb.com/",
    },
]

PROVIDER_BY_KEY = {item["key"]: item for item in PROVIDERS}


def now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _status_result(
    provider: str,
    status: str,
    summary: str,
    *,
    indicators: list[dict[str, Any]] | None = None,
    references: list[dict[str, str]] | None = None,
    raw: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "provider": provider,
        "status": status,
        "summary": summary,
        "indicators": indicators or [],
        "references": references or [],
        "raw": raw or {},
        "fetched_at": now_iso(),
    }


def _unavailable(provider: str, exc: Exception) -> dict[str, Any]:
    return _status_result(provider, "unavailable", f"Lookup failed: {type(exc).__name__}: {str(exc)[:160]}")


# ------------------------------------------------------------------ passive technical lookups


async def rdap_lookup(hostname: str) -> dict[str, Any]:
    """RDAP domain registration data via rdap.org bootstrap."""
    url = f"https://rdap.org/domain/{quote(hostname)}"
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=True, headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"}) as client:
            resp = await client.get(url)
        if resp.status_code == 404:
            return {"availability": "unavailable", "error": "No RDAP registration record found for this domain.", "source": url}
        if resp.status_code != 200:
            return {"availability": "unavailable", "error": f"RDAP returned HTTP {resp.status_code}.", "source": url}
        data = resp.json()
        events: dict[str, str] = {}
        for event in data.get("events", []) or []:
            action = str(event.get("eventAction") or "").lower()
            date = event.get("eventDate")
            if action and date:
                events[action] = str(date)
        registrar = None
        registrar_abuse: str | None = None
        registrant_org = None

        def walk(entities: list[dict[str, Any]]) -> None:
            nonlocal registrar, registrar_abuse, registrant_org
            for entity in entities or []:
                roles = [str(r).lower() for r in entity.get("roles", []) or []]
                vcard = (entity.get("vcardArray") or [None, []])[1] if isinstance(entity.get("vcardArray"), list) else []
                fn = None
                email = None
                org = None
                for item in vcard:
                    if not isinstance(item, list) or len(item) < 4:
                        continue
                    name = str(item[0]).lower()
                    value = item[3]
                    if name == "fn" and isinstance(value, str):
                        fn = value
                    elif name == "email" and isinstance(value, str):
                        email = value
                    elif name == "org" and isinstance(value, str):
                        org = value
                if "registrar" in roles and fn and not registrar:
                    registrar = fn
                if ("abuse" in roles or "abuse" in (fn or "").lower()) and email and not registrar_abuse:
                    registrar_abuse = email
                if "registrant" in roles and org and not registrant_org:
                    registrant_org = org
                if entity.get("entities"):
                    walk(entity["entities"])

        walk(data.get("entities", []) or [])
        created = events.get("registration")
        expires = events.get("expiration")
        updated = events.get("last changed") or events.get("last update of rdap database")
        age_days = None
        if created:
            try:
                created_dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                age_days = max(0, (datetime.now(UTC) - created_dt).days)
            except ValueError:
                pass
        return {
            "availability": "available",
            "source": url,
            "domain": data.get("ldhName", hostname).lower(),
            "registrar": registrar,
            "registrar_abuse": registrar_abuse,
            "registrant_org": registrant_org,
            "created_at": created,
            "updated_at": updated,
            "expires_at": expires,
            "age_days": age_days,
            "statuses": [str(s) for s in data.get("status", []) or []],
            "nameservers": sorted({str(n.get("ldhName", "")).lower().rstrip(".") for n in data.get("nameservers", []) or [] if n.get("ldhName")}),
        }
    except Exception as exc:  # noqa: BLE001
        return {"availability": "unavailable", "error": f"{type(exc).__name__}: {str(exc)[:160]}", "source": url}


async def _doh_query(client: httpx.AsyncClient, name: str, rtype: str) -> list[str]:
    resp = await client.get(DOH_URL, params={"name": name, "type": rtype}, headers={"Accept": "application/dns-json"})
    resp.raise_for_status()
    payload = resp.json()
    values: list[str] = []
    for answer in payload.get("Answer", []) or []:
        value = str(answer.get("data") or "").strip()
        if not value:
            continue
        if rtype == "A" and answer.get("type") != 1:
            continue
        if rtype == "AAAA" and answer.get("type") != 28:
            continue
        if rtype in {"CNAME", "NS"} and answer.get("type") not in {2, 5}:
            continue
        values.append(value.rstrip(".") if rtype in {"CNAME", "NS"} else value)
    return sorted(set(values))


async def dns_lookup(hostname: str) -> dict[str, Any]:
    """DNS records over DNS-over-HTTPS (Cloudflare). Falls back to system resolution for A records."""
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "CAA"]
    out: dict[str, Any] = {rtype.lower(): [] for rtype in record_types}
    out["availability"] = "available"
    out["resolver"] = "Cloudflare DNS-over-HTTPS (cloudflare-dns.com)"
    errors: list[str] = []
    try:
        async with httpx.AsyncClient(timeout=6.0, headers={"User-Agent": USER_AGENT}) as client:
            results = await asyncio.gather(*[_doh_query(client, hostname, rtype) for rtype in record_types], return_exceptions=True)
        for rtype, result in zip(record_types, results, strict=False):
            if isinstance(result, Exception):
                errors.append(f"{rtype}: {type(result).__name__}")
            else:
                out[rtype.lower()] = result
    except Exception as exc:  # noqa: BLE001
        errors.append(f"{type(exc).__name__}: {str(exc)[:100]}")
    if not out["a"]:
        # System resolver fallback (local DNS resolution only).
        try:
            infos = await asyncio.to_thread(socket.getaddrinfo, hostname, 443, type=socket.SOCK_STREAM)
            out["a"] = sorted({str(i[4][0]) for i in infos if ":" not in str(i[4][0])})
            out["aaaa"] = sorted({str(i[4][0]) for i in infos if ":" in str(i[4][0])})
            if out["a"] or out["aaaa"]:
                out["resolver"] = "system resolver fallback (DoH failed)" if errors else out["resolver"]
        except OSError:
            pass
    if errors and not any(out[k] for k in ("a", "aaaa", "mx", "ns", "txt", "cname", "caa")):
        out["availability"] = "unavailable"
        out["error"] = "; ".join(errors)[:300]
    elif errors:
        out["warning"] = "; ".join(errors)[:300]
    out["total_records"] = sum(len(out[k]) for k in ("a", "aaaa", "mx", "ns", "txt", "cname", "caa"))
    return out


async def ip_info(ip: str) -> dict[str, Any]:
    """Approximate hosting geolocation and ASN via ipinfo.io (public endpoint)."""
    url = f"https://ipinfo.io/{quote(ip)}/json"
    try:
        async with httpx.AsyncClient(timeout=6.0, headers={"User-Agent": USER_AGENT}) as client:
            resp = await client.get(url)
        if resp.status_code != 200:
            return {"ip": ip, "availability": "unavailable", "error": f"ipinfo returned HTTP {resp.status_code}."}
        data = resp.json()
        if data.get("bogon"):
            return {"ip": ip, "availability": "unavailable", "error": "Bogon address; no public geolocation."}
        org_raw = str(data.get("org") or "")
        asn = None
        org = org_raw or None
        match = re.match(r"^(AS\d+)\s+(.*)$", org_raw)
        if match:
            asn, org = match.group(1), match.group(2)
        lat = lon = None
        loc = str(data.get("loc") or "")
        if "," in loc:
            try:
                lat, lon = (float(part) for part in loc.split(",", 1))
            except ValueError:
                lat = lon = None
        return {
            "ip": ip,
            "availability": "available",
            "source": url,
            "asn": asn,
            "org": org,
            "hostname": data.get("hostname"),
            "city": data.get("city"),
            "region": data.get("region"),
            "country": data.get("country"),
            "lat": lat,
            "lon": lon,
        }
    except Exception as exc:  # noqa: BLE001
        return {"ip": ip, "availability": "unavailable", "error": f"{type(exc).__name__}: {str(exc)[:120]}"}


async def ct_lookup(hostname: str) -> dict[str, Any]:
    """Certificate Transparency search via crt.sh."""
    url = "https://crt.sh/"
    try:
        async with httpx.AsyncClient(timeout=8.0, headers={"User-Agent": USER_AGENT}) as client:
            resp = await client.get(url, params={"q": f"%.{hostname}", "output": "json", "exclude": "expired"})
        if resp.status_code != 200:
            return {"availability": "unavailable", "error": f"crt.sh returned HTTP {resp.status_code}."}
        entries = resp.json()
        names: set[str] = set()
        earliest = None
        latest = None
        for entry in entries[:400] if isinstance(entries, list) else []:
            for name in str(entry.get("name_value") or "").splitlines():
                cleaned = name.strip().lower().lstrip("*.")
                if cleaned:
                    names.add(cleaned)
            not_before = entry.get("not_before")
            if not_before:
                if earliest is None or str(not_before) < earliest:
                    earliest = str(not_before)
                if latest is None or str(not_before) > latest:
                    latest = str(not_before)
        return {
            "availability": "available",
            "source": f"{url}?q=%.{hostname}",
            "certificate_count": len(entries) if isinstance(entries, list) else 0,
            "unique_names": len(names),
            "sample_names": sorted(names)[:25],
            "earliest_not_before": earliest,
            "latest_not_before": latest,
        }
    except Exception as exc:  # noqa: BLE001
        return {"availability": "unavailable", "error": f"{type(exc).__name__}: {str(exc)[:140]}", "source": url}


# ------------------------------------------------------------------ threat intelligence providers


async def gsb_lookup(url: str, api_key: str | None) -> dict[str, Any]:
    provider = "safe_browsing"
    if not api_key:
        return _status_result(provider, "not_configured", "Google Safe Browsing API key is not configured.")
    body = {
        "client": {"clientId": "blacktrace", "clientVersion": "1.0"},
        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
        "platformTypes": ["ANY_PLATFORM"],
        "threatEntries": [{"url": url}],
    }
    try:
        async with httpx.AsyncClient(timeout=8.0, headers={"User-Agent": USER_AGENT}) as client:
            resp = await client.post(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={quote(api_key)}", json=body)
        if resp.status_code in (400, 403):
            return _status_result(provider, "unavailable", f"Google Safe Browsing rejected the request (HTTP {resp.status_code}); check API key and API enablement.")
        if resp.status_code != 200:
            return _status_result(provider, "unavailable", f"Google Safe Browsing returned HTTP {resp.status_code}.")
        matches = resp.json().get("matches", []) or []
        if not matches:
            return _status_result(provider, "no_match", "No Safe Browsing threat match for this URL.", references=[{"label": "Google Safe Browsing", "url": "https://transparencyreport.google.com/safe-browsing/search?url=" + quote(url, safe="")}])
        indicators = []
        for match in matches:
            threat = match.get("threatType", "UNKNOWN")
            indicators.append({
                "title": f"Safe Browsing match: {threat}",
                "detail": f"Google Safe Browsing lists this URL under threat type {threat} on platform {match.get('platformType', 'ANY_PLATFORM')}.",
                "severity": "high",
                "threat_type": threat,
                "reference": "https://transparencyreport.google.com/safe-browsing/search?url=" + quote(url, safe=""),
            })
        return _status_result(provider, "ok", f"{len(indicators)} Safe Browsing threat match(es) found.", indicators=indicators, references=[{"label": "Safe Browsing transparency report", "url": "https://transparencyreport.google.com/safe-browsing/search?url=" + quote(url, safe="")}], raw={"matches": matches[:10]})
    except Exception as exc:  # noqa: BLE001
        return _unavailable(provider, exc)


async def vt_lookup(url: str, api_key: str | None) -> dict[str, Any]:
    provider = "virustotal"
    if not api_key:
        return _status_result(provider, "not_configured", "VirusTotal API key is not configured.")
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    ref = "https://www.virustotal.com/gui/url/" + url_id
    try:
        async with httpx.AsyncClient(timeout=10.0, headers={"User-Agent": USER_AGENT, "x-apikey": api_key}) as client:
            resp = await client.get(f"https://www.virustotal.com/api/v3/urls/{url_id}")
        if resp.status_code == 404:
            return _status_result(provider, "no_match", "This URL is not present in the VirusTotal URL dataset.", references=[{"label": "VirusTotal", "url": ref}])
        if resp.status_code == 401:
            return _status_result(provider, "unavailable", "VirusTotal rejected the API key (HTTP 401).")
        if resp.status_code == 429:
            return _status_result(provider, "rate_limited", "VirusTotal rate limit reached; try again later.")
        if resp.status_code != 200:
            return _status_result(provider, "unavailable", f"VirusTotal returned HTTP {resp.status_code}.")
        attrs = (resp.json().get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        harmless = int(stats.get("harmless") or 0)
        undetected = int(stats.get("undetected") or 0)
        categories = attrs.get("categories") or {}
        indicators = []
        if malicious > 0:
            indicators.append({
                "title": f"VirusTotal: {malicious} engine(s) flag this URL as malicious",
                "detail": f"VirusTotal analysis stats: malicious={malicious}, suspicious={suspicious}, harmless={harmless}, undetected={undetected}.",
                "severity": "critical" if malicious >= 5 else "high",
                "reference": ref,
            })
        elif suspicious > 0:
            indicators.append({
                "title": f"VirusTotal: {suspicious} engine(s) flag this URL as suspicious",
                "detail": f"VirusTotal analysis stats: malicious={malicious}, suspicious={suspicious}, harmless={harmless}, undetected={undetected}.",
                "severity": "medium",
                "reference": ref,
            })
        summary = (
            f"{malicious} malicious / {suspicious} suspicious of {malicious + suspicious + harmless + undetected} engine results."
            if (malicious + suspicious + harmless + undetected) > 0
            else "VirusTotal has no analysis verdict yet; URL was not submitted by BLACKTRACE."
        )
        status = "ok" if indicators else ("no_match" if (malicious + suspicious + harmless + undetected) == 0 else "clean")
        return _status_result(provider, status, summary, indicators=indicators, references=[{"label": "VirusTotal URL report", "url": ref}], raw={"stats": stats, "categories": categories, "reputation": attrs.get("reputation"), "last_analysis_date": attrs.get("last_analysis_date")})
    except Exception as exc:  # noqa: BLE001
        return _unavailable(provider, exc)


async def urlhaus_lookup(hostname: str, auth_key: str | None) -> dict[str, Any]:
    provider = "urlhaus"
    headers = {"User-Agent": USER_AGENT}
    if auth_key:
        headers["Auth-Key"] = auth_key
    try:
        async with httpx.AsyncClient(timeout=8.0, headers=headers) as client:
            resp = await client.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": hostname})
        if resp.status_code in (401, 403):
            return _status_result(provider, "not_configured", "URLhaus requires an abuse.ch Auth-Key; configure it in provider settings.")
        if resp.status_code == 429:
            return _status_result(provider, "rate_limited", "URLhaus rate limit reached.")
        if resp.status_code != 200:
            return _status_result(provider, "unavailable", f"URLhaus returned HTTP {resp.status_code}.")
        data = resp.json()
        query_status = data.get("query_status")
        if query_status != "ok":
            return _status_result(provider, "no_match", f"URLhaus has no record for this host (status: {query_status}).")
        urls_count = int(data.get("urls_count") or 0)
        blacklists = data.get("blacklists") or {}
        listed = [name for name, state in blacklists.items() if str(state).lower() in {"listed", "yes", "true"}]
        indicators = []
        if urls_count > 0:
            indicators.append({
                "title": f"URLhaus lists {urls_count} malicious URL(s) on this host",
                "detail": f"URLhaus host record status: {data.get('url_status') or 'unknown'}; tags: {', '.join(data.get('tags') or []) or 'none'}; blacklist listings: {', '.join(listed) or 'none'}.",
                "severity": "high" if str(data.get("url_status") or "").lower() == "online" else "medium",
                "reference": f"https://urlhaus.abuse.ch/host/{hostname}/",
            })
        return _status_result(provider, "ok" if indicators else "no_match", f"URLhaus host lookup: {urls_count} associated URL(s).", indicators=indicators, references=[{"label": "URLhaus host page", "url": f"https://urlhaus.abuse.ch/host/{hostname}/"}], raw={"urls_count": urls_count, "blacklists": blacklists, "tags": data.get("tags"), "url_status": data.get("url_status")})
    except Exception as exc:  # noqa: BLE001
        return _unavailable(provider, exc)


async def phishtank_lookup(url: str, app_key: str | None) -> dict[str, Any]:
    provider = "phishtank"
    form = {"url": url, "format": "json"}
    if app_key:
        form["app_key"] = app_key
    try:
        async with httpx.AsyncClient(timeout=10.0, headers={"User-Agent": USER_AGENT}) as client:
            resp = await client.post("https://checkurl.phishtank.com/checkurl/index.php", data=form)
        if resp.status_code == 429:
            return _status_result(provider, "rate_limited", "PhishTank rate limit reached; try again later.")
        if resp.status_code != 200:
            return _status_result(provider, "unavailable", f"PhishTank returned HTTP {resp.status_code}.")
        try:
            payload = resp.json()
        except ValueError:
            return _status_result(provider, "unavailable", "PhishTank returned a non-JSON response (service may be unavailable).")
        results = payload.get("results") or {}
        in_db = bool(results.get("in_database"))
        indicators = []
        if in_db and results.get("valid"):
            indicators.append({
                "title": "PhishTank has a verified phishing record for this URL",
                "detail": f"PhishTank reports in_database=true, valid={results.get('valid')}, verified={results.get('verified')}, target={results.get('target') or 'unknown'}.",
                "severity": "high",
                "reference": "https://www.phishtank.com/",
            })
        elif in_db:
            indicators.append({
                "title": "PhishTank has an unverified record for this URL",
                "detail": f"PhishTank reports in_database=true, valid={results.get('valid')}. Unverified records are weaker evidence.",
                "severity": "medium",
                "reference": "https://www.phishtank.com/",
            })
        return _status_result(provider, "ok" if indicators else "no_match", "PhishTank has a phishing record for this URL." if indicators else "PhishTank has no phishing record for this URL.", indicators=indicators, references=[{"label": "PhishTank", "url": "https://www.phishtank.com/"}], raw={"in_database": in_db, "valid": results.get("valid"), "verified": results.get("verified")})
    except Exception as exc:  # noqa: BLE001
        return _unavailable(provider, exc)


async def otx_lookup(hostname: str, api_key: str | None) -> dict[str, Any]:
    provider = "alienvault_otx"
    headers = {"User-Agent": USER_AGENT}
    if api_key:
        headers["X-OTX-API-KEY"] = api_key
    ref = f"https://otx.alienvault.com/indicator/domain/{hostname}"
    try:
        async with httpx.AsyncClient(timeout=10.0, headers=headers) as client:
            resp = await client.get(f"https://otx.alienvault.com/api/v1/indicators/domain/{quote(hostname)}/general")
        if resp.status_code in (401, 403):
            return _status_result(provider, "not_configured", "OTX rejected the request; configure an OTX API key.", references=[{"label": "AlienVault OTX", "url": ref}])
        if resp.status_code == 429:
            return _status_result(provider, "rate_limited", "OTX rate limit reached.", references=[{"label": "AlienVault OTX", "url": ref}])
        if resp.status_code != 200:
            return _status_result(provider, "unavailable", f"OTX returned HTTP {resp.status_code}.", references=[{"label": "AlienVault OTX", "url": ref}])
        data = resp.json()
        pulses = int((data.get("pulse_info") or {}).get("count") or 0)
        reputation = data.get("reputation")
        validation = data.get("validation")
        indicators = []
        if pulses >= 1:
            indicators.append({
                "title": f"OTX: {pulses} threat intelligence pulse(s) reference this domain",
                "detail": f"AlienVault OTX reports {pulses} pulse(s) for {hostname}. Reputation: {reputation}; validation: {', '.join(validation or []) or 'none'}.",
                "severity": "high" if pulses >= 5 else "medium",
                "reference": ref,
            })
        return _status_result(provider, "ok" if indicators else "no_match", f"OTX pulse count: {pulses}.", indicators=indicators, references=[{"label": "AlienVault OTX", "url": ref}], raw={"pulses": pulses, "reputation": reputation, "validation": validation})
    except Exception as exc:  # noqa: BLE001
        return _unavailable(provider, exc)


async def abuseipdb_lookup(ip: str, api_key: str | None) -> dict[str, Any]:
    provider = "abuseipdb"
    if not api_key:
        return _status_result(provider, "not_configured", "AbuseIPDB API key is not configured.")
    ref = f"https://www.abuseipdb.com/check/{ip}"
    try:
        async with httpx.AsyncClient(timeout=8.0, headers={"User-Agent": USER_AGENT, "Key": api_key, "Accept": "application/json"}) as client:
            resp = await client.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90})
        if resp.status_code == 401:
            return _status_result(provider, "unavailable", "AbuseIPDB rejected the API key (HTTP 401).")
        if resp.status_code == 429:
            return _status_result(provider, "rate_limited", "AbuseIPDB rate limit reached.", references=[{"label": "AbuseIPDB", "url": ref}])
        if resp.status_code != 200:
            return _status_result(provider, "unavailable", f"AbuseIPDB returned HTTP {resp.status_code}.")
        data = (resp.json().get("data") or {})
        score = int(data.get("abuseConfidenceScore") or 0)
        reports = int(data.get("totalReports") or 0)
        indicators = []
        if score >= 25:
            indicators.append({
                "title": f"AbuseIPDB abuse confidence score {score}% for {ip}",
                "detail": f"AbuseIPDB reports {reports} report(s) in the last 90 days for {ip}. Confidence score: {score}%.",
                "severity": "high" if score >= 75 else "medium",
                "reference": ref,
            })
        return _status_result(provider, "ok" if indicators else "no_match", f"AbuseIPDB score {score}%, {reports} report(s).", indicators=indicators, references=[{"label": "AbuseIPDB", "url": ref}], raw={"abuse_score": score, "total_reports": reports, "country": data.get("countryCode"), "isp": data.get("isp")})
    except Exception as exc:  # noqa: BLE001
        return _unavailable(provider, exc)
