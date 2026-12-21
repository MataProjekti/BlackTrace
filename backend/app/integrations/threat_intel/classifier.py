"""Evidence-based website threat classification engine.

All results are indicator assessments, not legal findings. Confirmed indicators
come only from external malicious-source matches. Heuristic signals never
confirm maliciousness on their own.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.integrations.threat_intel.fetch import BRANDS, SUSPICIOUS_TLDS, URL_SHORTENERS, registrable_domain

WEIGHTS = {"confirmed": 45, "strong": 22, "weak": 8}

CATEGORIES: list[dict[str, Any]] = [
    {"key": "scam_fraud", "label": "Scam / fraudulent website", "abuse_type": "scam_fraud"},
    {"key": "phishing", "label": "Phishing website", "abuse_type": "phishing"},
    {"key": "malware_distribution", "label": "Malware distribution", "abuse_type": "malware_distribution"},
    {"key": "fake_online_store", "label": "Fake online store", "abuse_type": "fake_online_store"},
    {"key": "crypto_scam", "label": "Cryptocurrency scam", "abuse_type": "crypto_scam"},
    {"key": "financial_fraud", "label": "Financial fraud", "abuse_type": "scam_fraud"},
    {"key": "credential_harvesting", "label": "Credential harvesting", "abuse_type": "phishing"},
    {"key": "fake_login_pages", "label": "Fake login pages", "abuse_type": "phishing"},
    {"key": "pirated_movies_tv", "label": "Pirated movies and TV content", "abuse_type": "copyright_piracy"},
    {"key": "pirated_software", "label": "Pirated software distribution", "abuse_type": "copyright_piracy"},
    {"key": "pirated_games_apps", "label": "Pirated games and applications", "abuse_type": "copyright_piracy"},
    {"key": "copyright_infringement", "label": "Copyright infringement indicators", "abuse_type": "copyright_piracy"},
    {"key": "suspicious_redirects", "label": "Suspicious redirects", "abuse_type": "suspicious_redirects"},
    {"key": "malicious_downloads", "label": "Potentially malicious downloads", "abuse_type": "malware_distribution"},
    {"key": "brand_impersonation", "label": "Impersonation of legitimate brands", "abuse_type": "phishing"},
]

ACTIONS: dict[str, list[str]] = {
    "scam_fraud": ["Warn users and do not send money or personal data.", "Report to the Serbian Ministry of Interior (Sajber straža) and Nacionalni CERT Srbije.", "Preserve screenshots and payment details."],
    "phishing": ["Report the URL to Google Safe Browsing, APWG and Nacionalni CERT Srbije.", "Block the domain at DNS/proxy and email gateways.", "Warn users who may have entered credentials and reset affected passwords."],
    "malware_distribution": ["Block the domain and URL at web proxy and DNS.", "Report to the hosting provider and Google Safe Browsing.", "Do not download or run files from the site; scan affected hosts if visited."],
    "fake_online_store": ["Do not pay; contact your bank if a payment was made.", "Report to Sajber straža and the hosting provider.", "Keep order pages, prices and payment instructions as evidence."],
    "crypto_scam": ["Do not connect a wallet or share seed phrases.", "Report to the exchange, wallet provider, Sajber straža and Nacionalni CERT Srbije.", "Save wallet addresses and transaction IDs as evidence."],
    "financial_fraud": ["Contact your bank immediately if you shared financial data.", "Report the site to the bank, Sajber straža and Nacionalni CERT Srbije.", "Preserve transaction records and communications."],
    "credential_harvesting": ["Do not enter credentials on the page.", "Report to Google Safe Browsing and APWG.", "Reset affected credentials and enable MFA."],
    "fake_login_pages": ["Verify the official domain of the brand before logging in.", "Report to the impersonated brand and Google Safe Browsing.", "Block the URL and warn users."],
    "pirated_movies_tv": ["Rights holders can collect public evidence and contact the hosting provider or Intellectual Property Office of Serbia.", "Do not download or stream content from the site.", "A legal determination requires review by the rights holder or a lawyer."],
    "pirated_software": ["Do not download or run cracked software; it often contains malware.", "Rights holders can prepare a copyright report for the hosting provider.", "A legal determination requires review by the rights holder or a lawyer."],
    "pirated_games_apps": ["Do not install modified APKs or cracked games.", "Rights holders can prepare a copyright report for the hosting provider.", "A legal determination requires review by the rights holder or a lawyer."],
    "copyright_infringement": ["Rights holders should verify ownership and collect public evidence before reporting.", "Use the Intellectual Property Office of Serbia or the hosting provider abuse channel.", "This tool does not make legal findings of infringement."],
    "suspicious_redirects": ["Block the redirect domains and avoid clicking links from untrusted messages.", "Report the site to Google Safe Browsing and Nacionalni CERT Srbije.", "Preserve the redirect chain as evidence."],
    "malicious_downloads": ["Do not download executables or archives from the site.", "Block the files by URL and hash at proxy/EDR.", "Report to Google Safe Browsing, URLhaus and the hosting provider."],
    "brand_impersonation": ["Report the impersonating site to the affected brand and Google Safe Browsing.", "Block the domain and warn users.", "Verify the official domain from the brand's own website."],
}


def _evidence_item(category: str, title: str, detail: str, strength: str, source: str, *, reference: str | None = None, observed_at: str, kind: str = "indicator") -> dict[str, Any]:
    return {
        "category": category,
        "title": title,
        "detail": detail,
        "strength": strength,
        "source": source,
        "source_url": reference or "",
        "observed_at": observed_at,
        "kind": kind,
    }


def assess_website(profile: dict[str, Any], providers: list[dict[str, Any]]) -> dict[str, Any]:
    """Combine passive observations and external provider results into classifications."""
    now = datetime.now(UTC).isoformat()
    found: dict[str, list[dict[str, Any]]] = {cat["key"]: [] for cat in CATEGORIES}

    def add(category: str, title: str, detail: str, strength: str, source: str, *, reference: str | None = None) -> None:
        if category in found:
            found[category].append(_evidence_item(category, title, detail, strength, source, reference=reference, observed_at=now))

    hostname: str = str(profile.get("hostname") or "")
    scheme: str = str(profile.get("scheme") or "https")
    base_reg = registrable_domain(hostname)
    http: dict[str, Any] = profile.get("http") or {}
    tls: dict[str, Any] = profile.get("tls") or {}
    domain: dict[str, Any] = profile.get("domain") or {}
    content: dict[str, Any] = profile.get("content") or {}
    hosting: list[dict[str, Any]] = profile.get("hosting") or []
    keywords: dict[str, list[str]] = content.get("keyword_hits") or {}
    redirect_chain: list[dict[str, Any]] = http.get("redirect_chain") or []
    provider_by_key: dict[str, dict[str, Any]] = {str(p.get("provider")): p for p in providers}
    external_checked = any(str(p.get("status")) in {"ok", "no_match", "clean"} for p in providers)
    has_web_obs = bool(http.get("status_code")) or bool(content.get("length"))

    # ---------------- external provider indicators (confirmed / strong)
    gsb = provider_by_key.get("safe_browsing", {})
    for indicator in gsb.get("indicators", []) or []:
        threat = str(indicator.get("threat_type") or "").upper()
        ref = indicator.get("reference")
        if "SOCIAL_ENGINEERING" in threat:
            for cat in ("phishing", "credential_harvesting", "fake_login_pages"):
                add(cat, "Google Safe Browsing match: SOCIAL_ENGINEERING", "Google Safe Browsing flags this URL as social engineering (phishing).", "confirmed", "Google Safe Browsing", reference=ref)
        if any(t in threat for t in ("MALWARE", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION")):
            for cat in ("malware_distribution", "malicious_downloads"):
                add(cat, f"Google Safe Browsing match: {threat}", "Google Safe Browsing flags this URL as malicious or unwanted software.", "confirmed", "Google Safe Browsing", reference=ref)

    vt = provider_by_key.get("virustotal", {})
    vt_raw = vt.get("raw") or {}
    vt_stats = vt_raw.get("stats") or {}
    vt_malicious = int(vt_stats.get("malicious") or 0)
    vt_suspicious = int(vt_stats.get("suspicious") or 0)
    vt_ref = next((r.get("url") for r in vt.get("references", []) if r.get("url")), None)
    if vt_malicious >= 3:
        for cat in ("malware_distribution", "phishing", "malicious_downloads"):
            add(cat, f"VirusTotal: {vt_malicious} engines flag this URL as malicious", "Multiple independent antivirus engines classify this URL as malicious.", "confirmed", "VirusTotal", reference=vt_ref)
    elif vt_malicious > 0 or vt_suspicious > 0:
        for cat in ("malware_distribution", "phishing"):
            add(cat, f"VirusTotal: {vt_malicious} malicious / {vt_suspicious} suspicious engine detections", "A small number of engines flag this URL. Treat as a strong suspicious indicator.", "strong", "VirusTotal", reference=vt_ref)

    urlhaus = provider_by_key.get("urlhaus", {})
    if urlhaus.get("indicators"):
        for cat in ("malware_distribution", "malicious_downloads"):
            add(cat, "URLhaus has malicious URL records for this host", str(urlhaus.get("summary")), "confirmed", "URLhaus", reference=next((r.get("url") for r in urlhaus.get("references", []) if r.get("url")), None))

    pt = provider_by_key.get("phishtank", {})
    pt_raw = pt.get("raw") or {}
    pt_ref = next((r.get("url") for r in pt.get("references", []) if r.get("url")), None)
    if pt.get("indicators"):
        strength = "confirmed" if pt_raw.get("valid") else "strong"
        for cat in ("phishing", "credential_harvesting", "fake_login_pages"):
            add(cat, "PhishTank phishing record", str(pt.get("summary")), strength, "PhishTank", reference=pt_ref)

    otx = provider_by_key.get("alienvault_otx", {})
    if otx.get("indicators"):
        for cat in ("phishing", "malware_distribution"):
            add(cat, "AlienVault OTX threat pulses reference this domain", str(otx.get("summary")), "strong", "AlienVault OTX", reference=next((r.get("url") for r in otx.get("references", []) if r.get("url")), None))

    abuseipdb = provider_by_key.get("abuseipdb", {})
    if abuseipdb.get("indicators"):
        for cat in ("malware_distribution", "phishing"):
            add(cat, "AbuseIPDB reports abuse for the resolved IP", str(abuseipdb.get("summary")), "strong", "AbuseIPDB", reference=next((r.get("url") for r in abuseipdb.get("references", []) if r.get("url")), None))

    # ---------------- domain / DNS / hosting heuristics
    age = domain.get("age_days")
    if isinstance(age, int):
        if age < 30:
            for cat in ("scam_fraud", "phishing", "fake_online_store", "crypto_scam", "financial_fraud"):
                add(cat, f"Domain registered {age} day(s) ago", "A very new domain is a common indicator of short-lived abuse sites, but it is not proof of maliciousness.", "strong", "RDAP registration data", reference=domain.get("source"))
        elif age < 180:
            for cat in ("scam_fraud", "phishing", "fake_online_store", "crypto_scam", "financial_fraud"):
                add(cat, f"Domain registered {age} day(s) ago", "A recently registered domain is a weak indicator that needs other evidence.", "weak", "RDAP registration data", reference=domain.get("source"))
    labels = hostname.split(".")
    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        for cat in ("phishing", "scam_fraud", "fake_online_store"):
            add(cat, f"TLD .{tld} is frequently abused", "This top-level domain appears often in abuse reports. The TLD alone is only a weak indicator.", "weak", "Domain analysis")
    if "xn--" in hostname:
        for cat in ("phishing", "brand_impersonation"):
            add(cat, "Punycode (internationalized) hostname", "Punycode hostnames can imitate legitimate brands. Review the decoded form carefully.", "weak", "Domain analysis")
    if len(hostname) > 30 or hostname.count("-") >= 3 or sum(ch.isdigit() for ch in hostname) >= 4:
        for cat in ("phishing", "brand_impersonation"):
            add(cat, "Unusual hostname structure", f"Hostname {hostname} is long or contains many hyphens/digits, a weak pattern seen in lookalike domains.", "weak", "Domain analysis")
    if base_reg in URL_SHORTENERS:
        for cat in ("suspicious_redirects", "phishing"):
            add(cat, "URL shortener domain", "The URL uses a link shortener, which hides the final destination.", "weak", "Domain analysis")
    if scheme == "http" and has_web_obs:
        for cat in ("phishing", "credential_harvesting", "financial_fraud", "fake_online_store"):
            add(cat, "No HTTPS encryption", "The site is served over plain HTTP; credentials or payment data would not be protected.", "weak", "Passive HTTP observation")
    if scheme == "https" and tls.get("available") and isinstance(tls.get("days_until_expiry"), int) and tls["days_until_expiry"] < 15:
        for cat in ("phishing", "credential_harvesting"):
            add(cat, "TLS certificate expires soon", f"The certificate expires in {tls['days_until_expiry']} day(s).", "weak", "TLS probe")
    if scheme == "https" and tls.get("available") is False and has_web_obs:
        for cat in ("phishing", "credential_harvesting"):
            add(cat, "HTTPS connection could not be verified", f"TLS probe failed: {tls.get('error', 'unknown error')}.", "weak", "TLS probe")

    # ---------------- content heuristics
    forms = content.get("forms") or []
    has_password_form = bool(content.get("has_password_form"))
    password_external = bool(content.get("password_form_external"))
    if password_external:
        for cat in ("phishing", "credential_harvesting", "fake_login_pages"):
            add(cat, "Password form sends data to another domain", "A login form on this page submits credentials to a different registrable domain. This is a strong credential-harvesting indicator.", "strong", "HTML form analysis")
    elif has_password_form:
        add("credential_harvesting", "Password input form present", "The page asks for a password. This is only an indicator; legitimate sites also have login forms.", "weak", "HTML form analysis")
        if keywords.get("login"):
            add("fake_login_pages", "Login page with credential prompts", f"Login-related wording found: {', '.join(keywords.get('login', [])[:5])}.", "weak", "HTML content analysis")

    # brand impersonation
    title = str(content.get("title") or "")
    title_lower = title.lower()
    for brand, official in BRANDS.items():
        token = brand.replace("_", "")
        official_reg = registrable_domain(official)
        if base_reg == official_reg or base_reg.endswith("." + official_reg):
            continue
        host_token = any(token in label for label in labels[:-1]) or token in labels[-2] if len(labels) >= 2 else False
        if host_token:
            add("brand_impersonation", f"Brand token '{brand}' in hostname that is not the official domain", f"The hostname contains '{brand}' but the domain {base_reg} does not match the official domain {official_reg}.", "strong", "Brand comparison")
            if has_password_form or keywords.get("login"):
                for cat in ("phishing", "fake_login_pages", "credential_harvesting"):
                    add(cat, f"Brand '{brand}' lookalike hostname with login form", "The domain imitates a known brand and asks for credentials.", "strong", "Brand comparison")
            else:
                add("phishing", f"Brand '{brand}' lookalike hostname", "The domain imitates a known brand. Review the content for phishing.", "weak", "Brand comparison")
        elif token in title_lower:
            if has_password_form or keywords.get("login"):
                for cat in ("brand_impersonation", "phishing", "fake_login_pages"):
                    add(cat, f"Page title references '{brand}' with login prompts", f"The page title '{title[:80]}' names a brand that does not own {base_reg}, and the page asks for login.", "strong", "Brand comparison")
            else:
                add("brand_impersonation", f"Page title references brand '{brand}'", f"The page title names a known brand; verify authorization. The official domain is {official_reg}.", "weak", "Brand comparison")

    # crypto scam
    crypto_hits = keywords.get("crypto", [])
    wallets = content.get("wallet_addresses") or {}
    wallet_count = len(wallets.get("btc", [])) + len(wallets.get("eth", []))
    if crypto_hits and wallet_count:
        add("crypto_scam", "Crypto wallet address combined with investment promises", f"Found wallet address(es) and wording: {', '.join(crypto_hits[:5])}.", "strong", "HTML content analysis")
    elif len(crypto_hits) >= 2:
        add("crypto_scam", "Multiple cryptocurrency investment phrases", f"Wording found: {', '.join(crypto_hits[:5])}.", "weak", "HTML content analysis")
    elif crypto_hits:
        add("crypto_scam", "Cryptocurrency-related wording", f"Wording found: {', '.join(crypto_hits[:3])}.", "weak", "HTML content analysis")
    if wallet_count and not crypto_hits:
        add("crypto_scam", "Public crypto wallet address on page", "The page shows a wallet address. This alone is not an indicator of fraud.", "weak", "HTML content analysis")

    # scam keywords
    scam_hits = keywords.get("scam", [])
    if len(scam_hits) >= 2:
        strength = "strong" if isinstance(age, int) and age < 180 else "weak"
        add("scam_fraud", "Multiple pressure or prize phrases", f"Wording found: {', '.join(scam_hits[:6])}.", strength, "HTML content analysis")
    elif scam_hits:
        add("scam_fraud", "Pressure or prize wording", f"Wording found: {', '.join(scam_hits[:4])}.", "weak", "HTML content analysis")

    # financial fraud
    finance_hits = keywords.get("finance", [])
    if finance_hits:
        strength = "strong" if (keywords.get("login") or keywords.get("scam") or (isinstance(age, int) and age < 180)) else "weak"
        add("financial_fraud", "Payment or banking pressure wording", f"Wording found: {', '.join(finance_hits[:6])}.", strength, "HTML content analysis")

    # fake online store
    store_hits = keywords.get("store", [])
    if len(store_hits) >= 2:
        strength = "strong" if (isinstance(age, int) and age < 180) or tld in SUSPICIOUS_TLDS else "weak"
        add("fake_online_store", "Online store checkout combined with weak trust signals", f"Store wording: {', '.join(store_hits[:6])}; domain age: {age if age is not None else 'unknown'}.", strength, "HTML content analysis")
    elif store_hits:
        add("fake_online_store", "Online store wording", f"Store wording found: {', '.join(store_hits[:4])}. Not an indicator by itself.", "weak", "HTML content analysis")

    # piracy
    movies = keywords.get("piracy_movies", [])
    software = keywords.get("piracy_software", [])
    games = keywords.get("piracy_games", [])
    generic = keywords.get("piracy_generic", [])
    if len(movies) >= 2 or (movies and any("torrent" in g or "magnet" in g for g in generic)):
        add("pirated_movies_tv", "Movie/TV piracy wording", f"Wording found: {', '.join(movies[:5])}.", "strong", "HTML content analysis")
    elif movies:
        add("pirated_movies_tv", "Movie/TV piracy wording", f"Wording found: {', '.join(movies[:4])}.", "weak", "HTML content analysis")
    if len(software) >= 2 or (software and (generic or content.get("download_links"))):
        add("pirated_software", "Software cracking or warez wording", f"Wording found: {', '.join(software[:5])}.", "strong", "HTML content analysis")
    elif software:
        add("pirated_software", "Software cracking wording", f"Wording found: {', '.join(software[:4])}.", "weak", "HTML content analysis")
    if len(games) >= 2:
        add("pirated_games_apps", "Game/app piracy wording", f"Wording found: {', '.join(games[:5])}.", "strong", "HTML content analysis")
    elif games:
        add("pirated_games_apps", "Game/app modification wording", f"Wording found: {', '.join(games[:4])}.", "weak", "HTML content analysis")
    piracy_strong = any("strong" in [e["strength"] for e in found[c]] for c in ("pirated_movies_tv", "pirated_software", "pirated_games_apps"))
    piracy_weak = any(found[c] for c in ("pirated_movies_tv", "pirated_software", "pirated_games_apps"))
    if piracy_strong:
        add("copyright_infringement", "Public content indicates possible unauthorized distribution", "Piracy-related wording and/or download links were observed. Copyright status must be verified by the rights holder; this is not a legal finding.", "strong", "HTML content analysis")
    elif piracy_weak:
        add("copyright_infringement", "Possible unauthorized distribution wording", "Piracy-related wording was observed. Copyright status must be verified by the rights holder; this is not a legal finding.", "weak", "HTML content analysis")

    # redirects
    if redirect_chain:
        cross_domain = False
        for hop in redirect_chain:
            try:
                from_host = registrable_domain((hop.get("from") or "").split("//")[-1].split("/")[0])
                to_host = registrable_domain((hop.get("to") or "").split("//")[-1].split("/")[0])
            except Exception:  # noqa: BLE001
                continue
            if from_host and to_host and from_host != to_host:
                cross_domain = True
            path = (hop.get("to") or "").split("?")[0].lower()
            if any(path.endswith(ext) for ext in (".exe", ".apk", ".scr", ".msi", ".zip", ".rar")):
                add("malicious_downloads", "Redirect to a downloadable file", f"Redirect chain points to {hop.get('to')}. No file was downloaded.", "strong", "Redirect chain")
        if cross_domain:
            add("suspicious_redirects", "Cross-domain redirect chain", " -> ".join([str(redirect_chain[0].get("from"))] + [str(h.get("to")) for h in redirect_chain]), "strong", "Redirect chain")
        elif len(redirect_chain) >= 2:
            add("suspicious_redirects", "Multiple HTTP redirects", f"{len(redirect_chain)} redirect hops observed.", "weak", "Redirect chain")
    if content.get("meta_refresh"):
        add("suspicious_redirects", "Meta refresh redirect", f"Page uses meta refresh to send visitors to {content['meta_refresh'][0]}.", "weak", "HTML content analysis")

    # downloads and scripts
    downloads = content.get("download_links") or []
    if downloads:
        add("malicious_downloads", f"{len(downloads)} direct download link(s) for executable or archive files", f"Examples: {', '.join(d['url'] for d in downloads[:3])}. No file was downloaded by BLACKTRACE.", "strong", "HTML link analysis")
        add("malware_distribution", "Direct executable/archive downloads offered", "The page links directly to executable or archive files. Verify with antivirus before any download.", "weak", "HTML link analysis")
    risky_scripts = [s for s in content.get("scripts", []) if s.get("inline") and s.get("markers")]
    if risky_scripts:
        markers = sorted({m for s in risky_scripts for m in s.get("markers", [])})
        add("suspicious_redirects", "Inline script uses obfuscation or redirect functions", f"Markers found: {', '.join(markers)}. Scripts are never executed by BLACKTRACE.", "weak", "HTML script analysis")
        add("malware_distribution", "Potentially obfuscated inline script", f"Markers found: {', '.join(markers)}.", "weak", "HTML script analysis")

    # ---------------- build category results
    classifications: list[dict[str, Any]] = []
    all_evidence: list[dict[str, Any]] = []
    insufficient_base = not has_web_obs and not external_checked and domain.get("availability") != "available"
    for index, cat in enumerate(CATEGORIES, start=1):
        items = found[cat["key"]]
        confirmed = [e for e in items if e["strength"] == "confirmed"]
        strong = [e for e in items if e["strength"] == "strong"]
        weak = [e for e in items if e["strength"] == "weak"]
        if confirmed:
            status, score = "confirmed_malicious", 100
        elif strong:
            status, score = "strong_indicators", min(100, 45 * len(confirmed) + 22 * len(strong) + 8 * len(weak))
        elif weak:
            status, score = "weak_indicators", min(100, 8 * len(weak))
        elif insufficient_base:
            status, score = "insufficient_evidence", 0
        else:
            status, score = "no_indicators", 0
        if score >= 70:
            risk = "critical"
        elif score >= 45:
            risk = "high"
        elif score >= 25:
            risk = "medium"
        elif score > 0:
            risk = "low"
        else:
            risk = "unknown" if status == "insufficient_evidence" else "low"
        sources = sorted({e["source"] for e in items})
        if status == "confirmed_malicious":
            confidence = min(95, 80 + min(10, len(confirmed) * 3) + min(5, len(sources)))
        elif status == "strong_indicators":
            confidence = min(90, 55 + min(20, len(strong) * 5 + len(sources) * 3))
        elif status == "weak_indicators":
            confidence = min(55, 30 + min(20, len(weak) * 4))
        elif status == "no_indicators":
            confidence = 35 if (has_web_obs or external_checked) else 10
        else:
            confidence = 10
        if status == "confirmed_malicious":
            summary = "Confirmed malicious indicators from external intelligence sources."
        elif status == "strong_indicators":
            summary = "Strong suspicious indicators found. Review the evidence; this is not a legal determination."
        elif status == "weak_indicators":
            summary = "Weak indicators only. More evidence is needed before reporting."
        elif status == "no_indicators":
            summary = "No indicators detected in the sources checked."
        else:
            summary = "Insufficient evidence: the site could not be observed and external sources were not available."
        evidence_ids = []
        for item in items:
            ev = dict(item)
            ev["id"] = f"EV-{index:02d}-{len(evidence_ids) + 1:02d}"
            evidence_ids.append(ev["id"])
            all_evidence.append(ev)
        classifications.append({
            "key": cat["key"],
            "label": cat["label"],
            "abuse_type": cat["abuse_type"],
            "status": status,
            "risk_level": risk,
            "score": score,
            "confidence": confidence,
            "summary": summary,
            "evidence": items,
            "evidence_ids": evidence_ids,
            "sources": sources,
            "last_verified": now,
            "recommended_actions": ACTIONS.get(cat["key"], []),
        })

    strength_rank = {"confirmed_malicious": 3, "strong_indicators": 2, "weak_indicators": 1, "no_indicators": 0, "insufficient_evidence": 0}
    ranked = sorted(classifications, key=lambda c: (c["score"], strength_rank[c["status"]]), reverse=True)
    positive = [c for c in ranked if c["score"] > 0]
    if positive:
        top = positive[0]
        other_sum = sum(c["score"] for c in positive[1:])
        overall_score = min(100, int(top["score"] + min(25, round(other_sum * 0.15))))
        if overall_score >= 70:
            risk_level = "critical"
        elif overall_score >= 45:
            risk_level = "high"
        elif overall_score >= 20:
            risk_level = "medium"
        else:
            risk_level = "low"
        top_status = top["status"]
        confidence = min(95, max(top["confidence"], 40 if len(positive) > 1 else top["confidence"]))
    else:
        top = None
        overall_score = 0
        risk_level = "unknown" if insufficient_base else "low"
        top_status = "insufficient_evidence" if insufficient_base else "no_indicators"
        confidence = 10 if insufficient_base else (35 if (has_web_obs or external_checked) else 10)

    if top_status == "confirmed_malicious":
        assessment = "Confirmed malicious indicators were found by external threat intelligence sources. This is still an evidence-based technical assessment, not a court ruling."
    elif top_status == "strong_indicators":
        assessment = "Strong suspicious indicators were found. Review all evidence before reporting; the site is not presumed criminal."
    elif top_status == "weak_indicators":
        assessment = "Only weak indicators were detected. Collect more evidence before making a report."
    elif top_status == "insufficient_evidence":
        assessment = "Insufficient evidence. The website could not be observed and external sources were not available. Results are unknown."
    else:
        assessment = "No threat indicators were detected in the sources checked. Absence of evidence does not prove the site is safe."

    abuse_types: list[str] = []
    for c in positive:
        if c["abuse_type"] not in abuse_types:
            abuse_types.append(c["abuse_type"])
    # Also add related abuse type for the top category (e.g. phishing-like categories)
    if top and top["key"] in {"credential_harvesting", "fake_login_pages", "brand_impersonation"} and "phishing" not in abuse_types:
        abuse_types.insert(0, "phishing")
    all_evidence.sort(key=lambda e: ({"confirmed": 0, "strong": 1, "weak": 2}.get(e["strength"], 3), e["category"]))
    return {
        "overall": {
            "risk_score": overall_score,
            "risk_level": risk_level,
            "confidence": confidence,
            "status": top_status,
            "top_category": top["key"] if top else None,
            "top_category_label": top["label"] if top else "No indicators detected",
            "assessment": assessment,
            "positive_category_count": len(positive),
            "abuse_types": abuse_types,
            "note": "All classifications are evidence-based technical indicators. They are not legal findings. Confirmed means an external source lists the URL as malicious; strong/weak are heuristic or supporting signals.",
        },
        "classifications": classifications,
        "evidence": all_evidence,
        "providers_checked": providers,
    }
