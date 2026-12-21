"""Registry of official abuse reporting destinations.

Only links verified against the official websites are listed. Contact details,
phone numbers and e-mail addresses are intentionally not invented. Organizations
can override a URL or disable a destination in the UI (stored in the database).
"""

from __future__ import annotations

from typing import Any

# Abuse types used by the report generator.
ABUSE_TYPES: dict[str, str] = {
    "phishing": "Phishing / fake login / credential harvesting",
    "malware_distribution": "Malware distribution or malicious downloads",
    "scam_fraud": "Scam or fraud (including financial fraud)",
    "fake_online_store": "Fake online store",
    "crypto_scam": "Cryptocurrency scam",
    "copyright_piracy": "Copyright infringement / piracy",
    "suspicious_redirects": "Suspicious redirects or brand impersonation",
}

DESTINATIONS: list[dict[str, Any]] = [
    {
        "key": "cert_rs",
        "name": "Nacionalni CERT Republike Srbije",
        "region": "RS",
        "url": "https://cert.rs/rs/prijava.html",
        "types": ["phishing", "malware_distribution", "scam_fraud", "fake_online_store", "crypto_scam", "suspicious_redirects"],
        "description": "National CERT of the Republic of Serbia. Handles ICT security incidents and coordinates national response; use its incident report form.",
        "handles": "Phishing, malicious infrastructure, compromised sites, security incidents affecting Serbian users and organizations.",
    },
    {
        "key": "sajber_straza",
        "name": "Sajber straža (Ministry of Interior of Serbia)",
        "region": "RS",
        "url": "https://sajberstraza.gov.rs/",
        "types": ["phishing", "scam_fraud", "fake_online_store", "crypto_scam", "suspicious_redirects", "malware_distribution"],
        "description": "National platform of the Ministry of Interior of the Republic of Serbia for reporting high-tech crime and suspicious internet content.",
        "handles": "Internet fraud, fake shops, phishing links, account abuse, identity theft and other high-tech crime reports.",
    },
    {
        "key": "mup_rs",
        "name": "Ministry of Interior of the Republic of Serbia (MUP)",
        "region": "RS",
        "url": "https://www.mup.gov.rs/",
        "types": ["scam_fraud", "crypto_scam", "phishing", "fake_online_store"],
        "description": "Official website of the Serbian Ministry of Interior. Use it to find the nearest police station or current cybercrime reporting guidance.",
        "handles": "Criminal reports, including cybercrime and financial fraud, through official police channels.",
    },
    {
        "key": "zis_rs",
        "name": "Intellectual Property Office of the Republic of Serbia",
        "region": "RS",
        "url": "https://www.zis.gov.rs/",
        "types": ["copyright_piracy"],
        "description": "Competent authority for industrial and copyright-related matters in Serbia. Rights holders should use official procedures of this Office or a qualified lawyer.",
        "handles": "Copyright and intellectual property rights information and enforcement procedures in Serbia.",
    },
    {
        "key": "google_safe_browsing_phishing",
        "name": "Google Safe Browsing - report phishing",
        "region": "international",
        "url": "https://safebrowsing.google.com/safebrowsing/report_phish/",
        "types": ["phishing", "fake_online_store", "crypto_scam", "scam_fraud"],
        "description": "Google's public form for reporting suspected phishing and deceptive sites.",
        "handles": "Phishing, deceptive sites and social engineering pages.",
    },
    {
        "key": "google_safe_browsing_bad",
        "name": "Google Safe Browsing - report unsafe site",
        "region": "international",
        "url": "https://safebrowsing.google.com/safebrowsing/report_bad/",
        "types": ["malware_distribution", "suspicious_redirects"],
        "description": "Google's public form for reporting sites that distribute malware or unwanted software.",
        "handles": "Malware, unwanted software and malicious downloads.",
    },
    {
        "key": "apwg",
        "name": "APWG - Report Phishing",
        "region": "international",
        "url": "https://apwg.org/reportphishing/",
        "types": ["phishing", "crypto_scam", "fake_online_store", "scam_fraud"],
        "description": "Anti-Phishing Working Group public phishing report submission page.",
        "handles": "Phishing and credential-harvesting URLs.",
    },
    {
        "key": "microsoft_unsafe_site",
        "name": "Microsoft - Report an unsafe site",
        "region": "international",
        "url": "https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site",
        "types": ["phishing", "malware_distribution", "scam_fraud"],
        "description": "Microsoft Defender SmartScreen unsafe site reporting form.",
        "handles": "Phishing, malware and unsafe websites.",
    },
    {
        "key": "cisa_report",
        "name": "CISA - Report a cyber incident",
        "region": "international",
        "url": "https://www.cisa.gov/report",
        "types": ["malware_distribution", "phishing", "suspicious_redirects"],
        "description": "U.S. Cybersecurity and Infrastructure Security Agency reporting guidance. Use when the target or victims are in the United States.",
        "handles": "Cyber incidents, malware and phishing affecting U.S. organizations and critical infrastructure.",
    },
    {
        "key": "europol_ec3",
        "name": "Europol EC3 - Report cybercrime online",
        "region": "international",
        "url": "https://www.europol.europa.eu/report-a-crime/report-cybercrime-online",
        "types": ["scam_fraud", "crypto_scam", "fake_online_store", "phishing"],
        "description": "Europol European Cybercrime Centre guidance for reporting cybercrime online across EU member states.",
        "handles": "Cross-border cybercrime, online fraud and ransomware referrals.",
    },
    {
        "key": "hosting_provider",
        "name": "Hosting provider / network abuse contact",
        "region": "international",
        "url": None,
        "types": ["malware_distribution", "phishing", "scam_fraud", "fake_online_store", "crypto_scam", "copyright_piracy", "suspicious_redirects"],
        "description": "Abuse contact of the hosting provider or registrar from RDAP. The URL or e-mail is shown only when it was found in public RDAP data.",
        "handles": "Abuse reports to the network or hosting provider hosting the domain or IP.",
    },
]

DESTINATION_BY_KEY: dict[str, dict[str, Any]] = {item["key"]: item for item in DESTINATIONS}


def recommend_destinations(abuse_type: str, *, registrar_abuse: str | None = None) -> list[dict[str, Any]]:
    """Return ordered destinations appropriate for an abuse type (RS first, then international)."""
    matching = [dict(item) for item in DESTINATIONS if abuse_type in item["types"]]
    if registrar_abuse:
        for item in matching:
            if item["key"] == "hosting_provider":
                item["url"] = registrar_abuse if str(registrar_abuse).startswith("http") else None
                item["contact"] = registrar_abuse
    priority = {
        key: index
        for index, key in enumerate([
            "cert_rs", "sajber_straza", "mup_rs", "zis_rs", "google_safe_browsing_phishing",
            "google_safe_browsing_bad", "apwg", "microsoft_unsafe_site", "hosting_provider",
            "cisa_report", "europol_ec3",
        ])
    }
    matching.sort(key=lambda item: (0 if item["region"] == "RS" else 1, priority.get(item["key"], 99)))
    return matching
