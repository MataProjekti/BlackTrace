"""Safe passive HTTP fetch and HTML content extraction for website investigations.

Security boundaries (same as website_service):
- http/https only, no embedded credentials, common ports only
- every hostname resolved and validated as public (SSRF guard) before every hop
- redirects followed manually with re-validation, max 3 redirects
- single GET per hop, timeout and response size cap
- downloaded content is parsed as text only; nothing is executed, submitted or saved.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from app.core.config import get_settings
from app.services.website_service import (
    USER_AGENT,
    ParsedTarget,
    assert_public_target,
    parse_target,
)

DOWNLOAD_EXTENSIONS = (
    ".exe", ".apk", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".jar", ".dmg", ".pkg",
    ".zip", ".rar", ".7z", ".iso", ".img", ".torrent", ".cab", ".com", ".vbs", ".js",
)
KEYWORD_GROUPS: dict[str, list[str]] = {
    "crypto": [
        "connect wallet", "seed phrase", "recovery phrase", "private key", "double your",
        "guaranteed profit", "guaranteed returns", "crypto giveaway", "bitcoin giveaway",
        "eth giveaway", "airdrop", "staking rewards", "investment platform", "wallet validation",
        "sync wallet", "restore wallet",
    ],
    "finance": [
        "wire transfer", "western union", "gift card", "pay upfront", "processing fee",
        "loan approval", "guaranteed loan", "bank account", "online banking", "credit card",
        "investment opportunity", "high returns", "risk free", "refund fee",
    ],
    "scam": [
        "you have won", "claim your prize", "urgent action", "act now", "limited time offer",
        "verify your account", "account suspended", "unusual activity", "congratulations",
        "claim reward", "free money", "lottery",
    ],
    "login": [
        "sign in", "log in", "login", "password", "verify your identity", "confirm your account",
        "enter your credentials", "two-factor", "2fa", "security check",
    ],
    "store": [
        "add to cart", "checkout", "buy now", "shopping cart", "free shipping", "limited stock",
        "80% off", "90% off", "95% off", "clearance", "too good to be true", "order now",
    ],
    "piracy_movies": [
        "watch movies online free", "watch full movie", "full movie free", "free movies online",
        "hd movies free", "download movie", "putlocker", "123movies", "soap2day", "movie streaming free",
    ],
    "piracy_software": [
        "crack", "keygen", "serial key", "activation key", "warez", "nulled", "repack",
        "pre-activated", "license key free", "download software full version", "torrent download",
    ],
    "piracy_games": [
        "free download pc game", "mod apk", "unlimited coins", "hacked game", "game download free",
        "repack games", "fitgirl", "skidrow", "cracked games",
    ],
    "piracy_generic": ["torrent", "magnet:", "pirate", "copyright", "dmca", "copyrighted"],
}

BRANDS: dict[str, str] = {
    "paypal": "paypal.com",
    "apple": "apple.com",
    "icloud": "icloud.com",
    "microsoft": "microsoft.com",
    "office365": "microsoft.com",
    "google": "google.com",
    "gmail": "google.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "whatsapp": "whatsapp.com",
    "netflix": "netflix.com",
    "amazon": "amazon.com",
    "binance": "binance.com",
    "coinbase": "coinbase.com",
    "metamask": "metamask.io",
    "revolut": "revolut.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "intesa": "bancaintesa.rs",
    "raiffeisen": "raiffeisenbank.rs",
    "otpbank": "otpbanka.rs",
    "banca_intesa": "bancaintesa.rs",
    "steam": "steampowered.com",
    "discord": "discord.com",
    "linkedin": "linkedin.com",
    "telegram": "telegram.org",
}
SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "click", "loan", "work", "rest",
    "cam", "fit", "monster", "icu", "cyou", "sbs", "lol", "autos", "boats", "casa", "download",
    "stream", "quest", "win", "bid", "racing", "surf", "review",
}
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rb.gy", "shorturl.at", "t.ly", "v.gd", "s.id", "tiny.cc",
}
BTC_RE = re.compile(r"\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")


def registrable_domain(hostname: str) -> str:
    parts = [p for p in hostname.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common two-level public suffixes used by the classifier; not a full PSL.
    two_level = {"co.uk", "com.au", "co.rs", "org.rs", "net.rs", "gov.rs", "ac.rs", "com.br", "co.in"}
    if ".".join(parts[-2:]) in two_level and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def extract_content(html: str, base_url: str, hostname: str) -> dict[str, Any]:
    """Extract passive indicators from observed HTML. Never executes anything."""
    raw = html or ""
    lower_raw = raw.lower()
    base_reg = registrable_domain(hostname)

    def absolute(value: str) -> str:
        return urljoin(base_url, value.strip())

    def external(url: str) -> bool:
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            return False
        return bool(host) and registrable_domain(host) != base_reg

    title_match = re.search(r"<title[^>]*>(.*?)</title>", raw, re.I | re.S)
    title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:200] if title_match else ""

    scripts: list[dict[str, Any]] = []
    for match in re.finditer(r"<script\b([^>]*)>(.*?)</script>", raw, re.I | re.S):
        attrs, inline = match.group(1), match.group(2)
        src_match = re.search(r"""src\s*=\s*["']([^"']+)["']""", attrs, re.I)
        if src_match:
            src = absolute(src_match.group(1))
            scripts.append({"url": src[:500], "external": external(src), "domain": (urlsplit(src).hostname or "").lower(), "inline": False})
        else:
            markers = [m for m in ("eval(", "atob(", "unescape(", "fromcharcode", "document.write", "window.location", "coinhive", "cryptonight", "webmine") if m in inline.lower()]
            if markers:
                scripts.append({"url": None, "external": False, "domain": hostname, "inline": True, "markers": markers})

    iframes = sorted({absolute(m.group(1))[:500] for m in re.finditer(r"""<iframe\b[^>]*src\s*=\s*["']([^"']+)["']""", raw, re.I)})

    forms: list[dict[str, Any]] = []
    for match in re.finditer(r"<form\b([^>]*)>(.*?)</form>", raw, re.I | re.S):
        attrs, inner = match.group(1), match.group(2)
        action_match = re.search(r"""action\s*=\s*["']([^"']*)["']""", attrs, re.I)
        method_match = re.search(r"""method\s*=\s*["']([^"']*)["']""", attrs, re.I)
        action = absolute(action_match.group(1)) if action_match and action_match.group(1).strip() else base_url
        has_password = bool(re.search(r"""type\s*=\s*["']password["']""", inner, re.I))
        forms.append({
            "action": action[:500],
            "method": (method_match.group(1).lower() if method_match else "get"),
            "has_password": has_password,
            "action_external": external(action),
            "action_domain": (urlsplit(action).hostname or "").lower(),
        })

    links: list[dict[str, str]] = []
    for match in re.finditer(r"""<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""", raw, re.I | re.S):
        href = absolute(match.group(1))
        text = re.sub(r"<[^>]+>", " ", match.group(2))
        text = re.sub(r"\s+", " ", text).strip()[:120]
        links.append({"url": href[:500], "text": text})

    downloads: list[dict[str, str]] = []
    for link in links:
        path = (urlsplit(link["url"]).path or "").lower()
        if any(path.endswith(ext) for ext in DOWNLOAD_EXTENSIONS):
            downloads.append({"url": link["url"], "text": link["text"], "extension": path.rsplit(".", 1)[-1]})

    meta_refresh = []
    for match in re.finditer(r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*>""", raw, re.I):
        url_match = re.search(r"""url\s*=\s*([^"';>\s]+)""", match.group(0), re.I)
        if url_match:
            meta_refresh.append(absolute(url_match.group(1))[:500])

    keyword_hits: dict[str, list[str]] = {}
    for group, words in KEYWORD_GROUPS.items():
        found = [word for word in words if word in lower_raw]
        if found:
            keyword_hits[group] = found

    btc = sorted(set(BTC_RE.findall(raw)))[:5]
    eth = sorted(set(ETH_RE.findall(raw)))[:5]

    text_title_lower = title.lower()
    brand_mentions = sorted({brand for brand in BRANDS if brand.replace("_", " ") in text_title_lower or brand in text_title_lower})
    resources = sorted({s["domain"] for s in scripts if s.get("external") and s.get("domain")})
    return {
        "title": title,
        "scripts": scripts[:60],
        "external_script_domains": resources[:30],
        "iframes": iframes[:20],
        "forms": forms[:20],
        "download_links": downloads[:25],
        "meta_refresh": meta_refresh[:10],
        "keyword_hits": keyword_hits,
        "wallet_addresses": {"btc": btc, "eth": eth},
        "brand_mentions_in_title": brand_mentions,
        "has_password_form": any(f["has_password"] for f in forms),
        "password_form_external": any(f["has_password"] and f["action_external"] for f in forms),
        "length": len(raw),
    }


async def safe_fetch(target: ParsedTarget) -> dict[str, Any]:
    """Perform bounded passive GET with manual, re-validated redirects."""
    settings = get_settings()
    timeout = httpx.Timeout(settings.website_intel_timeout_seconds)
    current = target
    status_code: int | None = None
    final_url = current.normalized
    headers: dict[str, str] = {}
    cookies: list[str] = []
    html = ""
    redirect_chain: list[dict[str, Any]] = []
    error: str | None = None
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, headers={"User-Agent": USER_AGENT}) as client:
            for _hop in range(4):
                assert_public_target(current.hostname, current.port)
                async with client.stream("GET", current.normalized) as response:
                    status_code = response.status_code
                    final_url = current.normalized
                    headers = {k.lower(): v[:1000] for k, v in response.headers.items() if k.lower() != "set-cookie"}
                    raw_cookies = response.headers.get_list("set-cookie") if hasattr(response.headers, "get_list") else []
                    cookies = [str(item)[:300] for item in raw_cookies]
                    location = response.headers.get("location")
                    if response.status_code in {301, 302, 303, 307, 308} and location:
                        next_url = str(location)
                        if next_url.startswith("/"):
                            next_url = urljoin(current.normalized, next_url)
                        next_target = parse_target(next_url)
                        assert_public_target(next_target.hostname, next_target.port)
                        redirect_chain.append({"from": current.normalized, "status": response.status_code, "to": next_target.normalized})
                        current = next_target
                        continue
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in response.aiter_bytes():
                        chunks.append(chunk)
                        total += len(chunk)
                        if total >= settings.website_intel_max_bytes:
                            break
                    html = b"".join(chunks)[: settings.website_intel_max_bytes].decode("utf-8", errors="replace")
                    break
    except Exception as exc:  # HTTPException from SSRF guard propagates
        if type(exc).__name__ == "HTTPException":
            raise
        if isinstance(exc, httpx.TimeoutException):
            error = "Request timed out during passive GET."
        elif isinstance(exc, httpx.HTTPError):
            error = f"HTTP error: {type(exc).__name__}: {str(exc)[:160]}"
        else:
            error = f"{type(exc).__name__}: {str(exc)[:160]}"
    return {
        "status_code": status_code,
        "final_url": final_url,
        "headers": headers,
        "cookies": cookies,
        "html": html,
        "redirect_chain": redirect_chain,
        "error": error,
        "hostname": urlsplit(final_url).hostname or target.hostname,
    }
