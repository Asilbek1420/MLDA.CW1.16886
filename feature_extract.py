# feature_extract.py
"""
Phishing URL feature extractor.

Produces 30 features (UCI phishing-websites schema).
Values: 1 = Legitimate, 0 = Suspicious, -1 = Phishing
"""
import re
import logging
from urllib.parse import urlparse

import requests
import whois
import dns.resolver
import time

logger = logging.getLogger(__name__)

# ─────────────────────────── module-level WHOIS cache ───────────────────────
# Avoids 3 separate round-trips for the same domain inside one extraction call.
_whois_cache: dict = {}


# ─────────────────────────── helper functions ───────────────────────────────

def safe_whois(domain: str):
    """Cached WHOIS lookup; returns None on any failure."""
    if domain in _whois_cache:
        return _whois_cache[domain]
    try:
        result = whois.whois(domain)
        _whois_cache[domain] = result
        return result
    except Exception:
        _whois_cache[domain] = None
        return None


def has_dns_record(domain: str) -> bool:
    """Return True if *domain* resolves to at least one A record."""
    try:
        dns.resolver.resolve(domain, "A", lifetime=5)
        return True
    except Exception:
        return False


def fetch_page(url: str) -> tuple:
    """
    Fetch *url* with redirects followed.

    Returns (html: str, redirect_count: int).
    redirect_count == -1 signals a connection/SSL failure.
    """
    try:
        r = requests.get(
            url,
            timeout=7,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/120.0 Safari/537.36"
                )
            },
            allow_redirects=True,
        )
        html = r.text if r.status_code == 200 else ""
        return html, len(r.history)
    except Exception:
        return "", -1


def _is_ip_address(host: str) -> bool:
    """
    Return True if *host* is a bare IPv4 address or hex-encoded IP.
    Validates each octet (0-255) to avoid false positives on normal words.
    """
    if re.search(r"0x[0-9a-fA-F]+", host):
        return True
    parts = host.split(".")
    if len(parts) == 4:
        try:
            return all(0 <= int(p) <= 255 for p in parts)
        except ValueError:
            return False
    return False


def _count_external_resources(soup, domain: str):
    """
    Percentage of resource tags (img, script, link, iframe) whose
    src/href points to a domain other than *domain*.
    Returns None when no resource tags exist.
    """
    total = external = 0
    for tag_name in ("img", "script", "link", "iframe"):
        for tag in soup.find_all(tag_name):
            attr = tag.get("src") or tag.get("href") or ""
            if not attr:
                continue
            total += 1
            if attr.startswith("http") and domain not in attr:
                external += 1
    return None if total == 0 else (external / total) * 100


# ─────────────────────────── main extractor ─────────────────────────────────

def extract_features(url: str) -> dict:
    """
    Extract 30 phishing-detection features from *url*.

    Returns a dict keyed by UCI feature names in the canonical order.
    Values: 1 = Legitimate, 0 = Suspicious, -1 = Phishing
    """
    # ── normalise URL ──────────────────────────────────────────────────────
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower().split(":")[0]   # strip port
    full = url
    is_https = full.startswith("https://")

    features: dict = {}

    # ── 1. having_IP_Address ──────────────────────────────────────────────
    features["having_IP_Address"] = -1 if _is_ip_address(domain) else 1

    # ── 2. URL_Length ─────────────────────────────────────────────────────
    L = len(full)
    features["URL_Length"] = 1 if L < 54 else (0 if L <= 75 else -1)

    # ── 3. Shortining_Service ─────────────────────────────────────────────
    SHORTENERS = {
        "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co",
        "is.gd", "buff.ly", "adf.ly", "short.link", "rb.gy",
        "cutt.ly", "tiny.cc", "shorturl.at",
    }
    features["Shortining_Service"] = -1 if any(s in full for s in SHORTENERS) else 1

    # ── 4. having_At_Symbol ───────────────────────────────────────────────
    features["having_At_Symbol"] = -1 if "@" in full else 1

    # ── 5. double_slash_redirecting ───────────────────────────────────────
    # After the mandatory "://" in the scheme, any additional "//" is suspicious.
    scheme_end = full.index("//") + 2
    features["double_slash_redirecting"] = -1 if "//" in full[scheme_end:] else 1

    # ── 6. Prefix_Suffix ──────────────────────────────────────────────────
    features["Prefix_Suffix"] = -1 if "-" in domain else 1

    # ── 7. having_Sub_Domain ──────────────────────────────────────────────
    # Strip "www." before counting structural dots.
    #   "example.com"        → 1 dot → Legitimate
    #   "mail.example.com"   → 2 dots → Suspicious
    #   "a.b.example.com"    → 3+ dots → Phishing
    domain_core = domain[4:] if domain.startswith("www.") else domain
    dots = domain_core.count(".")
    features["having_Sub_Domain"] = 1 if dots == 1 else (0 if dots == 2 else -1)

    # ── 8 & 9. SSLfinal_State + Domain_registeration_length ───────────────
    # Share a single cached WHOIS call for both features.
    w = safe_whois(domain)

    if is_https:
        if w and getattr(w, "creation_date", None):
            try:
                cd = w.creation_date
                if isinstance(cd, list):
                    cd = cd[0]
                age_days = (time.time() - cd.timestamp()) / 86_400
                features["SSLfinal_State"] = 1 if age_days >= 365 else 0
            except Exception:
                features["SSLfinal_State"] = 0
        else:
            # HTTPS present but domain age unverifiable → suspicious, not phishing
            features["SSLfinal_State"] = 0
    else:
        features["SSLfinal_State"] = -1

    if w and getattr(w, "expiration_date", None) and getattr(w, "creation_date", None):
        try:
            exp = w.expiration_date
            cr = w.creation_date
            if isinstance(exp, list):
                exp = exp[0]
            if isinstance(cr, list):
                cr = cr[0]
            years = (exp - cr).days / 365.0
            features["Domain_registeration_length"] = 1 if years > 1 else -1
        except Exception:
            features["Domain_registeration_length"] = -1
    else:
        features["Domain_registeration_length"] = -1

    # ── Fetch HTML + redirect count (single network request) ──────────────
    html, redirect_count = fetch_page(full)

    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html or "", "html.parser")
    except ImportError:
        soup = None

    # ── 10. Favicon ───────────────────────────────────────────────────────
    if soup:
        try:
            fav = soup.find(
                "link",
                rel=lambda v: v and (
                    "icon" in (v if isinstance(v, str) else " ".join(v)).lower()
                ),
            )
            if fav:
                href = fav.get("href", "")
                features["Favicon"] = (
                    -1 if href.startswith("http") and domain not in href else 1
                )
            else:
                features["Favicon"] = 1   # absent favicon tag is normal
        except Exception:
            features["Favicon"] = 1
    else:
        features["Favicon"] = 0

    # ── 11. port ──────────────────────────────────────────────────────────
    features["port"] = (
        -1 if (parsed.port and parsed.port not in (80, 443)) else 1
    )

    # ── 12. HTTPS_token ───────────────────────────────────────────────────
    features["HTTPS_token"] = -1 if "https" in domain else 1

    # ── 13. Request_URL ───────────────────────────────────────────────────
    if soup:
        perc = _count_external_resources(soup, domain)
        if perc is None:
            features["Request_URL"] = 0
        elif perc < 22:
            features["Request_URL"] = 1
        elif perc <= 61:
            features["Request_URL"] = 0
        else:
            features["Request_URL"] = -1
    else:
        features["Request_URL"] = 0

    # ── 14. URL_of_Anchor ─────────────────────────────────────────────────
    if soup:
        try:
            anchors = soup.find_all("a")
            if not anchors:
                # No anchor links → neutral; many simple pages lack them
                features["URL_of_Anchor"] = 0
            else:
                total_a = len(anchors)
                suspicious_a = 0
                for a in anchors:
                    href = a.get("href", "")
                    if not href:
                        continue
                    if (href.startswith("http") and domain not in href) or \
                       href.strip().startswith(("javascript", "#")):
                        suspicious_a += 1
                ratio = (suspicious_a / total_a) * 100
                features["URL_of_Anchor"] = (
                    1 if ratio < 31 else (0 if ratio <= 67 else -1)
                )
        except Exception:
            features["URL_of_Anchor"] = 0
    else:
        features["URL_of_Anchor"] = 0

    # ── 15. Links_in_tags ─────────────────────────────────────────────────
    if soup:
        try:
            tag_links = [
                t.get("href") or t.get("src") or ""
                for tag_name in ("meta", "script", "link")
                for t in soup.find_all(tag_name)
                if t.get("href") or t.get("src")
            ]
            if not tag_links:
                features["Links_in_tags"] = 1
            else:
                ext = sum(
                    1 for u in tag_links
                    if u.startswith("http") and domain not in u
                )
                perc = (ext / len(tag_links)) * 100
                features["Links_in_tags"] = (
                    1 if perc < 17 else (0 if perc <= 81 else -1)
                )
        except Exception:
            features["Links_in_tags"] = 0
    else:
        features["Links_in_tags"] = 0

    # ── 16. SFH (Server Form Handler) ─────────────────────────────────────
    if soup:
        try:
            forms = soup.find_all("form")
            if not forms:
                # No forms on the page → legitimate (no credential harvesting)
                features["SFH"] = 1
            else:
                sfh_flag = 1
                for f in forms:
                    action = f.get("action", "").strip()
                    if action in ("", "about:blank"):
                        sfh_flag = -1
                        break
                    if action.startswith("http") and domain not in action:
                        sfh_flag = 0
                features["SFH"] = sfh_flag
        except Exception:
            features["SFH"] = 0
    else:
        features["SFH"] = 0

    # ── 17. Submitting_to_email ───────────────────────────────────────────
    if soup:
        try:
            mail_flag = 1
            for f in soup.find_all("form"):
                action = f.get("action", "")
                if "mailto:" in action or "mail(" in str(f):
                    mail_flag = -1
                    break
            features["Submitting_to_email"] = mail_flag
        except Exception:
            features["Submitting_to_email"] = 0
    else:
        features["Submitting_to_email"] = 1

    # ── 18. Abnormal_URL ──────────────────────────────────────────────────
    features["Abnormal_URL"] = -1 if domain not in full else 1

    # ── 19. Redirect ──────────────────────────────────────────────────────
    # redirect_count == -1 means the connection itself failed → phishing signal
    if redirect_count < 0:
        features["Redirect"] = -1
    elif redirect_count <= 1:
        features["Redirect"] = 1
    elif redirect_count <= 3:
        features["Redirect"] = 0
    else:
        features["Redirect"] = -1

    # ── 20. on_mouseover ──────────────────────────────────────────────────
    features["on_mouseover"] = (
        -1 if html and "onmouseover" in html.lower() else 1
    )

    # ── 21. RightClick ────────────────────────────────────────────────────
    features["RightClick"] = (
        -1 if html and (
            "event.button==2" in html.lower() or "contextmenu" in html.lower()
        ) else 1
    )

    # ── 22. popUpWidnow (UCI typo preserved for model compatibility) ───────
    features["popUpWidnow"] = 0 if html and "window.open" in html.lower() else 1

    # ── 23. Iframe ────────────────────────────────────────────────────────
    if soup:
        features["Iframe"] = -1 if soup.find("iframe") else 1
    else:
        features["Iframe"] = 0

    # ── 24. age_of_domain ─────────────────────────────────────────────────
    # Re-use the already-fetched WHOIS result (no second network call).
    if w and getattr(w, "creation_date", None):
        try:
            cd = w.creation_date
            if isinstance(cd, list):
                cd = cd[0]
            months = (time.time() - cd.timestamp()) / (86_400 * 30)
            features["age_of_domain"] = 1 if months >= 6 else -1
        except Exception:
            features["age_of_domain"] = -1
    else:
        features["age_of_domain"] = -1

    # ── 25. DNSRecord ─────────────────────────────────────────────────────
    has_dns = has_dns_record(domain)
    features["DNSRecord"] = 1 if has_dns else -1

    domain_age_ok = features["age_of_domain"] == 1   # >= 6 months old
    ssl_ok = features["SSLfinal_State"] == 1           # HTTPS + aged domain

    # ── 26. web_traffic ───────────────────────────────────────────────────
    # Alexa is defunct. Approximate with DNS + domain age as an "established
    # site" proxy: new/unknown domains generate little organic traffic.
    if has_dns and domain_age_ok:
        features["web_traffic"] = 1    # established, likely has real traffic
    elif has_dns:
        features["web_traffic"] = 0    # resolves but domain is young
    else:
        features["web_traffic"] = -1   # doesn't even resolve

    # ── 27. Page_Rank ─────────────────────────────────────────────────────
    # Without a live PageRank API, approximate via domain maturity + HTTPS.
    if domain_age_ok and ssl_ok:
        features["Page_Rank"] = 1
    elif domain_age_ok or ssl_ok:
        features["Page_Rank"] = 0
    else:
        features["Page_Rank"] = -1

    # ── 28. Google_Index ──────────────────────────────────────────────────
    # DuckDuckGo HTML scraping is rate-limited and fragile; replace with a
    # composite heuristic: DNS presence + domain age + HTTPS is a reliable
    # proxy for "indexed by a major search engine".
    if has_dns and domain_age_ok and is_https:
        features["Google_Index"] = 1
    elif has_dns and (domain_age_ok or is_https):
        features["Google_Index"] = 0
    else:
        features["Google_Index"] = -1

    # ── 29. Links_pointing_to_page ────────────────────────────────────────
    # Backlink counts require a paid API; approximate via traffic proxy.
    if features["web_traffic"] == 1:
        features["Links_pointing_to_page"] = 1
    elif features["web_traffic"] == 0:
        features["Links_pointing_to_page"] = 0
    else:
        features["Links_pointing_to_page"] = -1

    # ── 30. Statistical_report ────────────────────────────────────────────
    # Previously hardcoded to 1 (always legitimate). Now applies two checks:
    #  a) Suspicious free TLDs heavily abused in phishing campaigns.
    #  b) Brand-keyword spoofing: a well-known brand name appears in the
    #     domain but the domain is NOT the brand's own canonical domain.
    SUSPICIOUS_TLDS = {
        ".tk", ".ml", ".ga", ".cf", ".gq",
        ".xyz", ".top", ".buzz", ".click",
        ".loan", ".win", ".download", ".stream",
    }
    BRAND_KEYWORDS = {
        "paypal", "apple", "amazon", "microsoft", "google",
        "facebook", "netflix", "instagram", "linkedin",
        "bankofamerica", "wellsfargo", "chase", "citibank",
        "dhl", "fedex", "ebay", "dropbox", "whatsapp",
    }

    domain_lower = domain.lower()
    # Extract SLD (the part just before the public TLD).
    core_parts = domain_core.split(".")
    sld = core_parts[-2] if len(core_parts) >= 2 else domain_core

    tld_suspicious = any(domain_lower.endswith(t) for t in SUSPICIOUS_TLDS)
    # Brand spoof: keyword appears in the full domain but is NOT the SLD itself.
    brand_spoof = any(
        kw in domain_lower and kw != sld
        for kw in BRAND_KEYWORDS
    )

    features["Statistical_report"] = -1 if (tld_suspicious or brand_spoof) else 1

    # ── return in the canonical UCI feature order ──────────────────────────
    ORDER = [
        "having_IP_Address", "URL_Length", "Shortining_Service",
        "having_At_Symbol", "double_slash_redirecting", "Prefix_Suffix",
        "having_Sub_Domain", "SSLfinal_State", "Domain_registeration_length",
        "Favicon", "port", "HTTPS_token", "Request_URL", "URL_of_Anchor",
        "Links_in_tags", "SFH", "Submitting_to_email", "Abnormal_URL",
        "Redirect", "on_mouseover", "RightClick", "popUpWidnow", "Iframe",
        "age_of_domain", "DNSRecord", "web_traffic", "Page_Rank",
        "Google_Index", "Links_pointing_to_page", "Statistical_report",
    ]
    return {k: features[k] for k in ORDER}
