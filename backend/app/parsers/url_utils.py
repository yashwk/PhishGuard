"""URL extraction and static deception signal helpers shared across parsers."""

import re
from urllib.parse import urlparse
from bs4 import BeautifulSoup

from app.schemas import ExtractedURL

URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
DOMAIN_IN_TEXT_REGEX = re.compile(r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b", re.IGNORECASE)
IPV4_REGEX = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
    "buff.ly",
}

SPOOFED_BRAND_KEYWORDS = {
    "paypal",
    "microsoft",
    "microsoftonline",
    "office365",
    "apple",
    "icloud",
    "google",
    "gmail",
    "amazon",
    "chase",
    "bankofamerica",
    "wellsfargo",
    "citibank",
    "sbi",
    "hdfc",
    "icici",
    "usps",
    "fedex",
    "dhl",
    "ups",
    "docusign",
    "netflix",
    "dropbox",
    "linkedin",
}


def _is_ip_literal(host: str) -> bool:
    if not host:
        return False
    return bool(IPV4_REGEX.match(host) or ":" in host)


def _domains_match(text_domain: str, href_domain: str) -> bool:
    t = text_domain.lower().strip(".")
    h = href_domain.lower().strip(".")
    return t == h or h.endswith("." + t) or t.endswith("." + h)


def _has_anchor_mismatch(anchor_text: str, href_domain: str) -> bool:
    if not anchor_text or not href_domain:
        return False
    match = DOMAIN_IN_TEXT_REGEX.search(anchor_text)
    if match and "." in match.group(1):
        claimed_domain = match.group(1).lower()
        return not _domains_match(claimed_domain, href_domain)
    return False


def _has_brand_subdomain(host: str) -> bool:
    """Detect brand names or domain-like strings nested inside subdomains of another host."""
    if not host or _is_ip_literal(host):
        return False
    labels = [lbl for lbl in host.lower().split(".") if lbl]
    if len(labels) < 3:
        return False
    registrable = ".".join(labels[-2:])
    subdomain_labels = labels[:-2]
    # Ignore legitimate brand domains hosting their own subdomains (e.g., login.microsoft.com).
    if any(brand in registrable for brand in SPOOFED_BRAND_KEYWORDS):
        return False
    sub_joined = ".".join(subdomain_labels)
    if any(brand in sub_joined for brand in SPOOFED_BRAND_KEYWORDS):
        return True
    # Also flag embedded domain-like labels such as paypal.com.evil.xyz or auth.bank.co.evil.top.
    return bool(len(labels) >= 4 and any(tld in subdomain_labels for tld in ("com", "org", "net", "in", "co")))


def _build_extracted_url(
    url: str,
    *,
    anchor_text: str = "",
    is_form_action: bool = False,
) -> ExtractedURL:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        has_userinfo = bool(parsed.username is not None or parsed.password is not None)
        port = parsed.port
        unusual_port = port is not None and port not in (80, 443)
    except ValueError:
        host = ""
        has_userinfo = False
        unusual_port = False

    is_punycode = any(lbl.startswith("xn--") for lbl in host.split(".")) if host else False
    return ExtractedURL(
        url=url,
        domain=host,
        is_shortener=host in SHORTENER_DOMAINS,
        is_ip_literal=_is_ip_literal(host),
        display_text_mismatch=_has_anchor_mismatch(anchor_text, host),
        is_punycode=is_punycode,
        has_userinfo_at=has_userinfo,
        has_unusual_port=unusual_port,
        has_brand_subdomain=_has_brand_subdomain(host),
        is_form_action=is_form_action,
    )


def _merge_url_entry(by_url: dict[str, ExtractedURL], entry: ExtractedURL) -> None:
    existing = by_url.get(entry.url)
    if existing is None:
        by_url[entry.url] = entry
        return
    updates: dict[str, bool] = {}
    for flag in (
        "display_text_mismatch",
        "is_form_action",
        "is_punycode",
        "has_userinfo_at",
        "has_unusual_port",
        "has_brand_subdomain",
    ):
        if getattr(entry, flag) and not getattr(existing, flag):
            updates[flag] = True
    if updates:
        by_url[entry.url] = existing.model_copy(update=updates)


def extract_urls_from_text(
    text: str,
    extra_links: list[str] | None = None,
    link_items: list[tuple[str, str]] | None = None,
) -> list[ExtractedURL]:
    """Extract unique URLs from plain text, explicit links, and (href, anchor_text) pairs."""
    by_url: dict[str, ExtractedURL] = {}

    def _add(raw: str, anchor_text: str = "") -> None:
        cleaned = raw.rstrip(".,;:!?")
        if not cleaned or not cleaned.lower().startswith(("http://", "https://")):
            return
        _merge_url_entry(by_url, _build_extracted_url(cleaned, anchor_text=anchor_text))

    for href, anchor_text in link_items or []:
        _add(href, anchor_text)
    for raw in URL_REGEX.findall(text) + (extra_links or []):
        _add(raw)
    return list(by_url.values())


def parse_html_to_text_and_urls(html: str) -> tuple[str, list[ExtractedURL]]:
    """Convert HTML email body to readable text while checking anchor, form, and URL deception."""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "head"]):
        tag.decompose()

    by_url: dict[str, ExtractedURL] = {}
    for anchor in soup.find_all("a", href=True):
        href = str(anchor["href"]).strip()
        lower_href = href.lower()
        if lower_href.startswith("data:text/html"):
            anchor_text = anchor.get_text(" ", strip=True)
            anchor.string = f"{anchor_text} [suspicious data URI]"
            continue
        if not lower_href.startswith(("http://", "https://")):
            continue

        anchor_text = anchor.get_text(" ", strip=True)
        _merge_url_entry(by_url, _build_extracted_url(href, anchor_text=anchor_text))
        if anchor_text and anchor_text != href:
            anchor.string = f"{anchor_text} [link: {href}]"

    for form in soup.find_all("form", action=True):
        action = str(form["action"]).strip()
        if action.lower().startswith(("http://", "https://")):
            _merge_url_entry(by_url, _build_extracted_url(action, is_form_action=True))

    bare_text = soup.get_text("\n", strip=True)
    soup_no_anchors = BeautifulSoup(html, "html.parser")
    for tag in soup_no_anchors(["script", "style", "head", "a"]):
        tag.decompose()
    for extra in extract_urls_from_text(soup_no_anchors.get_text("\n", strip=True)):
        _merge_url_entry(by_url, extra)

    return bare_text, list(by_url.values())
