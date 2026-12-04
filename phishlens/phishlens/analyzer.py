"""All phishing checks and the risk score.

Each check adds Findings. Points add up to a 0-100 risk score; a few strong
trust signals (all authentication passing) subtract points.
"""

from __future__ import annotations

import ipaddress
import re
from html import unescape
from html.parser import HTMLParser
from urllib.parse import urlsplit

from .domains import (
    BRANDS, FREEMAIL, RISKY_TLDS, URL_SHORTENERS, brand_in_subdomain, brand_name,
    is_legit_brand_domain, lookalike_brand, registrable_domain, tld,
)
from .models import Finding, ParsedEmail, Report, UrlInfo

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _domain_of(address: str | None) -> str:
    return address.rsplit("@", 1)[-1].lower() if address and "@" in address else ""


class _LinkExtractor(HTMLParser):
    """Collect <a href> targets with their visible text, plus all visible text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self.text: list[str] = []
        self._href: str | None = None
        self._anchor: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._anchor = []
        if tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), "".join(self._anchor).strip()))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._anchor.append(data)


_URL_RE = re.compile(r"https?://[^\s<>\"'()\]]+", re.I)


def html_to_text(html: str) -> str:
    p = _LinkExtractor()
    p.feed(html)
    return re.sub(r"\n\s*\n+", "\n\n", "".join(p.text)).strip()


def extract_urls(email: ParsedEmail) -> list[UrlInfo]:
    found: dict[str, UrlInfo] = {}
    anchor_texts: set[str] = set()
    if email.html_body:
        p = _LinkExtractor()
        p.feed(email.html_body)
        for href, text in p.links:
            href = unescape(href)
            anchor_texts.add(text.strip())
            if href.lower().startswith(("http://", "https://")):
                found.setdefault(href, UrlInfo(href, _host(href), display_text=text or None))
    for body in (email.text_body, html_to_text(email.html_body) if email.html_body else ""):
        for m in _URL_RE.finditer(body):
            url = m.group(0).rstrip(".,;:!?")
            # A URL that is only the visible text of a link is a disguise, not a link.
            if url in anchor_texts and url not in found:
                continue
            found.setdefault(url, UrlInfo(url, _host(url)))
    return list(found.values())


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def body_text(email: ParsedEmail) -> str:
    text = email.text_body
    if email.html_body:
        text += "\n" + html_to_text(email.html_body)
    return f"{email.subject}\n{text}"


# --------------------------------------------------------------------------- #
# Authentication: SPF, DKIM, DMARC
# --------------------------------------------------------------------------- #

def parse_auth(auth_results: str) -> dict[str, str]:
    out = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}\s*=\s*([a-z]+)", auth_results, re.I)
        out[mech] = m.group(1).lower() if m else "none"
    return out


def check_auth(auth: dict[str, str]) -> list[Finding]:
    f: list[Finding] = []
    spf, dkim, dmarc = auth["spf"], auth["dkim"], auth["dmarc"]
    if spf in ("fail", "permerror"):
        f.append(Finding("AUTH-001", "authentication", "high", 20, "SPF failed",
                         "The sending server is not allowed to send mail for this domain."))
    elif spf == "softfail":
        f.append(Finding("AUTH-001", "authentication", "medium", 10, "SPF soft fail",
                         "The domain says this server probably should not send its mail."))
    if dkim == "fail":
        f.append(Finding("AUTH-002", "authentication", "high", 15, "DKIM signature failed",
                         "The message was changed in transit or the signature is forged."))
    if dmarc == "fail":
        f.append(Finding("AUTH-003", "authentication", "high", 25, "DMARC failed",
                         "The From domain's own policy rejects this message as unauthenticated."))
    if spf == dkim == dmarc == "none":
        f.append(Finding("AUTH-004", "authentication", "low", 5, "No authentication results",
                         "No SPF, DKIM or DMARC results were found, so the sender is unverified."))
    if spf == dkim == dmarc == "pass":
        f.append(Finding("AUTH-005", "authentication", "info", -15,
                         "SPF, DKIM and DMARC all passed",
                         "The sender's domain is verified. (A real but compromised or "
                         "look-alike domain can still pass.)"))
    return f


# --------------------------------------------------------------------------- #
# Headers and sender identity
# --------------------------------------------------------------------------- #

def check_headers(email: ParsedEmail) -> list[Finding]:
    f: list[Finding] = []
    from_dom = _domain_of(email.from_address)
    from_reg = registrable_domain(from_dom) if from_dom else ""

    brand = lookalike_brand(from_dom)
    if brand:
        f.append(Finding("HDR-001", "header", "critical", 35, "Look-alike sender domain",
                         f"'{from_dom}' imitates {brand_name(brand)} but is not one of its real "
                         f"domains ({', '.join(sorted(BRANDS[brand]))}).", "T1566"))

    name_lower = email.from_name.lower().replace(" ", "")
    for b, legit in BRANDS.items():
        if len(b) > 3 and b in name_lower and from_reg not in legit:
            f.append(Finding("HDR-002", "header", "high", 20, "Display name impersonates a brand",
                             f"The sender calls itself '{email.from_name}' but the address is "
                             f"{email.from_address}.", "T1656"))
            break

    m = re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", email.from_name)
    if m and m.group(0).lower() != email.from_address:
        f.append(Finding("HDR-003", "header", "high", 20, "Fake address in display name",
                         f"The display name shows '{m.group(0)}' but mail really comes from "
                         f"{email.from_address}.", "T1656"))

    if email.reply_to:
        reply_dom = _domain_of(email.reply_to)
        if reply_dom and registrable_domain(reply_dom) != from_reg:
            free = reply_dom in FREEMAIL and from_dom not in FREEMAIL
            f.append(Finding("HDR-004", "header", "high" if free else "medium",
                             20 if free else 15, "Replies go to a different domain",
                             f"From is {email.from_address} but replies go to {email.reply_to}"
                             f"{' (a free webmail account)' if free else ''}."))

    if email.return_path:
        rp_dom = _domain_of(email.return_path)
        if rp_dom and registrable_domain(rp_dom) != from_reg:
            f.append(Finding("HDR-005", "header", "low", 5, "Return-Path domain differs",
                             f"Bounces go to {email.return_path}, not the From domain. Common "
                             f"for mailing services, suspicious with other signs."))

    mid = re.search(r"@([\w.-]+)>?", email.message_id)
    if mid and from_reg and registrable_domain(mid.group(1)) != from_reg:
        f.append(Finding("HDR-006", "header", "low", 5, "Message-ID from another domain",
                         f"Message-ID was created by {mid.group(1)}, not {from_reg}."))

    if from_dom in FREEMAIL and re.search(
            r"\b(ceo|cfo|director|president|payroll|accounts|finance|hr)\b",
            email.from_name, re.I):
        f.append(Finding("HDR-007", "header", "medium", 15, "Executive title on a free account",
                         f"'{email.from_name}' claims a business role but uses {from_dom}.",
                         "T1656"))
    return f


# Internal ranges a mail server's own hops use. Listed explicitly because newer
# Python versions also call documentation ranges "private".
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8")]


def origin_ip(email: ParsedEmail) -> str | None:
    """First external IP in the Received chain, read from the bottom (oldest hop) up."""
    for hop in reversed(email.received):
        for ip in re.findall(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?", hop):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not any(addr in net for net in _INTERNAL_NETS):
                return ip
    return None


# --------------------------------------------------------------------------- #
# URLs
# --------------------------------------------------------------------------- #

_URL_RULES = {
    # flag: (check_id, severity, points, title)
    "text/link mismatch": ("URL-001", "critical", 25, "Link text hides the real destination"),
    "look-alike domain": ("URL-002", "critical", 30, "Link to a look-alike domain"),
    "brand in subdomain": ("URL-003", "high", 25, "Brand name used as a decoy subdomain"),
    "IP address host": ("URL-004", "high", 20, "Link points to a raw IP address"),
    "punycode domain": ("URL-005", "high", 15, "Internationalized (punycode) domain"),
    "URL shortener": ("URL-006", "medium", 10, "Shortened link hides the destination"),
    "risky TLD": ("URL-007", "medium", 10, "Link uses a high-risk top-level domain"),
    "@ in URL": ("URL-008", "high", 15, "'@' trick in URL"),
    "credential page": ("URL-009", "medium", 10, "Link looks like a login or verify page"),
    "not HTTPS": ("URL-010", "low", 5, "Unencrypted HTTP link"),
}

# Whole words only, so "december-updates" or "author" do not count.
_CRED_PATH = re.compile(r"(?<![a-z])(login|log-in|logon|signin|sign-in|verify|verification|"
                        r"password|webscr|auth|wallet|unlock|confirm|validate)(?![a-z])", re.I)
_DOMAIN_IN_TEXT = re.compile(r"^(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:/\S*)?$", re.I)


def flag_url(u: UrlInfo) -> None:
    host = u.domain
    parts = urlsplit(u.url)
    if u.display_text:
        m = _DOMAIN_IN_TEXT.match(u.display_text.strip())
        if m and registrable_domain(m.group(1)) != registrable_domain(host):
            u.flags.append("text/link mismatch")
    if _is_ip(host):
        u.flags.append("IP address host")
    elif host:
        if lookalike_brand(host):
            u.flags.append("look-alike domain")
        if brand_in_subdomain(host):
            u.flags.append("brand in subdomain")
        if "xn--" in host:
            u.flags.append("punycode domain")
        if registrable_domain(host) in URL_SHORTENERS:
            u.flags.append("URL shortener")
        if tld(host) in RISKY_TLDS:
            u.flags.append("risky TLD")
    if "@" in parts.netloc:
        u.flags.append("@ in URL")
    if parts.scheme == "http" and not is_legit_brand_domain(host):
        u.flags.append("not HTTPS")
    if _CRED_PATH.search(parts.path + "?" + parts.query) and host and \
            not is_legit_brand_domain(host):
        u.flags.append("credential page")


def check_urls(urls: list[UrlInfo]) -> list[Finding]:
    by_flag: dict[str, list[UrlInfo]] = {}
    for u in urls:
        flag_url(u)
        for flag in u.flags:
            by_flag.setdefault(flag, []).append(u)
    findings = []
    for flag, (cid, sev, pts, title) in _URL_RULES.items():
        hits = by_flag.get(flag)
        if not hits:
            continue
        examples = ", ".join(h.defanged for h in hits[:3])
        if flag == "text/link mismatch":
            h = hits[0]
            examples = f"text shows '{h.display_text}' but opens {h.defanged}"
        findings.append(Finding(cid, "url", sev, pts, title,
                                f"{len(hits)} link(s): {examples}", "T1566.002"))
    return findings


# --------------------------------------------------------------------------- #
# Attachments
# --------------------------------------------------------------------------- #

EXECUTABLE = {"exe", "scr", "js", "jse", "vbs", "vbe", "wsf", "hta", "bat", "cmd", "ps1",
              "lnk", "msi", "jar", "com", "pif", "cpl", "dll", "iso", "img", "vhd", "one"}
MACRO = {"docm", "xlsm", "pptm", "dotm", "xlam", "xlsb"}
LEGACY_OFFICE = {"doc", "xls", "ppt", "rtf"}
HTML_EXT = {"html", "htm", "shtml", "svg", "xhtml"}
ARCHIVE = {"zip", "rar", "7z", "gz", "tar", "cab", "ace"}
DOC_LIKE = {"pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "png", "invoice"}


def check_attachments(email: ParsedEmail) -> list[Finding]:
    f: list[Finding] = []
    for a in email.attachments:
        name = a.filename.lower().strip()
        exts = name.split(".")[1:]
        ext = exts[-1] if exts else ""
        if len(exts) >= 2 and exts[-2] in DOC_LIKE and ext in EXECUTABLE | MACRO | HTML_EXT:
            a.flags.append("double extension")
            f.append(Finding("ATT-001", "attachment", "critical", 40,
                             "Double file extension",
                             f"'{a.filename}' pretends to be .{exts[-2]} but is .{ext}.",
                             "T1036.007"))
        elif ext in EXECUTABLE:
            a.flags.append("executable")
            f.append(Finding("ATT-002", "attachment", "critical", 40,
                             "Executable or script attachment",
                             f"'{a.filename}' runs code when opened.", "T1566.001"))
        elif ext in MACRO:
            a.flags.append("macro-enabled Office")
            f.append(Finding("ATT-003", "attachment", "high", 25,
                             "Macro-enabled Office document",
                             f"'{a.filename}' can run macros, a common malware dropper.",
                             "T1566.001"))
        elif ext in HTML_EXT:
            a.flags.append("HTML attachment")
            f.append(Finding("ATT-004", "attachment", "high", 20, "HTML attachment",
                             f"'{a.filename}' opens in a browser; often a fake login page.",
                             "T1566.001"))
        elif ext in ARCHIVE:
            a.flags.append("archive")
            f.append(Finding("ATT-005", "attachment", "medium", 10, "Compressed archive",
                             f"'{a.filename}' may hide files from mail scanners.", "T1566.001"))
        elif ext in LEGACY_OFFICE:
            a.flags.append("legacy Office format")
            f.append(Finding("ATT-006", "attachment", "medium", 10, "Legacy Office format",
                             f"'{a.filename}' uses an old format that can carry macros.",
                             "T1566.001"))
    return f


# --------------------------------------------------------------------------- #
# Message content
# --------------------------------------------------------------------------- #

CONTENT_RULES = [
    ("TXT-001", "medium", 10, "Urgent or threatening language", [
        "urgent", "immediately", "within 24 hours", "within 48 hours", "suspended",
        "final notice", "act now", "account will be closed", "unusual activity",
        "unauthorized", "locked", "expire", "last warning", "action required"]),
    ("TXT-002", "high", 15, "Asks for credentials or personal data", [
        "verify your account", "verify your identity", "confirm your account",
        "confirm your identity", "update your payment", "enter your password",
        "login credentials", "sign in to", "social security", "update your information",
        "validate your account", "reset your password"]),
    ("TXT-003", "high", 15, "Payment or wire transfer request", [
        "wire transfer", "gift card", "bank details", "change of bank",
        "new bank account", "payment overdue", "outstanding invoice", "remittance",
        "urgent payment", "process a payment", "itunes card"]),
    ("TXT-004", "low", 5, "Generic greeting", [
        "dear customer", "dear user", "dear valued", "dear account holder",
        "dear client", "dear member", "hello user"]),
    ("TXT-005", "medium", 10, "Asks for secrecy or bypassing process", [
        "keep this confidential", "don't tell", "do not discuss", "between us",
        "i'm in a meeting", "i am in a meeting", "can't talk", "are you available"]),
]


def check_content(email: ParsedEmail) -> list[Finding]:
    text = body_text(email).lower()
    findings = []
    for cid, sev, pts, title, phrases in CONTENT_RULES:
        hits = [p for p in phrases if p in text]
        if hits:
            mitre = "T1534" if cid in ("TXT-003", "TXT-005") else None
            findings.append(Finding(cid, "content", sev, pts, title,
                                    "Found: " + ", ".join(f"'{h}'" for h in hits[:4]), mitre))
    return findings


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #

VERDICTS = [(70, "Phishing"), (40, "Likely phishing"), (20, "Suspicious"), (0, "Likely safe")]


def verdict_for(score: int) -> str:
    return next(label for floor, label in VERDICTS if score >= floor)


def analyze(email: ParsedEmail) -> Report:
    auth = parse_auth(email.auth_results)
    urls = extract_urls(email)
    findings = (check_auth(auth) + check_headers(email) + check_urls(urls)
                + check_attachments(email) + check_content(email))
    score = max(0, min(100, sum(f.points for f in findings)))
    findings.sort(key=lambda f: (-f.points, f.check_id))
    return Report(email=email, findings=findings, urls=urls, auth=auth,
                  origin_ip=origin_ip(email), score=score, verdict=verdict_for(score))
