"""Data structures shared across the analyzers and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    """One reason an email looks suspicious (or, with negative points, trustworthy)."""

    check_id: str          # stable ID, e.g. "HDR-002"
    category: str          # header, authentication, url, attachment, content
    severity: str          # info / low / medium / high / critical
    points: int            # contribution to the risk score
    title: str
    detail: str
    mitre: str | None = None   # MITRE ATT&CK technique, when one applies

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class UrlInfo:
    url: str
    domain: str
    display_text: str | None = None
    flags: list[str] = field(default_factory=list)

    @property
    def defanged(self) -> str:
        return defang(self.url)


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    md5: str
    flags: list[str] = field(default_factory=list)


@dataclass
class ParsedEmail:
    path: str
    subject: str
    from_name: str
    from_address: str
    reply_to: str | None
    return_path: str | None
    to: str
    date: str
    message_id: str
    received: list[str]
    auth_results: str
    text_body: str
    html_body: str
    attachments: list[Attachment] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class Report:
    email: ParsedEmail
    findings: list[Finding]
    urls: list[UrlInfo]
    auth: dict[str, str]           # spf / dkim / dmarc -> result
    origin_ip: str | None
    score: int
    verdict: str

    def iocs(self) -> list[dict[str, str]]:
        """Indicators of compromise worth blocking or searching for."""
        rows: list[dict[str, str]] = []
        suspicious = self.score >= 20
        if suspicious:
            rows.append({"type": "email", "value": self.email.from_address,
                         "context": "sender"})
            if self.email.reply_to and self.email.reply_to != self.email.from_address:
                rows.append({"type": "email", "value": self.email.reply_to,
                             "context": "reply-to"})
            if self.origin_ip:
                rows.append({"type": "ip", "value": self.origin_ip,
                             "context": "originating server"})
        from .domains import is_legit_brand_domain
        for u in self.urls:
            if u.flags or (suspicious and not is_legit_brand_domain(u.domain)):
                rows.append({"type": "url", "value": u.defanged,
                             "context": "; ".join(u.flags) or "link in email"})
        for a in self.email.attachments:
            if a.flags or suspicious:
                rows.append({"type": "sha256", "value": a.sha256,
                             "context": f"{a.filename}: {'; '.join(a.flags) or 'attachment'}"})
        return rows


def defang(value: str) -> str:
    """Make a URL or domain unclickable so it is safe to share in reports."""
    return (value.replace("http://", "hxxp://").replace("https://", "hxxps://")
            .replace(".", "[.]"))
