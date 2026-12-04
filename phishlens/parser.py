"""Read an .eml file into a ParsedEmail."""

from __future__ import annotations

import hashlib
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path

from .models import Attachment, ParsedEmail


def _header(msg: EmailMessage, name: str) -> str:
    value = msg.get(name)
    return str(value).strip() if value is not None else ""


def _address(raw: str) -> tuple[str, str]:
    name, addr = parseaddr(raw)
    return name.strip(), addr.strip().lower()


def parse_bytes(data: bytes, path: str = "<memory>") -> ParsedEmail:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(data)  # type: ignore[assignment]

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[Attachment] = []

    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        ctype = part.get_content_type()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            attachments.append(Attachment(
                filename=filename or "(unnamed)",
                content_type=ctype,
                size=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
                md5=hashlib.md5(payload).hexdigest(),  # noqa: S324 - used as an IOC, not for security
            ))
            continue
        try:
            content = part.get_content()
        except (LookupError, ValueError):
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("utf-8", errors="replace")
        if not isinstance(content, str):
            continue
        if ctype == "text/html":
            html_parts.append(content)
        elif ctype == "text/plain":
            text_parts.append(content)

    from_name, from_addr = _address(_header(msg, "From"))
    reply_to = _address(_header(msg, "Reply-To"))[1] or None
    return_path = _address(_header(msg, "Return-Path"))[1] or None

    auth = " ; ".join(str(v) for v in (msg.get_all("Authentication-Results") or []))
    received_spf = _header(msg, "Received-SPF")
    if received_spf and "spf=" not in auth.lower():
        verdict = received_spf.split()[0].lower()
        auth = f"{auth} ; spf={verdict}" if auth else f"spf={verdict}"

    return ParsedEmail(
        path=path,
        subject=_header(msg, "Subject"),
        from_name=from_name,
        from_address=from_addr,
        reply_to=reply_to,
        return_path=return_path,
        to=_header(msg, "To"),
        date=_header(msg, "Date"),
        message_id=_header(msg, "Message-ID"),
        received=[str(v) for v in (msg.get_all("Received") or [])],
        auth_results=auth,
        text_body="\n".join(text_parts),
        html_body="\n".join(html_parts),
        attachments=attachments,
        headers={k: str(v) for k, v in msg.items()},
    )


def parse_file(path: Path) -> ParsedEmail:
    return parse_bytes(path.read_bytes(), str(path))
