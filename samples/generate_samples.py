"""Create sample .eml files: two legitimate emails and four common phishing types.

Run:  python samples/generate_samples.py

Phishing samples use reserved domains (.test, .example) and documentation IP
ranges (RFC 5737), so nothing in them points to a real attacker. The
"malware" attachments are harmless text files with dangerous-looking names.
"""

from __future__ import annotations

from email.message import EmailMessage
from pathlib import Path

OUT = Path(__file__).resolve().parent
DATE = "Tue, 01 Dec 2026 09:14:22 -0600"
VICTIM = "Alex Morgan <alex.morgan@acme.example>"


def base(subject: str, sender: str, auth: str, received: list[str], msg_id: str,
         reply_to: str | None = None, return_path: str | None = None) -> EmailMessage:
    m = EmailMessage()
    for hop in received:
        m["Received"] = hop
    m["Authentication-Results"] = f"mx.acme.example; {auth}"
    if return_path:
        m["Return-Path"] = return_path
    m["From"] = sender
    m["To"] = VICTIM
    if reply_to:
        m["Reply-To"] = reply_to
    m["Subject"] = subject
    m["Date"] = DATE
    m["Message-ID"] = msg_id
    return m


def legit_newsletter() -> EmailMessage:
    m = base("Acme Monthly: December product updates",
             "Acme News <news@acme.example>",
             "spf=pass smtp.mailfrom=acme.example; dkim=pass header.d=acme.example; "
             "dmarc=pass header.from=acme.example",
             ["from mail.acme.example (mail.acme.example [192.0.2.10]) by mx.acme.example"],
             "<20261201.news.4471@acme.example>")
    m.set_content("Hi Alex,\n\nHere are this month's updates from the Acme team.\n"
                  "Read more: https://www.acme.example/blog/december-updates\n\nThanks,\nAcme")
    m.add_alternative("""<html><body><p>Hi Alex,</p>
<p>Here are this month's updates from the Acme team.</p>
<p><a href="https://www.acme.example/blog/december-updates">Read the December updates</a></p>
<p>Thanks,<br>Acme</p></body></html>""", subtype="html")
    return m


def legit_paypal_receipt() -> EmailMessage:
    m = base("Receipt for your payment to Example Store",
             "PayPal <service@paypal.com>",
             "spf=pass smtp.mailfrom=paypal.com; dkim=pass header.d=paypal.com; "
             "dmarc=pass header.from=paypal.com",
             ["from mx0.paypal.com (mx0.paypal.com [192.0.2.44]) by mx.acme.example"],
             "<receipt-88412@paypal.com>")
    m.set_content("Hello Alex Morgan,\n\nYou sent a payment of $24.99 USD to Example Store.\n"
                  "View the details in your activity: https://www.paypal.com/myaccount/activity\n")
    return m


def paypal_phish() -> EmailMessage:
    m = base("Your account has been limited - action required",
             "PayPal Security <security@paypa1-support.test>",
             "spf=fail smtp.mailfrom=paypa1-support.test; dkim=none; "
             "dmarc=fail header.from=paypa1-support.test",
             ["from mail.acme.example by mx.acme.example",
              "from vps-2231.hosting.test (unknown [203.0.113.66]) by mail.acme.example"],
             "<a91f02@vps-2231.hosting.test>",
             reply_to="paypal.helpdesk@gmail.com",
             return_path="bounce@vps-2231.hosting.test")
    m.set_content("Dear Customer,\n\nWe noticed unusual activity on your account. Your account "
                  "will be suspended within 24 hours unless you verify your account.\n\n"
                  "Verify now: http://paypal.com.account-verify.test/login?session=88213\n\n"
                  "PayPal Security Team")
    m.add_alternative("""<html><body>
<p>Dear Customer,</p>
<p>We noticed <b>unusual activity</b> on your account. Your account will be
<b>suspended within 24 hours</b> unless you verify your account.</p>
<p><a href="http://paypal.com.account-verify.test/login?session=88213">https://www.paypal.com/signin</a></p>
<p>PayPal Security Team</p></body></html>""", subtype="html")
    return m


def microsoft_html_attachment() -> EmailMessage:
    m = base("You have 1 new voicemail (0:42)",
             '"Microsoft 365" <no-reply@ms-office365-alerts.test>',
             "spf=softfail smtp.mailfrom=ms-office365-alerts.test; dkim=none; dmarc=none",
             ["from relay.mailer.test (unknown [198.51.100.24]) by mx.acme.example"],
             "<vm-7731@relay.mailer.test>")
    m.set_content("You received a new voicemail.\n\nOpen the attached message to listen. "
                  "If it does not open, sign in to your mailbox here:\n"
                  "http://198.51.100.24/owa/auth/login.aspx\n\nMicrosoft 365")
    fake_page = b"<html><body><h3>Sign in to listen</h3><form>Email <input> Password <input " \
                b"type=password></form><!-- harmless sample --></body></html>"
    m.add_attachment(fake_page, maintype="text", subtype="html",
                     filename="Voicemail_Message_0042.htm")
    return m


def invoice_malware() -> EmailMessage:
    m = base("Outstanding invoice #INV-2026-118 - payment overdue",
             "Accounts Receivable <accounts@supplier-billing.test>",
             "spf=pass smtp.mailfrom=supplier-billing.test; dkim=none; dmarc=none",
             ["from smtp.supplier-billing.test (smtp.supplier-billing.test [203.0.113.120]) "
              "by mx.acme.example"],
             "<inv118@supplier-billing.test>")
    m.set_content("Hello,\n\nPlease find attached the outstanding invoice. Payment is overdue, "
                  "please process it immediately to avoid late fees.\n\n"
                  "Enable editing and content to view the remittance form.\n\nAccounts")
    m.add_attachment(b"MZ This is a harmless sample file, not a real program.",
                     maintype="application", subtype="octet-stream",
                     filename="Invoice_INV-2026-118.pdf.exe")
    m.add_attachment(b"Harmless sample: not a real macro document.",
                     maintype="application",
                     subtype="vnd.ms-word.document.macroEnabled.12",
                     filename="Remittance_Form.docm")
    return m


def ceo_wire_fraud() -> EmailMessage:
    m = base("Urgent request",
             "David Chen CEO <david.chen.ceo@gmail.com>",
             "spf=pass smtp.mailfrom=gmail.com; dkim=pass header.d=gmail.com; "
             "dmarc=pass header.from=gmail.com",
             ["from mail-sor-f41.google.com (mail-sor-f41.google.com [192.0.2.77]) "
              "by mx.acme.example"],
             "<CAF7x2kQ@mail.gmail.com>",
             reply_to="d.chen.office@proton.me")
    m.set_content("Alex,\n\nAre you available? I'm in a meeting and can't talk right now.\n\n"
                  "I need you to process a payment by wire transfer to a new vendor today. "
                  "It is urgent and time sensitive. Please keep this confidential until the "
                  "deal is announced. Reply with your direct number and I will send the "
                  "bank details.\n\nDavid\nSent from my iPhone")
    return m


SAMPLES = {
    "legit_newsletter.eml": legit_newsletter,
    "legit_paypal_receipt.eml": legit_paypal_receipt,
    "paypal_credential_phish.eml": paypal_phish,
    "microsoft_html_attachment.eml": microsoft_html_attachment,
    "invoice_malware.eml": invoice_malware,
    "ceo_wire_fraud.eml": ceo_wire_fraud,
}


def main() -> None:
    for name, build in SAMPLES.items():
        (OUT / name).write_bytes(bytes(build()))
    print(f"{len(SAMPLES)} sample emails written to {OUT}")


if __name__ == "__main__":
    main()
