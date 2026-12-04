import unittest
from email.message import EmailMessage

from phishlens.analyzer import analyze, parse_auth
from phishlens.parser import parse_bytes


def make(sender="Acme <news@acme.example>", subject="Hello", body="Hi there.",
         html=None, auth="spf=pass; dkim=pass; dmarc=pass", reply_to=None,
         attachments=(), received=None):
    m = EmailMessage()
    for hop in received or []:
        m["Received"] = hop
    m["Authentication-Results"] = f"mx.test; {auth}"
    m["From"] = sender
    m["To"] = "alex@acme.example"
    if reply_to:
        m["Reply-To"] = reply_to
    m["Subject"] = subject
    m["Message-ID"] = "<1@" + sender.split("@")[-1].rstrip(">") + ">"
    m.set_content(body)
    if html:
        m.add_alternative(html, subtype="html")
    for name, data in attachments:
        m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return analyze(parse_bytes(bytes(m)))


def ids(report):
    return {f.check_id for f in report.findings}


class TestAuth(unittest.TestCase):
    def test_parse_auth(self):
        self.assertEqual(parse_auth("mx; spf=fail smtp.mailfrom=x; dkim=none; dmarc=fail"),
                         {"spf": "fail", "dkim": "none", "dmarc": "fail"})
        self.assertEqual(parse_auth(""), {"spf": "none", "dkim": "none", "dmarc": "none"})

    def test_failures_add_points(self):
        r = make(auth="spf=fail; dkim=fail; dmarc=fail")
        self.assertTrue({"AUTH-001", "AUTH-002", "AUTH-003"} <= ids(r))

    def test_all_pass_lowers_score(self):
        self.assertIn("AUTH-005", ids(make()))
        self.assertEqual(make().score, 0)


class TestHeaders(unittest.TestCase):
    def test_lookalike_sender(self):
        self.assertIn("HDR-001", ids(make(sender="PayPal <service@paypa1.test>")))

    def test_brand_display_name(self):
        self.assertIn("HDR-002", ids(make(sender="Microsoft Support <help@random.test>")))

    def test_real_brand_not_flagged(self):
        r = make(sender="PayPal <service@paypal.com>")
        self.assertFalse({"HDR-001", "HDR-002"} & ids(r))

    def test_address_in_display_name(self):
        r = make(sender='"ceo@acme.example" <x@attacker.test>')
        self.assertIn("HDR-003", ids(r))

    def test_reply_to_freemail(self):
        r = make(sender="Billing <billing@acme.example>", reply_to="billing.acme@gmail.com")
        f = next(f for f in r.findings if f.check_id == "HDR-004")
        self.assertEqual(f.severity, "high")

    def test_exec_title_on_freemail(self):
        self.assertIn("HDR-007", ids(make(sender="Jane Smith CFO <jane.cfo@gmail.com>")))

    def test_origin_ip_skips_private(self):
        r = make(received=["from mx.acme.example [10.0.0.5] by mx",
                           "from evil.test (unknown [203.0.113.9]) by mx.acme.example"])
        self.assertEqual(r.origin_ip, "203.0.113.9")


class TestUrls(unittest.TestCase):
    def test_link_text_mismatch(self):
        html = '<a href="http://evil.test/login">https://www.paypal.com</a>'
        r = make(html=html)
        self.assertIn("URL-001", ids(r))
        self.assertEqual([u.url for u in r.urls], ["http://evil.test/login"])

    def test_ip_url(self):
        self.assertIn("URL-004", ids(make(body="Go to http://203.0.113.5/owa/login now")))

    def test_brand_subdomain_and_shortener(self):
        r = make(body="https://apple.com.id-verify.test/x and https://bit.ly/abc")
        self.assertTrue({"URL-003", "URL-006"} <= ids(r))

    def test_at_trick(self):
        self.assertIn("URL-008", ids(make(body="https://paypal.com@evil.test/")))

    def test_normal_link_is_clean(self):
        r = make(html='<a href="https://www.acme.example/blog/december-updates">Read</a>')
        self.assertEqual([f for f in r.findings if f.category == "url"], [])


class TestAttachments(unittest.TestCase):
    def test_double_extension(self):
        r = make(attachments=[("invoice.pdf.exe", b"MZ")])
        self.assertIn("ATT-001", ids(r))
        self.assertEqual(len(r.email.attachments[0].sha256), 64)

    def test_types(self):
        cases = {"setup.exe": "ATT-002", "report.docm": "ATT-003", "login.html": "ATT-004",
                 "files.zip": "ATT-005", "old.doc": "ATT-006"}
        for name, expected in cases.items():
            self.assertIn(expected, ids(make(attachments=[(name, b"x")])), name)

    def test_pdf_is_fine(self):
        r = make(attachments=[("statement.pdf", b"%PDF")])
        self.assertFalse([f for f in r.findings if f.category == "attachment"])


class TestContent(unittest.TestCase):
    def test_keywords(self):
        r = make(subject="Action required",
                 body="Dear customer, verify your account within 24 hours. "
                      "Send a wire transfer and keep this confidential.")
        self.assertTrue({"TXT-001", "TXT-002", "TXT-003", "TXT-004", "TXT-005"} <= ids(r))


class TestScoring(unittest.TestCase):
    def test_verdicts(self):
        clean = make()
        phish = make(sender="PayPal <security@paypa1-help.test>",
                     auth="spf=fail; dkim=none; dmarc=fail",
                     html='<a href="http://paypal.com.verify.test/login">https://paypal.com</a>',
                     body="Dear customer, verify your account immediately.")
        self.assertEqual(clean.verdict, "Likely safe")
        self.assertEqual(phish.verdict, "Phishing")
        self.assertEqual(phish.score, 100)

    def test_iocs_only_for_suspicious(self):
        self.assertEqual(make().iocs(), [])
        r = make(sender="X <a@b.test>", reply_to="c@gmail.com",
                 attachments=[("a.pdf.exe", b"MZ")])
        types = {i["type"] for i in r.iocs()}
        self.assertTrue({"email", "sha256"} <= types)


if __name__ == "__main__":
    unittest.main()
