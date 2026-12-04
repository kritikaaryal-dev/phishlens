import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from phishlens.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main([str(a) for a in args])
        return code, out.getvalue()

    def test_samples_verdicts(self):
        with tempfile.TemporaryDirectory() as tmp:
            j = Path(tmp) / "r.json"
            code, out = self.run_cli(SAMPLES, "--json", j)
            self.assertEqual(code, 0)
            verdicts = {Path(e["file"]).name: e["verdict"]
                        for e in json.loads(j.read_text())["emails"]}
        self.assertEqual(verdicts["legit_newsletter.eml"], "Likely safe")
        self.assertEqual(verdicts["legit_paypal_receipt.eml"], "Likely safe")
        self.assertEqual(verdicts["paypal_credential_phish.eml"], "Phishing")
        self.assertEqual(verdicts["microsoft_html_attachment.eml"], "Phishing")
        self.assertEqual(verdicts["invoice_malware.eml"], "Phishing")
        self.assertIn(verdicts["ceo_wire_fraud.eml"], ("Likely phishing", "Phishing"))
        self.assertIn("Summary", out)

    def test_reports_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            html, iocs = Path(tmp) / "r.html", Path(tmp) / "i.csv"
            self.run_cli(SAMPLES, "-q", "--html", html, "--iocs", iocs)
            self.assertIn("PhishLens email analysis", html.read_text())
            with iocs.open() as fh:
                rows = list(csv.DictReader(fh))
            self.assertTrue(rows)
            self.assertTrue(all("http://" not in r["value"] for r in rows))  # defanged
            self.assertFalse(any("paypal[.]com/" in r["value"] and "hxxps://www" in r["value"]
                                 for r in rows))

    def test_fail_at(self):
        code, _ = self.run_cli(SAMPLES / "invoice_malware.eml", "-q", "--fail-at", "70")
        self.assertEqual(code, 2)
        code, _ = self.run_cli(SAMPLES / "legit_newsletter.eml", "-q", "--fail-at", "70")
        self.assertEqual(code, 0)

    def test_missing(self):
        code, _ = self.run_cli("nope.eml", "-q")
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
