import unittest

from phishlens.domains import brand_in_subdomain, lookalike_brand, registrable_domain
from phishlens.models import defang


class TestRegistrableDomain(unittest.TestCase):
    def test_simple(self):
        self.assertEqual(registrable_domain("login.secure.example.com"), "example.com")

    def test_multi_part_suffix(self):
        self.assertEqual(registrable_domain("www.shop.example.co.uk"), "example.co.uk")

    def test_bare(self):
        self.assertEqual(registrable_domain("example.com"), "example.com")


class TestLookalike(unittest.TestCase):
    def test_digit_swap(self):
        self.assertEqual(lookalike_brand("paypa1.com"), "paypal")

    def test_rn_for_m(self):
        self.assertEqual(lookalike_brand("rnicrosoft.com"), "microsoft")

    def test_brand_plus_word(self):
        self.assertEqual(lookalike_brand("paypal-secure-login.net"), "paypal")
        self.assertEqual(lookalike_brand("ms-office365-alerts.test"), "office365")

    def test_one_typo(self):
        self.assertEqual(lookalike_brand("paypall.com"), "paypal")
        self.assertEqual(lookalike_brand("linkedln.com"), "linkedin")

    def test_short_brand_needs_whole_word(self):
        self.assertEqual(lookalike_brand("dhl-parcel-track.info"), "dhl")
        self.assertIsNone(lookalike_brand("upsilon.com"))

    def test_real_domains_not_flagged(self):
        for host in ["paypal.com", "www.paypal.com", "login.microsoftonline.com",
                     "docusign.net", "amazon.co.uk"]:
            self.assertIsNone(lookalike_brand(host), host)

    def test_unrelated_words_not_flagged(self):
        for host in ["purchase.com", "pineapple.org", "example.com", "acme.example"]:
            self.assertIsNone(lookalike_brand(host), host)

    def test_brand_in_subdomain(self):
        self.assertEqual(brand_in_subdomain("paypal.com.account-verify.test"), "paypal")
        self.assertIsNone(brand_in_subdomain("www.paypal.com"))


class TestDefang(unittest.TestCase):
    def test_defang(self):
        self.assertEqual(defang("http://evil.test/a"), "hxxp://evil[.]test/a")


if __name__ == "__main__":
    unittest.main()
