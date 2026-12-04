"""Domain helpers: registrable domain, look-alike (typosquat) detection, freemail list."""

from __future__ import annotations

# Brands that phishers impersonate most, with the domains they really send from.
BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "office.com", "microsoftonline.com"},
    "office365": {"microsoft.com", "office.com"},
    "outlook": {"microsoft.com", "outlook.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.co.uk"},
    "google": {"google.com"},
    "netflix": {"netflix.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com"},
    "linkedin": {"linkedin.com"},
    "facebook": {"facebook.com", "facebookmail.com"},
    "instagram": {"instagram.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com"},
    "ups": {"ups.com"},
    "usps": {"usps.com"},
    "irs": {"irs.gov"},
}

BRAND_NAMES = {"paypal": "PayPal", "office365": "Office 365", "docusign": "DocuSign",
               "linkedin": "LinkedIn", "wellsfargo": "Wells Fargo", "fedex": "FedEx",
               "bankofamerica": "Bank of America", "dhl": "DHL", "ups": "UPS",
               "usps": "USPS", "irs": "IRS"}


def brand_name(brand: str) -> str:
    return BRAND_NAMES.get(brand, brand.title())


FREEMAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "aol.com", "icloud.com", "proton.me", "protonmail.com", "gmx.com", "mail.com",
    "yandex.com", "zoho.com",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc",
}

# TLDs that show up far more in phishing than in normal mail.
RISKY_TLDS = {"zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga",
              "work", "support", "rest", "cam", "icu", "buzz"}

_MULTI_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.jp",
                   "co.in", "com.br", "co.nz", "co.za", "com.mx"}

# Characters attackers swap in to fool the eye.
_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"),
               ("4", "a"), ("7", "t"), ("8", "b"), ("@", "a"), ("$", "s")]


def registrable_domain(host: str) -> str:
    """'login.secure.paypal.co.uk' -> 'paypal.co.uk' (approximate, no public suffix list)."""
    host = host.lower().strip(".")
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def tld(host: str) -> str:
    return host.lower().rsplit(".", 1)[-1]


def _levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _normalize(label: str) -> str:
    label = label.lower()
    for fake, real in _HOMOGLYPHS:
        label = label.replace(fake, real)
    return label


def is_legit_brand_domain(host: str) -> bool:
    reg = registrable_domain(host)
    return any(reg in legit for legit in BRANDS.values())


def lookalike_brand(host: str) -> str | None:
    """Return the brand a domain imitates (typosquat or brand-plus-word), or None."""
    if not host or is_legit_brand_domain(host):
        return None
    reg = registrable_domain(host)
    label = reg.split(".")[0]
    normalized = _normalize(label)
    # Check words both as written ("office365") and with look-alike digits swapped ("paypa1").
    tokens = set(normalized.replace("_", "-").split("-")) | set(label.replace("_", "-").split("-"))
    squashed = normalized.replace("-", "")
    for brand in BRANDS:
        if len(brand) <= 3:
            # Short names (ups, irs, dhl) only count as a whole hyphen-separated word.
            if brand in tokens:
                return brand
            continue
        if squashed == brand or brand in tokens:
            return brand
        # "paypalsecure", "microsoftsupport". Only a prefix counts, so "purchase"
        # is not mistaken for "chase" or "pineapple" for "apple".
        if squashed.startswith(brand) and len(squashed) - len(brand) <= 12:
            return brand
        if len(brand) >= 6 and _levenshtein(squashed, brand) <= 1:
            return brand
    return None


def brand_in_subdomain(host: str) -> str | None:
    """'paypal.com.account-verify.test' -> 'paypal' (brand used as a decoy subdomain)."""
    if not host or is_legit_brand_domain(host):
        return None
    reg = registrable_domain(host)
    sub = host.lower()[: -len(reg)].strip(".")
    if not sub:
        return None
    for label in sub.split("."):
        if label in BRANDS:
            return label
    return None
