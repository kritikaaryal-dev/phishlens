# PhishLens

A phishing email analyzer for SOC triage. Give it a suspicious `.eml` file, or a whole folder of them. PhishLens checks the sender's authentication, headers, links, attachments and wording, then gives a **0–100 risk score with a plain-English reason for every point**. It also exports defanged indicators (URLs, IPs, sender addresses, file hashes) ready to block or hunt for.

It uses only the Python standard library, so there's nothing to install.

![PhishLens HTML report](docs/report-screenshot.png)

## What it checks

| Area | Checks | MITRE ATT&CK |
| --- | --- | --- |
| **Authentication** | SPF, DKIM and DMARC results (fail, softfail, missing); all-pass lowers the score | |
| **Sender identity** | Look-alike domains (`paypa1.com`, `rnicrosoft.com`, `paypal-secure.net`), brand names in the display name, fake addresses in the display name, Reply-To to another domain or free webmail, Return-Path and Message-ID mismatches, executive titles on free accounts | [T1566](https://attack.mitre.org/techniques/T1566/), [T1656](https://attack.mitre.org/techniques/T1656/) |
| **Links** | Link text that shows one site but opens another, look-alike domains, brand used as a decoy subdomain (`paypal.com.verify.test`), raw IP links, punycode, URL shorteners, high-risk TLDs, `@` tricks, login/verify pages, plain HTTP | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) |
| **Attachments** | Double extensions (`invoice.pdf.exe`), executables and scripts, macro-enabled Office files, HTML attachments (fake login pages), archives, legacy Office formats; SHA-256 and MD5 for every file | [T1566.001](https://attack.mitre.org/techniques/T1566/001/), [T1036.007](https://attack.mitre.org/techniques/T1036/007/) |
| **Wording** | Urgency and threats, credential requests, payment or wire transfer requests (BEC), generic greetings, requests for secrecy | [T1534](https://attack.mitre.org/techniques/T1534/) |

**Verdicts:** 0–19 Likely safe · 20–39 Suspicious · 40–69 Likely phishing · 70–100 Phishing

## Quick start

```bash
git clone https://github.com/kritikaaryal-dev/phishlens.git
cd phishlens

# Analyze all sample emails, build an HTML report and an IOC list
python -m phishlens samples/ --html report.html --iocs iocs.csv
```

Requires Python 3.10 or newer.

Example console output:

```
paypal_credential_phish.eml
  Subject : Your account has been limited - action required
  From    : PayPal Security <security@paypa1-support.test>
  Auth    : SPF=fail  DKIM=none  DMARC=fail
  Verdict :  PHISHING   (risk score 100/100)
    [+ 35] Look-alike sender domain: 'paypa1-support.test' imitates PayPal ...
    [+ 25] Link text hides the real destination: text shows 'https://www.paypal.com/signin'
           but opens hxxp://paypal[.]com[.]account-verify[.]test/login?session=88213
    ...
```

## Usage

```
python -m phishlens PATH [PATH ...] [options]

  PATH              .eml files or folders containing them
  --html FILE       HTML report (all emails, sorted by risk)
  --json FILE       full results as JSON
  --iocs FILE       indicators of compromise as CSV (defanged)
  --fail-at SCORE   exit code 2 if any email scores at or above SCORE
  -q, --quiet       no console output
```

**Getting an `.eml` file:** in Outlook, drag the email to your desktop, or use File → Save As. In Gmail, open the email → ⋮ → Download message. Thunderbird saves as `.eml` by default.

## Sample emails

`samples/` contains six generated emails:

| File | Type | Score |
| --- | --- | --- |
| `paypal_credential_phish.eml` | Credential phishing: look-alike domain, hidden link, failed SPF/DMARC | 100 |
| `microsoft_html_attachment.eml` | Fake voicemail with an HTML login-page attachment and an IP link | 100 |
| `invoice_malware.eml` | Fake invoice with `.pdf.exe` and `.docm` attachments | 90 |
| `ceo_wire_fraud.eml` | Business email compromise: "CEO" on Gmail asking for a secret wire transfer | 50 |
| `legit_newsletter.eml` | Normal company newsletter | 0 |
| `legit_paypal_receipt.eml` | Real PayPal receipt (no false positive on the real brand) | 0 |

The phishing samples use reserved `.test` / `.example` domains and documentation IP ranges, and the "malware" attachments are harmless text. Regenerate them with `python samples/generate_samples.py`.

## Running the tests

```bash
python -m unittest discover -s tests -t . -v
```

## Project structure

```
phishlens/
  parser.py     reads .eml files: headers, text/HTML bodies, attachments + hashes
  domains.py    look-alike detection, brand list, free webmail and shortener lists
  analyzer.py   all checks, the risk score and the verdict
  report.py     console, JSON, IOC CSV and HTML output
  cli.py        command-line interface
samples/        generated sample emails + generator
tests/          unit tests
```

## How look-alike detection works

For each domain, PhishLens takes the registrable part (`paypa1-support` from `mail.paypa1-support.test`). It then:
1. swaps characters attackers use to fool the eye (`0→o`, `1→l`, `rn→m`, `vv→w` …),
2. checks for a brand name as a whole word (`ms-office365-alerts`) or as a prefix (`paypalsecure`),
3. checks for a one-letter typo (`paypall`, `linkedln`).

The brand's real domains are always allowed, so `service@paypal.com` is not flagged.

## Limitations

- The score is a triage aid. A real but compromised account can pass every check.
- It doesn't follow links or open attachments; it judges them by their names and addresses.
- The registrable domain is an approximation (no full public suffix list).

## Ideas for future work

- VirusTotal or URLhaus lookups for URLs and hashes
- Parse `.msg` files from Outlook
- Read emails straight from an IMAP mailbox
- Learn from analyst feedback to tune the weights

## Disclaimer

Built for learning and for defending mailboxes you are authorized to analyze. All sample data is synthetic.

## License

MIT
