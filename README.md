<p align="center"><img src="logo.jpg" alt="DARK IBRAHIM" width="180"></p>

# DARK-WEBSCAN v3.5.0

**Website Vulnerability Scanner** — a red-team style, authorized-pentest CLI
scanner that runs without root on Kali NetHunter, Arch Linux, standard
Linux, Windows, macOS and Termux (Android). Pure HTTP requests, no raw
sockets, no headless browser.

**Developer:** DARK IBRAHIM — Bug Bounty Hunter & Cyber Security Expert
**GitHub:** https://github.com/darkibrahim193-tech
**Telegram:** @Hunter_1B4H14
**Website:** https://darkibrahim193-tech.github.io/

## Features

- **SQL Injection detection** — error-based (MySQL, PostgreSQL, MSSQL,
  Oracle, SQLite signatures), boolean-based blind true/false diffing with
  baseline similarity thresholds, and time-based blind delay comparison.
  Tests GET parameters and POST form fields with safe, non-destructive
  payloads.
- **XSS detection** — reflected marker checks with context-aware payloads
  (HTML, attribute, JavaScript string) plus inline-JavaScript DOM sink
  scanning (innerHTML, outerHTML, document.write, eval,
  insertAdjacentHTML) matched against user-input sources.
- **Security headers audit** — Content-Security-Policy,
  Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy and Set-Cookie flags (HttpOnly,
  Secure, SameSite), each graded Missing / Weak / Good.
- **Recon checks** — robots.txt and sitemap.xml disclosure, server and
  technology fingerprinting (headers, cookies, generator meta), open
  redirect parameter detection, common path exposure scan (.env,
  .git/config, backup.zip, config.php and more from
  `wordlists/common_paths.txt`), and SSL/TLS inspection (certificate
  expiry, protocol version, certificate names).
- **Form auto-discovery** — same-domain crawler with configurable depth
  finds forms and injectable parameters automatically.
- **Reports** — colorized boxed console output with
  [CRITICAL] / [HIGH] / [MEDIUM] / [LOW] / [INFO] severity tags, progress
  bars, a summary table, JSON export and a dark-theme HTML report. Every
  finding carries type, severity, URL, parameter, payload, evidence and
  remediation advice.
- **Operator controls** — configurable request delay (default 0.5s),
  timeout with retries, User-Agent rotation, `--proxy` support for Burp
  Suite, bulk target lists, and an authorization confirmation gate before
  every scan.

## Installation

See [INSTALL.md](INSTALL.md) for full per-platform steps. Quick start:

```bash
git clone https://github.com/darkibrahim193-tech/dark-webscan.git
cd dark-webscan
pip install -r requirements.txt
python -m dark_webscan --help
```

Or install the `dark-webscan` command:

```bash
pip install .
dark-webscan --help
```

## Usage

```bash
# Full scan
dark-webscan -u https://example.com/page?id=1

# Focused scans
dark-webscan -u https://example.com/page?id=1 --sqli-only
dark-webscan -u https://example.com/page?id=1 --xss-only
dark-webscan -u https://example.com --headers-only

# Bulk scan from a file (one URL per line)
dark-webscan -l targets.txt

# Reports
dark-webscan -u https://example.com/page?id=1 --output report.json
dark-webscan -u https://example.com/page?id=1 --output report.html

# Tuning and Burp Suite proxy
dark-webscan -u https://example.com --depth 2 --delay 1.0 --timeout 15
dark-webscan -u https://example.com --proxy http://127.0.0.1:8080

# Skip the interactive authorization prompt (you still confirm ownership)
dark-webscan -u https://example.com --confirm
```

A sample HTML report is included at
[examples/sample_report.html](examples/sample_report.html).

## Screenshots

Real scan output from a local lab target:

![DARK-WEBSCAN demo](demo.png)

```text
  DARK-WEBSCAN v3.5.0 - Website Vulnerability Scanner
  Developer : DARK IBRAHIM - Bug Bounty Hunter & Cyber Security Expert
  GitHub    : https://github.com/darkibrahim193-tech
  Telegram  : @Hunter_1B4H14

  For authorized security testing only. Use only on systems you own or have explicit permission to test.

[*] Crawling http://127.0.0.1:33277/?id=1&q=hello (depth 1) ...
[*] Pages crawled: 2 | Injection points: 3
[*] Auditing security headers ...
[*] Testing SQL injection ...
[*] Testing cross-site scripting ...
[*] Running recon checks ...

======================================================================
TARGET: http://127.0.0.1:33277/?id=1&q=hello
======================================================================
[CRITICAL] SQL Injection (Error-Based)
    URL       : http://127.0.0.1:33277/
    Parameter : id
    Payload   : 1'
    Evidence  : MySQL error signature: ... error in your SQL syntax; check the manual that corresponds to your MySQL server version
    Fix       : Use parameterized queries / prepared statements for every database call and validate input types on the server side.
----------------------------------------------------------------------
[CRITICAL] Exposed Path: /.env
    URL       : http://127.0.0.1:33277/.env
    Evidence  : HTTP 200, Content-Type text/html, 27 bytes (content not stored in report)
    Fix       : Remove /.env from the public web root or block access to it at the server.
----------------------------------------------------------------------
SUMMARY for http://127.0.0.1:33277/?id=1&q=hello
  [CRITICAL] 4
  [HIGH    ] 5
  [MEDIUM  ] 12
  [LOW     ] 1
  [INFO    ] 2
  TOTAL findings : 24
  Scan duration  : 0.17s
[*] Report saved: examples/sample_report.html
```

## Project Structure

```text
dark-webscan/
├── dark_webscan/
│   ├── cli.py
│   ├── banner.py
│   ├── core/
│   │   ├── crawler.py
│   │   ├── sqli_scanner.py
│   │   ├── xss_scanner.py
│   │   ├── headers_scanner.py
│   │   └── recon_scanner.py
│   ├── report/
│   │   ├── json_report.py
│   │   └── html_report.py
│   └── utils/
│       ├── http_client.py
│       ├── payloads.py
│       └── logger.py
├── wordlists/common_paths.txt
├── examples/sample_report.html
├── tests/
├── requirements.txt
└── setup.py
```

## Disclaimer

For authorized security testing only. Use only on systems you own or have
explicit permission to test. DARK IBRAHIM is not responsible for any
misuse of this tool.

## License

MIT — see [LICENSE](LICENSE).
