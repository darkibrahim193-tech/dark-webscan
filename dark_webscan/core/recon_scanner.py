"""Recon checks: disclosure files, fingerprinting, open redirect,
common path exposure and basic SSL/TLS inspection."""

import hashlib
import os
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

from ..utils.logger import Finding
from ..utils.payloads import (
    COMMON_PATHS, REDIRECT_PARAM_NAMES, REDIRECT_TEST_URL,
    SENSITIVE_PATH_SEVERITY,
)

COOKIE_TECH = {
    "PHPSESSID": "PHP",
    "JSESSIONID": "Java (JSP/Servlet)",
    "ASP.NET_SessionId": "ASP.NET",
    "connect.sid": "Node.js (Express)",
    "laravel_session": "Laravel (PHP)",
    "django": "Django (Python)",
    "wordpress_": "WordPress",
}


def load_wordlist(path=None):
    if path and os.path.isfile(path):
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            entries = [line.strip() for line in handle
                       if line.strip() and not line.startswith("#")]
        if entries:
            return entries
    default = os.path.join(os.path.dirname(__file__), "..", "..",
                           "wordlists", "common_paths.txt")
    if os.path.isfile(default):
        return load_wordlist(default)
    return list(COMMON_PATHS)


def fingerprint(response):
    """Technology hints from headers, cookies and meta tags."""
    info = {}
    headers = response.headers
    if headers.get("Server"):
        info["Server"] = headers["Server"]
    if headers.get("X-Powered-By"):
        info["X-Powered-By"] = headers["X-Powered-By"]
    if headers.get("X-AspNet-Version"):
        info["ASP.NET"] = headers["X-AspNet-Version"]
    cookie_header = headers.get("Set-Cookie", "")
    for marker, tech in COOKIE_TECH.items():
        if marker in cookie_header:
            info.setdefault("Technology", tech)
    generator = re.search(
        r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
        response.text or "", re.I)
    if generator:
        info["Generator"] = generator.group(1)
    return info


def check_disclosure_files(client, base_url):
    findings = []
    root = "{0.scheme}://{0.netloc}/".format(urlparse(base_url))
    for name in ("robots.txt", "sitemap.xml"):
        response = client.get(urljoin(root, name))
        if response is not None and response.status_code == 200 \
                and len(response.text or "") > 0:
            findings.append(Finding(
                type="Disclosure File Present: %s" % name,
                severity="INFO",
                url=urljoin(root, name),
                evidence="%s answered HTTP 200 (%d bytes); review listed "
                         "paths for sensitive locations"
                         % (name, len(response.text or "")),
                remediation="Keep %s free of sensitive or administrative "
                            "paths." % name,
            ))
    return findings


def is_open_redirect(status_code, location, test_url=REDIRECT_TEST_URL):
    if status_code not in (301, 302, 303, 307, 308) or not location:
        return False
    return urlparse(location).netloc == urlparse(test_url).netloc


def check_open_redirect(client, base_url, points):
    findings = []
    tested = set()
    candidates = []
    for point in points:
        if point.parameter.lower() in REDIRECT_PARAM_NAMES:
            candidates.append((point.url, point.parameter))
    parsed = urlparse(base_url)
    clean_base = parsed._replace(query="", fragment="").geturl()
    for name in REDIRECT_PARAM_NAMES[:6]:
        candidates.append((clean_base, name))
    for url, param in candidates:
        if (url, param) in tested:
            continue
        tested.add((url, param))
        response = client.get(url, params={param: REDIRECT_TEST_URL},
                              allow_redirects=False)
        if response is None:
            continue
        location = response.headers.get("Location", "")
        if is_open_redirect(response.status_code, location):
            findings.append(Finding(
                type="Open Redirect",
                severity="MEDIUM",
                url=url,
                parameter=param,
                payload=REDIRECT_TEST_URL,
                evidence="HTTP %d redirect to attacker-controlled host: %s"
                         % (response.status_code, location),
                remediation="Redirect only to an allow-list of local paths; "
                            "never reflect user input into Location.",
            ))
    return findings


def _body_signature(text):
    return hashlib.sha256((text or "").encode("utf-8", "ignore")).hexdigest()


def check_common_paths(client, base_url, wordlist_path=None):
    findings = []
    root = "{0.scheme}://{0.netloc}/".format(urlparse(base_url))
    # Baseline soft-404 signature so custom error pages are not flagged.
    probe = client.get(urljoin(root, "dark-webscan-not-found-7351"))
    soft404 = None
    if probe is not None and probe.status_code == 200:
        soft404 = _body_signature(probe.text)
    for path in load_wordlist(wordlist_path):
        if path in ("robots.txt", "sitemap.xml"):
            continue
        url = urljoin(root, path)
        response = client.get(url, allow_redirects=False)
        if response is None or response.status_code != 200:
            continue
        if soft404 and _body_signature(response.text) == soft404:
            continue
        severity = SENSITIVE_PATH_SEVERITY.get(path, "LOW")
        findings.append(Finding(
            type="Exposed Path: /%s" % path,
            severity=severity,
            url=url,
            evidence="HTTP 200, Content-Type %s, %d bytes (content not "
                     "stored in report)" % (
                         response.headers.get("Content-Type", "unknown"),
                         len(response.content or b"")),
            remediation="Remove /%s from the public web root or block "
                        "access to it at the server." % path,
        ))
    return findings


def check_tls(url, timeout=10):
    """Basic SSL/TLS check. Returns (info_dict, findings)."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return {}, [Finding(
            type="No TLS (Plain HTTP)",
            severity="MEDIUM",
            url=url,
            evidence="Target is served over plain HTTP",
            remediation="Serve the site over HTTPS with a valid certificate "
                        "and redirect HTTP to HTTPS.",
        )]
    host = parsed.hostname
    port = parsed.port or 443
    info = {}
    findings = []
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                info["TLS version"] = tls.version()
                cert = tls.getpeercert()
        not_after = cert.get("notAfter")
        if not_after:
            expiry = datetime.strptime(
                not_after, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc)
            days = (expiry - datetime.now(timezone.utc)).days
            info["Certificate expires"] = expiry.strftime("%Y-%m-%d")
            info["Days remaining"] = str(days)
            if days < 0:
                findings.append(Finding(
                    type="TLS Certificate Expired", severity="HIGH", url=url,
                    evidence="Certificate expired on %s"
                             % info["Certificate expires"],
                    remediation="Renew the TLS certificate immediately."))
            elif days < 30:
                findings.append(Finding(
                    type="TLS Certificate Expiring Soon", severity="LOW",
                    url=url,
                    evidence="Certificate expires in %d days" % days,
                    remediation="Renew the TLS certificate before it expires."))
        san = [value for kind, value in cert.get("subjectAltName", ())
               if kind == "DNS"]
        if san:
            info["Certificate names"] = ", ".join(san[:5])
        if info.get("TLS version") in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append(Finding(
                type="Outdated TLS Protocol", severity="MEDIUM", url=url,
                evidence="Negotiated protocol: %s" % info["TLS version"],
                remediation="Disable TLS 1.0/1.1 and enable TLS 1.2 or newer."))
    except ssl.SSLCertVerificationError as exc:
        findings.append(Finding(
            type="TLS Certificate Verification Failed", severity="HIGH",
            url=url, evidence=str(exc)[:160],
            remediation="Install a valid, trusted certificate matching the "
                        "hostname."))
    except (OSError, ssl.SSLError) as exc:
        findings.append(Finding(
            type="TLS Connection Problem", severity="LOW", url=url,
            evidence=str(exc)[:160],
            remediation="Check the TLS configuration on port %d." % port))
    return info, findings


def scan_recon(client, base_url, points, first_response=None,
               wordlist_path=None):
    """Return (fingerprint_dict, findings)."""
    findings = []
    info = {}
    if first_response is not None:
        info = fingerprint(first_response)
        if info:
            findings.append(Finding(
                type="Technology Fingerprint",
                severity="INFO",
                url=base_url,
                evidence="; ".join("%s: %s" % item for item in info.items()),
                remediation="Remove version banners (Server, X-Powered-By, "
                            "generator meta) where practical.",
            ))
    findings.extend(check_disclosure_files(client, base_url))
    findings.extend(check_open_redirect(client, base_url, points))
    findings.extend(check_common_paths(client, base_url, wordlist_path))
    tls_info, tls_findings = check_tls(base_url, timeout=client.timeout)
    info.update(tls_info)
    findings.extend(tls_findings)
    return info, findings
