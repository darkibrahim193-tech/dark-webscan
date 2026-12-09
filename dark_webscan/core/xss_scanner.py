"""Cross-site scripting detection: reflected markers and DOM sink scan."""

import html
import re

from ..utils.logger import Finding
from ..utils.payloads import DOM_SINKS, DOM_SOURCES, XSS_MARKER, XSS_PAYLOADS

REMEDIATION = (
    "Encode output for its context (HTML, attribute, JavaScript) and "
    "validate input on the server side; deploy a strict "
    "Content-Security-Policy as a second layer."
)
DOM_REMEDIATION = (
    "Avoid dangerous DOM sinks with untrusted data; use textContent "
    "instead of innerHTML and never pass user input to eval or "
    "document.write."
)


def is_reflected_unescaped(payload, response_text):
    """True when the exact payload (with its special characters) is
    reflected and the HTML-escaped form is not what came back."""
    if not payload or not response_text:
        return False
    if payload not in response_text:
        return False
    escaped = html.escape(payload, quote=True)
    if escaped != payload and escaped in response_text \
            and response_text.count(payload) == 0:
        return False
    return True


def reflection_context(payload, response_text):
    index = response_text.find(payload)
    if index < 0:
        return "unknown"
    before = response_text[max(0, index - 300):index].lower()
    if before.rfind("<script") > before.rfind("</script"):
        return "JavaScript"
    if re.search(r"<[^>]*=\s*[\"'][^\"']*$", before):
        return "attribute"
    return "HTML"


def extract_inline_scripts(html_text):
    return re.findall(r"<script[^>]*>(.*?)</script>", html_text or "",
                      re.I | re.S)


def scan_dom(html_text, url):
    """Pattern-scan inline JavaScript for dangerous sinks and sources."""
    findings = []
    for script in extract_inline_scripts(html_text):
        sinks = [name for name, pattern in DOM_SINKS if pattern.search(script)]
        sources = [name for name, pattern in DOM_SOURCES
                   if pattern.search(script)]
        for sink in sinks:
            if sources:
                findings.append(Finding(
                    type="Potential DOM XSS (%s with %s)" % (sink, sources[0]),
                    severity="MEDIUM",
                    url=url,
                    evidence="Inline script uses %s together with user "
                             "input source %s" % (sink, sources[0]),
                    remediation=DOM_REMEDIATION,
                ))
            else:
                findings.append(Finding(
                    type="Dangerous DOM Sink: %s" % sink,
                    severity="LOW",
                    url=url,
                    evidence="Inline script uses %s" % sink,
                    remediation=DOM_REMEDIATION,
                ))
    return findings


def _send(client, point, value):
    if point.method == "POST":
        data = dict(point.data)
        data[point.parameter] = value
        return client.post(point.url, data=data)
    params = dict(point.params)
    params[point.parameter] = value
    return client.get(point.url, params=params)


def scan_point(client, point):
    findings = []
    for payload in XSS_PAYLOADS:
        response = _send(client, point, payload)
        if response is None:
            continue
        text = response.text or ""
        if XSS_MARKER in text and is_reflected_unescaped(payload, text):
            context = reflection_context(payload, text)
            findings.append(Finding(
                type="Reflected XSS",
                severity="HIGH",
                url=point.url,
                parameter=point.parameter,
                payload=payload,
                evidence="Marker payload reflected unescaped in %s context"
                         % context,
                remediation=REMEDIATION,
            ))
            break
    return findings


def scan_xss(client, points, pages=None, progress=None):
    findings = []
    for index, point in enumerate(points):
        findings.extend(scan_point(client, point))
        if progress:
            progress(index + 1, len(points))
    seen = set()
    for url, response in pages or []:
        for finding in scan_dom(response.text or "", url):
            key = (finding.type, finding.url)
            if key not in seen:
                seen.add(key)
                findings.append(finding)
    return findings
