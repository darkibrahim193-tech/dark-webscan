"""SQL injection detection: error-based, boolean blind, time-based.

Detection only. Payloads never extract, modify or delete data.
"""

import difflib

from ..utils.logger import Finding
from ..utils.payloads import (
    DB_ERROR_SIGNATURES, SQLI_BOOLEAN_PAIRS, SQLI_ERROR_PAYLOADS,
    SQLI_TIME_PAYLOADS,
)

REMEDIATION = (
    "Use parameterized queries / prepared statements for every database "
    "call and validate input types on the server side."
)


def detect_db_error(text):
    """Return (database_name, matched_snippet) or None."""
    if not text:
        return None
    for name, pattern in DB_ERROR_SIGNATURES:
        match = pattern.search(text)
        if match:
            start = max(0, match.start() - 20)
            return name, text[start:match.end() + 40]
    return None


def similarity(a, b):
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a, b).ratio()


def boolean_verdict(baseline, true_text, false_text):
    """True when the TRUE response matches baseline and FALSE differs."""
    true_sim = similarity(baseline, true_text)
    false_sim = similarity(baseline, false_text)
    true_false_sim = similarity(true_text, false_text)
    return true_sim >= 0.90 and false_sim <= 0.85 and true_false_sim <= 0.90


def time_verdict(baseline_seconds, payload_seconds, expected_delay=3):
    return payload_seconds >= expected_delay - 0.5 and \
        payload_seconds >= baseline_seconds + expected_delay - 1.0


def _send(client, point, value):
    if point.method == "POST":
        data = dict(point.data)
        data[point.parameter] = value
        return client.post(point.url, data=data)
    params = dict(point.params)
    params[point.parameter] = value
    return client.get(point.url, params=params)


def scan_point(client, point):
    """Run all SQLi checks against one injection point."""
    findings = []
    original = point.original_value or "1"
    baseline = _send(client, point, original)
    if baseline is None:
        return findings
    baseline_text = baseline.text or ""
    baseline_error = detect_db_error(baseline_text)

    # Error-based
    for payload in SQLI_ERROR_PAYLOADS:
        response = _send(client, point, original + payload)
        if response is None:
            continue
        hit = detect_db_error(response.text or "")
        if hit and not baseline_error:
            db_name, snippet = hit
            findings.append(Finding(
                type="SQL Injection (Error-Based)",
                severity="CRITICAL",
                url=point.url,
                parameter=point.parameter,
                payload=original + payload,
                evidence="%s error signature: %s" % (db_name, snippet),
                remediation=REMEDIATION,
            ))
            break

    # Boolean-based blind
    for true_suffix, false_suffix in SQLI_BOOLEAN_PAIRS:
        true_resp = _send(client, point, original + true_suffix)
        false_resp = _send(client, point, original + false_suffix)
        if true_resp is None or false_resp is None:
            continue
        if boolean_verdict(baseline_text, true_resp.text or "",
                           false_resp.text or ""):
            findings.append(Finding(
                type="SQL Injection (Boolean-Based Blind)",
                severity="HIGH",
                url=point.url,
                parameter=point.parameter,
                payload=original + true_suffix + "  /  " + original + false_suffix,
                evidence="TRUE condition matched baseline (%.2f similarity), "
                         "FALSE condition differed (%.2f similarity)" % (
                             similarity(baseline_text, true_resp.text or ""),
                             similarity(baseline_text, false_resp.text or "")),
                remediation=REMEDIATION,
            ))
            break

    # Time-based blind (skip when a faster method already confirmed)
    if not findings:
        baseline_time = getattr(baseline, "elapsed_seconds", 0.0)
        for db_name, payload in SQLI_TIME_PAYLOADS:
            response = _send(client, point, original + payload)
            if response is None:
                continue
            elapsed = getattr(response, "elapsed_seconds", 0.0)
            if time_verdict(baseline_time, elapsed):
                findings.append(Finding(
                    type="SQL Injection (Time-Based Blind)",
                    severity="HIGH",
                    url=point.url,
                    parameter=point.parameter,
                    payload=original + payload,
                    evidence="%s delay payload answered in %.2fs against a "
                             "%.2fs baseline" % (db_name, elapsed, baseline_time),
                    remediation=REMEDIATION,
                ))
                break
    return findings


def scan_sqli(client, points, progress=None):
    findings = []
    for index, point in enumerate(points):
        findings.extend(scan_point(client, point))
        if progress:
            progress(index + 1, len(points))
    return findings
