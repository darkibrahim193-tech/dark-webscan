"""Security headers audit with Missing / Weak / Good grading."""

import re

from ..utils.logger import Finding

REMEDIATION = {
    "Content-Security-Policy":
        "Add a strict Content-Security-Policy, e.g. default-src 'self'; "
        "script-src 'self'; object-src 'none'; frame-ancestors 'none'.",
    "Strict-Transport-Security":
        "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
    "X-Frame-Options":
        "Add X-Frame-Options: DENY (or SAMEORIGIN) to block clickjacking.",
    "X-Content-Type-Options":
        "Add X-Content-Type-Options: nosniff.",
    "Referrer-Policy":
        "Add Referrer-Policy: strict-origin-when-cross-origin.",
    "Permissions-Policy":
        "Add a Permissions-Policy disabling unused features, e.g. "
        "camera=(), microphone=(), geolocation=().",
    "Set-Cookie":
        "Set HttpOnly, Secure and SameSite=Lax (or Strict) on every cookie.",
}


def _grade_csp(value):
    if value is None:
        return "Missing"
    low = value.lower()
    if "unsafe-inline" in low or "unsafe-eval" in low or \
            re.search(r"(default-src|script-src)\s+[^;]*\*", low):
        return "Weak"
    return "Good"


def _grade_hsts(value, is_https):
    if value is None:
        return "Missing" if is_https else "Missing"
    match = re.search(r"max-age=(\d+)", value)
    if not match or int(match.group(1)) < 31536000:
        return "Weak"
    return "Good"


def _grade_xfo(value):
    if value is None:
        return "Missing"
    if value.strip().upper() in ("DENY", "SAMEORIGIN"):
        return "Good"
    return "Weak"


def _grade_xcto(value):
    if value is None:
        return "Missing"
    return "Good" if value.strip().lower() == "nosniff" else "Weak"


def _grade_referrer(value):
    if value is None:
        return "Missing"
    if value.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
        return "Weak"
    return "Good"


def _grade_permissions(value):
    if value is None:
        return "Missing"
    if "*" in value:
        return "Weak"
    return "Good"


GRADERS = {
    "Content-Security-Policy": _grade_csp,
    "X-Frame-Options": _grade_xfo,
    "X-Content-Type-Options": _grade_xcto,
    "Referrer-Policy": _grade_referrer,
    "Permissions-Policy": _grade_permissions,
}

SEVERITY_BY_GRADE = {"Missing": "MEDIUM", "Weak": "LOW"}


def grade_headers(headers, url=""):
    """Grade a headers mapping (case-insensitive). Returns {name: grade}."""
    lowered = {k.lower(): v for k, v in dict(headers).items()}
    grades = {}
    for name, grader in GRADERS.items():
        grades[name] = grader(lowered.get(name.lower()))
    grades["Strict-Transport-Security"] = _grade_hsts(
        lowered.get("strict-transport-security"), url.startswith("https"))
    return grades


def audit_cookies(set_cookie_values):
    """Return list of (cookie_name, [missing flags]) for weak cookies."""
    problems = []
    for raw in set_cookie_values or []:
        name = raw.split("=", 1)[0].strip() if "=" in raw else "cookie"
        low = raw.lower()
        missing = []
        if "httponly" not in low:
            missing.append("HttpOnly")
        if "secure" not in low:
            missing.append("Secure")
        if "samesite" not in low:
            missing.append("SameSite")
        if missing:
            problems.append((name, missing))
    return problems


def scan_headers(response, url):
    """Return (grades, findings) for one HTTP response."""
    grades = grade_headers(response.headers, url)
    findings = []
    for name, grade in grades.items():
        if grade == "Good":
            continue
        findings.append(Finding(
            type="Security Header %s: %s" % (grade, name),
            severity=SEVERITY_BY_GRADE[grade],
            url=url,
            evidence="%s header is %s" % (name, grade.lower()),
            remediation=REMEDIATION[name],
        ))
    raw_cookies = []
    if hasattr(response, "raw") and response.raw is not None:
        try:
            raw_cookies = response.raw.headers.getlist("Set-Cookie")
        except Exception:
            raw_cookies = []
    if not raw_cookies and response.headers.get("Set-Cookie"):
        raw_cookies = [response.headers["Set-Cookie"]]
    for name, missing in audit_cookies(raw_cookies):
        findings.append(Finding(
            type="Cookie Missing Security Flags",
            severity="LOW",
            url=url,
            parameter=name,
            evidence="Cookie '%s' missing flags: %s" % (name, ", ".join(missing)),
            remediation=REMEDIATION["Set-Cookie"],
        ))
    return grades, findings
