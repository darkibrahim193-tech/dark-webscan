"""Finding model, severity handling and console output helpers."""

from dataclasses import dataclass, field, asdict

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

_SEVERITY_COLORS = {
    "CRITICAL": "\033[1;31m",
    "HIGH": "\033[31m",
    "MEDIUM": "\033[33m",
    "LOW": "\033[36m",
    "INFO": "\033[32m",
}
_RESET = "\033[0m"


def mask_evidence(text, limit=200):
    """Truncate evidence and mask long token-like strings."""
    if not text:
        return ""
    text = " ".join(str(text).split())
    words = []
    for word in text.split(" "):
        if len(word) > 24 and any(c.isdigit() for c in word):
            word = word[:6] + "***" + word[-2:]
        words.append(word)
    text = " ".join(words)
    if len(text) > limit:
        text = text[:limit] + "..."
    return text


@dataclass
class Finding:
    type: str
    severity: str
    url: str
    parameter: str = ""
    payload: str = ""
    evidence: str = ""
    remediation: str = ""

    def __post_init__(self):
        self.severity = self.severity.upper()
        if self.severity not in SEVERITIES:
            self.severity = "INFO"
        self.evidence = mask_evidence(self.evidence)

    def to_dict(self):
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    findings: list = field(default_factory=list)
    duration: float = 0.0
    pages_crawled: int = 0
    injection_points: int = 0
    requests_made: int = 0
    header_grades: dict = field(default_factory=dict)
    fingerprint: dict = field(default_factory=dict)
    error: str = ""

    def severity_counts(self):
        counts = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    def to_dict(self):
        return {
            "target": self.target,
            "duration_seconds": round(self.duration, 2),
            "pages_crawled": self.pages_crawled,
            "injection_points": self.injection_points,
            "requests_made": self.requests_made,
            "header_grades": self.header_grades,
            "fingerprint": self.fingerprint,
            "error": self.error,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
        }


def format_finding(finding, color=True):
    tag = "[%s]" % finding.severity
    if color:
        tag = _SEVERITY_COLORS.get(finding.severity, "") + tag + _RESET
    lines = ["%s %s" % (tag, finding.type)]
    lines.append("    URL       : %s" % finding.url)
    if finding.parameter:
        lines.append("    Parameter : %s" % finding.parameter)
    if finding.payload:
        lines.append("    Payload   : %s" % finding.payload)
    if finding.evidence:
        lines.append("    Evidence  : %s" % finding.evidence)
    if finding.remediation:
        lines.append("    Fix       : %s" % finding.remediation)
    return "\n".join(lines)


def log(message):
    print("[*] %s" % message)
