"""HTML report export: dark theme, plain CSS, no JavaScript."""

import html
from datetime import datetime, timezone

from .. import __version__
from ..utils.logger import SEVERITIES

_CSS = """
body{background:#0a0e12;color:#d6deeb;font-family:Consolas,Menlo,monospace;
margin:0;padding:24px}
h1{color:#00ff9c;margin:0 0 4px}
.sub{color:#7fdbca;margin-bottom:20px}
.card{background:#11161d;border:1px solid #1f6f4a;border-radius:8px;
padding:16px;margin:16px 0}
table{border-collapse:collapse;width:100%}
th,td{border:1px solid #263238;padding:8px;text-align:left;vertical-align:top;
word-break:break-word}
th{background:#0d2818;color:#00ff9c}
.CRITICAL{color:#ff1744;font-weight:bold}.HIGH{color:#ff5252;font-weight:bold}
.MEDIUM{color:#ffb300;font-weight:bold}.LOW{color:#40c4ff;font-weight:bold}
.INFO{color:#69f0ae;font-weight:bold}
a{color:#40c4ff}
.footer{color:#78909c;margin-top:24px;font-size:13px}
"""


def _esc(value):
    return html.escape(str(value if value is not None else ""))


def render_html(results):
    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        "<title>DARK-WEBSCAN Report</title><style>%s</style></head><body>"
        % _CSS,
        "<h1>DARK-WEBSCAN v%s</h1>" % __version__,
        "<div class='sub'>Website Vulnerability Scanner by DARK IBRAHIM "
        "&middot; <a href='https://github.com/darkibrahim193-tech'>GitHub</a>"
        " &middot; Telegram @Hunter_1B4H14<br>Generated %s UTC</div>"
        % datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"),
    ]
    for result in results:
        counts = result.severity_counts()
        parts.append("<div class='card'><h2>Target: %s</h2>" % _esc(result.target))
        parts.append(
            "<p>Duration: %.2fs &middot; Pages crawled: %d &middot; "
            "Injection points: %d &middot; Requests: %d</p>" % (
                result.duration, result.pages_crawled,
                result.injection_points, result.requests_made))
        parts.append("<p>" + " &middot; ".join(
            "<span class='%s'>%s: %d</span>" % (s, s, counts[s])
            for s in SEVERITIES) + "</p>")
        if result.error:
            parts.append("<p>Error: %s</p>" % _esc(result.error))
        if result.header_grades:
            parts.append("<h3>Security Headers</h3><table><tr><th>Header</th>"
                         "<th>Grade</th></tr>")
            for name, grade in result.header_grades.items():
                parts.append("<tr><td>%s</td><td>%s</td></tr>"
                             % (_esc(name), _esc(grade)))
            parts.append("</table>")
        if result.fingerprint:
            parts.append("<h3>Fingerprint</h3><table>")
            for key, value in result.fingerprint.items():
                parts.append("<tr><td>%s</td><td>%s</td></tr>"
                             % (_esc(key), _esc(value)))
            parts.append("</table>")
        parts.append("<h3>Findings (%d)</h3>" % len(result.findings))
        if result.findings:
            parts.append(
                "<table><tr><th>Severity</th><th>Type</th><th>URL</th>"
                "<th>Parameter</th><th>Payload</th><th>Evidence</th>"
                "<th>Remediation</th></tr>")
            for f in result.findings:
                parts.append(
                    "<tr><td class='%s'>%s</td><td>%s</td><td>%s</td>"
                    "<td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                        f.severity, f.severity, _esc(f.type), _esc(f.url),
                        _esc(f.parameter), _esc(f.payload), _esc(f.evidence),
                        _esc(f.remediation)))
            parts.append("</table>")
        else:
            parts.append("<p>No findings.</p>")
        parts.append("</div>")
    parts.append(
        "<div class='footer'>DARK-WEBSCAN v%s &middot; DARK IBRAHIM "
        "&middot; For authorized security testing only.</div>"
        "</body></html>" % __version__)
    return "\n".join(parts)


def write_html_report(results, path):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(render_html(results))
    return path
