"""Boxed ISF-style banner and branding for DARK-WEBSCAN."""

from . import __version__

DISCLAIMER = (
    "For authorized security testing only. Use only on systems you own "
    "or have explicit permission to test."
)

_WIDTH = 46

_FEATURES = [
    "SQL Injection",
    "XSS Detection",
    "Headers Audit",
    "Recon & Paths",
    "Open Redirect",
    "SSL / TLS Check",
    "Form Discovery",
    "JSON/HTML Report",
]


def _rows():
    """Banner rows as (segments, align); a segment is (text, color name)."""
    rows = [
        ([("D A R K   I B R A H I M", "red")], "center"),
        ([("DARK-WEBSCAN", "white")], "center"),
        ([("v%s  -  Website Vulnerability Scanner" % __version__, "cyan")], "center"),
        (None, "sep"),
        ([("Version  :  ", "cyan"), (__version__, "yellow")], "left"),
        ([("Author   :  ", "cyan"), ("DARK IBRAHIM", "yellow")], "left"),
        ([("GitHub   :  ", "cyan"), ("darkibrahim193-tech", "yellow")], "left"),
        ([("Telegram :  ", "cyan"), ("@Hunter_1B4H14", "yellow")], "left"),
        (None, "sep"),
    ]
    for index, feature in enumerate(_FEATURES, start=1):
        rows.append(
            ([("[%02d]  " % index, "yellow"), (feature, "cyan")], "left")
        )
    rows.append((None, "sep"))
    rows.append(
        ([("For authorized security testing only", "grey")], "center")
    )
    return rows


def _plain_row(segments, align):
    text = "".join(part for part, _color in segments)
    if align == "center":
        return text.center(_WIDTH)
    return ("  " + text).ljust(_WIDTH)


def banner_text():
    lines = ["╔" + "═" * _WIDTH + "╗"]
    for segments, align in _rows():
        if align == "sep":
            lines.append("╠" + "═" * _WIDTH + "╣")
        else:
            lines.append("║" + _plain_row(segments, align) + "║")
    lines.append("╚" + "═" * _WIDTH + "╝")
    lines.append("  " + DISCLAIMER)
    lines.append("")
    return "\n".join(lines)


def print_banner():
    import os
    import sys

    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        print(banner_text())
        return
    colors = {
        "red": "\033[1;31m",
        "cyan": "\033[1;36m",
        "yellow": "\033[1;33m",
        "white": "\033[1;37m",
        "grey": "\033[0;37m",
    }
    reset = "\033[0m"
    red = colors["red"]
    print(red + "╔" + "═" * _WIDTH + "╗" + reset)
    for segments, align in _rows():
        if align == "sep":
            print(red + "╠" + "═" * _WIDTH + "╣" + reset)
            continue
        text = "".join(part for part, _color in segments)
        if align == "center":
            pad = (_WIDTH - len(text)) // 2
            left_pad, right_pad = pad, _WIDTH - len(text) - pad
        else:
            left_pad = 2
            right_pad = _WIDTH - 2 - len(text)
        body = "".join(
            colors[color] + part + reset for part, color in segments
        )
        print(
            red + "║" + reset
            + " " * left_pad + body + " " * right_pad
            + red + "║" + reset
        )
    print(red + "╚" + "═" * _WIDTH + "╝" + reset)
    print("  " + DISCLAIMER)
    print()
