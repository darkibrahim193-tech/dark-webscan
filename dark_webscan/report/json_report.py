"""JSON report export."""

import json
from datetime import datetime, timezone

from .. import __version__


def build_report(results):
    return {
        "tool": "DARK-WEBSCAN",
        "version": __version__,
        "developer": "DARK IBRAHIM",
        "github": "https://github.com/darkibrahim193-tech",
        "telegram": "@Hunter_1B4H14",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "targets": [r.to_dict() for r in results],
    }


def write_json_report(results, path):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(build_report(results), handle, indent=2)
    return path
