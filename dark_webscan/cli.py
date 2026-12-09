"""DARK-WEBSCAN command line interface."""

import argparse
import os
import sys
import time
from urllib.parse import urlparse

from . import __version__
from .banner import DISCLAIMER, print_banner
from .core import crawler, headers_scanner, recon_scanner, sqli_scanner
from .core import xss_scanner
from .report.html_report import write_html_report
from .report.json_report import write_json_report
from .utils.http_client import HttpClient
from .utils.logger import SEVERITIES, ScanResult, format_finding, log

try:
    from rich.console import Console
    from rich.progress import Progress
    from rich.table import Table
    _console = Console()
except ImportError:
    _console = None
    Progress = None
    Table = None


def build_parser():
    parser = argparse.ArgumentParser(
        prog="dark-webscan",
        description="DARK-WEBSCAN v%s - Website Vulnerability Scanner "
                    "by DARK IBRAHIM" % __version__)
    parser.add_argument("-u", "--url", help="target URL, e.g. https://example.com/page?id=1")
    parser.add_argument("-l", "--list", dest="list_file",
                        help="file with one target URL per line (bulk scan)")
    parser.add_argument("--sqli-only", action="store_true",
                        help="run SQL injection checks only")
    parser.add_argument("--xss-only", action="store_true",
                        help="run XSS checks only")
    parser.add_argument("--headers-only", action="store_true",
                        help="run security headers audit only")
    parser.add_argument("--depth", type=int, default=1,
                        help="crawl depth (default: 1)")
    parser.add_argument("--delay", type=float, default=0.5,
                        help="delay between requests in seconds (default: 0.5)")
    parser.add_argument("--timeout", type=float, default=10,
                        help="request timeout in seconds (default: 10)")
    parser.add_argument("--max-params", type=int, default=20,
                        help="maximum injection points to test (default: 20)")
    parser.add_argument("--proxy",
                        help="proxy URL, e.g. http://127.0.0.1:8080 (Burp Suite)")
    parser.add_argument("--wordlist",
                        help="custom common-paths wordlist file")
    parser.add_argument("--output",
                        help="report file: .json or .html")
    parser.add_argument("--confirm", action="store_true",
                        help="confirm you are authorized to test the target(s)")
    parser.add_argument("--version", action="version",
                        version="DARK-WEBSCAN v%s" % __version__)
    return parser


def normalize_url(url):
    url = url.strip()
    if not url:
        return None
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return url


def load_targets(args):
    targets = []
    if args.url:
        targets.append(args.url)
    if args.list_file:
        with open(args.list_file, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)
    normalized = []
    for target in targets:
        url = normalize_url(target)
        if url:
            normalized.append(url)
        else:
            print("[!] Skipping invalid URL: %s" % target)
    return normalized


def confirm_authorization(args, targets, input_fn=input):
    if args.confirm:
        return True
    print(DISCLAIMER)
    for target in targets:
        print("  Target: %s" % target)
    answer = input_fn(
        "Do you own these target(s) or have explicit permission to test "
        "them? [y/N]: ").strip().lower()
    return answer in ("y", "yes")


def _progress_printer(label):
    def _print(done, total):
        if total:
            bar = "#" * int(30 * done / total)
            sys.stdout.write("\r[%s] |%-30s| %d/%d" % (label, bar, done, total))
            sys.stdout.flush()
            if done == total:
                sys.stdout.write("\n")
    return _print


def scan_target(client, url, args):
    result = ScanResult(target=url)
    started = time.time()
    requests_before = client.requests_made
    only = args.sqli_only or args.xss_only or args.headers_only

    log("Crawling %s (depth %d) ..." % (url, args.depth))
    pages, points = crawler.crawl(client, url, depth=args.depth)
    result.pages_crawled = len(pages)
    points = points[:args.max_params]
    result.injection_points = len(points)
    if not pages:
        result.error = "Target did not answer any request."
        result.duration = time.time() - started
        return result
    first_response = pages[0][1]
    log("Pages crawled: %d | Injection points: %d"
        % (len(pages), len(points)))

    if not only or args.headers_only:
        log("Auditing security headers ...")
        grades, findings = headers_scanner.scan_headers(first_response, url)
        result.header_grades = grades
        result.findings.extend(findings)

    if not only or args.sqli_only:
        log("Testing SQL injection ...")
        result.findings.extend(sqli_scanner.scan_sqli(
            client, points, progress=_progress_printer("SQLi")))

    if not only or args.xss_only:
        log("Testing cross-site scripting ...")
        result.findings.extend(xss_scanner.scan_xss(
            client, points, pages=pages,
            progress=_progress_printer("XSS")))

    if not only:
        log("Running recon checks ...")
        info, findings = recon_scanner.scan_recon(
            client, url, points, first_response=first_response,
            wordlist_path=args.wordlist)
        result.fingerprint = info
        result.findings.extend(findings)

    order = {name: index for index, name in enumerate(SEVERITIES)}
    result.findings.sort(key=lambda f: order[f.severity])
    result.requests_made = client.requests_made - requests_before
    result.duration = time.time() - started
    return result


def print_results(results):
    for result in results:
        print("\n" + "=" * 70)
        print("TARGET: %s" % result.target)
        print("=" * 70)
        if result.error:
            print("[!] %s" % result.error)
        for finding in result.findings:
            print(format_finding(finding))
            print("-" * 70)
        counts = result.severity_counts()
        if _console is not None and Table is not None:
            table = Table(title="Scan Summary - %s" % result.target)
            table.add_column("Severity")
            table.add_column("Count", justify="right")
            for severity in SEVERITIES:
                table.add_row(severity, str(counts[severity]))
            table.add_row("TOTAL", str(len(result.findings)))
            table.add_row("Duration", "%.2fs" % result.duration)
            _console.print(table)
        else:
            print("SUMMARY for %s" % result.target)
            for severity in SEVERITIES:
                print("  [%-8s] %d" % (severity, counts[severity]))
            print("  TOTAL findings : %d" % len(result.findings))
            print("  Scan duration  : %.2fs" % result.duration)


def main(argv=None, input_fn=input):
    parser = build_parser()
    args = parser.parse_args(argv)
    print_banner()
    if not args.url and not args.list_file:
        parser.print_help()
        return 2
    try:
        targets = load_targets(args)
    except OSError as exc:
        print("[!] Cannot read target list: %s" % exc)
        return 2
    if not targets:
        print("[!] No valid target URL given.")
        return 2
    if not confirm_authorization(args, targets, input_fn=input_fn):
        print("[!] Authorization not confirmed. Scan cancelled.")
        return 2

    client = HttpClient(delay=args.delay, timeout=args.timeout,
                        proxy=args.proxy)
    results = [scan_target(client, target, args) for target in targets]
    print_results(results)

    if args.output:
        ext = os.path.splitext(args.output)[1].lower()
        if ext == ".json":
            write_json_report(results, args.output)
        elif ext in (".html", ".htm"):
            write_html_report(results, args.output)
        else:
            print("[!] Output must end with .json or .html")
            return 2
        log("Report saved: %s" % args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
