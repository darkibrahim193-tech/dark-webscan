"""DARK-WEBSCAN tests. Run with pytest or python -m unittest.

All network tests use a local lab server on 127.0.0.1 only.
"""

import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dark_webscan import __version__
from dark_webscan.banner import banner_text
from dark_webscan.cli import load_targets, main, normalize_url
from dark_webscan.core import crawler, headers_scanner, recon_scanner
from dark_webscan.core import sqli_scanner, xss_scanner
from dark_webscan.report.html_report import render_html
from dark_webscan.report.json_report import build_report
from dark_webscan.utils import payloads
from dark_webscan.utils.logger import Finding, ScanResult, mask_evidence

LONG_BODY = ("Welcome to the local lab application. " * 30)


class LabHandler(BaseHTTPRequestHandler):
    server_version = "LabServer/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "sessionid=labvalue123")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, params):
        parsed = urlparse(self.path)
        path = parsed.path
        flat = {k: v[0] for k, v in params.items()}
        if path == "/robots.txt":
            return self._send(200, "User-agent: *\nDisallow: /admin/\n")
        if path == "/.env":
            return self._send(200, "APP_ENV=lab\nAPP_DEBUG=true\n")
        if path not in ("/", "/search", "/page2"):
            return self._send(404, "Not found")
        for name in ("next", "url", "redirect"):
            if flat.get(name, "").startswith("https://example.com"):
                return self._send(302, "", {"Location": flat[name]})
        joined = " ".join(flat.values())
        if "'" in joined and "AND" not in joined:
            return self._send(
                200, "You have an error in your SQL syntax; check the "
                     "manual that corresponds to your MySQL server version")
        if "1'='2" in joined or "1=2" in joined or "'a'='b" in joined:
            return self._send(200, "No results found.")
        reflected = flat.get("q", "") + flat.get("name", "")
        page = (
            "<html><head><title>Lab</title>"
            "<meta name='generator' content='LabCMS 1.0'></head><body>"
            "<h1>Lab</h1><p>%s</p><div>%s</div>"
            "<form action='/search' method='post'>"
            "<input type='text' name='name' value='test'>"
            "<input type='submit' value='Go'></form>"
            "<a href='/page2'>Page 2</a>"
            "<script>document.getElementById('x').innerHTML = "
            "location.hash;</script>"
            "</body></html>" % (LONG_BODY, reflected))
        return self._send(200, page)

    def do_GET(self):
        self._handle(parse_qs(urlparse(self.path).query))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode()
        self._handle(parse_qs(body))


def start_lab():
    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:%d" % server.server_address[1]


class TestBrandingAndPayloads(unittest.TestCase):
    def test_version(self):
        self.assertEqual(__version__, "3.5.0")
        self.assertIn("3.5.0", banner_text())
        self.assertIn("DARK IBRAHIM", banner_text())
        self.assertIn("@Hunter_1B4H14", banner_text())

    def test_payloads_are_non_destructive(self):
        all_payloads = (
            payloads.SQLI_ERROR_PAYLOADS
            + [p for pair in payloads.SQLI_BOOLEAN_PAIRS for p in pair]
            + [p for _db, p in payloads.SQLI_TIME_PAYLOADS]
            + payloads.XSS_PAYLOADS)
        joined = " ".join(all_payloads).upper()
        for word in ("DROP", "DELETE", "INSERT", "UPDATE", "TRUNCATE",
                     "UNION SELECT"):
            self.assertNotIn(word, joined)


class TestHeaders(unittest.TestCase):
    def test_missing_headers(self):
        grades = headers_scanner.grade_headers({}, "https://example.com")
        self.assertTrue(all(g == "Missing" for g in grades.values()))

    def test_good_headers(self):
        grades = headers_scanner.grade_headers({
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=()",
        }, "https://example.com")
        self.assertTrue(all(g == "Good" for g in grades.values()))

    def test_weak_headers(self):
        grades = headers_scanner.grade_headers({
            "Content-Security-Policy": "default-src * 'unsafe-inline'",
            "Strict-Transport-Security": "max-age=100",
            "X-Frame-Options": "ALLOWALL",
        }, "https://example.com")
        self.assertEqual(grades["Content-Security-Policy"], "Weak")
        self.assertEqual(grades["Strict-Transport-Security"], "Weak")
        self.assertEqual(grades["X-Frame-Options"], "Weak")

    def test_cookie_flags(self):
        problems = headers_scanner.audit_cookies(
            ["sessionid=abc; Path=/",
             "safe=1; HttpOnly; Secure; SameSite=Lax"])
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0][0], "sessionid")
        self.assertEqual(set(problems[0][1]),
                         {"HttpOnly", "Secure", "SameSite"})


class TestSqliLogic(unittest.TestCase):
    def test_db_error_signatures(self):
        cases = {
            "MySQL": "You have an error in your SQL syntax; check the "
                     "manual that corresponds to your MySQL server version",
            "PostgreSQL": "PostgreSQL ERROR: syntax error at or near",
            "MSSQL": "Unclosed quotation mark after the character string",
            "Oracle": "ORA-00933: SQL command not properly ended",
            "SQLite": "sqlite3.OperationalError: unrecognized token",
        }
        for db, text in cases.items():
            hit = sqli_scanner.detect_db_error(text)
            self.assertIsNotNone(hit, db)
            self.assertEqual(hit[0], db)
        self.assertIsNone(sqli_scanner.detect_db_error("all good here"))

    def test_boolean_verdict(self):
        baseline = LONG_BODY + "result row one"
        true_text = LONG_BODY + "result row one"
        false_text = "No results."
        self.assertTrue(sqli_scanner.boolean_verdict(
            baseline, true_text, false_text))
        self.assertFalse(sqli_scanner.boolean_verdict(
            baseline, true_text, true_text))

    def test_time_verdict(self):
        self.assertTrue(sqli_scanner.time_verdict(0.2, 3.1))
        self.assertFalse(sqli_scanner.time_verdict(0.2, 0.4))
        self.assertFalse(sqli_scanner.time_verdict(2.9, 3.1))


class TestXssLogic(unittest.TestCase):
    def test_reflection_unescaped(self):
        payload = payloads.XSS_PAYLOADS[0]
        self.assertTrue(xss_scanner.is_reflected_unescaped(
            payload, "<div>%s</div>" % payload))
        self.assertFalse(xss_scanner.is_reflected_unescaped(
            payload, "<div>&lt;darkxss7351&gt;</div>"))

    def test_dom_sink_with_source(self):
        findings = xss_scanner.scan_dom(
            "<script>el.innerHTML = location.hash;</script>",
            "http://127.0.0.1/")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "MEDIUM")

    def test_dom_sink_without_source(self):
        findings = xss_scanner.scan_dom(
            "<script>eval(code);</script>", "http://127.0.0.1/")
        self.assertEqual(findings[0].severity, "LOW")


class TestCrawler(unittest.TestCase):
    def test_form_parsing(self):
        forms, links = crawler.parse_page(
            "<form action='/search' method='post'>"
            "<input name='name' value='x'><input type='submit'></form>"
            "<a href='/about'>About</a>")
        self.assertEqual(forms[0]["method"], "POST")
        self.assertIn("name", forms[0]["fields"])
        self.assertIn("/about", links)

    def test_same_domain_scope(self):
        self.assertTrue(crawler.same_domain(
            "http://127.0.0.1:8000/a", "http://127.0.0.1:8000/b"))
        self.assertFalse(crawler.same_domain(
            "http://127.0.0.1:8000/a", "http://example.com/b"))

    def test_points_from_url_and_forms(self):
        points = crawler.points_from_url("http://127.0.0.1/?id=1&q=x")
        self.assertEqual({p.parameter for p in points}, {"id", "q"})
        form_points = crawler.points_from_forms(
            "http://127.0.0.1/",
            [{"action": "/search", "method": "POST",
              "fields": {"name": "test"}}])
        self.assertEqual(form_points[0].method, "POST")
        self.assertEqual(form_points[0].parameter, "name")


class TestReconLogic(unittest.TestCase):
    def test_open_redirect_logic(self):
        self.assertTrue(recon_scanner.is_open_redirect(
            302, "https://example.com/dark-webscan-redirect-check"))
        self.assertFalse(recon_scanner.is_open_redirect(302, "/local"))
        self.assertFalse(recon_scanner.is_open_redirect(
            200, "https://example.com/"))

    def test_wordlist_loads(self):
        paths = recon_scanner.load_wordlist()
        self.assertIn(".env", paths)
        self.assertIn(".git/config", paths)

    def test_mask_evidence(self):
        masked = mask_evidence("token abcdefghijklmnopqrstuvwxyz0123456789 end")
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz0123456789", masked)


class TestReportsAndCli(unittest.TestCase):
    def _result(self):
        result = ScanResult(target="http://127.0.0.1/")
        result.findings.append(Finding(
            type="Reflected XSS", severity="HIGH",
            url="http://127.0.0.1/", parameter="q",
            payload="<darkxss7351>", evidence="reflected",
            remediation="Encode output."))
        return result

    def test_json_report(self):
        report = build_report([self._result()])
        self.assertEqual(report["version"], "3.5.0")
        self.assertEqual(
            report["targets"][0]["severity_counts"]["HIGH"], 1)
        json.dumps(report)

    def test_html_report_escapes(self):
        page = render_html([self._result()])
        self.assertIn("DARK-WEBSCAN", page)
        self.assertIn("&lt;darkxss7351&gt;", page)

    def test_normalize_url(self):
        self.assertEqual(normalize_url("example.com"),
                         "https://example.com")
        self.assertIsNone(normalize_url("ftp://example.com"))

    def test_bulk_file_parsing(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".txt", delete=False) as handle:
            handle.write("# comment\nhttp://127.0.0.1:1/\n\n"
                         "https://example.com\n")
            path = handle.name
        try:
            targets = load_targets(SimpleNamespace(
                url=None, list_file=path))
            self.assertEqual(len(targets), 2)
        finally:
            os.unlink(path)

    def test_authorization_gate_stops_on_no(self):
        code = main(["-u", "http://127.0.0.1:9/"],
                    input_fn=lambda prompt: "n")
        self.assertEqual(code, 2)

    def test_help(self):
        with self.assertRaises(SystemExit) as ctx:
            main(["--help"])
        self.assertEqual(ctx.exception.code, 0)


class TestEndToEndLocalLab(unittest.TestCase):
    def test_full_scan_against_local_lab(self):
        server, base = start_lab()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                output = os.path.join(tmp, "report.json")
                code = main([
                    "-u", base + "/?id=1&q=hello",
                    "--confirm", "--delay", "0", "--depth", "1",
                    "--output", output,
                ])
                self.assertEqual(code, 0)
                with open(output, encoding="utf-8") as handle:
                    report = json.load(handle)
            findings = report["targets"][0]["findings"]
            types = [f["type"] for f in findings]
            self.assertTrue(any("SQL Injection" in t for t in types), types)
            self.assertTrue(any("Reflected XSS" in t for t in types), types)
            self.assertTrue(any("Security Header" in t for t in types), types)
            self.assertTrue(any("Exposed Path: /.env" in t for t in types),
                            types)
            self.assertTrue(any("Open Redirect" in t for t in types), types)
            self.assertTrue(any("DOM XSS" in t for t in types), types)
            for finding in findings:
                self.assertNotIn("APP_DEBUG", finding["evidence"])
        finally:
            server.shutdown()


if __name__ == "__main__":
    unittest.main()
