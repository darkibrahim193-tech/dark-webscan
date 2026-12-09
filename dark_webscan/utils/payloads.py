"""Safe, non-destructive detection payloads and signatures.

Every payload here is detection-only: it asks the application a
true/false question, triggers a database error message, or asks the
database to wait. Nothing modifies, extracts or deletes data.
"""

import re

# --- SQL injection -------------------------------------------------------

SQLI_ERROR_PAYLOADS = ["'", '"', "')", "';", "'\""]

# (database name, compiled signature)
DB_ERROR_SIGNATURES = [
    ("MySQL", re.compile(
        r"SQL syntax.*MySQL|Warning.*mysql_|MySqlException|"
        r"valid MySQL result|check the manual that corresponds to your "
        r"(MySQL|MariaDB) server version", re.I)),
    ("PostgreSQL", re.compile(
        r"PostgreSQL.*ERROR|pg_query\(\)|PSQLException|"
        r"syntax error at or near", re.I)),
    ("MSSQL", re.compile(
        r"Microsoft SQL Server|ODBC SQL Server Driver|"
        r"Unclosed quotation mark after the character string|"
        r"Incorrect syntax near", re.I)),
    ("Oracle", re.compile(r"ORA-\d{5}|Oracle error|quoted string not properly terminated", re.I)),
    ("SQLite", re.compile(
        r"SQLite/JDBCDriver|SQLite\.Exception|sqlite3\.OperationalError|"
        r"unrecognized token|near \".*\": syntax error", re.I)),
    ("Generic SQL", re.compile(
        r"SQLSTATE\[|syntax error.*SQL|database error|"
        r"quoted string not properly terminated", re.I)),
]

# (true payload suffix, false payload suffix) appended to the original value
SQLI_BOOLEAN_PAIRS = [
    ("' AND '1'='1", "' AND '1'='2"),
    (" AND 1=1", " AND 1=2"),
    ("' AND 'a'='a", "' AND 'a'='b"),
]

# Time-based: ask the database to wait ~3 seconds.
SQLI_TIME_PAYLOADS = [
    ("MySQL", "' AND SLEEP(3)-- -"),
    ("PostgreSQL", "'; SELECT pg_sleep(3)-- -"),
    ("MSSQL", "'; WAITFOR DELAY '0:0:3'-- -"),
]
SQLI_TIME_DELAY = 3

# --- XSS -----------------------------------------------------------------

XSS_MARKER = "darkxss7351"

# Context-aware reflected payloads. The marker is unique so reflection
# can be matched exactly, and the surrounding characters must survive
# unescaped for a finding to be raised.
XSS_PAYLOADS = [
    # HTML context
    "<%s>" % XSS_MARKER,
    # Attribute breakout context
    '"><%s>' % XSS_MARKER,
    "'><%s>" % XSS_MARKER,
    # JavaScript string context
    "';%s;//" % XSS_MARKER,
    '";%s;//' % XSS_MARKER,
]

DOM_SINKS = [
    ("innerHTML", re.compile(r"\.innerHTML\s*=")),
    ("outerHTML", re.compile(r"\.outerHTML\s*=")),
    ("document.write", re.compile(r"document\.write\s*\(")),
    ("eval", re.compile(r"\beval\s*\(")),
    ("insertAdjacentHTML", re.compile(r"insertAdjacentHTML\s*\(")),
]

DOM_SOURCES = [
    ("location.hash", re.compile(r"location\.hash")),
    ("location.search", re.compile(r"location\.search")),
    ("document.URL", re.compile(r"document\.URL")),
    ("document.referrer", re.compile(r"document\.referrer")),
    ("window.name", re.compile(r"window\.name")),
]

# --- Recon ---------------------------------------------------------------

REDIRECT_PARAM_NAMES = [
    "next", "url", "redirect", "redirect_url", "return", "return_url",
    "goto", "dest", "destination", "continue", "target", "redir",
    "callback", "forward", "location",
]
REDIRECT_TEST_URL = "https://example.com/dark-webscan-redirect-check"

COMMON_PATHS = [
    ".env", ".git/config", ".git/HEAD", "backup.zip", "backup.sql",
    "config.php", "config.php.bak", "wp-config.php", "database.sql",
    "db.sql", "dump.sql", ".svn/entries", "phpinfo.php", "info.php",
    "admin/", "administrator/", "login.php", "robots.txt", "sitemap.xml",
    ".htaccess", "web.config", "composer.json", "package.json",
    "server-status", ".DS_Store", "backup.tar.gz", "site.zip",
    "config.json", "settings.py", ".aws/credentials",
]

SENSITIVE_PATH_SEVERITY = {
    ".env": "CRITICAL",
    ".git/config": "CRITICAL",
    ".aws/credentials": "CRITICAL",
    "backup.zip": "HIGH",
    "backup.sql": "HIGH",
    "database.sql": "HIGH",
    "db.sql": "HIGH",
    "dump.sql": "HIGH",
    "backup.tar.gz": "HIGH",
    "site.zip": "HIGH",
    "config.php.bak": "HIGH",
    "wp-config.php": "MEDIUM",
    "phpinfo.php": "MEDIUM",
    "info.php": "MEDIUM",
    ".svn/entries": "MEDIUM",
    ".git/HEAD": "MEDIUM",
}
