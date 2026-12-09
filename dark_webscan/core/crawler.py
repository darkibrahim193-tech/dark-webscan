"""Same-domain crawler, form discovery and injection-point collection."""

from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, parse_qsl

try:
    from bs4 import BeautifulSoup
except ImportError:  # stdlib parser fallback keeps the tool running
    BeautifulSoup = None

SKIP_INPUT_TYPES = {"submit", "button", "image", "reset", "file", "hidden"}


@dataclass
class InjectionPoint:
    url: str
    method: str = "GET"
    parameter: str = ""
    params: dict = field(default_factory=dict)   # full GET parameter set
    data: dict = field(default_factory=dict)     # full POST field set
    source: str = "url"

    @property
    def original_value(self):
        if self.method == "POST":
            return self.data.get(self.parameter, "")
        return self.params.get(self.parameter, "")

    def key(self):
        return (self.method, self.url, self.parameter)


class _FormLinkParser(HTMLParser):
    """Stdlib fallback parser for forms and links."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.links = []
        self._current = None

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag == "form":
            self._current = {
                "action": attr.get("action", ""),
                "method": (attr.get("method") or "GET").upper(),
                "fields": {},
            }
        elif tag == "input" and self._current is not None:
            name = attr.get("name")
            itype = (attr.get("type") or "text").lower()
            if name and itype not in SKIP_INPUT_TYPES:
                self._current["fields"][name] = attr.get("value", "test")
        elif tag == "textarea" and self._current is not None:
            if attr.get("name"):
                self._current["fields"][attr["name"]] = "test"
        elif tag == "a" and attr.get("href"):
            self.links.append(attr["href"])

    def handle_endtag(self, tag):
        if tag == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None


def parse_page(html):
    """Return (forms, links). forms: list of {action, method, fields}."""
    if BeautifulSoup is not None:
        soup = BeautifulSoup(html or "", "html.parser")
        forms = []
        for form in soup.find_all("form"):
            fields = {}
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name")
                itype = (inp.get("type") or "text").lower()
                if name and itype not in SKIP_INPUT_TYPES:
                    fields[name] = inp.get("value") or "test"
            forms.append({
                "action": form.get("action", ""),
                "method": (form.get("method") or "GET").upper(),
                "fields": fields,
            })
        links = [a.get("href") for a in soup.find_all("a", href=True)]
        return forms, links
    parser = _FormLinkParser()
    try:
        parser.feed(html or "")
    except Exception:
        pass
    return parser.forms, parser.links


def same_domain(url_a, url_b):
    return urlparse(url_a).netloc.lower() == urlparse(url_b).netloc.lower()


def points_from_url(url):
    """Injection points from the query string of a URL."""
    parsed = urlparse(url)
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    base = parsed._replace(query="", fragment="").geturl()
    return [
        InjectionPoint(url=base, method="GET", parameter=name,
                       params=dict(params), source="url")
        for name in params
    ]


def points_from_forms(page_url, forms):
    points = []
    for form in forms:
        action = urljoin(page_url, form["action"] or page_url)
        action = urlparse(action)._replace(query="", fragment="").geturl()
        if not same_domain(page_url, action):
            continue
        for name in form["fields"]:
            if form["method"] == "POST":
                points.append(InjectionPoint(
                    url=action, method="POST", parameter=name,
                    data=dict(form["fields"]), source="form"))
            else:
                points.append(InjectionPoint(
                    url=action, method="GET", parameter=name,
                    params=dict(form["fields"]), source="form"))
    return points


def crawl(client, start_url, depth=1, max_pages=20):
    """Breadth-first same-domain crawl.

    Returns (pages, injection_points) where pages is a list of
    (url, response) tuples for every fetched page.
    """
    visited = set()
    queue = [(start_url, 0)]
    pages = []
    points = []
    seen_points = set()

    def add_points(new_points):
        for point in new_points:
            if point.key() not in seen_points:
                seen_points.add(point.key())
                points.append(point)

    add_points(points_from_url(start_url))

    while queue and len(pages) < max_pages:
        url, level = queue.pop(0)
        clean = urlparse(url)._replace(fragment="").geturl()
        if clean in visited or not same_domain(start_url, clean):
            continue
        visited.add(clean)
        response = client.get(clean)
        if response is None:
            continue
        pages.append((clean, response))
        content_type = response.headers.get("Content-Type", "")
        if "html" not in content_type and "<html" not in response.text[:500].lower():
            continue
        forms, links = parse_page(response.text)
        add_points(points_from_forms(clean, forms))
        if level < depth:
            for href in links:
                absolute = urljoin(clean, href)
                if urlparse(absolute).scheme in ("http", "https") \
                        and same_domain(start_url, absolute):
                    add_points(points_from_url(absolute))
                    queue.append((absolute, level + 1))
    return pages, points
