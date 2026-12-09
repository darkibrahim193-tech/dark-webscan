"""HTTP client with rate limiting, retries, UA rotation and proxy support."""

import itertools
import time

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

USER_AGENTS = [
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    "Mozilla/5.0 (Linux; Android 13; Mobile) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36",
]


class HttpClient:
    """Thin wrapper around requests.Session.

    - delay: seconds to wait between requests (rate limiting)
    - timeout: per-request timeout in seconds
    - retries: extra attempts on connection errors
    - proxy: optional proxy URL, e.g. http://127.0.0.1:8080 (Burp Suite)
    """

    def __init__(self, delay=0.5, timeout=10, retries=2, proxy=None):
        self.delay = max(0.0, delay)
        self.timeout = timeout
        self.retries = max(0, retries)
        self.session = requests.Session()
        if proxy:
            self.session.proxies.update({"http": proxy, "https": proxy})
        self._uas = itertools.cycle(USER_AGENTS)
        self._last_request_at = 0.0
        self.requests_made = 0

    def _throttle(self):
        if self.delay <= 0:
            return
        wait = self.delay - (time.time() - self._last_request_at)
        if wait > 0:
            time.sleep(wait)

    def request(self, method, url, params=None, data=None,
                allow_redirects=True):
        """Return a requests.Response, or None if every attempt failed."""
        last_error = None
        for _attempt in range(self.retries + 1):
            self._throttle()
            headers = {"User-Agent": next(self._uas)}
            started = time.time()
            try:
                response = self.session.request(
                    method, url, params=params, data=data, headers=headers,
                    timeout=self.timeout, verify=False,
                    allow_redirects=allow_redirects,
                )
                response.elapsed_seconds = time.time() - started
                self.requests_made += 1
                self._last_request_at = time.time()
                return response
            except requests.RequestException as exc:
                last_error = exc
                self._last_request_at = time.time()
                time.sleep(0.3)
        self.last_error = last_error
        return None

    def get(self, url, params=None, allow_redirects=True):
        return self.request("GET", url, params=params,
                            allow_redirects=allow_redirects)

    def post(self, url, data=None, allow_redirects=True):
        return self.request("POST", url, data=data,
                            allow_redirects=allow_redirects)
