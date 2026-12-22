"""
Shared HTTP / utility helpers for the combined XSS tool.
"""

from __future__ import annotations

import re
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

import requests
from bs4 import BeautifulSoup
from colorama import Fore, Style, init as colorama_init

from config import DEFAULT_TIMEOUT, DEFAULT_USER_AGENT, DEFAULT_RETRIES

colorama_init(autoreset=True)


def cprint(text: str, color: str = Fore.WHITE, bold: bool = False) -> None:
    prefix = Style.BRIGHT if bold else ""
    print(f"{prefix}{color}{text}{Style.RESET_ALL}")


def info(msg: str) -> None:
    cprint(f"[*] {msg}", Fore.CYAN)


def success(msg: str) -> None:
    cprint(f"[+] {msg}", Fore.GREEN)


def warning(msg: str) -> None:
    cprint(f"[-] {msg}", Fore.YELLOW)


def error(msg: str) -> None:
    cprint(f"[!] {msg}", Fore.RED)


class HttpClient:
    """Thin wrapper around requests with retry, UA, and response helpers."""

    def __init__(
        self,
        timeout: int = DEFAULT_TIMEOUT,
        retries: int = DEFAULT_RETRIES,
        user_agent: str = DEFAULT_USER_AGENT,
        cookies: Optional[Dict[str, str]] = None,
        headers: Optional[Dict[str, str]] = None,
        proxy: Optional[str] = None,
        verify_ssl: bool = True,
    ) -> None:
        self.session = requests.Session()
        self.timeout = timeout
        self.retries = retries
        self.session.headers.update({"User-Agent": user_agent})
        if cookies:
            self.session.cookies.update(cookies)
        if headers:
            self.session.headers.update(headers)
        if proxy:
            self.session.proxies.update({"http": proxy, "https": proxy})
        self.session.verify = verify_ssl

    def request(
        self,
        method: str,
        url: str,
        params: Optional[Dict[str, str]] = None,
        data: Optional[Dict[str, str]] = None,
        headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        allow_redirects: bool = True,
    ) -> Optional[requests.Response]:
        last_exc: Optional[Exception] = None
        for attempt in range(1, self.retries + 1):
            try:
                resp = self.session.request(
                    method=method.upper(),
                    url=url,
                    params=params,
                    data=data,
                    headers=headers,
                    cookies=cookies,
                    timeout=self.timeout,
                    allow_redirects=allow_redirects,
                )
                return resp
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                time.sleep(0.5 * attempt)
        error(f"Request failed after {self.retries} retries: {url} ({last_exc})")
        return None

    def get(self, url: str, **kwargs: Any) -> Optional[requests.Response]:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Optional[requests.Response]:
        return self.request("POST", url, **kwargs)


def build_injected_get_url(base_url: str, param: str, payload: str) -> str:
    """Inject a payload into a specific GET parameter, preserving others."""
    parsed = urllib.parse.urlparse(base_url)
    qs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    new_qs = [(p, payload if p == param else v) for p, v in qs]
    # If param missing, append it
    if not any(p == param for p, _ in new_qs):
        new_qs.append((param, payload))
    new_query = urllib.parse.urlencode(new_qs)
    return urllib.parse.urlunparse(
        (parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment)
    )


def build_injected_post_data(data: Dict[str, str], param: str, payload: str) -> Dict[str, str]:
    new_data = dict(data)
    new_data[param] = payload
    return new_data


def extract_forms(html: str, base_url: str) -> List[Dict[str, Any]]:
    """Extract all forms from HTML (Arjun/ParamSpider-style form discovery)."""
    soup = BeautifulSoup(html, "lxml")
    forms: List[Dict[str, Any]] = []
    for form in soup.find_all("form"):
        action = form.get("action") or base_url
        method = (form.get("method") or "GET").upper()
        # Resolve relative action
        action = urllib.parse.urljoin(base_url, action)
        inputs: List[Dict[str, str]] = []
        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name:
                continue
            value = inp.get("value") or ""
            inputs.append({"name": name, "value": value, "type": inp.get("type", "text")})
        forms.append({"action": action, "method": method, "inputs": inputs})
    return forms


def extract_links_and_params(html: str, base_url: str) -> List[Tuple[str, str, str]]:
    """
    Extract href/src/action URLs and their query parameters.
    Returns list of (url, param_name, param_value).
    """
    soup = BeautifulSoup(html, "lxml")
    found: List[Tuple[str, str, str]] = []
    tags = soup.find_all(["a", "form", "iframe", "script", "link"])
    for tag in tags:
        attr = "href" if tag.name in ("a", "link") else ("action" if tag.name == "form" else "src")
        url = tag.get(attr)
        if not url:
            continue
        url = urllib.parse.urljoin(base_url, url)
        parsed = urllib.parse.urlparse(url)
        for name, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
            found.append((url, name, value))
    return found


def find_reflection_contexts(body: str, payload: str) -> List[str]:
    """
    Heuristically detect in which context a payload is reflected.
    Returns list of context names.
    """
    contexts: List[str] = []
    escaped = re.escape(payload)

    # Inside a script tag / JS string
    if re.search(r"<script[^>]*>.*?" + escaped, body, re.DOTALL | re.IGNORECASE):
        contexts.append("javascript")
    # Inside an HTML attribute value
    if re.search(r"(?:on\w+|href|src|action)\s*=\s*[\"']?" + re.escape(payload[:10]), body, re.IGNORECASE):
        contexts.append("attribute")
    # Inside href/src URL
    if re.search(r"(?:href|src|action)\s*=\s*[\"']?" + escaped, body, re.IGNORECASE):
        contexts.append("url")
    # Inside SVG
    if "<svg" in body.lower() and payload.lower() in body.lower():
        contexts.append("svg")
    # Plain HTML reflection
    if payload in body:
        contexts.append("html")

    return contexts or ["html"]


def normalize_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    return parsed._replace(fragment="").geturl()
