"""
Parameter discovery module.
Combines Arjun-style HTTP parameter mining with ParamSpider-style
JS/Wayback/grep parameter extraction.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Dict, List, Set

import requests
from bs4 import BeautifulSoup

from config import DEFAULT_TIMEOUT
from modules.utils import HttpClient, extract_forms, extract_links_and_params, normalize_url

COMMON_PARAMS = [
    "q", "s", "search", "query", "keyword", "term", "id", "page", "p",
    "name", "username", "email", "url", "redirect", "return", "next",
    "callback", "jsonp", "file", "path", "page", "view", "template",
    "lang", "locale", "callback", "output", "format", "callback",
]


def discover_parameters_from_wayback(target: str, client: HttpClient) -> List[Dict[str, str]]:
    """Query Wayback Machine CDX for archived URLs with parameters (ParamSpider style)."""
    found: List[Dict[str, str]] = []
    cdx_url = (
        "http://web.archive.org/cdx/search/cdx?"
        f"url={urllib.parse.quote(target, safe='')}/*&output=text&fl=original&"
        "collapse=urlkey&limit=5000&filter=urlkey:.*[?&].*"
    )
    resp = client.get(cdx_url)
    if not resp:
        return found
    for line in resp.text.splitlines():
        line = line.strip()
        if not line:
            continue
        parsed = urllib.parse.urlparse(line)
        for name, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
            found.append({"url": line, "parameter": name, "source": "wayback"})
    return found


def discover_parameters_from_js(target_html: str, base_url: str, client: HttpClient) -> List[Dict[str, str]]:
    """Extract parameters referenced inside inline JS and linked JS files (ParamSpider-style JS grep)."""
    found: List[Dict[str, str]] = []
    soup = BeautifulSoup(target_html, "lxml")

    for script in soup.find_all("script"):
        content = script.string or script.get_text() or ""
        src = script.get("src")
        if src:
            js_url = urllib.parse.urljoin(base_url, src)
            js_resp = client.get(js_url)
            if js_resp:
                content = js_resp.text
        for name in COMMON_PARAMS:
            if re.search(rf"{name}\s*[:=]", content) or re.search(rf"\.{name}\s*[:=]", content):
                found.append({"url": base_url, "parameter": name, "source": "js"})
    return found


def mine_http_parameters(url: str, client: HttpClient) -> List[Dict[str, str]]:
    """Arjun-style parameter mining: send common param names and detect response changes."""
    found: List[Dict[str, str]] = []
    parsed = urllib.parse.urlparse(url)
    base = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))

    base_resp = client.get(base)
    base_len = len(base_resp.text) if base_resp else 0

    for param in COMMON_PARAMS:
        test_url = f"{base}?{param}=test"
        resp = client.get(test_url)
        if not resp:
            continue
        diff = abs(len(resp.text) - base_len)
        if diff > 50:
            found.append({"url": test_url, "parameter": param, "source": "arjun", "diff": diff})
    return found


def extract_all_parameters(start_url: str, client: HttpClient, max_pages: int = 50) -> List[Dict[str, str]]:
    """Combined crawl: links, forms, JS, Wayback, and Arjun-style mining."""
    discovered: List[Dict[str, str]] = []
    seen_keys: Set[str] = set()

    def add(entry: Dict[str, str]) -> None:
        key = (entry.get("url", ""), entry.get("parameter", ""), entry.get("source", ""))
        if key not in seen_keys:
            seen_keys.add(key)
            discovered.append(entry)

    resp = client.get(start_url)
    if resp:
        for url, name, value in extract_links_and_params(resp.text, start_url):
            add({"url": url, "parameter": name, "value": value, "source": "crawl"})
        for form in extract_forms(resp.text, start_url):
            for inp in form["inputs"]:
                add({
                    "url": form["action"],
                    "parameter": inp["name"],
                    "value": inp["value"],
                    "source": "form",
                    "method": form["method"],
                })
        for js in discover_parameters_from_js(resp.text, start_url, client):
            add(js)

    for wb in discover_parameters_from_wayback(start_url, client):
        add(wb)

    for arj in mine_http_parameters(start_url, client):
        add(arj)

    return discovered


__all__ = [
    "discover_parameters_from_wayback",
    "discover_parameters_from_js",
    "mine_http_parameters",
    "extract_all_parameters",
    "COMMON_PARAMS",
]
