"""
Reflected / stored XSS scanner.
Merges detection techniques from XSStrike (context analysis, intelligent
payloads), dalfox (DOM/static/reflected analysis), kxss (form/parameter
crawling) and xsser (GET/POST/header/cookie injection, WAF bypass).
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any, Dict, List, Optional

from config import (
    CONTEXT_ATTRIBUTE,
    CONTEXT_CSS,
    CONTEXT_HTML,
    CONTEXT_JS,
    CONTEXT_SVG,
    CONTEXT_URL,
    INJECTION_COOKIE,
    INJECTION_GET,
    INJECTION_HEADER,
    INJECTION_PATH,
    INJECTION_POST,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    XSS_CONFIRMATION_PATTERNS,
)
from modules.utils import (
    build_injected_get_url,
    build_injected_post_data,
    cprint,
    error,
    find_reflection_contexts,
    info,
    success,
    warning,
)
from payloads import ALL_PAYLOADS, REFLECTION_TEST_PAYLOADS

try:
    from colorama import Fore, Style
except Exception:  # pragma: no cover
    class Fore:
        GREEN = ""
        RED = ""
        YELLOW = ""
        CYAN = ""
        WHITE = ""
    class Style:
        RESET_ALL = ""
        BRIGHT = ""


class XSSScanner:
    def __init__(self, client, threads: int = 10, oob_callback: Optional[str] = None):
        self.client = client
        self.threads = threads
        self.oob_callback = oob_callback
        self.findings: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------ #
    # Core detection
    # ------------------------------------------------------------------ #
    def _is_reflected(self, body: str, payload: str) -> bool:
        return payload in body

    def _is_executed(self, body: str, payload: str) -> bool:
        for pat in XSS_CONFIRMATION_PATTERNS:
            if re.search(pat, body, re.DOTALL | re.IGNORECASE):
                return True
        return False

    def _score_severity(self, context: str, executed: bool, oob: bool) -> str:
        if oob:
            return SEVERITY_HIGH
        if executed:
            return SEVERITY_HIGH
        if context in (CONTEXT_JS, CONTEXT_ATTRIBUTE, CONTEXT_SVG):
            return SEVERITY_HIGH
        if context in (CONTEXT_URL, CONTEXT_CSS):
            return SEVERITY_MEDIUM
        return SEVERITY_MEDIUM

    def _record(self, **kwargs: Any) -> Dict[str, Any]:
        finding = {
            "type": "Reflected XSS",
            "severity": SEVERITY_MEDIUM,
            "url": "",
            "method": "GET",
            "parameter": "",
            "payload": "",
            "context": "html",
            "executed": False,
            "oob": False,
            "evidence": "",
        }
        finding.update(kwargs)
        self.findings.append(finding)
        return finding

    # ------------------------------------------------------------------ #
    # Injection point testing
    # ------------------------------------------------------------------ #
    def test_get_parameter(self, url: str, param: str) -> None:
        info(f"Testing GET parameter {param} on {url}")
        for payload in REFLECTION_TEST_PAYLOADS:
            test_url = build_injected_get_url(url, param, payload)
            resp = self.client.get(test_url)
            if not resp:
                continue
            body = resp.text
            if self._is_reflected(body, payload):
                contexts = find_reflection_contexts(body, payload)
                executed = self._is_executed(body, payload)
                sev = self._score_severity(contexts[0] if contexts else CONTEXT_HTML, executed, False)
                self._record(
                    url=test_url, method=INJECTION_GET, parameter=param,
                    payload=payload, context=contexts[0] if contexts else CONTEXT_HTML,
                    executed=executed, evidence=body[:300], severity=sev,
                )
                if executed:
                    success(f"EXECUTED XSS via GET param {param}: {payload}")
                else:
                    info(f"Reflected (not executed) via GET param {param}: {payload} | contexts: {contexts}")
                # Try intelligent payloads for this context
                self._try_context_payloads(test_url, param, contexts[0] if contexts else CONTEXT_HTML)
                break

    def test_post_parameter(self, url: str, data: dict, param: str) -> None:
        info(f"Testing POST parameter {param} on {url}")
        for payload in REFLECTION_TEST_PAYLOADS:
            post_data = build_injected_post_data(data, param, payload)
            resp = self.client.post(url, data=post_data)
            if not resp:
                continue
            body = resp.text
            if self._is_reflected(body, payload):
                contexts = find_reflection_contexts(body, payload)
                executed = self._is_executed(body, payload)
                sev = self._score_severity(contexts[0] if contexts else CONTEXT_HTML, executed, False)
                self._record(
                    url=url, method=INJECTION_POST, parameter=param,
                    payload=payload, context=contexts[0] if contexts else CONTEXT_HTML,
                    executed=executed, evidence=body[:300], severity=sev,
                )
                if executed:
                    success(f"EXECUTED XSS via POST param {param}: {payload}")
                else:
                    info(f"Reflected via POST param {param}: {payload}")
                break

    def test_header(self, url: str, header: str = "User-Agent") -> None:
        info(f"Testing header {header} on {url}")
        for payload in REFLECTION_TEST_PAYLOADS[:3]:
            resp = self.client.get(url, headers={header: payload})
            if not resp:
                continue
            body = resp.text
            if self._is_reflected(body, payload):
                executed = self._is_executed(body, payload)
                self._record(
                    url=url, method=INJECTION_HEADER, parameter=header,
                    payload=payload, context=CONTEXT_HTML, executed=executed,
                    evidence=body[:300], severity=SEVERITY_HIGH if executed else SEVERITY_MEDIUM,
                )
                break

    def test_cookie(self, url: str, cookie: str = "session") -> None:
        info(f"Testing cookie {cookie} on {url}")
        for payload in REFLECTION_TEST_PAYLOADS[:3]:
            resp = self.client.get(url, cookies={cookie: payload})
            if not resp:
                continue
            body = resp.text
            if self._is_reflected(body, payload):
                executed = self._is_executed(body, payload)
                self._record(
                    url=url, method=INJECTION_COOKIE, parameter=cookie,
                    payload=payload, context=CONTEXT_HTML, executed=executed,
                    evidence=body[:300], severity=SEVERITY_HIGH if executed else SEVERITY_MEDIUM,
                )
                break

    def test_path(self, url: str) -> None:
        info(f"Testing path injection on {url}")
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        for payload in REFLECTION_TEST_PAYLOADS[:3]:
            test_path = path + "/" + urllib.parse.quote(payload)
            test_url = urllib.parse.urlunparse(
                (parsed.scheme, parsed.netloc, test_path, parsed.params, parsed.query, parsed.fragment)
            )
            resp = self.client.get(test_url)
            if not resp:
                continue
            body = resp.text
            if self._is_reflected(body, payload):
                executed = self._is_executed(body, payload)
                self._record(
                    url=test_url, method=INJECTION_PATH, parameter="path",
                    payload=payload, context=CONTEXT_HTML, executed=executed,
                    evidence=body[:300], severity=SEVERITY_MEDIUM,
                )
                break

    # ------------------------------------------------------------------ #
    # Context-aware intelligent payloads (XSStrike / dalfox style)
    # ------------------------------------------------------------------ #
    def _try_context_payloads(self, url: str, param: str, context: str) -> None:
        from payloads import CONTEXT_PAYLOAD_MAP
        payloads = CONTEXT_PAYLOAD_MAP.get(context, ALL_PAYLOADS)
        tried = 0
        for payload in payloads:
            if tried >= 6:
                break
            tried += 1
            test_url = build_injected_get_url(url, param, payload)
            resp = self.client.get(test_url)
            if not resp:
                continue
            body = resp.text
            if self._is_executed(body, payload) or self._is_reflected(body, payload):
                executed = self._is_executed(body, payload)
                sev = self._score_severity(context, executed, False)
                self._record(
                    url=test_url, method=INJECTION_GET, parameter=param,
                    payload=payload, context=context, executed=executed,
                    evidence=body[:300], severity=sev,
                )
                if executed:
                    success(f"CONTEXT XSS ({context}) via {param}: {payload}")
                else:
                    info(f"Context-reflected ({context}) via {param}: {payload}")
                break

    # ------------------------------------------------------------------ #
    # Out-of-band / blind XSS (xsshunter-express style)
    # ------------------------------------------------------------------ #
    def test_oob(self, url: str, param: str) -> None:
        if not self.oob_callback:
            return
        info(f"Testing out-of-band XSS via GET param {param}")
        from payloads import OOB_PAYLOADS
        for payload_tpl in OOB_PAYLOADS:
            payload = payload_tpl.format(callback_url=self.oob_callback)
            test_url = build_injected_get_url(url, param, payload)
            resp = self.client.get(test_url)
            if not resp:
                continue
            body = resp.text
            if self._is_reflected(body, payload):
                self._record(
                    url=test_url, method=INJECTION_GET, parameter=param,
                    payload=payload, context=CONTEXT_HTML, executed=True,
                    oob=True, evidence=body[:300], severity=SEVERITY_HIGH,
                )
                success(f"OOB XSS payload reflected via {param}: {payload}")
                break

    # ------------------------------------------------------------------ #
    # Top-level entry
    # ------------------------------------------------------------------ #
    def scan_target(
        self,
        url: str,
        params: List[Dict[str, Any]],
        post_data: Optional[dict] = None,
        test_headers: bool = True,
        test_cookies: bool = True,
        test_path: bool = True,
        oob: bool = False,
    ) -> List[Dict[str, Any]]:
        oob_callback = self.oob_callback if oob else None

        for p in params:
            pname = p.get("parameter", "")
            pmethod = p.get("method", INJECTION_GET)
            if pmethod == INJECTION_GET or pmethod == "":
                self.test_get_parameter(url, pname)
                if oob_callback:
                    self.test_oob(url, pname)
            elif pmethod == INJECTION_POST:
                self.test_post_parameter(url, post_data or {}, pname)

        if post_data:
            for pname in list(post_data.keys()):
                self.test_post_parameter(url, post_data, pname)

        if test_headers:
            self.test_header(url)
        if test_cookies:
            self.test_cookie(url)
        if test_path:
            self.test_path(url)

        return self.findings


def run_scan(client, url: str, params: List[Dict[str, Any]],
             post_data: Optional[dict] = None, oob_callback: Optional[str] = None,
             oob: bool = False) -> List[Dict[str, Any]]:
    scanner = XSSScanner(client, oob_callback=oob_callback)
    return scanner.scan_target(
        url=url, params=params, post_data=post_data,
        test_headers=True, test_cookies=True, test_path=True,
        oob=oob,
    )


__all__ = ["XSSScanner", "run_scan"]
