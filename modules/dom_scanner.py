"""
DOM XSS scanner.
DOM Invader-style analysis: source/sink tracking, URL fragment/hash
injection, postMessage listeners, document.write / innerHTML / eval sinks,
and DOM-based reflected payloads.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any, Dict, List, Optional

from config import CONTEXT_HTML, SEVERITY_HIGH, SEVERITY_MEDIUM
from modules.utils import build_injected_get_url, error, info, success, warning
from payloads import REFLECTION_TEST_PAYLOADS

DOM_SOURCES = [
    "document.URL", "document.documentURI", "document.baseURI",
    "location.search", "location.hash", "location.href", "location.pathname",
    "location.hostname", "location.port", "location.protocol",
    "document.referrer", "window.name", "top.name",
]

DOM_SINKS = [
    "document.write", "document.writeln", "innerHTML", "outerHTML",
    "insertAdjacentHTML", "eval(", "setTimeout(", "setInterval(",
    "location.href =", "location.replace(", "location.assign(",
    "$(", "jQuery(", ".html(", ".append(",
]

POSTMESSAGE_PATTERNS = [
    "addEventListener(\"message\"", "addEventListener('message'",
    "onmessage", "postMessage(",
]


class DOMScanner:
    def __init__(self, client):
        self.client = client
        self.findings: List[Dict[str, Any]] = []

    def _record(self, **kwargs) -> Dict[str, Any]:
        finding = {
            "type": "DOM XSS",
            "severity": SEVERITY_MEDIUM,
            "url": "",
            "parameter": "",
            "source": "",
            "sink": "",
            "payload": "",
            "evidence": "",
        }
        finding.update(kwargs)
        self.findings.append(finding)
        return finding

    def analyze_dom_sources_sinks(self, html: str, url: str) -> List[Dict[str, str]]:
        issues: List[Dict[str, str]] = []
        for source in DOM_SOURCES:
            if source in html:
                issues.append({"kind": "source", "name": source, "url": url})
        for sink in DOM_SINKS:
            if sink in html:
                issues.append({"kind": "sink", "name": sink, "url": url})
        for pat in POSTMESSAGE_PATTERNS:
            if pat in html:
                issues.append({"kind": "postmessage", "name": pat, "url": url})
        return issues

    def test_hash_injection(self, url: str) -> None:
        """Inject payload into URL fragment/hash (DOM Invader hash-based XSS)."""
        parsed = urllib.parse.urlparse(url)
        for payload in REFLECTION_TEST_PAYLOADS[:3]:
            hash_payload = "#" + urllib.parse.quote(payload)
            test_url = urllib.parse.urlunparse(
                (parsed.scheme, parsed.netloc, parsed.path, parsed.params,
                 parsed.query, hash_payload)
            )
            resp = self.client.get(test_url)
            if not resp:
                continue
            body = resp.text
            if payload in body:
                contexts = self._reflection_contexts(body, payload)
                self._record(
                    url=test_url, parameter="hash/fragment",
                    payload=payload, context=contexts[0] if contexts else CONTEXT_HTML,
                    evidence=body[:300], severity=SEVERITY_MEDIUM,
                )
                info(f"DOM hash-reflected payload: {payload}")
                break

    def test_url_fragment_param(self, url: str, param: str) -> None:
        """Reflected payload inside a parameter that flows into DOM sinks."""
        for payload in REFLECTION_TEST_PAYLOADS[:3]:
            test_url = build_injected_get_url(url, param, payload)
            resp = self.client.get(test_url)
            if not resp:
                continue
            body = resp.text
            if payload in body:
                has_sink = any(s in body for s in DOM_SINKS)
                has_source = any(s in body for s in DOM_SOURCES)
                sev = SEVERITY_HIGH if has_sink else SEVERITY_MEDIUM
                self._record(
                    url=test_url, parameter=param, payload=payload,
                    context=CONTEXT_HTML, evidence=body[:300], severity=sev,
                )
                if has_sink:
                    success(f"DOM XSS candidate (source->sink) via {param}: {payload}")
                else:
                    info(f"DOM source-reflected via {param}: {payload}")
                break

    def _reflection_contexts(self, body: str, payload: str) -> List[str]:
        contexts: List[str] = []
        if re.search(r"<script[^>]*>.*" + re.escape(payload), body, re.DOTALL | re.IGNORECASE):
            contexts.append("javascript")
        if re.search(r"(?:on\w+|href|src)\s*=\s*[\"']?" + re.escape(payload[:8]), body, re.IGNORECASE):
            contexts.append("attribute")
        contexts.append("html")
        return contexts

    def scan_dom(self, url: str, params: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        resp = self.client.get(url)
        if not resp:
            return self.findings
        html = resp.text

        # Static source/sink analysis
        issues = self.analyze_dom_sources_sinks(html, url)
        for iss in issues:
            info(f"DOM {iss['kind'].upper()}: {iss['name']} at {url}")

        # Hash-based DOM injection
        self.test_hash_injection(url)

        # Parameter -> DOM sink flow
        for p in params:
            self.test_url_fragment_param(url, p.get("parameter", ""))

        return self.findings


def run_dom_scan(client, url: str, params: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    scanner = DOMScanner(client)
    return scanner.scan_dom(url, params)


__all__ = ["DOMScanner", "run_dom_scan", "DOM_SOURCES", "DOM_SINKS"]
