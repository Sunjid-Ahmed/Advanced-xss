#!/usr/bin/env python3
"""
XSS Combined Tool — unified XSS testing framework.
Integrates: xsser, XSStrike, kxss, Arjun, ParamSpider, xsshunter-express,
DOM Invader, dalfox, PortSwigger XSS Cheat Sheet.

Developed by: r00t_d3f4ult
GitHub: https://github.com/Sunjid-Ahmed
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from datetime import datetime
from typing import Any, Dict, List

# Ensure project root is on path so `config` and `modules` import correctly
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from colorama import Fore, Style, init as colorama_init

colorama_init(autoreset=True)

from config import REPORT_DIR  # noqa: E402
from modules.crawler import extract_all_parameters  # noqa: E402
from modules.oob import callback_url, start_callback_server  # noqa: E402
from modules.reporter import save_all  # noqa: E402
from modules.scanner import XSSScanner, run_scan  # noqa: E402
from modules.dom_scanner import run_dom_scan  # noqa: E402
from modules.utils import HttpClient, cprint, error, info, success, warning  # noqa: E402


DEVELOPER = "r00t_d3f4ult"
GITHUB_URL = "https://github.com/Sunjid-Ahmed"

BANNER = fr"""
{Fore.CYAN}{Style.BRIGHT}
  ____  _             _         _____                      _   
 |  _ \| |           | |       / ____|                    | |  
 | |_) | |_ __ _  ___| | _____| (___   ___ __ _ _ __  _ __| | __
 |  _ <| __/ _` |/ __| |/ / __|\___ \ / __/ _` | '_ \| '__| |/ /
 | |_) | || (_| | (__|   <\__ \____) | (_| (_| | | | | |  |   < 
 |____/ \__\__,_|\___|_|\_\___/|_____/ \___\__,_|_| |_|_|  |_\_\
{Style.RESET_ALL}
{Fore.YELLOW}  Unified XSS Testing Framework{Style.RESET_ALL}
  Integrates: xsser + XSStrike + kxss + Arjun + ParamSpider +
  xsshunter-express + DOM Invader + dalfox + PortSwigger Cheat Sheet

{Fore.GREEN}  Developed by : {DEVELOPER}{Style.RESET_ALL}
{Fore.GREEN}  GitHub       : {GITHUB_URL}{Style.RESET_ALL}
"""


def clear_screen() -> None:
    """Cross-platform screen clear."""
    os.system("cls" if os.name == "nt" else "clear")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="xss-combined-tool",
        description=f"{BANNER}\n{Style.RESET_ALL}"
                    "Combined XSS testing tool for authorized security assessments.",
        epilog=f"Examples:\n"
               f"  python {os.path.basename(__file__)} -u https://target.com/page?id=1 --crawl --scan --dom --oob\n"
               f"  python {os.path.basename(__file__)} -u https://target.com/ --data 'name=test&email=x' --scan\n"
               f"  python {os.path.basename(__file__)} --oob-server --oob-port 8888",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-u", "--url", help="Target URL")
    p.add_argument("--data", help="POST data, e.g. 'name=test&email=x'")
    p.add_argument("--cookie", help="Cookie string, e.g. 'session=abc123'")
    p.add_argument("--header", action="append", help="Custom header 'Name: Value' (repeatable)")
    p.add_argument("--proxy", help="Proxy URL, e.g. http://127.0.0.1:8080")
    p.add_argument("--timeout", type=int, default=10, help="Request timeout in seconds (default: 10)")
    p.add_argument("--threads", type=int, default=10, help="Concurrent threads (default: 10)")

    p.add_argument("--all", action="store_true", help="Run everything: crawl + scan + dom + oob")
    p.add_argument("--crawl", action="store_true", help="Run parameter discovery (Arjun + ParamSpider)")
    p.add_argument("--scan", action="store_true", help="Run reflected/stored XSS scanner")
    p.add_argument("--dom", action="store_true", help="Run DOM XSS scanner (DOM Invader style)")
    p.add_argument("--oob", action="store_true", help="Enable out-of-band / blind XSS testing")

    p.add_argument("--oob-server", action="store_true", help="Start XSS Hunter callback server")
    p.add_argument("--oob-host", default="localhost", help="Callback server host (default: localhost)")
    p.add_argument("--oob-port", type=int, default=8888, help="Callback server port (default: 8888)")

    p.add_argument("--report", default="json,csv,html",
                   help="Report formats: json,csv,html (default: all)")
    p.add_argument("--output", help="Output report filename prefix")
    p.add_argument("--no-ssl-verify", action="store_true", help="Disable SSL certificate verification")
    p.add_argument("--no-banner", action="store_true", help="Suppress startup banner")
    return p.parse_args()


def parse_post_data(data_str: str) -> Dict[str, str]:
    data: Dict[str, str] = {}
    if not data_str:
        return data
    for part in data_str.split("&"):
        if "=" in part:
            k, v = part.split("=", 1)
            data[k] = v
    return data


def parse_cookie(cookie_str: str) -> Dict[str, str]:
    cookies: Dict[str, str] = {}
    if not cookie_str:
        return cookies
    for part in cookie_str.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies


def parse_headers(header_list: List[str]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for h in header_list or []:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


def print_banner() -> None:
    print(BANNER)
    print(f"{Fore.WHITE}[*] Started at : {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC{Style.RESET_ALL}")
    print(f"{Fore.WHITE}[*] Platform   : {sys.platform}{Style.RESET_ALL}")
    print(f"{Fore.WHITE}[*] Working dir: {BASE_DIR}{Style.RESET_ALL}\n")


def main() -> None:
    args = parse_args()

    if not args.no_banner:
        print_banner()

    # Out-of-band callback server mode
    if args.oob_server:
        server = start_callback_server(host=args.oob_host, port=args.oob_port)
        cb = callback_url(host=args.oob_host, port=args.oob_port)
        success(f"XSS Hunter callback server running on {cb}")
        info("Beacons are logged to xss_hunter_beacons.json")
        info("Press Ctrl+C to stop the server.")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            success("Callback server stopped.")
        return

    if not args.url:
        error("A target URL is required (-u). Use --oob-server to run only the callback server.")
        sys.exit(1)

    # Build HTTP client (cross-platform)
    cookies = parse_cookie(args.cookie)
    headers = parse_headers(args.header)
    client = HttpClient(
        timeout=args.timeout,
        cookies=cookies,
        headers=headers,
        proxy=args.proxy,
        verify_ssl=not args.no_ssl_verify,
    )

    all_findings: List[Dict[str, Any]] = []

    # Apply --all shortcut
    if args.all:
        args.crawl = True
        args.scan = True
        args.dom = True
        args.oob = True

    # 1. Parameter discovery (Arjun + ParamSpider + kxss form/crawl)
    params: List[Dict[str, Any]] = []
    if args.crawl or args.scan or args.dom:
        info("Starting parameter discovery (Arjun + ParamSpider + crawl)...")
        params = extract_all_parameters(args.url, client)
        success(f"Discovered {len(params)} parameters / injection points")
        for p in params[:20]:
            info(f"  [{p.get('source', '?')}] {p.get('parameter', '?')} @ {p.get('url', '?')}")
        if len(params) > 20:
            info(f"  ... and {len(params) - 20} more")

    # 2. Reflected/stored XSS scanner (XSStrike + dalfox + kxss + xsser)
    if args.scan:
        post_data = parse_post_data(args.data)
        info("Starting reflected/stored XSS scan...")
        findings = run_scan(
            client=client, url=args.url, params=params,
            post_data=post_data or None, oob_callback=None, oob=args.oob,
        )
        if args.oob:
            cb = callback_url(host=args.oob_host, port=args.oob_port)
            scanner = XSSScanner(client, oob_callback=cb)
            for p in params:
                if p.get("method", "GET") in ("GET", ""):
                    scanner.test_oob(args.url, p.get("parameter", ""))
            findings = scanner.findings
        all_findings.extend(findings)
        success(f"Reflected/stored scan found {len(findings)} issues")

    # 3. DOM XSS scanner (DOM Invader)
    if args.dom:
        info("Starting DOM XSS scan...")
        dom_findings = run_dom_scan(client=client, url=args.url, params=params)
        all_findings.extend(dom_findings)
        success(f"DOM scan found {len(dom_findings)} issues")

    if not all_findings and not args.crawl:
        warning("No findings. Try adding --crawl --scan --dom --oob")

    # 4. Reporting
    if all_findings:
        saved = save_all(all_findings, args.url, formats=args.report)
        for fmt, path in saved.items():
            success(f"{fmt.upper()} report saved: {path}")
    else:
        info("No findings to report.")

    info("Done.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        warning("\nInterrupted by user. Exiting...")
        sys.exit(130)
