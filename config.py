"""
XSS Combined Tool - Configuration
Integrates features from: xsser, XSStrike, kxss, Arjun, ParamSpider,
xsshunter-express, DOM Invader, dalfox, PortSwigger XSS Cheat Sheet
"""

import os

# Project root
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# HTTP defaults
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)
DEFAULT_TIMEOUT = 10
DEFAULT_THREADS = 10
DEFAULT_RETRIES = 2

# Output
REPORT_DIR = os.path.join(BASE_DIR, "reports")
PAYLOAD_DIR = os.path.join(BASE_DIR, "payloads")

# Detection signatures that indicate successful XSS reflection / execution
XSS_CONFIRMATION_PATTERNS = [
    r"<script[^>]*>.*?alert\s*\(\s*1\s*\).*?</script>",
    r"<svg[^>]*onload\s*=\s*[\"']?alert\s*\(\s*1\s*\)[\"']?",
    r"<img[^>]+onerror\s*=\s*[\"']?alert\s*\(\s*1\s*\)[\"']?",
    r"javascript:\s*alert\s*\(\s*1\s*\)",
    r"alert\s*\(\s*1\s*\)",
    r"confirm\s*\(\s*1\s*\)",
    r"prompt\s*\(\s*1\s*\)",
]

# Reflection contexts we track
CONTEXT_HTML = "html"
CONTEXT_ATTRIBUTE = "attribute"
CONTEXT_JS = "javascript"
CONTEXT_CSS = "css"
CONTEXT_URL = "url"
CONTEXT_SVG = "svg"

# Injection points
INJECTION_GET = "GET"
INJECTION_POST = "POST"
INJECTION_HEADER = "header"
INJECTION_COOKIE = "cookie"
INJECTION_PATH = "path"
INJECTION_FRAGMENT = "fragment"

# Severity levels
SEVERITY_INFO = "Info"
SEVERITY_LOW = "Low"
SEVERITY_MEDIUM = "Medium"
SEVERITY_HIGH = "High"
SEVERITY_CRITICAL = "Critical"

# Ensure dirs exist
os.makedirs(REPORT_DIR, exist_ok=True)
os.makedirs(PAYLOAD_DIR, exist_ok=True)
