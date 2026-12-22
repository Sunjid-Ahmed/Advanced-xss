# Advanced-xss

A unified XSS testing framework that combines the features of:

| Source tool | Features integrated |
|---|---|
| **xsser** (epsylon/xsser) | GET/POST/header/cookie/path injection, reflection detection, WAF-bypass payloads |
| **XSStrike** (s0md3v/XSStrike) | Context-aware intelligent payload generation, execution confirmation |
| **kxss** (Emoe/kxss) | Form/parameter crawling, DOM source and sink discovery |
| **Arjun** (s0md3v/Arjun) | HTTP parameter mining (response-diff based hidden parameter discovery) |
| **ParamSpider** (devanshbatham/ParamSpider) | JS file & Wayback Machine parameter extraction |
| **xsshunter-express** (mandatoryprogrammer/xsshunter-express) | Out-of-band / blind XSS callback server and beacon logging |
| **DOM Invader** (PortSwigger) | DOM source→sink analysis, hash/fragment injection, postMessage detection |
| **dalfox** (hahwul/dalfox) | Reflected/DOM/static analysis, context-based payload selection |
| **PortSwigger XSS Cheat Sheet** | Context-categorized payloads (HTML, attribute, JS, CSS, URL, SVG, polyglot, bypass, OOB) |

## 📦 One-Click Install

On **Windows**, simply double-click:

```bash
install.bat
```

This will:
1. Check if Python is installed
2. Install all required packages from `requirements.txt`

**Manual install:**
```bash
cd "C:\Users\sunji\opencode\xss-combined-tool"
python -m pip install -r requirements.txt
```

Requires: `requests`, `beautifulsoup4`, `lxml`, `colorama`, `tqdm`, `python-dateutil`

---

## 🚀 Full Running Process

### Option 1: Full Scan (Everything in One Command)
Run parameter discovery + reflected/stored XSS + DOM XSS + out-of-band XSS together:

```bash
python main.py -u "https://target.com/page?id=1" --all
```

### Option 2: Reflected / Stored XSS Scan Only
```bash
python main.py -u "https://target.com/page?id=1" --scan
```

### Option 3: Scan with POST Data
```bash
python main.py -u "https://target.com/comment" --data "name=test&comment=hello" --scan
```

### Option 4: With Cookies and Proxy (Burp Suite)
```bash
python main.py -u "https://target.com/page" --cookie "session=abc123" \
  --header "X-Forwarded-For: 127.0.0.1" --proxy http://127.0.0.1:8080 --scan
```

### Option 5: Start Out-of-Band (XSS Hunter) Callback Server
Use this to catch blind XSS beacons:

```bash
python main.py --oob-server --oob-port 8888
```

Beacons are logged to `xss_hunter_beacons.json`.

### Option 6: View Help
```bash
python main.py --help
```

---

## 📄 Output Reports

After scanning, reports are saved in the `reports/` folder:

- `xss_report_<timestamp>.json` — full structured findings
- `xss_report_<timestamp>.csv` — spreadsheet-friendly findings
- `xss_report_<timestamp>.html` — human-readable report with severity colors

---

## ⚠️ Legal / Ethical Notice

Use this tool **only on targets you own or have explicit written permission to test**. Unauthorized XSS scanning may violate laws and terms of service. The author is not responsible for any misuse.

---

## 👨‍💻 Credits

Developed by: **r00t_d3f4ult**  
GitHub: https://github.com/Sunjid-Ahmed
