<div align="center">

# ⚡ PHANTOM

**Autonomous web vulnerability discovery, exploitation & reporting — in a single file.**

[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-active-success.svg)]()
[![PRs](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)]()

*Recon → Crawl → Fuzz → Exploit → Report. One command. Zero configuration.*

</div>

---

## ⚠️ Legal Disclaimer

> Phantom is a **dual-use security research tool** built for authorized penetration testing, bug-bounty recon, and CTF work. Only use it against systems **you own** or have **explicit written permission** to test. Unauthorized access to computer systems is a crime in most jurisdictions (CFAA, Computer Misuse Act, IT Act, etc.). The authors assume **no liability** for misuse.

---

## 📖 Table of Contents

- [What is Phantom?](#-what-is-phantom)
- [Why Phantom?](#-why-phantom)
- [Installation](#-installation)
- [Quick Start](#-quick-start)
- [Usage](#-usage)
- [The Pipeline](#-the-pipeline)
- [Vulnerability Modules](#-vulnerability-modules)
- [Sample Report](#-sample-report)
- [CLI Reference](#-cli-reference)
- [Architecture](#-architecture)
- [Testing](#-testing)
- [Roadmap](#-roadmap)
- [FAQ](#-faq)
- [Contributing](#-contributing)
- [License](#-license)

---

## 🎯 What is Phantom?

Phantom is an **autonomous offensive-security scanner** that chains the full attack workflow into one command:

```
┌─────────┐   ┌────────┐   ┌──────────┐   ┌──────────┐   ┌─────────┐
│  RECON  │ → │ CRAWL  │ → │  DIRB    │ → │  FUZZ    │ → │ REPORT  │
│         │   │        │   │ (FP-kill)│   │ (6 mods) │   │ (md)    │
└─────────┘   └────────┘   └──────────┘   └──────────┘   └─────────┘
```

It fingerprints the stack, discovers hidden endpoints, mines parameters, hunts six vulnerability classes, and writes a severity-ranked markdown report with working proof-of-concept URLs.

**No configuration. No plugins to install. No YAML templates to write.**

## 💥 Why Phantom?

| Tool | What it does | What it doesn't do |
|---|---|---|
| **nmap** | Port & service scan | Doesn't fuzz HTTP, doesn't report vulns |
| **nuclei** | Template-based checks | Needs 9,000 YAML templates; no chaining |
| **ffuf** | Fast fuzzing | Dumb — needs you to know what to look for |
| **sqlmap** | SQLi exploitation | Only SQLi, needs a URL handed to it |
| **Burp Pro** | Manual testing | $450/yr, GUI, not CI-friendly |
| **Phantom** | **Recon → fuzz → exploit → report** | **Still early — see roadmap** |

Phantom fills the gap between "I have a domain" and "I have a pentest report."

## 📦 Installation

### Requirements
- Python **3.9+**
- `httpx`, `beautifulsoup4`

```bash
git clone https://github.com/prutxvi/phantom.git
cd phantom
pip3 install -r requirements.txt
```

Or directly:

```bash
pip3 install httpx beautifulsoup4
wget https://raw.githubusercontent.com/prutxvi/phantom/main/phantom.py
```

## 🚀 Quick Start

```bash
# Scan a target (authorized only!)
python3 phantom.py https://example.com

# Aggressive scan
python3 phantom.py http://staging.example.com --max-pages 100 --threads 50

# Through Burp Suite
python3 phantom.py https://example.com --proxy http://127.0.0.1:8080

# Skip slow modules
python3 phantom.py https://example.com --skip-dirb --skip-ssrf
```

Phantom writes a timestamped markdown report (`phantom_report_<host>_<ts>.md`) when it finishes.

## 📖 Usage

```
usage: phantom.py [-h] [--threads THREADS] [--timeout TIMEOUT] [--proxy PROXY]
                  [--max-pages MAX_PAGES] [--output OUTPUT] [--skip-dirb]
                  [--skip-ssrf] target

phantom — autonomous web vulnerability discovery + exploitation + reporting

positional arguments:
  target                domain or URL

options:
  --threads THREADS     concurrency (default 30)
  --timeout TIMEOUT     per-request timeout in seconds (default 12)
  --proxy PROXY         HTTP proxy (Burp, mitmproxy, ...)
  --max-pages MAX       max pages to crawl (default 50)
  -o, --output FILE     report path
  --skip-dirb           skip content discovery
  --skip-ssrf           skip SSRF module (slowest)
```

## ⚙️ The Pipeline

### 1. Recon
- **Tech fingerprinting** — 20+ signatures (WordPress, Laravel, Django, Express, Next.js, Spring, Rails, Flask, Cloudflare, nginx, IIS, ...)
- **Sensitive path probing** — `.git/HEAD`, `.env`, `.aws/credentials`, `phpinfo.php`, `/actuator/heapdump`, `/swagger.json`, `/.DS_Store`, ...
- **robots.txt** parsing — surfaces disallowed paths
- **Index parsing** — extracts forms and internal links
- **crt.sh subdomain enumeration** — Certificate Transparency logs

### 2. Crawl
- Breadth-first crawl up to `--max-pages`
- Collects every URL with a query string
- Extracts every form (method + inputs)

### 3. Content Discovery (FP-killing dirb)
- 145 curated paths
- **False-positive kill**: every response is compared to a random 404 baseline (status + length + body hash). Identical → discarded.

### 4. Parameter Mining
- Probes 60 common parameter names against every discovered URL
- Flags any parameter that **changes the response** — these are the ones worth fuzzing

### 5. Vulnerability Modules

## 🎯 Vulnerability Modules

| Module | Class | Technique | Severity |
|---|---|---|---|
| `SQLiModule` | SQL Injection | Error-based (quote injection → SQL error strings), time-based (SLEEP/pg_sleep/WAITFOR), boolean-based (1=1 vs 1=2 response diff) | HIGH / CRITICAL |
| `LFIModule` | Local File Inclusion | 8 traversal encodings + PHP wrappers (`php://filter`) | CRITICAL |
| `CmdIModule` | Command Injection | Error-based (`; id` → `uid=` in response), time-based (`sleep 5`, `ping -c 5`) | CRITICAL |
| `XSSModule` | Reflected XSS | Unique canary per request, checks unescaped reflection + HTML-encoded reflection | HIGH |
| `OpenRedirectModule` | Open Redirect | 15 redirect param names, external canary domain | MEDIUM |
| `SSRFModule` | SSRF | AWS (169.254.169.254) + GCP metadata, localhost ports, fetch-back confirmation | MEDIUM / CRITICAL |

## 📄 Sample Report

```markdown
# Phantom Report — http://127.0.0.1:8765
**Findings:** 9 (C:2 H:5 M:2 L:0 I:0)

### [CRITICAL] cmdi
**URL:** http://target/ping?host=%3B+id
**Description:** Parameter 'host' — command injection (output of 'id' in response)
**Evidence:**
uid=502(...) gid=20(staff) ...

### [CRITICAL] lfi
**URL:** /file?name=..%2F..%2F..%2F..%2Fetc%2Fpasswd
**Evidence:**
root:*:0:0:System Administrator:/var/root:/bin/sh

### [HIGH] sqli_error
**URL:** /item?id=1%27
**Evidence:**
unrecognized token: "'"
```

## 🛠 CLI Reference

| Flag | Default | Description |
|---|---|---|
| `--threads` | `30` | Concurrent requests |
| `--timeout` | `12` | Per-request timeout (seconds) |
| `--proxy` | none | HTTP proxy URL |
| `--max-pages` | `50` | Max pages crawled |
| `-o, --output` | auto | Report output path |
| `--skip-dirb` | off | Skip content discovery |
| `--skip-ssrf` | off | Skip SSRF module |

## 🏗 Architecture

```
phantom.py
├── HttpClient          async httpx wrapper (retries, proxy, TLS-skip)
├── Findings            dedup store (class + URL + evidence hash)
├── Recon               fingerprint, sensitive paths, crt.sh, robots, forms
├── Crawler             BFS crawl, param URL + form collection
├── ContentDiscovery    FP-killing dirb
├── ParamMiner          hidden-param discovery via response diffing
├── SQLiModule          error / time / boolean SQLi
├── LFIModule           traversal + PHP wrappers
├── CmdIModule          error-based + time-based command injection
├── XSSModule           canary-based reflected XSS
├── OpenRedirectModule  canary-based open redirect
├── SSRFModule          metadata + internal-port SSRF
├── Report              markdown renderer
└── Phantom             orchestrator
```

Every module takes `(http, findings)` and exposes `await run(urls)`. Adding a new vulnerability class is one class + one line in the orchestrator.

## 🧪 Testing

Phantom ships with a deliberately vulnerable target app:

```bash
# Terminal 1
python3 vuln_target.py

# Terminal 2
python3 phantom.py http://127.0.0.1:8765 -o report.md
cat report.md
```

`vuln_target.py` exposes:
- SQLi (`/item?id=`) — SQLite, string-interpolated
- LFI (`/file?name=`) — unsanitized `open()`
- Reflected XSS (`/search?q=`)
- Open redirect (`/redirect?url=`)
- SSRF (`/fetch?url=`)
- Command injection (`/ping?host=`)

Expected result: **9 findings** (2 critical, 5 high, 2 medium).

## 🗺 Roadmap

- [ ] POST-body fuzzing (forms + JSON)
- [ ] Auth handling (cookies, JWT, session replay)
- [ ] Interactsh integration (OOB for blind SSRF/RCE)
- [ ] LLM-written narrative reports + finding chaining
- [ ] WAF detection & bypass heuristics
- [ ] JS rendering (SPA crawling via Playwright)
- [ ] Nuclei-template importer
- [ ] SARIF + JSON output
- [ ] CI mode (GitHub Action)

## ❓ FAQ

**Is this just another nuclei?**
No. Nuclei runs templates. Phantom *discovers* what to test — it mines parameters, kills dirb false-positives, and chains recon → exploit → report in one run.

**Does it work on SPAs?**
Not yet — no JS rendering. See roadmap.

**Can I use it on bug bounties?**
Yes, within the program's scope. Read the rules — most programs allow automated scanning but require rate limits. Use `--threads 5 --timeout 20` to be polite.

**Why single-file?**
Zero-install. `wget` + `pip install httpx` and you're running. No venv, no docker, no config.

**Is it noisy?**
Yes — it's a scanner, not a stealth tool. WAFs will see it. For stealth work use Burp manually.

## 🤝 Contributing

PRs welcome. Add a vulnerability module by:

1. Creating a class with `async def run(self, urls)` and `_test_url(self, url)`.
2. Registering it in `Phantom.run()`.
3. Adding the class to this README's module table.

Please test against `vuln_target.py` before submitting.

## 📜 License

MIT — see [LICENSE](LICENSE).

---

<div align="center">

**⭐ Star this repo if Phantom saved you time.**

*Built for the offensive-security community.*

</div>
