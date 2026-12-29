# PassiveRecon

A keyless, passive-by-default **OSINT & Attack Surface Management dashboard** built with FastAPI, SQLite, and vanilla JavaScript. It aggregates public infrastructure records, tracks changes across snapshots, and translates raw technical findings into plain-English security briefs.

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.169-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-WAL%20Mode-003B57?logo=sqlite&logoColor=white)
![License: MIT](https://img.shields.io/badge/License-MIT-60a5fa)
![Mode: Passive by Default](https://img.shields.io/badge/Mode-Passive%20by%20Default-34d399)

> **Authorized Use Only**
> PassiveRecon is strictly **passive by default**, reading only open, keyless public intelligence sources. The optional **Active port scan** feature enforces private/link-local/metadata SSRF guardrails and requires explicit single-use server-side authorization. Use only on domains you own or have permission to assess.

---

## Screenshots

### Hero — Dark Mode & Soft Light Mode

| Dark Mode | Soft Light Mode |
| --- | --- |
| ![PassiveRecon Dark Mode hero](docs/screenshots/hero-dark.png) | ![PassiveRecon Soft Light Mode hero](docs/screenshots/hero-light.png) |

*Balanced 2-column hero featuring the WebGL2 `LiquidDrag` companion card and the top-right pull-cord Meme Rope that switches themes, randomizes its charm, and triggers a full-screen burst.*

### Interactive Feature Console & Report Overview

| Interactive Feature Console | Report Overview (`nmap.org`) |
| --- | --- |
| ![PassiveRecon 2-column interactive feature console](docs/screenshots/feature-console.png) | ![PassiveRecon report overview for nmap.org](docs/screenshots/report-overview.png) |

*Left: sharp-cornered 2-column live sample console covering all 6 core checks. Right: Plain-English summary, severity-tagged Key Findings, and historical snapshot controls.*

### Single-Use Active Port Scan Gate

![Active port scan authorization modal](docs/screenshots/active-scan-gate.png)

*Opt-in live TCP checks are locked behind a server-side salted `scrypt` check with per-IP rate limiting and single-use `HttpOnly` tokens.*

---

## Features

- **Keyless Passive Recon Pipeline (`asyncio.gather`)**
  - **DNS & Email Anti-Spoofing:** Resolves `A`, `AAAA`, `MX`, `NS`, `TXT`, and `_dmarc` records via `dnspython`, flagging `SPF` and `DMARC` presence.
  - **RDAP Domain Registration:** Queries `rdap.org` for registrar, status flags, creation/expiration dates, and nameservers, with automatic apex-domain fallback for 3+ label hostnames (e.g., `scanme.nmap.org` → `nmap.org`).
  - **Certificate Transparency Subdomains:** Queries `crt.sh` for deduplicated subdomains, certificate counts, and top issuers, with automatic fallback to `HackerTarget` (`hostsearch`) when `crt.sh` times out or rate-limits (`429`/`502`/`503`/`504`).
  - **HTTP Security Header Audit:** Checks the 6 core browser headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) plus `Server` / `X-Powered-By` banners.
  - **Shodan InternetDB:** Passively inspects up to 5 resolved IPv4 addresses for open ports, CPEs, hostnames, tags, and version-inferred CVE leads.
  - **Deep Web & Infrastructure Enrichment:** Live TLS certificate inspection (version, issuer, expiry, SANs), IP geolocation/ASN lookup (`FreeIPAPI` with `ip-api.com` fallback), framework/CDN fingerprinting, `Set-Cookie` flag auditing, `robots.txt` / `sitemap.xml` / `security.txt` checks, `urlscan.io`, and Wayback CDX history.
- **Plain-English Reports & Copyable Suggested Fixes**
  - Translates raw collector JSON into calm, human-readable summaries and flat Key Findings cards.
  - Generates copyable remediation snippets for **only** the missing headers (`Nginx` and `vercel.json` formats), starter `_dmarc` `p=none` monitoring records, `SPF` guidance, and firewall reminders for exposed database/admin ports.
- **Multi-Format Exports**
  - One-click **Markdown brief** (`.md`), **Raw JSON** (`.json`), and clean **`@media print` PDF** report output that hides navigation chrome, flattens dark surfaces to white, expands CVE/subdomain sections, and formats cleanly for sharing.
- **Local Snapshot History & Change Diffing (`osint.db`)**
  - Automatically caches identical domain scans for 10 minutes (override with `Fresh scan`), stores history in SQLite (WAL mode), and diffs each new scan against the previous snapshot for new/removed subdomains, open ports, CVEs, and header score shifts.
  - Interactive `ActivityRibbon` timeline scrubber on `/report` lets you scrub across historical scans and switch between `Subdomains`, `Open Ports`, `Known CVEs`, and `Header Score`.
  - Full single-row, multi-select bulk, and per-domain deletion endpoints with custom confirmation modal.
- **Single-Use Cryptographically Gated Active Port Scanner**
  - Opt-in stdlib `asyncio` TCP connect scanner across 28 curated common ports (or up to 50 validated custom ports) with `Semaphore(25)` concurrency, `1.5s` connect timeouts, `0.6s` / `160`-byte sanitized banner peeking, and side-by-side comparison against Shodan InternetDB (`both`, `live_only`, `shodan_only`).
  - Blocks link-local/cloud metadata (`169.254.0.0/16`), unspecified (`0.0.0.0/8`), multicast, reserved, and non-IPv4 targets via stdlib `ipaddress`.
  - Verified strictly server-side using Python stdlib `hashlib.scrypt` + `hmac.compare_digest` against `.env`, per-IP rate limiting (5 failed attempts / 60s → HTTP `429`), and single-use random `HttpOnly` tokens (`active_scan_once`) consumed atomically on `POST /api/scan`.
- **Fast, Zero-Framework UI**
  - Self-contained local CSS (`static/app.css` — zero runtime Tailwind CDN dependency), zero React, zero Node.js, non-blocking fonts, deferred scripts, and instant local load.
  - Matte **Dark Mode** (`#0b0c0e` / `#121417`) and **Soft Light Mode** (`#e6e9ef` / `#f1f3f6`) persisted via `localStorage` with zero reload flash.
  - Includes a WebGL2 `LiquidDrag` companion card, spring-physics `CardNav` menu, `ClickSpark` canvas bursts, `ScrollReveal` choreography, and the top-right pull-cord Meme Rope.

---

## Example Output

Real passive snapshot snippet captured from `nmap.org` (`GET /api/scans/30`):

```text
[PASS] DNS resolved 1 IPv4 (50.116.1.184) and 1 IPv6 address
[PASS] Hosting / ASN: Akamai Technologies, Inc.
[INFO] RDAP: Dynadot Inc · registered 1999-01-18 · expires 2032-01-18
[PASS] SPF record is published (authorized mail senders listed)
[WARN] DMARC (_dmarc.nmap.org) is missing — email spoofing possible
[WARN] HTTP Security Headers: 1/6 present (Server: Apache/2.4.6 (CentOS))
       Missing: Content-Security-Policy, X-Frame-Options,
                X-Content-Type-Options, Referrer-Policy, Permissions-Policy
[INFO] Live TLS certificate valid (47 days until expiry)
[INFO] Subdomains: 13 discovered (source: hackertarget_fallback)
[INFO] Shodan InternetDB ports: 22/ssh, 25/smtp, 80/http, 443/https
       CPEs: cpe:/a:apache:http_server:2.4.6, cpe:/a:openbsd:openssh:7.4,
             cpe:/a:postfix:postfix, cpe:/o:centos:centos
[NOTE] 185 CVE leads matched from version info (e.g. CVE-2006-20001..CVE-2009-0796)
       Distro packages (CentOS) often backport fixes without bumping banners.
```

Sample change-diff block across consecutive snapshots:

```diff
@@ target.tld · previous -> current @@
+ api.target.tld        (new subdomain · crt.sh)
- staging.target.tld    (removed since previous check)
~ Strict-Transport-Security: missing -> max-age=31536000
```

---

## Architecture & Tech Stack

| Layer | Technologies | Notes |
| --- | --- | --- |
| **Backend** | Python 3.11+, FastAPI, Uvicorn, `httpx`, `dnspython`, `pydantic`, `asyncio` | Concurrent isolated collectors; one failing upstream never crashes a scan |
| **Storage** | Built-in `sqlite3` (WAL mode) | Local `osint.db` persistence (or `/tmp/osint.db` in ephemeral serverless environments) |
| **Frontend** | Jinja2, Vanilla JS, WebGL2, Canvas 2D, self-contained CSS (`static/app.css`) | Zero React, zero Node.js, zero build step, strict `textContent` / HTML escaping |
| **Visuals & Motion** | Chart.js (UMD), GSAP + ScrollTrigger, Lenis, custom WebGL2 `LiquidDrag` | Deferred non-blocking loading; full `prefers-reduced-motion` support |
| **Passive Data Sources** | DNS, `rdap.org`, `crt.sh`, `HackerTarget`, Shodan InternetDB, `FreeIPAPI`, `ip-api.com`, `urlscan.io`, Wayback CDX | 100% keyless public endpoints |

---

## Project Structure

```text
osint-dashboard/
├── app.py                     # FastAPI entry point, API routes, scrypt single-use auth
├── database.py                # SQLite (WAL) persistence, 10m cache, and snapshot diffing
├── collectors/
│   ├── __init__.py
│   ├── crtsh.py               # crt.sh CT logs + automatic HackerTarget fallback
│   ├── dns_headers.py         # Async DNS (SPF/DMARC) + 6-header HTTP security audit
│   ├── port_scanner.py        # Opt-in SSRF-guarded async TCP connect scanner
│   ├── rdap.py                # RDAP lookup with apex-domain fallback
│   ├── shodan_idb.py          # Shodan InternetDB passive ports, CPEs, and CVEs
│   └── web_intel.py           # Live TLS, IP geo/ASN, tech stack, cookies, urlscan, Wayback
├── templates/
│   ├── index.html             # Starter page (hero, LiquidDrag, feature console, history)
│   └── report.html            # Live scan progress, summary, ActivityRibbon, deep tabs
├── static/
│   ├── app.css                # Self-contained layout & console CSS (zero Tailwind CDN)
│   ├── styles.css             # Dark & Soft Light theme tokens and shared component styles
│   ├── motion.css / motion.js # Glass header, spotlight cards, count-up, decrypt, print PDF
│   ├── card-nav.css / .js     # Spring-physics CardNav menu
│   ├── border-glow.css / .js  # Frame-0 theme-aware BorderGlow wrapper
│   ├── activity-ribbon.css/.js# Interactive historical timeline scrubber
│   ├── liquid-drag.css / .js  # WebGL2 square meme drag/swipe carousel
│   ├── scroll-reveal.css / .js# GSAP ScrollTrigger text reveal choreography
│   ├── pull-controls.css / .js# Top-right pull-cord Meme Rope switcher
│   ├── meme-burst.js          # Full-screen rocket/firework meme burst + mode banner
│   ├── click-spark.js         # Canvas 2D click spark micro-bursts
│   ├── magnet.js              # Magnetic button spring physics
│   ├── smooth-scroll.js       # Lenis smooth scroll synced with ScrollTrigger
│   ├── theme.js               # Zero-flash Dark/Soft Light theme controller
│   ├── starter.js             # Page 1 logic, feature console, single-use auth modal
│   ├── report.js              # Page 2 report rendering, Suggested Fixes, exports
│   └── memes/                 # 10 cat & dog meme PNGs served via GET /api/memes
├── docs/screenshots/          # 5 desktop screenshots embedded in README
├── requirements.txt
├── .env.example
├── .gitignore
├── LICENSE
└── README.md
```

---

## Quick Start (Run Locally)

### 1. Clone and create a virtual environment

```bash
git clone https://github.com/Himonkiii/osint-dashboard.git
cd osint-dashboard
python -m venv .venv
```

Activate the virtual environment and install dependencies:

**Windows (PowerShell):**
```powershell
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**macOS / Linux:**
```bash
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure `.env` (for the opt-in Active Port Scanner)

Passive OSINT works out of the box with no API keys. To enable the single-use gated **Active port scan**, copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Generate a salted `scrypt` hash for **your own chosen passphrase** and a random 32-byte cookie secret using Python stdlib:

```bash
python -c 'import hashlib, secrets; pw = input("Choose active-scan key: ").encode(); s = secrets.token_bytes(16); dk = hashlib.scrypt(pw, salt=s, n=16384, r=8, p=1, dklen=32); print(f"ACTIVE_SCAN_KEY_HASH=scrypt$16384$8$1${s.hex()}${dk.hex()}"); print(f"ACTIVE_SCAN_COOKIE_SECRET={secrets.token_hex(32)}")'
```

Paste the two output lines into `.env`. Never commit `.env` (it is already listed in `.gitignore`).

### 3. Start the server

```bash
uvicorn app:app --reload --host 127.0.0.1 --port 8000
```

- **Dashboard:** `http://127.0.0.1:8000`

---



## Roadmap (v1.1)

- **Unified Risk Prioritization + Evidence & Confidence Engine:** Score findings by `Exposure`, `Confidence`, and `Impact`, paired with raw collector proof and explicit limitations.
- **Interactive Attack Surface Relationship Graph:** Explore connected nodes visually (`Domain → Subdomains / IPs → Ports → Services → Clustered CVEs`).
- **Continuous Monitoring:** Lightweight scheduled passive diff alerts with SSRF-checked webhook notifications.

---

## License & Author

Released under the [MIT License](LICENSE).

Built by [Himonkiii](https://github.com/Himonkiii).
