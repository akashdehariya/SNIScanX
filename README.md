<div align="center">

# ⚡ SNIScanX v3.0.0 — Supreme Edition

**Ultra-Fast Async SNI Bug Host, 11-Source Subdomain, H2 Detector & HTTP Response Toolkit for Termux & Linux**

[![Website](https://img.shields.io/badge/Website-Akash%20Dehariya-00E5FF?style=for-the-badge)](https://akashdehariya.github.io/Akash-Dehariya/)
[![Telegram](https://img.shields.io/badge/Join%20Telegram-%40Starrrr__Link-26A5E4?style=for-the-badge&logo=telegram)](https://t.me/Starrrr_Link)
[![Python](https://img.shields.io/badge/Python-3.8%2B-00E676?style=for-the-badge&logo=python)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-ZERO-B388FF?style=for-the-badge)](#)

</div>

---

## 🚀 One-Command Install (Termux)

```bash
pkg update -y && pkg install -y python git && git clone https://github.com/akashdehariya/SNIScanX.git && cd SNIScanX && bash install.sh
```

After installation, launch **from anywhere** in Termux with:

```bash
sniscanx
```

Update anytime to the latest version:

```bash
sniscanx --update
```

*(Or choose **`[U] Check & Update Script`** from the interactive menu!)*

---

## ✨ Why SNIScanX?

- **Pure Python `asyncio` Engine** — blazing fast (up to 500 concurrent tasks), **ZERO pip install headaches**, works cleanly on Termux & Linux out of the box.
- **24-Bit TrueColor Neon UI** — stylish cyberpunk gradient banner, live progress bars, speed (`h/s`), color-coded HTTP status codes & clean tables.
- **Never Lose Results** — streams working hosts live to disk (`output/`), auto-exports **TXT + clean host list + CSV + JSON**.
- **Built-in GitHub Self-Updater** — checks `version.json` automatically and updates with 1 tap.
- **Community Links Built In** — open Developer Website (`[W]`) or join Telegram (`[T]`) straight from the menu.

---

## 🔥 Features

### Host & SNI Scanning
- **DirectNon302** — filters out `302` redirects automatically
- **Direct HTTP / SSL + HTTP** — status code, server, location, latency, TLS version, cipher, cert CN
- **SNI Bug Host Finder** — bulk TLS SNI spoofing against any CDN/edge IP
- **WebSocket 101 Scanner** — detects `101 Switching Protocols` hosts
- **Custom Payload Scanner** — raw templates with `[host]`, `[crlf]`, `[method]`, `[ua]`
- **CDN Fingerprinting** — Cloudflare, CloudFront, Fastly, Akamai, Google/GWS, Imperva, BunnyCDN, Vercel, Netlify, Nginx, Apache, LiteSpeed
- **Inline CIDR Expansion** — scan `104.16.0.0/24` directly!

### Discovery & Recon
- **11-Source Passive Subdomain Finder** — `crt.sh`, `HackerTarget`, `AlienVault OTX`, `RapidDNS`, `Anubis`, `ThreatMiner`, `CertSpotter`, `URLScan`, `Wayback CDX`, `Subdomain Center`, `Digitorus` (all queried concurrently!)
- **Active Async DNS Brute-Force** — built-in 250+ curated wordlist + custom wordlist + **Wildcard DNS detection**
- **Cloud Subdomain Discovery** — finds subdomains specifically behind major CDNs (Cloudflare, Akamai, Fastly, CloudFront, Azure, BunnyCDN, Vercel, Netlify)
- **H2 Detector** — bulk HTTP/2 ALPN (`h2`) capable host scanner
- **Diagnostic Lab & 33 Payload Tester** — full HTTP/HTTPS/WS/TLS method matrix + 33 standard HTTP/WS/CDN request templates
- **Proxy Relay Detector** — probes 12 proxy/edge ports & inspects `Via`, `X-Cache`, `Proxy-Authenticate`, `Server`
- **Reverse IP + SSL SAN Sniffer & Multiplier Hosts** — extracts co-hosted domains directly from TLS certificates + Reverse IP APIs
- **Browse & Scan + Quick Test** — auto-browse `.txt` files from Termux/`Download` + 10-site instant benchmark
- **Domain Extractor** — extracts clean unique domains from pasted text or local files
- **1-Tap Auto-Chain** — scan discovered subdomains straight through the Host/SNI scanner
- **SSL/TLS Deep Inspector** — TLS 1.2/1.3, cipher suite, bits, ALPN, CN, Issuer, SANs, expiry days
- **Full DNS Lookup (DoH)** — `A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT`

### Network & File Toolkit
- **Async Port Scanner** — presets (`web`, `cf`, `proxy`, `tunnel`, `top`, `1-1024`) + banner grabbing
- **CIDR Calculator & Expander** — network, broadcast, netmask, range + expand straight to scanner
- **IP / ASN / ISP Geo Intelligence** — country, city, ISP, Org, ASN, Mobile/Proxy/Hosting flags
- **TCP Latency Benchmark** — compare fastest RTT across hosts
- **Offline File Toolkit** — Deduplicate, Clean URLs → Hosts, Merge multiple files, Split into chunks, Regex/Keyword Filter, Diff (`A - B`), Extract IPs/Domains, Convert TXT → JSON/CSV

---

## 💻 CLI Quick Examples

```bash
# Single Host Deep Probe (HTTP/80 + HTTPS/443 + TLS + ALPN + CDN + SANs)
sniscanx single cloudflare.com

# HTTP/2 (ALPN h2) bulk detector
sniscanx h2 -f hosts.txt -p 443

# Cloud/CDN subdomain discovery
sniscanx cloud -d example.com

# Diagnostic Lab (11-probe HTTP/HTTPS/WS/TLS method matrix)
sniscanx lab example.com

# Test 33 HTTP/WS/CDN request templates
sniscanx payloads example.com -p 80

# Proxy Relay detector
sniscanx proxy example.com

# Fast DirectNon302 host scan
sniscanx scan -f hosts.txt -m non302 -p 80,443 -t 150

# WebSocket 101 probe
sniscanx scan -f hosts.txt -m ws -p 80,443

# Bulk SNI test spoofed against a Cloudflare edge IP
sniscanx sni -f hosts.txt --target 104.16.132.229 -p 443

# 6-source passive + active subdomain scan, then auto-probe HTTP/SNI
sniscanx sub -d example.com --active --scan

# Deep SSL/TLS inspection
sniscanx inspect example.com --sni cdn.example.com

# Fast Cloudflare / tunneling port scan
sniscanx ports -t example.com -p cf

# Reverse IP, CIDR info, IP/ASN & DNS lookup
sniscanx revip 1.1.1.1
sniscanx cidr 104.16.0.0/24
sniscanx ipinfo 1.1.1.1
sniscanx dns example.com
```

---

## 👨‍💻 Developer & Community

- 🌐 **Website:** [https://akashdehariya.github.io/Akash-Dehariya/](https://akashdehariya.github.io/Akash-Dehariya/)
- 📢 **Join Telegram Channel:** [https://t.me/Starrrr_Link](https://t.me/Starrrr_Link) (`@Starrrr_Link`)
- 📱 **Android App Companion:** [BugScanX Pro (Rust Engine APK)](https://github.com/akashdehariya/BugScanX-Pro)

> ⚠️ **Disclaimer:** Use SNIScanX only on domains, IPs, and networks you own or have explicit permission to test.
