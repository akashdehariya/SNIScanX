# Changelog

## v3.0.0 — 2026-12-26 (Supreme Edition)
- **Visual Overhaul:** Vibrant 3D multi-color mosaic block banner (`SNISCANX`), rainbow gradient divider bar, gold-indexed mobile Termux menu (`[01]`–`[21]`).
- **New Features Added:**
  - `[01]` Single Host Deep Probe (HTTP/80 + HTTPS/443 + TLS + ALPN + CDN + cert)
  - `[02]` Browse & Scan (interactive `.txt` picker across cwd, `output/`, and `/sdcard/Download`)
  - `[03]` Quick Test (instant 10-site CDN/TLS check)
  - `[04]` CIDR Scan with built-in CDN presets (`cf1`–`cf4`, `google`, `quad9`)
  - `[05]` Subdomain Enum upgraded from **6 → 11 concurrent sources** (+ CertSpotter, URLScan, Wayback CDX, Subdomain Center, Digitorus)
  - `[06]` Reverse IP + SSL Cert SAN Sniffer
  - `[07]` Domain Extractor (paste raw text or load file)
  - `[08]` Proxy Relay Detector (12 common proxy/edge ports + header analysis)
  - `[09]` Multiplier Hosts (co-hosted domains on same IP)
  - `[10]` Diagnostic Lab (11-probe HTTP/HTTPS/WS/TLS/method matrix)
  - `[11]` Payload Discovery (33 standard HTTP/WS/CDN request templates)
  - `[12]` H2 Detector (bulk HTTP/2 ALPN negotiation scanner)
  - `[13]` Cloud Subdomain Discovery (CDN-backed subdomains filter)

## v2.0.0 — 2026-12-26
- Initial mega-release of **SNIScanX** for Termux & Linux with pure-Python `asyncio`, SNI finder, 6-source subdomain scanner, port scanner, DNS/SSL inspector, file toolkit & GitHub self-updater.
