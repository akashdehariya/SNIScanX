"""Supreme Edition Modules for SNIScanX v3.0.0:
- Single Host Deep Probe
- Interactive Browse & Scan (.txt file browser)
- Quick Test (10 popular hosts)
- Proxy Relay Detector
- Multiplier Hosts (SSL SAN Sniffer + Reverse IP + live HTTP check)
- Diagnostic Lab (HTTP/TLS/ALPN/Method/Header matrix)
- 33-Template HTTP/WS/CDN Payload Tester
- H2 Detector (bulk HTTP/2 ALPN negotiation scanner)
- Cloud Subdomain Discovery (CDN-only subdomain finder)
- Domain Extractor (paste or file)
"""

import asyncio
import json
import re
import ssl
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from . import dns_engine, host_scanner, net_tools, sni_finder, subdomain, ui
from .config import BASE_DIR, CDN_SIGNATURES, DEFAULT_UA, OUTPUT_DIR, QUICK_TEST_HOSTS

DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b")

# 33 standard HTTP / WebSocket / CDN diagnostic request templates
PAYLOAD_TEMPLATES: List[Tuple[str, str]] = [
    ("01. Basic GET", "GET / HTTP/1.1[crlf]Host: [host][crlf]Connection: close[crlf][crlf]"),
    ("02. Basic HEAD", "HEAD / HTTP/1.1[crlf]Host: [host][crlf]Connection: close[crlf][crlf]"),
    ("03. Basic OPTIONS", "OPTIONS / HTTP/1.1[crlf]Host: [host][crlf]Connection: close[crlf][crlf]"),
    ("04. Basic POST", "POST / HTTP/1.1[crlf]Host: [host][crlf]Content-Length: 0[crlf]Connection: close[crlf][crlf]"),
    ("05. HTTP/1.0 GET", "GET / HTTP/1.0[crlf]Host: [host][crlf][crlf]"),
    ("06. Keep-Alive GET", "GET / HTTP/1.1[crlf]Host: [host][crlf]Connection: Keep-Alive[crlf]User-Agent: [ua][crlf][crlf]"),
    ("07. WebSocket Upgrade", "GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==[crlf]Sec-WebSocket-Version: 13[crlf][crlf]"),
    ("08. WS + Keep-Alive", "GET / HTTP/1.1[crlf]Host: [host][crlf]Connection: Keep-Alive, Upgrade[crlf]Upgrade: websocket[crlf][crlf]"),
    ("09. WS /ws Path", "GET /ws HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]Upgrade: websocket[crlf]User-Agent: [ua][crlf][crlf]"),
    ("10. WS /vless Path", "GET /vless HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]Upgrade: websocket[crlf][crlf]"),
    ("11. WS /ssh Path", "GET /ssh HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]Upgrade: websocket[crlf][crlf]"),
    ("12. WS /ray Path", "GET /ray HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]Upgrade: websocket[crlf][crlf]"),
    ("13. WS + Origin", "GET / HTTP/1.1[crlf]Host: [host][crlf]Origin: https://[host][crlf]Connection: Upgrade[crlf]Upgrade: websocket[crlf][crlf]"),
    ("14. X-Online-Host", "GET / HTTP/1.1[crlf]Host: [host][crlf]X-Online-Host: [host][crlf]Connection: Keep-Alive[crlf][crlf]"),
    ("15. X-Forwarded-Host", "GET / HTTP/1.1[crlf]Host: [host][crlf]X-Forwarded-Host: [host][crlf]Connection: close[crlf][crlf]"),
    ("16. X-Forwarded-For", "GET / HTTP/1.1[crlf]Host: [host][crlf]X-Forwarded-For: 127.0.0.1[crlf]Connection: close[crlf][crlf]"),
    ("17. X-Real-IP", "GET / HTTP/1.1[crlf]Host: [host][crlf]X-Real-IP: 127.0.0.1[crlf]Connection: close[crlf][crlf]"),
    ("18. X-Forward-Host", "HEAD / HTTP/1.1[crlf]Host: [host][crlf]X-Forward-Host: [host][crlf]Connection: close[crlf][crlf]"),
    ("19. Robots.txt Probe", "GET /robots.txt HTTP/1.1[crlf]Host: [host][crlf]User-Agent: [ua][crlf]Connection: close[crlf][crlf]"),
    ("20. Favicon Probe", "HEAD /favicon.ico HTTP/1.1[crlf]Host: [host][crlf]Connection: close[crlf][crlf]"),
    ("21. Well-Known Probe", "GET /.well-known/security.txt HTTP/1.1[crlf]Host: [host][crlf]Connection: close[crlf][crlf]"),
    ("22. Cache-Control NoCache", "GET / HTTP/1.1[crlf]Host: [host][crlf]Cache-Control: no-cache[crlf]Pragma: no-cache[crlf]Connection: close[crlf][crlf]"),
    ("23. Range Header 0-1", "GET / HTTP/1.1[crlf]Host: [host][crlf]Range: bytes=0-1[crlf]Connection: close[crlf][crlf]"),
    ("24. Accept JSON", "GET / HTTP/1.1[crlf]Host: [host][crlf]Accept: application/json[crlf]Connection: close[crlf][crlf]"),
    ("25. Accept Encoding Gzip", "GET / HTTP/1.1[crlf]Host: [host][crlf]Accept-Encoding: gzip, deflate[crlf]Connection: close[crlf][crlf]"),
    ("26. CORS Preflight", "OPTIONS / HTTP/1.1[crlf]Host: [host][crlf]Origin: https://example.com[crlf]Access-Control-Request-Method: GET[crlf]Connection: close[crlf][crlf]"),
    ("27. CDN Trace Path", "GET /cdn-cgi/trace HTTP/1.1[crlf]Host: [host][crlf]User-Agent: [ua][crlf]Connection: close[crlf][crlf]"),
    ("28. Lowercase host", "GET / HTTP/1.1[crlf]host: [host][crlf]connection: close[crlf][crlf]"),
    ("29. Double Slash Path", "GET // HTTP/1.1[crlf]Host: [host][crlf]Connection: close[crlf][crlf]"),
    ("30. Query Cache Bust", "GET /?v=sniscanx HTTP/1.1[crlf]Host: [host][crlf]Connection: close[crlf][crlf]"),
    ("31. Mobile Chrome UA", "GET / HTTP/1.1[crlf]Host: [host][crlf]User-Agent: [ua][crlf]Accept-Language: en-US,en;q=0.9[crlf]Connection: close[crlf][crlf]"),
    ("32. PUT Method Check", "PUT / HTTP/1.1[crlf]Host: [host][crlf]Content-Length: 0[crlf]Connection: close[crlf][crlf]"),
    ("33. PATCH Method Check", "PATCH / HTTP/1.1[crlf]Host: [host][crlf]Content-Length: 0[crlf]Connection: close[crlf][crlf]"),
]


async def single_host_probe(target: str, ua: str = DEFAULT_UA) -> None:
    """[01] Deep HTTP + HTTPS + TLS + DNS + CDN report for a single host."""
    h = host_scanner.clean_host(target)
    if not h:
        ui.error("Invalid host.")
        return
    ui.header(f"Single Host Deep Probe — {h}", "Testing HTTP/80, HTTPS/443, TLS, ALPN, CDN & DNS")
    ssl_ctx = host_scanner.make_ssl_context()
    ip = await dns_engine.resolve_ip(h, timeout=4.0)
    r80, r443, tls = await asyncio.gather(
        host_scanner.probe_host(h, 80, "direct", "GET", 5.0, ssl_ctx, ua),
        host_scanner.probe_host(h, 443, "ssl_http", "GET", 5.0, ssl_ctx, ua),
        sni_finder.inspect_sni(h, 443, h, 5.0),
    )
    lines = [
        f"{ui.CYAN}Target / IP  :{ui.RESET} {h}  →  {ui.GREEN}{ip or 'DNS FAIL'}{ui.RESET}",
        f"{ui.CYAN}HTTP  :80    :{ui.RESET} {ui.status_color(r80.status_code) if r80.status_code else ui.RED}{r80.status_code or 'ERR'}{ui.RESET} {r80.status_text}  ({r80.latency_ms}ms)  {ui.PURPLE}{r80.cdn or r80.server or '—'}{ui.RESET}",
        f"{ui.CYAN}HTTPS :443   :{ui.RESET} {ui.status_color(r443.status_code) if r443.status_code else ui.RED}{r443.status_code or 'ERR'}{ui.RESET} {r443.status_text}  ({r443.latency_ms}ms)  {ui.PURPLE}{r443.cdn or r443.server or '—'}{ui.RESET}",
    ]
    if r80.location:
        lines.append(f"{ui.AMBER}HTTP Loc     :{ui.RESET} {r80.location}")
    if r443.location:
        lines.append(f"{ui.AMBER}HTTPS Loc    :{ui.RESET} {r443.location}")
    if tls.tls_ok:
        lines.append(f"{ui.GREEN}TLS / Cipher :{ui.RESET} {tls.tls_version}  │  {tls.cipher}  │  ALPN: {ui.CYAN}{tls.alpn or 'http/1.1'}{ui.RESET}")
        lines.append(f"{ui.GREEN}Certificate  :{ui.RESET} CN={tls.subject_cn or '—'}  │  Issuer={tls.issuer or '—'}  ({tls.days_left}d left)")
        if tls.sans:
            lines.append(f"{ui.PURPLE}SANs ({len(tls.sans)})    :{ui.RESET} {', '.join(tls.sans[:8])}")
    else:
        lines.append(f"{ui.RED}TLS Error    :{ui.RESET} {tls.error}")
    ui.box("Single Host Report", lines, ui.CYAN)


def browse_txt_files() -> Optional[Path]:
    """[02] Interactive Termux-friendly .txt file browser across cwd, output/, and /sdcard/Download."""
    ui.header("Browse & Scan — File Picker", "Scanning Termux & Download folders for .txt host lists")
    roots = [Path.cwd(), OUTPUT_DIR, Path("/sdcard/Download"), Path("/storage/emulated/0/Download")]
    seen = set()
    files: List[Path] = []
    for root in roots:
        if not root.exists():
            continue
        try:
            for p in sorted(root.glob("*.txt")):
                rp = str(p.resolve())
                if rp not in seen and p.is_file():
                    seen.add(rp)
                    files.append(p)
        except Exception:
            continue

    if not files:
        ui.warn("No .txt files found automatically.")
        manual = ui.prompt("Enter full file path manually")
        p = Path(manual.strip().strip("'\"")).expanduser()
        return p if p.exists() else None

    for idx, f in enumerate(files[:30], 1):
        try:
            sz = f.stat().st_size
            sz_s = f"{sz / 1024:.1f}KB" if sz >= 1024 else f"{sz}B"
            lines = sum(1 for _ in f.open("r", encoding="utf-8", errors="ignore"))
        except Exception:
            sz_s, lines = "?", 0
        print(f"  {ui.GOLD}[{idx:02d}]{ui.RESET} {ui.WHITE}{f.name:<34s}{ui.RESET} {ui.CYAN}{lines:5d} lines{ui.RESET}  {ui.MUTED}{sz_s}{ui.RESET}")
    print(f"  {ui.RED}[00]{ui.RESET} Enter custom path / Cancel")

    pick = ui.prompt("Select file number", "1")
    if pick in ("0", "00"):
        manual = ui.prompt("Custom file path (blank = cancel)")
        if not manual:
            return None
        p = Path(manual.strip().strip("'\"")).expanduser()
        return p if p.exists() else None
    try:
        idx = int(pick) - 1
        if 0 <= idx < len(files[:30]):
            return files[idx]
    except ValueError:
        pass
    return None


async def run_quick_test(ua: str = DEFAULT_UA) -> None:
    """[03] Instant 10-site connectivity, CDN & latency check."""
    ui.header("Quick Test — 10 Popular Sites", "Fast HTTP/HTTPS + CDN + TLS check")
    await host_scanner.run_scan(
        QUICK_TEST_HOSTS, [443], mode="ssl_http", method="HEAD",
        concurrency=10, timeout=4.0, only_working=False, ua=ua,
        auto_save=False, prefix="quicktest",
    )


async def proxy_relay_detector(target: str, ua: str = DEFAULT_UA) -> None:
    """[08] Probe common proxy ports and detect Via / Squid / Varnish / Cloudflare / proxy headers."""
    h = host_scanner.clean_host(target)
    ip = await dns_engine.resolve_ip(h, timeout=4.0)
    if not ip:
        ui.error(f"Could not resolve {target}")
        return
    ports = [80, 443, 8080, 8443, 3128, 8000, 8888, 1080, 2052, 2082, 2086, 2095]
    ui.header(f"Proxy Relay Detector — {h} ({ip})", f"Checking {len(ports)} common proxy/edge ports")

    rows = []
    for p in ports:
        t0 = time.monotonic()
        writer = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, p), timeout=2.5)
            req = f"HEAD / HTTP/1.1\r\nHost: {h}\r\nUser-Agent: {ua}\r\nConnection: close\r\n\r\n"
            writer.write(req.encode())
            await asyncio.wait_for(writer.drain(), timeout=2.0)
            raw = await asyncio.wait_for(reader.read(2048), timeout=2.5)
            lat = int((time.monotonic() - t0) * 1000)
            code, reason, hdrs = host_scanner.parse_http_response(raw)
            hints = []
            for key in ("via", "server", "proxy-authenticate", "x-cache", "cf-ray", "x-varnish", "x-forwarded-for"):
                if key in hdrs:
                    hints.append(f"{key}:{hdrs[key][:20]}")
            sc = ui.status_color(code) if code else ui.MUTED
            kind = "Proxy/Relay" if any(k in hdrs for k in ("via", "proxy-authenticate", "x-cache")) else (host_scanner.detect_cdn(hdrs, hdrs.get("server", "")) or "HTTP/TCP")
            rows.append([f":{p}", f"{sc}{code or 'OPEN'}{ui.RESET}", f"{lat}ms", kind, " | ".join(hints)[:36] or "—"])
        except Exception:
            pass
        finally:
            if writer:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

    if rows:
        ui.print_table(["Port", "Code", "RTT", "Detected", "Headers"], rows)
    else:
        ui.warn("No open HTTP/proxy ports responded on common ports.")


async def multiplier_hosts(target: str) -> List[str]:
    """[09] Find co-hosted domains on the same IP using TLS Cert SANs + PTR + Reverse IP API."""
    h = host_scanner.clean_host(target)
    ip = await dns_engine.resolve_ip(h, timeout=4.0)
    if not ip:
        ui.error(f"Could not resolve {target}")
        return []
    ui.header(f"Multiplier Hosts & SSL SAN Sniffer — {h}", f"Target IP: {ip}")

    domains: Set[str] = set()
    # 1. Direct SSL Cert SAN sniffer
    tls = await sni_finder.inspect_sni(ip, port=443, sni=h, timeout=4.5)
    if tls.tls_ok:
        if tls.subject_cn and "." in tls.subject_cn:
            domains.add(tls.subject_cn.lstrip("*.").lower())
        for s in tls.sans:
            domains.add(s.lstrip("*.").lower())
        ui.success(f"SSL Cert Sniffer found {ui.GREEN}{len(domains)}{ui.RESET} CN/SAN host(s) ({tls.tls_version})")

    # 2. PTR + Reverse IP API
    rev = await net_tools.reverse_ip_lookup(ip)
    for d in rev:
        domains.add(d.lower())

    sorted_d = sorted(domains)
    if sorted_d:
        out = OUTPUT_DIR / f"multiplier_{ip.replace(':', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        out.write_text("\n".join(sorted_d) + "\n", encoding="utf-8")
        ui.success(f"Total unique co-hosted domains: {ui.GREEN}{len(sorted_d)}{ui.RESET} → {out}")
    return sorted_d


async def diagnostic_lab(target: str, ua: str = DEFAULT_UA) -> None:
    """[10] Safe protocol & header diagnostic matrix for a single host."""
    h = host_scanner.clean_host(target)
    if not h:
        ui.error("Invalid host.")
        return
    ui.header(f"Diagnostic Lab — {h}", "Testing HTTP/HTTPS, Methods, WS Upgrade, TLS 1.2/1.3 & ALPN")
    ssl_ctx = host_scanner.make_ssl_context()
    checks = [
        ("HTTP :80 GET", 80, "direct", "GET"),
        ("HTTP :80 HEAD", 80, "direct", "HEAD"),
        ("HTTP :80 OPTIONS", 80, "direct", "OPTIONS"),
        ("HTTP :80 WS", 80, "ws", "GET"),
        ("HTTPS :443 GET", 443, "ssl_http", "GET"),
        ("HTTPS :443 HEAD", 443, "ssl_http", "HEAD"),
        ("HTTPS :443 OPTIONS", 443, "ssl_http", "OPTIONS"),
        ("HTTPS :443 WS", 443, "ws", "GET"),
        ("HTTPS :443 SNI", 443, "sni", "HEAD"),
        ("Alt :8080 GET", 8080, "direct", "GET"),
        ("Alt :8443 SSL", 8443, "ssl_http", "HEAD"),
    ]
    tasks = [
        host_scanner.probe_host(h, p, mode, meth, 4.0, ssl_ctx, ua)
        for _, p, mode, meth in checks
    ]
    results = await asyncio.gather(*tasks)
    rows = []
    for (label, _, _, _), r in zip(checks, results):
        sc = ui.status_color(r.status_code) if r.status_code else ui.RED
        code_s = f"{sc}{r.status_code}{ui.RESET}" if r.status_code else f"{ui.RED}ERR{ui.RESET}"
        rows.append([label, code_s, f"{r.latency_ms}ms", r.cdn or r.server or "—", r.tls_version or r.note[:22]])
    ui.print_table(["Probe", "Code", "RTT", "CDN/Server", "TLS/Note"], rows)


async def payload_tester(
    target: str,
    port: int = 80,
    ua: str = DEFAULT_UA,
    concurrency: int = 16,
) -> None:
    """[11] Test target against 33 standard HTTP / WebSocket / CDN request templates."""
    h = host_scanner.clean_host(target)
    if not h:
        ui.error("Invalid host.")
        return
    ui.header(f"Payload Discovery Lab (33 Templates) — {h}:{port}", "Checking HTTP methods, WS paths & header variants")
    ssl_ctx = host_scanner.make_ssl_context()
    sem = asyncio.Semaphore(max(1, min(33, concurrency)))
    rows = []
    working_lines = []

    async def test_tpl(name: str, tpl: str):
        async with sem:
            r = await host_scanner.probe_host(
                h, port, "payload", "GET", 4.0, ssl_ctx, ua, custom_payload=tpl
            )
            return name, r

    results = await asyncio.gather(*(test_tpl(n, t) for n, t in PAYLOAD_TEMPLATES))
    for name, r in results:
        sc = ui.status_color(r.status_code) if r.status_code else ui.RED
        code_s = f"{sc}{r.status_code:3d}{ui.RESET}" if r.status_code else f"{ui.RED}ERR{ui.RESET}"
        badge = f"{ui.CYAN}WS 101!{ui.RESET}" if r.status_code == 101 else (r.cdn or r.server or r.note[:20])
        rows.append([name, code_s, f"{r.latency_ms}ms", badge])
        if r.status_code > 0 and r.status_code != 302:
            working_lines.append(f"{name} | {r.status_code} | {r.latency_ms}ms | {r.cdn or r.server}")

    ui.print_table(["Template", "Code", "RTT", "CDN / Note"], rows)
    if working_lines:
        out = OUTPUT_DIR / f"payloads_{re.sub(r'[^a-z0-9.-]', '_', h)}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        out.write_text("\n".join(working_lines) + "\n", encoding="utf-8")
        ui.success(f"{len(working_lines)}/33 templates responded (non-302) → {out}")


async def h2_detector(
    raw_hosts: List[str],
    port: int = 443,
    concurrency: int = 100,
    timeout: float = 4.0,
) -> List[str]:
    """[12] Bulk HTTP/2 (ALPN h2) capable host detector."""
    clean = list(dict.fromkeys(host_scanner.clean_host(x) for x in raw_hosts if host_scanner.clean_host(x)))
    if not clean:
        ui.warn("No valid hosts provided.")
        return []
    ui.header("H2 Detector (HTTP/2 ALPN Scanner)", f"Targets: {len(clean)}  │  Port: {port}  │  Threads: {concurrency}")

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except Exception:
        pass

    sem = asyncio.Semaphore(max(1, min(300, concurrency)))
    h2_hosts: List[str] = []
    done = 0
    t_start = time.monotonic()

    async def probe(h: str):
        async with sem:
            t0 = time.monotonic()
            ip = await dns_engine.resolve_ip(h, timeout=min(timeout, 2.5))
            if not ip:
                return h, "", "", "", 0
            writer = None
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port, ssl=ctx, server_hostname=h), timeout=timeout
                )
                so = writer.get_extra_info("ssl_object")
                alpn = so.selected_alpn_protocol() if so else ""
                ver = so.version() if so else ""
                return h, ip, alpn or "http/1.1", ver or "", int((time.monotonic() - t0) * 1000)
            except Exception:
                return h, ip, "", "", int((time.monotonic() - t0) * 1000)
            finally:
                if writer:
                    try:
                        writer.close()
                        await asyncio.wait_for(writer.wait_closed(), timeout=0.3)
                    except Exception:
                        pass

    tasks = [asyncio.create_task(probe(h)) for h in clean]
    for coro in asyncio.as_completed(tasks):
        h, ip, alpn, ver, lat = await coro
        done += 1
        if alpn == "h2":
            h2_hosts.append(h)
            ui.clear_line()
            print(f"  {ui.GREEN}H2 OK{ui.RESET}  {ui.WHITE}{h}{ui.RESET}  {ui.CYAN}{ver}{ui.RESET}  {ui.AMBER}{lat:4d}ms{ui.RESET}  {ui.MUTED}{ip}{ui.RESET}")
        elapsed = max(0.001, time.monotonic() - t_start)
        ui.live_status(done, len(clean), len(h2_hosts), done / elapsed, elapsed, "H2")

    ui.clear_line()
    ui.success(f"Found {ui.GREEN}{len(h2_hosts)}/{len(clean)}{ui.RESET} HTTP/2 (h2) capable hosts")
    if h2_hosts:
        out = OUTPUT_DIR / f"h2_hosts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        out.write_text("\n".join(h2_hosts) + "\n", encoding="utf-8")
        ui.info(f"Saved → {out}")
    return h2_hosts


async def cloud_subdomain_discovery(domain: str, concurrency: int = 100, ua: str = DEFAULT_UA) -> List[str]:
    """[13] Discover subdomains hosted specifically behind major CDNs / Cloud edges."""
    ui.header(f"Cloud Subdomain Discovery — {domain}", "Finding CDN-backed subdomains (Cloudflare, Akamai, Fastly, CloudFront, Azure...)")
    found = await subdomain.run_subdomain_finder(
        domain, passive=True, active=True, resolve_ips=True, concurrency=concurrency, auto_save=False
    )
    if not found:
        return []
    live = [s for s, (ip, _) in sorted(found.items()) if ip]
    if not live:
        ui.warn("No live resolving subdomains found.")
        return []

    ui.info(f"Fingerprinting CDN edges across {len(live)} live subdomains...")
    results = await host_scanner.run_scan(
        live, [443], mode="ssl_http", method="HEAD",
        concurrency=concurrency, timeout=3.5, only_working=False, ua=ua,
        auto_save=False, prefix="cloudsub",
    )
    cdn_hits = [r for r in results if r.cdn and r.cdn not in ("Nginx", "Apache", "OpenResty", "LiteSpeed")]
    if cdn_hits:
        ui.box(
            f"CDN Subdomains Found ({len(cdn_hits)})",
            [f"{ui.GREEN}◆{ui.RESET} {ui.WHITE}{r.host:<34s}{ui.RESET} {ui.PURPLE}{r.cdn:<12s}{ui.RESET} {ui.CYAN}{r.status_code}{ui.RESET} {ui.AMBER}{r.latency_ms}ms{ui.RESET}" for r in cdn_hits[:40]],
            ui.CYAN,
        )
        out = OUTPUT_DIR / f"cloud_subs_{re.sub(r'[^a-z0-9.-]', '_', domain)}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        out.write_text("\n".join(r.host for r in cdn_hits) + "\n", encoding="utf-8")
        ui.success(f"Saved {len(cdn_hits)} CDN subdomains → {out}")
    else:
        ui.warn("No major CDN edge signatures detected among live subdomains.")
    return [r.host for r in cdn_hits]


def domain_extractor_interactive() -> None:
    """[07] Extract unique domains from pasted text or any local file."""
    ui.header("Domain Extractor", "Extract clean unique domains from text, logs, HTML or .txt files")
    raw = ui.prompt("File path OR paste raw text directly")
    if not raw:
        return
    p = Path(raw.strip().strip("'\"")).expanduser()
    text = p.read_text(encoding="utf-8", errors="ignore") if (p.exists() and p.is_file()) else raw
    seen: Set[str] = set()
    domains: List[str] = []
    for m in DOMAIN_RE.findall(text):
        d = m.lower().strip(".")
        if d not in seen and not d.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".js")):
            seen.add(d)
            domains.append(d)
    if not domains:
        ui.warn("No domains found.")
        return
    ui.success(f"Extracted {ui.GREEN}{len(domains)}{ui.RESET} unique domain(s):")
    for d in domains[:30]:
        print(f"  {ui.CYAN}◆{ui.RESET} {ui.WHITE}{d}{ui.RESET}")
    if len(domains) > 30:
        ui.info(f"... and {len(domains) - 30} more")
    out = OUTPUT_DIR / f"extracted_domains_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    out.write_text("\n".join(domains) + "\n", encoding="utf-8")
    ui.info(f"Saved → {out}")
