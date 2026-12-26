#!/usr/bin/env python3
"""SNIScanX v3.0.0 — Supreme Edition Ultra-Fast Async SNI, Subdomain & HTTP Response Toolkit."""

import argparse
import asyncio
from pathlib import Path
from typing import List, Optional

from core import (
    dns_engine,
    file_toolkit,
    host_scanner,
    net_tools,
    sni_finder,
    subdomain,
    supreme_tools,
    ui,
    updater,
)
from core.config import (
    APP_NAME,
    AUTHOR,
    CDN_CIDR_PRESETS,
    TELEGRAM_HANDLE,
    TELEGRAM_URL,
    VERSION,
    WEBSITE_URL,
    load_settings,
    save_settings,
)


def _read_hosts_input(msg: str = "Hosts (comma, CIDR, or .txt path)") -> List[str]:
    raw = ui.prompt(msg)
    if not raw:
        return []
    p = Path(raw.strip().strip("'\"")).expanduser()
    if p.exists() and p.is_file():
        lines = [ln.strip() for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
        ui.success(f"Loaded {len(lines)} lines from {p}")
        return lines
    return [x.strip() for x in raw.replace(" ", ",").split(",") if x.strip()]


def _menu_item(code: str, title: str, desc: str, code_color: str = ui.GOLD) -> None:
    print(f" {code_color}[{code}]{ui.RESET} {ui.WHITE}{title:<20s}{ui.RESET} {ui.MUTED}{desc}{ui.RESET}")


def _show_main_menu(update_notice: Optional[str]) -> str:
    ui.clear()
    ui.print_banner(update_notice=update_notice)
    print(f" {ui.GREEN}{ui.BOLD}▸ MAIN MENU{ui.RESET}")
    print()
    _menu_item("01", "Single Host", "Deep HTTP/HTTPS/TLS/CDN probe")
    _menu_item("02", "Browse & Scan", "Auto-pick .txt host list")
    _menu_item("03", "Quick Test", "10 popular CDN/web sites")
    _menu_item("04", "CIDR Scan", "IP range & CDN block scanner")
    _menu_item("05", "Subdomain Enum", "11 passive + active DNS")
    _menu_item("06", "Reverse IP + SSL", "SSL cert SAN domain sniffer")
    _menu_item("07", "Domain Extractor", "Extract domains from text/file")
    _menu_item("08", "Proxy Relay", "Auto-detect proxy & headers")
    _menu_item("09", "Multiplier Hosts", "Co-hosted domains on same IP")
    _menu_item("10", "Diagnostic Lab", "HTTP/WS/TLS method matrix")
    _menu_item("11", "Payload Discovery", "Test 33 HTTP/WS templates")
    _menu_item("12", "H2 Detector", "Find HTTP/2 (ALPN h2) hosts")
    _menu_item("13", "Cloud Subdomain", "Find CDN-backed subdomains")
    print(ui.line("─", ui.DARK))
    _menu_item("14", "SNI Bulk Finder", "Spoof SNI vs target edge IP", ui.CYAN)
    _menu_item("15", "SSL/TLS Inspector", "Cipher, ALPN, CN, SAN, Expiry", ui.CYAN)
    _menu_item("16", "Full DNS Lookup", "A, AAAA, CNAME, NS, MX, TXT", ui.CYAN)
    _menu_item("17", "Port Scanner", "Tunneling/CF/Range + Banner", ui.PURPLE)
    _menu_item("18", "IP / ASN Geo Info", "ISP, Org, ASN, Country flags", ui.PURPLE)
    _menu_item("19", "Latency Benchmark", "Compare fastest hosts (ms)", ui.PURPLE)
    _menu_item("20", "File Toolkit", "Clean, Dedupe, Merge, Regex", ui.AMBER)
    _menu_item("21", "Settings", "Threads, Timeout, DNS, UA", ui.BLUE)
    print(ui.line("─", ui.DARK))
    _menu_item("U ", "Update Script", f"GitHub Self-Updater (v{VERSION})", ui.GREEN)
    _menu_item("T ", "Join Telegram", TELEGRAM_HANDLE, ui.BLUE)
    _menu_item("W ", "Developer Website", "Akash Dehariya", ui.PINK)
    _menu_item("00", "Exit", "", ui.RED)
    print(ui.line("─", ui.DARK))
    return ui.prompt("Choice", "01").strip().upper().lstrip("0") or "0"


def _menu_host_scan(cfg: dict, hosts: Optional[List[str]] = None, forced_mode: Optional[str] = None) -> None:
    if hosts is None:
        hosts = _read_hosts_input()
    if not hosts:
        ui.warn("Cancelled — no hosts provided.")
        ui.pause()
        return

    mode = forced_mode or ""
    if not mode:
        print(f"\n {ui.CYAN}Modes:{ui.RESET}")
        keys = list(host_scanner.SCAN_MODES.keys())
        for i, k in enumerate(keys, 1):
            label, desc = host_scanner.SCAN_MODES[k]
            print(f"  {ui.GOLD}[{i}]{ui.RESET} {ui.WHITE}{label:<16s}{ui.RESET} {ui.MUTED}{desc}{ui.RESET}")
        pick = ui.prompt("Select mode", "1")
        try:
            mode = keys[int(pick) - 1]
        except Exception:
            mode = pick if pick in host_scanner.SCAN_MODES else "non302"

    ports_str = ui.prompt("Ports (web / cf / proxy / 80,443)", ",".join(map(str, cfg["ports"])))
    ports = net_tools.parse_ports(ports_str) or [80, 443]
    method = ui.prompt("HTTP Method (HEAD/GET/POST/OPTIONS)", cfg["method"]).upper() if mode != "sni" else "HEAD"
    threads = int(ui.prompt("Concurrency (10-500)", str(cfg["concurrency"])) or cfg["concurrency"])
    timeout = float(ui.prompt("Timeout seconds", str(cfg["timeout"])) or cfg["timeout"])
    custom_sni = ""
    proxy_host = ""
    proxy_port = None
    custom_payload = ""

    if mode == "payload":
        custom_payload = ui.prompt(
            "Payload template",
            "GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]",
        )
    elif ui.confirm("Use custom SNI / Target Proxy IP?", False):
        custom_sni = ui.prompt("Custom SNI (leave blank for host)")
        proxy_host = ui.prompt("Target Proxy/Edge IP (leave blank for direct)")
        pp = ui.prompt("Proxy Port (blank = same)")
        proxy_port = int(pp) if pp.isdigit() else None

    only_work = ui.confirm("Show/save only working hosts?", bool(cfg["only_working"]))
    status_raw = ui.prompt("Filter status codes (e.g. 200,101 — blank=auto)")
    filter_status = [int(x) for x in status_raw.replace(" ", ",").split(",") if x.strip().isdigit()] or None

    asyncio.run(
        host_scanner.run_scan(
            hosts, ports, mode=mode, method=method, concurrency=threads, timeout=timeout,
            only_working=only_work, ua=cfg["user_agent"], custom_sni=custom_sni,
            proxy_host=proxy_host, proxy_port=proxy_port, custom_payload=custom_payload,
            filter_status=filter_status, auto_save=bool(cfg["auto_save"]),
            prefix=f"scan_{mode}",
        )
    )
    ui.pause()


def _menu_cidr_scan(cfg: dict) -> None:
    ui.header("CIDR Range Bug Host Scanner", "Pick a preset CDN range or enter your own CIDR")
    preset_keys = list(CDN_CIDR_PRESETS.keys())
    for i, k in enumerate(preset_keys, 1):
        name, cidr = CDN_CIDR_PRESETS[k]
        print(f"  {ui.GOLD}[{i}]{ui.RESET} {ui.WHITE}{name:<22s}{ui.RESET} {ui.CYAN}{cidr}{ui.RESET}")
    raw = ui.prompt("Preset # OR custom CIDR (e.g. 104.16.0.0/24)", "1")
    if raw.isdigit() and 1 <= int(raw) <= len(preset_keys):
        cidr = CDN_CIDR_PRESETS[preset_keys[int(raw) - 1]][1]
    else:
        cidr = raw
    ips = net_tools.cidr_info_and_expand(cidr)
    if ips and ui.confirm(f"Scan {len(ips)} IPs now?", True):
        _menu_host_scan(cfg, hosts=ips)
    else:
        ui.pause()


def _menu_subdomain(cfg: dict) -> None:
    domain = ui.prompt("Target root domain (e.g. example.com)")
    if not domain:
        ui.pause()
        return
    passive = ui.confirm("Enable 11-source Passive discovery?", True)
    active = ui.confirm("Enable Active DNS Brute-Force?", True)
    resolve_ips = ui.confirm("Resolve IP addresses for passive finds?", True)
    wl_path = None
    if active:
        wl_raw = ui.prompt("Custom wordlist path (blank = built-in)")
        if wl_raw:
            p = Path(wl_raw.strip().strip("'\"")).expanduser()
            if p.exists():
                wl_path = p
            else:
                ui.warn("Wordlist not found — using built-in.")

    found = asyncio.run(
        subdomain.run_subdomain_finder(
            domain, passive=passive, active=active, resolve_ips=resolve_ips,
            wordlist_path=wl_path, concurrency=cfg["concurrency"],
            timeout=min(float(cfg["timeout"]), 4.0), auto_save=bool(cfg["auto_save"]),
        )
    )
    if found and ui.confirm("Scan discovered subdomains for HTTP/SNI responses now?", True):
        live = [s for s, (ip, _) in sorted(found.items()) if ip] or sorted(found.keys())
        _menu_host_scan(cfg, hosts=live)
    else:
        ui.pause()


def _menu_ssl_inspect() -> None:
    host = ui.prompt("Host or IP")
    if not host:
        ui.pause()
        return
    port = int(ui.prompt("TLS Port", "443") or 443)
    sni = ui.prompt("Custom SNI (blank = same as host)")
    res = asyncio.run(sni_finder.inspect_sni(host, port=port, sni=sni))
    if not res.tls_ok:
        ui.error(f"TLS failed: {res.error}")
    else:
        exp_c = ui.GREEN if res.days_left > 30 else (ui.AMBER if res.days_left > 7 else ui.RED)
        lines = [
            f"{ui.CYAN}Host / IP   :{ui.RESET} {res.host} ({res.ip}:{res.port})",
            f"{ui.CYAN}SNI Sent    :{ui.RESET} {res.sni}",
            f"{ui.CYAN}Handshake   :{ui.RESET} {ui.GREEN}{res.tls_version}{ui.RESET}  ({res.latency_ms}ms)",
            f"{ui.CYAN}Cipher      :{ui.RESET} {res.cipher} ({res.cipher_bits}-bit)",
            f"{ui.CYAN}ALPN        :{ui.RESET} {res.alpn or '—'}",
            f"{ui.CYAN}Subject CN  :{ui.RESET} {res.subject_cn or '—'}",
            f"{ui.CYAN}Issuer      :{ui.RESET} {res.issuer or '—'}",
            f"{ui.CYAN}Expires     :{ui.RESET} {res.not_after or '—'} ({exp_c}{res.days_left} days left{ui.RESET})",
        ]
        if res.sans:
            lines.append(f"{ui.CYAN}SANs ({len(res.sans)})  :{ui.RESET} {', '.join(res.sans[:12])}" + ("..." if len(res.sans) > 12 else ""))
        ui.box("SSL / TLS Deep Inspection", lines, ui.GREEN)
    ui.pause()


def _menu_dns_lookup() -> None:
    domain = ui.prompt("Domain")
    if not domain:
        ui.pause()
        return
    ui.header(f"DNS Records — {domain}", "Via DNS-over-HTTPS (Cloudflare / Google)")
    recs = asyncio.run(dns_engine.full_dns_lookup(domain))
    for rtype, vals in recs.items():
        if vals:
            print(f"  {ui.CYAN}{rtype:<6s}{ui.RESET} " + "\n         ".join(f"{ui.WHITE}{v}{ui.RESET}" for v in vals))
        else:
            print(f"  {ui.DARK}{rtype:<6s} —{ui.RESET}")
    ui.pause()


def _menu_settings(cfg: dict) -> None:
    while True:
        ui.header("Settings & Engine Tuning")
        print(f"  {ui.GOLD}[1]{ui.RESET} Concurrency      : {ui.GREEN}{cfg['concurrency']}{ui.RESET}")
        print(f"  {ui.GOLD}[2]{ui.RESET} Timeout (sec)    : {ui.GREEN}{cfg['timeout']}{ui.RESET}")
        print(f"  {ui.GOLD}[3]{ui.RESET} Default Ports    : {ui.GREEN}{','.join(map(str, cfg['ports']))}{ui.RESET}")
        print(f"  {ui.GOLD}[4]{ui.RESET} Default Method   : {ui.GREEN}{cfg['method']}{ui.RESET}")
        print(f"  {ui.GOLD}[5]{ui.RESET} Only Working     : {ui.GREEN}{cfg['only_working']}{ui.RESET}")
        print(f"  {ui.GOLD}[6]{ui.RESET} Auto-Save Output : {ui.GREEN}{cfg['auto_save']}{ui.RESET}")
        print(f"  {ui.GOLD}[7]{ui.RESET} Auto Update Check: {ui.GREEN}{cfg['auto_check_update']}{ui.RESET}")
        print(f"  {ui.GOLD}[8]{ui.RESET} Clear DNS Cache")
        print(f"  {ui.RED}[0]{ui.RESET} Save & Back")
        pick = ui.prompt("Edit setting", "0")
        if pick == "0":
            save_settings(cfg)
            return
        elif pick == "1":
            cfg["concurrency"] = max(10, min(500, int(ui.prompt("Threads (10-500)", str(cfg["concurrency"])) or 120)))
        elif pick == "2":
            cfg["timeout"] = max(0.5, min(20.0, float(ui.prompt("Timeout seconds", str(cfg["timeout"])) or 4.0)))
        elif pick == "3":
            cfg["ports"] = net_tools.parse_ports(ui.prompt("Ports or preset (web/cf/proxy)", "80,443")) or [80, 443]
        elif pick == "4":
            cfg["method"] = ui.prompt("HTTP method", cfg["method"]).upper()
        elif pick == "5":
            cfg["only_working"] = not cfg["only_working"]
        elif pick == "6":
            cfg["auto_save"] = not cfg["auto_save"]
        elif pick == "7":
            cfg["auto_check_update"] = not cfg["auto_check_update"]
        elif pick == "8":
            dns_engine.clear_cache()
            ui.success("DNS cache cleared!")
            ui.pause()
        save_settings(cfg)


def interactive_loop() -> None:
    cfg = load_settings()
    update_notice = None
    if cfg.get("auto_check_update", True):
        update_notice = updater.get_update_notice(timeout=2.5)

    while True:
        choice = _show_main_menu(update_notice)
        if choice == "1":
            t = ui.prompt("Target host or IP (e.g. example.com)")
            if t:
                asyncio.run(supreme_tools.single_host_probe(t, ua=cfg["user_agent"]))
            ui.pause()
        elif choice == "2":
            picked = supreme_tools.browse_txt_files()
            if picked:
                lines = file_toolkit.read_lines(str(picked))
                _menu_host_scan(cfg, hosts=lines)
        elif choice == "3":
            asyncio.run(supreme_tools.run_quick_test(ua=cfg["user_agent"]))
            ui.pause()
        elif choice == "4":
            _menu_cidr_scan(cfg)
        elif choice == "5":
            _menu_subdomain(cfg)
        elif choice == "6":
            t = ui.prompt("IP or domain")
            if t:
                asyncio.run(supreme_tools.multiplier_hosts(t))
            ui.pause()
        elif choice == "7":
            supreme_tools.domain_extractor_interactive()
            ui.pause()
        elif choice == "8":
            t = ui.prompt("Target host or IP")
            if t:
                asyncio.run(supreme_tools.proxy_relay_detector(t, ua=cfg["user_agent"]))
            ui.pause()
        elif choice == "9":
            t = ui.prompt("IP or domain to find co-hosted domains")
            if t:
                domains = asyncio.run(supreme_tools.multiplier_hosts(t))
                if domains and ui.confirm("Scan co-hosted domains now?", False):
                    _menu_host_scan(cfg, hosts=domains)
                    continue
            ui.pause()
        elif choice == "10":
            t = ui.prompt("Target host or IP")
            if t:
                asyncio.run(supreme_tools.diagnostic_lab(t, ua=cfg["user_agent"]))
            ui.pause()
        elif choice == "11":
            t = ui.prompt("Target host or IP")
            if t:
                pt = int(ui.prompt("Port (80 / 443 / 8080)", "80") or 80)
                asyncio.run(supreme_tools.payload_tester(t, port=pt, ua=cfg["user_agent"]))
            ui.pause()
        elif choice == "12":
            hs = _read_hosts_input("Hosts for H2 detection (comma or .txt)")
            if hs:
                pt = int(ui.prompt("TLS Port", "443") or 443)
                asyncio.run(supreme_tools.h2_detector(hs, port=pt, concurrency=cfg["concurrency"]))
            ui.pause()
        elif choice == "13":
            d = ui.prompt("Domain")
            if d:
                asyncio.run(supreme_tools.cloud_subdomain_discovery(d, concurrency=cfg["concurrency"], ua=cfg["user_agent"]))
            ui.pause()
        elif choice == "14":
            hs = _read_hosts_input("SNI candidates (comma, CIDR, or .txt)")
            if hs:
                edge = ui.prompt("Optional target CDN/Edge IP (blank=direct)")
                pt = int(ui.prompt("TLS Port", "443") or 443)
                asyncio.run(sni_finder.run_bulk_sni_finder(hs, target_ip=edge, port=pt, concurrency=cfg["concurrency"]))
            ui.pause()
        elif choice == "15":
            _menu_ssl_inspect()
        elif choice == "16":
            _menu_dns_lookup()
        elif choice == "17":
            t = ui.prompt("Target host or IP")
            if t:
                ps = ui.prompt("Ports or preset (web/cf/proxy/tunnel/top/1-1024)", "cf")
                ports = net_tools.parse_ports(ps)
                grab = ui.confirm("Grab service banners?", True)
                asyncio.run(net_tools.run_port_scan(t, ports, concurrency=cfg["concurrency"], timeout=2.0, grab_banner=grab))
            ui.pause()
        elif choice == "18":
            t = ui.prompt("IP or domain")
            if t:
                asyncio.run(net_tools.ip_asn_info(t))
            ui.pause()
        elif choice == "19":
            hs = _read_hosts_input("Hosts to benchmark (comma or .txt)")
            if hs:
                pt = int(ui.prompt("Port", "443") or 443)
                asyncio.run(net_tools.tcp_benchmark(hs[:50], port=pt))
            ui.pause()
        elif choice == "20":
            file_toolkit.interactive_toolkit()
        elif choice == "21":
            _menu_settings(cfg)
        elif choice == "U":
            updater.perform_update(interactive=True)
            ui.pause()
        elif choice == "T":
            ui.open_url(TELEGRAM_URL)
            ui.pause()
        elif choice == "W":
            ui.open_url(WEBSITE_URL)
            ui.pause()
        elif choice == "0":
            print(f"\n {ui.GREEN}Thanks for using {APP_NAME} v{VERSION}!{ui.RESET}")
            print(f" {ui.CYAN}Website :{ui.RESET} {WEBSITE_URL}")
            print(f" {ui.BLUE}Telegram:{ui.RESET} {TELEGRAM_URL} ({TELEGRAM_HANDLE})\n")
            break
        else:
            ui.warn("Invalid choice — try again.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sniscanx",
        description=f"{APP_NAME} v{VERSION} Supreme Edition — by {AUTHOR}",
    )
    p.add_argument("-v", "--version", action="store_true", help="Show version & banner")
    p.add_argument("-u", "--update", action="store_true", help="Update SNIScanX from GitHub")
    sub = p.add_subparsers(dest="cmd")

    s_scan = sub.add_parser("scan", help="Fast async host & HTTP response scanner")
    s_scan.add_argument("-f", "--file")
    s_scan.add_argument("-H", "--hosts")
    s_scan.add_argument("-m", "--mode", default="non302", choices=list(host_scanner.SCAN_MODES.keys()))
    s_scan.add_argument("-p", "--ports", default="80,443")
    s_scan.add_argument("-X", "--method", default="HEAD")
    s_scan.add_argument("-t", "--threads", type=int, default=120)
    s_scan.add_argument("--timeout", type=float, default=4.0)
    s_scan.add_argument("--sni", default="")
    s_scan.add_argument("--proxy", default="")
    s_scan.add_argument("--all", action="store_true")

    s_single = sub.add_parser("single", help="Single host deep HTTP/HTTPS/TLS/CDN probe")
    s_single.add_argument("host")

    s_sub = sub.add_parser("sub", help="11-source passive + active subdomain finder")
    s_sub.add_argument("-d", "--domain", required=True)
    s_sub.add_argument("--no-passive", action="store_true")
    s_sub.add_argument("--active", action="store_true")
    s_sub.add_argument("-w", "--wordlist", default="")
    s_sub.add_argument("-t", "--threads", type=int, default=120)
    s_sub.add_argument("--scan", action="store_true")

    s_cloud = sub.add_parser("cloud", help="Cloud/CDN subdomain discovery")
    s_cloud.add_argument("-d", "--domain", required=True)
    s_cloud.add_argument("-t", "--threads", type=int, default=100)

    s_h2 = sub.add_parser("h2", help="HTTP/2 ALPN detector")
    s_h2.add_argument("-f", "--file")
    s_h2.add_argument("-H", "--hosts")
    s_h2.add_argument("-p", "--port", type=int, default=443)

    s_pay = sub.add_parser("payloads", help="Test 33 HTTP/WS/CDN request templates")
    s_pay.add_argument("host")
    s_pay.add_argument("-p", "--port", type=int, default=80)

    s_lab = sub.add_parser("lab", help="Diagnostic Lab protocol/header matrix")
    s_lab.add_argument("host")

    s_proxy = sub.add_parser("proxy", help="Proxy relay detector")
    s_proxy.add_argument("host")

    s_sni = sub.add_parser("sni", help="Bulk SNI bug host finder")
    s_sni.add_argument("-f", "--file")
    s_sni.add_argument("-H", "--hosts")
    s_sni.add_argument("--target", default="")
    s_sni.add_argument("-p", "--port", type=int, default=443)
    s_sni.add_argument("-t", "--threads", type=int, default=120)

    s_insp = sub.add_parser("inspect", help="SSL/TLS certificate inspector")
    s_insp.add_argument("host")
    s_insp.add_argument("-p", "--port", type=int, default=443)
    s_insp.add_argument("--sni", default="")

    s_ports = sub.add_parser("ports", help="Fast async port scanner")
    s_ports.add_argument("-t", "--target", required=True)
    s_ports.add_argument("-p", "--ports", default="cf")
    s_ports.add_argument("--threads", type=int, default=180)

    s_rev = sub.add_parser("revip", help="Reverse IP + SSL SAN sniffer")
    s_rev.add_argument("target")

    s_cidr = sub.add_parser("cidr", help="CIDR calculator & expander")
    s_cidr.add_argument("cidr")

    s_ip = sub.add_parser("ipinfo", help="IP / ASN / ISP geo lookup")
    s_ip.add_argument("target")

    s_dns = sub.add_parser("dns", help="Full DNS lookup via DoH")
    s_dns.add_argument("domain")

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.version:
        ui.print_banner()
        return

    if args.update:
        updater.perform_update(interactive=True)
        return

    if not args.cmd:
        try:
            interactive_loop()
        except KeyboardInterrupt:
            print(f"\n {ui.MUTED}Exited.{ui.RESET}")
        return

    if args.cmd == "scan":
        raw: List[str] = []
        if args.file:
            raw.extend(file_toolkit.read_lines(args.file))
        if args.hosts:
            raw.extend(x.strip() for x in args.hosts.split(",") if x.strip())
        ports = net_tools.parse_ports(args.ports) or [80, 443]
        asyncio.run(
            host_scanner.run_scan(
                raw, ports, mode=args.mode, method=args.method.upper(),
                concurrency=args.threads, timeout=args.timeout,
                only_working=not args.all, custom_sni=args.sni,
                proxy_host=args.proxy,
            )
        )
    elif args.cmd == "single":
        asyncio.run(supreme_tools.single_host_probe(args.host))
    elif args.cmd == "sub":
        wl = Path(args.wordlist).expanduser() if args.wordlist else None
        found = asyncio.run(
            subdomain.run_subdomain_finder(
                args.domain, passive=not args.no_passive, active=args.active,
                wordlist_path=wl, concurrency=args.threads,
            )
        )
        if args.scan and found:
            live = [s for s, (ip, _) in sorted(found.items()) if ip] or sorted(found.keys())
            asyncio.run(host_scanner.run_scan(live, [80, 443], mode="non302", concurrency=args.threads))
    elif args.cmd == "cloud":
        asyncio.run(supreme_tools.cloud_subdomain_discovery(args.domain, concurrency=args.threads))
    elif args.cmd == "h2":
        raw = []
        if args.file:
            raw.extend(file_toolkit.read_lines(args.file))
        if args.hosts:
            raw.extend(x.strip() for x in args.hosts.split(",") if x.strip())
        asyncio.run(supreme_tools.h2_detector(raw, port=args.port))
    elif args.cmd == "payloads":
        asyncio.run(supreme_tools.payload_tester(args.host, port=args.port))
    elif args.cmd == "lab":
        asyncio.run(supreme_tools.diagnostic_lab(args.host))
    elif args.cmd == "proxy":
        asyncio.run(supreme_tools.proxy_relay_detector(args.host))
    elif args.cmd == "sni":
        raw = []
        if args.file:
            raw.extend(file_toolkit.read_lines(args.file))
        if args.hosts:
            raw.extend(x.strip() for x in args.hosts.split(",") if x.strip())
        asyncio.run(sni_finder.run_bulk_sni_finder(raw, target_ip=args.target, port=args.port, concurrency=args.threads))
    elif args.cmd == "inspect":
        r = asyncio.run(sni_finder.inspect_sni(args.host, port=args.port, sni=args.sni))
        if r.tls_ok:
            ui.box("SSL / TLS Inspection", [
                f"Host/IP: {r.host} ({r.ip}:{r.port})",
                f"TLS    : {r.tls_version} | {r.cipher} | ALPN:{r.alpn or '-'}",
                f"CN     : {r.subject_cn} | Issuer: {r.issuer}",
                f"Expiry : {r.not_after} ({r.days_left} days left)",
            ], ui.GREEN)
        else:
            ui.error(r.error)
    elif args.cmd == "ports":
        asyncio.run(net_tools.run_port_scan(args.target, net_tools.parse_ports(args.ports), concurrency=args.threads))
    elif args.cmd == "revip":
        asyncio.run(supreme_tools.multiplier_hosts(args.target))
    elif args.cmd == "cidr":
        net_tools.cidr_info_and_expand(args.cidr)
    elif args.cmd == "ipinfo":
        asyncio.run(net_tools.ip_asn_info(args.target))
    elif args.cmd == "dns":
        recs = asyncio.run(dns_engine.full_dns_lookup(args.domain))
        for rt, vals in recs.items():
            print(f" {ui.CYAN}{rt:<6s}{ui.RESET} {', '.join(vals) if vals else '—'}")


if __name__ == "__main__":
    main()
