#!/usr/bin/env python3
"""SNIScanX — Ultra-Fast Async SNI, Subdomain & HTTP Response Toolkit for Termux & Linux."""

import argparse
import asyncio
import os
import sys
from pathlib import Path
from typing import List, Optional

from core import dns_engine, file_toolkit, host_scanner, net_tools, sni_finder, subdomain, ui, updater
from core.config import (
    APP_NAME,
    AUTHOR,
    DEFAULT_WORDLIST,
    GITHUB_URL,
    OUTPUT_DIR,
    TELEGRAM_HANDLE,
    TELEGRAM_URL,
    VERSION,
    WEBSITE_URL,
    is_termux,
    load_settings,
    save_settings,
)


def _read_hosts_input(msg: str = "Hosts (comma-separated, CIDR, or path to .txt file)") -> List[str]:
    raw = ui.prompt(msg)
    if not raw:
        return []
    p = Path(raw.strip().strip("'\"")).expanduser()
    if p.exists() and p.is_file():
        lines = [ln.strip() for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
        ui.success(f"Loaded {len(lines)} lines from {p}")
        return lines
    return [x.strip() for x in raw.replace(" ", ",").split(",") if x.strip()]


def _show_main_menu(update_notice: Optional[str]) -> str:
    ui.clear()
    ui.print_banner(update_notice=update_notice)
    print(f"  {ui.BOLD}{ui.CYAN}HOST & SNI SCANNING{ui.RESET}")
    print(f"   {ui.GREEN}[1]{ui.RESET}  Host & Response Scanner    {ui.MUTED}(DirectNon302 / Direct / SSL+HTTP){ui.RESET}")
    print(f"   {ui.GREEN}[2]{ui.RESET}  SNI Bug Host Finder        {ui.MUTED}(Bulk TLS SNI spoof & edge test){ui.RESET}")
    print(f"   {ui.GREEN}[3]{ui.RESET}  WebSocket 101 Scanner      {ui.MUTED}(WS Upgrade bug host detector){ui.RESET}")
    print(f"   {ui.GREEN}[4]{ui.RESET}  Custom Payload Scanner     {ui.MUTED}([host] [crlf] [method] [ua]){ui.RESET}")
    print()
    print(f"  {ui.BOLD}{ui.PURPLE}DISCOVERY & RECON{ui.RESET}")
    print(f"   {ui.CYAN}[5]{ui.RESET}  Subdomain Finder (6-Src)   {ui.MUTED}(Passive + Active DNS + Auto-Scan){ui.RESET}")
    print(f"   {ui.CYAN}[6]{ui.RESET}  SSL / TLS Deep Inspector   {ui.MUTED}(Cipher, ALPN, CN, SANs, Expiry){ui.RESET}")
    print(f"   {ui.CYAN}[7]{ui.RESET}  Full DNS Record Lookup     {ui.MUTED}(A, AAAA, CNAME, NS, MX, TXT){ui.RESET}")
    print(f"   {ui.CYAN}[8]{ui.RESET}  Reverse IP Lookup          {ui.MUTED}(Domains hosted on same IP){ui.RESET}")
    print()
    print(f"  {ui.BOLD}{ui.AMBER}NETWORK & TOOLKIT{ui.RESET}")
    print(f"   {ui.AMBER}[9]{ui.RESET}  Async Port Scanner         {ui.MUTED}(Tunneling / CF / Range + Banner){ui.RESET}")
    print(f"   {ui.AMBER}[10]{ui.RESET} CIDR Calc & IP Expander    {ui.MUTED}(Expand /24 → scan instantly){ui.RESET}")
    print(f"   {ui.AMBER}[11]{ui.RESET} IP / ASN / ISP Geo Info    {ui.MUTED}(Country, ASN, Org, Hosting flag){ui.RESET}")
    print(f"   {ui.AMBER}[12]{ui.RESET} TCP Latency Benchmark      {ui.MUTED}(Compare fastest hosts in ms){ui.RESET}")
    print(f"   {ui.AMBER}[13]{ui.RESET} File & List Toolkit        {ui.MUTED}(Clean, Dedupe, Merge, Split, Regex){ui.RESET}")
    print()
    print(f"  {ui.BOLD}{ui.BLUE}SYSTEM & COMMUNITY{ui.RESET}")
    print(f"   {ui.BLUE}[14]{ui.RESET} Settings & Engine Tuning   {ui.MUTED}(Threads, Timeout, DNS, UA){ui.RESET}")
    print(f"   {ui.BLUE}[U]{ui.RESET}  Check & Update Script      {ui.MUTED}(GitHub Self-Updater v{VERSION}){ui.RESET}")
    print(f"   {ui.PINK}[T]{ui.RESET}  Join Telegram Channel      {ui.MUTED}({TELEGRAM_HANDLE}){ui.RESET}")
    print(f"   {ui.CYAN}[W]{ui.RESET}  Open Developer Website     {ui.MUTED}(Akash Dehariya){ui.RESET}")
    print(f"   {ui.RED}[0]{ui.RESET}  Exit")
    print(ui.line("─", ui.DARK))
    return ui.prompt("Choose option", "1").upper()


def _menu_host_scan(cfg: dict, forced_mode: Optional[str] = None) -> None:
    hosts = _read_hosts_input()
    if not hosts:
        ui.warn("Cancelled — no hosts provided.")
        ui.pause()
        return

    mode = forced_mode or ""
    if not mode:
        print(f"\n  {ui.CYAN}Modes:{ui.RESET}")
        keys = list(host_scanner.SCAN_MODES.keys())
        for i, k in enumerate(keys, 1):
            label, desc = host_scanner.SCAN_MODES[k]
            print(f"   {ui.GREEN}[{i}]{ui.RESET} {label:<16s} {ui.MUTED}{desc}{ui.RESET}")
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
    status_raw = ui.prompt("Filter specific status codes (e.g. 200,101 — blank=auto)")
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


def _menu_sni_finder(cfg: dict) -> None:
    hosts = _read_hosts_input("SNI candidates (comma, CIDR, or .txt path)")
    if not hosts:
        ui.pause()
        return
    edge = ui.prompt("Optional target CDN/Edge IP to spoof SNI against (blank=direct)")
    port = int(ui.prompt("TLS Port", "443") or 443)
    threads = int(ui.prompt("Concurrency", str(cfg["concurrency"])) or cfg["concurrency"])
    timeout = float(ui.prompt("Timeout seconds", "3.5") or 3.5)
    asyncio.run(
        sni_finder.run_bulk_sni_finder(
            hosts, target_ip=edge, port=port, concurrency=threads, timeout=timeout, auto_save=bool(cfg["auto_save"])
        )
    )
    ui.pause()


def _menu_subdomain(cfg: dict) -> None:
    domain = ui.prompt("Target root domain (e.g. example.com)")
    if not domain:
        ui.pause()
        return
    passive = ui.confirm("Enable 6-source Passive discovery?", True)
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
        ports = net_tools.parse_ports(ui.prompt("Ports (web / cf / 80,443)", "80,443")) or [80, 443]
        mode = ui.prompt("Mode (non302 / sni / ws / direct)", "non302")
        asyncio.run(
            host_scanner.run_scan(
                live, ports, mode=mode, method=cfg["method"],
                concurrency=cfg["concurrency"], timeout=float(cfg["timeout"]),
                only_working=True, ua=cfg["user_agent"], prefix=f"subscan_{mode}",
            )
        )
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
            print(f"  {ui.CYAN}{rtype:<6s}{ui.RESET} " + f"\n         ".join(f"{ui.WHITE}{v}{ui.RESET}" for v in vals))
        else:
            print(f"  {ui.DARK}{rtype:<6s} —{ui.RESET}")
    ui.pause()


def _menu_settings(cfg: dict) -> None:
    while True:
        ui.header("Settings & Engine Tuning")
        print(f"  {ui.CYAN}[1]{ui.RESET} Concurrency      : {ui.GREEN}{cfg['concurrency']}{ui.RESET}")
        print(f"  {ui.CYAN}[2]{ui.RESET} Timeout (sec)    : {ui.GREEN}{cfg['timeout']}{ui.RESET}")
        print(f"  {ui.CYAN}[3]{ui.RESET} Default Ports    : {ui.GREEN}{','.join(map(str, cfg['ports']))}{ui.RESET}")
        print(f"  {ui.CYAN}[4]{ui.RESET} Default Method   : {ui.GREEN}{cfg['method']}{ui.RESET}")
        print(f"  {ui.CYAN}[5]{ui.RESET} Only Working     : {ui.GREEN}{cfg['only_working']}{ui.RESET}")
        print(f"  {ui.CYAN}[6]{ui.RESET} Auto-Save Output : {ui.GREEN}{cfg['auto_save']}{ui.RESET}")
        print(f"  {ui.CYAN}[7]{ui.RESET} Auto Update Check: {ui.GREEN}{cfg['auto_check_update']}{ui.RESET}")
        print(f"  {ui.CYAN}[8]{ui.RESET} Clear DNS Cache")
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
            _menu_host_scan(cfg)
        elif choice == "2":
            _menu_sni_finder(cfg)
        elif choice == "3":
            _menu_host_scan(cfg, forced_mode="ws")
        elif choice == "4":
            _menu_host_scan(cfg, forced_mode="payload")
        elif choice == "5":
            _menu_subdomain(cfg)
        elif choice == "6":
            _menu_ssl_inspect()
        elif choice == "7":
            _menu_dns_lookup()
        elif choice == "8":
            t = ui.prompt("IP or domain")
            if t:
                asyncio.run(net_tools.reverse_ip_lookup(t))
            ui.pause()
        elif choice == "9":
            t = ui.prompt("Target host or IP")
            if t:
                ps = ui.prompt("Ports or preset (web/cf/proxy/tunnel/top/1-1024)", "cf")
                ports = net_tools.parse_ports(ps)
                grab = ui.confirm("Grab service banners?", True)
                asyncio.run(net_tools.run_port_scan(t, ports, concurrency=cfg["concurrency"], timeout=2.0, grab_banner=grab))
            ui.pause()
        elif choice == "10":
            cidr = ui.prompt("CIDR block (e.g. 104.16.0.0/24)")
            if cidr:
                ips = net_tools.cidr_info_and_expand(cidr)
                if ips and ui.confirm(f"Scan {len(ips)} expanded IPs now?", False):
                    ports = net_tools.parse_ports(ui.prompt("Ports", "80,443")) or [80, 443]
                    mode = ui.prompt("Mode (non302 / sni / ws / direct)", "non302")
                    asyncio.run(host_scanner.run_scan(ips, ports, mode=mode, concurrency=cfg["concurrency"], timeout=float(cfg["timeout"])))
            ui.pause()
        elif choice == "11":
            t = ui.prompt("IP or domain")
            if t:
                asyncio.run(net_tools.ip_asn_info(t))
            ui.pause()
        elif choice == "12":
            hs = _read_hosts_input("Hosts to benchmark (comma or .txt)")
            if hs:
                pt = int(ui.prompt("Port", "443") or 443)
                asyncio.run(net_tools.tcp_benchmark(hs[:50], port=pt))
            ui.pause()
        elif choice == "13":
            file_toolkit.interactive_toolkit()
        elif choice == "14":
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
            print(f"\n  {ui.GREEN}Thanks for using {APP_NAME} v{VERSION}!{ui.RESET}")
            print(f"  {ui.CYAN}Website :{ui.RESET} {WEBSITE_URL}")
            print(f"  {ui.BLUE}Telegram:{ui.RESET} {TELEGRAM_URL} ({TELEGRAM_HANDLE})\n")
            break
        else:
            ui.warn("Invalid choice — try again.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sniscanx",
        description=f"{APP_NAME} v{VERSION} — Ultra-Fast Async SNI, Subdomain & Response Toolkit by {AUTHOR}",
    )
    p.add_argument("-v", "--version", action="store_true", help="Show version & links")
    p.add_argument("-u", "--update", action="store_true", help="Update SNIScanX from GitHub")
    sub = p.add_subparsers(dest="cmd")

    s_scan = sub.add_parser("scan", help="Fast async host & HTTP response scanner")
    s_scan.add_argument("-f", "--file", help="Path to hosts .txt file")
    s_scan.add_argument("-H", "--hosts", help="Comma-separated hosts or CIDR")
    s_scan.add_argument("-m", "--mode", default="non302", choices=list(host_scanner.SCAN_MODES.keys()))
    s_scan.add_argument("-p", "--ports", default="80,443")
    s_scan.add_argument("-X", "--method", default="HEAD")
    s_scan.add_argument("-t", "--threads", type=int, default=120)
    s_scan.add_argument("--timeout", type=float, default=4.0)
    s_scan.add_argument("--sni", default="")
    s_scan.add_argument("--proxy", default="")
    s_scan.add_argument("--all", action="store_true", help="Show all responses (not just working)")

    s_sub = sub.add_parser("sub", help="6-source passive + active subdomain finder")
    s_sub.add_argument("-d", "--domain", required=True)
    s_sub.add_argument("--no-passive", action="store_true")
    s_sub.add_argument("--active", action="store_true", help="Enable active DNS brute-force")
    s_sub.add_argument("-w", "--wordlist", default="")
    s_sub.add_argument("-t", "--threads", type=int, default=120)
    s_sub.add_argument("--scan", action="store_true", help="Auto-scan discovered subdomains")

    s_sni = sub.add_parser("sni", help="Bulk SNI bug host finder")
    s_sni.add_argument("-f", "--file", help="Hosts file")
    s_sni.add_argument("-H", "--hosts", help="Comma-separated hosts")
    s_sni.add_argument("--target", default="", help="Target CDN/edge IP")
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

    s_rev = sub.add_parser("revip", help="Reverse IP lookup")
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
            print(f"\n  {ui.MUTED}Exited.{ui.RESET}")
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
        asyncio.run(net_tools.reverse_ip_lookup(args.target))
    elif args.cmd == "cidr":
        net_tools.cidr_info_and_expand(args.cidr)
    elif args.cmd == "ipinfo":
        asyncio.run(net_tools.ip_asn_info(args.target))
    elif args.cmd == "dns":
        recs = asyncio.run(dns_engine.full_dns_lookup(args.domain))
        for rt, vals in recs.items():
            print(f"  {ui.CYAN}{rt:<6s}{ui.RESET} {', '.join(vals) if vals else '—'}")


if __name__ == "__main__":
    main()
