"""Fast Async Port Scanner, Reverse IP, CIDR Calc/Expander, IP/ASN Geo Info & Latency Benchmark."""

import asyncio
import ipaddress
import json
import socket
import time
import urllib.parse
import urllib.request
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from . import dns_engine, ui
from .config import OUTPUT_DIR, PORT_PRESETS

SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 143: "IMAP", 443: "HTTPS", 465: "SMTPS", 587: "Submission",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL",
    2052: "CF-HTTP", 2053: "CF-HTTPS", 2082: "CF-HTTP", 2083: "CF-HTTPS",
    2086: "CF-HTTP", 2087: "CF-HTTPS", 2095: "CF-HTTP", 2096: "CF-HTTPS",
    3128: "Squid/Proxy", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8000: "HTTP-Alt", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 8880: "CF-HTTP", 8888: "HTTP-Alt", 9000: "HTTP/FastCGI",
    9090: "HTTP-Alt", 9443: "HTTPS-Alt", 27017: "MongoDB",
}


def parse_ports(spec: str) -> List[int]:
    s = spec.strip().lower()
    if s in PORT_PRESETS:
        return list(PORT_PRESETS[s])
    out: List[int] = []
    seen = set()
    for part in re_split_ports(s):
        if "-" in part:
            bits = part.split("-", 1)
            try:
                lo, hi = int(bits[0]), int(bits[1])
                lo = max(1, min(65535, lo))
                hi = max(lo, min(lo + 4096, 65535, hi))
                for p in range(lo, hi + 1):
                    if p not in seen:
                        seen.add(p)
                        out.append(p)
            except ValueError:
                pass
        else:
            try:
                p = int(part)
                if 1 <= p <= 65535 and p not in seen:
                    seen.add(p)
                    out.append(p)
            except ValueError:
                pass
    return out


def re_split_ports(s: str) -> List[str]:
    import re
    return [x.strip() for x in re.split(r"[,\s]+", s) if x.strip()]


async def run_port_scan(
    target: str,
    ports: List[int],
    concurrency: int = 180,
    timeout: float = 2.0,
    grab_banner: bool = True,
    auto_save: bool = True,
) -> List[Tuple[int, str, int, str]]:
    """Returns list of (port, service, latency_ms, banner)."""
    ip = await dns_engine.resolve_ip(target.strip(), timeout=4.0)
    if not ip:
        ui.error(f"Could not resolve target: {target}")
        return []
    if not ports:
        ui.error("No valid ports specified.")
        return []

    ui.header(
        f"Async Port Scanner — {target} ({ip})",
        f"Ports: {len(ports)}  │  Threads: {concurrency}  │  Timeout: {timeout}s  │  Banner: {'ON' if grab_banner else 'OFF'}",
    )

    sem = asyncio.Semaphore(max(1, min(500, concurrency)))
    open_ports: List[Tuple[int, str, int, str]] = []
    done = 0
    total = len(ports)
    t_start = time.monotonic()

    async def scan_one(port: int) -> Optional[Tuple[int, str, int, str]]:
        async with sem:
            t0 = time.monotonic()
            writer = None
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), timeout=timeout
                )
                lat = int((time.monotonic() - t0) * 1000)
                banner = ""
                if grab_banner:
                    try:
                        if port in (80, 8080, 8000, 8880, 8888, 2052, 2082, 2086, 2095, 3128):
                            writer.write(f"HEAD / HTTP/1.0\r\nHost: {target}\r\n\r\n".encode())
                            await asyncio.wait_for(writer.drain(), timeout=0.6)
                        data = await asyncio.wait_for(reader.read(160), timeout=0.7)
                        if data:
                            banner = data.decode("latin-1", errors="ignore").splitlines()[0].strip()[:64]
                    except Exception:
                        pass
                return port, SERVICES.get(port, "TCP"), lat, banner
            except Exception:
                return None
            finally:
                if writer:
                    try:
                        writer.close()
                        await asyncio.wait_for(writer.wait_closed(), timeout=0.3)
                    except Exception:
                        pass

    tasks = [asyncio.create_task(scan_one(p)) for p in ports]
    try:
        for coro in asyncio.as_completed(tasks):
            res = await coro
            done += 1
            if res:
                open_ports.append(res)
                port, svc, lat, banner = res
                ui.clear_line()
                b_str = f"  {ui.MUTED}{banner}{ui.RESET}" if banner else ""
                print(
                    f"  {ui.GREEN}OPEN{ui.RESET}  {ui.CYAN}{port:5d}/tcp{ui.RESET}  "
                    f"{ui.PURPLE}{svc:<12s}{ui.RESET}  {ui.AMBER}{lat:4d}ms{ui.RESET}{b_str}"
                )
            elapsed = max(0.001, time.monotonic() - t_start)
            ui.live_status(done, total, len(open_ports), done / elapsed, elapsed, "Ports")
    except (KeyboardInterrupt, asyncio.CancelledError):
        ui.clear_line()
        ui.warn("Port scan interrupted.")
        for t in tasks:
            t.cancel()

    ui.clear_line()
    open_ports.sort(key=lambda x: x[0])
    ui.success(f"Found {ui.GREEN}{len(open_ports)}{ui.RESET} open port(s) on {ip} ({time.monotonic() - t_start:.2f}s)")

    if auto_save and open_ports:
        p = OUTPUT_DIR / f"ports_{ip.replace(':', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        p.write_text(
            "\n".join(f"{ip}:{pt} | {svc} | {lat}ms | {bn}" for pt, svc, lat, bn in open_ports) + "\n",
            encoding="utf-8",
        )
        ui.info(f"Saved → {p}")
    return open_ports


async def reverse_ip_lookup(target: str) -> List[str]:
    ip = await dns_engine.resolve_ip(target.strip(), timeout=4.0)
    if not ip:
        ui.error("Could not resolve IP.")
        return []
    ui.header(f"Reverse IP Lookup — {target}", f"Resolved IP: {ip}")
    ptr = await dns_engine.reverse_ptr(ip)
    domains: List[str] = []
    seen = set()
    if ptr:
        domains.append(ptr)
        seen.add(ptr.lower())
        ui.info(f"PTR Record: {ui.CYAN}{ptr}{ui.RESET}")

    def _fetch() -> str:
        req = urllib.request.Request(
            f"https://api.hackertarget.com/reverseiplookup/?q={urllib.parse.quote(ip)}",
            headers={"User-Agent": "SNIScanX/2.0"},
        )
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            return resp.read().decode("utf-8", errors="ignore")

    loop = asyncio.get_running_loop()
    try:
        body = await loop.run_in_executor(None, _fetch)
        if body.strip().startswith(("error", "API count", "No DNS")):
            ui.warn(body.strip())
        else:
            for ln in body.splitlines():
                d = ln.strip()
                if d and "." in d and " " not in d and d.lower() not in seen:
                    seen.add(d.lower())
                    domains.append(d)
    except Exception as exc:
        ui.warn(f"Reverse IP API error: {exc}")

    if domains:
        ui.success(f"Found {ui.GREEN}{len(domains)}{ui.RESET} domain(s) on {ip}:")
        for d in domains[:50]:
            print(f"    {ui.WHITE}{d}{ui.RESET}")
        if len(domains) > 50:
            ui.info(f"... and {len(domains) - 50} more (saved to file)")
        p = OUTPUT_DIR / f"revip_{ip.replace(':', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        p.write_text("\n".join(domains) + "\n", encoding="utf-8")
        ui.info(f"Saved → {p}")
    return domains


def cidr_info_and_expand(cidr_str: str, expand_limit: int = 4096) -> List[str]:
    try:
        net = ipaddress.ip_network(cidr_str.strip(), strict=False)
    except ValueError as exc:
        ui.error(f"Invalid CIDR: {exc}")
        return []
    hosts = list(net.hosts()) if net.num_addresses <= 65536 else []
    first_h = str(hosts[0]) if hosts else str(net.network_address)
    last_h = str(hosts[-1]) if hosts else str(net.broadcast_address)
    ui.box(
        f"CIDR Info — {net}",
        [
            f"{ui.CYAN}Network   :{RESET_PAD()}{net.network_address}",
            f"{ui.CYAN}Broadcast :{RESET_PAD()}{net.broadcast_address}",
            f"{ui.CYAN}Netmask   :{RESET_PAD()}{net.netmask}",
            f"{ui.CYAN}Range     :{RESET_PAD()}{first_h} → {last_h}",
            f"{ui.CYAN}Total IPs :{RESET_PAD()}{net.num_addresses:,}  (Usable: {max(0, net.num_addresses - 2):,})",
        ],
        ui.PURPLE,
    )
    ips: List[str] = []
    gen = net.hosts() if net.num_addresses > 2 else net
    for i, ip in enumerate(gen):
        if i >= expand_limit:
            break
        ips.append(str(ip))
    return ips


def RESET_PAD() -> str:
    return f"{ui.RESET} "


async def ip_asn_info(target: str) -> Dict:
    ip = await dns_engine.resolve_ip(target.strip(), timeout=4.0)
    if not ip:
        ui.error("Could not resolve target IP.")
        return {}
    ui.info(f"Fetching IP / ASN / Geo details for {ip}...")

    def _fetch() -> Dict:
        req = urllib.request.Request(
            f"http://ip-api.com/json/{urllib.parse.quote(ip)}?fields=66846719",
            headers={"User-Agent": "SNIScanX/2.0"},
        )
        with urllib.request.urlopen(req, timeout=7.0) as resp:
            return json.loads(resp.read().decode("utf-8", errors="ignore"))

    loop = asyncio.get_running_loop()
    try:
        data = await loop.run_in_executor(None, _fetch)
    except Exception as exc:
        ui.error(f"Lookup failed: {exc}")
        return {}

    if data.get("status") != "success":
        ui.error(str(data.get("message", "Lookup failed")))
        return data

    ui.box(
        f"IP & ASN Intelligence — {ip}",
        [
            f"{ui.CYAN}Country  :{RESET_PAD()}{data.get('country', '')} ({data.get('countryCode', '')}) — {data.get('regionName', '')}, {data.get('city', '')}",
            f"{ui.CYAN}ISP      :{RESET_PAD()}{data.get('isp', '')}",
            f"{ui.CYAN}Org      :{RESET_PAD()}{data.get('org', '')}",
            f"{ui.CYAN}ASN      :{RESET_PAD()}{data.get('as', '')}",
            f"{ui.CYAN}Reverse  :{RESET_PAD()}{data.get('reverse', '') or '—'}",
            f"{ui.CYAN}Timezone :{RESET_PAD()}{data.get('timezone', '')}",
            f"{ui.CYAN}Flags    :{RESET_PAD()}Mobile={data.get('mobile')}  Proxy={data.get('proxy')}  Hosting={data.get('hosting')}",
        ],
        ui.CYAN,
    )
    return data


async def tcp_benchmark(hosts: List[str], port: int = 443, rounds: int = 3) -> None:
    ui.header("TCP Latency Benchmark", f"Port: {port}  │  Rounds per host: {rounds}")
    rows = []
    for raw in hosts:
        h = raw.strip()
        if not h:
            continue
        ip = await dns_engine.resolve_ip(h, timeout=3.0)
        if not ip:
            rows.append([h, "—", f"{ui.RED}DNS Fail{ui.RESET}", "—"])
            continue
        times: List[int] = []
        for _ in range(rounds):
            t0 = time.monotonic()
            writer = None
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=3.0)
                times.append(int((time.monotonic() - t0) * 1000))
            except Exception:
                pass
            finally:
                if writer:
                    try:
                        writer.close()
                        await writer.wait_closed()
                    except Exception:
                        pass
        if times:
            avg = sum(times) / len(times)
            c = ui.GREEN if avg < 150 else (ui.AMBER if avg < 400 else ui.RED)
            rows.append([h, ip, f"{c}{avg:.0f} ms{ui.RESET}", f"{min(times)}/{max(times)} ms"])
        else:
            rows.append([h, ip, f"{ui.RED}Timeout{ui.RESET}", "—"])
    ui.print_table(["Host", "IP", "Avg RTT", "Min/Max"], rows)
