"""Ultra-fast async Host & HTTP Response Scanner with SNI, WS 101, DirectNon302 & Custom Payloads."""

import asyncio
import csv
import ipaddress
import json
import re
import socket
import ssl
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import dns_engine, ui
from .config import CDN_SIGNATURES, DEFAULT_UA, OUTPUT_DIR

TLS_PORTS = {443, 8443, 2053, 2083, 2087, 2096, 9443, 465, 993, 995}

SCAN_MODES = {
    "non302": ("DirectNon302", "Flags working HTTP/HTTPS hosts excluding 302 redirects"),
    "direct": ("Direct HTTP", "Standard HTTP/HTTPS status & header probe"),
    "sni": ("SNI Handshake", "Pure TLS handshake with custom/target SNI (super fast)"),
    "ssl_http": ("SSL + HTTP", "Full TLS handshake + HTTP request inspection"),
    "ws": ("WS Upgrade", "WebSocket upgrade probe (detects 101 Switching Protocols)"),
    "payload": ("Custom Payload", "Raw HTTP template with [host] [crlf] [method] [ua]"),
}


@dataclass
class HostResult:
    host: str
    port: int
    ip: str = ""
    mode: str = "non302"
    working: bool = False
    status_code: int = 0
    status_text: str = ""
    server: str = ""
    cdn: str = ""
    location: str = ""
    content_type: str = ""
    content_length: str = ""
    tls_version: str = ""
    cipher: str = ""
    cert_cn: str = ""
    latency_ms: int = 0
    note: str = ""


def clean_host(raw: str) -> str:
    s = raw.strip()
    if not s or s.startswith("#"):
        return ""
    s = re.sub(r"^https?://", "", s, flags=re.IGNORECASE)
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    s = s.split("|", 1)[0].strip()
    if not s.startswith("[") and s.count(":") == 1:
        s = s.split(":", 1)[0]
    return s.strip().lower()


def expand_targets(raw_hosts: List[str], ports: List[int], max_cidr: int = 4096) -> List[Tuple[str, int]]:
    targets: List[Tuple[str, int]] = []
    seen = set()
    for raw in raw_hosts:
        item = raw.strip()
        if not item or item.startswith("#"):
            continue
        # Inline CIDR expansion
        if "/" in item and item[0].isdigit():
            try:
                net = ipaddress.ip_network(item, strict=False)
                for idx, ip in enumerate(net.hosts() if net.num_addresses > 2 else net):
                    if idx >= max_cidr:
                        break
                    ip_s = str(ip)
                    for p in ports:
                        key = (ip_s, p)
                        if key not in seen:
                            seen.add(key)
                            targets.append(key)
                continue
            except ValueError:
                pass
        h = clean_host(item)
        if not h:
            continue
        for p in ports:
            key = (h, p)
            if key not in seen:
                seen.add(key)
                targets.append(key)
    return targets


def detect_cdn(headers: Dict[str, str], server: str) -> str:
    hay = (server + " " + " ".join(f"{k}: {v}" for k, v in headers.items())).lower()
    for name, sigs in CDN_SIGNATURES.items():
        if any(sig in hay for sig in sigs):
            return name
    return ""


def make_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_alpn_protocols(["http/1.1"])
    except Exception:
        pass
    return ctx


def build_request(
    host: str,
    mode: str,
    method: str,
    ua: str,
    custom_payload: str = "",
) -> bytes:
    if mode == "ws":
        req = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"User-Agent: {ua}\r\n\r\n"
        )
        return req.encode("latin-1", errors="ignore")

    if mode == "payload" and custom_payload.strip():
        expanded = (
            custom_payload.replace("[host]", host)
            .replace("[host_port]", host)
            .replace("[method]", method)
            .replace("[protocol]", "HTTP/1.1")
            .replace("[ua]", ua)
            .replace("[crlf]", "\r\n")
            .replace("[cr]", "\r")
            .replace("[lf]", "\n")
        )
        if not expanded.endswith("\r\n\r\n"):
            expanded += "\r\n\r\n"
        return expanded.encode("latin-1", errors="ignore")

    req = (
        f"{method} / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: {ua}\r\n"
        f"Accept: */*\r\n"
        f"Connection: close\r\n\r\n"
    )
    return req.encode("latin-1", errors="ignore")


def parse_http_response(raw: bytes) -> Tuple[int, str, Dict[str, str]]:
    text = raw.decode("latin-1", errors="ignore")
    head = text.split("\r\n\r\n", 1)[0]
    lines = head.split("\r\n")
    status_code = 0
    status_text = ""
    if lines:
        m = re.match(r"^HTTP/\d\.\d\s+(\d{3})\s*(.*)$", lines[0].strip())
        if m:
            status_code = int(m.group(1))
            status_text = m.group(2).strip()[:40]
        else:
            status_text = lines[0].strip()[:40]
    headers: Dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_code, status_text, headers


def _extract_cert_cn(ssl_obj) -> str:
    if not ssl_obj:
        return ""
    try:
        cert = ssl_obj.getpeercert()
        if cert:
            for item in cert.get("subject", ()):
                for k, v in item:
                    if k == "commonName":
                        return str(v)
            for typ, val in cert.get("subjectAltName", ()):
                if typ == "DNS":
                    return str(val)
    except Exception:
        pass
    return ""


async def probe_host(
    host: str,
    port: int,
    mode: str,
    method: str,
    timeout: float,
    ssl_ctx: ssl.SSLContext,
    ua: str,
    custom_sni: str = "",
    proxy_host: str = "",
    proxy_port: Optional[int] = None,
    custom_payload: str = "",
    filter_status: Optional[List[int]] = None,
) -> HostResult:
    res = HostResult(host=host, port=port, mode=mode)
    t0 = time.monotonic()

    connect_host = proxy_host.strip() or host
    connect_port = proxy_port if (proxy_port and proxy_port > 0) else port

    ip = await dns_engine.resolve_ip(connect_host, timeout=min(timeout, 3.0))
    if not ip:
        res.latency_ms = int((time.monotonic() - t0) * 1000)
        res.note = "DNS failed"
        return res
    res.ip = ip

    use_tls = mode in ("sni", "ssl_http") or port in TLS_PORTS
    writer = None
    try:
        if use_tls:
            sni_name = custom_sni.strip() or host
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, connect_port, ssl=ssl_ctx, server_hostname=sni_name),
                timeout=timeout,
            )
            sock = writer.get_extra_info("socket")
            if sock:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except Exception:
                    pass
            ssl_obj = writer.get_extra_info("ssl_object")
            if ssl_obj:
                res.tls_version = ssl_obj.version() or ""
                ciph = ssl_obj.cipher()
                res.cipher = ciph[0] if ciph else ""
                res.cert_cn = _extract_cert_cn(ssl_obj)

            if mode == "sni":
                res.working = True
                res.status_code = 200
                res.status_text = "TLS OK"
                res.latency_ms = int((time.monotonic() - t0) * 1000)
                res.note = f"{res.tls_version} SNI OK"
                return res
        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, connect_port),
                timeout=timeout,
            )
            sock = writer.get_extra_info("socket")
            if sock:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except Exception:
                    pass

        payload = build_request(host, mode, method, ua, custom_payload)
        writer.write(payload)
        await asyncio.wait_for(writer.drain(), timeout=timeout)

        buf = bytearray()
        deadline = time.monotonic() + timeout
        while len(buf) < 8192:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            chunk = await asyncio.wait_for(reader.read(2048), timeout=rem)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\r\n\r\n" in buf:
                break

        code, reason, headers = parse_http_response(bytes(buf))
        res.status_code = code
        res.status_text = reason
        res.server = headers.get("server", "")[:32]
        res.location = headers.get("location", "")[:64]
        res.content_type = headers.get("content-type", "").split(";", 1)[0][:24]
        res.content_length = headers.get("content-length", "")
        res.cdn = detect_cdn(headers, res.server)

    except asyncio.TimeoutError:
        res.note = "Timeout"
    except ssl.SSLError as exc:
        res.note = f"SSL: {str(exc)[:34]}"
    except Exception as exc:
        res.note = str(exc)[:38]
    finally:
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
            except Exception:
                pass

    res.latency_ms = int((time.monotonic() - t0) * 1000)

    if filter_status:
        res.working = res.status_code in filter_status
    elif mode == "non302":
        res.working = res.status_code > 0 and res.status_code != 302
    elif mode == "ws":
        res.working = res.status_code == 101 or (0 < res.status_code < 400)
    else:
        res.working = 0 < res.status_code < 500

    if not res.note:
        if mode == "ws" and res.status_code == 101:
            res.note = "WebSocket 101!"
        elif mode == "non302" and res.status_code == 302:
            res.note = "Skipped (302)"
        elif res.status_code > 0:
            res.note = res.cdn or res.status_text or f"HTTP {res.status_code}"
    return res


def format_result_line(r: HostResult) -> str:
    sc = ui.status_color(r.status_code) if r.status_code else ui.RED
    code_str = f"{sc}{r.status_code:3d}{ui.RESET}" if r.status_code else f"{ui.RED}ERR{ui.RESET}"
    lat_c = ui.GREEN if r.latency_ms < 250 else (ui.AMBER if r.latency_ms < 700 else ui.RED)
    extra = []
    if r.ip:
        extra.append(f"{ui.CYAN}{r.ip}{ui.RESET}")
    if r.cdn:
        extra.append(f"{ui.PURPLE}{r.cdn}{ui.RESET}")
    elif r.server:
        extra.append(f"{ui.PURPLE}{r.server}{ui.RESET}")
    if r.tls_version:
        extra.append(f"{ui.EMERALD}{r.tls_version}{ui.RESET}")
    if r.location:
        extra.append(f"{ui.AMBER}→ {r.location[:32]}{ui.RESET}")
    if r.note and not extra:
        extra.append(f"{ui.MUTED}{r.note}{ui.RESET}")
    meta = f"  {ui.DARK}│{ui.RESET} ".join(extra)
    return f"  {code_str}  {ui.WHITE}{r.host}:{r.port}{ui.RESET}  {lat_c}{r.latency_ms:4d}ms{ui.RESET}  {meta}"


def save_results(results: List[HostResult], prefix: str = "scan") -> Dict[str, Path]:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    saved: Dict[str, Path] = {}
    if not results:
        return saved

    txt_path = OUTPUT_DIR / f"{prefix}_{stamp}.txt"
    with txt_path.open("w", encoding="utf-8") as f:
        for r in results:
            line = f"{r.host}:{r.port} | {r.status_code or 'ERR'} | IP:{r.ip} | {r.latency_ms}ms"
            if r.cdn:
                line += f" | CDN:{r.cdn}"
            if r.server:
                line += f" | {r.server}"
            if r.tls_version:
                line += f" | {r.tls_version}"
            if r.location:
                line += f" | Loc:{r.location}"
            if r.note:
                line += f" | {r.note}"
            f.write(line + "\n")
    saved["txt"] = txt_path

    # Clean host-only list (super handy for VPN configs!)
    hosts_only = sorted({r.host for r in results if r.working})
    if hosts_only:
        clean_path = OUTPUT_DIR / f"{prefix}_working_hosts_{stamp}.txt"
        clean_path.write_text("\n".join(hosts_only) + "\n", encoding="utf-8")
        saved["hosts"] = clean_path

    json_path = OUTPUT_DIR / f"{prefix}_{stamp}.json"
    json_path.write_text(json.dumps([asdict(r) for r in results], indent=2), encoding="utf-8")
    saved["json"] = json_path

    csv_path = OUTPUT_DIR / f"{prefix}_{stamp}.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(asdict(results[0]).keys()))
        w.writeheader()
        for r in results:
            w.writerow(asdict(r))
    saved["csv"] = csv_path

    return saved


async def run_scan(
    raw_hosts: List[str],
    ports: List[int],
    mode: str = "non302",
    method: str = "HEAD",
    concurrency: int = 120,
    timeout: float = 4.0,
    only_working: bool = True,
    ua: str = DEFAULT_UA,
    custom_sni: str = "",
    proxy_host: str = "",
    proxy_port: Optional[int] = None,
    custom_payload: str = "",
    filter_status: Optional[List[int]] = None,
    auto_save: bool = True,
    prefix: str = "hostscan",
) -> List[HostResult]:
    targets = expand_targets(raw_hosts, ports)
    total = len(targets)
    if total == 0:
        ui.warn("No valid target hosts to scan.")
        return []

    mode_label = SCAN_MODES.get(mode, (mode, ""))[0]
    ui.header(
        f"Host & Response Scanner — {mode_label}",
        f"Targets: {total}  │  Ports: {','.join(map(str, ports))}  │  Method: {method}  │  Threads: {concurrency}  │  Timeout: {timeout}s",
    )

    ssl_ctx = make_ssl_context()
    sem = asyncio.Semaphore(max(1, min(500, concurrency)))
    results: List[HostResult] = []
    working_results: List[HostResult] = []
    done = 0
    found = 0
    t_start = time.monotonic()

    # Live streaming file so Ctrl+C never loses discovered working hosts!
    stream_path = OUTPUT_DIR / f"{prefix}_live_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    stream_file = stream_path.open("a", encoding="utf-8") if auto_save else None

    async def worker(h: str, p: int) -> HostResult:
        async with sem:
            return await probe_host(
                h, p, mode, method, timeout, ssl_ctx, ua,
                custom_sni=custom_sni,
                proxy_host=proxy_host,
                proxy_port=proxy_port,
                custom_payload=custom_payload,
                filter_status=filter_status,
            )

    tasks = [asyncio.create_task(worker(h, p)) for h, p in targets]
    try:
        for coro in asyncio.as_completed(tasks):
            r = await coro
            done += 1
            results.append(r)
            if r.working:
                found += 1
                working_results.append(r)
                if stream_file:
                    stream_file.write(f"{r.host}:{r.port} | {r.status_code} | {r.ip} | {r.latency_ms}ms | {r.cdn or r.server}\n")
                    stream_file.flush()

            if (not only_working) or r.working:
                ui.clear_line()
                print(format_result_line(r))

            elapsed = max(0.001, time.monotonic() - t_start)
            ui.live_status(done, total, found, done / elapsed, elapsed, "Scan")
    except (KeyboardInterrupt, asyncio.CancelledError):
        ui.clear_line()
        ui.warn("Scan interrupted — saving discovered results...")
        for t in tasks:
            t.cancel()
    finally:
        if stream_file:
            stream_file.close()

    ui.clear_line()
    elapsed = max(0.001, time.monotonic() - t_start)
    print(ui.line("─", ui.DARK))
    ui.success(
        f"Done in {ui.CYAN}{elapsed:.2f}s{ui.RESET}  │  "
        f"Scanned: {ui.WHITE}{done}/{total}{ui.RESET}  │  "
        f"Working: {ui.GREEN}{found}{ui.RESET}  │  "
        f"Speed: {ui.AMBER}{done / elapsed:.1f} h/s{ui.RESET}"
    )

    # Status code summary
    counts: Dict[str, int] = {}
    for r in results:
        k = str(r.status_code) if r.status_code else "ERR"
        counts[k] = counts.get(k, 0) + 1
    if counts:
        summary = "  ".join(
            f"{ui.status_color(int(k)) if k.isdigit() else ui.RED}{k}:{v}{ui.RESET}"
            for k, v in sorted(counts.items(), key=lambda kv: -kv[1])[:8]
        )
        print(f"  {ui.MUTED}Codes:{ui.RESET} {summary}")

    if auto_save and (working_results or not only_working):
        export_list = working_results if only_working else results
        saved = save_results(export_list, prefix=prefix)
        # Clean up redundant empty stream file
        if stream_path.exists():
            try:
                stream_path.unlink()
            except Exception:
                pass
        if saved:
            ui.box(
                "Saved Results",
                [f"{ui.CYAN}{k.upper():5s}{ui.RESET} → {ui.WHITE}{p}{ui.RESET}" for k, p in saved.items()],
                ui.GREEN,
            )
    elif stream_path.exists() and stream_path.stat().st_size == 0:
        try:
            stream_path.unlink()
        except Exception:
            pass

    return working_results if only_working else results
