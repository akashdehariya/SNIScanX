"""Dedicated SNI Finder, TLS Spoof Tester & SSL/Certificate Inspector."""

import asyncio
import json
import socket
import ssl
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import List, Optional

from . import dns_engine, ui
from .config import OUTPUT_DIR


@dataclass
class SniInspectResult:
    host: str
    sni: str
    port: int
    ip: str = ""
    tls_ok: bool = False
    tls_version: str = ""
    cipher: str = ""
    cipher_bits: int = 0
    alpn: str = ""
    subject_cn: str = ""
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    days_left: int = 0
    sans: List[str] = field(default_factory=list)
    latency_ms: int = 0
    error: str = ""


def _parse_asn1_date(raw: str) -> Optional[datetime]:
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _sync_full_tls_inspect(
    ip: str, port: int, sni: str, timeout: float
) -> SniInspectResult:
    res = SniInspectResult(host=ip, sni=sni, port=port, ip=ip)
    t0 = time.monotonic()

    # Use verified context first solely to decode full cert dict (getpeercert() returns dict only when verify!=NONE)
    ctx_verify = ssl.create_default_context()
    ctx_verify.check_hostname = False
    ctx_verify.verify_mode = ssl.CERT_REQUIRED
    try:
        ctx_verify.set_alpn_protocols(["h2", "http/1.1"])
    except Exception:
        pass

    cert_dict = None
    sock = None
    try:
        raw_sock = socket.create_connection((ip, port), timeout=timeout)
        raw_sock.settimeout(timeout)
        raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            sock = ctx_verify.wrap_socket(raw_sock, server_hostname=sni)
            cert_dict = sock.getpeercert()
        except ssl.SSLCertVerificationError:
            # Retry without verification (common for spoofed SNI / direct IP!)
            raw_sock.close()
            raw_sock = socket.create_connection((ip, port), timeout=timeout)
            raw_sock.settimeout(timeout)
            ctx_noverify = ssl.create_default_context()
            ctx_noverify.check_hostname = False
            ctx_noverify.verify_mode = ssl.CERT_NONE
            try:
                ctx_noverify.set_alpn_protocols(["h2", "http/1.1"])
            except Exception:
                pass
            sock = ctx_noverify.wrap_socket(raw_sock, server_hostname=sni)

        res.tls_ok = True
        res.latency_ms = int((time.monotonic() - t0) * 1000)
        res.tls_version = sock.version() or ""
        c = sock.cipher()
        if c:
            res.cipher = c[0]
            res.cipher_bits = c[2] or 0
        try:
            res.alpn = sock.selected_alpn_protocol() or ""
        except Exception:
            pass

        if cert_dict:
            for item in cert_dict.get("subject", ()):
                for k, v in item:
                    if k == "commonName":
                        res.subject_cn = str(v)
            for item in cert_dict.get("issuer", ()):
                for k, v in item:
                    if k == "organizationName" and not res.issuer:
                        res.issuer = str(v)
                    elif k == "commonName" and not res.issuer:
                        res.issuer = str(v)
            res.not_before = str(cert_dict.get("notBefore", ""))
            res.not_after = str(cert_dict.get("notAfter", ""))
            na = _parse_asn1_date(res.not_after)
            if na:
                res.days_left = (na - datetime.now(timezone.utc)).days
            res.sans = [str(v) for typ, v in cert_dict.get("subjectAltName", ()) if typ == "DNS"]
    except Exception as exc:
        res.latency_ms = int((time.monotonic() - t0) * 1000)
        res.error = str(exc)[:90]
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass
    return res


async def inspect_sni(
    target_host: str,
    port: int = 443,
    sni: str = "",
    timeout: float = 5.0,
) -> SniInspectResult:
    sni_use = (sni or target_host).strip()
    ip = await dns_engine.resolve_ip(target_host, timeout=min(timeout, 3.5))
    if not ip:
        return SniInspectResult(
            host=target_host, sni=sni_use, port=port, error="DNS resolution failed"
        )
    loop = asyncio.get_running_loop()
    res = await loop.run_in_executor(None, _sync_full_tls_inspect, ip, port, sni_use, timeout)
    res.host = target_host
    return res


async def run_bulk_sni_finder(
    candidates: List[str],
    target_ip: str = "",
    port: int = 443,
    concurrency: int = 120,
    timeout: float = 3.5,
    auto_save: bool = True,
) -> List[SniInspectResult]:
    """Ultra-fast bulk SNI bug host verifier (optionally spoofed against a single target CDN/edge IP!)."""
    clean = list(dict.fromkeys(c.strip().lower() for c in candidates if c.strip() and not c.strip().startswith("#")))
    total = len(clean)
    if total == 0:
        ui.warn("No SNI candidates provided.")
        return []

    target_desc = f"Target Edge: {target_ip}:{port}" if target_ip else f"Direct TLS :{port}"
    ui.header(
        "SNI Bug Host Finder",
        f"Candidates: {total}  │  {target_desc}  │  Threads: {concurrency}  │  Timeout: {timeout}s",
    )

    fixed_ip = ""
    if target_ip:
        fixed_ip = await dns_engine.resolve_ip(target_ip, timeout=4.0) or target_ip

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except Exception:
        pass

    sem = asyncio.Semaphore(max(1, min(400, concurrency)))
    found_list: List[SniInspectResult] = []
    done = 0
    t_start = time.monotonic()

    async def test_one(sni_host: str) -> SniInspectResult:
        async with sem:
            t0 = time.monotonic()
            ip = fixed_ip or await dns_engine.resolve_ip(sni_host, timeout=min(timeout, 2.5))
            if not ip:
                return SniInspectResult(host=sni_host, sni=sni_host, port=port, error="DNS fail")
            writer = None
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port, ssl=ctx, server_hostname=sni_host),
                    timeout=timeout,
                )
                ssl_obj = writer.get_extra_info("ssl_object")
                ver = ssl_obj.version() if ssl_obj else ""
                ciph = ssl_obj.cipher() if ssl_obj else None
                alpn = ""
                try:
                    alpn = ssl_obj.selected_alpn_protocol() or ""
                except Exception:
                    pass
                lat = int((time.monotonic() - t0) * 1000)
                return SniInspectResult(
                    host=sni_host,
                    sni=sni_host,
                    port=port,
                    ip=ip,
                    tls_ok=True,
                    tls_version=ver or "",
                    cipher=ciph[0] if ciph else "",
                    cipher_bits=ciph[2] if ciph else 0,
                    alpn=alpn,
                    latency_ms=lat,
                )
            except Exception as exc:
                return SniInspectResult(
                    host=sni_host,
                    sni=sni_host,
                    port=port,
                    ip=ip,
                    latency_ms=int((time.monotonic() - t0) * 1000),
                    error=str(exc)[:45],
                )
            finally:
                if writer:
                    try:
                        writer.close()
                        await asyncio.wait_for(writer.wait_closed(), timeout=0.4)
                    except Exception:
                        pass

    tasks = [asyncio.create_task(test_one(h)) for h in clean]
    try:
        for coro in asyncio.as_completed(tasks):
            r = await coro
            done += 1
            if r.tls_ok:
                found_list.append(r)
                ui.clear_line()
                lat_c = ui.GREEN if r.latency_ms < 250 else ui.AMBER
                alpn_s = f" {ui.PURPLE}ALPN:{r.alpn}{ui.RESET}" if r.alpn else ""
                print(
                    f"  {ui.GREEN}TLS OK{ui.RESET}  {ui.WHITE}{r.sni}{ui.RESET}  "
                    f"{lat_c}{r.latency_ms:4d}ms{ui.RESET}  {ui.CYAN}{r.tls_version}{ui.RESET}  "
                    f"{ui.MUTED}{r.ip}{ui.RESET}{alpn_s}"
                )
            elapsed = max(0.001, time.monotonic() - t_start)
            ui.live_status(done, total, len(found_list), done / elapsed, elapsed, "SNI")
    except (KeyboardInterrupt, asyncio.CancelledError):
        ui.clear_line()
        ui.warn("SNI scan interrupted — keeping results...")
        for t in tasks:
            t.cancel()

    ui.clear_line()
    elapsed = max(0.001, time.monotonic() - t_start)
    ui.success(
        f"SNI Scan finished in {ui.CYAN}{elapsed:.2f}s{ui.RESET}  │  "
        f"Working SNI: {ui.GREEN}{len(found_list)}/{total}{ui.RESET}  │  "
        f"Speed: {ui.AMBER}{done / elapsed:.1f}/s{ui.RESET}"
    )

    if auto_save and found_list:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        txt = OUTPUT_DIR / f"sni_working_{stamp}.txt"
        txt.write_text("\n".join(r.sni for r in found_list) + "\n", encoding="utf-8")
        js = OUTPUT_DIR / f"sni_working_{stamp}.json"
        js.write_text(json.dumps([asdict(r) for r in found_list], indent=2), encoding="utf-8")
        ui.box("Saved Working SNIs", [f"TXT  → {txt}", f"JSON → {js}"], ui.GREEN)

    return found_list
