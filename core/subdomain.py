"""6-source Passive Subdomain Discovery + Active Async DNS Brute-Force with Wildcard detection."""

import asyncio
import json
import random
import re
import string
import time
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from . import dns_engine, ui
from .config import DEFAULT_WORDLIST, OUTPUT_DIR

HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")


def normalize_domain(raw: str) -> str:
    d = raw.strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0]
    return d.lstrip("*.").rstrip(".")


def _clean_sub(candidate: str, root: str) -> Optional[str]:
    c = candidate.strip().lower().lstrip("*.").rstrip(".")
    if not c or "*" in c or " " in c:
        return None
    if c == root or c.endswith(f".{root}"):
        if HOST_RE.match(c):
            return c
    return None


def _http_get(url: str, timeout: float = 9.0) -> str:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 SNIScanX/2.0",
            "Accept": "application/json,text/html,text/plain,*/*",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read(3 * 1024 * 1024).decode("utf-8", errors="ignore")


def _src_crtsh(domain: str, timeout: float) -> Tuple[str, List[str]]:
    out: List[str] = []
    try:
        body = _http_get(f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json", timeout)
        data = json.loads(body)
        if isinstance(data, list):
            for entry in data:
                nv = str(entry.get("name_value", ""))
                for ln in nv.splitlines():
                    c = _clean_sub(ln, domain)
                    if c:
                        out.append(c)
    except Exception:
        pass
    return "crt.sh", out


def _src_hackertarget(domain: str, timeout: float) -> Tuple[str, List[str]]:
    out: List[str] = []
    try:
        body = _http_get(f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(domain)}", timeout)
        for ln in body.splitlines():
            if "," in ln:
                c = _clean_sub(ln.split(",", 1)[0], domain)
                if c:
                    out.append(c)
    except Exception:
        pass
    return "hackertarget", out


def _src_otx(domain: str, timeout: float) -> Tuple[str, List[str]]:
    out: List[str] = []
    try:
        body = _http_get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(domain)}/passive_dns",
            timeout,
        )
        data = json.loads(body)
        for rec in data.get("passive_dns", []) or []:
            c = _clean_sub(str(rec.get("hostname", "")), domain)
            if c:
                out.append(c)
    except Exception:
        pass
    return "otx", out


def _src_rapiddns(domain: str, timeout: float) -> Tuple[str, List[str]]:
    out: List[str] = []
    try:
        body = _http_get(f"https://rapiddns.io/subdomain/{urllib.parse.quote(domain)}?full=1", timeout)
        pattern = re.compile(rf"([a-zA-Z0-9._-]+\.{re.escape(domain)})", re.IGNORECASE)
        for m in pattern.findall(body):
            c = _clean_sub(m, domain)
            if c:
                out.append(c)
    except Exception:
        pass
    return "rapiddns", out


def _src_anubis(domain: str, timeout: float) -> Tuple[str, List[str]]:
    out: List[str] = []
    try:
        body = _http_get(f"https://jldc.me/anubis/subdomains/{urllib.parse.quote(domain)}", timeout)
        data = json.loads(body)
        if isinstance(data, list):
            for item in data:
                c = _clean_sub(str(item), domain)
                if c:
                    out.append(c)
    except Exception:
        pass
    return "anubis", out


def _src_threatminer(domain: str, timeout: float) -> Tuple[str, List[str]]:
    out: List[str] = []
    try:
        body = _http_get(
            f"https://api.threatminer.org/v2/domain.php?q={urllib.parse.quote(domain)}&rt=5",
            timeout,
        )
        data = json.loads(body)
        for item in data.get("results", []) or []:
            c = _clean_sub(str(item), domain)
            if c:
                out.append(c)
    except Exception:
        pass
    return "threatminer", out


def _src_certspotter(domain: str, timeout: float) -> Tuple[str, List[str]]:
    out: List[str] = []
    try:
        body = _http_get(
            f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(domain)}&include_subdomains=true&expand=dns_names",
            timeout,
        )
        data = json.loads(body)
        if isinstance(data, list):
            for entry in data:
                for dns_name in entry.get("dns_names", []) or []:
                    c = _clean_sub(str(dns_name), domain)
                    if c:
                        out.append(c)
    except Exception:
        pass
    return "certspotter", out


def _src_urlscan(domain: str, timeout: float) -> Tuple[str, List[str]]:
    out: List[str] = []
    try:
        body = _http_get(
            f"https://urlscan.io/api/v1/search/?q=domain:{urllib.parse.quote(domain)}&size=100",
            timeout,
        )
        data = json.loads(body)
        for res in data.get("results", []) or []:
            page = res.get("page") or {}
            c = _clean_sub(str(page.get("domain", "")), domain)
            if c:
                out.append(c)
    except Exception:
        pass
    return "urlscan", out


def _src_wayback(domain: str, timeout: float) -> Tuple[str, List[str]]:
    out: List[str] = []
    try:
        body = _http_get(
            f"https://web.archive.org/cdx/search/cdx?url=*.{urllib.parse.quote(domain)}/*&output=text&fl=original&collapse=urlkey&limit=400",
            timeout,
        )
        pattern = re.compile(rf"https?://([a-zA-Z0-9._-]+\.{re.escape(domain)})", re.IGNORECASE)
        for m in pattern.findall(body):
            c = _clean_sub(m, domain)
            if c:
                out.append(c)
    except Exception:
        pass
    return "wayback", out


def _src_subdomaincenter(domain: str, timeout: float) -> Tuple[str, List[str]]:
    out: List[str] = []
    try:
        body = _http_get(
            f"https://api.subdomain.center/?domain={urllib.parse.quote(domain)}",
            timeout,
        )
        data = json.loads(body)
        if isinstance(data, list):
            for item in data:
                c = _clean_sub(str(item), domain)
                if c:
                    out.append(c)
    except Exception:
        pass
    return "subcenter", out


def _src_digitorus(domain: str, timeout: float) -> Tuple[str, List[str]]:
    out: List[str] = []
    try:
        body = _http_get(
            f"https://certificatedetails.com/?q=%25.{urllib.parse.quote(domain)}",
            timeout,
        )
        pattern = re.compile(rf"([a-zA-Z0-9._-]+\.{re.escape(domain)})", re.IGNORECASE)
        for m in pattern.findall(body):
            c = _clean_sub(m, domain)
            if c:
                out.append(c)
    except Exception:
        pass
    return "digitorus", out


async def detect_wildcard_ip(domain: str) -> Optional[str]:
    rand = "".join(random.choices(string.ascii_lowercase + string.digits, k=14))
    return await dns_engine.resolve_ip(f"{rand}.{domain}", timeout=2.5)


async def run_subdomain_finder(
    raw_domain: str,
    passive: bool = True,
    active: bool = True,
    resolve_ips: bool = True,
    wordlist_path: Optional[Path] = None,
    concurrency: int = 120,
    timeout: float = 3.5,
    auto_save: bool = True,
) -> Dict[str, Tuple[str, str]]:
    """Returns dict: {subdomain: (ip, source)}."""
    domain = normalize_domain(raw_domain)
    if not domain or "." not in domain:
        ui.error("Invalid domain name.")
        return {}

    ui.header(
        f"Subdomain Discovery — {domain}",
        f"Passive (11 sources): {'ON' if passive else 'OFF'}  │  Active Brute: {'ON' if active else 'OFF'}  │  Resolve IPs: {'ON' if resolve_ips else 'OFF'}",
    )

    found: Dict[str, Tuple[str, str]] = {}
    t_start = time.monotonic()

    # 1. Parallel passive discovery across 11 sources
    if passive:
        ui.info("Querying 11 passive sources concurrently...")
        loop = asyncio.get_running_loop()
        sources = [
            _src_crtsh,
            _src_hackertarget,
            _src_otx,
            _src_rapiddns,
            _src_anubis,
            _src_threatminer,
            _src_certspotter,
            _src_urlscan,
            _src_wayback,
            _src_subdomaincenter,
            _src_digitorus,
        ]
        tasks = [loop.run_in_executor(None, fn, domain, 9.0) for fn in sources]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        for r in results:
            if isinstance(r, tuple):
                src_name, items = r
                unique_added = 0
                for sub in items:
                    if sub not in found:
                        found[sub] = ("", src_name)
                        unique_added += 1
                badge_c = ui.GREEN if len(items) > 0 else ui.DARK
                print(f"    {badge_c}• {src_name:<14s}{ui.RESET} {ui.WHITE}{len(items):4d} raw{ui.RESET}  {ui.CYAN}(+{unique_added} unique){ui.RESET}")
        ui.success(f"Passive total: {ui.GREEN}{len(found)}{ui.RESET} unique subdomains")

    # 2. Active async DNS brute-force with wildcard protection
    if active:
        wl_file = wordlist_path or DEFAULT_WORDLIST
        words: List[str] = []
        if wl_file.exists():
            words = list(dict.fromkeys(
                ln.strip().lower() for ln in wl_file.read_text(encoding="utf-8", errors="ignore").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ))
        if not words:
            words = ["www", "api", "cdn", "mail", "app", "m", "dev", "stage", "ws", "vpn", "static", "cloud"]

        wildcard_ip = await detect_wildcard_ip(domain)
        if wildcard_ip:
            ui.warn(f"Wildcard DNS detected ({wildcard_ip}) — filtering wildcard matches automatically!")

        ui.info(f"Running active DNS brute-force with {len(words)} words ({concurrency} async tasks)...")
        sem = asyncio.Semaphore(max(10, min(300, concurrency)))
        done = 0
        total = len(words)
        brute_added = 0
        t_b = time.monotonic()

        async def brute_one(word: str) -> Optional[Tuple[str, str]]:
            sub = f"{word}.{domain}"
            if sub in found:
                return None
            async with sem:
                ip = await dns_engine.resolve_ip(sub, timeout=timeout)
                if ip and ip != wildcard_ip:
                    return sub, ip
                return None

        tasks = [asyncio.create_task(brute_one(w)) for w in words]
        try:
            for coro in asyncio.as_completed(tasks):
                res = await coro
                done += 1
                if res:
                    sub, ip = res
                    if sub not in found:
                        found[sub] = (ip, "dns-brute")
                        brute_added += 1
                        ui.clear_line()
                        print(f"  {ui.GREEN}+{ui.RESET} {ui.WHITE}{sub}{ui.RESET}  {ui.CYAN}{ip}{ui.RESET}  {ui.PURPLE}[dns-brute]{ui.RESET}")
                elapsed = max(0.001, time.monotonic() - t_b)
                ui.live_status(done, total, brute_added, done / elapsed, elapsed, "Brute")
        except (KeyboardInterrupt, asyncio.CancelledError):
            ui.clear_line()
            ui.warn("Brute-force stopped early — keeping discovered subdomains.")
            for t in tasks:
                t.cancel()
        ui.clear_line()
        ui.success(f"Active brute-force added {ui.GREEN}+{brute_added}{ui.RESET} live subdomains")

    # 3. Resolve missing IPs for passive finds if requested
    if resolve_ips and found:
        unresolved = [s for s, (ip, _) in found.items() if not ip]
        if unresolved:
            ui.info(f"Resolving IP addresses for {len(unresolved)} passive subdomains...")
            sem = asyncio.Semaphore(max(10, min(250, concurrency)))
            done = 0
            resolved_cnt = 0
            t_r = time.monotonic()

            async def res_one(sub: str) -> Tuple[str, Optional[str]]:
                async with sem:
                    return sub, await dns_engine.resolve_ip(sub, timeout=min(timeout, 2.5))

            tasks = [asyncio.create_task(res_one(s)) for s in unresolved]
            try:
                for coro in asyncio.as_completed(tasks):
                    sub, ip = await coro
                    done += 1
                    if ip:
                        _, src = found[sub]
                        found[sub] = (ip, src)
                        resolved_cnt += 1
                    elapsed = max(0.001, time.monotonic() - t_r)
                    ui.live_status(done, len(unresolved), resolved_cnt, done / elapsed, elapsed, "DNS")
            except (KeyboardInterrupt, asyncio.CancelledError):
                for t in tasks:
                    t.cancel()
            ui.clear_line()
            ui.success(f"Resolved live IPs for {ui.GREEN}{resolved_cnt}/{len(unresolved)}{ui.RESET} passive hosts")

    elapsed_all = time.monotonic() - t_start
    print(ui.line("─", ui.DARK))
    ui.success(
        f"Total unique subdomains for {ui.CYAN}{domain}{ui.RESET}: "
        f"{ui.GREEN}{len(found)}{ui.RESET}  ({elapsed_all:.2f}s)"
    )

    if auto_save and found:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_d = re.sub(r"[^a-z0-9.-]", "_", domain)
        hosts_path = OUTPUT_DIR / f"sub_{safe_d}_{stamp}.txt"
        details_path = OUTPUT_DIR / f"sub_{safe_d}_details_{stamp}.txt"
        sorted_items = sorted(found.items())
        hosts_path.write_text("\n".join(s for s, _ in sorted_items) + "\n", encoding="utf-8")
        details_path.write_text(
            "\n".join(f"{s} | {ip or 'UNRESOLVED'} | {src}" for s, (ip, src) in sorted_items) + "\n",
            encoding="utf-8",
        )
        # Also save live-only list
        live_only = [s for s, (ip, _) in sorted_items if ip]
        lines = [f"All ({len(sorted_items)})  → {hosts_path}", f"Details      → {details_path}"]
        if live_only:
            live_path = OUTPUT_DIR / f"sub_{safe_d}_live_{stamp}.txt"
            live_path.write_text("\n".join(live_only) + "\n", encoding="utf-8")
            lines.append(f"Live ({len(live_only)})   → {live_path}")
        ui.box("Saved Subdomains", lines, ui.GREEN)

    return found
