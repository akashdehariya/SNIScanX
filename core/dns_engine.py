"""Fast async DNS resolver with TTL cache and DNS-over-HTTPS multi-record lookup."""

import asyncio
import ipaddress
import json
import socket
import time
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

_CACHE: Dict[str, Tuple[List[str], float]] = {}
_CACHE_LOCK = asyncio.Lock()

DOH_ENDPOINTS = [
    ("cloudflare-dns.com", "/dns-query"),
    ("dns.google", "/resolve"),
]


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def clear_cache() -> None:
    _CACHE.clear()


async def resolve_ip(host: str, timeout: float = 3.0) -> Optional[str]:
    """Resolve hostname to IPv4/IPv6 using loop.getaddrinfo + TTL cache."""
    clean = host.strip().lower()
    if not clean:
        return None
    if is_ip(clean):
        return clean

    now = time.monotonic()
    cached = _CACHE.get(clean)
    if cached and cached[1] > now:
        return cached[0][0] if cached[0] else None

    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(clean, None, type=socket.SOCK_STREAM),
            timeout=timeout,
        )
        ips = []
        for info in infos:
            addr = info[4][0]
            if addr not in ips:
                ips.append(addr)
        if ips:
            # Prefer IPv4 first for speed/compatibility
            ips.sort(key=lambda x: 0 if "." in x else 1)
            if len(_CACHE) > 10000:
                _CACHE.clear()
            _CACHE[clean] = (ips, now + 180.0)
            return ips[0]
    except Exception:
        pass

    # Fallback: quick DoH A lookup for restricted networks
    doh = await doh_query(clean, "A", timeout=timeout)
    if doh:
        _CACHE[clean] = (doh, now + 180.0)
        return doh[0]
    return None


async def resolve_all_ips(host: str, timeout: float = 3.5) -> List[str]:
    clean = host.strip().lower()
    if is_ip(clean):
        return [clean]
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(clean, None, type=socket.SOCK_STREAM),
            timeout=timeout,
        )
        out = []
        for info in infos:
            addr = info[4][0]
            if addr not in out:
                out.append(addr)
        return sorted(out, key=lambda x: 0 if "." in x else 1)
    except Exception:
        return await doh_query(clean, "A", timeout=timeout)


def _sync_doh(name: str, rtype: str, timeout: float) -> List[str]:
    q = urllib.parse.urlencode({"name": name, "type": rtype})
    for host, path in DOH_ENDPOINTS:
        try:
            req = urllib.request.Request(
                f"https://{host}{path}?{q}",
                headers={"Accept": "application/dns-json", "User-Agent": "SNIScanX/2.0"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                answers = data.get("Answer") or []
                return [str(a.get("data", "")).strip().rstrip(".") for a in answers if a.get("data")]
        except Exception:
            continue
    return []


async def doh_query(name: str, rtype: str = "A", timeout: float = 4.0) -> List[str]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _sync_doh, name.strip(), rtype.upper(), timeout)


async def reverse_ptr(ip: str, timeout: float = 3.0) -> str:
    loop = asyncio.get_running_loop()
    try:
        res = await asyncio.wait_for(loop.getnameinfo((ip.strip(), 0), 0), timeout=timeout)
        host = res[0]
        return host if host != ip.strip() else ""
    except Exception:
        return ""


async def full_dns_lookup(domain: str, timeout: float = 4.5) -> Dict[str, List[str]]:
    types = ["A", "AAAA", "CNAME", "NS", "MX", "TXT"]
    tasks = [doh_query(domain, t, timeout) for t in types]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    out: Dict[str, List[str]] = {}
    for t, r in zip(types, results):
        out[t] = r if isinstance(r, list) else []
    return out
