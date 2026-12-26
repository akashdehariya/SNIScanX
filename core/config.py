"""Global configuration, branding, presets, and paths for SNIScanX."""

import json
import os
from pathlib import Path

APP_NAME = "SNIScanX"
APP_TAGLINE = "Ultra-Fast Async SNI • Subdomain • Response Toolkit"
VERSION = "2.0.0"
AUTHOR = "Akash Dehariya"

# Official links
WEBSITE_URL = "https://akashdehariya.github.io/Akash-Dehariya/"
TELEGRAM_URL = "https://t.me/Starrrr_Link"
TELEGRAM_HANDLE = "@Starrrr_Link"
GITHUB_REPO = "akashdehariya/SNIScanX"
GITHUB_URL = f"https://github.com/{GITHUB_REPO}"
RAW_VERSION_URL = f"https://raw.githubusercontent.com/{GITHUB_REPO}/main/version.json"

BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_DIR = BASE_DIR / "output"
WORDLIST_DIR = BASE_DIR / "wordlists"
DEFAULT_WORDLIST = WORDLIST_DIR / "subdomains.txt"
SETTINGS_FILE = BASE_DIR / ".sniscanx_config.json"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
WORDLIST_DIR.mkdir(parents=True, exist_ok=True)

DEFAULT_UA = (
    "Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
)

DEFAULT_SETTINGS = {
    "concurrency": 120,
    "timeout": 4.0,
    "ports": [80, 443],
    "method": "HEAD",
    "user_agent": DEFAULT_UA,
    "auto_save": True,
    "only_working": True,
    "follow_redirects": False,
    "dns_servers": ["1.1.1.1", "8.8.8.8", "9.9.9.9"],
    "auto_check_update": True,
    "wake_lock_hint": True,
}

# Common port presets
PORT_PRESETS = {
    "web": [80, 443],
    "proxy": [80, 443, 8080, 8443, 3128, 8000, 8888],
    "cf": [
        80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880
    ],
    "tunnel": [
        22, 53, 80, 443, 1080, 1194, 2052, 2053, 2082, 2083, 2086, 2087, 2095,
        2096, 3128, 8000, 8080, 8443, 8880, 8888, 9000, 9443
    ],
    "top": [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
        993, 995, 1080, 1194, 1433, 1723, 2052, 2053, 2082, 2083, 2086, 2087,
        2095, 2096, 3128, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 8880,
        8888, 9000, 9090, 9443, 27017
    ],
}

# Known CDN / edge response header & server signatures
CDN_SIGNATURES = {
    "Cloudflare": ("cloudflare", "cf-ray", "cf-cache-status"),
    "CloudFront": ("cloudfront", "x-amz-cf-id", "x-amz-cf-pop"),
    "Fastly": ("fastly", "x-served-by", "x-fastly-request-id"),
    "Akamai": ("akamai", "x-akamai-", "akamaighost"),
    "Google/GWS": ("gws", "esf", "sffe", "x-goog-"),
    "Imperva": ("incapsula", "x-cdn: imperva", "x-iinfo"),
    "BunnyCDN": ("bunnycdn", "cdn-pullzone"),
    "StackPath": ("stackpath", "netdna"),
    "Vercel": ("vercel", "x-vercel-id"),
    "Netlify": ("netlify", "x-nf-request-id"),
    "LiteSpeed": ("litespeed",),
    "Nginx": ("nginx",),
    "Apache": ("apache",),
    "OpenResty": ("openresty",),
}


def load_settings() -> dict:
    cfg = dict(DEFAULT_SETTINGS)
    if SETTINGS_FILE.exists():
        try:
            saved = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                cfg.update(saved)
        except Exception:
            pass
    return cfg


def save_settings(cfg: dict) -> None:
    try:
        SETTINGS_FILE.write_text(
            json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8"
        )
    except Exception:
        pass


def is_termux() -> bool:
    return (
        "TERMUX_VERSION" in os.environ
        or "/data/data/com.termux" in os.environ.get("PREFIX", "")
        or Path("/data/data/com.termux/files/usr").exists()
    )
