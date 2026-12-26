"""Smart GitHub auto-updater for SNIScanX (raw JSON check + git pull / zip fallback)."""

import json
import os
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Optional, Tuple

from . import ui
from .config import BASE_DIR, GITHUB_REPO, GITHUB_URL, RAW_VERSION_URL, VERSION


def _parse_ver(v: str) -> Tuple[int, ...]:
    nums = []
    for part in str(v).strip().lstrip("vV").split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        nums.append(int(digits) if digits else 0)
    return tuple(nums or [0])


def check_remote_version(timeout: float = 4.0) -> Optional[dict]:
    """Fetch version.json from GitHub main branch silently."""
    try:
        req = urllib.request.Request(
            f"{RAW_VERSION_URL}?t={os.getpid()}",
            headers={"User-Agent": f"SNIScanX/{VERSION}"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None
    return None


def get_update_notice(timeout: float = 3.0) -> Optional[str]:
    meta = check_remote_version(timeout=timeout)
    if not meta:
        return None
    remote_v = str(meta.get("version", "")).strip()
    if remote_v and _parse_ver(remote_v) > _parse_ver(VERSION):
        notes = str(meta.get("summary", "")).strip()
        return f"v{VERSION} → v{remote_v}" + (f" ({notes})" if notes else "")
    return None


def _run_cmd(cmd: list, cwd: Path) -> Tuple[int, str]:
    try:
        p = subprocess.run(
            cmd,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=60,
        )
        return p.returncode, (p.stdout or "").strip()
    except Exception as exc:
        return 1, str(exc)


def perform_update(interactive: bool = True) -> bool:
    """Update SNIScanX cleanly via git pull (or notify if not a git clone)."""
    ui.header("SNIScanX Auto-Updater", f"Repository: {GITHUB_URL}")
    ui.info(f"Current version: {ui.CYAN}v{VERSION}{ui.RESET}")
    ui.info("Checking GitHub for the latest release...")

    meta = check_remote_version(timeout=6.0)
    if meta:
        remote_v = str(meta.get("version", VERSION)).strip()
        changelog = meta.get("changelog", [])
        if _parse_ver(remote_v) > _parse_ver(VERSION):
            ui.success(f"New version found: {ui.GREEN}v{remote_v}{ui.RESET}")
            if changelog:
                ui.box("What's New", [f"{ui.GREEN}•{ui.RESET} {c}" for c in changelog], ui.GREEN)
        else:
            ui.success(f"You already have the latest version (v{VERSION})!")
            if interactive and not ui.confirm("Force re-sync from GitHub anyway?", False):
                return False
    else:
        ui.warn("Could not reach version.json — trying git fetch directly...")

    git_dir = BASE_DIR / ".git"
    if not git_dir.exists() or not shutil.which("git"):
        ui.error("Git repo or git binary not found.")
        ui.info(f"Re-install via: git clone {GITHUB_URL}")
        return False

    ui.info("Fetching latest commits from origin/main...")
    code, out = _run_cmd(["git", "fetch", "--all", "--prune"], BASE_DIR)
    if code != 0:
        ui.error(f"git fetch failed: {out}")
        return False

    code, diff_stat = _run_cmd(["git", "log", "--oneline", "HEAD..origin/main"], BASE_DIR)
    if code == 0 and diff_stat:
        ui.box("Incoming Updates", [f"{ui.CYAN}{ln}{ui.RESET}" for ln in diff_stat.splitlines()[:10]], ui.CYAN)

    code, pull_out = _run_cmd(["git", "reset", "--hard", "origin/main"], BASE_DIR)
    if code != 0:
        ui.error(f"Update failed: {pull_out}")
        return False

    # Re-apply executable permission
    for script in ("sniscanx.py", "install.sh"):
        p = BASE_DIR / script
        if p.exists():
            try:
                p.chmod(p.stat().st_mode | 0o111)
            except Exception:
                pass

    ui.success("SNIScanX updated successfully! Restarting...")
    if interactive:
        if ui.confirm("Restart SNIScanX now to apply update?", True):
            os.execv(sys.executable, [sys.executable, str(BASE_DIR / "sniscanx.py")])
    return True
