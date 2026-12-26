"""Stylish zero-dependency 24-bit TrueColor ANSI UI library for Termux & Linux."""

import os
import shutil
import sys
import time
from typing import Iterable, List, Optional, Sequence, Tuple

from .config import (
    APP_NAME,
    APP_TAGLINE,
    AUTHOR,
    TELEGRAM_HANDLE,
    TELEGRAM_URL,
    VERSION,
    WEBSITE_URL,
    is_termux,
)

# Check ANSI support
NO_COLOR = os.environ.get("NO_COLOR") is not None


def _rgb(r: int, g: int, b: int) -> str:
    return "" if NO_COLOR else f"\033[38;2;{r};{g};{b}m"


RESET = "" if NO_COLOR else "\033[0m"
BOLD = "" if NO_COLOR else "\033[1m"
DIM = "" if NO_COLOR else "\033[2m"
UNDERLINE = "" if NO_COLOR else "\033[4m"

# Cyberpunk Neon Palette
CYAN = _rgb(0, 229, 255)
GREEN = _rgb(0, 230, 118)
EMERALD = _rgb(16, 185, 129)
AMBER = _rgb(255, 193, 7)
ORANGE = _rgb(255, 138, 101)
RED = _rgb(255, 82, 82)
PURPLE = _rgb(179, 136, 255)
PINK = _rgb(244, 114, 182)
BLUE = _rgb(96, 165, 250)
WHITE = _rgb(241, 245, 249)
MUTED = _rgb(148, 163, 184)
DARK = _rgb(71, 85, 105)

ASCII_LOGO = [
    r"   ____  _   _ ___ ____                  __  __",
    r"  / ___|| \ | |_ _/ ___|  ___ __ _ _ __  \ \/ /",
    r"  \___ \|  \| || |\___ \ / __/ _` | '_ \  \  / ",
    r"   ___) | |\  || | ___) | (_| (_| | | | | /  \ ",
    r"  |____/|_| \_|___|____/ \___\__,_|_| |_|/_/\_" + "\\",
]


def term_width() -> int:
    try:
        return max(52, min(108, shutil.get_terminal_size((72, 24)).columns))
    except Exception:
        return 72


def clear() -> None:
    if sys.stdout.isatty():
        os.system("clear" if os.name != "nt" else "cls")


def gradient_text(text: str, start: Tuple[int, int, int], end: Tuple[int, int, int]) -> str:
    if NO_COLOR or not text:
        return text
    n = max(1, len(text) - 1)
    out = []
    for i, ch in enumerate(text):
        r = int(start[0] + (end[0] - start[0]) * i / n)
        g = int(start[1] + (end[1] - start[1]) * i / n)
        b = int(start[2] + (end[2] - start[2]) * i / n)
        out.append(f"\033[38;2;{r};{g};{b}m{ch}")
    return "".join(out) + RESET


def line(char: str = "─", color: str = DARK) -> str:
    return f"{color}{char * term_width()}{RESET}"


def print_banner(update_notice: Optional[str] = None) -> None:
    w = term_width()
    print()
    for idx, row in enumerate(ASCII_LOGO):
        grad = gradient_text(row, (0, 229, 255), (0, 230, 118))
        print(f"{BOLD}{grad}{RESET}")
    print()
    print(f"  {BOLD}{WHITE}{APP_NAME} v{VERSION}{RESET}  {DARK}•{RESET}  {CYAN}{APP_TAGLINE}{RESET}")
    env_label = "Termux" if is_termux() else sys.platform.capitalize()
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}"
    print(
        f"  {DARK}By {WHITE}{AUTHOR}{DARK}  │  {GREEN}Asyncio Engine{DARK}  │  {PURPLE}Python {py_ver} ({env_label}){RESET}"
    )
    print(line("═", DARK))
    print(f"  {CYAN}🌐 Website :{RESET} {UNDERLINE}{WHITE}{WEBSITE_URL}{RESET}")
    print(f"  {BLUE}📢 Telegram:{RESET} {UNDERLINE}{WHITE}{TELEGRAM_URL}{RESET}  {DIM}({TELEGRAM_HANDLE} — Join for updates!){RESET}")
    if update_notice:
        print(line("─", AMBER))
        print(f"  {AMBER}{BOLD}⬆ UPDATE AVAILABLE:{RESET} {WHITE}{update_notice}{RESET}  {DIM}(Run option [U] or --update){RESET}")
    print(line("═", DARK))


def header(title: str, subtitle: str = "") -> None:
    print()
    print(f"  {CYAN}{BOLD}▸ {title}{RESET}")
    if subtitle:
        print(f"    {MUTED}{subtitle}{RESET}")
    print(line("─", DARK))


def info(msg: str) -> None:
    print(f"  {CYAN}[*]{RESET} {WHITE}{msg}{RESET}")


def success(msg: str) -> None:
    print(f"  {GREEN}[✓]{RESET} {WHITE}{msg}{RESET}")


def warn(msg: str) -> None:
    print(f"  {AMBER}[!]{RESET} {AMBER}{msg}{RESET}")


def error(msg: str) -> None:
    print(f"  {RED}[✗]{RESET} {RED}{msg}{RESET}")


def prompt(label: str, default: str = "") -> str:
    hint = f" {DARK}[{default}]{RESET}" if default != "" else ""
    try:
        val = input(f"  {CYAN}❯{RESET} {WHITE}{label}{hint}: {RESET}").strip()
        return val if val != "" else default
    except (EOFError, KeyboardInterrupt):
        print()
        return default


def confirm(label: str, default: bool = True) -> bool:
    hint = "Y/n" if default else "y/N"
    ans = prompt(f"{label} ({hint})", "y" if default else "n").lower()
    return ans in ("y", "yes", "ha", "haan", "1", "true")


def pause(msg: str = "Press Enter to return to menu...") -> None:
    try:
        input(f"\n  {DARK}{msg}{RESET}")
    except (EOFError, KeyboardInterrupt):
        print()


def status_color(code: int) -> str:
    if code == 101:
        return CYAN
    if 200 <= code < 300:
        return GREEN
    if 300 <= code < 400:
        return AMBER
    if 400 <= code < 500:
        return ORANGE
    return RED


def progress_bar(done: int, total: int, width: int = 20) -> str:
    if total <= 0:
        return f"{DARK}{'░' * width}{RESET}"
    ratio = max(0.0, min(1.0, done / total))
    filled = int(ratio * width)
    bar = f"{GREEN}{'█' * filled}{DARK}{'░' * (width - filled)}{RESET}"
    pct = f"{ratio * 100:5.1f}%"
    return f"{bar} {CYAN}{pct}{RESET}"


def live_status(done: int, total: int, found: int, speed: float, elapsed: float, label: str = "Scan") -> None:
    bar = progress_bar(done, total, 18)
    sys.stdout.write(
        f"\r  {BOLD}{WHITE}{label}{RESET} {bar}  "
        f"{WHITE}{done}/{total}{RESET}  "
        f"{GREEN}✓ {found}{RESET}  "
        f"{AMBER}{speed:5.0f}/s{RESET}  "
        f"{MUTED}{elapsed:4.1f}s{RESET}   "
    )
    sys.stdout.flush()


def clear_line() -> None:
    sys.stdout.write("\r" + " " * (term_width() + 8) + "\r")
    sys.stdout.flush()


def print_table(headers: Sequence[str], rows: Iterable[Sequence[str]], widths: Optional[Sequence[int]] = None) -> None:
    rows_list = list(rows)
    if not rows_list:
        warn("No items to display.")
        return
    if widths is None:
        widths = [max(len(str(h)), *(len(_strip_ansi(str(r[i]))) for r in rows_list)) for i, h in enumerate(headers)]
    hdr = "  " + "  ".join(f"{CYAN}{BOLD}{str(h).ljust(widths[i])}{RESET}" for i, h in enumerate(headers))
    print(hdr)
    print(line("─", DARK))
    for r in rows_list:
        parts = []
        for i, cell in enumerate(r):
            s = str(cell)
            pad = max(0, widths[i] - len(_strip_ansi(s)))
            parts.append(s + " " * pad)
        print("  " + "  ".join(parts))


def _strip_ansi(s: str) -> str:
    import re
    return re.sub(r"\x1b\[[0-9;]*m", "", s)


def open_url(url: str) -> None:
    """Open URL nicely in Termux / Android / Linux / macOS."""
    cmds = []
    if is_termux():
        cmds.append(["termux-open-url", url])
    cmds.extend([["xdg-open", url], ["open", url]])
    import subprocess
    for cmd in cmds:
        if shutil.which(cmd[0]):
            try:
                subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                success(f"Opened: {url}")
                return
            except Exception:
                pass
    info(f"Open in browser: {UNDERLINE}{CYAN}{url}{RESET}")


def box(title: str, lines_list: List[str], color: str = CYAN) -> None:
    print()
    print(f"  {color}╭─ {BOLD}{title}{RESET}{color} {'─' * max(2, term_width() - len(title) - 7)}╮{RESET}")
    for ln in lines_list:
        print(f"  {color}│{RESET} {ln}")
    print(f"  {color}╰{'─' * max(4, term_width() - 3)}╯{RESET}")
