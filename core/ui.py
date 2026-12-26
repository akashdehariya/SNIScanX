"""Ultra-colorful 24-bit TrueColor ANSI UI with 3D mosaic block banner & rainbow dividers."""

import os
import re
import shutil
import subprocess
import sys
from typing import Iterable, List, Optional, Sequence, Tuple

from .config import (
    APP_EDITION,
    APP_NAME,
    AUTHOR,
    TELEGRAM_HANDLE,
    TELEGRAM_URL,
    VERSION,
    WEBSITE_URL,
    is_termux,
)

NO_COLOR = os.environ.get("NO_COLOR") is not None


def _rgb(r: int, g: int, b: int) -> str:
    return "" if NO_COLOR else f"\033[38;2;{r};{g};{b}m"


RESET = "" if NO_COLOR else "\033[0m"
BOLD = "" if NO_COLOR else "\033[1m"
DIM = "" if NO_COLOR else "\033[2m"
UNDERLINE = "" if NO_COLOR else "\033[4m"

# Vibrant Supreme Neon Palette
CYAN = _rgb(0, 229, 255)
GREEN = _rgb(0, 230, 118)
LIME = _rgb(118, 255, 3)
EMERALD = _rgb(16, 185, 129)
AMBER = _rgb(255, 196, 0)
GOLD = _rgb(255, 179, 0)
ORANGE = _rgb(255, 138, 101)
RED = _rgb(255, 82, 82)
PURPLE = _rgb(179, 136, 255)
MAGENTA = _rgb(232, 121, 249)
PINK = _rgb(244, 114, 182)
BLUE = _rgb(96, 165, 250)
WHITE = _rgb(248, 250, 252)
MUTED = _rgb(148, 163, 184)
DARK = _rgb(71, 85, 105)

# Bold 5-row block pixel art spelling "SNISCANX" — fits cleanly on mobile Termux!
MOSAIC_LOGO = [
    "██████ ██   ██ ██ ██████  ██████  █████  ██   ██ ██   ██",
    "██     ███  ██ ██ ██     ██      ██   ██ ███  ██  ██ ██ ",
    "██████ ██ █ ██ ██ ██████ ██      ███████ ██ █ ██   ███  ",
    "    ██ ██  ███ ██     ██ ██      ██   ██ ██  ███  ██ ██ ",
    "██████ ██   ██ ██ ██████  ██████ ██   ██ ██   ██ ██   ██",
]

# Colorful mosaic palette inspired by retro-cyber block art
_MOSAIC_COLORS = [
    (0, 230, 118),   # neon green
    (118, 255, 3),   # lime
    (0, 229, 255),   # electric cyan
    (255, 234, 0),   # bright yellow
    (248, 250, 252), # crisp white highlight
    (16, 185, 129),  # emerald
    (56, 189, 248),  # sky blue
    (179, 136, 255), # neon violet
]

_RAINBOW_STOPS = [
    (0, 229, 255),
    (0, 230, 118),
    (255, 214, 0),
    (255, 112, 67),
    (244, 114, 182),
    (179, 136, 255),
    (96, 165, 250),
]


def term_width() -> int:
    try:
        return max(48, min(96, shutil.get_terminal_size((64, 24)).columns))
    except Exception:
        return 64


def clear() -> None:
    if sys.stdout.isatty():
        os.system("clear" if os.name != "nt" else "cls")


def _lerp_color(stops: List[Tuple[int, int, int]], t: float) -> Tuple[int, int, int]:
    t = max(0.0, min(1.0, t))
    seg = t * (len(stops) - 1)
    i = min(int(seg), len(stops) - 2)
    f = seg - i
    a, b = stops[i], stops[i + 1]
    return (
        int(a[0] + (b[0] - a[0]) * f),
        int(a[1] + (b[1] - a[1]) * f),
        int(a[2] + (b[2] - a[2]) * f),
    )


def gradient_text(text: str, start: Tuple[int, int, int], end: Tuple[int, int, int]) -> str:
    if NO_COLOR or not text:
        return text
    n = max(1, len(text) - 1)
    out = []
    for i, ch in enumerate(text):
        r, g, b = _lerp_color([start, end], i / n)
        out.append(f"\033[38;2;{r};{g};{b}m{ch}")
    return "".join(out) + RESET


def rainbow_line(char: str = "━") -> str:
    w = term_width()
    if NO_COLOR:
        return char * w
    out = []
    for i in range(w):
        r, g, b = _lerp_color(_RAINBOW_STOPS, i / max(1, w - 1))
        out.append(f"\033[38;2;{r};{g};{b}m{char}")
    return "".join(out) + RESET


def line(char: str = "─", color: str = DARK) -> str:
    return f"{color}{char * term_width()}{RESET}"


def _render_mosaic_row(row: str, r_idx: int) -> str:
    if NO_COLOR:
        return row
    out = []
    for c_idx, ch in enumerate(row):
        if ch == "█":
            mix = (c_idx * 7 + r_idx * 13 + (c_idx // 3) * 5) % len(_MOSAIC_COLORS)
            r, g, b = _MOSAIC_COLORS[mix]
            if r_idx in (0, 4) and (c_idx + r_idx) % 4 == 0:
                r, g, b = (248, 250, 252)
            out.append(f"\033[38;2;{r};{g};{b}m█")
        else:
            out.append(ch)
    return "".join(out) + RESET


def print_banner(update_notice: Optional[str] = None) -> None:
    print()
    w = term_width()
    if w >= 58:
        for r_idx, row in enumerate(MOSAIC_LOGO):
            print(" " + _render_mosaic_row(row, r_idx))
    else:
        print(" " + gradient_text("█▀ █▄█ █ █▀ █▀▀ ▄▀█ █▄█ ▀▄▀", (0, 229, 255), (0, 230, 118)))
        print(" " + gradient_text("▄█ █ █ █ ▄█ █▄▄ █▀█ █ █ █ █", (118, 255, 3), (179, 136, 255)))
    print()
    spaced_name = " ".join(APP_NAME.upper())
    spaced_ed = " ".join(APP_EDITION)
    print(f" {BOLD}{gradient_text(spaced_name, (0, 229, 255), (255, 196, 0))}   {GREEN}{BOLD}v{VERSION}{RESET}")
    print(f" {MUTED}{spaced_ed}  •  {WHITE}by {AUTHOR}{RESET}")
    print()
    print(rainbow_line("━"))
    print(
        f" {CYAN}◆{RESET} {CYAN}Fast Async Scanning{RESET}  "
        f"{AMBER}◆{RESET} {AMBER}CDN/WAF Analysis{RESET}  "
        f"{PINK}◆{RESET} {PINK}SNI & H2 Discovery{RESET}"
    )
    print(f" {BLUE}🌐 Website :{RESET} {UNDERLINE}{WHITE}{WEBSITE_URL}{RESET}")
    print(f" {CYAN}📢 Telegram:{RESET} {UNDERLINE}{WHITE}{TELEGRAM_URL}{RESET} {DIM}({TELEGRAM_HANDLE}){RESET}")
    if update_notice:
        print(line("─", AMBER))
        print(f" {AMBER}{BOLD}⬆ UPDATE AVAILABLE:{RESET} {WHITE}{update_notice}{RESET} {DIM}(Choose [U] or --update){RESET}")
    print(line("─", DARK))


def header(title: str, subtitle: str = "", icon: str = "▸", color: str = CYAN) -> None:
    print()
    print(f" {color}{BOLD}{icon} {title}{RESET}")
    if subtitle:
        print(f" {MUTED}{subtitle}{RESET}")
    print(line("─", DARK))


def info(msg: str) -> None:
    print(f" {CYAN}[*]{RESET} {WHITE}{msg}{RESET}")


def success(msg: str) -> None:
    print(f" {GREEN}[✓]{RESET} {WHITE}{msg}{RESET}")


def warn(msg: str) -> None:
    print(f" {AMBER}[!]{RESET} {AMBER}{msg}{RESET}")


def error(msg: str) -> None:
    print(f" {RED}[✗]{RESET} {RED}{msg}{RESET}")


def prompt(label: str, default: str = "") -> str:
    hint = f" {DARK}[{default}]{RESET}" if default != "" else ""
    try:
        val = input(f" {GREEN}›{RESET} {WHITE}{label}{hint}: {RESET}").strip()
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
        input(f"\n {DARK}{msg}{RESET}")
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


def progress_bar(done: int, total: int, width: int = 16) -> str:
    if total <= 0:
        return f"{DARK}{'░' * width}{RESET}"
    ratio = max(0.0, min(1.0, done / total))
    filled = int(ratio * width)
    bar = f"{GREEN}{'█' * filled}{DARK}{'░' * (width - filled)}{RESET}"
    pct = f"{ratio * 100:5.1f}%"
    return f"{bar} {CYAN}{pct}{RESET}"


def live_status(done: int, total: int, found: int, speed: float, elapsed: float, label: str = "Scan") -> None:
    bar = progress_bar(done, total, 14)
    sys.stdout.write(
        f"\r {BOLD}{WHITE}{label}{RESET} {bar} "
        f"{WHITE}{done}/{total}{RESET} "
        f"{GREEN}✓{found}{RESET} "
        f"{AMBER}{speed:4.0f}/s{RESET} "
        f"{MUTED}{elapsed:4.1f}s{RESET}  "
    )
    sys.stdout.flush()


def clear_line() -> None:
    sys.stdout.write("\r" + " " * (term_width() + 10) + "\r")
    sys.stdout.flush()


def _strip_ansi(s: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", s)


def print_table(headers: Sequence[str], rows: Iterable[Sequence[str]], widths: Optional[Sequence[int]] = None) -> None:
    rows_list = list(rows)
    if not rows_list:
        warn("No items to display.")
        return
    if widths is None:
        widths = [max(len(str(h)), *(len(_strip_ansi(str(r[i]))) for r in rows_list)) for i, h in enumerate(headers)]
    hdr = " " + "  ".join(f"{CYAN}{BOLD}{str(h).ljust(widths[i])}{RESET}" for i, h in enumerate(headers))
    print(hdr)
    print(line("─", DARK))
    for r in rows_list:
        parts = []
        for i, cell in enumerate(r):
            s = str(cell)
            pad = max(0, widths[i] - len(_strip_ansi(s)))
            parts.append(s + " " * pad)
        print(" " + "  ".join(parts))


def open_url(url: str) -> None:
    cmds = []
    if is_termux():
        cmds.append(["termux-open-url", url])
    cmds.extend([["xdg-open", url], ["open", url]])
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
    bar_len = max(2, term_width() - len(title) - 6)
    print(f" {color}╭─ {BOLD}{title}{RESET}{color} {'─' * bar_len}╮{RESET}")
    for ln in lines_list:
        print(f" {color}│{RESET} {ln}")
    print(f" {color}╰{'─' * max(4, term_width() - 2)}╯{RESET}")
