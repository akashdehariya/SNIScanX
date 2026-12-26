"""Complete offline File & Host List Toolkit (clean, dedupe, merge, split, filter, diff, convert)."""

import csv
import json
import re
from datetime import datetime
from pathlib import Path
from typing import List, Set

from . import ui
from .config import OUTPUT_DIR

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}\b")


def read_lines(path_str: str) -> List[str]:
    p = Path(path_str.strip().strip("'\"")).expanduser()
    if not p.exists():
        ui.error(f"File not found: {p}")
        return []
    return p.read_text(encoding="utf-8", errors="ignore").splitlines()


def write_lines(lines: List[str], prefix: str) -> Path:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = OUTPUT_DIR / f"{prefix}_{stamp}.txt"
    out.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return out


def deduplicate(lines: List[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for ln in lines:
        s = ln.strip()
        if s and s.lower() not in seen:
            seen.add(s.lower())
            out.append(s)
    return out


def clean_hosts(lines: List[str]) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    for raw in lines:
        s = raw.strip()
        if not s:
            continue
        s = re.sub(r"^https?://", "", s, flags=re.IGNORECASE)
        s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        s = s.split("|", 1)[0].split(" ", 1)[0].strip()
        if not s.startswith("[") and s.count(":") == 1:
            s = s.split(":", 1)[0]
        s = s.lstrip("*.").rstrip(".")
        if s and "." in s and s.lower() not in seen:
            seen.add(s.lower())
            out.append(s)
    return out


def sort_lines(lines: List[str], by_length: bool = False) -> List[str]:
    clean = [ln.strip() for ln in lines if ln.strip()]
    return sorted(clean, key=(lambda x: (len(x), x.lower())) if by_length else str.lower)


def filter_lines(lines: List[str], pattern: str, use_regex: bool = False, invert: bool = False) -> List[str]:
    out: List[str] = []
    if use_regex:
        rx = re.compile(pattern, re.IGNORECASE)
        for ln in lines:
            matched = bool(rx.search(ln))
            if (not matched) if invert else matched:
                out.append(ln.strip())
    else:
        q = pattern.lower()
        for ln in lines:
            matched = q in ln.lower()
            if (not matched) if invert else matched:
                out.append(ln.strip())
    return [x for x in out if x]


def extract_ips(lines: List[str]) -> List[str]:
    seen = set()
    out = []
    for ln in lines:
        for m in IP_RE.findall(ln):
            if m not in seen:
                seen.add(m)
                out.append(m)
    return out


def extract_domains(lines: List[str]) -> List[str]:
    seen = set()
    out = []
    for ln in lines:
        for m in DOMAIN_RE.findall(ln):
            ml = m.lower()
            if ml not in seen:
                seen.add(ml)
                out.append(ml)
    return out


def interactive_toolkit() -> None:
    while True:
        ui.header("File & Host List Toolkit", f"Output folder: {OUTPUT_DIR}")
        print(f"  {ui.CYAN}[1]{ui.RESET} Deduplicate lines         {ui.CYAN}[6]{ui.RESET} Regex / Keyword Filter")
        print(f"  {ui.CYAN}[2]{ui.RESET} Clean URLs → Pure Hosts   {ui.CYAN}[7]{ui.RESET} Diff two lists (A - B)")
        print(f"  {ui.CYAN}[3]{ui.RESET} Merge multiple files      {ui.CYAN}[8]{ui.RESET} Extract IPs only")
        print(f"  {ui.CYAN}[4]{ui.RESET} Split file into chunks    {ui.CYAN}[9]{ui.RESET} Extract Domains only")
        print(f"  {ui.CYAN}[5]{ui.RESET} Sort (A–Z / by length)    {ui.CYAN}[10]{ui.RESET} Convert TXT → JSON / CSV")
        print(f"  {ui.RED}[0]{ui.RESET} Back to Main Menu")
        choice = ui.prompt("Select tool", "0")
        if choice == "0":
            return

        if choice == "3":
            raw_paths = ui.prompt("Enter file paths (comma-separated)")
            merged: List[str] = []
            for p in raw_paths.split(","):
                merged.extend(read_lines(p))
            ded = deduplicate(merged) if ui.confirm("Remove duplicates while merging?", True) else [x.strip() for x in merged if x.strip()]
            out = write_lines(ded, "merged")
            ui.success(f"Merged {len(ded)} lines → {out}")
            ui.pause()
            continue

        if choice == "7":
            a = set(x.strip().lower() for x in read_lines(ui.prompt("File A path")) if x.strip())
            b = set(x.strip().lower() for x in read_lines(ui.prompt("File B path")) if x.strip())
            diff = sorted(a - b)
            out = write_lines(diff, "diff_a_minus_b")
            ui.success(f"Unique in A (not in B): {len(diff)} → {out}")
            ui.pause()
            continue

        src = ui.prompt("Input file path")
        lines = read_lines(src)
        if not lines:
            ui.pause()
            continue

        if choice == "1":
            res = deduplicate(lines)
            out = write_lines(res, "deduped")
            ui.success(f"Removed {len([x for x in lines if x.strip()]) - len(res)} dupes. Kept {len(res)} → {out}")
        elif choice == "2":
            res = clean_hosts(lines)
            out = write_lines(res, "clean_hosts")
            ui.success(f"Extracted {len(res)} clean hosts → {out}")
        elif choice == "4":
            chunk = int(ui.prompt("Lines per chunk", "500") or 500)
            clean = [x.strip() for x in lines if x.strip()]
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            parts = 0
            for i in range(0, len(clean), max(1, chunk)):
                parts += 1
                p = OUTPUT_DIR / f"split_{stamp}_part{parts}.txt"
                p.write_text("\n".join(clean[i:i + chunk]) + "\n", encoding="utf-8")
            ui.success(f"Split into {parts} files inside {OUTPUT_DIR}")
        elif choice == "5":
            by_len = ui.confirm("Sort by length instead of A–Z?", False)
            res = sort_lines(lines, by_length=by_len)
            out = write_lines(res, "sorted")
            ui.success(f"Sorted {len(res)} lines → {out}")
        elif choice == "6":
            pat = ui.prompt("Pattern / keyword")
            use_rx = ui.confirm("Use Regex?", False)
            inv = ui.confirm("Invert (exclude matches)?", False)
            try:
                res = filter_lines(lines, pat, use_regex=use_rx, invert=inv)
                out = write_lines(res, "filtered")
                ui.success(f"Matched {len(res)} lines → {out}")
            except re.error as exc:
                ui.error(f"Invalid regex: {exc}")
        elif choice == "8":
            res = extract_ips(lines)
            out = write_lines(res, "ips")
            ui.success(f"Extracted {len(res)} unique IPs → {out}")
        elif choice == "9":
            res = extract_domains(lines)
            out = write_lines(res, "domains")
            ui.success(f"Extracted {len(res)} unique domains → {out}")
        elif choice == "10":
            clean = [x.strip() for x in lines if x.strip()]
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            jp = OUTPUT_DIR / f"converted_{stamp}.json"
            cp = OUTPUT_DIR / f"converted_{stamp}.csv"
            jp.write_text(json.dumps(clean, indent=2), encoding="utf-8")
            with cp.open("w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["host"])
                for item in clean:
                    w.writerow([item])
            ui.success(f"Saved JSON → {jp}\n  [✓] Saved CSV  → {cp}")
        ui.pause()
