from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

from .audit import run_audit
from .colours import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .data_const import GTFOBINS, _KERNEL_CVE_HINTS, _SUDO_CVE_HINTS
from .exporters import format_report
from .identity import __author__, __edition__, __version__, __website__
from .render import render_findings, render_grade, render_report, render_suid_inventory
from .save_export import offer_clipboard, offer_export
from .severity import ALL_SECTIONS, CATEGORIES
from .sysutil import is_root
from .ui import ask, confirm, err, hint, info, ok, print_header, section, table, warn, wrap_print

_LAST_REPORT: Optional[Dict[str, Any]] = None

def _remember(rep: Dict[str, Any]) -> None:
    global _LAST_REPORT
    _LAST_REPORT = rep

def _after(rep: Dict[str, Any]) -> None:
    _remember(rep)
    offer_export(rep)
    # clipboard summary
    summary = f"OPrivEsc {rep['grade']['grade']} ({rep['grade']['score']}/100) on {rep.get('host')}"
    offer_clipboard(summary)

def module_full() -> None:
    print_header("Full Privilege-Escalation Enumeration")
    hint("Audit / enumeration only — no exploits will be attempted.")
    if not is_root():
        info("Running unprivileged — some files (shadow, sudoers) may be skipped gracefully.")
    rep = run_audit(ALL_SECTIONS, live=True)
    render_report(rep)
    if confirm("Show SUID/SGID inventory table?"):
        render_suid_inventory(rep)
    _after(rep)

def module_section(cat: str) -> None:
    print_header(f"{CATEGORIES[cat][0]} Enumeration")
    hint("Enumeration only — verify findings manually.")
    rep = run_audit([cat], live=True)
    render_report(rep)
    if cat == "suid" and confirm("Show full SUID/SGID inventory?"):
        render_suid_inventory(rep, limit=200)
    _after(rep)

def module_grade() -> None:
    print_header("Quick Score")
    rep = run_audit(ALL_SECTIONS, live=True)
    render_grade(rep)
    _remember(rep)
    offer_export(rep)

def module_gtfobins() -> None:
    print_header("Embedded GTFOBins-like Reference")
    info(f"{len(GTFOBINS)} binaries in the offline reference list.")
    hint("These are HINTS for when a binary is SUID/sudo — not exploit instructions.")
    print()
    q = ask("Filter (substring, Enter=all)").lower()
    rows = []
    for name, note in GTFOBINS.items():
        if q and q not in name and q not in note.lower():
            continue
        rows.append([name, note[:70]])
    table(["Binary", "Hint (verify manually)"], rows[:100])
    # also show which are present on system as SUID
    if confirm("Cross-check against local SUID/SGID inventory now?"):
        rep = run_audit(["suid"], live=True)
        render_findings(rep, ["suid"], show_pass=False)
        render_suid_inventory(rep)
        _remember(rep)

def module_export_last() -> None:
    print_header("Export Last Report")
    if not _LAST_REPORT:
        err("No report in memory — run an enumeration first.")
        return
    offer_export(_LAST_REPORT)
    offer_clipboard(format_report(_LAST_REPORT, "txt")[:4000])

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<16} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 0.5 <= nv <= 120:
                        raise ValueError("timeout must be 0.5–120s")
                elif isinstance(cur, int):
                    nv = int(v)
                    if not 0 <= nv <= 100000:
                        raise ValueError("out of range")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OPrivEsc")
    print()
    info(f"Version : {__version__} — {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Save dir: {CONFIG.get('save_dir')}")
    print()
    section("What this tool is")
    wrap_print(
        "OPrivEsc is a LinPEAS-style local privilege-escalation enumerator for "
        "authorized assessments. It audits and reports only — it never attempts "
        "escalation, never runs exploits, and never modifies the system.",
        indent=4, clr=C.WHITE,
    )
    print()
    section("Grading weights")
    for cat, (name, w) in CATEGORIES.items():
        print(f"  │ {name:<26} {color('■' * max(1, w // 2), C.CYAN)} {w}")
    print()
    section("Embedded references")
    info(f"GTFOBins-like entries : {len(GTFOBINS)}")
    info(f"Kernel CVE hints      : {len(_KERNEL_CVE_HINTS)}")
    info(f"sudo CVE hints        : {len(_SUDO_CVE_HINTS)}")
    print()
    hint("All CVE / GTFOBins matches are HINTS — verify manually against vendor advisories.")
    hint("Categories=OForensics — forensics / audit family on OWL OS.")
    warn("Do not use this tool to attack systems you do not own or lack authorization for.")
