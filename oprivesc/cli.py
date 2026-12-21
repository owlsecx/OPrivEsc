from __future__ import annotations

import argparse
import sys
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import run_audit
from .colours import no_color, set_no_color
from .config import CONFIG
from .exporters import _FORMATS, format_report
from .identity import __author__, __edition__, __version__, __website__
from .render import render_report, render_suid_inventory
from .severity import ALL_SECTIONS, SEVERITIES

_EPILOG = """examples:
  OPrivEsc --all                         full privilege-escalation enumeration
  OPrivEsc --suid                        SUID/SGID + capabilities + GTFOBins
  OPrivEsc --sudo --cron                 selected categories
  OPrivEsc --creds --writable            credential hunt + writable files
  OPrivEsc --all --json -o report.json   machine-readable output
  OPrivEsc --all --format md -o rep.md   Markdown report
  OPrivEsc --all --fail-on high          exit 2 if any high/critical finding (CI)
  OPrivEsc --all --fail-on C             exit 2 if grade is worse than C

exit codes: 0 ok · 1 error · 2 --fail-on threshold hit
OPrivEsc is AUDIT/ENUMERATION ONLY: it never escalates or runs exploits.
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        try:
            sys.stdout.write(text)
            if not text.endswith("\n"):
                sys.stdout.write("\n")
        except BrokenPipeError:
            pass
    return 0

def _fail_on_hit(report: Dict[str, Any], level: str) -> bool:
    """Return True if CI gate should fail."""
    level = (level or "").strip().lower()
    if not level:
        return False
    # grade letter?
    if level.upper() in ("A+", "A", "B", "C", "D", "E", "F"):
        order = ["F", "E", "D", "C", "B", "A", "A+"]
        want = level.upper()
        # special A+ 
        got = report["grade"]["grade"]
        if want == "A+":
            want_i = order.index("A+")
        else:
            want_i = order.index(want) if want in order else 0
        got_i = order.index(got) if got in order else 0
        return got_i < want_i
    if level not in SEVERITIES:
        return False
    rank = {s: i for i, s in enumerate(SEVERITIES)}  # critical=0 ... pass=5
    threshold = rank[level]
    for x in report.get("findings", []):
        sev = x.get("severity", "info")
        if sev in ("pass", "info"):
            continue
        if rank.get(sev, 99) <= threshold:
            return True
    return False

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="OPrivEsc",
        description=(
            f"OPrivEsc v{__version__} — local privilege-escalation enumerator "
            f"(LinPEAS-style audit only; never exploits). {__website__}"
        ),
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    g = ap.add_argument_group("categories")
    g.add_argument("--all", action="store_true", help="run every category")
    g.add_argument("--system", action="store_true", help="kernel/OS/sudo version/PATH")
    g.add_argument("--suid", action="store_true", help="SUID/SGID + capabilities + GTFOBins")
    g.add_argument("--sudo", action="store_true", help="sudo -l / sudoers rights")
    g.add_argument("--writable", action="store_true", help="writable sensitive files/dirs")
    g.add_argument("--cron", action="store_true", help="cron jobs & systemd timers")
    g.add_argument("--creds", action="store_true", help="credentials hunt (masked)")
    g.add_argument("--processes", action="store_true", help="root processes & sockets")
    g.add_argument("--mounts", action="store_true", help="NFS/fstab/docker group")
    o = ap.add_argument_group("output")
    o.add_argument("--json", action="store_true", help="JSON output (same as --format json)")
    o.add_argument("--format", choices=sorted(_FORMATS), help="txt | md | json | csv")
    o.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    o.add_argument("-q", "--quiet", action="store_true", help="only print the score line")
    o.add_argument("--show-passed", action="store_true", help="include passed checks")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    o.add_argument("--show-suid", action="store_true", help="print SUID inventory table")
    c = ap.add_argument_group("ci")
    c.add_argument("--fail-on", metavar="LEVEL",
                   help="exit 2 if a finding ≥ LEVEL (critical|high|medium|low) or grade worse than A–F")
    ap.add_argument("--timeout", type=float, help="subprocess timeout seconds")
    ap.add_argument("--version", action="version",
                    version=f"OPrivEsc {__version__} — {__edition__} | {__author__} | {__website__}")
    return ap

def cli_main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0)
    if a.no_color:
        set_no_color(True)
    if a.timeout is not None:
        if not 0.5 <= a.timeout <= 120:
            print("[ERROR] --timeout must be 0.5–120", file=sys.stderr)
            return 1
        CONFIG["timeout"] = float(a.timeout)
    if a.show_passed:
        CONFIG["show_passed"] = True
    if a.fail_on:
        lv = a.fail_on.strip().lower()
        ok_levels = list(SEVERITIES) + [x.lower() for x in ("A+", "A", "B", "C", "D", "E", "F")]
        if lv not in ok_levels and a.fail_on.strip().upper() not in ("A+", "A", "B", "C", "D", "E", "F"):
            print(f"[ERROR] --fail-on: unknown level '{a.fail_on}'", file=sys.stderr)
            return 1

    flags = [
        ("system", a.system), ("suid", a.suid), ("sudo", a.sudo),
        ("writable", a.writable), ("cron", a.cron), ("creds", a.creds),
        ("processes", a.processes), ("mounts", a.mounts),
    ]
    sections = [s for s, f in flags if f]
    if a.all or not sections:
        # if user passed only output flags like --json without category, treat as --all
        # but if literally nothing related — argparse with no args goes to interactive via main()
        sections = list(ALL_SECTIONS) if (a.all or any([
            a.json, a.format, a.output, a.fail_on, a.quiet, a.show_suid, a.show_passed
        ]) or sections == []) else sections
        if not a.all and not any(f for _, f in flags):
            # called with e.g. only --version handled above; if only --help handled;
            # if somehow here with empty meaningful flags — default all when output requested
            if any([a.json, a.format, a.output, a.fail_on, a.quiet, a.show_suid]):
                sections = list(ALL_SECTIONS)
            elif not sections:
                sections = list(ALL_SECTIONS)

    # Recompute properly:
    sections = [s for s, f in flags if f]
    if a.all or not sections:
        sections = list(ALL_SECTIONS)

    live = sys.stderr.isatty() and not a.json and not no_color()
    try:
        rep = run_audit(sections, live=live)
    except Exception as e:  # noqa: BLE001
        print(f"[ERROR] audit failed: {e}", file=sys.stderr)
        traceback.print_exc()
        return 1

    fmt = "json" if a.json else (a.format or "txt")
    rc = 0

    if a.output or fmt != "txt" or a.json:
        # structured emit
        text = format_report(rep, fmt)
        rc = _emit(text, a.output)
        if a.output and fmt == "txt" and not a.quiet:
            # also brief grade to stderr
            print(f"[*] grade {rep['grade']['grade']} ({rep['grade']['score']}/100)",
                  file=sys.stderr)
    elif a.quiet:
        g = rep["grade"]
        print(f"{g['grade']} {g['score']}")
    else:
        render_report(rep, verbose=True, show_pass=a.show_passed)
        if a.show_suid or ("suid" in sections and rep.get("extras", {}).get("suid", {}).get("suid")):
            if a.show_suid:
                render_suid_inventory(rep)

    if a.fail_on and _fail_on_hit(rep, a.fail_on):
        print(f"[FAIL] --fail-on {a.fail_on} threshold hit "
              f"(grade={rep['grade']['grade']} score={rep['grade']['score']})",
              file=sys.stderr)
        return 2
    return rc
