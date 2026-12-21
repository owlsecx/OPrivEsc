from __future__ import annotations

from typing import Any, Dict, List, Optional

from .colours import C, color
from .config import CONFIG
from .data_const import GTFOBINS
from .grade import grade_color, score_bar
from .identity import __version__
from .severity import ALL_SECTIONS, CATEGORIES, SEVERITIES, sev_label
from .ui import hint, info, print_header, section, table, warn, wrap_print

def render_findings(report: Dict[str, Any], categories: Optional[List[str]] = None,
                    show_pass: bool = False, verbose: bool = True) -> None:
    order = {s: i for i, s in enumerate(SEVERITIES)}
    cats = categories or report.get("sections") or ALL_SECTIONS
    for cat in cats:
        items = [x for x in report.get("findings", []) if x["category"] == cat]
        if not show_pass:
            items = [x for x in items if x["severity"] != "pass"]
        name = CATEGORIES.get(cat, (cat, 0))[0]
        npass = sum(1 for x in report.get("findings", [])
                    if x["category"] == cat and x["severity"] == "pass")
        section(f"{name}  " + color(
            f"({len([x for x in items if x['severity'] not in ('pass',)])} issue(s), {npass} passed)",
            C.DIM))
        if not items:
            info("No findings in this category.")
            continue
        for x in sorted(items, key=lambda i: order.get(i["severity"], 9)):
            print(f"  │ {sev_label(x['severity'])} {color(x['title'], C.WHITE)}")
            if verbose and x.get("detail") and x["severity"] not in ("pass",):
                wrap_print(x["detail"], indent=6, clr=C.DIM)
            if verbose and x.get("fix") and x["severity"] in ("critical", "high", "medium", "low"):
                wrap_print("verify/fix: " + x["fix"], indent=6, clr=C.BLUE)
            if verbose and x.get("evidence") and x["severity"] in ("critical", "high", "medium"):
                wrap_print("evidence: " + x["evidence"], indent=6, clr=C.DIM)

def render_grade(report: Dict[str, Any]) -> None:
    g = report["grade"]
    print_header(f"Score — {report.get('host', '')} / {report.get('user', '')}")
    print()
    print(f"  {color('Grade', C.DIM)}  {grade_color(g['grade'])}   "
          f"{color(str(g['score']) + '/100', C.WHITE)}  {score_bar(g['score'])}")
    for cap in g.get("caps", []):
        warn(cap)
    print()
    rows = []
    for cat in report.get("sections", ALL_SECTIONS):
        if cat not in CATEGORIES:
            continue
        name, w = CATEGORIES[cat]
        sc = report.get("subscores", {}).get(cat, 0)
        rows.append([name, str(sc), str(w), score_bar(sc, 12)])
    table(["Category", "Score", "Weight", "Bar"], rows)
    print()
    cnt = g.get("counts", {})
    info("Findings: " + ", ".join(f"{s}={cnt.get(s, 0)}" for s in
                                  ("critical", "high", "medium", "low", "info", "pass")))
    hint(report.get("disclaimer", ""))

def render_suid_inventory(report: Dict[str, Any], limit: int = 60) -> None:
    suid = report.get("extras", {}).get("suid", {}).get("suid") or []
    if not suid:
        info("No SUID/SGID inventory in report.")
        return
    section(f"SUID/SGID inventory (showing {min(limit, len(suid))}/{len(suid)})")
    rows = []
    for it in suid[:limit]:
        flag = ""
        name = it.get("name", "")
        if name.lower() in GTFOBINS or any(name.lower().startswith(k) for k in ("python", "perl")):
            flag = color("GTFO", C.RED + C.BOLD)
        rows.append([it.get("kind", ""), it.get("mode", ""), it.get("owner", ""),
                     it.get("path", ""), flag])
    table(["Kind", "Mode", "Owner", "Path", "Flag"], rows)

def render_report(report: Dict[str, Any], verbose: bool = True,
                  show_pass: Optional[bool] = None) -> None:
    if show_pass is None:
        show_pass = bool(CONFIG.get("show_passed", False))
    render_grade(report)
    render_findings(report, show_pass=show_pass, verbose=verbose)
    # top actions
    top = [x for x in report.get("findings", [])
           if x["severity"] in ("critical", "high", "medium")]
    order = {s: i for i, s in enumerate(SEVERITIES)}
    top = sorted(top, key=lambda i: order.get(i["severity"], 9))[:8]
    if top:
        section("Top Priority — verify manually")
        for i, x in enumerate(top, 1):
            print(f"  │ {color(str(i)+'.', C.BOLD)} {sev_label(x['severity'])} {x['title']}")
            if x.get("fix"):
                wrap_print(x["fix"], indent=8, clr=C.BLUE)
    print()
    info(f"Elapsed {report.get('elapsed_s', '?')}s — OPrivEsc v{__version__}")
    hint("AUDIT ONLY — no exploits were attempted.")
