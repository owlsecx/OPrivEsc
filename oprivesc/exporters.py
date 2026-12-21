from __future__ import annotations

import csv
import io
import json
import textwrap
from typing import Any, Dict, List

from .config import CONFIG
from .identity import __edition__, __version__, __website__
from .severity import CATEGORIES

_FORMATS = ("txt", "md", "json", "csv")

def report_to_txt(report: Dict[str, Any]) -> str:
    b = io.StringIO()
    g = report["grade"]
    b.write(f"OPrivEsc v{__version__} — Local Privilege Escalation Report\n")
    b.write(f"Generated: {report.get('timestamp')}  |  {__website__}\n")
    b.write(f"Host: {report.get('host')}  User: {report.get('user')} "
            f"(uid={report.get('uid')})\n")
    b.write("=" * 72 + "\n")
    b.write(report.get("disclaimer", "") + "\n")
    b.write("=" * 72 + "\n")
    b.write(f"Grade: {g['grade']}  ({g['score']}/100)\n")
    for cap in g.get("caps", []):
        b.write(f"  cap: {cap}\n")
    b.write("-" * 72 + "\nSubscores\n")
    for cat in report.get("sections", []):
        if cat in CATEGORIES:
            b.write(f"  {CATEGORIES[cat][0]:<26} "
                    f"{report['subscores'].get(cat, 0):>3}/100  "
                    f"(weight {CATEGORIES[cat][1]})\n")
    b.write("-" * 72 + "\nFindings\n")
    for x in report.get("findings", []):
        b.write(f"  [{x['severity'].upper():<8}] "
                f"{CATEGORIES.get(x['category'], (x['category'],))[0]:<24} {x['title']}\n")
        if x.get("detail") and x["severity"] != "pass":
            for ln in textwrap.wrap(x["detail"], 60):
                b.write(f"{'':38}{ln}\n")
        if x.get("fix") and x["severity"] not in ("pass", "info"):
            b.write(f"{'':38}verify: {x['fix']}\n")
        if x.get("evidence") and x["severity"] in ("critical", "high", "medium"):
            b.write(f"{'':38}evidence: {x['evidence']}\n")
    # compact suid list
    suid = report.get("extras", {}).get("suid", {}).get("suid") or []
    if suid:
        b.write("-" * 72 + f"\nSUID/SGID inventory ({len(suid)})\n")
        for it in suid[:200]:
            b.write(f"  {it.get('kind'):<9} {it.get('mode'):<6} {it.get('path')}\n")
    b.write("=" * 72 + "\n")
    return b.getvalue()

def report_to_md(report: Dict[str, Any]) -> str:
    g = report["grade"]
    L: List[str] = []
    L += [
        f"# OPrivEsc Report — {report.get('host')}",
        "",
        f"*OPrivEsc v{__version__} — {__edition__} · "
        f"[{__website__}](https://{__website__})*",
        "",
        f"> {report.get('disclaimer', '')}",
        "",
        f"**Grade:** `{g['grade']}` ({g['score']}/100)  ",
        f"**User:** `{report.get('user')}` (uid={report.get('uid')})  ",
        f"**When:** {report.get('timestamp')}",
        "",
        "## Subscores",
        "",
        "| Category | Score | Weight |",
        "|---|---:|---:|",
    ]
    for cat in report.get("sections", []):
        if cat in CATEGORIES:
            L.append(f"| {CATEGORIES[cat][0]} | {report['subscores'].get(cat, 0)} | "
                     f"{CATEGORIES[cat][1]} |")
    L += ["", "## Findings", ""]
    for cat in report.get("sections", []):
        items = [x for x in report.get("findings", []) if x["category"] == cat]
        if not items:
            continue
        L.append(f"### {CATEGORIES.get(cat, (cat,))[0]}")
        L.append("")
        for x in items:
            if x["severity"] == "pass" and not CONFIG.get("show_passed"):
                continue
            L.append(f"- **[{x['severity'].upper()}]** {x['title']}")
            if x.get("detail") and x["severity"] != "pass":
                L.append(f"  - {x['detail']}")
            if x.get("fix") and x["severity"] in ("critical", "high", "medium", "low"):
                L.append(f"  - verify: {x['fix']}")
        L.append("")
    return "\n".join(L)

def report_to_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["host", "user", "grade", "score", "category", "severity",
                 "check", "title", "detail", "fix", "evidence"])
    g = report["grade"]
    for x in report.get("findings", []):
        wr.writerow([
            report.get("host"), report.get("user"), g.get("grade"), g.get("score"),
            x.get("category"), x.get("severity"), x.get("check"),
            x.get("title"), x.get("detail"), x.get("fix"), x.get("evidence"),
        ])
    return buf.getvalue()

def report_to_json(report: Dict[str, Any]) -> str:
    # trim huge extras for portability but keep inventory
    return json.dumps(report, indent=2, default=str)

def format_report(report: Dict[str, Any], fmt: str) -> str:
    fmt = (fmt or "txt").lower()
    if fmt == "json":
        return report_to_json(report)
    if fmt == "csv":
        return report_to_csv(report)
    if fmt == "md":
        return report_to_md(report)
    return report_to_txt(report)
