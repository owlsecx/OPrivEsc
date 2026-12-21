from __future__ import annotations

import socket
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .check_creds import check_creds
from .check_cron import check_cron
from .check_mounts import check_mounts
from .check_processes import check_processes
from .check_sudo import check_sudo
from .check_suid import check_suid
from .check_system import check_system
from .check_writable import check_writable
from .colours import no_color
from .config import CONFIG
from .grade import compute_grade
from .identity import __edition__, __tool__, __version__
from .severity import ALL_SECTIONS, CATEGORIES, finding
from .sysutil import current_uid, current_user
from .ui import progress_bar, stamp

_CHECKERS: Dict[str, Callable[[], Tuple[List[Dict[str, str]], Dict[str, Any]]]] = {
    "system":    check_system,
    "suid":      check_suid,
    "sudo":      check_sudo,
    "writable":  check_writable,
    "cron":      check_cron,
    "creds":     check_creds,
    "processes": check_processes,
    "mounts":    check_mounts,
}

def run_audit(sections: Optional[Sequence[str]] = None,
              live: bool = True) -> Dict[str, Any]:
    sections = list(sections or ALL_SECTIONS)
    findings: List[Dict[str, str]] = []
    extras: Dict[str, Any] = {}
    errors: List[str] = []
    t0 = time.time()
    total = len(sections)
    for i, cat in enumerate(sections, 1):
        if live and sys.stderr.isatty() and not no_color():
            sys.stderr.write("\r" + progress_bar(i - 1, total, label=f"{CATEGORIES.get(cat, (cat,))[0]}"))
            sys.stderr.flush()
        fn = _CHECKERS.get(cat)
        if not fn:
            continue
        try:
            ff, meta = fn()
            findings.extend(ff)
            extras[cat] = meta
        except Exception as e:  # noqa: BLE001 — never crash the audit
            errors.append(f"{cat}: {e}")
            findings.append(finding(
                cat, f"{cat.upper()}-ERROR", "info",
                f"Category '{cat}' raised an error and was skipped",
                str(e),
                "Re-run with privileges or file a bug if unexpected.",
            ))
    if live and sys.stderr.isatty() and not no_color():
        sys.stderr.write("\r" + progress_bar(total, total, label="done") + "\n")
        sys.stderr.flush()
    grade = compute_grade(findings, sections)
    report: Dict[str, Any] = {
        "tool": __tool__,
        "version": __version__,
        "edition": __edition__,
        "timestamp": stamp(CONFIG.get("utc_timestamps", False)),
        "timestamp_utc": stamp(True),
        "host": socket.gethostname(),
        "user": current_user(),
        "uid": current_uid(),
        "sections": sections,
        "findings": findings,
        "grade": grade,
        "subscores": grade["subscores"],
        "extras": extras,
        "errors": errors,
        "elapsed_s": round(time.time() - t0, 3),
        "disclaimer": (
            "OPrivEsc is enumeration/audit only. It never attempts privilege "
            "escalation or runs exploits. Verify all CVE/GTFOBins hints manually."
        ),
    }
    return report
