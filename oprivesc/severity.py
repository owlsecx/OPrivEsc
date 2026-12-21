from __future__ import annotations

from typing import Dict, List, Tuple

from .colours import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 22, "medium": 12, "low": 5, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

# Category key → (display name, weight in overall score)
CATEGORIES: Dict[str, Tuple[str, int]] = {
    "system":    ("System / Kernel / PATH",  12),
    "suid":      ("SUID / SGID / Caps",      22),
    "sudo":      ("Sudo Rights",             18),
    "writable":  ("Writable Sensitive",      14),
    "cron":      ("Cron & Timers",           10),
    "creds":     ("Credentials Hunt",         8),
    "processes": ("Processes & Sockets",      8),
    "mounts":    ("Mounts / NFS / Docker",    8),
}

ALL_SECTIONS: List[str] = list(CATEGORIES.keys())

def finding(category: str, check: str, severity: str, title: str,
            detail: str = "", fix: str = "", evidence: str = "") -> Dict[str, str]:
    if severity not in _SEV_PENALTY:
        severity = "info"
    return {
        "category": category, "check": check, "severity": severity,
        "title": title, "detail": detail, "fix": fix, "evidence": evidence,
    }

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))
