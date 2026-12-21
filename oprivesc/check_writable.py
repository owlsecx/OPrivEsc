from __future__ import annotations

import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from .data_const import _CRON_DIRS, _INIT_DIRS, _SENSITIVE_WRITABLE, _SKIP_TREES, _SYSTEMD_UNIT_DIRS
from .severity import finding
from .sysutil import file_mode, file_owner, is_root, is_world_writable, is_writable_by_me, read_text

def _check_path_writable(path: str, category: str = "writable") -> Optional[Dict[str, str]]:
    if not os.path.lexists(path):
        return None
    owner, group = file_owner(path)
    mode = file_mode(path)
    mode_s = oct(mode) if mode is not None else "?"
    me = is_writable_by_me(path)
    ww = is_world_writable(path)
    if me or ww:
        sev = "critical"
        if path.endswith(("passwd", "shadow", "sudoers", "ld.so.preload")):
            sev = "critical"
        title = f"Writable sensitive path: {path}"
        detail = f"owner={owner}:{group} mode={mode_s} me_writable={me} world_writable={ww}"
        return finding(
            category, "WR-" + re.sub(r"[^A-Z0-9]+", "-", path.upper())[:48], sev,
            title, detail,
            "Restore safe ownership/mode (e.g. root:root 644/600/440 as appropriate).",
            evidence=detail,
        )
    return None

def _world_writable_under(roots: List[str], only_root_owned: bool = True,
                          deadline_s: float = 12.0, limit: int = 80) -> List[str]:
    hits: List[str] = []
    t0 = time.time()
    for top in roots:
        if not os.path.isdir(top):
            continue
        stack = [top]
        while stack and len(hits) < limit and (time.time() - t0) < deadline_s:
            d = stack.pop()
            if any(d == s or d.startswith(s + "/") for s in _SKIP_TREES):
                continue
            try:
                with os.scandir(d) as it:
                    for ent in it:
                        try:
                            st = ent.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if ent.is_dir(follow_symlinks=False):
                            stack.append(ent.path)
                        # Prefer target mode (avoid symlink 777 false positives)
                        try:
                            st2 = os.stat(ent.path)
                            mode2 = st2.st_mode
                            real = os.path.realpath(ent.path)
                            if real in ("/dev/null", "/dev/full"):
                                continue
                        except OSError:
                            continue
                        if not (mode2 & 0o002):
                            continue
                        if only_root_owned and st2.st_uid != 0:
                            continue
                        hits.append(ent.path)
            except (PermissionError, OSError):
                continue
    return hits

def check_writable() -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    findings: List[Dict[str, str]] = []
    meta: Dict[str, Any] = {"writable": []}
    # critical files
    for path in _SENSITIVE_WRITABLE:
        f = _check_path_writable(path)
        if f:
            findings.append(f)
            meta["writable"].append(path)
        else:
            if os.path.lexists(path):
                # shadow specially note if readable
                if path.endswith("shadow") and os.access(path, os.R_OK) and not is_root():
                    findings.append(finding(
                        "writable", "WR-SHADOW-READ", "critical",
                        f"Non-root can read {path}",
                        "Readable shadow leaks password hashes.",
                        "chmod 640 / chown root:shadow (distro-specific).",
                        evidence=f"mode={oct(file_mode(path) or 0)}",
                    ))
    # cron dirs
    for d in _CRON_DIRS:
        if not os.path.isdir(d):
            continue
        if is_writable_by_me(d) or is_world_writable(d):
            findings.append(finding(
                "writable", "WR-CRON-DIR", "critical",
                f"Cron directory writable: {d}",
                "Writable cron dirs let you drop jobs as root.",
                "Ownership root:root, mode 755 (or tighter).",
                evidence=f"mode={oct(file_mode(d) or 0)}",
            ))
            meta["writable"].append(d)
        # files inside
        try:
            for ent in os.scandir(d):
                if ent.is_file(follow_symlinks=False) and (
                    is_writable_by_me(ent.path) or is_world_writable(ent.path)
                ):
                    findings.append(finding(
                        "writable", "WR-CRON-FILE", "critical",
                        f"Writable cron file: {ent.path}",
                        fix="Fix ownership/mode; audit contents.",
                        evidence=f"mode={oct(file_mode(ent.path) or 0)}",
                    ))
                    meta["writable"].append(ent.path)
        except OSError:
            pass
    # systemd units
    for d in _SYSTEMD_UNIT_DIRS:
        if not os.path.isdir(d):
            continue
        if is_writable_by_me(d) or is_world_writable(d):
            findings.append(finding(
                "writable", "WR-SYSTEMD-DIR", "critical",
                f"Systemd unit directory writable: {d}",
                "Dropping a malicious unit can yield root on next start.",
                "root:root 755; units 644.",
            ))
            meta["writable"].append(d)
        try:
            for ent in os.scandir(d):
                if not ent.name.endswith((".service", ".timer", ".socket", ".path", ".mount")):
                    continue
                try:
                    # Skip masked units (symlink -> /dev/null) and non-files
                    real = os.path.realpath(ent.path)
                    if real in ("/dev/null", "/dev/full") or not os.path.isfile(real):
                        continue
                except OSError:
                    continue
                if is_writable_by_me(real) or is_world_writable(real, follow=True):
                    findings.append(finding(
                        "writable", "WR-SYSTEMD-UNIT", "critical",
                        f"Writable systemd unit: {ent.path}",
                        fix="Restore root ownership and non-writable mode.",
                        evidence=f"real={real}",
                    ))
                    meta["writable"].append(ent.path)
        except OSError:
            pass
    # init scripts
    for d in _INIT_DIRS:
        p = d
        if os.path.isfile(p) and (is_writable_by_me(p) or is_world_writable(p)):
            findings.append(finding(
                "writable", "WR-INIT", "critical",
                f"Writable init script/path: {p}",
            ))
            meta["writable"].append(p)
        elif os.path.isdir(p):
            if is_writable_by_me(p) or is_world_writable(p):
                findings.append(finding(
                    "writable", "WR-INIT-DIR", "high",
                    f"Writable init directory: {p}",
                ))
            try:
                for ent in os.scandir(p):
                    if ent.is_file(follow_symlinks=False) and (
                        is_writable_by_me(ent.path) or is_world_writable(ent.path)
                    ):
                        findings.append(finding(
                            "writable", "WR-INIT-FILE", "critical",
                            f"Writable init file: {ent.path}",
                        ))
                        meta["writable"].append(ent.path)
            except OSError:
                pass
    # PATH dirs already covered in system — also flag here if world-writable root-owned service paths
    service_roots = ["/etc/systemd/system", "/lib/systemd/system", "/usr/local/bin",
                     "/usr/local/sbin", "/opt"]
    ww = _world_writable_under(service_roots, only_root_owned=True)
    for path in ww[:40]:
        findings.append(finding(
            "writable", "WR-WW-SERVICE", "high",
            f"World-writable root-owned path in service area: {path}",
            "World-writable service paths enable binary / config planting.",
            "Remove world-writable bit; audit how it became writable.",
            evidence=f"mode={oct(file_mode(path) or 0)}",
        ))
        meta["writable"].append(path)
    # /etc/passwd specifically check unusual entries (uid 0)
    passwd = read_text("/etc/passwd")
    if passwd:
        uid0 = []
        for ln in passwd.splitlines():
            parts = ln.split(":")
            if len(parts) >= 3 and parts[2] == "0" and parts[0] != "root":
                uid0.append(parts[0])
        if uid0:
            findings.append(finding(
                "writable", "WR-PASSWD-UID0", "critical",
                f"Non-root username(s) with UID 0: {', '.join(uid0)}",
                "Extra UID 0 accounts are equivalent to root.",
                "Investigate and remove unauthorized UID 0 users.",
                evidence=",".join(uid0),
            ))
    if not any(f["severity"] in ("critical", "high") and f["category"] == "writable" for f in findings):
        findings.append(finding(
            "writable", "WR-OK", "pass",
            "No obvious writable sensitive files/dirs detected for current user",
        ))
    return findings, meta
