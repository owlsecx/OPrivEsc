from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .data_const import _CRON_DIRS
from .severity import finding
from .sysutil import is_world_writable, is_writable_by_me, read_text, run_cmd

def _extract_cron_commands(text: str) -> List[str]:
    cmds = []
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#") or ln.startswith("SHELL=") or ln.startswith("PATH="):
            continue
        # systemd timer files handled elsewhere
        # crontab: m h dom mon dow user cmd...  OR userless: m h ... cmd
        parts = ln.split()
        if len(parts) < 6:
            continue
        # heuristic: if field 6 looks like username (no /), cmd starts at 7
        if parts[5].startswith("/") or parts[5].startswith("*") or "(" in parts[5]:
            cmd = " ".join(parts[5:])
        else:
            cmd = " ".join(parts[6:]) if len(parts) > 6 else ""
        if cmd:
            cmds.append(cmd)
    return cmds

def _scripts_from_command(cmd: str) -> List[str]:
    """Pull absolute script/binary paths from a command string."""
    paths = []
    for m in re.finditer(r"(/[A-Za-z0-9_./+-]+)", cmd):
        p = m.group(1)
        # strip trailing punctuation
        p = p.rstrip(";'\"")
        if os.path.isfile(p) or os.path.islink(p):
            paths.append(p)
    return paths

def check_cron() -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    findings: List[Dict[str, str]] = []
    meta: Dict[str, Any] = {"cron_jobs": [], "timers": [], "writable_scripts": []}
    # /etc/crontab
    for path in ["/etc/crontab"] + [
        str(Path(d) / ent.name)
        for d in _CRON_DIRS if os.path.isdir(d)
        for ent in (list(os.scandir(d)) if os.path.isdir(d) else [])
        if ent.is_file(follow_symlinks=False)
    ]:
        text = read_text(path)
        if text is None:
            continue
        cmds = _extract_cron_commands(text)
        for cmd in cmds:
            meta["cron_jobs"].append({"file": path, "cmd": cmd})
            for sp in _scripts_from_command(cmd):
                if is_writable_by_me(sp) or is_world_writable(sp):
                    findings.append(finding(
                        "cron", "CRON-WR-SCRIPT", "critical",
                        f"Cron job script writable by you: {sp}",
                        f"Referenced from {path}. Replace/hijack would run with cron privileges.",
                        "Fix ownership/mode; use root-owned non-writable scripts.",
                        evidence=f"cmd={cmd[:160]}",
                    ))
                    meta["writable_scripts"].append(sp)
                else:
                    # parent dir writable?
                    parent = str(Path(sp).parent)
                    if is_writable_by_me(parent) or is_world_writable(parent):
                        findings.append(finding(
                            "cron", "CRON-WR-DIR", "critical",
                            f"Parent directory of cron script is writable: {parent}",
                            f"Script {sp} from {path} can be replaced via directory write.",
                            "Harden directory permissions.",
                            evidence=sp,
                        ))
    # user crontab via crontab -l
    rc, out, err_s = run_cmd(["crontab", "-l"], timeout=5)
    if rc == 0 and out.strip() and "no crontab" not in out.lower():
        meta["cron_jobs"].append({"file": "user:crontab", "cmd": "(see raw)"})
        meta["user_crontab"] = out[:10000]
        for cmd in _extract_cron_commands(out):
            for sp in _scripts_from_command(cmd):
                if is_writable_by_me(sp) or is_world_writable(sp):
                    findings.append(finding(
                        "cron", "CRON-USER-WR", "high",
                        f"User crontab references writable script: {sp}",
                        evidence=cmd[:160],
                    ))
    # systemd timers
    rc, out, _ = run_cmd(["systemctl", "list-timers", "--all", "--no-pager", "--no-legend"], timeout=8)
    timers = []
    if rc == 0 and out.strip():
        for ln in out.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            # last field often the timer unit
            parts = ln.split()
            unit = parts[-1] if parts else ""
            if unit.endswith(".timer"):
                timers.append(unit)
                meta["timers"].append(unit)
    # resolve timer → service → ExecStart
    for unit in timers[:60]:
        rc, out, _ = run_cmd(["systemctl", "cat", unit], timeout=5)
        if rc != 0 or not out:
            continue
        # find related service
        m = re.search(r"Unit=(\S+\.service)", out)
        svc = m.group(1) if m else unit.replace(".timer", ".service")
        rc2, out2, _ = run_cmd(["systemctl", "cat", svc], timeout=5)
        body = out2 or out
        for m in re.finditer(r"Exec(?:Start|StartPre|StartPost|Stop)=(\S+)", body):
            exe = m.group(1).lstrip("-+!:@")
            # may be "/path/cmd args"
            exe_path = exe.split()[0] if exe else ""
            if not exe_path.startswith("/"):
                continue
            if is_writable_by_me(exe_path) or is_world_writable(exe_path):
                findings.append(finding(
                    "cron", "TIMER-WR-EXEC", "critical",
                    f"Systemd timer/service Exec path writable: {exe_path}",
                    f"Unit {unit} / {svc}",
                    "Fix binary permissions; investigate integrity.",
                    evidence=f"{unit} → {exe_path}",
                ))
                meta["writable_scripts"].append(exe_path)
    findings.append(finding(
        "cron", "CRON-INVENTORY", "info",
        f"Cron entries parsed: {len(meta['cron_jobs'])}; systemd timers: {len(timers)}",
        evidence=f"writable_scripts={len(meta['writable_scripts'])}",
    ))
    if not any(f["severity"] in ("critical", "high") and f["category"] == "cron" for f in findings):
        findings.append(finding(
            "cron", "CRON-OK", "pass",
            "No writable cron/timer scripts detected for current user",
        ))
    return findings, meta
