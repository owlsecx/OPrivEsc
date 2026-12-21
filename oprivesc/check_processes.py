from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .severity import finding
from .sysutil import is_world_writable, is_writable_by_me, read_text, run_cmd, which

def _read_proc_cmdline(pid: int) -> str:
    try:
        data = Path(f"/proc/{pid}/cmdline").read_bytes()
        return data.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
    except OSError:
        return ""

def _read_proc_exe(pid: int) -> str:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""

def _proc_uid(pid: int) -> Optional[int]:
    try:
        st = os.stat(f"/proc/{pid}")
        return st.st_uid
    except OSError:
        return None

def check_processes() -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    findings: List[Dict[str, str]] = []
    meta: Dict[str, Any] = {"root_procs": [], "sockets": []}
    if not CONFIG.get("scan_proc", True):
        findings.append(finding("processes", "PROC-SKIP", "info", "Process scan disabled in settings"))
        return findings, meta
    root_writable = []
    try:
        for ent in os.scandir("/proc"):
            if not ent.name.isdigit():
                continue
            pid = int(ent.name)
            uid = _proc_uid(pid)
            if uid != 0:
                continue
            exe = _read_proc_exe(pid)
            cmd = _read_proc_cmdline(pid)
            rec = {"pid": pid, "exe": exe, "cmd": cmd[:300]}
            meta["root_procs"].append(rec)
            # writable binary?
            if exe and not exe.endswith(" (deleted)") and os.path.isfile(exe):
                if is_writable_by_me(exe) or is_world_writable(exe):
                    root_writable.append(rec)
                    findings.append(finding(
                        "processes", "PROC-ROOT-WR-BIN", "critical",
                        f"Root process binary writable: {exe} (pid {pid})",
                        f"cmdline: {cmd[:160]}",
                        "Restore immutable trusted binary; investigate compromise.",
                        evidence=f"pid={pid}",
                    ))
            # writable script in args
            for m in re.finditer(r"(/[A-Za-z0-9_./+-]+\.(sh|py|pl|rb))", cmd):
                sp = m.group(1)
                if os.path.isfile(sp) and (is_writable_by_me(sp) or is_world_writable(sp)):
                    findings.append(finding(
                        "processes", "PROC-ROOT-WR-ARG", "critical",
                        f"Root process references writable script: {sp}",
                        f"pid={pid} cmd={cmd[:140]}",
                        "Harden script permissions.",
                    ))
            # interesting: cwd writable for root procs (rare to check)
    except OSError as e:
        findings.append(finding(
            "processes", "PROC-ERROR", "info",
            f"Process scan limited: {e}",
        ))
    findings.append(finding(
        "processes", "PROC-ROOT-COUNT", "info",
        f"Root processes visible: {len(meta['root_procs'])}; "
        f"writable binaries: {len(root_writable)}",
    ))
    # sockets via ss
    ss = which("ss")
    if ss:
        rc, out, _ = run_cmd([ss, "-tulpn"], timeout=6)
        if rc == 0:
            meta["sockets_raw"] = out[:50000]
            listening = []
            for ln in out.splitlines()[1:]:
                if not ln.strip():
                    continue
                listening.append(ln.strip())
                # flag 0.0.0.0 or [::] high ports with interesting procs
                if re.search(r"0\.0\.0\.0:|\[::\]:", ln) and re.search(
                    r":(21|23|69|111|512|513|514|2049|3306|5432|6379|9200|27017)\b", ln
                ):
                    findings.append(finding(
                        "processes", "PROC-SOCKET-EXPOSED", "medium",
                        "Service listening on all interfaces (sensitive port heuristic)",
                        ln.strip()[:240],
                        "Bind to localhost or firewall if not required externally.",
                        evidence=ln.strip()[:240],
                    ))
            meta["sockets"] = listening[:200]
            findings.append(finding(
                "processes", "PROC-SOCKET-COUNT", "info",
                f"Listening sockets (ss -tulpn): {len(listening)}",
            ))
        else:
            findings.append(finding(
                "processes", "PROC-SS-FAIL", "info",
                "ss -tulpn failed; socket enumeration skipped",
            ))
    else:
        # /proc/net/tcp high-level
        tcp = read_text("/proc/net/tcp")
        if tcp:
            lines = tcp.strip().splitlines()[1:]
            findings.append(finding(
                "processes", "PROC-TCP-PROC", "info",
                f"/proc/net/tcp entries: {len(lines)} (ss not installed)",
            ))
            meta["sockets"] = lines[:50]
        else:
            findings.append(finding(
                "processes", "PROC-SOCK-SKIP", "info",
                "Neither ss nor /proc/net/tcp available",
            ))
    if not any(f["severity"] in ("critical", "high") and f["category"] == "processes" for f in findings):
        findings.append(finding(
            "processes", "PROC-OK", "pass",
            "No root process with writable binary/script detected",
        ))
    return findings, meta
