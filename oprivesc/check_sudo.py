from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .config import CONFIG
from .data_const import GTFOBINS
from .severity import finding
from .sysutil import read_text, run_cmd

def _parse_sudo_l(text: str) -> Dict[str, Any]:
    """Parse `sudo -l` output into structured fields."""
    data: Dict[str, Any] = {
        "raw": text,
        "may_run": [],
        "nopasswd": [],
        "env_keep": [],
        "env_reset": None,
        "runas": [],
        "errors": [],
    }
    if not text:
        return data
    # env keep lines
    for m in re.finditer(r"env_keep(?:\+?=\s*|\s+)(.+)", text, re.I):
        data["env_keep"].append(m.group(1).strip())
    if re.search(r"!\s*env_reset|env_reset\b", text, re.I):
        data["env_reset"] = "env_reset" in text.lower()
    # User privilege lines: (ALL) NOPASSWD: /usr/bin/vim
    for ln in text.splitlines():
        ln_s = ln.strip()
        if not ln_s or ln_s.startswith(("Matching", "User ", "Default", "sudo:")):
            # still capture some
            pass
        # classic: (root) NOPASSWD: /bin/systemctl
        m = re.match(
            r"^\(([^)]+)\)\s*(NOPASSWD:\s*|PASSWD:\s*|NOEXEC:\s*|EXEC:\s*|SETENV:\s*|)*\s*(.+)$",
            ln_s, re.I,
        )
        if m:
            runas = m.group(1).strip()
            flags = m.group(2) or ""
            cmds = m.group(3).strip()
            entry = {"runas": runas, "flags": flags.strip(), "commands": cmds, "line": ln_s}
            data["may_run"].append(entry)
            if re.search(r"NOPASSWD", flags, re.I) or "NOPASSWD:" in ln_s:
                data["nopasswd"].append(entry)
            data["runas"].append(runas)
            continue
        # alternate: NOPASSWD:ALL
        if "NOPASSWD" in ln_s.upper() and ("ALL" in ln_s or "/" in ln_s):
            entry = {"runas": "?", "flags": "NOPASSWD:", "commands": ln_s, "line": ln_s}
            data["may_run"].append(entry)
            data["nopasswd"].append(entry)
    return data

def _sudoers_readable_chunks() -> List[Tuple[str, str]]:
    chunks: List[Tuple[str, str]] = []
    paths = ["/etc/sudoers"]
    d = Path("/etc/sudoers.d")
    if d.is_dir():
        try:
            for ent in sorted(d.iterdir()):
                if ent.is_file():
                    paths.append(str(ent))
        except OSError:
            pass
    for p in paths:
        text = read_text(p)
        if text is not None:
            chunks.append((p, text))
    return chunks

def _flag_sudo_commands(commands: str) -> List[Tuple[str, str, str]]:
    """Return list of (binary_basename, severity, note) for abusable cmds."""
    hits = []
    # ALL
    if re.search(r"(^|,\s*)ALL(\s*,|$)", commands) or commands.strip() == "ALL":
        hits.append(("ALL", "critical", "Unrestricted sudo ALL — full root equivalent"))
        return hits
    # extract paths / tokens
    tokens = re.split(r"\s*,\s*", commands)
    for tok in tokens:
        tok = tok.strip()
        if not tok or tok.startswith("!"):
            continue
        # drop args
        base_path = tok.split()[0] if tok.split() else tok
        name = os.path.basename(base_path).lower()
        # python3.x
        lookup = name
        if name.startswith("python3"):
            lookup = "python3"
        elif name.startswith("python2"):
            lookup = "python2"
        elif name.startswith("python"):
            lookup = "python"
        if lookup in GTFOBINS:
            sev = "critical" if lookup in (
                "bash", "sh", "find", "vim", "python3", "python", "perl", "ruby",
                "nmap", "env", "awk", "less", "more", "docker", "systemctl",
            ) else "high"
            hits.append((name, sev, GTFOBINS[lookup]))
        elif name in ("ALL",):
            hits.append((name, "critical", "ALL command"))
    return hits

def check_sudo() -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    findings: List[Dict[str, str]] = []
    meta: Dict[str, Any] = {"sudo_l": "", "sudoers_files": []}
    # non-interactive sudo -n -l
    env = os.environ.copy()
    env["LANG"] = "C"
    env["LC_ALL"] = "C"
    rc, out, err_s = run_cmd(["sudo", "-n", "-l"], timeout=float(CONFIG.get("timeout", 8.0)), env=env)
    text = out if out.strip() else err_s
    meta["sudo_l_rc"] = rc
    meta["sudo_l"] = text[:20000]
    if rc == 0 and text.strip():
        parsed = _parse_sudo_l(text)
        meta["sudo_parsed"] = {
            "may_run": parsed["may_run"],
            "nopasswd": parsed["nopasswd"],
            "env_keep": parsed["env_keep"],
        }
        if parsed["nopasswd"]:
            for ent in parsed["nopasswd"]:
                findings.append(finding(
                    "sudo", "SUDO-NOPASSWD", "critical",
                    f"NOPASSWD sudo rule: ({ent.get('runas')}) {ent.get('commands')}",
                    "Passwordless sudo can be direct root. Enumeration only.",
                    "Require a password or narrow the command list.",
                    evidence=ent.get("line", "")[:300],
                ))
                for bname, sev, note in _flag_sudo_commands(ent.get("commands", "")):
                    findings.append(finding(
                        "sudo", "SUDO-NOPASSWD-GTFO-" + bname.upper()[:40], sev,
                        f"NOPASSWD allows abusable binary/token: {bname}",
                        note + " — VERIFY MANUALLY.",
                        "Remove or replace with a safe wrapper.",
                        evidence=ent.get("line", "")[:300],
                    ))
        elif parsed["may_run"]:
            for ent in parsed["may_run"]:
                for bname, sev, note in _flag_sudo_commands(ent.get("commands", "")):
                    # slightly lower if password required
                    if sev == "critical":
                        sev = "high"
                    findings.append(finding(
                        "sudo", "SUDO-CMD-" + bname.upper()[:40], sev,
                        f"sudo allows potentially abusable: {bname}",
                        note + " — VERIFY MANUALLY. Password may still be required.",
                        "Tighten sudoers; avoid shells/interpreters/editors.",
                        evidence=ent.get("line", "")[:300],
                    ))
            findings.append(finding(
                "sudo", "SUDO-LISTED", "info",
                f"sudo -l returned {len(parsed['may_run'])} rule line(s) (password may be required)",
            ))
        else:
            findings.append(finding(
                "sudo", "SUDO-L-EMPTY", "info",
                "sudo -l succeeded but no command rules were parsed",
                evidence=text[:400],
            ))
        for ek in parsed["env_keep"]:
            if re.search(r"LD_|PYTHON|PERL|BASH|PATH|TERM", ek, re.I):
                findings.append(finding(
                    "sudo", "SUDO-ENVKEEP", "high",
                    "sudo env_keep retains potentially dangerous variables",
                    f"env_keep content: {ek}. LD_* / PATH / interpreter vars enable privesc tricks.",
                    "Minimize env_keep; never keep LD_PRELOAD with sudo.",
                    evidence=ek[:300],
                ))
    else:
        # permission / password required / not in sudoers
        msg = (err_s or out or "").strip()
        if "password" in msg.lower() or rc == 1:
            findings.append(finding(
                "sudo", "SUDO-L-NEEDPASS", "info",
                "sudo -n -l failed (password required or not permitted)",
                "Cannot list privileges non-interactively. Falling back to readable sudoers fragments.",
                evidence=msg[:300] or f"rc={rc}",
            ))
        else:
            findings.append(finding(
                "sudo", "SUDO-L-FAIL", "info",
                "sudo -l could not be enumerated",
                evidence=(msg[:300] or f"rc={rc}"),
            ))
    # readable sudoers
    chunks = _sudoers_readable_chunks()
    meta["sudoers_files"] = [p for p, _ in chunks]
    for path, body in chunks:
        # NOPASSWD in file
        for i, ln in enumerate(body.splitlines(), 1):
            raw = ln.strip()
            if not raw or raw.startswith("#"):
                continue
            if "NOPASSWD" in raw.upper():
                findings.append(finding(
                    "sudo", "SUDOERS-NOPASSWD", "critical",
                    f"NOPASSWD found in readable {path}:{i}",
                    "Readable sudoers with NOPASSWD is high impact.",
                    "Use visudo; require passwords; restrict commands.",
                    evidence=raw[:240],
                ))
                for bname, sev, note in _flag_sudo_commands(raw):
                    findings.append(finding(
                        "sudo", "SUDOERS-GTFO-" + bname.upper()[:40], sev,
                        f"sudoers mentions abusable token {bname} ({path})",
                        note,
                        "Tighten the rule.",
                        evidence=raw[:240],
                    ))
            if re.search(r"\bALL\s*=\s*\(\s*ALL\s*(:\s*ALL\s*)?\)\s*ALL\b", raw, re.I):
                findings.append(finding(
                    "sudo", "SUDOERS-ALLALL", "critical",
                    f"Full sudo ALL=(ALL) ALL style rule in {path}:{i}",
                    evidence=raw[:240],
                    fix="Replace with least-privilege command list.",
                ))
            if re.search(r"!\s*authenticate|NO_?PASSWD", raw, re.I):
                findings.append(finding(
                    "sudo", "SUDOERS-NOAUTH", "high",
                    f"Authentication bypass directive near {path}:{i}",
                    evidence=raw[:240],
                ))
    if not chunks and rc != 0:
        findings.append(finding(
            "sudo", "SUDOERS-UNREADABLE", "info",
            "No sudoers fragments were readable (expected for non-root)",
            "Run with appropriate authorization if sudoers review is in scope.",
        ))
    elif chunks and not any(f["check"].startswith("SUDOERS-NOPASSWD") or f["check"] == "SUDO-NOPASSWD"
                            for f in findings):
        findings.append(finding(
            "sudo", "SUDO-OK", "pass",
            "No NOPASSWD / ALL=(ALL) ALL rules detected in accessible sources",
        ))
    return findings, meta
