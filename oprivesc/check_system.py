from __future__ import annotations

import os
import re
import socket
import stat
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .data_const import _KERNEL_CVE_HINTS, _SUDO_CVE_HINTS
from .severity import finding
from .sysutil import current_uid, current_user, is_root, is_world_writable, is_writable_by_me, mask_secret, my_groups, parse_version_tuple, read_text, run_cmd, version_in_range, which

def _read_os_release() -> Dict[str, str]:
    data: Dict[str, str] = {}
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        text = read_text(path)
        if not text:
            continue
        for ln in text.splitlines():
            if "=" not in ln or ln.startswith("#"):
                continue
            k, v = ln.split("=", 1)
            data[k.strip()] = v.strip().strip('"')
        break
    return data

def _kernel_release() -> str:
    try:
        return os.uname().release
    except Exception:
        rc, out, _ = run_cmd(["uname", "-r"])
        return out.strip() if rc == 0 else "unknown"

def _kernel_version_base(release: str) -> str:
    # strip distro suffix: 5.15.0-91-generic → 5.15.0
    m = re.match(r"(\d+(?:\.\d+){1,3})", release or "")
    return m.group(1) if m else release

def _sudo_version() -> str:
    rc, out, err_s = run_cmd(["sudo", "--version"], timeout=5)
    text = out or err_s
    m = re.search(r"Sudo version\s+(\S+)", text, re.I)
    if m:
        return m.group(1)
    # some builds print on first line
    m = re.search(r"(\d+\.\d+\.\d+\S*)", text)
    return m.group(1) if m else ""

def _polkit_version() -> str:
    for cand in ("pkexec",):
        path = which(cand)
        if not path:
            continue
        # try package managers / --version rarely works; read from dpkg/rpm if present
    rc, out, _ = run_cmd(["pkexec", "--version"], timeout=4)
    m = re.search(r"(\d+\.\d+\.\d+)", out or "")
    if m:
        return m.group(1)
    # fallback: dpkg
    rc, out, _ = run_cmd(["dpkg-query", "-W", "-f=${Version}", "policykit-1"], timeout=4)
    if rc == 0 and out.strip():
        return out.strip().split("-")[0]
    rc, out, _ = run_cmd(["rpm", "-q", "--qf", "%{VERSION}", "polkit"], timeout=4)
    if rc == 0 and out.strip() and "not installed" not in out:
        return out.strip()
    return ""

def analyze_path() -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    path = os.environ.get("PATH", "")
    parts = path.split(":") if path else []
    if not parts:
        findings.append(finding(
            "system", "SYS-PATH-EMPTY", "medium",
            "PATH is empty or unset",
            "An empty PATH may cause unexpected binary resolution.",
            "Export a sane PATH: /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            evidence="PATH=" + path,
        ))
        return findings
    writable: List[str] = []
    relative: List[str] = []
    cwd_dot: List[str] = []
    for i, p in enumerate(parts):
        if p in ("", "."):
            cwd_dot.append(f"index {i}: '{p or '(empty)'}'")
            continue
        if not p.startswith("/"):
            relative.append(p)
            continue
        try:
            real = os.path.realpath(p)
        except OSError:
            real = p
        if os.path.isdir(real) and is_writable_by_me(real):
            writable.append(p if p == real else f"{p} -> {real}")
        elif os.path.isdir(real) and is_world_writable(real, follow=True):
            writable.append((p if p == real else f"{p} -> {real}") + " (world-writable)")
    if cwd_dot:
        findings.append(finding(
            "system", "SYS-PATH-DOT", "high",
            "PATH contains empty or '.' entry (CWD search)",
            "Relative/CWD entries in PATH allow hijacking via planted binaries.",
            "Remove '.' and empty segments from PATH.",
            evidence="; ".join(cwd_dot),
        ))
    if relative:
        findings.append(finding(
            "system", "SYS-PATH-RELATIVE", "high",
            f"PATH contains {len(relative)} relative director(ies)",
            "Relative PATH entries resolve from CWD — classic hijack vector.",
            "Use absolute directories only in PATH.",
            evidence=", ".join(relative[:12]),
        ))
    if writable:
        findings.append(finding(
            "system", "SYS-PATH-WRITABLE", "critical",
            f"Writable directory(ies) in PATH: {len(writable)}",
            "If a root process searches PATH and hits your writable dir first, "
            "you can plant a trojan binary. Enumeration only — do not plant anything.",
            "Remove writable dirs from PATH or fix permissions (root-owned 755).",
            evidence=", ".join(writable[:12]),
        ))
    else:
        findings.append(finding(
            "system", "SYS-PATH-OK", "pass",
            "No writable or relative entries detected in PATH",
            evidence="PATH=" + path[:200],
        ))
    # duplicate dirs
    seen = set()
    dups = []
    for p in parts:
        if p in seen and p:
            dups.append(p)
        seen.add(p)
    if dups:
        findings.append(finding(
            "system", "SYS-PATH-DUP", "info",
            f"Duplicate PATH entries: {len(set(dups))}",
            "Duplicates are noisy; prefer a clean PATH.",
            evidence=", ".join(sorted(set(dups))[:8]),
        ))
    return findings

def check_system() -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    findings: List[Dict[str, str]] = []
    meta: Dict[str, Any] = {}
    release = _kernel_release()
    base = _kernel_version_base(release)
    osr = _read_os_release()
    sudo_ver = _sudo_version()
    polkit_ver = _polkit_version()
    meta.update({
        "hostname": socket.gethostname(),
        "user": current_user(),
        "uid": current_uid(),
        "groups": my_groups(),
        "kernel": release,
        "kernel_base": base,
        "os": osr.get("PRETTY_NAME") or osr.get("NAME", "unknown"),
        "os_id": osr.get("ID", ""),
        "os_version": osr.get("VERSION_ID", ""),
        "sudo_version": sudo_ver,
        "polkit_version": polkit_ver,
        "is_root": is_root(),
        "cwd": os.getcwd(),
        "home": str(Path.home()),
    })
    findings.append(finding(
        "system", "SYS-INFO", "info",
        f"Host {meta['hostname']} — {meta['os']} — kernel {release}",
        f"User {meta['user']} (uid={meta['uid']}) groups={','.join(meta['groups']) or '-'}",
        evidence=f"sudo={sudo_ver or 'n/a'}; polkit={polkit_ver or 'n/a'}",
    ))
    if is_root():
        findings.append(finding(
            "system", "SYS-ALREADY-ROOT", "info",
            "Running as root — privilege escalation enumeration is moot",
            "You already have root. Findings below are still useful for hardening review.",
        ))
    # kernel CVE hints
    hits = []
    for cve, name, lo, hi, note in _KERNEL_CVE_HINTS:
        if cve == "CVE-2021-3156":
            continue  # sudo, not kernel
        if cve == "CVE-2021-4034":
            # always surface as info if pkexec is SUID
            continue
        if version_in_range(base, lo, hi):
            hits.append((cve, name, note))
    if hits:
        for cve, name, note in hits[:8]:
            findings.append(finding(
                "system", "SYS-KERNEL-CVE-" + cve.replace("-", ""),
                "medium",
                f"Kernel version may match historical range for {cve} ({name})",
                note + " VERIFY MANUALLY against your distro advisory — this is a HINT only.",
                "Check uname -r against vendor security tracker; apply patches.",
                evidence=f"kernel_base={base}",
            ))
    else:
        findings.append(finding(
            "system", "SYS-KERNEL-CVE-NONE", "pass",
            "No offline kernel CVE version-range hints matched",
            "Absence of a hint does not mean the kernel is fully patched.",
            evidence=f"kernel_base={base}",
        ))
    # pkexec / PwnKit hint
    pk = which("pkexec")
    if pk:
        try:
            st = os.lstat(pk)
            if st.st_mode & stat.S_ISUID:
                findings.append(finding(
                    "system", "SYS-PWNKIT-HINT", "medium",
                    "pkexec is SUID — verify polkit is patched for CVE-2021-4034 (PwnKit)",
                    "PwnKit affected polkit until early 2022. Enumeration only — do not exploit.",
                    "Confirm polkit package version against vendor advisory.",
                    evidence=f"{pk} mode={oct(stat.S_IMODE(st.st_mode))} polkit={polkit_ver or '?'}",
                ))
        except OSError:
            pass
    # sudo CVE hints
    if sudo_ver:
        matched = False
        for cve, name, lo, hi, note in _SUDO_CVE_HINTS:
            # strip letter suffixes like p2 for range compare loosely
            ver_cmp = re.sub(r"[^0-9.].*$", "", sudo_ver)
            # For ranges ending with p-versions, use numeric major.minor.patch
            lo_n = re.sub(r"[a-zA-Z].*$", "", lo)
            hi_n = re.sub(r"[a-zA-Z].*$", "", hi)
            if version_in_range(ver_cmp, lo_n, hi_n) or (
                parse_version_tuple(ver_cmp) >= parse_version_tuple(lo_n)
                and parse_version_tuple(ver_cmp) <= parse_version_tuple(hi_n)
            ):
                # tighter: Baron Samedit specifically
                if cve == "CVE-2021-3156":
                    # vulnerable if < 1.9.5p2 — approximate: < 1.9.5 or ==1.9.5 without p2+
                    vt = parse_version_tuple(ver_cmp)
                    if vt < (1, 9, 5) or (sudo_ver.startswith("1.9.5") and "p2" not in sudo_ver
                                          and "p3" not in sudo_ver and "p4" not in sudo_ver
                                          and "p5" not in sudo_ver and "p6" not in sudo_ver
                                          and "p7" not in sudo_ver and "p8" not in sudo_ver
                                          and "p9" not in sudo_ver and "p10" not in sudo_ver):
                        findings.append(finding(
                            "system", "SYS-SUDO-CVE-20213156", "high",
                            f"sudo {sudo_ver} may be in CVE-2021-3156 (Baron Samedit) range",
                            note,
                            "Upgrade sudo to a patched release. VERIFY MANUALLY.",
                            evidence=f"sudo --version → {sudo_ver}",
                        ))
                        matched = True
                else:
                    findings.append(finding(
                        "system", "SYS-SUDO-" + cve.replace("-", ""),
                        "medium",
                        f"sudo {sudo_ver} may match historical range for {cve} ({name})",
                        note,
                        "Upgrade sudo / verify vendor advisory. VERIFY MANUALLY.",
                        evidence=f"sudo={sudo_ver}",
                    ))
                    matched = True
        if not matched:
            findings.append(finding(
                "system", "SYS-SUDO-VER-OK", "pass",
                f"sudo {sudo_ver} — no offline CVE range hint matched",
                evidence=f"sudo={sudo_ver}",
            ))
    else:
        findings.append(finding(
            "system", "SYS-SUDO-MISSING", "info",
            "Could not determine sudo version",
            "sudo binary missing or --version failed.",
        ))
    findings.extend(analyze_path())
    # LD_PRELOAD / LD_LIBRARY_PATH
    for var in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"):
        val = os.environ.get(var)
        if val:
            findings.append(finding(
                "system", "SYS-ENV-" + var, "medium",
                f"Environment variable {var} is set",
                "Library preload variables can influence dynamic linking. "
                "Interesting for privesc when combined with sudo env_keep or SUID quirks.",
                f"Unset {var} unless required.",
                evidence=f"{var}={mask_secret(val, 4)}",
            ))
    return findings, meta
