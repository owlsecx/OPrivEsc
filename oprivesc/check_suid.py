from __future__ import annotations

import os
import pwd
import re
import stat
import time
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .data_const import GTFOBINS, _SKIP_TREES, _SUID_EXPECTED
from .severity import finding
from .sysutil import run_cmd, which

def _iter_suid_sgid(roots: Optional[List[str]] = None,
                    max_entries: int = 200000,
                    deadline_s: float = 35.0) -> List[Dict[str, Any]]:
    roots = roots or ["/usr", "/bin", "/sbin", "/opt", "/home", "/var", "/lib", "/lib64"]
    found: List[Dict[str, Any]] = []
    t0 = time.time()
    scanned = 0
    for top in roots:
        if not os.path.isdir(top):
            continue
        stack = [top]
        while stack:
            if scanned >= max_entries or (time.time() - t0) > deadline_s:
                break
            d = stack.pop()
            if any(d == s or d.startswith(s + "/") for s in _SKIP_TREES):
                continue
            try:
                with os.scandir(d) as it:
                    for ent in it:
                        scanned += 1
                        try:
                            st = ent.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if ent.is_dir(follow_symlinks=False):
                            stack.append(ent.path)
                            continue
                        mode = st.st_mode
                        if not (mode & (stat.S_ISUID | stat.S_ISGID)):
                            continue
                        if not stat.S_ISREG(mode):
                            continue
                        kind = []
                        if mode & stat.S_ISUID:
                            kind.append("SUID")
                        if mode & stat.S_ISGID:
                            kind.append("SGID")
                        try:
                            owner = pwd.getpwuid(st.st_uid).pw_name
                        except KeyError:
                            owner = str(st.st_uid)
                        found.append({
                            "path": ent.path,
                            "name": ent.name,
                            "kind": "+".join(kind),
                            "owner": owner,
                            "mode": oct(stat.S_IMODE(mode)),
                            "size": st.st_size,
                        })
            except (PermissionError, FileNotFoundError, OSError):
                continue
    return found

def _getcap_all() -> List[Tuple[str, str]]:
    """Return list of (path, caps) via getcap if available."""
    getcap = which("getcap")
    if not getcap:
        return []
    results: List[Tuple[str, str]] = []
    for root in ("/usr", "/bin", "/sbin", "/opt"):
        if not os.path.isdir(root):
            continue
        rc, out, _ = run_cmd([getcap, "-r", root], timeout=20)
        if rc not in (0, 1) or not out:
            continue
        for ln in out.splitlines():
            ln = ln.strip()
            if not ln or " = " not in ln:
                # formats: path = cap1,cap2 or path cap1=ep
                m = re.match(r"^(\S+)\s+(.+)$", ln)
                if not m:
                    continue
                results.append((m.group(1), m.group(2).strip()))
            else:
                path, caps = ln.split(" = ", 1)
                results.append((path.strip(), caps.strip()))
    # dedupe
    seen = set()
    uniq = []
    for p, c in results:
        if p not in seen:
            seen.add(p)
            uniq.append((p, c))
    return uniq

_DANGEROUS_CAPS = {
    "cap_setuid", "cap_setgid", "cap_sys_admin", "cap_sys_ptrace",
    "cap_sys_module", "cap_dac_override", "cap_dac_read_search",
    "cap_fofwner", "cap_fowner", "cap_chown", "cap_net_admin",
    "cap_net_raw", "cap_sys_rawio",
}

def check_suid() -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    findings: List[Dict[str, str]] = []
    meta: Dict[str, Any] = {"suid": [], "capabilities": []}
    items = _iter_suid_sgid()
    meta["suid"] = items[: int(CONFIG.get("max_suid_list", 400))]
    meta["suid_total"] = len(items)
    gtf_hits = []
    unexpected = []
    for it in items:
        base = it["name"]
        # strip version suffixes python3.11 → python3 family
        base_l = base.lower()
        gtf_key = None
        if base_l in GTFOBINS:
            gtf_key = base_l
        else:
            for k in GTFOBINS:
                if base_l == k or base_l.startswith(k) and base_l[len(k):len(k)+1] in (".", "-", ""):
                    # python3.12 matches python3
                    if k in ("python", "python2", "python3") and base_l.startswith("python"):
                        gtf_key = "python3" if "python3" in base_l or base_l == "python" else k
                        break
                    if k not in ("python", "python2", "python3"):
                        gtf_key = k
                        break
        if gtf_key:
            gtf_hits.append((it, gtf_key))
            findings.append(finding(
                "suid", "SUID-GTFO-" + gtf_key.upper(),
                "critical" if "SUID" in it["kind"] else "high",
                f"{it['kind']} binary matches GTFOBins-like entry: {it['path']}",
                GTFOBINS[gtf_key] + " — VERIFY MANUALLY. Enumeration only; do not abuse.",
                "Remove SUID/SGID bit if not required, or restrict execution.",
                evidence=f"{it['kind']} {it['mode']} owner={it['owner']}",
            ))
        elif base not in _SUID_EXPECTED and "SUID" in it["kind"]:
            unexpected.append(it)
    if unexpected:
        # summarize
        sample = ", ".join(u["path"] for u in unexpected[:15])
        findings.append(finding(
            "suid", "SUID-UNEXPECTED", "medium",
            f"{len(unexpected)} non-standard SUID binary(ies) not in expected allowlist",
            "Review each binary for necessity. Unexpected SUID is a common privesc foothold.",
            "Investigate with: ls -l <path>; remove bit if unneeded (chmod u-s).",
            evidence=sample,
        ))
    findings.append(finding(
        "suid", "SUID-INVENTORY", "info",
        f"SUID/SGID inventory: {len(items)} file(s); GTFOBins-like hits: {len(gtf_hits)}",
        "Full list available in report extras / JSON.",
        evidence=f"scanned common roots; listed {len(meta['suid'])}",
    ))
    if not gtf_hits and items:
        findings.append(finding(
            "suid", "SUID-GTFO-NONE", "pass",
            "No embedded GTFOBins-like names among SUID/SGID inventory",
            "Still review unexpected SUID binaries carefully.",
        ))
    # capabilities
    caps = _getcap_all()
    meta["capabilities"] = [{"path": p, "caps": c} for p, c in caps]
    dang = []
    for path, cstr in caps:
        low = cstr.lower()
        for dc in _DANGEROUS_CAPS:
            if dc in low:
                dang.append((path, cstr, dc))
                break
    for path, cstr, dc in dang[:40]:
        sev = "critical" if dc in ("cap_setuid", "cap_sys_admin", "cap_dac_override") else "high"
        findings.append(finding(
            "suid", "CAP-" + dc.upper(), sev,
            f"Dangerous capability on {path}",
            f"Capability string: {cstr}. {dc} can often be abused for privesc "
            "(see libcap / GTFOBins capabilities pages). VERIFY MANUALLY.",
            "Drop unnecessary capabilities: setcap -r <path> or tighten to =ep minimally.",
            evidence=cstr,
        ))
    if caps and not dang:
        findings.append(finding(
            "suid", "CAP-OK", "pass",
            f"getcap found {len(caps)} file(s); none matched high-risk capability names",
        ))
    elif not caps:
        findings.append(finding(
            "suid", "CAP-SKIP", "info",
            "No capabilities enumerated (getcap missing or no caps set)",
            "Install libcap2-bin / libcap to enable getcap scanning.",
        ))
    return findings, meta
