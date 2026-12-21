from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Tuple

from .severity import finding
from .sysutil import file_mode, is_writable_by_me, my_groups, read_text

def check_mounts() -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    findings: List[Dict[str, str]] = []
    meta: Dict[str, Any] = {"exports": "", "fstab": "", "mounts": []}
    # /etc/exports
    exports = read_text("/etc/exports")
    if exports is not None:
        meta["exports"] = exports[:20000]
        for i, ln in enumerate(exports.splitlines(), 1):
            raw = ln.strip()
            if not raw or raw.startswith("#"):
                continue
            if re.search(r"no_root_squash", raw):
                findings.append(finding(
                    "mounts", "NFS-NO-ROOT-SQUASH", "critical",
                    f"NFS export with no_root_squash ({'/etc/exports'}:{i})",
                    "Remote root can map to local root on the export. Classic NFS privesc.",
                    "Use root_squash; restrict clients; verify export list.",
                    evidence=raw[:240],
                ))
            if re.search(r"\*\(|/\s+\*", raw) or re.search(r"\s+\*\(", raw):
                findings.append(finding(
                    "mounts", "NFS-WORLD-EXPORT", "high",
                    f"NFS export appears world-accessible ({'/etc/exports'}:{i})",
                    evidence=raw[:240],
                    fix="Limit to trusted client networks.",
                ))
            if re.search(r"\binsecure\b", raw):
                findings.append(finding(
                    "mounts", "NFS-INSECURE", "medium",
                    f"NFS export option 'insecure' at line {i}",
                    evidence=raw[:240],
                ))
    else:
        findings.append(finding(
            "mounts", "NFS-NO-EXPORTS", "pass",
            "No readable /etc/exports (NFS server config absent or unreadable)",
        ))
    # fstab
    fstab = read_text("/etc/fstab")
    if fstab:
        meta["fstab"] = fstab[:30000]
        for i, ln in enumerate(fstab.splitlines(), 1):
            raw = ln.strip()
            if not raw or raw.startswith("#"):
                continue
            parts = raw.split()
            if len(parts) < 4:
                continue
            src, mp, fstype, opts = parts[0], parts[1], parts[2], parts[3]
            opt_l = opts.lower().split(",")
            # user-writable mounts without nosuid/nodev
            if fstype in ("nfs", "nfs4", "cifs", "smb3", "fuse", "fuse.sshfs"):
                if "nosuid" not in opt_l:
                    findings.append(finding(
                        "mounts", "FSTAB-NOSUID-MISSING", "high",
                        f"fstab mount lacks nosuid: {mp} ({fstype})",
                        f"Source {src}. Foreign mounts without nosuid can introduce SUID binaries.",
                        "Add nosuid,nodev,noexec as appropriate.",
                        evidence=raw[:240],
                    ))
            if mp in ("/tmp", "/var/tmp", "/dev/shm"):
                missing = [x for x in ("nosuid", "nodev", "noexec") if x not in opt_l]
                if missing:
                    findings.append(finding(
                        "mounts", "FSTAB-TMP-OPTS", "medium",
                        f"{mp} missing mount options: {', '.join(missing)}",
                        evidence=raw[:240],
                        fix="Prefer nosuid,nodev,noexec on temp filesystems.",
                    ))
    # live mounts from /proc/mounts
    mounts = read_text("/proc/mounts") or ""
    for ln in mounts.splitlines():
        parts = ln.split()
        if len(parts) < 4:
            continue
        src, mp, fstype, opts = parts[0], parts[1], parts[2], parts[3]
        meta["mounts"].append({"src": src, "mp": mp, "type": fstype, "opts": opts})
        opt_l = opts.split(",")
        if fstype in ("nfs", "nfs4") and "nosuid" not in opt_l:
            findings.append(finding(
                "mounts", "MOUNT-NFS-NOSUID", "high",
                f"Live NFS mount without nosuid at {mp}",
                evidence=ln[:240],
                fix="Remount with nosuid (authorized change — OPrivEsc will not do it).",
            ))
    # docker group
    groups = my_groups()
    if "docker" in groups:
        findings.append(finding(
            "mounts", "DOCKER-GROUP", "critical",
            "Current user is in the 'docker' group",
            "docker group membership is effectively root (mount host FS into container).",
            "Remove unauthorized users from docker group; use rootless docker if needed.",
            evidence="groups=" + ",".join(groups),
        ))
    else:
        findings.append(finding(
            "mounts", "DOCKER-GROUP-OK", "pass",
            "Current user is not in the docker group",
        ))
    if "lxd" in groups or "libvirt" in groups:
        bad = [g for g in ("lxd", "libvirt") if g in groups]
        findings.append(finding(
            "mounts", "PRIV-GROUP", "high",
            f"Current user in privileged group(s): {', '.join(bad)}",
            "lxd/libvirt often allow escalating to root via mounts/disks.",
            "Remove unauthorized membership.",
            evidence="groups=" + ",".join(groups),
        ))
    # docker socket
    for sock in ("/var/run/docker.sock", "/run/docker.sock"):
        if os.path.exists(sock) and (is_writable_by_me(sock) or os.access(sock, os.R_OK)):
            # writable or accessible socket ≈ root
            sev = "critical" if is_writable_by_me(sock) or os.access(sock, os.W_OK) else "high"
            findings.append(finding(
                "mounts", "DOCKER-SOCK", sev,
                f"Docker socket accessible: {sock}",
                "Access to docker.sock usually means container→host root.",
                "Restrict socket group/permissions; avoid mounting into untrusted containers.",
                evidence=f"mode={oct(file_mode(sock) or 0)}",
            ))
    if not any(f["severity"] in ("critical", "high") and f["category"] == "mounts" for f in findings):
        # keep pass for docker already added; add general
        if not any(f["check"] == "NFS-NO-ROOT-SQUASH" for f in findings):
            findings.append(finding(
                "mounts", "MOUNTS-OK", "pass",
                "No critical NFS no_root_squash / docker-group issues detected",
            ))
    return findings, meta
