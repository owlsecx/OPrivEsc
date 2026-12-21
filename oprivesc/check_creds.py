from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import CONFIG
from .data_const import _CRED_GLOBS_HOME, _CRED_PATTERNS, _CRED_SYSTEM_PATHS
from .severity import finding
from .sysutil import file_mode, is_world_writable, mask_secret, read_text

def _ssh_key_has_passphrase(path: str) -> Optional[bool]:
    text = read_text(path, max_bytes=20000)
    if text is None:
        return None
    if "ENCRYPTED" in text or "Proc-Type: 4,ENCRYPTED" in text:
        return True
    # OpenSSH new format: bcrypt/ssh-keygen with passphrase still has ENCRYPTED
    if text.startswith("-----BEGIN OPENSSH PRIVATE KEY-----"):
        # heuristic: presence of bcrypt/sodium markers — if ENCRYPTED absent, likely no passphrase
        return "bcrypt" in text.lower() or "encrypted" in text.lower()
    if "BEGIN" in text and "PRIVATE KEY" in text:
        return False  # traditional PEM without ENCRYPTED header
    return None

def _scan_file_for_creds(path: str, max_hits: int = 5) -> List[Dict[str, str]]:
    text = read_text(path, max_bytes=200_000)
    if not text:
        return []
    hits = []
    for pat in _CRED_PATTERNS:
        for m in pat.finditer(text):
            frag = m.group(0)
            # mask after key=
            if "=" in frag:
                k, v = frag.split("=", 1)
                shown = k + "=" + mask_secret(v.strip().strip("'\""))
            elif ":" in frag and not frag.strip().startswith("BEGIN"):
                k, v = frag.split(":", 1)
                shown = k + ":" + mask_secret(v.strip().strip("'\""))
            elif "BEGIN" in frag:
                shown = frag.splitlines()[0][:60] + " … [MASKED]"
            else:
                shown = mask_secret(frag, 3)
            hits.append({"path": path, "snippet": shown[:120]})
            if len(hits) >= max_hits:
                return hits
    return hits

def check_creds() -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    findings: List[Dict[str, str]] = []
    meta: Dict[str, Any] = {"cred_files": [], "hits": []}
    max_hits = int(CONFIG.get("max_cred_hits", 80))
    # home files
    homes: List[Path] = []
    if CONFIG.get("scan_home_creds", True):
        homes.append(Path.home())
        # other homes if readable (enumeration)
        try:
            for ent in os.scandir("/home"):
                if ent.is_dir(follow_symlinks=False):
                    homes.append(Path(ent.path))
        except OSError:
            pass
    seen_files: Set[str] = set()
    for home in homes:
        for rel in _CRED_GLOBS_HOME:
            p = home / rel
            try:
                if not p.is_file():
                    continue
            except OSError:
                continue
            sp = str(p)
            if sp in seen_files:
                continue
            if not os.access(sp, os.R_OK):
                continue
            seen_files.add(sp)
            meta["cred_files"].append(sp)
            # special: private keys
            if "id_" in p.name or p.name.endswith(".pem"):
                enc = _ssh_key_has_passphrase(sp)
                if enc is False:
                    findings.append(finding(
                        "creds", "CRED-SSH-NOPASS", "high",
                        f"Readable private key without passphrase: {sp}",
                        "Key material exists on disk unencrypted. Value not shown.",
                        "Protect with passphrase or hardware key; fix permissions (600).",
                        evidence=f"mode={oct(file_mode(sp) or 0)}",
                    ))
                elif enc is True:
                    findings.append(finding(
                        "creds", "CRED-SSH-KEY", "medium",
                        f"Readable encrypted private key: {sp}",
                        "Still sensitive — report location only.",
                        "Ensure mode 600 and strong passphrase.",
                        evidence=f"mode={oct(file_mode(sp) or 0)}",
                    ))
                else:
                    findings.append(finding(
                        "creds", "CRED-SSH-KEY", "medium",
                        f"Readable private key file: {sp}",
                        evidence=f"mode={oct(file_mode(sp) or 0)}",
                    ))
                continue
            if p.name.endswith("_history") or p.name.endswith("history"):
                findings.append(finding(
                    "creds", "CRED-HISTORY", "medium",
                    f"Readable shell/DB history file: {sp}",
                    "Histories often contain passwords/tokens. Contents not displayed.",
                    "Scrub secrets; restrict permissions; disable hist for sensitive cmds.",
                    evidence=f"size={p.stat().st_size if p.exists() else '?'}",
                ))
                # still scan for patterns with mask
            hits = _scan_file_for_creds(sp)
            for h in hits:
                meta["hits"].append(h)
                if len(meta["hits"]) >= max_hits:
                    break
            if hits:
                findings.append(finding(
                    "creds", "CRED-PATTERN", "high",
                    f"Likely credential pattern(s) in {sp}",
                    f"{len(hits)} masked hit(s). Example: {hits[0]['snippet']}",
                    "Rotate exposed secrets; remove from disk; tighten perms.",
                    evidence=hits[0]["snippet"],
                ))
            if len(meta["hits"]) >= max_hits:
                break
        if len(meta["hits"]) >= max_hits:
            break
    # system paths
    for sp in _CRED_SYSTEM_PATHS:
        if sp in seen_files:
            continue
        if not os.path.isfile(sp) or not os.access(sp, os.R_OK):
            continue
        seen_files.add(sp)
        meta["cred_files"].append(sp)
        if sp.endswith("debian.cnf") or sp.endswith(".env") or "credentials" in sp or sp.endswith("admin.conf"):
            findings.append(finding(
                "creds", "CRED-SYSTEM-FILE", "high",
                f"Readable sensitive config: {sp}",
                "Location reported; values masked/not dumped.",
                "Restrict permissions; move secrets to a vault.",
                evidence=f"mode={oct(file_mode(sp) or 0)}",
            ))
            hits = _scan_file_for_creds(sp, max_hits=3)
            meta["hits"].extend(hits)
    # world-readable private keys under /etc and /opt (light scan)
    for root in ("/etc/ssl/private", "/etc/ssh", "/opt"):
        if not os.path.isdir(root):
            continue
        try:
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in (".git",)]
                if dirpath.count(os.sep) - root.count(os.sep) > 3:
                    dirnames[:] = []
                    continue
                for fn in filenames:
                    if not any(x in fn.lower() for x in ("key", "id_rsa", "id_ed25519", ".pem")):
                        continue
                    sp = os.path.join(dirpath, fn)
                    if not os.access(sp, os.R_OK):
                        continue
                    if is_world_writable(sp) or (file_mode(sp) or 0) & 0o004:
                        findings.append(finding(
                            "creds", "CRED-KEY-WORLDREAD", "high",
                            f"Private-key-like file world-readable: {sp}",
                            "Verify sensitivity; values not shown.",
                            "chmod 600; chown root.",
                        ))
        except OSError:
            continue
    findings.append(finding(
        "creds", "CRED-SUMMARY", "info",
        f"Credential hunt: {len(meta['cred_files'])} file(s) inspected, "
        f"{len(meta['hits'])} masked pattern hit(s)",
        "OPrivEsc never prints raw secret values.",
    ))
    if not any(f["severity"] in ("critical", "high") and f["category"] == "creds" for f in findings):
        findings.append(finding(
            "creds", "CRED-OK", "pass",
            "No high-confidence credential files flagged for current visibility",
        ))
    return findings, meta
