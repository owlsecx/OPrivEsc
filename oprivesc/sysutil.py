from __future__ import annotations

import getpass
import grp
import os
import pwd
import re
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .config import CONFIG

def run_cmd(argv: Sequence[str], timeout: Optional[float] = None,
            env: Optional[Dict[str, str]] = None) -> Tuple[int, str, str]:
    """Run a command read-only style with timeout. Never shell=True."""
    to = float(timeout if timeout is not None else CONFIG.get("timeout", 8.0))
    try:
        cp = subprocess.run(
            list(argv), capture_output=True, timeout=to,
            env=env, check=False,
        )
        out = cp.stdout.decode("utf-8", errors="replace")
        err_s = cp.stderr.decode("utf-8", errors="replace")
        return int(cp.returncode), out, err_s
    except FileNotFoundError:
        return 127, "", "not found"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except PermissionError:
        return 126, "", "permission denied"
    except OSError as e:
        return 1, "", str(e)

def read_text(path: str, max_bytes: int = 512_000) -> Optional[str]:
    try:
        p = Path(path)
        if not p.is_file():
            return None
        data = p.read_bytes()[:max_bytes]
        return data.decode("utf-8", errors="replace")
    except (OSError, PermissionError):
        return None

def file_mode(path: str, follow: bool = False) -> Optional[int]:
    try:
        st = os.stat(path) if follow else os.lstat(path)
        return stat.S_IMODE(st.st_mode)
    except OSError:
        return None

def file_owner(path: str) -> Tuple[str, str]:
    try:
        st = os.lstat(path)
        try:
            u = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            u = str(st.st_uid)
        try:
            g = grp.getgrgid(st.st_gid).gr_name
        except KeyError:
            g = str(st.st_gid)
        return u, g
    except OSError:
        return "?", "?"

def is_writable_by_me(path: str) -> bool:
    try:
        return os.access(path, os.W_OK)
    except OSError:
        return False

def is_world_writable(path: str, follow: bool = True) -> bool:
    """World-writable check. Follows symlinks by default so symlink mode
    777 (always on Linux) does not create false positives."""
    try:
        st = os.stat(path) if follow else os.lstat(path)
    except OSError:
        return False
    return bool(stat.S_IMODE(st.st_mode) & 0o002)

def is_group_writable(path: str, follow: bool = True) -> bool:
    m = file_mode(path, follow=follow)
    return bool(m is not None and (m & 0o020))

def current_user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USER") or os.environ.get("LOGNAME") or "unknown"

def current_uid() -> int:
    try:
        return os.getuid()
    except AttributeError:
        return -1

def is_root() -> bool:
    return current_uid() == 0

def my_groups() -> List[str]:
    names: List[str] = []
    try:
        gids = os.getgroups()
    except AttributeError:
        gids = []
    for gid in gids:
        try:
            names.append(grp.getgrgid(gid).gr_name)
        except KeyError:
            names.append(str(gid))
    return names

def mask_secret(value: str, keep: int = 2) -> str:
    """Mask credential values — report presence, not secrets."""
    v = value.strip()
    if not v:
        return "(empty)"
    if len(v) <= keep * 2:
        return "*" * len(v)
    return v[:keep] + ("*" * min(12, len(v) - keep * 2)) + v[-keep:]

def which(bin_name: str) -> Optional[str]:
    return shutil.which(bin_name)

def parse_version_tuple(s: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", s or "")
    return tuple(int(x) for x in nums[:4]) if nums else (0,)

def version_in_range(ver: str, lo: str, hi_exclusive: str) -> bool:
    """True if lo <= ver < hi_exclusive (component-wise)."""
    v, a, b = parse_version_tuple(ver), parse_version_tuple(lo), parse_version_tuple(hi_exclusive)
    # pad
    n = max(len(v), len(a), len(b))
    v = v + (0,) * (n - len(v))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    return a <= v < b
