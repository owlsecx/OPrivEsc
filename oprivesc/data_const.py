from __future__ import annotations

import re
from collections import OrderedDict
from typing import Dict, List, Tuple

GTFOBINS: Dict[str, str] = OrderedDict([
    ("bash",      "SUID/sudo: -p preserves euid → root shell"),
    ("sh",        "SUID/sudo: often a symlink; may drop to root shell"),
    ("dash",      "SUID/sudo: shell with elevated euid"),
    ("zsh",       "SUID/sudo: shell with elevated euid"),
    ("ksh",       "SUID/sudo: shell with elevated euid"),
    ("csh",       "SUID/sudo: shell with elevated euid"),
    ("tcsh",      "SUID/sudo: shell with elevated euid"),
    ("fish",      "SUID/sudo: shell with elevated euid"),
    ("busybox",   "SUID: busybox ash / sh → root shell"),
    ("python",    "SUID/sudo: -c 'import os; os.execl(...)'"),
    ("python2",   "SUID/sudo: -c os.setuid/execl"),
    ("python3",   "SUID/sudo: -c os.setuid/execl"),
    ("perl",      "SUID/sudo: -e 'exec \"/bin/sh\"'"),
    ("ruby",      "SUID/sudo: -e 'exec \"/bin/sh\"'"),
    ("php",       "SUID/sudo: -r 'system(\"/bin/sh\");'"),
    ("lua",       "SUID/sudo: os.execute('/bin/sh')"),
    ("node",      "SUID/sudo: -e 'require(\"child_process\")...'"),
    ("tclsh",     "SUID/sudo: exec /bin/sh"),
    ("find",      "SUID/sudo: -exec /bin/sh -p \\;"),
    ("vim",       "SUID/sudo: :!sh  or  :py import os; os.execl(...)"),
    ("vi",        "SUID/sudo: :!sh"),
    ("nvim",      "SUID/sudo: :!sh / Lua os.execute"),
    ("nano",      "sudo: can write sensitive files if allowed"),
    ("emacs",     "SUID/sudo: M-x shell / shell-command"),
    ("less",      "SUID/sudo: !sh  when viewing a file"),
    ("more",      "SUID/sudo: !sh  when viewing a file"),
    ("man",       "SUID/sudo: !sh  via pager"),
    ("pager",     "SUID/sudo: !sh"),
    ("awk",       "SUID/sudo: BEGIN{system(\"/bin/sh\")}"),
    ("gawk",      "SUID/sudo: BEGIN{system(\"/bin/sh\")}"),
    ("nawk",      "SUID/sudo: BEGIN{system(\"/bin/sh\")}"),
    ("sed",       "SUID/sudo: -n '1e /bin/sh' /etc/hosts"),
    ("ed",        "SUID/sudo: !/bin/sh"),
    ("cp",        "SUID/sudo: overwrite /etc/passwd or sudoers"),
    ("mv",        "SUID/sudo: replace sensitive files"),
    ("dd",        "SUID/sudo: write arbitrary files"),
    ("tar",       "SUID/sudo: --checkpoint-action=exec=/bin/sh"),
    ("zip",       "SUID/sudo: -T -TT 'sh #' archive.zip"),
    ("unzip",     "sudo: may overwrite sensitive paths"),
    ("gzip",      "sudo: often chained; check wrappers"),
    ("cpio",      "SUID/sudo: can write arbitrary files"),
    ("ar",        "sudo: archive replace may overwrite"),
    ("rsync",     "SUID/sudo: --rsh=sh or write anywhere"),
    ("scp",       "sudo: can overwrite files as root"),
    ("env",       "SUID/sudo: env /bin/sh -p"),
    ("tee",       "SUID/sudo: write to arbitrary files"),
    ("nmap",      "SUID/sudo: --interactive / NSE scripts"),
    ("gdb",       "SUID/sudo: !sh  or  pi system(\"/bin/sh\")"),
    ("strace",    "SUID/sudo: may attach / inject"),
    ("ltrace",    "SUID/sudo: similar to strace"),
    ("docker",    "sudo/group: mount host FS → root"),
    ("podman",    "sudo/group: similar to docker"),
    ("lxc",       "sudo: container escape / mount host"),
    ("systemctl", "sudo: systemd unit injection"),
    ("journalctl","sudo: pager !sh"),
    ("openssl",   "SUID/sudo: write files / revshell helpers"),
    ("socat",     "SUID/sudo: EXEC:/bin/sh,pty,..."),
    ("nc",        "SUID/sudo: -e /bin/sh (if supported)"),
    ("ncat",      "SUID/sudo: --exec /bin/sh"),
    ("netcat",    "SUID/sudo: -e /bin/sh (if supported)"),
    ("wget",      "sudo: --post-file / overwrite via -O"),
    ("curl",      "sudo: -o overwrite sensitive files"),
    ("aria2c",    "sudo: -o overwrite files"),
    ("base64",    "SUID: decode payloads into privileged paths"),
    ("xxd",       "SUID: write binary to privileged paths"),
    ("chmod",     "SUID/sudo: change mode of sensitive files"),
    ("chown",     "SUID/sudo: take ownership of sensitive files"),
    ("install",   "SUID/sudo: copy with mode/owner as root"),
    ("nice",      "SUID/sudo: nice /bin/sh -p"),
    ("ionice",    "SUID/sudo: ionice /bin/sh -p"),
    ("taskset",   "SUID/sudo: taskset /bin/sh -p"),
    ("timeout",   "SUID/sudo: timeout /bin/sh -p"),
    ("time",      "SUID/sudo: /usr/bin/time /bin/sh -p"),
    ("stdbuf",    "SUID/sudo: stdbuf -i0 /bin/sh"),
    ("xargs",     "SUID/sudo: xargs -a /dev/null sh -p"),
    ("findmnt",   "info: useful recon, rarely direct privesc"),
    ("expect",    "SUID/sudo: spawn sh"),
    ("screen",    "SUID/sudo: multiuser / log abuse"),
    ("tmux",      "sudo: may attach elevated sessions"),
    ("git",       "SUID/sudo: -p help → pager !sh / hooks"),
    ("make",      "SUID/sudo: --eval / file write"),
    ("cmake",     "sudo: may run build scripts as root"),
    ("pip",       "sudo: install hooks / path write"),
    ("pip3",      "sudo: install hooks / path write"),
    ("gem",       "sudo: install open-ended code"),
    ("npm",       "sudo: install scripts as root"),
    ("composer",  "sudo: scripts as root"),
    ("ansible",   "sudo: playbooks as root"),
    ("puppet",    "sudo: apply as root"),
    ("cpan",      "sudo: interactive shell escape"),
    ("ftp",       "sudo: !sh escape"),
    ("mysql",     "sudo: \\! /bin/sh"),
    ("psql",      "sudo: \\! /bin/sh"),
    ("sqlite3",   "SUID/sudo: .shell /bin/sh"),
    ("ash",       "SUID/sudo: shell"),
    ("rbash",     "restricted shell — look for escapes"),
    ("pkexec",    "polkit — check CVE-2021-4034 era / rules"),
    ("doas",      "OpenBSD-style sudo alternative"),
])

# Expected common SUID (lower noise)
_SUID_EXPECTED = {
    "su", "sudo", "passwd", "chsh", "chfn", "gpasswd", "newgrp", "mount", "umount",
    "fusermount", "fusermount3", "pkexec", "ping", "ping6", "unix_chkpwd", "crontab",
    "ssh-keysign", "dbus-daemon-launch-helper", "polkit-agent-helper-1", "at",
    "expiry", "chage", "wall", "write", "bsd-write", "ssh-agent", "dotlockfile",
    "newuidmap", "newgidmap", "snap-confine", "ntfs-3g", "sg", "chrome-sandbox",
    "Xorg.wrap", "mount.nfs", "mount.cifs", "traceroute6.iputils", "plocate",
    "mlocate", "utempter", "pppd", "staprun",
}

# ═══════════════════════════════════════════════════════════════
# OFFLINE KERNEL / SUDO CVE HINTS (verify manually — not exploits)
# ═══════════════════════════════════════════════════════════════

# (cve, name, lo_inclusive, hi_exclusive, note)
_KERNEL_CVE_HINTS: List[Tuple[str, str, str, str, str]] = [
    ("CVE-2016-5195", "Dirty COW",           "2.6.22",  "4.8.3",
     "Famous COW race; patched long ago — verify backports."),
    ("CVE-2021-4034", "PwnKit (polkit)",     "0",       "999",
     "pkexec SUID + old polkit — check polkit version separately."),
    ("CVE-2022-0847", "Dirty Pipe",          "5.8",     "5.16.11",
     "Pipe buffer flag abuse; verify distro backport."),
    ("CVE-2022-2588", "Dirty Cred",          "0",       "5.19",
     "cls_route UAF style issues in some ranges — verify manually."),
    ("CVE-2022-0995", "watch_queue",         "5.10",    "5.17",
     "watch_queue heap overflow (narrow conditions)."),
    ("CVE-2023-0386", "OverlayFS idmap",     "5.11",    "6.2",
     "OverlayFS copy-up privilege issues on some configs."),
    ("CVE-2023-32233", "Netfilter nf_tables","5.5",     "6.4",
     "nf_tables UAF — requires unprivileged user namespaces often."),
    ("CVE-2024-1086", "nf_tables",           "3.15",    "6.8",
     "Recent nf_tables use-after-free class — verify manually."),
    ("CVE-2017-1000112","ufo/udp fragmentation","0",    "4.13",
     "Legacy UFO path — ancient kernels only."),
    ("CVE-2021-3156", "sudo Baron Samedit",  "0",       "999",
     "sudo heap overflow — see sudo-version check (not kernel)."),
]

# sudo version ranges that were famously vulnerable (hints)
_SUDO_CVE_HINTS: List[Tuple[str, str, str, str, str]] = [
    ("CVE-2021-3156", "Baron Samedit", "1.8.2",  "1.9.5p2",
     "sudoedit heap overflow. Fixed in 1.9.5p2+. VERIFY MANUALLY."),
    ("CVE-2019-14287", "sudo runas",   "1.3.0",  "1.8.28",
     "Runas user ID -1 / 4294967295 bypass. VERIFY MANUALLY."),
    ("CVE-2019-18634", "pwfeedback",   "1.7.1",  "1.8.26",
     "pwfeedback buffer overflow when enabled. VERIFY MANUALLY."),
    ("CVE-2023-22809", "sudoedit -s",  "1.8.0",  "1.9.12p2",
     "sudoedit argv injection via --. VERIFY MANUALLY."),
    ("CVE-2025-32463", "sudo chwoot",  "1.9.14", "1.9.17p1",
     "Reported chroot/NSS related issue class — VERIFY MANUALLY."),
]

_SENSITIVE_WRITABLE = [
    "/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/group",
    "/etc/sudoers", "/etc/crontab", "/etc/hosts", "/etc/fstab",
    "/etc/ld.so.preload", "/etc/environment", "/etc/profile",
    "/etc/rc.local", "/etc/sysctl.conf",
]

_CRON_DIRS = [
    "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
    "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron",
    "/var/spool/cron/crontabs", "/var/spool/cron/tabs",
]

_SYSTEMD_UNIT_DIRS = [
    "/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system",
    "/run/systemd/system", "/etc/systemd/user",
]

_INIT_DIRS = ["/etc/init.d", "/etc/rc.d", "/etc/rc.local"]

_CRED_GLOBS_HOME = [
    ".bash_history", ".zsh_history", ".ash_history", ".mysql_history",
    ".psql_history", ".python_history", ".node_repl_history",
    ".env", ".env.local", ".env.production", ".netrc", ".pgpass",
    ".git-credentials", ".npmrc", ".docker/config.json",
    ".aws/credentials", ".aws/config", ".config/gcloud/credentials.db",
    ".kube/config", ".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/id_ecdsa",
    ".ssh/id_dsa", ".ssh/config", ".ssh/authorized_keys",
]

_CRED_SYSTEM_PATHS = [
    "/etc/passwd",  # always readable — note shadow separately
    "/var/log/auth.log", "/var/log/secure",
    "/var/www/html/.env", "/var/www/.env",
    "/opt/.env", "/srv/.env",
    "/etc/apache2/apache2.conf", "/etc/nginx/nginx.conf",
    "/etc/redis/redis.conf", "/etc/mysql/debian.cnf",
    "/etc/kubernetes/admin.conf",
]

_CRED_PATTERNS = [
    re.compile(r"(?i)(password|passwd|pwd|secret|api[_-]?key|token|access[_-]?key)\s*[=:]\s*\S+"),
    re.compile(r"(?i)(aws_secret_access_key|aws_access_key_id)\s*=\s*\S+"),
    re.compile(r"(?i)(BEGIN (RSA |OPENSSH |EC |DSA )?PRIVATE KEY)"),
    re.compile(r"(?i)(jdbc:[a-z0-9]+://\S+)"),
    re.compile(r"(?i)(mongodb(\+srv)?://\S+:\S+@)"),
    re.compile(r"(?i)(postgres(ql)?://\S+:\S+@)"),
    re.compile(r"(?i)(mysql://\S+:\S+@)"),
]

_SKIP_TREES = (
    "/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker",
    "/var/lib/containers", "/var/lib/flatpak", "/tmp", "/var/tmp",
    "/dev/shm", "/var/crash", "/var/lib/lxcfs", "/lost+found",
)
