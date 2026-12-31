# OPrivEsc — Local Privilege Escalation Enumerator
# Read-only local priv-esc audit: system/kernel (offline CVE version-range
# hints), SUID/SGID inventory with GTFOBins-like cross-reference and getcap
# capabilities, sudo rights, writable sensitive files, cron & systemd timers,
# a credentials hunt (locations only, values masked), root processes with
# writable binaries and NFS/mount issues — scored, with TXT/MD/JSON/CSV export
# and a CI gate. Never escalates or modifies the system.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
