from __future__ import annotations

import sys
import time

from .colours import C, clear, color, no_color, pause, terminal_width
from .identity import __website__
from .interactive import module_about, module_export_last, module_full, module_grade, module_gtfobins, module_section, module_settings
from .ui import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Enumeration",    "all privesc categories + score"),
    ("2",  C.GREEN,   "Quick Score",         "grade + subscores only"),
    ("3",  C.CYAN,    "System / Kernel",     "CVE hints, sudo ver, PATH"),
    ("4",  C.CYAN,    "SUID / SGID / Caps",  "inventory + GTFOBins cross-ref"),
    ("5",  C.CYAN,    "Sudo Rights",         "sudo -l / sudoers / NOPASSWD"),
    ("6",  C.CYAN,    "Writable Sensitive",  "passwd, cron, systemd, PATH"),
    ("7",  C.CYAN,    "Cron & Timers",       "writable scripts / ExecStart"),
    ("8",  C.CYAN,    "Credentials Hunt",    "locations only, values masked"),
    ("9",  C.MAGENTA, "Processes & Sockets", "root procs, ss listening"),
    ("10", C.MAGENTA, "Mounts / NFS / Docker","no_root_squash, docker group"),
    ("11", C.BLUE,    "GTFOBins Reference",  "offline list + live cross-check"),
    ("12", C.BLUE,    "Export Last Report",  "TXT / MD / JSON / CSV"),
    ("S",  C.YELLOW,  "Settings",            "timeout, save dir, clipboard"),
    ("A",  C.YELLOW,  "About",               "version, ethics, weights"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_full,
    "2":  module_grade,
    "3":  lambda: module_section("system"),
    "4":  lambda: module_section("suid"),
    "5":  lambda: module_section("sudo"),
    "6":  lambda: module_section("writable"),
    "7":  lambda: module_section("cron"),
    "8":  lambda: module_section("creds"),
    "9":  lambda: module_section("processes"),
    "10": lambda: module_section("mounts"),
    "11": module_gtfobins,
    "12": module_export_last,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}"
                  f"{color(f'{label:<22}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print()
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
