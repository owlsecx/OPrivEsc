<h1 align="center">🦉 OPrivEsc</h1>

<p align="center"><b>Local Privilege Escalation Enumerator</b><br/>
system · SUID/SGID · sudo · writable · cron · creds · processes · mounts/NFS · score · report · CI gate</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OForensics"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY — ENUMERATION / AUDIT ONLY.** Run only on systems you
> own or are explicitly permitted to assess. OPrivEsc **never escalates, never
> runs exploits, and never modifies the system** — it reads local configuration
> and reports. Verify every CVE / GTFOBins hint manually.

## 📌 Overview

OPrivEsc is a **read-only local privilege-escalation enumerator**. It surveys
**system/kernel** info with offline **CVE version-range hints** (kernel, sudo,
polkit) and PATH analysis, a **SUID/SGID** inventory with an embedded
**GTFOBins-like** cross-reference (~80 binaries) and **getcap** capabilities,
**sudo** rights (`sudo -l` / sudoers: NOPASSWD, abusable binaries, env_keep),
**writable** sensitive files and service paths, **cron & systemd timers** with
writable-script detection, a **credentials hunt** (locations only, values
masked), **root processes** with writable binaries, and **NFS/mount** issues
(`no_root_squash`, `nosuid`, docker group). Findings are **scored** and exported
to **TXT / MD / JSON / CSV**, with a **CI gate** (`--fail-on`).

## 💭 Why I built this

Priv-esc triage on a box means running `find / -perm -4000`, `sudo -l`, poking at
cron, grepping for secrets, checking mounts — then remembering which SUID
binaries are GTFOBins and which kernel CVEs apply. I wanted one read-only
enumerator that does all of it, cross-references GTFOBins and offline CVE
ranges, masks any credentials it finds, scores the result, and can gate CI —
without ever trying to actually escalate.

## ✨ Features

- **System** — kernel/OS/sudo/polkit versions with offline CVE version-range hints, PATH analysis
- **SUID/SGID** — inventory + GTFOBins-like cross-reference + getcap capabilities
- **Sudo** — `sudo -l` / sudoers parse: NOPASSWD, abusable binaries, env_keep
- **Writable / cron** — sensitive files, service paths, cron jobs & systemd timers
- **Creds / processes / mounts** — masked credential hunt, root procs with writable bins, NFS/fstab/docker group
- **Output** — score + grade, TXT/MD/JSON/CSV, save chooser, clipboard, `--fail-on` CI gate
- Interactive console TUI and a full non-interactive CLI — read-only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OPrivEsc.git
cd OPrivEsc
pip install .           # installs the `OPrivEsc` command
# or: python3 -m oprivesc
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
OPrivEsc --all                       # run every category (score + report)
OPrivEsc --suid --sudo               # specific categories
OPrivEsc --all --json -o report.json
OPrivEsc --all --fail-on high        # CI gate: exit 2 on high+ findings
OPrivEsc                              # interactive console
```

## 🗂️ Project layout

A Python package (`oprivesc/`): `identity`, `colours`, `ui`, `config`,
`severity`, `sysutil`, `data_const`, `check_system`, `check_suid`, `check_sudo`,
`check_writable`, `check_cron`, `check_creds`, `check_processes`,
`check_mounts`, `grade`, `audit`, `render`, `exporters`, `save_export`,
`interactive`, `menu`, `cli` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OPrivEsc/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
