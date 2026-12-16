# SocField Agent (open source, MIT)

[![Release](https://img.shields.io/github/v/release/socfield-sec/socfield-agent)](https://github.com/socfield-sec/socfield-agent/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/socfield-sec/socfield-agent/blob/main/LICENSE)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey)

The code that runs on **your** server when you protect it with SocField. It is published so you can read every line
before it runs: pure Python standard library, no third-party packages, no remote shell.

This folder is generated from the SocField source tree by `tools/export_public_agent.py`. The dashboard, the hub API, the
database schema and every secret stay in the private repository and are not part of this bundle.

## Contents

| Path | What it is |
|---|---|
| `install.sh`, `install.ps1` | Public one-line bootstrap installers (Linux / Windows Server) |
| `socfield-agent.py` | The Linux agent |
| `socfield-win-agent.py` | The Windows Server agent (byte-identical to the file the hub serves as `socfield-agent-win.py`) |
| `malware_scanner.py`, `vuln_scanner.py`, `backup_worker.py` | Optional modules: deep malware / webshell scan, security-posture scan, zero-knowledge backup |
| `linux/` | Linux installer template and the systemd units (agent, root helper, fixer, updater) |
| `windows/` | Windows installer and uninstaller scripts |
| `SHA256SUMS` | SHA-256 of every file above, lower-case hex, POSIX paths, LF line endings |
| `LICENSE` | MIT License |

## Inspect before running

Do not pipe anything into a shell until you have read it.

Linux:

```sh
curl -fsSLO https://socfield.com/install.sh
less install.sh
curl -fsSLO https://raw.githubusercontent.com/socfield-sec/socfield-agent/main/SHA256SUMS      # or use the copy that ships with this folder
sha256sum -c --ignore-missing SHA256SUMS
sudo bash install.sh
```

Windows Server (elevated PowerShell):

```powershell
$tmp = Join-Path $env:TEMP 'socfield-inspect'; New-Item -ItemType Directory -Force $tmp | Out-Null
Invoke-WebRequest -UseBasicParsing 'https://socfield.com/install.ps1' -OutFile "$tmp\install.ps1"
Get-Content "$tmp\install.ps1" | more
(Get-FileHash -Algorithm SHA256 "$tmp\install.ps1").Hash.ToLower()   # compare with the install.ps1 line of SHA256SUMS
```

`install.sh` / `install.ps1` here are the public bootstrap scripts. The installer link a dashboard hands out
for one server is rendered per customer (enrolment values baked in, HMAC-signed), so only its program files
(`socfield-agent.py` and friends) match `SHA256SUMS`; the installer verifies them against the SHA-256 it carries
before it installs anything.

## What the agent can be told to do

The agent only reacts to commands the hub signs with HMAC-SHA256. Nothing else is executed, and there is no remote shell,
no "run this command" channel.

| Prefix | Command class | Examples |
|---|---|---|
| `sfc1` | Signed node commands (fixed set of operations, typed fields) | scan, quarantine / restore a file, safe-apply a web-server rule |
| `sfd1` | Signed active-defense entries | ban or allow one IP / CIDR, with an expiry |
| `sfol1` | Signed Cloudflare-only origin-lock instruction | turn the origin lock on or off |
| `sfcr2` | Challenge-response request signing (anti-clone) | every request the agent sends carries a one-time nonce and a machine-bound signature |

An unsigned, stale, foreign or tampered command is dropped before anything runs.

## Privilege separation

- **Daemon.** `socfield-agent.service` runs as the unprivileged user `socfield` with `NoNewPrivileges=yes`,
  `MemoryMax=50M`, `CPUQuota=15%`, `ProtectSystem=strict`, a system-call filter and a single read capability
  (`CAP_DAC_READ_SEARCH`, for file-integrity monitoring).
- **Helpers.** Anything that needs root lives in separate, isolated units (`socfield-enforcer`, `socfield-fixer`,
  `socfield-updater`). They take no network input, re-validate every entry they are given and call tools with fixed
  argument lists (`shell=False`).
- **Windows.** One SYSTEM scheduled task; firewall and IIS changes go through one fixed PowerShell script that repeats the
  safety checks.

## Four layers of safe-apply

Every change the agent makes to a firewall or a web-server configuration passes four layers, and any failure rolls it back:

1. **Snapshot**: the file (or ipset) is saved first, with its SHA-256.
2. **Dry run and anti-lockout**: `nginx -t` (Linux) or a configuration parse (Windows); IP rules are re-checked against this
   server, connected administrators, the hub, Cloudflare, Tailscale and private space.
3. **Health probe**: the site must still answer after the reload, otherwise the snapshot is restored.
4. **Dead-man's switch**: a new block stays only if the agent can still talk to the hub afterwards; otherwise exactly the new
   entries are withdrawn.

## Zero-Knowledge backups

`backup_worker.py` encrypts on your server (AES-256-GCM, streamed) before anything leaves it. The 32-byte key is generated
locally in `backup.key` (`/etc/socfield/backup.key`, or `%ProgramData%\SocField\backup.key`) on **your** VPS, with mode 0600
or SYSTEM + Administrators only. The hub stores a fingerprint of the key, never the key, the database credentials or any
plaintext. Lose the key and nobody, including SocField, can decrypt the backups.

## Verify

```sh
sha256sum -c SHA256SUMS
```

```powershell
Get-FileHash -Algorithm SHA256 .\socfield-win-agent.py
```

## License

MIT, see `LICENSE`. The software is provided "AS IS", without warranty of any kind.
