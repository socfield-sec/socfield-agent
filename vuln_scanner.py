#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SocField VPS / web configuration scanner and 1-Click Fix (Prompt 37, ARCHITECTURE.md section 38).

This module is imported by the Linux agent (socfield-agent.py) and the Windows agent (socfield-agent-win.py). It is
shipped as its own file (installed next to the agent as vuln_scanner.py, SHA-256 verified by the installer); an agent
without it simply does not advertise the "vuln_scanner" capability and keeps working.

What it checks (read only, no secrets leave the host: evidence is paths, modes, directive names and key NAMES)
  exposed.env / exposed.git     http(s)://127.0.0.1 with the Host header of every website mapped to this server: /.env and /.git
  perm.*                        chmod 777 / 666 and 644 on sensitive configs (.env, wp-config.php, /etc/shadow, SSH keys ...)
  net.web_ports_exposed         ports 80/443 listening on every interface while the Cloudflare-only origin lockdown is off
  net.db_port_public            MySQL / PostgreSQL / Redis / MongoDB / Memcached / MSSQL listening on every interface
  ssh.* (Linux)                 sshd_config: PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords, MaxAuthTries, Port
  rdp.* (Windows)               Remote Desktop: NLA, security layer, minimum encryption level, default port, public 3389

Zero-Trust Network & Egress checks (scanner 2.0, ARCHITECTURE.md section 58; read only, evidence never carries secrets)
  SSH_PUBLIC_EXPOSURE              sshd (Linux) / RDP + OpenSSH (Windows) reachable from the internet outside Tailscale 100.64.0.0/10:
                                   bind addresses and live peers (/proc/net/tcp*, the ss data without netlink / netstat -ano), ufw rules
                                   (/etc/ufw/user*.rules) or Windows Defender Firewall inbound rules
  ORIGIN_NOT_CLOUDFLARE_ONLY       80/443 allowed from Anywhere instead of Cloudflare (+ tailscale0), and no CF-Connecting-IP restore
                                   (Nginx real_ip_header / set_real_ip_from, IIS CF-Connecting-IP); supersedes net.web_ports_exposed
  OUTBOUND_SMTP_OPEN               outbound TCP 25 / 465 / 587 / 2525 not blocked for IPv4 and IPv6 (ufw, iptables, Windows Firewall)
  LOCAL_MTA_OR_DIRECT_SMTP_CONFIG  postfix / sendmail / exim4 / dovecot / IIS SMTP running, or a direct SMTP config in .env /
                                   wp-config.php / src/config.php of a web root (path + config type + directive NAMES only, never values)
  INTERNAL_PORT_PUBLIC_BIND        MySQL / PostgreSQL / Redis / MongoDB / Elasticsearch bound to 0.0.0.0, [::] or a public address
                                   instead of loopback or Tailscale; supersedes net.db_port_public for those five ports

The hub (src/Posture) validates every key against its own catalogue and recomputes the 0-100 score; the score computed here
is only a local preview.

1-Click Fix (opt-in: SF_ALLOW_AUTOFIX=1). The hub sends a typed command {fix_id, check, location}. Nothing is ever executed
from hub text: the fix id must be one of FIXES, and before it acts the scanner RE-SCANS the host and refuses unless the very
same finding (check + location + fix id) is present right now. Every fix keeps a backup (state dir, "posture-backup") and is
verified by the next scan.
  chmod_secure          tighten the mode of one flagged file (never follows symlinks; refuses when it could break the site)
  deny_dotfiles_nginx   include a "return 404 for /.*" snippet in the matching Nginx server block; nginx -t, rollback on failure
  deny_dotfiles_iis     IIS request filtering: hiddenSegments .git and deny the .env extension (appcmd)
  ssh_harden            managed block at the top of sshd_config; sshd -t and sshd -T verified; refuses without an authorized key
  rdp_harden            registry: UserAuthentication, SecurityLayer, MinEncryptionLevel; refuses when Group Policy owns the value
  fix_ssh_tailscale     ANTI-LOCKOUT GUARD FIRST: refuses unless tailscaled runs and owns a 100.64.0.0/10 address. Linux: ufw allow
                        on tailscale0 + delete the public port rules (files backed up, ufw reload on failure), ListenAddress <tailnet
                        IP> + 127.0.0.1 in sshd_config.d/99-socfield-zerotrust.conf, sshd -t / sshd -T verified before the reload.
                        Windows: local inbound RDP / OpenSSH allow rules restricted to 100.64.0.0/10 (old addresses backed up)
  fix_block_outbound_smtp  ufw deny out 25,465,587,2525/tcp, or the SOCFIELD-SMTP-OUT iptables / ip6tables chain kept by the enforcer
                        timer; Windows: one outbound Block rule on RemotePort 25,465,587,2525. Port 443 (HTTPS mail APIs) untouched.
  (fix_cloudflare_origin is run by the hub through the P36 origin lockdown, which keeps tailscale0 / 100.64.0.0/10 open.)
On Linux the unprivileged daemon cannot change root-owned files, so it hands the request to the sandboxed root helper
(socfield-fixer.service, installed only with --autofix) which runs the same code after re-scanning as root.

Python 3.6+, standard library only.
"""

import base64
import glob
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import stat as statmod
import subprocess
import threading
import time

SCANNER_VERSION = "2.0.0"
IS_WINDOWS = os.name == "nt"

# check key -> severity. Keep in step with src/Posture/PostureCatalog.php (the hub's copy is authoritative).
CHECK_SEVERITY = {
    "exposed.env": "critical", "exposed.git": "critical",
    "perm.world_writable": "high", "perm.world_readable_secret": "medium", "perm.ssh_key_loose": "high",
    "net.web_ports_exposed": "high", "net.db_port_public": "high",
    "ssh.root_login": "high", "ssh.password_auth": "medium", "ssh.empty_passwords": "critical", "ssh.max_auth_tries": "low", "ssh.default_port": "info",
    "rdp.nla_disabled": "high", "rdp.security_layer": "medium", "rdp.min_encryption": "medium", "rdp.default_port": "info", "rdp.public_port": "medium",
    "SSH_PUBLIC_EXPOSURE": "critical", "ORIGIN_NOT_CLOUDFLARE_ONLY": "high", "OUTBOUND_SMTP_OPEN": "high",
    "LOCAL_MTA_OR_DIRECT_SMTP_CONFIG": "medium", "INTERNAL_PORT_PUBLIC_BIND": "critical",
}
PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
# Per-check base penalty that replaces the severity's (PostureCatalog::CHECK_PENALTY): a public admin port or database is weighted above other criticals.
CHECK_PENALTY = {"SSH_PUBLIC_EXPOSURE": 30, "INTERNAL_PORT_PUBLIC_BIND": 30}

# fix id -> the checks it may be applied to
FIXES = {
    "chmod_secure": ("perm.world_writable", "perm.world_readable_secret", "perm.ssh_key_loose"),
    "deny_dotfiles_nginx": ("exposed.env", "exposed.git"),
    "deny_dotfiles_iis": ("exposed.env", "exposed.git"),
    "ssh_harden": ("ssh.root_login", "ssh.password_auth", "ssh.empty_passwords", "ssh.max_auth_tries"),
    "rdp_harden": ("rdp.nla_disabled", "rdp.security_layer", "rdp.min_encryption"),
    "fix_ssh_tailscale": ("SSH_PUBLIC_EXPOSURE",),
    "fix_block_outbound_smtp": ("OUTBOUND_SMTP_OPEN",),
}
FIX_OS = {"chmod_secure": "linux", "deny_dotfiles_nginx": "linux", "deny_dotfiles_iis": "windows", "ssh_harden": "linux", "rdp_harden": "windows",
          "fix_ssh_tailscale": "both", "fix_block_outbound_smtp": "both"}


def fix_os_ok(fix_id):
    wanted = FIX_OS.get(fix_id)
    return wanted == "both" or wanted == ("windows" if IS_WINDOWS else "linux")


TAILNET_V4 = ipaddress.ip_network("100.64.0.0/10")
TAILNET_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
TAILSCALE_IFACE = "tailscale0"
SMTP_PORTS = (25, 465, 587, 2525)
INTERNAL_PORTS = {3306: "MySQL / MariaDB", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch"}
ZT_SSH_DROPIN = "/etc/ssh/sshd_config.d/99-socfield-zerotrust.conf"
ZT_UNIT_DROPIN = "99-socfield-tailscale.conf"
SMTP_CHAIN = "SOCFIELD-SMTP-OUT"
SMTP_MARKER = "smtp_egress_lock.json"
WIN_SMTP_RULE = "SocField-SMTP-Egress-Block"
UFW_DIR = "/etc/ufw"

HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
DB_PORTS = {3306: "MySQL / MariaDB", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 11211: "Memcached", 1433: "SQL Server", 9200: "Elasticsearch"}
WEB_USERS = ("www-data", "nginx", "apache", "www", "http", "httpd", "nobody", "php-fpm", "_www", "wwwrun", "daemon")
SECRET_FILE_NAMES = (".env", ".env.local", ".env.production", ".env.prod", "wp-config.php", "configuration.php", "parameters.yml", "secrets.yml", ".htpasswd")
CONFIG_FILE_NAMES = ("config.php", "database.php", "settings.php", "local.xml", "env.php")
SYSTEM_SECRET_FILES = ("/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/socfield/agent.env")
SYSTEM_WRITABLE_CHECK = ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ssh/sshd_config", "/etc/crontab")
SSH_CONFIG = "/etc/ssh/sshd_config"
MANAGED_BEGIN = "# >>> SocField posture hardening (managed by the SocField agent; delete this block to undo) >>>"
MANAGED_END = "# <<< SocField posture hardening <<<"
NGINX_SNIPPET_NAME = "socfield-deny-dotfiles.conf"
NGINX_SNIPPET = (
    "# Managed by the SocField agent (Prompt 37). Answers 404 for dotfiles (/.env, /.git ...) except /.well-known/.\n"
    "location ~ /\\.(?!well-known(/|$)) {\n"
    "    access_log off;\n"
    "    log_not_found off;\n"
    "    return 404;\n"
    "}\n"
)
NGINX_PATHS = "/usr/sbin:/usr/local/sbin:/usr/bin:/sbin:/bin:/usr/local/bin:/www/server/nginx/sbin:/usr/local/nginx/sbin:/usr/local/openresty/nginx/sbin"
NGINX_PREFIXES = ("/etc/nginx/", "/usr/local/nginx/", "/usr/local/etc/nginx/", "/www/server/nginx/", "/www/server/panel/vhost/", "/usr/local/openresty/nginx/conf/")
TOOL_PATH = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"


def _log(message):
    print("%s socfield-posture: %s" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), message))


# --------------------------------------------------------------------------------------------
# score (same arithmetic as src/Posture/PostureScore.php)
# --------------------------------------------------------------------------------------------
def compute_score(findings):
    """findings: [{"check": key}] -> {"score": int, "grade": str, "counts": {...}}"""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    per_check = {}
    for item in findings:
        severity = CHECK_SEVERITY.get(item.get("check"), "info")
        counts[severity] += 1
        per_check.setdefault(item.get("check"), [severity, 0])[1] += 1
    penalty = 0.0
    for key, (severity, n) in per_check.items():
        base = CHECK_PENALTY.get(key, PENALTY[severity])
        penalty += min(base * 2.0, base + max(0, n - 1) * base * 0.4)
    score = max(0, min(100, int(100 - penalty + 0.5)))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return {"score": score, "grade": grade, "counts": counts}


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------
def _run(command, timeout=20, env_path=None, env_extra=None):
    """subprocess without a shell and with a fixed argument list. Returns (code, stdout, stderr); (127, '', msg) when it cannot start."""
    env = dict((k, v) for k, v in os.environ.items() if not k.startswith("SF_"))
    if env_path and not IS_WINDOWS:
        env["PATH"] = env_path
    if env_extra:
        env.update(env_extra)
    kwargs = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, **kwargs)
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        return 124, "", "timed out"
    except (OSError, ValueError) as error:
        return 127, "", str(error)


def _read_text(path, limit=1048576):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(limit)
    except OSError:
        return None


def _read_json(path, limit=262144):
    text = _read_text(path, limit)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def _write_json(path, doc, mode=0o600):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, separators=(",", ":"))
    if not IS_WINDOWS:
        os.chmod(tmp, mode)
    os.replace(tmp, path)


def _backup(state_dir, entry):
    """Append one record to <state dir>/posture-backup.json (what was changed and its previous value), newest last, at most 200."""
    path = os.path.join(state_dir, "posture-backup.json")
    doc = _read_json(path)
    items = doc if isinstance(doc, list) else []
    entry = dict(entry)
    entry["at"] = int(time.time())
    items.append(entry)
    try:
        os.makedirs(state_dir, exist_ok=True)
        _write_json(path, items[-200:], 0o600)
    except OSError as error:
        _log("cannot write the fix backup record: %s" % error)


def _owner_names(info):
    user = group = ""
    if not IS_WINDOWS:
        try:
            import pwd
            user = pwd.getpwuid(info.st_uid).pw_name
        except (ImportError, KeyError):
            user = str(info.st_uid)
        try:
            import grp
            group = grp.getgrgid(info.st_gid).gr_name
        except (ImportError, KeyError):
            group = str(info.st_gid)
    return user, group


def clean_hosts(hosts):
    out = []
    for host in hosts or []:
        if isinstance(host, str):
            host = host.strip().lower()
            if HOST_RE.match(host) and host not in out:
                out.append(host)
    return out[:20]


# --------------------------------------------------------------------------------------------
# listening sockets (no subprocess on Linux: the daemon sandbox has no netlink)
# --------------------------------------------------------------------------------------------
def listening_ports():
    """{port: {"wild": bool}}: TCP listeners and whether any of them is bound to every interface."""
    result = {}
    if IS_WINDOWS:
        code, out, _err = _run(["netstat", "-ano", "-p", "tcp"], timeout=25)
        if code != 0:
            return None
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4 or parts[0].upper() != "TCP":
                continue
            local, remote = parts[1], parts[2]
            if remote not in ("0.0.0.0:0", "[::]:0", "*:*"):
                continue
            address, _, port_text = local.rpartition(":")
            if not port_text.isdigit():
                continue
            entry = result.setdefault(int(port_text), {"wild": False})
            if address in ("0.0.0.0", "[::]", "*"):
                entry["wild"] = True
        return result
    seen = False
    for name, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        text = _read_text(name, 4 * 1024 * 1024)
        if text is None:
            continue
        seen = True
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4 or parts[3] != "0A":
                continue
            address, _, port_hex = parts[1].rpartition(":")
            try:
                port = int(port_hex, 16)
            except ValueError:
                continue
            entry = result.setdefault(port, {"wild": False})
            if (not v6 and address == "00000000") or (v6 and address == "0" * 32):
                entry["wild"] = True
    return result if seen else None


# --------------------------------------------------------------------------------------------
# exposure probes
# --------------------------------------------------------------------------------------------
def http_get(host, path, port, tls, timeout=3.0, limit=4096):
    """GET <path> from the local web server with the Host header of one website. Returns (status, location, body) or None."""
    try:
        if tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=context)
        else:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host)
        conn.putheader("User-Agent", "SocField-Posture/1")
        conn.putheader("Accept", "*/*")
        conn.putheader("Connection", "close")
        conn.endheaders()
        response = conn.getresponse()
        body = response.read(limit)
        location = response.getheader("Location") or ""
        status = response.status
        conn.close()
        return status, location, body
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError, socket.timeout):
        return None


ENV_LINE = re.compile(rb"^[ \t]*(?:export[ \t]+)?([A-Z][A-Z0-9_]{1,63})[ \t]*=", re.M)


def env_key_names(status, body):
    if status != 200 or not body:
        return None
    head = body[:4096]
    low = head.lower()
    if b"<html" in low or b"<!doctype" in low or b"<body" in low or b"<?php" in low:
        return None
    names = sorted(set(k.decode("ascii", "replace") for k in ENV_LINE.findall(head)))
    return names[:8] if names else None


def looks_like_git(path, status, body):
    if status != 200 or not body:
        return False
    head = body[:2048]
    if path.endswith("/HEAD"):
        return re.match(rb"^\s*(ref:\s*refs/|[0-9a-f]{40}\b)", head) is not None
    return b"[core]" in head or b"[remote" in head


def probe_exposures(hosts, ports, deadline):
    """Returns (findings, ran): ran is False when nothing could be tested (no answer at all from a listening web server)."""
    findings = []
    targets = []
    if ports is None or 80 in ports:
        targets.append((80, False))
    if ports is None or 443 in ports:
        targets.append((443, True))
    if ports is not None and not (80 in ports or 443 in ports):
        return findings, True  # no web server on this host: nothing to expose
    answered = False
    for host in hosts or ["localhost"]:
        env_hit = git_hit = None
        for port, tls in targets:
            if time.time() > deadline:
                return findings, answered
            if env_hit is None:
                reply = http_get(host, "/.env", port, tls)
                if reply is not None:
                    answered = True
                    names = env_key_names(reply[0], reply[2])
                    if names:
                        env_hit = {"host": host, "port": port, "scheme": "https" if tls else "http", "status": reply[0], "key_names": names}
            if git_hit is None:
                for git_path in ("/.git/HEAD", "/.git/config"):
                    reply = http_get(host, git_path, port, tls)
                    if reply is not None:
                        answered = True
                        if looks_like_git(git_path, reply[0], reply[2]):
                            git_hit = {"host": host, "port": port, "scheme": "https" if tls else "http", "status": reply[0], "path": git_path}
                            break
        if env_hit:
            findings.append({"check": "exposed.env", "location": host + "/.env", "evidence": env_hit, "fix": "deny_dotfiles_iis" if IS_WINDOWS else "deny_dotfiles_nginx"})
        if git_hit:
            findings.append({"check": "exposed.git", "location": host + "/.git/", "evidence": git_hit, "fix": "deny_dotfiles_iis" if IS_WINDOWS else "deny_dotfiles_nginx"})
    return findings, answered or not targets


# --------------------------------------------------------------------------------------------
# Linux: file permissions
# --------------------------------------------------------------------------------------------
def _candidate_files(ctx):
    """[(path, kind)] kind in secret | config | system | sshkey. Web roots are searched shallowly (root, parent, config/, app/etc/)."""
    out = []
    seen = set()

    def add(path, kind):
        if path not in seen:
            seen.add(path)
            out.append((path, kind))

    for path in SYSTEM_SECRET_FILES:
        add(path, "system")
    for path in SYSTEM_WRITABLE_CHECK:
        add(path, "system_w")
    for path in glob.glob("/etc/ssh/ssh_host_*_key"):
        add(path, "sshkey")
    for pattern in ("/root/.ssh/id_*", "/home/*/.ssh/id_*"):
        for path in glob.glob(pattern):
            if not path.endswith(".pub"):
                add(path, "sshkey")
    for root in ctx.get("web_roots") or []:
        if not isinstance(root, str) or not root.startswith("/"):
            continue
        base = os.path.normpath(root)
        for folder in (base, os.path.dirname(base), os.path.join(base, "config"), os.path.join(os.path.dirname(base), "config"),
                       os.path.join(os.path.dirname(base), "app", "etc")):
            for name in SECRET_FILE_NAMES:
                add(os.path.join(folder, name), "secret")
            for name in CONFIG_FILE_NAMES:
                add(os.path.join(folder, name), "config")
    return out[:400]


def _webserver_safe(info):
    """True when removing 'other' permissions cannot take a website down: the owner or the group is the web server's."""
    user, group = _owner_names(info)
    return user in WEB_USERS or group in WEB_USERS


def scan_permissions(ctx):
    if IS_WINDOWS:
        return []
    findings = []
    for path, kind in _candidate_files(ctx):
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if statmod.S_ISLNK(info.st_mode) or not (statmod.S_ISREG(info.st_mode) or statmod.S_ISDIR(info.st_mode)):
            continue
        mode = statmod.S_IMODE(info.st_mode)
        user, group = _owner_names(info)
        evidence = {"path": path, "mode": "%04o" % mode, "owner": user, "group": group, "kind": "dir" if statmod.S_ISDIR(info.st_mode) else "file"}
        if kind == "sshkey":
            if mode & 0o077:
                findings.append({"check": "perm.ssh_key_loose", "location": path, "evidence": evidence, "fix": "chmod_secure"})
            continue
        if mode & 0o002:
            findings.append({"check": "perm.world_writable", "location": path, "evidence": evidence, "fix": "chmod_secure"})
            continue
        if kind in ("secret", "system") and mode & 0o004:
            safe = kind == "system" or _webserver_safe(info)
            evidence["note"] = "" if safe else "owner and group are not the web server's: change the owner first"
            findings.append({"check": "perm.world_readable_secret", "location": path, "evidence": evidence, "fix": "chmod_secure" if safe else None})
    return findings


def _new_mode(check, mode, is_dir):
    if check == "perm.ssh_key_loose":
        return mode & 0o600
    if check == "perm.world_writable":
        return mode & ~(0o002 if is_dir else 0o022)
    return mode & ~0o007


def fix_chmod_secure(ctx, check, location):
    if IS_WINDOWS:
        return False, "chmod_secure is for Linux"
    match = [f for f in scan_permissions(ctx) if f["check"] == check and f["location"] == location and f.get("fix") == "chmod_secure"]
    if not match:
        return False, "this file no longer matches the finding (or it is not safe to change automatically); rescan first"
    path = location
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as error:
        return False, "cannot open %s: %s" % (path, error.strerror or error)
    try:
        info = os.fstat(fd)
        if not (statmod.S_ISREG(info.st_mode) or statmod.S_ISDIR(info.st_mode)):
            return False, "refusing: not a regular file or directory"
        old = statmod.S_IMODE(info.st_mode)
        new = _new_mode(check, old, statmod.S_ISDIR(info.st_mode))
        if new == old:
            return True, "%s already has mode %04o" % (path, old)
        _backup(ctx.get("state_dir") or ".", {"fix": "chmod_secure", "path": path, "old_mode": "%04o" % old, "new_mode": "%04o" % new})
        os.fchmod(fd, new)
        after = statmod.S_IMODE(os.fstat(fd).st_mode)
    except OSError as error:
        return False, "chmod failed: %s" % (error.strerror or error)
    finally:
        os.close(fd)
    if after != new:
        return False, "the mode did not change as expected (%04o)" % after
    return True, "changed %s from %04o to %04o (undo: chmod %04o %s)" % (path, old, new, old, path)


# --------------------------------------------------------------------------------------------
# Linux: sshd_config
# --------------------------------------------------------------------------------------------
def _ssh_effective(path=SSH_CONFIG, depth=0, state=None):
    """First-match values of the global (pre-Match) directives, following Include. Returns (dict, source_files_seen)."""
    if state is None:
        state = {"values": {}, "seen_match": False}
    text = _read_text(path, 262144)
    if text is None:
        return state
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"\s+|\s*=\s*", line, maxsplit=1)
        key = parts[0].lower()
        value = parts[1].strip().strip('"') if len(parts) > 1 else ""
        if key == "match":
            state["seen_match"] = True
            continue
        if state["seen_match"]:
            continue
        if key == "include" and depth < 4:
            for pattern in value.split():
                if not pattern.startswith("/"):
                    pattern = os.path.join("/etc/ssh", pattern)
                for included in sorted(glob.glob(pattern)):
                    saved = state["seen_match"]
                    _ssh_effective(included, depth + 1, state)
                    state["seen_match"] = saved
            continue
        state["values"].setdefault(key, (value, path))
    return state


def scan_ssh():
    """Returns (findings, ran)."""
    if IS_WINDOWS or _read_text(SSH_CONFIG, 1024) is None:
        return [], False
    values = _ssh_effective()["values"]

    def get(key, default):
        entry = values.get(key)
        return (entry[0].lower(), entry[1]) if entry else (default, SSH_CONFIG)

    findings = []
    root, source = get("permitrootlogin", "prohibit-password")
    if root in ("yes", "true"):
        findings.append({"check": "ssh.root_login", "location": SSH_CONFIG, "evidence": {"directive": "PermitRootLogin", "value": root, "file": source}, "fix": "ssh_harden"})
    password, source = get("passwordauthentication", "yes")
    if password in ("yes", "true"):
        findings.append({"check": "ssh.password_auth", "location": SSH_CONFIG,
                         "evidence": {"directive": "PasswordAuthentication", "value": password, "file": source, "default": "passwordauthentication" not in values}, "fix": "ssh_harden"})
    empty, source = get("permitemptypasswords", "no")
    if empty in ("yes", "true"):
        findings.append({"check": "ssh.empty_passwords", "location": SSH_CONFIG, "evidence": {"directive": "PermitEmptyPasswords", "value": empty, "file": source}, "fix": "ssh_harden"})
    tries, source = get("maxauthtries", "6")
    if tries.isdigit() and int(tries) > 6:
        findings.append({"check": "ssh.max_auth_tries", "location": SSH_CONFIG, "evidence": {"directive": "MaxAuthTries", "value": int(tries), "file": source}, "fix": "ssh_harden"})
    port, source = get("port", "22")
    if port == "22":
        findings.append({"check": "ssh.default_port", "location": SSH_CONFIG, "evidence": {"directive": "Port", "value": 22}, "fix": None})
    return findings, True


def _has_authorized_key():
    paths = ["/root/.ssh/authorized_keys"] + glob.glob("/home/*/.ssh/authorized_keys") + glob.glob("/etc/ssh/authorized_keys/*")
    for path in paths:
        text = _read_text(path, 262144)
        if text is None:
            continue
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#") and re.search(r"\b(ssh-(rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-\S+)\s+[A-Za-z0-9+/=]{20,}", line):
                return True
    return False


SSH_DIRECTIVES = {
    "ssh.root_login": ("PermitRootLogin", "prohibit-password"),
    "ssh.password_auth": ("PasswordAuthentication", "no"),
    "ssh.empty_passwords": ("PermitEmptyPasswords", "no"),
    "ssh.max_auth_tries": ("MaxAuthTries", "4"),
}


def _find_tool(name, path=TOOL_PATH):
    return shutil.which(name, path=path)


def fix_ssh_harden(ctx, check, location):
    if IS_WINDOWS:
        return False, "ssh_harden is for Linux"
    if check not in SSH_DIRECTIVES:
        return False, "unsupported check"
    found, ran = scan_ssh()
    if not ran or not [f for f in found if f["check"] == check and f.get("fix") == "ssh_harden"]:
        return False, "the setting is no longer weak (or sshd_config is unreadable); rescan first"
    if check in ("ssh.password_auth", "ssh.root_login") and not _has_authorized_key():
        return False, "refused to avoid locking you out: no SSH public key (authorized_keys) was found on this server. Add a key, test it, then run the fix again."
    sshd = _find_tool("sshd")
    if not sshd:
        return False, "the sshd binary was not found"
    directive, wanted = SSH_DIRECTIVES[check]
    original = _read_text(SSH_CONFIG, 1048576)
    if original is None:
        return False, "cannot read sshd_config"
    # Existing managed block -> dict (so several fixes accumulate), then rebuild.
    block = {}
    stripped = []
    inside = False
    for line in original.splitlines():
        if line.strip() == MANAGED_BEGIN:
            inside = True
            continue
        if line.strip() == MANAGED_END:
            inside = False
            continue
        if inside:
            piece = line.split(None, 1)
            if len(piece) == 2:
                block[piece[0]] = piece[1].strip()
            continue
        stripped.append(line)
    block[directive] = wanted
    managed = [MANAGED_BEGIN] + ["%s %s" % (k, block[k]) for k in sorted(block)] + [MANAGED_END]
    candidate = "\n".join(managed + [""] + stripped).rstrip("\n") + "\n"
    info = os.stat(SSH_CONFIG)
    tmp = SSH_CONFIG + ".socfield-new"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(candidate)
        os.chmod(tmp, statmod.S_IMODE(info.st_mode))
        try:
            os.chown(tmp, info.st_uid, info.st_gid)
        except OSError:
            pass
        code, _out, err = _run([sshd, "-t", "-f", tmp], timeout=20, env_path=TOOL_PATH)
        if code != 0:
            return False, "sshd rejected the new configuration (%s); nothing was changed" % err.strip()[:160]
        code, out, _err = _run([sshd, "-T", "-f", tmp], timeout=20, env_path=TOOL_PATH)
        if code == 0:
            effective = {}
            for line in out.splitlines():
                piece = line.split(None, 1)
                if len(piece) == 2:
                    effective.setdefault(piece[0].lower(), piece[1].strip().lower())
            if effective.get(directive.lower()) != wanted.lower():
                return False, "the setting would not take effect (something overrides %s); nothing was changed" % directive
        backup_dir = os.path.join(ctx.get("state_dir") or ".", "backup")
        os.makedirs(backup_dir, exist_ok=True)
        backup = os.path.join(backup_dir, "sshd_config.%d" % int(time.time()))
        shutil.copy2(SSH_CONFIG, backup)
        _backup(ctx.get("state_dir") or ".", {"fix": "ssh_harden", "path": SSH_CONFIG, "backup": backup, "directive": directive, "value": wanted})
        os.replace(tmp, SSH_CONFIG)
        tmp = None
    except OSError as error:
        return False, "cannot write sshd_config: %s" % (error.strerror or error)
    finally:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass
    reloaded = False
    systemctl = _find_tool("systemctl")
    if systemctl:
        for unit in ("sshd", "ssh"):
            if _run([systemctl, "reload", unit], timeout=30, env_path=TOOL_PATH)[0] == 0:
                reloaded = True
                break
    if not reloaded:
        pid_text = _read_text("/run/sshd.pid", 64)
        if pid_text and pid_text.strip().isdigit():
            try:
                os.kill(int(pid_text.strip()), 1)
                reloaded = True
            except OSError:
                pass
    if not reloaded:
        shutil.copy2(backup, SSH_CONFIG)
        return False, "could not reload sshd; the previous sshd_config was restored"
    return True, "set %s %s in a managed block at the top of sshd_config and reloaded sshd (backup %s). Open a NEW SSH session to confirm, keep the current one open." % (directive, wanted, backup)


# --------------------------------------------------------------------------------------------
# Linux: Nginx dotfile deny
# --------------------------------------------------------------------------------------------
def _mask_nginx(text):
    """Same length as text with comments and quoted strings blanked, so braces and semicolons inside them are ignored."""
    out = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "#":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch in "'\"":
            quote = ch
            out.append(" ")
            i += 1
            while i < n and text[i] != quote:
                if text[i] == "\\" and i + 1 < n:
                    out.append(" ")
                    i += 1
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append(" ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def nginx_servers(text):
    """[{"open", "close", "names", "insert_at"}] for every server block of one config file."""
    masked = _mask_nginx(text)
    servers = []
    stack = []
    start = 0
    for i, ch in enumerate(masked):
        if ch == "{":
            statement = masked[start:i].strip()
            if re.match(r"^server$", statement) and (not stack or stack[-1][0] != "server"):
                server = {"open": i, "close": len(text), "names": [], "insert_at": None}
                servers.append(server)
                stack.append(("server", server))
            else:
                stack.append(("other", None))
            start = i + 1
        elif ch == "}":
            if stack:
                kind, server = stack.pop()
                if kind == "server":
                    server["close"] = i
            start = i + 1
        elif ch == ";":
            statement = masked[start:i].strip()
            if stack and stack[-1][0] == "server" and re.match(r"^server_name\s", statement):
                server = stack[-1][1]
                if server["insert_at"] is None:
                    server["names"] = statement.split()[1:]
                    server["insert_at"] = i + 1
            start = i + 1
    return servers


def _host_matches(host, names):
    for name in names:
        name = name.lower()
        if name == host or (name.startswith("*.") and host.endswith(name[1:])) or (name.startswith(".") and (host == name[1:] or host.endswith(name))):
            return True
        if name in ("_", "") and host in ("localhost", "127.0.0.1"):
            return True
    return False


def fix_deny_dotfiles_nginx(ctx, check, location):
    if IS_WINDOWS:
        return False, "deny_dotfiles_nginx is for Linux"
    host = location.split("/", 1)[0].lower()
    if not HOST_RE.match(host):
        return False, "malformed host"
    still = [f for f in _scan_exposures(ctx) if f["check"] == check and f["location"] == location]
    if not still:
        return False, "the file is no longer reachable from the web; rescan first"
    nginx = _find_tool("nginx", NGINX_PATHS)
    if not nginx:
        return False, "the nginx binary was not found; add the snippet to your web server by hand (see the remediation text)"
    code, dump, err = _run([nginx, "-T"], timeout=40, env_path=NGINX_PATHS)
    if code != 0:
        return False, "nginx -T failed: %s" % err.strip()[-160:]
    files = []
    for match in re.finditer(r"^# configuration file (.+?):\s*$", dump, re.M):
        if match.group(1) not in files:
            files.append(match.group(1))
    if not files:
        return False, "could not read the active Nginx configuration"
    snippet = os.path.join(os.path.dirname(files[0]), NGINX_SNIPPET_NAME)
    include = "include %s;" % snippet
    edits = []
    for path in files:
        real = os.path.realpath(path)
        if not any(real.startswith(prefix) for prefix in NGINX_PREFIXES):
            continue
        text = _read_text(real, 2 * 1024 * 1024)
        if text is None:
            continue
        for server in nginx_servers(text):
            if server["insert_at"] is None or not _host_matches(host, server["names"]):
                continue
            body = text[server["open"]:server["close"]]
            if NGINX_SNIPPET_NAME in body:
                continue
            edits.append((real, server))
    if not edits:
        return False, "no Nginx server block of %s still lacks the snippet: if the file is still reachable another location (for example 'location ^~ /' or an alias) is serving it - add 'include %s;' inside that location's server block by hand" % (host, snippet)
    originals = {}
    backup_dir = os.path.join(ctx.get("state_dir") or ".", "backup")
    try:
        os.makedirs(backup_dir, exist_ok=True)
        snippet_old = _read_text(snippet, 65536)
        if snippet_old != NGINX_SNIPPET:
            with open(snippet, "w", encoding="utf-8") as handle:
                handle.write(NGINX_SNIPPET)
            os.chmod(snippet, 0o644)
        by_file = {}
        for real, server in edits:
            by_file.setdefault(real, []).append(server)
        for real, servers in by_file.items():
            text = _read_text(real, 2 * 1024 * 1024)
            originals[real] = text
            info = os.stat(real)
            shutil.copy2(real, os.path.join(backup_dir, "%s.%d" % (os.path.basename(real), int(time.time()))))
            for server in sorted(servers, key=lambda s: s["insert_at"], reverse=True):
                line_start = text.rfind("\n", 0, server["insert_at"]) + 1
                indent = re.match(r"[ \t]*", text[line_start:]).group(0)
                text = text[:server["insert_at"]] + "\n%s%s  # SocField: deny dotfiles (Prompt 37)" % (indent, include) + text[server["insert_at"]:]
            tmp = real + ".socfield-new"
            with open(tmp, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.chmod(tmp, statmod.S_IMODE(info.st_mode))
            try:
                os.chown(tmp, info.st_uid, info.st_gid)
            except OSError:
                pass
            os.replace(tmp, real)
    except OSError as error:
        _restore_files(originals)
        return False, "cannot edit the Nginx configuration: %s" % (error.strerror or error)
    code, _out, err = _run([nginx, "-t"], timeout=40, env_path=NGINX_PATHS)
    if code != 0:
        _restore_files(originals)
        return False, "nginx -t rejected the change; the original configuration was restored (%s)" % err.strip()[-160:]
    reloaded = _run([nginx, "-s", "reload"], timeout=30, env_path=NGINX_PATHS)[0] == 0
    if not reloaded:
        systemctl = _find_tool("systemctl")
        reloaded = bool(systemctl) and _run([systemctl, "reload", "nginx"], timeout=30, env_path=TOOL_PATH)[0] == 0
    _backup(ctx.get("state_dir") or ".", {"fix": "deny_dotfiles_nginx", "host": host, "files": sorted(originals), "snippet": snippet})
    if not reloaded:
        return False, "the configuration is valid but Nginx did not reload; run 'nginx -s reload' (snippet: %s)" % snippet
    return True, "included %s in %d server block(s) for %s and reloaded Nginx (backups in the agent state dir)" % (snippet, len(edits), host)


def _restore_files(originals):
    for path, text in originals.items():
        if text is None:
            continue
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
        except OSError:
            pass


# --------------------------------------------------------------------------------------------
# Windows: IIS and Remote Desktop
# --------------------------------------------------------------------------------------------
def _appcmd():
    return os.path.join(os.environ.get("windir", "C:\\Windows"), "System32", "inetsrv", "appcmd.exe")


def fix_deny_dotfiles_iis(ctx, check, location):
    if not IS_WINDOWS:
        return False, "deny_dotfiles_iis is for Windows"
    host = location.split("/", 1)[0].lower()
    if not HOST_RE.match(host):
        return False, "malformed host"
    if not [f for f in _scan_exposures(ctx) if f["check"] == check and f["location"] == location]:
        return False, "the file is no longer reachable from the web; rescan first"
    appcmd = _appcmd()
    if not os.path.exists(appcmd):
        return False, "IIS (appcmd.exe) was not found"
    code, out, _err = _run([appcmd, "list", "config", "/section:requestFiltering"], timeout=40)
    if code != 0:
        return False, "cannot read the IIS request filtering configuration"
    changes = []
    if 'segment=".git"' not in out and "segment='.git'" not in out:
        changes.append(["set", "config", "/section:requestFiltering", "/+hiddenSegments.[segment='.git']", "/commit:apphost"])
    if 'fileExtension=".env"' not in out and "fileExtension='.env'" not in out:
        changes.append(["set", "config", "/section:requestFiltering", "/+fileExtensions.[fileExtension='.env',allowed='False']", "/commit:apphost"])
    if not changes:
        return False, "request filtering already blocks .git and .env at the server level; a site-level web.config overrides it (remove <clear /> or add the rules there)"
    for args in changes:
        code, _out, err = _run([appcmd] + args, timeout=40)
        if code != 0:
            return False, "appcmd failed: %s" % (err.strip() or _out.strip())[:200]
    _backup(ctx.get("state_dir") or ".", {"fix": "deny_dotfiles_iis", "host": host, "added": ["hiddenSegments .git", "fileExtensions .env"]})
    return True, "IIS request filtering now hides /.git and denies the .env extension for every site (undo: appcmd set config /section:requestFiltering /-hiddenSegments.[segment='.git'])"


RDP_KEY = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
RDP_TS_KEY = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
RDP_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"


def _reg_read(path, name):
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return winreg.QueryValueEx(key, name)[0]
    except (ImportError, OSError):
        return None


def _reg_write(path, name, value):
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, int(value))


def scan_rdp(ports):
    """Returns (findings, ran)."""
    if not IS_WINDOWS:
        return [], False
    findings = []
    deny = _reg_read(RDP_TS_KEY, "fDenyTSConnections")
    if deny is None:
        return [], False
    port = _reg_read(RDP_KEY, "PortNumber")
    port = int(port) if isinstance(port, int) and 0 < port < 65536 else 3389
    if deny == 1:
        return [], True  # Remote Desktop is switched off: nothing to harden
    nla = _reg_read(RDP_POLICY_KEY, "UserAuthentication")
    policy_nla = nla is not None
    nla = nla if nla is not None else _reg_read(RDP_KEY, "UserAuthentication")
    if nla == 0:
        findings.append({"check": "rdp.nla_disabled", "location": "RDP-Tcp", "evidence": {"value": "UserAuthentication=0", "group_policy": policy_nla}, "fix": "rdp_harden" if not policy_nla else None})
    layer = _reg_read(RDP_POLICY_KEY, "SecurityLayer")
    policy_layer = layer is not None
    layer = layer if layer is not None else _reg_read(RDP_KEY, "SecurityLayer")
    if layer == 0:
        findings.append({"check": "rdp.security_layer", "location": "RDP-Tcp", "evidence": {"value": "SecurityLayer=0", "group_policy": policy_layer}, "fix": "rdp_harden" if not policy_layer else None})
    level = _reg_read(RDP_POLICY_KEY, "MinEncryptionLevel")
    policy_level = level is not None
    level = level if level is not None else _reg_read(RDP_KEY, "MinEncryptionLevel")
    if level in (1, 2):
        findings.append({"check": "rdp.min_encryption", "location": "RDP-Tcp", "evidence": {"value": "MinEncryptionLevel=%d" % level, "group_policy": policy_level}, "fix": "rdp_harden" if not policy_level else None})
    if port == 3389:
        findings.append({"check": "rdp.default_port", "location": "RDP-Tcp", "evidence": {"port": 3389}, "fix": None})
    if ports is not None and ports.get(port, {}).get("wild") and _rdp_firewall_open_to_any(port):
        findings.append({"check": "rdp.public_port", "location": "tcp/%d" % port, "evidence": {"port": port, "firewall": "an inbound allow rule has RemoteIP = Any"}, "fix": None})
    return findings, True


def _rdp_firewall_open_to_any(port):
    code, out, _err = _run(["netsh", "advfirewall", "firewall", "show", "rule", "name=all", "dir=in"], timeout=40)
    if code != 0 or "Rule Name" not in out:
        return False  # localised Windows or no permission: stay silent rather than guess
    for block in re.split(r"\r?\n\s*\r?\n", out):
        if re.search(r"^Enabled:\s+Yes", block, re.M) and re.search(r"^Action:\s+Allow", block, re.M) and re.search(r"^Protocol:\s+TCP", block, re.M):
            ports = re.search(r"^LocalPort:\s+(.+)$", block, re.M)
            remote = re.search(r"^RemoteIP:\s+(.+)$", block, re.M)
            if ports and remote and str(port) in re.split(r"[,\s]+", ports.group(1).strip()) and remote.group(1).strip().lower() == "any":
                return True
    return False


RDP_VALUES = {"rdp.nla_disabled": ("UserAuthentication", 1), "rdp.security_layer": ("SecurityLayer", 2), "rdp.min_encryption": ("MinEncryptionLevel", 3)}


def fix_rdp_harden(ctx, check, location):
    if not IS_WINDOWS:
        return False, "rdp_harden is for Windows"
    if check not in RDP_VALUES:
        return False, "unsupported check"
    found, _ran = scan_rdp(None)
    if not [f for f in found if f["check"] == check and f.get("fix") == "rdp_harden"]:
        return False, "the setting is no longer weak, or Group Policy controls it (change it in the Group Policy editor); rescan first"
    name, wanted = RDP_VALUES[check]
    old = _reg_read(RDP_KEY, name)
    try:
        _backup(ctx.get("state_dir") or ".", {"fix": "rdp_harden", "key": RDP_KEY, "name": name, "old": old, "new": wanted})
        _reg_write(RDP_KEY, name, wanted)
    except (ImportError, OSError) as error:
        return False, "cannot write the registry: %s" % error
    if _reg_read(RDP_KEY, name) != wanted:
        return False, "the registry value did not change"
    return True, "set %s=%d under RDP-Tcp (was %s). New Remote Desktop connections use it; clients that do not support NLA / TLS can no longer connect." % (name, wanted, old)


# --------------------------------------------------------------------------------------------
# Zero-Trust Network & Egress (scanner 2.0, ARCHITECTURE.md section 58)
# --------------------------------------------------------------------------------------------
def _ip(text):
    try:
        return ipaddress.ip_address(str(text).strip("[]").split("%", 1)[0])
    except ValueError:
        return None


def _is_tailnet(ip):
    return ip is not None and (ip in TAILNET_V4 if ip.version == 4 else ip in TAILNET_V6)


def _is_wildcard(ip):
    return ip is not None and ip.is_unspecified


def _bind_private(text):
    """True for a bind address that is not reachable from the internet: loopback, Tailscale or RFC 1918 / ULA space."""
    ip = _ip(text)
    if ip is None or _is_wildcard(ip):
        return False
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return ip.is_loopback or _is_tailnet(ip) or ip.is_private or ip.is_link_local


def _bind_admin_only(text):
    """Stricter than _bind_private for admin ports: only loopback or the Tailnet count as locked."""
    ip = _ip(text)
    if ip is None or _is_wildcard(ip):
        return False
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return ip.is_loopback or _is_tailnet(ip)


def _peer_public(text):
    ip = _ip(text)
    if ip is None:
        return False
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return ip.is_global and not _is_tailnet(ip)


def _hex_addr(text):
    raw = bytes.fromhex(text)
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw[::-1]))
    return str(ipaddress.IPv6Address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))))


def socket_table():
    """[{"state": listen|peer, "laddr", "lport", "raddr", "rport"}] for TCP (IPv4 + IPv6), or None. Linux reads /proc/net/tcp* (the data
    `ss -tan` shows, without netlink, which the daemon sandbox does not allow); Windows parses `netstat -ano` by addresses, not by the
    localised state words."""
    rows = []
    if IS_WINDOWS:
        code, out, _err = _run(["netstat", "-ano"], timeout=30)
        if code != 0:
            return None
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4 or parts[0].upper() != "TCP":
                continue
            local, remote = parts[1], parts[2]
            laddr, _, lport = local.rpartition(":")
            raddr, _, rport = remote.rpartition(":")
            if not lport.isdigit():
                continue
            listen = remote in ("0.0.0.0:0", "[::]:0", "*:*")
            rows.append({"state": "listen" if listen else "peer", "laddr": laddr.strip("[]").split("%", 1)[0], "lport": int(lport),
                         "raddr": raddr.strip("[]").split("%", 1)[0], "rport": int(rport) if rport.isdigit() else 0})
        return rows
    seen = False
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        text = _read_text(name, 8 * 1024 * 1024)
        if text is None:
            continue
        seen = True
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4 or parts[3] not in ("0A", "01"):
                continue
            try:
                laddr, lport = parts[1].split(":")
                raddr, rport = parts[2].split(":")
                rows.append({"state": "listen" if parts[3] == "0A" else "peer", "laddr": _hex_addr(laddr), "lport": int(lport, 16),
                             "raddr": _hex_addr(raddr), "rport": int(rport, 16)})
            except ValueError:
                continue
    return rows if seen else None


def _binds(table, port):
    return sorted(set(r["laddr"] for r in table if r["state"] == "listen" and r["lport"] == port))


def _public_peers(table, port):
    return sorted(set(r["raddr"] for r in table if r["state"] == "peer" and r["lport"] == port and _peer_public(r["raddr"])))


# ---- Tailscale (anti-lockout guard) ------------------------------------------------------------------------------
def _proc_names():
    """Linux: {pid: argv0} of every process (cmdline is readable without ptrace rights, unlike /proc/<pid>/exe)."""
    out = {}
    for entry in glob.glob("/proc/[0-9]*/cmdline")[:20000]:
        text = _read_text(entry, 4096)
        if text:
            out[entry.split("/")[2]] = text.split("\x00", 1)[0]
    return out


def _tailnet_v4(texts):
    found = []
    for text in texts:
        ip = _ip(text)
        if ip is not None and ip.version == 4 and ip in TAILNET_V4 and str(ip) not in found:
            found.append(str(ip))
    return found


def _fib_local_v4():
    """IPv4 addresses owned by this host, from /proc/net/fib_trie ('/32 host LOCAL'), no netlink needed."""
    text = _read_text("/proc/net/fib_trie", 4 * 1024 * 1024) or ""
    last = None
    found = []
    for line in text.splitlines():
        match = re.search(r"\|--\s+(\d+\.\d+\.\d+\.\d+)\s*$", line)
        if match:
            last = match.group(1)
            continue
        if last and "/32 host LOCAL" in line and last not in found:
            found.append(last)
    return found


def tailscale_state():
    """{"running": bool, "ips": [100.64.0.0/10 addresses], "source": str}. Read only."""
    state = {"running": False, "ips": [], "source": ""}
    if IS_WINDOWS:
        code, out, _err = _run(["sc", "query", "Tailscale"], timeout=15)
        running = code == 0 and re.search(r"STATE\s*:\s*4\b", out) is not None
        if not running:
            code, out, _err = _run(["tasklist", "/FO", "CSV", "/NH", "/FI", "IMAGENAME eq tailscaled.exe"], timeout=20)
            running = code == 0 and "tailscaled.exe" in out.lower()
        state["running"] = running
        for exe in (os.path.join(os.environ.get("ProgramFiles", "C:\\Program Files"), "Tailscale", "tailscale.exe"),
                    os.path.join(os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)"), "Tailscale", "tailscale.exe")):
            if os.path.exists(exe):
                code, out, _err = _run([exe, "ip", "-4"], timeout=15)
                if code == 0:
                    state["ips"], state["source"] = _tailnet_v4(out.split()), "tailscale ip -4"
                break
        if not state["ips"]:
            code, out, _err = _run(["ipconfig"], timeout=20)
            if code == 0:
                state["ips"], state["source"] = _tailnet_v4(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", out)), "ipconfig"
        return state
    state["running"] = any(os.path.basename(argv0) == "tailscaled" for argv0 in _proc_names().values())
    root = hasattr(os, "geteuid") and os.geteuid() == 0
    if root:
        tool = _find_tool("tailscale")
        if tool:
            code, out, _err = _run([tool, "ip", "-4"], timeout=15, env_path=TOOL_PATH)
            if code == 0:
                state["ips"], state["source"] = _tailnet_v4(out.split()), "tailscale ip -4"
        if not state["ips"]:
            tool = _find_tool("ip")
            if tool:
                code, out, _err = _run([tool, "-o", "-4", "addr", "show", "dev", TAILSCALE_IFACE], timeout=15, env_path=TOOL_PATH)
                if code == 0:
                    state["ips"], state["source"] = _tailnet_v4(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)/", out)), "ip addr tailscale0"
    if not state["ips"] and os.path.exists("/sys/class/net/" + TAILSCALE_IFACE):
        state["ips"], state["source"] = _tailnet_v4(_fib_local_v4()), "fib_trie"
    return state


def tailscale_guard():
    """MANDATORY before any firewall or sshd change: (ok, tailnet_ip, message)."""
    state = tailscale_state()
    if not state["running"]:
        return False, None, ("SAFETY ABORT (anti-lockout): tailscaled is not running on this server, so locking SSH / RDP to Tailscale would cut "
                             "off every remote session. Nothing was changed. Install Tailscale, run 'tailscale up', connect over the 100.x address, then retry.")
    if not state["ips"]:
        return False, None, ("SAFETY ABORT (anti-lockout): tailscaled runs but this server has no Tailscale IPv4 address in 100.64.0.0/10 (logged out "
                             "or not connected). Nothing was changed. Run 'tailscale up' and confirm 'tailscale ip -4' shows a 100.x address, then retry.")
    return True, state["ips"][0], "tailscale %s (%s)" % (state["ips"][0], state["source"])


# ---- ufw / iptables (read only; CAP_DAC_READ_SEARCH lets the daemon read root-only rule files) ----------------------
def _kv_file(path):
    out = {}
    for line in (_read_text(path, 65536) or "").splitlines():
        match = re.match(r"^\s*([A-Z0-9_]+)\s*=\s*\"?([^\"#]*)\"?", line)
        if match:
            out[match.group(1)] = match.group(2).strip()
    return out


def ufw_state():
    """{"installed", "active", "default_in", "default_out", "ipv6", "rules": [...]} from /etc/ufw and /etc/default/ufw."""
    state = {"installed": False, "active": False, "default_in": "", "default_out": "", "ipv6": True, "rules": []}
    if IS_WINDOWS or not os.path.isdir(UFW_DIR):
        return state
    state["installed"] = True
    state["active"] = _kv_file(os.path.join(UFW_DIR, "ufw.conf")).get("ENABLED", "").lower() == "yes"
    defaults = _kv_file("/etc/default/ufw")
    state["default_in"] = defaults.get("DEFAULT_INPUT_POLICY", "DROP").upper()
    state["default_out"] = defaults.get("DEFAULT_OUTPUT_POLICY", "ACCEPT").upper()
    state["ipv6"] = defaults.get("IPV6", "yes").lower() == "yes"
    for name, v6 in (("user.rules", False), ("user6.rules", True)):
        for line in (_read_text(os.path.join(UFW_DIR, name), 2 * 1024 * 1024) or "").splitlines():
            if not line.startswith("### tuple ###"):
                continue
            tokens = line[len("### tuple ###"):].split(" comment=", 1)[0].split()
            if len(tokens) < 7:
                continue
            direction = tokens[-1]
            if not (direction.startswith("in") or direction.startswith("out")):
                continue
            way, _, iface = direction.partition("_")
            state["rules"].append({"action": tokens[0].split("_", 1)[0], "proto": tokens[1], "dport": tokens[2], "dst": tokens[3],
                                   "src": tokens[5], "dir": way, "iface": iface, "v6": v6, "app": tokens[6] if len(tokens) >= 9 else ""})
    return state


def _port_in(spec, port):
    if spec in ("any", "Any", "*"):
        return True
    for piece in str(spec).split(","):
        low, sep, high = piece.replace("-", ":").partition(":")
        if low.isdigit() and ((not sep and int(low) == port) or (sep and high.isdigit() and int(low) <= port <= int(high))):
            return True
    return False


def _anywhere(net):
    return net in ("0.0.0.0/0", "::/0", "any", "Any", "*")


def ufw_public_allows(state, port):
    """ufw inbound allow / limit rules for this TCP port from Anywhere, on any interface but tailscale0."""
    out = []
    for rule in state["rules"]:
        if rule["dir"] != "in" or rule["action"] not in ("allow", "limit") or rule["iface"] == TAILSCALE_IFACE:
            continue
        if rule["proto"] not in ("tcp", "any") or not _port_in(rule["dport"], port) or not _anywhere(rule["src"]):
            continue
        out.append("%s %s/%s from anywhere%s%s" % (rule["action"], rule["dport"], rule["proto"], " on " + rule["iface"] if rule["iface"] else "",
                                                  " (v6)" if rule["v6"] else ""))
    return out


def ufw_out_blocked(state, port):
    """(ipv4_blocked, ipv6_blocked) for outbound TCP <port> under ufw's first-match order, then the default outgoing policy."""
    result = []
    for v6 in (False, True):
        verdict = None
        for rule in state["rules"]:
            if rule["v6"] != v6 or rule["dir"] != "out" or rule["iface"] or rule["proto"] not in ("tcp", "any"):
                continue
            if not _port_in(rule["dport"], port) or not _anywhere(rule["dst"]):
                continue
            verdict = rule["action"] in ("deny", "reject")
            break
        if verdict is None:
            verdict = state["default_out"] in ("DROP", "REJECT")
        result.append(bool(verdict) and (not v6 or state["ipv6"]))
    return result[0], result[1]


def _iptables_text(version, cache):
    """`iptables -S` when this process may read the kernel tables (root helper), else the persistent rule files."""
    key = "ipt%d" % version
    if key in cache:
        return cache[key]
    text = ""
    if not IS_WINDOWS and hasattr(os, "geteuid") and os.geteuid() == 0:
        tool = _find_tool("iptables" if version == 4 else "ip6tables")
        if tool:
            code, out, _err = _run([tool, "-w", "5", "-S"], timeout=20, env_path=TOOL_PATH)
            text = out if code == 0 else ""
    if not text:
        for path in (("/etc/iptables/rules.v4", "/etc/sysconfig/iptables") if version == 4 else ("/etc/iptables/rules.v6", "/etc/sysconfig/ip6tables")):
            text += _read_text(path, 2 * 1024 * 1024) or ""
    cache[key] = text
    return text


def _iptables_blocks_out(text, port):
    for line in text.splitlines():
        if not line.startswith("-A ") or " -j " not in line or not re.search(r"-j\s+(DROP|REJECT)\b", line):
            continue
        if not (line.startswith("-A OUTPUT ") or line.startswith("-A " + SMTP_CHAIN + " ")) or " -d " in line or " -o lo" in line:
            continue
        if not re.search(r"-p\s+tcp\b", line):
            continue
        match = re.search(r"--dports?\s+(\S+)", line)
        if match and _port_in(match.group(1), port):
            return True
    return False


def _smtp_marker_ok(state_dir):
    """The SOCFIELD-SMTP-OUT chain is kept by the root enforcer while a root-owned marker exists."""
    if IS_WINDOWS:
        return False
    try:
        info = os.lstat(os.path.join(state_dir or ".", SMTP_MARKER))
    except OSError:
        return False
    return statmod.S_ISREG(info.st_mode) and info.st_uid == 0


def _has_global_v6():
    for line in (_read_text("/proc/net/if_inet6", 262144) or "").splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[3] == "00" and parts[5] != "lo" and not parts[0].startswith("fe80"):
            return True
    return False


# ---- Windows Defender Firewall snapshot (one fixed PowerShell script, locale independent JSON) --------------------
WIN_FW_PS1 = r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$ports = @(__PORTS__)
function Test-Ports($list) {
  foreach ($x in @($list)) {
    $s = [string]$x
    if ($s -match '^\d+$' -and $ports -contains [int]$s) { return $true }
    if ($s -match '^(\d+)-(\d+)$') { foreach ($q in $ports) { if ($q -ge [int]$Matches[1] -and $q -le [int]$Matches[2]) { return $true } } }
  }
  return $false
}
$pf = @{}; foreach ($p in @(Get-NetFirewallPortFilter -All -PolicyStore ActiveStore)) { $pf[$p.InstanceID] = $p }
$af = @{}; foreach ($a in @(Get-NetFirewallAddressFilter -All -PolicyStore ActiveStore)) { $af[$a.InstanceID] = $a }
$rules = foreach ($r in @(Get-NetFirewallRule -All -PolicyStore ActiveStore)) {
  if ([string]$r.Enabled -ne 'True') { continue }
  $p = $pf[$r.InstanceID]
  if (-not $p) { continue }
  $proto = [string]$p.Protocol
  if ($proto -ne 'TCP' -and $proto -ne 'Any' -and $proto -ne '6') { continue }
  if (-not ((Test-Ports $p.LocalPort) -or (Test-Ports $p.RemotePort))) { continue }
  $a = $af[$r.InstanceID]
  [ordered]@{ n = [string]$r.Name; dn = [string]$r.DisplayName; d = [string]$r.Direction; a = [string]$r.Action; pr = [string]$r.Profile; s = [string]$r.PolicyStoreSourceType;
    lp = @($p.LocalPort | ForEach-Object { [string]$_ }); rp = @($p.RemotePort | ForEach-Object { [string]$_ });
    ra = @($(if ($a) { $a.RemoteAddress } else { 'Any' }) | ForEach-Object { [string]$_ }) }
}
$profiles = foreach ($f in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
  [ordered]@{ n = [string]$f.Name; e = [string]$f.Enabled; o = [string]$f.DefaultOutboundAction; i = [string]$f.DefaultInboundAction }
}
[ordered]@{ ok = $true; rules = @($rules); profiles = @($profiles) } | ConvertTo-Json -Compress -Depth 4
'''

WIN_FW_SET_RA_PS1 = r'''
$ErrorActionPreference = 'Stop'
$items = @($env:SOCFIELD_ZT_RULES | ConvertFrom-Json)
$done = 0
foreach ($it in $items) {
  Set-NetFirewallRule -Name ([string]$it.n) -PolicyStore PersistentStore -RemoteAddress @($it.ra | ForEach-Object { [string]$_ })
  $done++
}
[ordered]@{ ok = $true; changed = $done } | ConvertTo-Json -Compress
'''

WIN_SMTP_BLOCK_PS1 = r'''
$ErrorActionPreference = 'Stop'
Get-NetFirewallRule -Name '__RULE__' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -Name '__RULE__' -DisplayName 'SocField block outbound SMTP (25, 465, 587, 2525)' -Group 'SocField Egress Lock' `
  -Direction Outbound -Action Block -Protocol TCP -RemotePort @('25','465','587','2525') -Profile Any -Enabled True | Out-Null
[ordered]@{ ok = $true } | ConvertTo-Json -Compress
'''


def _powershell(script, timeout=120, env_extra=None):
    """Runs one of the fixed scripts above (-EncodedCommand: no quoting, no hub text). Returns (ok, parsed JSON or None, error)."""
    exe = os.path.join(os.environ.get("windir", "C:\\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    if not os.path.exists(exe):
        return False, None, "powershell.exe not found"
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    code, out, err = _run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded], timeout=timeout, env_extra=env_extra)
    doc = None
    for line in reversed(out.strip().splitlines()):
        try:
            doc = json.loads(line)
            break
        except ValueError:
            continue
    if code != 0 or not isinstance(doc, dict) or doc.get("ok") is not True:
        return False, doc, (err.strip() or out.strip() or "exit %d" % code)[-240:]
    return True, doc, ""


def windows_firewall(cache, extra_ports=()):
    """{"rules": [...], "profiles": [...]} of enabled TCP rules on the ports the Zero-Trust checks care about, or None."""
    if "winfw" in cache:
        return cache["winfw"]
    ports = sorted(set([22, 3389, 80, 443] + list(SMTP_PORTS) + [p for p in extra_ports if isinstance(p, int) and 0 < p < 65536]))
    ok, doc, _error = _powershell(WIN_FW_PS1.replace("__PORTS__", ",".join(str(p) for p in ports)), timeout=150)
    snapshot = None
    if ok:
        rules = doc.get("rules") if isinstance(doc.get("rules"), list) else []
        profiles = doc.get("profiles") if isinstance(doc.get("profiles"), list) else []
        snapshot = {"rules": [r for r in rules if isinstance(r, dict)], "profiles": [p for p in profiles if isinstance(p, dict)]}
    cache["winfw"] = snapshot
    return snapshot


def _as_list(value):
    if isinstance(value, list):
        return [str(v) for v in value]
    return [] if value is None else [str(value)]


def _win_remote_public(addresses):
    for entry in _as_list(addresses):
        low = entry.strip().lower()
        if low in ("any", "*", "internet"):
            return True
        try:
            net = ipaddress.ip_network(entry.split("-", 1)[0].strip(), strict=False)
        except ValueError:
            continue
        if not (net.subnet_of(TAILNET_V4) if net.version == 4 else net.subnet_of(TAILNET_V6)) and not net.is_private and not net.is_loopback:
            return True
    return False


def _win_profile_public(profile):
    low = str(profile).lower()
    return "public" in low or "any" in low or low in ("", "all")


def _win_port_listed(values, port):
    return any(_port_in(v, port) for v in _as_list(values) if v.lower() != "any")


def _rule_labels(rules):
    out = []
    for rule in rules:
        label = str(rule.get("dn") or rule.get("n") or "")[:80]
        if label and label not in out:
            out.append(label)
    return out[:5]


def win_public_allows(snapshot, port):
    """Enabled inbound Allow rules on TCP <port> that apply to the Public profile and admit addresses outside the Tailnet."""
    out = []
    blocked = False
    for rule in snapshot["rules"]:
        if rule.get("d") != "Inbound" or not _win_port_listed(rule.get("lp"), port):
            continue
        if rule.get("a") == "Block" and any(str(r).lower() == "any" for r in _as_list(rule.get("ra"))):
            blocked = True
        if rule.get("a") == "Allow" and _win_profile_public(rule.get("pr")) and _win_remote_public(rule.get("ra")):
            out.append(rule)
    return [] if blocked else out


# ---- the five checks -------------------------------------------------------------------------------------------
def _ssh_port():
    entry = _ssh_effective()["values"].get("port")
    return int(entry[0]) if entry and entry[0].isdigit() and 0 < int(entry[0]) < 65536 else 22


def _rdp_port_enabled():
    if _reg_read(RDP_TS_KEY, "fDenyTSConnections") == 1:
        return None
    port = _reg_read(RDP_KEY, "PortNumber")
    return int(port) if isinstance(port, int) and 0 < port < 65536 else 3389


def check_ssh_exposure(ctx, table, cache):
    """Returns (findings, ran)."""
    if table is None:
        return [], False
    findings = []
    if "tailscale" not in cache:
        cache["tailscale"] = tailscale_state()
    tailscale = cache["tailscale"]
    if IS_WINDOWS:
        ports = [p for p in (_rdp_port_enabled(), 22) if p]
        snapshot = windows_firewall(cache, ports)
        for port in sorted(set(ports)):
            binds = _binds(table, port)
            if not binds:
                continue
            peers = _public_peers(table, port)
            rules = win_public_allows(snapshot, port) if snapshot is not None else []
            restricted = all(_bind_admin_only(b) for b in binds)
            if (not restricted and rules) or peers:
                local = [r for r in rules if str(r.get("s", "")).lower() in ("local", "")]
                findings.append({"check": "SSH_PUBLIC_EXPOSURE", "location": "tcp/%d" % port, "evidence": {
                    "port": port, "service": "Remote Desktop" if port != 22 else "OpenSSH", "binds": binds[:6],
                    "firewall": "windows" if snapshot is not None else "unreadable", "public_rules": _rule_labels(rules),
                    "group_policy_rules": len(rules) - len(local), "public_sessions": len(peers), "public_clients": peers[:3],
                    "tailscale": tailscale["running"], "tailscale_ip": (tailscale["ips"] or [""])[0]},
                    "fix": "fix_ssh_tailscale" if local else None})
        return findings, True
    if _read_text(SSH_CONFIG, 64) is None and not _binds(table, 22):
        return [], True
    port = _ssh_port()
    binds = _binds(table, port)
    if not binds:
        return [], True
    ufw = ufw_state()
    public_rules = ufw_public_allows(ufw, port) if ufw["active"] else []
    firewall_open = (bool(public_rules) or ufw["default_in"] in ("ACCEPT", "ALLOW")) if ufw["active"] else True
    restricted = all(_bind_admin_only(b) for b in binds)
    peers = _public_peers(table, port)
    if (not restricted and firewall_open) or peers:
        findings.append({"check": "SSH_PUBLIC_EXPOSURE", "location": "tcp/%d" % port, "evidence": {
            "port": port, "service": "sshd", "binds": binds[:6], "firewall": "ufw" if ufw["active"] else ("ufw inactive" if ufw["installed"] else "none detected"),
            "public_rules": public_rules[:5], "public_sessions": len(peers), "public_clients": peers[:3],
            "tailscale": tailscale["running"], "tailscale_ip": (tailscale["ips"] or [""])[0]}, "fix": "fix_ssh_tailscale"})
    return findings, True


def _nginx_realip():
    """None without Nginx, else True when CF-Connecting-IP restoration (real_ip_header + set_real_ip_from) is configured."""
    if not os.path.isdir("/etc/nginx"):
        return None
    header = source = False
    count = 0
    for folder, _dirs, files in os.walk("/etc/nginx"):
        for name in files:
            count += 1
            if count > 600:
                break
            text = _read_text(os.path.join(folder, name), 524288) or ""
            header = header or re.search(r"^\s*real_ip_header\s+CF-Connecting-IP\s*;", text, re.M | re.I) is not None
            source = source or re.search(r"^\s*set_real_ip_from\s+\S+\s*;", text, re.M) is not None
        if header and source:
            return True
    return header and source


def _iis_realip():
    path = os.path.join(os.environ.get("windir", "C:\\Windows"), "System32", "inetsrv", "config", "applicationHost.config")
    text = _read_text(path, 8 * 1024 * 1024)
    if text is None:
        return None
    return "cf-connecting-ip" in text.lower() or re.search(r'enableProxyMode\s*=\s*"true"', text, re.I) is not None


def check_origin(ctx, table, cache):
    if table is None:
        return [], False
    ports = [p for p in (80, 443) if _binds(table, p)]
    if not ports:
        return [], True
    binds = sorted(set(b for p in ports for b in _binds(table, p)))
    if all(_bind_private(b) for b in binds):
        return [], True
    origin_lock = bool(ctx.get("origin_lock_on"))
    public_rules = []
    if origin_lock:
        firewall = "socfield origin lock"
        firewall_open = False
    elif IS_WINDOWS:
        snapshot = windows_firewall(cache)
        firewall = "windows" if snapshot is not None else "unreadable"
        public_rules = _rule_labels([r for p in ports for r in win_public_allows(snapshot, p)]) if snapshot is not None else []
        firewall_open = bool(public_rules) or snapshot is None
    else:
        ufw = ufw_state()
        firewall = "ufw" if ufw["active"] else "none detected"
        public_rules = [r for p in ports for r in ufw_public_allows(ufw, p)] if ufw["active"] else []
        firewall_open = (bool(public_rules) or ufw["default_in"] in ("ACCEPT", "ALLOW")) if ufw["active"] else True
    realip = _iis_realip() if IS_WINDOWS else _nginx_realip()
    realip_missing = realip is False and bool(ctx.get("behind_cloudflare"))
    if not firewall_open and not realip_missing:
        return [], True
    return [{"check": "ORIGIN_NOT_CLOUDFLARE_ONLY", "location": "tcp/" + ",".join(str(p) for p in ports), "evidence": {
        "ports": ports, "origin_lock": origin_lock, "firewall": firewall, "public_rules": public_rules[:5], "direct_ip_reachable": firewall_open,
        "real_ip": "n/a" if realip is None else ("ok" if realip else "missing"), "web_server": ("iis" if IS_WINDOWS else "nginx") if realip is not None else "other",
        "behind_cloudflare": bool(ctx.get("behind_cloudflare"))}, "fix": "fix_cloudflare_origin"}], True


def check_outbound_smtp(ctx, cache):
    open_ports = []
    if IS_WINDOWS:
        snapshot = windows_firewall(cache)
        if snapshot is None:
            return [], False
        enabled = [p for p in snapshot["profiles"] if str(p.get("e")).lower() == "true"]
        default_block = bool(enabled) and all(str(p.get("o")).lower() == "block" for p in enabled)
        for port in SMTP_PORTS:
            outbound = [r for r in snapshot["rules"] if r.get("d") == "Outbound" and _win_port_listed(r.get("rp"), port)]
            block = any(r.get("a") == "Block" and any(str(x).lower() == "any" for x in _as_list(r.get("ra"))) for r in outbound)
            allow = any(r.get("a") == "Allow" for r in outbound)
            if not (block or (default_block and not allow)):
                open_ports.append(port)
        firewall = "windows"
        detail = {"default_outbound": "block" if default_block else "allow"}
    else:
        ufw = ufw_state()
        marker = _smtp_marker_ok(ctx.get("state_dir"))
        have_v6 = _has_global_v6()
        for port in SMTP_PORTS:
            v4 = v6 = marker
            if ufw["active"]:
                b4, b6 = ufw_out_blocked(ufw, port)
                v4, v6 = v4 or b4, v6 or b6
            v4 = v4 or _iptables_blocks_out(_iptables_text(4, cache), port)
            v6 = v6 or _iptables_blocks_out(_iptables_text(6, cache), port)
            if not v4 or (have_v6 and not v6):
                open_ports.append(port)
        firewall = "ufw" if ufw["active"] else ("socfield chain" if marker else "iptables / none")
        detail = {"ipv6": have_v6, "default_outbound": ufw["default_out"].lower() if ufw["active"] else "accept"}
    if not open_ports:
        return [], True
    evidence = {"open_ports": open_ports, "firewall": firewall, "https_443_untouched": True}
    evidence.update(detail)
    return [{"check": "OUTBOUND_SMTP_OPEN", "location": "tcp/" + ",".join(str(p) for p in SMTP_PORTS), "evidence": evidence,
             "fix": "fix_block_outbound_smtp"}], True


MTA_NAMES = (("postfix", re.compile(r"(^|/)postfix(/|$)|/postfix/sbin/master$")), ("sendmail", re.compile(r"(^|/)sendmail[^/]*$")),
             ("exim4", re.compile(r"(^|/)exim4?$")), ("dovecot", re.compile(r"(^|/)dovecot$")))
SMTP_API_HOST = re.compile(r"(^|\.)api\.(resend\.com|brevo\.com|sendinblue\.com|postmarkapp\.com|sendgrid\.com|mailgun\.net|sparkpost\.com)$", re.I)


def _env_values(text):
    out = {}
    for line in text.splitlines():
        match = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line)
        if match:
            value = match.group(2).strip()
            if value[:1] in ("'", '"'):
                value = value[1:].split(value[0], 1)[0]
            else:
                value = value.split(" #", 1)[0].strip()
            out[match.group(1).upper()] = value
    return out


def _smtp_api(host, port):
    return port == "443" or SMTP_API_HOST.search(host.strip().lower()) is not None


def direct_smtp_config(path, text):
    """(config_type, [directive names]) when the file configures direct SMTP delivery, else None. Values are read here and never leave."""
    name = os.path.basename(path).lower()
    hits = []
    if name == ".env":
        env = _env_values(text)
        for key in ("MAIL_MAILER", "MAIL_DRIVER", "SF_MAIL_DRIVER"):
            if env.get(key, "").lower() == "smtp":
                hits.append(key)
        host_key = "SMTP_HOST" if env.get("SMTP_HOST") else ("MAIL_HOST" if hits and env.get("MAIL_HOST") else "")
        port = env.get("SMTP_PORT") or env.get("MAIL_PORT") or ""
        if host_key:
            if _smtp_api(env[host_key], port):
                return None
            hits.append(host_key)
        return ("dotenv", hits) if hits else None
    if name == "wp-config.php":
        for match in re.finditer(r"define\s*\(\s*['\"]((?:WPMS_)?SMTP_HOST|WPMS_MAILER|SMTP_MAILER)['\"]\s*,\s*['\"]([^'\"]*)['\"]", text, re.I):
            key, value = match.group(1).upper(), match.group(2).strip()
            if (key.endswith("SMTP_HOST") and value and not _smtp_api(value, "")) or (key.endswith("MAILER") and value.lower() == "smtp"):
                hits.append(key)
        return ("wordpress", sorted(set(hits))) if hits else None
    for match in re.finditer(r"['\"]?(smtp_?host|mail_?driver|mailer|transport)['\"]?\s*(?:=>|=|:)\s*['\"]([^'\"]*)['\"]", text, re.I):
        key, value = match.group(1), match.group(2).strip()
        if (key.lower().replace("_", "") == "smtphost" and value and not _smtp_api(value, "")) or (key.lower().replace("_", "") != "smtphost" and value.lower() == "smtp"):
            hits.append(key)
    return ("php_config", sorted(set(hits))) if hits else None


def _mail_config_files(ctx):
    out = []
    for root in ctx.get("web_roots") or []:
        if not isinstance(root, str) or not os.path.isabs(root):
            continue
        base = os.path.normpath(root)
        for folder in (base, os.path.dirname(base)):
            for rel in (".env", "wp-config.php", os.path.join("src", "config.php")):
                path = os.path.join(folder, rel)
                if path not in out:
                    out.append(path)
    return out[:200]


def check_local_mta(ctx, table):
    findings = []
    running = []
    if IS_WINDOWS:
        code, out, _err = _run(["sc", "query", "SMTPSVC"], timeout=15)
        if code == 0 and re.search(r"STATE\s*:\s*4\b", out):
            running.append("iis-smtp")
    else:
        for argv0 in _proc_names().values():
            for name, pattern in MTA_NAMES:
                if pattern.search(argv0) and name not in running:
                    running.append(name)
    listening = [b for b in _binds(table, 25) if not _bind_admin_only(b)] if table is not None else []
    for name in running:
        findings.append({"check": "LOCAL_MTA_OR_DIRECT_SMTP_CONFIG", "location": "mta:" + name,
                         "evidence": {"mta": name, "config_type": "mail_transfer_agent", "smtp_25_public_bind": bool(listening)}, "fix": None})
    for path in _mail_config_files(ctx):
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if statmod.S_ISLNK(info.st_mode) or not statmod.S_ISREG(info.st_mode) or info.st_size > 1048576:
            continue
        hit = direct_smtp_config(path, _read_text(path, 262144) or "")
        if hit:
            findings.append({"check": "LOCAL_MTA_OR_DIRECT_SMTP_CONFIG", "location": path,
                             "evidence": {"path": path, "config_type": hit[0], "directives": hit[1][:6]}, "fix": None})
    return findings, True


def check_internal_binds(table):
    if table is None:
        return [], False
    findings = []
    for port in sorted(INTERNAL_PORTS):
        public = [b for b in _binds(table, port) if not _bind_private(b)]
        if public:
            findings.append({"check": "INTERNAL_PORT_PUBLIC_BIND", "location": "tcp/%d" % port,
                             "evidence": {"port": port, "service": INTERNAL_PORTS[port], "binds": public[:6]}, "fix": None})
    return findings, True


def scan_zero_trust(ctx):
    """Returns (findings, checks_run, summary). Each check runs on its own: one failure never hides the others."""
    table = socket_table()
    cache = {}
    findings, ran = [], []
    for key, job in (("SSH_PUBLIC_EXPOSURE", lambda: check_ssh_exposure(ctx, table, cache)),
                     ("ORIGIN_NOT_CLOUDFLARE_ONLY", lambda: check_origin(ctx, table, cache)),
                     ("OUTBOUND_SMTP_OPEN", lambda: check_outbound_smtp(ctx, cache)),
                     ("LOCAL_MTA_OR_DIRECT_SMTP_CONFIG", lambda: check_local_mta(ctx, table)),
                     ("INTERNAL_PORT_PUBLIC_BIND", lambda: check_internal_binds(table))):
        try:
            found, did_run = job()
        except Exception as error:  # a broken check must not drop the rest of the report
            _log("zero-trust check %s failed: %s" % (key, str(error)[:160]))
            continue
        findings.extend(found)
        if did_run:
            ran.append(key)
    tailscale = cache.get("tailscale") or tailscale_state()
    ufw = ufw_state()
    summary = {"v": 1, "tailscale_running": tailscale["running"], "tailscale_ip": (tailscale["ips"] or [""])[0],
               "ufw": "n/a" if IS_WINDOWS else ("active" if ufw["active"] else ("inactive" if ufw["installed"] else "absent"))}
    return findings, ran, summary


# ---- fix: lock SSH / RDP to Tailscale ----------------------------------------------------------------------------
def _ufw_public_numbers(status_text, port):
    """Rule numbers of `ufw status numbered` that allow exactly this one port from Anywhere outside tailscale0; plus wider rules left alone."""
    numbers, manual = [], []
    for line in status_text.splitlines():
        match = re.match(r"^\[\s*(\d+)\]\s+(.*)$", line)
        if not match:
            continue
        cols = re.split(r"\s{2,}", match.group(2).split(" # ", 1)[0].strip())
        if len(cols) < 3 or not re.match(r"^(ALLOW|LIMIT)\s+IN\b", cols[1]) or not cols[2].startswith("Anywhere"):
            continue
        to, _, iface = cols[0].replace(" (v6)", "").partition(" on ")
        if iface.strip() == TAILSCALE_IFACE:
            continue
        spec = to.strip()
        ports = spec.split("/", 1)[0]
        if ports == str(port) or (spec == "OpenSSH" and port == 22):
            numbers.append(int(match.group(1)))
        elif spec == "Anywhere" or _port_in(ports, port):
            manual.append(cols[0])
    return numbers, manual


def _restore_ufw(ufw, saved):
    for path, text in saved.items():
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
        except OSError:
            pass
    _run([ufw, "reload"], timeout=60, env_path=TOOL_PATH)


def _ssh_unit():
    systemctl = _find_tool("systemctl")
    if not systemctl:
        return None, None
    for unit in ("ssh", "sshd"):
        if _run([systemctl, "is-active", unit + ".service"], timeout=15, env_path=TOOL_PATH)[1].strip() == "active":
            return systemctl, unit
    return systemctl, None


def _reload_sshd(systemctl, unit):
    if systemctl and unit and _run([systemctl, "reload", unit], timeout=30, env_path=TOOL_PATH)[0] == 0:
        return True
    pid_text = _read_text("/run/sshd.pid", 64)
    if pid_text and pid_text.strip().isdigit():
        try:
            os.kill(int(pid_text.strip()), 1)
            return True
        except OSError:
            pass
    return False


def _zt_sshd_listen(ctx, port, ts_ip):
    """ListenAddress <tailnet ip> + 127.0.0.1 through a drop-in. Returns (applied, message); every failure path restores the previous state."""
    sshd = _find_tool("sshd")
    if not sshd:
        return False, "sshd binary not found: ListenAddress left unchanged"
    main = _read_text(SSH_CONFIG, 1048576) or ""
    if not re.search(r"^\s*Include\s+\S*sshd_config\.d/\*\.conf\b", main, re.M | re.I):
        return False, "sshd_config does not include sshd_config.d/*.conf: ListenAddress left unchanged"
    systemctl, unit = _ssh_unit()
    if systemctl and _run([systemctl, "is-active", "ssh.socket"], timeout=15, env_path=TOOL_PATH)[1].strip() == "active":
        return False, "sshd is socket-activated (ssh.socket ignores ListenAddress): restrict ListenStream by hand"
    previous = _read_text(ZT_SSH_DROPIN, 65536)
    content = ("# Managed by the SocField agent (Zero-Trust SSH, ARCHITECTURE.md section 58).\n"
               "# SSH answers only on the Tailscale address and on loopback. Undo: delete this file and reload sshd.\n"
               "ListenAddress %s\nListenAddress 127.0.0.1\n" % ts_ip)

    def restore():
        try:
            if previous is None:
                os.remove(ZT_SSH_DROPIN)
            else:
                with open(ZT_SSH_DROPIN, "w", encoding="utf-8") as handle:
                    handle.write(previous)
        except OSError:
            pass

    try:
        os.makedirs(os.path.dirname(ZT_SSH_DROPIN), mode=0o755, exist_ok=True)
        tmp = ZT_SSH_DROPIN + ".socfield-new"
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp, 0o644)
        os.replace(tmp, ZT_SSH_DROPIN)
    except OSError as error:
        return False, "cannot write %s: %s" % (ZT_SSH_DROPIN, error.strerror or error)
    code, _out, err = _run([sshd, "-t"], timeout=20, env_path=TOOL_PATH)
    if code != 0:
        restore()
        return False, "sshd -t rejected the ListenAddress drop-in (%s); it was removed and sshd was not reloaded" % err.strip()[:160]
    code, out, _err = _run([sshd, "-T"], timeout=20, env_path=TOOL_PATH)
    if code == 0:
        others = []
        for line in out.splitlines():
            piece = line.split(None, 1)
            if len(piece) == 2 and piece[0].lower() == "listenaddress":
                host = piece[1].strip().rsplit(":", 1)[0].strip("[]")
                if host not in (ts_ip, "127.0.0.1"):
                    others.append(piece[1].strip())
        if others:
            restore()
            return False, "sshd_config keeps its own ListenAddress %s, so SSH would stay public; remove it, then run the fix again" % ", ".join(others[:3])
    if systemctl and unit:
        dropin_dir = "/etc/systemd/system/%s.service.d" % unit
        try:
            os.makedirs(dropin_dir, mode=0o755, exist_ok=True)
            with open(os.path.join(dropin_dir, ZT_UNIT_DROPIN), "w", encoding="utf-8") as handle:
                handle.write("# SocField Zero-Trust SSH: start after Tailscale and retry until the 100.x address exists (no lockout after a reboot).\n"
                             "[Unit]\nAfter=tailscaled.service\nWants=tailscaled.service\n[Service]\nRestart=on-failure\nRestartSec=5\n")
            _run([systemctl, "daemon-reload"], timeout=60, env_path=TOOL_PATH)
        except OSError:
            pass
    if not _reload_sshd(systemctl, unit):
        restore()
        _reload_sshd(systemctl, unit)
        return False, "sshd did not reload; the ListenAddress drop-in was removed"
    time.sleep(2)
    table = socket_table() or []
    still = [b for b in _binds(table, port) if not _bind_admin_only(b)]
    if still:
        return True, "ListenAddress %s written and sshd reloaded, but tcp/%d still listens on %s (restart sshd during a maintenance window)" % (ts_ip, port, ", ".join(still[:3]))
    return True, "sshd now listens on %s and 127.0.0.1 only (%s; undo: delete it and reload sshd)" % (ts_ip, ZT_SSH_DROPIN)


def _fix_ssh_tailscale_linux(ctx, port, ts_ip):
    done, notes = [], []
    ufw = _find_tool("ufw")
    state = ufw_state()
    backup_dir = os.path.join(ctx.get("state_dir") or ".", "backup")
    if ufw and state["active"]:
        saved = {}
        try:
            os.makedirs(backup_dir, exist_ok=True)
            for name in ("user.rules", "user6.rules"):
                path = os.path.join(UFW_DIR, name)
                text = _read_text(path, 4 * 1024 * 1024)
                if text is not None:
                    saved[path] = text
                    shutil.copy2(path, os.path.join(backup_dir, "ufw-%s.%d" % (name, int(time.time()))))
        except OSError as error:
            return False, "cannot back up the ufw rules: %s; nothing was changed" % (error.strerror or error)
        code, _out, err = _run([ufw, "allow", "in", "on", TAILSCALE_IFACE, "to", "any", "port", str(port), "proto", "tcp"], timeout=60, env_path=TOOL_PATH)
        if code != 0:
            return False, "ufw refused 'allow in on tailscale0 port %d' (%s); nothing was changed" % (port, err.strip()[:160])
        code, out, _err = _run([ufw, "status", "numbered"], timeout=60, env_path=TOOL_PATH)
        numbers, manual = _ufw_public_numbers(out if code == 0 else "", port)
        for number in sorted(numbers, reverse=True):
            code, _out, err = _run([ufw, "--force", "delete", str(number)], timeout=60, env_path=TOOL_PATH)
            if code != 0:
                _restore_ufw(ufw, saved)
                return False, "ufw delete %d failed (%s); the previous ufw rules were restored" % (number, err.strip()[:160])
        _backup(ctx.get("state_dir") or ".", {"fix": "fix_ssh_tailscale", "ufw_deleted": len(numbers), "port": port, "tailscale_ip": ts_ip})
        done.append("ufw: tcp/%d allowed on tailscale0 only, %d public rule(s) removed" % (port, len(numbers)))
        if manual:
            notes.append("wider ufw rules left for you to review: %s" % "; ".join(manual[:3]))
    elif ufw:
        notes.append("ufw is installed but inactive (not enabled remotely by the agent)")
    applied, message = _zt_sshd_listen(ctx, port, ts_ip)
    if applied:
        _backup(ctx.get("state_dir") or ".", {"fix": "fix_ssh_tailscale", "dropin": ZT_SSH_DROPIN, "tailscale_ip": ts_ip})
        done.append(message)
    else:
        notes.append(message)
    if not done:
        return False, "nothing could be locked: " + "; ".join(notes)
    return True, ". ".join(done) + (" (" + "; ".join(notes) + ")" if notes else "") + ". Keep this session open and test SSH over %s first." % ts_ip


def _fix_ssh_tailscale_windows(ctx, port, ts_ip):
    cache = {}
    snapshot = windows_firewall(cache, [port])
    if snapshot is None:
        return False, "cannot read Windows Defender Firewall rules; nothing was changed"
    rules = win_public_allows(snapshot, port)
    local = [r for r in rules if str(r.get("s", "")).lower() in ("local", "") and r.get("n")]
    if not local:
        return False, "the open rules for tcp/%d come from Group Policy; restrict them to 100.64.0.0/10 in the GPO" % port
    original = [{"n": str(r["n"]), "ra": _as_list(r.get("ra")) or ["Any"]} for r in local]
    _backup(ctx.get("state_dir") or ".", {"fix": "fix_ssh_tailscale", "port": port, "rules": original, "tailscale_ip": ts_ip})
    wanted = [{"n": item["n"], "ra": [str(TAILNET_V4), str(TAILNET_V6)]} for item in original]
    ok, _doc, error = _powershell(WIN_FW_SET_RA_PS1, env_extra={"SOCFIELD_ZT_RULES": json.dumps(wanted)})
    if not ok:
        _powershell(WIN_FW_SET_RA_PS1, env_extra={"SOCFIELD_ZT_RULES": json.dumps(original)})
        return False, "Set-NetFirewallRule failed (%s); the previous remote addresses were restored" % error[:160]
    left = win_public_allows(windows_firewall({}, [port]) or {"rules": []}, port)
    note = "" if not left else " (%d Group Policy rule(s) still open)" % len(left)
    return True, "%d inbound rule(s) for tcp/%d now admit only 100.64.0.0/10 and fd7a:115c:a1e0::/48%s. Test RDP / SSH over %s before closing this session." % (len(local), port, note, ts_ip)


def fix_ssh_tailscale(ctx, check, location):
    ok, ts_ip, message = tailscale_guard()
    if not ok:
        return False, message
    match = re.match(r"^tcp/(\d{1,5})$", location)
    if not match or not 0 < int(match.group(1)) < 65536:
        return False, "malformed location"
    found, _ran = check_ssh_exposure(ctx, socket_table(), {})
    if not [f for f in found if f["check"] == check and f["location"] == location and f.get("fix") == "fix_ssh_tailscale"]:
        return False, "this port is no longer publicly exposed (or only Group Policy rules open it); rescan first"
    port = int(match.group(1))
    return _fix_ssh_tailscale_windows(ctx, port, ts_ip) if IS_WINDOWS else _fix_ssh_tailscale_linux(ctx, port, ts_ip)


# ---- fix: block outbound SMTP ------------------------------------------------------------------------------------
def apply_smtp_chain():
    """SOCFIELD-SMTP-OUT in OUTPUT for IPv4 and IPv6: REJECT tcp 25,465,587,2525 except on loopback. Returns (ok, message)."""
    applied = []
    for binary in ("iptables", "ip6tables"):
        tool = _find_tool(binary)
        if not tool:
            continue
        base = [tool, "-w", "5"]
        _run(base + ["-N", SMTP_CHAIN], timeout=20, env_path=TOOL_PATH)
        steps = [["-F", SMTP_CHAIN], ["-A", SMTP_CHAIN, "-o", "lo", "-j", "RETURN"],
                 ["-A", SMTP_CHAIN, "-p", "tcp", "-m", "multiport", "--dports", ",".join(str(p) for p in SMTP_PORTS), "-j", "REJECT", "--reject-with", "tcp-reset"]]
        for step in steps:
            code, _out, err = _run(base + step, timeout=20, env_path=TOOL_PATH)
            if code != 0:
                _run(base + ["-F", SMTP_CHAIN], timeout=20, env_path=TOOL_PATH)
                return False, "%s %s failed: %s" % (binary, " ".join(step[:2]), err.strip()[:160])
        while _run(base + ["-D", "OUTPUT", "-j", SMTP_CHAIN], timeout=20, env_path=TOOL_PATH)[0] == 0:
            pass
        code, _out, err = _run(base + ["-I", "OUTPUT", "-j", SMTP_CHAIN], timeout=20, env_path=TOOL_PATH)
        if code != 0:
            return False, "%s -I OUTPUT failed: %s" % (binary, err.strip()[:160])
        applied.append(binary)
    if not applied:
        return False, "neither ufw nor iptables is installed"
    return True, " + ".join(applied)


def reapply_smtp_egress(state_dir):
    """Called by the root enforcer (boot + every 3 minutes): keeps the chain while the root-owned marker exists. Returns a status or ''."""
    if not _smtp_marker_ok(state_dir):
        return ""
    ok, message = apply_smtp_chain()
    return "on" if ok else "failed: " + message


def clear_smtp_egress(state_dir):
    for binary in ("iptables", "ip6tables"):
        tool = _find_tool(binary)
        if tool:
            base = [tool, "-w", "5"]
            while _run(base + ["-D", "OUTPUT", "-j", SMTP_CHAIN], timeout=20, env_path=TOOL_PATH)[0] == 0:
                pass
            _run(base + ["-F", SMTP_CHAIN], timeout=20, env_path=TOOL_PATH)
            _run(base + ["-X", SMTP_CHAIN], timeout=20, env_path=TOOL_PATH)
    try:
        os.remove(os.path.join(state_dir or ".", SMTP_MARKER))
    except OSError:
        pass


def fix_block_outbound_smtp(ctx, check, location):
    found, _ran = check_outbound_smtp(ctx, {})
    if not [f for f in found if f["check"] == check and f["location"] == location]:
        return False, "outbound SMTP is already blocked; rescan first"
    if IS_WINDOWS:
        ok, _doc, error = _powershell(WIN_SMTP_BLOCK_PS1.replace("__RULE__", WIN_SMTP_RULE))
        if not ok:
            return False, "New-NetFirewallRule failed: %s" % error[:200]
        _backup(ctx.get("state_dir") or ".", {"fix": "fix_block_outbound_smtp", "rule": WIN_SMTP_RULE})
        how = "Windows Firewall rule %s (undo: Remove-NetFirewallRule -Name %s)" % (WIN_SMTP_RULE, WIN_SMTP_RULE)
    else:
        ufw = _find_tool("ufw")
        if ufw and ufw_state()["active"]:
            for port in SMTP_PORTS:
                code, _out, err = _run([ufw, "deny", "out", "%d/tcp" % port], timeout=60, env_path=TOOL_PATH)
                if code != 0:
                    return False, "ufw deny out %d/tcp failed: %s" % (port, err.strip()[:160])
            how = "ufw deny out 25,465,587,2525/tcp for IPv4 and IPv6 (undo: ufw delete deny out <port>/tcp)"
        else:
            ok, message = apply_smtp_chain()
            if not ok:
                return False, message
            try:
                _write_json(os.path.join(ctx.get("state_dir") or ".", SMTP_MARKER), {"v": 1, "ports": list(SMTP_PORTS), "at": int(time.time())}, 0o644)
            except OSError as error:
                return False, "the chain is active but the marker could not be written (%s): it would not survive a reboot" % (error.strerror or error)
            how = "%s chain %s, kept across reboots by socfield-enforcer (undo: delete %s)" % (message, SMTP_CHAIN, SMTP_MARKER)
        _backup(ctx.get("state_dir") or ".", {"fix": "fix_block_outbound_smtp", "how": how[:120]})
    left, _ran = check_outbound_smtp(ctx, {})
    if left:
        return False, "block rules were added (%s) but ports %s still look open: an earlier allow rule wins; review the firewall order" % (
            how, ",".join(str(p) for p in left[0]["evidence"].get("open_ports", [])))
    return True, "outbound SMTP 25, 465, 587, 2525 blocked: %s. HTTPS 443 (Resend / Brevo APIs) is not affected." % how


# --------------------------------------------------------------------------------------------
# scan + fix entry points
# --------------------------------------------------------------------------------------------
def _scan_exposures(ctx):
    ports = listening_ports()
    findings, _ran = probe_exposures(clean_hosts(ctx.get("hosts")), ports, time.time() + 45)
    return findings


def scan(ctx):
    """ctx: {"hosts": [...], "behind_cloudflare": bool, "origin_lock_on": bool, "web_roots": [...], "state_dir": str}. Returns the posture_report."""
    started = time.time()
    deadline = started + 70
    ports = listening_ports()
    findings = []
    checks_run = []

    exposures, ran = probe_exposures(clean_hosts(ctx.get("hosts")), ports, deadline)
    findings.extend(exposures)
    if ran:
        checks_run.extend(["exposed.env", "exposed.git"])

    if not IS_WINDOWS:
        findings.extend(scan_permissions(ctx))
        checks_run.extend(["perm.world_writable", "perm.world_readable_secret", "perm.ssh_key_loose"])

    if ports is not None:
        wild_web = [p for p in (80, 443) if ports.get(p, {}).get("wild")]
        if wild_web and not ctx.get("origin_lock_on"):
            findings.append({"check": "net.web_ports_exposed", "location": "tcp/" + ",".join(str(p) for p in wild_web),
                             "evidence": {"ports": wild_web, "origin_lock": False, "behind_cloudflare": bool(ctx.get("behind_cloudflare"))}, "fix": "enable_origin_lock"})
        wild_db = sorted(p for p in DB_PORTS if ports.get(p, {}).get("wild"))
        for p in wild_db:
            findings.append({"check": "net.db_port_public", "location": "tcp/%d" % p, "evidence": {"port": p, "service": DB_PORTS[p]}, "fix": None})
        checks_run.extend(["net.web_ports_exposed", "net.db_port_public"])

    if IS_WINDOWS:
        rdp, rdp_ran = scan_rdp(ports)
        findings.extend(rdp)
        if rdp_ran:
            checks_run.extend(["rdp.nla_disabled", "rdp.security_layer", "rdp.min_encryption", "rdp.default_port", "rdp.public_port"])
    else:
        ssh, ssh_ran = scan_ssh()
        findings.extend(ssh)
        if ssh_ran:
            checks_run.extend(["ssh.root_login", "ssh.password_auth", "ssh.empty_passwords", "ssh.max_auth_tries", "ssh.default_port"])

    zero_trust, zt_ran, zt_summary = scan_zero_trust(ctx)
    # The Zero-Trust checks measure the same exposure more precisely: drop the older finding so it is not scored twice
    # (it stays in checks_run, so the hub resolves the previous row).
    if "ORIGIN_NOT_CLOUDFLARE_ONLY" in zt_ran:
        findings = [f for f in findings if f["check"] != "net.web_ports_exposed"]
    if "INTERNAL_PORT_PUBLIC_BIND" in zt_ran:
        findings = [f for f in findings if not (f["check"] == "net.db_port_public" and f.get("evidence", {}).get("port") in INTERNAL_PORTS)]
    covered = set(f["location"] for f in zero_trust if f["check"] == "SSH_PUBLIC_EXPOSURE")
    findings = [f for f in findings if not (f["check"] == "rdp.public_port" and f["location"] in covered)]
    findings.extend(zero_trust)
    checks_run.extend(zt_ran)

    preview = compute_score(findings)
    return {"v": 1, "scanner": SCANNER_VERSION, "os": "windows" if IS_WINDOWS else "linux", "at": int(time.time()),
            "complete": time.time() < deadline, "duration_ms": int((time.time() - started) * 1000),
            "checks_run": checks_run, "findings": findings, "preview": preview, "zero_trust": zt_summary}


def apply_fix(ctx, fix_id, check, location):
    """Returns (ok, message). Every guard is evaluated here, on the host, whatever the hub asked for."""
    if fix_id not in FIXES or check not in FIXES[fix_id]:
        return False, "this fix is not allowed for that check"
    if not fix_os_ok(fix_id):
        return False, "this fix is for %s servers" % FIX_OS[fix_id]
    if not isinstance(location, str) or not location or len(location) > 512 or re.search(r"[\x00-\x1f]", location):
        return False, "malformed location"
    handler = {"chmod_secure": fix_chmod_secure, "deny_dotfiles_nginx": fix_deny_dotfiles_nginx, "deny_dotfiles_iis": fix_deny_dotfiles_iis,
               "ssh_harden": fix_ssh_harden, "rdp_harden": fix_rdp_harden,
               "fix_ssh_tailscale": fix_ssh_tailscale, "fix_block_outbound_smtp": fix_block_outbound_smtp}[fix_id]
    try:
        ok, message = handler(ctx, check, location)
    except Exception as error:  # a fix must never take the agent down
        return False, "fix failed: %s" % str(error)[:200]
    _log("fix %s %s %s: %s" % (fix_id, check, location, message[:200]))
    return ok, message[:300]


# --------------------------------------------------------------------------------------------
# glue used by both agents
# --------------------------------------------------------------------------------------------
class PostureRunner(object):
    """Schedules scans in a background thread and executes the hub's vuln_scan / vuln_fix commands.

    Linux daemon (unprivileged): a fix is written to <state dir>/fix_request.json and run by the root helper
    (socfield-fixer.service -> agent.py vuln-fix-apply); the answer comes back in fix_status.json.
    Windows agent (SYSTEM) and a daemon running as root run fixes in-process.
    """

    HELPER_WAIT = 240

    def __init__(self, state_dir, web_roots=None, allow_autofix=False, helper_marker="", origin_lock_fn=None, log=None):
        self.state_dir = state_dir
        self.web_roots = web_roots if callable(web_roots) else list(web_roots or [])   # a list, or a function returning the current list
        self.allow_autofix = bool(allow_autofix)
        self.helper_marker = helper_marker
        self.origin_lock_fn = origin_lock_fn
        self.log = log or _log
        self.cfg = {"hosts": [], "behind_cloudflare": False, "interval_hours": 24}
        self.lock = threading.Lock()
        self.thread = None
        self.report = None
        self.results = []
        self.next_scan = time.time() + 60
        self.pending = {}
        self.seq = 0
        self.state_path = os.path.join(state_dir, "posture_state.json")
        state = _read_json(self.state_path)
        self.state = state if isinstance(state, dict) else {}
        self.state.setdefault("done", {})

    # ---- capability --------------------------------------------------------------------------------------------
    def is_root(self):
        return not IS_WINDOWS and hasattr(os, "geteuid") and os.geteuid() == 0

    def autofix_available(self):
        if not self.allow_autofix:
            return False
        return IS_WINDOWS or self.is_root() or bool(self.helper_marker and os.path.exists(self.helper_marker))

    def capabilities(self):
        return {"vuln_scanner": True, "autofix": self.autofix_available()}

    def configure(self, cfg):
        if not isinstance(cfg, dict):
            return
        hosts = clean_hosts(cfg.get("hosts"))
        interval = cfg.get("interval_hours")
        self.cfg = {"hosts": hosts, "behind_cloudflare": cfg.get("behind_cloudflare") is True,
                    "interval_hours": interval if isinstance(interval, int) and 1 <= interval <= 168 else 24}

    def _roots(self):
        try:
            roots = self.web_roots() if callable(self.web_roots) else self.web_roots
        except Exception:
            roots = []
        return [r for r in (roots or []) if isinstance(r, str)][:50]

    def context(self):
        origin = False
        if self.origin_lock_fn:
            try:
                origin = bool(self.origin_lock_fn())
            except Exception:
                origin = False
        return {"hosts": self.cfg["hosts"], "behind_cloudflare": self.cfg["behind_cloudflare"], "origin_lock_on": origin,
                "web_roots": self._roots(), "state_dir": self.state_dir}

    # ---- scanning ----------------------------------------------------------------------------------------------
    def tick(self):
        """Call once per agent loop: starts a scan when one is due and collects results of the root helper."""
        self._poll_helper()
        with self.lock:
            busy = self.thread is not None and self.thread.is_alive()
            if busy or self.report is not None or time.time() < self.next_scan:
                return
            self.thread = threading.Thread(target=self._scan_job, name="socfield-posture", daemon=True)
            self.thread.start()

    def request_scan(self, delay=0):
        with self.lock:
            self.next_scan = time.time() + delay

    def _scan_job(self):
        try:
            report = scan(self.context())
            with self.lock:
                self.report = report
                self.next_scan = time.time() + self.cfg["interval_hours"] * 3600 + (int(time.time()) % 600)
            self.log("posture scan finished: score preview %d, %d finding(s)" % (report["preview"]["score"], len(report["findings"])))
        except Exception as error:
            with self.lock:
                self.next_scan = time.time() + 900
            self.log("posture scan failed: %s" % str(error)[:200])

    def take_report(self):
        with self.lock:
            report, self.report = self.report, None
            return report

    def requeue_report(self, report):
        if report is None:
            return
        with self.lock:
            if self.report is None:
                self.report = report

    def take_results(self):
        with self.lock:
            out, self.results = self.results[:50], self.results[50:]
            return out

    def requeue_results(self, items):
        with self.lock:
            self.results = list(items) + self.results

    # ---- commands ----------------------------------------------------------------------------------------------
    def handle_command(self, command):
        """Returns True when the command was a posture command (a result is queued now or later), False otherwise."""
        kind = command.get("type")
        if kind not in ("vuln_scan", "vuln_fix"):
            return False
        cid = command.get("id")
        if not isinstance(cid, int):
            return True
        if kind == "vuln_scan":
            self.request_scan(0)
            self._result(cid, True, "scan started; the report arrives with the next check-in")
            return True
        done = self.state["done"].get(str(cid))
        if done:
            self._result(cid, bool(done[0]), done[1])
            return True
        if cid in self.pending:
            return True
        fix_id, check, location = command.get("fix_id"), command.get("check"), command.get("location")
        if not self.autofix_available():
            self._finish(cid, False, "Auto-fix is switched off on this server (SF_ALLOW_AUTOFIX=1 and, on Linux, the root helper installed with --autofix are required).")
            return True
        if not isinstance(fix_id, str) or fix_id not in FIXES or check not in FIXES[fix_id] or not fix_os_ok(fix_id):
            self._finish(cid, False, "this fix is not allowed on this server")
            return True
        if not isinstance(location, str) or not location or len(location) > 512:
            self._finish(cid, False, "malformed fix request")
            return True
        if IS_WINDOWS or self.is_root():
            threading.Thread(target=self._fix_job, args=(cid, fix_id, check, location), name="socfield-fix", daemon=True).start()
        else:
            self._queue_for_helper(cid, fix_id, check, location)
        return True

    def _fix_job(self, cid, fix_id, check, location):
        ok, message = apply_fix(self.context(), fix_id, check, location)
        self._finish(cid, ok, message)
        self.request_scan(5)   # verify the result with a fresh scan

    def _queue_for_helper(self, cid, fix_id, check, location):
        self.seq = max(self.seq + 1, int(time.time()))
        items = [{"id": cid, "fix_id": fix_id, "check": check, "location": location}]
        for other_id, other in self.pending.items():
            items.append(other["item"])
        doc = {"v": 1, "seq": self.seq, "at": int(time.time()), "hosts": self.cfg["hosts"], "web_roots": self._roots(), "items": items[:10]}
        try:
            os.makedirs(self.state_dir, exist_ok=True)
            _write_json(os.path.join(self.state_dir, "fix_request.json"), doc, 0o644)
        except OSError as error:
            self._finish(cid, False, "cannot hand the fix to the root helper: %s" % (error.strerror or error))
            return
        self.pending[cid] = {"item": items[0], "deadline": time.time() + self.HELPER_WAIT}

    def _poll_helper(self):
        if not self.pending:
            return
        status = _read_json(os.path.join(self.state_dir, "fix_status.json"))
        done = {}
        if isinstance(status, dict) and isinstance(status.get("done"), list):
            for entry in status["done"]:
                if isinstance(entry, dict) and isinstance(entry.get("id"), int):
                    done[entry["id"]] = entry
        for cid in list(self.pending):
            if cid in done:
                entry = done[cid]
                self.pending.pop(cid, None)
                self._finish(cid, entry.get("ok") is True, str(entry.get("message", ""))[:300])
                self.request_scan(5)
            elif time.time() > self.pending[cid]["deadline"]:
                self.pending.pop(cid, None)
                self._finish(cid, False, "the root helper did not answer in time: check 'systemctl status socfield-fixer.path' (installed with --autofix)")

    def _result(self, cid, ok, message):
        with self.lock:
            self.results.append({"id": cid, "ok": bool(ok), "message": str(message)[:300]})

    def _finish(self, cid, ok, message):
        with self.lock:
            self.state["done"][str(cid)] = [bool(ok), str(message)[:300], int(time.time())]
            if len(self.state["done"]) > 200:
                for key in sorted(self.state["done"], key=lambda k: self.state["done"][k][2])[:100]:
                    self.state["done"].pop(key, None)
            snapshot = json.loads(json.dumps(self.state))
        try:
            os.makedirs(self.state_dir, exist_ok=True)
            _write_json(self.state_path, snapshot, 0o600)
        except OSError:
            pass
        self._result(cid, ok, message)


# --------------------------------------------------------------------------------------------
# Linux root helper (socfield-fixer.service -> "agent.py vuln-fix-apply")
# --------------------------------------------------------------------------------------------
def helper_apply(state_dir, web_roots, log=None):
    """Runs the requested fixes as root. The request file is only a hint: every item is re-validated by apply_fix against a fresh scan."""
    log = log or _log
    if IS_WINDOWS or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise SystemExit("vuln-fix-apply must run as root (it is started by socfield-fixer.service)")
    request_path = os.path.join(state_dir, "fix_request.json")
    status_path = os.path.join(state_dir, "fix_status.json")
    try:
        info = os.lstat(request_path)
    except OSError:
        return 0
    if statmod.S_ISLNK(info.st_mode) or not statmod.S_ISREG(info.st_mode) or info.st_size > 65536:
        log("vuln-fix-apply: refusing an unusual request file")
        return 1
    request = _read_json(request_path, 65536)
    if not isinstance(request, dict) or request.get("v") != 1 or not isinstance(request.get("seq"), int) or not isinstance(request.get("items"), list):
        return 0
    previous = _read_json(status_path)
    if isinstance(previous, dict) and previous.get("seq") == request["seq"]:
        return 0   # already handled (the path unit also fires when the status file changes)
    roots = list(web_roots or [])
    for root in request.get("web_roots") if isinstance(request.get("web_roots"), list) else []:
        if isinstance(root, str) and root.startswith("/") and ".." not in root and len(root) < 512 and os.path.isdir(root) and root not in roots:
            roots.append(root)
    ctx = {"hosts": clean_hosts(request.get("hosts")), "behind_cloudflare": False, "origin_lock_on": False, "web_roots": roots[:50], "state_dir": state_dir}
    done = []
    for item in request["items"][:10]:
        if not isinstance(item, dict) or not isinstance(item.get("id"), int):
            continue
        ok, message = apply_fix(ctx, str(item.get("fix_id", "")), str(item.get("check", "")), str(item.get("location", "")))
        done.append({"id": item["id"], "ok": ok, "message": message})
    try:
        _write_json(status_path, {"seq": request["seq"], "at": int(time.time()), "done": done}, 0o644)
    except OSError as error:
        log("vuln-fix-apply: cannot write the status file: %s" % error)
        return 1
    return 0 if all(d["ok"] for d in done) else 1


if __name__ == "__main__":
    import sys
    sample_ctx = {"hosts": sys.argv[2:], "web_roots": [], "state_dir": os.environ.get("SF_STATE_DIR", "."), "origin_lock_on": False}
    if len(sys.argv) > 1 and sys.argv[1] == "scan":
        print(json.dumps(scan(sample_ctx), indent=2))
    else:
        print("usage: vuln_scanner.py scan [host ...]   (read-only scan, prints the posture report)")
