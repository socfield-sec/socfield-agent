#!/usr/bin/env python3
"""SocField Windows Server agent.

Collects host telemetry (CPU / RAM / disk), tracks file integrity (FIM), tails the IIS W3C logs (W3SVC*), watches the
Windows Security / System event logs (RDP brute force and logins, new accounts, privilege changes, cleared audit log, new
services) and ships signed JSON batches to  <SF_API_URL>/api/v1/ingest.php.

Standard library only (Python 3.8+, 64-bit). No pip packages, no pywin32: Windows APIs are reached through ctypes, winreg,
wevtutil.exe, netstat.exe and (for the optional active defense) one fixed PowerShell script. The agent never runs shell text from the
server; the only instructions it acts on are the typed commands rotate_key, scan_start, scan_stop and fim_rebaseline, (opt-in)
quarantine / restore (SF_ALLOW_QUARANTINE=1) and lock (SF_ALLOW_LOCK=1), and (opt-in, SF_ALLOW_ENFORCE=1) HMAC-signed ban / unban /
allow / unallow of public IP networks, each validated locally.

Deep malware & runtime EDR (1.9.0, Prompt 45): the optional sibling module malware_scanner.py (same directory, loaded like
vuln_scanner.py) provides the BELOW_NORMAL_PRIORITY_CLASS streaming scanner (PHP, ASP / ASPX web shells, hidden scripts, executables in
upload folders, high-entropy payloads), the 1-Click Lock (SYSTEM-only ACL with the original saved), quarantine, and the Runtime Webshell
Process & Outbound Guard: cmd.exe / powershell.exe / wscript.exe / certutil.exe ... spawned below w3wp.exe, php-cgi.exe, httpd.exe or
nginx.exe are terminated (TerminateProcess; opt-in SF_ALLOW_GUARD=1, SF_GUARD=monitor reports only) and web processes talking to public
addresses on unusual ports are reported as c2_outbound. Without the module the agent behaves exactly like 1.8.0.

Signed commands (1.10.0, Prompt 47): every typed command in the ingest reply carries nid / iat / sig (HMAC-SHA256 with this node's
key over "sfc1|field=value|..."). The whole batch is verified before anything runs; an unsigned, foreign, stale or tampered command
is refused and reported, never executed.

Zero-knowledge backups (1.11.0, Prompt 53): the optional sibling module backup_worker.py adds scheduled and on-demand encrypted
backups (mysqldump / pg_dump and folder archives, AES-256-GCM with the customer-held key from SF_BACKUP_KEY_FILE, default
%ProgramData%\\SocField\\backup.key, 45 MiB parts to Telegram forum topics and / or the customer's own R2 / S3 bucket). The policy
arrives in config.backup (channel secrets kept in memory only), runs start from the schedule or the signed backup_run / backup_test
commands, and each run is a separate below-normal-priority worker process. Without the key file nothing is ever backed up.

Apply Block Now (1.12.0, Prompt 54): the signed block_apply command names a threat key from SAFE_DEPLOY_THREATS and (with
SF_ALLOW_AUTOFIX=1) adds its IIS request filtering sequences (denyUrlSequences / denyQueryStringSequences) through appcmd.exe with
the 4-Layer Anti-Crash Server Protection: applicationHost.config snapshot + SHA-256, XML validation, health probe within 3 s with
automatic restore. New Windows Firewall blocks arm a dead-man's switch: unless the next exchange with the hub succeeds within
SF_DEADMAN_SECONDS (30), exactly those blocks are withdrawn again and reported as rolled back.

Zero-Trust Network & Egress (1.13.0, ARCHITECTURE.md section 58): the Cloudflare-only origin lockdown keeps the Tailnet
100.64.0.0/10 in the IIS IP allow-list (the firewall never blocks private / CGNAT space), so internal tools stay reachable.

Sub-commands
    run            (default) the long-running agent, started by the "SocFieldAgent" scheduled task (SYSTEM)
    enroll         one-time registration using SF_ENROLL_TOKEN; writes credentials to the env file
    rekey          install a key from an emergency rotation (SF_NEW_KEY=...)
    selftest       print what the agent would collect once and exit (no network)
    manifest-seal  (installer) record the SHA-256 of this program in %ProgramFiles%\\SocField\\manifest.json
    update-apply   (the "SocFieldUpdater" scheduled task, SYSTEM) zero-downtime self-update, see "Self-update" below
    enforce-apply  re-apply the stored defense lists to Windows Firewall / IIS
    enforce-clear  remove every firewall rule and IIS entry this agent created (used by uninstall.ps1)
    origin-apply   apply or remove Cloudflare-Only Origin Lockdown (ports 80/443, IIS real-IP fields)

Protocol v2 (src/Agent/Challenge.php) is identical to the Linux agent: a server-issued single-use challenge
(X-SF-Nonce), a persisted strictly increasing counter (X-SF-Seq), a request key bound to this machine's id
(HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid) and an HMAC over method, path, time, nonce, counter, machine tag and body.
A copy of this program and its key on another machine cannot sign; a full-disk clone is caught because only one of the two copies
can hold the current challenge.

Graceful disablement: 403 node_revoked / subscription_expired / node_over_quota / paused_over_quota / tenant_suspended /
node_locked and repeated 401s put the agent to sleep (probe every 5 min growing to 1-6 h; every 1 to 10 min for paused_over_quota,
which a plan upgrade or the customer's own choice in the console lifts at once). It never exits, never touches IIS or any customer
service, and (for revoked / expired / paused) removes the firewall rules and IIS entries it created. It wakes up by itself when
allowed again. The hub also lists websites paused over quota (config.paused_hosts): their events are dropped.

Self-update (1.4.0+): every ~30 minutes the agent asks the hub (POST /api/v1/agent/manifest.php) whether a newer program is released
for this node (the offer is signed with the machine-bound request key). When it is valid and newer it writes
<state dir>\\update\\request.json and starts the "SocFieldUpdater" task. That task downloads the program over HTTPS, checks its SHA-256
against the hub's checksum endpoint and the offer, compiles it, asks the running agent to stop gracefully (update\\stop.flag), keeps
the old file as agent.py.prev, swaps the new one in atomically, re-seals the manifest and starts the agent again. The new agent writes
update\\healthy.json after its first accepted batch; without it within two minutes the previous program is restored.
SF_AUTO_UPDATE=0 (install.ps1 -NoAutoUpdate) switches the mechanism off.

Active defense and Anti-Lockout (opt-in): bans are applied as inbound Block rules (group "SocField Active Defense") for every local
port EXCEPT 3389 (RDP) and the ports in SF_ENFORCE_PROTECT_PORTS, and - for IPv4 - as IIS IP restrictions. Never blocked, whatever the
server says: this server and the SocField hub, every address currently connected to RDP / WinRM, Cloudflare ranges, Tailscale
100.64.0.0/10, private / loopback / link-local ranges, and SF_ENFORCE_SAFE_CIDRS.
"""
import calendar
import collections
import ctypes
import fnmatch
import hashlib
import hmac
import ipaddress
import json
import os
import random
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ElementTree

VERSION = "1.13.0"

PROGRAM_DATA = os.environ.get("ProgramData", r"C:\ProgramData")
PROGRAM_FILES = os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles", r"C:\Program Files")
DATA_DIR = os.path.join(PROGRAM_DATA, "SocField")
ENV_FILE = os.environ.get("SF_ENV_FILE", os.path.join(DATA_DIR, "agent.env"))
SYSTEM_ROOT = os.environ.get("SystemRoot", r"C:\Windows")
SYSTEM32 = os.path.join(SYSTEM_ROOT, "System32")
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

LOG_FILE = None


def log(message):
    line = "%s socfield-agent: %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), message)
    try:
        if sys.stdout is not None:
            sys.stdout.write(line)
            sys.stdout.flush()
    except (OSError, ValueError, UnicodeError):
        pass
    if LOG_FILE:
        try:
            if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > 5 * 1024 * 1024:
                os.replace(LOG_FILE, LOG_FILE + ".1")
            with open(LOG_FILE, "a", encoding="utf-8", errors="replace") as handle:
                handle.write(line)
        except OSError:
            pass


# --------------------------------------------------------------------------------------------
# paths
# --------------------------------------------------------------------------------------------
def norm(path):
    """Canonical form used everywhere (and reported to the hub): forward slashes, upper-case drive letter."""
    clean = os.path.normpath(path).replace("\\", "/")
    if len(clean) >= 2 and clean[1] == ":":
        clean = clean[0].upper() + clean[1:]
    return clean


def lower(path):
    return path.lower()


def under(path, scope):
    if not scope:
        return True
    path, scope = lower(path), lower(scope).rstrip("/")
    return path == scope or path.startswith(scope + "/")


WATCH_PATH = re.compile(r"^[A-Za-z]:/[^\x00-\x1f<>\"|?*]{1,500}$")
FORBIDDEN_ROOTS = ("C:/Windows", "C:/Program Files", "C:/Program Files (x86)", "C:/ProgramData/SocField", "C:/$Recycle.Bin",
                   "C:/System Volume Information")


def safe_watch_path(path):
    """A path the server may ask us to watch: absolute local drive path, normalised, not a system directory or ours."""
    if not isinstance(path, str) or len(path) > 512 or "\x00" in path:
        return None
    candidate = path.replace("\\", "/")
    if ".." in candidate.split("/") or ":" in candidate[2:] or not WATCH_PATH.match(candidate):  # no ADS "file:stream"
        return None
    clean = norm(candidate)
    if re.match(r"^[A-Za-z]:/?$", clean):
        return None
    for forbidden in FORBIDDEN_ROOTS + (norm(DATA_DIR), norm(SYSTEM_ROOT), norm(PROGRAM_FILES), norm(os.path.join(PROGRAM_FILES, "SocField")),
                                        norm(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))):
        if under(clean, forbidden):
            return None
    return clean


MONITOR_DIR_RE = re.compile(r"^[A-Za-z]:/[A-Za-z0-9._@+~ /-]{1,500}$")
MONITOR_FORBIDDEN_FIRST = ("windows", "program files", "program files (x86)", "users", "documents and settings", "recovery",
                           "$recycle.bin", "system volume information", "config.msi")


def safe_monitor_dir(path):
    """Prompt 43: a customer-configured FIM directory (same rules as Fim\\FimPathPolicy on the server), normalised, or None."""
    if not isinstance(path, str) or "\x00" in path or len(path) > 512:
        return None
    candidate = path.replace("\\", "/")
    if "//" in candidate or not MONITOR_DIR_RE.match(candidate):
        return None
    parts = [p for p in candidate[3:].split("/") if p]
    if not parts or any(p.strip(".") == "" or p != p.strip() or p.endswith(".") for p in parts):
        return None
    first = parts[0].lower()
    if first in MONITOR_FORBIDDEN_FIRST or (first == "programdata" and (len(parts) == 1 or parts[1].lower() == "socfield")):
        return None
    return safe_watch_path(candidate)   # also keeps the agent's own data, %SystemRoot% and %ProgramFiles% out


def split_list(value):
    return [norm(p.strip()) for p in re.split(r"[;|]", value or "") if p.strip()]


def first_existing(paths):
    for path in paths:
        if path and os.path.exists(path):
            return path
    return ""


# --------------------------------------------------------------------------------------------
# configuration
# --------------------------------------------------------------------------------------------
def load_env_file(path):
    values = {}
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                    value = value[1:-1]
                values[key.strip()] = value
    except OSError:
        pass
    return values


def iis_log_directory():
    """IIS logs live in %SystemDrive%\\inetpub\\logs\\LogFiles unless siteDefaults says otherwise."""
    default = os.path.join(os.environ.get("SystemDrive", "C:") + os.sep, "inetpub", "logs", "LogFiles")
    config = os.path.join(SYSTEM32, "inetsrv", "config", "applicationHost.config")
    try:
        with open(config, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(2 * 1024 * 1024)
        match = re.search(r"<siteDefaults[^>]*>.{0,2000}?<logFile\b[^>]*?\bdirectory=\"([^\"]{1,260})\"", text, re.S)
        if match:
            candidate = os.path.expandvars(match.group(1).replace("&amp;", "&"))
            if os.path.isdir(candidate):
                return candidate
    except OSError:
        pass
    return default


def load_vuln_scanner():
    """The optional Security Posture module (vuln_scanner.py), loaded only from the directory of this program (Program Files, SYSTEM-writable only)."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vuln_scanner.py")
    if not os.path.isfile(path):
        return None
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("socfield_vuln_scanner", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module if getattr(module, "SCANNER_VERSION", None) else None
    except Exception as error:  # a broken module must never stop the agent
        log("vuln_scanner.py could not be loaded: %s" % error)
        return None


def load_malware_module():
    """The optional deep-malware module (malware_scanner.py): scanner, lock, quarantine, runtime guard. Same rules as load_vuln_scanner."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malware_scanner.py")
    if not os.path.isfile(path):
        return None
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("socfield_malware_scanner", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module if getattr(module, "SCANNER_VERSION", None) else None
    except Exception as error:  # a broken module must never stop the agent
        log("malware_scanner.py could not be loaded: %s" % error)
        return None


def load_backup_worker():
    """The optional zero-knowledge backup module (backup_worker.py, Prompt 53). Same rules as load_vuln_scanner."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backup_worker.py")
    if not os.path.isfile(path):
        return None
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("socfield_backup_worker", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module if getattr(module, "WORKER_VERSION", None) else None
    except Exception as error:  # a broken module must never stop the agent
        log("backup_worker.py could not be loaded: %s" % error)
        return None


class Config(object):
    def __init__(self):
        values = load_env_file(ENV_FILE)

        def get(key, default=""):
            return os.environ.get(key, values.get(key, default))

        self.api_url = get("SF_API_URL", "https://socfield.com").rstrip("/")
        self.node_token = get("SF_NODE_TOKEN")
        self.hmac_key = get("SF_HMAC_KEY")
        self.state_dir = get("SF_STATE_DIR", os.path.join(DATA_DIR, "state"))
        self.log_dir = get("SF_LOG_DIR", os.path.join(DATA_DIR, "logs"))
        self.allow_http = get("SF_ALLOW_INSECURE_HTTP", "0") == "1"
        self.interval = max(10, min(300, int(get("SF_INTERVAL", "30") or 30)))
        self.fim_interval = max(30, int(get("SF_FIM_INTERVAL", "300") or 300))
        windows_dir = norm(SYSTEM_ROOT)
        defaults = [
            windows_dir + "/System32/drivers/etc/hosts",
            windows_dir + "/System32/Tasks",
            windows_dir + "/System32/inetsrv/config/applicationHost.config",
            norm(os.path.join(PROGRAM_DATA, "Microsoft", "Windows", "Start Menu", "Programs", "StartUp")),
        ]
        # Prompt 43: web directories (C:\inetpub\wwwroot, C:\laragon\www, ...) are no longer hardcoded here. They come from the
        # dashboard (`fim_monitored_paths`, hot-reloaded when `fim_config_hash` changes); only these OS configuration files stay.
        self.fim_paths = split_list(get("SF_FIM_PATHS")) or [p for p in defaults if os.path.exists(p)]
        self.web_roots = split_list(get("SF_WEB_ROOTS"))
        self.fim_max_files = int(get("SF_FIM_MAX_FILES", "20000") or 20000)
        self.fim_max_bytes = int(get("SF_FIM_MAX_BYTES", str(10 * 1024 * 1024)) or 10485760)
        self.iis_log_dir = get("SF_IIS_LOG_DIR") or iis_log_directory()
        self.win_events = get("SF_WIN_EVENTS", "1") != "0"
        # Prompt 44: Host headers that are never reported as a rogue domain (comma separated), besides the workspace's websites.
        self.rogue_allow_hosts = set(h.strip().lower() for h in get("SF_ROGUE_ALLOW_HOSTS").split(",") if h.strip())
        # Active defense (opt-in).
        self.allow_enforce = get("SF_ALLOW_ENFORCE", "0") == "1"
        self.enforce_iis = get("SF_ENFORCE_IIS", "1") != "0"
        self.iis_proxy_mode = get("SF_IIS_PROXY_MODE", "0") == "1"
        self.iis_deny_sequences = [s.strip() for s in get("SF_IIS_DENY_SEQUENCES").split(",")
                                   if re.match(r"^/[A-Za-z0-9._~-]{1,64}$", s.strip())][:50]
        # Security Posture (Prompt 37): the scanner module ships next to this program; 1-Click Fix is opt-in (SF_ALLOW_AUTOFIX=1).
        # The agent runs as SYSTEM, so fixes (IIS request filtering, Remote Desktop registry values) run in-process after a re-scan.
        self.allow_autofix = get("SF_ALLOW_AUTOFIX", "0") == "1"
        # Prompt 45 (needs malware_scanner.py): scanner, quarantine, 1-Click Lock and the Runtime Webshell Process & Outbound Guard.
        self.scan_roots = split_list(get("SF_SCAN_ROOTS"))
        self.scan_hours = get("SF_SCAN_HOURS", "")   # "" = follow the plan's policy sent by the server; 0 = never automatic
        self.scan_max_seconds = int(get("SF_SCAN_MAX_SECONDS", str(3 * 3600)) or 10800)
        self.allow_quarantine = get("SF_ALLOW_QUARANTINE", "0") == "1"
        self.quarantine_dir = get("SF_QUARANTINE_DIR", os.path.join(self.state_dir, "quarantine"))
        self.allow_lock = get("SF_ALLOW_LOCK", "0") == "1"
        self.guard_mode = get("SF_GUARD", "monitor").strip().lower()      # off | monitor (report only)
        self.allow_guard = get("SF_ALLOW_GUARD", "0") == "1"              # monitor + TerminateProcess of web-spawned shells / downloaders
        self.guard_allow = [a.strip().lower() for a in get("SF_GUARD_ALLOW", "").split(",") if a.strip()][:32]
        self.guard_interval = max(2.0, min(60.0, float(get("SF_GUARD_INTERVAL", "5") or 5)))
        self.enforce_file = os.path.join(self.state_dir, "enforce.json")
        self.enforce_protect_ports = [int(p) for p in re.findall(r"\d{1,5}", get("SF_ENFORCE_PROTECT_PORTS", "3389,5985,5986,22"))
                                      if 0 < int(p) < 65536][:32]
        if 3389 not in self.enforce_protect_ports:
            self.enforce_protect_ports.append(3389)  # RDP is never closed by this agent
        self.safe_cidrs = [c.strip() for c in get("SF_ENFORCE_SAFE_CIDRS", "").split(",") if c.strip()][:64]
        # Prompt 54, Layer 4: a new firewall block is withdrawn unless the hub is reached within this many seconds (0 disables).
        self.deadman_seconds = max(0, min(60, int(get("SF_DEADMAN_SECONDS", "30") or 0)))
        self.proto = get("SF_PROTO", "auto").strip().lower()
        if self.proto not in ("auto", "1", "2"):
            self.proto = "auto"
        self.integrity_enforce = get("SF_INTEGRITY_ENFORCE", "0") == "1"
        self.manifest_file = get("SF_MANIFEST_FILE", os.path.join(PROGRAM_FILES, "SocField", "manifest.json"))
        self.auto_update = get("SF_AUTO_UPDATE", "1") != "0"
        self.update_dir = os.path.join(self.state_dir, "update")
        self.hostname = socket.gethostname()
        creds = load_credentials(self.state_dir)
        if creds:
            self.node_token = creds.get("node_token") or self.node_token
            self.hmac_key = creds.get("hmac_key") or self.hmac_key

    def url(self, path):
        return self.api_url + path


def credentials_path(state_dir):
    return os.path.join(state_dir, "credentials.json")


def load_credentials(state_dir):
    try:
        with open(credentials_path(state_dir), "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict) and re.match(r"^[a-f0-9]{64}$", str(data.get("hmac_key", ""))):
            return data
    except (OSError, ValueError):
        pass
    return None


def save_credentials(state_dir, node_token, hmac_key):
    os.makedirs(state_dir, exist_ok=True)
    path = credentials_path(state_dir)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump({"node_token": node_token, "hmac_key": hmac_key}, handle)
    os.replace(tmp, path)


# --------------------------------------------------------------------------------------------
# machine identity, integrity
# --------------------------------------------------------------------------------------------
class ApiError(Exception):
    def __init__(self, status, code, message, retry_after=0, server_time=None, extra=None):
        Exception.__init__(self, "%s %s: %s" % (status, code, message))
        self.status = status
        self.code = code
        self.retry_after = retry_after
        self.server_time = server_time
        self.extra = extra if isinstance(extra, dict) else {}


DORMANT_CODES = ("node_revoked", "subscription_expired", "node_over_quota", "paused_over_quota", "tenant_suspended",
                 "node_locked", "agent_upgrade_required")
DISARM_CODES = ("node_revoked", "subscription_expired", "node_over_quota", "paused_over_quota", "tenant_suspended")
BOOTSTRAP_NONCE = "0" * 32
CHALLENGE_MAX_AGE = 540


def machine_id():
    """HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid (regenerated by sysprep, so a cloned image gets its own)."""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            value = str(winreg.QueryValueEx(key, "MachineGuid")[0]).strip().lower()
        if re.match(r"^[0-9a-f-]{16,64}$", value):
            return value
    except (ImportError, OSError, ValueError):
        pass
    return ""


def machine_fingerprint():
    return hashlib.sha256(("sfmid1|" + machine_id()).encode("utf-8")).hexdigest()


def hardware_fingerprint():
    """Anti-abuse hint sent once at enrolment (ARCHITECTURE.md section 23.1): SHA-256 over the CPU architecture and the
    MAC address of the primary network adapter. It survives a regenerated MachineGuid, so one host cannot be enrolled
    again as a "new" machine on Free workspaces. Empty when only a random fallback address is available; the hub then
    relies on the machine id alone. No raw value ever leaves the host."""
    try:
        import uuid
        node = uuid.getnode()
    except (ImportError, OSError, ValueError):
        return ""
    if node == 0 or (node >> 40) & 1:      # the multicast bit marks the random address Python invents when it finds none
        return ""
    arch = os.environ.get("PROCESSOR_ARCHITECTURE", "").lower()
    return hashlib.sha256(("sfhw1|windows|%s|%012x" % (arch, node)).encode("utf-8")).hexdigest()


def program_sha256():
    digest = hashlib.sha256()
    with open(os.path.abspath(__file__), "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_local_manifest(config, sha256):
    """ok | no_manifest | local_mismatch. The manifest sits in %ProgramFiles%\\SocField (only administrators can write there)."""
    try:
        with open(config.manifest_file, "r", encoding="utf-8-sig") as handle:
            doc = handle.read(65536)
    except OSError:
        return "no_manifest"
    try:
        files = json.loads(doc)["files"]
        mine = os.path.abspath(__file__).lower()
        expected = next((v for k, v in files.items() if k.lower() == mine), None)
    except (ValueError, KeyError, TypeError, AttributeError):
        return "local_mismatch"
    return "ok" if isinstance(expected, str) and hmac.compare_digest(expected.lower(), sha256) else "local_mismatch"


def os_version():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            name = str(winreg.QueryValueEx(key, "ProductName")[0])
            try:
                build = str(winreg.QueryValueEx(key, "CurrentBuild")[0])
            except OSError:
                build = ""
        return ("%s (build %s)" % (name, build) if build else name)[:100]
    except (ImportError, OSError, ValueError):
        return "Windows"


# --------------------------------------------------------------------------------------------
# signed transport (protocol v2 with legacy fallback) - same wire format as the Linux agent
# --------------------------------------------------------------------------------------------
class Transport(object):
    def __init__(self, config):
        self.config = config
        self.skew = 0
        self.context = ssl.create_default_context()
        if not config.allow_http and not config.api_url.startswith("https://"):
            raise SystemExit("SF_API_URL must be https:// (set SF_ALLOW_INSECURE_HTTP=1 only for local testing)")
        self.proto = {"1": 1, "2": 2}.get(config.proto, 0)
        self.fingerprint = ""
        self.tag = ""
        self.seq = 0
        self.challenge = None
        self.bound = False
        self.manifest = None
        self._proto_path = os.path.join(config.state_dir, "proto.json")
        self._load_proto()

    def _load_proto(self):
        try:
            with open(self._proto_path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            if isinstance(data, dict) and data.get("node") == self.config.node_token:
                self.seq = max(0, int(data.get("seq", 0)))
                self.bound = bool(data.get("bound", False))
                nonce = data.get("nonce")
                if isinstance(nonce, str) and re.match(r"^[a-f0-9]{32,64}$", nonce):
                    self.challenge = {"nonce": nonce, "at": float(data.get("nonce_at", 0))}
        except (OSError, ValueError, TypeError):
            pass

    def _save_proto(self):
        data = {"node": self.config.node_token, "seq": self.seq, "bound": self.bound,
                "nonce": self.challenge["nonce"] if self.challenge else None,
                "nonce_at": self.challenge["at"] if self.challenge else 0}
        try:
            os.makedirs(self.config.state_dir, exist_ok=True)
            tmp = self._proto_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(data, handle, separators=(",", ":"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self._proto_path)
        except OSError as error:
            log("cannot save protocol state: %s" % error)

    def _ensure_identity(self):
        if not self.fingerprint:
            mid = machine_id()
            if not mid:
                raise SystemExit("cannot read HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid: protocol v2 needs it")
            self.fingerprint = hashlib.sha256(("sfmid1|" + mid).encode("utf-8")).hexdigest()
            self.tag = hashlib.sha256(self.fingerprint.encode("ascii")).hexdigest()[:32]

    def request_key(self):
        self._ensure_identity()
        return hmac.new(self.config.hmac_key.encode("ascii"), ("sfcr2-bind|" + self.fingerprint).encode("ascii"), hashlib.sha256).digest()

    def manifest_signature(self, version, sha256):
        return hmac.new(self.request_key(), ("sfmf1|windows|%s|%s" % (version, sha256)).encode("utf-8"), hashlib.sha256).hexdigest()

    def sign(self, method, path, body, timestamp, nonce):
        canonical = "\n".join([method, path, str(timestamp), nonce, hashlib.sha256(body).hexdigest()])
        return hmac.new(self.config.hmac_key.encode("ascii"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def sign_v2(self, method, path, body, timestamp, nonce, seq):
        self._ensure_identity()
        canonical = "\n".join(["sfcr2", method, path, str(timestamp), nonce, str(seq), self.tag, hashlib.sha256(body).hexdigest()])
        return hmac.new(self.request_key(), canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def post_signed(self, path, payload):
        if self.proto == 0:
            self._negotiate()
        if self.proto == 1:
            return self._post_legacy(path, payload)
        return self._post_v2(path, payload)

    def post_plain(self, path, payload):
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "socfield-win-agent/" + VERSION}
        return self._send(self.config.url(path), body, headers)

    def _post_legacy(self, path, payload):
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        timestamp = int(time.time()) + self.skew
        nonce = secrets.token_hex(16)
        headers = {
            "Content-Type": "application/json", "User-Agent": "socfield-win-agent/" + VERSION,
            "X-Node-Token": self.config.node_token, "X-Timestamp": str(timestamp), "X-Nonce": nonce,
            "X-Signature": self.sign("POST", path, body, timestamp, nonce),
        }
        return self._send(self.config.url(path), body, headers)

    def _negotiate(self):
        try:
            self._fetch_challenge()
            self.proto = 2
            log("agent protocol v2 (challenge-response, machine-bound key)")
        except ApiError as error:
            if error.status in (404, 405, 501) and self.config.proto == "auto":
                self.proto = 1
                log("hub does not offer protocol v2 (%s); using the legacy signed-request scheme" % error.code)
            else:
                raise

    def _challenge_fresh(self):
        return bool(self.challenge) and time.time() - self.challenge["at"] < CHALLENGE_MAX_AGE

    def _fetch_challenge(self):
        self._v2_request("/api/v1/nodes/challenge.php", {}, True)

    def _post_v2(self, path, payload):
        if not self._challenge_fresh():
            self._fetch_challenge()
        return self._v2_request(path, payload, False)

    def _v2_request(self, path, payload, bootstrap):
        self._ensure_identity()
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        timestamp = int(time.time()) + self.skew
        nonce = BOOTSTRAP_NONCE if bootstrap else self.challenge["nonce"]
        self.seq += 1  # spent and written down BEFORE the request leaves: a crash can skip numbers, never reuse one
        seq = self.seq
        if not bootstrap:
            self.challenge = None
        self._save_proto()
        headers = {
            "Content-Type": "application/json", "User-Agent": "socfield-win-agent/" + VERSION,
            "X-Node-Token": self.config.node_token, "X-Timestamp": str(timestamp),
            "X-SF-Nonce": nonce, "X-SF-Seq": str(seq), "X-SF-Machine": self.tag,
            "X-SF-Signature": self.sign_v2("POST", path, body, timestamp, nonce, seq),
        }
        if not self.bound:
            headers["X-SF-Bind"] = self.fingerprint
        try:
            reply = self._send(self.config.url(path), body, headers)
        except ApiError as error:
            self._learn_error(error)
            raise
        self.bound = True
        self._learn_reply(reply)
        return reply

    def _learn_reply(self, reply):
        if isinstance(reply, dict):
            challenge = reply.get("challenge")
            if isinstance(challenge, dict) and re.match(r"^[a-f0-9]{32,64}$", str(challenge.get("nonce", ""))):
                self.challenge = {"nonce": str(challenge["nonce"]), "at": time.time()}
            manifest = reply.get("manifest")
            if isinstance(manifest, dict):
                self.manifest = manifest
        self._save_proto()

    def _learn_error(self, error):
        extra = error.extra
        if isinstance(extra.get("challenge"), dict):
            self._learn_reply({"challenge": extra["challenge"]})
        elif error.status == 401 and error.code in ("challenge_required", "challenge_mismatch", "seq_replay", "seq_invalid"):
            self.challenge = None
        min_seq = extra.get("min_seq")
        if isinstance(min_seq, int) and not isinstance(min_seq, bool) and min_seq - 1 > self.seq:
            self.seq = min_seq - 1
        self._save_proto()

    def _send(self, url, body, headers):
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=20, context=self.context) as response:
                data = response.read(2 * 1024 * 1024)
                return json.loads(data.decode("utf-8")) if data else {}
        except urllib.error.HTTPError as error:
            raw = error.read(65536)
            code, message, server_time, err = "http_error", "", None, {}
            try:
                parsed = json.loads(raw.decode("utf-8"))
                err = parsed.get("error", {}) if isinstance(parsed, dict) else {}
                code = err.get("code", code)
                message = err.get("message", "")
                server_time = err.get("server_time")
            except (ValueError, AttributeError):
                pass
            retry = 0
            try:
                retry = int(error.headers.get("Retry-After", "0"))
            except (TypeError, ValueError):
                pass
            raise ApiError(error.code, code, message, retry, server_time, err)
        except (urllib.error.URLError, socket.timeout, ssl.SSLError, OSError) as error:
            raise ApiError(0, "network", str(error))


# --------------------------------------------------------------------------------------------
# telemetry (ctypes, no psutil)
# --------------------------------------------------------------------------------------------
class _FileTime(ctypes.Structure):
    _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]


class _MemoryStatus(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32), ("total_phys", ctypes.c_uint64),
                ("avail_phys", ctypes.c_uint64), ("total_page", ctypes.c_uint64), ("avail_page", ctypes.c_uint64),
                ("total_virtual", ctypes.c_uint64), ("avail_virtual", ctypes.c_uint64), ("avail_ext", ctypes.c_uint64)]


def _ticks(value):
    return (value.high << 32) | value.low


class Telemetry(object):
    def __init__(self):
        self._last_cpu = self._read_cpu()

    @staticmethod
    def _read_cpu():
        try:
            idle, kernel, user = _FileTime(), _FileTime(), _FileTime()
            if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
                return None
            return _ticks(kernel) + _ticks(user), _ticks(idle)  # kernel time includes idle time
        except (AttributeError, OSError):
            return None

    def snapshot(self):
        cpu = None
        now = self._read_cpu()
        if now and self._last_cpu:
            total, idle = now[0] - self._last_cpu[0], now[1] - self._last_cpu[1]
            if total > 0:
                cpu = round(max(0.0, 100.0 * (total - idle) / total), 1)
        self._last_cpu = now

        total_mb = used_mb = 0.0
        try:
            status = _MemoryStatus()
            status.length = ctypes.sizeof(_MemoryStatus)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                total_mb = status.total_phys / 1048576.0
                used_mb = max(0.0, (status.total_phys - status.avail_phys) / 1048576.0)
        except (AttributeError, OSError):
            pass

        disk_pct = 0.0
        try:
            free_to_caller, total, free = ctypes.c_uint64(), ctypes.c_uint64(), ctypes.c_uint64()
            drive = os.environ.get("SystemDrive", "C:") + "\\"
            if ctypes.windll.kernel32.GetDiskFreeSpaceExW(ctypes.c_wchar_p(drive), ctypes.byref(free_to_caller),
                                                          ctypes.byref(total), ctypes.byref(free)) and total.value:
                disk_pct = round(100.0 * (1 - float(free_to_caller.value) / total.value), 1)
        except (AttributeError, OSError):
            pass

        uptime = 0
        try:
            kernel32 = ctypes.windll.kernel32
            kernel32.GetTickCount64.restype = ctypes.c_uint64
            uptime = int(kernel32.GetTickCount64() // 1000)
        except (AttributeError, OSError):
            pass
        return {"cpu": cpu if cpu is not None else 0.0, "ram_used_mb": round(used_mb, 1), "ram_total_mb": round(total_mb, 1),
                "disk_used_pct": disk_pct, "load": [], "uptime_s": uptime}


# --------------------------------------------------------------------------------------------
# state
# --------------------------------------------------------------------------------------------
class State(object):
    def __init__(self, directory):
        self.directory = directory
        self.path = os.path.join(directory, "state.json")
        self.data = {"fim": {}, "fim_ready": False, "fim_scopes": [], "iis": {}, "iis_ready": False, "events": {}, "cmd_done": {}}
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                loaded = json.load(handle)
            if isinstance(loaded, dict):
                self.data.update(loaded)
        except (OSError, ValueError):
            pass

    def save(self):
        try:
            os.makedirs(self.directory, exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(self.data, handle, separators=(",", ":"))
            os.replace(tmp, self.path)
        except OSError as error:
            log("cannot save state: %s" % error)


# --------------------------------------------------------------------------------------------
# file integrity monitoring (directory hashing)
# --------------------------------------------------------------------------------------------
SKIP_DIRS = (".git", "node_modules", "cache", "vendor", "$recycle.bin", "system volume information")
EXEC_RE = re.compile(r"\.(php\d?|phtml|phar|pht|aspx?|ashx|asmx|jsp|cgi|pl|py|ps1|bat|cmd|vbs|dll|exe|htaccess|user\.ini|config)$", re.I)
SUSPICIOUS_CALLS = ("eval", "assert", "base64_decode", "gzinflate", "str_rot13", "shell_exec", "system", "passthru",
                    "exec", "proc_open", "popen", "create_function", "file_put_contents", "curl_exec", "FromBase64String",
                    "Process.Start", "WScript.Shell", "cmd.exe", "powershell")
SUSPICIOUS_CALL_RE = re.compile(r"(?<![\w$>:])(%s)\s*[(\"' ]" % "|".join(re.escape(c) for c in SUSPICIOUS_CALLS), re.I)
SUSPICIOUS_NAMES = ("FilesMan", "c99", "r57")


def is_reparse_point(path):
    try:
        return bool(os.lstat(path).st_file_attributes & 0x400)  # junctions / symlinks: never followed
    except (OSError, AttributeError):
        return False


def suspicious_indicators(path):
    found = []
    try:
        with open(path, "rb") as handle:
            data = handle.read(262144).decode("utf-8", "replace")
    except OSError:
        return found
    for match in SUSPICIOUS_CALL_RE.finditer(data):
        name = match.group(1).lower()
        if name not in found:
            found.append(name)
    for name in SUSPICIOUS_NAMES:
        if name in data and name not in found:
            found.append(name)
    return found[:12]


class Fim(object):
    """File integrity monitoring: same behaviour as the Linux agent (silent baseline, created / modified / deleted alerts)."""

    def __init__(self, config, state):
        self.config = config
        self.state = state
        self.next_run = 0.0
        self.dynamic = []
        self.config_hash = None   # fim_config_hash of the list in `dynamic` (echoed in every heartbeat); None = nothing synced yet
        self.rebaseline = []
        self.reports = []

    def due(self):
        return time.time() >= self.next_run

    def set_paths(self, paths):
        clean = []
        for entry in paths if isinstance(paths, list) else []:
            if not isinstance(entry, dict):
                continue
            path = safe_watch_path(entry.get("path"))
            if path is None:
                continue
            ext = [str(e).lower() for e in (entry.get("ext") or []) if isinstance(e, str) and re.match(r"^\.[a-z0-9_.]{1,24}$", e.lower())]
            exclude = [str(g) for g in (entry.get("exclude") or []) if isinstance(g, str) and len(g) <= 200][:20]
            clean.append({"path": path, "recursive": bool(entry.get("recursive", True)), "ext": ext, "exclude": exclude})
        if clean != self.dynamic:
            self.dynamic = clean
            self.next_run = 0.0

    def set_monitored(self, entries, digest):
        """Prompt 43 hot reload. `entries` is the server's fim_monitored_paths; nothing happens unless `digest` (fim_config_hash)
        differs from the one already applied, so the usual heartbeat is free. Returns True when the watch list was replaced."""
        if not isinstance(digest, str) or not re.match(r"^[0-9a-f]{64}$", digest) or digest == self.config_hash:
            return False
        clean = []
        for entry in entries if isinstance(entries, list) else []:
            if isinstance(entry, str):
                entry = {"path": entry}
            if not isinstance(entry, dict):
                continue
            path = safe_monitor_dir(entry.get("path"))
            if path is None:
                log("FIM: refusing monitored path %r (not allowed on this host)" % str(entry.get("path"))[:120])
                continue
            ext = [str(e).lower() for e in (entry.get("ext") or []) if isinstance(e, str) and re.match(r"^\.[a-z0-9_.]{1,24}$", e.lower())]
            exclude = [str(g) for g in (entry.get("exclude") or []) if isinstance(g, str) and len(g) <= 200][:20]
            clean.append({"path": path, "recursive": bool(entry.get("recursive", True)), "ext": ext, "exclude": exclude})
        previous = self.config_hash
        kept = [lower(c["path"]) for c in clean]
        removed = [spec["path"] for spec in self.dynamic if lower(spec["path"]) not in kept]
        self.dynamic = clean
        self.config_hash = digest
        # Files under a directory that is no longer watched must not linger in the baseline (and never raise "deleted" alerts).
        if removed:
            targets = [root for root, _spec in self._targets()]
            baseline = self.state.data["fim"]
            for path in list(baseline):
                if any(under(path, gone) for gone in removed) and not any(under(path, keep) for keep in targets):
                    del baseline[path]
        self.next_run = 0.0   # scan the new directories right away; they are baselined silently, not alerted
        log("FIM: watch list %s (%d directories, config %s)" % ("reloaded" if previous else "loaded", len(clean), digest[:12]))
        return True

    def request_rebaseline(self, scope):
        scope = "" if not scope else scope
        if scope not in self.rebaseline:
            self.rebaseline.append(scope)
        self.next_run = 0.0

    def forget(self, path):
        """A quarantined file leaves the baseline silently (no "deleted" alert)."""
        self.state.data["fim"].pop(norm(path), None)

    def remember(self, path):
        """A restored file re-enters the baseline with its current hash (no "created" alert)."""
        try:
            clean = norm(path)
            info = os.stat(clean)
            self.state.data["fim"][clean] = [self._hash(clean), info.st_size, info.st_mtime_ns]
        except OSError:
            pass

    def _targets(self):
        for root in list(self.config.fim_paths) + list(self.config.web_roots):
            yield root, None
        for spec in self.dynamic:
            yield spec["path"], spec

    @staticmethod
    def _wanted(path, root, spec):
        if spec is None:
            return True
        name = os.path.basename(path).lower()
        if spec["ext"] and not any(name.endswith(e) for e in spec["ext"]):
            return False
        relative = path[len(root):].lstrip("/") if lower(path).startswith(lower(root)) else path
        for pattern in spec["exclude"]:
            if fnmatch.fnmatch(path.lower(), pattern.lower()) or fnmatch.fnmatch(relative.lower(), pattern.lower()) \
                    or fnmatch.fnmatch(name, pattern.lower()):
                return False
        return True

    def _walk(self):
        seen = 0
        done = set()
        for root, spec in self._targets():
            if is_reparse_point(root):
                continue
            if os.path.isfile(root):
                key = lower(root)
                if key not in done:
                    done.add(key)
                    seen += 1
                    yield root
                continue
            recursive = True if spec is None else spec["recursive"]
            for base, dirs, files in os.walk(root, followlinks=False):
                dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS and not is_reparse_point(os.path.join(base, d))] if recursive else []
                for name in files:
                    path = norm(os.path.join(base, name))
                    key = lower(path)
                    if key in done or not self._wanted(path, root, spec):
                        continue
                    done.add(key)
                    seen += 1
                    if seen > self.config.fim_max_files:
                        log("FIM file limit reached (%d); raise SF_FIM_MAX_FILES to cover more" % self.config.fim_max_files)
                        return
                    yield path

    @staticmethod
    def _hash(path):
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()

    def scan(self):
        self.next_run = time.time() + self.config.fim_interval
        baseline = self.state.data["fim"]
        ready = bool(self.state.data.get("fim_ready"))
        known = set(self.state.data.get("fim_scopes") or [])
        scopes = [root for root, _spec in self._targets()]
        silent = [s for s in scopes if s not in known] if ready else []
        rebase = list(self.rebaseline)
        self.rebaseline = []
        silent.extend(rebase)
        quiet_all = "" in silent

        def is_silent(path):
            return quiet_all or any(under(path, scope) for scope in silent)

        current = {}
        alerts = []
        now = int(time.time())
        for path in self._walk():
            try:
                stat = os.stat(path)
                if stat.st_size > self.config.fim_max_bytes:
                    continue
                previous = baseline.get(path)
                if previous and previous[1] == stat.st_size and previous[2] == stat.st_mtime_ns:
                    current[path] = previous
                    continue
                digest = self._hash(path)
            except (OSError, PermissionError):
                continue
            current[path] = [digest, stat.st_size, stat.st_mtime_ns]
            if ready and not is_silent(path):
                if previous is None:
                    alerts.append(self._alert(path, "created", None, digest, stat, now, None))
                elif previous[0] != digest:
                    alerts.append(self._alert(path, "modified", previous[0], digest, stat, now, previous[1]))
        if ready:
            for path, previous in baseline.items():
                if path in current:
                    continue
                if not os.path.exists(path):
                    if not is_silent(path):
                        alerts.append({"path": path, "change": "deleted", "old_sha256": previous[0], "new_sha256": None,
                                       "old_size": previous[1], "occurred_at": now})
                else:
                    current[path] = previous
        self.state.data["fim"] = current
        self.state.data["fim_ready"] = True
        if not ready:
            self._report("initial", "", current)
        else:
            for scope in scopes:
                if scope not in known:
                    self._report("initial", scope, current)
            for scope in rebase:
                self._report("rebaseline", scope, current)
        self.state.data["fim_scopes"] = sorted(set(scopes))
        if alerts:
            log("FIM: %d change(s)" % len(alerts))
        return alerts

    def _report(self, reason, scope, current):
        digest = hashlib.sha256()
        count = 0
        for path in sorted(current):
            if under(path, scope):
                digest.update(("%s:%s\n" % (path, current[path][0])).encode("utf-8", "replace"))
                count += 1
        self.reports.append({"reason": reason, "scope": scope, "files": count, "tree_sha256": digest.hexdigest()})

    @staticmethod
    def _alert(path, change, old, new, stat, now, old_size):
        alert = {"path": path, "change": change, "old_sha256": old, "new_sha256": new,
                 "size": stat.st_size, "mtime": int(stat.st_mtime), "occurred_at": now}
        if old_size is not None:
            alert["old_size"] = old_size
        if EXEC_RE.search(path) and stat.st_size <= 262144:
            indicators = suspicious_indicators(path)
            if indicators:
                alert["indicators"] = indicators
        return alert

    def take_reports(self):
        reports, self.reports = self.reports[:10], self.reports[10:]
        return reports


# --------------------------------------------------------------------------------------------
# IIS W3C log tailing
# --------------------------------------------------------------------------------------------
W3C_DEFAULT_FIELDS = ("date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) "
                      "sc-status sc-substatus sc-win32-status time-taken").split()


class IisTailer(object):
    """Follows the newest u_ex*.log of every W3SVC<n> folder. Starts at the end of existing files; files created later are read from the top."""

    MAX_LINE = 8192

    def __init__(self, config, state):
        self.config = config
        self.state = state

    def _files(self):
        base = self.config.iis_log_dir
        found = []
        try:
            sites = [d for d in os.listdir(base) if d.upper().startswith("W3SVC") and os.path.isdir(os.path.join(base, d))]
        except OSError:
            return found
        for site in sites[:200]:
            folder = os.path.join(base, site)
            try:
                logs = [(os.path.getmtime(os.path.join(folder, n)), os.path.join(folder, n)) for n in os.listdir(folder) if n.lower().endswith(".log")]
            except OSError:
                continue
            logs.sort(reverse=True)
            found.extend(path for _mtime, path in logs[:2])  # today's and yesterday's (midnight rollover)
        return found

    def available(self):
        return bool(self._files())

    @staticmethod
    def _header_fields(path):
        try:
            with open(path, "rb") as handle:
                head = handle.read(16384).decode("utf-8", "replace")
        except OSError:
            return None
        fields = None
        for line in head.splitlines():
            if line.startswith("#Fields:"):
                fields = line[8:].split()
        return fields

    def read(self, max_lines=4000):
        """Returns [dict] records (field name -> value)."""
        known = self.state.data.setdefault("iis", {})
        first_run = not self.state.data.get("iis_ready")
        files = self._files()
        records = []
        for path in files:
            if len(records) >= max_lines:
                break
            try:
                stat = os.stat(path)
            except OSError:
                continue
            ident = "%d:%d" % (stat.st_dev, stat.st_ino)
            entry = known.get(path)
            if entry is None:
                entry = {"id": ident, "offset": stat.st_size if first_run else 0, "fields": self._header_fields(path) if first_run else None}
            elif entry["id"] != ident or stat.st_size < entry["offset"]:
                entry = {"id": ident, "offset": 0, "fields": None}
            try:
                with open(path, "rb") as handle:
                    handle.seek(entry["offset"])
                    while len(records) < max_lines:
                        raw = handle.readline(self.MAX_LINE)
                        if not raw:
                            break
                        if not raw.endswith(b"\n") and len(raw) < self.MAX_LINE:
                            break
                        entry["offset"] = handle.tell()
                        line = raw.decode("utf-8", "replace").rstrip("\r\n")
                        if line.startswith("#"):
                            if line.startswith("#Fields:"):
                                entry["fields"] = line[8:].split()
                            continue
                        fields = entry.get("fields") or W3C_DEFAULT_FIELDS
                        parts = line.split(" ")
                        if len(parts) == len(fields):
                            records.append(dict(zip(fields, parts)))
            except OSError as error:
                log("cannot read %s: %s" % (path, error))
            known[path] = entry
        wanted = set(files)
        for path in [p for p in known if p not in wanted]:
            del known[path]
        self.state.data["iis_ready"] = True
        return records


# --------------------------------------------------------------------------------------------
# Windows event log (wevtutil.exe)
# --------------------------------------------------------------------------------------------
EVENT_CHANNELS = (
    ("Security", (4625, 4624, 4720, 4728, 4732, 4756, 1102)),
    ("System", (7045,)),
)


def run_hidden(argv, timeout=60, env=None, stdin=None):
    proc = subprocess.run(argv, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, env=env,
                          creationflags=CREATE_NO_WINDOW)
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")


def parse_event_xml(text):
    """[{"id", "record", "at", "channel", "data": {name: text}}] from the concatenated <Event> documents wevtutil prints."""
    events = []
    try:
        root = ElementTree.fromstring("<Events>" + re.sub(r"^<\?xml[^>]*\?>", "", text.strip()) + "</Events>")
    except ElementTree.ParseError:
        return events
    for node in root:
        info = {"id": 0, "record": 0, "at": 0, "channel": "", "data": {}}
        for element in node.iter():
            tag = element.tag.split("}")[-1]
            if tag == "EventID" and (element.text or "").strip().isdigit():
                info["id"] = int(element.text.strip())
            elif tag == "EventRecordID" and (element.text or "").strip().isdigit():
                info["record"] = int(element.text.strip())
            elif tag == "Channel":
                info["channel"] = (element.text or "").strip()
            elif tag == "TimeCreated":
                stamp = element.attrib.get("SystemTime", "")
                match = re.match(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)", stamp)
                if match:
                    info["at"] = calendar.timegm(tuple(int(g) for g in match.groups()) + (0, 0, 0))
            elif tag == "Data" and element.attrib.get("Name"):
                info["data"][element.attrib["Name"]] = (element.text or "").strip()[:512]
            elif element.text and element.text.strip() and tag not in ("Provider", "Execution", "Security", "Correlation", "System", "EventData", "UserData"):
                info["data"].setdefault(tag, element.text.strip()[:512])
        events.append(info)
    return events


class EventTailer(object):
    """Reads new Security / System records through wevtutil, remembering the last EventRecordID per channel."""

    POLL_SECONDS = 60  # a query scans the log: once a minute is plenty for brute-force detection

    def __init__(self, config, state):
        self.config = config
        self.state = state
        self.exe = os.path.join(SYSTEM32, "wevtutil.exe")
        self.failed = {}
        self.next_poll = 0.0

    def available(self):
        return self.config.win_events and os.path.exists(self.exe)

    def _query(self, channel, xpath, count, newest_first):
        argv = [self.exe, "qe", channel, "/q:" + xpath, "/f:xml", "/c:%d" % count, "/rd:%s" % ("true" if newest_first else "false")]
        code, out, err = run_hidden(argv, timeout=60)
        if code != 0:
            raise OSError((err or out).strip()[:200] or "wevtutil exit %d" % code)
        return parse_event_xml(out)

    def read(self):
        if not self.available() or time.time() < self.next_poll:
            return []
        self.next_poll = time.time() + self.POLL_SECONDS
        marks = self.state.data.setdefault("events", {})
        out = []
        for channel, ids in EVENT_CHANNELS:
            try:
                last = marks.get(channel)
                if last is None:  # first run: start from "now", never replay history
                    newest = self._query(channel, "*", 1, True)
                    marks[channel] = max([e["record"] for e in newest] or [0])
                    self.failed.pop(channel, None)
                    continue
                filt = " or ".join("EventID=%d" % i for i in ids)
                xpath = "*[System[(%s) and (EventRecordID>%d)]]" % (filt, int(last))
                found = self._query(channel, xpath, 500, True)  # newest first: a storm keeps the most recent 500
                found.sort(key=lambda e: e["record"])
                out.extend(found)
                if found:
                    marks[channel] = max(int(last), found[-1]["record"])
                self.failed.pop(channel, None)
            except (OSError, subprocess.SubprocessError) as error:
                if self.failed.get(channel) != str(error):
                    self.failed[channel] = str(error)
                    log("cannot read the %s event log: %s" % (channel, error))
        return out


# --------------------------------------------------------------------------------------------
# detectors
# --------------------------------------------------------------------------------------------
SCANNER_UA = re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|acunetix|nessus|wpscan|dirbuster|gobuster|havij|netsparker", re.I)
PATH_RULES = [
    ("sqli", "high", re.compile(r"(?:union(?:%20|\+|\s)+select|information_schema|sleep\(\d|benchmark\(|waitfor(?:%20|\+|\s)+delay|xp_cmdshell|(?:%27|')(?:%20|\+|\s)*(?:or|and)(?:%20|\+|\s)+\d|--(?:%20|\+|\s)|/\*\*/)", re.I)),
    ("lfi", "high", re.compile(r"(?:\.\./|\.\.\\|%2e%2e(?:%2f|%5c|/)|/etc/passwd|win\.ini|boot\.ini|web\.config|php://(?:input|filter)|data://)", re.I)),
    ("rce", "high", re.compile(r"(?:;|%3b|\||&)\s*(?:cat|wget|curl|nc|bash|sh|cmd|powershell|whoami)\b|\$\(|`|%24%28|\bcmd=|\bexec=", re.I)),
    ("webshell", "high", re.compile(r"(?:c99|r57|wso|b374k|china ?chopper|webshell|shell)\.(?:php|asp|aspx|ashx|jsp)|[?&](?:cmd|c|exec)=.*(?:whoami|ipconfig|dir|id|uname)", re.I)),
    ("recon", "low", re.compile(
        r"(?:/\.env|/\.git/|/\.svn/|/\.hg/|/\.ds_store|/wp-login\.php|/xmlrpc\.php|/phpmyadmin|/pma/|/adminer|/\.aws/|"
        r"/\.ssh/|/id_rsa|/server-status|/actuator|/config\.json|/vendor/phpunit|/wp-config\.php|/phpinfo\.php|"
        r"/\.htpasswd|/\.npmrc|/\.docker|/docker-compose\.ya?ml|/web\.config|/trace\.axd|/elmah\.axd|/aspnet_client/|"
        r"\.(?:sql|bak|old|orig|swp|dump)(?:\?|$))", re.I)),
]
EXPOSED_RE = re.compile(
    r"(?:/\.env|/\.git/|/\.svn/|/\.hg/|/\.aws/|/\.ssh/|/id_rsa|/\.htpasswd|/\.npmrc|/docker-compose\.ya?ml|"
    r"/phpmyadmin|/adminer|/phpinfo\.php|/server-status|/actuator|/vendor/phpunit|/web\.config|/trace\.axd|/elmah\.axd|"
    r"\.(?:sql|bak|old|orig|swp|dump)(?:\?|$))", re.I)
HTTP_KEYS = ("requests", "s200", "s2xx", "s3xx", "s4xx", "s444", "s499", "s5xx")
PRIVILEGED_GROUP_SIDS = ("S-1-5-32-544", "S-1-5-32-555", "S-1-5-32-580")  # Administrators, Remote Desktop Users, Remote Management Users


def new_http_counters():
    return dict((key, 0) for key in HTTP_KEYS)


def count_http(counters, code):
    counters["requests"] += 1
    if code == 200:
        counters["s200"] += 1
    if 200 <= code < 300:
        counters["s2xx"] += 1
    elif 300 <= code < 400:
        counters["s3xx"] += 1
    elif 400 <= code < 500:
        counters["s4xx"] += 1
        if code == 444:
            counters["s444"] += 1
        elif code == 499:
            counters["s499"] += 1
    elif code >= 500:
        counters["s5xx"] += 1


def clean_ip(text):
    """A usable remote address from a log field, or None ('-', loopback, unspecified, garbage)."""
    value = (text or "").strip()
    if value.startswith("::ffff:") and "." in value:
        value = value[7:]
    if not value or value == "-" or len(value) > 45 or not re.match(r"^[0-9a-fA-F:.]+$", value):
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if address.is_loopback or address.is_unspecified:
        return None
    return str(address)


CVE_LITERAL_RE = re.compile(r"^[\x20-\x7e]{6,120}$")
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CVE_REV_RE = re.compile(r"^[a-f0-9]{16}$")


class CveRules(object):
    """CVE virtual patches (Prompt 40): plain-text signatures pushed by the hub for plans that include the CVE Shield.

    A rule is {"id": "CVE-...", "sev": "critical", "uri": [text...], "ua": [text...], "m": ["GET", ...]}. A request matches when any
    `uri` text is found (case-insensitive, raw or percent-decoded) in the request target, or any `ua` text in the User-Agent, and the
    method is listed (when `m` is not empty). There is no regular expression and nothing is executed: the hub only ever sends validated
    substrings, and this class re-checks them. The agent reports a `cve_exploit` event; blocking happens at the Cloudflare edge or in the web server.
    """

    MAX_RULES = 150

    def __init__(self, state):
        self.state = state
        self.rev = ""
        self.rules = []
        stored = state.data.get("cve")
        if isinstance(stored, dict):
            self.load(stored.get("rev"), stored.get("rules"))

    @staticmethod
    def _texts(value):
        out = []
        for item in value if isinstance(value, list) else []:
            if isinstance(item, str) and CVE_LITERAL_RE.match(item) and '"' not in item and "\\" not in item:
                out.append(item.lower())
        return out[:8]

    def load(self, rev, rules):
        clean = []
        for rule in rules if isinstance(rules, list) else []:
            if not isinstance(rule, dict) or not isinstance(rule.get("id"), str) or not CVE_ID_RE.match(rule["id"]):
                continue
            uri, agent = self._texts(rule.get("uri")), self._texts(rule.get("ua"))
            if not uri and not agent:
                continue
            methods = [m for m in (rule.get("m") if isinstance(rule.get("m"), list) else []) if m in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")]
            severity = rule.get("sev") if rule.get("sev") in ("low", "medium", "high", "critical") else "high"
            clean.append({"id": rule["id"], "sev": severity, "uri": uri, "ua": agent, "m": methods})
            if len(clean) >= self.MAX_RULES:
                break
        self.rules = clean
        self.rev = rev if isinstance(rev, str) and CVE_REV_RE.match(rev) else ""

    def update(self, config):
        """config.cve from the hub reply: {"rev": "...", "rules": [...]} (rules only when the revision changed)."""
        if not isinstance(config, dict) or not isinstance(config.get("rev"), str) or not CVE_REV_RE.match(config["rev"]):
            return
        if isinstance(config.get("rules"), list):
            self.load(config["rev"], config["rules"])
            self.state.data["cve"] = {"rev": self.rev, "rules": self.rules}
            self.state.save()
            log("CVE Shield: %d virtual patch rule(s) active (revision %s)" % (len(self.rules), self.rev))

    def match(self, method, uri, agent):
        if not self.rules:
            return []
        raw = uri.lower()
        decoded = urllib.parse.unquote(uri).lower()
        user_agent = agent.lower()
        hits = []
        for rule in self.rules:
            if rule["m"] and method.upper() not in rule["m"]:
                continue
            if any(t in raw or t in decoded for t in rule["uri"]) or any(t in user_agent for t in rule["ua"]):
                hits.append(rule)
                if len(hits) >= 3:
                    break
        return hits


ROGUE_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$")
HOSTS_REV_RE = re.compile(r"^[a-f0-9]{16}$")


def classify_host_header(raw):
    """Prompt 44: the Host header (IIS cs-host) of a request -> (host, kind).

    kind "direct-ip": no Host header, an empty one or an IPv4 / IPv6 literal (host is the label "direct-ip");
    kind "hostname":  a domain name, returned lowercase without port or trailing dot;
    kind "invalid":   anything else (host is "(invalid)"); the caller keeps the printable raw value for the analyst.
    """
    value = (raw or "").strip().lower()
    if value in ("", "-", "direct-ip"):
        return "direct-ip", "direct-ip"
    if value.startswith("["):
        bare = value[1:].split("]", 1)[0]
    elif value.count(":") > 1:
        bare = value                      # IPv6 literal without brackets
    else:
        bare = re.sub(r":\d{1,5}$", "", value)
    bare = bare.rstrip(".")
    try:
        ipaddress.ip_address(bare.split("%", 1)[0])
        return "direct-ip", "direct-ip"
    except ValueError:
        pass
    if ROGUE_HOSTNAME_RE.match(bare):
        return bare, "hostname"
    return "(invalid)", "invalid"


class RegisteredHosts(object):
    """The workspace's own hostnames, pushed by the hub (config.registered_hosts, keyed by revision) and kept in the state file,
    so a Host header that belongs to the tenant is never reported as a rogue domain (Prompt 44)."""

    MAX_HOSTS = 1000

    def __init__(self, state):
        self.state = state
        self.rev = ""
        self.hosts = set()
        stored = state.data.get("registered_hosts")
        if isinstance(stored, dict):
            self._load(stored.get("rev"), stored.get("hosts"))

    def _load(self, rev, hosts):
        if not isinstance(rev, str) or not HOSTS_REV_RE.match(rev) or not isinstance(hosts, list):
            return
        self.hosts = set(h.lower() for h in hosts[:self.MAX_HOSTS] if isinstance(h, str) and ROGUE_HOSTNAME_RE.match(h.lower()))
        self.rev = rev

    def update(self, config):
        """config.registered_hosts from the hub reply: {"rev": "...", "hosts": [...]} (hosts only when the revision changed)."""
        if not isinstance(config, dict) or not isinstance(config.get("rev"), str) or not HOSTS_REV_RE.match(config["rev"]):
            return
        if isinstance(config.get("hosts"), list):
            self._load(config["rev"], config["hosts"])
            self.state.data["registered_hosts"] = {"rev": self.rev, "hosts": sorted(self.hosts)}
            self.state.save()
            log("rogue host detection: %d registered hostname(s) known (revision %s)" % (len(self.hosts), self.rev))

    def contains(self, host):
        if not self.hosts or not host:
            return False
        bare = host[4:] if host.startswith("www.") else host
        return host in self.hosts or bare in self.hosts or ("www." + host) in self.hosts


class Detectors(object):
    def __init__(self, config):
        self.config = config
        self.registered = None   # RegisteredHosts, set by the Agent (Prompt 44)
        self.rogue_hits = collections.OrderedDict()   # (host, ip, method, path, status) -> hit, flushed once per cycle
        self.cve = None   # CveRules, set by the Agent (Prompt 40)
        self.failures = collections.defaultdict(collections.deque)
        self.escalated = {}
        self.requests = collections.defaultdict(collections.deque)
        self.http = new_http_counters()
        self.emitted = collections.deque()
        self.max_events_per_minute = 300
        self.trusted_proxies = [ipaddress.ip_network(n) for n in CLOUDFLARE_NETWORKS]

    def _allow(self):
        now = time.time()
        while self.emitted and self.emitted[0] < now - 60:
            self.emitted.popleft()
        if len(self.emitted) >= self.max_events_per_minute:
            return False
        self.emitted.append(now)
        return True

    def _once(self, kind, ip, ttl):
        now = time.time()
        if self.escalated.get((kind, ip), 0) > now - ttl:
            return False
        self.escalated[(kind, ip)] = now
        if len(self.escalated) > 5000:
            cutoff = now - 3600
            self.escalated = {k: v for k, v in self.escalated.items() if v > cutoff}
        return True

    def _is_proxy(self, address):
        return address.is_private or address.is_loopback or any(address.version == n.version and address in n for n in self.trusted_proxies)

    def client_ip(self, record):
        """c-ip, unless the request came through Cloudflare / a local proxy that logged the real client in a header."""
        ip = clean_ip(record.get("c-ip"))
        if ip is None:
            return None
        if not self._is_proxy(ipaddress.ip_address(ip)):
            return ip
        header = record.get("cs(CF-Connecting-IP)", "-")
        if header not in ("-", ""):
            candidate = clean_ip(header)
            if candidate:
                return candidate
        for name in ("cs(X-Forwarded-For)", "cs(X-Real-IP)"):
            value = record.get(name, "-")
            if value in ("-", ""):
                continue
            for part in reversed([p.strip().strip("[]") for p in re.split(r"[,+]", value) if p.strip()]):
                candidate = clean_ip(part)
                if candidate and not self._is_proxy(ipaddress.ip_address(candidate)):
                    return candidate
        return ip

    def _rogue_host(self, record, ip, method, stem, code, occurred, agent):
        """Prompt 44: Unmapped / Rogue Host detection on the IIS W3C log, aggregated per cycle by flush_rogue().

        A request whose Host header is missing, empty or an IP literal is a direct-ip hit; a Host that is a domain name the workspace
        does not own is a rogue domain. Hostnames are only judged once the hub has sent the workspace's hostnames (an agent that does
        not know them yet reports direct-ip hits only), and the log must record cs-host (it does by default).
        """
        raw = record.get("cs-host")
        if raw is None:
            raw = record.get("cs(Host)")
        if raw is None:
            return   # this site does not log the Host header: nothing to judge
        try:
            if ipaddress.ip_address(ip).is_loopback:
                return   # health checks and local tooling
        except ValueError:
            return
        host, kind = classify_host_header(raw)
        if kind != "direct-ip":
            if self.registered is None or not self.registered.hosts:
                return
            if host in self.config.rogue_allow_hosts or host == "localhost" or host == (self.config.hostname or "").lower() or self.registered.contains(host):
                return
        method = method if method in ("GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH") else ""
        path = re.sub(r"[^\x20-\x7e]", "?", stem if stem.startswith("/") else "/")[:180]
        key = (host, ip, method, path, code)
        hit = self.rogue_hits.get(key)
        if hit is not None:
            hit["count"] += 1
        elif len(self.rogue_hits) < 500:
            self.rogue_hits[key] = {"count": 1, "agent": agent[:180], "at": occurred, "kind": kind,
                                    "requested": re.sub(r"[^\x21-\x7e]", "?", raw.strip())[:120]}

    def flush_rogue(self, limit=30):
        events = []
        hits, self.rogue_hits = self.rogue_hits, collections.OrderedDict()
        for (host, ip, method, path, status), hit in hits.items():
            if len(events) >= limit:
                break
            event = {"occurred_at": hit["at"], "source": "iis", "category": "rogue_host", "event_type": "UNMAPPED_DOMAIN", "severity": "medium",
                     "action": "observed", "ip": ip, "path": path, "status_code": status, "user_agent": hit["agent"],
                     "details": {"count": hit["count"], "host": host, "host_kind": hit["kind"], "requested_host": hit["requested"]}}
            if hit["kind"] != "invalid":
                event["host"] = host
            if method:
                event["method"] = method
            events.append(event)
        return events

    def iis(self, record):
        """One W3C record -> HTTP counters and (rate-limited) attack events."""
        try:
            code = int(record.get("sc-status", "0"))
        except ValueError:
            return []
        ip = self.client_ip(record)
        if ip is None:
            return []
        method = record.get("cs-method", "")[:10]
        stem = record.get("cs-uri-stem", "/")
        query = record.get("cs-uri-query", "-")
        uri = stem + ("?" + query if query not in ("-", "") else "")
        agent = record.get("cs(User-Agent)", "-").replace("+", " ")
        now = int(time.time())
        try:
            occurred = calendar.timegm(time.strptime(record["date"] + " " + record["time"], "%Y-%m-%d %H:%M:%S"))
        except (KeyError, ValueError):
            occurred = now
        count_http(self.http, code)
        self._rogue_host(record, ip, method, stem, code, occurred, agent)

        events = []
        queue = self.requests[ip]
        queue.append(now)
        while queue and queue[0] < now - 60:
            queue.popleft()
        if len(self.requests) > 20000:
            self.requests = collections.defaultdict(collections.deque, {k: v for k, v in self.requests.items() if v and v[-1] >= now - 60})
        if len(queue) > 300 and self._once("flood", ip, 300):
            events.append({"occurred_at": occurred, "source": "iis", "category": "ddos", "severity": "medium",
                           "action": "observed", "ip": ip, "rule_id": "req-flood", "details": {"requests_last_minute": len(queue)}})
        try:
            decoded = urllib.parse.unquote(uri)
        except ValueError:
            decoded = uri
        category = severity = None
        for name, level, pattern in PATH_RULES:
            if pattern.search(uri) or pattern.search(decoded):
                category, severity = name, level
                break
        if category is None and SCANNER_UA.search(agent):
            category, severity = "recon", "low"
        if category is not None and self._allow():
            event = {"occurred_at": occurred, "source": "iis", "category": category, "severity": severity, "action": "observed",
                     "ip": ip, "method": method, "path": uri[:2048], "status_code": code, "user_agent": agent[:512]}
            host = record.get("cs-host") or record.get("cs(Host)")
            if host and host != "-":
                event["host"] = re.sub(r":\d{1,5}$", "", host.lower())[:253]
            if category == "recon" and code == 200 and (EXPOSED_RE.search(uri) or EXPOSED_RE.search(decoded)):
                event["severity"] = "high"
                event["details"] = {"exposed": True}
            events.append(event)
        if self.cve is not None and self.cve.rules:
            for rule in self.cve.match(method, uri, agent):
                if not self._once("cve:" + rule["id"], ip, 60) or not self._allow():
                    continue
                blocked = code in (403, 406, 429, 444)   # IIS / the edge already refused it
                event = {"occurred_at": occurred, "source": "iis", "category": "cve_exploit", "severity": rule["sev"],
                         "action": "blocked" if blocked else "observed", "ip": ip, "method": method, "path": uri[:2048],
                         "status_code": code, "user_agent": agent[:512], "rule_id": rule["id"],
                         "details": {"virtual_patch": True, "refused": blocked}}
                host = record.get("cs-host") or record.get("cs(Host)")
                if host and host != "-":
                    event["host"] = re.sub(r":\d{1,5}$", "", host.lower())[:253]
                events.append(event)
        return events

    def windows(self, ev):
        """One Windows event -> SocField events."""
        data, event_id, at = ev["data"], ev["id"], ev["at"] or int(time.time())
        now = int(time.time())
        if event_id == 4625:
            logon_type = data.get("LogonType", "")
            ip = clean_ip(data.get("IpAddress"))
            if logon_type not in ("3", "10") or ip is None:
                return []  # interactive / service failures on the console are not a remote attack
            user = data.get("TargetUserName", "")[:64]
            queue = self.failures[ip]
            queue.append(now)
            while queue and queue[0] < now - 60:
                queue.popleft()
            events = []
            if self._allow():
                events.append({"occurred_at": at, "source": "rdp", "category": "bruteforce", "severity": "low", "action": "observed",
                               "ip": ip, "windows_event_id": 4625, "details": {"user": user, "event": "failed_login", "logon_type": logon_type}})
            if len(queue) >= 10 and self._once("rdp_brute", ip, 600):
                events.append({"occurred_at": at, "source": "rdp", "category": "bruteforce", "severity": "high", "action": "observed",
                               "ip": ip, "rule_id": "rdp-burst", "windows_event_id": 4625,
                               "details": {"failures_last_minute": len(queue), "user": user, "logon_type": logon_type}})
            return events
        if event_id == 4624:
            ip = clean_ip(data.get("IpAddress"))
            if data.get("LogonType") != "10" or ip is None:
                return []
            user = data.get("TargetUserName", "")[:64]
            public = not ipaddress.ip_address(ip).is_private
            return [{"occurred_at": at, "source": "rdp", "category": "rdp_login",
                     "severity": "medium" if (user.lower() in ("administrator", "admin") or public) else "info",
                     "action": "observed", "ip": ip, "windows_event_id": 4624, "details": {"user": user, "method": "rdp"}}]
        if event_id == 4720:
            return [{"occurred_at": at, "source": "agent", "category": "account_created", "severity": "high", "action": "observed",
                     "windows_event_id": 4720, "details": {"account": data.get("TargetUserName", "")[:64], "by": data.get("SubjectUserName", "")[:64]}}]
        if event_id in (4728, 4732, 4756):
            if data.get("TargetSid", "") not in PRIVILEGED_GROUP_SIDS and not data.get("TargetSid", "").endswith(("-512", "-519", "-518")):
                return []
            return [{"occurred_at": at, "source": "agent", "category": "privilege_change", "severity": "high", "action": "observed",
                     "windows_event_id": event_id, "details": {"group": data.get("TargetUserName", "")[:64], "member": data.get("MemberName", "")[:128],
                                                               "by": data.get("SubjectUserName", "")[:64]}}]
        if event_id == 1102:
            return [{"occurred_at": at, "source": "agent", "category": "log_cleared", "severity": "critical", "action": "observed",
                     "windows_event_id": 1102, "details": {"by": data.get("SubjectUserName", "")[:64], "log": "Security"}}]
        if event_id == 7045:
            image = data.get("ImagePath", "")
            risky = bool(re.search(r"\\(?:temp|users\\[^\\]+\\appdata|programdata)\\|powershell|cmd(?:\.exe)?\s+/c|%comspec%|-enc", image, re.I))
            return [{"occurred_at": at, "source": "agent", "category": "service_installed", "severity": "high" if risky else "low",
                     "action": "observed", "windows_event_id": 7045,
                     "details": {"service": data.get("ServiceName", "")[:100], "image": image[:300]}}]
        return []

    def take_http(self):
        snapshot = dict(self.http)
        self.http = new_http_counters()
        return snapshot


# --------------------------------------------------------------------------------------------
# active defense: validation (shared rules with the Linux agent) + Windows Firewall / IIS application
# --------------------------------------------------------------------------------------------
ENFORCE_OPS = ("ban", "unban", "allow", "unallow")
ENFORCE_MAX_ENTRIES = 20000
ENFORCE_MIN_PREFIX = {4: 16, 6: 32}
FIREWALL_GROUP = "SocField Active Defense"
IPV4_TEXT = re.compile(r"^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$")
IPV6_TEXT = re.compile(r"^[0-9a-fA-F:]{2,39}$")
CLOUDFLARE_NETWORKS = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)
TAILSCALE_NETWORKS = ("100.64.0.0/10", "fd7a:115c:a1e0::/48")


def is_plain_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def normalise_address(address):
    if address.version == 6 and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def parse_target(ip, prefix):
    text = ip if isinstance(ip, str) else ""
    if not (IPV4_TEXT.match(text) or (IPV6_TEXT.match(text) and ":" in text)):
        return None, "invalid address"
    try:
        address = ipaddress.ip_address(text)
        prefix = int(prefix)
        network = ipaddress.ip_network("%s/%d" % (address, prefix), strict=False)
    except (ValueError, TypeError):
        return None, "invalid address"
    if network.network_address != address:
        return None, "host bits set"
    if prefix < ENFORCE_MIN_PREFIX[address.version]:
        return None, "network too large"
    if not (network.network_address.is_global and network.broadcast_address.is_global):
        return None, "not a public address"
    return network, None


def safelist_networks(config):
    networks = []
    for text in list(CLOUDFLARE_NETWORKS) + list(TAILSCALE_NETWORKS) + list(config.safe_cidrs):
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            continue
    return networks


def overlaps_networks(network, others):
    return any(other.version == network.version and network.overlaps(other) for other in others)


def local_addresses(config):
    """This machine's own addresses and the SocField hub's (best effort, no packets are sent to third parties)."""
    found = set()
    for family, probe in ((socket.AF_INET, ("192.0.2.1", 9)), (socket.AF_INET6, ("2001:db8::1", 9))):
        try:
            probe_socket = socket.socket(family, socket.SOCK_DGRAM)
            try:
                probe_socket.connect(probe)
                found.add(probe_socket.getsockname()[0])
            finally:
                probe_socket.close()
        except OSError:
            pass
    for host in (socket.gethostname(), urllib.parse.urlparse(config.api_url).hostname or ""):
        if not host:
            continue
        try:
            for info in socket.getaddrinfo(host, None):
                found.add(str(info[4][0]).split("%")[0])
        except (OSError, UnicodeError):
            pass
    addresses = set()
    for text in found:
        try:
            addresses.add(normalise_address(ipaddress.ip_address(text)))
        except ValueError:
            pass
    return addresses


def established_peers(ports):
    """Remote addresses connected right now to one of the protected local ports (RDP, WinRM...): the admin session that must survive."""
    peers = set()
    exe = os.path.join(SYSTEM32, "netstat.exe")
    for protocol in ("TCP", "TCPv6"):
        try:
            code, out, _err = run_hidden([exe, "-n", "-p", protocol], timeout=30)
        except (OSError, subprocess.SubprocessError):
            continue
        if code != 0:
            continue
        for line in out.splitlines():
            fields = line.split()
            if len(fields) < 4 or not fields[0].upper().startswith("TCP") or fields[3].upper() != "ESTABLISHED":
                continue
            try:
                local_port = int(fields[1].rsplit(":", 1)[1])
                remote = fields[2].rsplit(":", 1)[0].strip("[]").split("%")[0]
                if local_port in ports:
                    peers.add(normalise_address(ipaddress.ip_address(remote)))
            except (ValueError, IndexError):
                continue
    return peers


def overlaps(network, addresses):
    return any(address.version == network.version and address in network for address in addresses)


def port_ranges(excluded):
    """Every local port except the protected ones, as the 'a-b' ranges Windows Firewall expects."""
    ranges, start = [], 1
    for port in sorted(set(p for p in excluded if 0 < p < 65536)):
        if port > start:
            ranges.append("%d-%d" % (start, port - 1) if port - 1 > start else str(start))
        start = port + 1
    if start <= 65535:
        ranges.append("%d-65535" % start if start < 65535 else "65535")
    return ranges


ENFORCE_PS1 = r'''
$ErrorActionPreference = 'Stop'
$cfg = Get-Content -Raw -LiteralPath $env:SF_ENFORCE_FILE | ConvertFrom-Json
function Compare-Bytes($x, $y) { for ($i = 0; $i -lt $x.Length; $i++) { if ($x[$i] -lt $y[$i]) { return -1 }; if ($x[$i] -gt $y[$i]) { return 1 } }; return 0 }
function Get-Range([string]$cidr) {
  $p = $cidr.Split('/'); $b = [System.Net.IPAddress]::Parse($p[0]).GetAddressBytes(); $bits = [int]$p[1]
  $s = New-Object byte[] $b.Length; $e = New-Object byte[] $b.Length
  for ($i = 0; $i -lt $b.Length; $i++) {
    $n = [Math]::Max(0, [Math]::Min(8, $bits - 8 * $i)); $m = (0xFF -shl (8 - $n)) -band 0xFF
    $s[$i] = [byte]($b[$i] -band $m); $e[$i] = [byte](($b[$i] -bor ((-bnot $m) -band 0xFF)) -band 0xFF)
  }
  return ,@($s, $e)
}
function Test-Overlap([string]$a, [string]$b) {
  $ra = Get-Range $a; $rb = Get-Range $b
  if ($ra[0].Length -ne $rb[0].Length) { return $false }
  return ((Compare-Bytes $ra[0] $rb[1]) -le 0) -and ((Compare-Bytes $rb[0] $ra[1]) -le 0)
}
$safe = @($cfg.safe)
function Test-Allowed([string]$c) {
  if ($c -notmatch '^[0-9a-fA-F:.]{2,45}/[0-9]{1,3}$') { return $false }
  foreach ($s in $safe) { if (Test-Overlap $c $s) { return $false } }
  return $true
}
$result = [ordered]@{ ok = $true; firewall = 0; iis = 'skipped'; skipped = 0; error = $null }

# ---- Windows Firewall: inbound Block rules, every local port except the protected ones (RDP 3389 is always one of them) ----
$old = @(Get-NetFirewallRule -Group $cfg.group -ErrorAction SilentlyContinue)
$created = @(); $stamp = [DateTime]::UtcNow.ToString('yyyyMMddHHmmss'); $n = 0
try {
  foreach ($fam in @(@('v4', @($cfg.fw4)), @('v6', @($cfg.fw6)))) {
    $list = @($fam[1] | Where-Object { $_ })
    $ok = @(); foreach ($c in $list) { if (Test-Allowed $c) { $ok += $c } else { $result.skipped++ } }
    for ($i = 0; $i -lt $ok.Count; $i += 400) {
      $chunk = @($ok[$i..([Math]::Min($i + 399, $ok.Count - 1))]); $n++
      foreach ($proto in @('TCP', 'UDP')) {
        $name = 'SocField-Block-{0}-{1}-{2}-{3:D3}' -f $fam[0], $proto, $stamp, $n
        New-NetFirewallRule -Name $name -DisplayName ('SocField block {0} {1} #{2}' -f $fam[0], $proto, $n) -Group $cfg.group `
          -Direction Inbound -Action Block -Profile Any -Protocol $proto -LocalPort @($cfg.ports) -RemoteAddress $chunk -Enabled True | Out-Null
        $created += $name
      }
      $result.firewall += $chunk.Count
    }
  }
  if ($old.Count -gt 0) { $old | Remove-NetFirewallRule }
} catch {
  foreach ($name in $created) { Remove-NetFirewallRule -Name $name -ErrorAction SilentlyContinue }
  $result.ok = $false; $result.error = 'firewall: ' + $_.Exception.Message
}

# ---- IIS: IP restrictions (CIDR, IPv4) and optional request-filtering URL sequences; only entries this agent added are ever removed ----
if ($result.ok -and $cfg.iis.enabled) {
  try {
    Import-Module WebAdministration -ErrorAction Stop
    $apphost = 'MACHINE/WEBROOT/APPHOST'
    $ipf = 'system.webServer/security/ipSecurity'
    foreach ($e in @($cfg.iis.remove)) { Remove-WebConfigurationProperty -PSPath $apphost -Filter $ipf -Name '.' -AtElement @{ ipAddress = $e.ip } -ErrorAction SilentlyContinue }
    foreach ($e in @($cfg.iis.add)) {
      if (-not (Test-Allowed ('{0}/{1}' -f $e.ip, $e.prefix))) { $result.skipped++; continue }
      Add-WebConfigurationProperty -PSPath $apphost -Filter $ipf -Name '.' -Value @{ ipAddress = $e.ip; subnetMask = $e.mask; allowed = 'False' } -ErrorAction Stop
    }
    if ($cfg.iis.proxy -eq $true) { Set-WebConfigurationProperty -PSPath $apphost -Filter $ipf -Name 'enableProxyMode' -Value $true }
    $seq = 'system.webServer/security/requestFiltering/denyUrlSequences'
    foreach ($s in @($cfg.iis.seqRemove)) { Remove-WebConfigurationProperty -PSPath $apphost -Filter $seq -Name '.' -AtElement @{ sequence = $s } -ErrorAction SilentlyContinue }
    foreach ($s in @($cfg.iis.seqAdd)) { Add-WebConfigurationProperty -PSPath $apphost -Filter $seq -Name '.' -Value @{ sequence = $s } -ErrorAction SilentlyContinue }
    $result.iis = 'applied'
  } catch { $result.iis = 'unavailable: ' + $_.Exception.Message }
}
$result | ConvertTo-Json -Compress
'''


class Enforcer(object):
    """Agent side of active defense. Verifies every signed action, keeps the list in enforce.json and applies it to Windows Firewall / IIS."""
    MAX_IAT_SKEW = 900
    RESYNC_SECONDS = 1800

    def __init__(self, config, state, transport):
        self.config = config
        self.state = state
        self.transport = transport
        match = re.match(r"^sfn_(\d+)$", config.node_token or "")
        self.node_id = int(match.group(1)) if match else 0
        self.powershell = os.path.join(SYSTEM32, "WindowsPowerShell", "v1.0", "powershell.exe")
        self.protected = None
        self.safelist = None
        self.loaded = False
        self.seq = 0
        self.entries = {}
        self.last_apply = 0.0
        self.last_error = ""
        self._peers_cache = (0.0, set())

    def _peers(self):
        """Admin sessions connected right now (netstat is not run once per action)."""
        if time.time() - self._peers_cache[0] > 10:
            self._peers_cache = (time.time(), established_peers(self.config.enforce_protect_ports))
        return self._peers_cache[1]

    def available(self):
        return bool(self.config.allow_enforce and self.node_id and os.path.exists(self.powershell))

    def _now(self):
        return int(time.time()) + self.transport.skew

    def _protected(self):
        if self.protected is None:
            self.protected = local_addresses(self.config)
        return self.protected

    def _safelist(self):
        if self.safelist is None:
            self.safelist = safelist_networks(self.config)
        return self.safelist

    def _load(self):
        if self.loaded:
            return
        self.loaded = True
        self.entries = {}
        try:
            with open(self.config.enforce_file, "r", encoding="utf-8") as handle:
                doc = json.load(handle)
            self.seq = int(doc.get("seq", 0))
            for item in doc.get("entries", []):
                self.entries[(str(item["list"]), str(item["net"]))] = {"id": int(item.get("id", 0)), "expires": int(item.get("expires", 0))}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            pass

    def _save(self):
        rows = [{"list": kind, "net": net, "expires": value["expires"], "id": value["id"]} for (kind, net), value in sorted(self.entries.items())]
        doc = {"v": 1, "node": self.node_id, "seq": self.seq, "written": int(time.time()), "entries": rows}
        os.makedirs(self.config.state_dir, exist_ok=True)
        tmp = self.config.enforce_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(doc, handle, separators=(",", ":"))
        os.replace(tmp, self.config.enforce_file)

    def verify(self, action):
        for field in ("id", "nid", "expires", "iat", "prefix"):
            if not is_plain_int(action.get(field)):
                return None, None, "malformed action"
        op, ip, sig = action.get("op"), action.get("ip"), action.get("sig")
        if op not in ENFORCE_OPS or not isinstance(ip, str) or not isinstance(sig, str):
            return None, None, "malformed action"
        if action["nid"] != self.node_id:
            return None, None, "action is for another node"
        canonical = "sfd1|%d|%d|%s|%s/%d|%d|%d" % (action["nid"], action["id"], op, ip, action["prefix"], action["expires"], action["iat"])
        expected = hmac.new(self.config.hmac_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig.lower()):
            return None, None, "bad signature"
        now = self._now()
        if abs(now - action["iat"]) > self.MAX_IAT_SKEW:
            return None, None, "stale action"
        network, error = parse_target(ip, action["prefix"])
        if network is None:
            return None, None, error
        if op in ("ban", "allow") and action["expires"] != 0 and action["expires"] <= now:
            return None, None, "entry already expired"
        if op == "ban" and overlaps(network, self._protected()):
            return None, None, "refused: covers this server or the SocField API"
        if op == "ban" and overlaps(network, self._peers()):
            return None, None, "refused: covers an address connected to RDP / WinRM right now"
        if op == "ban" and overlaps_networks(network, self._safelist()):
            return None, None, "refused: covers a protected network (Cloudflare, Tailscale or SF_ENFORCE_SAFE_CIDRS)"
        return op, network, None

    def handle(self, actions):
        results = []
        valid = [a for a in actions[:200] if isinstance(a, dict) and is_plain_int(a.get("id"))]
        if not self.available():
            return [{"id": a["id"], "ok": False, "error": "enforcement is not enabled on this agent"} for a in valid]
        self._load()
        now = self._now()
        staged = []
        fresh = {}   # new block networks -> action id: guarded by the dead-man's switch (Prompt 54, Layer 4)
        reverted = self.state.data.get("deadman_reverted") if isinstance(self.state.data.get("deadman_reverted"), dict) else {}
        changed = False
        for action in valid:
            op, network, error = self.verify(action)
            if error is not None:
                results.append({"id": action["id"], "ok": False, "error": error})
                continue
            key = ("block" if op in ("ban", "unban") else "allow", str(network))
            if op in ("ban", "allow"):
                held = reverted.get(str(network))
                if op == "ban" and isinstance(held, dict) and held.get("id") == action["id"] and int(held.get("until", 0)) > time.time():
                    results.append({"id": action["id"], "ok": False, "error": deadman_message(self.config)})
                    continue
                if key not in self.entries and len(self.entries) >= ENFORCE_MAX_ENTRIES:
                    results.append({"id": action["id"], "ok": False, "error": "too many active entries"})
                    continue
                value = {"id": action["id"], "expires": action["expires"]}
                if self.entries.get(key) != value:
                    if op == "ban" and key not in self.entries:
                        fresh[str(network)] = action["id"]
                    self.entries[key] = value
                    changed = True
            elif self.entries.pop(key, None) is not None:
                changed = True
            staged.append(action["id"])
        for key in [k for k, v in self.entries.items() if 0 < v["expires"] <= now]:
            del self.entries[key]
            changed = True
        if changed or staged:
            snapshot = self._snapshot() if fresh and self.config.deadman_seconds > 0 else None
            self.seq += 1
            try:
                self._save()
            except OSError as error:
                self.loaded = False
                results.extend({"id": aid, "ok": False, "error": ("cannot write enforce state: %s" % error)[:200]} for aid in staged)
                return results
            ok, message = self.apply()
            armed = set(fresh.values()) if ok and snapshot is not None else set()
            if armed:
                pending = self.state.data.setdefault("deadman_pending", {})
                for net, aid in fresh.items():
                    pending[str(aid)] = {"net": net, "armed": time.time(), "snapshot": snapshot}
                log("dead-man's switch armed for %d new block(s): kept only if the hub is reached within %d s" % (len(armed), self.config.deadman_seconds))
            results.extend({"id": aid, "ok": True} if ok else {"id": aid, "ok": False, "error": message[:300]} for aid in staged if aid not in armed)
        return results

    def _snapshot(self):
        """Layer 1: enforce.json as it is before this change -> <state dir>/backup/safe-deploy/enforce.json.bak_<timestamp> + SHA-256."""
        try:
            with open(self.config.enforce_file, "rb") as handle:
                data = handle.read(8 * 1024 * 1024)
        except OSError:
            data = b'{"v":1,"seq":0,"entries":[]}'
        directory = os.path.join(self.config.state_dir, "backup", "safe-deploy")
        path = os.path.join(directory, "enforce.json.bak_%d" % int(time.time() * 1000))
        try:
            os.makedirs(directory, exist_ok=True)
            with open(path, "wb") as handle:
                handle.write(data)
            for old in sorted(n for n in os.listdir(directory) if n.startswith("enforce.json.bak_"))[:-10]:
                os.remove(os.path.join(directory, old))
        except OSError as error:
            log("cannot write the firewall snapshot: %s" % error)
            return None
        return {"file": path, "sha256": hashlib.sha256(data).hexdigest()}

    def confirm_hub(self, exchange_started):
        """An exchange with the hub that began after a block was armed succeeded: the block stays (its result is reported now)."""
        pending = self.state.data.get("deadman_pending")
        if not pending:
            return []
        results = []
        for sid, info in list(pending.items()):
            if isinstance(info, dict) and float(info.get("armed", 0)) < exchange_started:
                pending.pop(sid, None)
                results.append({"id": int(sid), "ok": True})
        return results

    def deadman_expired(self):
        pending = self.state.data.get("deadman_pending") or {}
        limit = time.time() - self.config.deadman_seconds
        return [sid for sid, info in pending.items() if not isinstance(info, dict) or float(info.get("armed", 0)) <= limit]

    def wake_for_deadman(self):
        """True once per arming (send at once) and once when the window ends (revert): never a busy loop."""
        pending = self.state.data.get("deadman_pending") or {}
        if not pending:
            return False
        newest = max((float(i.get("armed", 0)) for i in pending.values() if isinstance(i, dict)), default=0.0)
        marker = (newest, bool(self.deadman_expired()))
        if marker == getattr(self, "_deadman_woken", None):
            return False
        self._deadman_woken = marker
        return True

    def deadman_revert(self):
        """Layer 4: withdraw exactly the blocks whose window ended without a hub exchange; report them as rolled back."""
        expired = self.deadman_expired()
        if not expired:
            return []
        self._load()
        pending = self.state.data.setdefault("deadman_pending", {})
        held = self.state.data.setdefault("deadman_reverted", {})
        now = time.time()
        for net in [n for n, v in held.items() if not isinstance(v, dict) or float(v.get("until", 0)) <= now]:
            held.pop(net, None)
        results = []
        for sid in expired:
            info = pending.pop(sid, None) or {}
            net = str(info.get("net", ""))
            entry = self.entries.get(("block", net))
            if entry is not None and str(entry.get("id")) == sid:
                del self.entries[("block", net)]
            held[net] = {"id": int(sid), "until": int(now + DEADMAN_REVERT_HOLD)}
            results.append({"id": int(sid), "ok": False, "error": deadman_message(self.config)})
        self.seq += 1
        try:
            self._save()
        except OSError as error:
            log("cannot write enforce state: %s" % error)
        ok, message = self.apply()
        log("dead-man's switch: no hub exchange within %d s, %d new block(s) withdrawn%s" % (
            self.config.deadman_seconds, len(results), "" if ok else " (re-apply failed: %s)" % message))
        return results

    def tick(self):
        """Expire entries and re-apply now and then (a firewall reset or a GPO refresh must not leave the host unprotected).
        Returns defense results produced here (blocks withdrawn by the dead-man's switch)."""
        if not self.available():
            return []
        results = self.deadman_revert()
        self._load()
        now = self._now()
        expired = [k for k, v in self.entries.items() if 0 < v["expires"] <= now]
        for key in expired:
            del self.entries[key]
        if expired:
            self.seq += 1
            try:
                self._save()
            except OSError as error:
                log("cannot write enforce state: %s" % error)
        if expired or (self.entries and time.time() - self.last_apply > self.RESYNC_SECONDS):
            ok, message = self.apply()
            if not ok:
                log("defense re-apply failed: %s" % message)
        return results

    def disarm(self):
        """Subscription ended / node revoked: withdraw every rule this agent created."""
        self._load()
        count = len(self.entries)
        self.entries = {}
        self.state.data.pop("deadman_pending", None)
        self.seq += 1
        try:
            self._save()
        except OSError as error:
            log("cannot clear the enforce state: %s" % error)
        ok, message = self.apply(force=True)
        log("active defense disarmed: %d entries withdrawn%s" % (count, "" if ok else " (%s)" % message))
        return ok

    def _effective(self):
        """(ban networks minus allow-list entries, minus anything protected right now)."""
        # enforce.json is re-validated like a fresh action (public, bounded size, masked): it is the only input of the
        # firewall script, and a corrupt or edited file must neither crash the agent nor widen a block.
        bans, allows = [], []
        for (kind, net) in self.entries:
            address, slash, prefix = str(net).partition("/")
            if kind not in ("block", "allow") or not slash or not prefix.isdigit() or len(prefix) > 3:
                continue
            network, error = parse_target(address, int(prefix))
            if network is not None:
                (bans if kind == "block" else allows).append(network)
        guard = list(self._safelist())
        self._peers_cache = (0.0, set())  # always look at the live sessions before touching the firewall
        for address in set(self._protected()) | self._peers():
            guard.append(ipaddress.ip_network("%s/%d" % (address, 32 if address.version == 4 else 128)))
        result = []
        for ban in bans:
            pieces = [ban]
            for allow in allows:
                next_pieces = []
                for piece in pieces:
                    if piece.version != allow.version or not piece.overlaps(allow):
                        next_pieces.append(piece)
                    elif piece.supernet_of(allow) and piece != allow:
                        next_pieces.extend(list(piece.address_exclude(allow))[:256])
                pieces = next_pieces
            for piece in pieces:
                if not overlaps_networks(piece, guard):
                    result.append(piece)
        return result[:ENFORCE_MAX_ENTRIES]

    def apply(self, force=False):
        """Writes the effective lists to a JSON file and runs the fixed PowerShell script. Returns (ok, message)."""
        if not os.path.exists(self.powershell):
            return False, "powershell.exe not found"
        networks = self._effective()
        v4 = sorted(str(n) for n in networks if n.version == 4)
        v6 = sorted(str(n) for n in networks if n.version == 6)
        iis_state = self.state.data.setdefault("iis_applied", {})
        want_ips = [n for n in networks if n.version == 4] if self.config.enforce_iis else []
        want = dict((str(n.network_address) + "/" + str(n.netmask), n) for n in want_ips)
        have = dict(iis_state.get("ips", {}))
        seq_want = list(self.config.iis_deny_sequences) if (self.config.enforce_iis and self.entries) else []
        doc = {
            "group": FIREWALL_GROUP, "fw4": v4, "fw6": v6, "ports": port_ranges(self.config.enforce_protect_ports),
            "safe": [str(n) for n in self._safelist()],
            "iis": {
                "enabled": bool(self.config.enforce_iis and (want or have or seq_want or iis_state.get("seq"))),
                "proxy": bool(self.config.iis_proxy_mode and want),
                "add": [{"ip": str(n.network_address), "mask": str(n.netmask), "prefix": n.prefixlen} for key, n in want.items() if key not in have],
                "remove": [{"ip": key.split("/")[0], "mask": key.split("/")[1]} for key in have if key not in want],
                "seqAdd": [s for s in seq_want if s not in iis_state.get("seq", [])],
                "seqRemove": [s for s in iis_state.get("seq", []) if s not in seq_want],
            },
        }
        try:
            os.makedirs(self.config.state_dir, exist_ok=True)
            apply_file = os.path.join(self.config.state_dir, "enforce-apply.json")
            script_file = os.path.join(self.config.state_dir, "enforce-apply.ps1")
            with open(apply_file, "w", encoding="utf-8") as handle:
                json.dump(doc, handle, separators=(",", ":"))
            with open(script_file, "w", encoding="utf-8-sig") as handle:
                handle.write(ENFORCE_PS1)
            env = dict((k, v) for k, v in os.environ.items() if not k.startswith("SF_"))
            env["SF_ENFORCE_FILE"] = apply_file
            code, out, err = run_hidden([self.powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script_file],
                                        timeout=180, env=env)
        except (OSError, subprocess.SubprocessError) as error:
            self.last_error = str(error)
            return False, "cannot run PowerShell: %s" % error
        self.last_apply = time.time()
        report = None
        for line in reversed(out.strip().splitlines()):
            try:
                report = json.loads(line)
                break
            except ValueError:
                continue
        if code != 0 or not isinstance(report, dict) or report.get("ok") is not True:
            self.last_error = str((report or {}).get("error") or err or out or "exit %d" % code).strip()[:300]
            return False, self.last_error
        if str(report.get("iis", "")).startswith("unavailable"):
            if self.last_error != report["iis"]:
                self.last_error = report["iis"]
                log("IIS IP restrictions %s (the Windows Firewall rules are active)" % report["iis"])
        elif report.get("iis") == "applied":
            iis_state["ips"] = dict((key, True) for key in want)
            iis_state["seq"] = seq_want
        log("defense applied: %d firewall networks, IIS %s, %d skipped" % (report.get("firewall", 0), report.get("iis"), report.get("skipped", 0)))
        return True, ""

    def summary(self):
        self._load()
        return {"enabled": self.config.allow_enforce, "powershell": os.path.exists(self.powershell), "entries": len(self.entries),
                "node_id": self.node_id, "protected_ports": self.config.enforce_protect_ports,
                "iis_proxy_mode": self.config.iis_proxy_mode, "iis_enforcement": self.config.enforce_iis}


# --------------------------------------------------------------------------------------------
# Prompt 54: "Apply Block Now" with the 4-Layer Anti-Crash Server Protection (IIS)
#   Layer 1  snapshot applicationHost.config before the first change: applicationHost.config.bak_<timestamp> + SHA-256
#   Layer 2  validation (the file still parses as XML, appcmd still reads the section) and anti-lockout for an IP rule
#   Layer 3  health probe of the website within 3 s of the change; 500 / 502 / 503 / no answer restores the snapshot
#   Layer 4  dead-man's switch on new Windows Firewall blocks (Enforcer.deadman_revert)
# The hub never sends rule text: block_apply names a threat key and the sequences come from SAFE_DEPLOY_THREATS (the same
# catalogue as agent/socfield-agent.py and frontend/src/data/threatGlossary.ts). Every program runs from a fixed argument list.
# --------------------------------------------------------------------------------------------
SAFE_DEPLOY_THREATS = {
    "nemesiis_iis": {"uri": r"(?:~[0-9]|::\$data|%3a%3a%24data)", "iis_url": ["~1", "::$DATA"]},
    "php2shell": {"uri": r"(?:php://(?:input|filter)|allow_url_include|auto_prepend_file|eval-stdin\.php)",
                  "iis_url": ["eval-stdin.php"], "iis_query": ["allow_url_include", "auto_prepend_file", "php://input"]},
    "env_ide_leak": {"uri": r"/\.(?:env|git|svn|hg|idea|vscode|ds_store|htpasswd|aws|docker)",
                     "iis_url": ["/.env", "/.git", "/.svn", "/.idea", "/.vscode"]},
    "l7_flood": {"limit": "flood"},
    "wp_login_brute": {"limit": "wplogin"},
    "wp_api_enum": {"uri": r"(?:/wp-json/wp/v2/users|[?&]author=[0-9]+|/xmlrpc\.php)", "iis_url": ["/wp-json/wp/v2/users", "/xmlrpc.php"]},
    "sqli": {"uri": r"(?:union(?:%20|\+|%0a|/\*\*/)+(?:all(?:%20|\+)+)?select|information_schema|benchmark\(|sleep\([0-9])"},
    "xss": {"uri": r"(?:<script|%3cscript|javascript:|onerror=)"},
    "path_traversal": {"uri": r"(?:\.\./|%2e%2e(?:%2f|/)|\.\.%2f|%252e%252e)", "iis_query": ["../"]},
    "lfi_rfi": {"uri": r"(?:/etc/passwd|/proc/self/environ|win\.ini|php://filter)", "iis_query": ["/etc/passwd", "win.ini", "php://filter"]},
    "framework_debug": {"uri": r"(?:/_profiler|/_ignition|/telescope|/actuator|/debug/pprof|/phpinfo\.php|/server-status)",
                        "iis_url": ["/_profiler", "/_ignition", "/telescope", "/actuator", "/phpinfo.php", "/elmah.axd", "/trace.axd"]},
    "nextjs_middleware": {"header": "x_middleware_subrequest"},
    "scanner_fuzzer": {"ua": r"(?:sqlmap|nikto|nuclei|masscan|zgrab|wpscan|dirbuster|gobuster|ffuf|feroxbuster|acunetix)"},
    "graphql_scan": {"uri": r"(?:__schema|__type|/graphiql)"},
    "webshell_upload": {"uri": r"/(?:wp-content/)?uploads/.*\.(?:php[0-9s]?|phtml|phar)"},
    "log4shell": {"uri": r"(?:\$\{jndi:|%24%7bjndi)", "ua": r"\$\{jndi:", "iis_query": ["${jndi:"]},
    "spring4shell": {"uri": r"class\.module\.classloader", "iis_query": ["class.module.classLoader"]},
    "cgi_probe": {"uri": r"/cgi-bin/.*\.(?:sh|cgi|pl)", "iis_url": ["/cgi-bin/"]},
    "backup_dump": {"uri": r"/(?:backup|db|dump|database|site)\.(?:sql|zip|tar\.gz|tgz|bak)$",
                    "iis_url": ["/backup.sql", "/db.sql", "/dump.sql", "/database.sql", "/backup.zip"]},
    "ssh_bruteforce": {"firewall_only": True},
    "rdp_bruteforce": {"firewall_only": True},
}
SAFE_DEPLOY_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
SAFE_DEPLOY_BAD_STATUS = (500, 502, 503)
SAFE_DEPLOY_PROBE_WINDOW = 3.0
SAFE_DEPLOY_IIS_SECTION = "system.webServer/security/requestFiltering"
SAFE_DEPLOY_IIS_SEQ_RE = re.compile(r"^[^'\[\]\"<>&\x00-\x1f]{1,100}$")   # appcmd quotes the value with '...' inside [...]
DEADMAN_REVERT_HOLD = 86400      # a reverted block stays out for this long unless the hub sends a new action for it


def deadman_message(config):
    return ("reverted by the dead-man's switch: the agent did not reach the SocField hub within %d s of applying the block"
            % (config.deadman_seconds or 30))


def sd_stage(stages, layer, stage, ok, detail):
    stages.append({"layer": layer, "stage": stage, "ok": bool(ok), "detail": str(detail)[:240], "at": int(time.time())})


def sd_run(argv, timeout=60):
    """(exit code, stdout + stderr) of a fixed argument list, no shell, no window."""
    try:
        code, out, err = run_hidden(argv, timeout=timeout)
        return code, (out or "") + (err or "")
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return 127, str(error)


class Snapshot(object):
    """Layer 1: copies of the files a deployment touches (<name>.bak_<timestamp>, SHA-256), restored byte for byte."""
    MAX_BYTES = 8 * 1024 * 1024

    def __init__(self, directory):
        self.directory = directory
        self.items = []

    def take(self, path):
        if any(item["path"] == path for item in self.items):
            return
        if not os.path.isfile(path):
            raise RuntimeError("refusing to snapshot %s: not a regular file" % path)
        with open(path, "rb") as handle:
            data = handle.read(self.MAX_BYTES + 1)
        if len(data) > self.MAX_BYTES:
            raise RuntimeError("refusing to snapshot %s: larger than 8 MB" % path)
        os.makedirs(self.directory, exist_ok=True)
        backup = os.path.join(self.directory, "%s.bak_%d" % (os.path.basename(path), int(time.time() * 1000)))
        with open(backup, "xb") as handle:
            handle.write(data)
        prefix = os.path.basename(path) + ".bak_"
        for old in sorted(n for n in os.listdir(self.directory) if n.startswith(prefix))[:-10]:
            try:
                os.remove(os.path.join(self.directory, old))
            except OSError:
                pass
        self.items.append({"path": path, "backup": backup, "sha256": hashlib.sha256(data).hexdigest()})

    def describe(self):
        return "saved " + ", ".join("%s sha256:%s" % (os.path.basename(i["path"]), i["sha256"][:12]) for i in self.items)

    def restore(self):
        """Puts every file back in place (IIS keeps the file open, so it is rewritten, not replaced). Returns problems."""
        problems = []
        for item in reversed(self.items):
            try:
                with open(item["backup"], "rb") as handle:
                    data = handle.read(self.MAX_BYTES + 1)
                if hashlib.sha256(data).hexdigest() != item["sha256"]:
                    problems.append("the backup of %s fails its SHA-256 check" % item["path"])
                    continue
                with open(item["path"], "r+b") as handle:
                    handle.write(data)
                    handle.truncate()
            except OSError as error:
                problems.append("%s: %s" % (item["path"], error.strerror or error))
        return problems


def sd_http_status(host, port, tls, timeout=1.5):
    import http.client
    try:
        if tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=context)
        else:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        conn.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host)
        conn.putheader("User-Agent", "SocField-SafeDeploy/1")
        conn.putheader("Connection", "close")
        conn.endheaders()
        response = conn.getresponse()
        response.read(256)
        status = response.status
        conn.close()
        return status
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
        return None


def sd_probe(host):
    """Status of GET / for one website on this server (port 80, then 443); None when nothing answers."""
    for port, tls in ((80, False), (443, True)):
        status = sd_http_status(host, port, tls)
        if status is not None:
            return status
    return None


def sd_health(host, baseline, stages):
    """Layer 3: True when the website answers without 500 / 502 / 503 within SAFE_DEPLOY_PROBE_WINDOW of the change."""
    if baseline is None or baseline in SAFE_DEPLOY_BAD_STATUS:
        sd_stage(stages, 3, "health_probe", True, "not comparable: the site answered %s before the change" % (baseline or "nothing"))
        return True
    start = time.time()
    last = None
    while True:
        time.sleep(0.4)
        last = sd_probe(host)
        if last is not None and last not in SAFE_DEPLOY_BAD_STATUS:
            sd_stage(stages, 3, "health_probe", True, "HTTP %d %.1f s after the change (before: HTTP %d)" % (last, time.time() - start, baseline))
            return True
        if time.time() - start >= SAFE_DEPLOY_PROBE_WINDOW:
            break
    sd_stage(stages, 3, "health_probe", False, "%s within %.0f s of the change (before: HTTP %d)" % (
        "HTTP %d" % last if last is not None else "no answer", SAFE_DEPLOY_PROBE_WINDOW, baseline))
    return False


def sd_clean_item(item):
    """A block_apply request reduced to known values; None when anything is off."""
    if not isinstance(item, dict) or not is_plain_int(item.get("id")) or item["id"] <= 0:
        return None
    threat, host, ip = item.get("threat"), item.get("host"), item.get("ip") or ""
    if threat not in SAFE_DEPLOY_THREATS or not isinstance(host, str) or not isinstance(ip, str) or len(ip) > 45:
        return None
    host = host.strip().lower()
    if not SAFE_DEPLOY_HOST_RE.match(host):
        return None
    return {"id": item["id"], "threat": threat, "host": host, "ip": ip.strip()}


def sd_check_ip(config, ip, stages):
    """Layer 2 anti-lockout for an IP rule, re-checked on the server: (address or "", error)."""
    if ip == "":
        return "", None
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return "", "malformed IP address"
    network, error = parse_target(str(address), 32 if address.version == 4 else 128)
    if network is None:
        error = "refused: %s (private, CGNAT / Tailscale 100.64.0.0/10 or reserved space)" % error
    elif overlaps(network, set(local_addresses(config)) | established_peers(config.enforce_protect_ports)):
        error = "refused: covers this server, the SocField hub or a connected administrator"
    elif overlaps_networks(network, safelist_networks(config)):
        error = "refused: covers a protected network (Cloudflare, Tailscale or SF_ENFORCE_SAFE_CIDRS)"
    sd_stage(stages, 2, "anti_lockout", error is None, error or "%s is public and not this server, the hub, an admin, Cloudflare or Tailscale" % address)
    return (str(address), None) if error is None else ("", error)


def iis_appcmd():
    return os.path.join(SYSTEM32, "inetsrv", "appcmd.exe")


def iis_apphost_config():
    return os.path.join(SYSTEM32, "inetsrv", "config", "applicationHost.config")


def iis_deny_sequences(appcmd):
    """({"denyUrlSequences": {...}, "denyQueryStringSequences": {...}} lower-cased, error) of the server-level request filtering."""
    code, out = sd_run([appcmd, "list", "config", "-section:" + SAFE_DEPLOY_IIS_SECTION], timeout=60)
    if code != 0:
        return None, "appcmd cannot read request filtering: %s" % out.strip()[:200]
    try:
        root = ElementTree.fromstring(out.strip())
    except ElementTree.ParseError:
        return None, "appcmd printed unreadable request filtering settings"
    have = {"denyUrlSequences": set(), "denyQueryStringSequences": set()}
    for section, seen in have.items():
        for node in root.iter(section):
            for add in node.iter("add"):
                if add.get("sequence"):
                    seen.add(add.get("sequence").lower())
    return have, None


def sd_apply_iis(config, item, stages):
    """IIS request filtering for one threat with the four layers. Returns (state, message): applied | rolled_back | failed."""
    spec = SAFE_DEPLOY_THREATS[item["threat"]]
    ip, refused = sd_check_ip(config, item["ip"], stages)
    if refused:
        return "failed", refused
    if spec.get("firewall_only"):
        return "failed", "this threat is blocked with the Windows Firewall (the IP block), not with IIS request filtering"
    wanted = ([("denyUrlSequences", s) for s in spec.get("iis_url", [])]
              + [("denyQueryStringSequences", s) for s in spec.get("iis_query", [])])
    if not wanted:
        return "failed", "IIS request filtering cannot express this threat: use the Windows Firewall IP block or the Cloudflare WAF rule"
    appcmd = iis_appcmd()
    if not os.path.isfile(appcmd):
        return "failed", "IIS (appcmd.exe) is not installed on this server"
    have, error = iis_deny_sequences(appcmd)
    if error:
        return "failed", error
    todo = [(section, s) for section, s in wanted if s.lower() not in have[section] and SAFE_DEPLOY_IIS_SEQ_RE.match(s)]
    if not todo:
        sd_stage(stages, 1, "snapshot", True, "nothing to change: every sequence for this threat is already denied")
        return "applied", "already protected: IIS request filtering denies every sequence for this threat"
    baseline = sd_probe(item["host"])
    snapshot = Snapshot(os.path.join(config.state_dir, "backup", "safe-deploy"))
    try:
        snapshot.take(iis_apphost_config())
    except (OSError, RuntimeError) as error:
        sd_stage(stages, 1, "snapshot", False, str(error))
        return "failed", "cannot snapshot applicationHost.config: %s" % error
    sd_stage(stages, 1, "snapshot", True, snapshot.describe())

    def rollback(stage, detail):
        problems = snapshot.restore()
        sd_stage(stages, 3, "restore", not problems, "; ".join(problems) or "applicationHost.config restored byte for byte (SHA-256 verified)")
        return "rolled_back", "%s; the previous configuration was restored%s" % (detail, " with problems" if problems else "")

    for section, sequence in todo:
        code, out = sd_run([appcmd, "set", "config", "-section:" + SAFE_DEPLOY_IIS_SECTION,
                            "/+%s.[sequence='%s']" % (section, sequence), "/commit:apphost"], timeout=60)
        if code != 0:
            sd_stage(stages, 2, "apply", False, out.strip()[:200] or "exit %d" % code)
            return rollback("apply", "appcmd refused %s %s" % (section, sequence))
    try:
        ElementTree.parse(iis_apphost_config())
        valid, why = True, ""
    except (ElementTree.ParseError, OSError) as error:
        valid, why = False, str(error)[:200]
    if valid:
        _have, why = iis_deny_sequences(appcmd)
        valid = why is None
    sd_stage(stages, 2, "dry_run", valid, why or "applicationHost.config parses and appcmd reads the request filtering section")
    if not valid:
        return rollback("dry_run", "the changed configuration does not validate")
    sd_stage(stages, 3, "reload", True, "%d sequence(s) added; IIS applies request filtering live (no restart)" % len(todo))
    if not sd_health(item["host"], baseline, stages):
        return rollback("health_probe", "the website failed its health probe after the change")
    sd_stage(stages, 4, "deadman", True, "configuration rules are covered by the snapshot; IP blocks by the Windows Firewall dead-man's switch")
    return "applied", "IIS request filtering denies %s" % ", ".join(s for _section, s in todo)


class SafeDeployClient(object):
    """block_apply on Windows: the agent runs as SYSTEM, so the deployment runs here in a worker thread."""

    def __init__(self, config, state):
        self.config = config
        self.state = state
        self.results = []
        self.running = set()
        self.lock = threading.Lock()

    def capabilities(self):
        web = "iis" if os.path.isfile(iis_appcmd()) else ""
        caps = {"safe_deploy": True, "safe_deploy_web": web, "safe_deploy_root": bool(self.config.allow_autofix),
                "safe_deploy_deadman": self.config.deadman_seconds}
        if not self.config.allow_autofix:
            caps["safe_deploy_reason"] = "autofix_off"
        elif not web:
            caps["safe_deploy_reason"] = "no_web_server"
        return caps

    def handle(self, command):
        cid = command.get("id")
        if not is_plain_int(cid):
            return
        done = self.state.data.setdefault("block_done", {})
        if str(cid) in done:   # our result was lost and the hub asked again
            with self.lock:
                self.results.append(done[str(cid)])
            return
        if cid in self.running:
            return
        item = sd_clean_item({"id": cid, "threat": command.get("threat"), "host": command.get("host"), "ip": command.get("ip")})
        if item is None:
            self._finish({"id": cid, "ok": False, "state": "failed", "message": "malformed block_apply command", "stages": []})
            return
        if command.get("server") not in (None, "iis"):
            self._finish({"id": cid, "ok": False, "state": "failed", "message": "this Windows agent deploys IIS rules only", "stages": []})
            return
        if not self.config.allow_autofix:
            self._finish({"id": cid, "ok": False, "state": "failed", "message": "cannot change IIS: SF_ALLOW_AUTOFIX is not 1", "stages": []})
            return
        self.running.add(cid)
        threading.Thread(target=self._run, args=(item,), name="safe-deploy", daemon=True).start()

    def _run(self, item):
        stages = []
        try:
            state, message = sd_apply_iis(self.config, item, stages)
        except Exception as error:   # report, never lose the command
            state, message = "failed", "safe deploy error: %s" % str(error)[:200]
        log("safe deploy %s on %s: %s (%s)" % (item["threat"], item["host"], state, message))
        self._finish({"id": item["id"], "ok": state == "applied", "state": state, "message": message[:300], "stages": stages[:12]})
        self.running.discard(item["id"])

    def _finish(self, result):
        with self.lock:
            self.results.append(result)
            done = self.state.data.setdefault("block_done", {})
            done[str(result["id"])] = result
            for key in sorted(done, key=lambda k: int(k))[:-50]:
                done.pop(key, None)

    def take_results(self):
        with self.lock:
            taken, self.results = self.results, []
        return taken


# --------------------------------------------------------------------------------------------
# Cloudflare-Only Origin Lockdown (ports 80/443 + IIS real visitor IP)
# --------------------------------------------------------------------------------------------
ORIGIN_GROUP = "SocField Origin Lock"
ORIGIN_PORTS = ("80", "443")
ORIGIN_MAX_SKEW = 900
COMMAND_MAX_SKEW = 900


def command_canonical(command):
    """The hub's NodeCommands::canonical: "sfc1|key=value|..." over every field but sig, keys in byte order, typed values. None if not encodable."""
    parts = ["sfc1"]
    for name in sorted(k for k in command if k != "sig"):
        if not re.match(r"^[a-z0-9_]{1,32}$", name):
            return None
        value = command[name]
        if isinstance(value, bool):
            encoded = "b1" if value else "b0"
        elif isinstance(value, int):
            encoded = "i%d" % value
        elif isinstance(value, str):
            try:
                encoded = "s" + value.encode("utf-8").hex()
            except UnicodeEncodeError:
                return None
        elif value is None:
            encoded = "n"
        else:
            return None
        parts.append(name + "=" + encoded)
    return "|".join(parts)
PRIVATE_V4 = ("0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
PRIVATE_V6 = ("::1/128", "fc00::/7", "fe80::/10", "fd7a:115c:a1e0::/48")


def fetch_cloudflare_ranges(fallback):
    """Live lists from cloudflare.com; the signed hub copy (or the bundled list) when the fetch fails."""
    found = []
    for url in ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "SocFieldAgent/" + VERSION, "Accept": "text/plain"})
            with urllib.request.urlopen(request, timeout=8) as reply:
                body = reply.read(65536).decode("ascii", "replace")
            for line in body.splitlines():
                text = line.strip()
                if not text:
                    continue
                try:
                    found.append(str(ipaddress.ip_network(text, strict=False)))
                except ValueError:
                    return list(fallback)
        except (urllib.error.URLError, OSError, ValueError):
            return list(fallback)
    if len([r for r in found if ":" not in r]) < 5 or len([r for r in found if ":" in r]) < 2:
        return list(fallback)
    return found


def public_complement(ranges):
    """Public CIDRs that are not Cloudflare: Windows Firewall Block beats Allow, so we cannot Block Any + Allow CF."""
    blocked = []
    for version, universe in ((4, "0.0.0.0/0"), (6, "::/0")):
        pieces = [ipaddress.ip_network(universe)]
        wanted = []
        for text in ranges:
            try:
                net = ipaddress.ip_network(text, strict=False)
            except ValueError:
                continue
            if net.version == version:
                wanted.append(net)
        for cf in wanted:
            nxt = []
            for piece in pieces:
                if not piece.overlaps(cf):
                    nxt.append(piece)
                elif piece == cf:
                    continue
                elif piece.supernet_of(cf):
                    nxt.extend(list(piece.address_exclude(cf))[:512])
                else:
                    nxt.append(piece)
            pieces = nxt
        skip = [ipaddress.ip_network(c) for c in (PRIVATE_V4 if version == 4 else PRIVATE_V6)]
        for piece in pieces:
            if any(piece.overlaps(priv) for priv in skip):
                continue
            blocked.append(str(piece))
    return blocked[:400]


ORIGIN_PS1 = r'''
$ErrorActionPreference = 'Stop'
$cfg = Get-Content -Raw -LiteralPath $env:SF_ORIGIN_FILE | ConvertFrom-Json
$result = [ordered]@{ ok = $true; firewall = 0; iis = 'skipped'; error = $null }
$old = @(Get-NetFirewallRule -Group $cfg.group -ErrorAction SilentlyContinue)
$created = @(); $stamp = [DateTime]::UtcNow.ToString('yyyyMMddHHmmss'); $n = 0
try {
  if ($cfg.enabled -eq $true) {
    foreach ($fam in @(@('v4', @($cfg.allow4)), @('v6', @($cfg.allow6)))) {
      $list = @($fam[1] | Where-Object { $_ })
      if ($list.Count -eq 0) { continue }
      $n++; $name = 'SocField-Origin-Allow-{0}-{1}' -f $fam[0], $stamp
      New-NetFirewallRule -Name $name -DisplayName ('SocField origin allow Cloudflare {0}' -f $fam[0]) -Group $cfg.group `
        -Direction Inbound -Action Allow -Profile Any -Protocol TCP -LocalPort @('80','443') -RemoteAddress $list -Enabled True | Out-Null
      $created += $name
    }
    foreach ($fam in @(@('v4', @($cfg.block4)), @('v6', @($cfg.block6)))) {
      $list = @($fam[1] | Where-Object { $_ })
      for ($i = 0; $i -lt $list.Count; $i += 200) {
        $chunk = @($list[$i..([Math]::Min($i + 199, $list.Count - 1))]); $n++
        $name = 'SocField-Origin-Block-{0}-{1}-{2:D3}' -f $fam[0], $stamp, $n
        New-NetFirewallRule -Name $name -DisplayName ('SocField origin block direct {0} #{1}' -f $fam[0], $n) -Group $cfg.group `
          -Direction Inbound -Action Block -Profile Any -Protocol TCP -LocalPort @('80','443') -RemoteAddress $chunk -Enabled True | Out-Null
        $created += $name
        $result.firewall += $chunk.Count
      }
    }
  }
  if ($old.Count -gt 0) { $old | Remove-NetFirewallRule }
} catch {
  foreach ($name in $created) { Remove-NetFirewallRule -Name $name -ErrorAction SilentlyContinue }
  $result.ok = $false; $result.error = 'firewall: ' + $_.Exception.Message
}
if ($result.ok) {
  try {
    Import-Module WebAdministration -ErrorAction Stop
    $apphost = 'MACHINE/WEBROOT/APPHOST'
    $ipf = 'system.webServer/security/ipSecurity'
    $filter = 'system.applicationHost/sites/siteDefaults/logFile/customFields'
    foreach ($header in @('X-Forwarded-For', 'CF-Connecting-IP')) {
      $present = Get-WebConfigurationProperty -PSPath $apphost -Filter $filter -Name '.' | Select-Object -ExpandProperty Collection | Where-Object { $_.logFieldName -eq $header }
      if (-not $present) {
        Add-WebConfigurationProperty -PSPath $apphost -Filter $filter -Name '.' -Value @{ logFieldName = $header; sourceName = $header; sourceType = 'RequestHeader' }
      }
    }
    if ($cfg.enabled -eq $true) {
      foreach ($e in @($cfg.iisAllow)) {
        Add-WebConfigurationProperty -PSPath $apphost -Filter $ipf -Name '.' -Value @{ ipAddress = $e.ip; subnetMask = $e.mask; allowed = 'True' } -ErrorAction SilentlyContinue
      }
      Set-WebConfigurationProperty -PSPath $apphost -Filter $ipf -Name 'allowUnlisted' -Value $false
      Set-WebConfigurationProperty -PSPath $apphost -Filter $ipf -Name 'enableProxyMode' -Value $true
    } else {
      foreach ($e in @($cfg.iisAllow)) {
        Remove-WebConfigurationProperty -PSPath $apphost -Filter $ipf -Name '.' -AtElement @{ ipAddress = $e.ip } -ErrorAction SilentlyContinue
      }
      Set-WebConfigurationProperty -PSPath $apphost -Filter $ipf -Name 'allowUnlisted' -Value $true
    }
    $result.iis = 'applied'
  } catch { $result.iis = 'unavailable: ' + $_.Exception.Message }
}
$result | ConvertTo-Json -Compress
'''


class OriginLock(object):
    """Verify the hub instruction, fetch Cloudflare ranges, lock 80/443, restore the visitor IP in IIS."""

    def __init__(self, config, state, transport):
        self.config = config
        self.state = state
        self.transport = transport
        match = re.match(r"^sfn_(\d+)$", config.node_token or "")
        self.node_id = int(match.group(1)) if match else 0
        self.powershell = os.path.join(SYSTEM32, "WindowsPowerShell", "v1.0", "powershell.exe")
        self.last = None

    def handle(self, instruction):
        error = self._verify(instruction)
        enabled = instruction.get("enabled") is True
        if error:
            return {"ok": False, "enabled": enabled, "error": error}
        fallback = [str(r) for r in (instruction.get("ranges") or []) if isinstance(r, str)] or list(CLOUDFLARE_NETWORKS)
        ranges = fetch_cloudflare_ranges(fallback)
        sha = hashlib.sha256("\n".join(sorted(ranges)).encode("ascii")).hexdigest()
        ok, message = self.apply(enabled, ranges)
        self.last = {"ok": ok, "enabled": enabled, "ranges_sha256": sha, "error": None if ok else message}
        self.state.data["origin_lock"] = {"enabled": enabled, "sha": sha, "at": int(time.time())}
        return self.last

    def _verify(self, instruction):
        if not isinstance(instruction, dict):
            return "malformed origin lock"
        for field in ("nid", "iat"):
            if not is_plain_int(instruction.get(field)):
                return "malformed origin lock"
        if instruction["nid"] != self.node_id:
            return "origin lock is for another node"
        sig = instruction.get("sig")
        sha = instruction.get("ranges_sha256")
        if not isinstance(sig, str) or not isinstance(sha, str) or not re.match(r"^[a-f0-9]{64}$", sha):
            return "malformed origin lock"
        enabled = "1" if instruction.get("enabled") is True else "0"
        canonical = "sfol1|%d|%s|%d|%s" % (instruction["nid"], enabled, instruction["iat"], sha)
        expected = hmac.new(self.config.hmac_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig.lower()):
            return "bad signature"
        now = int(time.time()) + getattr(self.transport, "skew", 0)
        if abs(now - instruction["iat"]) > ORIGIN_MAX_SKEW:
            return "stale origin lock"
        return None

    def apply(self, enabled, ranges):
        if not os.path.exists(self.powershell):
            return False, "powershell.exe not found"
        allow4 = [r for r in ranges if ":" not in r]
        allow6 = [r for r in ranges if ":" in r]
        blocked = public_complement(ranges) if enabled else []
        iis_allow = []
        for text in allow4 + [TAILSCALE_NETWORKS[0]]:
            try:
                net = ipaddress.ip_network(text, strict=False)
                iis_allow.append({"ip": str(net.network_address), "mask": str(net.netmask)})
            except ValueError:
                continue
        doc = {
            "group": ORIGIN_GROUP, "enabled": bool(enabled),
            "allow4": allow4, "allow6": allow6,
            "block4": [r for r in blocked if ":" not in r],
            "block6": [r for r in blocked if ":" in r],
            "iisAllow": iis_allow,
        }
        try:
            os.makedirs(self.config.state_dir, exist_ok=True)
            apply_file = os.path.join(self.config.state_dir, "origin-apply.json")
            script_file = os.path.join(self.config.state_dir, "origin-apply.ps1")
            with open(apply_file, "w", encoding="utf-8") as handle:
                json.dump(doc, handle, separators=(",", ":"))
            with open(script_file, "w", encoding="utf-8-sig") as handle:
                handle.write(ORIGIN_PS1)
            env = dict((k, v) for k, v in os.environ.items() if not k.startswith("SF_"))
            env["SF_ORIGIN_FILE"] = apply_file
            code, out, err = run_hidden([self.powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script_file],
                                        timeout=180, env=env)
        except (OSError, subprocess.SubprocessError) as error:
            return False, "cannot run PowerShell: %s" % error
        report = None
        for line in reversed(out.strip().splitlines()):
            try:
                report = json.loads(line)
                break
            except ValueError:
                continue
        if code != 0 or not isinstance(report, dict) or report.get("ok") is not True:
            return False, str((report or {}).get("error") or err or out or "exit %d" % code).strip()[:300]
        log("origin lockdown %s: firewall %s, IIS %s" % ("on" if enabled else "off", report.get("firewall"), report.get("iis")))
        return True, ""


# --------------------------------------------------------------------------------------------
# the agent
# --------------------------------------------------------------------------------------------
def acquire_single_instance():
    """Only one agent per machine (the scheduled task also has a repeat trigger as a watchdog)."""
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        handle = kernel32.CreateMutexW(None, False, "Global\\SocFieldAgent")
        if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
            return None
        return handle or True
    except (AttributeError, OSError):
        return True


class Agent(object):
    MAX_BATCH_EVENTS = 400
    MAX_FIM = 400
    DORMANT_STEPS = (300, 900, 1800, 3600, 7200, 21600)
    # paused_over_quota is the customer's own plan choice and is lifted the moment they upgrade or pick this server: poll quickly.
    PAUSED_STEPS = (60, 120, 300, 600)
    UPDATE_CHECK_SECONDS = 1800

    def dormant_steps(self, reason):
        return self.PAUSED_STEPS if reason == "paused_over_quota" else self.DORMANT_STEPS

    def __init__(self, config):
        if not config.node_token or not config.hmac_key:
            raise SystemExit("Agent is not enrolled: SF_NODE_TOKEN / SF_HMAC_KEY missing in %s (run: socfield-win-agent enroll)" % ENV_FILE)
        self.config = config
        self.transport = Transport(config)
        self.state = State(config.state_dir)
        self.telemetry = Telemetry()
        self.fim = Fim(config, self.state)
        self.detectors = Detectors(config)
        self.cve = CveRules(self.state)   # CVE virtual patches (Prompt 40), updated from the hub's reply
        self.detectors.cve = self.cve
        self.registered_hosts = RegisteredHosts(self.state)   # Prompt 44: the tenant's own hostnames (rogue = anything else)
        self.detectors.registered = self.registered_hosts
        self.iis = IisTailer(config, self.state)
        self.winevents = EventTailer(config, self.state)
        self.events = collections.deque(maxlen=20000)
        self.fim_alerts = collections.deque(maxlen=5000)
        self.results = []
        self.enforcer = Enforcer(config, self.state, self.transport)
        self.safe_deploy = SafeDeployClient(config, self.state)   # Prompt 54: Apply Block Now (4-layer safe deploy)
        self.origin_lock = OriginLock(config, self.state, self.transport)
        self.origin_lock_result = None
        self.posture = None   # Security Posture scanner (Prompt 37); None when vuln_scanner.py is not installed
        module = load_vuln_scanner()
        if module is not None:
            try:
                self.posture = module.PostureRunner(config.state_dir, web_roots=lambda: list(config.web_roots), allow_autofix=config.allow_autofix,
                                                    origin_lock_fn=self.origin_lock_is_on, log=log)
            except Exception as error:
                log("configuration scanner disabled: %s" % error)
        # Prompt 45: deep malware module; None when malware_scanner.py is not installed (then scanner / quarantine / lock / guard are off).
        self.paused_paths = []     # web roots of websites the hub froze as paused_over_quota (config.paused_paths): not scanned
        self.plan_scan_hours = 0
        self.malware = load_malware_module()
        self.scanner = None
        self.locker = None
        self.quarantine = None
        self.guard = None
        if self.malware is not None:
            try:
                self.scanner = self.malware.DeepScanner(config, self.state, self.scan_roots, safe_watch_path, log)
                self.locker = self.malware.FileLocker(config.state_dir, self.checked_script_path, config.allow_lock, log)
                self.quarantine = self.malware.WinQuarantine(config.quarantine_dir, self.checked_script_path, config.allow_quarantine,
                                                             self.locker, log)
                if config.guard_mode != "off" and self.malware.RuntimeGuard.supported():
                    self.guard = self.malware.RuntimeGuard("kill" if config.allow_guard else "monitor", None, config.guard_allow, log,
                                                           config.guard_interval)
            except Exception as error:
                log("deep malware module disabled: %s" % error)
                self.scanner = self.locker = self.quarantine = self.guard = None
        self.backup = None   # Prompt 53: zero-knowledge backups; None when backup_worker.py is not installed
        backup_module = load_backup_worker()
        if backup_module is not None:
            try:
                self.backup = backup_module.BackupManager(config.state_dir, config.hostname, log)
            except Exception as error:
                log("backup module disabled: %s" % error)
        self.defense_results = []
        self.stop = False
        self.failures = 0
        self.auth_failures = 0
        self.dormant = None
        self.program_hash = None
        self.integrity_status = "unknown"
        self.integrity_checked = 0.0
        self.manifest_note = ""
        self.last_state_save = 0.0
        self.os_version = os_version()
        self.paused_hosts = set()   # websites the hub froze as paused_over_quota (config.paused_hosts)
        self.next_update_check = time.time() + 120.0
        self.healthy_marked = False

    def origin_lock_is_on(self):
        stored = self.state.data.get("origin_lock")
        return isinstance(stored, dict) and stored.get("enabled") is True

    def scan_roots(self):
        """Folders the scanner, lock and quarantine may touch: configured web roots, the IIS default site and the dashboard's FIM paths."""
        candidates = list(self.config.web_roots) + list(self.config.scan_roots) + [os.environ.get("SystemDrive", "C:") + "/inetpub/wwwroot"]
        candidates += [spec["path"] for spec in self.fim.dynamic]
        roots = []
        for path in candidates:
            clean = safe_watch_path(path)
            if clean is None or not os.path.isdir(clean) or is_reparse_point(clean):
                continue
            if any(under(clean, paused) for paused in self.paused_paths):
                continue   # a website paused over quota is not scanned
            if lower(clean) not in [lower(r) for r in roots]:
                roots.append(clean)
        return [r for r in roots if not any(o != r and under(r, o) for o in roots)]

    def checked_script_path(self, path):
        """Validation shared by lock / quarantine / restore: a safe absolute path, a scannable script, inside the scan roots."""
        clean = safe_watch_path(path)
        if clean is None:
            raise ValueError("path refused")
        if self.malware is None or not self.malware.scan_candidate(os.path.basename(clean)):
            raise ValueError("path refused: not a scannable script")
        real = norm(os.path.realpath(clean))
        if not any(under(real, norm(os.path.realpath(root))) for root in self.scan_roots()):
            raise ValueError("path outside the monitored roots")
        return clean

    def capabilities(self):
        caps = {"fim": True, "iis_log": self.iis.available(), "windows_events": self.winevents.available(), "ssh_log": False,
                "nginx_log": False, "waf_log": False, "scanner": self.scanner is not None,
                "quarantine": self.quarantine is not None and self.quarantine.available(), "rogue_host": self.iis.available(),
                "enforce": self.enforcer.available(), "origin_lock": True, "wdfw": True, "iis": self.iis.available(),
                "rdp_4625": self.winevents.available()}
        if self.locker is not None:
            caps["lock"] = self.locker.available()
        if self.guard is not None:
            caps["runtime_guard"] = self.guard.running()
            caps["runtime_guard_kill"] = self.guard.running() and self.guard.can_kill()
        if self.posture is not None:
            caps.update(self.posture.capabilities())
        if self.backup is not None:
            caps.update(self.backup.capabilities())
        caps.update(self.safe_deploy.capabilities())
        return caps

    def collect(self):
        try:
            for record in self.iis.read():
                try:
                    found = self.detectors.iis(record)
                    if self.paused_hosts:
                        found = [e for e in found if str((e.get("host") if isinstance(e, dict) else "") or "").lower() not in self.paused_hosts]
                    self.events.extend(found)
                except Exception as error:  # a malformed line must never kill the agent
                    log("parser error on IIS log: %s" % error)
        except Exception as error:
            log("IIS log reader failed: %s" % error)
        try:
            found = self.detectors.flush_rogue()
            if self.paused_hosts:
                found = [e for e in found if str(e.get("host") or "").lower() not in self.paused_hosts]
            self.events.extend(found)
        except Exception as error:
            log("rogue host flush failed: %s" % error)
        try:
            for event in self.winevents.read():
                try:
                    self.events.extend(self.detectors.windows(event))
                except Exception as error:
                    log("parser error on event %s: %s" % (event.get("id"), error))
        except Exception as error:
            log("event log reader failed: %s" % error)
        if self.fim.due():
            try:
                self.fim_alerts.extend(self.fim.scan())
            except Exception as error:
                log("FIM scan failed: %s" % error)
        if self.guard is not None:
            self.events.extend(self.guard.drain(200))   # runtime EDR events (edr source) join the normal event stream
        if self.scanner is not None:
            try:
                self.scanner.tick(self.plan_scan_hours)
            except Exception as error:
                log("scan scheduler failed: %s" % error)
        try:
            self.defense_results.extend(self.enforcer.tick())
        except Exception as error:
            log("defense maintenance failed: %s" % error)
        if self.posture is not None:
            try:
                self.posture.tick()
            except Exception as error:
                log("posture scheduler failed: %s" % error)
        if self.backup is not None:
            try:
                self.backup.tick()
            except Exception as error:
                log("backup scheduler failed: %s" % error)

    def build_batch(self):
        events = [self.events.popleft() for _ in range(min(len(self.events), self.MAX_BATCH_EVENTS))]
        fim = [self.fim_alerts.popleft() for _ in range(min(len(self.fim_alerts), self.MAX_FIM))]
        heartbeat = self.telemetry.snapshot()
        heartbeat["http"] = self.detectors.take_http()
        payload = {"agent_version": VERSION, "os_version": self.os_version, "hostname": self.config.hostname,
                   "capabilities": self.capabilities(), "heartbeat": heartbeat, "events": events, "fim_alerts": fim,
                   "cve_rev": self.cve.rev or "0" * 16, "hosts_rev": self.registered_hosts.rev or "0" * 16}
        if self.fim.config_hash:
            payload["fim_config_hash"] = self.fim.config_hash   # Prompt 43: "Synced to Agent" in the console
        integrity = self.integrity_report()
        if integrity is not None:
            payload["integrity"] = integrity
        if self.posture is not None:
            self.results.extend(self.posture.take_results())
        if self.backup is not None:
            self.results.extend(self.backup.take_results())
            payload["backup_rev"] = self.backup.rev or "0" * 16   # Prompt 53: the hub sends config.backup only when this differs
            payload["backup_status"] = self.backup.status()
        self.results.extend(self.safe_deploy.take_results())
        extras = {"fim_baseline": self.fim.take_reports(), "command_results": self.results[:50], "defense_results": self.defense_results[:100],
                  "origin_lock_result": self.origin_lock_result,
                  "posture_report": self.posture.take_report() if self.posture is not None else None,
                  "findings": self.scanner.take_findings(50) if self.scanner is not None else [],
                  "scan_status": self.scanner.status() if self.scanner is not None else None,
                  "backup_report": self.backup.take_reports() if self.backup is not None else []}
        self.results = self.results[50:]
        self.defense_results = self.defense_results[100:]
        self.origin_lock_result = None
        for key in ("defense_results", "fim_baseline", "command_results", "findings", "backup_report"):
            if extras[key]:
                payload[key] = extras[key]
        if extras["scan_status"] is not None:
            payload["scan_status"] = extras["scan_status"]
        if extras["origin_lock_result"] is not None:
            payload["origin_lock_result"] = extras["origin_lock_result"]
        if extras["posture_report"] is not None:
            payload["posture_report"] = extras["posture_report"]
        return payload, events, fim, extras

    def requeue(self, events, fim, extras):
        for item in reversed(events):
            self.events.appendleft(item)
        for item in reversed(fim):
            self.fim_alerts.appendleft(item)
        self.fim.reports = extras["fim_baseline"] + self.fim.reports
        self.results = extras["command_results"] + self.results
        self.defense_results = extras["defense_results"] + self.defense_results
        if extras.get("origin_lock_result") is not None and self.origin_lock_result is None:
            self.origin_lock_result = extras["origin_lock_result"]
        if extras.get("posture_report") is not None and self.posture is not None:
            self.posture.requeue_report(extras["posture_report"])
        if extras.get("backup_report") and self.backup is not None:
            self.backup.requeue_reports(extras["backup_report"])
        if self.scanner is not None:
            self.scanner.put_back(len(extras.get("findings") or []))
            if extras.get("scan_status") is not None:
                self.scanner.mark_dirty()

    def send(self, payload, events, fim, extras):
        started = time.time()
        try:
            reply = self.transport.post_signed("/api/v1/ingest.php", payload)
        except ApiError as error:
            self.requeue(events, fim, extras)
            self.handle_error(error)
            return False
        self.failures = 0
        self.auth_failures = 0
        if not isinstance(reply, dict):
            return True
        self.check_manifest()
        self.apply_config(reply.get("config"))
        self.mark_healthy()
        self.defense_results.extend(self.enforcer.confirm_hub(started))   # Layer 4: a new block stays only after this
        self.maybe_check_update()
        defense = reply.get("defense")
        if isinstance(defense, dict) and isinstance(defense.get("actions"), list) and defense["actions"]:
            try:
                self.defense_results.extend(self.enforcer.handle(defense["actions"]))
            except Exception as error:
                log("defense actions failed: %s" % error)
        commands = [c for c in reply["commands"] if isinstance(c, dict)] if isinstance(reply.get("commands"), list) else []
        checked = [(command, self.command_error(command)) for command in commands]   # all first: rotate_key replaces the key
        for command, error in checked:
            if error is None:
                self.handle_command(command)
            else:
                self.refuse_command(command, error)
        return True

    def command_error(self, command):
        """None when the hub signed this command for this node within COMMAND_MAX_SKEW, otherwise why it is refused."""
        sig = command.get("sig")
        if not is_plain_int(command.get("nid")) or not is_plain_int(command.get("iat")) or not isinstance(sig, str):
            return "unsigned command"
        if command["nid"] != self.enforcer.node_id:
            return "command is for another node"
        canonical = command_canonical(command)
        if canonical is None:
            return "malformed command"
        expected = hmac.new(self.config.hmac_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig.lower()):
            return "bad signature"
        if abs(int(time.time()) + self.transport.skew - command["iat"]) > COMMAND_MAX_SKEW:
            return "stale command"
        return None

    def refuse_command(self, command, error):
        log("command %s refused: %s" % (str(command.get("type"))[:32], error))
        cid = command.get("id")
        if is_plain_int(cid):
            self.results.append({"id": cid, "ok": False, "message": "refused by the agent: " + error})

    def apply_config(self, config):
        if not isinstance(config, dict):
            return
        if isinstance(config.get("fim_monitored_paths"), list) and isinstance(config.get("fim_config_hash"), str):
            self.fim.set_monitored(config["fim_monitored_paths"], config["fim_config_hash"])   # Prompt 43: hot reload on a new hash
        elif isinstance(config.get("fim_paths"), list):
            self.fim.set_paths(config["fim_paths"])   # hub without Prompt 43
        if isinstance(config.get("paused_hosts"), list):
            self.paused_hosts = set(str(h).lower() for h in config["paused_hosts"][:1000] if isinstance(h, str))
        if isinstance(config.get("paused_paths"), list):
            self.paused_paths = [clean for clean in (safe_watch_path(p) for p in config["paused_paths"][:1000] if isinstance(p, str)) if clean]
        policy = config.get("scan_policy")
        if isinstance(policy, dict):
            try:
                self.plan_scan_hours = max(0, min(24 * 90, float(policy.get("host_scan_interval_hours") or 0)))
            except (TypeError, ValueError):
                self.plan_scan_hours = 0
        if isinstance(config.get("registered_hosts"), dict):
            self.registered_hosts.update(config["registered_hosts"])
        if isinstance(config.get("posture"), dict) and self.posture is not None:
            self.posture.configure(config["posture"])
        if isinstance(config.get("backup"), dict) and self.backup is not None:
            self.backup.configure(config["backup"])
        if isinstance(config.get("cve"), dict):
            self.cve.update(config["cve"])
        if isinstance(config.get("origin_lock"), dict):
            try:
                self.origin_lock_result = self.origin_lock.handle(config["origin_lock"])
            except Exception as error:
                log("origin lockdown failed: %s" % error)
                self.origin_lock_result = {"ok": False, "enabled": False, "error": str(error)[:200]}

    def handle_command(self, command):
        kind = command.get("type")
        if kind == "rotate_key":
            self.rotate_key()
            return
        cid = command.get("id")
        if kind == "block_apply":
            self.safe_deploy.handle(command)
            return
        if kind in ("vuln_scan", "vuln_fix"):
            if self.posture is not None:
                self.posture.handle_command(command)
            elif isinstance(cid, int):
                self.results.append({"id": cid, "ok": False, "message": "this agent has no configuration scanner (vuln_scanner.py is missing): re-run the installer"})
            return
        if kind in ("backup_run", "backup_test"):
            if self.backup is not None:
                result = self.backup.handle_command(command)
                if result is not None:
                    self.results.append(result)
            elif isinstance(cid, int):
                self.results.append({"id": cid, "ok": False, "message": "this agent has no backup worker (backup_worker.py is missing): re-run the installer"})
            return
        done = self.state.data.setdefault("cmd_done", {})
        if kind in ("quarantine", "restore", "lock", "fim_rebaseline") and isinstance(cid, int) and str(cid) in done:
            again = {"id": cid, "ok": bool(done[str(cid)][0]), "message": done[str(cid)][1]}
            if len(done[str(cid)]) > 3 and done[str(cid)][3]:
                again["quarantine_path"] = done[str(cid)][3]
            self.results.append(again)
            return
        quarantine_path = None
        try:
            if kind == "scan_start":
                if self.scanner is None:
                    log("scan_start ignored: this agent has no scanner (malware_scanner.py is missing)")
                    return
                started, message = self.scanner.start(command.get("target_path"))
                if not started:
                    log("scan_start ignored: %s" % message)
                return
            if kind == "scan_stop":
                if self.scanner is not None and not self.scanner.request_stop():
                    self.scanner.note_stopped_idle()
                return
            if kind == "fim_rebaseline":
                path = command.get("path")
                scope = ""
                if path:
                    scope = safe_watch_path(path)
                    if scope is None:
                        raise ValueError("path refused")
                self.fim.request_rebaseline(scope)
                ok, message = True, "baseline will be rebuilt on the next scan"
            elif kind == "quarantine":
                if self.quarantine is None:
                    raise ValueError("this agent has no quarantine (malware_scanner.py is missing): re-run the installer")
                path = command.get("path")
                relock = False
                if self.locker is not None and self.locker.is_locked(path):
                    self.locker.unlock(path)   # back to the original ACL before the file moves
                    relock = True
                try:
                    message, quarantine_path = self.quarantine.quarantine(path, command.get("sha256"))
                except Exception:
                    if relock:
                        try:
                            self.locker.lock(path, None)   # the quarantine failed: put the lock back
                        except Exception:
                            pass
                    raise
                self.fim.forget(path)
                ok = True
            elif kind == "restore":
                path = command.get("path")
                if self.locker is not None and self.locker.is_locked(path):
                    message = self.locker.unlock(path)   # releases a 1-Click Lock; the FIM baseline was never touched by it
                elif self.quarantine is not None:
                    message = self.quarantine.restore(path)
                    self.fim.remember(path)
                else:
                    raise ValueError("this agent has no quarantine (malware_scanner.py is missing): re-run the installer")
                ok = True
            elif kind == "lock":
                if self.locker is None or not self.locker.available():
                    raise ValueError("file lock is not enabled on this host (SF_ALLOW_LOCK=1 in the agent env file; the agent must run as SYSTEM)")
                message = self.locker.lock(command.get("path"), command.get("sha256"))
                ok = True
            else:
                log("server command ignored by this agent build: %s" % kind)
                return
        except (ValueError, OSError) as error:
            ok, message = False, str(error)[:300]
        except Exception as error:  # never let a command take the agent down
            ok, message = False, ("unexpected error: %s" % error)[:300]
        if isinstance(cid, int):
            done[str(cid)] = [ok, message, int(time.time()), quarantine_path]
            if len(done) > 200:
                for key in sorted(done, key=lambda k: done[k][2])[:100]:
                    done.pop(key, None)
            result = {"id": cid, "ok": ok, "message": message}
            if ok and quarantine_path:
                result["quarantine_path"] = str(quarantine_path)[:512]   # where the file went: shown in the console's Restore dialog
            self.results.append(result)
            log("command %s #%d: %s" % (kind, cid, message))

    def rotate_key(self):
        try:
            reply = self.transport.post_signed("/api/v1/nodes/rotate.php", {})
        except ApiError as error:
            log("key rotation failed: %s" % error)
            return
        new_key = str(reply.get("hmac_key", ""))
        if not re.match(r"^[a-f0-9]{64}$", new_key):
            log("key rotation reply was invalid; keeping the current key")
            return
        try:
            save_credentials(self.config.state_dir, self.config.node_token, new_key)
        except OSError as error:
            log("cannot persist the new key (%s); keeping the current key until the grace window ends" % error)
            return
        self.config.hmac_key = new_key
        log("HMAC key rotated")

    def handle_error(self, error):
        self.failures += 1
        if error.code == "stale_timestamp" and error.server_time:
            self.transport.skew = int(error.server_time) - int(time.time())
            log("clock skew %ds learned from server" % self.transport.skew)
            self.failures = 0
            return
        if error.status in (403, 426) and error.code in DORMANT_CODES:
            self.enter_dormant(error.code, str(error))
            return
        if error.status == 401 and error.code == "unauthorized":
            self.auth_failures += 1
            if self.auth_failures >= 3:
                self.enter_dormant("credentials_rejected", str(error))
                return
        if error.status == 413 or error.code == "batch_too_large":
            self.MAX_BATCH_EVENTS = max(25, self.MAX_BATCH_EVENTS // 2)
            self.MAX_FIM = max(25, self.MAX_FIM // 2)
        log("send failed (%d): %s" % (self.failures, error))

    def next_delay(self):
        if self.failures == 0:
            return self.config.interval
        base = min(300, self.config.interval * (2 ** min(self.failures, 6)))
        return base * (0.5 + random.random() / 2.0)

    # ---- graceful disablement ------------------------------------------------------------------------------------
    def enter_dormant(self, reason, detail):
        previous = self.dormant
        step = previous["step"] + 1 if previous is not None and previous["reason"] == reason else 0
        delay = self.dormant_steps(reason)[min(step, 5 if reason == "node_revoked" else 3)]
        since = previous["since"] if previous is not None else time.time()
        self.dormant = {"reason": reason, "since": since, "step": step, "until": time.time() + delay}
        if previous is None or previous["reason"] != reason:
            log("DORMANT (%s): %s. IIS and the other services are not affected; checking again in %d min." % (reason, detail, delay // 60))
            if reason in DISARM_CODES:
                try:
                    self.enforcer.disarm()
                except Exception as error:
                    log("could not clear active defense: %s" % error)
        else:
            log("still dormant (%s); next check in %d min" % (reason, delay // 60))

    def probe(self):
        payload = {"agent_version": VERSION, "os_version": self.os_version, "hostname": self.config.hostname,
                   "capabilities": self.capabilities(), "heartbeat": self.telemetry.snapshot(), "events": [], "fim_alerts": []}
        extras = {"fim_baseline": [], "command_results": [], "defense_results": []}
        since = self.dormant["since"]
        if self.send(payload, [], [], extras):
            self.dormant = None
            log("RESUMED after %d min dormant" % ((time.time() - since) // 60))
            if time.time() - since > 3600:
                self.state.data["iis"] = {}
                self.state.data["iis_ready"] = False  # continue from the end of every log, do not replay hours of history
                self.state.data["events"] = {}
            return True
        if self.dormant["until"] <= time.time():
            self.dormant["until"] = time.time() + self.dormant_steps(self.dormant["reason"])[min(self.dormant["step"], 3)]
        return False

    # ---- integrity -------------------------------------------------------------------------------------------------
    def integrity_report(self):
        now = time.time()
        if self.program_hash is None or now - self.integrity_checked > 3600:
            self.integrity_checked = now
            try:
                self.program_hash = program_sha256()
            except OSError:
                self.program_hash = ""
            previous = self.integrity_status
            self.integrity_status = verify_local_manifest(self.config, self.program_hash) if self.program_hash else "unknown"
            if self.integrity_status == "local_mismatch" and previous != "local_mismatch":
                log("INTEGRITY FAILURE: this program no longer matches %s (it was modified after installation)" % self.config.manifest_file)
        if not self.program_hash:
            return None
        return {"sha256": self.program_hash, "status": self.integrity_status}

    def check_manifest(self):
        manifest = self.transport.manifest
        if not manifest or self.transport.proto != 2:
            return
        version, sha, sig = str(manifest.get("version", "")), str(manifest.get("sha256", "")), str(manifest.get("sig", ""))
        if not re.match(r"^[a-f0-9]{64}$", sha) or not version:
            return
        try:
            valid = hmac.compare_digest(self.transport.manifest_signature(version, sha), sig.lower())
        except Exception:
            return
        if not valid:
            if self.manifest_note != "bad-signature":
                self.manifest_note = "bad-signature"
                log("the hub's integrity manifest has an invalid signature; ignoring it")
            return
        if not self.program_hash:
            return
        if sha == self.program_hash:
            self.manifest_note = "ok"
        elif version == VERSION:
            if self.manifest_note != "tampered":
                self.manifest_note = "tampered"
                log("INTEGRITY FAILURE: release %s has a different SHA-256 than this program" % version)
        elif self.manifest_note != "update:" + version:
            self.manifest_note = "update:" + version
            if self.config.auto_update and os.path.isdir(self.config.update_dir):
                log("a newer agent is released (%s, running %s); asking the hub whether this node is in the rollout" % (version, VERSION))
                self.next_update_check = min(self.next_update_check, time.time() + 5.0)
            else:
                log("a newer agent is available (%s, running %s); re-run the installer to update" % (version, VERSION))

    # ---- zero-downtime self-update (hub side: src/Agent/ReleaseManager.php; applying side: cmd_update_apply) -------------
    def mark_healthy(self):
        """After the first accepted batch of this process: tell the update task the (possibly new) program works."""
        if self.healthy_marked:
            return
        self.healthy_marked = True
        if not os.path.isdir(self.config.update_dir):
            return
        try:
            write_json_atomic(os.path.join(self.config.update_dir, "healthy.json"), {"version": VERSION, "at": int(time.time()), "pid": os.getpid()})
        except OSError as error:
            log("cannot write the update health marker: %s" % error)

    def maybe_check_update(self):
        if not self.config.auto_update or self.dormant is not None or time.time() < self.next_update_check:
            return
        self.next_update_check = time.time() + self.UPDATE_CHECK_SECONDS
        try:
            reply = self.transport.post_signed("/api/v1/agent/manifest.php", {"version": VERSION, "sha256": self.program_hash or ""})
        except ApiError as error:
            if error.status not in (404, 405):  # an older hub without the endpoint simply has no self-update
                log("update check failed: %s" % error)
            return
        offer = reply.get("update") if isinstance(reply, dict) else None
        if not isinstance(offer, dict) or offer.get("available") is not True:
            return
        version, sha, sig = str(offer.get("version", "")), str(offer.get("sha256", "")).lower(), str(offer.get("sig", "")).lower()
        size = offer.get("size")
        if not re.match(r"^[0-9][0-9A-Za-z.+-]{0,31}$", version) or not re.match(r"^[a-f0-9]{64}$", sha) \
                or not is_plain_int(size) or size <= 0 or size > UPDATE_MAX_BYTES:
            return
        try:
            expected = hmac.new(self.transport.request_key(), ("sfum1|windows|%s|%s|%d" % (version, sha, size)).encode("utf-8"),
                                hashlib.sha256).hexdigest()
        except Exception:
            return
        if not hmac.compare_digest(expected, sig):
            log("ignoring an update offer with an invalid signature")
            return
        if version_tuple(version) <= version_tuple(VERSION):
            return
        failed = read_json_file(os.path.join(self.config.update_dir, "failed.json"))
        if isinstance(failed, dict) and failed.get("version") == version and time.time() - float(failed.get("at", 0) or 0) < 86400:
            return
        if not os.path.isdir(self.config.update_dir):
            if self.manifest_note != "update-manual:" + version:
                self.manifest_note = "update-manual:" + version
                log("agent %s is available but the self-update task is not installed here; re-run the installer to update" % version)
            return
        try:
            write_json_atomic(os.path.join(self.config.update_dir, "request.json"), {"version": version, "sha256": sha, "requested_at": int(time.time())})
            code, _out, err = run_hidden([os.path.join(SYSTEM32, "schtasks.exe"), "/Run", "/TN", "SocFieldUpdater"], timeout=30)
            if code == 0:
                log("self-update to %s requested (the SocFieldUpdater task verifies, installs and restarts the agent)" % version)
            else:
                log("could not start the SocFieldUpdater task: %s" % err.strip()[:160])
        except (OSError, subprocess.SubprocessError) as error:
            log("cannot request the update: %s" % error)

    # ---- main loop -------------------------------------------------------------------------------------------------
    def run(self):
        for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            if hasattr(signal, name):
                try:
                    signal.signal(getattr(signal, name), self._on_signal)
                except (ValueError, OSError):
                    pass
        log("agent %s started for %s (interval %ds, IIS logs: %s)" % (VERSION, self.config.node_token, self.config.interval,
                                                                       self.config.iis_log_dir if self.iis.available() else "none found"))
        self.integrity_report()
        if self.guard is not None:
            self.guard.start()
        while not self.stop:
            started = time.time()
            if self.guard is not None:
                self.guard.paused = self.dormant is not None   # a dormant agent (revoked / expired / paused) acts on nothing, kills nothing
            if self.config.integrity_enforce and self.integrity_status == "local_mismatch" and self.dormant is None:
                self.dormant = {"reason": "integrity_failed", "since": time.time(), "step": 0, "until": time.time() + 3600}
                log("DORMANT (integrity_failed): SF_INTEGRITY_ENFORCE=1 and the program was modified; reinstall to recover")
            if self.dormant is not None:
                if time.time() < self.dormant["until"]:
                    time.sleep(min(5.0, max(0.1, self.dormant["until"] - time.time())))
                    continue
                if self.dormant["reason"] == "integrity_failed":
                    self.program_hash = None
                    self.integrity_report()
                    if self.integrity_status == "local_mismatch":
                        self.dormant["until"] = time.time() + 3600
                        continue
                    self.dormant = None
                elif not self.probe():
                    continue
                self.failures = 0
                continue
            self.collect()
            more = True
            while more and not self.stop and self.dormant is None:
                payload, events, fim, extras = self.build_batch()
                ok = self.send(payload, events, fim, extras)
                more = ok and (len(self.events) > 0 or len(self.fim_alerts) > 0 or len(self.results) > 0 or len(self.defense_results) > 0
                               or (self.scanner is not None and self.scanner.unsent_findings() > 0))
                if not ok:
                    break
            if time.time() - self.last_state_save > 60:
                self.state.save()
                self.last_state_save = time.time()
            delay = max(1.0, self.next_delay() - (time.time() - started))
            end = time.time() + delay
            while not self.stop and time.time() < end:
                time.sleep(min(1.0, end - time.time()))
                if update_stop_requested(self.config):
                    log("the update task asked this agent to stop (self-update)")
                    self.stop = True
                if self.enforcer.wake_for_deadman():   # confirm a fresh block (or withdraw it) without waiting a full interval
                    break
        if self.scanner is not None:
            self.scanner.shutdown.set()
        if self.guard is not None:
            self.guard.stop()
        self.state.save()
        log("agent stopped")

    def _on_signal(self, _signum, _frame):
        self.stop = True


# --------------------------------------------------------------------------------------------
# sub-commands
# --------------------------------------------------------------------------------------------
def write_env_values(path, updates):
    existing = []
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            existing = handle.read().splitlines()
    except OSError:
        pass
    done, out = set(), []
    for line in existing:
        key = line.split("=", 1)[0].strip()
        if key in updates:
            out.append("%s=%s" % (key, updates[key]))
            done.add(key)
        else:
            out.append(line)
    for key, value in updates.items():
        if key not in done:
            out.append("%s=%s" % (key, value))
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(out) + "\n")
    os.replace(tmp, path)


def cmd_enroll(config):
    token = os.environ.get("SF_ENROLL_TOKEN", "")
    if not token:
        raise SystemExit("SF_ENROLL_TOKEN is required")
    mid = machine_id()
    if not mid:
        raise SystemExit("cannot read the MachineGuid from the registry")
    transport = Transport(config)
    try:
        reply = transport.post_plain("/api/v1/nodes/enroll.php", {
            "token": token, "machine_id": mid, "hostname": config.hostname, "os_family": "windows",
            "os_version": os_version(), "agent_version": VERSION, "hw_fp": hardware_fingerprint(),
        })
    except ApiError as error:
        raise SystemExit("enrolment failed: %s" % error)
    node, key = reply.get("node_token"), reply.get("hmac_key")
    if not node or not key:
        raise SystemExit("enrolment reply was incomplete")
    write_env_values(ENV_FILE, {"SF_NODE_TOKEN": node, "SF_HMAC_KEY": key})
    for stale in (credentials_path(config.state_dir), os.path.join(config.state_dir, "proto.json")):
        try:
            os.remove(stale)
        except OSError:
            pass
    log("enrolled as %s (%s), protocol %s" % (node, reply.get("name", ""), reply.get("protocol", 1)))


def cmd_rekey(config):
    key = os.environ.get("SF_NEW_KEY", "").strip().lower()
    if not re.match(r"^[a-f0-9]{64}$", key):
        raise SystemExit("SF_NEW_KEY must be the 64-character key shown by the dashboard")
    if not config.node_token:
        raise SystemExit("agent is not enrolled")
    save_credentials(config.state_dir, config.node_token, key)
    try:
        proto_file = os.path.join(config.state_dir, "proto.json")
        with open(proto_file, "r", encoding="utf-8") as handle:
            state = json.load(handle)
        state["nonce"], state["nonce_at"] = None, 0
        with open(proto_file, "w", encoding="utf-8") as handle:
            json.dump(state, handle, separators=(",", ":"))
    except (OSError, ValueError, TypeError):
        pass
    log("new key stored for %s; restart the SocFieldAgent task" % config.node_token)


def cmd_manifest_seal(config):
    doc = {"v": 1, "version": VERSION, "sealed_at": int(time.time()), "files": {os.path.abspath(__file__): program_sha256()}}
    os.makedirs(os.path.dirname(config.manifest_file) or ".", exist_ok=True)
    tmp = config.manifest_file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, separators=(",", ":"))
    os.replace(tmp, config.manifest_file)
    log("integrity manifest written to %s" % config.manifest_file)


# --------------------------------------------------------------------------------------------
# self-update (the "SocFieldUpdater" scheduled task, SYSTEM)
# --------------------------------------------------------------------------------------------
UPDATE_MAX_BYTES = 4 * 1024 * 1024
UPDATE_HEALTH_WAIT = 120
UPDATE_STOP_WAIT = 45
UPDATE_FLAG_MAX_AGE = 600


def version_tuple(text):
    """'1.4.0' -> (1, 4, 0). Stops at the first non-numeric piece, so a pre-release suffix never outranks its release."""
    parts = []
    for piece in re.split(r"[.+-]", str(text)):
        if not piece.isdigit():
            break
        parts.append(int(piece))
    return tuple(parts)


def read_json_file(path, limit=65536):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = handle.read(limit + 1)
        return json.loads(data) if len(data) <= limit else None
    except (OSError, ValueError):
        return None


def write_json_atomic(path, doc):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, separators=(",", ":"))
    os.replace(tmp, path)


def update_stop_requested(config):
    """update\\stop.flag asks the running agent to exit cleanly (state saved). A flag older than 10 minutes is a leftover: ignored."""
    flag = os.path.join(config.update_dir, "stop.flag")
    try:
        age = time.time() - os.path.getmtime(flag)
    except OSError:
        return False
    if age > UPDATE_FLAG_MAX_AGE:
        try:
            os.remove(flag)
        except OSError:
            pass
        return False
    return True


def agent_running():
    """True while some process holds the single-instance mutex of the agent."""
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenMutexW.restype = ctypes.c_void_p
        kernel32.OpenMutexW.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel32.OpenMutexW(0x00100000, False, "Global\\SocFieldAgent")  # SYNCHRONIZE
        if handle:
            kernel32.CloseHandle(handle)
            return True
        return False
    except (AttributeError, OSError):
        return False


def schtasks(*args):
    return run_hidden([os.path.join(SYSTEM32, "schtasks.exe")] + list(args), timeout=60)


def stop_agent(config):
    """Ask the agent to stop gracefully, then end the task if it does not. True when no agent process is left."""
    try:
        with open(os.path.join(config.update_dir, "stop.flag"), "w", encoding="ascii") as handle:
            handle.write(str(int(time.time())))
    except OSError as error:
        log("cannot write the stop flag: %s" % error)
    deadline = time.time() + UPDATE_STOP_WAIT
    while time.time() < deadline and agent_running():
        time.sleep(1)
    if agent_running():
        log("the agent did not stop by itself; ending the SocFieldAgent task")
        schtasks("/End", "/TN", "SocFieldAgent")
        for _ in range(15):
            if not agent_running():
                break
            time.sleep(1)
    return not agent_running()


def start_agent(config):
    try:
        os.remove(os.path.join(config.update_dir, "stop.flag"))
    except OSError:
        pass
    code, _out, err = schtasks("/Run", "/TN", "SocFieldAgent")
    if code != 0:
        log("could not start the SocFieldAgent task: %s" % err.strip()[:200])
    return code == 0


def fetch_from_hub(config, path, limit):
    url = config.url(path)
    if not config.allow_http and not url.startswith("https://"):
        raise RuntimeError("the hub URL must be https://")
    request = urllib.request.Request(url, headers={"User-Agent": "socfield-updater/" + VERSION})
    with urllib.request.urlopen(request, timeout=60, context=ssl.create_default_context()) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise RuntimeError("the hub's answer is larger than %d bytes" % limit)
    return data


def swap_program(path, body):
    """Replace <path> with <body> atomically (same directory, fsync, rename)."""
    tmp = os.path.join(os.path.dirname(path), "." + os.path.basename(path) + ".new")
    with open(tmp, "wb") as handle:
        handle.write(body)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def wait_until_healthy(config, version, since):
    """True when the restarted agent reports (update\\healthy.json) that it got a batch accepted by the hub."""
    deadline = time.time() + UPDATE_HEALTH_WAIT
    while time.time() < deadline:
        marker = read_json_file(os.path.join(config.update_dir, "healthy.json"))
        if isinstance(marker, dict) and marker.get("version") == version and is_plain_int(marker.get("at")) and marker["at"] >= since \
                and agent_running():
            return True
        time.sleep(3)
    return False


def apply_update(config, want_version, want_sha):
    """Download, verify, stop, install, start, confirm. Returns (ok, message). Never raises for an ordinary failure."""
    path = os.path.abspath(__file__)
    if version_tuple(want_version) <= version_tuple(VERSION):
        return False, "%s is not newer than the installed %s" % (want_version, VERSION)
    try:
        hub_sha = fetch_from_hub(config, "/api/v1/agent_download.php?os=windows&format=sha256", 256).decode("ascii", "replace").strip().lower()
        if not re.match(r"^[a-f0-9]{64}$", hub_sha) or hub_sha != want_sha:
            return False, "the hub now releases a different build than the one offered; waiting for the next offer"
        body = fetch_from_hub(config, "/api/v1/agent_download.php?os=windows", UPDATE_MAX_BYTES)
    except Exception as error:  # network, TLS, size
        return False, "download failed: %s" % str(error)[:160]
    if hashlib.sha256(body).hexdigest() != want_sha:
        return False, "the downloaded program does not match the released SHA-256"
    try:
        text = body.decode("utf-8")
        compile(text, "agent.py", "exec")
    except (UnicodeDecodeError, SyntaxError, ValueError) as error:
        return False, "the downloaded program is not valid Python (%s)" % str(error)[:120]
    found = re.search(r'^VERSION\s*=\s*"([0-9][0-9A-Za-z.+-]{0,31})"', text, re.M)
    if not found or found.group(1) != want_version:
        return False, "the downloaded program does not carry the offered version"
    # Only now is the running agent touched: everything above can fail without any effect on it.
    previous = path + ".prev"
    if not stop_agent(config):
        start_agent(config)
        return False, "the running agent could not be stopped; nothing was changed"
    started = int(time.time())
    try:
        shutil.copy2(path, previous)
        swap_program(path, body)
        cmd_manifest_seal(config)
    except OSError as error:
        try:  # nothing may be left half-installed
            if os.path.exists(previous):
                shutil.copy2(previous, path)
                cmd_manifest_seal(config)
        except OSError:
            pass
        start_agent(config)
        return False, "could not install the new program: %s" % str(error)[:160]
    log("installed %s (was %s); starting the agent" % (want_version, VERSION))
    start_agent(config)
    if wait_until_healthy(config, want_version, started):
        return True, "updated from %s to %s" % (VERSION, want_version)
    log("the new program did not report healthy within %d s: rolling back to %s" % (UPDATE_HEALTH_WAIT, VERSION))
    stop_agent(config)
    try:
        shutil.copy2(previous, path)
        cmd_manifest_seal(config)
    except OSError as error:
        start_agent(config)
        return False, "ROLLBACK FAILED (%s): restore %s manually" % (str(error)[:100], previous)
    start_agent(config)
    try:
        write_json_atomic(os.path.join(config.update_dir, "failed.json"), {"version": want_version, "at": int(time.time())})
    except OSError:
        pass
    return False, "the new program did not start; rolled back to %s" % VERSION


def cmd_update_apply(config):
    """Started by the SocFieldUpdater task. The request file is only a hint; everything is verified again here."""
    if not config.auto_update:
        log("update-apply: SF_AUTO_UPDATE=0, ignoring")
        return 0
    request_file = os.path.join(config.update_dir, "request.json")
    status_file = os.path.join(config.update_dir, "status.json")
    request = read_json_file(request_file, 4096)
    if not isinstance(request, dict):
        return 0
    version, sha, stamp = str(request.get("version", "")), str(request.get("sha256", "")).lower(), request.get("requested_at")
    if not re.match(r"^[0-9][0-9A-Za-z.+-]{0,31}$", version) or not re.match(r"^[a-f0-9]{64}$", sha) or not is_plain_int(stamp):
        log("update-apply: malformed request ignored")
        return 0
    previous = read_json_file(status_file, 4096)
    if isinstance(previous, dict) and previous.get("handled") == stamp:
        return 0  # already processed
    if sha == program_sha256():
        ok, message = True, "already running this build"
    else:
        ok, message = apply_update(config, version, sha)
    log("update-apply: %s (%s)" % (message, "ok" if ok else "not applied"))
    try:
        write_json_atomic(status_file, {"handled": stamp, "ok": ok, "version": version, "message": message, "at": int(time.time())})
    except OSError as error:
        log("update-apply: cannot write the status file: %s" % error)
    return 0 if ok else 1

def cmd_enforce_apply(config):
    enforcer = Enforcer(config, State(config.state_dir), Transport.__new__(Transport))
    enforcer.transport.skew = 0
    enforcer._load()
    ok, message = enforcer.apply(force=True)
    log("enforce-apply: %s" % ("ok" if ok else message))
    return 0 if ok else 1


def cmd_enforce_clear(config):
    state = State(config.state_dir)
    enforcer = Enforcer(config, state, Transport.__new__(Transport))
    enforcer.transport.skew = 0
    enforcer.entries, enforcer.loaded = {}, True
    config.enforce_iis = True
    try:
        enforcer._save()
    except OSError:
        pass
    ok, message = enforcer.apply(force=True)
    try:
        OriginLock(config, state, Transport.__new__(Transport)).apply(False, list(CLOUDFLARE_NETWORKS))
    except Exception as error:
        log("origin lockdown clear failed: %s" % error)
    state.save()
    log("enforce-clear: %s" % ("firewall rules and IIS entries removed" if ok else message))
    return 0 if ok else 1


def cmd_origin_apply(config):
    state = State(config.state_dir)
    lock = OriginLock(config, state, Transport.__new__(Transport))
    lock.transport.skew = 0
    stored = state.data.get("origin_lock") if isinstance(state.data.get("origin_lock"), dict) else {}
    enabled = stored.get("enabled") is True
    ok, message = lock.apply(enabled, fetch_cloudflare_ranges(list(CLOUDFLARE_NETWORKS)))
    log("origin-apply: %s" % ("ok" if ok else message))
    return 0 if ok else 1


def cmd_selftest(config):
    telemetry = Telemetry()
    time.sleep(1)
    tailer = EventTailer(config, State(config.state_dir))
    sha = program_sha256()
    print(json.dumps({
        "version": VERSION, "os": os_version(), "machine_id_present": bool(machine_id()), "heartbeat": telemetry.snapshot(),
        "iis": {"log_dir": config.iis_log_dir, "present": os.path.isdir(config.iis_log_dir), "sites": IisTailer(config, State(config.state_dir))._files()[:10]},
        "windows_events": {"available": tailer.available(), "channels": [c for c, _ids in EVENT_CHANNELS]},
        "fim_paths": config.fim_paths + config.web_roots,
        "defense": Enforcer(config, State(config.state_dir), Transport.__new__(Transport)).summary(),
        "protocol": {"mode": config.proto, "machine_tag": hashlib.sha256(machine_fingerprint().encode("ascii")).hexdigest()[:32] if machine_id() else None,
                     "dormant_codes": list(DORMANT_CODES)},
        "integrity": {"sha256": sha, "local_manifest": verify_local_manifest(config, sha), "enforce": config.integrity_enforce},
        "safelist": {"cloudflare_networks": len(CLOUDFLARE_NETWORKS), "tailscale": list(TAILSCALE_NETWORKS), "extra": config.safe_cidrs,
                     "never_blocked_ports": port_ranges(config.enforce_protect_ports)},
    }, indent=2))


def main(argv):
    global LOG_FILE
    command = argv[1] if len(argv) > 1 else "run"
    config = Config()
    try:
        os.makedirs(config.log_dir, exist_ok=True)
        LOG_FILE = os.path.join(config.log_dir, "agent.log")
    except OSError:
        LOG_FILE = None
    if command == "enroll":
        cmd_enroll(config)
    elif command == "rekey":
        cmd_rekey(config)
    elif command == "selftest":
        cmd_selftest(config)
    elif command == "manifest-seal":
        cmd_manifest_seal(config)
    elif command == "update-apply":
        sys.exit(cmd_update_apply(config))
    elif command == "enforce-apply":
        sys.exit(cmd_enforce_apply(config))
    elif command == "enforce-clear":
        sys.exit(cmd_enforce_clear(config))
    elif command == "origin-apply":
        sys.exit(cmd_origin_apply(config))
    elif command == "run":
        if acquire_single_instance() is None:
            log("another SocField agent is already running; exiting")
            return
        Agent(config).run()
    else:
        raise SystemExit("usage: socfield-agent-win [run|enroll|rekey|selftest|manifest-seal|update-apply|enforce-apply|enforce-clear|origin-apply]")


if __name__ == "__main__":
    main(sys.argv)
