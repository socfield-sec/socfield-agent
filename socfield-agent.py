#!/usr/bin/env python3
"""SocField Linux agent.

Collects host telemetry (CPU / RAM / disk / load), tracks file integrity (FIM), runs the Scanner V2 malware /
webshell engine on this host, tails SSH, Nginx, WAF and the Nginx catch-all (unmapped Host) logs, then ships
signed JSON batches to  <SF_API_URL>/api/v1/ingest.php.

Standard library only (Python 3.6+). Defensive: it reads files and talks to the SocField API. It never runs
shell text from the server: the only instructions it acts on are the typed commands rotate_key, scan_start,
scan_stop, fim_rebaseline, (opt-in, SF_ALLOW_QUARANTINE=1) quarantine / restore, (opt-in, SF_ALLOW_LOCK=1) lock, and (opt-in,
SF_ALLOW_ENFORCE=1) HMAC-signed ban / unban / allow / unallow of public IP networks, each validated locally.

Deep malware & runtime EDR (1.9.0, Prompt 45): the optional sibling module malware_scanner.py (same directory, loaded like
vuln_scanner.py) adds the 1-Click Lock (chmod 000 + chattr +i, SF_ALLOW_LOCK=1) and the Runtime Webshell Process & Outbound Guard
(SF_GUARD=monitor by default, SF_ALLOW_GUARD=1 lets it SIGKILL a shell / downloader spawned by a web server user). Both need the
privileges of the systemd drop-in socfield-agent-guard.conf (CAP_FOWNER, CAP_LINUX_IMMUTABLE, CAP_KILL); without them the agent
reports the capability as unavailable instead of failing. The scan thread runs at nice 19 when the service sandbox allows it.

Signed commands (1.10.0, Prompt 47): every typed command in the ingest reply carries nid / iat / sig (HMAC-SHA256 with this node's
key over "sfc1|field=value|..."). The whole batch is verified before anything runs; an unsigned, foreign, stale or tampered command
is refused and reported, never executed.

Zero-knowledge backups (1.11.0, Prompt 53): the optional sibling module backup_worker.py adds scheduled and on-demand encrypted
backups (mysqldump / pg_dump and folder archives, AES-256-GCM with the customer-held key from SF_BACKUP_KEY_FILE, 45 MiB parts to
Telegram forum topics and / or the customer's own R2 / S3 bucket). The policy arrives in config.backup (channel secrets kept in
memory only), runs start from the schedule or the signed backup_run / backup_test commands, and each run is a separate worker
process inside this service's sandbox. Without the key file nothing is ever backed up.

Apply Block Now (1.12.0, Prompt 54): the signed block_apply command names a threat key from SAFE_DEPLOY_THREATS; the daemon hands
it to the root fixer helper (block_request.json, socfield-fixer.path) which deploys the Nginx rule with the 4-Layer Anti-Crash
Server Protection (snapshot + SHA-256, nginx -t, health probe within 3 s with automatic restore). enforce-apply snapshots the
ipset block sets and arms a dead-man's switch for new blocks: unless the daemon reaches the hub within SF_DEADMAN_SECONDS (30)
and confirms it in <state dir>/hub_ok.json, exactly those blocks are withdrawn again.

Zero-Trust Network & Egress (1.13.0, ARCHITECTURE.md section 58): the Cloudflare-only origin chain keeps tailscale0 and
100.64.0.0/10 (fd7a:115c:a1e0::/48) open on 80/443, and enforce-apply re-installs the SOCFIELD-SMTP-OUT outbound SMTP block of the
1-Click Fix (vuln_scanner.py) at boot and every 3 minutes while the root-owned marker smtp_egress_lock.json exists.

Sub-commands
    run      (default) the long-running daemon, started by socfield-agent.service
    enroll   one-time registration using SF_ENROLL_TOKEN; writes credentials to the env file
    rekey    install a key from an emergency rotation (SF_NEW_KEY=...); rotations requested by the
             server happen automatically and are stored in <state dir>/credentials.json
    selftest print what the agent would collect once and exit (no network)
    enforce-apply / enforce-clear   root-only firewall helper behind opt-in active defense (SF_ALLOW_ENFORCE=1); started
             by socfield-enforcer.service, never by the daemon. See "active defense" below.

    manifest-seal  (root, run by install.sh) record the SHA-256 of this program in /etc/socfield/manifest.json
    update-apply   (root, started by socfield-updater.service / .path) zero-downtime self-update, see "self-update" below

Self-update (1.4.0+): every ~30 minutes the daemon asks the hub (POST /api/v1/agent/manifest.php) whether a newer program is
released for this node. The offer carries an HMAC under the machine-bound request key, so only the genuine hub can make one.
When it is valid, newer than VERSION and not recently failed, the daemon writes <state dir>/update/request.json; the root
helper then downloads the program itself over HTTPS, checks its SHA-256 against the hub's checksum endpoint and the offer, compiles
it, keeps the old one as agent.py.prev, re-seals the integrity manifest and restarts the daemon. The new daemon writes
<state dir>/update/healthy.json after its first accepted batch; without it within two minutes the helper restores agent.py.prev.
SF_AUTO_UPDATE=0 (install.sh --no-auto-update) switches the whole mechanism off.

Protocol v2 (1.3.0+, see src/Agent/Challenge.php) - challenge-response, anti-replay, anti-clone:
    X-Node-Token   : sfn_<node id>             X-Timestamp : unix seconds
    X-SF-Nonce     : the challenge the SERVER issued in its previous reply (single use; 32 zeros asks for a new one)
    X-SF-Seq       : request counter, strictly increasing, persisted in <state dir>/proto.json before every send
    X-SF-Machine   : first 32 hex chars of SHA-256(machine fingerprint)
    X-SF-Signature : hex HMAC-SHA256(K_req, "sfcr2" \\n METHOD \\n PATH \\n timestamp \\n nonce \\n seq \\n machine tag \\n sha256hex(body))
    K_req          : HMAC-SHA256(node key, "sfcr2-bind|" + fingerprint), fingerprint = SHA-256("sfmid1|" + machine id)
  A copy of this program and its key on another machine cannot sign (different machine id); a full-disk clone is
  caught because only one of the two copies can hold the current challenge. Against a hub that does not know v2 the
  agent falls back to the legacy scheme (SF_PROTO=1 forces it):
    X-Node-Token / X-Timestamp / X-Nonce (32 hex) / X-Signature = HMAC-SHA256(key, METHOD \\n PATH \\n timestamp \\n nonce \\n sha256hex(body))

Graceful disablement: 403 node_revoked / subscription_expired / node_over_quota / paused_over_quota / tenant_suspended /
node_locked and repeated 401s put the agent to sleep (probe every 5 min growing to 1-6 h; every 1 to 10 min for
paused_over_quota, which a plan upgrade or the customer's own choice in the console lifts at once) - it never exits, never
touches the services it protects, and (for revoked / expired / paused) clears the firewall entries it created. It wakes up by
itself when allowed again. The hub also lists websites that are paused over quota (config.paused_hosts / paused_paths): the
agent stops scanning those folders and drops their events.
"""
import calendar
import collections
import fnmatch
import hashlib
import hmac
import ipaddress
import json
import math
import os
import random
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat as statmod
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.13.0"
ENV_FILE = os.environ.get("SF_ENV_FILE", "/etc/socfield/agent.env")


# --------------------------------------------------------------------------------------------
# configuration
# --------------------------------------------------------------------------------------------
def load_env_file(path):
    values = {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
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


class Config(object):
    def __init__(self):
        file_values = load_env_file(ENV_FILE)

        def get(key, default=""):
            return os.environ.get(key, file_values.get(key, default))

        self.api_url = get("SF_API_URL", "https://socfield.com").rstrip("/")
        self.node_token = get("SF_NODE_TOKEN")
        self.hmac_key = get("SF_HMAC_KEY")
        self.state_dir = get("SF_STATE_DIR", "/var/lib/socfield")
        self.allow_http = get("SF_ALLOW_INSECURE_HTTP", "0") == "1"
        self.interval = max(10, min(300, int(get("SF_INTERVAL", "30") or 30)))
        self.fim_interval = max(30, int(get("SF_FIM_INTERVAL", "300") or 300))
        self.fim_paths = [p for p in get("SF_FIM_PATHS", "").split(":") if p] or [
            "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/sudoers.d",
            "/etc/ssh/sshd_config", "/etc/crontab", "/etc/cron.d", "/root/.ssh/authorized_keys",
            "/etc/ld.so.preload",
        ]
        self.web_roots = [p for p in get("SF_WEB_ROOTS", "").split(":") if p]
        self.fim_max_files = int(get("SF_FIM_MAX_FILES", "20000") or 20000)
        self.fim_max_bytes = int(get("SF_FIM_MAX_BYTES", str(10 * 1024 * 1024)) or 10485760)
        self.ssh_log = get("SF_SSH_LOG") or first_existing(["/var/log/auth.log", "/var/log/secure"])
        self.nginx_log = get("SF_NGINX_LOG") or first_existing(["/var/log/nginx/access.log"])
        self.waf_log = get("SF_WAF_LOG") or first_existing([
            "/var/log/modsec_audit.log", "/var/log/nginx/modsec_audit.log", "/var/log/nginx/error.log",
        ])
        # Scanner V2 (malware / webshell), quarantine and the Nginx catch-all (unmapped Host) log.
        self.scan_roots = [p for p in get("SF_SCAN_ROOTS", "").split(":") if p]
        self.scan_hours = get("SF_SCAN_HOURS", "")  # "" = follow the plan's policy sent by the server; 0 = never automatic
        self.scan_max_seconds = int(get("SF_SCAN_MAX_SECONDS", str(3 * 3600)) or 10800)
        self.allow_quarantine = get("SF_ALLOW_QUARANTINE", "0") == "1"
        self.quarantine_dir = get("SF_QUARANTINE_DIR", os.path.join(self.state_dir, "quarantine"))
        # Prompt 45 (needs malware_scanner.py): 1-Click Lock and the Runtime Webshell Process & Outbound Guard.
        self.allow_lock = get("SF_ALLOW_LOCK", "0") == "1"
        self.guard_mode = get("SF_GUARD", "monitor").strip().lower()          # off | monitor (report only)
        self.allow_guard = get("SF_ALLOW_GUARD", "0") == "1"                  # monitor + SIGKILL of web-spawned shells / downloaders
        self.guard_users = [u.strip() for u in get("SF_GUARD_USERS", "").split(",") if u.strip()][:32]
        self.guard_allow = [a.strip() for a in get("SF_GUARD_ALLOW", "").split(",") if a.strip()][:32]
        self.guard_interval = max(2.0, min(60.0, float(get("SF_GUARD_INTERVAL", "5") or 5)))
        self.unmapped_log = get("SF_UNMAPPED_LOG") or first_existing([
            "/var/log/nginx/unmapped-host.log", "/www/wwwlogs/unmapped-host.log",
        ])
        # Active defense (opt-in). The unprivileged agent only verifies and records what the server asks for; a separate
        # root helper (socfield-enforcer.service, installed by install.sh with SF_ALLOW_ENFORCE=1) applies it.
        self.allow_enforce = get("SF_ALLOW_ENFORCE", "0") == "1"
        # Security Posture (Prompt 37): the scanner module ships next to this program; 1-Click Fix is opt-in (SF_ALLOW_AUTOFIX=1) and,
        # for root-owned files, runs in the sandboxed root helper socfield-fixer.service (installed by install.sh --autofix).
        self.allow_autofix = get("SF_ALLOW_AUTOFIX", "0") == "1"
        self.fixer_marker = get("SF_FIXER_MARKER", "/etc/socfield/fixer.enabled")
        self.enforce_file = os.path.join(self.state_dir, "enforce.json")
        self.enforce_status = get("SF_ENFORCE_STATUS", "/run/socfield/enforce-status.json")
        self.enforce_unit = get("SF_ENFORCE_UNIT", "/etc/systemd/system/socfield-enforcer.path")
        self.enforce_protect_ports = [int(p) for p in re.findall(r"\d{1,5}", get("SF_ENFORCE_PROTECT_PORTS", "22"))
                                      if 0 < int(p) < 65536][:16] or [22]
        # Extra networks that can never be banned (comma separated CIDRs), on top of the built-in Cloudflare and Tailscale ranges.
        self.safe_cidrs = [c.strip() for c in get("SF_ENFORCE_SAFE_CIDRS", "").split(",") if c.strip()][:64]
        # Prompt 54, Layer 4: a newly added block is withdrawn again unless the daemon reaches the hub within this many seconds
        # (0 disables; at most 60 so the oneshot helper stays inside TimeoutStartSec=90).
        self.deadman_seconds = max(0, min(60, int(get("SF_DEADMAN_SECONDS", "30") or 0)))
        self.deadman_file = os.path.join(os.path.dirname(self.enforce_status) or "/run/socfield", "deadman.json")
        self.hub_ok_file = os.path.join(self.state_dir, "hub_ok.json")
        # Protocol and anti-tamper: SF_PROTO = auto | 1 (legacy signed requests) | 2 (challenge-response only).
        self.proto = get("SF_PROTO", "auto").strip().lower()
        if self.proto not in ("auto", "1", "2"):
            self.proto = "auto"
        self.integrity_enforce = get("SF_INTEGRITY_ENFORCE", "0") == "1"
        self.manifest_file = get("SF_MANIFEST_FILE", "/etc/socfield/manifest.json")
        # Zero-downtime self-update (see the module docstring): the daemon only asks and leaves a request file; the root helper applies it.
        self.auto_update = get("SF_AUTO_UPDATE", "1") != "0"
        self.update_dir = os.path.join(self.state_dir, "update")
        self.hostname = socket.gethostname()
        # A rotated key lives in the state directory (the service user cannot write /etc/socfield).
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
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump({"node_token": node_token, "hmac_key": hmac_key}, handle)
    try:
        import pwd
        entry = pwd.getpwnam("socfield")
        os.chown(tmp, entry.pw_uid, entry.pw_gid)
    except (ImportError, KeyError, PermissionError, OSError):
        pass
    os.replace(tmp, path)


def first_existing(paths):
    for path in paths:
        if os.path.exists(path):
            return path
    return ""


def log(message):
    sys.stdout.write("%s socfield-agent: %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), message))
    sys.stdout.flush()


def load_vuln_scanner():
    """The optional Security Posture module (vuln_scanner.py), loaded only from the directory of this program (root-owned install dir)."""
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
    """The optional deep-malware module (malware_scanner.py): file lock + runtime guard. Same rules as load_vuln_scanner."""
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


# --------------------------------------------------------------------------------------------
# signed transport
# --------------------------------------------------------------------------------------------
class ApiError(Exception):
    def __init__(self, status, code, message, retry_after=0, server_time=None, extra=None):
        Exception.__init__(self, "%s %s: %s" % (status, code, message))
        self.status = status
        self.code = code
        self.retry_after = retry_after
        self.server_time = server_time
        self.extra = extra if isinstance(extra, dict) else {}


# 403 answers that mean "this node must not be served right now": the agent sleeps instead of retrying hard.
DORMANT_CODES = ("node_revoked", "subscription_expired", "node_over_quota", "paused_over_quota", "tenant_suspended",
                 "node_locked", "agent_upgrade_required")
# Of those, the ones after which nothing this agent set up on the host should keep acting (firewall entries are cleared).
DISARM_CODES = ("node_revoked", "subscription_expired", "node_over_quota", "paused_over_quota", "tenant_suspended")
BOOTSTRAP_NONCE = "0" * 32
CHALLENGE_MAX_AGE = 540  # the hub accepts a challenge for 600 s


def machine_fingerprint():
    """SHA-256 of the machine id: what the request-signing key is bound to (src/Agent/Challenge.php)."""
    return hashlib.sha256(("sfmid1|" + machine_id()).encode("utf-8")).hexdigest()


def program_sha256():
    """SHA-256 of this very program (integrity self-check)."""
    digest = hashlib.sha256()
    with open(os.path.abspath(__file__), "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_local_manifest(config, sha256):
    """Compare this program with the manifest install.sh sealed (root-owned, not group/world-writable).

    ok | no_manifest | manifest_untrusted (wrong owner / writable: not evidence of anything) | local_mismatch (modified)
    """
    try:
        info = os.lstat(config.manifest_file)
    except OSError:
        return "no_manifest"
    if not statmod.S_ISREG(info.st_mode) or info.st_size > 65536:
        return "manifest_untrusted"
    if hasattr(os, "geteuid") and (info.st_uid != 0 or info.st_mode & 0o022):
        return "manifest_untrusted"
    try:
        with open(config.manifest_file, "r", encoding="utf-8") as handle:
            doc = json.load(handle)
        expected = doc["files"][os.path.abspath(__file__)]
    except (OSError, ValueError, KeyError, TypeError):
        return "local_mismatch" if os.path.exists(config.manifest_file) else "no_manifest"
    return "ok" if isinstance(expected, str) and hmac.compare_digest(expected.lower(), sha256) else "local_mismatch"


class Transport(object):
    def __init__(self, config):
        self.config = config
        self.skew = 0  # server_time - local_time, learned from stale_timestamp replies
        self.context = ssl.create_default_context()
        if not config.allow_http and not config.api_url.startswith("https://"):
            raise SystemExit("SF_API_URL must be https:// (set SF_ALLOW_INSECURE_HTTP=1 only for local testing)")
        # Protocol v2 state (persisted in <state dir>/proto.json so a restart neither reuses a sequence number nor loses the challenge).
        self.proto = {"1": 1, "2": 2}.get(config.proto, 0)  # 0 = decide on the first request
        self.fingerprint = ""
        self.tag = ""
        self.seq = 0
        self.challenge = None  # {"nonce": str, "at": float}
        self.bound = False     # True once the hub confirmed a v2 request (stops sending X-SF-Bind)
        self.manifest = None   # last {"version", "sha256", "sig"} the hub sent
        self._proto_path = os.path.join(config.state_dir, "proto.json")
        self._load_proto()

    # ---- v2 state ------------------------------------------------------------------------------------------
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
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, separators=(",", ":"))
            os.replace(tmp, self._proto_path)
        except OSError as error:
            log("cannot save protocol state: %s" % error)

    def _ensure_identity(self):
        if not self.fingerprint:
            mid = machine_id()
            if not mid:
                raise SystemExit("cannot determine a machine id (/etc/machine-id): protocol v2 needs it")
            self.fingerprint = hashlib.sha256(("sfmid1|" + mid).encode("utf-8")).hexdigest()
            self.tag = hashlib.sha256(self.fingerprint.encode("ascii")).hexdigest()[:32]

    def request_key(self):
        """K_req: the node key bound to this machine (binary)."""
        self._ensure_identity()
        return hmac.new(self.config.hmac_key.encode("ascii"), ("sfcr2-bind|" + self.fingerprint).encode("ascii"), hashlib.sha256).digest()

    def manifest_signature(self, version, sha256):
        return hmac.new(self.request_key(), ("sfmf1|linux|%s|%s" % (version, sha256)).encode("utf-8"), hashlib.sha256).hexdigest()

    def sign(self, method, path, body, timestamp, nonce):
        """Legacy (v1) signature."""
        canonical = "\n".join([method, path, str(timestamp), nonce, hashlib.sha256(body).hexdigest()])
        return hmac.new(self.config.hmac_key.encode("ascii"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def sign_v2(self, method, path, body, timestamp, nonce, seq):
        self._ensure_identity()
        canonical = "\n".join(["sfcr2", method, path, str(timestamp), nonce, str(seq), self.tag, hashlib.sha256(body).hexdigest()])
        return hmac.new(self.request_key(), canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    # ---- public API --------------------------------------------------------------------------------------------
    def post_signed(self, path, payload):
        if self.proto == 0:
            self._negotiate()
        if self.proto == 1:
            return self._post_legacy(path, payload)
        return self._post_v2(path, payload)

    def post_plain(self, path, payload):
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "socfield-agent/" + VERSION}
        return self._send(self.config.url(path), body, headers)

    # ---- legacy (v1) -----------------------------------------------------------------------------------------------
    def _post_legacy(self, path, payload):
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        timestamp = int(time.time()) + self.skew
        nonce = secrets.token_hex(16)
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "socfield-agent/" + VERSION,
            "X-Node-Token": self.config.node_token,
            "X-Timestamp": str(timestamp),
            "X-Nonce": nonce,
            "X-Signature": self.sign("POST", path, body, timestamp, nonce),
        }
        return self._send(self.config.url(path), body, headers)

    # ---- v2 ---------------------------------------------------------------------------------------------------------
    def _negotiate(self):
        """Use v2 when the hub offers the challenge endpoint, otherwise fall back to the legacy scheme."""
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
        # The number is spent (and written down) BEFORE the request leaves: a crash can skip numbers, never reuse one.
        self.seq += 1
        seq = self.seq
        if not bootstrap:
            self.challenge = None  # single use: the reply brings the next one
        self._save_proto()
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "socfield-agent/" + VERSION,
            "X-Node-Token": self.config.node_token,
            "X-Timestamp": str(timestamp),
            "X-SF-Nonce": nonce,
            "X-SF-Seq": str(seq),
            "X-SF-Machine": self.tag,
            "X-SF-Signature": self.sign_v2("POST", path, body, timestamp, nonce, seq),
        }
        if not self.bound:
            headers["X-SF-Bind"] = self.fingerprint  # only until the hub confirms: lets a node enrolled before v2 bind itself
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
        if isinstance(extra.get("challenge"), dict):  # refused after authentication (quota, bad batch): the next challenge came along
            self._learn_reply({"challenge": extra["challenge"]})
        elif error.status == 401 and error.code in ("challenge_required", "challenge_mismatch", "seq_replay", "seq_invalid"):
            self.challenge = None
        min_seq = extra.get("min_seq")
        if isinstance(min_seq, int) and not isinstance(min_seq, bool) and min_seq - 1 > self.seq:
            self.seq = min_seq - 1  # resynchronise after a lost state file; the hub only reveals this to a verified caller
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
# telemetry
# --------------------------------------------------------------------------------------------
class Telemetry(object):
    def __init__(self):
        self._last_cpu = self._read_cpu()

    @staticmethod
    def _read_cpu():
        try:
            with open("/proc/stat", "r") as handle:
                fields = [int(x) for x in handle.readline().split()[1:]]
            idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
            return sum(fields), idle
        except (OSError, ValueError, IndexError):
            return None

    def snapshot(self):
        cpu = None
        now = self._read_cpu()
        if now and self._last_cpu:
            total = now[0] - self._last_cpu[0]
            idle = now[1] - self._last_cpu[1]
            if total > 0:
                cpu = round(100.0 * (total - idle) / total, 1)
        self._last_cpu = now

        mem = {}
        try:
            with open("/proc/meminfo", "r") as handle:
                for line in handle:
                    key, _, rest = line.partition(":")
                    mem[key] = int(rest.split()[0])
        except (OSError, ValueError, IndexError):
            pass
        total_mb = mem.get("MemTotal", 0) / 1024.0
        available = mem.get("MemAvailable", mem.get("MemFree", 0))
        used_mb = max(0.0, total_mb - available / 1024.0)

        disk_pct = None
        try:
            stat = os.statvfs("/")
            if stat.f_blocks:
                disk_pct = round(100.0 * (1 - float(stat.f_bavail) / stat.f_blocks), 1)
        except (OSError, AttributeError):
            pass
        try:
            load = [round(x, 2) for x in os.getloadavg()]
        except (OSError, AttributeError):
            load = []
        uptime = 0
        try:
            with open("/proc/uptime", "r") as handle:
                uptime = int(float(handle.read().split()[0]))
        except (OSError, ValueError, IndexError):
            pass
        return {
            "cpu": cpu if cpu is not None else 0.0,
            "ram_used_mb": round(used_mb, 1),
            "ram_total_mb": round(total_mb, 1),
            "disk_used_pct": disk_pct if disk_pct is not None else 0.0,
            "load": load,
            "uptime_s": uptime,
        }


def os_version():
    try:
        with open("/etc/os-release", "r") as handle:
            for line in handle:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')[:100]
    except OSError:
        pass
    return "Linux"


def machine_id():
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(path, "r") as handle:
                value = handle.read().strip()
            if len(value) >= 16:
                return value
        except OSError:
            continue
    return ""


def hardware_fingerprint():
    """Anti-abuse hint sent once at enrolment (ARCHITECTURE.md section 23.1): SHA-256 over the CPU architecture and the
    hardware addresses of the physical network cards (virtual devices have no /sys/class/net/<if>/device). It survives
    a regenerated /etc/machine-id, so one host cannot be enrolled again as a "new" machine on Free workspaces. Empty
    when nothing stable can be read; the hub then relies on the machine id alone. No raw value ever leaves the host."""
    macs = set()
    base = "/sys/class/net"
    try:
        for name in os.listdir(base):
            if not os.path.isdir(os.path.join(base, name, "device")):
                continue
            with open(os.path.join(base, name, "address"), "r") as handle:
                mac = handle.read().strip().lower()
            if re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", mac) and mac != "00:00:00:00:00:00":
                macs.add(mac)
    except OSError:
        pass
    if not macs:
        return ""
    try:
        arch = os.uname()[4]
    except (AttributeError, OSError):
        arch = ""
    return hashlib.sha256(("sfhw1|linux|%s|%s" % (arch, ",".join(sorted(macs)))).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------------------------
# state (FIM baseline + log offsets)
# --------------------------------------------------------------------------------------------
class State(object):
    def __init__(self, directory):
        self.directory = directory
        self.path = os.path.join(directory, "state.json")
        self.data = {"fim": {}, "fim_ready": False, "logs": {}, "fim_scopes": [], "scan_last": 0, "cmd_done": {}}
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
# file integrity monitoring
# --------------------------------------------------------------------------------------------
SYSTEM_DIRS = ("/proc", "/sys", "/dev", "/run", "/boot", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/usr", "/root", "/etc", "/var/lib/socfield")
SKIP_DIRS = (".git", "node_modules", "cache", "vendor")
EXEC_RE = re.compile(r"\.(php\d?|phtml|phar|pht|aspx?|ashx|jsp|cgi|pl|py|sh|htaccess|user\.ini|config)$", re.I)
SUSPICIOUS_CALLS = ("eval", "assert", "base64_decode", "gzinflate", "str_rot13", "shell_exec", "system", "passthru",
                    "exec", "proc_open", "popen", "create_function", "file_put_contents", "curl_exec")
SUSPICIOUS_CALL_RE = re.compile(r"(?<![\w$>:])(%s)\s*\(" % "|".join(SUSPICIOUS_CALLS), re.I)
SUSPICIOUS_NAMES = ("FilesMan", "c99", "r57")


def safe_watch_path(path):
    """A path the server may ask us to watch / scan: absolute, normalised, not a system directory."""
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path or len(path) > 512:
        return None
    clean = os.path.normpath(path)
    if clean != path.rstrip("/") and clean != path:
        return None
    if ".." in clean.split("/") or clean == "/":
        return None
    for system in SYSTEM_DIRS:
        if clean == system or clean.startswith(system + "/"):
            return None
    return clean


# Prompt 43: directories the customer chose in /console (server-side rules: Fim\FimPathPolicy). Unlike safe_watch_path this allows
# /etc/<dir> (the default /etc/nginx), but never the root, a top-level directory, pseudo file systems, scratch space or our own state.
MONITOR_DIR_RE = re.compile(r"^/[A-Za-z0-9._@+~ /-]{1,510}$")
MONITOR_FORBIDDEN = ("proc", "sys", "dev", "run", "boot", "bin", "sbin", "lib", "lib32", "lib64", "libx32", "usr", "root", "snap", "tmp")
MONITOR_FORBIDDEN_DEEP = ("var/lib/socfield", "var/lib/docker", "var/lib/containerd", "var/cache", "var/tmp", "var/run", "var/lock")


def safe_monitor_dir(path):
    """A customer-configured FIM directory, normalised, or None when the agent must refuse to walk it."""
    if not isinstance(path, str) or "\x00" in path or len(path) > 512 or not MONITOR_DIR_RE.match(path):
        return None
    parts = [p for p in path.split("/") if p]
    if len(parts) < 2 or "//" in path or any(p.strip(".") == "" or p != p.strip() for p in parts):
        return None
    joined = "/".join(parts)
    if parts[0] in MONITOR_FORBIDDEN:
        return None
    for tree in MONITOR_FORBIDDEN_DEEP:
        if joined == tree or joined.startswith(tree + "/"):
            return None
    return "/" + joined


def under(path, scope):
    if not scope:
        return True
    return path == scope or path.startswith(scope.rstrip("/") + "/")


def file_owner(uid):
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name[:32]
    except (ImportError, KeyError, OSError):
        return str(uid)


def suspicious_indicators(path):
    """Names of dangerous functions in a small script (no content is ever sent, only these names)."""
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
    """File integrity monitoring.

    Two sets of targets: local ones from SF_FIM_PATHS / SF_WEB_ROOTS (every file) and server-managed web paths
    from the dashboard (filtered by extension / exclude patterns). A target seen for the first time, and one the
    dashboard asked to re-baseline, is recorded silently and reported as a baseline instead of raising alerts.
    """

    def __init__(self, config, state):
        self.config = config
        self.state = state
        self.next_run = 0.0
        self.dynamic = []            # [{"path", "recursive", "ext", "exclude"}] pushed by the server
        self.config_hash = None      # fim_config_hash of the list in `dynamic` (echoed in every heartbeat); None = nothing synced yet
        self.rebaseline = []         # scopes ("" = everything) waiting for the next scan
        self.reports = []            # fim_baseline reports waiting to be sent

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
            self.next_run = 0.0  # pick up new paths right away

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
        removed = [spec["path"] for spec in self.dynamic if spec["path"] not in [c["path"] for c in clean]]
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
        self.state.data["fim"].pop(path, None)

    def remember(self, path):
        try:
            stat = os.stat(path)
            self.state.data["fim"][path] = [self._hash(path), stat.st_size, stat.st_mtime_ns]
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
        relative = os.path.relpath(path, root)
        for pattern in spec["exclude"]:
            if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(relative, pattern) or fnmatch.fnmatch(name, pattern):
                return False
        return True

    def _walk(self):
        seen = 0
        done = set()
        for root, spec in self._targets():
            if os.path.islink(root):
                continue
            if os.path.isfile(root):
                if root not in done:
                    done.add(root)
                    seen += 1
                    yield root
                continue
            recursive = True if spec is None else spec["recursive"]
            for base, dirs, files in os.walk(root, followlinks=False):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS] if recursive else []
                for name in files:
                    path = os.path.join(base, name)
                    if path in done or not self._wanted(path, root, spec):
                        continue
                    done.add(path)
                    seen += 1
                    if seen > self.config.fim_max_files:
                        log("FIM file limit reached (%d); raise SF_FIM_MAX_FILES to cover more" % self.config.fim_max_files)
                        return
                    yield path

    def _hash(self, path):
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()

    def scan(self):
        """Returns FIM alert dicts. The first run (and any new / re-baselined scope) only builds the baseline."""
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
                if os.path.islink(path):
                    continue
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
                    current[path] = previous  # unreadable this round: keep the old baseline
        self.state.data["fim"] = current
        self.state.data["fim_ready"] = True

        # Baseline reports for the dashboard.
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
                 "size": stat.st_size, "mtime": int(stat.st_mtime), "occurred_at": now,
                 "mode": "%o" % statmod.S_IMODE(stat.st_mode), "owner": file_owner(stat.st_uid)}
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
# log tailing
# --------------------------------------------------------------------------------------------
class Tailer(object):
    """Follows a log file across rotation; offsets persist in the state file. Starts at EOF on first use."""

    MAX_LINE = 8192

    def __init__(self, name, path, state):
        self.name = name
        self.path = path
        self.state = state

    def read(self, max_lines=2000):
        if not self.path:
            return []
        entry = self.state.data["logs"].get(self.name)
        try:
            stat = os.stat(self.path)
        except OSError:
            return []
        ident = "%d:%d" % (stat.st_dev, stat.st_ino)
        if entry is None or entry.get("path") != self.path:
            entry = {"path": self.path, "id": ident, "offset": stat.st_size}
        elif entry["id"] != ident or stat.st_size < entry["offset"]:
            entry = {"path": self.path, "id": ident, "offset": 0}  # rotated or truncated
        lines = []
        try:
            with open(self.path, "rb") as handle:
                handle.seek(entry["offset"])
                while len(lines) < max_lines:
                    raw = handle.readline(self.MAX_LINE)
                    if not raw:
                        break
                    if not raw.endswith(b"\n") and len(raw) < self.MAX_LINE:
                        break  # partial line, finish it next round
                    entry["offset"] = handle.tell()
                    lines.append(raw.decode("utf-8", "replace").rstrip("\r\n"))
        except OSError as error:
            log("cannot read %s: %s" % (self.path, error))
        self.state.data["logs"][self.name] = entry
        return lines


MONTHS = {m: i + 1 for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}
SSH_FAILED = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+) port (\d+)")
SSH_INVALID = re.compile(r"Invalid user (\S*) from ([0-9a-fA-F:.]+)")
SSH_ACCEPTED = re.compile(r"Accepted (\S+) for (\S+) from ([0-9a-fA-F:.]+) port (\d+)")
NGINX = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\S+) "([^"]*)" "([^"]*)"')
SCANNER_UA = re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|acunetix|nessus|wpscan|dirbuster|gobuster|havij|netsparker", re.I)
PATH_RULES = [
    ("sqli", "high", re.compile(r"(?:union(?:%20|\+|\s)+select|information_schema|sleep\(\d|benchmark\(|(?:%27|')(?:%20|\+|\s)*(?:or|and)(?:%20|\+|\s)+\d|--(?:%20|\+|\s)|/\*\*/)", re.I)),
    ("lfi", "high", re.compile(r"(?:\.\./|%2e%2e(?:%2f|/)|/etc/passwd|/proc/self|php://(?:input|filter)|data://)", re.I)),
    ("rce", "high", re.compile(r"(?:;|%3b|\|)\s*(?:cat|wget|curl|nc|bash|sh)\b|\$\(|`|%24%28|\bcmd=|\bexec=", re.I)),
    ("webshell", "high", re.compile(r"(?:c99|r57|wso|b374k|china ?chopper|webshell|shell)\.(?:php|asp|aspx|jsp)|[?&](?:cmd|c|exec)=.*(?:whoami|id|uname)", re.I)),
    ("recon", "low", re.compile(
        r"(?:/\.env|/\.git/|/\.svn/|/\.hg/|/\.ds_store|/wp-login\.php|/xmlrpc\.php|/phpmyadmin|/pma/|/adminer|/\.aws/|"
        r"/\.ssh/|/id_rsa|/server-status|/actuator|/config\.json|/vendor/phpunit|/wp-config\.php|/phpinfo\.php|"
        r"/\.htpasswd|/\.npmrc|/\.docker|/docker-compose\.ya?ml|"
        r"\.(?:sql|bak|old|orig|swp|dump)(?:\?|$))", re.I)),
]
# Subset of the recon paths whose HTTP 200 answer means a secret, backup or admin tool is exposed (not wp-login / xmlrpc,
# which are normally public). Used only to raise the severity of the event; the server classifies on its own as well.
EXPOSED_RE = re.compile(
    r"(?:/\.env|/\.git/|/\.svn/|/\.hg/|/\.aws/|/\.ssh/|/id_rsa|/\.htpasswd|/\.npmrc|/docker-compose\.ya?ml|"
    r"/phpmyadmin|/adminer|/phpinfo\.php|/server-status|/actuator|/vendor/phpunit|"
    r"\.(?:sql|bak|old|orig|swp|dump)(?:\?|$))", re.I)
UNMAPPED_RE = re.compile(r'^(\S+)\s+\S+\s+\[([^\]]+)\]\s+"([^"]*)"\s+"([^"]*)"\s+(\d{3})(?:\s+(?:\d+|-))?(?:\s+"([^"]*))?')
UNMAPPED_REQUEST = re.compile(r"^([A-Za-z]{3,10})\s+(\S+)")
WAF_ID = re.compile(r'\[id "(\d+)"\]')
WAF_MSG = re.compile(r'\[msg "([^"]{1,200})"\]')
WAF_CLIENT = re.compile(r"(?:client: |\[client )([0-9a-fA-F:.]+)")
WAF_HOST = re.compile(r'host: "([^"]{1,253})"')
WAF_URI = re.compile(r'request: "[A-Z]+ ([^ "]{1,500})')


HTTP_KEYS = ("requests", "s200", "s2xx", "s3xx", "s4xx", "s444", "s499", "s5xx")


def new_http_counters():
    return dict((key, 0) for key in HTTP_KEYS)


def count_http(counters, code):
    """One request into the HTTP status buckets the dashboard reports (src/Telemetry/TrafficRecorder.php)."""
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


def waf_category(rule_id):
    prefix = str(rule_id)[:3]
    return {"941": "xss", "942": "sqli", "930": "lfi", "931": "rfi", "932": "rce", "933": "rce",
            "934": "rce", "913": "recon", "920": "protocol", "921": "protocol", "949": "waf_block",
            "980": "waf_block"}.get(prefix, "waf")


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
    """Prompt 44: the Host header of a request that reached the catch-all vhost -> (host, kind).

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
    """Turns log lines into SocField events. Local rate caps keep a noisy attack from flooding the API."""

    def __init__(self):
        self.registered = None                                       # RegisteredHosts, set by the Agent (Prompt 44)
        self.cve = None                                              # CveRules, set by the Agent (Prompt 40)
        self.failures = collections.defaultdict(collections.deque)  # ip -> timestamps (ssh)
        self.escalated = {}                                          # (kind, ip) -> time
        self.requests = collections.defaultdict(collections.deque)  # ip -> timestamps (nginx)
        self.http = new_http_counters()
        self.emitted = collections.deque()                          # timestamps for the global cap
        self.max_events_per_minute = 300
        self.unmapped_hits = collections.OrderedDict()              # (host, ip, method, path, status) -> hit

    def unmapped(self, line):
        """Nginx catch-all (444) log: aggregated per cycle by flush_unmapped(), so a spray of requests is one event."""
        match = UNMAPPED_RE.match(line)
        if not match:
            return []
        ip, stamp, raw_host, raw_request, raw_status, agent = match.groups()
        if not re.match(r"^[0-9a-fA-F:.]{2,45}$", ip):
            return []
        host, kind = classify_host_header(raw_host)
        requested = re.sub(r"[^\x21-\x7e]", "?", raw_host.strip())[:120]
        if kind == "hostname" and self.registered is not None and self.registered.contains(host):
            count_http(self.http, int(raw_status))
            return []   # the tenant's own website: not a rogue domain
        request = UNMAPPED_REQUEST.match(raw_request)
        method = request.group(1).upper() if request else ""
        if method not in ("GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH"):
            method = ""
        path = request.group(2) if request else ""
        if not path.startswith("/"):
            path = "/"
        path = re.sub(r"[^\x20-\x7e]", "?", path)[:180]
        key = (host, ip, method, path, int(raw_status))
        count_http(self.http, int(raw_status))
        hit = self.unmapped_hits.get(key)
        if hit is not None:
            hit["count"] += 1
        elif len(self.unmapped_hits) < 500:
            self.unmapped_hits[key] = {"count": 1, "agent": (agent or "")[:180], "at": parse_nginx_time(stamp) or int(time.time()),
                                       "kind": kind, "requested": requested}
        return []

    def flush_unmapped(self, limit=30):
        events = []
        hits, self.unmapped_hits = self.unmapped_hits, collections.OrderedDict()
        for (host, ip, method, path, status), hit in hits.items():
            if len(events) >= limit:
                break
            # Prompt 44: event_type UNMAPPED_DOMAIN; host is the exact requested hostname, or "direct-ip" for a missing / IP-literal Host.
            event = {"occurred_at": hit["at"], "source": "nginx", "category": "rogue_host", "event_type": "UNMAPPED_DOMAIN", "severity": "medium",
                     "action": "blocked", "ip": ip, "path": path, "status_code": status,
                     "user_agent": hit["agent"],
                     "details": {"count": hit["count"], "host": host, "host_kind": hit["kind"], "requested_host": hit["requested"]}}
            if hit["kind"] != "invalid":
                event["host"] = host
            if method:
                event["method"] = method
            events.append(event)
        return events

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

    def ssh(self, line):
        now = int(time.time())
        events = []
        match = SSH_FAILED.search(line)
        if match:
            user, ip = match.group(1), match.group(2)
            queue = self.failures[ip]
            queue.append(now)
            while queue and queue[0] < now - 60:
                queue.popleft()
            if self._allow():
                events.append({"occurred_at": now, "source": "ssh", "category": "bruteforce", "severity": "low",
                               "action": "observed", "ip": ip, "details": {"user": user, "event": "failed_login"}})
            if len(queue) >= 10 and self._once("ssh_brute", ip, 600):
                events.append({"occurred_at": now, "source": "ssh", "category": "bruteforce", "severity": "high",
                               "action": "observed", "ip": ip, "rule_id": "ssh-burst",
                               "details": {"failures_last_minute": len(queue), "user": user}})
            return events
        match = SSH_INVALID.search(line)
        if match and self._allow():
            events.append({"occurred_at": now, "source": "ssh", "category": "recon", "severity": "low", "action": "observed",
                           "ip": match.group(2), "details": {"user": match.group(1), "event": "invalid_user"}})
            return events
        match = SSH_ACCEPTED.search(line)
        if match:
            user = match.group(2)
            events.append({"occurred_at": now, "source": "ssh", "category": "ssh_login",
                           "severity": "medium" if user == "root" else "info", "action": "observed",
                           "ip": match.group(3), "details": {"user": user, "method": match.group(1)}})
        return events

    def nginx(self, line):
        match = NGINX.match(line)
        if not match:
            return []
        ip, stamp, method, uri, status, _size, _referer, agent = match.groups()
        now = int(time.time())
        occurred = parse_nginx_time(stamp) or now
        code = int(status)
        count_http(self.http, code)

        events = []
        queue = self.requests[ip]
        queue.append(now)
        while queue and queue[0] < now - 60:
            queue.popleft()
        if len(self.requests) > 20000:
            self.requests = collections.defaultdict(collections.deque, {k: v for k, v in self.requests.items() if v and v[-1] >= now - 60})
        if len(queue) > 300 and self._once("flood", ip, 300):
            events.append({"occurred_at": occurred, "source": "nginx", "category": "ddos", "severity": "medium",
                           "action": "observed", "ip": ip, "rule_id": "req-flood", "details": {"requests_last_minute": len(queue)}})

        decoded = urllib.parse.unquote(uri)
        category = severity = None
        for name, level, pattern in PATH_RULES:
            if pattern.search(uri) or pattern.search(decoded):
                category, severity = name, level
                break
        if category is None and SCANNER_UA.search(agent):
            category, severity = "recon", "low"
        if category is not None and self._allow():
            event = {"occurred_at": occurred, "source": "nginx", "category": category, "severity": severity,
                     "action": "observed", "ip": ip, "method": method, "path": uri[:2048], "status_code": code,
                     "user_agent": agent[:512]}
            if category == "recon" and code == 200 and (EXPOSED_RE.search(uri) or EXPOSED_RE.search(decoded)):
                # A secret / tool path that answered 200 OK is not a probe any more: the file or panel is exposed.
                event["severity"] = "high"
                event["details"] = {"exposed": True, "bytes": int(_size) if _size.isdigit() else 0}
            events.append(event)
        if self.cve is not None and self.cve.rules:
            for rule in self.cve.match(method, uri, agent):
                if not self._once("cve:" + rule["id"], ip, 60) or not self._allow():
                    continue
                blocked = code in (403, 406, 429, 444)   # the edge or the web server already refused it
                events.append({"occurred_at": occurred, "source": "nginx", "category": "cve_exploit", "severity": rule["sev"],
                               "action": "blocked" if blocked else "observed", "ip": ip, "method": method, "path": uri[:2048],
                               "status_code": code, "user_agent": agent[:512], "rule_id": rule["id"],
                               "details": {"virtual_patch": True, "refused": blocked}})
        return events

    def waf(self, line):
        now = int(time.time())
        rule = WAF_ID.search(line)
        if line.startswith("{"):
            try:
                doc = json.loads(line)
                tx = doc.get("transaction", {})
                messages = tx.get("messages") or []
                first = (messages[0].get("details", {}) if messages else {})
                rule_id = str(first.get("ruleId", ""))
                if not rule_id:
                    return []
                ip = tx.get("client_ip")
                action = "blocked" if (tx.get("response", {}).get("http_code") in (403, 406)) else "observed"
                if not self._allow():
                    return []
                return [{"occurred_at": now, "source": "waf", "category": waf_category(rule_id),
                         "severity": "high" if action == "blocked" else "medium", "action": action, "ip": ip,
                         "host": (tx.get("request", {}).get("headers", {}) or {}).get("Host"),
                         "path": (tx.get("request", {}).get("uri") or "")[:2048], "rule_id": rule_id,
                         "details": {"msg": (messages[0].get("message", "") if messages else "")[:200]}}]
            except (ValueError, AttributeError, TypeError, IndexError):
                return []
        if "ModSecurity" not in line or not rule:
            return []
        client = WAF_CLIENT.search(line)
        msg = WAF_MSG.search(line)
        host = WAF_HOST.search(line)
        uri = WAF_URI.search(line)
        blocked = "Access denied" in line
        if not client or not self._allow():
            return []
        return [{"occurred_at": now, "source": "waf", "category": waf_category(rule.group(1)),
                 "severity": "high" if blocked else "medium", "action": "blocked" if blocked else "observed",
                 "ip": client.group(1), "host": host.group(1) if host else None,
                 "path": uri.group(1) if uri else None, "rule_id": rule.group(1),
                 "details": {"msg": msg.group(1) if msg else ""}}]

    def take_http(self):
        snapshot = dict(self.http)
        self.http = new_http_counters()
        return snapshot


def parse_nginx_time(stamp):
    # 10/Oct/2000:13:55:36 +0000
    try:
        day, month, rest = stamp.split("/", 2)
        year, hour, minute, second_zone = rest.split(":", 3)
        second, zone = second_zone.split(" ")
        sign = -1 if zone.startswith("-") else 1
        offset = sign * (int(zone[1:3]) * 3600 + int(zone[3:5]) * 60)
        local = calendar.timegm((int(year), MONTHS[month], int(day), int(hour), int(minute), int(second), 0, 0, 0))
        return int(local - offset)
    except (ValueError, KeyError, IndexError):
        return None


# --------------------------------------------------------------------------------------------
# Scanner V2: malware / webshell detection on this host (same rules as the legacy sensor)
# --------------------------------------------------------------------------------------------
SCAN_SKIP_DIRS = {
    "node_modules", ".git", ".svn", ".hg", ".cache", ".npm", ".composer", ".cargo", ".rustup", ".nvm",
    ".pm2", ".local", "__pycache__", "site-packages", "dist-packages", ".venv", "venv",
}
PHP_SUFFIXES = {".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".php8", ".pht", ".phar"}
SCRIPT_SUFFIXES = PHP_SUFFIXES | {".inc", ".py", ".pl", ".cgi", ".sh"}
JS_SUFFIXES = {".js", ".mjs", ".cjs"}
EXEC_SUFFIXES = {".php", ".phtml", ".php5", ".phar"}  # PHP_IN_UPLOADS: only scripts that can really run
UPLOAD_MARKERS = ("/wp-content/uploads/", "/wp-content/blogs.dir/", "/public/uploads/", "/storage/app/public/", "/data/attachments/")
UPLOAD_EXCLUDE = ("/vendor/", "/cache/")
ENTROPY_SKIP_DIRS = ("/lang/", "/languages/", "/i18n/", "/vendor/")
ENTROPY_SKIP_SUFFIXES = (".l10n.php", ".mo", ".po")
ENTROPY_RUN = 500
ENTROPY_LIMIT = 5.8
DOT_PHP_OK = {".php-cs-fixer.php", ".php-cs-fixer.dist.php", ".phpstorm.meta.php", ".php_cs.php", ".php_cs.dist.php"}
SCAN_MAX_READ = 16 * 1024 * 1024
SCAN_CHUNK = 64 * 1024
SCAN_OVERLAP = 1024
SCAN_MAX_FINDINGS = 2000
STOP_POLL_FILES = 500
SEVERITY_RANK = {"MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

_SUPER = rb"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b"
_WRAP = rb"(?:(?:base64_decode|stripslashes|urldecode|rawurldecode|trim|gzinflate|gzuncompress|str_rot13|strrev|hex2bin)\s*\(\s*)*"
_SINK = rb"(?<![\w$>:])(?:eval|assert|system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec|create_function)"
_LONG_RUN = re.compile(rb"[A-Za-z0-9+/=_\\%\-]{" + str(ENTROPY_RUN + 1).encode() + rb",}")
_PRIMITIVE = re.compile(rb"(?<![\w$>:])(?:base64_decode|gzinflate|gzuncompress|str_rot13|eval|assert)\s*\(", re.I)
# One-hop flow for DANGEROUS_RCE_SUPERGLOBAL: `$c = $_POST['c']; ... system($c)`. Group 2 is set only when the assignment reads a superglobal.
_ASSIGN = re.compile(rb"(\$[A-Za-z_]\w*)\s*=(?![=>])\s*(?:@\s*)?(" + _WRAP + _SUPER + rb")?", re.I)
_VAR_SINK = re.compile(rb"(?:" + _SINK + rb"\s*\(|(?<![\w$>:])(?:include|require)(?:_once)?\b\s*\(?)\s*(?:@\s*)?" + _WRAP + rb"(\$[A-Za-z_]\w*)", re.I)

PHP_RULES = (
    ("OBFUSCATED_EVAL_BASE64", "CRITICAL", (
        re.compile(rb"\b(?:eval|assert)\s*\(\s*(?:@\s*)?(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|rawurldecode|convert_uudecode|strrev)\s*\(", re.I),
    )),
    ("OBFUSCATED_GZINFLATE_ROT13", "HIGH", (
        re.compile(rb"\bgz(?:inflate|uncompress)\s*\(\s*(?:str_rot13|base64_decode)\s*\(", re.I),
    )),
    ("DANGEROUS_RCE_SUPERGLOBAL", "CRITICAL", (
        re.compile(_SINK + rb"\s*\(\s*(?:@\s*)?" + _WRAP + _SUPER, re.I),
        re.compile(rb"(?:=|\becho|\bprint|\breturn|\()\s*@?\s*`[^`\n\"']{0,80}" + _SUPER + rb"[^`\n]{0,80}`", re.I),
        re.compile(rb"(?<![\w$>:])(?:include|require)(?:_once)?\s*\(?\s*(?:@\s*)?" + _WRAP + _SUPER, re.I),
    )),
    ("DYNAMIC_FUNCTION_EXEC", "HIGH", (
        re.compile(rb"\$[A-Za-z_]\w*\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\s*\[", re.I),
        re.compile(rb"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]\n]{1,60}\]\s*\(", re.I),
        re.compile(rb"\b(?:call_user_func(?:_array)?|array_map|array_filter|usort|uasort|uksort|array_walk|register_shutdown_function)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b", re.I),
    )),
    ("PREG_REPLACE_EVAL", "HIGH", (
        re.compile(rb"preg_replace\s*\(\s*['\"][^'\"\n]{1,80}/[a-z]*e[a-z]*['\"]\s*,", re.I),
    )),
)
JS_RULES = (
    ("JS_OBFUSCATED_EXEC", "HIGH", (
        re.compile(rb"\beval\s*\(\s*(?:atob|Buffer\.from)\s*\(", re.I),
        re.compile(rb"new\s+Function\s*\(\s*(?:atob|Buffer\.from)\s*\(", re.I),
        re.compile(rb"child_process[^\n]{0,120}\b(?:exec|execSync|spawn)\s*\(\s*req\.(?:query|body|params)", re.I),
    )),
)
PY_RULES = (
    ("PY_OBFUSCATED_EXEC", "HIGH", (
        re.compile(rb"\bexec\s*\(\s*(?:base64\.b64decode|zlib\.decompress|codecs\.decode|bytes\.fromhex)\s*\(", re.I),
        re.compile(rb"\bos\.(?:system|popen)\s*\(\s*request\.(?:args|form|values|GET|POST)", re.I),
        re.compile(rb"\beval\s*\(\s*request\.(?:args|form|values|GET|POST)", re.I),
    )),
)
# Mirrors src/Scanner/Signatures.php: verdict per rule and the score model.
RULE_VERDICT = {
    "OBFUSCATED_EVAL_BASE64": "webshell", "OBFUSCATED_GZINFLATE_ROT13": "malicious", "DANGEROUS_RCE_SUPERGLOBAL": "webshell",
    "DYNAMIC_FUNCTION_EXEC": "malicious", "PREG_REPLACE_EVAL": "malicious", "HIDDEN_DOT_PHP": "suspicious",
    "PHP_IN_UPLOADS": "suspicious", "HIGH_ENTROPY_PAYLOAD": "suspicious", "JS_OBFUSCATED_EXEC": "malicious",
    "PY_OBFUSCATED_EXEC": "malicious",
}
VERDICT_RANK = {"suspicious": 1, "malicious": 2, "webshell": 3}
BASE_SCORE = {"MEDIUM": 50, "HIGH": 75, "CRITICAL": 90}


def file_ext(lower):
    idx = lower.rfind(".")
    return lower[idx:] if idx >= 0 else ""


def scan_candidate(name):
    ext = file_ext(name.lower())
    return ext in SCRIPT_SUFFIXES or ext in JS_SUFFIXES


def shannon(counts, total):
    if total <= 0:
        return 0.0
    return -sum((n / float(total)) * math.log2(n / float(total)) for n in counts.values() if n)


def note_flow(window, tainted, cleaned, sinks):
    for match in _ASSIGN.finditer(window):
        (tainted if match.group(2) is not None else cleaned).add(match.group(1))
    for match in _VAR_SINK.finditer(window):
        sinks.add(match.group(1))


def inspect_file(path, name, size, in_vendor):
    """Rules for one file. Streams it once: SHA-256, byte histogram and regexes together.
    Returns (sha256, [rule ids], worst severity, entropy or None) or None when the file is clean."""
    lower = name.lower()
    ext = file_ext(lower)
    hits = {}

    def hit(rule, severity):
        if rule not in hits:
            hits[rule] = severity

    norm = path.replace("\\", "/").lower()
    dirnorm = norm[: norm.rfind("/") + 1]
    if lower.startswith(".") and ext in PHP_SUFFIXES and lower not in DOT_PHP_OK:
        hit("HIDDEN_DOT_PHP", "HIGH")
    if ext in EXEC_SUFFIXES and any(m in dirnorm for m in UPLOAD_MARKERS) and not any(s in dirnorm for s in UPLOAD_EXCLUDE):
        if not (lower == "index.php" and size <= 64):  # WordPress "Silence is golden"
            hit("PHP_IN_UPLOADS", "HIGH")
    entropy_eligible = (ext in PHP_SUFFIXES and ext != ".phar" and not in_vendor and not lower.endswith(ENTROPY_SKIP_SUFFIXES)
                        and not any(s in dirnorm for s in ENTROPY_SKIP_DIRS))
    if ext in PHP_SUFFIXES or ext == ".inc":
        rules = PHP_RULES
    elif ext == ".py":
        rules = PY_RULES
    elif ext in JS_SUFFIXES and not lower.endswith(".min.js"):
        rules = JS_RULES
    else:
        rules = ()
    read_content = bool(rules) and not in_vendor and size <= SCAN_MAX_READ
    if not read_content and not hits:
        return None

    digest = hashlib.sha256()
    total = 0
    tail = b""
    run_entropy = 0.0
    has_primitive = False
    flow = rules is PHP_RULES
    tainted, cleaned, sinks = set(), set(), set()
    try:
        with open(path, "rb") as handle:
            while total < SCAN_MAX_READ:
                chunk = handle.read(SCAN_CHUNK)
                if not chunk:
                    break
                digest.update(chunk)
                total += len(chunk)
                if not read_content:
                    continue
                window = tail + chunk
                for rule, severity, patterns in rules:
                    if rule in hits:
                        continue
                    if any(pattern.search(window) for pattern in patterns):
                        hit(rule, severity)
                if flow and "DANGEROUS_RCE_SUPERGLOBAL" not in hits:
                    note_flow(window, tainted, cleaned, sinks)
                if entropy_eligible:
                    if not has_primitive and _PRIMITIVE.search(window):
                        has_primitive = True
                    for index, match in enumerate(_LONG_RUN.finditer(window)):
                        if index >= 3:
                            break
                        sample = match.group()[:4096]
                        run_entropy = max(run_entropy, shannon(collections.Counter(sample), len(sample)))
                tail = window[-SCAN_OVERLAP:]
    except OSError:
        return None
    # A variable that is also assigned anything else (a cast, a sanitizer, a constant) is not counted as user-controlled.
    if flow and sinks & (tainted - cleaned):
        hit("DANGEROUS_RCE_SUPERGLOBAL", "CRITICAL")
    if entropy_eligible and has_primitive and run_entropy > ENTROPY_LIMIT:
        hit("HIGH_ENTROPY_PAYLOAD", "MEDIUM")
    if not hits:
        return None
    worst = max(hits.values(), key=lambda value: SEVERITY_RANK[value])
    return digest.hexdigest(), list(hits), worst, (round(run_entropy, 3) if run_entropy > 0 else None)


def build_finding(path, st, found):
    digest, rules, severity, entropy = found
    verdict = max((RULE_VERDICT.get(r, "suspicious") for r in rules), key=lambda v: VERDICT_RANK[v])
    score = min(100, BASE_SCORE[severity] + 5 * (len(rules) - 1))
    clean = re.sub(r"[^\x20-\x7e]", "?", path)[:1024]
    finding = {"file_path": clean, "verdict": verdict, "severity": severity.lower(), "score": score, "signatures": rules,
               "file_sha256": digest, "file_size": int(st.st_size), "file_mtime": int(st.st_mtime)}
    if entropy is not None:
        finding["entropy"] = entropy
    return finding


class Scanner(object):
    """Background malware / webshell scan with the hub's start / stop semantics."""

    def __init__(self, config, state, roots_fn):
        self.config = config
        self.state = state
        self.roots_fn = roots_fn
        self.lock = threading.Lock()
        self.halt = threading.Event()   # the dashboard asked to stop
        self.shutdown = threading.Event()  # the daemon is exiting
        self.thread = None
        self.next_auto = 0.0
        self.priority_fn = None   # set by the Agent when malware_scanner.py is present
        self.priority = ""
        self.s = {"state": "idle", "target": None, "total": 0, "scanned": 0, "findings": [], "sent": 0, "started": None,
                  "finished": None, "error": None, "full": False, "dirty": False}

    def running(self):
        with self.lock:
            return self.s["state"] in ("running", "stopping")

    def _roots_for(self, target):
        roots = self.roots_fn()
        if not target or target.upper() == "FULL":
            return roots, "FULL"
        clean = safe_watch_path(target)
        if clean is None:
            raise ValueError("scan path refused")
        try:
            real = os.path.realpath(clean)
        except OSError:
            raise ValueError("scan path not found")
        if not os.path.isdir(real):
            raise ValueError("scan path is not a directory")
        if not any(under(real, os.path.realpath(root)) for root in roots):
            raise ValueError("scan path is outside the monitored roots")
        return [real], clean

    def start(self, target):
        """Returns (started, message). A refused path raises ValueError."""
        roots, label = self._roots_for(target)
        if not roots:
            raise ValueError("no web roots to scan (set SF_WEB_ROOTS or add monitored paths in the dashboard)")
        with self.lock:
            if self.s["state"] in ("running", "stopping"):
                return False, "a scan is already running"
            self.halt.clear()
            self.s.update({"state": "running", "target": label, "total": 0, "scanned": 0, "findings": [], "sent": 0,
                           "started": int(time.time()), "finished": None, "error": None, "full": False, "dirty": True})
        self.thread = threading.Thread(target=self._run, args=(roots, label), name="sf-scan", daemon=True)
        self.thread.start()
        return True, "scan started"

    def request_stop(self):
        with self.lock:
            if self.s["state"] != "running":
                return False
            self.s["state"] = "stopping"
            self.s["dirty"] = True
        self.halt.set()
        return True

    def note_stopped_idle(self):
        """The dashboard asked to stop but nothing is running: confirm so the flag clears."""
        with self.lock:
            if self.s["state"] not in ("running", "stopping"):
                self.s.update({"state": "stopped", "finished": int(time.time()), "dirty": True})

    def fail(self, message):
        with self.lock:
            self.s.update({"state": "failed", "error": message[:480], "finished": int(time.time()), "dirty": True})

    def _walk(self, roots, counting):
        for root in roots:
            for base, dirs, files in os.walk(root, followlinks=False):
                if self.halt.is_set() or self.shutdown.is_set():
                    return
                dirs[:] = [d for d in dirs if d.lower() not in SCAN_SKIP_DIRS]
                in_vendor = "vendor" in {p.lower() for p in base.split(os.sep)}
                for name in files:
                    if scan_candidate(name):
                        yield base, name, in_vendor

    def _run(self, roots, label):
        # Prompt 45: nice 19 for this scan thread, through malware_scanner.lower_priority(), which probes os.nice() in a throw-away child first
        # (the hardened unit denies @resources syscalls and a blocked syscall kills the caller). Without the module, or when the sandbox
        # forbids it, CPUQuota in the unit and the short sleeps below keep the scan polite instead.
        if self.priority_fn is not None:
            try:
                self.priority = self.priority_fn()
            except Exception:
                self.priority = "unchanged"
        started = time.time()
        complete = True
        stopped = False
        outcome = "completed"
        try:
            total = 0
            for _item in self._walk(roots, True):
                total += 1
                if total % STOP_POLL_FILES == 0 and self.halt.is_set():
                    break
            with self.lock:
                self.s["total"] = total
                self.s["dirty"] = True
            visited = 0
            for base, name, in_vendor in self._walk(roots, False):
                if self.shutdown.is_set() or time.time() - started > self.config.scan_max_seconds:
                    complete = False
                    break
                path = os.path.join(base, name)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if not statmod.S_ISREG(st.st_mode):
                    continue
                visited += 1
                if visited % 50 == 0:
                    time.sleep(0.005)
                found = inspect_file(path, name, int(st.st_size), in_vendor)
                with self.lock:
                    self.s["scanned"] = min(visited, max(total, visited))
                    self.s["total"] = max(self.s["total"], visited)
                    if found is not None and len(self.s["findings"]) < SCAN_MAX_FINDINGS:
                        self.s["findings"].append(build_finding(path, st, found))
                # halt mirrors the hub's stop_requested (the scan_stop command); files_scanned keeps the count reached so far.
                if visited % STOP_POLL_FILES == 0 and self.halt.is_set():
                    break
            if self.halt.is_set():
                stopped = True
                complete = False
            outcome = "stopped" if stopped else "completed"
        except Exception as error:  # a scan failure must never take the agent down
            outcome = "failed"
            complete = False
            with self.lock:
                self.s["error"] = ("scan error: %s" % error)[:480]
        with self.lock:
            self.s["state"] = outcome
            self.s["finished"] = int(time.time())
            # Only a complete pass over every monitored root counts as "everything that is still bad".
            self.s["full"] = bool(complete and outcome == "completed" and label == "FULL")
            self.s["dirty"] = True
        if outcome == "completed":
            self.state.data["scan_last"] = int(time.time())  # persisted by the main loop (single writer)

    def tick(self, plan_hours):
        """Starts the scheduled scan when due. SF_SCAN_HOURS overrides the plan's policy; 0 disables it."""
        hours = plan_hours
        if self.config.scan_hours != "":
            try:
                hours = float(self.config.scan_hours)
            except ValueError:
                hours = plan_hours
        if not hours or hours <= 0:
            return
        now = time.time()
        if self.next_auto == 0.0:
            last = float(self.state.data.get("scan_last") or 0)
            self.next_auto = last + hours * 3600 if last > 0 else now + 900  # never scanned: wait 15 minutes after boot
        if now >= self.next_auto and not self.running():
            self.next_auto = now + hours * 3600
            try:
                self.start("FULL")
            except ValueError as error:
                log("scheduled scan skipped: %s" % error)

    def status(self):
        """scan_status for the next batch, or None when nothing changed since the last one."""
        with self.lock:
            if not self.s["dirty"]:
                return None
            if self.s["state"] in ("completed", "stopped", "failed") and len(self.s["findings"]) > self.s["sent"]:
                return None  # report the end of the scan together with its last findings, never before them
            self.s["dirty"] = False if self.s["state"] not in ("running", "stopping") else True
            report = {"state": self.s["state"], "target_path": None if self.s["target"] in (None, "FULL") else self.s["target"],
                      "files_total": int(self.s["total"]), "files_scanned": int(self.s["scanned"]),
                      "findings_count": len(self.s["findings"]), "last_error": self.s["error"]}
            if self.s["started"]:
                report["started_at"] = self.s["started"]
            if self.s["finished"]:
                report["finished_at"] = self.s["finished"]
            if self.s["state"] == "completed":
                report["full"] = bool(self.s["full"])
            return report

    def take_findings(self, limit=50):
        with self.lock:
            batch = self.s["findings"][self.s["sent"]:self.s["sent"] + limit]
            self.s["sent"] += len(batch)
            return batch

    def unsent_findings(self):
        with self.lock:
            return len(self.s["findings"]) - self.s["sent"]

    def mark_dirty(self):
        with self.lock:
            self.s["dirty"] = True

    def put_back(self, count):
        with self.lock:
            self.s["sent"] = max(0, self.s["sent"] - count)


# --------------------------------------------------------------------------------------------
# quarantine (opt-in: SF_ALLOW_QUARANTINE=1 and write access to the web files)
# --------------------------------------------------------------------------------------------
class Quarantine(object):
    def __init__(self, config, roots_fn):
        self.config = config
        self.roots_fn = roots_fn
        self.manifest_path = os.path.join(config.quarantine_dir, "manifest.json")

    def available(self):
        if not self.config.allow_quarantine:
            return False
        try:
            os.makedirs(self.config.quarantine_dir, exist_ok=True)
            os.chmod(self.config.quarantine_dir, 0o700)
            return os.access(self.config.quarantine_dir, os.W_OK)
        except OSError:
            return False

    def _manifest(self):
        try:
            with open(self.manifest_path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self, data):
        os.makedirs(self.config.quarantine_dir, exist_ok=True)
        tmp = self.manifest_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        os.replace(tmp, self.manifest_path)

    def _under_roots(self, real):
        for root in self.roots_fn():
            try:
                if under(real, os.path.realpath(root)):
                    return True
            except OSError:
                continue
        return False

    @staticmethod
    def _target(path):
        if not isinstance(path, str) or not re.match(r"^/[\x20-\x7e]{3,511}$", path):
            raise ValueError("path refused")
        parts = path.split("/")
        if ".." in parts or "." in parts or not scan_candidate(parts[-1]):
            raise ValueError("path refused: not a scannable script")
        return path

    @staticmethod
    def _sha256(path):
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(SCAN_CHUNK), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def path_of(self, path):
        """Where the quarantined copy of `path` lives (from the manifest), or None."""
        entry = self._manifest().get(path)
        return str(entry.get("qpath"))[:512] if isinstance(entry, dict) and entry.get("qpath") else None

    def quarantine(self, path, sha256):
        if not self.available():
            raise ValueError("quarantine is not enabled on this host (SF_ALLOW_QUARANTINE=1)")
        path = self._target(path)
        try:
            info = os.lstat(path)
        except OSError:
            raise ValueError("file not found")
        if not statmod.S_ISREG(info.st_mode):
            raise ValueError("not a regular file")
        if not self._under_roots(os.path.realpath(path)):
            raise ValueError("path outside the monitored roots")
        digest = self._sha256(path)
        if sha256 and digest != str(sha256).lower():
            raise ValueError("file changed since it was reported; rescan first")
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(path))[:100]
        dest = os.path.join(self.config.quarantine_dir, "%d_%s_%s" % (int(time.time()), digest[:8], safe))
        manifest = self._manifest()
        previous = manifest.get(path)
        manifest[path] = {"qpath": dest, "mode": statmod.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid,
                          "sha256": digest, "at": int(time.time())}
        self._save(manifest)  # first: no manifest entry, no move
        try:
            shutil.move(path, dest)
            os.chmod(dest, 0o400)
        except Exception:
            if previous is None:
                manifest.pop(path, None)
            else:
                manifest[path] = previous
            self._save(manifest)
            raise
        return "quarantined (%s)" % digest[:12]

    def restore(self, path, sha256):
        path = self._target(path)
        manifest = self._manifest()
        entry = manifest.get(path)
        if not isinstance(entry, dict):
            raise ValueError("no quarantine record for this file")
        source = os.path.realpath(str(entry.get("qpath") or ""))
        if os.path.dirname(source) != os.path.realpath(self.config.quarantine_dir) or not os.path.isfile(source):
            raise ValueError("quarantine copy missing")
        parent = os.path.realpath(os.path.dirname(path))
        if not os.path.isdir(parent) or not self._under_roots(parent):
            raise ValueError("original folder missing or outside the monitored roots")
        if os.path.lexists(path):
            raise ValueError("a file already exists at the original path")
        shutil.move(source, path)
        try:
            os.chmod(path, int(entry.get("mode") or 0o644) & 0o777)
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                os.chown(path, int(entry.get("uid") or 0), int(entry.get("gid") or 0))
        except (OSError, ValueError):
            pass
        manifest.pop(path, None)
        self._save(manifest)
        return "restored"


# --------------------------------------------------------------------------------------------
# active defense: signed server actions -> desired-state file -> root helper (ipset + iptables)
#
# Two halves with a deliberately narrow interface:
#   Enforcer (this daemon, unprivileged)   verifies every action's HMAC, refuses anything unsafe and records the wanted
#                                          block / allow lists in <state dir>/enforce.json. It never touches the firewall.
#   cmd_enforce_apply (root helper)        run by socfield-enforcer.service (triggered by a systemd path unit, a timer
#                                          and boot). Re-validates the file and loads it into ipset sets that one
#                                          iptables chain (SOCFIELD) consults. Fixed argv, no shell, public IPs only.
# Disabled unless install.sh was run with SF_ALLOW_ENFORCE=1.
# --------------------------------------------------------------------------------------------
ENFORCE_OPS = ("ban", "unban", "allow", "unallow")
ENFORCE_MAX_ENTRIES = 20000
ENFORCE_MIN_PREFIX = {4: 16, 6: 32}
ENFORCE_SETS = {("block", 4): "sf-block4", ("block", 6): "sf-block6", ("allow", 4): "sf-allow4", ("allow", 6): "sf-allow6"}
ENFORCE_CHAIN = "SOCFIELD"
ENFORCE_TOOL_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"


def is_plain_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def normalise_address(address):
    if address.version == 6 and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


IPV4_TEXT = re.compile(r"^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$")  # no leading zeros: "010.1.1.1" is ambiguous
IPV6_TEXT = re.compile(r"^[0-9a-fA-F:]{2,39}$")                                     # no zone id, no embedded dotted quad

# Never banned, whatever the server says: the sites behind Cloudflare would go dark (their visitors arrive from these
# ranges), and Tailscale is the operators' way in. https://www.cloudflare.com/ips/
CLOUDFLARE_NETWORKS = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)
TAILSCALE_NETWORKS = ("100.64.0.0/10", "fd7a:115c:a1e0::/48")


def parse_target(ip, prefix):
    """(network, error): a public network of acceptable size. Host bits must be zero (the server sends masked values)."""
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
    """Networks that must never be blocked: Cloudflare, Tailscale and SF_ENFORCE_SAFE_CIDRS."""
    networks = []
    for text in list(CLOUDFLARE_NETWORKS) + list(TAILSCALE_NETWORKS) + list(getattr(config, "safe_cidrs", [])):
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            continue
    return networks


def overlaps_networks(network, others):
    return any(other.version == network.version and network.overlaps(other) for other in others)


def local_addresses(config):
    """This machine's own addresses and the SocField API's: never to be blocked (best effort, no packets are sent)."""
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
    hosts = [socket.gethostname(), urllib.parse.urlparse(config.api_url).hostname or ""]
    for host in hosts:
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


def overlaps(network, addresses):
    return any(address.version == network.version and address in network for address in addresses)


class Enforcer(object):
    """Agent side of active defense. Pure bookkeeping: verify, record, report."""
    PENDING_TTL = 180
    MAX_IAT_SKEW = 900

    def __init__(self, config, state, transport):
        self.config = config
        self.state = state
        self.transport = transport
        match = re.match(r"^sfn_(\d+)$", config.node_token or "")
        self.node_id = int(match.group(1)) if match else 0
        self.protected = None
        self.safelist = None
        self.loaded = False
        self.seq = 0
        self.entries = {}  # (list, "net/prefix") -> {"id": action id, "expires": unix or 0}

    def available(self):
        return bool(self.config.allow_enforce and self.node_id and os.path.exists(self.config.enforce_unit))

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

    def disarm(self):
        """Subscription ended / node revoked: withdraw every ban and allow entry this agent asked the helper to load."""
        self._load()
        count = len(self.entries)
        self.entries = {}
        self.state.data["enforce_pending"] = {}
        if not count:
            return False
        self.seq += 1
        try:
            self._save()
        except OSError as error:
            log("cannot clear the enforce state: %s" % error)
            return False
        log("active defense disarmed: %d firewall entries withdrawn" % count)
        return True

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
                self.entries[(str(item["list"]), str(item["net"]))] = {"id": int(item.get("id", 0)), "expires": int(item.get("expires", 0)),
                                                                       "added": int(item.get("added", 0))}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            pass

    def _save(self):
        # "added" (local clock) lets the root helper arm the dead-man's switch for new blocks only, never for a reboot restore.
        rows = [{"list": kind, "net": net, "expires": value["expires"], "id": value["id"], "added": value.get("added", 0)}
                for (kind, net), value in sorted(self.entries.items())]
        doc = {"v": 1, "node": self.node_id, "seq": self.seq, "written": int(time.time()), "entries": rows}
        os.makedirs(self.config.state_dir, exist_ok=True)
        tmp = self.config.enforce_file + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(doc, handle, separators=(",", ":"))
        os.chmod(tmp, 0o644)  # the root helper reads it; the service umask (0077) would hide it
        os.replace(tmp, self.config.enforce_file)

    def verify(self, action):
        """(op, network, error). Signature, node binding, freshness and safety are all checked before anything is stored."""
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
        if op == "ban" and overlaps_networks(network, self._safelist()):
            return None, None, "refused: covers a protected network (Cloudflare, Tailscale or SF_ENFORCE_SAFE_CIDRS)"
        return op, network, None

    def handle(self, actions):
        """Apply a batch from the server. Returns results that can be reported immediately (failures)."""
        results = []
        valid = [a for a in actions[:200] if isinstance(a, dict) and is_plain_int(a.get("id"))]
        if not self.available():
            return [{"id": a["id"], "ok": False, "error": "enforcement is not enabled on this agent"} for a in valid]
        self._load()
        now = self._now()
        staged = []
        changed = False
        for action in valid:
            op, network, error = self.verify(action)
            if error is not None:
                results.append({"id": action["id"], "ok": False, "error": error})
                continue
            key = ("block" if op in ("ban", "unban") else "allow", str(network))
            if op in ("ban", "allow"):
                if key not in self.entries and len(self.entries) >= ENFORCE_MAX_ENTRIES:
                    results.append({"id": action["id"], "ok": False, "error": "too many active entries"})
                    continue
                previous = self.entries.get(key)
                added = previous.get("added", 0) if previous and previous.get("id") == action["id"] else int(time.time())
                value = {"id": action["id"], "expires": action["expires"], "added": added}
                if previous != value:
                    self.entries[key] = value
                    changed = True
            elif self.entries.pop(key, None) is not None:
                changed = True
            staged.append(action["id"])
        for key in [k for k, v in self.entries.items() if 0 < v["expires"] <= now]:
            del self.entries[key]
            changed = True
        if changed:
            self.seq += 1
            try:
                self._save()
            except OSError as error:
                self.loaded = False  # re-read what is really on disk next time
                results.extend({"id": aid, "ok": False, "error": ("cannot write enforce state: %s" % error)[:200]} for aid in staged)
                return results
        pending = self.state.data.setdefault("enforce_pending", {})
        for aid in staged:
            pending[str(aid)] = {"seq": self.seq, "at": now}
        return results

    def resolve(self):
        """Outcomes of changes the helper has had time to apply (it reports through /run/socfield/enforce-status.json)."""
        pending = self.state.data.get("enforce_pending")
        if not pending:
            return []
        status = None
        try:
            with open(self.config.enforce_status, "r", encoding="utf-8") as handle:
                status = json.load(handle)
        except (OSError, ValueError):
            pass
        now = self._now()
        results = []
        for sid, info in list(pending.items()):
            try:
                aid, seq, at = int(sid), int(info["seq"]), int(info["at"])
            except (ValueError, KeyError, TypeError):
                pending.pop(sid, None)
                continue
            if isinstance(status, dict) and is_plain_int(status.get("seq")) and status["seq"] >= seq:
                rejected = status.get("rejected") if isinstance(status.get("rejected"), dict) else {}
                if sid in rejected:
                    results.append({"id": aid, "ok": False, "error": str(rejected[sid])[:300]})
                elif status.get("ok") is True:
                    results.append({"id": aid, "ok": True})
                else:
                    results.append({"id": aid, "ok": False, "error": str(status.get("error") or "the firewall helper failed")[:300]})
                pending.pop(sid, None)
            elif now - at > self.PENDING_TTL:
                results.append({"id": aid, "ok": False, "error": "the firewall helper did not respond (is socfield-enforcer.path active?)"})
                pending.pop(sid, None)
        return results

    def summary(self):
        self._load()
        return {"enabled": self.config.allow_enforce, "helper_installed": os.path.exists(self.config.enforce_unit),
                "entries": len(self.entries), "node_id": self.node_id}


def proc_address(hexaddr):
    try:
        raw = bytes.fromhex(hexaddr)
        if len(raw) == 4:
            return normalise_address(ipaddress.IPv4Address(raw[::-1]))
        if len(raw) == 16:
            words = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
            return normalise_address(ipaddress.IPv6Address(words))
    except (ValueError, TypeError):
        pass
    return None


def established_peers(ports):
    """Remote addresses of live connections to our SSH / admin ports: blocking one would cut off the operator."""
    peers = set()
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                lines = handle.read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 4 or fields[3] != "01":
                continue
            try:
                if int(fields[1].rsplit(":", 1)[1], 16) not in ports:
                    continue
            except (ValueError, IndexError):
                continue
            address = proc_address(fields[2].rsplit(":", 1)[0])
            if address is not None:
                peers.add(address)
    return peers


def run_tool(argv, stdin=None):
    import subprocess
    env = {"PATH": ENFORCE_TOOL_PATH, "LC_ALL": "C"}
    proc = subprocess.run(argv, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                          timeout=30, env=env)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def must(argv, stdin=None):
    code, output = run_tool(argv, stdin)
    if code != 0:
        raise RuntimeError("%s failed: %s" % (os.path.basename(argv[0]) + " " + " ".join(argv[1:3]), output.strip()[:200]))


def read_enforce_file(path, max_bytes=8 * 1024 * 1024):
    """Open the desired-state file without following symlinks; it must belong to root or the socfield user."""
    info = os.lstat(path)
    if not statmod.S_ISREG(info.st_mode) or info.st_size > max_bytes:
        raise ValueError("enforce state file is not a regular file of acceptable size")
    allowed = {0}
    try:
        import pwd
        allowed.add(pwd.getpwnam("socfield").pw_uid)
    except (ImportError, KeyError):
        pass
    if info.st_uid not in allowed:
        raise ValueError("enforce state file has an unexpected owner")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        doc = json.load(handle)
    if not isinstance(doc, dict):
        raise ValueError("enforce state is not an object")
    return doc


def write_enforce_status(config, status):
    directory = os.path.dirname(config.enforce_status) or "."
    os.makedirs(directory, mode=0o755, exist_ok=True)
    tmp = config.enforce_status + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(status, handle, separators=(",", ":"))
    os.chmod(tmp, 0o644)
    os.replace(tmp, config.enforce_status)


def firewall_binary(version):
    return shutil.which("iptables" if version == 4 else "ip6tables", path=ENFORCE_TOOL_PATH)


def load_set(kind, version, rows, now):
    name = ENFORCE_SETS[(kind, version)]
    spare = name + "-new"
    family = "inet" if version == 4 else "inet6"
    create = ["ipset", "create", None, "hash:net", "family", family, "timeout", "0", "maxelem", "131072", "-exist"]
    for target in (name, spare):
        create[2] = target
        must(list(create))
    must(["ipset", "flush", spare])
    lines = []
    for net, expires in rows:
        suffix = "" if expires == 0 else " timeout %d" % min(max(1, expires - now), 2147483)
        lines.append("add %s %s%s\n" % (spare, net, suffix))
    if lines:
        must(["ipset", "restore", "-exist"], "".join(lines))
    must(["ipset", "swap", spare, name])
    run_tool(["ipset", "destroy", spare])


def ensure_chain(version):
    binary = firewall_binary(version)
    base = [binary, "-w", "5"]
    code, _ = run_tool(base + ["-N", ENFORCE_CHAIN])  # "already exists" is fine
    rules = [["-m", "set", "--match-set", ENFORCE_SETS[("allow", version)], "src", "-j", "RETURN"],
             ["-m", "set", "--match-set", ENFORCE_SETS[("block", version)], "src", "-j", "DROP"]]
    if any(run_tool(base + ["-C", ENFORCE_CHAIN] + rule)[0] != 0 for rule in rules):
        must(base + ["-F", ENFORCE_CHAIN])  # allow must stay ahead of block, so rebuild both together
        for rule in rules:
            must(base + ["-A", ENFORCE_CHAIN] + rule)
    if run_tool(base + ["-C", "INPUT", "-j", ENFORCE_CHAIN])[0] != 0:
        must(base + ["-I", "INPUT", "1", "-j", ENFORCE_CHAIN])


ORIGIN_CHAIN = "SOCFIELD-ORIGIN"
ORIGIN_SETS = {4: "sf-cf4", 6: "sf-cf6"}
ORIGIN_MAX_SKEW = 900
NGINX_REALIP = "/etc/nginx/conf.d/socfield-cloudflare-realip.conf"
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


def fetch_cloudflare_ranges(fallback):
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


class OriginLock(object):
    """Unprivileged half: verify the signed hub instruction and write origin_lock.json for the root helper."""

    def __init__(self, config, state, transport):
        self.config = config
        self.state = state
        self.transport = transport
        match = re.match(r"^sfn_(\d+)$", config.node_token or "")
        self.node_id = int(match.group(1)) if match else 0
        self.path = os.path.join(config.state_dir, "origin_lock.json")

    def handle(self, instruction):
        error = self._verify(instruction)
        enabled = instruction.get("enabled") is True
        if error:
            return {"ok": False, "enabled": enabled, "error": error}
        fallback = [str(r) for r in (instruction.get("ranges") or []) if isinstance(r, str)] or list(CLOUDFLARE_NETWORKS)
        ranges = fetch_cloudflare_ranges(fallback)
        sha = hashlib.sha256("\n".join(sorted(ranges)).encode("ascii")).hexdigest()
        doc = {"v": 1, "enabled": enabled, "nid": self.node_id, "ranges": ranges, "ranges_sha256": sha, "written": int(time.time())}
        try:
            os.makedirs(self.config.state_dir, exist_ok=True)
            tmp = self.path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(doc, handle, separators=(",", ":"))
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.path)
            # Touch enforce.json so the path unit runs the root helper immediately.
            if os.path.exists(self.config.enforce_file):
                os.utime(self.config.enforce_file, None)
            else:
                with open(self.config.enforce_file, "a", encoding="utf-8"):
                    pass
                os.chmod(self.config.enforce_file, 0o644)
        except OSError as error:
            return {"ok": False, "enabled": enabled, "error": ("cannot write origin lock state: %s" % error)[:200]}
        return {"ok": True, "enabled": enabled, "ranges_sha256": sha}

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
        now = int(time.time()) + self.transport.skew
        if abs(now - instruction["iat"]) > ORIGIN_MAX_SKEW:
            return "stale origin lock"
        return None


def read_origin_lock(config):
    path = os.path.join(config.state_dir, "origin_lock.json")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def apply_origin_lock(config, status):
    """Root helper: restrict 80/443 to Cloudflare and restore the visitor IP in Nginx."""
    doc = read_origin_lock(config)
    if doc is None:
        return
    enabled = doc.get("enabled") is True
    ranges = []
    for text in (doc.get("ranges") or [])[:64]:
        if not isinstance(text, str):
            continue
        try:
            ranges.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            continue
    if enabled and (len([n for n in ranges if n.version == 4]) < 5 or len([n for n in ranges if n.version == 6]) < 2):
        status["origin_lock"] = "refused: Cloudflare range list looks incomplete"
        status["ok"] = False
        status["error"] = status["origin_lock"]
        return
    if not enabled:
        clear_origin_lock()
        status["origin_lock"] = "off"
        return
    if not shutil.which("ipset", path=ENFORCE_TOOL_PATH):
        status["origin_lock"] = "ipset is not installed"
        status["ok"] = False
        status["error"] = status["origin_lock"]
        return
    for version in (4, 6):
        binary = firewall_binary(version)
        if not binary:
            continue
        name = ORIGIN_SETS[version]
        spare = name + "-new"
        family = "inet" if version == 4 else "inet6"
        run_tool(["ipset", "create", name, "hash:net", "family", family, "timeout", "0", "maxelem", "131072", "-exist"])
        run_tool(["ipset", "create", spare, "hash:net", "family", family, "timeout", "0", "maxelem", "131072", "-exist"])
        run_tool(["ipset", "flush", spare])
        lines = "".join("add %s %s -exist\n" % (spare, net) for net in ranges if net.version == version)
        if lines:
            run_tool(["ipset", "restore", "-exist"], lines)
        run_tool(["ipset", "swap", spare, name])
        run_tool(["ipset", "destroy", spare])
        base = [binary, "-w", "5"]
        run_tool(base + ["-N", ORIGIN_CHAIN])
        run_tool(base + ["-F", ORIGIN_CHAIN])
        run_tool(base + ["-A", ORIGIN_CHAIN, "-i", "lo", "-j", "RETURN"])
        # Zero-Trust (section 58): the Tailnet keeps reaching /ops-admin and internal tools on 80/443 while the origin is locked.
        run_tool(base + ["-A", ORIGIN_CHAIN, "-i", "tailscale0", "-j", "RETURN"])
        run_tool(base + ["-A", ORIGIN_CHAIN, "-s", TAILSCALE_NETWORKS[0 if version == 4 else 1], "-j", "RETURN"])
        run_tool(base + ["-A", ORIGIN_CHAIN, "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", name, "src", "-j", "RETURN"])
        run_tool(base + ["-A", ORIGIN_CHAIN, "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "DROP"])
        while run_tool(base + ["-D", "INPUT", "-j", ORIGIN_CHAIN])[0] == 0:
            pass
        run_tool(base + ["-I", "INPUT", "-j", ORIGIN_CHAIN])
    write_nginx_realip(ranges)
    status["origin_lock"] = "on"


def write_nginx_realip(ranges):
    directory = os.path.dirname(NGINX_REALIP)
    if not os.path.isdir(directory) and not os.path.isdir("/etc/nginx"):
        return
    try:
        os.makedirs(directory, exist_ok=True)
        lines = ["# SocField Cloudflare real visitor IP (Prompt 36). Do not edit by hand.\n"]
        for net in ranges:
            lines.append("set_real_ip_from %s;\n" % net)
        lines.append("real_ip_header CF-Connecting-IP;\nreal_ip_recursive on;\n")
        tmp = NGINX_REALIP + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.writelines(lines)
        os.replace(tmp, NGINX_REALIP)
        nginx = shutil.which("nginx", path=ENFORCE_TOOL_PATH) or "/usr/sbin/nginx"
        if os.path.exists(nginx):
            code, output = run_tool([nginx, "-t"])
            if code == 0:
                run_tool([nginx, "-s", "reload"])
            else:
                log("nginx -t failed after writing real-IP include: %s" % (output or "")[:200])
    except OSError as error:
        log("cannot write nginx real-IP include: %s" % error)


def clear_origin_lock():
    for version in (4, 6):
        binary = firewall_binary(version)
        if binary:
            base = [binary, "-w", "5"]
            while run_tool(base + ["-D", "INPUT", "-j", ORIGIN_CHAIN])[0] == 0:
                pass
            run_tool(base + ["-F", ORIGIN_CHAIN])
            run_tool(base + ["-X", ORIGIN_CHAIN])
        if shutil.which("ipset", path=ENFORCE_TOOL_PATH):
            run_tool(["ipset", "destroy", ORIGIN_SETS[version]])
            run_tool(["ipset", "destroy", ORIGIN_SETS[version] + "-new"])
    try:
        os.remove(NGINX_REALIP)
    except OSError:
        pass
    nginx = shutil.which("nginx", path=ENFORCE_TOOL_PATH) or "/usr/sbin/nginx"
    if os.path.exists(nginx):
        code, _output = run_tool([nginx, "-t"])
        if code == 0:
            run_tool([nginx, "-s", "reload"])


def apply_smtp_egress(config, status):
    """Root helper: keep the outbound SMTP block of the Zero-Trust 1-Click Fix (vuln_scanner.py) in place across reboots."""
    module = load_vuln_scanner()
    if module is None or not hasattr(module, "reapply_smtp_egress"):
        return
    state = module.reapply_smtp_egress(config.state_dir)
    if state:
        status["smtp_egress"] = state


def cmd_enforce_apply(config):
    """Root helper: make the kernel match <state dir>/enforce.json. Idempotent; safe to run at any time."""
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise SystemExit("enforce-apply must run as root (it is started by socfield-enforcer.service)")
    now = int(time.time())
    status = {"seq": 0, "ok": False, "at": now, "applied": {"block": 0, "allow": 0}, "rejected": {}, "error": ""}
    try:
        try:
            doc = read_enforce_file(config.enforce_file)
        except FileNotFoundError:
            doc = {"seq": 0, "entries": []}
        status["seq"] = int(doc.get("seq", 0)) if is_plain_int(doc.get("seq", 0)) else 0
        # Anti-lockout, evaluated here as root again (the state file is only a request): this server, the SocField hub,
        # whoever is connected to the admin ports right now, Cloudflare, Tailscale and SF_ENFORCE_SAFE_CIDRS.
        protected = set(local_addresses(config)) | established_peers(set(config.enforce_protect_ports))
        safelist = safelist_networks(config)
        wanted = {("block", 4): {}, ("block", 6): {}, ("allow", 4): {}, ("allow", 6): {}}
        reverted = deadman_reverted(config, now)
        fresh = {}   # block network -> action id, for entries added in the last DEADMAN_FRESH_SECONDS (Layer 4 candidates)
        for item in (doc.get("entries") or [])[:ENFORCE_MAX_ENTRIES]:
            try:
                kind, net, expires, aid = str(item["list"]), str(item["net"]), int(item["expires"]), int(item.get("id", 0))
                added = int(item.get("added", 0) or 0)
                if kind not in ("block", "allow"):
                    continue
                address, slash, prefix = net.partition("/")
                if not slash or not prefix.isdigit() or len(prefix) > 3:
                    raise ValueError("malformed network")
                if expires < 0 or expires > now + 400 * 86400:
                    raise ValueError("implausible expiry")
                network, error = parse_target(address, int(prefix))
                if network is None:
                    raise ValueError(error)
                if 0 < expires <= now:
                    continue
                if kind == "block" and overlaps(network, protected):
                    raise ValueError("refused: covers this server, the SocField API or a connected admin")
                if kind == "block" and overlaps_networks(network, safelist):
                    raise ValueError("refused: covers a protected network (Cloudflare, Tailscale or SF_ENFORCE_SAFE_CIDRS)")
                if kind == "block" and aid > 0 and reverted.get(str(network)) == aid:
                    raise ValueError(deadman_message(config))
                wanted[(kind, network.version)][str(network)] = expires
                if kind == "block" and aid > 0 and 0 <= now - added <= DEADMAN_FRESH_SECONDS:
                    fresh[str(network)] = aid
            except (KeyError, ValueError, TypeError) as error:
                if isinstance(item, dict) and is_plain_int(item.get("id")) and item["id"] > 0:
                    status["rejected"][str(item["id"])] = str(error)[:200]
        total = sum(len(v) for v in wanted.values())
        have_ipset = shutil.which("ipset", path=ENFORCE_TOOL_PATH) is not None
        if total == 0 and (not have_ipset or all(
                run_tool(["ipset", "list", "-n", name])[0] != 0 for name in ENFORCE_SETS.values())):
            status["ok"] = True  # nothing wanted and nothing installed: leave the firewall alone
        else:
            if not have_ipset:
                raise RuntimeError("ipset is not installed (apt install ipset / dnf install ipset)")
            # Layer 1: the block sets as they are in the kernel right now (.bak_<timestamp> + SHA-256) and which wanted blocks are new.
            snapshot = ipset_snapshot(config, now)
            if snapshot is not None:
                status["snapshot"] = {"file": snapshot["file"], "sha256": snapshot["sha256"]}
                fresh = dict((net, aid) for net, aid in fresh.items() if net not in snapshot["members"])
            for version in (4, 6):
                if not firewall_binary(version):
                    if wanted[("block", version)] or wanted[("allow", version)]:
                        for item in doc.get("entries") or []:
                            if isinstance(item, dict) and is_plain_int(item.get("id")) and (":" in str(item.get("net", ""))) == (version == 6):
                                status["rejected"].setdefault(str(item["id"]), "%s is not installed" % ("iptables" if version == 4 else "ip6tables"))
                    continue
                for kind in ("block", "allow"):
                    load_set(kind, version, sorted(wanted[(kind, version)].items()), now)
                    status["applied"][kind] += len(wanted[(kind, version)])
                ensure_chain(version)
            status["ok"] = True
            # Layer 4: new blocks stay only if the daemon still reaches the hub; otherwise exactly those networks are withdrawn.
            if fresh and snapshot is not None and config.deadman_seconds > 0:
                confirmed = deadman_wait(config, status["seq"], sorted(fresh))
                status["deadman"] = {"armed": len(fresh), "confirmed": confirmed, "seconds": config.deadman_seconds}
                if not confirmed:
                    deadman_revert(config, wanted, fresh, status)
        apply_origin_lock(config, status)
        apply_smtp_egress(config, status)
    except Exception as error:  # reported to the dashboard through the agent; never crash the unit silently
        status["ok"] = False
        status["error"] = str(error)[:300]
    try:
        write_enforce_status(config, status)
    except OSError as error:
        raise SystemExit("cannot write status: %s" % error)
    log("enforce-apply: seq=%s ok=%s block=%d allow=%d rejected=%d %s" % (
        status["seq"], status["ok"], status["applied"]["block"], status["applied"]["allow"], len(status["rejected"]), status["error"]))
    return 0 if status["ok"] else 1


def cmd_enforce_clear(config):
    """Remove every trace (chain, jump rule, ipsets). Used by the uninstaller."""
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise SystemExit("enforce-clear must run as root")
    for version in (4, 6):
        binary = firewall_binary(version)
        if binary:
            base = [binary, "-w", "5"]
            while run_tool(base + ["-D", "INPUT", "-j", ENFORCE_CHAIN])[0] == 0:
                pass
            run_tool(base + ["-F", ENFORCE_CHAIN])
            run_tool(base + ["-X", ENFORCE_CHAIN])
    if shutil.which("ipset", path=ENFORCE_TOOL_PATH):
        for name in ENFORCE_SETS.values():
            run_tool(["ipset", "destroy", name])
            run_tool(["ipset", "destroy", name + "-new"])
    clear_origin_lock()
    module = load_vuln_scanner()
    if module is not None and hasattr(module, "clear_smtp_egress"):
        module.clear_smtp_egress(config.state_dir)
    for path in (config.enforce_file, config.enforce_status, os.path.join(config.state_dir, "origin_lock.json")):
        try:
            os.remove(path)
        except OSError:
            pass
    log("enforce-clear: done")
    return 0


# --------------------------------------------------------------------------------------------
# Prompt 54: "Apply Block Now" with the 4-Layer Anti-Crash Server Protection
#   Layer 1  snapshot every file / firewall set before the first change: <name>.bak_<timestamp> + SHA-256
#   Layer 2  dry-run (nginx -t) and anti-lockout (never this server, the hub, admins, Cloudflare, Tailscale, private space)
#   Layer 3  health probe of the website within 3 s of the reload; 500 / 502 / 503 / no answer restores the snapshot
#   Layer 4  dead-man's switch: a new firewall block is withdrawn unless the daemon reaches the hub within SF_DEADMAN_SECONDS
# The hub never sends rule text: block_apply names a threat key and the rules come from SAFE_DEPLOY_THREATS (the same patterns as
# frontend/src/data/threatGlossary.ts and agent/windows/socfield-win-agent.py). Everything runs with fixed argument lists (shell=False).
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
SAFE_DEPLOY_MAX_IPS = 64
SAFE_DEPLOY_NGINX_PATH = ("/usr/sbin:/usr/local/sbin:/usr/bin:/sbin:/bin:/usr/local/bin:/www/server/nginx/sbin:/usr/local/nginx/sbin"
                          ":/usr/local/openresty/nginx/sbin")
SAFE_DEPLOY_NGINX_PREFIXES = ("/etc/nginx/", "/usr/local/nginx/", "/usr/local/etc/nginx/", "/www/server/nginx/", "/www/server/panel/vhost/",
                              "/usr/local/openresty/nginx/conf/")
SAFE_DEPLOY_ZONES = (
    "# Managed by the SocField agent (Apply Block Now): rate-limit zones used by socfield-threats-*.conf. Delete to undo.\n"
    "limit_req_zone $binary_remote_addr zone=sf_flood:20m rate=20r/s;\n"
    "map $request_uri $sf_wplogin_key {\n"
    "    default \"\";\n"
    "    \"~*^/(?:wp-login\\.php|xmlrpc\\.php)\" $binary_remote_addr;\n"
    "}\n"
    "limit_req_zone $sf_wplogin_key zone=sf_wplogin:10m rate=12r/m;\n"
)
DEADMAN_FRESH_SECONDS = 300      # only blocks added this recently arm the switch (a reboot restore never does)
DEADMAN_REVERT_HOLD = 86400      # a reverted block stays out for this long unless the hub sends a new action for it


def deadman_message(config):
    return ("reverted by the dead-man's switch: the agent did not reach the SocField hub within %d s of applying the block"
            % (config.deadman_seconds or 30))


def run_dir_file(config, name):
    return os.path.join(os.path.dirname(config.enforce_status) or "/run/socfield", name)


def write_run_json(path, doc):
    os.makedirs(os.path.dirname(path) or ".", mode=0o755, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, separators=(",", ":"))
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def ipset_snapshot(config, now):
    """Layer 1 for the firewall: `ipset save` of the block sets -> /run/socfield/ipset.bak_<timestamp> (0600) with its SHA-256."""
    lines, members = [], set()
    for version in (4, 6):
        name = ENFORCE_SETS[("block", version)]
        code, output = run_tool(["ipset", "save", name])
        if code != 0:
            continue   # the set does not exist yet (first run or after a reboot)
        for line in output.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "add" and parts[1] == name:
                try:
                    members.add(str(ipaddress.ip_network(parts[2], strict=False)))
                except ValueError:
                    continue
            if line.strip():
                lines.append(line)
    body = ("\n".join(lines) + "\n").encode("utf-8")
    path = run_dir_file(config, "ipset.bak_%d" % now)
    try:
        os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(body)
        directory = os.path.dirname(path)
        for old in sorted(n for n in os.listdir(directory) if n.startswith("ipset.bak_"))[:-10]:
            os.remove(os.path.join(directory, old))
    except OSError as error:
        log("enforce-apply: cannot write the firewall snapshot: %s" % error)
        return None
    return {"file": path, "sha256": hashlib.sha256(body).hexdigest(), "members": members}


def read_hub_ok(config):
    """When the daemon last reached the hub (<state dir>/hub_ok.json, owned by root or the socfield user)."""
    try:
        doc = read_enforce_file(config.hub_ok_file, 4096)
        return float(doc.get("at", 0) or 0)
    except (OSError, ValueError, TypeError, AttributeError):
        return 0.0


def deadman_wait(config, seq, nets):
    """Layer 4: arm /run/socfield/deadman.json; the daemon sends at once and confirms in hub_ok.json. True when confirmed in time."""
    armed = time.time()
    try:
        write_run_json(config.deadman_file, {"armed_at": armed, "seq": seq, "nets": nets[:50], "deadline": armed + config.deadman_seconds})
    except OSError as error:
        log("enforce-apply: cannot arm the dead-man's switch (%s); keeping the new blocks" % error)
        return True
    confirmed = False
    deadline = armed + config.deadman_seconds
    while True:
        if read_hub_ok(config) >= armed:
            confirmed = True
            break
        if time.time() >= deadline:
            break
        time.sleep(1.0)
    try:
        os.remove(config.deadman_file)
    except OSError:
        pass
    log("enforce-apply: dead-man's switch for %d new block(s): %s after %.1f s" % (
        len(nets), "hub heartbeat confirmed" if confirmed else "NO heartbeat, reverting", time.time() - armed))
    return confirmed


def deadman_reverted(config, now):
    """{network: action id} withdrawn by the switch in the last DEADMAN_REVERT_HOLD seconds (kept out until the hub re-sends)."""
    out = {}
    try:
        doc = read_enforce_file(run_dir_file(config, "deadman-reverted.json"), 262144)
    except (OSError, ValueError, TypeError):
        return out
    for net, item in doc.items():
        if isinstance(item, dict) and is_plain_int(item.get("id")) and is_plain_int(item.get("until")) and item["until"] > now:
            out[str(net)] = item["id"]
    return out


def deadman_revert(config, wanted, fresh, status):
    """Withdraw exactly the networks this run added; the rest of the firewall stays as applied."""
    now = int(time.time())
    for net in fresh:
        wanted[("block", 6 if ":" in net else 4)].pop(net, None)
    for version in (4, 6):
        if firewall_binary(version):
            load_set("block", version, sorted(wanted[("block", version)].items()), now)
    status["applied"]["block"] = max(0, status["applied"]["block"] - len(fresh))
    held = dict((net, {"id": aid, "until": now + DEADMAN_REVERT_HOLD}) for net, aid in deadman_reverted(config, now).items())
    for net, aid in fresh.items():
        status["rejected"][str(aid)] = deadman_message(config)
        held[net] = {"id": aid, "until": now + DEADMAN_REVERT_HOLD}
    try:
        write_run_json(run_dir_file(config, "deadman-reverted.json"), held)
    except OSError as error:
        log("enforce-apply: cannot record the reverted blocks: %s" % error)


def sd_stage(stages, layer, stage, ok, detail):
    stages.append({"layer": layer, "stage": stage, "ok": bool(ok), "detail": str(detail)[:240], "at": int(time.time())})


def sd_run(argv, timeout=40):
    """(exit code, stdout + stderr) of a fixed argument list, no shell, clean environment."""
    import subprocess
    env = {"PATH": SAFE_DEPLOY_NGINX_PATH, "LC_ALL": "C"}
    try:
        proc = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout, env=env)
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except (OSError, ValueError) as error:
        return 127, str(error)


class Snapshot(object):
    """Layer 1: copies of the files a deployment touches (<name>.bak_<timestamp>, 0600, SHA-256), restored byte for byte."""
    MAX_BYTES = 4 * 1024 * 1024

    def __init__(self, directory):
        self.directory = directory
        self.items = []

    def take(self, path):
        if any(item["path"] == path for item in self.items):
            return
        if not os.path.lexists(path):
            self.items.append({"path": path, "existed": False})
            return
        if os.path.islink(path) or not os.path.isfile(path):
            raise RuntimeError("refusing to snapshot %s: not a regular file" % path)
        with open(path, "rb") as handle:
            data = handle.read(self.MAX_BYTES + 1)
        if len(data) > self.MAX_BYTES:
            raise RuntimeError("refusing to snapshot %s: larger than 4 MB" % path)
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        backup = os.path.join(self.directory, "%s.bak_%d" % (os.path.basename(path), int(time.time() * 1000)))
        fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        info = os.stat(path)
        self.items.append({"path": path, "existed": True, "backup": backup, "sha256": hashlib.sha256(data).hexdigest(),
                           "mode": statmod.S_IMODE(info.st_mode), "uid": info.st_uid, "gid": info.st_gid})

    def describe(self):
        saved = ["%s sha256:%s" % (os.path.basename(i["path"]), i["sha256"][:12]) for i in self.items if i["existed"]]
        fresh = [os.path.basename(i["path"]) for i in self.items if not i["existed"]]
        return "; ".join(filter(None, ["saved " + ", ".join(saved) if saved else "", "new " + ", ".join(fresh) if fresh else ""]))

    def restore(self):
        """Puts every file back. Returns problems (empty = byte-identical restore)."""
        problems = []
        for item in reversed(self.items):
            try:
                if not item["existed"]:
                    if os.path.lexists(item["path"]):
                        os.remove(item["path"])
                    continue
                with open(item["backup"], "rb") as handle:
                    data = handle.read(self.MAX_BYTES + 1)
                if hashlib.sha256(data).hexdigest() != item["sha256"]:
                    problems.append("the backup of %s fails its SHA-256 check" % item["path"])
                    continue
                tmp = item["path"] + ".socfield-restore"
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, item["mode"])
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                os.chmod(tmp, item["mode"])
                try:
                    os.chown(tmp, item["uid"], item["gid"])
                except OSError:
                    pass
                os.replace(tmp, item["path"])
            except OSError as error:
                problems.append("%s: %s" % (item["path"], error.strerror or error))
        return problems


def sd_write(path, text, like=None):
    """Atomic write; keeps the owner and mode of `like` (the file being replaced) when given."""
    tmp = path + ".socfield-new"
    mode = statmod.S_IMODE(os.stat(like).st_mode) if like and os.path.exists(like) else 0o644
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(tmp, mode)
    if like and os.path.exists(like):
        info = os.stat(like)
        try:
            os.chown(tmp, info.st_uid, info.st_gid)
        except OSError:
            pass
    os.replace(tmp, path)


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
    """Layer 3: True when the website answers without 500 / 502 / 503 within SAFE_DEPLOY_PROBE_WINDOW of the reload."""
    if baseline is None or baseline in SAFE_DEPLOY_BAD_STATUS:
        sd_stage(stages, 3, "health_probe", True, "not comparable: the site answered %s before the change" % (baseline or "nothing"))
        return True
    start = time.time()
    last = None
    while True:
        time.sleep(0.4)
        last = sd_probe(host)
        if last is not None and last not in SAFE_DEPLOY_BAD_STATUS:
            sd_stage(stages, 3, "health_probe", True, "HTTP %d %.1f s after the reload (before: HTTP %d)" % (last, time.time() - start, baseline))
            return True
        if time.time() - start >= SAFE_DEPLOY_PROBE_WINDOW:
            break
    sd_stage(stages, 3, "health_probe", False, "%s within %.0f s of the reload (before: HTTP %d)" % (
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
    elif overlaps(network, set(local_addresses(config)) | established_peers(set(config.enforce_protect_ports))):
        error = "refused: covers this server, the SocField hub or a connected administrator"
    elif overlaps_networks(network, safelist_networks(config)):
        error = "refused: covers a protected network (Cloudflare, Tailscale or SF_ENFORCE_SAFE_CIDRS)"
    sd_stage(stages, 2, "anti_lockout", error is None, error or "%s is public and not this server, the hub, an admin, Cloudflare or Tailscale" % address)
    return (str(address), None) if error is None else ("", error)


def sd_nginx_snippet(entry):
    lines = ["# Managed by the SocField agent (Apply Block Now, 4-layer safe deploy). Remove its include lines and this file to undo.",
             "# threats: %s" % ", ".join(entry["threats"])]
    limits = []
    for key in entry["threats"]:
        spec = SAFE_DEPLOY_THREATS.get(key) or {}
        if spec.get("uri"):
            lines.append('if ($request_uri ~* "%s") { return 444; }' % spec["uri"])
        if spec.get("ua"):
            lines.append('if ($http_user_agent ~* "%s") { return 444; }' % spec["ua"])
        if spec.get("header"):
            lines.append("if ($http_%s) { return 444; }" % spec["header"])
        if spec.get("limit") and spec["limit"] not in limits:
            limits.append(spec["limit"])
    for ip in entry["ips"]:
        lines.append('if ($remote_addr = "%s") { return 444; }' % ip)
    if "flood" in limits:
        lines.append("limit_req zone=sf_flood burst=40 nodelay;")
    if "wplogin" in limits:
        lines.append("limit_req zone=sf_wplogin burst=5 nodelay;")
    if limits:
        lines.append("limit_req_status 429;")
    return "\n".join(lines) + "\n"


def sd_nginx_reload(nginx):
    if sd_run([nginx, "-s", "reload"], 30)[0] == 0:
        return True
    systemctl = shutil.which("systemctl", path=SAFE_DEPLOY_NGINX_PATH)
    return bool(systemctl) and sd_run([systemctl, "reload", "nginx"], 30)[0] == 0


def sd_rules_path(config):
    return os.path.join(config.state_dir, "safe_deploy_rules.json")


def sd_apply_nginx(config, item, stages):
    """One block_apply on Nginx, as root: snapshot, write, nginx -t, reload, health probe, automatic restore. (state, message)."""
    module = load_vuln_scanner()
    if module is None:
        return "failed", "vuln_scanner.py is not installed next to the agent; re-run the installer"
    threat, host = item["threat"], item["host"]
    spec = SAFE_DEPLOY_THREATS[threat]
    ip, refused = sd_check_ip(config, item["ip"], stages)
    if refused:
        return "failed", refused
    if spec.get("firewall_only"):
        return "failed", "this threat is blocked in the firewall, not in Nginx"
    nginx = shutil.which("nginx", path=SAFE_DEPLOY_NGINX_PATH)
    if not nginx:
        return "failed", "the nginx binary was not found"
    code, dump = sd_run([nginx, "-T"], 40)
    if code != 0:
        return "failed", "nginx -T failed: %s" % dump.strip()[-160:]
    files = []
    for match in re.finditer(r"^# configuration file (.+?):\s*$", dump, re.M):
        if match.group(1) not in files:
            files.append(match.group(1))
    if not files:
        return "failed", "could not read the active Nginx configuration"
    conf_dir = os.path.dirname(os.path.realpath(files[0]))
    snippet = os.path.join(conf_dir, "socfield-threats-%s.conf" % host)
    zones = None
    if spec.get("limit"):
        match = re.search(r"^\s*include\s+([^;\s]*conf\.d)/\*\.conf\s*;", dump, re.M)
        if not match:
            return "failed", "rate limits need an http-level 'include conf.d/*.conf;' in nginx.conf; add the zone by hand (see the Threat Dictionary)"
        zones = os.path.join(match.group(1) if match.group(1).startswith("/") else os.path.join(conf_dir, match.group(1)), "socfield-threat-zones.conf")
    edits, served = [], False
    for path in files:
        real = os.path.realpath(path)
        if not any(real.startswith(prefix) for prefix in SAFE_DEPLOY_NGINX_PREFIXES) or real == snippet:
            continue
        text = module._read_text(real, 2 * 1024 * 1024)
        if text is None:
            continue
        for server in module.nginx_servers(text):
            if server["insert_at"] is None or not module._host_matches(host, server["names"]):
                continue
            served = True
            if os.path.basename(snippet) not in text[server["open"]:server["close"]]:
                edits.append((real, server))
    if not served:
        return "failed", "no Nginx server block serves %s" % host
    rules = read_json_file(sd_rules_path(config), 1048576)
    rules = rules if isinstance(rules, dict) and isinstance(rules.get("hosts"), dict) else {"v": 1, "hosts": {}}
    entry = rules["hosts"].get(host) if isinstance(rules["hosts"].get(host), dict) else {}
    entry = {"threats": [t for t in entry.get("threats", []) if t in SAFE_DEPLOY_THREATS],
             "ips": [a for a in entry.get("ips", []) if isinstance(a, str)][-SAFE_DEPLOY_MAX_IPS:]}
    if threat not in entry["threats"]:
        entry["threats"].append(threat)
    if ip and ip not in entry["ips"]:
        entry["ips"] = (entry["ips"] + [ip])[-SAFE_DEPLOY_MAX_IPS:]
    text = sd_nginx_snippet(entry)
    if module._read_text(snippet, 262144) == text and not edits and (zones is None or module._read_text(zones, 65536) == SAFE_DEPLOY_ZONES):
        sd_stage(stages, 1, "snapshot", True, "nothing to change: the rule is already active")
        return "applied", "%s is already blocked on %s" % (threat, host)

    baseline = sd_probe(host)
    snap = Snapshot(os.path.join(config.state_dir, "backup", "safe-deploy"))
    try:
        snap.take(snippet)
        if zones:
            snap.take(zones)
        for real in sorted(set(e[0] for e in edits)):
            snap.take(real)
    except (OSError, RuntimeError) as error:
        sd_stage(stages, 1, "snapshot", False, str(error))
        return "failed", "Layer 1 snapshot failed, nothing was changed: %s" % error
    sd_stage(stages, 1, "snapshot", True, snap.describe())
    try:
        sd_write(snippet, text)
        if zones and module._read_text(zones, 65536) != SAFE_DEPLOY_ZONES:
            sd_write(zones, SAFE_DEPLOY_ZONES)
        by_file = {}
        for real, server in edits:
            by_file.setdefault(real, []).append(server)
        for real, servers in by_file.items():
            body = module._read_text(real, 2 * 1024 * 1024)
            for server in sorted(servers, key=lambda s: s["insert_at"], reverse=True):
                line_start = body.rfind("\n", 0, server["insert_at"]) + 1
                indent = re.match(r"[ \t]*", body[line_start:]).group(0)
                body = body[:server["insert_at"]] + "\n%sinclude %s;  # SocField: Apply Block Now (Prompt 54)" % (indent, snippet) + body[server["insert_at"]:]
            sd_write(real, body, like=real)
    except OSError as error:
        problems = snap.restore()
        sd_stage(stages, 2, "apply", False, "cannot write the configuration: %s%s" % (error.strerror or error, "; " + "; ".join(problems) if problems else ""))
        return "rolled_back", "the configuration could not be written; the snapshot was restored"
    code, output = sd_run([nginx, "-t"], 40)
    if code != 0:
        problems = snap.restore()
        sd_stage(stages, 2, "dry_run", False, "nginx -t: %s" % output.strip()[-200:])
        return "rolled_back", "nginx -t rejected the rule; the snapshot was restored%s" % (" (" + "; ".join(problems) + ")" if problems else "")
    sd_stage(stages, 2, "dry_run", True, "nginx -t: syntax is ok, test is successful")
    if not sd_nginx_reload(nginx):
        problems = snap.restore()
        sd_nginx_reload(nginx)
        sd_stage(stages, 3, "reload", False, "Nginx did not reload%s" % ("; " + "; ".join(problems) if problems else ""))
        return "rolled_back", "Nginx did not reload; the snapshot was restored"
    sd_stage(stages, 3, "reload", True, "Nginx reloaded")
    if not sd_health(host, baseline, stages):
        problems = snap.restore()
        restored = sd_run([nginx, "-t"], 40)[0] == 0 and sd_nginx_reload(nginx)
        sd_stage(stages, 3, "restore", restored and not problems, "snapshot restored and Nginx reloaded" if restored and not problems
                 else "restore needs attention: %s" % ("; ".join(problems) or "Nginx did not reload"))
        return "rolled_back", "the website failed its health probe after the reload; the previous configuration was restored"
    rules["hosts"][host] = entry
    try:
        write_json_atomic(sd_rules_path(config), rules, 0o644)
    except OSError as error:
        log("safe deploy: cannot record the rule: %s" % error)
    sd_stage(stages, 4, "deadman", True, "not armed: no firewall change in this step (IP blocks are guarded by the firewall helper's switch)")
    return "applied", "%s blocked on %s by %s (%d server block(s) updated)" % (threat, host, os.path.basename(snippet), len(edits))


def safe_deploy_helper(config):
    """Root side of block_apply: <state dir>/block_request.json (written by the daemon) -> block_status.json. Runs inside
    socfield-fixer.service (socfield-fixer.path watches the request file). A request written while this oneshot unit is still
    running does not start it again, so the file is checked once more after each pass."""
    code = 0
    for _ in range(3):
        code, handled = safe_deploy_pass(config)
        if not handled:
            break
    return code


def safe_deploy_pass(config):
    """(exit code, whether a new request was handled)."""
    request_path = os.path.join(config.state_dir, "block_request.json")
    status_path = os.path.join(config.state_dir, "block_status.json")
    if not os.path.lexists(request_path):
        return 0, False
    try:
        request = read_enforce_file(request_path, 65536)
    except (OSError, ValueError) as error:
        log("safe deploy: refusing the request file: %s" % error)
        return 1, False
    if request.get("v") != 1 or not is_plain_int(request.get("seq")) or not isinstance(request.get("items"), list):
        return 0, False
    previous = read_json_file(status_path)
    if isinstance(previous, dict) and previous.get("seq") == request["seq"]:
        return 0, False
    done = []
    for raw in request["items"][:5]:
        item = sd_clean_item(raw)
        if item is None:
            if isinstance(raw, dict) and is_plain_int(raw.get("id")):
                done.append({"id": raw["id"], "ok": False, "state": "failed", "message": "malformed block request", "stages": []})
            continue
        stages = []
        try:
            state, message = sd_apply_nginx(config, item, stages)
        except Exception as error:   # report, never leave the helper unit failed without a status
            state, message = "failed", "safe deploy error: %s" % str(error)[:200]
        log("safe deploy %s on %s: %s (%s)" % (item["threat"], item["host"], state, message))
        done.append({"id": item["id"], "ok": state == "applied", "state": state, "message": message[:300], "stages": stages[:12]})
    try:
        write_json_atomic(status_path, {"seq": request["seq"], "at": int(time.time()), "done": done}, 0o644)
    except OSError as error:
        log("safe deploy: cannot write the status file: %s" % error)
        return 1, False
    return 0, True


class SafeDeployClient(object):
    """Daemon side of block_apply: the signed command becomes a request for the root helper; its stages are reported back."""
    PENDING_TTL = 300

    def __init__(self, config, state):
        self.config = config
        self.state = state
        self.results = []
        self.request_path = os.path.join(config.state_dir, "block_request.json")
        self.status_path = os.path.join(config.state_dir, "block_status.json")
        self.deadman_ack = 0.0
        self.deadman_woken = 0.0

    def _root(self):
        return hasattr(os, "geteuid") and os.geteuid() == 0

    def _helper(self):
        here = os.path.dirname(os.path.abspath(__file__))
        return self.config.allow_autofix and os.path.exists(self.config.fixer_marker) and os.path.isfile(os.path.join(here, "vuln_scanner.py"))

    def capabilities(self):
        web = "nginx" if shutil.which("nginx", path=SAFE_DEPLOY_NGINX_PATH) else ""
        root = self._root() or self._helper()
        caps = {"safe_deploy": True, "safe_deploy_web": web, "safe_deploy_root": bool(root),
                "safe_deploy_deadman": self.config.deadman_seconds}
        if not root:
            caps["safe_deploy_reason"] = "autofix_off" if not self.config.allow_autofix else "no_helper"
        elif not web:
            caps["safe_deploy_reason"] = "no_web_server"
        return caps

    def handle(self, command):
        cid = command.get("id")
        if not is_plain_int(cid):
            return
        done = self.state.data.setdefault("block_done", {})
        if str(cid) in done:   # our result was lost and the hub asked again
            self.results.append(done[str(cid)])
            return
        pending = self.state.data.setdefault("block_pending", {})
        if str(cid) in pending:
            return
        item = sd_clean_item({"id": cid, "threat": command.get("threat"), "host": command.get("host"), "ip": command.get("ip")})
        if item is None:
            self._finish({"id": cid, "ok": False, "state": "failed", "message": "malformed block_apply command", "stages": []})
            return
        if command.get("server") not in (None, "nginx"):
            self._finish({"id": cid, "ok": False, "state": "failed", "message": "this Linux agent deploys Nginx rules only", "stages": []})
            return
        if self._root():
            threading.Thread(target=self._run_inline, args=(item,), name="safe-deploy", daemon=True).start()
            pending[str(cid)] = {"seq": 0, "at": int(time.time())}
            return
        if not self._helper():
            reason = "SF_ALLOW_AUTOFIX is not 1" if not self.config.allow_autofix else "the root helper is not installed (install.sh --autofix)"
            self._finish({"id": cid, "ok": False, "state": "failed", "message": "cannot change Nginx: %s" % reason, "stages": []})
            return
        self.resolve()   # items the helper already answered must not be sent again
        seq = int(self.state.data.get("block_seq", 0)) + 1
        self.state.data["block_seq"] = seq
        waiting = [dict(v["item"], id=int(k)) for k, v in pending.items() if isinstance(v, dict) and isinstance(v.get("item"), dict)][:4]
        try:
            write_json_atomic(self.request_path, {"v": 1, "seq": seq, "written": int(time.time()), "items": waiting + [item]}, 0o644)
        except OSError as error:
            self._finish({"id": cid, "ok": False, "state": "failed", "message": "cannot write the block request: %s" % error, "stages": []})
            return
        for key in list(pending):
            pending[key]["seq"] = seq
        pending[str(cid)] = {"seq": seq, "at": int(time.time()), "item": item}

    def _run_inline(self, item):
        stages = []
        try:
            state, message = sd_apply_nginx(self.config, item, stages)
        except Exception as error:
            state, message = "failed", "safe deploy error: %s" % str(error)[:200]
        self.state.data.get("block_pending", {}).pop(str(item["id"]), None)
        self._finish({"id": item["id"], "ok": state == "applied", "state": state, "message": message[:300], "stages": stages[:12]})

    def _finish(self, result):
        self.results.append(result)
        done = self.state.data.setdefault("block_done", {})
        done[str(result["id"])] = result
        for key in sorted(done, key=lambda k: int(k))[:-50]:
            done.pop(key, None)

    def resolve(self):
        pending = self.state.data.get("block_pending")
        if not pending:
            return
        status = read_json_file(self.status_path, 262144)
        finished = {}
        if isinstance(status, dict) and is_plain_int(status.get("seq")) and isinstance(status.get("done"), list):
            for row in status["done"]:
                if isinstance(row, dict) and is_plain_int(row.get("id")):
                    finished[str(row["id"])] = row
        now = int(time.time())
        for key, info in list(pending.items()):
            row = finished.get(key)
            if row is not None and is_plain_int(info.get("seq")) and status["seq"] >= info["seq"] > 0:
                pending.pop(key, None)
                self._finish({"id": int(key), "ok": row.get("ok") is True, "state": str(row.get("state") or "failed"),
                              "message": str(row.get("message") or "")[:300], "stages": row.get("stages") if isinstance(row.get("stages"), list) else []})
            elif now - int(info.get("at", 0) or 0) > self.PENDING_TTL and info.get("seq", 0) != 0:
                pending.pop(key, None)
                self._finish({"id": int(key), "ok": False, "state": "failed", "message": "the root helper did not answer (is socfield-fixer.path active?)", "stages": []})

    def take_results(self):
        out, self.results = self.results[:20], self.results[20:]
        return out

    def deadman_armed(self):
        """armed_at of the firewall helper's dead-man's switch when it waits for a heartbeat we have not given yet, else 0."""
        try:
            with open(self.config.deadman_file, "r", encoding="utf-8") as handle:
                armed = float(json.load(handle).get("armed_at", 0) or 0)
        except (OSError, ValueError, TypeError, AttributeError):
            return 0.0
        return armed if armed > self.deadman_ack else 0.0

    def wake_for_deadman(self):
        """True once per arming, so an unreachable hub does not turn the sleep into a busy retry loop."""
        armed = self.deadman_armed()
        if not armed or armed == self.deadman_woken:
            return False
        self.deadman_woken = armed
        return True

    def confirm_hub(self):
        """After a successful exchange with the hub: answer an armed switch through <state dir>/hub_ok.json."""
        armed = self.deadman_armed()
        if not armed:
            return
        try:
            write_json_atomic(self.config.hub_ok_file, {"at": time.time(), "armed_at": armed}, 0o644)
            self.deadman_ack = armed
        except OSError as error:
            log("cannot confirm the hub heartbeat to the firewall helper: %s" % error)


# --------------------------------------------------------------------------------------------
# daemon
# --------------------------------------------------------------------------------------------
class Agent(object):
    MAX_BATCH_EVENTS = 400
    MAX_FIM = 400

    def __init__(self, config):
        if not config.node_token or not config.hmac_key:
            raise SystemExit("Agent is not enrolled: SF_NODE_TOKEN / SF_HMAC_KEY missing in %s (run: socfield-agent enroll)" % ENV_FILE)
        self.config = config
        self.transport = Transport(config)
        self.state = State(config.state_dir)
        self.paused_hosts = set()      # websites the hub froze as paused_over_quota (config.paused_hosts)
        self.paused_paths = []         # their web roots (config.paused_paths): not scanned, no events
        self.telemetry = Telemetry()
        self.fim = Fim(config, self.state)
        self.detectors = Detectors()
        self.cve = CveRules(self.state)      # CVE virtual patches (Prompt 40), updated from the hub's reply
        self.detectors.cve = self.cve
        self.registered_hosts = RegisteredHosts(self.state)   # Prompt 44: the tenant's own hostnames (rogue = anything else)
        self.detectors.registered = self.registered_hosts
        self.tailers = [
            ("ssh", Tailer("ssh", config.ssh_log, self.state), self.detectors.ssh),
            ("nginx", Tailer("nginx", config.nginx_log, self.state), self.detectors.nginx),
            ("waf", Tailer("waf", config.waf_log, self.state), self.detectors.waf),
            ("unmapped", Tailer("unmapped", config.unmapped_log, self.state), self.detectors.unmapped),
        ]
        self.scanner = Scanner(config, self.state, self.scan_roots)
        self.quarantine = Quarantine(config, self.scan_roots)
        self.events = collections.deque(maxlen=20000)
        self.fim_alerts = collections.deque(maxlen=5000)
        self.results = []          # command_results waiting to be reported
        self.enforcer = Enforcer(config, self.state, self.transport)
        self.safe_deploy = SafeDeployClient(config, self.state)   # Prompt 54: Apply Block Now (4-layer safe deploy)
        self.origin_lock = OriginLock(config, self.state, self.transport)
        self.origin_lock_result = None
        self.posture = None        # Security Posture scanner (Prompt 37); None when vuln_scanner.py is not installed
        module = load_vuln_scanner()
        if module is not None:
            try:
                self.posture = module.PostureRunner(config.state_dir, web_roots=self.scan_roots, allow_autofix=config.allow_autofix,
                                                    helper_marker=config.fixer_marker, origin_lock_fn=self.origin_lock_is_on, log=log)
            except Exception as error:
                log("configuration scanner disabled: %s" % error)
        # Prompt 45: deep malware module (1-Click Lock, Runtime Webshell Process & Outbound Guard); None when malware_scanner.py is not installed.
        self.malware = load_malware_module()
        self.locker = None
        self.guard = None
        if self.malware is not None:
            try:
                self.scanner.priority_fn = self.malware.lower_priority
                self.locker = self.malware.FileLocker(config.state_dir, self.checked_script_path, config.allow_lock, log)
                if config.guard_mode != "off" and self.malware.RuntimeGuard.supported():
                    self.guard = self.malware.RuntimeGuard("kill" if config.allow_guard else "monitor", config.guard_users or None,
                                                           config.guard_allow, log, config.guard_interval)
            except Exception as error:
                log("deep malware module disabled: %s" % error)
                self.locker = None
                self.guard = None
        self.backup = None         # Prompt 53: zero-knowledge backups; None when backup_worker.py is not installed
        backup_module = load_backup_worker()
        if backup_module is not None:
            try:
                self.backup = backup_module.BackupManager(config.state_dir, config.hostname, log)
            except Exception as error:
                log("backup module disabled: %s" % error)
        self.defense_results = []  # outcomes of signed defense actions waiting to be reported
        self.plan_scan_hours = 0
        self.stop = False
        self.failures = 0
        self.auth_failures = 0
        self.dormant = None  # {"reason", "since", "step", "until"} while the hub refuses to serve this node
        self.program_hash = None
        self.integrity_status = "unknown"
        self.integrity_checked = 0.0
        self.manifest_note = ""
        self.last_state_save = 0.0
        self.os_version = os_version()
        self.next_update_check = time.time() + 120.0
        self.healthy_marked = False

    def scan_roots(self):
        """Folders Scanner V2 and quarantine may touch: configured web roots, defaults and the dashboard's paths."""
        candidates = list(self.config.web_roots) + list(self.config.scan_roots) + ["/var/www", "/www/wwwroot"]
        candidates += [spec["path"] for spec in self.fim.dynamic]
        roots = []
        for path in candidates:
            clean = safe_watch_path(path)
            if clean is None or not os.path.isdir(clean) or os.path.islink(clean):
                continue
            if any(clean == paused or under(clean, paused) for paused in self.paused_paths):
                continue  # a website paused over quota is not scanned
            if clean not in roots:
                roots.append(clean)
        return [r for r in roots if not any(o != r and under(r, o) for o in roots)]

    def checked_script_path(self, path):
        """Validation shared by lock / unlock: absolute, no dot segments, a scannable script, inside the monitored roots."""
        path = Quarantine._target(path)
        if not self.quarantine._under_roots(os.path.realpath(path)):
            raise ValueError("path outside the monitored roots")
        return path

    def origin_lock_is_on(self):
        """True when the root helper reported the Cloudflare-only origin lockdown as applied (/run/socfield/enforce-status.json)."""
        try:
            with open(self.config.enforce_status, "r", encoding="utf-8") as handle:
                return json.load(handle).get("origin_lock") == "on"
        except (OSError, ValueError, AttributeError):
            return False

    def capabilities(self):
        caps = {"fim": True, "ssh_log": bool(self.config.ssh_log), "nginx_log": bool(self.config.nginx_log),
                "waf_log": bool(self.config.waf_log), "scanner": True, "quarantine": self.quarantine.available(),
                "rogue_host": bool(self.config.unmapped_log), "enforce": self.enforcer.available(), "origin_lock": True}
        if self.posture is not None:
            caps.update(self.posture.capabilities())
        if self.locker is not None:
            caps["lock"] = self.locker.available()
        if self.guard is not None:
            caps["runtime_guard"] = self.guard.running()
            caps["runtime_guard_kill"] = self.guard.running() and self.guard.can_kill()
        if self.backup is not None:
            caps.update(self.backup.capabilities())
        caps.update(self.safe_deploy.capabilities())
        return caps

    def collect(self):
        for _name, tailer, handler in self.tailers:
            for line in tailer.read():
                try:
                    found = handler(line)
                    if self.paused_hosts:
                        found = [e for e in found if str((e.get("host") if isinstance(e, dict) else "") or "").lower() not in self.paused_hosts]
                    self.events.extend(found)
                except Exception as error:  # a malformed line must never kill the daemon
                    log("parser error on %s: %s" % (tailer.name, error))
        self.events.extend(self.detectors.flush_unmapped())
        if self.guard is not None:
            self.events.extend(self.guard.drain(200))   # runtime EDR events (edr source) join the normal event stream
        if self.fim.due():
            try:
                self.fim_alerts.extend(self.fim.scan())
            except Exception as error:
                log("FIM scan failed: %s" % error)
        try:
            self.scanner.tick(self.plan_scan_hours)
        except Exception as error:
            log("scan scheduler failed: %s" % error)
        try:
            self.defense_results.extend(self.enforcer.resolve())
        except Exception as error:
            log("defense status check failed: %s" % error)
        try:
            self.safe_deploy.resolve()
        except Exception as error:
            log("safe deploy status check failed: %s" % error)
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
        payload = {
            "agent_version": VERSION,
            "os_version": self.os_version,
            "hostname": self.config.hostname,
            "capabilities": self.capabilities(),
            "heartbeat": heartbeat,
            "events": events,
            "fim_alerts": fim,
            "cve_rev": self.cve.rev or "0" * 16,
            "hosts_rev": self.registered_hosts.rev or "0" * 16,
        }
        if self.fim.config_hash:
            payload["fim_config_hash"] = self.fim.config_hash   # Prompt 43: "Synced to Agent" in the console
        integrity = self.integrity_report()
        if integrity is not None:
            payload["integrity"] = integrity
        if self.posture is not None:
            self.results.extend(self.posture.take_results())
        self.results.extend(self.safe_deploy.take_results())
        if self.backup is not None:
            self.results.extend(self.backup.take_results())
            payload["backup_rev"] = self.backup.rev or "0" * 16   # Prompt 53: the hub sends config.backup only when this differs
            payload["backup_status"] = self.backup.status()
        extras = {"findings": self.scanner.take_findings(50), "fim_baseline": self.fim.take_reports(),
                  "posture_report": self.posture.take_report() if self.posture is not None else None,
                  "command_results": self.results[:50], "scan_status": self.scanner.status(),
                  "defense_results": self.defense_results[:100], "origin_lock_result": self.origin_lock_result,
                  "backup_report": self.backup.take_reports() if self.backup is not None else []}
        self.results = self.results[50:]
        self.defense_results = self.defense_results[100:]
        self.origin_lock_result = None
        if extras["defense_results"]:
            payload["defense_results"] = extras["defense_results"]
        if extras["origin_lock_result"] is not None:
            payload["origin_lock_result"] = extras["origin_lock_result"]
        if extras["posture_report"] is not None:
            payload["posture_report"] = extras["posture_report"]
        if extras["findings"]:
            payload["findings"] = extras["findings"]
        if extras["fim_baseline"]:
            payload["fim_baseline"] = extras["fim_baseline"]
        if extras["command_results"]:
            payload["command_results"] = extras["command_results"]
        if extras["scan_status"] is not None:
            payload["scan_status"] = extras["scan_status"]
        if extras["backup_report"]:
            payload["backup_report"] = extras["backup_report"]
        return payload, events, fim, extras

    def send(self, payload, events, fim, extras):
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
        self.safe_deploy.confirm_hub()   # Layer 4: the firewall helper keeps a new block only after this
        self.maybe_check_update()
        defense = reply.get("defense")
        if isinstance(defense, dict) and isinstance(defense.get("actions"), list) and defense["actions"]:
            try:
                self.defense_results.extend(self.enforcer.handle(defense["actions"]))
            except Exception as error:  # a bad action must not take the daemon down; unreported ones are re-sent by the server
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
            self.paused_paths = [p.rstrip("/") for p in config["paused_paths"][:1000] if isinstance(p, str) and p.startswith("/") and len(p) > 1]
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
        if kind in ("quarantine", "restore", "lock", "fim_rebaseline") and isinstance(cid, int):
            if str(cid) in done:  # the server re-sent it because our result was lost: report the same outcome again
                ok, message = done[str(cid)][0], done[str(cid)][1]
                again = {"id": cid, "ok": bool(ok), "message": message}
                if len(done[str(cid)]) > 3 and done[str(cid)][3]:
                    again["quarantine_path"] = done[str(cid)][3]
                self.results.append(again)
                return
        quarantine_path = None
        try:
            if kind == "scan_start":
                started, message = self.scanner.start(command.get("target_path"))
                if not started:
                    log("scan_start ignored: %s" % message)
                return
            if kind == "scan_stop":
                if not self.scanner.request_stop():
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
                path = command.get("path")
                relock = False
                if self.locker is not None and self.locker.is_locked(path):
                    self.locker.unlock(path)   # a locked file (mode 000) cannot be read for its checksum: release it first
                    relock = True
                try:
                    message = self.quarantine.quarantine(path, command.get("sha256"))
                except Exception:
                    if relock:
                        try:
                            self.locker.lock(path, None)   # the quarantine failed: put the lock back
                        except Exception:
                            pass
                    raise
                quarantine_path = self.quarantine.path_of(path)
                self.fim.forget(path)
                ok = True
            elif kind == "restore":
                path = command.get("path")
                if self.locker is not None and self.locker.is_locked(path):
                    message = self.locker.unlock(path)   # releases a 1-Click Lock; the FIM baseline was never touched by it
                else:
                    message = self.quarantine.restore(path, command.get("sha256"))
                    self.fim.remember(path)
                ok = True
            elif kind == "lock":
                if self.locker is None or not self.locker.available():
                    raise ValueError("file lock is not enabled on this host (SF_ALLOW_LOCK=1 and the guard drop-in; see socfield-agent-guard.conf)")
                message = self.locker.lock(command.get("path"), command.get("sha256"))
                ok = True
            else:
                log("server command ignored by this agent build: %s" % kind)
                return
        except (ValueError, OSError) as error:
            ok, message = False, str(error)[:300]
        except Exception as error:  # never let a command take the daemon down
            ok, message = False, ("unexpected error: %s" % error)[:300]
        if isinstance(cid, int):
            done[str(cid)] = [ok, message, int(time.time()), quarantine_path]
            if len(done) > 200:
                for key in sorted(done, key=lambda k: done[k][2])[:100]:
                    done.pop(key, None)
            result = {"id": cid, "ok": ok, "message": message}
            if ok and quarantine_path:
                result["quarantine_path"] = quarantine_path   # where the file went: shown in the console's Restore dialog
            self.results.append(result)
            log("command %s #%d: %s" % (kind, cid, message))

    def rotate_key(self):
        """Zero-downtime rotation: fetch the new key with the current one, persist it, then switch."""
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

    def requeue(self, events, fim, extras):
        for item in reversed(events):
            self.events.appendleft(item)
        for item in reversed(fim):
            self.fim_alerts.appendleft(item)
        self.scanner.put_back(len(extras["findings"]))
        self.fim.reports = extras["fim_baseline"] + self.fim.reports
        self.results = extras["command_results"] + self.results
        self.defense_results = extras["defense_results"] + self.defense_results
        if extras.get("origin_lock_result") is not None and self.origin_lock_result is None:
            self.origin_lock_result = extras["origin_lock_result"]
        if extras.get("posture_report") is not None and self.posture is not None:
            self.posture.requeue_report(extras["posture_report"])
        if extras.get("backup_report") and self.backup is not None:
            self.backup.requeue_reports(extras["backup_report"])
        if extras["scan_status"] is not None:
            self.scanner.mark_dirty()

    def handle_error(self, error):
        self.failures += 1
        if error.code == "stale_timestamp" and error.server_time:
            self.transport.skew = int(error.server_time) - int(time.time())
            log("clock skew %ds learned from server" % self.transport.skew)
            self.failures = 0
            return
        if (error.status in (403, 426)) and error.code in DORMANT_CODES:
            self.enter_dormant(error.code, str(error))
            return
        if error.status == 401 and error.code == "unauthorized":
            # Wrong key, a node that no longer exists, or a copy running on another machine: never hammer the hub.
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

    # ---- graceful disablement ---------------------------------------------------------------------------------------
    DORMANT_STEPS = (300, 900, 1800, 3600, 7200, 21600)
    # paused_over_quota is the customer's own plan choice and is lifted the moment they upgrade or pick this server: poll quickly.
    PAUSED_STEPS = (60, 120, 300, 600)

    def dormant_steps(self, reason):
        return self.PAUSED_STEPS if reason == "paused_over_quota" else self.DORMANT_STEPS

    def enter_dormant(self, reason, detail):
        """The hub will not serve this node (revoked, subscription ended, locked, wrong credentials).

        The agent keeps running but quiet: no log reading, no scanning, one tiny heartbeat per probe interval
        (5 min growing to 1 h, 6 h for a revoked node). It never exits and never touches the services it protects.
        """
        previous = self.dormant
        step = previous["step"] + 1 if previous is not None and previous["reason"] == reason else 0
        cap = 5 if reason == "node_revoked" else 3
        delay = self.dormant_steps(reason)[min(step, cap)]
        since = previous["since"] if previous is not None else time.time()
        self.dormant = {"reason": reason, "since": since, "step": step, "until": time.time() + delay}
        if previous is None or previous["reason"] != reason:
            log("DORMANT (%s): %s. Customer services are not affected; checking again in %d min." % (reason, detail, delay // 60))
            if reason in DISARM_CODES:
                try:
                    self.enforcer.disarm()
                except Exception as error:  # clearing is best effort
                    log("could not clear active defense: %s" % error)
        else:
            log("still dormant (%s); next check in %d min" % (reason, delay // 60))

    def probe(self):
        """One minimal authenticated heartbeat while dormant. True when the hub serves the node again."""
        payload = {"agent_version": VERSION, "os_version": self.os_version, "hostname": self.config.hostname,
                   "capabilities": self.capabilities(), "heartbeat": self.telemetry.snapshot(), "events": [], "fim_alerts": []}
        extras = {"findings": [], "fim_baseline": [], "command_results": [], "scan_status": None, "defense_results": [], "origin_lock_result": None}
        since = self.dormant["since"]
        if self.send(payload, [], [], extras):
            self.dormant = None
            log("RESUMED after %d min dormant" % ((time.time() - since) // 60))
            if time.time() - since > 3600:
                self.state.data["logs"] = {}  # do not replay hours of old log lines: continue from the end of every log
            return True
        if self.dormant["until"] <= time.time():  # failed for another reason (network...): try again later
            self.dormant["until"] = time.time() + self.dormant_steps(self.dormant["reason"])[min(self.dormant["step"], 3)]
        return False

    # ---- integrity (anti-tamper) -------------------------------------------------------------------------------------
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
        """Compare the hub's signed manifest with this program (only the genuine, machine-bound node can verify it)."""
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
            note = "bad-signature"
            if self.manifest_note != note:
                self.manifest_note = note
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

    # ---- zero-downtime self-update (hub side: src/Agent/ReleaseManager.php; root side: cmd_update_apply) -----------------
    UPDATE_CHECK_SECONDS = 1800

    def mark_healthy(self):
        """After the first accepted batch of this process: tell the update helper the (possibly new) program works."""
        if self.healthy_marked:
            return
        self.healthy_marked = True
        if not os.path.isdir(self.config.update_dir):
            return
        try:
            write_json_atomic(os.path.join(self.config.update_dir, "healthy.json"),
                              {"version": VERSION, "at": int(time.time()), "pid": os.getpid()}, 0o640)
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
            expected = hmac.new(self.transport.request_key(), ("sfum1|linux|%s|%s|%d" % (version, sha, size)).encode("utf-8"),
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
        if not os.path.isdir(self.config.update_dir) or not os.access(self.config.update_dir, os.W_OK):
            if self.manifest_note != "update-manual:" + version:
                self.manifest_note = "update-manual:" + version
                log("agent %s is available but the self-update helper is not installed here; re-run the installer to update" % version)
            return
        request = {"version": version, "sha256": sha, "requested_at": int(time.time())}
        try:
            write_json_atomic(os.path.join(self.config.update_dir, "request.json"), request, 0o640)
            log("self-update to %s requested (the root helper socfield-updater verifies, installs and restarts the agent)" % version)
        except OSError as error:
            log("cannot write the update request: %s" % error)

    def run(self):
        signal.signal(signal.SIGTERM, self._on_signal)
        signal.signal(signal.SIGINT, self._on_signal)
        log("agent %s started for %s (interval %ds)" % (VERSION, self.config.node_token, self.config.interval))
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
                more = ok and (len(self.events) > 0 or len(self.fim_alerts) > 0 or self.scanner.unsent_findings() > 0
                               or len(self.results) > 0 or len(self.defense_results) > 0)
                if not ok:
                    break
            if time.time() - self.last_state_save > 60:
                self.state.save()
                self.last_state_save = time.time()
            delay = max(1.0, self.next_delay() - (time.time() - started))
            end = time.time() + delay
            while not self.stop and time.time() < end:
                time.sleep(min(1.0, end - time.time()))
                if self.safe_deploy.wake_for_deadman():
                    break   # the firewall helper waits for proof that the hub is still reachable: exchange now
        self.scanner.shutdown.set()
        if self.guard is not None:
            self.guard.stop()
        self.state.save()
        log("agent stopped")

    def _on_signal(self, _signum, _frame):
        self.stop = True


# --------------------------------------------------------------------------------------------
# enrol / selftest
# --------------------------------------------------------------------------------------------
def write_env_values(path, updates):
    existing = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            existing = handle.read().splitlines()
    except OSError:
        pass
    done = set()
    out = []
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
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write("\n".join(out) + "\n")
    try:
        import grp
        os.chown(tmp, 0, grp.getgrnam("socfield").gr_gid)
    except (ImportError, KeyError, PermissionError, OSError):
        pass
    os.replace(tmp, path)


def cmd_enroll(config):
    token = os.environ.get("SF_ENROLL_TOKEN", "")
    if not token:
        raise SystemExit("SF_ENROLL_TOKEN is required")
    mid = machine_id()
    if not mid:
        raise SystemExit("cannot determine a machine id (/etc/machine-id)")
    transport = Transport(config)
    try:
        reply = transport.post_plain("/api/v1/nodes/enroll.php", {
            "token": token, "machine_id": mid, "hostname": config.hostname, "os_family": "linux",
            "os_version": os_version(), "agent_version": VERSION, "hw_fp": hardware_fingerprint(),
        })
    except ApiError as error:
        raise SystemExit("enrolment failed: %s" % error)
    node = reply.get("node_token")
    key = reply.get("hmac_key")
    if not node or not key:
        raise SystemExit("enrolment reply was incomplete")
    write_env_values(ENV_FILE, {"SF_NODE_TOKEN": node, "SF_HMAC_KEY": key})
    for stale in (credentials_path(config.state_dir), os.path.join(config.state_dir, "proto.json")):
        try:
            os.remove(stale)  # a fresh enrolment supersedes any rotated key and any old challenge / sequence state
        except OSError:
            pass
    log("enrolled as %s (%s), protocol %s" % (node, reply.get("name", ""), reply.get("protocol", 1)))


def cmd_rekey(config):
    """Install a key issued by an emergency rotation (run as root, then restart the service)."""
    key = os.environ.get("SF_NEW_KEY", "").strip().lower()
    if not re.match(r"^[a-f0-9]{64}$", key):
        raise SystemExit("SF_NEW_KEY must be the 64-character key shown by the dashboard")
    if not config.node_token:
        raise SystemExit("agent is not enrolled")
    save_credentials(config.state_dir, config.node_token, key)
    try:  # the hub dropped the outstanding challenge on emergency rotation; keep the sequence counter (it must never go back)
        proto_file = os.path.join(config.state_dir, "proto.json")
        with open(proto_file, "r", encoding="utf-8") as handle:
            state = json.load(handle)
        state["nonce"], state["nonce_at"] = None, 0
        with open(proto_file, "w", encoding="utf-8") as handle:
            json.dump(state, handle, separators=(",", ":"))
    except (OSError, ValueError, TypeError):
        pass
    log("new key stored for %s; restart socfield-agent" % config.node_token)


def cmd_vuln_fix_apply(config):
    """Root helper (socfield-fixer.service, started by socfield-fixer.path): run the 1-Click Fixes the daemon requested. See vuln_scanner.py."""
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise SystemExit("vuln-fix-apply must run as root (it is started by socfield-fixer.service)")
    if config.allow_autofix:
        try:
            safe_deploy_helper(config)   # Prompt 54: block_request.json (Apply Block Now) shares this sandboxed helper
        except Exception as error:
            log("vuln-fix-apply: safe deploy failed: %s" % error)
    module = load_vuln_scanner()
    if module is None:
        log("vuln-fix-apply: vuln_scanner.py is not installed next to the agent")
        return 1
    if not config.allow_autofix:
        log("vuln-fix-apply: SF_ALLOW_AUTOFIX is not 1; ignoring")
        return 0
    roots = [p for p in config.web_roots + config.scan_roots + ["/var/www", "/www/wwwroot"] if isinstance(p, str)]
    return module.helper_apply(config.state_dir, roots, log)


def cmd_selftest(config):
    telemetry = Telemetry()
    time.sleep(1)
    print(json.dumps({
        "version": VERSION, "os": os_version(), "machine_id_present": bool(machine_id()),
        "heartbeat": telemetry.snapshot(),
        "logs": {"ssh": config.ssh_log, "nginx": config.nginx_log, "waf": config.waf_log, "unmapped_host": config.unmapped_log},
        "fim_paths": config.fim_paths + config.web_roots,
        "scanner": {"roots": [p for p in config.web_roots + config.scan_roots if os.path.isdir(p)],
                    "auto_scan_hours": config.scan_hours or "server policy", "max_seconds": config.scan_max_seconds},
        "quarantine": {"enabled": config.allow_quarantine, "dir": config.quarantine_dir,
                       "writable": Quarantine(config, lambda: []).available()},
        "defense": Enforcer(config, State(config.state_dir), Transport.__new__(Transport)).summary(),
        "protocol": {"mode": config.proto, "machine_tag": hashlib.sha256(machine_fingerprint().encode("ascii")).hexdigest()[:32]
                     if machine_id() else None, "dormant_codes": list(DORMANT_CODES)},
        "integrity": {"sha256": program_sha256(), "local_manifest": verify_local_manifest(config, program_sha256()),
                      "enforce": config.integrity_enforce},
        "safelist": {"cloudflare_networks": len(CLOUDFLARE_NETWORKS), "tailscale": list(TAILSCALE_NETWORKS), "extra": config.safe_cidrs},
    }, indent=2))


def cmd_manifest_seal(config):
    """Root only (install.sh): record the SHA-256 of this program so the agent can notice later modification."""
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise SystemExit("manifest-seal must run as root")
    doc = {"v": 1, "version": VERSION, "sealed_at": int(time.time()), "files": {os.path.abspath(__file__): program_sha256()}}
    directory = os.path.dirname(config.manifest_file) or "."
    os.makedirs(directory, exist_ok=True)
    tmp = config.manifest_file + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, separators=(",", ":"))
    os.chmod(tmp, 0o644)
    os.replace(tmp, config.manifest_file)
    log("integrity manifest written to %s" % config.manifest_file)


# --------------------------------------------------------------------------------------------
# self-update (root helper)
# --------------------------------------------------------------------------------------------
UPDATE_MAX_BYTES = 4 * 1024 * 1024
UPDATE_HEALTH_WAIT = 120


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


def write_json_atomic(path, doc, mode=0o640):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, separators=(",", ":"))
    os.replace(tmp, path)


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


def swap_program(path, body, mode=0o755):
    """Replace <path> with <body> atomically (same directory, fsync, rename)."""
    tmp = os.path.join(os.path.dirname(path), "." + os.path.basename(path) + ".new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as handle:
        handle.write(body)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def restart_daemon():
    code, output = run_tool(["systemctl", "restart", "socfield-agent.service"])
    if code != 0:
        log("systemctl restart failed: %s" % output.strip()[:200])
    return code == 0


def wait_until_healthy(config, version, since):
    """True when the restarted daemon reports (update/healthy.json) that it got a batch accepted by the hub."""
    deadline = time.time() + UPDATE_HEALTH_WAIT
    while time.time() < deadline:
        marker = read_json_file(os.path.join(config.update_dir, "healthy.json"))
        if isinstance(marker, dict) and marker.get("version") == version and is_plain_int(marker.get("at")) and marker["at"] >= since:
            code, _out = run_tool(["systemctl", "is-active", "--quiet", "socfield-agent.service"])
            if code == 0:
                return True
        time.sleep(3)
    return False


def apply_update(config, want_version, want_sha):
    """Download, verify, install, restart, confirm. Returns (ok, message). Never raises for an ordinary failure."""
    path = os.path.abspath(__file__)
    if os.path.islink(path):
        return False, "refusing to update a symlinked program"
    if version_tuple(want_version) <= version_tuple(VERSION):
        return False, "%s is not newer than the installed %s" % (want_version, VERSION)
    try:
        hub_sha = fetch_from_hub(config, "/api/v1/agent_download.php?format=sha256", 256).decode("ascii", "replace").strip().lower()
        if not re.match(r"^[a-f0-9]{64}$", hub_sha) or hub_sha != want_sha:
            return False, "the hub now releases a different build than the one offered; waiting for the next offer"
        body = fetch_from_hub(config, "/api/v1/agent_download.php", UPDATE_MAX_BYTES)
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
    started = int(time.time())
    previous = path + ".prev"
    try:
        shutil.copy2(path, previous)
        os.chmod(previous, 0o644)
        swap_program(path, body)
        cmd_manifest_seal(config)
    except OSError as error:
        try:  # nothing may be left half-installed
            if os.path.exists(previous):
                shutil.copy2(previous, path)
                cmd_manifest_seal(config)
        except OSError:
            pass
        return False, "could not install the new program: %s" % str(error)[:160]
    log("installed %s (was %s); restarting the daemon" % (want_version, VERSION))
    restart_daemon()
    if wait_until_healthy(config, want_version, started):
        return True, "updated from %s to %s" % (VERSION, want_version)
    log("the new program did not report healthy within %d s: rolling back to %s" % (UPDATE_HEALTH_WAIT, VERSION))
    try:
        shutil.copy2(previous, path)
        os.chmod(path, 0o755)
        cmd_manifest_seal(config)
    except OSError as error:
        return False, "ROLLBACK FAILED (%s): restore %s manually" % (str(error)[:100], previous)
    restart_daemon()
    try:
        write_json_atomic(os.path.join(config.update_dir, "failed.json"), {"version": want_version, "at": int(time.time())}, 0o644)
    except OSError:
        pass
    return False, "the new program did not start; rolled back to %s" % VERSION


def cmd_update_apply(config):
    """Root helper (socfield-updater.service, started by socfield-updater.path). The request file is only a hint."""
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise SystemExit("update-apply must run as root (it is started by socfield-updater.service)")
    if not config.auto_update:
        log("update-apply: SF_AUTO_UPDATE=0, ignoring")
        return 0
    request_file = os.path.join(config.update_dir, "request.json")
    status_file = os.path.join(config.update_dir, "status.json")
    request = read_json_file(request_file, 4096)
    if not isinstance(request, dict):
        return 0  # the path unit also fires when the file is removed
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
        write_json_atomic(status_file, {"handled": stamp, "ok": ok, "version": version, "message": message, "at": int(time.time())}, 0o644)
    except OSError as error:
        log("update-apply: cannot write the status file: %s" % error)
    return 0 if ok else 1


def main(argv):
    command = argv[1] if len(argv) > 1 else "run"
    config = Config()
    if command == "enroll":
        cmd_enroll(config)
    elif command == "rekey":
        cmd_rekey(config)
    elif command == "selftest":
        cmd_selftest(config)
    elif command == "enforce-apply":
        sys.exit(cmd_enforce_apply(config))
    elif command == "enforce-clear":
        sys.exit(cmd_enforce_clear(config))
    elif command == "manifest-seal":
        cmd_manifest_seal(config)
    elif command == "update-apply":
        sys.exit(cmd_update_apply(config))
    elif command == "vuln-fix-apply":
        sys.exit(cmd_vuln_fix_apply(config))
    elif command == "run":
        Agent(config).run()
    else:
        raise SystemExit("usage: socfield-agent [run|enroll|rekey|selftest|enforce-apply|enforce-clear|manifest-seal|update-apply|vuln-fix-apply]")


if __name__ == "__main__":
    main(sys.argv)
