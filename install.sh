#!/usr/bin/env bash
# SocField Linux agent installer.
#
#   curl -fsSL https://socfield.com/install.sh | sudo SF_ENROLL_TOKEN=sfe_xxxxxxxx bash
#
# Optional environment:
#   SF_API_URL=https://socfield.com   API base (https only, unless SF_ALLOW_INSECURE_HTTP=1)
#   SF_WEB_ROOTS=/var/www/a:/var/www/b   extra directories to watch with file-integrity monitoring
#   SF_FIM_PATHS=...                  override the default critical-file list (colon separated)
#   SF_SSH_LOG / SF_NGINX_LOG / SF_WAF_LOG   log paths when they are not auto-detected
#   SF_UNMAPPED_LOG=...               Nginx catch-all (444) log for Rogue Host detection (auto-detected)
#   SF_SCAN_ROOTS=/srv/a:/srv/b       extra folders for the malware / webshell scan (web roots are always scanned)
#   SF_SCAN_HOURS=24                  automatic scan interval in hours (default: your plan's policy, 0 = manual only)
#   SF_ALLOW_QUARANTINE=1             let the dashboard quarantine / restore a file. Off by default. The sandboxed
#                                     service user can only move files it can write: add a systemd drop-in with
#                                     ReadWritePaths=<web root> (systemctl edit socfield-agent) and make the web root
#                                     group-writable for the "socfield" group, or the command reports a failure.
#   SF_ALLOW_ENFORCE=1                enable active defense: the dashboard's signed IP bans / allow-list entries are applied
#                                     to this host's firewall. Off by default. The daemon stays unprivileged and sandboxed;
#                                     a separate root helper (socfield-enforcer.service, triggered by a systemd path unit)
#                                     loads the verified list into ipset sets used by ONE iptables chain "SOCFIELD". It never
#                                     blocks private addresses, this server, the SocField API or a connected SSH client.
#                                     Needs ipset + iptables (installed here when missing). Docker-published ports use the
#                                     FORWARD path and are not covered.
#   SF_ENFORCE_PROTECT_PORTS=22,2222  ports whose connected clients are never blocked (default 22)
#   SF_AUTO_UPDATE=0                  do not install the signed self-update helper (socfield-updater). Default: on.
#                                     The helper verifies the hub HMAC + SHA-256, swaps the program atomically, restarts
#                                     socfield-agent.service and rolls back if the new program does not report healthy.
#   SF_UNINSTALL=1                    stop and remove the agent
#
# What it does: installs Python 3 + CA certificates, downloads the agent (SHA-256 verified) to
# /opt/socfield/agent.py, writes /etc/socfield/agent.env, enrols this machine, and registers a
# hardened systemd unit running as the unprivileged "socfield" user.
set -euo pipefail
umask 022

API_URL="${SF_API_URL:-https://socfield.com}"
API_URL="${API_URL%/}"
INSTALL_DIR=/opt/socfield
CONF_DIR=/etc/socfield
STATE_DIR=/var/lib/socfield
UNIT=/etc/systemd/system/socfield-agent.service
ENFORCER_UNIT=/etc/systemd/system/socfield-enforcer.service
ENFORCER_PATH_UNIT=/etc/systemd/system/socfield-enforcer.path
ENFORCER_TIMER_UNIT=/etc/systemd/system/socfield-enforcer.timer
UPDATER_UNIT=/etc/systemd/system/socfield-updater.service
UPDATER_PATH_UNIT=/etc/systemd/system/socfield-updater.path
ENV_FILE="$CONF_DIR/agent.env"
AUTO_UPDATE=1
[ "${SF_AUTO_UPDATE:-1}" = "0" ] && AUTO_UPDATE=0

say() { printf '[socfield] %s\n' "$*"; }
die() { printf '[socfield] ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (use sudo)"
[ "$(uname -s)" = "Linux" ] || die "this installer supports Linux only"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"

if [ "${SF_UNINSTALL:-0}" = "1" ]; then
  systemctl disable --now socfield-agent.service >/dev/null 2>&1 || true
  systemctl disable --now socfield-updater.path >/dev/null 2>&1 || true
  systemctl stop socfield-updater.service >/dev/null 2>&1 || true
  if [ -f "$ENFORCER_PATH_UNIT" ]; then
    systemctl disable --now socfield-enforcer.path socfield-enforcer.timer >/dev/null 2>&1 || true
    [ ! -f "$INSTALL_DIR/agent.py" ] || python3 "$INSTALL_DIR/agent.py" enforce-clear >/dev/null 2>&1 || true
    rm -f "$ENFORCER_PATH_UNIT" "$ENFORCER_TIMER_UNIT" "$ENFORCER_UNIT"
  fi
  rm -f "$UNIT" "$UPDATER_UNIT" "$UPDATER_PATH_UNIT"; systemctl daemon-reload || true
  rm -rf "$INSTALL_DIR" "$CONF_DIR" "$STATE_DIR"
  userdel socfield >/dev/null 2>&1 || true
  say "agent removed. Delete the node in the SocField dashboard to release its slot."
  exit 0
fi

case "$API_URL" in
  https://*) ;;
  http://*) [ "${SF_ALLOW_INSECURE_HTTP:-0}" = "1" ] || die "SF_API_URL must be https://" ;;
  *) die "SF_API_URL must start with https://" ;;
esac

# --- dependencies -------------------------------------------------------------------------------
need_pkgs=0
command -v python3 >/dev/null 2>&1 || need_pkgs=1
command -v curl >/dev/null 2>&1 || need_pkgs=1
if [ "$need_pkgs" -eq 1 ]; then
  say "installing dependencies (python3, curl, ca-certificates)"
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq python3 curl ca-certificates
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q python3 curl ca-certificates
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q python3 curl ca-certificates
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache python3 curl ca-certificates
  else
    die "unsupported package manager; install python3 and curl manually, then re-run"
  fi
fi
if [ "${SF_ALLOW_ENFORCE:-0}" = "1" ] && { ! command -v ipset >/dev/null 2>&1 || ! command -v iptables >/dev/null 2>&1; }; then
  say "installing firewall tools for active defense (ipset, iptables)"
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq ipset iptables
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q ipset iptables-nft
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q ipset iptables
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache ipset iptables ip6tables
  else
    die "SF_ALLOW_ENFORCE=1 needs ipset and iptables; install them manually, then re-run"
  fi
  command -v ipset >/dev/null 2>&1 && command -v iptables >/dev/null 2>&1 || die "ipset / iptables are still missing"
fi
python3 - <<'PY' || die "Python 3.6 or newer is required"
import sys
sys.exit(0 if sys.version_info >= (3, 6) else 1)
PY

# --- user and directories ------------------------------------------------------------------------
if ! id socfield >/dev/null 2>&1; then
  nologin="$(command -v nologin || echo /usr/sbin/nologin)"
  useradd --system --no-create-home --home-dir "$STATE_DIR" --shell "$nologin" socfield
fi
# Read access to syslog/nginx logs without root.
for grp in adm systemd-journal www-data nginx; do
  getent group "$grp" >/dev/null 2>&1 && usermod -a -G "$grp" socfield || true
done
install -d -m 0755 -o root -g root "$INSTALL_DIR"
install -d -m 0750 -o root -g socfield "$CONF_DIR"
install -d -m 0750 -o socfield -g socfield "$STATE_DIR"
install -d -m 0750 -o socfield -g socfield "$STATE_DIR/update"   # request.json / healthy.json for the self-update helper

# --- download agent (checksum pinned from the same TLS origin) ---------------------------------
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
say "downloading agent from $API_URL"
curl -fsSL --proto '=https,http' --max-time 60 -o "$tmp/agent.py" "$API_URL/api/v1/agent_download.php" || die "download failed"
want="$(curl -fsSL --max-time 30 "$API_URL/api/v1/agent_download.php?format=sha256" | tr -d '[:space:]')"
have="$(sha256sum "$tmp/agent.py" | cut -d' ' -f1)"
[ -n "$want" ] && [ "$want" = "$have" ] || die "checksum mismatch (expected '$want', got '$have')"
python3 -m py_compile "$tmp/agent.py" || die "downloaded agent is not valid Python"
install -m 0755 -o root -g root "$tmp/agent.py" "$INSTALL_DIR/agent.py"

# --- configuration -------------------------------------------------------------------------------
if [ ! -f "$ENV_FILE" ]; then
  {
    echo "# SocField agent configuration (managed by install.sh; credentials are written by 'enroll')"
    echo "SF_API_URL=$API_URL"
    echo "SF_STATE_DIR=$STATE_DIR"
    echo "SF_INTERVAL=30"
    [ -z "${SF_WEB_ROOTS:-}" ] || echo "SF_WEB_ROOTS=$SF_WEB_ROOTS"
    [ -z "${SF_FIM_PATHS:-}" ] || echo "SF_FIM_PATHS=$SF_FIM_PATHS"
    [ -z "${SF_SSH_LOG:-}" ] || echo "SF_SSH_LOG=$SF_SSH_LOG"
    [ -z "${SF_NGINX_LOG:-}" ] || echo "SF_NGINX_LOG=$SF_NGINX_LOG"
    [ -z "${SF_WAF_LOG:-}" ] || echo "SF_WAF_LOG=$SF_WAF_LOG"
    [ -z "${SF_UNMAPPED_LOG:-}" ] || echo "SF_UNMAPPED_LOG=$SF_UNMAPPED_LOG"
    [ -z "${SF_SCAN_ROOTS:-}" ] || echo "SF_SCAN_ROOTS=$SF_SCAN_ROOTS"
    [ -z "${SF_SCAN_HOURS:-}" ] || echo "SF_SCAN_HOURS=$SF_SCAN_HOURS"
    [ "${SF_ALLOW_QUARANTINE:-0}" != "1" ] || echo "SF_ALLOW_QUARANTINE=1"
    [ "${SF_ALLOW_INSECURE_HTTP:-0}" != "1" ] || echo "SF_ALLOW_INSECURE_HTTP=1"
    echo "SF_AUTO_UPDATE=$AUTO_UPDATE"
  } > "$ENV_FILE"
  chown root:socfield "$ENV_FILE"; chmod 0640 "$ENV_FILE"
fi
# Re-running the installer on an enrolled host can switch self-update on or off.
if grep -q '^SF_AUTO_UPDATE=' "$ENV_FILE"; then
  sed -i "s/^SF_AUTO_UPDATE=.*/SF_AUTO_UPDATE=$AUTO_UPDATE/" "$ENV_FILE"
else
  echo "SF_AUTO_UPDATE=$AUTO_UPDATE" >> "$ENV_FILE"
fi
chown root:socfield "$ENV_FILE"; chmod 0640 "$ENV_FILE"
# Active defense is opt-in and can be switched on when re-running the installer on an enrolled host.
if [ "${SF_ALLOW_ENFORCE:-0}" = "1" ]; then
  grep -q '^SF_ALLOW_ENFORCE=' "$ENV_FILE" || echo "SF_ALLOW_ENFORCE=1" >> "$ENV_FILE"
  if [ -n "${SF_ENFORCE_PROTECT_PORTS:-}" ] && ! grep -q '^SF_ENFORCE_PROTECT_PORTS=' "$ENV_FILE"; then
    case "$SF_ENFORCE_PROTECT_PORTS" in *[!0-9,]*) die "SF_ENFORCE_PROTECT_PORTS must be digits and commas" ;; esac
    echo "SF_ENFORCE_PROTECT_PORTS=$SF_ENFORCE_PROTECT_PORTS" >> "$ENV_FILE"
  fi
fi

# --- enrol (once) --------------------------------------------------------------------------------
if ! grep -q '^SF_HMAC_KEY=' "$ENV_FILE"; then
  [ -n "${SF_ENROLL_TOKEN:-}" ] || die "SF_ENROLL_TOKEN is required for the first install (create one in the dashboard: Servers > Add server)"
  say "enrolling this machine"
  SF_ENROLL_TOKEN="$SF_ENROLL_TOKEN" python3 "$INSTALL_DIR/agent.py" enroll || die "enrolment failed"
  chown root:socfield "$ENV_FILE"; chmod 0640 "$ENV_FILE"
else
  say "already enrolled; keeping existing credentials"
fi

# Integrity manifest (root-owned; the daemon cannot rewrite it). Protocol v2 replies carry the hub's signed hash.
python3 "$INSTALL_DIR/agent.py" manifest-seal || say "warning: could not write the integrity manifest"

# --- hardened systemd unit -----------------------------------------------------------------------
cat > "$UNIT" <<'UNIT'
[Unit]
Description=SocField security agent
Documentation=https://socfield.com/docs/agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=socfield
Group=socfield
EnvironmentFile=/etc/socfield/agent.env
ExecStart=/usr/bin/env python3 /opt/socfield/agent.py run
Restart=always
RestartSec=10
# Resource limits: the agent must never hurt the host it protects.
MemoryMax=50M
CPUQuota=15%
TasksMax=32
# Sandboxing
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
UMask=0077
ReadWritePaths=/var/lib/socfield
# Read-only access to any file (needed for FIM of root-owned files such as /etc/shadow), nothing else.
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_DAC_READ_SEARCH

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 "$UNIT"

# --- optional active-defense helper (root, tiny, event driven) -------------------------------------
if [ "${SF_ALLOW_ENFORCE:-0}" = "1" ]; then
  cat > "$ENFORCER_UNIT" <<UNIT
[Unit]
Description=SocField active-defense firewall helper
Documentation=https://socfield.com/docs/agent
After=network-online.target

[Service]
Type=oneshot
User=root
EnvironmentFile=/etc/socfield/agent.env
ExecStart=/usr/bin/env python3 /opt/socfield/agent.py enforce-apply
TimeoutStartSec=90
RuntimeDirectory=socfield
RuntimeDirectoryPreserve=yes
# Only what loading ipset sets and one iptables chain needs (plus reading the state file in the socfield-owned directory).
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH
ProtectSystem=strict
ReadWritePaths=/run
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
SystemCallArchitectures=native
UMask=0022
UNIT
  cat > "$ENFORCER_PATH_UNIT" <<UNIT
[Unit]
Description=Apply SocField defense list changes

[Path]
PathChanged=$STATE_DIR/enforce.json
Unit=socfield-enforcer.service

[Install]
WantedBy=multi-user.target
UNIT
  # Boot restore, and self-heal if something (a firewall reload, for instance) removed the SOCFIELD chain.
  cat > "$ENFORCER_TIMER_UNIT" <<UNIT
[Unit]
Description=Re-apply the SocField defense lists periodically

[Timer]
OnActiveSec=15s
OnBootSec=30s
OnUnitInactiveSec=3min
Unit=socfield-enforcer.service

[Install]
WantedBy=timers.target
UNIT
  chmod 0644 "$ENFORCER_UNIT" "$ENFORCER_PATH_UNIT" "$ENFORCER_TIMER_UNIT"
fi

# --- signed opt-in self-update helper (root, event driven; the daemon cannot replace /opt/socfield/agent.py) ---
if [ "$AUTO_UPDATE" = "1" ]; then
  PYTHON3="$(command -v python3)"
  cat > "$UPDATER_UNIT" <<UNIT
[Unit]
Description=SocField agent self-update helper (root, event driven)
Documentation=https://socfield.com/docs/agent
After=network-online.target
Wants=network-online.target
ConditionPathExists=/opt/socfield/agent.py

[Service]
Type=oneshot
User=root
EnvironmentFile=/etc/socfield/agent.env
ExecStart=$PYTHON3 /opt/socfield/agent.py update-apply
TimeoutStartSec=420
MemoryMax=128M
CPUQuota=50%
TasksMax=32
LimitCORE=0
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/opt/socfield /etc/socfield /var/lib/socfield /run
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallArchitectures=native
UMask=0022
UNIT
  cat > "$UPDATER_PATH_UNIT" <<UNIT
[Unit]
Description=Apply a SocField agent update when the agent asks for one

[Path]
PathChanged=$STATE_DIR/update/request.json
Unit=socfield-updater.service

[Install]
WantedBy=multi-user.target
UNIT
  chmod 0644 "$UPDATER_UNIT" "$UPDATER_PATH_UNIT"
else
  systemctl disable --now socfield-updater.path >/dev/null 2>&1 || true
  rm -f "$UPDATER_UNIT" "$UPDATER_PATH_UNIT"
fi

systemctl daemon-reload
if [ "$AUTO_UPDATE" = "1" ]; then
  systemctl enable socfield-updater.path >/dev/null
  systemctl restart socfield-updater.path
  say "self-update enabled: when the hub releases a newer agent it is verified (HMAC + SHA-256), swapped in and rolled back automatically if it does not start"
fi
if [ "${SF_ALLOW_ENFORCE:-0}" = "1" ]; then
  systemctl enable --now socfield-enforcer.path socfield-enforcer.timer
  say "active defense enabled (ipset + iptables chain SOCFIELD); dashboard bans are applied within seconds"
fi
systemctl enable --now socfield-agent.service
sleep 2
if systemctl is-active --quiet socfield-agent.service; then
  say "agent is running. Check: systemctl status socfield-agent  |  journalctl -u socfield-agent -f"
else
  systemctl --no-pager --lines=20 status socfield-agent.service || true
  die "agent failed to start (see the log above)"
fi
