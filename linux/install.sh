#!/usr/bin/env bash
# SocField Linux agent installer (Ubuntu / Debian first; RHEL family and Alpine work too).
#
#   curl -fsSL "https://socfield.com/api/v1/nodes/install.sh?token=sfi1...." | sudo bash
#   curl -fsSL "https://socfield.com/api/v1/nodes/install.sh?token=sfi1...." | sudo bash -s -- --uninstall
#
# The command is generated for ONE tenant in the dashboard (Servers > Add server) and is short-lived: the link works for
# 10 minutes and a handful of downloads. The hub renders this file for that link, so it carries (as SF_BAKED_* values)
# the API URL, the one-time enrolment token, the expected agent SHA-256 and an HMAC signature of the whole script
# (see the SF-SIGNATURE line and the X-SF-Script-Signature response header).
#
# Options (after "bash -s --"):
#   --uninstall              stop and completely remove the agent, the root helper, the user, the config and the state
#   --no-enforce             do not set up active defense (the root helper, ipset + iptables)
#   --web-roots=/a:/b        extra directories watched by file-integrity monitoring and scanned for webshells
#   --fim-paths=/a:/b        replace the default critical-file list
#   --scan-roots=/a:/b       extra folders for the malware scan
#   --scan-hours=24          automatic scan interval (default: your plan's policy; 0 = manual only)
#   --protect-ports=22,2222  ports whose connected clients are never blocked (default: 22; 3389 is irrelevant on Linux)
#   --safe-cidrs=a,b         extra networks that must never be blocked (e.g. your office). Cloudflare, Tailscale
#                            100.64.0.0/10 and this server are always protected
#   --quarantine             let the dashboard quarantine / restore files (see the README for the writable path)
#   --lock                   let the dashboard 1-Click Lock a flagged file (chmod 000 + chattr +i); adds the systemd drop-in
#                            socfield-agent.service.d/guard.conf with CAP_FOWNER + CAP_LINUX_IMMUTABLE and write access to the web roots
#   --guard-kill             let the Runtime Guard SIGKILL a shell / downloader spawned by a web server user (adds CAP_KILL). Without it
#                            the guard only reports (it runs in monitor mode by default)
#   --no-guard               do not run the Runtime Webshell Process & Outbound Guard at all (SF_GUARD=off)
#   --integrity-enforce      go dormant when this program no longer matches the root-owned manifest
#   --no-auto-update         do not install the zero-downtime self-update helper (socfield-updater); update by re-running this installer
#   --autofix                let the dashboard's 1-Click Fix change this server (chmod of flagged files, Nginx dotfile deny, sshd_config):
#                            installs the sandboxed root helper socfield-fixer.service and sets SF_ALLOW_AUTOFIX=1 (opt-in)
#   --api-url=URL            hub base URL (https only)
#   -h, --help               this text
#
# The same options exist as SF_* environment variables (SF_WEB_ROOTS, SF_FIM_PATHS, SF_SCAN_ROOTS, SF_SCAN_HOURS,
# SF_ENFORCE_PROTECT_PORTS, SF_ENFORCE_SAFE_CIDRS, SF_ALLOW_QUARANTINE, SF_INTEGRITY_ENFORCE, SF_SSH_LOG, SF_NGINX_LOG,
# SF_WAF_LOG, SF_UNMAPPED_LOG). Re-running the installer on an enrolled host upgrades the program and keeps the credentials.
#
# What it does: installs Python 3, curl and CA certificates; creates the unprivileged system user "socfield"; downloads the
# agent (SHA-256 verified) to /opt/socfield/agent.py; writes /etc/socfield/agent.env; enrols this machine (the hub binds the
# node to this machine's id: a copied agent cannot talk to the hub); records a root-owned integrity manifest; registers the
# sandboxed daemon socfield-agent.service and, unless --no-enforce, the isolated root helper socfield-enforcer.service.
#
# SF-SIGNATURE: @@SF_SIG@@
# @@SF_BAKED@@

# Everything lives in main() so that bash has read the complete script before running anything. That matters for
# "curl | sudo bash": no command below can swallow the rest of the script from stdin.
main() {
  set -euo pipefail
  umask 022

  local HERE=""
  case "${BASH_SOURCE[0]:-}" in
    ""|bash|-bash|/dev/stdin|/proc/self/fd/*|/dev/fd/*) HERE="" ;;
    *) HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)" || HERE="" ;;
  esac

  local API_URL="${SF_BAKED_API_URL:-${SF_API_URL:-https://socfield.com}}"
  API_URL="${API_URL%/}"
  local MODE="${SF_BAKED_MODE:-install}"
  local ENROLL_TOKEN="${SF_BAKED_ENROLL_TOKEN:-${SF_ENROLL_TOKEN:-}}"
  local WANT_SHA="${SF_BAKED_AGENT_SHA256:-}"
  local EXPIRES="${SF_BAKED_EXPIRES:-0}"

  local ENFORCE=1
  local WEB_ROOTS="${SF_WEB_ROOTS:-}" FIM_PATHS="${SF_FIM_PATHS:-}" SCAN_ROOTS="${SF_SCAN_ROOTS:-}" SCAN_HOURS="${SF_SCAN_HOURS:-}"
  local PROTECT_PORTS="${SF_ENFORCE_PROTECT_PORTS:-}" SAFE_CIDRS="${SF_ENFORCE_SAFE_CIDRS:-}"
  local QUARANTINE="${SF_ALLOW_QUARANTINE:-0}" INTEGRITY_ENFORCE="${SF_INTEGRITY_ENFORCE:-0}"
  local AUTO_UPDATE=1 AUTOFIX=0
  local LOCK="${SF_ALLOW_LOCK:-0}" GUARD_KILL="${SF_ALLOW_GUARD:-0}" GUARD_OFF=0
  [ "${SF_GUARD:-monitor}" = "off" ] && GUARD_OFF=1
  local WANT_SCANNER_SHA="${SF_BAKED_SCANNER_SHA256:-}"
  local WANT_MALWARE_SHA="${SF_BAKED_MALWARE_SHA256:-}"
  local WANT_BACKUP_SHA="${SF_BAKED_BACKUP_SHA256:-}"
  [ "${SF_ALLOW_ENFORCE:-1}" = "0" ] && ENFORCE=0
  [ "${SF_AUTO_UPDATE:-1}" = "0" ] && AUTO_UPDATE=0
  [ "${SF_ALLOW_AUTOFIX:-0}" = "1" ] && AUTOFIX=1
  [ "${SF_UNINSTALL:-0}" = "1" ] && MODE=uninstall

  local INSTALL_DIR=/opt/socfield CONF_DIR=/etc/socfield STATE_DIR=/var/lib/socfield
  local UNIT_DIR=/etc/systemd/system
  local ENV_FILE="$CONF_DIR/agent.env" MANIFEST="$CONF_DIR/manifest.json"
  local PYTHON3=""

  say() { printf '[socfield] %s\n' "$*"; }
  die() { printf '[socfield] ERROR: %s\n' "$*" >&2; exit 1; }

  # ---- arguments -------------------------------------------------------------------------------------------------
  local arg
  for arg in "$@"; do
    case "$arg" in
      --uninstall) MODE=uninstall ;;
      --no-enforce) ENFORCE=0 ;;
      --enforce) ENFORCE=1 ;;
      --quarantine) QUARANTINE=1 ;;
      --lock) LOCK=1 ;;
      --guard-kill) GUARD_KILL=1 ;;
      --no-guard) GUARD_OFF=1 ;;
      --integrity-enforce) INTEGRITY_ENFORCE=1 ;;
      --no-auto-update) AUTO_UPDATE=0 ;;
      --autofix) AUTOFIX=1 ;;
      --web-roots=*) WEB_ROOTS="${arg#*=}" ;;
      --fim-paths=*) FIM_PATHS="${arg#*=}" ;;
      --scan-roots=*) SCAN_ROOTS="${arg#*=}" ;;
      --scan-hours=*) SCAN_HOURS="${arg#*=}" ;;
      --protect-ports=*) PROTECT_PORTS="${arg#*=}" ;;
      --safe-cidrs=*) SAFE_CIDRS="${arg#*=}" ;;
      --api-url=*) API_URL="${arg#*=}"; API_URL="${API_URL%/}" ;;
      -h|--help) sed -n '2,/^# SF-SIGNATURE/p' "${BASH_SOURCE[0]:-/dev/null}" 2>/dev/null | sed '$d' | sed 's/^# \{0,1\}//' || true; return 0 ;;
      *) die "unknown option: $arg (try --help)" ;;
    esac
  done

  [ "$(id -u)" -eq 0 ] || die "run as root (pipe to 'sudo bash')"
  [ "$(uname -s)" = "Linux" ] || die "this installer supports Linux only"
  command -v systemctl >/dev/null 2>&1 || die "systemd is required"

  # ---- value validation: nothing below is ever interpreted by a shell or written unchecked ------------------------
  case "$SCAN_HOURS" in ""|*[!0-9]*) [ -z "$SCAN_HOURS" ] || die "--scan-hours must be a number" ;; esac
  case "$PROTECT_PORTS" in *[!0-9,]*) die "--protect-ports must be digits and commas" ;; esac
  case "$SAFE_CIDRS" in *[!0-9a-fA-F:./,]*) die "--safe-cidrs must be comma separated IPv4/IPv6 addresses or CIDRs" ;; esac
  for arg in "$WEB_ROOTS" "$FIM_PATHS" "$SCAN_ROOTS" "${SF_SSH_LOG:-}" "${SF_NGINX_LOG:-}" "${SF_WAF_LOG:-}" "${SF_UNMAPPED_LOG:-}"; do
    case "$arg" in *[!A-Za-z0-9_./:@+,-]*|*..*) die "paths may only contain letters, digits and _ . / : @ + , - (no spaces, no '..')" ;; esac
  done
  case "$API_URL" in
    https://*) ;;
    http://*) [ "${SF_ALLOW_INSECURE_HTTP:-0}" = "1" ] || die "the API URL must be https://" ;;
    *) die "the API URL must start with https://" ;;
  esac
  case "$API_URL" in *[!A-Za-z0-9_.:/-]*) die "the API URL contains unexpected characters" ;; esac
  if [ -n "$ENROLL_TOKEN" ]; then
    case "$ENROLL_TOKEN" in sfe_*) ;; *) die "the enrolment token is malformed" ;; esac
    case "$ENROLL_TOKEN" in *[!A-Za-z0-9_.-]*) die "the enrolment token is malformed" ;; esac
  fi
  if [ "$EXPIRES" != "0" ]; then
    case "$EXPIRES" in *[!0-9]*) die "malformed expiry" ;; esac
    [ "$(date +%s)" -le "$((EXPIRES + 600))" ] || die "this install command has expired; create a new one in the dashboard"
  fi

  # ---- uninstall -------------------------------------------------------------------------------------------------
  if [ "$MODE" = "uninstall" ]; then
    say "removing SocField agent"
    if [ -f "$INSTALL_DIR/agent.py" ] && command -v python3 >/dev/null 2>&1 && [ -f "$UNIT_DIR/socfield-enforcer.service" ]; then
      # Clear the firewall entries first so nothing of ours keeps filtering traffic afterwards.
      systemctl disable --now socfield-enforcer.path socfield-enforcer.timer >/dev/null 2>&1 || true
      systemctl stop socfield-enforcer.service >/dev/null 2>&1 || true
      python3 "$INSTALL_DIR/agent.py" enforce-clear >/dev/null 2>&1 || true
    fi
    systemctl disable --now socfield-updater.path >/dev/null 2>&1 || true
    systemctl stop socfield-updater.service >/dev/null 2>&1 || true
    systemctl disable --now socfield-fixer.path >/dev/null 2>&1 || true
    systemctl stop socfield-fixer.service >/dev/null 2>&1 || true
    systemctl disable --now socfield-agent.service >/dev/null 2>&1 || true
    # Files the dashboard locked (chmod 000 + immutable) are released first: without the records in $STATE_DIR nobody could tell.
    if [ -f "$INSTALL_DIR/malware_scanner.py" ] && [ -f "$STATE_DIR/locks.json" ] && command -v python3 >/dev/null 2>&1; then
      python3 "$INSTALL_DIR/malware_scanner.py" unlock-all "$STATE_DIR" || say "warning: some locked files could not be released (see above); check them with lsattr / ls -l"
    fi
    rm -rf "$UNIT_DIR/socfield-agent.service.d"
    rm -f "$UNIT_DIR/socfield-agent.service" "$UNIT_DIR/socfield-enforcer.service" \
          "$UNIT_DIR/socfield-enforcer.path" "$UNIT_DIR/socfield-enforcer.timer" \
          "$UNIT_DIR/socfield-updater.service" "$UNIT_DIR/socfield-updater.path" \
          "$UNIT_DIR/socfield-fixer.service" "$UNIT_DIR/socfield-fixer.path"
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl reset-failed >/dev/null 2>&1 || true
    # The customer-held backup key is the only way to restore the zero-knowledge backups: it survives the uninstall.
    if [ -f "$CONF_DIR/backup.key" ]; then
      install -d -m 0700 -o root -g root /root/socfield-backup-key
      cp -p "$CONF_DIR/backup.key" /root/socfield-backup-key/backup.key
      say "your backup key was kept at /root/socfield-backup-key/backup.key (without it your backups cannot be restored)"
    fi
    rm -rf "$INSTALL_DIR" "$CONF_DIR" "$STATE_DIR" /run/socfield
    if id socfield >/dev/null 2>&1; then userdel socfield >/dev/null 2>&1 || true; fi
    if getent group socfield >/dev/null 2>&1; then groupdel socfield >/dev/null 2>&1 || true; fi
    say "agent removed. Your websites and services were not touched. Delete the node in the SocField dashboard to release its slot."
    return 0
  fi

  # ---- dependencies ----------------------------------------------------------------------------------------------
  pkg_install() {  # pkg_install <apt-names> <dnf/yum-names> <apk-names>
    if command -v apt-get >/dev/null 2>&1; then
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq </dev/null && apt-get install -y -qq $1 </dev/null
    elif command -v dnf >/dev/null 2>&1; then
      dnf install -y -q $2 </dev/null
    elif command -v yum >/dev/null 2>&1; then
      yum install -y -q $2 </dev/null
    elif command -v apk >/dev/null 2>&1; then
      apk add --no-cache $3 </dev/null
    else
      return 1
    fi
  }
  if ! command -v python3 >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
    say "installing dependencies (python3, curl, ca-certificates)"
    pkg_install "python3 curl ca-certificates" "python3 curl ca-certificates" "python3 curl ca-certificates" \
      || die "unsupported package manager; install python3 and curl manually, then re-run"
  fi
  if [ "$ENFORCE" = "1" ] && { ! command -v ipset >/dev/null 2>&1 || ! command -v iptables >/dev/null 2>&1; }; then
    say "installing firewall tools for active defense (ipset, iptables)"
    pkg_install "ipset iptables" "ipset iptables-nft" "ipset iptables ip6tables" \
      || die "active defense needs ipset and iptables; install them manually or use --no-enforce"
    command -v ipset >/dev/null 2>&1 && command -v iptables >/dev/null 2>&1 || die "ipset / iptables are still missing (use --no-enforce to skip active defense)"
  fi
  PYTHON3="$(readlink -f "$(command -v python3)")"
  "$PYTHON3" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' </dev/null || die "Python 3.6 or newer is required"

  # ---- user and directories --------------------------------------------------------------------------------------
  if ! id socfield >/dev/null 2>&1; then
    local nologin
    nologin="$(command -v nologin || echo /usr/sbin/nologin)"
    useradd --system --no-create-home --home-dir "$STATE_DIR" --shell "$nologin" socfield
  fi
  local grp
  for grp in adm systemd-journal www-data nginx; do  # read access to syslog / web server logs without root
    if getent group "$grp" >/dev/null 2>&1; then usermod -a -G "$grp" socfield || true; fi
  done
  install -d -m 0755 -o root -g root "$INSTALL_DIR"
  install -d -m 0750 -o root -g socfield "$CONF_DIR"
  install -d -m 0750 -o socfield -g socfield "$STATE_DIR"
  install -d -m 0750 -o socfield -g socfield "$STATE_DIR/update"   # request.json / healthy.json for the self-update helper

  # ---- download the agent (SHA-256 pinned) -----------------------------------------------------------------------
  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  say "downloading the agent from $API_URL"
  curl -fsSL --proto '=https,http' --max-time 90 -o "$tmp/agent.py" "$API_URL/api/v1/agent_download.php" </dev/null \
    || die "download failed"
  if [ -z "$WANT_SHA" ]; then  # a copy of this script that was not rendered by the hub: fall back to the checksum endpoint
    WANT_SHA="$(curl -fsSL --max-time 30 "$API_URL/api/v1/agent_download.php?format=sha256" </dev/null | tr -d '[:space:]')"
  fi
  local have
  have="$(sha256sum "$tmp/agent.py" | cut -d' ' -f1)"
  case "$WANT_SHA" in *[!0-9a-f]*|"") die "no valid checksum available for the agent" ;; esac
  [ "$WANT_SHA" = "$have" ] || die "agent checksum mismatch (expected $WANT_SHA, got $have); refusing to install"
  "$PYTHON3" -m py_compile "$tmp/agent.py" </dev/null || die "the downloaded agent is not valid Python"
  rm -rf "$tmp/__pycache__"
  install -m 0755 -o root -g root "$tmp/agent.py" "$INSTALL_DIR/agent.py"
  say "agent installed to $INSTALL_DIR/agent.py (sha256 ${have:0:16}...)"

  # ---- the configuration scanner (optional module, SHA-256 pinned; a failure never stops the install) -------------
  if [ -n "$WANT_SCANNER_SHA" ]; then
    if curl -fsSL --proto '=https,http' --max-time 90 -o "$tmp/vuln_scanner.py" "$API_URL/api/v1/agent_download.php?file=vuln_scanner" </dev/null 2>/dev/null \
       && [ "$(sha256sum "$tmp/vuln_scanner.py" | cut -d' ' -f1)" = "$WANT_SCANNER_SHA" ] \
       && "$PYTHON3" -m py_compile "$tmp/vuln_scanner.py" </dev/null 2>/dev/null; then
      rm -rf "$tmp/__pycache__"
      install -m 0644 -o root -g root "$tmp/vuln_scanner.py" "$INSTALL_DIR/vuln_scanner.py"
      say "configuration scanner installed (Security Posture score in the dashboard)"
    else
      say "warning: the configuration scanner could not be installed (download or checksum failed); the agent works without it"
    fi
  fi

  # ---- the deep malware module (optional, SHA-256 pinned; file lock + Runtime Guard; a failure never stops the install) ----
  if [ -n "$WANT_MALWARE_SHA" ]; then
    if curl -fsSL --proto '=https,http' --max-time 90 -o "$tmp/malware_scanner.py" "$API_URL/api/v1/agent_download.php?file=malware_scanner" </dev/null 2>/dev/null \
       && [ "$(sha256sum "$tmp/malware_scanner.py" | cut -d' ' -f1)" = "$WANT_MALWARE_SHA" ] \
       && "$PYTHON3" -m py_compile "$tmp/malware_scanner.py" </dev/null 2>/dev/null; then
      rm -rf "$tmp/__pycache__"
      install -m 0644 -o root -g root "$tmp/malware_scanner.py" "$INSTALL_DIR/malware_scanner.py"
      say "deep malware module installed (runtime webshell guard, 1-Click Lock)"
    else
      say "warning: the deep malware module could not be installed (download or checksum failed); the agent works without it"
      LOCK=0; GUARD_KILL=0
    fi
  else
    LOCK=0; GUARD_KILL=0   # this release does not ship the module: nothing to grant privileges for
  fi

  # ---- the zero-knowledge backup worker (optional, SHA-256 pinned; it does nothing until the customer creates a key) ------
  if [ -n "$WANT_BACKUP_SHA" ]; then
    if curl -fsSL --proto '=https,http' --max-time 90 -o "$tmp/backup_worker.py" "$API_URL/api/v1/agent_download.php?file=backup_worker" </dev/null 2>/dev/null \
       && [ "$(sha256sum "$tmp/backup_worker.py" | cut -d' ' -f1)" = "$WANT_BACKUP_SHA" ] \
       && "$PYTHON3" -m py_compile "$tmp/backup_worker.py" </dev/null 2>/dev/null; then
      rm -rf "$tmp/__pycache__"
      install -m 0755 -o root -g root "$tmp/backup_worker.py" "$INSTALL_DIR/backup_worker.py"
      say "backup worker installed (create your backup key once with: sudo python3 $INSTALL_DIR/backup_worker.py keygen)"
    else
      say "warning: the backup worker could not be installed (download or checksum failed); the agent works without it"
    fi
  fi

  # ---- configuration ---------------------------------------------------------------------------------------------
  set_env() {  # set_env KEY VALUE  (idempotent, keeps credentials written by 'enroll')
    local key="$1" value="$2"
    [ -n "$value" ] || return 0
    if grep -q "^${key}=" "$ENV_FILE"; then
      sed -i "s#^${key}=.*#${key}=${value}#" "$ENV_FILE"  # values were validated above: no '#', '&', '\' or spaces
    else
      printf '%s=%s\n' "$key" "$value" >> "$ENV_FILE"
    fi
  }
  if [ ! -f "$ENV_FILE" ]; then
    {
      echo "# SocField agent configuration (managed by install.sh; credentials are written by 'enroll')"
      echo "SF_API_URL=$API_URL"
      echo "SF_STATE_DIR=$STATE_DIR"
      echo "SF_INTERVAL=30"
    } > "$ENV_FILE"
  fi
  chown root:socfield "$ENV_FILE"; chmod 0640 "$ENV_FILE"
  set_env SF_API_URL "$API_URL"
  set_env SF_WEB_ROOTS "$WEB_ROOTS"
  set_env SF_FIM_PATHS "$FIM_PATHS"
  set_env SF_SCAN_ROOTS "$SCAN_ROOTS"
  set_env SF_SCAN_HOURS "$SCAN_HOURS"
  set_env SF_SSH_LOG "${SF_SSH_LOG:-}"
  set_env SF_NGINX_LOG "${SF_NGINX_LOG:-}"
  set_env SF_WAF_LOG "${SF_WAF_LOG:-}"
  set_env SF_UNMAPPED_LOG "${SF_UNMAPPED_LOG:-}"
  [ "$QUARANTINE" != "1" ] || set_env SF_ALLOW_QUARANTINE 1
  [ "$INTEGRITY_ENFORCE" != "1" ] || set_env SF_INTEGRITY_ENFORCE 1
  [ "$LOCK" != "1" ] || set_env SF_ALLOW_LOCK 1
  [ "$GUARD_KILL" != "1" ] || set_env SF_ALLOW_GUARD 1
  [ "$GUARD_OFF" != "1" ] || set_env SF_GUARD off
  set_env SF_AUTO_UPDATE "$AUTO_UPDATE"
  if [ "$AUTOFIX" = "1" ]; then set_env SF_ALLOW_AUTOFIX 1; fi
  [ "${SF_ALLOW_INSECURE_HTTP:-0}" != "1" ] || set_env SF_ALLOW_INSECURE_HTTP 1
  if [ "$ENFORCE" = "1" ]; then
    set_env SF_ALLOW_ENFORCE 1
    set_env SF_ENFORCE_PROTECT_PORTS "$PROTECT_PORTS"
    set_env SF_ENFORCE_SAFE_CIDRS "$SAFE_CIDRS"
  fi

  # ---- enrol (once) ----------------------------------------------------------------------------------------------
  if ! grep -q '^SF_HMAC_KEY=' "$ENV_FILE"; then
    [ -n "$ENROLL_TOKEN" ] || die "no enrolment token: create a command in the dashboard (Servers > Add server)"
    say "enrolling this machine"
    SF_ENROLL_TOKEN="$ENROLL_TOKEN" SF_ENV_FILE="$ENV_FILE" "$PYTHON3" "$INSTALL_DIR/agent.py" enroll </dev/null \
      || die "enrolment failed (the link may have been used already: create a new command in the dashboard)"
    chown root:socfield "$ENV_FILE"; chmod 0640 "$ENV_FILE"
  else
    say "already enrolled; keeping the existing credentials"
  fi

  # ---- integrity manifest (root-owned; the daemon cannot rewrite it) ---------------------------------------------
  SF_ENV_FILE="$ENV_FILE" "$PYTHON3" "$INSTALL_DIR/agent.py" manifest-seal </dev/null || say "warning: could not write $MANIFEST"

  # ---- systemd units ---------------------------------------------------------------------------------------------
  write_unit() {  # write_unit <name>   (unit text on stdin)
    local name="$1" dest="$UNIT_DIR/$1"
    cat > "$dest"
    if grep -q '^@@UNIT_' "$dest"; then  # an un-rendered copy of this script: use the unit files that ship next to it
      [ -n "$HERE" ] && [ -f "$HERE/$name" ] || die "this copy of install.sh was not rendered by the hub and $name is not next to it"
      cp "$HERE/$name" "$dest"
    fi
    sed -i "s#@PYTHON3@#$PYTHON3#g" "$dest"
    chown root:root "$dest"; chmod 0644 "$dest"
  }
  write_unit socfield-agent.service <<'SF_UNIT_AGENT'
@@UNIT_AGENT@@
SF_UNIT_AGENT
  if [ "$ENFORCE" = "1" ]; then
    write_unit socfield-enforcer.service <<'SF_UNIT_ENFORCER'
@@UNIT_ENFORCER@@
SF_UNIT_ENFORCER
    write_unit socfield-enforcer.path <<'SF_UNIT_ENFORCER_PATH'
@@UNIT_ENFORCER_PATH@@
SF_UNIT_ENFORCER_PATH
    write_unit socfield-enforcer.timer <<'SF_UNIT_ENFORCER_TIMER'
@@UNIT_ENFORCER_TIMER@@
SF_UNIT_ENFORCER_TIMER
  else
    systemctl disable --now socfield-enforcer.path socfield-enforcer.timer >/dev/null 2>&1 || true
  fi
  if [ "$AUTOFIX" = "1" ]; then
    write_unit socfield-fixer.service <<'SF_UNIT_FIXER'
@@UNIT_FIXER@@
SF_UNIT_FIXER
    write_unit socfield-fixer.path <<'SF_UNIT_FIXER_PATH'
@@UNIT_FIXER_PATH@@
SF_UNIT_FIXER_PATH
    # Root-owned marker the daemon cannot create: it tells the agent that the root helper really exists.
    : > "$CONF_DIR/fixer.enabled"; chown root:socfield "$CONF_DIR/fixer.enabled"; chmod 0640 "$CONF_DIR/fixer.enabled"
  else
    systemctl disable --now socfield-fixer.path >/dev/null 2>&1 || true
    rm -f "$CONF_DIR/fixer.enabled"
  fi
  if [ "$AUTO_UPDATE" = "1" ]; then
    write_unit socfield-updater.service <<'SF_UNIT_UPDATER'
@@UNIT_UPDATER@@
SF_UNIT_UPDATER
    write_unit socfield-updater.path <<'SF_UNIT_UPDATER_PATH'
@@UNIT_UPDATER_PATH@@
SF_UNIT_UPDATER_PATH
  else
    systemctl disable --now socfield-updater.path >/dev/null 2>&1 || true
  fi
  # The opt-in privileges of the 1-Click Lock / Runtime Guard kill switch live in a drop-in, never in the stock unit.
  local GUARD_DIR="$UNIT_DIR/socfield-agent.service.d" GUARD_DEST
  GUARD_DEST="$GUARD_DIR/guard.conf"
  if [ "$LOCK" = "1" ] || [ "$GUARD_KILL" = "1" ]; then
    local caps="CAP_DAC_READ_SEARCH" rw="-/var/www -/www/wwwroot -/srv/www -/usr/share/nginx/html" root
    [ "$LOCK" != "1" ] || caps="$caps CAP_FOWNER CAP_LINUX_IMMUTABLE"
    [ "$GUARD_KILL" != "1" ] || caps="$caps CAP_KILL"
    for root in $(printf '%s' "$WEB_ROOTS:$SCAN_ROOTS" | tr ':' ' '); do rw="$rw -$root"; done
    install -d -m 0755 -o root -g root "$GUARD_DIR"
    cat > "$GUARD_DEST" <<'SF_UNIT_GUARD'
@@UNIT_GUARD@@
SF_UNIT_GUARD
    if grep -q '^@@UNIT_' "$GUARD_DEST"; then  # an un-rendered copy of this script: use the drop-in that ships next to it
      [ -n "$HERE" ] && [ -f "$HERE/socfield-agent-guard.conf" ] || die "this copy of install.sh was not rendered by the hub and socfield-agent-guard.conf is not next to it"
      cp "$HERE/socfield-agent-guard.conf" "$GUARD_DEST"
    fi
    sed -i "s#@CAPS@#$caps#g; s#@WEB_RW@#$rw#g" "$GUARD_DEST"
    chown root:root "$GUARD_DEST"; chmod 0644 "$GUARD_DEST"
    say "privileges granted to the agent for: $caps (drop-in $GUARD_DEST)"
  else
    rm -rf "$GUARD_DIR"
  fi

  systemctl daemon-reload
  if [ "$AUTO_UPDATE" = "1" ]; then
    systemctl enable socfield-updater.path >/dev/null
    systemctl restart socfield-updater.path
    say "self-update enabled: when the hub releases a newer agent it is verified, swapped in and rolled back automatically if it does not start"
  fi
  if [ "$AUTOFIX" = "1" ]; then
    systemctl enable socfield-fixer.path >/dev/null
    systemctl restart socfield-fixer.path
    say "1-Click Fix enabled: fixes the dashboard requests run in the isolated root helper socfield-fixer (each one is re-checked on this server first)"
  fi
  if [ "$ENFORCE" = "1" ]; then
    systemctl enable socfield-enforcer.path socfield-enforcer.timer >/dev/null
    systemctl restart socfield-enforcer.path socfield-enforcer.timer
    say "active defense enabled: dashboard bans go through the isolated root helper (ipset + iptables chain SOCFIELD)"
    say "never blocked: this server, the SocField hub, connected admin sessions, Cloudflare, Tailscale 100.64.0.0/10, private ranges"
  fi
  systemctl enable socfield-agent.service >/dev/null
  systemctl restart socfield-agent.service
  sleep 3
  if systemctl is-active --quiet socfield-agent.service; then
    say "agent is running."
    say "  status:    systemctl status socfield-agent"
    say "  log:       journalctl -u socfield-agent -f"
    say "  remove:    curl -fsSL \"$API_URL/api/v1/nodes/uninstall.sh\" | sudo bash -s -- --uninstall"
  else
    systemctl --no-pager --lines=20 status socfield-agent.service || true
    die "the agent failed to start (see the log above)"
  fi
}

main "$@"
exit $?
