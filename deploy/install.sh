#!/usr/bin/env bash
#
# Make this machine produce the logs the Log Parser can read.
#
#   bash deploy/install.sh              # print what it WOULD do, change nothing
#   sudo bash deploy/install.sh --apply # do it
#   sudo bash deploy/install.sh --apply --audit-only
#
# Most of the ten sources need no setup — sshd, sudo, cron and the web server
# already write logs. Three do not exist until something is configured, and
# those are what this script sets up:
#
#   auditd rules          the only source that sees what happens AFTER a
#                         break-in. Without rules auditd logs almost nothing.
#   docker event capture  `docker events` is an in-memory stream, lost on
#                         daemon restart. There is no file to read until
#                         something writes one continuously.
#   dnsmasq query logging off by default; one line of config turns it on.
#
# Dry run by default, on purpose: this edits system configuration and restarts
# daemons, and a script that does that without being asked twice is a script
# that should not be run.

set -euo pipefail

APPLY=0
AUDIT_ONLY=0
DOCKER_ONLY=0

for arg in "$@"; do
  case "$arg" in
    --apply)       APPLY=1 ;;
    --audit-only)  AUDIT_ONLY=1 ;;
    --docker-only) DOCKER_ONLY=1 ;;
    -h|--help)     sed -n '2,25p' "$0" | sed 's/^#//'; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

AUDIT_RULES=/etc/audit/rules.d/99-log-parser.rules
DOCKER_UNIT=/etc/systemd/system/log-parser-docker-events.service
DOCKER_CAPTURE=/var/log/docker-events.jsonl
DNSMASQ_CONF=/etc/dnsmasq.d/log-parser.conf

say()  { printf '  %s\n' "$*"; }
head2() { printf '\n  == %s\n\n' "$*"; }

run() {
  if [ "$APPLY" = 1 ]; then
    "$@"
  else
    say "would run: $*"
  fi
}

write_file() {
  # write_file <path> <<'EOF' ... EOF
  local path="$1" body
  body="$(cat)"

  if [ "$APPLY" = 1 ]; then
    printf '%s\n' "$body" > "$path"
    say "wrote $path"
  else
    say "would write $path:"
    printf '%s\n' "$body" | sed 's/^/        /'
  fi
}

if [ "$APPLY" = 1 ] && [ "$(id -u)" -ne 0 ]; then
  echo "  --apply needs root (it edits /etc and restarts daemons)." >&2
  echo "  Try: sudo bash deploy/install.sh --apply" >&2
  exit 1
fi

if [ "$APPLY" = 0 ]; then
  head2 "DRY RUN — nothing will be changed. Add --apply to do it."
fi

# ---------------------------------------------------------------------------
# auditd
# ---------------------------------------------------------------------------
if [ "$DOCKER_ONLY" = 0 ]; then
  head2 "auditd"

  if ! command -v auditctl >/dev/null 2>&1; then
    say "auditd is not installed. On Debian/Ubuntu/Mint:"
    say "    sudo apt install auditd audispd-plugins"
    say "Skipping the rules — install it first, then re-run."
  else
    say "Rules below match exactly what parser/audit_parser.py reads, so"
    say "nothing is logged that no detector consumes. Volume is the whole"
    say "problem with auditd: one unfiltered host produced 59.5M lines."
    echo

    write_file "$AUDIT_RULES" <<'RULES'
## Log Parser — auditd rules
##
## Deliberately narrow. These mirror parser/audit_parser.py's WATCHED_PATHS
## and WRITTEN_PATHS; anything wider logs lines nothing reads, and auditd at
## full volume is unusable (one AIT host: 59.5M lines, 12.4 GB).

# Commands run by anybody. detectors/post_exploitation.py cares about the
# ACCOUNT, not the command: a service identity running anything interactive is
# the finding, so this cannot be narrowed to a list of "suspicious" programs.
-a always,exit -F arch=b64 -S execve -k lp_exec
-a always,exit -F arch=b32 -S execve -k lp_exec

# The credential store. Reads AND writes: the destination of a write is what
# separates the nightly `cp /etc/shadow /var/backups/` from exfiltration.
-w /etc/shadow      -p rwa -k lp_cred
-w /etc/gshadow     -p rwa -k lp_cred
-w /etc/passwd      -p wa  -k lp_cred
-w /etc/group       -p wa  -k lp_cred
-w /etc/sudoers     -p rwa -k lp_cred
-w /etc/sudoers.d   -p rwa -k lp_cred

# Persistence: SSH keys, scheduled jobs, units, preload.
-w /root/.ssh                 -p rwa -k lp_persist
-w /etc/ssh/sshd_config       -p rwa -k lp_persist
-w /etc/crontab               -p wa  -k lp_persist
-w /etc/cron.d                -p wa  -k lp_persist
-w /etc/cron.daily            -p wa  -k lp_persist
-w /etc/cron.hourly           -p wa  -k lp_persist
-w /var/spool/cron            -p wa  -k lp_persist
-w /etc/systemd/system        -p wa  -k lp_persist
-w /etc/rc.local              -p wa  -k lp_persist
-w /etc/ld.so.preload         -p rwa -k lp_persist

# Cloud and cluster credentials, if present.
-w /root/.aws/credentials     -p rwa -k lp_cred
-w /root/.kube/config         -p rwa -k lp_cred
RULES

    run augenrules --load
    run systemctl restart auditd
    say "auditd will now log execve and the watched paths to /var/log/audit/audit.log"
  fi
fi

# ---------------------------------------------------------------------------
# docker events
# ---------------------------------------------------------------------------
if [ "$AUDIT_ONLY" = 0 ]; then
  head2 "docker event capture"

  if ! command -v docker >/dev/null 2>&1; then
    say "docker is not installed — skipping."
  else
    say "\`docker events\` is in-memory and lost on daemon restart, so there is"
    say "no file to read until something writes one. This unit does that."
    echo

    write_file "$DOCKER_UNIT" <<UNIT
[Unit]
Description=Log Parser — capture docker events to a file
Documentation=https://github.com/AnkitB1405/Linux-Log-Parser
After=docker.service
Requires=docker.service

[Service]
Type=simple
# One JSON object per line, which is what parser/docker_parser.py reads with
# json.loads. Restart always, because the stream ends when dockerd restarts and
# everything not yet written is gone.
ExecStart=/bin/sh -c 'exec docker events --format "{{json .}}" >> ${DOCKER_CAPTURE}'
Restart=always
RestartSec=5
StandardError=journal

[Install]
WantedBy=multi-user.target
UNIT

    if [ "$APPLY" = 1 ]; then
      touch "$DOCKER_CAPTURE"
      chmod 640 "$DOCKER_CAPTURE"
    else
      say "would create $DOCKER_CAPTURE (mode 640)"
    fi

    run systemctl daemon-reload
    run systemctl enable --now log-parser-docker-events.service

    say "Rotate it — this file only grows:"
    say "    printf '${DOCKER_CAPTURE} {\\n  weekly\\n  rotate 4\\n  compress\\n}\\n' \\"
    say "      | sudo tee /etc/logrotate.d/log-parser-docker-events"
  fi

  # -------------------------------------------------------------------------
  # dnsmasq
  # -------------------------------------------------------------------------
  head2 "dnsmasq query logging"

  if [ ! -d /etc/dnsmasq.d ]; then
    say "dnsmasq is not installed — skipping."
    say "Without it the DNS detectors (exfiltration, reverse sweeps) have"
    say "nothing to read. They are among the strongest rules here."
  else
    write_file "$DNSMASQ_CONF" <<'DNSCONF'
# Log Parser — log every query, which is what the DNS detectors read.
# Without this dnsmasq logs almost nothing and DNS exfiltration is invisible.
log-queries
log-facility=/var/log/dnsmasq.log
DNSCONF
    run systemctl restart dnsmasq
  fi
fi

# ---------------------------------------------------------------------------
head2 "next"
say "Collect what this machine now has:"
say "    python3 deploy/collect.py                 # survey, writes nothing"
say "    sudo python3 deploy/collect.py --out live/"
echo
say "Then point the engine at it. Note that precision and recall figures need"
say "LABELLED data — your own logs have no labels, so evaluate.py can report"
say "coverage and what fired, but not whether it was right."
echo

if [ "$APPLY" = 0 ]; then
  say "This was a dry run. Re-run with: sudo bash deploy/install.sh --apply"
fi
