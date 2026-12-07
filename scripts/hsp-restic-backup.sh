#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Restic Deduplicated Off-Site Encrypted Backup Adapter
# Requires RESTIC_REPOSITORY (off-host/S3/MinIO/SFTP) and RESTIC_PASSWORD_FILE (off-host escrow).
set -euo pipefail

CMD="${1:-backup}"
ROLE="${2:-$(cat /etc/hsp/role 2>/dev/null || echo gw)}"

if [[ -z "${RESTIC_REPOSITORY:-}" || -z "${RESTIC_PASSWORD_FILE:-}" ]]; then
    echo "[HSP-RESTIC] ERROR: Set RESTIC_REPOSITORY and RESTIC_PASSWORD_FILE (off-host escrow)." >&2
    exit 64
fi

REAL_PW=$(readlink -f "$RESTIC_PASSWORD_FILE" 2>/dev/null || echo "$RESTIC_PASSWORD_FILE")
case "$REAL_PW" in
    /etc/hsp/*|/var/backups/hsp/*)
        echo "[HSP-RESTIC] REFUSED: RESTIC_PASSWORD_FILE ($REAL_PW) must NOT reside under /etc/hsp or /var/backups/hsp." >&2
        exit 65 ;;
esac

command -v restic >/dev/null 2>&1 || { echo "[HSP-RESTIC] ERROR: restic is not installed." >&2; exit 1; }

case "$CMD" in
    init)
        restic init
        ;;
    backup)
        STAGE_DB="/var/tmp/hsp-restic-db-dump"
        PATHS=("/etc/hsp" "/etc/nftables" "/etc/sysctl.d" "/etc/ssh/sshd_config.d" "/etc/sudoers.d" "/etc/audit/rules.d")
        if [[ "$ROLE" == "gw" ]]; then
            PATHS+=("/etc/nginx" "/var/www/hsp-app")
        elif [[ "$ROLE" == "db" ]]; then
            mkdir -p "$STAGE_DB"
            chmod 0700 "$STAGE_DB"
            su - postgres -c "pg_dumpall --clean" > "$STAGE_DB/postgresql-all.sql"
            PATHS+=("$STAGE_DB")
        elif [[ "$ROLE" == "mgmt" ]]; then
            PATHS+=("/var/lib/hsp/evidence")
        fi
        restic backup --exclude='*.key' --exclude='*passphrase*' --tag "hsp-role-$ROLE" "${PATHS[@]}"
        rm -rf "$STAGE_DB"
        restic check --read-data-subset=5%
        ;;
    verify)
        restic snapshots
        restic check --read-data-subset=10%
        ;;
    *)
        echo "Usage: RESTIC_REPOSITORY=... RESTIC_PASSWORD_FILE=... $0 <init|backup|verify> [gw|db|mgmt]" >&2
        exit 64 ;;
esac
