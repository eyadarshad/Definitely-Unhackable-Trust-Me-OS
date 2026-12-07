#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Encrypted Backup Script (Rocky Linux 9)
# P0 Security Invariant: Encryption key MUST reside off-host (never under /etc/hsp or inside the archive).
set -euo pipefail

ROLE="${1:-$(cat /etc/hsp/role 2>/dev/null || echo gw)}"
BACKUP_DIR="${2:-/var/backups/hsp}"
KEY_FILE="${HSP_BACKUP_KEY_FILE:-}"
TS=$(date -u +"%Y%m%dT%H%M%SZ")
HOST=$(hostname -s)

if [[ -z "$KEY_FILE" || ! -f "$KEY_FILE" ]]; then
    echo "[HSP-BACKUP] ERROR: HSP_BACKUP_KEY_FILE must point to an existing off-host/escrowed key file." >&2
    echo "[HSP-BACKUP] Example: sudo HSP_BACKUP_KEY_FILE=/mnt/escrow/hsp-backup.key $0 $ROLE" >&2
    exit 64
fi

REAL_KEY=$(readlink -f "$KEY_FILE")
case "$REAL_KEY" in
    /etc/hsp/*|/var/backups/hsp/*)
        echo "[HSP-BACKUP] REFUSED: Encryption key ($REAL_KEY) must NOT reside inside /etc/hsp or /var/backups/hsp." >&2
        exit 65
        ;;
esac

mkdir -p "$BACKUP_DIR"
STAGE=$(mktemp -d "/tmp/hsp-backup-${TS}.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT

echo "[HSP-BACKUP] Collecting role ($ROLE) configuration & state..."
mkdir -p "$STAGE/etc/hsp" "$STAGE/data"

# Copy explicit safe configs only (exclude any *.key / *.pem private keys from ordinary backup)
for f in role control-catalogue.json exceptions.json; do
    [[ -f "/etc/hsp/$f" ]] && cp -a "/etc/hsp/$f" "$STAGE/etc/hsp/"
done
[[ -f /etc/sysconfig/nftables.conf ]] && cp -a /etc/sysconfig/nftables.conf "$STAGE/etc/nftables.conf"
[[ -f /etc/nftables/hsp.nft ]] && cp -a /etc/nftables/hsp.nft "$STAGE/etc/hsp-nftables.nft"
[[ -f /etc/sysctl.d/99-hsp-hardening.conf ]] && cp -a /etc/sysctl.d/99-hsp-hardening.conf "$STAGE/etc/"
[[ -f /etc/ssh/sshd_config.d/99-hsp-hardening.conf ]] && cp -a /etc/ssh/sshd_config.d/99-hsp-hardening.conf "$STAGE/etc/"
[[ -f /etc/sudoers.d/99-hsp-sudo ]] && cp -a /etc/sudoers.d/99-hsp-sudo "$STAGE/etc/"
[[ -f /etc/audit/rules.d/99-hsp.rules ]] && cp -a /etc/audit/rules.d/99-hsp.rules "$STAGE/etc/"
[[ -f /etc/selinux/config ]] && cp -a /etc/selinux/config "$STAGE/etc/selinux.config"

case "$ROLE" in
    gw)
        [[ -d /etc/nginx ]] && cp -a /etc/nginx "$STAGE/etc/"
        [[ -d /var/www/hsp-app ]] && cp -a /var/www/hsp-app "$STAGE/data/"
        ;;
    db)
        if command -v pg_dumpall >/dev/null 2>&1; then
            echo "[HSP-BACKUP] Taking application-consistent PostgreSQL dump..."
            su - postgres -c "pg_dumpall --clean" > "$STAGE/data/postgresql-all.sql"
        fi
        [[ -f /var/lib/pgsql/data/pg_hba.conf ]] && cp -a /var/lib/pgsql/data/pg_hba.conf "$STAGE/etc/"
        [[ -d /var/lib/pgsql/data/conf.d ]] && cp -a /var/lib/pgsql/data/conf.d "$STAGE/etc/pgsql-conf.d"
        ;;
    mgmt)
        [[ -d /var/lib/hsp/evidence ]] && cp -a /var/lib/hsp/evidence "$STAGE/data/"
        ;;
    *)
        echo "[HSP-BACKUP] ERROR: Invalid role '$ROLE'." >&2
        exit 64
        ;;
esac

ARCHIVE_PLAIN="$STAGE/hsp-${HOST}-${ROLE}-${TS}.tar.gz"
ARCHIVE_ENC="$BACKUP_DIR/hsp-${HOST}-${ROLE}-${TS}.tar.gz.enc"

tar --exclude='*.key' --exclude='backup-passphrase*' -czf "$ARCHIVE_PLAIN" -C "$STAGE" etc data
openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt \
    -in "$ARCHIVE_PLAIN" -out "$ARCHIVE_ENC" -pass "file:$REAL_KEY"
chmod 0600 "$ARCHIVE_ENC"
sha256sum "$ARCHIVE_ENC" > "${ARCHIVE_ENC}.sha256"

echo "[HSP-BACKUP] Encrypted backup created: $ARCHIVE_ENC"
echo "[HSP-BACKUP] SHA-256: $(cat "${ARCHIVE_ENC}.sha256")"
echo "[HSP-BACKUP] Transfer off-host to immutable storage and test with hsp-restore.sh --verify-only."
