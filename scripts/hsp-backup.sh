#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Authenticated Encrypted Backup Script (Rocky Linux 9)
# Security Invariants:
#   1. Preferred Mode (Zero Decryption Secret on Host): Asymmetric 'age' AEAD ChaCha20-Poly1305
#      encryption to offline customer public key (HSP_BACKUP_AGE_RECIPIENT).
#   2. Fallback Mode: Off-host symmetric key (HSP_BACKUP_KEY_FILE) with Encrypt-then-MAC
#      (AES-256-CBC PBKDF2 + detached HMAC-SHA256 authentication tag) preventing CBC tampering.
#   3. Supports ALL platform roles (gw, db, mgmt, vault, idp, dns, app) and excludes private keys.
set -euo pipefail

ROLE="${1:-$(cat /etc/hsp/role 2>/dev/null || echo gw)}"
BACKUP_DIR="${2:-/var/backups/hsp}"
KEY_FILE="${HSP_BACKUP_KEY_FILE:-}"
AGE_RECIPIENT="${HSP_BACKUP_AGE_RECIPIENT:-}"
TS=$(date -u +"%Y%m%dT%H%M%SZ")
HOST=$(hostname -s 2>/dev/null || hostname)

if [[ -z "$AGE_RECIPIENT" && ( -z "$KEY_FILE" || ! -f "$KEY_FILE" ) ]]; then
    echo "[HSP-BACKUP] ERROR: Set HSP_BACKUP_AGE_RECIPIENT='age1...' (preferred, zero secret on host)" >&2
    echo "[HSP-BACKUP]        OR point HSP_BACKUP_KEY_FILE to an off-host escrowed key file." >&2
    exit 64
fi

REAL_KEY=""
if [[ -n "$KEY_FILE" ]]; then
    REAL_KEY=$(readlink -f "$KEY_FILE")
    case "$REAL_KEY" in
        /etc/hsp/*|/var/backups/hsp/*)
            echo "[HSP-BACKUP] REFUSED: Encryption key ($REAL_KEY) must NOT reside inside /etc/hsp or /var/backups/hsp." >&2
            exit 65
            ;;
    esac
fi

mkdir -p "$BACKUP_DIR"
STAGE=$(mktemp -d "/tmp/hsp-backup-${TS}.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT

echo "[HSP-BACKUP] Collecting role ($ROLE) configuration & state..."
mkdir -p "$STAGE/etc/hsp" "$STAGE/data"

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
    vault)
        [[ -d /var/lib/hsp-vault/chain ]] && cp -a /var/lib/hsp-vault/chain "$STAGE/data/"
        [[ -f /etc/rsyslog.d/10-hsp-vault-tls.conf ]] && cp -a /etc/rsyslog.d/10-hsp-vault-tls.conf "$STAGE/etc/"
        ;;
    idp)
        [[ -d /etc/keycloak ]] && cp -a /etc/keycloak "$STAGE/etc/"
        ;;
    dns)
        [[ -d /etc/unbound ]] && cp -a /etc/unbound "$STAGE/etc/"
        ;;
    app)
        [[ -d /etc/containers/systemd ]] && cp -a /etc/containers/systemd "$STAGE/etc/"
        ;;
    *)
        echo "[HSP-BACKUP] ERROR: Invalid role '$ROLE'." >&2
        exit 64
        ;;
esac

ARCHIVE_PLAIN="$STAGE/hsp-${HOST}-${ROLE}-${TS}.tar.gz"
tar --exclude='*.key' --exclude='backup-passphrase*' -czf "$ARCHIVE_PLAIN" -C "$STAGE" etc data

if [[ -n "$AGE_RECIPIENT" ]] && command -v age >/dev/null 2>&1; then
    ARCHIVE_OUT="$BACKUP_DIR/hsp-${HOST}-${ROLE}-${TS}.tar.gz.age"
    age -r "$AGE_RECIPIENT" -o "$ARCHIVE_OUT" "$ARCHIVE_PLAIN"
    chmod 0600 "$ARCHIVE_OUT"
    sha256sum "$ARCHIVE_OUT" > "${ARCHIVE_OUT}.sha256"
    echo "[HSP-BACKUP] Asymmetric AEAD (age) backup created: $ARCHIVE_OUT"
else
    if [[ -z "$REAL_KEY" ]]; then
        echo "[HSP-BACKUP] ERROR: 'age' binary not installed and HSP_BACKUP_KEY_FILE not provided." >&2
        exit 64
    fi
    ARCHIVE_OUT="$BACKUP_DIR/hsp-${HOST}-${ROLE}-${TS}.tar.gz.enc"
    openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt \
        -in "$ARCHIVE_PLAIN" -out "$ARCHIVE_OUT" -pass stdin < "$REAL_KEY"
    # Encrypt-then-MAC: compute domain-separated HMAC-SHA256 over ciphertext
    MAC_KEY=$(openssl dgst -sha256 -hmac "hsp-etm-mac-v1" "$REAL_KEY" | awk '{print $NF}')
    openssl dgst -sha256 -hmac "$MAC_KEY" "$ARCHIVE_OUT" | awk '{print $NF}' > "${ARCHIVE_OUT}.hmac"
    unset MAC_KEY
    chmod 0600 "$ARCHIVE_OUT" "${ARCHIVE_OUT}.hmac"
    sha256sum "$ARCHIVE_OUT" > "${ARCHIVE_OUT}.sha256"
    echo "[HSP-BACKUP] Authenticated Encrypt-then-MAC backup created: $ARCHIVE_OUT"
fi

echo "[HSP-BACKUP] SHA-256: $(cat "${ARCHIVE_OUT}.sha256")"
echo "[HSP-BACKUP] Transfer off-host to append-only WORM storage and test with hsp-restore.sh --verify-only."
