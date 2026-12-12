#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Clean-VM Authenticated Encrypted Restore & Verification Script
# Supports both asymmetric 'age' (.tar.gz.age via HSP_BACKUP_AGE_IDENTITY) and
# symmetric Encrypt-then-MAC (.tar.gz.enc + .hmac verified BEFORE decryption via HSP_BACKUP_KEY_FILE).
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "Usage: sudo HSP_BACKUP_AGE_IDENTITY=/path/to/age.key (or HSP_BACKUP_KEY_FILE=/path/to/key) $0 <archive> [--verify-only]" >&2
    exit 64
fi

ARCHIVE_ENC="$1"
VERIFY_ONLY=0
[[ "${2:-}" == "--verify-only" ]] && VERIFY_ONLY=1
KEY_FILE="${HSP_BACKUP_KEY_FILE:-}"
AGE_IDENTITY="${HSP_BACKUP_AGE_IDENTITY:-}"

if [[ ! -f "$ARCHIVE_ENC" ]]; then
    echo "[HSP-RESTORE] ERROR: Archive ($ARCHIVE_ENC) not found." >&2
    exit 1
fi

if [[ -f "${ARCHIVE_ENC}.sha256" ]]; then
    echo "[HSP-RESTORE] Verifying SHA-256 integrity checksum..."
    sha256sum -c "${ARCHIVE_ENC}.sha256"
fi

RESTORE_TMP=$(mktemp -d /tmp/hsp-restore.XXXXXX)
trap 'rm -rf "$RESTORE_TMP"' EXIT

if [[ "$ARCHIVE_ENC" == *.age ]]; then
    if [[ -z "$AGE_IDENTITY" || ! -f "$AGE_IDENTITY" ]]; then
        echo "[HSP-RESTORE] ERROR: HSP_BACKUP_AGE_IDENTITY must point to the offline age private key." >&2
        exit 1
    fi
    echo "[HSP-RESTORE] Decrypting AEAD age archive..."
    age -d -i "$AGE_IDENTITY" -o "$RESTORE_TMP/decrypted.tar.gz" "$ARCHIVE_ENC"
else
    if [[ -z "$KEY_FILE" || ! -f "$KEY_FILE" ]]; then
        echo "[HSP-RESTORE] ERROR: HSP_BACKUP_KEY_FILE ($KEY_FILE) missing." >&2
        exit 1
    fi
    if [[ ! -f "${ARCHIVE_ENC}.hmac" ]]; then
        echo "[HSP-RESTORE] ERROR: Missing detached HMAC tag (${ARCHIVE_ENC}.hmac) — refusing unauthenticated CBC decryption!" >&2
        exit 2
    fi
    MAC_KEY=$(openssl dgst -sha256 -hmac "hsp-etm-mac-v1" "$KEY_FILE" | awk '{print $NF}')
    ACTUAL_HMAC=$(openssl dgst -sha256 -hmac "$MAC_KEY" "$ARCHIVE_ENC" | awk '{print $NF}')
    unset MAC_KEY
    EXPECTED_HMAC=$(tr -d '[:space:]' < "${ARCHIVE_ENC}.hmac")
    if [[ "$ACTUAL_HMAC" != "$EXPECTED_HMAC" ]]; then
        echo "[HSP-RESTORE] FATAL: Ciphertext HMAC-SHA256 verification FAILED (tamper or wrong key)!" >&2
        exit 2
    fi
    echo "[HSP-RESTORE] HMAC-SHA256 verified. Decrypting archive..."
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
        -in "$ARCHIVE_ENC" -out "$RESTORE_TMP/decrypted.tar.gz" -pass stdin < "$KEY_FILE"
fi

tar -tzf "$RESTORE_TMP/decrypted.tar.gz" >/dev/null
echo "[HSP-RESTORE] Archive authentication, decryption & tarball integrity verified."

if [[ $VERIFY_ONLY -eq 1 ]]; then
    echo "[HSP-RESTORE] --verify-only complete. Contents:"
    tar -tzf "$RESTORE_TMP/decrypted.tar.gz" | head -n 30
    exit 0
fi

tar -xzf "$RESTORE_TMP/decrypted.tar.gz" -C "$RESTORE_TMP"

echo "[HSP-RESTORE] Restoring configurations to target host..."
[[ -d "$RESTORE_TMP/etc/hsp" ]] && cp -a "$RESTORE_TMP/etc/hsp/." /etc/hsp/
[[ -f "$RESTORE_TMP/etc/hsp-nftables.nft" ]] && cp -a "$RESTORE_TMP/etc/hsp-nftables.nft" /etc/nftables/hsp.nft && nft -f /etc/nftables/hsp.nft
[[ -d "$RESTORE_TMP/etc/nginx" ]] && cp -a "$RESTORE_TMP/etc/nginx/." /etc/nginx/ && nginx -t && systemctl reload nginx
[[ -d "$RESTORE_TMP/data/hsp-app" ]] && mkdir -p /var/www/hsp-app && cp -a "$RESTORE_TMP/data/hsp-app/." /var/www/hsp-app/

if [[ -f "$RESTORE_TMP/data/postgresql-all.sql" ]] && command -v psql >/dev/null 2>&1; then
    echo "[HSP-RESTORE] Restoring PostgreSQL database dump..."
    su - postgres -c "psql -f '$RESTORE_TMP/data/postgresql-all.sql'"
fi

ROLE=$(cat /etc/hsp/role 2>/dev/null || echo gw)
echo "[HSP-RESTORE] Running post-restore smoke check..."
if command -v hsp-ctl >/dev/null 2>&1; then
    hsp-ctl --role "$ROLE" --output /var/lib/hsp/evidence/post-restore-smoke.json || true
fi
echo "[HSP-RESTORE] Restore rehearsal complete. Record date and RTO/RPO in customer recovery log."
