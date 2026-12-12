#!/usr/bin/env bash
# Hardened Server Platform (HSP) — LUKS2 TPM2 Binding, Build-Key Purge & Off-Host Recovery Escrow
# Supports:
#   --status                        Inspect LUKS2 volumes and Clevis TPM2/Tang bindings
#   --bind-tpm2                     Bind LUKS2 volume to TPM2 PCR 7 (survives power loss)
#   --unbind-tpm2                   Revert to manual console passphrase unlock (e.g. high-sensitivity DB)
#   --bind-tang <url>               Virtual/cloud fallback network-bound unlock via Tang
#   --add-recovery-key <escrow-file> Generate 256-bit recovery key off-host and enroll LUKS2 slot
#   --purge-build-key               Remove temporary Kickstart build passphrase after TPM2 + escrow enrollment
set -euo pipefail

CMD="${1:---status}"
ARG="${2:-}"

if [[ $EUID -ne 0 && "$CMD" != "--status" ]]; then
    echo "[HSP-LUKS] ERROR: Must run as root for keyslot operations." >&2
    exit 1
fi

LUKS_DEV=$(blkid -t TYPE=crypto_LUKS -o device | head -n 1 || true)

case "$CMD" in
    --status)
        echo "=== HSP LUKS2 & Clevis Binding Status ==="
        if [[ -z "$LUKS_DEV" ]]; then
            echo "No crypto_LUKS block device detected on this host."
            exit 0
        fi
        echo "LUKS2 Device: $LUKS_DEV"
        cryptsetup luksDump "$LUKS_DEV" | grep -E "Version:|Keyslots:|^[[:space:]]*[0-9]+: luks2" || true
        if command -v clevis >/dev/null 2>&1; then
            echo "Clevis Bindings:"
            clevis luks list -d "$LUKS_DEV" || echo "  (none)"
        fi
        ;;
    --bind-tpm2)
        [[ -n "$LUKS_DEV" ]] || { echo "[HSP-LUKS] ERROR: No LUKS2 device found." >&2; exit 1; }
        [[ -c /dev/tpmrm0 ]] || { echo "[HSP-LUKS] ERROR: /dev/tpmrm0 not found (enable vTPM/TPM2 in firmware)." >&2; exit 1; }
        echo "[HSP-LUKS] Binding $LUKS_DEV to TPM2 PCR 7 (requires existing LUKS passphrase)..."
        clevis luks bind -d "$LUKS_DEV" tpm2 '{"pcr_bank":"sha256","pcr_ids":"7"}'
        dracut -fv --regenerate-all
        echo "[HSP-LUKS] TPM2 binding complete. Escrow recovery key off-host and run --purge-build-key."
        ;;
    --unbind-tpm2)
        [[ -n "$LUKS_DEV" ]] || { echo "[HSP-LUKS] ERROR: No LUKS2 device found." >&2; exit 1; }
        SLOT=$(clevis luks list -d "$LUKS_DEV" | awk -F: '/tpm2/ {print $1; exit}' || true)
        [[ -n "$SLOT" ]] || { echo "[HSP-LUKS] No TPM2 Clevis slot found on $LUKS_DEV."; exit 0; }
        echo "[HSP-LUKS] Unbinding TPM2 slot $SLOT from $LUKS_DEV (manual console unlock mode)..."
        clevis luks unbind -d "$LUKS_DEV" -s "$SLOT" -f
        dracut -fv --regenerate-all
        ;;
    --bind-tang)
        [[ -n "$LUKS_DEV" ]] || { echo "[HSP-LUKS] ERROR: No LUKS2 device found." >&2; exit 1; }
        [[ -n "$ARG" ]] || { echo "Usage: sudo $0 --bind-tang https://tang.mgmt.local" >&2; exit 64; }
        clevis luks bind -d "$LUKS_DEV" tang "{\"url\":\"$ARG\"}"
        dracut -fv --regenerate-all
        ;;
    --add-recovery-key)
        [[ -n "$LUKS_DEV" ]] || { echo "[HSP-LUKS] ERROR: No LUKS2 device found." >&2; exit 1; }
        [[ -n "$ARG" ]] || { echo "Usage: sudo $0 --add-recovery-key /mnt/usb-escrow/host-luks-recovery.key" >&2; exit 64; }
        DEST_DIR=$(readlink -f "$(dirname "$ARG")")
        case "$DEST_DIR" in
            /etc/hsp*|/var/backups*|/root*|/home*)
                echo "[HSP-LUKS] REFUSED: Recovery key MUST be escrowed off-host (not on local root filesystem)." >&2
                exit 65 ;;
        esac
        umask 0077
        openssl rand -base64 32 > "$ARG"
        echo "[HSP-LUKS] Enrolling new escrowed recovery key into $LUKS_DEV (enter existing passphrase)..."
        cryptsetup luksAddKey "$LUKS_DEV" "$ARG"
        echo "[HSP-LUKS] Recovery key enrolled and saved to $ARG. Remove media and store in physical safe."
        ;;
    --purge-build-key)
        [[ -n "$LUKS_DEV" ]] || { echo "[HSP-LUKS] ERROR: No LUKS2 device found." >&2; exit 1; }
        ACTIVE_SLOTS=$(cryptsetup luksDump "$LUKS_DEV" | grep -cE "^[[:space:]]*[0-9]+: luks2" || true)
        if [[ "$ACTIVE_SLOTS" -lt 2 ]]; then
            echo "[HSP-LUKS] REFUSED: At least 2 LUKS2 keyslots (TPM2/Tang + off-host recovery key) must exist before purging build key!" >&2
            exit 65
        fi
        BUILD_PASS="${HSP_BUILD_LUKS_PASS:-HSP-BUILD-TMP-ROTATE-ME}"
        printf '%s' "$BUILD_PASS" | cryptsetup luksRemoveKey "$LUKS_DEV" -
        echo "[HSP-LUKS] Temporary build passphrase purged from $LUKS_DEV."
        ;;
    *)
        echo "Usage: $0 [--status | --bind-tpm2 | --unbind-tpm2 | --bind-tang <url> | --add-recovery-key <escrow-path> | --purge-build-key]" >&2
        exit 64 ;;
esac
