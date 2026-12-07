#!/usr/bin/env bash
# Hardened Server Platform (HSP) — SSH Bastion MFA Enrollment Helper (TOTP via google-authenticator)
# Enables publickey + TOTP MFA on SSH once administrator tokens are provisioned.
set -euo pipefail

CMD="${1:-help}"
TARGET_USER="${2:-${SUDO_USER:-hspadmin}}"

if [[ $EUID -ne 0 ]]; then
    echo "[HSP-MFA] ERROR: Must run as root (use sudo)." >&2
    exit 1
fi

case "$CMD" in
    enroll-totp)
        id -u "$TARGET_USER" >/dev/null 2>&1 || { echo "[HSP-MFA] ERROR: User $TARGET_USER does not exist." >&2; exit 1; }
        if ! command -v google-authenticator >/dev/null 2>&1; then
            dnf install -y epel-release || true
            dnf install -y google-authenticator qrencode-libs
        fi
        echo "[HSP-MFA] Enrolling TOTP secret for user: $TARGET_USER"
        su - "$TARGET_USER" -c "google-authenticator -t -d -f -r 3 -R 30 -w 3"
        echo "[HSP-MFA] TOTP enrolled. Run 'sudo $0 enable-ssh-mfa' once all admins are enrolled."
        ;;
    enable-ssh-mfa)
        PAM_SSHD="/etc/pam.d/sshd"
        if ! grep -q "pam_google_authenticator.so" "$PAM_SSHD"; then
            echo "auth required pam_google_authenticator.so" >> "$PAM_SSHD"
        fi
        install -m 0600 /opt/hsp/profiles/baseline/sshd-hsp-mfa.conf /etc/ssh/sshd_config.d/98-hsp-mfa.conf
        sshd -t
        systemctl reload sshd
        echo "[HSP-MFA] SSH MFA enabled (publickey + TOTP keyboard-interactive). Keep console break-glass tested."
        ;;
    disable-ssh-mfa)
        rm -f /etc/ssh/sshd_config.d/98-hsp-mfa.conf
        sshd -t
        systemctl reload sshd
        echo "[HSP-MFA] SSH MFA drop-in removed (reverted to publickey-only)."
        ;;
    *)
        echo "Usage: sudo $0 <enroll-totp [username] | enable-ssh-mfa | disable-ssh-mfa>"
        exit 0 ;;
esac
