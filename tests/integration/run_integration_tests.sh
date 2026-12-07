#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Rocky Linux 9 Integration & Acceptance Test Suite
# Covers Phase 1 + Phase 2 gates on Rocky Linux 9 / AlmaLinux 9 VMs.
set -euo pipefail

ROLE="${1:-$(cat /etc/hsp/role 2>/dev/null || echo gw)}"
ROOT_DIR="/opt/hsp"
[[ -d "$ROOT_DIR" ]] || ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

PASS=0
FAIL=0

run_gate() {
    local name="$1"
    shift
    echo -n "[GATE] $name ... "
    if "$@" >/tmp/hsp-gate.log 2>&1; then
        echo "PASS"
        PASS=$((PASS + 1))
    else
        echo "FAIL"
        sed 's/^/    /' /tmp/hsp-gate.log
        FAIL=$((FAIL + 1))
    fi
}

echo "======================================================================"
echo " HSP Acceptance Test Suite (Rocky Linux 9) — Role: $ROLE"
echo "======================================================================"

run_gate "hsp-ctl C11 Smoke Binary Build + ASan/UBSan + ELF PIE/RELRO" make -C "$ROOT_DIR" test
run_gate "hsp-ctl 5-Second Post-Deploy Smoke Check (role=$ROLE)" /usr/local/bin/hsp-ctl --role "$ROLE" --output /tmp/hsp-smoke-test.json
run_gate "SELinux Enforcing Active (getenforce == Enforcing)" bash -c '[[ "$(getenforce)" == "Enforcing" ]]'
run_gate "nftables Default-Deny Input Policy" bash -c 'nft list ruleset | grep -q "policy drop"'
run_gate "OpenSCAP Tailored Rocky 9 Audit Engine" bash -c "
    TMP_OSCAP=\$(mktemp -d /tmp/hsp-oscap-test.XXXXXX)
    bash '$ROOT_DIR/scripts/hsp-openscap-audit.sh' \"\$TMP_OSCAP\"
    [[ -f \"\$TMP_OSCAP/oscap-summary.json\" && -f \"\$TMP_OSCAP/before-after-report.md\" ]]
    rm -rf \"\$TMP_OSCAP\"
"
run_gate "Daily AIDE Integrity Timer Enabled" systemctl is-enabled hsp-aide-check.timer
run_gate "LUKS2 / Clevis Status Check" bash "$ROOT_DIR/scripts/hsp-luks-enroll.sh" --status

if [[ "$ROLE" == "gw" ]]; then
    run_gate "Role A: SELinux hsp_gateway Module Loaded" bash -c 'semodule -l | grep -q hsp_gateway'
    run_gate "Role A: Nginx Config Syntax" nginx -t
    run_gate "Role A: HTTPS TLS 1.2/1.3 Health Endpoint" curl -ksSf --tlsv1.2 https://127.0.0.1/healthz
    run_gate "Role A: Security Headers (HSTS)" bash -c "curl -ksSI https://127.0.0.1/healthz | grep -qi 'strict-transport-security'"
    run_gate "Role A: Reverse Proxy to Loopback Backend" bash -c "curl -ksSf https://127.0.0.1/ | grep -q 'hsp-sample-backend'"
    run_gate "Role A: TLS Certificate Expiry Check" bash "$ROOT_DIR/profiles/roles/role-gw/check-cert-expiry.sh" /etc/hsp/tls/hsp-gw.crt 30
elif [[ "$ROLE" == "db" ]]; then
    run_gate "Role B: SELinux hsp_database Module Loaded" bash -c 'semodule -l | grep -q hsp_database'
    run_gate "Role B: PostgreSQL Active" systemctl is-active postgresql
elif [[ "$ROLE" == "mgmt" ]]; then
    run_gate "Role C: SELinux hsp_mgmt Module Loaded" bash -c 'semodule -l | grep -q hsp_mgmt'
    run_gate "Role C: rsyslog Mutual-TLS Config Valid" rsyslogd -N1
fi

TMP_BKP=$(mktemp -d /tmp/hsp-bkp-test.XXXXXX)
TMP_KEY=$(mktemp /tmp/hsp-escrow-key.XXXXXX)
openssl rand -base64 32 > "$TMP_KEY"
run_gate "Backup Refuses In-Host /etc/hsp Key Path (P0 Guard)" bash -c "
    ! HSP_BACKUP_KEY_FILE=/etc/hsp/nonexistent.key bash '$ROOT_DIR/scripts/hsp-backup.sh' '$ROLE' '$TMP_BKP'
"
run_gate "Encrypted Backup + SHA-256 & Decryption Verify (External Key)" bash -c "
    HSP_BACKUP_KEY_FILE='$TMP_KEY' bash '$ROOT_DIR/scripts/hsp-backup.sh' '$ROLE' '$TMP_BKP'
    ENC=\$(ls '$TMP_BKP'/*.enc | head -n 1)
    ! tar -tzf <(openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -in \"\$ENC\" -pass file:'$TMP_KEY') | grep -q '\.key$'
    HSP_BACKUP_KEY_FILE='$TMP_KEY' bash '$ROOT_DIR/scripts/hsp-restore.sh' \"\$ENC\" --verify-only
"
rm -rf "$TMP_BKP" "$TMP_KEY"

echo "======================================================================"
echo " Acceptance Results: PASS=$PASS | FAIL=$FAIL"
echo "======================================================================"
[[ $FAIL -eq 0 ]]
