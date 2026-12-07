#!/usr/bin/env bash
# Hardened Server Platform (HSP) — 3-VM End-to-End Commercial Lab Verification (30-Min Demo & CI Proof)
# Runs from hsp-mgmt (10.20.0.10) or an authorized Mgmt workstation over SSH.
set -euo pipefail

MGMT_IP="${HSP_MGMT_IP:-10.20.0.10}"
GW_IP="${HSP_GW_IP:-10.20.0.11}"
DB_IP="${HSP_DB_IP:-10.20.0.20}"
DB_PRIV_IP="${HSP_DB_PRIV_IP:-10.30.0.20}"
SSH_USER="${HSP_SSH_USER:-hspadmin}"
SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8)

PASS=0
FAIL=0

gate() {
    local label="$1"
    shift
    echo -n "[E2E] $label ... "
    if "$@" >/tmp/hsp-e2e.log 2>&1; then
        echo "PASS"
        PASS=$((PASS + 1))
    else
        echo "FAIL"
        sed 's/^/    /' /tmp/hsp-e2e.log
        FAIL=$((FAIL + 1))
    fi
}

verify_node_baseline() {
    local role="$1"
    local ip="$2"
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${ip}" 'sudo bash -s --' "$role" <<'REMOTE_EOF'
set -euo pipefail
r="$1"
[[ "$(getenforce)" == "Enforcing" ]]
nft list ruleset | grep -q "policy drop"
/usr/local/bin/hsp-ctl --role "$r" >/dev/null
REMOTE_EOF
}

verify_gw_http() {
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${GW_IP}" 'bash -s' <<'REMOTE_EOF'
set -euo pipefail
curl -ksSf --tlsv1.2 https://127.0.0.1/healthz >/dev/null
curl -ksSf https://127.0.0.1/ | grep -q hsp-sample-backend
REMOTE_EOF
}

verify_private_db_reach() {
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${GW_IP}" 'bash -s --' "$DB_PRIV_IP" <<'REMOTE_EOF'
set -euo pipefail
timeout 5 bash -c "</dev/tcp/$1/5432"
REMOTE_EOF
}

verify_offhost_telemetry() {
    local tag
    tag="HSP_E2E_ALERT_$(date +%s)"
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${GW_IP}" 'bash -s --' "$tag" <<'REMOTE_EOF'
set -euo pipefail
logger -p authpriv.warning -t hsp-e2e "$1"
REMOTE_EOF
    sleep 3
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${MGMT_IP}" 'sudo bash -s --' "$tag" <<'REMOTE_EOF'
set -euo pipefail
grep -rn "$1" /var/log/hsp/remote/
REMOTE_EOF
}

verify_evidence_bundle() {
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${GW_IP}" 'sudo bash /opt/hsp/scripts/hsp-evidence-bundle.sh gw'
}

verify_backup_restore() {
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${GW_IP}" 'sudo bash -s' <<'REMOTE_EOF'
set -euo pipefail
K=$(mktemp /tmp/hsp-e2e-bkp.XXXXXX)
D=$(mktemp -d /tmp/hsp-e2e-dir.XXXXXX)
trap 'rm -rf "$K" "$D"' EXIT
openssl rand -base64 32 > "$K"
HSP_BACKUP_KEY_FILE="$K" bash /opt/hsp/scripts/hsp-backup.sh gw "$D"
ENC=$(find "$D" -maxdepth 1 -name '*.enc' -print -quit)
[[ -n "$ENC" ]]
HSP_BACKUP_KEY_FILE="$K" bash /opt/hsp/scripts/hsp-restore.sh "$ENC" --verify-only
REMOTE_EOF
}

echo "========================================================================"
echo " HSP 3-VM End-to-End Verification (gw=$GW_IP | db=$DB_IP | mgmt=$MGMT_IP)"
echo "========================================================================"

for pair in "gw:$GW_IP" "db:$DB_IP" "mgmt:$MGMT_IP"; do
    role="${pair%%:*}"
    ip="${pair##*:}"
    gate "Node $role ($ip): SELinux Enforcing + nftables drop + hsp-ctl smoke check" verify_node_baseline "$role" "$ip"
done

gate "Role A ($GW_IP): HTTPS TLS 1.2/1.3 Gateway & Loopback Backend Healthy" verify_gw_http
gate "Segmentation: gw can reach private DB ($DB_PRIV_IP:5432) on Private VLAN" verify_private_db_reach
gate "Off-Host Telemetry: Simulated authpriv alert on gw arrives on mgmt ($MGMT_IP)" verify_offhost_telemetry
gate "Hero Deliverable: OpenSCAP + SBOM Evidence Bundle Sealed on gw" verify_evidence_bundle
gate "Backup & Restore Drill (Off-Host Key Enforced)" verify_backup_restore

echo "========================================================================"
echo " 3-VM E2E Results: PASS=$PASS | FAIL=$FAIL"
echo "========================================================================"
[[ $FAIL -eq 0 ]]
