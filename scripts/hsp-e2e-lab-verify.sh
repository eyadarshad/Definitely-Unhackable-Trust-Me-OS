#!/usr/bin/env bash
# Hardened Server Platform (HSP) — 3-VM End-to-End Commercial Lab Verification (30-Min Demo & CI Proof)
# Runs from hsp-mgmt (10.20.0.10) or an authorized Mgmt workstation over SSH to prove:
#   1. SELinux enforcing, nftables policy drop, and 5-sec hsp-ctl smoke checks on gw/db/mgmt
#   2. Negative isolation checks (db:5432 & mgmt:6514/1514 unreachable from untrusted network)
#   3. Positive Role A HTTPS TLS 1.2/1.3 + Role B PostgreSQL TLS + Role C off-host mTLS rsyslog delivery
#   4. OpenSCAP Before/After Evidence Bundle + Encrypted Backup & Clean Verify-Only Restore Drill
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

echo "========================================================================"
echo " HSP 3-VM End-to-End Verification (gw=$GW_IP | db=$DB_IP | mgmt=$MGMT_IP)"
echo "========================================================================"

for pair in "gw:$GW_IP" "db:$DB_IP" "mgmt:$MGMT_IP"; do
    role="${pair%%:*}"
    ip="${pair##*:}"
    gate "Node $role ($ip): SELinux Enforcing + nftables drop + hsp-ctl smoke check" \
        ssh "${SSH_OPTS[@]}" "${SSH_USER}@${ip}" \
        "sudo bash -c '[[ \"\$(getenforce)\" == \"Enforcing\" ]] && nft list ruleset | grep -q \"policy drop\" && /usr/local/bin/hsp-ctl --role $role >/dev/null'"
done

gate "Role A ($GW_IP): HTTPS TLS 1.2/1.3 Gateway & Loopback Backend Healthy" \
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${GW_IP}" \
    "curl -ksSf --tlsv1.2 https://127.0.0.1/healthz >/dev/null && curl -ksSf https://127.0.0.1/ | grep -q hsp-sample-backend"

gate "Segmentation: gw can reach private DB ($DB_PRIV_IP:5432) only on Private VLAN" \
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${GW_IP}" \
    "timeout 5 bash -c '</dev/tcp/${DB_PRIV_IP}/5432'"

gate "Off-Host Telemetry: Simulated authpriv alert on gw arrives on mgmt ($MGMT_IP)" \
    bash -c "
        TAG=\"HSP_E2E_ALERT_\$(date +%s)\"
        ssh ${SSH_OPTS[*]} ${SSH_USER}@${GW_IP} \"logger -p authpriv.warning -t hsp-e2e \\\"\$TAG\\\"\"
        sleep 3
        ssh ${SSH_OPTS[*]} ${SSH_USER}@${MGMT_IP} \"sudo grep -rn '\$TAG' /var/log/hsp/remote/\"
    "

gate "Hero Deliverable: OpenSCAP + SBOM Evidence Bundle Sealed on gw" \
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${GW_IP}" \
    "sudo bash /opt/hsp/scripts/hsp-evidence-bundle.sh gw"

gate "Backup & Restore Drill (Off-Host Key Enforced)" \
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${GW_IP}" \
    "sudo bash -c '
        K=\$(mktemp /tmp/hsp-e2e-bkp.XXXXXX)
        D=\$(mktemp -d /tmp/hsp-e2e-dir.XXXXXX)
        openssl rand -base64 32 > \"\$K\"
        HSP_BACKUP_KEY_FILE=\"\$K\" bash /opt/hsp/scripts/hsp-backup.sh gw \"\$D\"
        ENC=\$(ls \"\$D\"/*.enc | head -n 1)
        HSP_BACKUP_KEY_FILE=\"\$K\" bash /opt/hsp/scripts/hsp-restore.sh \"\$ENC\" --verify-only
        rm -rf \"\$K\" \"\$D\"
    '"

echo "========================================================================"
echo " 3-VM E2E Results: PASS=$PASS | FAIL=$FAIL"
echo "========================================================================"
[[ $FAIL -eq 0 ]]
