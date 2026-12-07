#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Operator CLI Status Command (Rocky Linux 9)
set -euo pipefail

ROLE=$(cat /etc/hsp/role 2>/dev/null || echo "unassigned")
REBOOT="No"
if command -v dnf >/dev/null 2>&1; then
    dnf needs-restarting -r >/dev/null 2>&1 || REBOOT="YES (schedule maintenance window)"
fi

echo "================================================================"
echo " Hardened Server Platform (HSP) v1.0.0-rc2 — Rocky Linux 9"
echo "================================================================"
echo " Hostname        : $(hostname)"
echo " Role            : $ROLE"
echo " OS              : $(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '\"')"
echo " Kernel          : $(uname -r)"
echo " SELinux         : $(getenforce 2>/dev/null || echo unknown)"
echo " Reboot Required : $REBOOT"
echo " Disk Usage (/)  : $(df -h / | awk 'NR==2 {print $5 " used (" $4 " free)"}')"
echo " Services        :"
for s in sshd nftables auditd rsyslog nginx hsp-backend postgresql wazuh-agent wazuh-manager; do
    if systemctl list-unit-files "${s}.service" 2>/dev/null | grep -q "${s}.service"; then
        st=$(systemctl is-active "$s" 2>/dev/null || true)
        [[ -z "$st" ]] && st="inactive"
        printf "   - %-15s : %s\n" "$s" "$st"
    fi
done
if [[ -f /var/lib/hsp/evidence/latest-smoke.json ]]; then
    echo " Latest Smoke    :"
    python3 - <<'PYEOF' || true
import json
d = json.load(open("/var/lib/hsp/evidence/latest-smoke.json"))
s = d["summary"]
print(f"   SmokeGate={s.get('smoke_gate_result')} | Pass={s['pass']} Fail={s['fail']} MandFail={s['mandatory_failures']} Exc={s['exceptions']} Info={s.get('info',0)}")
for c in d.get("checks", []):
    if c.get("status") == "FAIL":
        print(f"   [FAIL] {c['id']} ({c['severity']}): {c['title']} -> observed: {c['observed']}")
PYEOF
fi
echo " OpenSCAP Report : /var/lib/hsp/evidence/latest-oscap-report.html"
echo " Runbooks        : /opt/hsp/docs/runbooks/"
echo "================================================================"
