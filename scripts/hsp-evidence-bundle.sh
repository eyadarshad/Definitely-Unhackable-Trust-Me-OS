#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Auditor-Ready Evidence Bundle Generator (Rocky Linux 9)
# Combines OpenSCAP CIS/STIG reports, Before/After comparison, Wazuh/AIDE/SELinux/LUKS2 state,
# RPM manifest, SPDX 2.3 SBOM, listening ports, nftables ruleset, and 5-second hsp-ctl smoke check.
set -euo pipefail

ROLE="${1:-$(cat /etc/hsp/role 2>/dev/null || echo gw)}"
BASELINE_ARF="${2:-}"
TS=$(date -u +"%Y%m%dT%H%M%SZ")
HOST=$(hostname -s)
OUT_BASE="/var/lib/hsp/evidence"
BUNDLE_DIR="$OUT_BASE/bundle-${HOST}-${ROLE}-${TS}"
mkdir -p "$BUNDLE_DIR"

echo "[HSP-EVIDENCE] Collecting Rocky Linux 9 audit evidence bundle at $BUNDLE_DIR..."

# 1. Formal OpenSCAP Compliance Scan + Before/After Summary (Hero Auditor Deliverable)
if [[ -x /opt/hsp/scripts/hsp-openscap-audit.sh ]]; then
    bash /opt/hsp/scripts/hsp-openscap-audit.sh "$BUNDLE_DIR" "$BASELINE_ARF" || true
    cp -f "$BUNDLE_DIR/oscap-report.html" "$OUT_BASE/latest-oscap-report.html" 2>/dev/null || true
    cp -f "$BUNDLE_DIR/oscap-summary.json" "$OUT_BASE/latest-oscap-summary.json" 2>/dev/null || true
    cp -f "$BUNDLE_DIR/before-after-report.md" "$OUT_BASE/latest-before-after.md" 2>/dev/null || true
fi

# 2. 5-second post-deploy smoke check (explicitly NOT compliance evidence)
if command -v hsp-ctl >/dev/null 2>&1; then
    /usr/local/bin/hsp-ctl --role "$ROLE" --output "$BUNDLE_DIR/smoke-check.json" || true
    cp -f "$BUNDLE_DIR/smoke-check.json" "$OUT_BASE/latest-smoke.json"
fi

# 3. RPM manifest, ports, services, SELinux, nftables, LUKS2/TPM2, Wazuh, AIDE, exceptions
rpm -qa --qf '%{NAME}=%{VERSION}-%{RELEASE} (%{ARCH})\n' | sort > "$BUNDLE_DIR/package-manifest.txt" 2>/dev/null || true
ss -tulnp > "$BUNDLE_DIR/listening-ports.txt" 2>/dev/null || true
systemctl list-unit-files --state=enabled --no-pager > "$BUNDLE_DIR/enabled-services.txt" 2>/dev/null || true
sestatus > "$BUNDLE_DIR/selinux-status.txt" 2>/dev/null || true
nft list ruleset > "$BUNDLE_DIR/nftables-ruleset.txt" 2>/dev/null || true
cp -f /etc/hsp/exceptions.json "$BUNDLE_DIR/exceptions.json" 2>/dev/null || true

if [[ -x /opt/hsp/scripts/hsp-luks-enroll.sh ]]; then
    bash /opt/hsp/scripts/hsp-luks-enroll.sh --status > "$BUNDLE_DIR/luks2-tpm2-status.txt" 2>&1 || true
fi
systemctl status wazuh-agent wazuh-manager --no-pager > "$BUNDLE_DIR/wazuh-status.txt" 2>&1 || true
systemctl status hsp-aide-check.timer --no-pager > "$BUNDLE_DIR/aide-timer-status.txt" 2>&1 || true

# 4. SPDX 2.3 SBOM & SHA-256 provenance
bash /opt/hsp/build/sbom/generate-sbom.sh "$BUNDLE_DIR"

# 5. Cryptographic SHA-256 manifest of bundle artifacts
(cd "$BUNDLE_DIR" && find . -maxdepth 1 -type f ! -name "SHA256SUMS" -exec sha256sum {} + > SHA256SUMS)

echo "[HSP-EVIDENCE] Evidence bundle sealed: $BUNDLE_DIR"
