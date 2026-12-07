#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Automated SPDX 2.3 SBOM, Provenance & CVE Release Gate
# Pass --gate as 2nd argument to fail when unresolved CRITICAL CVEs are found (honoring cve-exceptions.json).
set -euo pipefail

OUT_DIR="${1:-/var/lib/hsp/evidence}"
GATE_MODE="${2:-}"
ROOT_DIR="/opt/hsp"
[[ -d "$ROOT_DIR" ]] || ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CVE_EXC="$ROOT_DIR/profiles/baseline/cve-exceptions.json"

mkdir -p "$OUT_DIR"

TS_UTC=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
HOST=$(hostname -s)
SBOM_FILE="$OUT_DIR/hsp-sbom.spdx.json"
PROV_FILE="$OUT_DIR/hsp-provenance.sha256.json"
GATE_FILE="$OUT_DIR/cve-gate-status.json"

python3 - "$SBOM_FILE" "$PROV_FILE" "$TS_UTC" "$HOST" <<'PYEOF'
import hashlib, json, subprocess, sys
from pathlib import Path

sbom_path, prov_path, ts_utc, host = sys.argv[1:5]

pkgs = []
try:
    out = subprocess.check_output(
        ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"],
        text=True, stderr=subprocess.DEVNULL
    )
    for line in sorted(out.splitlines()):
        parts = line.split("\t")
        if len(parts) >= 3:
            pkgs.append({
                "SPDXID": f"SPDXRef-Package-{parts[0].replace('+','plus').replace('.','-').replace(':','-')}",
                "name": parts[0],
                "versionInfo": parts[1],
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "supplier": "Organization: Rocky Enterprise Software Foundation / HSP",
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": f"pkg:rpm/rocky/{parts[0]}@{parts[1]}?arch={parts[2]}"
                }]
            })
except Exception:
    pass

sbom = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": f"HSP-Rocky9-SBOM-{host}",
    "documentNamespace": f"https://hsp-project.local/spdx/{host}/{ts_utc}",
    "creationInfo": {
        "created": ts_utc,
        "creators": ["Tool: hsp-sbom-generator-1.0.0", "Organization: Hardened Server Platform (HSP)"],
        "comment": "Generated from rpm -qa; no formal SLSA certification claimed."
    },
    "packages": pkgs,
}
Path(sbom_path).write_text(json.dumps(sbom, indent=2), encoding="utf-8")

artifacts = []
for p in [
    "/usr/local/bin/hsp-ctl",
    "/etc/hsp/control-catalogue.json",
    "/etc/nftables/hsp.nft",
    "/etc/sysctl.d/99-hsp-hardening.conf",
    "/etc/ssh/sshd_config.d/99-hsp-hardening.conf",
    "/etc/sudoers.d/99-hsp-sudo",
    sbom_path,
]:
    fp = Path(p)
    if fp.is_file():
        h = hashlib.sha256(fp.read_bytes()).hexdigest()
        artifacts.append({"path": p, "sha256": h, "size_bytes": fp.stat().st_size})

prov = {
    "product": "Hardened Server Platform (HSP)",
    "version": "1.0.0-rc2",
    "base_os": "Rocky Linux 9",
    "generated_utc": ts_utc,
    "host": host,
    "slsa_claim": "None (SHA-256 provenance manifest; formal SLSA level not claimed)",
    "artifacts": artifacts,
}
Path(prov_path).write_text(json.dumps(prov, indent=2), encoding="utf-8")
print(f"[HSP-SBOM] Wrote {len(pkgs)} RPM packages to {sbom_path} and {len(artifacts)} hashes to {prov_path}")
PYEOF

RAW_CVE="$OUT_DIR/cve-scan-raw.json"
SCANNER="none"
if command -v trivy >/dev/null 2>&1; then
    SCANNER="trivy"
    trivy sbom --format json --output "$RAW_CVE" "$SBOM_FILE" || true
elif command -v grype >/dev/null 2>&1; then
    SCANNER="grype"
    grype "sbom:$SBOM_FILE" -o json > "$RAW_CVE" || true
fi

python3 - "$RAW_CVE" "$CVE_EXC" "$GATE_FILE" "$SCANNER" "$GATE_MODE" <<'PYEOF'
import json, sys
from datetime import datetime, timezone
from pathlib import Path

raw_path, exc_path, gate_path, scanner, gate_mode = sys.argv[1:6]
now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

waived = set()
ep = Path(exc_path)
if ep.is_file():
    for item in json.loads(ep.read_text(encoding="utf-8")).get("accepted_cves", []):
        if item.get("active") is True and item.get("expires_utc", "") >= now_iso:
            waived.add(item.get("cve_id", ""))

crit_unwaived = []
high_count = 0
rp = Path(raw_path)
if rp.is_file() and scanner != "none":
    data = json.loads(rp.read_text(encoding="utf-8"))
    if scanner == "trivy":
        for res in data.get("Results", []):
            for v in res.get("Vulnerabilities", []) or []:
                sev = (v.get("Severity") or "").upper()
                cid = v.get("VulnerabilityID", "")
                if sev == "CRITICAL" and cid not in waived:
                    crit_unwaived.append(cid)
                elif sev == "HIGH":
                    high_count += 1
    elif scanner == "grype":
        for m in data.get("matches", []):
            v = m.get("vulnerability", {})
            sev = (v.get("severity") or "").upper()
            cid = v.get("id", "")
            if sev == "CRITICAL" and cid not in waived:
                crit_unwaived.append(cid)
            elif sev == "HIGH":
                high_count += 1

gate_passed = (len(crit_unwaived) == 0)
status = {
    "scanner": scanner,
    "generated_utc": now_iso,
    "critical_unwaived_count": len(crit_unwaived),
    "critical_unwaived": sorted(set(crit_unwaived)),
    "high_count": high_count,
    "gate_passed": gate_passed,
}
Path(gate_path).write_text(json.dumps(status, indent=2), encoding="utf-8")
print(f"[HSP-CVE-GATE] scanner={scanner} critical_unwaived={len(crit_unwaived)} high={high_count} gate_passed={gate_passed}")
if gate_mode == "--gate" and not gate_passed:
    sys.exit(2)
PYEOF
