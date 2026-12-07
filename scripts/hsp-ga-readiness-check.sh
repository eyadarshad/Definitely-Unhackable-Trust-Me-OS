#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Part X Production GA Release-Gate Pre-Flight Check
# Enforces all mandatory release blockers from the Red-Team Production Spec before allowing
# a release to be labelled "Production Supported" (fails closed to "Prototype / Pilot" otherwise).
set -euo pipefail

EVIDENCE_DIR="${1:-}"
PENTEST_REPORT="${2:-}"
PILOT_SIGNOFF="${3:-}"
LEGAL_SIGNOFF="${4:-}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

BLOCKERS=()

# 1. Repository & commercial hygiene checks
if [[ -d "$ROOT_DIR/coursework" ]]; then
    BLOCKERS+=("coursework/ directory present in product repo")
fi

for doc in \
    README.md SECURITY.md \
    docs/threat-model/THREAT_MODEL.md \
    docs/support/RELEASE_GATE_SCORECARD.md \
    docs/support/EXTERNAL_PENTEST_SCOPE_TEMPLATE.md \
    docs/support/CUSTOMER_DISCOVERY_AND_HANDOVER_CHECKLIST.md \
    docs/commercial/30_DAY_PILOT_AGREEMENT_AND_ACCEPTANCE.md \
    docs/commercial/PRICING_AND_SLA_TIERS.md \
    docs/commercial/REGULATORY_CONTROL_MAPPING.md \
    docs/commercial/EULA_AND_LEGAL_BOUNDARY.md; do
    [[ -s "$ROOT_DIR/$doc" ]] || BLOCKERS+=("Missing required commercial/ops doc: $doc")
done

# 2. Evidence bundle gates (when evaluating a built release directory)
if [[ -z "$EVIDENCE_DIR" || ! -d "$EVIDENCE_DIR" ]]; then
    BLOCKERS+=("No built release evidence directory supplied (<evidence-dir>)")
else
    for req in hsp-sbom.spdx.json hsp-provenance.sha256.json oscap-summary.json SHA256SUMS.asc; do
        [[ -f "$EVIDENCE_DIR/$req" ]] || BLOCKERS+=("Missing release artifact in $EVIDENCE_DIR: $req")
    done
    if [[ -f "$EVIDENCE_DIR/cve-gate-status.json" ]] && grep -q '"gate_passed": false' "$EVIDENCE_DIR/cve-gate-status.json"; then
        BLOCKERS+=("Unresolved CRITICAL CVEs in cve-gate-status.json")
    fi
fi

# 3. Independent validation, pilot, and legal sign-off gates (required for Production GA)
[[ -n "$PENTEST_REPORT" && -f "$PENTEST_REPORT" ]] || BLOCKERS+=("Missing signed external penetration test report")
[[ -n "$PILOT_SIGNOFF" && -f "$PILOT_SIGNOFF" ]] || BLOCKERS+=("Missing 30-day pilot acceptance sign-off")
[[ -n "$LEGAL_SIGNOFF" && -f "$LEGAL_SIGNOFF" ]] || BLOCKERS+=("Missing legal EULA/SLA/licensing sign-off")

echo "========================================================================"
echo " HSP Part X Production Release-Gate Evaluation"
echo "========================================================================"
if [[ ${#BLOCKERS[@]} -eq 0 ]]; then
    echo " RELEASE LABEL : PRODUCTION SUPPORTED (All mandatory gates satisfied)"
    echo "========================================================================"
    exit 0
else
    echo " RELEASE LABEL : PROTOTYPE / PILOT ONLY (NOT Production Supported)"
    echo " Open Release Blockers (${#BLOCKERS[@]}):"
    for b in "${BLOCKERS[@]}"; do
        echo "   - [BLOCKER] $b"
    done
    echo "========================================================================"
    exit 2
fi
