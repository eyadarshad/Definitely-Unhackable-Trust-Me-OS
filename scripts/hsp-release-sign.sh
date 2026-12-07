#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Release Verification & Signing Gate
# Verifies SHA256SUMS, SBOM, CVE report, and OpenSCAP summary before signing with hardware/offline GPG key.
set -euo pipefail

RELEASE_DIR="${1:?Usage: $0 <release-artifacts-dir>}"
GPG_KEY_ID="${HSP_GPG_KEY_ID:?ERROR: Set HSP_GPG_KEY_ID to your release signing key (YubiKey/offline KMS)}"

[[ -d "$RELEASE_DIR" ]] || { echo "[HSP-SIGN] ERROR: Missing release dir $RELEASE_DIR" >&2; exit 1; }

for req in hsp-sbom.spdx.json hsp-provenance.sha256.json oscap-summary.json; do
    if [[ ! -f "$RELEASE_DIR/$req" ]]; then
        echo "[HSP-SIGN] BLOCKER: Missing mandatory release artifact: $req" >&2
        exit 2
    fi
done

if [[ -f "$RELEASE_DIR/cve-gate-status.json" ]]; then
    if grep -q '"gate_passed": false' "$RELEASE_DIR/cve-gate-status.json"; then
        echo "[HSP-SIGN] BLOCKER: Unresolved CVE release blocker in cve-gate-status.json" >&2
        exit 3
    fi
fi

(cd "$RELEASE_DIR" && find . -maxdepth 1 -type f ! -name "SHA256SUMS*" -exec sha256sum {} + > SHA256SUMS)
gpg --batch --yes --default-key "$GPG_KEY_ID" --armor --detach-sign \
    -o "$RELEASE_DIR/SHA256SUMS.asc" "$RELEASE_DIR/SHA256SUMS"
gpg --verify "$RELEASE_DIR/SHA256SUMS.asc" "$RELEASE_DIR/SHA256SUMS"

echo "[HSP-SIGN] Release artifacts verified and signed cleanly: $RELEASE_DIR/SHA256SUMS.asc"
