#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Automated Packer Golden Image Factory & Release Provenance
# Usage: bash build/packer/build-golden-image.sh <gw|db|mgmt> [--sign]
set -euo pipefail

ROLE="${1:-gw}"
DO_SIGN=0
[[ "${2:-}" == "--sign" ]] && DO_SIGN=1

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_EV="$ROOT_DIR/build/release-evidence/$ROLE"
mkdir -p "$OUT_EV"

case "$ROLE" in
    gw|db|mgmt) ;;
    *) echo "Usage: $0 <gw|db|mgmt> [--sign]" >&2; exit 64 ;;
esac

command -v packer >/dev/null 2>&1 || { echo "[HSP-PACKER] ERROR: packer is not installed." >&2; exit 1; }

cd "$ROOT_DIR"
packer init build/packer/rocky9-hsp.pkr.hcl
packer validate -var "role=$ROLE" -var "evidence_out_dir=$OUT_EV" build/packer/rocky9-hsp.pkr.hcl
packer build -var "role=$ROLE" -var "evidence_out_dir=$OUT_EV" build/packer/rocky9-hsp.pkr.hcl

IMG_PATH="$ROOT_DIR/build/images/hsp-${ROLE}-rocky9/hsp-${ROLE}-rocky9.qcow2"
if [[ -f "$IMG_PATH" ]]; then
    sha256sum "$IMG_PATH" > "${IMG_PATH}.sha256"
    GIT_SHA=$(git rev-parse HEAD 2>/dev/null || echo "unknown")
    cat > "$OUT_EV/image-provenance.json" <<EOF
{
  "product": "Hardened Server Platform (HSP)",
  "role": "${ROLE}",
  "base_os": "Rocky Linux 9",
  "source_commit": "${GIT_SHA}",
  "image_file": "hsp-${ROLE}-rocky9.qcow2",
  "image_sha256": "$(awk '{print $1}' "${IMG_PATH}.sha256")",
  "built_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
EOF
fi

if [[ $DO_SIGN -eq 1 ]]; then
    bash "$ROOT_DIR/scripts/hsp-release-sign.sh" "$OUT_EV"
fi
echo "[HSP-PACKER] Golden image and evidence ready for role=$ROLE in $OUT_EV"
