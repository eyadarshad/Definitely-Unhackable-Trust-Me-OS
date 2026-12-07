#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Signed DNF/YUM Overlay Repository Builder (Staged Rings)
# P0 Supply-Chain Rule: Signing keys MUST NOT be auto-generated without passphrase or stored in git.
# Requires an explicit GPG key ID (e.g., from YubiKey / offline KMS) in HSP_GPG_KEY_ID.
set -euo pipefail

REPO_ROOT="${1:-/srv/hsp-dnf-repo}"
RPM_DIR="${2:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../dist" && pwd)}"
RING="${3:-pilot}"   # ci | internal | pilot | stable
GPG_KEY_ID="${HSP_GPG_KEY_ID:-}"

case "$RING" in
    ci|internal|pilot|stable) ;;
    *) echo "[HSP-REPO] ERROR: Invalid ring '$RING'. Allowed: ci, internal, pilot, stable" >&2; exit 64 ;;
esac

command -v createrepo_c >/dev/null 2>&1 || { echo "[HSP-REPO] ERROR: createrepo_c not installed." >&2; exit 1; }

if [[ -z "$GPG_KEY_ID" ]]; then
    echo "[HSP-REPO] ERROR: HSP_GPG_KEY_ID must be set (never auto-generate passphrase-less release keys)." >&2
    exit 65
fi

RING_DIR="$REPO_ROOT/$RING/x86_64"
mkdir -p "$RING_DIR/Packages"

if ! compgen -G "$RPM_DIR/*.rpm" >/dev/null; then
    echo "[HSP-REPO] ERROR: No .rpm files found in $RPM_DIR. Run build-hsp-rpm.sh first." >&2
    exit 1
fi

cp -f "$RPM_DIR"/*.rpm "$RING_DIR/Packages/"
for rpm_pkg in "$RING_DIR/Packages"/*.rpm; do
    rpm --define "_gpg_name $GPG_KEY_ID" --addsign "$rpm_pkg"
done

createrepo_c --update "$RING_DIR"
gpg --batch --yes --default-key "$GPG_KEY_ID" --detach-sign --armor \
    -o "$RING_DIR/repodata/repomd.xml.asc" "$RING_DIR/repodata/repomd.xml"
gpg --armor --export "$GPG_KEY_ID" > "$REPO_ROOT/RPM-GPG-KEY-HSP"

echo "[HSP-REPO] Signed DNF overlay repository published at $RING_DIR (ring=$RING)"
