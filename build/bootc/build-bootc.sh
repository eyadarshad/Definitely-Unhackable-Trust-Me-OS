#!/usr/bin/env bash
# Hardened Server Platform (HSP) v2.0 — Build Atomic bootc OCI Image & QCOW2/ISO
set -euo pipefail

ROLE="${1:-gw}"
IMAGE_TAG="${2:-localhost/hsp-rocky9-bootc:${ROLE}}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

command -v podman >/dev/null 2>&1 || { echo "[HSP-BOOTC] ERROR: podman is required." >&2; exit 1; }

echo "[HSP-BOOTC] Building atomic bootc OCI image $IMAGE_TAG..."
podman build \
    --build-arg "HSP_ROLE=$ROLE" \
    -f "$ROOT_DIR/build/bootc/Containerfile.rocky9-hsp" \
    -t "$IMAGE_TAG" \
    "$ROOT_DIR"

echo "[HSP-BOOTC] Image built cleanly. To generate a bootable qcow2 via bootc-image-builder:"
echo "  sudo podman run --rm --privileged -v /var/lib/containers/storage:/var/lib/containers/storage -v $ROOT_DIR/build/images:/output quay.io/centos-bootc/bootc-image-builder:latest --type qcow2 $IMAGE_TAG"
