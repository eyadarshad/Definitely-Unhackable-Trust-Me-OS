#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Build Vendor-Only Rocky Linux 9 RPM Overlay
# Packages ONLY HSP configs, scripts, SELinux modules, and hsp-ctl (upstream OS packages remain intact).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RPM_TOP="${ROOT_DIR}/build/rpmbuild"
STAGE_SRC="${RPM_TOP}/SOURCES/hsp-tree"

command -v rpmbuild >/dev/null 2>&1 || { echo "[HSP-RPM] ERROR: rpmbuild (rpm-build) not installed." >&2; exit 1; }

echo "[HSP-RPM] Building hardened hsp-ctl smoke binary + ASan/PIE gates..."
make -C "$ROOT_DIR" clean test

rm -rf "$RPM_TOP"
mkdir -p "$RPM_TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$STAGE_SRC"

cp -f "$ROOT_DIR/build/bin/hsp-ctl" "$RPM_TOP/SOURCES/hsp-ctl"
for d in ansible build policy profiles scripts src tests docs; do
    [[ -d "$ROOT_DIR/$d" ]] && cp -a "$ROOT_DIR/$d" "$STAGE_SRC/"
done
cp -f "$ROOT_DIR/Makefile" "$ROOT_DIR/README.md" "$ROOT_DIR/SECURITY.md" "$STAGE_SRC/"

rpmbuild --define "_topdir $RPM_TOP" -ba "$ROOT_DIR/build/rpm/hsp-baseline.spec"

mkdir -p "$ROOT_DIR/build/dist"
find "$RPM_TOP/RPMS" "$RPM_TOP/SRPMS" -name '*.rpm' -exec cp -f {} "$ROOT_DIR/build/dist/" \;
(cd "$ROOT_DIR/build/dist" && sha256sum ./*.rpm > SHA256SUMS.rpm)
echo "[HSP-RPM] Built RPMs and SRPMs in $ROOT_DIR/build/dist/"
