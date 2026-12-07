#!/usr/bin/env bash
# ==============================================================================
# Hardened Server Platform (HSP) — Rocky Linux 9 Ansible Bootstrap Installer
# Single Source of Truth: Bootstraps ansible-core and delegates deployment to
# ansible/playbooks/site.yml (zero drift between bash and Ansible).
# Usage: sudo ./scripts/install-hsp.sh --role <gw|mgmt|db> [--non-interactive] [--skip-dnf]
# ==============================================================================
set -euo pipefail

ROLE="gw"
NON_INTERACTIVE=0
SKIP_DNF=0
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --role) ROLE="$2"; shift 2 ;;
        --non-interactive) NON_INTERACTIVE=1; shift ;;
        --skip-dnf|--skip-apt) SKIP_DNF=1; shift ;;
        -h|--help)
            echo "Usage: sudo $0 --role <gw|db|mgmt|vault|idp|dns|app> [--non-interactive] [--skip-dnf]"
            exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 64 ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "[HSP] ERROR: Must run as root (use sudo)." >&2
    exit 1
fi

case "$ROLE" in
    gw|db|mgmt|vault|idp|dns|app) ;;
    *) echo "[HSP] ERROR: Invalid role '$ROLE'. Allowed: gw, db, mgmt, vault, idp, dns, app" >&2; exit 64 ;;
esac

echo "========================================================================"
echo " Hardened Server Platform (HSP) v1.0.0-rc2 — Rocky Linux 9 Installer"
echo " Target Role: $ROLE | Source Root: $ROOT_DIR"
echo "========================================================================"

if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release
    echo "[HSP] Detected OS: ${PRETTY_NAME:-Unknown}"
    if [[ "${ID:-}" != "rocky" && "${ID:-}" != "almalinux" ]]; then
        echo "[HSP] WARNING: Commercial HSP v1.0 targets Rocky Linux 9 / AlmaLinux 9."
    fi
fi

if [[ $SKIP_DNF -eq 0 ]]; then
    dnf install -y epel-release || true
    dnf install -y ansible-core python3 gcc make openssl
fi

if [[ "$ROOT_DIR" != "/opt/hsp" ]]; then
    mkdir -p /opt/hsp
    cp -a "$ROOT_DIR"/. /opt/hsp/
    ROOT_DIR="/opt/hsp"
fi
chmod +x /opt/hsp/scripts/*.sh /opt/hsp/build/*/*.sh /opt/hsp/profiles/roles/role-gw/*.sh 2>/dev/null || true

# Bootstrap internal lab/pilot PKI certs if customer certs were not pre-provisioned
if [[ ! -f /etc/hsp/tls/hsp-ca.crt ]]; then
    mkdir -p /etc/hsp/tls
    bash "$ROOT_DIR/scripts/hsp-pki-init.sh" /etc/hsp/tls/pki
    cp -f /etc/hsp/tls/pki/hsp-ca.crt /etc/hsp/tls/hsp-ca.crt
    if [[ -f "/etc/hsp/tls/pki/hsp-${ROLE}.crt" ]]; then
        cp -f "/etc/hsp/tls/pki/hsp-${ROLE}.crt" "/etc/hsp/tls/hsp-${ROLE}.crt"
        cp -f "/etc/hsp/tls/pki/hsp-${ROLE}.key" "/etc/hsp/tls/hsp-${ROLE}.key"
        cp -f "/etc/hsp/tls/pki/hsp-${ROLE}.crt" /etc/hsp/tls/node.crt
        cp -f "/etc/hsp/tls/pki/hsp-${ROLE}.key" /etc/hsp/tls/node.key
    fi
fi

# Delegate full configuration to authoritative Ansible playbook
ansible-playbook -c local -i 127.0.0.1, "$ROOT_DIR/ansible/playbooks/site.yml" \
    --limit localhost -e "hsp_role=$ROLE hsp_repo_root=/opt/hsp hsp_non_interactive=$NON_INTERACTIVE"

ln -sf /opt/hsp/scripts/hsp-status.sh /usr/local/bin/hsp-status

# Generate initial evidence bundle (OpenSCAP + SBOM + smoke check)
bash "$ROOT_DIR/scripts/hsp-evidence-bundle.sh" "$ROLE" || true

echo "========================================================================"
echo " HSP Installation Complete (Rocky Linux 9 | Role: $ROLE)"
echo " Run 'sudo hsp-status' to verify services and OpenSCAP evidence status."
echo "========================================================================"
