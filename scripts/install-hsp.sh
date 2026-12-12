#!/usr/bin/env bash
# ==============================================================================
# Hardened Server Platform (HSP) — Rocky Linux 9 Ansible Bootstrap Installer
# Single Source of Truth: Bootstraps ansible-core, installs pre-staged cluster PKI
# (avoiding per-node CA split-brain), and delegates deployment to site.yml.
# Usage: sudo ./scripts/install-hsp.sh --role <gw|db|mgmt|vault|idp|dns|app> [--non-interactive] [--skip-dnf]
# ==============================================================================
set -euo pipefail

ROLE="gw"
NON_INTERACTIVE=0
SKIP_DNF=0
ALLOW_STANDALONE_PKI=0
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --role) ROLE="$2"; shift 2 ;;
        --non-interactive) NON_INTERACTIVE=1; shift ;;
        --skip-dnf|--skip-apt) SKIP_DNF=1; shift ;;
        --standalone-lab-pki) ALLOW_STANDALONE_PKI=1; shift ;;
        -h|--help)
            echo "Usage: sudo $0 --role <gw|db|mgmt|vault|idp|dns|app> [--non-interactive] [--skip-dnf] [--standalone-lab-pki]"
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
echo " Hardened Server Platform (HSP) v1.0.0 — Rocky Linux 9 Installer"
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

mkdir -p /etc/hsp/tls /etc/hsp/keys
chmod 0750 /etc/hsp/tls
chmod 0700 /etc/hsp/keys

# 1. Prefer pre-staged shared Cluster PKI bundle from OEMDRV / Packer / Ansible controller
if [[ -d "/opt/hsp/pki-node/tls" && -f "/opt/hsp/pki-node/tls/hsp-ca.crt" ]]; then
    echo "[HSP] Installing pre-staged shared Cluster PKI & heartbeat identity for hsp-${ROLE}..."
    cp -f /opt/hsp/pki-node/tls/* /etc/hsp/tls/
    chmod 0600 /etc/hsp/tls/*.key 2>/dev/null || true
    if [[ -d "/opt/hsp/pki-node/keys" ]]; then
        cp -f /opt/hsp/pki-node/keys/* /etc/hsp/keys/
        chmod 0600 /etc/hsp/keys/*.key 2>/dev/null || true
    fi
    if [[ "$ROLE" == "vault" && -d "/opt/hsp/pki-node/host-keys" ]]; then
        mkdir -p /etc/hsp-vault/host-keys
        cp -f /opt/hsp/pki-node/host-keys/*.pub /etc/hsp-vault/host-keys/
        chmod 0644 /etc/hsp-vault/host-keys/*.pub 2>/dev/null || true
    fi
elif [[ ! -f /etc/hsp/tls/hsp-ca.crt ]]; then
    if [[ $ALLOW_STANDALONE_PKI -eq 1 || $NON_INTERACTIVE -eq 1 ]]; then
        echo "[HSP] WARNING: No pre-staged /opt/hsp/pki-node bundle found; generating single-node standalone PKI."
        echo "[HSP] WARNING: Multi-VM mTLS REQUIRES running hsp-pki-init.sh once on the controller (or step-ca) so all nodes share hsp-ca.crt!"
        TMP_PKI=$(mktemp -d /tmp/hsp-local-pki.XXXXXX)
        bash "$ROOT_DIR/scripts/hsp-pki-init.sh" "$TMP_PKI"
        cp -f "$TMP_PKI/bundles/hsp-${ROLE}/tls/"* /etc/hsp/tls/
        cp -f "$TMP_PKI/bundles/hsp-${ROLE}/keys/"* /etc/hsp/keys/
        if [[ "$ROLE" == "vault" && -d "$TMP_PKI/bundles/hsp-vault/host-keys" ]]; then
            mkdir -p /etc/hsp-vault/host-keys
            cp -f "$TMP_PKI/bundles/hsp-vault/host-keys/"*.pub /etc/hsp-vault/host-keys/
        fi
        rm -rf "$TMP_PKI"
    else
        echo "[HSP] ERROR: Missing shared cluster PKI (/etc/hsp/tls/hsp-ca.crt or /opt/hsp/pki-node)." >&2
        echo "[HSP] Run 'scripts/hsp-pki-init.sh' on the controller and stage bundles/hsp-${ROLE}, or pass --standalone-lab-pki for a single-VM test." >&2
        exit 65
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
