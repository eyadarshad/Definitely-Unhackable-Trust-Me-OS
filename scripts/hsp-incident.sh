#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Flight Recorder Incident Freeze & Verification CLI
# Enforces two-person custody before sealing and exporting an Incident Evidence Pack.
set -euo pipefail

CMD="${1:-help}"
shift || true

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

case "$CMD" in
    freeze)
        INC_ID=""
        CUST_A=""
        CUST_B=""
        REASON="Security incident freeze"
        EXTRA_ARGS=()
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --incident-id) INC_ID="$2"; EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
                --custodian-a) CUST_A="$2"; EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
                --custodian-b) CUST_B="$2"; EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
                --reason)      REASON="$2"; EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
                *) EXTRA_ARGS+=("$1"); shift ;;
            esac
        done
        [[ -n "$INC_ID" ]] || { echo "ERROR: --incident-id required" >&2; exit 64; }
        bash "$SCRIPT_DIR/hsp-vault-custody.sh" "incident_freeze:${INC_ID}" "$CUST_A" "$CUST_B" "$REASON"
        python3 "$SCRIPT_DIR/hsp-vault-sealer.py" || true
        python3 "$SCRIPT_DIR/hsp-incident-freeze.py" freeze "${EXTRA_ARGS[@]}"
        ;;
    verify)
        python3 "$SCRIPT_DIR/hsp-incident-freeze.py" verify "$@"
        ;;
    *)
        echo "Usage:"
        echo "  sudo $0 freeze --incident-id INC-2026-001 --custodian-a alice --custodian-b bob [--reason '...'] [--from-utc ...] [--to-utc ...]"
        echo "  $0 verify --pack <path-to-evidence-pack> [--pubkey /etc/hsp-vault/keys/vault-online-signing.pub]"
        exit 64 ;;
esac
