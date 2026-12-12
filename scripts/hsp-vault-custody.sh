#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Two-Person Vault Custody & Cryptographic Quorum Logger
# Enforces two distinct named custodians and—when /etc/hsp-vault/allowed_custodians exists
# or HSP_CUSTODY_REQUIRE_SIG=1—verifies TWO detached OpenSSH FIDO2/Ed25519 signatures via
# 'ssh-keygen -Y verify' before authorizing sensitive vault actions (incident freeze, key rotation).
set -euo pipefail

ACTION="${1:?Usage: $0 <action> <custodian-a> <custodian-b> <reason> [custody-log] [sig-a] [sig-b] [allowed-signers]}"
CUST_A="${2:?Specify Custodian A ID}"
CUST_B="${3:?Specify Custodian B ID}"
REASON="${4:?Specify authorization ticket/reason}"
CUSTODY_LOG="${5:-/var/lib/hsp-vault/chain/chain-of-custody.jsonl}"
SIG_A="${6:-${HSP_CUSTODY_SIG_A:-}}"
SIG_B="${7:-${HSP_CUSTODY_SIG_B:-}}"
ALLOWED_SIGNERS="${8:-${HSP_ALLOWED_CUSTODIANS:-/etc/hsp-vault/allowed_custodians}}"
REQUIRE_SIG="${HSP_CUSTODY_REQUIRE_SIG:-0}"

if [[ -z "$CUST_A" || -z "$CUST_B" || "$CUST_A" == "$CUST_B" ]]; then
    echo "[HSP-CUSTODY] REFUSED: Two DISTINCT named custodians are required (got '$CUST_A' and '$CUST_B')." >&2
    exit 65
fi

AUTH_MODE="breakglass-console-unverified"
CHALLENGE_PAYLOAD="hsp-vault-custody|${ACTION}|${CUST_A}|${CUST_B}|${REASON}"

if [[ -f "$ALLOWED_SIGNERS" || "$REQUIRE_SIG" == "1" ]]; then
    if [[ ! -f "$ALLOWED_SIGNERS" ]]; then
        echo "[HSP-CUSTODY] REFUSED: Cryptographic quorum required (HSP_CUSTODY_REQUIRE_SIG=1) but $ALLOWED_SIGNERS is missing." >&2
        exit 66
    fi
    if [[ -z "$SIG_A" || ! -f "$SIG_A" || -z "$SIG_B" || ! -f "$SIG_B" ]]; then
        echo "[HSP-CUSTODY] REFUSED: Missing detached OpenSSH FIDO2/Ed25519 signature files for '$CUST_A' and '$CUST_B'." >&2
        echo "[HSP-CUSTODY] Sign challenge '$CHALLENGE_PAYLOAD' with: printf '%s' '<challenge>' | ssh-keygen -Y sign -f <fido2_key> -n hsp-vault-custody" >&2
        exit 66
    fi
    printf '%s' "$CHALLENGE_PAYLOAD" | ssh-keygen -Y verify -f "$ALLOWED_SIGNERS" -I "$CUST_A" -n "hsp-vault-custody" -s "$SIG_A" >/dev/null
    printf '%s' "$CHALLENGE_PAYLOAD" | ssh-keygen -Y verify -f "$ALLOWED_SIGNERS" -I "$CUST_B" -n "hsp-vault-custody" -s "$SIG_B" >/dev/null
    AUTH_MODE="cryptographic-2ofN-ssh-quorum"
fi

mkdir -p "$(dirname "$CUSTODY_LOG")"
TS_UTC=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
HOST=$(hostname -s 2>/dev/null || hostname)

python3 - "$CUSTODY_LOG" "$TS_UTC" "$HOST" "$ACTION" "$CUST_A" "$CUST_B" "$REASON" "$AUTH_MODE" <<'PYEOF'
import hashlib, json, os, sys
from pathlib import Path

log_path, ts_utc, host, action, cust_a, cust_b, reason, auth_mode = sys.argv[1:9]
p = Path(log_path)
prev = "0" * 64
seq = 1
if p.is_file():
    lines = [ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if lines:
        last = json.loads(lines[-1])
        prev = last.get("entry_hash", prev)
        seq = int(last.get("seq", 0)) + 1

rec = {
    "seq": seq,
    "vault_utc": ts_utc,
    "vault_host": host,
    "action": action,
    "custodian_a": cust_a,
    "custodian_b": cust_b,
    "auth_mode": auth_mode,
    "reason": reason,
    "prev_hash": prev,
}
canonical = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
rec["entry_hash"] = hashlib.sha256(canonical).hexdigest()

with p.open("a", encoding="utf-8") as fp:
    fp.write(json.dumps(rec, separators=(",", ":")) + "\n")
    fp.flush()
    os.fsync(fp.fileno())
print(f"[HSP-CUSTODY] Authorized '{action}' by ({cust_a} + {cust_b}) [{auth_mode}] | seq={seq} | hash={rec['entry_hash'][:16]}...")
PYEOF
