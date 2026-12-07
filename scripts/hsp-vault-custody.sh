#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Two-Person Vault Custody & Audit Logger
# Requires two distinct named custodians to authorize sensitive vault operations
# (incident freeze/export, key rotation) and logs an append-only chain-of-custody record.
set -euo pipefail

ACTION="${1:?Usage: $0 <action> <custodian-a> <custodian-b> <reason> [custody-log]}"
CUST_A="${2:?Specify Custodian A ID}"
CUST_B="${3:?Specify Custodian B ID}"
REASON="${4:?Specify authorization ticket/reason}"
CUSTODY_LOG="${5:-/var/lib/hsp-vault/chain/chain-of-custody.jsonl}"

if [[ -z "$CUST_A" || -z "$CUST_B" || "$CUST_A" == "$CUST_B" ]]; then
    echo "[HSP-CUSTODY] REFUSED: Two DISTINCT named custodians are required (got '$CUST_A' and '$CUST_B')." >&2
    exit 65
fi

mkdir -p "$(dirname "$CUSTODY_LOG")"
TS_UTC=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
HOST=$(hostname -s)

python3 - "$CUSTODY_LOG" "$TS_UTC" "$HOST" "$ACTION" "$CUST_A" "$CUST_B" "$REASON" <<'PYEOF'
import hashlib, json, sys
from pathlib import Path

log_path, ts_utc, host, action, cust_a, cust_b, reason = sys.argv[1:8]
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
    "reason": reason,
    "prev_hash": prev,
}
canonical = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
rec["entry_hash"] = hashlib.sha256(canonical).hexdigest()

with p.open("a", encoding="utf-8") as fp:
    fp.write(json.dumps(rec, separators=(",", ":")) + "\n")
print(f"[HSP-CUSTODY] Authorized '{action}' by ({cust_a} + {cust_b}) | seq={seq} | hash={rec['entry_hash'][:16]}...")
PYEOF
