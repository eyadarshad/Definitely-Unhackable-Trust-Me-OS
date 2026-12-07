#!/usr/bin/env python3
"""
Hardened Server Platform (HSP) — Vault Rolling Hash-Chain Sealer & Verifier
Seals raw mTLS-ingested host logs into immutable SHA-256 hash-chained segments,
signs each chain head with the vault's online ECDSA/TPM key, and optionally anchors
to an external RFC 3161 Time-Stamping Authority (TSA).
"""
import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

GENESIS_HASH = "0" * 64


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign_hash(chain_hash: str, key_path: Path) -> str:
    if not key_path.is_file():
        return "unsigned-no-key"
    proc = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(key_path)],
        input=chain_hash.encode("ascii"),
        capture_output=True,
        check=True,
        timeout=5,
    )
    return base64.b64encode(proc.stdout).decode("ascii")


def verify_sig(chain_hash: str, sig_b64: str, pubkey_path: Path) -> bool:
    if not pubkey_path.is_file() or sig_b64 == "unsigned-no-key":
        return False
    sig_file = None
    try:
        sig_bytes = base64.b64decode(sig_b64)
        import tempfile
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(sig_bytes)
            sig_file = tf.name
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(pubkey_path), "-signature", sig_file],
            input=chain_hash.encode("ascii"),
            capture_output=True,
            timeout=5,
        )
        return proc.returncode == 0
    except Exception:
        return False
    finally:
        if sig_file and os.path.exists(sig_file):
            os.unlink(sig_file)


def anchor_rfc3161(chain_hash: str, seg_id: str, tsa_url: str, anchors_dir: Path) -> dict:
    if not tsa_url:
        return {"tsa_status": "not_configured", "tsr_file": None}
    anchors_dir.mkdir(parents=True, exist_ok=True)
    tsq_path = anchors_dir / f"{seg_id}.tsq"
    tsr_path = anchors_dir / f"{seg_id}.tsr"
    try:
        subprocess.run(
            ["openssl", "ts", "-query", "-digest", chain_hash, "-sha256", "-cert", "-out", str(tsq_path)],
            check=True,
            capture_output=True,
            timeout=5,
        )
        req = urllib.request.Request(
            tsa_url,
            data=tsq_path.read_bytes(),
            headers={"Content-Type": "application/timestamp-query"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            tsr_path.write_bytes(resp.read())
        return {"tsa_status": "anchored", "tsr_file": tsr_path.name}
    except Exception as exc:
        return {"tsa_status": f"pending_error:{type(exc).__name__}", "tsr_file": None}


def load_chain_tip(ledger_path: Path):
    if not ledger_path.is_file():
        return 0, GENESIS_HASH
    lines = [ln for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return 0, GENESIS_HASH
    last = json.loads(lines[-1])
    return int(last["seq"]), last["chain_hash"]


def compute_chain_hash(seq: int, receipt_utc: str, host: str, seg_sha256: str, prev_hash: str) -> str:
    preimage = f"{seq}|{receipt_utc}|{host}|{seg_sha256}|{prev_hash}".encode("utf-8")
    return sha256_bytes(preimage)


def seal_once(ingest_dir: Path, vault_dir: Path, key_path: Path, tsa_url: str) -> int:
    seg_dir = vault_dir / "segments"
    anchors_dir = vault_dir / "anchors"
    seg_dir.mkdir(parents=True, exist_ok=True)
    offsets_path = vault_dir / "offsets.json"
    ledger_path = vault_dir / "chain-ledger.jsonl"

    offsets = {}
    if offsets_path.is_file():
        offsets = json.loads(offsets_path.read_text(encoding="utf-8"))

    seq, prev_hash = load_chain_tip(ledger_path)
    sealed_count = 0

    for src in sorted(ingest_dir.glob("*.jsonl")):
        host = src.stem
        size = src.stat().st_size
        prev_off = int(offsets.get(src.name, 0))
        if size < prev_off:
            prev_off = 0
        if size == prev_off:
            continue

        with src.open("rb") as fp:
            fp.seek(prev_off)
            chunk = fp.read(size - prev_off)
        if not chunk:
            continue

        seq += 1
        receipt_utc = utc_now()
        seg_name = f"{seq:08d}-{host}.jsonl"
        seg_path = seg_dir / seg_name
        seg_path.write_bytes(chunk)

        seg_hash = sha256_bytes(chunk)
        chain_hash = compute_chain_hash(seq, receipt_utc, host, seg_hash, prev_hash)
        sig_b64 = sign_hash(chain_hash, key_path)
        tsa_info = anchor_rfc3161(chain_hash, f"{seq:08d}-{host}", tsa_url, anchors_dir)

        rec = {
            "seq": seq,
            "receipt_utc": receipt_utc,
            "host": host,
            "segment_file": seg_name,
            "byte_len": len(chunk),
            "segment_sha256": seg_hash,
            "prev_hash": prev_hash,
            "chain_hash": chain_hash,
            "vault_sig_b64": sig_b64,
            "tsa_status": tsa_info["tsa_status"],
            "tsr_file": tsa_info["tsr_file"],
        }
        with ledger_path.open("a", encoding="utf-8") as lfp:
            lfp.write(json.dumps(rec, separators=(",", ":")) + "\n")
            lfp.flush()
            os.fsync(lfp.fileno())

        prev_hash = chain_hash
        offsets[src.name] = size
        sealed_count += 1

    offsets_path.write_text(json.dumps(offsets, indent=2), encoding="utf-8")
    print(f"[HSP-VAULT-SEALER] Sealed {sealed_count} segment(s); head seq={seq} hash={prev_hash[:16]}...")
    return sealed_count


def verify_ledger(vault_dir: Path, pubkey_path: Path | None) -> bool:
    ledger_path = vault_dir / "chain-ledger.jsonl"
    seg_dir = vault_dir / "segments"
    if not ledger_path.is_file():
        print("[HSP-VAULT-VERIFY] Empty ledger (0 records).")
        return True

    expected_prev = GENESIS_HASH
    expected_seq = 1
    lines = [ln for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    for idx, ln in enumerate(lines, 1):
        rec = json.loads(ln)
        if rec["seq"] != expected_seq:
            print(f"[FAIL] Sequence mismatch at line {idx}: expected {expected_seq}, got {rec['seq']}", file=sys.stderr)
            return False
        if rec["prev_hash"] != expected_prev:
            print(f"[FAIL] Broken prev_hash link at seq={rec['seq']}", file=sys.stderr)
            return False
        seg_file = seg_dir / rec["segment_file"]
        if not seg_file.is_file():
            print(f"[FAIL] Missing sealed segment {seg_file}", file=sys.stderr)
            return False
        actual_seg_hash = sha256_bytes(seg_file.read_bytes())
        if actual_seg_hash != rec["segment_sha256"]:
            print(f"[FAIL] TAMPER DETECTED in segment {rec['segment_file']} (SHA-256 mismatch)", file=sys.stderr)
            return False
        recomputed = compute_chain_hash(rec["seq"], rec["receipt_utc"], rec["host"], actual_seg_hash, rec["prev_hash"])
        if recomputed != rec["chain_hash"]:
            print(f"[FAIL] chain_hash mismatch at seq={rec['seq']}", file=sys.stderr)
            return False
        if pubkey_path is not None and not verify_sig(rec["chain_hash"], rec["vault_sig_b64"], pubkey_path):
            print(f"[FAIL] Invalid vault signature at seq={rec['seq']}", file=sys.stderr)
            return False
        expected_prev = rec["chain_hash"]
        expected_seq += 1

    print(f"[HSP-VAULT-VERIFY] VERIFIED OK ({len(lines)} sealed segments, head={expected_prev[:16]}...)")
    return True


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--ingest-dir", default="/var/log/hsp-vault/ingest")
    p.add_argument("--vault-dir", default="/var/lib/hsp-vault/chain")
    p.add_argument("--signing-key", default="/etc/hsp-vault/keys/vault-online-signing.key")
    p.add_argument("--pubkey", default="/etc/hsp-vault/keys/vault-online-signing.pub")
    p.add_argument("--tsa-url", default=os.environ.get("HSP_TSA_URL", ""))
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()

    if args.verify:
        pub = Path(args.pubkey) if args.pubkey else None
        ok = verify_ledger(Path(args.vault_dir), pub if (pub and pub.is_file()) else None)
        sys.exit(0 if ok else 2)

    seal_once(Path(args.ingest_dir), Path(args.vault_dir), Path(args.signing_key), args.tsa_url)


if __name__ == "__main__":
    main()
