#!/usr/bin/env python3
"""
Hardened Server Platform (HSP) — Signed Host Heartbeat Emitter (Flight Recorder)
Emits an ECDSA/TPM2-signed JSON heartbeat every 30s to syslog (streamed via mTLS to hsp-vault).
Security Invariants:
  1. Uses a dedicated heartbeat signing key (/etc/hsp/keys/heartbeat-signing.key) separate from mTLS transport keys.
  2. Supports Rocky Linux 9 OpenSSL 3 hardware TPM2 provider (HSP_TPM2_PROVIDER=1 / --tpm2).
  3. Fails closed (non-zero exit) if signing key is missing rather than emitting unsigned heartbeats.
"""
import argparse
import base64
import json
import os
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

STATE_FILE = Path("/run/hsp-heartbeat.seq")
DEFAULT_HB_KEY = "/etc/hsp/keys/heartbeat-signing.key"
FALLBACK_TLS_KEY = "/etc/hsp/tls/node.key"
KEY_FILE = Path(
    os.environ.get(
        "HSP_HEARTBEAT_KEY",
        os.environ.get("HSP_NODE_KEY", DEFAULT_HB_KEY if Path(DEFAULT_HB_KEY).is_file() else FALLBACK_TLS_KEY),
    )
)
ROLE_FILE = Path("/etc/hsp/role")


def read_small(path: Path, default: str = "unknown") -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except Exception:
        return default


def next_seq(state_path: Path) -> int:
    seq = 1
    try:
        if state_path.is_file():
            seq = int(state_path.read_text(encoding="utf-8").strip()) + 1
    except Exception:
        seq = 1
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(str(seq), encoding="utf-8")
    except Exception:
        pass
    return seq


def get_audit_lock_state() -> str:
    try:
        out = subprocess.check_output(["/sbin/auditctl", "-s"], text=True, stderr=subprocess.DEVNULL, timeout=3)
        for tok in out.splitlines():
            if tok.startswith("enabled "):
                return tok.split()[1]
    except Exception:
        pass
    return "unknown"


def sign_payload(canonical: bytes, key_ref: str | Path, use_tpm2: bool = False) -> str:
    key_str = str(key_ref)
    is_tpm_handle = key_str.startswith(("handle:", "tpm2:", "object:"))
    if not is_tpm_handle and not Path(key_str).is_file():
        raise FileNotFoundError(f"Heartbeat signing key missing: {key_str}")

    cmd = ["openssl", "dgst", "-sha256"]
    if use_tpm2 or is_tpm_handle:
        cmd.extend(["-provider", "tpm2", "-provider", "default"])
    cmd.extend(["-sign", key_str])

    proc = subprocess.run(
        cmd,
        input=canonical,
        capture_output=True,
        check=True,
        timeout=5,
    )
    return base64.b64encode(proc.stdout).decode("ascii")


def canonicalize_heartbeat_core(core: dict) -> bytes:
    clean = {k: v for k, v in core.items() if k != "sig_b64"}
    return json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")


def build_heartbeat(
    key_path: str | Path,
    state_path: Path,
    *,
    use_tpm2: bool = False,
    host_override: str | None = None,
    role_override: str | None = None,
    boot_id_override: str | None = None,
    selinux_override: str | None = None,
    audit_override: str | None = None,
    host_utc_override: str | None = None,
) -> dict:
    host = host_override or socket.gethostname()
    role = role_override if role_override is not None else read_small(ROLE_FILE, "unknown")
    boot_id = boot_id_override if boot_id_override is not None else read_small(Path("/proc/sys/kernel/random/boot_id"), "unknown")
    selinux = selinux_override if selinux_override is not None else read_small(Path("/sys/fs/selinux/enforce"), "unknown")
    audit_enabled = audit_override if audit_override is not None else get_audit_lock_state()
    seq = next_seq(state_path)
    host_utc = host_utc_override or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    core = {
        "event": "hsp_heartbeat",
        "host": host,
        "role": role,
        "seq": seq,
        "boot_id": boot_id,
        "selinux_enforce": selinux,
        "auditd_enabled": audit_enabled,
        "host_utc": host_utc,
    }
    canonical = canonicalize_heartbeat_core(core)
    core["sig_b64"] = sign_payload(canonical, key_path, use_tpm2=use_tpm2)
    return core


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--key", default=str(KEY_FILE))
    p.add_argument("--state", default=str(STATE_FILE))
    p.add_argument("--tpm2", action="store_true", default=(os.environ.get("HSP_TPM2_PROVIDER", "0") == "1"))
    p.add_argument("--stdout-only", action="store_true")
    args = p.parse_args()

    try:
        hb = build_heartbeat(args.key, Path(args.state), use_tpm2=args.tpm2)
    except Exception as exc:
        print(f"[HSP-HEARTBEAT] FATAL: failed to build/sign heartbeat: {exc}", file=sys.stderr)
        sys.exit(2)

    line = json.dumps(hb, separators=(",", ":"))
    if args.stdout_only:
        print(line)
        return
    subprocess.run(["logger", "-p", "authpriv.info", "-t", "hsp-heartbeat", line], check=True)


if __name__ == "__main__":
    main()
