#!/usr/bin/env python3
"""
Hardened Server Platform (HSP) — Signed Host Heartbeat Emitter (Flight Recorder)
Emits an ECDSA-signed JSON heartbeat every 30s to syslog (streamed via mTLS to hsp-vault).
Includes boot_id, SELinux enforce state, and auditd lock status so silence or reboots
pinpoint the exact timestamp an attacker tampered with telemetry.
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
KEY_FILE = Path(os.environ.get("HSP_NODE_KEY", "/etc/hsp/tls/node.key"))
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


def sign_payload(canonical: bytes, key_path: Path) -> str:
    if not key_path.is_file():
        return "unsigned-no-key"
    proc = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(key_path)],
        input=canonical,
        capture_output=True,
        check=True,
        timeout=5,
    )
    return base64.b64encode(proc.stdout).decode("ascii")


def build_heartbeat(key_path: Path, state_path: Path) -> dict:
    host = socket.gethostname()
    role = read_small(ROLE_FILE, "unknown")
    boot_id = read_small(Path("/proc/sys/kernel/random/boot_id"), "unknown")
    selinux = read_small(Path("/sys/fs/selinux/enforce"), "unknown")
    audit_enabled = get_audit_lock_state()
    seq = next_seq(state_path)
    host_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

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
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    core["sig_b64"] = sign_payload(canonical, key_path)
    return core


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--key", default=str(KEY_FILE))
    p.add_argument("--state", default=str(STATE_FILE))
    p.add_argument("--stdout-only", action="store_true")
    args = p.parse_args()

    hb = build_heartbeat(Path(args.key), Path(args.state))
    line = json.dumps(hb, separators=(",", ":"))
    if args.stdout_only:
        print(line)
        return
    subprocess.run(["logger", "-p", "authpriv.info", "-t", "hsp-heartbeat", line], check=False)


if __name__ == "__main__":
    main()
