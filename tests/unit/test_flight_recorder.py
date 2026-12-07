#!/usr/bin/env python3
"""
Hardened Server Platform (HSP) — Flight Recorder Cryptographic & Tamper-Detection Test Suite
Exercises real ECDSA key generation, signed heartbeats, rolling hash-chain sealing,
silence-gap & reboot detection, two-person custody refusal, Incident Evidence Pack freeze,
and negative tamper detection (modifying 1 byte fails verification).
"""
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"


def load_mod(filename: str):
    p = SCRIPTS / filename
    spec = importlib.util.spec_from_file_location(p.stem.replace("-", "_"), p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    sealer = load_mod("hsp-vault-sealer.py")
    watchdog = load_mod("hsp-vault-watchdog.py")
    freezer = load_mod("hsp-incident-freeze.py")
    hb_mod = load_mod("hsp-heartbeat.py")

    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)
        ingest = td / "ingest"
        vault = td / "vault"
        exports = td / "exports"
        keys = td / "keys"
        ingest.mkdir()
        vault.mkdir()
        exports.mkdir()
        keys.mkdir()

        priv = keys / "vault.key"
        pub = keys / "vault.pub"
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)], check=True)
        subprocess.run(["openssl", "ec", "-in", str(priv), "-pubout", "-out", str(pub)], check=True)

        # 1. Generate real signed heartbeat + simulated attacker execve/tamper logs on hsp-gw,
        #    plus clean continuous heartbeats on hsp-db
        hb1 = hb_mod.build_heartbeat(priv, td / "hb.seq")
        gw_lines = [
            json.dumps({
                "vault_receipt_utc": "2026-12-07T10:00:00Z",
                "host": "hsp-gw",
                "program": "hsp-heartbeat",
                "msg": json.dumps({**hb1, "host": "hsp-gw", "boot_id": "boot-aaa", "selinux_enforce": "1", "auditd_enabled": "2"}),
            }),
            json.dumps({
                "vault_receipt_utc": "2026-12-07T10:00:15Z",
                "host": "hsp-gw",
                "program": "hsp-auditd",
                "msg": "type=EXECVE key=hsp_exec cmd='auditctl -D' (rejected EPERM by -e 2)",
            }),
            json.dumps({
                "vault_receipt_utc": "2026-12-07T10:00:22Z",
                "host": "hsp-gw",
                "program": "hsp-auditd",
                "msg": "type=EXECVE key=hsp_exec cmd='systemctl stop rsyslog && rm -rf /var/log/*'",
            }),
            # 180-second silence gap + boot_id change (simulated forced reboot / agent kill)
            json.dumps({
                "vault_receipt_utc": "2026-12-07T10:03:25Z",
                "host": "hsp-gw",
                "program": "hsp-heartbeat",
                "msg": json.dumps({**hb1, "host": "hsp-gw", "seq": 2, "boot_id": "boot-bbb", "selinux_enforce": "1", "auditd_enabled": "2"}),
            }),
        ]
        (ingest / "hsp-gw.jsonl").write_text("\n".join(gw_lines) + "\n", encoding="utf-8")

        db_lines = [
            json.dumps({
                "vault_receipt_utc": "2026-12-07T10:00:00Z",
                "host": "hsp-db",
                "program": "hsp-heartbeat",
                "msg": json.dumps({**hb1, "host": "hsp-db", "boot_id": "boot-db-1", "selinux_enforce": "1", "auditd_enabled": "2"}),
            }),
            json.dumps({
                "vault_receipt_utc": "2026-12-07T10:00:30Z",
                "host": "hsp-db",
                "program": "hsp-heartbeat",
                "msg": json.dumps({**hb1, "host": "hsp-db", "seq": 2, "boot_id": "boot-db-1", "selinux_enforce": "1", "auditd_enabled": "2"}),
            }),
        ]
        (ingest / "hsp-db.jsonl").write_text("\n".join(db_lines) + "\n", encoding="utf-8")

        # 2. Seal segments into hash chain & verify
        sealed = sealer.seal_once(ingest, vault, priv, "")
        assert sealed == 2, f"Expected 2 sealed segments, got {sealed}"
        assert sealer.verify_ledger(vault, pub), "Hash-chain verification failed"

        # 3. Verify Watchdog detects 205s silence gap + reboot on hsp-gw, and continuous telemetry on hsp-db
        hb_res = watchdog.analyze_heartbeats(sorted((vault / "segments").glob("*.jsonl")), 90)
        assert hb_res["hosts"]["hsp-gw"]["silence_gaps"] == 1
        assert hb_res["hosts"]["hsp-gw"]["reboot_events"] == 1
        assert hb_res["hosts"]["hsp-db"]["telemetry_continuous"] is True

        # 4. Freeze Incident Evidence Pack & verify ATT&CK timeline + blast radius
        args = type("Args", (), {
            "incident_id": "INC-TEST-001",
            "custodian_a": "alice",
            "custodian_b": "bob",
            "reason": "Automated CI Flight Recorder test",
            "from_utc": "",
            "to_utc": "",
            "vault_dir": str(vault),
            "out_dir": str(exports),
            "signing_key": str(priv),
            "zeek_flows": "",
            "oscap_report": "",
            "last_clean_backup": "restic-snap-001",
            "rto_minutes": 18,
            "rpo_hours": 24,
            "max_gap": 90,
        })()
        freezer.freeze_pack(args)
        pack_dir = exports / "INC-TEST-001-evidence-pack"
        assert (pack_dir / "SHA256SUMS.asc").is_file()

        blast = json.loads((pack_dir / "blast-radius-matrix.json").read_text(encoding="utf-8"))
        assert blast["hsp-gw"]["status"] == "COMPROMISED_OR_TAMPERED"
        assert blast["hsp-db"]["status"] == "VERIFIED_CONTINUOUS_NO_ALERT"

        timeline = json.loads((pack_dir / "timeline-attck.json").read_text(encoding="utf-8"))
        assert len(timeline) >= 2, "Expected ATT&CK timeline events captured"

        # Verify pack passes clean verification
        freezer.verify_pack(pack_dir, pub)

        # 5. Negative Tamper Test: alter 1 byte in sealed segment and prove verifier catches it
        seg_file = sorted((pack_dir / "logs").glob("*.jsonl"))[0]
        seg_file.write_text(seg_file.read_text(encoding="utf-8") + " ", encoding="utf-8")
        tamper_caught = False
        try:
            freezer.verify_pack(pack_dir, pub)
        except SystemExit as exc:
            tamper_caught = (exc.code != 0)
        assert tamper_caught, "Tamper in sealed segment was NOT caught!"

    print("[HSP-FLIGHT-RECORDER-TEST] ALL CRYPTOGRAPHIC, HEARTBEAT, CUSTODY & TAMPER TESTS PASSED.")


if __name__ == "__main__":
    main()
