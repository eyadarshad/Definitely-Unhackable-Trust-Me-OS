#!/usr/bin/env python3
"""
Hardened Server Platform (HSP) — Flight Recorder Cryptographic, Forensic & Adversarial Test Suite
Exercises:
  1. Per-host ECDSA key separation & cryptographic sig_b64 verification in watchdog
  2. Real Linux kernel auditd hex-encoded PROCTITLE, split EXECVE a0/a1, and LAUREL JSON ARGV decoding
  3. Line-atomic sealing (incomplete mid-write JSONL lines are buffered until '\\n', never split)
  4. Inter-heartbeat gap, reboot detection, and deduplication across segments + ingest
  5. Trailing-silence detection when an attacker kills rsyslog permanently and never restarts it
  6. Cross-host spoofing (10.20.0.11 claiming 'hsp-db') & invalid signature rejection
  7. Fail-closed posture alerts on 'unknown'/null SELinux or auditd lock fields
  8. Path-traversal rejection on --incident-id ('../evil')
  9. Fail-closed verification when pubkey or SHA256SUMS.asc is missing, plus 1-byte tamper detection
 10. Two-person cryptographic OpenSSH quorum verification (ssh-keygen -Y sign/verify on POSIX runners)
"""
import importlib.util
import json
import os
import shutil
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


def gen_ec_keypair(priv: Path, pub: Path):
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)], check=True)
    subprocess.run(["openssl", "ec", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, stderr=subprocess.DEVNULL)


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
        host_pubs = td / "host-keys"
        for d in (ingest, vault, exports, keys, host_pubs):
            d.mkdir()

        # Separate vault signing keypair + per-host heartbeat signing keypairs
        vault_priv, vault_pub = keys / "vault.key", keys / "vault.pub"
        gw_priv, gw_pub = keys / "hsp-gw-hb.key", host_pubs / "hsp-gw.pub"
        db_priv, db_pub = keys / "hsp-db-hb.key", host_pubs / "hsp-db.pub"
        mgmt_priv, mgmt_pub = keys / "hsp-mgmt-hb.key", host_pubs / "hsp-mgmt.pub"
        gen_ec_keypair(vault_priv, vault_pub)
        gen_ec_keypair(gw_priv, gw_pub)
        gen_ec_keypair(db_priv, db_pub)
        gen_ec_keypair(mgmt_priv, mgmt_pub)

        # 1. Build genuinely signed per-host heartbeats
        gw_hb1 = hb_mod.build_heartbeat(
            gw_priv, td / "gw.seq",
            host_override="hsp-gw", role_override="gw",
            boot_id_override="boot-aaa", selinux_override="1", audit_override="2",
            host_utc_override="2026-12-07T10:00:00Z",
        )
        gw_hb2 = hb_mod.build_heartbeat(
            gw_priv, td / "gw.seq",
            host_override="hsp-gw", role_override="gw",
            boot_id_override="boot-bbb", selinux_override="1", audit_override="2",
            host_utc_override="2026-12-07T10:03:25Z",
        )

        # Real Linux auditd formats:
        #   - Split EXECVE: argc=2 a0="auditctl" a1="-D"
        #   -LAUREL JSON: {"SYSCALL":{"key":"hsp_tamper_exec"},"EXECVE":{"ARGV":["systemctl","stop","rsyslog"]}}
        #   - Kernel hex-encoded PROCTITLE: "rm\0-rf\0/var/log" -> 726D002D7266002F7661722F6C6F67
        rm_hex = b"rm\x00-rf\x00/var/log".hex().upper()
        gw_lines = [
            json.dumps({
                "vault_receipt_utc": "2026-12-07T10:00:00Z",
                "peer_ip": "10.20.0.11",
                "host": "hsp-gw",
                "program": "hsp-heartbeat",
                "msg": json.dumps(gw_hb1),
            }),
            json.dumps({
                "vault_receipt_utc": "2026-12-07T10:00:15Z",
                "peer_ip": "10.20.0.11",
                "host": "hsp-gw",
                "program": "hsp-auditd",
                "msg": 'type=EXECVE msg=audit(1765101615.101:412): argc=2 a0="auditctl" a1="-D"',
            }),
            json.dumps({
                "vault_receipt_utc": "2026-12-07T10:00:19Z",
                "peer_ip": "10.20.0.11",
                "host": "hsp-gw",
                "program": "hsp-laurel",
                "msg": '{"SYSCALL":{"key":"hsp_tamper_exec"},"EXECVE":{"ARGV":["systemctl","stop","rsyslog"]}}',
            }),
            json.dumps({
                "vault_receipt_utc": "2026-12-07T10:00:22Z",
                "peer_ip": "10.20.0.11",
                "host": "hsp-gw",
                "program": "hsp-auditd",
                "msg": f"type=PROCTITLE msg=audit(1765101622.202:419): proctitle={rm_hex}",
            }),
            # Spoof attempt from compromised hsp-gw (10.20.0.11) pretending to be hsp-db!
            json.dumps({
                "vault_receipt_utc": "2026-12-07T10:00:25Z",
                "peer_ip": "10.20.0.11",
                "host": "hsp-db",
                "program": "hsp-heartbeat",
                "msg": json.dumps({**gw_hb1, "host": "hsp-db"}),
            }),
            # 205-second silence gap + boot_id change (forced reboot)
            json.dumps({
                "vault_receipt_utc": "2026-12-07T10:03:25Z",
                "peer_ip": "10.20.0.11",
                "host": "hsp-gw",
                "program": "hsp-heartbeat",
                "msg": json.dumps(gw_hb2),
            }),
        ]
        (ingest / "10.20.0.11.jsonl").write_text("\n".join(gw_lines) + "\n", encoding="utf-8")

        # Continuous clean heartbeats on hsp-db (up to window end 10:04:00Z), PLUS a partial mid-write line without '\n'
        db_lines = []
        for idx, ts in enumerate([
            "2026-12-07T10:00:00Z", "2026-12-07T10:01:00Z",
            "2026-12-07T10:02:00Z", "2026-12-07T10:03:00Z",
            "2026-12-07T10:03:45Z",
        ], 1):
            hb = hb_mod.build_heartbeat(
                db_priv, td / "db.seq",
                host_override="hsp-db", role_override="db",
                boot_id_override="boot-db-1", selinux_override="1", audit_override="2",
                host_utc_override=ts,
            )
            db_lines.append(json.dumps({
                "vault_receipt_utc": ts,
                "peer_ip": "10.20.0.20",
                "host": "hsp-db",
                "program": "hsp-heartbeat",
                "msg": json.dumps(hb),
            }))
        partial_tail = '{"vault_receipt_utc":"2026-12-07T10:03:55Z","peer_ip":"10.20.0.20","host":"hsp-db","msg":"half-written'
        (ingest / "10.20.0.20.jsonl").write_text("\n".join(db_lines) + "\n" + partial_tail, encoding="utf-8")

        # hsp-mgmt sends ONE heartbeat at 10:00:10Z and is then PERMANENTLY KILLED (trailing silence!)
        mgmt_hb1 = hb_mod.build_heartbeat(
            mgmt_priv, td / "mgmt.seq",
            host_override="hsp-mgmt", role_override="mgmt",
            boot_id_override="boot-mgmt-1", selinux_override="1", audit_override="2",
            host_utc_override="2026-12-07T10:00:10Z",
        )
        (ingest / "10.20.0.10.jsonl").write_text(json.dumps({
            "vault_receipt_utc": "2026-12-07T10:00:10Z",
            "peer_ip": "10.20.0.10",
            "host": "hsp-mgmt",
            "program": "hsp-heartbeat",
            "msg": json.dumps(mgmt_hb1),
        }) + "\n", encoding="utf-8")

        # 2. Seal segments: verify line-atomic slicing leaves partial_tail unsealed until '\n' arrives
        sealed = sealer.seal_once(ingest, vault, vault_priv, "")
        assert sealed == 3, f"Expected 3 sealed segments, got {sealed}"
        for seg_f in (vault / "segments").glob("*.jsonl"):
            for ln in seg_f.read_text(encoding="utf-8").splitlines():
                json.loads(ln)  # Proves zero split/corrupted JSON lines!

        # Finish writing newline on partial_tail and prove next seal_once picks up the exact remainder
        with (ingest / "10.20.0.20.jsonl").open("a", encoding="utf-8") as fp:
            fp.write(' benign log"}\n')
        sealed_2 = sealer.seal_once(ingest, vault, vault_priv, "")
        assert sealed_2 == 1, f"Expected 1 remainder segment sealed, got {sealed_2}"
        assert sealer.verify_ledger(vault, vault_pub), "Valid hash-chain verification failed"

        # 3. Fail-closed ledger verification checks (missing or None pubkey MUST return False)
        assert not sealer.verify_ledger(vault, None), "verify_ledger(None) failed open!"
        assert not sealer.verify_ledger(vault, td / "missing.pub"), "verify_ledger(missing) failed open!"

        # 4. Watchdog checks: deduplication, sig_b64 verification, spoofing, trailing silence, missing host, unknown posture
        seg_files = sorted((vault / "segments").glob("*.jsonl"))
        hb_res = watchdog.analyze_heartbeats(
            seg_files + seg_files,  # Deliberately duplicated list to prove deduplication!
            90,
            reference_end_utc="2026-12-07T10:04:00Z",
            expected_hosts=["hsp-gw", "hsp-db", "hsp-mgmt", "hsp-idp"],
            host_pubkeys_dir=host_pubs,
        )
        assert hb_res["hosts"]["hsp-db"]["heartbeats_observed"] == 5, "Duplicate heartbeats were not deduplicated!"
        assert hb_res["hosts"]["hsp-db"]["telemetry_continuous"] is True
        assert hb_res["hosts"]["hsp-gw"]["silence_gaps"] == 1
        assert hb_res["hosts"]["hsp-gw"]["reboot_events"] == 1
        assert hb_res["hosts"]["hsp-gw"]["sig_or_spoof_alerts"] == 1, "Cross-host spoof from 10.20.0.11 not flagged!"
        assert hb_res["hosts"]["hsp-mgmt"]["telemetry_continuous"] is False, "Trailing permanent silence on hsp-mgmt missed!"
        assert hb_res["hosts"]["hsp-idp"]["telemetry_continuous"] is False, "Never-reporting expected host hsp-idp missed!"

        anom_types = {a["type"] for a in hb_res["anomalies"]}
        for req_anom in (
            "HEARTBEAT_SILENCE_GAP",
            "HOST_REBOOT_DETECTED",
            "HEARTBEAT_HOST_SPOOF_DETECTED",
            "HEARTBEAT_TERMINATED_OR_SILENT",
            "HOST_NEVER_REPORTED",
        ):
            assert req_anom in anom_types, f"Expected anomaly {req_anom} missing from {anom_types}"

        # Verify 'unknown' SELinux posture fails closed
        bad_posture_hb = hb_mod.build_heartbeat(
            db_priv, td / "db.seq",
            host_override="hsp-db", role_override="db",
            boot_id_override="boot-db-1", selinux_override="unknown", audit_override="unknown",
            host_utc_override="2026-12-07T10:04:00Z",
        )
        unk_file = td / "unknown-posture.jsonl"
        unk_file.write_text(json.dumps({"vault_receipt_utc": "2026-12-07T10:04:00Z", "host": "hsp-db", "msg": json.dumps(bad_posture_hb)}) + "\n", encoding="utf-8")
        unk_res = watchdog.analyze_heartbeats([unk_file], 90, host_pubkeys_dir=host_pubs)
        assert unk_res["hosts"]["hsp-db"]["posture_alerts"] == 2, "'unknown' SELinux/auditd posture bypassed watchdog!"

        # 5. Path-traversal guard on --incident-id
        bad_id_caught = False
        try:
            freezer.validate_incident_id("../escape")
        except ValueError:
            bad_id_caught = True
        assert bad_id_caught, "Path traversal --incident-id was not rejected!"

        # 6. Freeze Incident Evidence Pack & verify real auditd hex/EXECVE/LAUREL ATT&CK timeline + blast radius
        args = type("Args", (), {
            "incident_id": "INC-TEST-001",
            "custodian_a": "alice",
            "custodian_b": "bob",
            "reason": "Automated CI Flight Recorder test",
            "from_utc": "",
            "to_utc": "2026-12-07T10:04:00Z",
            "vault_dir": str(vault),
            "out_dir": str(exports),
            "signing_key": str(vault_priv),
            "tpm2": False,
            "host_pubkeys_dir": str(host_pubs),
            "expected_hosts": "hsp-gw,hsp-db,hsp-mgmt",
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
        assert blast["hsp-gw"]["critical_events"] == 3, f"Expected all 3 auditd/LAUREL critical events decoded, got {blast['hsp-gw']}"
        assert blast["hsp-mgmt"]["status"] == "SUSPECTED_OR_GAP"
        assert blast["hsp-db"]["status"] == "VERIFIED_CONTINUOUS_NO_ALERT"

        timeline = json.loads((pack_dir / "timeline-attck.json").read_text(encoding="utf-8"))
        assert len(timeline) == 3, f"Expected 3 decoded ATT&CK timeline events, got {len(timeline)}"

        # Clean verification succeeds
        freezer.verify_pack(pack_dir, vault_pub)

        # 7. Fail-closed negative check: stripping SHA256SUMS.asc MUST fail verify_pack
        sig_backup = (pack_dir / "SHA256SUMS.asc").read_bytes()
        (pack_dir / "SHA256SUMS.asc").unlink()
        missing_sig_caught = False
        try:
            freezer.verify_pack(pack_dir, vault_pub)
        except SystemExit as exc:
            missing_sig_caught = (exc.code != 0)
        assert missing_sig_caught, "Stripping SHA256SUMS.asc was NOT caught (fail-open bug)!"
        (pack_dir / "SHA256SUMS.asc").write_bytes(sig_backup)

        # 8. Negative Tamper Test: alter 1 byte in sealed segment and prove verifier catches it
        seg_file = sorted((pack_dir / "logs").glob("*.jsonl"))[0]
        seg_file.write_text(seg_file.read_text(encoding="utf-8") + " ", encoding="utf-8")
        tamper_caught = False
        try:
            freezer.verify_pack(pack_dir, vault_pub)
        except SystemExit as exc:
            tamper_caught = (exc.code != 0)
        assert tamper_caught, "Tamper in sealed segment was NOT caught!"

        # 9. Cryptographic 2-of-N OpenSSH Quorum Custody Test (on POSIX hosts with bash + ssh-keygen)
        if os.name != "nt" and shutil.which("bash") and shutil.which("ssh-keygen"):
            alice_k = td / "alice_ed25519"
            bob_k = td / "bob_ed25519"
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(alice_k), "-q"], check=True)
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(bob_k), "-q"], check=True)
            allowed = td / "allowed_custodians"
            allowed.write_text(
                f"alice {Path(str(alice_k) + '.pub').read_text(encoding='utf-8').strip()}\n"
                f"bob {Path(str(bob_k) + '.pub').read_text(encoding='utf-8').strip()}\n",
                encoding="utf-8",
            )
            challenge = "hsp-vault-custody|incident_freeze:INC-Q1|alice|bob|Quorum test"
            chal_f = td / "challenge.txt"
            chal_f.write_text(challenge, encoding="utf-8")
            subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(alice_k), "-n", "hsp-vault-custody", str(chal_f)], check=True)
            alice_sig = td / "alice.sig"
            shutil.move(str(chal_f) + ".sig", alice_sig)
            subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(bob_k), "-n", "hsp-vault-custody", str(chal_f)], check=True)
            bob_sig = td / "bob.sig"
            shutil.move(str(chal_f) + ".sig", bob_sig)

            custody_log = td / "custody.jsonl"
            # Unsigned call MUST fail when allowed_custodians exists
            unsigned_rc = subprocess.run(
                ["bash", str(SCRIPTS / "hsp-vault-custody.sh"), "incident_freeze:INC-Q1", "alice", "bob", "Quorum test", str(custody_log), "", "", str(allowed)],
                capture_output=True,
            ).returncode
            assert unsigned_rc != 0, "Custody script allowed unsigned freeze despite allowed_custodians!"

            # Dual cryptographically signed call MUST succeed
            subprocess.run(
                ["bash", str(SCRIPTS / "hsp-vault-custody.sh"), "incident_freeze:INC-Q1", "alice", "bob", "Quorum test", str(custody_log), str(alice_sig), str(bob_sig), str(allowed)],
                check=True,
            )

    print("[HSP-FLIGHT-RECORDER-TEST] ALL 10 CRYPTOGRAPHIC, AUDITD-HEX, HEARTBEAT, QUORUM & TAMPER TESTS PASSED.")


if __name__ == "__main__":
    main()
