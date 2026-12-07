#!/usr/bin/env python3
"""
Hardened Server Platform (HSP) — Incident Evidence Pack Freeze & Verifier
Produces an open-format, cryptographically sealed Cyber-Insurance / DFIR Incident Evidence Pack
from hsp-vault sealed segments, heartbeat gap analysis, and chain-of-custody records.
"""
import argparse
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def _load_sibling(filename: str):
    mod_path = Path(__file__).resolve().with_name(filename)
    spec = importlib.util.spec_from_file_location(mod_path.stem.replace("-", "_"), mod_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load sibling module {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


analyze_heartbeats = _load_sibling("hsp-vault-watchdog.py").analyze_heartbeats
verify_ledger = _load_sibling("hsp-vault-sealer.py").verify_ledger


ATTACK_RULES = [
    ("rm -rf /var/log", "TA0005 Defense Evasion", "T1070.002 Clear Linux System Logs", "CRITICAL"),
    ("auditctl -d", "TA0005 Defense Evasion", "T1562.001 Disable or Modify Tools (auditd)", "CRITICAL"),
    ("systemctl stop rsyslog", "TA0005 Defense Evasion", "T1562.001 Stop Telemetry Forwarding", "CRITICAL"),
    ("setenforce 0", "TA0005 Defense Evasion", "T1562.001 Weaken SELinux MAC", "CRITICAL"),
    ("hsp_sudoers", "TA0004 Privilege Escalation", "T1548.003 Sudoers Modification", "CRITICAL"),
    ("hsp_identity", "TA0003 Persistence", "T1098 Account Manipulation", "HIGH"),
    ("hsp_ssh_config", "TA0003 Persistence", "T1098.004 SSH Authorized Keys / Config", "HIGH"),
    ("failed password", "TA0006 Credential Access", "T1110 Brute Force", "HIGH"),
    ("invalid user", "TA0001 Initial Access", "T1078 Valid/Invalid Account Probe", "MEDIUM"),
    ("hsp_exec", "TA0002 Execution", "T1059 Command & Scripting Interpreter", "INFO"),
]


def parse_iso(ts: str) -> datetime:
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.fromisoformat(s)


def classify_event(msg: str) -> tuple[str, str, str] | None:
    low = msg.lower()
    for pat, tactic, tech, sev in ATTACK_RULES:
        if pat in low:
            return tactic, tech, sev
    return None


def freeze_pack(args):
    vault_dir = Path(args.vault_dir)
    seg_dir = vault_dir / "segments"
    anchors_dir = vault_dir / "anchors"
    out_dir = Path(args.out_dir) / f"{args.incident_id}-evidence-pack"
    logs_out = out_dir / "logs"
    logs_out.mkdir(parents=True, exist_ok=True)

    from_dt = parse_iso(args.from_utc) if args.from_utc else None
    to_dt = parse_iso(args.to_utc) if args.to_utc else None

    ledger_path = vault_dir / "chain-ledger.jsonl"
    if not ledger_path.is_file():
        print(f"[HSP-FREEZE] ERROR: Missing vault ledger at {ledger_path}", file=sys.stderr)
        sys.exit(1)

    shutil.copy2(ledger_path, out_dir / "chain-ledger.jsonl")
    custody_src = vault_dir / "chain-of-custody.jsonl"
    if custody_src.is_file():
        shutil.copy2(custody_src, out_dir / "chain-of-custody.jsonl")

    copied_segments = []
    timeline = []
    file_diffs = []
    host_hits: dict[str, dict] = {}

    for seg in sorted(seg_dir.glob("*.jsonl")):
        shutil.copy2(seg, logs_out / seg.name)
        copied_segments.append(logs_out / seg.name)
        tsr = anchors_dir / f"{seg.stem}.tsr"
        if tsr.is_file():
            shutil.copy2(tsr, logs_out / tsr.name)

        for ln in seg.read_text(encoding="utf-8", errors="replace").splitlines():
            if not ln.strip():
                continue
            try:
                rec = json.loads(ln)
            except Exception:
                continue
            receipt = rec.get("vault_receipt_utc", "")
            if receipt:
                try:
                    rdt = parse_iso(receipt)
                    if from_dt and rdt < from_dt:
                        continue
                    if to_dt and rdt > to_dt:
                        continue
                except Exception:
                    pass

            host = rec.get("host", "unknown")
            host_hits.setdefault(host, {"events": 0, "critical": 0, "high": 0, "suspicious_cmds": []})
            host_hits[host]["events"] += 1

            msg = rec.get("msg", "")
            matched = classify_event(msg)
            if matched:
                tactic, tech, sev = matched
                if sev in ("CRITICAL", "HIGH"):
                    host_hits[host][sev.lower()] += 1
                    host_hits[host]["suspicious_cmds"].append(msg[:200])
                    timeline.append({
                        "vault_receipt_utc": receipt,
                        "host": host,
                        "tactic": tactic,
                        "technique": tech,
                        "severity": sev,
                        "summary": msg[:280],
                    })
                if any(k in msg.lower() for k in ("hsp_identity", "hsp_sudoers", "hsp_ssh_config", "hsp_firewall", "aide")):
                    file_diffs.append({"vault_receipt_utc": receipt, "host": host, "detail": msg[:280]})

    hb_report = analyze_heartbeats(copied_segments, args.max_gap)
    (out_dir / "heartbeat-gaps.json").write_text(json.dumps(hb_report, indent=2), encoding="utf-8")

    # Build honest blast-radius matrix
    blast = {}
    all_hosts = set(host_hits.keys()) | set(hb_report["hosts"].keys())
    for h in sorted(all_hosts):
        h_info = host_hits.get(h, {"events": 0, "critical": 0, "high": 0})
        hb_info = hb_report["hosts"].get(h, {"telemetry_continuous": False, "silence_gaps": 0})
        if h_info["critical"] > 0:
            verdict = "COMPROMISED_OR_TAMPERED"
            basis = f"{h_info['critical']} critical tamper/evasion events captured in vault"
        elif h_info["high"] > 0 or not hb_info.get("telemetry_continuous", False):
            verdict = "SUSPECTED_OR_GAP"
            basis = "High-severity alerts or telemetry silence gap observed; full forensic review required"
        else:
            verdict = "VERIFIED_CONTINUOUS_NO_ALERT"
            basis = "Continuous signed heartbeats with 0 critical/high events in vault window (subject to coverage limits)"
        blast[h] = {
            "status": verdict,
            "basis": basis,
            "events_in_window": h_info["events"],
            "critical_events": h_info["critical"],
            "high_events": h_info["high"],
            "telemetry_continuous": hb_info.get("telemetry_continuous", False),
        }

    (out_dir / "timeline-attck.json").write_text(json.dumps(timeline, indent=2), encoding="utf-8")
    (out_dir / "blast-radius-matrix.json").write_text(json.dumps(blast, indent=2), encoding="utf-8")
    (out_dir / "file-and-persistence-diff.json").write_text(json.dumps(file_diffs, indent=2), encoding="utf-8")

    # Exfiltration & network flows (explicitly honest when v1.1 Zeek tap isn't attached)
    if args.zeek_flows and Path(args.zeek_flows).is_file():
        exfil = json.loads(Path(args.zeek_flows).read_text(encoding="utf-8"))
    else:
        exfil = {
            "status": "NOT_AVAILABLE_IN_V1",
            "note": "Passive out-of-band Zeek flow tap (v1.1) was not supplied; outbound exfiltration volume cannot be asserted from host logs alone.",
        }
    (out_dir / "exfil-and-flows.json").write_text(json.dumps(exfil, indent=2), encoding="utf-8")

    rpo_rto = {
        "incident_id": args.incident_id,
        "window_from_utc": args.from_utc or "genesis",
        "window_to_utc": args.to_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "last_clean_backup_ref": args.last_clean_backup or "RECORD_FROM_RESTIC_SNAPSHOTS",
        "measured_rto_minutes": args.rto_minutes,
        "measured_rpo_hours": args.rpo_hours,
    }
    (out_dir / "rpo-rto-ledger.json").write_text(json.dumps(rpo_rto, indent=2), encoding="utf-8")

    if args.oscap_report and Path(args.oscap_report).is_file():
        shutil.copy2(args.oscap_report, out_dir / "post-rebuild-oscap.html")

    coverage_md = f"""# Incident Evidence Pack Coverage & Explicit Limits ({args.incident_id})

- **Generated (Vault UTC):** {datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
- **Custodians Authorizing Freeze:** `{args.custodian_a}` + `{args.custodian_b}`
- **Covered Hosts in Vault:** {', '.join(sorted(all_hosts)) or 'none'}
- **Coverage & Forensic Limits:**
  1. Telemetry proves only what occurred **after** `auditd -e 2` and mTLS `rsyslog` forwarding were active.
  2. Any silence gap in `heartbeat-gaps.json` marks a window where host telemetry was disrupted; absence of logs during a gap is **not** proof of benign activity.
  3. Unless out-of-band flow capture (`exfil-and-flows.json`) is attached, exact exfiltration byte counts cannot be claimed.
  4. Technical evidence is provided for independent forensic and insurer review; HSP makes no guarantee of claim payout.
"""
    (out_dir / "coverage-and-limits.md").write_text(coverage_md, encoding="utf-8")

    pack_meta = {
        "product": "Hardened Server Platform (HSP) Flight Recorder",
        "incident_id": args.incident_id,
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "custodian_a": args.custodian_a,
        "custodian_b": args.custodian_b,
        "segments_sealed": len(copied_segments),
        "timeline_events": len(timeline),
        "heartbeat_anomalies": len(hb_report["anomalies"]),
    }
    (out_dir / "evidence-pack.json").write_text(json.dumps(pack_meta, indent=2), encoding="utf-8")

    # Compute SHA256SUMS across entire evidence pack
    sums = []
    for f in sorted(out_dir.rglob("*")):
        if f.is_file() and f.name not in ("SHA256SUMS", "SHA256SUMS.asc"):
            rel = f.relative_to(out_dir).as_posix()
            digest = hashlib.sha256(f.read_bytes()).hexdigest()
            sums.append(f"{digest}  {rel}")
    sums_path = out_dir / "SHA256SUMS"
    sums_path.write_text("\n".join(sums) + "\n", encoding="utf-8")

    key_path = Path(args.signing_key)
    if key_path.is_file():
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(key_path), "-out", str(out_dir / "SHA256SUMS.asc"), str(sums_path)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            print(f"[HSP-FREEZE] WARNING: OpenSSL signing failed: {proc.stderr}", file=sys.stderr)

    print(f"[HSP-FREEZE] Evidence Pack sealed at: {out_dir}")


def verify_pack(pack_dir: Path, pubkey_path: Path | None):
    sums_path = pack_dir / "SHA256SUMS"
    if not sums_path.is_file():
        print(f"[FAIL] Missing SHA256SUMS in {pack_dir}", file=sys.stderr)
        sys.exit(2)

    for ln in sums_path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        exp_hash, rel = ln.split("  ", 1)
        fp = pack_dir / rel
        if not fp.is_file():
            print(f"[FAIL] Missing file listed in SHA256SUMS: {rel}", file=sys.stderr)
            sys.exit(2)
        actual = hashlib.sha256(fp.read_bytes()).hexdigest()
        if actual != exp_hash:
            print(f"[FAIL] TAMPER DETECTED in {rel}: expected {exp_hash}, got {actual}", file=sys.stderr)
            sys.exit(2)

    sig_path = pack_dir / "SHA256SUMS.asc"
    if pubkey_path and pubkey_path.is_file() and sig_path.is_file():
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(pubkey_path), "-signature", str(sig_path), str(sums_path)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            print(f"[FAIL] Invalid SHA256SUMS signature: {proc.stderr}", file=sys.stderr)
            sys.exit(2)

    # Verify embedded hash-chain ledger against copied segments
    if not verify_ledger(
        type("PackView", (), {"__truediv__": lambda self, k: (pack_dir / "logs") if k == "segments" else (pack_dir / k)})(),
        pubkey_path if (pubkey_path and pubkey_path.is_file()) else None,
    ):
        sys.exit(2)

    print(f"[HSP-VERIFY-PACK] VERIFIED OK: {pack_dir}")


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)

    fz = sub.add_parser("freeze")
    fz.add_argument("--incident-id", required=True)
    fz.add_argument("--custodian-a", required=True)
    fz.add_argument("--custodian-b", required=True)
    fz.add_argument("--reason", default="Incident Freeze")
    fz.add_argument("--from-utc", default="")
    fz.add_argument("--to-utc", default="")
    fz.add_argument("--vault-dir", default="/var/lib/hsp-vault/chain")
    fz.add_argument("--out-dir", default="/var/lib/hsp-vault/exports")
    fz.add_argument("--signing-key", default="/etc/hsp-vault/keys/vault-online-signing.key")
    fz.add_argument("--zeek-flows", default="")
    fz.add_argument("--oscap-report", default="")
    fz.add_argument("--last-clean-backup", default="")
    fz.add_argument("--rto-minutes", type=int, default=0)
    fz.add_argument("--rpo-hours", type=int, default=24)
    fz.add_argument("--max-gap", type=int, default=90)

    vf = sub.add_parser("verify")
    vf.add_argument("--pack", required=True)
    vf.add_argument("--pubkey", default="/etc/hsp-vault/keys/vault-online-signing.pub")

    args = p.parse_args()
    if args.cmd == "freeze":
        freeze_pack(args)
    else:
        pub = Path(args.pubkey) if args.pubkey else None
        verify_pack(Path(args.pack), pub)


if __name__ == "__main__":
    main()
