#!/usr/bin/env python3
"""
Hardened Server Platform (HSP) — Incident Evidence Pack Freeze & Verifier
Produces an open-format, cryptographically sealed Cyber-Insurance / DFIR Incident Evidence Pack
from hsp-vault sealed segments, heartbeat gap analysis, and chain-of-custody records.

Hardened Security & Forensic Capabilities:
  1. Real Linux auditd & LAUREL Decoder: Automatically decodes hex-encoded kernel PROCTITLE
     fields (e.g. proctitle=726D002D7266002F7661722F6C6F67 -> 'rm -rf /var/log'), reconstructs
     split EXECVE a0/a1/a2 records (quoted & hex-encoded), and parses LAUREL EXECVE.ARGV arrays.
  2. Strict Path-Traversal Guard: Validates --incident-id against ^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$.
  3. Trailing-Silence & Spoof Detection: Passes reference_end_utc and host_pubkeys_dir to watchdog.
  4. Fail-Closed Signature Verification: Rejects Evidence Packs if pubkey or SHA256SUMS.asc is missing.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

INCIDENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$")
PROCTITLE_HEX_RE = re.compile(r"\bproctitle=([0-9A-Fa-f]{4,})\b")
EXECVE_ARG_RE = re.compile(r'\ba(\d+)=(?:"([^"]*)"|([0-9A-Fa-f]{2,})\b)')
KNOWN_IP_TO_HOST = {
    "10.20.0.10": "hsp-mgmt",
    "10.20.0.11": "hsp-gw",
    "10.20.0.12": "hsp-dns",
    "10.20.0.15": "hsp-idp",
    "10.20.0.16": "hsp-app",
    "10.20.0.18": "hsp-vault",
    "10.20.0.19": "hsp-tap",
    "10.20.0.20": "hsp-db",
}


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
    (re.compile(r"\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+/var/log\b|\brm\s+-[a-z]*f[a-z]*r[a-z]*\s+/var/log\b"),
     "TA0005 Defense Evasion", "T1070.002 Clear Linux System Logs", "CRITICAL"),
    (re.compile(r"\bauditctl\s+-(?:d|e\s*0)\b"),
     "TA0005 Defense Evasion", "T1562.001 Disable or Modify Tools (auditd)", "CRITICAL"),
    (re.compile(r"\b(?:systemctl\s+(?:stop|disable|mask)\s+(?:rsyslog|vector|auditd|wazuh-agent)|pkill\s+.*(?:rsyslog|vector|auditd))\b"),
     "TA0005 Defense Evasion", "T1562.001 Stop Telemetry Forwarding", "CRITICAL"),
    (re.compile(r"\bsetenforce\s+(?:0|permissive)\b"),
     "TA0005 Defense Evasion", "T1562.001 Weaken SELinux MAC", "CRITICAL"),
    (re.compile(r"\bhsp_sudoers\b"),
     "TA0004 Privilege Escalation", "T1548.003 Sudoers Modification", "CRITICAL"),
    (re.compile(r"\bhsp_identity\b"),
     "TA0003 Persistence", "T1098 Account Manipulation", "HIGH"),
    (re.compile(r"\bhsp_ssh_config\b"),
     "TA0003 Persistence", "T1098.004 SSH Authorized Keys / Config", "HIGH"),
    (re.compile(r"\bfailed\s+password\b"),
     "TA0006 Credential Access", "T1110 Brute Force", "HIGH"),
    (re.compile(r"\binvalid\s+user\b"),
     "TA0001 Initial Access", "T1078 Valid/Invalid Account Probe", "MEDIUM"),
    (re.compile(r"\b(?:hsp_exec|hsp_service_exec|hsp_tamper_exec)\b"),
     "TA0002 Execution", "T1059 Command & Scripting Interpreter", "INFO"),
]


def decode_audit_message(msg: str) -> str:
    """
    Normalizes raw Linux auditd records AND LAUREL JSON records into human-searchable command text:
      - Decodes hex-encoded kernel PROCTITLE (NUL-delimited bytes -> space-separated command line)
      - Reconstructs split EXECVE a0/a1/... arguments (quoted or hex-encoded)
      - Extracts LAUREL JSON EXECVE.ARGV arrays when present
    """
    parts = [msg]

    # 1. LAUREL JSON record (e.g. {"SYSCALL":{...},"EXECVE":{"ARGV":["rm","-rf","/var/log"]}})
    brace_idx = msg.find("{")
    if brace_idx >= 0 and ("EXECVE" in msg or "PROCTITLE" in msg):
        try:
            lobj = json.loads(msg[brace_idx:])
            execve = lobj.get("EXECVE")
            if isinstance(execve, dict) and isinstance(execve.get("ARGV"), list):
                parts.append(" ".join(str(x) for x in execve["ARGV"]))
            pt = lobj.get("PROCTITLE")
            if isinstance(pt, dict) and isinstance(pt.get("ARGV"), list):
                parts.append(" ".join(str(x) for x in pt["ARGV"]))
            syscall = lobj.get("SYSCALL")
            if isinstance(syscall, dict) and syscall.get("key"):
                parts.append(f"key={syscall['key']}")
        except Exception:
            pass

    # 2. Kernel hex-encoded proctitle=726D002D7266002F7661722F6C6F67
    for m in PROCTITLE_HEX_RE.finditer(msg):
        hex_str = m.group(1)
        if len(hex_str) % 2 == 0:
            try:
                raw = bytes.fromhex(hex_str)
                decoded = " ".join(tok for tok in raw.decode("utf-8", errors="replace").split("\x00") if tok)
                if decoded:
                    parts.append(decoded)
            except ValueError:
                pass

    # 3. Split type=EXECVE a0="..." a1=2D7266 ...
    if "a0=" in msg:
        arg_pairs: list[tuple[int, str]] = []
        for m in EXECVE_ARG_RE.finditer(msg):
            idx = int(m.group(1))
            quoted_val = m.group(2)
            hex_val = m.group(3)
            if quoted_val is not None:
                arg_pairs.append((idx, quoted_val))
            elif hex_val is not None and len(hex_val) % 2 == 0:
                try:
                    arg_pairs.append((idx, bytes.fromhex(hex_val).decode("utf-8", errors="replace")))
                except ValueError:
                    arg_pairs.append((idx, hex_val))
        if arg_pairs:
            arg_pairs.sort(key=lambda x: x[0])
            parts.append(" ".join(val for _, val in arg_pairs))

    return " | ".join(parts)


def parse_iso(ts: str) -> datetime:
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def validate_incident_id(incident_id: str) -> str:
    if not INCIDENT_ID_RE.fullmatch(incident_id):
        raise ValueError(
            f"Invalid --incident-id '{incident_id}'. Allowed pattern: ^[A-Za-z0-9][A-Za-z0-9_-]{{1,63}}$"
        )
    return incident_id


def classify_event(decoded_msg: str) -> tuple[str, str, str] | None:
    low = decoded_msg.lower()
    for regex, tactic, tech, sev in ATTACK_RULES:
        if regex.search(low):
            return tactic, tech, sev
    return None


def freeze_pack(args):
    inc_id = validate_incident_id(args.incident_id)
    vault_dir = Path(args.vault_dir)
    seg_dir = vault_dir / "segments"
    anchors_dir = vault_dir / "anchors"
    base_out = Path(args.out_dir).resolve()
    out_dir = (base_out / f"{inc_id}-evidence-pack").resolve()
    if not out_dir.is_relative_to(base_out):
        raise ValueError("Refusing path-traversal output directory")
    logs_out = out_dir / "logs"
    logs_out.mkdir(parents=True, exist_ok=True)

    now_utc_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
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
    max_observed_receipt_dt: datetime | None = None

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
                    if max_observed_receipt_dt is None or rdt > max_observed_receipt_dt:
                        max_observed_receipt_dt = rdt
                except Exception:
                    pass

            peer_ip = rec.get("peer_ip", "")
            host = (KNOWN_IP_TO_HOST.get(peer_ip) or rec.get("host", "unknown")).split(".")[0]
            host_hits.setdefault(host, {"events": 0, "critical": 0, "high": 0, "suspicious_cmds": []})
            host_hits[host]["events"] += 1

            raw_msg = rec.get("msg", "")
            decoded_msg = decode_audit_message(raw_msg)
            matched = classify_event(decoded_msg)
            if matched:
                tactic, tech, sev = matched
                if sev in ("CRITICAL", "HIGH"):
                    host_hits[host][sev.lower()] += 1
                    host_hits[host]["suspicious_cmds"].append(decoded_msg[:240])
                    timeline.append({
                        "vault_receipt_utc": receipt,
                        "host": host,
                        "tactic": tactic,
                        "technique": tech,
                        "severity": sev,
                        "summary": decoded_msg[:320],
                    })
                if any(k in decoded_msg.lower() for k in ("hsp_identity", "hsp_sudoers", "hsp_ssh_config", "hsp_firewall", "aide")):
                    file_diffs.append({"vault_receipt_utc": receipt, "host": host, "detail": decoded_msg[:320]})

    # Determine reference end window for trailing-silence detection
    if args.to_utc:
        ref_end_utc = args.to_utc
    elif max_observed_receipt_dt is not None:
        ref_end_utc = max_observed_receipt_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        ref_end_utc = now_utc_str

    pubkeys_dir_str = getattr(args, "host_pubkeys_dir", "")
    pubkeys_dir = Path(pubkeys_dir_str) if pubkeys_dir_str and Path(pubkeys_dir_str).is_dir() else None
    exp_hosts_str = getattr(args, "expected_hosts", "")
    exp_hosts = [h.strip() for h in exp_hosts_str.split(",") if h.strip()] if exp_hosts_str else None

    hb_report = analyze_heartbeats(
        copied_segments,
        args.max_gap,
        reference_end_utc=ref_end_utc,
        expected_hosts=exp_hosts,
        host_pubkeys_dir=pubkeys_dir,
    )
    (out_dir / "heartbeat-gaps.json").write_text(json.dumps(hb_report, indent=2), encoding="utf-8")

    # Build honest blast-radius matrix
    blast = {}
    all_hosts = set(host_hits.keys()) | set(hb_report["hosts"].keys())
    for h in sorted(all_hosts):
        h_info = host_hits.get(h, {"events": 0, "critical": 0, "high": 0})
        hb_info = hb_report["hosts"].get(h, {"telemetry_continuous": False, "silence_gaps": 0, "sig_or_spoof_alerts": 0})
        if h_info["critical"] > 0 or hb_info.get("sig_or_spoof_alerts", 0) > 0:
            verdict = "COMPROMISED_OR_TAMPERED"
            basis = f"{h_info['critical']} critical tamper/evasion events and {hb_info.get('sig_or_spoof_alerts', 0)} signature/spoof alerts in vault"
        elif h_info["high"] > 0 or not hb_info.get("telemetry_continuous", False):
            verdict = "SUSPECTED_OR_GAP"
            basis = "High-severity alerts or telemetry silence/termination gap observed; full forensic review required"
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

    # Exfiltration & network flows (explicitly honest when v1.5 Zeek tap isn't attached)
    if args.zeek_flows and Path(args.zeek_flows).is_file():
        exfil = json.loads(Path(args.zeek_flows).read_text(encoding="utf-8"))
    else:
        exfil = {
            "status": "NOT_AVAILABLE_IN_V1",
            "note": "Passive out-of-band Zeek flow tap (v1.5) was not supplied; outbound exfiltration volume cannot be asserted from host logs alone.",
        }
    (out_dir / "exfil-and-flows.json").write_text(json.dumps(exfil, indent=2), encoding="utf-8")

    rpo_rto = {
        "incident_id": inc_id,
        "window_from_utc": args.from_utc or "genesis",
        "window_to_utc": ref_end_utc,
        "last_clean_backup_ref": args.last_clean_backup or "RECORD_FROM_RESTIC_SNAPSHOTS",
        "measured_rto_minutes": args.rto_minutes,
        "measured_rpo_hours": args.rpo_hours,
    }
    (out_dir / "rpo-rto-ledger.json").write_text(json.dumps(rpo_rto, indent=2), encoding="utf-8")

    if args.oscap_report and Path(args.oscap_report).is_file():
        shutil.copy2(args.oscap_report, out_dir / "post-rebuild-oscap.html")

    coverage_md = f"""# Incident Evidence Pack Coverage & Explicit Limits ({inc_id})

- **Generated (Vault UTC):** {now_utc_str}
- **Custodians Authorizing Freeze:** `{args.custodian_a}` + `{args.custodian_b}`
- **Covered Hosts in Vault:** {', '.join(sorted(all_hosts)) or 'none'}
- **Reference Window End (UTC):** {ref_end_utc}
- **Coverage & Forensic Limits:**
  1. Telemetry proves only what occurred **after** `auditd -e 2` and mTLS `rsyslog`/Vector forwarding were active.
  2. Any silence or termination gap in `heartbeat-gaps.json` marks a window where host telemetry was disrupted; absence of logs during a gap is **not** proof of benign activity.
  3. Unless out-of-band flow capture (`exfil-and-flows.json`) is attached, exact exfiltration byte counts cannot be claimed.
  4. Technical evidence is provided for independent forensic and insurer review; HSP makes no guarantee of claim payout.
"""
    (out_dir / "coverage-and-limits.md").write_text(coverage_md, encoding="utf-8")

    pack_meta = {
        "product": "Hardened Server Platform (HSP) Flight Recorder",
        "incident_id": inc_id,
        "generated_utc": now_utc_str,
        "reference_window_end_utc": ref_end_utc,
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

    key_str = str(args.signing_key)
    is_tpm = key_str.startswith(("handle:", "tpm2:", "object:"))
    use_tpm2 = bool(getattr(args, "tpm2", False)) or is_tpm or (os.environ.get("HSP_TPM2_PROVIDER", "0") == "1")
    if not is_tpm and not Path(key_str).is_file():
        print(f"[HSP-FREEZE] ERROR: Vault signing key missing (fail-closed): {key_str}", file=sys.stderr)
        sys.exit(2)

    sign_cmd = ["openssl", "dgst", "-sha256"]
    if use_tpm2:
        sign_cmd.extend(["-provider", "tpm2", "-provider", "default"])
    sign_cmd.extend(["-sign", key_str, "-out", str(out_dir / "SHA256SUMS.asc"), str(sums_path)])
    proc = subprocess.run(sign_cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        print(f"[HSP-FREEZE] ERROR: OpenSSL signing failed (fail-closed): {proc.stderr}", file=sys.stderr)
        sys.exit(2)

    print(f"[HSP-FREEZE] Evidence Pack sealed at: {out_dir}")


def verify_pack(pack_dir: Path, pubkey_path: Path | None):
    if pubkey_path is None or not pubkey_path.is_file():
        print(f"[FAIL] Vault public key required for verification (fail-closed): {pubkey_path}", file=sys.stderr)
        sys.exit(2)

    sums_path = pack_dir / "SHA256SUMS"
    sig_path = pack_dir / "SHA256SUMS.asc"
    if not sums_path.is_file():
        print(f"[FAIL] Missing SHA256SUMS in {pack_dir}", file=sys.stderr)
        sys.exit(2)
    if not sig_path.is_file():
        print(f"[FAIL] Missing detached signature SHA256SUMS.asc in {pack_dir} (fail-closed)", file=sys.stderr)
        sys.exit(2)

    proc = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", str(pubkey_path), "-signature", str(sig_path), str(sums_path)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        print(f"[FAIL] Invalid SHA256SUMS signature: {proc.stderr}", file=sys.stderr)
        sys.exit(2)

    for ln in sums_path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        exp_hash, rel = ln.split("  ", 1)
        fp = (pack_dir / rel).resolve()
        if not fp.is_relative_to(pack_dir.resolve()) or not fp.is_file():
            print(f"[FAIL] Missing or out-of-tree file listed in SHA256SUMS: {rel}", file=sys.stderr)
            sys.exit(2)
        actual = hashlib.sha256(fp.read_bytes()).hexdigest()
        if actual != exp_hash:
            print(f"[FAIL] TAMPER DETECTED in {rel}: expected {exp_hash}, got {actual}", file=sys.stderr)
            sys.exit(2)

    # Verify embedded hash-chain ledger against copied segments & mandatory public key
    if not verify_ledger(
        type("PackView", (), {"__truediv__": lambda self, k: (pack_dir / "logs") if k == "segments" else (pack_dir / k)})(),
        pubkey_path,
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
    fz.add_argument("--signing-key", default=os.environ.get("HSP_VAULT_SIGNING_KEY", "/etc/hsp-vault/keys/vault-online-signing.key"))
    fz.add_argument("--tpm2", action="store_true", default=(os.environ.get("HSP_TPM2_PROVIDER", "0") == "1"))
    fz.add_argument("--host-pubkeys-dir", default="/etc/hsp-vault/host-keys")
    fz.add_argument("--expected-hosts", default="")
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
