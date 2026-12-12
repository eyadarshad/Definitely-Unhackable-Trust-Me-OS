#!/usr/bin/env python3
"""
Hardened Server Platform (HSP) — Vault Heartbeat & Silence Watchdog
Scans ingested/sealed records using VAULT receipt timestamps to detect:
  1. Inter-heartbeat silence gaps (> max_gap_sec)
  2. Trailing silence / permanent agent termination ((reference_end_utc - last_seen_utc) > max_gap_sec)
  3. Missing expected cluster hosts (0 heartbeats received)
  4. boot_id changes (forced reboots, e.g. to bypass auditd -e 2)
  5. Weakened or omitted runtime security posture (fail-closed if selinux_enforce != 1 or auditd_enabled != 2)
  6. Spoofed peer IP / hostname mismatches and invalid ECDSA heartbeat signatures (sig_b64)
"""
import argparse
import base64
import json
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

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


def parse_iso(ts: str) -> datetime:
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def extract_heartbeat(rec: dict) -> dict | None:
    msg = rec.get("msg", "")
    if isinstance(rec.get("event"), str) and rec.get("event") == "hsp_heartbeat":
        return rec
    if "hsp_heartbeat" in msg:
        start = msg.find("{")
        if start >= 0:
            try:
                obj = json.loads(msg[start:])
                if obj.get("event") == "hsp_heartbeat":
                    return obj
            except Exception:
                return None
    return None


def verify_heartbeat_signature(hb: dict, pubkey_path: Path) -> bool:
    sig_b64 = hb.get("sig_b64", "")
    if not sig_b64 or sig_b64 == "unsigned-no-key" or not pubkey_path.is_file():
        return False
    core = {k: v for k, v in hb.items() if k != "sig_b64"}
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_file = None
    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(sig_bytes)
            sig_file = tf.name
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(pubkey_path), "-signature", sig_file],
            input=canonical,
            capture_output=True,
            timeout=5,
        )
        return proc.returncode == 0
    except Exception:
        return False
    finally:
        if sig_file and os.path.exists(sig_file):
            os.unlink(sig_file)


def collect_unsealed_ingest_lines(ingest_dir: Path, offsets_path: Path | None) -> list[str]:
    offsets = {}
    if offsets_path and offsets_path.is_file():
        try:
            offsets = json.loads(offsets_path.read_text(encoding="utf-8"))
        except Exception:
            offsets = {}
    lines: list[str] = []
    if not ingest_dir.is_dir():
        return lines
    for src in sorted(ingest_dir.glob("*.jsonl")):
        off = int(offsets.get(src.name, 0))
        size = src.stat().st_size
        if size < off:
            off = 0
        if size == off:
            continue
        with src.open("rb") as fp:
            fp.seek(off)
            raw = fp.read(size - off)
        lines.extend(raw.decode("utf-8", errors="replace").splitlines())
    return lines


def analyze_heartbeats(
    sources: list[Path],
    max_gap_sec: int,
    reference_end_utc: str | None = None,
    expected_hosts: list[str] | None = None,
    host_pubkeys_dir: Path | None = None,
    extra_lines: list[str] | None = None,
) -> dict:
    per_host: dict[str, list[tuple[datetime, dict]]] = {}
    seen_dedup: set[tuple[str, str, int, str]] = set()
    anomalies = []
    spoof_or_sig_failures: dict[str, int] = {}

    ref_end_dt = parse_iso(reference_end_utc) if reference_end_utc else None

    all_raw_lines: list[str] = []
    for src in sources:
        if src.is_file():
            all_raw_lines.extend(src.read_text(encoding="utf-8", errors="replace").splitlines())
    if extra_lines:
        all_raw_lines.extend(extra_lines)

    for ln in all_raw_lines:
        ln = ln.strip()
        if not ln:
            continue
        try:
            rec = json.loads(ln)
        except Exception:
            continue
        hb = extract_heartbeat(rec)
        if not hb:
            continue

        receipt_ts = rec.get("vault_receipt_utc") or hb.get("host_utc")
        if not receipt_ts:
            continue
        try:
            dt = parse_iso(receipt_ts)
        except Exception:
            continue

        peer_ip = rec.get("peer_ip", "")
        mapped_peer_host = KNOWN_IP_TO_HOST.get(peer_ip)
        claimed_hb_host = hb.get("host")
        claimed_rec_host = rec.get("host")
        effective_host = mapped_peer_host or claimed_rec_host or claimed_hb_host or "unknown"

        norm_host = effective_host.split(".")[0]
        dedup_key = (
            norm_host,
            str(claimed_hb_host or ""),
            str(hb.get("boot_id", "")),
            int(hb.get("seq", -1)) if str(hb.get("seq", "")).isdigit() else -1,
            receipt_ts,
            str(hb.get("sig_b64", "")),
        )
        if dedup_key in seen_dedup:
            continue
        seen_dedup.add(dedup_key)

        # Detect cross-host spoofing (compromised node claiming another node's hostname)
        if mapped_peer_host and claimed_hb_host and claimed_hb_host.split(".")[0] != mapped_peer_host:
            spoof_or_sig_failures[norm_host] = spoof_or_sig_failures.get(norm_host, 0) + 1
            anomalies.append({
                "type": "HEARTBEAT_HOST_SPOOF_DETECTED",
                "severity": "CRITICAL",
                "host": norm_host,
                "claimed_host": claimed_hb_host,
                "peer_ip": peer_ip,
                "timestamp_utc": dt.isoformat(),
            })
            continue
        if not mapped_peer_host and claimed_rec_host and claimed_hb_host:
            if claimed_rec_host.split(".")[0] != claimed_hb_host.split(".")[0]:
                rec_short = claimed_rec_host.split(".")[0]
                spoof_or_sig_failures[rec_short] = spoof_or_sig_failures.get(rec_short, 0) + 1
                anomalies.append({
                    "type": "HEARTBEAT_HOST_SPOOF_DETECTED",
                    "severity": "CRITICAL",
                    "host": rec_short,
                    "claimed_host": claimed_hb_host,
                    "timestamp_utc": dt.isoformat(),
                })
                continue

        # Verify cryptographic ECDSA signature when host public keys are enrolled
        if host_pubkeys_dir and host_pubkeys_dir.is_dir():
            pub_file = host_pubkeys_dir / f"{norm_host}.pub"
            if not pub_file.is_file() or not verify_heartbeat_signature(hb, pub_file):
                spoof_or_sig_failures[norm_host] = spoof_or_sig_failures.get(norm_host, 0) + 1
                anomalies.append({
                    "type": "HEARTBEAT_SIGNATURE_INVALID",
                    "severity": "CRITICAL",
                    "host": norm_host,
                    "timestamp_utc": dt.isoformat(),
                })
                continue

        per_host.setdefault(norm_host, []).append((dt, hb))

    host_summary = {}

    for host, items in sorted(per_host.items()):
        items.sort(key=lambda x: x[0])
        prev_dt = None
        prev_boot = None
        gaps = 0
        reboots = 0
        posture_alerts = 0
        sig_failures = spoof_or_sig_failures.get(host, 0)

        for dt, hb in items:
            if prev_dt is not None:
                delta = (dt - prev_dt).total_seconds()
                if delta > max_gap_sec:
                    gaps += 1
                    anomalies.append({
                        "type": "HEARTBEAT_SILENCE_GAP",
                        "severity": "HIGH",
                        "host": host,
                        "gap_seconds": round(delta, 1),
                        "silence_started_utc": prev_dt.isoformat(),
                        "resumed_utc": dt.isoformat(),
                    })
            boot_id = hb.get("boot_id")
            if prev_boot is not None and boot_id and boot_id != prev_boot:
                reboots += 1
                anomalies.append({
                    "type": "HOST_REBOOT_DETECTED",
                    "severity": "HIGH",
                    "host": host,
                    "timestamp_utc": dt.isoformat(),
                    "prev_boot_id": prev_boot,
                    "new_boot_id": boot_id,
                })
            # Fail closed: unknown / missing / non-1 SELinux state is an alert
            if hb.get("selinux_enforce") not in ("1", 1):
                posture_alerts += 1
                anomalies.append({
                    "type": "SELINUX_NOT_ENFORCING",
                    "severity": "CRITICAL",
                    "host": host,
                    "timestamp_utc": dt.isoformat(),
                    "observed": hb.get("selinux_enforce"),
                })
            # Fail closed: unknown / missing / non-2 auditd state is an alert
            if hb.get("auditd_enabled") not in ("2", 2):
                posture_alerts += 1
                anomalies.append({
                    "type": "AUDITD_NOT_LOCKED",
                    "severity": "HIGH",
                    "host": host,
                    "timestamp_utc": dt.isoformat(),
                    "observed": hb.get("auditd_enabled"),
                })
            prev_dt = dt
            prev_boot = boot_id

        # Trailing-silence check: detect hosts whose agent was permanently killed and never resumed
        if ref_end_dt is not None and prev_dt is not None:
            trailing_delta = (ref_end_dt - prev_dt).total_seconds()
            if trailing_delta > max_gap_sec:
                gaps += 1
                anomalies.append({
                    "type": "HEARTBEAT_TERMINATED_OR_SILENT",
                    "severity": "CRITICAL",
                    "host": host,
                    "gap_seconds": round(trailing_delta, 1),
                    "last_seen_utc": prev_dt.isoformat(),
                    "window_end_utc": ref_end_dt.isoformat(),
                })

        host_summary[host] = {
            "heartbeats_observed": len(items),
            "first_seen_utc": items[0][0].isoformat(),
            "last_seen_utc": items[-1][0].isoformat(),
            "silence_gaps": gaps,
            "reboot_events": reboots,
            "posture_alerts": posture_alerts,
            "sig_or_spoof_alerts": sig_failures,
            "telemetry_continuous": (gaps == 0 and reboots == 0 and posture_alerts == 0 and sig_failures == 0),
        }

    # Record hosts that had ONLY rejected/spoofed heartbeats
    for host, fails in sorted(spoof_or_sig_failures.items()):
        if host not in host_summary:
            host_summary[host] = {
                "heartbeats_observed": 0,
                "first_seen_utc": None,
                "last_seen_utc": None,
                "silence_gaps": 1,
                "reboot_events": 0,
                "posture_alerts": 0,
                "sig_or_spoof_alerts": fails,
                "telemetry_continuous": False,
            }

    # Missing expected cluster hosts check
    if expected_hosts:
        for exp_h in expected_hosts:
            short_exp = exp_h.strip().split(".")[0]
            if short_exp and short_exp not in host_summary:
                anomalies.append({
                    "type": "HOST_NEVER_REPORTED",
                    "severity": "CRITICAL",
                    "host": short_exp,
                })
                host_summary[short_exp] = {
                    "heartbeats_observed": 0,
                    "first_seen_utc": None,
                    "last_seen_utc": None,
                    "silence_gaps": 1,
                    "reboot_events": 0,
                    "posture_alerts": 0,
                    "sig_or_spoof_alerts": 0,
                    "telemetry_continuous": False,
                }

    return {"max_gap_threshold_sec": max_gap_sec, "hosts": host_summary, "anomalies": anomalies}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--segments-dir", default="/var/lib/hsp-vault/chain/segments")
    p.add_argument("--ingest-dir", default="/var/log/hsp-vault/ingest")
    p.add_argument("--offsets-file", default="/var/lib/hsp-vault/chain/offsets.json")
    p.add_argument("--host-pubkeys-dir", default="/etc/hsp-vault/host-keys")
    p.add_argument("--expected-hosts", default="", help="Comma-separated list of expected cluster hosts")
    p.add_argument("--reference-end-utc", default="", help="ISO-8601 UTC window end (defaults to current UTC time)")
    p.add_argument("--out", default="/var/lib/hsp-vault/chain/heartbeat-gaps.json")
    p.add_argument("--max-gap", type=int, default=90)
    args = p.parse_args()

    seg_sources = sorted(Path(args.segments_dir).glob("*.jsonl")) if Path(args.segments_dir).is_dir() else []
    unsealed_lines = collect_unsealed_ingest_lines(Path(args.ingest_dir), Path(args.offsets_file))
    ref_utc = args.reference_end_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    exp_hosts = [h.strip() for h in args.expected_hosts.split(",") if h.strip()] if args.expected_hosts else None
    pub_dir = Path(args.host_pubkeys_dir) if args.host_pubkeys_dir and Path(args.host_pubkeys_dir).is_dir() else None

    res = analyze_heartbeats(
        seg_sources,
        args.max_gap,
        reference_end_utc=ref_utc,
        expected_hosts=exp_hosts,
        host_pubkeys_dir=pub_dir,
        extra_lines=unsealed_lines,
    )
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(f"[HSP-WATCHDOG] Analyzed {len(res['hosts'])} host(s), {len(res['anomalies'])} anomaly(ies) -> {args.out}")


if __name__ == "__main__":
    main()
