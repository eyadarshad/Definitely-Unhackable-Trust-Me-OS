#!/usr/bin/env python3
"""
Hardened Server Platform (HSP) — Vault Heartbeat & Silence Watchdog
Scans ingested/sealed records using VAULT receipt timestamps to detect:
  1. Telemetry silence gaps (> max_gap_sec) — pinpoints when attacker killed agent/network
  2. boot_id changes — pinpoints forced reboots (e.g. to bypass auditd -e 2)
  3. Weakened runtime security state (selinux_enforce != 1 or auditd_enabled != 2)
"""
import argparse
import json
from datetime import datetime
from pathlib import Path


def parse_iso(ts: str) -> datetime:
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.fromisoformat(s)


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


def analyze_heartbeats(sources: list[Path], max_gap_sec: int) -> dict:
    per_host: dict[str, list[tuple[datetime, dict]]] = {}

    for src in sources:
        if not src.is_file():
            continue
        for ln in src.read_text(encoding="utf-8", errors="replace").splitlines():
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
            host = hb.get("host") or rec.get("host") or "unknown"
            if not receipt_ts:
                continue
            try:
                dt = parse_iso(receipt_ts)
            except Exception:
                continue
            per_host.setdefault(host, []).append((dt, hb))

    anomalies = []
    host_summary = {}

    for host, items in sorted(per_host.items()):
        items.sort(key=lambda x: x[0])
        prev_dt = None
        prev_boot = None
        gaps = 0
        reboots = 0
        posture_alerts = 0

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
            if hb.get("selinux_enforce") not in ("1", 1, "unknown", None):
                posture_alerts += 1
                anomalies.append({
                    "type": "SELINUX_NOT_ENFORCING",
                    "severity": "CRITICAL",
                    "host": host,
                    "timestamp_utc": dt.isoformat(),
                    "observed": hb.get("selinux_enforce"),
                })
            if hb.get("auditd_enabled") not in ("2", 2, "unknown", None):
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

        host_summary[host] = {
            "heartbeats_observed": len(items),
            "first_seen_utc": items[0][0].isoformat(),
            "last_seen_utc": items[-1][0].isoformat(),
            "silence_gaps": gaps,
            "reboot_events": reboots,
            "posture_alerts": posture_alerts,
            "telemetry_continuous": (gaps == 0 and reboots == 0 and posture_alerts == 0),
        }

    return {"max_gap_threshold_sec": max_gap_sec, "hosts": host_summary, "anomalies": anomalies}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--segments-dir", default="/var/lib/hsp-vault/chain/segments")
    p.add_argument("--ingest-dir", default="/var/log/hsp-vault/ingest")
    p.add_argument("--out", default="/var/lib/hsp-vault/chain/heartbeat-gaps.json")
    p.add_argument("--max-gap", type=int, default=90)
    args = p.parse_args()

    sources = sorted(Path(args.segments_dir).glob("*.jsonl")) + sorted(Path(args.ingest_dir).glob("*.jsonl"))
    res = analyze_heartbeats(sources, args.max_gap)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(f"[HSP-WATCHDOG] Analyzed {len(res['hosts'])} host(s), {len(res['anomalies'])} anomaly(ies) -> {args.out}")


if __name__ == "__main__":
    main()
