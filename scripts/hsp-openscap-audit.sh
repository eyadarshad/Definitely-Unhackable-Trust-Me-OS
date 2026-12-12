#!/usr/bin/env bash
# Hardened Server Platform (HSP) — OpenSCAP Compliance & Before/After Evidence Engine
# Runs official ComplianceAsCode Rocky Linux 9 benchmark (ssg-rl9-ds.xml) with HSP tailoring,
# parses exact pass/fail/notapplicable/score metrics, and generates a redacted Before/After report.
set -euo pipefail

OUT_DIR="${1:-/var/lib/hsp/evidence}"
BASELINE_ARF="${2:-}"
SSG_DS="/usr/share/xml/scap/ssg/content/ssg-rl9-ds.xml"
TAILORING="/opt/hsp/profiles/baseline/hsp-rocky9-tailoring.xml"
PROFILE="xccdf_org.hsp_profile_rl9_baseline_v1"

[[ -f "$TAILORING" ]] || TAILORING="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/profiles/baseline/hsp-rocky9-tailoring.xml"
mkdir -p "$OUT_DIR"

ARF_OUT="$OUT_DIR/oscap-arf.xml"
HTML_OUT="$OUT_DIR/oscap-report.html"
SUMMARY_JSON="$OUT_DIR/oscap-summary.json"
BEFORE_AFTER_MD="$OUT_DIR/before-after-report.md"

if ! command -v oscap >/dev/null 2>&1 || [[ ! -f "$SSG_DS" ]]; then
    echo "[HSP-OSCAP] ERROR: openscap-scanner or $SSG_DS not installed." >&2
    exit 70
fi

echo "[HSP-OSCAP] Running OpenSCAP benchmark ($PROFILE)..."
# oscap exits 2 when rules fail; capture exit code explicitly without aborting evidence generation
set +e
oscap xccdf eval \
    --tailoring-file "$TAILORING" \
    --profile "$PROFILE" \
    --results "$ARF_OUT" \
    --report "$HTML_OUT" \
    "$SSG_DS" > "$OUT_DIR/oscap-stdout.txt" 2>&1
OSCAP_RC=$?
set -e

python3 - "$ARF_OUT" "$SUMMARY_JSON" "$BEFORE_AFTER_MD" "$OSCAP_RC" "$BASELINE_ARF" <<'PYEOF'
import json
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

arf_path, sum_path, ba_path, oscap_rc_str, baseline_path = sys.argv[1:6]
oscap_rc = int(oscap_rc_str)

NS = {
    "xccdf": "http://checklists.nist.gov/xccdf/1.2",
    "arf": "http://scap.nist.gov/schema/asset-reporting-format/1.1",
}


def parse_arf(path_str: str):
    p = Path(path_str)
    if not p.is_file():
        return None
    tree = ET.parse(p)
    root = tree.getroot()
    counts = {"pass": 0, "fail": 0, "notapplicable": 0, "notchecked": 0, "error": 0, "other": 0}
    failed_rules = []
    score = None

    for tr in root.findall(".//xccdf:TestResult", NS):
        sc = tr.find("xccdf:score", NS)
        if sc is not None and sc.text:
            try:
                score = round(float(sc.text.strip()), 2)
            except ValueError:
                pass
        for rr in tr.findall("xccdf:rule-result", NS):
            res_el = rr.find("xccdf:result", NS)
            res = res_el.text.strip().lower() if (res_el is not None and res_el.text) else "other"
            if res in counts:
                counts[res] += 1
            else:
                counts["other"] += 1
            if res in ("fail", "error"):
                failed_rules.append({
                    "idref": rr.attrib.get("idref", "unknown"),
                    "severity": rr.attrib.get("severity", "unknown"),
                    "result": res,
                })
        break

    return {
        "score_pct": score,
        "counts": counts,
        "failed_count": len(failed_rules),
        "failed_rules": failed_rules[:50],
    }


current = parse_arf(arf_path)
baseline = parse_arf(baseline_path) if baseline_path else None

summary = {
    "benchmark": "ComplianceAsCode Rocky Linux 9 (ssg-rl9-ds.xml)",
    "profile": "xccdf_org.hsp_profile_rl9_baseline_v1",
    "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "oscap_exit_code": oscap_rc,
    "assurance_note": "Assessed using OpenSCAP on Rocky Linux 9. A numeric score never overrides unresolved Critical/High findings or mandatory release blockers.",
    "current": current,
    "baseline_stock": baseline,
}
Path(sum_path).write_text(json.dumps(summary, indent=2), encoding="utf-8")
latest_alias = Path(sum_path).with_name("latest-oscap-summary.json")
latest_alias.write_text(json.dumps(summary, indent=2), encoding="utf-8")

lines = [
    "# HSP OpenSCAP Compliance Evidence Summary",
    "",
    f"- **Generated (UTC):** {summary['generated_utc']}",
    "- **Benchmark:** ComplianceAsCode Rocky Linux 9 (`ssg-rl9-ds.xml`)",
    "- **Profile:** `xccdf_org.hsp_profile_rl9_baseline_v1` (CIS Server Level 1 tailored)",
    "- **Assurance Statement:** Assessed via OpenSCAP; formal CIS/ISO certification and FIPS 140-3 validation are not claimed.",
    "",
]

if current:
    c = current["counts"]
    lines.extend([
        "## Hardened Host Results (After HSP)",
        f"- **Score:** {current['score_pct']}%",
        f"- **Pass:** {c['pass']} | **Fail:** {c['fail']} | **Error:** {c['error']} | **Not Applicable:** {c['notapplicable']} | **Not Checked:** {c['notchecked']}",
        "",
    ])

if baseline and current:
    bc = baseline["counts"]
    cc = current["counts"]
    delta_score = round((current["score_pct"] or 0.0) - (baseline["score_pct"] or 0.0), 2)
    lines.extend([
        "## Before vs. After Comparison (Stock Rocky 9 vs. HSP Hardened)",
        "",
        "| Metric | Stock Rocky Linux 9 (Before) | HSP Hardened (After) | Delta |",
        "|---|---|---|---|",
        f"| OpenSCAP Score | {baseline['score_pct']}% | {current['score_pct']}% | +{delta_score}% |",
        f"| Passed Rules | {bc['pass']} | {cc['pass']} | +{cc['pass'] - bc['pass']} |",
        f"| Failed Rules | {bc['fail']} | {cc['fail']} | {cc['fail'] - bc['fail']} |",
        "",
    ])

if current and current["failed_rules"]:
    lines.extend([
        "## Open Findings Requiring Triage or Formal Expiring Exception (`/etc/hsp/exceptions.json`)",
        "",
        "| Rule ID | Severity | Status |",
        "|---|---|---|",
    ])
    for r in current["failed_rules"][:25]:
        lines.append(f"| `{r['idref']}` | {r['severity']} | {r['result']} |")
    lines.append("")

Path(ba_path).write_text("\n".join(lines), encoding="utf-8")
print(f"[HSP-OSCAP] Wrote {sum_path} and {ba_path} (score={current['score_pct'] if current else 'n/a'}%)")
PYEOF
