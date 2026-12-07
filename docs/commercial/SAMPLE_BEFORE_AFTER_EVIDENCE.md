# Sample Redacted Customer Evidence Bundle (Hero Sales Deliverable)

*Example output structure produced by `scripts/hsp-openscap-audit.sh` and `scripts/hsp-evidence-bundle.sh` for a 3-node Rocky Linux 9 deployment (`hsp-gw`, `hsp-db`, `hsp-mgmt`). Replace placeholder metrics below with your live lab's real `oscap-summary.json` numbers before publishing.*

---

## 1. Engagement Summary
- **Platform:** Hardened Server Platform (HSP) v1.0.0 — Rocky Linux 9 (`x86-64-v2`)
- **Benchmark:** ComplianceAsCode `ssg-rl9-ds.xml` (`xccdf_org.hsp_profile_rl9_baseline_v1`, tailored CIS Server L1)
- **Assurance Statement:** Measured hardening assessed via OpenSCAP. Formal CIS/ISO certification and FIPS 140-3 validation are not claimed.

## 2. Before vs. After Hardening Summary (Template — Populate From Live Lab Scan)

| Metric | Stock Rocky Linux 9 Minimal | HSP Hardened (`hsp-gw`) | Verification Artifact |
|---|---|---|---|
| **OpenSCAP CIS L1 Score** | *[Run stock scan to record]* | *[Run `hsp-openscap-audit.sh`]* | `oscap-report.html` / `oscap-arf.xml` |
| **SELinux Mode** | Enforcing (unconfined defaults) | **Enforcing + scoped `hsp_gateway.te`** | `selinux-status.txt` |
| **Inbound Firewall** | `firewalld` default services | **`nftables` policy drop (80/443 public; 22 Mgmt only)** | `nftables-ruleset.txt` |
| **Root & Password SSH** | Often enabled in lab defaults | **Disabled (`PermitRootLogin no`, key-only + MFA option)** | `smoke-check.json` |
| **Sudo Accountability** | Standard auth log | **`use_pty`, `log_input`, `log_output` -> mTLS `rsyslog`** | `sudoers-hsp` / `hsp-mgmt` logs |
| **Disk Encryption** | Unencrypted LVM | **LUKS2 + TPM2 PCR7 + escrowed offline recovery key** | `luks2-tpm2-status.txt` |
| **SBOM & CVE Gate** | None | **SPDX 2.3 RPM manifest + Trivy/Grype gate** | `hsp-sbom.spdx.json`, `cve-gate-status.json` |
| **Backup & Restore Proof** | Unverified | **Encrypted off-host archive + rehearsed clean-VM restore** | Signed restore test log |

## 3. Formal Exception Transparency
All deviations (if any) are exported in `exceptions.json` and `cve-exceptions.json` with named owner, compensating control, and expiry date—never silently suppressed.
