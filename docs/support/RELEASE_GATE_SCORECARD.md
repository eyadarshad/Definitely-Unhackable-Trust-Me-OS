# Support Lifecycle & Production Release-Gate Scorecard

## 1. Separate Upstream vs. Vendor Lifecycles
- **Upstream OS Lifecycle (Rocky Linux 9):** Controlled by Rocky Enterprise Software Foundation.
- **HSP Vendor Maintenance Lifecycle:** Controlled by the HSP engineering team, scoped strictly to HSP Kickstart/Packer templates, RPM overlay packages, Ansible roles, SELinux modules, `nftables` policies, and `hsp-ctl` smoke check during business hours (PKT / UTC+5). No 24/7 SLA is promised without a staffed rotation.

## 2. Production Release-Gate Scorecard (Part X)

Automated evaluation command: `bash scripts/hsp-ga-readiness-check.sh <evidence-dir> <pentest-report> <pilot-signoff> <legal-signoff>`

| Release Gate | Required Artifact / Automated Test | Engineering & Commercial Status |
|---|---|---|
| **Product Scope** | `README.md`, `SECURITY.md`, `THREAT_MODEL.md` (zero coursework in repo) | Implemented & aligned |
| **Base OS** | Rocky Linux 9 x86_64 (`x86-64-v2`) UEFI Secure Boot | Configured in `build/kickstart/*.ks` + `vmware/*.ps1` |
| **Installer & Golden Images** | Kickstart (`hsp-{gw,db,mgmt}.ks`), Packer (`rocky9-hsp.pkr.hcl`, `build-golden-image.sh`), single-source Ansible `site.yml` | Implemented (Phase 3) |
| **Supply Chain & Packaging** | Vendor-only RPM (`hsp-baseline.spec`), GPG-signed DNF overlay (`build-yum-repo.sh`), SPDX 2.3 SBOM, Trivy/Grype CVE gate (`--gate`), `hsp-release-sign.sh` | Implemented (Phase 3) |
| **Compliance Engine** | OpenSCAP (`hsp-openscap-audit.sh`) + `hsp-rocky9-tailoring.xml` + Before/After generator | Implemented (Phase 2) |
| **5-Sec Smoke Check** | `hsp-ctl` C11 binary (ASan/UBSan, ELF PIE/RELRO) | Implemented (`src/hsp-ctl`) |
| **FIM, SIEM & Malware** | Wazuh Agent/Manager (`roles/wazuh/`), `hsp-aide-check.timer`, optional ClamAV + YARA (`hsp_webshells.yar`) | Implemented (Phase 2) |
| **Access & MFA** | Key-only SSH, no root SSH, `hsp-mfa-enroll.sh`, `sudo` I/O logging, break-glass | Implemented (Phase 2) |
| **Storage (LUKS2/TPM2)** | LUKS2 Kickstart + `hsp-luks-enroll.sh` (TPM2 PCR7, recovery escrow, manual DB opt-in) | Implemented (Phase 2) |
| **Network & PKI** | Static VLAN IPs, default-deny `nftables`, internal CA + `x509/name` mTLS `rsyslog` | Implemented (Phase 1) |
| **MAC (SELinux)** | Persistent + runtime `enforcing`, `hsp_gateway.te`, `hsp_database.te`, `hsp_mgmt.te` | Implemented (Phases 1–2) |
| **Backup, Restic & E2E Lab** | `hsp-backup.sh`, `hsp-restic-backup.sh`, `hsp-restore.sh` (off-host key enforced), 3-VM `hsp-e2e-lab-verify.sh` | Implemented (Phases 1–3) |
| **Commercial & Pilot Pack** | `30_DAY_PILOT_AGREEMENT_AND_ACCEPTANCE.md`, `PRICING_AND_SLA_TIERS.md`, `REGULATORY_CONTROL_MAPPING.md`, `EULA_AND_LEGAL_BOUNDARY.md`, `SAMPLE_BEFORE_AFTER_EVIDENCE.md`, `CUSTOMER_DISCOVERY_AND_HANDOVER_CHECKLIST.md`, `EXTERNAL_PENTEST_SCOPE_TEMPLATE.md`, `hsp-ga-readiness-check.sh` | Templates & gate script ready (Phase 4) |
| **GA Sign-Off Execution** | Live 3-VM E2E run, third-party pentest report, signed 30-day pilot report, counsel legal review | **Operational execution required before `Production Supported` label** |

> **Current Release Label:** `Pilot-Ready Engineering Candidate (Rocky Linux 9)` — Enforced by `hsp-ga-readiness-check.sh`: cannot be labelled `Production Supported` until live 3-VM E2E proof, independent pentest report, signed pilot acceptance, and legal sign-off are supplied.
