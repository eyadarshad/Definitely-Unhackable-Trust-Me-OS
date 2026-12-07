# Regulatory & Control Framework Mapping (Evidence Bundle Guide)

> **Honest Assurance Rule:** Mapping technical Linux controls to a framework does **not** make an institution "certified" or "compliant" on its own—organizational governance, people, and applications remain the customer's responsibility. Use **"mapped to"** and **"provides technical evidence for"** accurately.

## 1. Higher Education Commission (HEC) / University IT Audit Mapping

| Institutional Audit Requirement | HSP Technical Control & Evidence Artifact |
|---|---|
| **Perimeter & Application Tier Separation** | Role isolation (`hsp-gw` public edge vs. `hsp-db` private VLAN vs. `hsp-mgmt` bastion) + `policy/nftables/hsp-*.nft` + `listening-ports.txt` |
| **Baseline Server Hardening & Drift Proof** | OpenSCAP `oscap-report.html` + `before-after-report.md` (`ssg-rl9-ds.xml`) + SELinux `Enforcing` (`selinux-status.txt`) |
| **Privileged Access Accountability** | Named `hspadmins` accounts, `PermitRootLogin no`, `hsp-mfa-enroll.sh`, `sudo` I/O logging (`/var/log/sudo.log`, `/var/log/sudo-io/`) |
| **Ransomware Resilience & Recoverability** | Off-host encrypted backups (`hsp-backup.sh` / `hsp-restic-backup.sh`), off-host key escrow enforcement, and rehearsed clean-VM restore logs |
| **Tamper Detection & Audit Trail** | `auditd` (`99-hsp.rules`), daily AIDE timer (`hsp-aide-check.timer`), Wazuh FIM, and off-host mTLS `rsyslog` on `hsp-mgmt` |

## 2. State Bank / Financial Technology Risk Mapping (Enterprise Tech Governance)

| Control Domain | HSP Evidence Artifact Supporting Auditor Review |
|---|---|
| **Access Control & MFA** | Key-only SSH + TOTP MFA (`sshd-hsp.conf`, `sshd-hsp-mfa.conf`), offline break-glass audit (`hsp-breakglass.sh audit-breakglass`) |
| **Cryptography & Data-at-Rest Protection** | LUKS2 FDE (`luks2-tpm2-status.txt`), TLS 1.2/1.3 modern ciphers (`hsp-gateway.conf`, `hsp-postgresql.conf` `scram-sha-256`) *(Note: FIPS 140-3 validation not claimed)* |
| **Vulnerability & Supply-Chain Governance** | SPDX 2.3 RPM SBOM (`hsp-sbom.spdx.json`), `cve-gate-status.json` (Trivy/Grype), `package-manifest.txt`, signed DNF overlay repo |
| **Change & Exception Management** | Version-controlled Ansible `site.yml`, formal expiring `exceptions.json` & `cve-exceptions.json` |

## 3. NIST SP 800-53 Rev. 5 & ISO/IEC 27001:2022 Crosswalk

| Control Area | NIST SP 800-53 Rev. 5 | ISO 27001:2022 Annex A | HSP Artifact |
|---|---|---|---|
| Baseline Config & Least Functionality | `CM-2`, `CM-7` | `A.8.9` | `site.yml`, `hsp-openscap-audit.sh`, `hsp-ctl` |
| Identity, Auth & MFA | `IA-2`, `AC-6` | `A.5.15`, `A.8.5` | `sshd-hsp.conf`, `hsp-mfa-enroll.sh`, `sudoers-hsp` |
| Mandatory Access Control | `AC-3` | `A.8.2` | SELinux `enforcing`, `policy/selinux/*.te` |
| Audit, FIM & Off-Host Logging | `AU-2`, `AU-9`, `AU-12`, `SI-7` | `A.8.15`, `A.8.16` | `audit-hsp.rules`, `rsyslog-*-tls.conf`, Wazuh, AIDE |
| Boundary Protection & Segmentation | `SC-7`, `SC-5` | `A.8.20`, `A.8.22` | `policy/nftables/hsp-*.nft`, Nginx rate limits |
| Backup & Recovery | `CP-9`, `CP-10` | `A.8.13` | `hsp-restic-backup.sh`, `hsp-backup.sh`, `hsp-restore.sh` |
| Supply Chain & Vulnerability Gate | `SR-3`, `RA-5` | `A.8.8`, `A.5.21` | `generate-sbom.sh --gate`, `hsp-release-sign.sh` |
