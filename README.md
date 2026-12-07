# Hardened Server Platform (HSP) v1.0.0-rc2

> **Assurance statement:** HSP provides *measured hardening against HSP Baseline 1.0* on **Rocky Linux 9** (`x86-64-v2`), assessed via **OpenSCAP + ComplianceAsCode** (`ssg-rl9-ds.xml` + `hsp-rocky9-tailoring.xml`) mapped to CIS Rocky Linux 9 and NIST SP 800-53. It is **not** a custom kernel or Linux fork. Formal CIS/ISO certification, FIPS 140-3 validation, SLSA certification, and immunity from compromise are **not** claimed.

**Base OS:** Rocky Linux 9 / AlmaLinux 9 (`x86_64` / `x86-64-v2`) · **MAC:** SELinux Enforcing · **Automation:** Kickstart + Packer + Ansible · **FIM/SIEM:** Wazuh + AIDE + mTLS `rsyslog`

HSP is a role-based, reproducible, auditable enterprise server platform built for small and mid-sized institutions. It separates public ingress, private databases, and management/logging onto isolated servers, enforces SELinux and default-deny `nftables`, encrypts disks with LUKS2 (TPM2-backed unlock + customer-escrowed recovery keys), forwards logs over mutual-TLS `rsyslog`, monitors file integrity via **Wazuh + AIDE**, verifies compliance with **OpenSCAP**, and packages auditor-ready Before/After evidence bundles alongside tested encrypted backup/restore runbooks.

---

## Quick Start (Rocky Linux 9 Host or VM)

See **[docs/install/NEW_DEVICE_SETUP.md](docs/install/NEW_DEVICE_SETUP.md)**. On any clean Rocky Linux 9 VM:

```bash
sudo dnf install -y git
git clone https://github.com/Shahzaib-Pervez/Hardened-Server-Platform.git
cd Hardened-Server-Platform

# Deploy Role A (Web Gateway) via Ansible
sudo bash scripts/install-hsp.sh --role gw

# Check host status & run acceptance tests
sudo hsp-status
sudo bash /opt/hsp/tests/integration/run_integration_tests.sh gw
```

Other roles: `--role db`, `--role mgmt`.

---

## Repository Layout

| Directory | Purpose |
|---|---|
| `build/kickstart/` | Unattended Rocky Linux 9 Kickstarts (`hsp-gw.ks`, `hsp-db.ks`, `hsp-mgmt.ks`) with LUKS2 + TPM2 + SELinux enforcing + static VLAN IPs |
| `build/bootc/` | v2.0 Atomic `bootc` Rocky Linux 9 image (`Containerfile.rocky9-hsp`, `build-bootc.sh`) |
| `build/packer/` | Packer golden image factory (`rocky9-hsp.pkr.hcl`, `build-golden-image.sh`) |
| `build/rpm/` | Vendor-only RPM packaging (`hsp-baseline.spec`) & GPG-signed DNF overlay repo (`build-yum-repo.sh`) |
| `build/sbom/` | SPDX 2.3 RPM SBOM + SHA-256 provenance + Trivy/Grype CVE release gate (`--gate`) |
| `ansible/` | Single authoritative Ansible playbook (`site.yml`), Wazuh/ClamAV/YARA tasks (`roles/wazuh/`), and update rings (`update-ring.yml`) |
| `policy/` | SELinux modules (`hsp_gateway.te`, `hsp_database.te`, `hsp_mgmt.te`), per-role default-deny `nftables`, YARA rules, systemd units/AIDE timer |
| `profiles/` | OpenSCAP tailoring XML (`hsp-rocky9-tailoring.xml`), CVE exceptions, sysctl, sshd, SSH MFA drop-in, sudo I/O logging, auditd, Wazuh FIM config, role configs |
| `scripts/` | `install-hsp.sh`, `hsp-openscap-audit.sh`, `hsp-pki-init.sh`, `hsp-luks-enroll.sh`, `hsp-mfa-enroll.sh`, `hsp-backup.sh`, `hsp-restic-backup.sh`, `hsp-restore.sh`, `hsp-breakglass.sh`, `hsp-evidence-bundle.sh`, `hsp-heartbeat.py`, `hsp-vault-sealer.py`, `hsp-vault-watchdog.py`, `hsp-vault-custody.sh`, `hsp-incident.sh`, `hsp-release-sign.sh`, `hsp-e2e-lab-verify.sh`, `hsp-ga-readiness-check.sh`, `hsp-status.sh` |
| `src/hsp-ctl` | 5-second post-deploy runtime smoke check (**NOT** compliance evidence; use OpenSCAP) |
| `vmware/` | PowerShell scripts generating the 3-VM Rocky Linux 9 VMware lab + `OEMDRV` Kickstart ISOs |
| `ui/` | Apple-inspired Liquid Glass + Framer Motion (`motion/react`) read-only evidence & topology portal (`scripts/hsp-portal-server.py`) |
| `tests/` | Cross-platform repo verifier (`verify_project.py`), C unit tests, and Rocky 9 acceptance suite |

## Roles (One Server, One Primary Trust Role)

| Role | Hostname | Mgmt VLAN | Private VLAN | Exposure |
|---|---|---|---|---|
| A – Web Gateway | `hsp-gw` | `10.20.0.11` | `10.30.0.11` | Public TCP 80/443; SSH from Mgmt Net only |
| B – Database | `hsp-db` | `10.20.0.20` | `10.30.0.20` | PostgreSQL TLS 5432 from `10.30.0.0/24` only; zero public NIC |
| C – Management | `hsp-mgmt` | `10.20.0.10` | — | Mgmt Net only: SSH bastion (MFA), mTLS `rsyslog` (6514), Wazuh Manager (1514/1515), encrypted backups |
| V – Vault | `hsp-vault` | `10.20.0.18` | — | Ingest-only mTLS 6514 Flight Recorder; SSH disabled; append-only hash-chained ledger + RFC 3161 |
| D – Identity (Opt) | `hsp-idp` | `10.20.0.15` | `10.30.0.15` | Internal OIDC/LDAPS/Kerberos from campus & private VLANs only |
| E – DNSSEC (Opt) | `hsp-dns` | `10.20.0.12` | — | Internal Unbound DNSSEC validating resolver (campus VLANs only) |
| F – App Tier (Opt) | `hsp-app` | `10.20.0.16` | `10.30.0.16` | Rootless Podman Quadlet workload (`8080` from `hsp-gw` private VLAN only) |

## Documentation

- [New device setup](docs/install/NEW_DEVICE_SETUP.md) · [VMware + Rocky 9 install](docs/install/VMWARE_AND_UBUNTU_INSTALL.md)
- [Threat model](docs/threat-model/THREAT_MODEL.md) · [Admin, MFA & LUKS2](docs/admin/ADMIN_AND_ACCESS_GUIDE.md) · [Flight Recorder & Vault Spec](docs/architecture/FLIGHT_RECORDER_AND_VAULT_SPEC.md)
- Runbooks: [backup/restore](docs/runbooks/BACKUP_AND_RESTORE.md), [incident response](docs/runbooks/INCIDENT_RESPONSE.md), [updates/rollback](docs/runbooks/UPDATES_AND_ROLLBACK.md), [Urdu quick-start](docs/runbooks/URDU_OPERATOR_QUICKSTART.md)
- Commercial & Validation: [30-day pilot charter](docs/commercial/30_DAY_PILOT_AGREEMENT_AND_ACCEPTANCE.md) · [pricing & SLA](docs/commercial/PRICING_AND_SLA_TIERS.md) · [regulatory mapping](docs/commercial/REGULATORY_CONTROL_MAPPING.md) · [EULA/legal checklist](docs/commercial/EULA_AND_LEGAL_BOUNDARY.md) · [sample evidence](docs/commercial/SAMPLE_BEFORE_AFTER_EVIDENCE.md) · [external pentest scope](docs/support/EXTERNAL_PENTEST_SCOPE_TEMPLATE.md) · [discovery & handover](docs/support/CUSTOMER_DISCOVERY_AND_HANDOVER_CHECKLIST.md)
- [Release gate scorecard](docs/support/RELEASE_GATE_SCORECARD.md) · [Security policy](SECURITY.md)
