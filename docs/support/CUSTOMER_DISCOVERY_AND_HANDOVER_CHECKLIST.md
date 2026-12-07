# Customer Discovery, Onboarding & Handover Checklist

*Every procedure below must be verified on-site/in-pilot, and runbooks must be walked through by an operator other than their author.*

## Part A — Pre-Deployment Discovery (Days 1–3)
- [ ] **CPU Compatibility:** Confirm every x86_64 physical/VM host supports at least `x86-64-v2` (Rocky Linux 9 requirement).
- [ ] **Hypervisor / Hardware Inventory:** Record VMware/KVM/bare-metal NICs, UEFI Secure Boot availability, and TPM2/vTPM availability.
- [ ] **Target Workload:** Confirm launch role scope (`gw`, `db`, `mgmt`) and application port/flow matrix.
- [ ] **Identity Integration:** Document existing AD/LDAP/OIDC or local named admin list (`hspadmins`) and MFA token owners.
- [ ] **RPO / RTO & Key Custodian:** Record max data loss (RPO), max downtime (RTO), off-site backup target (`RESTIC_REPOSITORY`), named encryption-key custodian, and restore approver.

## Part B — Deployment & Acceptance Sign-Off
- [ ] Clean Kickstart/Packer installation completed on `gw`, `db`, `mgmt` with SELinux `Enforcing` and `nftables` `policy drop`.
- [ ] Internal/customer CA and mTLS `rsyslog` (`6514`) + Wazuh (`1514/1515`) verified; test alert received on `hsp-mgmt`.
- [ ] LUKS2 encryption verified (`hsp-luks-enroll.sh --status`); recovery key escrowed **off-host** in customer physical safe.
- [ ] OpenSCAP Before/After evidence bundle generated (`hsp-evidence-bundle.sh`) with zero unaccepted mandatory blockers.
- [ ] Encrypted backup + clean-VM restore drill executed and RPO/RTO recorded.
- [ ] Break-glass account provisioned (`hsp-breakglass.sh init-breakglass`) and sealed offline.

## Part C — Independent Admin Walkthrough & Handover
- [ ] Customer admin (not the HSP author) successfully executes: `hsp-status`, `hsp-evidence-bundle.sh`, `hsp-breakglass.sh revoke-user` (test account), and `hsp-restore.sh --verify-only` using English/Urdu quick-start guides.
- [ ] Business-hours support contact, severity matrix (`S1–S4`), and maintenance calendar delivered.
