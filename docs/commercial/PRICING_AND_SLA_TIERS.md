# Hardened Server Platform (HSP) — Pricing Structure, TCO Anchor & Support SLA

## 1. Three-Number Commercial Pricing Model

HSP keeps commercial proposals transparent with three simple numbers (exact PKR/USD rates set per regional contract):

| # | Pricing Component | Scope | Billing Cadence |
|---|---|---|---|
| **1** | **Fixed-Fee Onboarding & Hardening Deployment** | Environment discovery, 3-role Rocky Linux 9 deployment (`gw`, `db`, `mgmt`), AD/LDAP/network integration, LUKS2/TPM2 escrow setup, OpenSCAP Before/After evidence bundle, initial restore drill, and English/Urdu admin handover | One-time fixed project fee |
| **2** | **Annual Per-Node Maintenance & Support Retainer** | Signed overlay updates (staged rings), OpenSCAP drift & quarterly evidence pack refresh, CVE advisory triage, configuration updates, and business-hours support | Annual per-node fee |
| **3** | **Optional Managed Operations Retainer** | Active Wazuh alert triage, vendor-coordinated patch windows, quarterly rehearsed restore drills, and annual internal security review *(offered only once staffed rota exists)* | Monthly or annual retainer |

> **Editions:** **Community / Lab** (public repo + ISO/Kickstart templates, community support) remains **free** to maximize adoption and trust.

## 2. TCO Comparison Anchor (Why Buyers Choose HSP)

| Alternative | Annual Cost & Operational Reality |
|---|---|
| **Hiring 1 Dedicated Linux Security Engineer** | Full-time salary + overhead, single-point-of-failure turnover risk, months to build OpenSCAP/Wazuh/Restic automation from scratch |
| **RHEL + Commercial Security Consulting** | Per-socket/per-node RHEL licensing + high-rate external consulting hours with no local Urdu/English runbook handover |
| **DIY Unhardened Rocky/Ubuntu** | Free OS, zero out-of-the-box CIS/NIST evidence, fragmented logging, untested backups (high ransomware exposure) |
| **HSP (Rocky Linux 9 + OpenSCAP + Wazuh + Restic)** | **$0 upstream OS licensing**, pre-built role automation, auditor-ready Before/After OpenSCAP bundle, and local business-hours SLA |

## 3. Initial Support SLA Matrix (Business Hours)

- **Support Window:** Monday–Friday, 09:00–18:00 PKT (UTC+5), excluding public holidays. **No 24/7 SLA is claimed** until a dedicated on-call rotation is staffed and tested.

| Severity | Definition | Initial Triage Target |
|---|---|---|
| **S1 Critical** | Production outage of a supported HSP role or credible active compromise indicator | 4 business hours (same-day escalation) |
| **S2 High** | Major degradation or high-severity vulnerability with viable workaround | 1 business day |
| **S3 Normal** | Non-critical defect, OpenSCAP exception review, or configuration change | 2 business days |
| **S4 Request** | Documentation, general inquiry, or training request | 3 business days |

*Note: Response/triage targets are not resolution guarantees; customer prerequisites (network reachability, valid backups, unaltered SELinux/firewall baselines) apply.*
