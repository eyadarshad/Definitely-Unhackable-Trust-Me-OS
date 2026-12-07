# Hardened Server Platform (HSP) — 30-Day Fixed-Scope Pilot Agreement & Acceptance Charter

**Purpose:** De-risk institutional adoption with fixed scope, measurable exit gates, zero vendor lock-in, and pre-agreed conversion terms.

---

## 1. Pilot Scope
- **Environment:** Non-production or staging deployment of **3 Rocky Linux 9 nodes** (`hsp-gw`, `hsp-db`, `hsp-mgmt`) hosting one agreed workload (e.g., internal web portal or staging LMS).
- **Duration:** 30 calendar days from completion of Day-1 environment discovery.
- **Zero Lock-In Guarantee:** All deliverables use standard Rocky Linux 9, Ansible playbooks, OpenSCAP, SELinux, Wazuh, and Restic. At the end of the pilot—even if the institution declines to convert—the customer retains full configs, keys, and documentation with zero proprietary lock-in.

## 2. Measurable Pilot Success Criteria (Pre-Agreed Before Start)

| # | Acceptance Gate | Verification Method | Pass Target |
|---|---|---|---|
| 1 | **Clean Reproducible Deploy** | Provision `gw`, `db`, `mgmt` via Kickstart/Packer + `site.yml` | Deploy completed in < 30 min per node from Golden Image |
| 2 | **OpenSCAP Compliance Delta** | `hsp-openscap-audit.sh` Before vs. After scan (`ssg-rl9-ds.xml`) | Significant reduction in failed rules; **0 unresolved CRITICAL findings**; all deviations logged in `exceptions.json` |
| 3 | **SELinux & Segmentation** | `getenforce`, `nft list ruleset`, negative port probes | SELinux `Enforcing` on all 3 nodes; `hsp-db:5432` & `hsp-mgmt` unreachable from public network |
| 4 | **Centralized Alert Delivery** | Simulated `authpriv` / FIM tamper event on `hsp-gw` | Event received & logged on `hsp-mgmt` via mTLS `rsyslog` / Wazuh within 60 seconds |
| 5 | **Clean-VM Backup & Restore** | `hsp-backup.sh` / `hsp-restic-backup.sh` + clean-VM restore drill | Restore succeeds within customer RPO (<= 24h) and RTO (<= 60m); DB/HTTP health verified |
| 6 | **Admin Walkthrough** | Customer sysadmin (non-author) runs daily ops & break-glass check | Customer IT confirms runbooks (English/Urdu) are clear and operable |

## 3. Commercial Conversion & Reference Discount
- **Conversion Trigger:** If all 6 gates above pass at Day 30 (verified jointly by customer IT and HSP), the pilot converts into the **Institution Production Support Contract** under the pre-agreed 3-number pricing schedule.
- **First-Reference Discount Option:** For early anchor institutions, HSP offers a steep Year-1 onboarding/retainer discount in exchange for: (1) permission to display institution name/logo, (2) a short IT-director quote, and (3) publication of a redacted Before/After OpenSCAP case study.
