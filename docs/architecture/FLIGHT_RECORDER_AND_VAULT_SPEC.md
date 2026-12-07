# Hardened Server Platform (HSP) — Flight Recorder & `hsp-vault` Specification ("Insurance-Ready Evidence")

**Status:** Locked Engineering & Commercial Add-On Specification (v1.0 -> v1.1/v2)  
**Product Positioning:** Named add-on to the **Institution** tier (*"Insurance-Ready Evidence"* + annual breach drill)  
**Core Promise:** *"We can't promise you won't be breached; we promise you won't be blind."*  
**Pre-Condition:** Implement **only after** Phase 1 P0 fixes and the Rocky Linux 9 + Packer/Ansible foundation are verified end-to-end.

---

## 1. Purpose & What the Flight Recorder Must Prove

Modern AI-assisted intrusions move from initial foothold to log wiping and exfiltration in minutes. When an institution is breached, insurers, regulators, and panel DFIR firms ask four questions before paying claims or closing investigations:

1. **What happened, and when?** (Initial access vector, dwell time, privilege escalation, lateral movement, persistence, exfiltration).
2. **What was touched or taken?** (Which hosts, accounts, files, and database tables were accessed—and critically, **which were verified clean** so the insurer does not assume a 100% total breach).
3. **What did it cost?** (Exact downtime window / RTO, unrecoverable data window / RPO, exfiltrated byte volume by destination, responder remediation actions).
4. **Can you prove the record wasn't altered?** (Unbroken cryptographic chain of custody that survives `root` compromise on the production hosts).

> **Design Principle:** Hiding a logger inside a hacked OS is a fragile secondary layer at best—once an attacker holds `root`, they own that kernel. Real survivability comes from placing evidence **out of the attacker's reach** (off-host, ingest-only, append-only, externally anchored) and treating **silence/heartbeat gaps as positive evidence of tampering**.

---

## 2. Locked Architecture

### 2.1 Separate `hsp-vault` Role (Never Co-Located on `hsp-mgmt`)
`hsp-mgmt` is the administration bastion (the most-touched and most likely target for lateral compromise). Therefore, the Flight Recorder introduces a **dedicated `hsp-vault` role** (`10.20.0.18` on Management/Audit VLAN):

- **Ingest-Only Exposure:** Managed hosts (`hsp-gw`, `hsp-db`, `hsp-mgmt`, `hsp-idp`, `hsp-dns`, `hsp-app`) can **push** telemetry over authenticated `x509/name` mutual-TLS (`rsyslog` port `6514` / signed heartbeat endpoint). Managed hosts have **zero read, list, overwrite, or delete permissions** on `hsp-vault`.
- **No Interactive Logins:** SSH password and routine SSH admin logins are disabled on `hsp-vault`. Access is console break-glass only, governed by **two-person access control** (split custody / dual approval) to mitigate insider threats.
- **Vault-Side Receipt Timestamps:** `hsp-vault` stamps every ingested batch on receipt using its own `chrony`/NTS-synchronized clock—never trusting the clock of a potentially compromised host.
- **Append-Only Storage (12+ Month Retention):** Backed by **Restic append-only repository** (`rest-server --append-only`) or **MinIO / S3 Object Lock in Compliance Mode** (never ZFS/Btrfs hacks on Rocky 9, which require unsupported/third-party kernel modules).

### 2.2 In-Host Capture (Hard to Blind)
- **`auditd -e 2` (Production Immutable Mode):** Flip `# -e 2` in `profiles/baseline/audit-hsp.rules` for production builds so kernel audit rules cannot be modified or deleted (`auditctl -D` fails) until reboot. A forced reboot itself generates an alert/heartbeat gap.
- **Immediate Off-Host mTLS Streaming:** Local `/var/log/audit` and journald act strictly as short-lived buffers; `rsyslog` streams `auditd` (`execve`, identity, `sudoers`, `sshd`, MAC), `authpriv`, and `sudo` I/O metadata in real time over `x509/name` mutual TLS.
- **v1.1 Additions (Deferred from v1.0):** `pgaudit` on `hsp-db` (recording statements, tables, and roles) and tuned file/DB/DNS honeytokens (explicitly excluding backup jobs and vulnerability scanners).

### 2.3 Out-of-Band Capture (v1.1 / v2 — True "Undercover" Visibility)
- **Passive Network Flow & Packet Sensor (Zeek / Suricata):** Port-mirrored traffic (SPAN / hypervisor mirror) feeds a passive, IP-less capture NIC. Records long-term flow logs (`orig_bytes` / `resp_bytes` per destination for exfiltration quantification and negative proof) plus a 24–72h ring buffer of PCAPs.
  - *Platform Note:* Confirm hypervisor mirror support before promising (e.g., VMware port mirroring requires a Distributed Switch; TLS metadata only unless decryption keys are escrowed).
- **Hypervisor Memory & Disk Snapshots:** On a high-confidence tripwire alert, the external hypervisor layer snapshots VM RAM + disk and moves the guest to a quarantine VLAN—keeping the VM running so volatile in-memory evidence survives.

### 2.4 Tamper Evidence, Key Separation & Heartbeats
- **Rolling Hash Chain (Online TPM/HSM Key):** Every ingested log segment on `hsp-vault` includes `SHA-256(seq || receipt_ts || payload_sha256 || prev_hash)`, signed continuously by an **online key bound to `hsp-vault`'s TPM2 or HSM** (never claim an "offline" key signs every minute).
- **Offline Root Key:** Kept strictly offline (YubiKey / physical vault) and used **only** to certify or rotate the online vault signing keys.
- **Scheduled External Anchoring:** Periodically anchor the chain head hash externally via an **RFC 3161 Time-Stamping Authority (TSA)** or **OpenTimestamps**, proving log integrity even if `hsp-vault` itself is later compromised.
- **Signed Host Heartbeats:** Every protected node emits a periodic signed heartbeat (e.g., every 30s). **Silence is evidence:** a heartbeat dropout at `02:14:07Z` pinpoints the exact second an attacker killed the telemetry agent or severed networking.

---

## 3. Staged Delivery Scope (Strict Discipline)

| Release | Included Capabilities | Explicitly Deferred |
|---|---|---|
| **v1.0 (Initial Commercial Add-On)** | 1. `auditd -e 2` + real-time mTLS `rsyslog` stream to dedicated `hsp-vault`<br>2. Append-only storage (Restic append-only or MinIO Object Lock, 12+ mo)<br>3. Online TPM/HSM-signed hash chain + RFC 3161 / OpenTimestamps anchoring + signed heartbeats<br>4. `hsp-incident freeze` generating the signed Incident Evidence Pack<br>5. Recorded live breach-and-reconstruction demo | `pgaudit`, Zeek flow/PCAP tap, hypervisor snapshots, honeytokens, eBPF, auto-filled loss worksheet |
| **v1.1** | `pgaudit` on `hsp-db`, Zeek/Suricata flow capture, tuned file/DB/DNS canary honeytokens, hypervisor snapshot & quarantine automation | eBPF telemetry, full PCAP sensor, auto-filled loss worksheet |
| **v2.0** | eBPF kernel telemetry, dedicated out-of-band packet sensor, automated Velociraptor/AVML memory capture, automated cyber-insurance loss worksheet | — |

**Custom Code Rule:** Avoid custom C daemons. Build on `auditd`, `rsyslog`/Vector, `Wazuh`, `pgaudit`, `Zeek`, `restic`/MinIO Object Lock, and `Velociraptor`/`AVML`. Write **only** a small, auditable hash-chain sealer/verifier and the `hsp-incident freeze` packager.

---

## 4. `hsp-incident freeze` & Incident Evidence Pack Format

Running `hsp-incident freeze --incident-id INC-YYYY-NNN --from <UTC> --to <UTC>` on `hsp-vault` (with two-person authorization) snapshots available evidence, freezes log retention locks, and produces a portable open-format directory:

```text
INC-2026-001-evidence-pack/
├── evidence-pack.json          # Master metadata: incident ID, vault clock, chain head, coverage & gaps
├── timeline-attck.json         # Chronological merged timeline mapped to MITRE ATT&CK tactics
├── blast-radius-matrix.json    # Per-role status: COMPROMISED | SUSPECTED | VERIFIED_CLEAN (with proof basis)
├── heartbeat-gaps.json         # Exact timestamps of any telemetry dropouts or host reboots
├── exfil-and-flows.json        # Outbound byte counts by destination (when Zeek tap active; else marked N/A)
├── rpo-rto-ledger.json         # Outage start/end, last pre-incident clean Restic snapshot, restore proof
├── file-and-persistence-diff.json # AIDE / Wazuh FIM changes, new users/keys/systemd units
├── post-rebuild-oscap.html     # Clean OpenSCAP scan after host rebuild/recovery
├── chain-of-custody.jsonl      # Who triggered freeze, accessed pack, and exported hashes
├── coverage-and-limits.md      # Explicit statement of sensor coverage, blind spots, and pre-gap limits
├── logs/                       # Hash-chained sealed log slices (.jsonl + RFC 3161 .tsr proofs)
├── SHA256SUMS                  # SHA-256 manifest of every file in the pack
└── SHA256SUMS.asc              # Detached signature from vault signing key
```

### Mandatory `coverage-and-limits.md` Disclosures
Every Evidence Pack **must** explicitly state:
- Which hosts and network paths were covered vs. unmonitored during `[from, to]`.
- Any heartbeat gaps or network partitions (never claim "zero exfiltration" across an unmonitored gap or path without flow capture).
- That `pgaudit` (in v1.1+) logs statements, tables, and roles—**not** row counts returned (volume proof comes from network flows).

---

## 5. Staged Breach & Timeline Reconstruction Demo Script (v1.0 Proof)

A repeatable 10-minute lab demonstration proving *"We can't promise you won't be breached; we promise you won't be blind"*:

1. **Pre-Flight (t = 0):** Show `hsp-gw` (`10.20.0.11`) and `hsp-db` (`10.20.0.20`) streaming healthy signed heartbeats and `auditd -e 2` logs into `hsp-vault` (`10.20.0.18`). Verify hash-chain integrity is green.
2. **Simulated Root Compromise (t + 1m):** On `hsp-gw`, simulate an attacker gaining `root`, staging a dummy dataset archive in `/tmp/exfil.tar.gz`, attempting `auditctl -D` (demonstrate **kernel rejection** due to `-e 2`), running `systemctl stop rsyslog`, and executing `rm -rf /var/log/*`.
3. **Vault Freeze & Reconstruction (t + 4m):** On `hsp-vault`, run `hsp-incident freeze --incident-id DEMO-001`. Show:
   - All pre-kill `execve` commands (`tar`, `auditctl -D`, `systemctl stop rsyslog`, `rm -rf /var/log`) intact in the append-only vault.
   - The exact millisecond `hsp-gw` heartbeat went silent (`heartbeat-gaps.json`).
   - `hsp-db` verified untouched in `blast-radius-matrix.json` + intact pre-incident Restic backup ready for clean-VM rebuild.
   - Sealed `SHA256SUMS.asc` and RFC 3161 timestamp anchor verified cleanly.

---

## 6. Legal, Privacy, Governance & Market Validation Rules

1. **Privacy, Redaction & Secrets in Logs:** `sudo` I/O logs (`log_input`) can capture typed passwords/secrets, and `auditd`/auth logs contain PII. Enforce strict retention limits (12+ months only on `hsp-vault` under legal/audit policy), PII redaction on exported summaries where permitted, and **two-person vault access** against insider abuse.
2. **External Legal & Forensic Review:** Before marketing *"Insurance-Ready Evidence"*, have legal counsel and an independent DFIR firm review evidence handling, admissibility, and data privacy under applicable local law.
3. **No Insurance Payout Guarantees:** HSP provides verified technical facts. Insurers, adjusters, and their panel IR firms make claim and premium decisions. **Interview 2–3 cyber-insurance brokers** before finalizing the Evidence Pack schema, and never promise claim payouts or premium discounts.
