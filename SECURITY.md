# Security Policy & Vulnerability Disclosure — Hardened Server Platform (HSP)

## Supported Versions

| Release Line | Base OS | Status | Security Support |
|---|---|---|---|
| `1.0.x` (HSP Baseline 1.0) | Rocky Linux 9 / AlmaLinux 9 (`x86-64-v2`) | Phase 1 Commercial Engineering Candidate | Maintained by HSP team (business-hours triage PKT / UTC+5) |
| Upstream Rocky Linux 9 | Rocky Enterprise Software Foundation | Upstream OS lifecycle | Controlled by upstream (not an HSP vendor guarantee) |

> **Honest Assurance Statement:** HSP reports *measured hardening against HSP Baseline 1.0*, assessed via **OpenSCAP** (`ssg-rl9-ds.xml`) mapped to CIS Rocky Linux 9 and NIST SP 800-53. HSP does **not** claim FIPS 140-3 validation, formal CIS/ISO 27001 certification, SLSA certification, or immunity from compromise.

## Reporting a Vulnerability

Please report suspected vulnerabilities in HSP Ansible roles, Kickstart/Packer templates, SELinux modules, `nftables` policies, or `hsp-ctl` smoke-check code responsibly:

- **Security Contact:** `security@hsp-project.local` (replace with verified organization domain before public GA)
- **Expected Acknowledgment:** Within 2 business days
- **Triage & Remediation Targets:**
  - **S1 Critical** (remote code execution, privilege escalation, auth bypass): Triage within 24 hours; patch advisory once verified through CI/Pilot gates.
  - **S2 High** (SELinux bypass, firewall policy leak, memory safety flaw in `hsp-ctl`): Triage within 48 hours.
  - **S3 Medium / Low:** Evaluated for next scheduled maintenance release.

## Coordinated Disclosure & Authorized Testing

- Do not test against systems you are not explicitly authorized to assess.
- External penetration testing requires written scope, permitted dates, source IP allowlist, data-handling rules, and an emergency stop contact.
- Never submit private keys, customer logs, or unredacted PII in vulnerability reports.

## Release Blocker Policy

No release may be promoted to `stable` if:
- Any unresolved S1 Critical security finding exists;
- OpenSCAP baseline scan contains unaccepted mandatory failures without an authorized, expiring exception;
- Any ASan/UBSan memory error occurs in `hsp-ctl`;
- Clean-VM installation or clean-VM backup restore fails.
