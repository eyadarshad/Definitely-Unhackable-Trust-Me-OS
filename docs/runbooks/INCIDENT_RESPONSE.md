# Incident Response Runbook — Hardened Server Platform (HSP)

Aligned with NIST SP 800-61 Rev. 3.

## 1. Severity Classification
- **S1 Critical:** Active compromise, unauthorized `/etc/sudoers` or identity modification (`auditd` / off-host `rsyslog` alert), or production outage of a supported role.
- **S2 High:** SELinux AVC denial on an exposed service, repeated unauthorized SSH probes on Management Net, or failed OpenSCAP / `hsp-ctl` mandatory check.
- **S3 Normal:** Non-critical configuration drift or expiring TLS certificate (<30 days).

## 2. Immediate Triage (First 15 Minutes)
1. **Preserve Evidence:** Do not reboot immediately. Capture `hsp-evidence-bundle.sh` and inspect off-host logs on `hsp-mgmt` (`/var/log/hsp/remote/`), `/var/log/secure`, and `/var/log/sudo.log`.
2. **Audit Inspection:** Run `ausearch -k hsp_sudoers -k hsp_identity -k hsp_ssh_config`.
3. **Contain:** Isolate compromised host by disconnecting its Application Network virtual NIC or tightening `nftables`, while preserving Management Network forensic access if safe.

## 3. Eradication & Recovery
1. Revoke potentially exposed admin SSH keys (`hsp-breakglass.sh revoke-user <user>`).
2. Rebuild the affected host from clean Rocky Linux 9 Kickstart/Packer media rather than attempting in-place cleanup after a confirmed root compromise.
3. Restore verified application data using `BACKUP_AND_RESTORE.md` and pass OpenSCAP + `hsp-ctl` smoke checks before reconnecting ingress traffic.

## 4. SELinux Denial Triage Rule
- **NEVER** resolve an SELinux denial by running `setenforce 0` or leaving a domain permissive.
- Inspect `ausearch -m avc -ts recent`. Distinguish workload misconfiguration from a genuine policy requirement; verify file contexts (`restorecon`), author a minimal reviewed `.te` module in `policy/selinux/`, and re-verify with `hsp-ctl` and OpenSCAP.
