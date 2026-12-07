# Threat Model & Trust Boundaries — Hardened Server Platform (HSP)

## 1. Security Principle: One Server, One Primary Trust Role
Co-locating public web applications, identity providers, databases, monitoring, and backup targets on one host concentrates unrelated trust domains. HSP enforces strict separation across three commercial runtime roles on **Rocky Linux 9** (`x86-64-v2`):

1. **Untrusted Public Edge (`hsp-gw` — Role A):** Exposes only TCP 80/443 on the public/App NIC (`eth0`). Terminates TLS 1.2/1.3 and proxies to loopback or private backends. SSH is restricted to the Management VLAN (`10.20.0.0/24` on `eth1`).
2. **Private Data Tier (`hsp-db` — Role B):** Zero public NIC. Accepts PostgreSQL TLS (`scram-sha-256`, non-superuser only) exclusively from the private App/GW VLAN (`10.30.0.0/24` on `eth1:5432`) and SSH/mTLS telemetry on Management VLAN (`eth0: 10.20.0.20`).
3. **Management Bastion & Log Collector (`hsp-mgmt` — Role C):** Management VLAN only (`10.20.0.10`). Hosts mutual-TLS `rsyslog` aggregation (`6514`, `x509/name`) and isolated encrypted backup storage.

## 2. STRIDE Threat Matrix & Implemented Mitigations

| Threat Category | Attack Scenario | HSP Mitigation & Verification |
|---|---|---|
| **Spoofing** | SSH brute-force or root credential stuffing from public network | `PermitRootLogin no`, `PasswordAuthentication no`, Ed25519/FIDO2 keys, `nftables` restricts SSH to Mgmt Net (`hsp-ctl` `HSP-SSH-001/002`, `HSP-NET-001`). |
| **Tampering** | Unauthorized edit to `/etc/sudoers`, `/etc/shadow`, `sshd_config`, `nftables`, or SELinux | `auditd` watch rules + off-host mTLS `rsyslog` forwarding + SELinux enforcing (`policy/selinux/hsp_gateway.te`) + OpenSCAP drift scans. |
| **Repudiation** | Admin denies running a privileged command or break-glass session | Named admin accounts (`hspadmins`), zero shared accounts, `sudo` I/O logging (`log_input`, `log_output`, `/var/log/sudo.log`), off-host mTLS `rsyslog`, and `hsp-breakglass.sh audit-breakglass`. |
| **Information Disclosure** | Stolen disk/VMDK; backup key exposed alongside backup; SUID core dumps | LUKS2 FDE (TPM2 unlock + off-host recovery key), `hsp-backup.sh` enforces off-host `HSP_BACKUP_KEY_FILE` (refuses `/etc/hsp/*`), `fs.suid_dumpable=0`, `kptr_restrict=2`, `dmesg_restrict=1`. |
| **Denial of Service** | SYN flood, HTTP request flood, unauthenticated collector flooding | `net.ipv4.tcp_syncookies=1`, Nginx `limit_req`/`limit_conn`, systemd `MemoryMax`/`TasksMax`, deprecated unauthenticated `9443` TCP listener retired in favor of `x509/name` mTLS `rsyslog`. |
| **Elevation of Privilege** | Nginx compromise escaping to host; SELinux weakened via `setenforce 0` | SELinux enforcing (`httpd_t`), minimal `hsp_gateway.te`, systemd `ProtectSystem=strict` + `NoNewPrivileges=yes`, and strict `hsp-ctl` ELF hardening (`PIE` + Full `RELRO`). |

## 3. Explicit Out-of-Scope & Residual Risks
- Physical host/hypervisor compromise outside UEFI Secure Boot + TPM2/LUKS2 recovery escrow.
- Vulnerabilities inside customer-deployed web applications behind `hsp-gw`.
- Upstream Rocky Linux package supply chain prior to vendor GPG verification.
