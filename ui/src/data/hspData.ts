export interface RoleSpec {
  id: 'gw' | 'db' | 'mgmt' | 'idp' | 'dns' | 'app'
  badge: string
  name: string
  hostname: string
  mgmtIp: string
  privIp: string
  trustZone: 'Public Edge' | 'Private Data' | 'Management Bastion' | 'Internal Identity' | 'Internal Core' | 'App Tier'
  accent: string
  portsAllowed: string[]
  macPolicy: string
  luksMode: string
  summary: string
  deployCmd: string
}

export interface OscapRule {
  id: string
  domain: string
  title: string
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM'
  stockStatus: 'FAIL' | 'PASS'
  hspStatus: 'PASS' | 'EXCEPTION'
  controlRef: string
}

export interface TelemetryEvent {
  id: string
  ts: string
  node: string
  source: 'Wazuh FIM' | 'mTLS rsyslog' | 'auditd' | 'OpenSCAP' | 'Restic'
  severity: 'INFO' | 'HIGH' | 'CRITICAL'
  message: string
}

export const HSP_ROLES: RoleSpec[] = [
  {
    id: 'gw',
    badge: 'Role A',
    name: 'Public Web Gateway',
    hostname: 'hsp-gw',
    mgmtIp: '10.20.0.11',
    privIp: '10.30.0.11',
    trustZone: 'Public Edge',
    accent: '#0A84FF',
    portsAllowed: ['80/tcp (redirect)', '443/tcp (TLS 1.2/1.3)', '22/tcp (Mgmt VLAN only)'],
    macPolicy: 'SELinux Enforcing (httpd_t + hsp_gateway.te)',
    luksMode: 'LUKS2 + TPM2 PCR7 + Off-Host Escrow',
    summary: 'Terminates public TLS 1.2/1.3, enforces HSTS/CSP & rate limits, and proxies strictly to private backend tiers.',
    deployCmd: 'sudo bash scripts/install-hsp.sh --role gw'
  },
  {
    id: 'db',
    badge: 'Role B',
    name: 'Private PostgreSQL',
    hostname: 'hsp-db',
    mgmtIp: '10.20.0.20',
    privIp: '10.30.0.20',
    trustZone: 'Private Data',
    accent: '#30D158',
    portsAllowed: ['5432/tcp (10.30.0.0/24 TLS + scram-sha-256)', '22/tcp (Mgmt VLAN only)'],
    macPolicy: 'SELinux Enforcing (postgresql_t + hsp_database.te)',
    luksMode: 'LUKS2 (TPM2 default or Manual Console Opt-In)',
    summary: 'Zero public NIC. Enforces mandatory PostgreSQL TLS, rejects remote superuser logins, and ships pg_dumpall restore drills.',
    deployCmd: 'sudo bash scripts/install-hsp.sh --role db'
  },
  {
    id: 'mgmt',
    badge: 'Role C',
    name: 'Management Bastion',
    hostname: 'hsp-mgmt',
    mgmtIp: '10.20.0.10',
    privIp: '—',
    trustZone: 'Management Bastion',
    accent: '#BF5AF2',
    portsAllowed: ['22/tcp (MFA + Mgmt VLAN)', '6514/tcp (mTLS rsyslog)', '1514-1515/tcp (Wazuh)'],
    macPolicy: 'SELinux Enforcing (syslogd_t + hsp_mgmt.te)',
    luksMode: 'LUKS2 + TPM2 PCR7 + Off-Host Escrow',
    summary: 'Isolated administration jump host, Wazuh FIM/SIEM manager, x509/name mTLS log collector, and immutable backup vault.',
    deployCmd: 'sudo bash scripts/install-hsp.sh --role mgmt'
  },
  {
    id: 'idp',
    badge: 'Role D',
    name: 'Identity Provider (OIDC/LDAP)',
    hostname: 'hsp-idp',
    mgmtIp: '10.20.0.15',
    privIp: '10.30.0.15',
    trustZone: 'Internal Identity',
    accent: '#5E5CE6',
    portsAllowed: ['443/tcp (OIDC Internal)', '636/tcp (LDAPS)', '88/464 (Kerberos)', '22/tcp (Mgmt)'],
    macPolicy: 'SELinux Enforcing + Rootless Podman',
    luksMode: 'LUKS2 + TPM2 PCR7',
    summary: 'Dedicated internal SSO/OIDC & LDAPS authority isolated from public web ingress and database storage.',
    deployCmd: 'sudo bash scripts/install-hsp.sh --role idp'
  },
  {
    id: 'dns',
    badge: 'Role E',
    name: 'DNSSEC Validating Resolver',
    hostname: 'hsp-dns',
    mgmtIp: '10.20.0.12',
    privIp: '—',
    trustZone: 'Internal Core',
    accent: '#64D2FF',
    portsAllowed: ['53/udp+tcp (Campus VLANs only)', '22/tcp (Mgmt VLAN only)'],
    macPolicy: 'SELinux Enforcing (named_t / Unbound)',
    luksMode: 'LUKS2 + TPM2 PCR7',
    summary: 'Hardened Unbound DNSSEC resolver with QNAME minimisation and strict campus allow-lists (blocks amplification).',
    deployCmd: 'sudo bash scripts/install-hsp.sh --role dns'
  },
  {
    id: 'app',
    badge: 'Role F',
    name: 'Rootless App Tier (Quadlet)',
    hostname: 'hsp-app',
    mgmtIp: '10.20.0.16',
    privIp: '10.30.0.16',
    trustZone: 'App Tier',
    accent: '#FF9F0A',
    portsAllowed: ['8080/tcp (from hsp-gw 10.30.0.11 only)', '22/tcp (Mgmt VLAN only)'],
    macPolicy: 'SELinux Enforcing + ReadOnly Rootless Podman',
    luksMode: 'LUKS2 + TPM2 PCR7',
    summary: 'Runs campus portals/workloads inside capability-dropped, read-only rootfs systemd Quadlet containers.',
    deployCmd: 'sudo bash scripts/install-hsp.sh --role app'
  }
]

export const SAMPLE_OSCAP_RULES: OscapRule[] = [
  { id: 'xccdf_rule_selinux_state', domain: 'MAC', title: 'Ensure SELinux state is Enforcing', severity: 'CRITICAL', stockStatus: 'PASS', hspStatus: 'PASS', controlRef: 'CIS 1.3.1.4' },
  { id: 'xccdf_rule_sshd_disable_root_login', domain: 'Identity', title: 'Disable SSH root login (PermitRootLogin no)', severity: 'CRITICAL', stockStatus: 'FAIL', hspStatus: 'PASS', controlRef: 'CIS 5.1.20' },
  { id: 'xccdf_rule_sshd_password_auth', domain: 'Identity', title: 'Enforce SSH key-only + MFA authentication', severity: 'CRITICAL', stockStatus: 'FAIL', hspStatus: 'PASS', controlRef: 'CIS 5.1.18' },
  { id: 'xccdf_rule_nftables_default_drop', domain: 'Network', title: 'Enforce default-deny nftables input policy', severity: 'CRITICAL', stockStatus: 'FAIL', hspStatus: 'PASS', controlRef: 'CIS 4.2.4' },
  { id: 'xccdf_rule_sudo_io_logging', domain: 'Audit', title: 'Require use_pty, log_input, log_output & /var/log/sudo.log', severity: 'HIGH', stockStatus: 'FAIL', hspStatus: 'PASS', controlRef: 'CIS 5.2.3' },
  { id: 'xccdf_rule_rsyslog_mtls_offhost', domain: 'Telemetry', title: 'Forward security logs over x509/name mutual TLS', severity: 'HIGH', stockStatus: 'FAIL', hspStatus: 'PASS', controlRef: 'NIST AU-9' },
  { id: 'xccdf_rule_aide_daily_timer', domain: 'Integrity', title: 'Initialize AIDE database and run daily verification', severity: 'HIGH', stockStatus: 'FAIL', hspStatus: 'PASS', controlRef: 'CIS 6.3.1' },
  { id: 'xccdf_rule_luks2_tpm2_fde', domain: 'Storage', title: 'LUKS2 full-disk encryption with off-host key escrow', severity: 'HIGH', stockStatus: 'FAIL', hspStatus: 'PASS', controlRef: 'NIST SC-28' },
  { id: 'xccdf_rule_kernel_unpriv_bpf', domain: 'Kernel', title: 'Disable unprivileged eBPF (unprivileged_bpf_disabled=1)', severity: 'MEDIUM', stockStatus: 'FAIL', hspStatus: 'PASS', controlRef: 'KSPP' },
  { id: 'xccdf_rule_fips_140_validation', domain: 'Crypto', title: 'Hardware FIPS 140-3 validated module (explicitly excluded v1)', severity: 'MEDIUM', stockStatus: 'FAIL', hspStatus: 'EXCEPTION', controlRef: 'EXC-001' }
]

export const SAMPLE_TELEMETRY: TelemetryEvent[] = [
  { id: 'ev-1', ts: '15:42:08 UTC', node: 'hsp-mgmt', source: 'OpenSCAP', severity: 'INFO', message: 'ssg-rl9-ds.xml benchmark sealed — 0 unresolved CRITICAL findings' },
  { id: 'ev-2', ts: '15:40:51 UTC', node: 'hsp-gw', source: 'mTLS rsyslog', severity: 'INFO', message: 'Verified x509/name client handshake from hsp-gw.hsp.local (10.20.0.11:6514)' },
  { id: 'ev-3', ts: '15:38:19 UTC', node: 'hsp-db', source: 'Restic', severity: 'INFO', message: 'pg_dumpall snapshot encrypted off-host & verified (read-data-subset=5%)' },
  { id: 'ev-4', ts: '15:35:04 UTC', node: 'hsp-gw', source: 'Wazuh FIM', severity: 'HIGH', message: 'Blocked probe on /etc/sudoers; auditd key hsp_sudoers forwarded to hsp-mgmt' },
  { id: 'ev-5', ts: '15:31:44 UTC', node: 'hsp-db', source: 'auditd', severity: 'INFO', message: 'SELinux Enforcing (hsp_database.te) active; private 10.30.0.20:5432 TLS healthy' }
]
