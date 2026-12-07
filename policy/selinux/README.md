# SELinux Governance Policy (Rocky Linux 9)

- **Mandatory State:** SELinux MUST remain `enforcing` (`targeted` policy) on every HSP node at boot and runtime.
- **Zero Workarounds:** No production runbook or support ticket may instruct operators to run `setenforce 0` or add `permissive` domains.
- **Minimal Modules Only:** Never load raw `audit2allow -M` output without line-by-line peer review. Custom `.te` modules live in `policy/selinux/`, are compiled with `checkmodule` + `semodule_package`, and are verified in CI.
- **File Contexts:** Custom TLS paths (`/etc/hsp/tls(/.*)?`) are labeled `cert_t` via `semanage fcontext` + `restorecon -Rv /etc/hsp/tls` rather than weakening `httpd_t` or `postgresql_t`.
