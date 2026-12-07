# Staged Updates & Honest Rollback Policy (Rocky Linux 9)

## 1. Staged Promotion Rings
All vendor additions and security updates are promoted sequentially via `ansible/playbooks/update-ring.yml`:
1. **CI Ring:** Automated `verify_project.py`, `hsp-ctl` ASan/UBSan tests, and clean-VM validation.
2. **Internal Ring:** Vendor lab VMs (`hsp-gw`, `hsp-db`, `hsp-mgmt`).
3. **Pilot Ring:** Non-critical customer systems with explicit acceptance.
4. **Stable Ring:** Production deployments during scheduled maintenance windows.

## 2. Honest Rollback Matrix
HSP explicitly **does not claim universal atomic rollback** in v1.0, because RPM downgrades cannot safely reverse database schema migrations or application data changes (atomic image-based `bootc` updates are planned for v2.0).

| Component | Supported Rollback Method | Limits & Notes |
|---|---|---|
| **Linux Kernel** | Reboot into previous Rocky 9 kernel via GRUB2 menu | Supported; verify Secure Boot & SELinux (`getenforce`) after boot. |
| **RPM Package** | `dnf history undo <transaction-id>` | Supported for stateless packages; re-run OpenSCAP + `hsp-ctl` afterward. |
| **VM Snapshot** | Revert to pre-maintenance VMware/KVM snapshot | Lab/pilot only; never rely solely on snapshots for production DBs. |
| **Role B Database (`hsp-db`)** | Application-consistent `pg_dumpall` restore via `hsp-restore.sh` | Package downgrade NEVER reverses SQL schema changes. |
| **Interrupted DNF Update** | `dnf check` / `dnf distro-sync` then re-run OpenSCAP & `hsp-ctl` | Documented and drilled in acceptance testing. |
