# Setting up HSP on a Rocky Linux 9 Device or Lab

## Path A — Clean Rocky Linux 9 VM or Server

1. Install git and clone:
   ```bash
   sudo dnf install -y git
   git clone https://github.com/Shahzaib-Pervez/Hardened-Server-Platform.git
   cd Hardened-Server-Platform
   ```
2. Deploy a single primary trust role (`gw`, `db`, or `mgmt`) via the unified Ansible installer:
   ```bash
   sudo bash scripts/install-hsp.sh --role gw
   ```
3. Verify status, OpenSCAP evidence bundle, and acceptance gates:
   ```bash
   sudo hsp-status
   sudo bash /opt/hsp/tests/integration/run_integration_tests.sh gw
   ```

> **Safety:** `sshd` disables password and root login. Ensure your SSH public key is installed in `authorized_keys` (or work from the local console) before running the installer over SSH.

## Path B — Windows Laptop with VMware Workstation (3-VM Rocky Linux 9 Lab)

1. From PowerShell inside the cloned repo:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   .\vmware\setup-vmware-lab.ps1 -DownloadRockyIso -LaunchVMware
   # Or with a local Rocky 9 ISO:
   .\vmware\setup-vmware-lab.ps1 -RockyIsoPath "C:\path\to\Rocky-9-latest-x86_64-minimal.iso" -LaunchVMware
   ```
2. Boot `hsp-mgmt`, `hsp-db`, and `hsp-gw`. Anaconda automatically detects the `OEMDRV` Kickstart CD-ROM (`ks.cfg`), provisions LUKS2 + SELinux enforcing + static VLAN IPs (`10.20.0.x` / `10.30.0.x`), and runs `install-hsp.sh`.

## Day-to-Day Commands

| Task | Command |
|---|---|
| Host status & SELinux/smoke summary | `sudo hsp-status` |
| Generate OpenSCAP + SBOM evidence bundle | `sudo bash /opt/hsp/scripts/hsp-evidence-bundle.sh gw` |
| 5-second post-deploy smoke check | `sudo hsp-ctl --role gw --output /var/lib/hsp/evidence/latest-smoke.json` |
| Acceptance tests | `sudo bash /opt/hsp/tests/integration/run_integration_tests.sh gw` |
| Encrypted backup (external key required) | `sudo HSP_BACKUP_KEY_FILE=/mnt/escrow/hsp.key bash /opt/hsp/scripts/hsp-backup.sh gw /var/backups/hsp` |
| Verify encrypted backup | `sudo HSP_BACKUP_KEY_FILE=/mnt/escrow/hsp.key bash /opt/hsp/scripts/hsp-restore.sh <file>.enc --verify-only` |
| Break-glass / revoke user | `sudo bash /opt/hsp/scripts/hsp-breakglass.sh <init-breakglass\|revoke-user NAME\|audit-breakglass>` |
