# Administrator, Identity, MFA & Storage Access Guide

## 1. Access Control Model
- **No Root SSH:** `PermitRootLogin no` is enforced and verified by OpenSCAP and `hsp-ctl` (`HSP-SSH-001`).
- **Named Administrator Accounts:** Every human operator receives an individual account in `hspadmins` / `wheel` with an Ed25519 or FIDO2 (`sk-ssh-ed25519@openssh.com`) hardware key. Never share accounts or private keys.
- **Bastion MFA (TOTP via `google-authenticator`):**
  ```bash
  sudo bash /opt/hsp/scripts/hsp-mfa-enroll.sh enroll-totp <username>
  sudo bash /opt/hsp/scripts/hsp-mfa-enroll.sh enable-ssh-mfa
  ```
- **Logged Least-Privilege Sudo:** `/etc/sudoers.d/99-hsp-sudo` enforces `use_pty`, `log_input`, `log_output`, and writes audit entries to `/var/log/sudo.log` and `/var/log/sudo-io/`.
- **Network Segmentation:** `nftables` allows SSH TCP 22 exclusively from the Management Network (`10.20.0.0/24`).

## 2. LUKS2 Full-Disk Encryption & TPM2 / Recovery Escrow
- **Default (`gw`, `mgmt`):** TPM2-bound auto-unlock (survives unscheduled power outages) + customer-escrowed offline recovery key:
  ```bash
  sudo bash /opt/hsp/scripts/hsp-luks-enroll.sh --status
  sudo bash /opt/hsp/scripts/hsp-luks-enroll.sh --bind-tpm2
  sudo bash /opt/hsp/scripts/hsp-luks-enroll.sh --add-recovery-key /mnt/usb-escrow/<host>-luks.key
  ```
- **Manual Console Unlock Opt-In (Sensitive DB Nodes):**
  ```bash
  sudo bash /opt/hsp/scripts/hsp-luks-enroll.sh --unbind-tpm2
  ```

## 3. Offline Break-Glass & Offboarding
```bash
sudo bash /opt/hsp/scripts/hsp-breakglass.sh init-breakglass
sudo bash /opt/hsp/scripts/hsp-breakglass.sh audit-breakglass
sudo bash /opt/hsp/scripts/hsp-breakglass.sh revoke-user <username>
```
