# Backup, Disaster Recovery & Clean-VM Restore Runbook

> **Engineering Rule:** A backup job reporting "success" is NOT proof of recoverability. A backup is marked **proven** only after a rehearsed restore to a clean Rocky Linux 9 VM.

## 1. Customer Recovery Objectives (Record Per Deployment)
- **RPO (Max Data Loss):** 24 hours (daily encrypted backup) — adjust per customer SLA.
- **RTO (Max Recovery Time):** 60 minutes (clean Rocky 9 Kickstart/Packer VM + `hsp-restore.sh`).
- **Encryption Key Custody:** Customer-escrowed offline key (`HSP_BACKUP_KEY_FILE` or `RESTIC_PASSWORD_FILE`), **NEVER** stored under `/etc/hsp`, `/var/backups/hsp`, or inside the backup archive itself (both scripts fail closed if violated).

## 2. Option A — Deduplicated Off-Site Backups via Restic (Recommended for Production)
```bash
export RESTIC_REPOSITORY="sftp:hspbackup@10.20.0.10:/var/backups/hsp/gw-repo"
export RESTIC_PASSWORD_FILE="/mnt/usb-escrow/restic-gw.pass"
sudo -E bash /opt/hsp/scripts/hsp-restic-backup.sh init
sudo -E bash /opt/hsp/scripts/hsp-restic-backup.sh backup gw
sudo -E bash /opt/hsp/scripts/hsp-restic-backup.sh verify
```

## 3. Option B — Standalone Encrypted Archive (`hsp-backup.sh` / `hsp-restore.sh`)
```bash
sudo HSP_BACKUP_KEY_FILE=/mnt/usb-escrow/hsp-backup.key \
     bash /opt/hsp/scripts/hsp-backup.sh gw /var/backups/hsp
```
Transfer the `.tar.gz.enc` and `.sha256` files off-host to `hsp-mgmt` or immutable storage.

## 4. Clean-VM Restore Rehearsal
1. Boot a fresh Rocky Linux 9 VM using the corresponding `hsp-<role>-oemdrv.iso` or Packer golden image.
2. Verify archive integrity & decryption without mutating the live system first:
   ```bash
   sudo HSP_BACKUP_KEY_FILE=/mnt/usb-escrow/hsp-backup.key \
        bash /opt/hsp/scripts/hsp-restore.sh /tmp/hsp-gw-*.tar.gz.enc --verify-only
   ```
3. Perform full restore & post-restore verification:
   ```bash
   sudo HSP_BACKUP_KEY_FILE=/mnt/usb-escrow/hsp-backup.key \
        bash /opt/hsp/scripts/hsp-restore.sh /tmp/hsp-gw-*.tar.gz.enc
   ```
4. Verify Role A HTTPS (`curl -ksSf https://127.0.0.1/healthz`) or Role B PostgreSQL data integrity (`psql`), then log the restore-test date.
