# VMware Workstation & Rocky Linux 9 Installation Guide

## Path A: Unattended 3-VM VMware Workstation Lab

### Prerequisites
- VMware Workstation 17+ on Windows 10/11 (`x86_64` virtualization enabled).
- Official **Rocky Linux 9 Minimal** ISO (`Rocky-9-latest-x86_64-minimal.iso`).
- Note on vTPM/LUKS2: To test TPM2 unattended LUKS2 unlock in VMware Workstation, enable VM encryption and uncomment `vtpm.present = "TRUE"` in the generated `.vmx` (or let Kickstart fall back cleanly when testing without vTPM).

### Step 1: Generate the 3 VMs & `OEMDRV` Kickstart Seed ISOs
```powershell
.\vmware\setup-vmware-lab.ps1 -RockyIsoPath "C:\Downloads\Rocky-9-latest-x86_64-minimal.iso" -LaunchVMware
# Or auto-download:
.\vmware\setup-vmware-lab.ps1 -DownloadRockyIso -LaunchVMware
```

### Step 2: Boot & Verify
1. Power on `hsp-mgmt`, `hsp-db`, and `hsp-gw` (UEFI Secure Boot enabled).
2. Anaconda detects the attached `OEMDRV` ISO (`ks.cfg`) and provisions Rocky Linux 9 with SELinux enforcing and deterministic VLAN IPs (`10.20.0.10`, `10.20.0.20`/`10.30.0.20`, `10.20.0.11`/`10.30.0.11`).
3. Verify each node:
   ```bash
   sudo hsp-status
   sudo bash /opt/hsp/tests/integration/run_integration_tests.sh <gw|db|mgmt>
   ```
