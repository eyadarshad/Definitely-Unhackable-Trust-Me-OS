<#
.SYNOPSIS
  Hardened Server Platform (HSP) — 3-VM Rocky Linux 9 Commercial Lab Generator (VMware Workstation).
  Creates UEFI Secure Boot VMs (.vmx + growable .vmdk) with segmented NICs and OEMDRV Kickstart ISOs:
    - hsp-gw   (Role A: Hardened Nginx TLS Web Gateway)
    - hsp-db   (Role B: Private PostgreSQL Database Tier)
    - hsp-mgmt (Role C: Management Bastion, mTLS rsyslog Collector, Backup Target)
#>
param(
    [string]$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path,
    [string]$RockyIsoPath = "",
    [switch]$DownloadRockyIso,
    [switch]$LaunchVMware,
    [string]$VMwareDir = "C:\Program Files (x86)\VMware\VMware Workstation"
)

$ErrorActionPreference = "Stop"
$VdiskMgr = Join-Path $VMwareDir "vmware-vdiskmanager.exe"
$VMwareExe = Join-Path $VMwareDir "vmware.exe"
if (-not (Test-Path $VdiskMgr)) {
    throw "vmware-vdiskmanager.exe not found at $VdiskMgr."
}

$IsoDir = Join-Path $ProjectRoot "vmware\iso"
$VmsDir = Join-Path $ProjectRoot "vmware\vms"
$SeedDir = Join-Path $ProjectRoot "vmware\seed-isos"
New-Item -ItemType Directory -Force -Path $IsoDir, $VmsDir, $SeedDir | Out-Null

if ($DownloadRockyIso -and [string]::IsNullOrWhiteSpace($RockyIsoPath)) {
    $RockyIsoPath = Join-Path $IsoDir "Rocky-9-latest-x86_64-minimal.iso"
    if (-not (Test-Path $RockyIsoPath)) {
        $url = "https://download.rockylinux.org/pub/rocky/9/isos/x86_64/Rocky-9-latest-x86_64-minimal.iso"
        Write-Host "[HSP-VMWARE] Downloading Rocky Linux 9 Minimal ISO from $url ..."
        Invoke-WebRequest -Uri $url -OutFile $RockyIsoPath -UseBasicParsing
    }
}

& (Join-Path $PSScriptRoot "build-seed-isos.ps1") -ProjectRoot $ProjectRoot -VMwareDir $VMwareDir

$VmSpecs = @(
    @{ Name = "hsp-gw";    Display = "HSP - Role A Web Gateway (Rocky Linux 9)";       Vcpus = 2; MemMB = 2048; DiskGB = "32GB"; Nic0Type = "nat";      Nic1Type = "hostonly"; Nic2Type = "custom" },
    @{ Name = "hsp-db";    Display = "HSP - Role B Private PostgreSQL (Rocky Linux 9)"; Vcpus = 2; MemMB = 2048; DiskGB = "32GB"; Nic0Type = "hostonly"; Nic1Type = "custom";   Nic2Type = "" },
    @{ Name = "hsp-mgmt";  Display = "HSP - Role C Mgmt Bastion (Rocky Linux 9)";       Vcpus = 2; MemMB = 4096; DiskGB = "40GB"; Nic0Type = "hostonly"; Nic1Type = "nat";      Nic2Type = "" },
    @{ Name = "hsp-vault"; Display = "HSP - Role V Forensic Vault (Rocky Linux 9)";     Vcpus = 2; MemMB = 2048; DiskGB = "40GB"; Nic0Type = "hostonly"; Nic1Type = "";         Nic2Type = "" }
)

foreach ($spec in $VmSpecs) {
    $vmName = $spec.Name
    $vmFolder = Join-Path $VmsDir $vmName
    New-Item -ItemType Directory -Force -Path $vmFolder | Out-Null

    $vmdkPath = Join-Path $vmFolder "$vmName.vmdk"
    if (-not (Test-Path $vmdkPath)) {
        & $VdiskMgr -c -s $spec.DiskGB -a lsilogic -t 0 $vmdkPath | Out-Null
    }

    $seedIso = Join-Path $SeedDir "$vmName-oemdrv.iso"
    $isoAttach = if ($RockyIsoPath -and (Test-Path $RockyIsoPath)) { (Resolve-Path $RockyIsoPath).Path } else { "" }
    $isoStartConnected = if ($isoAttach) { "TRUE" } else { "FALSE" }
    $isoFileEntry = if ($isoAttach) { $isoAttach } else { "auto detect" }
    $isoDevType = if ($isoAttach) { "cdrom-image" } else { "cdrom-raw" }

    $nicLines = @(
        "ethernet0.present = `"TRUE`"",
        "ethernet0.virtualDev = `"vmxnet3`"",
        "ethernet0.connectionType = `"$($spec.Nic0Type)`"",
        "ethernet0.addressType = `"generated`"",
        "ethernet0.startConnected = `"TRUE`""
    )
    if ($spec.Nic1Type) {
        $nicLines += @(
            "ethernet1.present = `"TRUE`"",
            "ethernet1.virtualDev = `"vmxnet3`"",
            "ethernet1.connectionType = `"$($spec.Nic1Type)`"",
            "ethernet1.addressType = `"generated`"",
            "ethernet1.startConnected = `"TRUE`""
        )
        if ($spec.Nic1Type -eq "custom") { $nicLines += "ethernet1.vnet = `"VMnet2`"" }
    }
    if ($spec.Nic2Type) {
        $nicLines += @(
            "ethernet2.present = `"TRUE`"",
            "ethernet2.virtualDev = `"vmxnet3`"",
            "ethernet2.connectionType = `"$($spec.Nic2Type)`"",
            "ethernet2.vnet = `"VMnet2`"",
            "ethernet2.addressType = `"generated`"",
            "ethernet2.startConnected = `"TRUE`""
        )
    }

    $vmxContent = @"
.encoding = "windows-1252"
config.version = "8"
virtualHW.version = "21"
displayName = "$($spec.Display)"
guestOS = "rhel9-64"
annotation = "Hardened Server Platform (HSP) v1.0.0-rc2 | Role: $vmName | UEFI Secure Boot | Rocky Linux 9"

firmware = "efi"
uefi.secureBoot.enabled = "TRUE"

# To enable vTPM for LUKS2 TPM2 auto-unlock in VMware Workstation, encrypt the VM and uncomment:
# vtpm.present = "TRUE"

numvcpus = "$($spec.Vcpus)"
cpuid.coresPerSocket = "$($spec.Vcpus)"
memsize = "$($spec.MemMB)"

scsi0.present = "TRUE"
scsi0.virtualDev = "lsilogic"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "$vmName.vmdk"

sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.deviceType = "$isoDevType"
sata0:0.fileName = "$isoFileEntry"
sata0:0.startConnected = "$isoStartConnected"

sata0:1.present = "TRUE"
sata0:1.deviceType = "cdrom-image"
sata0:1.fileName = "$seedIso"
sata0:1.startConnected = "TRUE"

$($nicLines -join "`r`n")

floppy0.present = "FALSE"
sound.present = "FALSE"
serial0.present = "FALSE"
parallel0.present = "FALSE"
isolation.tools.hgfs.disable = "TRUE"
tools.syncTime = "TRUE"
"@

    $vmxPath = Join-Path $vmFolder "$vmName.vmx"
    Set-Content -Path $vmxPath -Value $vmxContent -Encoding ASCII
    Write-Host "  READY: $vmxPath"
}

if ($LaunchVMware -and (Test-Path $VMwareExe)) {
    Start-Process -FilePath $VMwareExe -ArgumentList "`"$(Join-Path $VmsDir 'hsp-gw\hsp-gw.vmx')`""
}
