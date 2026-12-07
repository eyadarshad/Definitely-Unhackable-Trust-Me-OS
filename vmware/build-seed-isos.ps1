<#
.SYNOPSIS
  Builds OEMDRV Kickstart Seed ISOs for Rocky Linux 9 unattended VMware installation.
#>
param(
    [string]$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path,
    [string]$VMwareDir = "C:\Program Files (x86)\VMware\VMware Workstation"
)

$ErrorActionPreference = "Stop"
$Mkisofs = Join-Path $VMwareDir "mkisofs.exe"
if (-not (Test-Path $Mkisofs)) {
    throw "mkisofs.exe not found at $Mkisofs. Install VMware Workstation or pass -VMwareDir."
}

$SeedDir = Join-Path $ProjectRoot "vmware\seed-isos"
New-Item -ItemType Directory -Force -Path $SeedDir | Out-Null

$Roles = @("gw", "db", "mgmt")
foreach ($r in $Roles) {
    $vmName = "hsp-$r"
    $ksFile = Join-Path $ProjectRoot "build\kickstart\$vmName.ks"
    if (-not (Test-Path $ksFile)) { throw "Missing Kickstart file: $ksFile" }

    $stage = Join-Path $env:TEMP "hsp-oemdrv-$vmName"
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
    New-Item -ItemType Directory -Force -Path (Join-Path $stage "hsp") | Out-Null

    # Anaconda detects ks.cfg automatically on an ISO labeled OEMDRV
    Copy-Item $ksFile (Join-Path $stage "ks.cfg") -Force

    foreach ($dir in @("ansible", "build", "policy", "profiles", "scripts", "src", "tests", "docs")) {
        $srcPath = Join-Path $ProjectRoot $dir
        if (Test-Path $srcPath) {
            Copy-Item $srcPath (Join-Path $stage "hsp\$dir") -Recurse -Force
        }
    }
    Copy-Item (Join-Path $ProjectRoot "Makefile") (Join-Path $stage "hsp\Makefile") -Force

    $isoOut = Join-Path $SeedDir "$vmName-oemdrv.iso"
    & $Mkisofs -output $isoOut -volid "OEMDRV" -joliet -rock $stage | Out-Null
    Remove-Item -Recurse -Force $stage
    Write-Host "[HSP-ISO] Built Rocky 9 OEMDRV seed ISO: $isoOut"
}
