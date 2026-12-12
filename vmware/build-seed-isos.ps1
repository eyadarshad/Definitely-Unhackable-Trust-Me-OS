<#
.SYNOPSIS
  Builds OEMDRV Kickstart Seed ISOs for Rocky Linux 9 unattended VMware installation.
  Includes all 4 core roles (gw, db, mgmt, vault) and pre-stages a single shared Cluster Root CA
  (preventing per-VM mTLS PKI split-brain) while keeping hsp-ca.key strictly off the seed ISOs.
#>
param(
    [string]$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path,
    [string]$VMwareDir = "C:\Program Files (x86)\VMware\VMware Workstation",
    [string[]]$Roles = @("gw", "db", "mgmt", "vault"),
    [string]$AuthorizedKeysFile = ""
)

$ErrorActionPreference = "Stop"
$Mkisofs = Join-Path $VMwareDir "mkisofs.exe"
if (-not (Test-Path $Mkisofs)) {
    throw "mkisofs.exe not found at $Mkisofs. Install VMware Workstation or pass -VMwareDir."
}

$SeedDir = Join-Path $ProjectRoot "vmware\seed-isos"
$ClusterPkiDir = Join-Path $ProjectRoot "vmware\.cluster-pki"
New-Item -ItemType Directory -Force -Path $SeedDir, $ClusterPkiDir | Out-Null

# Pre-generate unified Cluster CA + per-node mTLS & heartbeat keys if openssl is available on host
$OpenSslCmd = Get-Command openssl -ErrorAction SilentlyContinue
if ($OpenSslCmd) {
    $env:MSYS_NO_PATHCONV = "1"
    $CaKey = Join-Path $ClusterPkiDir "hsp-ca.key"
    $CaCrt = Join-Path $ClusterPkiDir "hsp-ca.crt"
    if (-not (Test-Path $CaCrt)) {
        & openssl ecparam -name prime256v1 -genkey -noout -out $CaKey
        & openssl req -x509 -new -key $CaKey -sha256 -days 1825 `
            -subj "/CN=HSP Internal Root CA/O=Hardened Server Platform" `
            -addext "basicConstraints=critical,CA:TRUE" `
            -addext "keyUsage=critical,keyCertSign,cRLSign" `
            -out $CaCrt
    }
    $SanMap = @{
        "gw"    = "DNS:hsp-gw.hsp.local,IP:10.20.0.11,IP:10.30.0.11"
        "db"    = "DNS:hsp-db.hsp.local,IP:10.20.0.20,IP:10.30.0.20"
        "mgmt"  = "DNS:hsp-mgmt.hsp.local,IP:10.20.0.10"
        "vault" = "DNS:hsp-vault.hsp.local,IP:10.20.0.18"
        "idp"   = "DNS:hsp-idp.hsp.local,IP:10.20.0.15,IP:10.30.0.15"
        "dns"   = "DNS:hsp-dns.hsp.local,IP:10.20.0.12"
        "app"   = "DNS:hsp-app.hsp.local,IP:10.20.0.16,IP:10.30.0.16"
    }
    $HostPubDir = Join-Path $ClusterPkiDir "host-keys"
    New-Item -ItemType Directory -Force -Path $HostPubDir | Out-Null

    foreach ($r in $Roles) {
        $nodeName = "hsp-$r"
        $nodeKey = Join-Path $ClusterPkiDir "$nodeName.key"
        $nodeCrt = Join-Path $ClusterPkiDir "$nodeName.crt"
        $hbKey   = Join-Path $ClusterPkiDir "$nodeName-hb.key"
        $hbPub   = Join-Path $HostPubDir "$nodeName.pub"

        if (-not (Test-Path $nodeCrt)) {
            $csr = Join-Path $ClusterPkiDir "$nodeName.csr"
            $ext = Join-Path $ClusterPkiDir "$nodeName.ext"
            & openssl ecparam -name prime256v1 -genkey -noout -out $nodeKey
            & openssl req -new -key $nodeKey -subj "/CN=$nodeName.hsp.local/O=Hardened Server Platform" -out $csr
            @(
                "basicConstraints=CA:FALSE",
                "keyUsage=critical,digitalSignature,keyEncipherment",
                "extendedKeyUsage=serverAuth,clientAuth",
                "subjectAltName=$($SanMap[$r])"
            ) | Set-Content -Path $ext -Encoding ASCII
            & openssl x509 -req -in $csr -CA $CaCrt -CAkey $CaKey -CAcreateserial -out $nodeCrt -days 365 -sha256 -extfile $ext
            Remove-Item -Force $csr, $ext -ErrorAction SilentlyContinue
        }
        if (-not (Test-Path $hbKey)) {
            & openssl ecparam -name prime256v1 -genkey -noout -out $hbKey
            & openssl ec -in $hbKey -pubout -out $hbPub 2>$null
        }
    }
}

foreach ($r in $Roles) {
    $vmName = "hsp-$r"
    $ksFile = Join-Path $ProjectRoot "build\kickstart\$vmName.ks"
    if (-not (Test-Path $ksFile)) { throw "Missing Kickstart file: $ksFile" }

    $stage = Join-Path $env:TEMP "hsp-oemdrv-$vmName"
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
    New-Item -ItemType Directory -Force -Path (Join-Path $stage "hsp") | Out-Null

    # Anaconda detects ks.cfg automatically on an ISO labeled OEMDRV
    Copy-Item $ksFile (Join-Path $stage "ks.cfg") -Force
    if ($AuthorizedKeysFile -and (Test-Path $AuthorizedKeysFile)) {
        Copy-Item $AuthorizedKeysFile (Join-Path $stage "authorized_keys") -Force
    }

    foreach ($dir in @("ansible", "build", "evidence", "policy", "profiles", "scripts", "src", "tests", "docs")) {
        $srcPath = Join-Path $ProjectRoot $dir
        if (Test-Path $srcPath) {
            Copy-Item $srcPath (Join-Path $stage "hsp\$dir") -Recurse -Force
        }
    }
    $uiDist = Join-Path $ProjectRoot "ui\dist"
    if (Test-Path $uiDist) {
        New-Item -ItemType Directory -Force -Path (Join-Path $stage "hsp\ui") | Out-Null
        Copy-Item $uiDist (Join-Path $stage "hsp\ui\dist") -Recurse -Force
    }
    Copy-Item (Join-Path $ProjectRoot "Makefile") (Join-Path $stage "hsp\Makefile") -Force

    # Stage isolated per-node PKI identity (NEVER copying hsp-ca.key onto any VM)
    $caCrtPath = Join-Path $ClusterPkiDir "hsp-ca.crt"
    if (Test-Path $caCrtPath) {
        $pkiNodeTls  = Join-Path $stage "hsp\pki-node\tls"
        $pkiNodeKeys = Join-Path $stage "hsp\pki-node\keys"
        New-Item -ItemType Directory -Force -Path $pkiNodeTls, $pkiNodeKeys | Out-Null
        Copy-Item $caCrtPath (Join-Path $pkiNodeTls "hsp-ca.crt") -Force
        Copy-Item (Join-Path $ClusterPkiDir "$vmName.crt") (Join-Path $pkiNodeTls "$vmName.crt") -Force
        Copy-Item (Join-Path $ClusterPkiDir "$vmName.key") (Join-Path $pkiNodeTls "$vmName.key") -Force
        Copy-Item (Join-Path $ClusterPkiDir "$vmName.crt") (Join-Path $pkiNodeTls "node.crt") -Force
        Copy-Item (Join-Path $ClusterPkiDir "$vmName.key") (Join-Path $pkiNodeTls "node.key") -Force
        Copy-Item (Join-Path $ClusterPkiDir "$vmName-hb.key") (Join-Path $pkiNodeKeys "heartbeat-signing.key") -Force
        Copy-Item (Join-Path $ClusterPkiDir "host-keys\$vmName.pub") (Join-Path $pkiNodeKeys "heartbeat-signing.pub") -Force
        if ($r -eq "vault") {
            $vaultHostKeys = Join-Path $stage "hsp\pki-node\host-keys"
            New-Item -ItemType Directory -Force -Path $vaultHostKeys | Out-Null
            Copy-Item (Join-Path $ClusterPkiDir "host-keys\*.pub") $vaultHostKeys -Force
        }
    }

    $isoOut = Join-Path $SeedDir "$vmName-oemdrv.iso"
    & $Mkisofs -output $isoOut -volid "OEMDRV" -joliet -rock $stage | Out-Null
    Remove-Item -Recurse -Force $stage
    Write-Host "[HSP-ISO] Built Rocky 9 OEMDRV seed ISO: $isoOut"
}
