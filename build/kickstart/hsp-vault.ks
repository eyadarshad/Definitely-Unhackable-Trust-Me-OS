# Hardened Server Platform (HSP) — Rocky Linux 9 Kickstart (Role V: Forensic Vault `hsp-vault`)
# Architecture: x86_64 (x86-64-v2) | MAC: SELinux Enforcing | Ingest-Only (No SSH, No Public NIC)
# NIC: eth0 = Management/Audit VLAN (10.20.0.18/24 - mTLS 6514 ingest only)

text
lang en_US.UTF-8
keyboard --vckeymap=us --xlayouts='us'
timezone UTC --utc
selinux --enforcing
firewall --enabled
firstboot --disabled

bootloader --location=mbr --append="net.ifnames=0 biosdevname=0 audit=1 audit_backlog_limit=8192"

network --bootproto=static --device=eth0 --ip=10.20.0.18 --netmask=255.255.255.0 --onboot=yes --activate --nodefroute --hostname=hsp-vault

zerombr
clearpart --all --initlabel
part /boot/efi --fstype="efi" --size=512
part /boot --fstype="xfs" --size=1024
part pv.01 --fstype="lvmpv" --size=1 --grow --encrypted --luks-version=luks2 --passphrase="HSP-BUILD-TMP-ROTATE-ME"
volgroup vg_hsp pv.01
logvol /                  --vgname=vg_hsp --name=lv_root  --fstype="xfs" --size=10240
logvol /var/lib/hsp-vault --vgname=vg_hsp --name=lv_vault --fstype="xfs" --size=16384 --fsoptions="nodev,nosuid,noexec"
logvol /var/log           --vgname=vg_hsp --name=lv_log   --fstype="xfs" --size=4096  --fsoptions="nodev,nosuid,noexec"
logvol /tmp               --vgname=vg_hsp --name=lv_tmp   --fstype="xfs" --size=2048  --fsoptions="nodev,nosuid"
logvol swap               --vgname=vg_hsp --name=lv_swap  --fstype="swap" --size=2048

rootpw --lock
user --name=hspcustodian --groups=wheel --password="$6$hsp2026rockysalt$k9rH5P7xW9hK2zA8nL4vQ6mX1yJ3cB0dE7fG8hI9jK0lM1nO2pQ3rS4tU5vW6xY7zA8bC9dE0fG1hI2jK3lM4." --iscrypted

# Disable sshd on hsp-vault: console break-glass with two-person custody only
services --enabled="auditd,nftables,rsyslog,chronyd" --disabled="sshd"

%packages --ignoremissing
@^minimal-environment
nftables
audit
aide
rsyslog
rsyslog-gnutls
openscap-scanner
scap-security-guide
policycoreutils-python-utils
clevis
clevis-luks
clevis-dracut
tpm2-tools
python3
ansible-core
chrony
%end

%post --erroronfail --log=/root/ks-post.log
mkdir -p /opt/hsp /etc/hsp/tls /etc/hsp-vault/keys /etc/hsp-vault/host-keys /var/log/hsp-vault/ingest /var/lib/hsp-vault/chain /var/lib/hsp/evidence
echo "vault" > /etc/hsp/role
chmod 0750 /etc/hsp/tls /var/lib/hsp/evidence
chmod 0755 /etc/hsp-vault/host-keys
chmod 0700 /etc/hsp-vault /etc/hsp-vault/keys /var/lib/hsp-vault /var/lib/hsp-vault/chain

OEM_DEV=$(blkid -L OEMDRV || blkid -L CIDATA || true)
if [ -n "$OEM_DEV" ]; then
    mkdir -p /mnt/hspseed
    mount -o ro "$OEM_DEV" /mnt/hspseed || true
    if [ -d /mnt/hspseed/hsp ]; then
        cp -a /mnt/hspseed/hsp/. /opt/hsp/
    fi
    if [ -f /mnt/hspseed/allowed_custodians ]; then
        install -m 0644 /mnt/hspseed/allowed_custodians /etc/hsp-vault/allowed_custodians
    fi
    umount /mnt/hspseed || true
fi

# Force immediate password change on first physical console break-glass login
chage -d 0 hspcustodian || true

# Bind LUKS2 to TPM2 PCR7 and immediately PURGE the temporary build passphrase
LUKS_DEV=$(blkid -t TYPE=crypto_LUKS -o device | head -n 1 || true)
if [ -n "$LUKS_DEV" ] && [ -c /dev/tpmrm0 ]; then
    if printf '%s' "HSP-BUILD-TMP-ROTATE-ME" | clevis luks bind -f -k - -d "$LUKS_DEV" tpm2 '{"pcr_bank":"sha256","pcr_ids":"7"}'; then
        if clevis luks list -d "$LUKS_DEV" | grep -q "tpm2"; then
            printf '%s' "HSP-BUILD-TMP-ROTATE-ME" | cryptsetup luksRemoveKey "$LUKS_DEV" - || true
        fi
        dracut -fv --regenerate-all || true
    fi
fi

if [ -x /opt/hsp/scripts/install-hsp.sh ]; then
    /opt/hsp/scripts/install-hsp.sh --role vault --non-interactive --skip-dnf
fi
%end

reboot
