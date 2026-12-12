# Hardened Server Platform (HSP) — Rocky Linux 9 Kickstart (Role A: Web Gateway `hsp-gw`)
# Architecture: x86_64 (x86-64-v2 baseline compatible) | MAC: SELinux Enforcing
# NICs (deterministic via net.ifnames=0 biosdevname=0):
#   eth0 = Public/App Ingress (DHCP or site-assigned)
#   eth1 = Management VLAN (10.20.0.11/24 - SSH restricted)
#   eth2 = Private App-DB VLAN (10.30.0.11/24 - PostgreSQL client only)

text
lang en_US.UTF-8
keyboard --vckeymap=us --xlayouts='us'
timezone UTC --utc
selinux --enforcing
firewall --enabled --service=ssh
firstboot --disabled

# Deterministic NIC naming + kernel hardening baseline
bootloader --location=mbr --append="net.ifnames=0 biosdevname=0 audit=1 audit_backlog_limit=8192"

# Network configuration
network --bootproto=dhcp --device=eth0 --onboot=yes --activate --hostname=hsp-gw
network --bootproto=static --device=eth1 --ip=10.20.0.11 --netmask=255.255.255.0 --onboot=yes --activate --nodefroute
network --bootproto=static --device=eth2 --ip=10.30.0.11 --netmask=255.255.255.0 --onboot=yes --activate --nodefroute

# Storage layout with LUKS2 encryption (TPM2 bound in %post when vTPM/TPM2 is present)
# NOTE: Replace temporary build passphrase via Packer/CI var and enroll customer-escrowed recovery key before handover.
zerombr
clearpart --all --initlabel
part /boot/efi --fstype="efi" --size=512
part /boot --fstype="xfs" --size=1024
part pv.01 --fstype="lvmpv" --size=1 --grow --encrypted --luks-version=luks2 --passphrase="HSP-BUILD-TMP-ROTATE-ME"
volgroup vg_hsp pv.01
logvol /        --vgname=vg_hsp --name=lv_root --fstype="xfs" --size=10240
logvol /var     --vgname=vg_hsp --name=lv_var  --fstype="xfs" --size=8192 --fsoptions="nodev"
logvol /var/log --vgname=vg_hsp --name=lv_log  --fstype="xfs" --size=4096 --fsoptions="nodev,nosuid,noexec"
logvol /tmp     --vgname=vg_hsp --name=lv_tmp  --fstype="xfs" --size=2048 --fsoptions="nodev,nosuid"
logvol swap     --vgname=vg_hsp --name=lv_swap --fstype="swap" --size=2048

# Identity: lock root, create named admin placeholder (inject real Ed25519/FIDO2 pubkey before deployment)
rootpw --lock
user --name=hspadmin --groups=wheel --password="$6$hsp2026rockysalt$k9rH5P7xW9hK2zA8nL4vQ6mX1yJ3cB0dE7fG8hI9jK0lM1nO2pQ3rS4tU5vW6xY7zA8bC9dE0fG1hI2jK3lM4." --iscrypted

services --enabled="sshd,auditd,nftables,rsyslog,chronyd"

%packages --ignoremissing
@^minimal-environment
openssh-server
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
nginx
python3
ansible-core
chrony
%end

%post --erroronfail --log=/root/ks-post.log
# Harden permissions on boot/ssh & prepare HSP directories
mkdir -p /opt/hsp /etc/hsp/tls /etc/hsp/keys /var/lib/hsp/evidence /var/log/sudo-io /var/backups/hsp
echo "gw" > /etc/hsp/role
chmod 0750 /etc/hsp/tls /var/lib/hsp/evidence /var/log/sudo-io /var/backups/hsp
chmod 0700 /etc/hsp/keys

# Inject OEMDRV/CIDATA payload (including pre-staged shared cluster pki-node & authorized_keys if present)
OEM_DEV=$(blkid -L OEMDRV || blkid -L CIDATA || true)
if [ -n "$OEM_DEV" ]; then
    mkdir -p /mnt/hspseed
    mount -o ro "$OEM_DEV" /mnt/hspseed || true
    if [ -d /mnt/hspseed/hsp ]; then
        cp -a /mnt/hspseed/hsp/. /opt/hsp/
    fi
    if [ -f /mnt/hspseed/authorized_keys ]; then
        install -d -m 0700 -o hspadmin -g hspadmin /home/hspadmin/.ssh
        install -m 0600 -o hspadmin -g hspadmin /mnt/hspseed/authorized_keys /home/hspadmin/.ssh/authorized_keys
        passwd -l hspadmin || true
    fi
    umount /mnt/hspseed || true
fi

# Bind LUKS2 volume to TPM2 PCR7 and immediately PURGE the temporary build passphrase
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
    /opt/hsp/scripts/install-hsp.sh --role gw --non-interactive --skip-dnf
fi
%end

reboot
