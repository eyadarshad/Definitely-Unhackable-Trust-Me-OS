Name:           hsp-baseline
Version:        1.0.0
Release:        2%{?dist}
Summary:        Hardened Server Platform (HSP) Rocky Linux 9 Baseline & Smoke Check
License:        Apache-2.0
URL:            https://github.com/Shahzaib-Pervez/Hardened-Server-Platform
BuildArch:      x86_64

Requires:       openssh-server, nftables, audit, aide, rsyslog, rsyslog-gnutls, openscap-scanner, scap-security-guide, policycoreutils-python-utils

%description
Vendor-maintained configuration overlay, OpenSCAP tailoring profile, SELinux modules,
role nftables policies, operational scripts, and 5-second hsp-ctl smoke check for
Rocky Linux 9. Upstream Rocky Linux packages remain untouched.

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}/usr/local/bin \
         %{buildroot}/opt/hsp \
         %{buildroot}/etc/hsp

install -m 0755 %{_sourcedir}/hsp-ctl %{buildroot}/usr/local/bin/hsp-ctl
cp -a %{_sourcedir}/hsp-tree/* %{buildroot}/opt/hsp/

%files
/usr/local/bin/hsp-ctl
/opt/hsp/

%changelog
* Mon Dec 07 2026 HSP Engineering Team <security@hsp-project.local> - 1.0.0-2
- Rocky Linux 9 commercial release candidate (OpenSCAP, SELinux, Wazuh, mTLS rsyslog, LUKS2/TPM2)
