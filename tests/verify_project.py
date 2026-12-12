#!/usr/bin/env python3
"""
Hardened Server Platform (HSP) — Cross-Platform Repository, Policy & Schema Verifier (Rocky Linux 9).
Validates Phase 1, Phase 2, and Phase 3 commercial artifacts without requiring generated VM disk images.
"""
import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_FILES = [
    "README.md",
    "SECURITY.md",
    "Makefile",
    ".github/workflows/ci.yml",
    "src/common/hsp_common.h",
    "src/common/hsp_common.c",
    "src/hsp-ctl/main.c",
    "profiles/baseline/control-catalogue.json",
    "profiles/baseline/exceptions.json",
    "profiles/baseline/cve-exceptions.json",
    "profiles/baseline/hsp-rocky9-tailoring.xml",
    "profiles/baseline/sysctl-hsp.conf",
    "profiles/baseline/sshd-hsp.conf",
    "profiles/baseline/sshd-hsp-mfa.conf",
    "profiles/baseline/sudoers-hsp",
    "profiles/baseline/audit-hsp.rules",
    "profiles/roles/role-gw/hsp-tls-hardening.conf",
    "profiles/roles/role-gw/hsp-gateway.conf",
    "profiles/roles/role-gw/hsp-backend.py",
    "profiles/roles/role-db/hsp-postgresql.conf",
    "profiles/roles/role-db/pg_hba-hsp.conf",
    "profiles/roles/role-mgmt/rsyslog-mgmt-tls.conf",
    "profiles/roles/role-mgmt/rsyslog-client-tls.conf",
    "profiles/roles/role-mgmt/wazuh-hsp-agent.conf",
    "policy/selinux/hsp_gateway.te",
    "policy/selinux/hsp_database.te",
    "policy/selinux/hsp_mgmt.te",
    "policy/selinux/hsp_audit_ship.te",
    "policy/selinux/README.md",
    "policy/yara/hsp_webshells.yar",
    "policy/nftables/hsp-gw.nft",
    "policy/nftables/hsp-mgmt.nft",
    "policy/nftables/hsp-db.nft",
    "policy/nftables/hsp-build.nft",
    "policy/systemd/hsp-cert-check.service",
    "policy/systemd/hsp-cert-check.timer",
    "policy/systemd/hsp-aide-check.service",
    "policy/systemd/hsp-aide-check.timer",
    "ansible/ansible.cfg",
    "ansible/inventory/hosts.ini",
    "ansible/playbooks/site.yml",
    "ansible/playbooks/update-ring.yml",
    "ansible/roles/wazuh/tasks/main.yml",
    "ansible/roles/extra_roles/tasks/main.yml",
    "build/kickstart/hsp-gw.ks",
    "build/kickstart/hsp-db.ks",
    "build/kickstart/hsp-mgmt.ks",
    "build/packer/rocky9-hsp.pkr.hcl",
    "build/packer/build-golden-image.sh",
    "build/bootc/Containerfile.rocky9-hsp",
    "build/bootc/build-bootc.sh",
    "build/rpm/hsp-baseline.spec",
    "build/rpm/build-hsp-rpm.sh",
    "build/rpm/build-yum-repo.sh",
    "build/sbom/generate-sbom.sh",
    "policy/nftables/hsp-idp.nft",
    "policy/nftables/hsp-dns.nft",
    "policy/nftables/hsp-app.nft",
    "policy/nftables/hsp-vault.nft",
    "policy/selinux/hsp_vault.te",
    "policy/systemd/hsp-portal.service",
    "policy/systemd/hsp-heartbeat.service",
    "policy/systemd/hsp-heartbeat.timer",
    "policy/systemd/hsp-vault-sealer.service",
    "policy/systemd/hsp-vault-sealer.timer",
    "profiles/roles/role-idp/keycloak-hsp.conf",
    "profiles/roles/role-dns/unbound-hsp.conf",
    "profiles/roles/role-app/hsp-app.container",
    "profiles/roles/role-vault/rsyslog-vault-tls.conf",
    "build/kickstart/hsp-vault.ks",
    "scripts/hsp-heartbeat.py",
    "scripts/hsp-vault-custody.sh",
    "scripts/hsp-vault-sealer.py",
    "scripts/hsp-vault-watchdog.py",
    "scripts/hsp-incident-freeze.py",
    "scripts/hsp-incident.sh",
    "scripts/hsp-portal-server.py",
    "tests/unit/test_flight_recorder.py",
    "ui/package.json",
    "ui/src/App.tsx",
    "ui/src/components/AnimatedBeamTopology.tsx",
    "ui/src/components/OpenScapExplorer.tsx",
    "ui/src/components/RolesAndBootcPanel.tsx",
    "scripts/install-hsp.sh",
    "scripts/hsp-pki-init.sh",
    "scripts/hsp-openscap-audit.sh",
    "scripts/hsp-luks-enroll.sh",
    "scripts/hsp-mfa-enroll.sh",
    "scripts/hsp-backup.sh",
    "scripts/hsp-restic-backup.sh",
    "scripts/hsp-restore.sh",
    "scripts/hsp-breakglass.sh",
    "scripts/hsp-evidence-bundle.sh",
    "scripts/hsp-release-sign.sh",
    "scripts/hsp-e2e-lab-verify.sh",
    "scripts/hsp-ga-readiness-check.sh",
    "scripts/hsp-status.sh",
    "tests/unit/test_hsp_common.c",
    "tests/integration/run_integration_tests.sh",
    "tests/verify_project.py",
    "vmware/setup-vmware-lab.ps1",
    "vmware/build-seed-isos.ps1",
    "vmware/build-ova.ps1",
    "docs/threat-model/THREAT_MODEL.md",
    "docs/architecture/FLIGHT_RECORDER_AND_VAULT_SPEC.md",
    "docs/admin/ADMIN_AND_ACCESS_GUIDE.md",
    "docs/runbooks/BACKUP_AND_RESTORE.md",
    "docs/runbooks/INCIDENT_RESPONSE.md",
    "docs/runbooks/UPDATES_AND_ROLLBACK.md",
    "docs/runbooks/URDU_OPERATOR_QUICKSTART.md",
    "docs/support/RELEASE_GATE_SCORECARD.md",
    "docs/support/EXTERNAL_PENTEST_SCOPE_TEMPLATE.md",
    "docs/support/CUSTOMER_DISCOVERY_AND_HANDOVER_CHECKLIST.md",
    "docs/commercial/30_DAY_PILOT_AGREEMENT_AND_ACCEPTANCE.md",
    "docs/commercial/PRICING_AND_SLA_TIERS.md",
    "docs/commercial/REGULATORY_CONTROL_MAPPING.md",
    "docs/commercial/EULA_AND_LEGAL_BOUNDARY.md",
    "docs/commercial/SAMPLE_BEFORE_AFTER_EVIDENCE.md",
]

JSON_FILES = [
    "profiles/baseline/control-catalogue.json",
    "profiles/baseline/exceptions.json",
    "profiles/baseline/cve-exceptions.json",
    "evidence/schemas/evidence-bundle.schema.json",
]

XML_FILES = [
    "profiles/baseline/hsp-rocky9-tailoring.xml",
    "profiles/roles/role-mgmt/wazuh-hsp-agent.conf",
]

PYTHON_FILES = [
    "profiles/roles/role-gw/hsp-backend.py",
    "scripts/hsp-portal-server.py",
    "scripts/hsp-heartbeat.py",
    "scripts/hsp-vault-sealer.py",
    "scripts/hsp-vault-watchdog.py",
    "scripts/hsp-incident-freeze.py",
    "tests/unit/test_flight_recorder.py",
    "tests/verify_project.py",
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--with-vmware-lab", action="store_true",
                        help="Also validate generated VMware .vmx/.vmdk/ISO artifacts.")
    args = parser.parse_args()

    errors = []

    if (ROOT / "coursework").exists():
        errors.append("Forbidden coursework/ directory exists in commercial product repo.")

    for rel in REQUIRED_FILES:
        p = ROOT / rel
        if not p.is_file() or p.stat().st_size == 0:
            errors.append(f"Missing or empty artifact: {rel}")

    for rel in JSON_FILES:
        try:
            json.loads((ROOT / rel).read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"Invalid JSON in {rel}: {exc}")

    for rel in XML_FILES:
        try:
            ET.parse(ROOT / rel)
        except Exception as exc:
            errors.append(f"Invalid XML in {rel}: {exc}")

    for rel in PYTHON_FILES:
        try:
            compile((ROOT / rel).read_text(encoding="utf-8"), str(ROOT / rel), "exec")
        except SyntaxError as exc:
            errors.append(f"Python syntax error in {rel}: {exc}")

    for ks_name in ("hsp-gw.ks", "hsp-db.ks", "hsp-mgmt.ks", "hsp-vault.ks"):
        ks_txt = (ROOT / f"build/kickstart/{ks_name}").read_text(encoding="utf-8")
        for req in (
            "selinux --enforcing",
            "--luks-version=luks2",
            "cryptsetup luksRemoveKey",
            "openscap-scanner",
            "scap-security-guide",
        ):
            if req not in ks_txt:
                errors.append(f"Kickstart {ks_name} missing required directive: {req}")

    # Verify auditd rules capture daemon/service RCE (auid=unset) & lock immutable (-e 2)
    audit_txt = (ROOT / "profiles/baseline/audit-hsp.rules").read_text(encoding="utf-8")
    for req in ("hsp_service_exec", "hsp_tamper_exec", "-e 2"):
        if req not in audit_txt:
            errors.append(f"profiles/baseline/audit-hsp.rules missing required rule: {req}")

    # Verify SELinux audit shipping & gateway port 8080 (http_cache_port_t) rules
    if "auditd_log_t" not in (ROOT / "policy/selinux/hsp_audit_ship.te").read_text(encoding="utf-8"):
        errors.append("policy/selinux/hsp_audit_ship.te must grant read access on auditd_log_t")
    if "http_cache_port_t" not in (ROOT / "policy/selinux/hsp_gateway.te").read_text(encoding="utf-8"):
        errors.append("policy/selinux/hsp_gateway.te must allow httpd_t connect to http_cache_port_t (8080)")

    # Verify vault rsyslog rejects wildcard PermittedPeer and untrusted %HOSTNAME% file routing
    vault_rs = "\n".join(
        ln for ln in (ROOT / "profiles/roles/role-vault/rsyslog-vault-tls.conf").read_text(encoding="utf-8").splitlines()
        if not ln.lstrip().startswith("#")
    )
    if "*.hsp.local" in vault_rs:
        errors.append("rsyslog-vault-tls.conf must not allow wildcard *.hsp.local PermittedPeer")
    if "%HOSTNAME%.jsonl" in vault_rs or "%fromhost-ip%.jsonl" not in vault_rs:
        errors.append("rsyslog-vault-tls.conf must partition ingest files by %fromhost-ip%.jsonl")

    # Verify hsp-portal.service runs under dedicated hspportal user and bootc uses bootable base image
    portal_unit = (ROOT / "policy/systemd/hsp-portal.service").read_text(encoding="utf-8")
    if "User=hspportal" not in portal_unit:
        errors.append("policy/systemd/hsp-portal.service must run as dedicated User=hspportal")
    bootc_cf = (ROOT / "build/bootc/Containerfile.rocky9-hsp").read_text(encoding="utf-8")
    if "FROM quay.io/rockylinux/rocky:9" in bootc_cf or 'containers.bootc="1"' not in bootc_cf:
        errors.append("Containerfile.rocky9-hsp must use a genuine bootc kernel+ostree base image")

    sudo_txt = (ROOT / "profiles/baseline/sudoers-hsp").read_text(encoding="utf-8")
    for req in ("use_pty", "log_input", "log_output", "logfile="):
        if req not in sudo_txt:
            errors.append(f"profiles/baseline/sudoers-hsp missing required directive: {req}")

    for rsf in ("rsyslog-mgmt-tls.conf", "rsyslog-client-tls.conf"):
        txt = (ROOT / f"profiles/roles/role-mgmt/{rsf}").read_text(encoding="utf-8")
        if 'AuthMode="x509/name"' not in txt:
            errors.append(f"{rsf} must enforce x509/name mutual TLS")
        if "anon" in txt.lower():
            errors.append(f"{rsf} contains insecure anon auth mode")

    for role in ("gw", "mgmt", "db", "build", "idp", "dns", "app", "vault"):
        nft = (ROOT / f"policy/nftables/hsp-{role}.nft").read_text(encoding="utf-8")
        if "policy drop;" not in nft:
            errors.append(f"nftables policy hsp-{role}.nft missing default-deny policy drop")
    mgmt_rules = "\n".join(
        ln for ln in (ROOT / "policy/nftables/hsp-mgmt.nft").read_text(encoding="utf-8").splitlines()
        if not ln.lstrip().startswith("#")
    )
    if "8443" in mgmt_rules or "9443" in mgmt_rules:
        errors.append("policy/nftables/hsp-mgmt.nft still exposes deprecated ports 8443 or 9443")
    if "1514" not in mgmt_rules or "1515" not in mgmt_rules:
        errors.append("policy/nftables/hsp-mgmt.nft missing Wazuh Mgmt Net ports 1514/1515")

    # Verify Phase 2 & Phase 3 safeguards
    for script_rel, needle in (
        ("scripts/hsp-backup.sh", "--exclude='*.key'"),
        ("scripts/hsp-restic-backup.sh", "RESTIC_PASSWORD_FILE"),
        ("scripts/hsp-luks-enroll.sh", "clevis luks bind"),
        ("scripts/hsp-mfa-enroll.sh", "pam_google_authenticator.so"),
        ("scripts/hsp-openscap-audit.sh", "hsp-rocky9-tailoring.xml"),
        ("scripts/hsp-release-sign.sh", "HSP_GPG_KEY_ID"),
        ("build/rpm/build-yum-repo.sh", "HSP_GPG_KEY_ID"),
        ("build/sbom/generate-sbom.sh", "cve-exceptions.json"),
    ):
        if needle not in (ROOT / script_rel).read_text(encoding="utf-8"):
            errors.append(f"{script_rel} missing expected safeguard/logic: {needle}")

    # Ensure commercial docs never make affirmative overclaims (ignore explicit "never claim" rules)
    for cdoc in (ROOT / "docs/commercial").glob("*.md"):
        for ln in cdoc.read_text(encoding="utf-8").splitlines():
            low = ln.lower()
            if any(neg in low for neg in ("never claim", "not claim", "never write", "do not use")):
                continue
            for bad in ("100% secure", "impenetrable", "unhackable", "we are cis certified", "fips 140-3 certified"):
                if bad in low:
                    errors.append(f"Forbidden overclaim '{bad}' found in {cdoc.name}: {ln}")

    # Ensure build-yum-repo.sh never auto-generates passphrase-less GPG keys
    yum_repo = (ROOT / "build/rpm/build-yum-repo.sh").read_text(encoding="utf-8")
    if "--quick-gen-key" in yum_repo or "--passphrase ''" in yum_repo:
        errors.append("build/rpm/build-yum-repo.sh must not auto-generate passphrase-less GPG keys")

    if args.with_vmware_lab:
        for vm in ("hsp-gw", "hsp-mgmt", "hsp-db", "hsp-vault"):
            vmx_p = ROOT / f"vmware/vms/{vm}/{vm}.vmx"
            if not vmx_p.is_file():
                errors.append(f"Missing VMware VMX: {vmx_p}")
                continue
            vmx = vmx_p.read_text(encoding="utf-8")
            for needle in ('firmware = "efi"', 'uefi.secureBoot.enabled = "TRUE"', f"{vm}-oemdrv.iso", f"{vm}.vmdk"):
                if needle not in vmx:
                    errors.append(f"VMware config {vm}.vmx missing required entry: {needle}")

    if errors:
        print("\n[HSP-VERIFY] FAILED with errors:")
        for e in errors:
            print(f"  - {e}")
        sys.exit(1)

    print(f"[HSP-VERIFY] ALL CHECKS PASSED ({len(REQUIRED_FILES)} artifacts, Phase 1-3 Kickstarts, Packer HCL, RPM spec, signed DNF repo, CVE gate, Restic/E2E scripts, 3 SELinux modules, OpenSCAP tailoring, Wazuh FIM XML, YARA rules).")


if __name__ == "__main__":
    main()
