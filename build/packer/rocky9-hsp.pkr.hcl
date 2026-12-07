# Hardened Server Platform (HSP) — Packer Golden Image Pipeline (Rocky Linux 9, x86_64)
# Builds reproducible QEMU/KVM golden images per role using Kickstart + Ansible,
# exports the sealed OpenSCAP + SBOM evidence bundle, and enforces the 5-second smoke gate.

packer {
  required_plugins {
    qemu = {
      version = ">= 1.1.0"
      source  = "github.com/hashicorp/qemu"
    }
    ansible = {
      version = ">= 1.1.0"
      source  = "github.com/hashicorp/ansible"
    }
  }
}

variable "role" {
  type    = string
  default = "gw"
  validation {
    condition     = contains(["gw", "db", "mgmt"], var.role)
    error_message = "Role must be one of: gw, db, mgmt."
  }
}

variable "rocky_iso_url" {
  type    = string
  default = "https://download.rockylinux.org/pub/rocky/9/isos/x86_64/Rocky-9-latest-x86_64-minimal.iso"
}

variable "rocky_iso_checksum" {
  type    = string
  default = "file:https://download.rockylinux.org/pub/rocky/9/isos/x86_64/CHECKSUM"
}

variable "ssh_username" {
  type    = string
  default = "hspadmin"
}

variable "ssh_private_key_file" {
  type    = string
  default = ""
}

variable "evidence_out_dir" {
  type    = string
  default = "build/release-evidence"
}

source "qemu" "rocky9" {
  iso_url          = var.rocky_iso_url
  iso_checksum     = var.rocky_iso_checksum
  output_directory = "build/images/hsp-${var.role}-rocky9"
  vm_name          = "hsp-${var.role}-rocky9.qcow2"
  format           = "qcow2"
  disk_size        = "32768M"
  cpus             = 2
  memory           = 2048
  accelerator      = "kvm"
  headless         = true
  http_directory   = "build/kickstart"
  boot_wait        = "10s"
  boot_command = [
    "<up><tab> inst.text inst.ks=http://{{ .HTTPIP }}:{{ .HTTPPort }}/hsp-${var.role}.ks<enter>"
  ]
  ssh_username         = var.ssh_username
  ssh_private_key_file = var.ssh_private_key_file
  ssh_timeout          = "25m"
  shutdown_command     = "sudo systemctl poweroff"
}

build {
  name    = "hsp-rocky9-golden"
  sources = ["source.qemu.rocky9"]

  provisioner "ansible" {
    playbook_file   = "ansible/playbooks/site.yml"
    extra_arguments = ["--limit", "hsp_${var.role}", "-e", "hsp_role=${var.role}"]
  }

  provisioner "shell" {
    inline = [
      "sudo bash /opt/hsp/scripts/hsp-evidence-bundle.sh ${var.role}",
      "sudo /usr/local/bin/hsp-ctl --role ${var.role} --output /var/lib/hsp/evidence/latest-smoke.json"
    ]
  }

  provisioner "file" {
    source      = "/var/lib/hsp/evidence/latest-oscap-report.html"
    destination = "${var.evidence_out_dir}/hsp-${var.role}-oscap-report.html"
    direction   = "download"
  }

  provisioner "file" {
    source      = "/var/lib/hsp/evidence/latest-oscap-summary.json"
    destination = "${var.evidence_out_dir}/hsp-${var.role}-oscap-summary.json"
    direction   = "download"
  }

  provisioner "file" {
    source      = "/var/lib/hsp/evidence/latest-smoke.json"
    destination = "${var.evidence_out_dir}/hsp-${var.role}-smoke.json"
    direction   = "download"
  }
}
