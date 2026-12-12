#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "hsp_common.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

/*
 * hsp-ctl — 5-Second Post-Deploy Runtime Smoke Check (Rocky Linux 9)
 *
 * IMPORTANT: This tool is a fast post-deploy sanity check ONLY.
 * Formal compliance evidence MUST be generated with OpenSCAP (`oscap xccdf eval`)
 * using ComplianceAsCode Rocky Linux 9 content (`/usr/share/xml/scap/ssg/content/ssg-rl9-ds.xml`).
 */

typedef enum {
    STATUS_PASS = 0,
    STATUS_FAIL = 1,
    STATUS_EXCEPTION = 2,
    STATUS_NOT_APPLICABLE = 3,
    STATUS_INFO = 4
} check_status_t;

typedef struct {
    char id[32];
    char domain[48];
    char title[128];
    char severity[16];
    char cis_ref[48];
    bool mandatory;
    check_status_t status;
    char observed[512];
    char expected[256];
    char remediation[256];
} check_result_t;

typedef struct {
    uint16_t port;
    bool is_loopback;
    bool is_wildcard;
} listen_port_t;

#define MAX_CHECKS 64
#define MAX_EXCEPTIONS 32
#define MAX_PORTS 128

static check_result_t g_results[MAX_CHECKS];
static size_t g_result_count = 0;

static char g_exception_ids[MAX_EXCEPTIONS][32];
static size_t g_exception_count = 0;

static const char *status_str(check_status_t s) {
    switch (s) {
        case STATUS_PASS: return "PASS";
        case STATUS_FAIL: return "FAIL";
        case STATUS_EXCEPTION: return "EXCEPTION";
        case STATUS_NOT_APPLICABLE: return "NOT_APPLICABLE";
        case STATUS_INFO: return "INFO";
    }
    return "UNKNOWN";
}

static bool is_excepted(const char *id) {
    for (size_t i = 0; i < g_exception_count; ++i) {
        if (strcmp(g_exception_ids[i], id) == 0) {
            return true;
        }
    }
    return false;
}

static bool extract_obj_str(const char *obj, const char *key, char *out, size_t out_len) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(obj, pat);
    if (!p) return false;
    p = strchr(p + strlen(pat), ':');
    if (!p) return false;
    const char *q1 = strchr(p, '\"');
    if (!q1) return false;
    const char *q2 = strchr(q1 + 1, '\"');
    if (!q2) return false;
    size_t n = (size_t)(q2 - (q1 + 1));
    if (n >= out_len) n = out_len - 1;
    memcpy(out, q1 + 1, n);
    out[n] = '\0';
    return true;
}

static bool extract_obj_bool(const char *obj, const char *key, bool *val) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(obj, pat);
    if (!p) return false;
    p = strchr(p + strlen(pat), ':');
    if (!p) return false;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (strncmp(p, "true", 4) == 0) {
        *val = true;
        return true;
    }
    if (strncmp(p, "false", 5) == 0) {
        *val = false;
        return true;
    }
    return false;
}

/* Find matching '}' while respecting JSON string literals and escapes */
static const char *find_json_obj_end(const char *obj_start) {
    bool in_str = false;
    int depth = 0;
    for (const char *p = obj_start; *p != '\0'; ++p) {
        if (in_str) {
            if (*p == '\\' && p[1] != '\0') {
                ++p;
            } else if (*p == '\"') {
                in_str = false;
            }
            continue;
        }
        if (*p == '\"') {
            in_str = true;
        } else if (*p == '{') {
            depth++;
        } else if (*p == '}') {
            depth--;
            if (depth == 0) {
                return p;
            }
        }
    }
    return NULL;
}

/* Load only active, non-expired exceptions from exceptions.json */
static void load_exceptions(const char *path) {
    if (!path || access(path, R_OK) != 0) {
        return;
    }
    char *buf = malloc(HSP_MAX_BUF);
    if (!buf) return;
    ssize_t n = hsp_read_file_small(path, buf, HSP_MAX_BUF);
    if (n <= 0) {
        free(buf);
        return;
    }

    char now_utc[32];
    hsp_utc_timestamp(now_utc, sizeof(now_utc));

    const char *arr = strstr(buf, "\"exceptions\"");
    if (!arr) {
        free(buf);
        return;
    }
    const char *cursor = strchr(arr, '[');
    while (cursor && g_exception_count < MAX_EXCEPTIONS) {
        const char *obj_start = strchr(cursor, '{');
        if (!obj_start) break;
        const char *obj_end = find_json_obj_end(obj_start);
        if (!obj_end) break;

        size_t obj_len = (size_t)(obj_end - obj_start + 1);
        char *obj = malloc(obj_len + 1);
        if (!obj) break;
        memcpy(obj, obj_start, obj_len);
        obj[obj_len] = '\0';

        char ctrl_id[32] = {0};
        char expires[32] = {0};
        bool active = false;
        if (extract_obj_str(obj, "control_id", ctrl_id, sizeof(ctrl_id)) &&
            extract_obj_bool(obj, "active", &active) && active &&
            extract_obj_str(obj, "expires_utc", expires, sizeof(expires)) &&
            strcmp(expires, now_utc) >= 0) {
            snprintf(g_exception_ids[g_exception_count], sizeof(g_exception_ids[0]), "%s", ctrl_id);
            g_exception_count++;
        }
        free(obj);
        cursor = obj_end + 1;
    }
    free(buf);
}

static void record_check(const char *id, const char *domain, const char *title,
                         const char *severity, const char *cis_ref, bool mandatory,
                         check_status_t status, const char *observed,
                         const char *expected, const char *remediation) {
    if (g_result_count >= MAX_CHECKS) {
        return;
    }
    check_result_t *r = &g_results[g_result_count++];
    snprintf(r->id, sizeof(r->id), "%s", id);
    snprintf(r->domain, sizeof(r->domain), "%s", domain);
    snprintf(r->title, sizeof(r->title), "%s", title);
    snprintf(r->severity, sizeof(r->severity), "%s", severity);
    snprintf(r->cis_ref, sizeof(r->cis_ref), "%s", cis_ref);
    r->mandatory = mandatory;
    if (status == STATUS_FAIL && is_excepted(id)) {
        r->status = STATUS_EXCEPTION;
    } else {
        r->status = status;
    }
    snprintf(r->observed, sizeof(r->observed), "%s", observed ? observed : "");
    snprintf(r->expected, sizeof(r->expected), "%s", expected ? expected : "");
    snprintf(r->remediation, sizeof(r->remediation), "%s", remediation ? remediation : "");
}

/* 1. OS Release Check (Rocky Linux 9 / AlmaLinux 9) */
static void check_os_release(char *os_pretty, size_t os_pretty_len) {
    char buf[4096];
    snprintf(os_pretty, os_pretty_len, "Unknown Linux");
    if (hsp_read_file_small("/etc/os-release", buf, sizeof(buf)) < 0) {
        record_check("HSP-OS-001", "Base OS", "Rocky Linux 9 / AlmaLinux 9 verification",
                     "HIGH", "CIS-1.0", true, STATUS_FAIL,
                     "Unable to read /etc/os-release", "Rocky Linux 9 or AlmaLinux 9",
                     "Deploy on supported Rocky Linux 9 x86_64 image.");
        return;
    }

    bool is_el9_distro = (strstr(buf, "ID=\"rocky\"") != NULL || strstr(buf, "ID=rocky") != NULL ||
                          strstr(buf, "ID=\"almalinux\"") != NULL || strstr(buf, "ID=almalinux") != NULL);
    bool is_v9 = (strstr(buf, "VERSION_ID=\"9.") != NULL || strstr(buf, "VERSION_ID=\"9\"") != NULL);

    char *pn = strstr(buf, "PRETTY_NAME=");
    if (pn) {
        pn += strlen("PRETTY_NAME=");
        if (*pn == '\"') pn++;
        size_t i = 0;
        while (pn[i] && pn[i] != '\"' && pn[i] != '\n' && i < os_pretty_len - 1) {
            os_pretty[i] = pn[i];
            i++;
        }
        os_pretty[i] = '\0';
    }

    record_check("HSP-OS-001", "Base OS", "Supported Rocky Linux 9 / AlmaLinux 9 base (x86-64-v2)",
                 "HIGH", "HSP-BASE-1.0", true,
                 (is_el9_distro && is_v9) ? STATUS_PASS : STATUS_FAIL,
                 os_pretty, "Rocky Linux 9.x or AlmaLinux 9.x",
                 "Deploy using supported Rocky Linux 9 Kickstart/Packer golden image.");
}

/* 2. Boot & Storage Checks */
static void check_boot_and_storage(void) {
    char out[512];
    const char *const mok_argv[] = {"/usr/bin/mokutil", "--sb-state", NULL};
    int rc = hsp_exec_capture(mok_argv, out, sizeof(out));
    char *trimmed = hsp_trim(out);

    if (rc == 0 && hsp_strcasestr_bool(trimmed, "SecureBoot enabled")) {
        record_check("HSP-BOOT-001", "Boot & Storage", "UEFI Secure Boot state",
                     "MEDIUM", "CIS-1.4", false, STATUS_PASS,
                     trimmed, "SecureBoot enabled",
                     "Enable UEFI Secure Boot in VM/BIOS firmware.");
    } else {
        record_check("HSP-BOOT-001", "Boot & Storage", "UEFI Secure Boot state",
                     "MEDIUM", "CIS-1.4", false, STATUS_INFO,
                     (rc >= 0 && trimmed[0]) ? trimmed : "mokutil unavailable or legacy BIOS",
                     "SecureBoot enabled (UEFI firmware)",
                     "Enable UEFI Secure Boot in VMware/KVM firmware settings.");
    }

    char mounts[16384];
    if (hsp_read_file_small("/proc/mounts", mounts, sizeof(mounts)) > 0) {
        bool has_luks = (strstr(mounts, "/dev/mapper/") != NULL);
        record_check("HSP-BOOT-002", "Boot & Storage", "LUKS2 / device-mapper encryption presence",
                     "MEDIUM", "HSP-STOR-02", false, STATUS_INFO,
                     has_luks ? "Device-mapper/LUKS2 volume detected in /proc/mounts"
                              : "Unencrypted standard block mount detected",
                     "LUKS2 with TPM2 unlock + customer-escrowed recovery key",
                     "Provision via Kickstart LUKS2 storage layout.");

        bool dev_shm_hardened = false;
        char *line = mounts;
        while (line && *line) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            if (strstr(line, " /dev/shm ") != NULL) {
                if (strstr(line, "nosuid") && strstr(line, "nodev") && strstr(line, "noexec")) {
                    dev_shm_hardened = true;
                }
            }
            if (!nl) break;
            line = nl + 1;
        }
        record_check("HSP-STOR-001", "Boot & Storage", "/dev/shm mounted with nodev,nosuid,noexec",
                     "MEDIUM", "CIS-1.1.2.2", true,
                     dev_shm_hardened ? STATUS_PASS : STATUS_FAIL,
                     dev_shm_hardened ? "nodev,nosuid,noexec active" : "Missing flags on /dev/shm",
                     "nodev,nosuid,noexec",
                     "Add tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0 to /etc/fstab.");
    }
}

/* 3. Kernel Sysctl Checks */
static void check_sysctl_value(const char *id, const char *title, const char *cis_ref,
                               const char *proc_path, const char *expected, bool mandatory) {
    char buf[128];
    if (hsp_read_file_small(proc_path, buf, sizeof(buf)) < 0) {
        record_check(id, "Kernel", title, mandatory ? "HIGH" : "MEDIUM", cis_ref, mandatory,
                     STATUS_FAIL, "Unreadable /proc/sys entry", expected,
                     "Apply /etc/sysctl.d/99-hsp-hardening.conf and run sysctl --system.");
        return;
    }
    char *val = hsp_trim(buf);
    bool pass = (strcmp(val, expected) == 0);
    record_check(id, "Kernel", title, mandatory ? "HIGH" : "MEDIUM", cis_ref, mandatory,
                 pass ? STATUS_PASS : STATUS_FAIL, val, expected,
                 "Apply /etc/sysctl.d/99-hsp-hardening.conf and run sysctl --system.");
}

static void check_kernel_baseline(void) {
    check_sysctl_value("HSP-KERN-001", "ASLR full randomization (randomize_va_space)",
                       "CIS-1.5.1", "/proc/sys/kernel/randomize_va_space", "2", true);
    check_sysctl_value("HSP-KERN-002", "Restrict kernel pointer exposure (kptr_restrict)",
                       "CIS-1.5.2", "/proc/sys/kernel/kptr_restrict", "2", true);
    check_sysctl_value("HSP-KERN-003", "Restrict dmesg to privileged users (dmesg_restrict)",
                       "CIS-1.5.3", "/proc/sys/kernel/dmesg_restrict", "1", true);
    check_sysctl_value("HSP-KERN-004", "Disable core dumps for SUID programs (suid_dumpable)",
                       "CIS-1.5.4", "/proc/sys/fs/suid_dumpable", "0", true);
    check_sysctl_value("HSP-KERN-005", "Yama ptrace scope restricted (ptrace_scope)",
                       "CIS-1.5.5", "/proc/sys/kernel/yama/ptrace_scope", "1", true);
    check_sysctl_value("HSP-KERN-006", "Protected hardlinks enabled",
                       "CIS-1.5.6", "/proc/sys/fs/protected_hardlinks", "1", true);
    check_sysctl_value("HSP-KERN-007", "Protected symlinks enabled",
                       "CIS-1.5.7", "/proc/sys/fs/protected_symlinks", "1", true);
    check_sysctl_value("HSP-KERN-008", "IPv4 forwarding disabled",
                       "CIS-3.3.1", "/proc/sys/net/ipv4/ip_forward", "0", true);
    check_sysctl_value("HSP-KERN-009", "TCP SYN cookies enabled",
                       "CIS-3.3.8", "/proc/sys/net/ipv4/tcp_syncookies", "1", true);
    check_sysctl_value("HSP-KERN-010", "IPv4 reverse path filtering enabled",
                       "CIS-3.3.7", "/proc/sys/net/ipv4/conf/all/rp_filter", "1", true);
    check_sysctl_value("HSP-KERN-011", "ICMP redirects disabled (all)",
                       "CIS-3.3.2", "/proc/sys/net/ipv4/conf/all/accept_redirects", "0", true);
    check_sysctl_value("HSP-KERN-012", "Unprivileged BPF disabled",
                       "HSP-KERN-BPF", "/proc/sys/kernel/unprivileged_bpf_disabled", "1", true);
}

/* 4. SELinux Mandatory Access Control Checks */
static void check_selinux(void) {
    char enf[32] = {0};
    bool runtime_enforcing = false;
    if (hsp_read_file_small("/sys/fs/selinux/enforce", enf, sizeof(enf)) > 0) {
        if (enf[0] == '1') {
            runtime_enforcing = true;
        }
    }
    record_check("HSP-MAC-001", "Access Control", "SELinux runtime enforcing active",
                 "CRITICAL", "CIS-1.3.1.4", true,
                 runtime_enforcing ? STATUS_PASS : STATUS_FAIL,
                 runtime_enforcing ? "SELinux enforcing (1)" : "SELinux permissive or disabled",
                 "1 (Enforcing)",
                 "Run setenforce 1 and verify kernel boot parameters do not disable SELinux.");

    char cfg[1024] = {0};
    bool persistent_enforcing = false;
    if (hsp_read_file_small("/etc/selinux/config", cfg, sizeof(cfg)) > 0) {
        if (strstr(cfg, "SELINUX=enforcing") != NULL) {
            persistent_enforcing = true;
        }
    }
    record_check("HSP-MAC-002", "Access Control", "SELinux persistent enforcing in /etc/selinux/config",
                 "HIGH", "CIS-1.3.1.3", true,
                 persistent_enforcing ? STATUS_PASS : STATUS_FAIL,
                 persistent_enforcing ? "SELINUX=enforcing configured" : "SELINUX=enforcing missing",
                 "SELINUX=enforcing",
                 "Set SELINUX=enforcing and SELINUXTYPE=targeted in /etc/selinux/config.");
}

/* 5. File Permissions Checks */
static void check_file_mode(const char *id, const char *path, mode_t max_mode,
                            uid_t exp_uid, const char *cis_ref) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        char obs[256];
        snprintf(obs, sizeof(obs), "stat failed (%s): %s", path, strerror(errno));
        record_check(id, "File Permissions", path, "HIGH", cis_ref, true,
                     STATUS_FAIL, obs, "File exists with strict permissions",
                     "Restore file ownership and permissions per HSP baseline.");
        return;
    }
    mode_t perms = st.st_mode & 07777;
    bool uid_ok = (st.st_uid == exp_uid);
    bool mode_ok = ((perms & ~max_mode) == 0);
    bool not_symlink = !S_ISLNK(st.st_mode);
    char obs[128], exp[128];
    snprintf(obs, sizeof(obs), "uid=%u gid=%u mode=%04o%s",
             (unsigned)st.st_uid, (unsigned)st.st_gid, (unsigned)perms,
             not_symlink ? "" : " (SYMLINK)");
    snprintf(exp, sizeof(exp), "uid=%u mode<=%04o regular-file", (unsigned)exp_uid, (unsigned)max_mode);
    record_check(id, "File Permissions", path, "HIGH", cis_ref, true,
                 (uid_ok && mode_ok && not_symlink) ? STATUS_PASS : STATUS_FAIL,
                 obs, exp, "chown root:root and chmod to strict baseline mode.");
}

static void check_file_permissions(void) {
    check_file_mode("HSP-PERM-001", "/etc/passwd", 0644, 0, "CIS-7.1.1");
    check_file_mode("HSP-PERM-002", "/etc/shadow", 0000, 0, "CIS-7.1.5");
    check_file_mode("HSP-PERM-003", "/etc/group", 0644, 0, "CIS-7.1.3");
    check_file_mode("HSP-PERM-004", "/etc/sudoers", 0440, 0, "CIS-5.2.1");
    check_file_mode("HSP-PERM-005", "/etc/ssh/sshd_config", 0600, 0, "CIS-5.1.1");
}

/* 6. SSH & Sudo I/O Logging Checks */
static void check_ssh_and_sudo(void) {
    char out[8192];
    const char *const sshd_argv[] = {"/usr/sbin/sshd", "-T", NULL};
    int rc = hsp_exec_capture(sshd_argv, out, sizeof(out));
    if (rc != 0) {
        record_check("HSP-SSH-001", "Accounts & SSH", "OpenSSH daemon configuration test (sshd -T)",
                     "CRITICAL", "CIS-5.1", true, STATUS_FAIL,
                     "sshd -T failed or openssh-server not installed",
                     "PermitRootLogin no, PasswordAuthentication no, PubkeyAuthentication yes",
                     "Install openssh-server and deploy /etc/ssh/sshd_config.d/99-hsp-hardening.conf.");
        return;
    }

    bool no_root = (strstr(out, "permitrootlogin no") != NULL);
    bool no_pass = (strstr(out, "passwordauthentication no") != NULL);
    bool pubkey = (strstr(out, "pubkeyauthentication yes") != NULL);
    bool no_empty = (strstr(out, "permitemptypasswords no") != NULL);

    record_check("HSP-SSH-001", "Accounts & SSH", "Direct root SSH login disabled",
                 "CRITICAL", "CIS-5.1.20", true,
                 no_root ? STATUS_PASS : STATUS_FAIL,
                 no_root ? "permitrootlogin no" : "permitrootlogin not disabled",
                 "permitrootlogin no",
                 "Set PermitRootLogin no in /etc/ssh/sshd_config.d/99-hsp-hardening.conf.");

    record_check("HSP-SSH-002", "Accounts & SSH", "SSH key-only authentication (passwords disabled)",
                 "CRITICAL", "CIS-5.1.18", true,
                 (no_pass && pubkey && no_empty) ? STATUS_PASS : STATUS_FAIL,
                 (no_pass && pubkey) ? "passwordauthentication no, pubkeyauthentication yes"
                                     : "Password auth enabled or pubkey disabled",
                 "passwordauthentication no, pubkeyauthentication yes",
                 "Enforce Ed25519/FIDO2 keys and disable PasswordAuthentication in sshd_config.d.");

    char sudo_buf[2048] = {0};
    bool sudo_ok = false;
    if (hsp_read_file_small("/etc/sudoers.d/99-hsp-sudo", sudo_buf, sizeof(sudo_buf)) > 0) {
        sudo_ok = (strstr(sudo_buf, "use_pty") != NULL &&
                   strstr(sudo_buf, "log_input") != NULL &&
                   strstr(sudo_buf, "log_output") != NULL &&
                   strstr(sudo_buf, "logfile=") != NULL);
    }
    record_check("HSP-SUDO-001", "Accounts & SSH", "Logged least-privilege sudo I/O policy active",
                 "HIGH", "CIS-5.2.3", true,
                 sudo_ok ? STATUS_PASS : STATUS_FAIL,
                 sudo_ok ? "use_pty, log_input, log_output, logfile verified"
                         : "Missing or incomplete /etc/sudoers.d/99-hsp-sudo",
                 "use_pty, log_input, log_output, logfile=/var/log/sudo.log",
                 "Deploy profiles/baseline/sudoers-hsp to /etc/sudoers.d/99-hsp-sudo.");
}

/* 7. Network (nftables) & Listening TCP Port + Bind Address Verification */
static bool is_loopback_hex_ip(const char *hex_ip, bool is_v6) {
    if (!is_v6) {
        /* Full IPv4 127.0.0.0/8 block: little-endian ends in 7F (big-endian starts with 7F) */
        size_t len = strlen(hex_ip);
        if (len == 8) {
            return (strncasecmp(hex_ip + 6, "7F", 2) == 0 || strncasecmp(hex_ip, "7F", 2) == 0);
        }
        return false;
    }
    /* IPv6 ::1 or ::ffff:127.0.0.1 in /proc/net/tcp6 */
    return (strcasecmp(hex_ip, "00000000000000000000000001000000") == 0 ||
            strcasecmp(hex_ip, "00000000000000000000000000000001") == 0);
}

static bool is_wildcard_hex_ip(const char *hex_ip, bool is_v6) {
    if (!is_v6) {
        return (strcmp(hex_ip, "00000000") == 0);
    }
    return (strcmp(hex_ip, "00000000000000000000000000000000") == 0);
}

static size_t collect_listening_ports(listen_port_t *ports, size_t max_ports) {
    const char *files[2] = {"/proc/net/tcp", "/proc/net/tcp6"};
    size_t count = 0;

    for (int f = 0; f < 2; ++f) {
        FILE *fp = fopen(files[f], "r");
        if (!fp) continue;
        char line[512];
        if (!fgets(line, sizeof(line), fp)) {
            fclose(fp);
            continue;
        }
        while (fgets(line, sizeof(line), fp) != NULL && count < max_ports) {
            unsigned int sl = 0, st = 0;
            char local_addr[128] = {0};
            char rem_addr[128] = {0};
            if (sscanf(line, " %u: %127s %127s %x", &sl, local_addr, rem_addr, &st) == 4) {
                if (st == 0x0A) { /* TCP_LISTEN */
                    char *colon = strchr(local_addr, ':');
                    if (colon) {
                        *colon = '\0';
                        bool lo = is_loopback_hex_ip(local_addr, f == 1);
                        bool wc = is_wildcard_hex_ip(local_addr, f == 1);
                        unsigned long port = strtoul(colon + 1, NULL, 16);
                        if (port > 0 && port <= 65535) {
                            bool dup = false;
                            for (size_t i = 0; i < count; ++i) {
                                if (ports[i].port == (uint16_t)port &&
                                    ports[i].is_loopback == lo &&
                                    ports[i].is_wildcard == wc) {
                                    dup = true;
                                    break;
                                }
                            }
                            if (!dup) {
                                ports[count].port = (uint16_t)port;
                                ports[count].is_loopback = lo;
                                ports[count].is_wildcard = wc;
                                count++;
                            }
                        }
                    }
                }
            }
        }
        fclose(fp);
    }
    return count;
}

static bool port_allowed_for_role(const char *role, listen_port_t lp) {
    if (strcmp(role, "vault") == 0) {
        /* Ingest-only forensic vault: mTLS 6514 only, NO SSH (22) */
        return (lp.port == 6514);
    }
    if (lp.port == 22 || (lp.port == 53 && lp.is_loopback)) return true;
    if (strcmp(role, "gw") == 0) {
        if (lp.port == 80 || lp.port == 443) return true;
        if (lp.port == 8080 && lp.is_loopback) return true;
        return false;
    }
    if (strcmp(role, "db") == 0) {
        /* PostgreSQL 5432 MUST bind to private VLAN / loopback, never 0.0.0.0 or :: */
        return (lp.port == 5432 && !lp.is_wildcard);
    }
    if (strcmp(role, "mgmt") == 0) {
        /* 6514 mTLS rsyslog; 1514/1515 Wazuh manager; 9443 read-only portal & 9090 Cockpit strictly on loopback */
        return (lp.port == 6514 || lp.port == 1514 || lp.port == 1515 ||
                ((lp.port == 9443 || lp.port == 9090) && lp.is_loopback));
    }
    if (strcmp(role, "build") == 0) {
        return (lp.port == 8081);
    }
    if (strcmp(role, "idp") == 0) {
        return (lp.port == 443 || lp.port == 636 || lp.port == 8443 || lp.port == 88 || lp.port == 464);
    }
    if (strcmp(role, "dns") == 0) {
        return (lp.port == 53);
    }
    if (strcmp(role, "app") == 0) {
        return (lp.port == 8080);
    }
    /* Unknown role fails closed */
    return false;
}

static void check_network_and_ports(const char *role, const listen_port_t *ports, size_t port_count) {
    char out[8192];
    const char *const nft_argv[] = {"/usr/sbin/nft", "list", "ruleset", NULL};
    int rc = hsp_exec_capture(nft_argv, out, sizeof(out));
    bool default_drop = (rc == 0 && strstr(out, "policy drop") != NULL &&
                         strstr(out, "hook input") != NULL);

    record_check("HSP-NET-001", "Network", "nftables default-deny inbound policy active",
                 "CRITICAL", "CIS-4.2.4", true,
                 default_drop ? STATUS_PASS : STATUS_FAIL,
                 default_drop ? "nftables input hook policy drop verified"
                              : "nftables default-deny input chain missing or unreadable",
                 "type filter hook input priority 0; policy drop;",
                 "Apply role-specific policy from policy/nftables/ and enable nftables.service.");

    char port_list[256] = {0};
    char unexpected[256] = {0};
    size_t unexpected_cnt = 0;

    for (size_t i = 0; i < port_count; ++i) {
        char pbuf[24];
        snprintf(pbuf, sizeof(pbuf), "%s%u(%s)", (i > 0) ? "," : "",
                 (unsigned)ports[i].port, ports[i].is_loopback ? "lo" : "*");
        if (strlen(port_list) + strlen(pbuf) < sizeof(port_list) - 1) {
            strcat(port_list, pbuf);
        }
        if (!port_allowed_for_role(role, ports[i])) {
            if (strlen(unexpected) + strlen(pbuf) < sizeof(unexpected) - 1) {
                char ubuf[24];
                snprintf(ubuf, sizeof(ubuf), "%s%u(%s)", (unexpected_cnt > 0) ? "," : "",
                         (unsigned)ports[i].port, ports[i].is_loopback ? "lo" : "*");
                strcat(unexpected, ubuf);
            }
            unexpected_cnt++;
        }
    }

    char obs[600];
    snprintf(obs, sizeof(obs), "listening=[%s] unexpected=[%s]",
             port_list[0] ? port_list : "none",
             unexpected[0] ? unexpected : "none");
    record_check("HSP-NET-002", "Network", "Listening TCP ports and bindings match declared role",
                 "HIGH", "CIS-2.1", true,
                 (unexpected_cnt == 0) ? STATUS_PASS : STATUS_FAIL,
                 obs, "Zero unauthorized listening TCP ports or wildcard bindings for role",
                 "Disable non-role services, bind internal backends to 127.0.0.1, or document exception.");
}

/* 8. Audit, OpenSCAP Readiness & Role Services */
static void check_service_active(const char *id, const char *domain, const char *title,
                                 const char *service, const char *cis_ref, bool mandatory) {
    char out[128];
    const char *const argv[] = {"/usr/bin/systemctl", "is-active", service, NULL};
    int rc = hsp_exec_capture(argv, out, sizeof(out));
    char *st = hsp_trim(out);
    bool active = (rc == 0 && strcmp(st, "active") == 0);
    record_check(id, domain, title, mandatory ? "HIGH" : "MEDIUM", cis_ref, mandatory,
                 active ? STATUS_PASS : STATUS_FAIL,
                 st[0] ? st : "inactive/unknown", "active",
                 "Enable and start service via systemctl enable --now.");
}

static void check_audit_and_role_services(const char *role) {
    check_service_active("HSP-AUD-001", "Audit & Telemetry", "auditd daemon active",
                         "auditd", "CIS-6.2.1.1", true);
    check_service_active("HSP-AUD-002", "Audit & Telemetry", "rsyslog daemon active",
                         "rsyslog", "CIS-6.1.3", true);

    bool audit_rules = (access("/etc/audit/rules.d/99-hsp.rules", R_OK) == 0);
    record_check("HSP-AUD-003", "Audit & Telemetry", "HSP auditd rule baseline deployed",
                 "HIGH", "CIS-6.2.3", true,
                 audit_rules ? STATUS_PASS : STATUS_FAIL,
                 audit_rules ? "/etc/audit/rules.d/99-hsp.rules present" : "Missing HSP auditd rules",
                 "/etc/audit/rules.d/99-hsp.rules installed",
                 "Install profiles/baseline/audit-hsp.rules and run augenrules --load.");

    if (access("/sbin/auditctl", X_OK) == 0) {
        char aud_st[512] = {0};
        const char *const aud_argv[] = {"/sbin/auditctl", "-s", NULL};
        int arc = hsp_exec_capture(aud_argv, aud_st, sizeof(aud_st));
        if (arc == 0 && strstr(aud_st, "enabled ") != NULL) {
            bool locked = (strstr(aud_st, "enabled 2") != NULL);
            record_check("HSP-AUD-004", "Audit & Telemetry", "auditd kernel immutability lock (-e 2) active",
                         "HIGH", "CIS-6.2.3.20", true,
                         locked ? STATUS_PASS : STATUS_FAIL,
                         locked ? "auditctl -s: enabled 2 (immutable)" : "auditd unlocked (enabled != 2)",
                         "enabled 2",
                         "Ensure -e 2 is at the end of /etc/audit/rules.d/99-hsp.rules and load via augenrules --load.");
        } else {
            record_check("HSP-AUD-004", "Audit & Telemetry", "auditd kernel immutability lock (-e 2) active",
                         "HIGH", "CIS-6.2.3.20", false, STATUS_INFO,
                         "auditctl netlink unavailable (unprivileged or container context)",
                         "enabled 2",
                         "Run hsp-ctl as root on booted Rocky Linux 9 host.");
        }
    }

    bool oscap_ready = (access("/usr/bin/oscap", X_OK) == 0 &&
                        access("/usr/share/xml/scap/ssg/content/ssg-rl9-ds.xml", R_OK) == 0);
    record_check("HSP-COMP-001", "Compliance", "OpenSCAP scanner & Rocky 9 ComplianceAsCode content present",
                 "HIGH", "HSP-SCAP-01", true,
                 oscap_ready ? STATUS_PASS : STATUS_FAIL,
                 oscap_ready ? "oscap + ssg-rl9-ds.xml present" : "Missing openscap-scanner or scap-security-guide",
                 "openscap-scanner + ssg-rl9-ds.xml installed",
                 "dnf install -y openscap-scanner scap-security-guide");

    if (strcmp(role, "gw") == 0) {
        check_service_active("HSP-ROLE-GW-001", "Role A (Web Gateway)", "Nginx TLS gateway active",
                             "nginx", "HSP-GW-01", true);
        bool tls_conf = (access("/etc/nginx/conf.d/00-hsp-tls-hardening.conf", R_OK) == 0 ||
                         access("/etc/nginx/conf.d/hsp-tls-hardening.conf", R_OK) == 0);
        record_check("HSP-ROLE-GW-002", "Role A (Web Gateway)", "Hardened TLS 1.2/1.3 Nginx config present",
                     "HIGH", "HSP-GW-02", true,
                     tls_conf ? STATUS_PASS : STATUS_FAIL,
                     tls_conf ? "00-hsp-tls-hardening.conf deployed" : "Missing 00-hsp-tls-hardening.conf",
                     "TLSv1.2/TLSv1.3 hardened ciphers and security headers",
                     "Deploy profiles/roles/role-gw/hsp-tls-hardening.conf to /etc/nginx/conf.d/00-hsp-tls-hardening.conf.");
    } else if (strcmp(role, "db") == 0) {
        check_service_active("HSP-ROLE-DB-001", "Role B (Database)", "PostgreSQL service active",
                             "postgresql", "HSP-DB-01", true);
    } else if (strcmp(role, "dns") == 0) {
        check_service_active("HSP-ROLE-DNS-001", "Role E (DNSSEC Resolver)", "Unbound DNSSEC service active",
                             "unbound", "HSP-DNS-01", true);
    } else if (strcmp(role, "mgmt") == 0) {
        bool rsyslog_tls = (access("/etc/rsyslog.d/10-hsp-mgmt-tls.conf", R_OK) == 0);
        record_check("HSP-ROLE-MGMT-001", "Role C (Management)", "rsyslog mutual-TLS collector configured",
                     "HIGH", "HSP-MGMT-01", true,
                     rsyslog_tls ? STATUS_PASS : STATUS_FAIL,
                     rsyslog_tls ? "10-hsp-mgmt-tls.conf present" : "Missing 10-hsp-mgmt-tls.conf",
                     "x509/name mutual TLS on port 6514",
                     "Deploy profiles/roles/role-mgmt/rsyslog-mgmt-tls.conf and restart rsyslog.");
    } else if (strcmp(role, "vault") == 0) {
        bool vault_tls = (access("/etc/rsyslog.d/10-hsp-vault-tls.conf", R_OK) == 0);
        record_check("HSP-ROLE-VAULT-001", "Role V (Forensic Vault)", "rsyslog vault mTLS ingest configured",
                     "HIGH", "HSP-VAULT-01", true,
                     vault_tls ? STATUS_PASS : STATUS_FAIL,
                     vault_tls ? "10-hsp-vault-tls.conf present" : "Missing 10-hsp-vault-tls.conf",
                     "Ingest-only x509/name mutual TLS on port 6514",
                     "Deploy profiles/roles/role-vault/rsyslog-vault-tls.conf and restart rsyslog.");
        check_service_active("HSP-ROLE-VAULT-002", "Role V (Forensic Vault)", "Vault hash-chain sealer timer active",
                             "hsp-vault-sealer.timer", "HSP-VAULT-02", true);
    }
}

static void write_json_report(FILE *fp, const char *role, const char *os_pretty,
                              const listen_port_t *ports, size_t port_count) {
    char ts[64];
    hsp_utc_timestamp(ts, sizeof(ts));

    char hostname[256] = "unknown";
    if (gethostname(hostname, sizeof(hostname) - 1) != 0) {
        snprintf(hostname, sizeof(hostname), "unknown");
    }
    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    uname(&uts);

    size_t pass_cnt = 0, fail_cnt = 0, exc_cnt = 0, na_cnt = 0, info_cnt = 0, mand_fail = 0;
    for (size_t i = 0; i < g_result_count; ++i) {
        switch (g_results[i].status) {
            case STATUS_PASS: pass_cnt++; break;
            case STATUS_FAIL:
                fail_cnt++;
                if (g_results[i].mandatory) mand_fail++;
                break;
            case STATUS_EXCEPTION: exc_cnt++; break;
            case STATUS_NOT_APPLICABLE: na_cnt++; break;
            case STATUS_INFO: info_cnt++; break;
        }
    }

    char esc_os[256], esc_host[256], esc_kern[256];
    hsp_json_escape(os_pretty, esc_os, sizeof(esc_os));
    hsp_json_escape(hostname, esc_host, sizeof(esc_host));
    hsp_json_escape(uts.release, esc_kern, sizeof(esc_kern));

    fprintf(fp, "{\n");
    fprintf(fp, "  \"product\": \"Hardened Server Platform (HSP)\",\n");
    fprintf(fp, "  \"tool\": \"hsp-ctl (5-second post-deploy smoke check; NOT compliance evidence)\",\n");
    fprintf(fp, "  \"version\": \"%s\",\n", HSP_VERSION);
    fprintf(fp, "  \"release_label\": \"%s\",\n", HSP_RELEASE_LABEL);
    fprintf(fp, "  \"timestamp_utc\": \"%s\",\n", ts);
    fprintf(fp, "  \"hostname\": \"%s\",\n", esc_host);
    fprintf(fp, "  \"os_release\": \"%s\",\n", esc_os);
    fprintf(fp, "  \"kernel_release\": \"%s\",\n", esc_kern);
    fprintf(fp, "  \"role\": \"%s\",\n", role);
    fprintf(fp, "  \"profile\": {\n");
    fprintf(fp, "    \"name\": \"%s\",\n", HSP_PROFILE_NAME);
    fprintf(fp, "    \"version\": \"%s\",\n", HSP_PROFILE_VERSION);
    fprintf(fp, "    \"assurance_claim\": \"Runtime smoke check only. Use OpenSCAP ssg-rl9-ds.xml for formal CIS/STIG assessment.\"\n");
    fprintf(fp, "  },\n");
    fprintf(fp, "  \"summary\": {\n");
    fprintf(fp, "    \"total_checks\": %zu,\n", g_result_count);
    fprintf(fp, "    \"pass\": %zu,\n", pass_cnt);
    fprintf(fp, "    \"fail\": %zu,\n", fail_cnt);
    fprintf(fp, "    \"mandatory_failures\": %zu,\n", mand_fail);
    fprintf(fp, "    \"exceptions\": %zu,\n", exc_cnt);
    fprintf(fp, "    \"not_applicable\": %zu,\n", na_cnt);
    fprintf(fp, "    \"info\": %zu,\n", info_cnt);
    fprintf(fp, "    \"smoke_gate_result\": \"%s\"\n", (mand_fail == 0) ? "PASS" : "FAIL");
    fprintf(fp, "  },\n");

    fprintf(fp, "  \"listening_tcp_ports\": [");
    for (size_t i = 0; i < port_count; ++i) {
        fprintf(fp, "%s%u", (i > 0) ? ", " : "", (unsigned)ports[i].port);
    }
    fprintf(fp, "],\n");

    fprintf(fp, "  \"checks\": [\n");
    for (size_t i = 0; i < g_result_count; ++i) {
        char e_title[256], e_obs[1024], e_exp[512], e_rem[512];
        hsp_json_escape(g_results[i].title, e_title, sizeof(e_title));
        hsp_json_escape(g_results[i].observed, e_obs, sizeof(e_obs));
        hsp_json_escape(g_results[i].expected, e_exp, sizeof(e_exp));
        hsp_json_escape(g_results[i].remediation, e_rem, sizeof(e_rem));

        fprintf(fp, "    {\n");
        fprintf(fp, "      \"id\": \"%s\",\n", g_results[i].id);
        fprintf(fp, "      \"domain\": \"%s\",\n", g_results[i].domain);
        fprintf(fp, "      \"title\": \"%s\",\n", e_title);
        fprintf(fp, "      \"severity\": \"%s\",\n", g_results[i].severity);
        fprintf(fp, "      \"cis_ref\": \"%s\",\n", g_results[i].cis_ref);
        fprintf(fp, "      \"mandatory\": %s,\n", g_results[i].mandatory ? "true" : "false");
        fprintf(fp, "      \"status\": \"%s\",\n", status_str(g_results[i].status));
        fprintf(fp, "      \"observed\": \"%s\",\n", e_obs);
        fprintf(fp, "      \"expected\": \"%s\",\n", e_exp);
        fprintf(fp, "      \"remediation\": \"%s\"\n", e_rem);
        fprintf(fp, "    }%s\n", (i + 1 < g_result_count) ? "," : "");
    }
    fprintf(fp, "  ]\n");
    fprintf(fp, "}\n");
}

static void print_usage(void) {
    fprintf(stderr,
            "Usage: hsp-ctl [OPTIONS]\n"
            "  5-second post-deploy runtime smoke check (NOT compliance evidence; use OpenSCAP).\n"
            "  --role <gw|db|mgmt|vault|build|idp|dns|app> Server role to smoke-check (default: gw)\n"
            "  --exceptions <path>         Path to formal expiring exception register JSON\n"
            "  --output <path>             Write JSON smoke-check report to file\n"
            "  --version                   Print version and exit\n"
            "  --help                      Show this help\n");
}

int main(int argc, char **argv) {
    const char *role = "gw";
    const char *exceptions_path = "/etc/hsp/exceptions.json";
    const char *output_path = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("hsp-ctl %s (%s %s — 5-sec smoke check only)\n",
                   HSP_VERSION, HSP_PROFILE_NAME, HSP_PROFILE_VERSION);
            return HSP_EXIT_OK;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage();
            return HSP_EXIT_OK;
        } else if (strcmp(argv[i], "--role") == 0 && i + 1 < argc) {
            role = argv[++i];
        } else if (strcmp(argv[i], "--exceptions") == 0 && i + 1 < argc) {
            exceptions_path = argv[++i];
        } else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
            output_path = argv[++i];
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            print_usage();
            return HSP_EXIT_USAGE_ERROR;
        }
    }

    if (strcmp(role, "gw") != 0 && strcmp(role, "db") != 0 &&
        strcmp(role, "mgmt") != 0 && strcmp(role, "vault") != 0 &&
        strcmp(role, "build") != 0 && strcmp(role, "idp") != 0 &&
        strcmp(role, "dns") != 0 && strcmp(role, "app") != 0) {
        fprintf(stderr, "Invalid role '%s'. Allowed: gw, db, mgmt, vault, build, idp, dns, app\n", role);
        return HSP_EXIT_USAGE_ERROR;
    }

    load_exceptions(exceptions_path);

    char os_pretty[128];
    check_os_release(os_pretty, sizeof(os_pretty));
    check_boot_and_storage();
    check_kernel_baseline();
    check_selinux();
    check_file_permissions();
    check_ssh_and_sudo();

    listen_port_t ports[MAX_PORTS];
    size_t port_count = collect_listening_ports(ports, MAX_PORTS);
    check_network_and_ports(role, ports, port_count);
    check_audit_and_role_services(role);

    FILE *out_fp = stdout;
    if (output_path) {
        out_fp = fopen(output_path, "w");
        if (!out_fp) {
            fprintf(stderr, "hsp-ctl: cannot open output file %s: %s\n",
                    output_path, strerror(errno));
            return HSP_EXIT_RUNTIME_ERROR;
        }
    }

    write_json_report(out_fp, role, os_pretty, ports, port_count);
    if (output_path) {
        fclose(out_fp);
    }

    size_t mand_fail = 0;
    for (size_t i = 0; i < g_result_count; ++i) {
        if (g_results[i].mandatory && g_results[i].status == STATUS_FAIL) {
            mand_fail++;
        }
    }

    return (mand_fail == 0) ? HSP_EXIT_OK : HSP_EXIT_FAIL_MANDATORY;
}
