/*
 * Hardened Server Platform (HSP) — Optional YARA Rules for Web Gateway & Uploads
 * Used with YARA / ClamAV when hsp_enable_clamav=true.
 */

rule HSP_PHP_Webshell_Generic {
    meta:
        description = "Detects common obfuscated PHP command-execution webshell primitives"
        severity = "critical"
    strings:
        $php = "<?php" nocase
        $eval_b64 = /eval\s*\(\s*base64_decode\s*\(/ nocase
        $sys_get = /system\s*\(\s*\$_(GET|POST|REQUEST)/ nocase
        $shell_exec = /shell_exec\s*\(\s*\$_(GET|POST|REQUEST)/ nocase
    condition:
        $php and (any of ($eval_b64, $sys_get, $shell_exec))
}

rule HSP_Linux_Reverse_Shell_Script {
    meta:
        description = "Detects interactive bash/netcat/python reverse-shell payload patterns"
        severity = "critical"
    strings:
        $dev_tcp = "/dev/tcp/"
        $nc_exec = /nc\s+.*-e\s+\/bin\/(ba)?sh/
        $mkfifo = /mkfifo\s+\/tmp\//
        $py_pty = "import socket,os,pty"
    condition:
        any of them
}

rule HSP_Crypto_Miner_Indicator {
    meta:
        description = "Detects common Linux cryptocurrency miner stratum indicators"
        severity = "high"
    strings:
        $xmrig = "xmrig" nocase
        $stratum = "stratum+tcp://" nocase
    condition:
        any of them
}
