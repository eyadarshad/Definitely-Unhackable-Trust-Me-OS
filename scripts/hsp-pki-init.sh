#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Internal PKI / mTLS Certificate Bootstrapper
# Generates an internal CA and SAN-verified leaf certs for rsyslog mTLS (x509/name)
# and internal PostgreSQL / Gateway TLS on lab & pilot networks.
set -euo pipefail

OUT_DIR="${1:-/etc/hsp/pki}"
mkdir -p "$OUT_DIR"
chmod 0700 "$OUT_DIR"

CA_KEY="$OUT_DIR/hsp-ca.key"
CA_CRT="$OUT_DIR/hsp-ca.crt"

if [[ ! -f "$CA_CRT" ]]; then
    echo "[HSP-PKI] Generating HSP Internal Root CA (EC P-256)..."
    openssl ecparam -name prime256v1 -genkey -noout -out "$CA_KEY"
    chmod 0600 "$CA_KEY"
    openssl req -x509 -new -key "$CA_KEY" -sha256 -days 1825 \
        -subj "/CN=HSP Internal Root CA/O=Hardened Server Platform" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -out "$CA_CRT"
    chmod 0644 "$CA_CRT"
fi

issue_cert() {
    local name="$1"
    local fqdn="$2"
    local san="$3"
    local key="$OUT_DIR/${name}.key"
    local csr="$OUT_DIR/${name}.csr"
    local crt="$OUT_DIR/${name}.crt"
    local ext="$OUT_DIR/${name}.ext"

    if [[ -f "$crt" ]]; then
        echo "[HSP-PKI] Keeping existing cert: $crt"
        return 0
    fi

    openssl ecparam -name prime256v1 -genkey -noout -out "$key"
    chmod 0600 "$key"
    openssl req -new -key "$key" -subj "/CN=${fqdn}/O=Hardened Server Platform" -out "$csr"

    cat > "$ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=${san}
EOF

    openssl x509 -req -in "$csr" -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial \
        -out "$crt" -days 365 -sha256 -extfile "$ext"
    chmod 0644 "$crt"
    rm -f "$csr" "$ext"
    echo "[HSP-PKI] Issued mTLS cert: $crt ($san)"
}

issue_cert "hsp-mgmt"  "hsp-mgmt.hsp.local"  "DNS:hsp-mgmt.hsp.local,IP:10.20.0.10"
issue_cert "hsp-vault" "hsp-vault.hsp.local" "DNS:hsp-vault.hsp.local,IP:10.20.0.18"
issue_cert "hsp-gw"    "hsp-gw.hsp.local"    "DNS:hsp-gw.hsp.local,IP:10.20.0.11,IP:10.30.0.11"
issue_cert "hsp-db"    "hsp-db.hsp.local"    "DNS:hsp-db.hsp.local,IP:10.20.0.20,IP:10.30.0.20"
issue_cert "hsp-idp"   "hsp-idp.hsp.local"   "DNS:hsp-idp.hsp.local,IP:10.20.0.15,IP:10.30.0.15"
issue_cert "hsp-dns"   "hsp-dns.hsp.local"   "DNS:hsp-dns.hsp.local,IP:10.20.0.12"
issue_cert "hsp-app"   "hsp-app.hsp.local"   "DNS:hsp-app.hsp.local,IP:10.20.0.16,IP:10.30.0.16"

echo "[HSP-PKI] Done. Distribute hsp-ca.crt + node cert/key to each host's /etc/hsp/tls/ and keep hsp-ca.key offline."
