#!/usr/bin/env bash
# Hardened Server Platform (HSP) — Cluster PKI & Heartbeat Signing Key Bootstrapper
# Run ONCE on the provisioning controller / bastion (or replaced by Smallstep step-ca in Phase B).
# Security Invariants:
#   1. Generates ONE shared Cluster Root CA (hsp-ca.crt) — eliminating per-VM split-brain CAs.
#   2. Generates separate per-host ECDSA P-256 mTLS transport keys AND dedicated heartbeat signing keys.
#   3. Builds isolated per-node distribution bundles under $OUT_DIR/bundles/<node>/ that NEVER include hsp-ca.key.
set -euo pipefail
export MSYS2_ARG_CONV_EXCL="/CN="

OUT_DIR="${1:-/etc/hsp/pki}"
mkdir -p "$OUT_DIR" "$OUT_DIR/heartbeat" "$OUT_DIR/host-keys" "$OUT_DIR/bundles"
chmod 0700 "$OUT_DIR" "$OUT_DIR/heartbeat"

CA_KEY="$OUT_DIR/hsp-ca.key"
CA_CRT="$OUT_DIR/hsp-ca.crt"

if [[ ! -f "$CA_CRT" ]]; then
    echo "[HSP-PKI] Generating HSP Cluster Root CA (EC P-256)..."
    openssl ecparam -name prime256v1 -genkey -noout -out "$CA_KEY"
    chmod 0600 "$CA_KEY"
    openssl req -x509 -new -key "$CA_KEY" -sha256 -days 1825 \
        -subj "/CN=HSP Internal Root CA/O=Hardened Server Platform" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -out "$CA_CRT"
    chmod 0644 "$CA_CRT"
fi

issue_node_identity() {
    local name="$1"
    local fqdn="$2"
    local san="$3"
    local key="$OUT_DIR/${name}.key"
    local csr="$OUT_DIR/${name}.csr"
    local crt="$OUT_DIR/${name}.crt"
    local ext="$OUT_DIR/${name}.ext"
    local hb_key="$OUT_DIR/heartbeat/${name}-hb.key"
    local hb_pub="$OUT_DIR/host-keys/${name}.pub"

    if [[ ! -f "$crt" ]]; then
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
    fi

    if [[ ! -f "$hb_key" ]]; then
        openssl ecparam -name prime256v1 -genkey -noout -out "$hb_key"
        chmod 0600 "$hb_key"
        openssl ec -in "$hb_key" -pubout -out "$hb_pub" 2>/dev/null
        chmod 0644 "$hb_pub"
    fi

    # Stage isolated per-node bundle (NEVER includes hsp-ca.key or other nodes' private keys)
    local bdir="$OUT_DIR/bundles/${name}"
    mkdir -p "$bdir/tls" "$bdir/keys"
    chmod 0700 "$bdir" "$bdir/keys"
    cp -f "$CA_CRT" "$bdir/tls/hsp-ca.crt"
    cp -f "$crt" "$bdir/tls/${name}.crt"
    cp -f "$key" "$bdir/tls/${name}.key"
    cp -f "$crt" "$bdir/tls/node.crt"
    cp -f "$key" "$bdir/tls/node.key"
    cp -f "$hb_key" "$bdir/keys/heartbeat-signing.key"
    cp -f "$hb_pub" "$bdir/keys/heartbeat-signing.pub"
    chmod 0600 "$bdir/tls/${name}.key" "$bdir/tls/node.key" "$bdir/keys/heartbeat-signing.key"
}

issue_node_identity "hsp-mgmt"  "hsp-mgmt.hsp.local"  "DNS:hsp-mgmt.hsp.local,IP:10.20.0.10"
issue_node_identity "hsp-vault" "hsp-vault.hsp.local" "DNS:hsp-vault.hsp.local,IP:10.20.0.18"
issue_node_identity "hsp-tap"   "hsp-tap.hsp.local"   "DNS:hsp-tap.hsp.local,IP:10.20.0.19"
issue_node_identity "hsp-gw"    "hsp-gw.hsp.local"    "DNS:hsp-gw.hsp.local,IP:10.20.0.11,IP:10.30.0.11"
issue_node_identity "hsp-db"    "hsp-db.hsp.local"    "DNS:hsp-db.hsp.local,IP:10.20.0.20,IP:10.30.0.20"
issue_node_identity "hsp-idp"   "hsp-idp.hsp.local"   "DNS:hsp-idp.hsp.local,IP:10.20.0.15,IP:10.30.0.15"
issue_node_identity "hsp-dns"   "hsp-dns.hsp.local"   "DNS:hsp-dns.hsp.local,IP:10.20.0.12"
issue_node_identity "hsp-app"   "hsp-app.hsp.local"   "DNS:hsp-app.hsp.local,IP:10.20.0.16,IP:10.30.0.16"

# Stage all enrolled host heartbeat public keys into hsp-vault's bundle for sig_b64 verification
mkdir -p "$OUT_DIR/bundles/hsp-vault/host-keys"
cp -f "$OUT_DIR/host-keys/"*.pub "$OUT_DIR/bundles/hsp-vault/host-keys/"

echo "[HSP-PKI] Done. Per-node bundles staged at $OUT_DIR/bundles/hsp-<role>/ (hsp-ca.key kept strictly offline)."
