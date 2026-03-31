#!/bin/bash
# Revoca certificato client
# Uso: ./revoke-client-cert.sh <username>

set -e

USERNAME="$1"
CERTS_DIR="./certs"
CLIENT_DIR="$CERTS_DIR/clients"

if [ -z "$USERNAME" ]; then
    echo "Uso: $0 <username>"
    exit 1
fi

if [ ! -f "$CLIENT_DIR/${USERNAME}.crt" ]; then
    echo "ERRORE: Certificato per ${USERNAME} non trovato"
    exit 1
fi

# Config openssl per CRL
cat > /tmp/revoke.cnf << EOF
[ ca ]
default_ca = CA_default

[ CA_default ]
dir            = ${CERTS_DIR}
database       = \$dir/index.txt
serial         = \$dir/serial
certificate    = \$dir/ca.crt
private_key    = \$dir/ca.key
default_md     = sha256
default_days   = 365
crl_dir        = \$dir/crl
default_crl_days = 30

[ crl_ext ]
authorityKeyIdentifier=keyid:always
EOF

openssl ca -config /tmp/revoke.cnf \
    -revoke "$CLIENT_DIR/${USERNAME}.crt" \
    -batch 2>/dev/null || true

openssl ca -config /tmp/revoke.cnf \
    -gencrl \
    -out "$CERTS_DIR/ca.crl" \
    -batch 2>/dev/null

rm -f "$CLIENT_DIR/${USERNAME}.crt" \
      "$CLIENT_DIR/${USERNAME}.key" \
      "$CLIENT_DIR/${USERNAME}.p12"

echo "OK:${USERNAME} revocato"
