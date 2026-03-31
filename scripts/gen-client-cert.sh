#!/bin/bash
# Genera certificato client .p12 per un utente
# Uso: ./gen-client-cert.sh <username> <role>

set -e

USERNAME="$1"
ROLE="${2:-user}"
CERTS_DIR="./certs"
CLIENT_DIR="$CERTS_DIR/clients"
CRL_DIR="$CERTS_DIR/crl"

if [ -z "$USERNAME" ]; then
    echo "Uso: $0 <username> [role]"
    exit 1
fi

mkdir -p "$CLIENT_DIR" "$CRL_DIR"

# Inizializza database CRL se non esiste
if [ ! -f "$CERTS_DIR/index.txt" ]; then
    touch "$CERTS_DIR/index.txt"
    echo "01" > "$CERTS_DIR/serial"
fi

SERIAL=$(cat "$CERTS_DIR/serial" 2>/dev/null || echo "01")

openssl genrsa -out "$CLIENT_DIR/${USERNAME}.key" 2048 2>/dev/null

openssl req -new \
    -key "$CLIENT_DIR/${USERNAME}.key" \
    -out "$CLIENT_DIR/${USERNAME}.csr" \
    -subj "/C=IT/CN=${USERNAME}/O=${ROLE}" 2>/dev/null

openssl x509 -req -days 365 \
    -in "$CLIENT_DIR/${USERNAME}.csr" \
    -CA "$CERTS_DIR/ca.crt" \
    -CAkey "$CERTS_DIR/ca.key" \
    -CAserial "$CERTS_DIR/serial" \
    -out "$CLIENT_DIR/${USERNAME}.crt" 2>/dev/null

# Genera .p12 (importabile nel browser)
openssl pkcs12 -export \
    -in "$CLIENT_DIR/${USERNAME}.crt" \
    -inkey "$CLIENT_DIR/${USERNAME}.key" \
    -certfile "$CERTS_DIR/ca.crt" \
    -out "$CLIENT_DIR/${USERNAME}.p12" \
    -passout pass:netadmin \
    2>/dev/null

rm -f "$CLIENT_DIR/${USERNAME}.csr"
chmod 600 "$CLIENT_DIR/${USERNAME}.key" "$CLIENT_DIR/${USERNAME}.p12"

echo "OK:$CLIENT_DIR/${USERNAME}.p12"
