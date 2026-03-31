#!/bin/bash
# NetAdmin - Script di setup iniziale
# Genera CA, certificato server e struttura dati

set -e

CERTS_DIR="./certs"
DATA_DIR="./data"

GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${BLUE}"
echo "╔══════════════════════════════════════════╗"
echo "║         NetAdmin — Setup Iniziale         ║"
echo "╚══════════════════════════════════════════╝"
echo -e "${NC}"

# Crea directory
mkdir -p "$CERTS_DIR" "$DATA_DIR/db" "$DATA_DIR/keys"

# Genera .env se non esiste
if [ ! -f .env ]; then
    SECRET=$(openssl rand -hex 32)
    echo "SECRET_KEY=$SECRET" > .env
    echo -e "${GREEN}✓ .env generato${NC}"
fi

# --- CA (Certificate Authority) ---
if [ ! -f "$CERTS_DIR/ca.key" ]; then
    echo -e "${BLUE}→ Generazione CA...${NC}"

    read -p "  Nome organizzazione (es: IT Dept - Acme SpA): " ORG_NAME
    ORG_NAME=${ORG_NAME:-"IT Department"}

    openssl genrsa -out "$CERTS_DIR/ca.key" 4096 2>/dev/null
    openssl req -new -x509 -days 3650 -key "$CERTS_DIR/ca.key" \
        -out "$CERTS_DIR/ca.crt" \
        -subj "/C=IT/O=${ORG_NAME}/CN=NetAdmin-CA" 2>/dev/null
    chmod 600 "$CERTS_DIR/ca.key"
    echo -e "${GREEN}✓ CA generata (valida 10 anni)${NC}"
else
    echo -e "${YELLOW}⚠ CA già esistente, skip${NC}"
fi

# --- Certificato Server ---
if [ ! -f "$CERTS_DIR/server.key" ]; then
    echo -e "${BLUE}→ Generazione certificato server...${NC}"

    read -p "  IP o hostname del server (es: 192.168.1.100): " SERVER_IP
    SERVER_IP=${SERVER_IP:-"127.0.0.1"}

    # Config con SAN
    cat > /tmp/server_ext.cnf << EOF
[req]
req_extensions = v3_req
distinguished_name = req_distinguished_name

[req_distinguished_name]

[v3_req]
subjectAltName = @alt_names

[alt_names]
IP.1 = ${SERVER_IP}
IP.2 = 127.0.0.1
DNS.1 = localhost
DNS.2 = netadmin.local
EOF

    openssl genrsa -out "$CERTS_DIR/server.key" 2048 2>/dev/null
    openssl req -new -key "$CERTS_DIR/server.key" \
        -out /tmp/server.csr \
        -subj "/C=IT/CN=netadmin-server" 2>/dev/null
    openssl x509 -req -days 825 \
        -in /tmp/server.csr \
        -CA "$CERTS_DIR/ca.crt" \
        -CAkey "$CERTS_DIR/ca.key" \
        -CAcreateserial \
        -extfile /tmp/server_ext.cnf \
        -extensions v3_req \
        -out "$CERTS_DIR/server.crt" 2>/dev/null
    chmod 600 "$CERTS_DIR/server.key"
    echo -e "${GREEN}✓ Certificato server generato${NC}"
fi

# --- Primo certificato admin ---
echo -e "${BLUE}→ Generazione certificato admin iniziale...${NC}"
read -p "  Username admin: " ADMIN_USER
ADMIN_USER=${ADMIN_USER:-"admin"}

bash ./scripts/gen-client-cert.sh "$ADMIN_USER" "admin"

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║              Setup completato!           ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════╝${NC}"
echo ""
echo -e "  Certificato admin: ${YELLOW}certs/clients/${ADMIN_USER}.p12${NC}"
echo -e "  Installa il .p12 nel browser per accedere."
echo ""
echo -e "  Avvia con: ${BLUE}docker compose up -d${NC}"
echo ""
