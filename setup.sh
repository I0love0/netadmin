#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# NetAdmin — Setup Script
# Uso: ./setup.sh                    # installazione completa
#      ./setup.sh add-user alice     # aggiunge un utente (cert client)
#      ./setup.sh add-user alice s3cr3t  # con password personalizzata
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERTS_DIR="$SCRIPT_DIR/certs"
DATA_DIR="$SCRIPT_DIR/data"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

info()    { echo -e "${CYAN}▸${NC} $*"; }
ok()      { echo -e "${GREEN}✓${NC} $*"; }
warn()    { echo -e "${YELLOW}⚠${NC}  $*"; }
die()     { echo -e "${RED}✗${NC} $*" >&2; exit 1; }
banner()  { echo -e "${BOLD}${CYAN}$*${NC}"; }

# ── Check prerequisites ────────────────────────────────────────────────────
check_deps() {
    info "Controllo prerequisiti..."
    command -v docker  >/dev/null 2>&1 || die "Docker non trovato. Installa da https://docs.docker.com/get-docker/"
    command -v openssl >/dev/null 2>&1 || die "openssl non trovato (apt install openssl)."
    docker compose version >/dev/null 2>&1 || die "Docker Compose v2 non trovato."
    # Check network capabilities (needed for NET_ADMIN)
    if [[ $EUID -ne 0 ]]; then
        warn "Non stai eseguendo come root. Potrebbe essere necessario sudo per le funzionalità di rete."
    fi
    ok "Prerequisiti OK"
}

# ── Generate CA + server cert ──────────────────────────────────────────────
gen_ca() {
    if [[ -f "$CERTS_DIR/ca.crt" ]]; then
        warn "Certificati CA già esistenti — skip. (Cancella certs/ per rigenerare)"
        return 0
    fi
    info "Generazione certificati mTLS..."
    mkdir -p "$CERTS_DIR/clients" "$CERTS_DIR/crl"
    touch "$CERTS_DIR/index.txt"
    echo "01" > "$CERTS_DIR/serial"

    # CA
    openssl genrsa -out "$CERTS_DIR/ca.key" 4096 2>/dev/null
    openssl req -new -x509 -days 3650 \
        -key "$CERTS_DIR/ca.key" \
        -out "$CERTS_DIR/ca.crt" \
        -subj "/CN=NetAdmin CA/O=NetAdmin/C=IT" 2>/dev/null
    chmod 600 "$CERTS_DIR/ca.key"

    # Server cert (with SAN for localhost + server IP)
    SERVER_IP=$(hostname -I | awk '{print $1}' 2>/dev/null || echo "127.0.0.1")
    openssl genrsa -out "$CERTS_DIR/server.key" 2048 2>/dev/null
    openssl req -new -key "$CERTS_DIR/server.key" \
        -out "$CERTS_DIR/server.csr" \
        -subj "/CN=netadmin/O=NetAdmin/C=IT" 2>/dev/null
    openssl x509 -req -days 3650 \
        -in "$CERTS_DIR/server.csr" \
        -CA "$CERTS_DIR/ca.crt" -CAkey "$CERTS_DIR/ca.key" -CAcreateserial \
        -extfile <(printf "subjectAltName=IP:127.0.0.1,IP:%s,DNS:localhost,DNS:netadmin" "$SERVER_IP") \
        -out "$CERTS_DIR/server.crt" 2>/dev/null
    rm -f "$CERTS_DIR/server.csr"
    chmod 600 "$CERTS_DIR/server.key"
    ok "CA e certificato server generati"
}

# ── Generate client certificate ────────────────────────────────────────────
gen_client_cert() {
    local username="${1:?username required}"
    local password="${2:-netadmin}"
    local cert_dir="$CERTS_DIR/clients"
    mkdir -p "$cert_dir"

    if [[ -f "$cert_dir/$username.p12" ]]; then
        warn "Certificato per '$username' già esistente — skip."
        return 0
    fi

    info "Generazione certificato client: ${BOLD}$username${NC}"

    openssl genrsa -out "$cert_dir/$username.key" 2048 2>/dev/null
    openssl req -new -key "$cert_dir/$username.key" \
        -out "$cert_dir/$username.csr" \
        -subj "/CN=$username/O=NetAdmin/C=IT" 2>/dev/null
    openssl x509 -req -days 3650 \
        -in "$cert_dir/$username.csr" \
        -CA "$CERTS_DIR/ca.crt" -CAkey "$CERTS_DIR/ca.key" -CAserial "$CERTS_DIR/serial" \
        -out "$cert_dir/$username.crt" 2>/dev/null
    openssl pkcs12 -export \
        -in "$cert_dir/$username.crt" \
        -inkey "$cert_dir/$username.key" \
        -certfile "$CERTS_DIR/ca.crt" \
        -out "$cert_dir/$username.p12" \
        -passout "pass:$password" 2>/dev/null
    rm -f "$cert_dir/$username.csr"
    chmod 600 "$cert_dir/$username.key" "$cert_dir/$username.p12"

    ok "Certificato per '${BOLD}$username${NC}' creato"
    echo -e "     File: ${CYAN}certs/clients/$username.p12${NC}  (password: ${BOLD}$password${NC})"
}

# ── Generate .env ──────────────────────────────────────────────────────────
gen_env() {
    if [[ -f "$SCRIPT_DIR/.env" ]]; then
        return 0
    fi
    info "Generazione .env..."
    local secret
    secret=$(openssl rand -hex 32)
    cat > "$SCRIPT_DIR/.env" <<EOF
SECRET_KEY=$secret
EOF
    ok ".env generato"
}

# ── Init data dirs ─────────────────────────────────────────────────────────
init_dirs() {
    mkdir -p "$DATA_DIR/db" "$DATA_DIR/keys"
    ok "Directory dati pronte"
}

# ── Build + start ──────────────────────────────────────────────────────────
start_services() {
    info "Build e avvio container Docker (prima volta: ~5-10 min)..."
    cd "$SCRIPT_DIR"
    docker compose up -d --build
    ok "Servizi avviati"
}

# ── Wait for backend ───────────────────────────────────────────────────────
wait_backend() {
    info "Attesa avvio backend..."
    local max=30 i=0
    while ! curl -sk --cert "$CERTS_DIR/clients/admin.crt" \
                      --key  "$CERTS_DIR/clients/admin.key" \
                      --cacert "$CERTS_DIR/ca.crt" \
                      https://localhost/api/health >/dev/null 2>&1; do
        sleep 2; ((i++))
        [[ $i -ge $max ]] && warn "Backend non risponde ancora. Controlla: make logs" && return
    done
    ok "Backend online"
}

# ── Print summary ──────────────────────────────────────────────────────────
print_summary() {
    local ip
    ip=$(hostname -I | awk '{print $1}' 2>/dev/null || echo "localhost")
    echo ""
    echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════════╗"
    echo -e "║       NetAdmin v2.1 — Installazione OK!      ║"
    echo -e "╚══════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "  ${BOLD}URL:${NC}        ${CYAN}https://$ip${NC}"
    echo ""
    echo -e "  ${BOLD}Accesso browser:${NC}"
    echo -e "  1. Importa ${CYAN}certs/clients/admin.p12${NC} nel browser"
    echo -e "     (password: ${BOLD}netadmin${NC})"
    echo -e "  2. Accetta il certificato CA autofirmato"
    echo -e "  3. Apri ${CYAN}https://$ip${NC}"
    echo ""
    echo -e "  ${BOLD}Comandi utili:${NC}"
    echo -e "  ${CYAN}make add-user USERNAME=alice${NC}   — aggiunge utente"
    echo -e "  ${CYAN}make logs${NC}                     — vedi log"
    echo -e "  ${CYAN}make stop${NC} / ${CYAN}make start${NC}         — ferma/avvia"
    echo -e "  ${CYAN}make backup${NC}                   — backup dati"
    echo ""
}

# ── Entry point ────────────────────────────────────────────────────────────
main() {
    case "${1:-install}" in
        install)
            echo ""
            banner "  NetAdmin — Setup"
            echo ""
            check_deps
            gen_ca
            gen_client_cert "admin" "netadmin"
            gen_env
            init_dirs
            start_services
            wait_backend
            print_summary
            ;;
        add-user)
            local user="${2:?Uso: ./setup.sh add-user USERNAME [PASSWORD]}"
            local pass="${3:-netadmin}"
            gen_client_cert "$user" "$pass"
            ;;
        *)
            echo "Uso: $0 [install|add-user USERNAME [PASSWORD]]"
            exit 1
            ;;
    esac
}

main "$@"
