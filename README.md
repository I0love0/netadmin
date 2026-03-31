# NetAdmin v2.1

Dashboard di amministrazione di rete con mTLS, scanner, OSINT e Red Team toolkit.

## Requisiti

- Docker 24+
- Docker Compose v2
- openssl

## Installazione rapida

```bash
git clone <repo-url> netadmin
cd netadmin
./setup.sh
```

Lo script genera automaticamente i certificati mTLS, fa il build delle immagini e avvia tutto.

## Accesso

1. Importa `certs/clients/admin.p12` nel browser (password: **netadmin**)
2. Accetta il certificato CA autofirmato
3. Apri `https://<IP-SERVER>`

## Comandi

| Comando | Descrizione |
|---|---|
| `make install` | Prima installazione |
| `make start` | Avvia i servizi |
| `make stop` | Ferma i servizi |
| `make restart` | Riavvia i servizi |
| `make logs` | Log in tempo reale |
| `make status` | Stato container |
| `make add-user USERNAME=alice` | Aggiunge un utente |
| `make backup` | Backup dati + certificati |
| `make rebuild` | Rebuild completo immagini |
| `make clean` | Elimina tutti i dati |

## Aggiungere utenti

```bash
make add-user USERNAME=alice
# oppure con password personalizzata:
make add-user USERNAME=bob PASSWORD=mysecret
```

Il file `.p12` viene creato in `certs/clients/`. L'utente lo importa nel browser.

## Funzionalità v2.1

- **Dashboard** — KPI, grafici Recharts, risk leaderboard
- **Mappa Rete** — D3 force-directed, animazione pacchetti, hull subnet
- **Security Center** — Risk score A-F, CVE enrichment (OSV.dev), scadenza certificati
- **OSINT** — WHOIS, crt.sh, DNS recon, WhatWeb, WAF, Nikto, testssl.sh, ARP scan
- **Red Team** — Masscan, Vuln scan, Feroxbuster, Hydra, Wake-on-LAN
- **Network Ops** — Port heatmap, discovery, WoL
- **Traffico** — Capture, analisi PCAP, live feed WebSocket (tshark)
- **SSH Terminal** — WebSocket xterm.js

## Stack

- **Backend**: FastAPI 0.111 + Python 3.12
- **Frontend**: React 18 + D3 v7 + Recharts
- **Proxy**: Nginx (mTLS termination)
- **DB**: SQLite
- **Transport**: Docker Compose, network_mode: host
