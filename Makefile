# NetAdmin — Makefile
# ─────────────────────────────────────────────
# make install              prima installazione
# make start / stop         avvia / ferma
# make restart              riavvia i servizi
# make logs                 vedi log live
# make status               stato container
# make add-user USERNAME=x  aggiunge utente
# make rebuild              rebuild completo
# make backup               backup dati+certs
# make clean                elimina tutto (ATTENZIONE!)
# ─────────────────────────────────────────────

.PHONY: install start stop restart logs status add-user rebuild backup clean

install:
	@bash setup.sh install

start:
	docker compose up -d
	@echo "✓ NetAdmin avviato"

stop:
	docker compose stop
	@echo "✓ NetAdmin fermato"

restart:
	docker compose restart
	@echo "✓ NetAdmin riavviato"

logs:
	docker compose logs -f --tail=80

status:
	@docker compose ps

add-user:
	@test -n "$(USERNAME)" || (echo "Uso: make add-user USERNAME=alice [PASSWORD=pass]"; exit 1)
	@bash setup.sh add-user "$(USERNAME)" "$(or $(PASSWORD),netadmin)"

rebuild:
	docker compose build --no-cache
	docker compose up -d
	@echo "✓ Rebuild completato"

backup:
	@mkdir -p backups
	@BACKUP=backups/netadmin-$$(date +%Y%m%d-%H%M%S).tar.gz; \
	 tar -czf "$$BACKUP" data/ certs/ 2>/dev/null; \
	 echo "✓ Backup salvato: $$BACKUP"

clean:
	@echo "⚠  Questo elimina tutti i dati. Premi INVIO per continuare o Ctrl+C per annullare."
	@read _
	docker compose down -v --remove-orphans
	rm -rf data/
	@echo "✓ Pulizia completata. I certificati sono in certs/ (non eliminati)."
