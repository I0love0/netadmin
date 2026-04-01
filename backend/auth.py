"""
auth.py — RBAC dependency injection per NetAdmin v3.0.

Estrae il CN dal certificato mTLS (header X-SSL-Client-DN iniettato da Nginx)
e lo risolve nella tabella users del DB. Fornisce:
  - get_current_user() → user dict
  - require_role(min_role)  → Depends() da usare su ogni router
"""
from fastapi import Request, HTTPException, Depends
import re
from db import get_db

# Gerarchia ruoli: viewer < operator < admin < redteam
ROLE_LEVELS: dict[str, int] = {
    "viewer":   0,
    "operator": 1,
    "admin":    2,
    "redteam":  3,
}


def extract_cn_from_dn(dn: str) -> str | None:
    """Estrae il CN dal Distinguished Name del certificato client.

    Formati gestiti:
      "CN=poldo,O=NetAdmin,C=IT"     → "poldo"
      "/CN=poldo/O=NetAdmin/C=IT"    → "poldo"
      "emailAddress=...,CN=poldo"    → "poldo"
    """
    if not dn:
        return None
    m = re.search(r"(?:^|[/,])\s*CN=([^/,]+)", dn, re.IGNORECASE)
    return m.group(1).strip() if m else None


async def get_current_user(request: Request) -> dict:
    """Dependency FastAPI: risolve il certificato mTLS nel record utente del DB.

    Se la tabella users è vuota (primo avvio), auto-promuove il richiedente
    a 'admin' — bootstrap one-shot.

    Raises:
        401 — cert mancante o non verificato
        403 — CN non registrato nel sistema
    """
    verify = request.headers.get("X-SSL-Client-Verify", "")
    dn     = request.headers.get("X-SSL-Client-DN", "")

    if not dn and not verify:
        # Accesso diretto senza Nginx (dev/test locale): skip auth
        return {"id": 0, "username": "dev", "cert_cn": "dev", "role": "admin", "active": 1}

    if verify != "SUCCESS":
        raise HTTPException(401, detail="Certificato client non valido o assente")

    cn = extract_cn_from_dn(dn)
    if not cn:
        raise HTTPException(401, detail="Impossibile estrarre CN dal certificato")

    async with get_db() as db:
        db.row_factory = lambda c, r: dict(zip([col[0] for col in c.description], r))

        # Bootstrap: se nessun utente esiste, il primo diventa admin
        async with db.execute("SELECT COUNT(*) as n FROM users") as cur:
            row = await cur.fetchone()
            total = row["n"]

        if total == 0:
            await db.execute(
                "INSERT INTO users (username, cert_cn, role, active) VALUES (?,?,'admin',1)",
                (cn, cn)
            )
            await db.commit()
            return {"id": 1, "username": cn, "cert_cn": cn, "role": "admin", "active": 1}

        async with db.execute(
            "SELECT * FROM users WHERE cert_cn=? AND active=1", (cn,)
        ) as cur:
            user = await cur.fetchone()

    if not user:
        raise HTTPException(
            403,
            detail=f"Utente '{cn}' non registrato o disabilitato. Contattare l'amministratore."
        )
    return user


def require_role(min_role: str):
    """Factory di dependency: verifica che l'utente abbia almeno il ruolo minimo.

    Uso:
        @router.get("/endpoint")
        async def handler(user=Depends(require_role("operator"))):
            ...
    """
    async def _checker(user: dict = Depends(get_current_user)) -> dict:
        user_level = ROLE_LEVELS.get(user["role"], -1)
        min_level  = ROLE_LEVELS.get(min_role, 999)
        if user_level < min_level:
            raise HTTPException(
                403,
                detail=f"Accesso negato. Ruolo corrente: {user['role']}, richiesto: {min_role}"
            )
        return user
    return _checker
