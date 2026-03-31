"""
routers/users.py — Gestione utenti RBAC per NetAdmin v3.0.

Endpoint riservati al ruolo admin:
  GET  /api/users          — elenco utenti
  POST /api/users          — crea utente (lega cert_cn a un ruolo)
  PUT  /api/users/{id}     — aggiorna ruolo / stato attivo
  DELETE /api/users/{id}   — rimuove utente

Endpoint per utenti autenticati:
  GET  /api/users/me       — profilo corrente
"""
from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from typing import Optional
from db import get_db
from auth import require_role, get_current_user, ROLE_LEVELS

router = APIRouter()

def rowfactory(cursor, row):
    return dict(zip([col[0] for col in cursor.description], row))


class UserCreate(BaseModel):
    username: str
    cert_cn:  str
    role:     str = "viewer"   # viewer | operator | admin | redteam

class UserUpdate(BaseModel):
    role:   Optional[str] = None
    active: Optional[int] = None


@router.get("/me")
async def get_me(user=Depends(get_current_user)):
    """Ritorna il profilo dell'utente corrente."""
    return user


@router.get("/")
async def list_users(user=Depends(require_role("admin"))):
    async with get_db() as db:
        db.row_factory = rowfactory
        async with db.execute("SELECT id,username,cert_cn,role,active,created FROM users ORDER BY id") as cur:
            return await cur.fetchall()


@router.post("/", status_code=201)
async def create_user(data: UserCreate, user=Depends(require_role("admin"))):
    if data.role not in ROLE_LEVELS:
        raise HTTPException(400, detail=f"Ruolo non valido: {data.role}")
    async with get_db() as db:
        try:
            await db.execute(
                "INSERT INTO users (username, cert_cn, role, active) VALUES (?,?,?,1)",
                (data.username, data.cert_cn, data.role)
            )
            await db.commit()
            async with db.execute("SELECT last_insert_rowid()") as cur:
                row = await cur.fetchone()
            return {"id": row[0], "username": data.username, "cert_cn": data.cert_cn, "role": data.role, "active": 1}
        except Exception as e:
            if "UNIQUE" in str(e):
                raise HTTPException(409, detail="username o cert_cn già registrato")
            raise HTTPException(500, detail=str(e))


@router.put("/{user_id}")
async def update_user(user_id: int, data: UserUpdate, user=Depends(require_role("admin"))):
    async with get_db() as db:
        db.row_factory = rowfactory
        async with db.execute("SELECT * FROM users WHERE id=?", (user_id,)) as cur:
            target = await cur.fetchone()
        if not target:
            raise HTTPException(404, detail="Utente non trovato")

        if data.role is not None:
            if data.role not in ROLE_LEVELS:
                raise HTTPException(400, detail=f"Ruolo non valido: {data.role}")
            await db.execute("UPDATE users SET role=? WHERE id=?", (data.role, user_id))

        if data.active is not None:
            await db.execute("UPDATE users SET active=? WHERE id=?", (data.active, user_id))

        await db.commit()
        async with db.execute("SELECT id,username,cert_cn,role,active,created FROM users WHERE id=?", (user_id,)) as cur:
            return await cur.fetchone()


@router.delete("/{user_id}", status_code=204)
async def delete_user(user_id: int, user=Depends(require_role("admin"))):
    # Prevent self-deletion
    async with get_db() as db:
        db.row_factory = rowfactory
        async with db.execute("SELECT cert_cn FROM users WHERE id=?", (user_id,)) as cur:
            target = await cur.fetchone()
        if not target:
            raise HTTPException(404, detail="Utente non trovato")
        if target["cert_cn"] == user["cert_cn"]:
            raise HTTPException(400, detail="Non puoi eliminare il tuo stesso account")
        await db.execute("DELETE FROM users WHERE id=?", (user_id,))
        await db.commit()
