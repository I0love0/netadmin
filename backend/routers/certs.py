from fastapi import APIRouter, HTTPException, Depends
from fastapi.responses import FileResponse
from pydantic import BaseModel
from typing import Optional
import subprocess
import os
import glob
from db import get_db
from auth import require_role
from auth import require_role

router = APIRouter()

CERTS_DIR = os.getenv("CERTS_PATH", "/app/certs")
SCRIPTS_DIR = "/app/scripts"

class CertCreate(BaseModel):
    username: str
    role: str = "user"

class UserCreate(BaseModel):
    username: str
    role: str = "user"

def rowfactory(cursor, row):
    return dict(zip([col[0] for col in cursor.description], row))

@router.get("/users")
async def list_users(user=Depends(require_role("admin"))):
    async with get_db() as db:
        db.row_factory = rowfactory
        async with db.execute("SELECT * FROM users ORDER BY created DESC") as cur:
            return await cur.fetchall()

@router.post("/generate")
async def generate_cert(data: CertCreate, user=Depends(require_role("admin"))):
    """Genera certificato client .p12 e registra l'utente nel DB"""
    script = os.path.join(SCRIPTS_DIR, "gen-client-cert.sh")
    if not os.path.exists(script):
        raise HTTPException(500, "Script gen-client-cert.sh non trovato")

    result = subprocess.run(
        ["bash", script, data.username, data.role],
        capture_output=True, text=True, cwd="/app"
    )

    if result.returncode != 0:
        raise HTTPException(500, f"Errore generazione cert: {result.stderr}")

    # Registra o aggiorna utente nel DB
    async with get_db() as db:
        await db.execute("""
            INSERT INTO users (username, role, cert_cn, active)
            VALUES (?,?,?,1)
            ON CONFLICT(username) DO UPDATE SET role=excluded.role, cert_cn=excluded.cert_cn, active=1
        """, (data.username, data.role, data.username))
        await db.commit()

    p12_path = os.path.join(CERTS_DIR, "clients", f"{data.username}.p12")
    if not os.path.exists(p12_path):
        raise HTTPException(500, "File .p12 non generato")

    return FileResponse(
        p12_path,
        media_type="application/x-pkcs12",
        filename=f"{data.username}-netadmin.p12",
        headers={"Content-Disposition": f'attachment; filename="{data.username}-netadmin.p12"'}
    )

@router.post("/revoke/{username}")
async def revoke_cert(username: str, user=Depends(require_role("admin"))):
    """Revoca certificato e disattiva utente"""
    script = os.path.join(SCRIPTS_DIR, "revoke-client-cert.sh")
    result = subprocess.run(
        ["bash", script, username],
        capture_output=True, text=True, cwd="/app"
    )
    if result.returncode != 0 and "non trovato" not in result.stdout:
        raise HTTPException(500, f"Errore revoca: {result.stderr}")

    async with get_db() as db:
        await db.execute("UPDATE users SET active=0 WHERE username=?", (username,))
        await db.commit()

    return {"ok": True, "message": f"Certificato {username} revocato"}

@router.get("/download/{username}")
async def download_cert(username: str, user=Depends(require_role("admin"))):
    """Scarica .p12 esistente"""
    p12_path = os.path.join(CERTS_DIR, "clients", f"{username}.p12")
    if not os.path.exists(p12_path):
        raise HTTPException(404, "Certificato non trovato")
    return FileResponse(
        p12_path,
        media_type="application/x-pkcs12",
        filename=f"{username}-netadmin.p12"
    )

@router.get("/ca")
async def download_ca(user=Depends(require_role("viewer"))):
    """Scarica CA pubblica da installare nel browser/OS"""
    ca_path = os.path.join(CERTS_DIR, "ca.crt")
    if not os.path.exists(ca_path):
        raise HTTPException(404, "CA non trovata — eseguire setup.sh")
    return FileResponse(ca_path, media_type="application/x-x509-ca-cert", filename="netadmin-ca.crt")
