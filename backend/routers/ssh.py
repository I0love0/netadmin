from fastapi import APIRouter, WebSocket, WebSocketDisconnect, HTTPException, Depends
from pydantic import BaseModel
from typing import Optional
import asyncio
import paramiko
import os
import base64
from cryptography.fernet import Fernet
from db import get_db
from auth import require_role

router = APIRouter()

# Chiave di cifratura per le credenziali (generata all'avvio se non esiste)
_FERNET_KEY_PATH = os.path.join(os.getenv("KEYS_PATH", "/app/keys"), "creds.key")

def get_fernet() -> Fernet:
    if os.path.exists(_FERNET_KEY_PATH):
        with open(_FERNET_KEY_PATH, "rb") as f:
            key = f.read().strip()
    else:
        key = Fernet.generate_key()
        os.makedirs(os.path.dirname(_FERNET_KEY_PATH), exist_ok=True)
        with open(_FERNET_KEY_PATH, "wb") as f:
            f.write(key)
        os.chmod(_FERNET_KEY_PATH, 0o600)
    return Fernet(key)

def encrypt_secret(plaintext: str) -> str:
    f = get_fernet()
    return f.encrypt(plaintext.encode()).decode()

def decrypt_secret(ciphertext: str) -> str:
    f = get_fernet()
    return f.decrypt(ciphertext.encode()).decode()

# --- Credenziali ---

class CredCreate(BaseModel):
    username: str
    auth_type: str  # "password" | "key"
    secret: Optional[str] = None      # password in chiaro (verrà cifrata)
    key_content: Optional[str] = None # contenuto chiave privata PEM
    label: Optional[str] = None

class CredUpdate(BaseModel):
    username: Optional[str] = None
    secret: Optional[str] = None
    label: Optional[str] = None

def rowfactory(cursor, row):
    return dict(zip([col[0] for col in cursor.description], row))

@router.post("/creds/{host_id}")
async def add_credential(host_id: int, data: CredCreate, user=Depends(require_role("operator"))):
    secret_enc = None
    key_path = None

    if data.auth_type == "password" and data.secret:
        secret_enc = encrypt_secret(data.secret)
    elif data.auth_type == "key" and data.key_content:
        # Salva la chiave privata su file
        key_dir = os.getenv("KEYS_PATH", "/app/keys")
        key_path = os.path.join(key_dir, f"host_{host_id}_{data.username}.pem")
        with open(key_path, "w") as f:
            f.write(data.key_content)
        os.chmod(key_path, 0o600)

    async with get_db() as db:
        await db.execute("""
            INSERT INTO ssh_credentials (host_id, username, auth_type, secret_enc, key_path, label)
            VALUES (?,?,?,?,?,?)
        """, (host_id, data.username, data.auth_type, secret_enc, key_path, data.label or data.username))
        await db.commit()
    return {"ok": True}

@router.get("/creds/{host_id}")
async def list_credentials(host_id: int, user=Depends(require_role("operator"))):
    async with get_db() as db:
        db.row_factory = rowfactory
        async with db.execute(
            "SELECT id, username, auth_type, label, created FROM ssh_credentials WHERE host_id=?",
            (host_id,)
        ) as cur:
            return await cur.fetchall()

@router.delete("/creds/{cred_id}")
async def delete_credential(cred_id: int, user=Depends(require_role("operator"))):
    async with get_db() as db:
        async with db.execute(
            "SELECT key_path FROM ssh_credentials WHERE id=?", (cred_id,)
        ) as cur:
            row = await cur.fetchone()
        if row and row[0] and os.path.exists(row[0]):
            os.remove(row[0])
        await db.execute("DELETE FROM ssh_credentials WHERE id=?", (cred_id,))
        await db.commit()
    return {"ok": True}

# --- WebSocket Terminal SSH ---

@router.websocket("/{host_id}/{cred_id}")
async def ssh_terminal(ws: WebSocket, host_id: int, cred_id: int):
    await ws.accept()

    async with get_db() as db:
        db.row_factory = rowfactory
        async with db.execute("SELECT ip FROM hosts WHERE id=?", (host_id,)) as cur:
            host = await cur.fetchone()
        async with db.execute(
            "SELECT * FROM ssh_credentials WHERE id=? AND host_id=?", (cred_id, host_id)
        ) as cur:
            cred = await cur.fetchone()

    if not host or not cred:
        await ws.send_text("\r\n\x1b[31m[Errore] Host o credenziali non trovate\x1b[0m\r\n")
        await ws.close()
        return

    ip = host["ip"]
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        connect_kwargs = {"username": cred["username"], "timeout": 10}
        if cred["auth_type"] == "password" and cred["secret_enc"]:
            connect_kwargs["password"] = decrypt_secret(cred["secret_enc"])
        elif cred["auth_type"] == "key" and cred["key_path"]:
            connect_kwargs["key_filename"] = cred["key_path"]

        client.connect(ip, **connect_kwargs)
        channel = client.invoke_shell(term="xterm-256color", width=220, height=50)
        channel.setblocking(False)

        await ws.send_text(f"\r\n\x1b[32m[NetAdmin] Connesso a {ip} come {cred['username']}\x1b[0m\r\n")

        # Bridge bidirezionale WebSocket ↔ SSH
        async def send_to_client():
            while True:
                await asyncio.sleep(0.05)
                if channel.recv_ready():
                    data = channel.recv(4096)
                    if data:
                        await ws.send_bytes(data)
                if channel.closed:
                    break

        task = asyncio.create_task(send_to_client())
        try:
            while True:
                msg = await ws.receive()
                if "bytes" in msg:
                    channel.sendall(msg["bytes"])
                elif "text" in msg:
                    channel.sendall(msg["text"].encode())
        except WebSocketDisconnect:
            pass
        finally:
            task.cancel()

    except Exception as e:
        await ws.send_text(f"\r\n\x1b[31m[Errore SSH] {e}\x1b[0m\r\n")
    finally:
        client.close()
        try:
            await ws.close()
        except Exception:
            pass
