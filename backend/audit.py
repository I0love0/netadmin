"""
audit.py — Middleware di audit log per NetAdmin v3.0.

Ogni request/response viene registrata in audit_events con:
  CN utente, ruolo, method, path, body anonimizzato, IP sorgente,
  status code, latenza in ms.

Configurabile via env:
  AUDIT_SKIP_PATHS  — path GET da non loggare (polling), separati da virgola
                      Default: /api/health,/api/network/overview
"""
import os
import time
import json
import asyncio
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response
from auth import extract_cn_from_dn
from db import get_db

_SENSITIVE_KEYS = {"password", "secret", "key", "token", "passwords",
                   "p12", "cert", "secret_enc", "key_content", "private_key"}

_SKIP_PATHS = set(
    os.getenv("AUDIT_SKIP_PATHS", "/api/health,/api/network/overview").split(",")
)


def _sanitize_body(raw: bytes) -> str:
    """Rimuove campi sensibili dal body JSON e tronca a 500 char."""
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            cleaned = {k: v for k, v in data.items()
                       if k.lower() not in _SENSITIVE_KEYS}
            return json.dumps(cleaned)[:500]
    except Exception:
        pass
    return raw.decode(errors="replace")[:500]


class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        # Salta path di polling frequente (GET only)
        if request.method == "GET" and request.url.path in _SKIP_PATHS:
            return await call_next(request)

        start_ts = time.monotonic()

        dn     = request.headers.get("X-SSL-Client-DN", "")
        cn     = extract_cn_from_dn(dn) or "anonymous"
        ip_src = (request.headers.get("X-Real-IP") or
                  (request.client.host if request.client else "unknown"))

        # Leggi body per POST/PUT (preservando lo stream per il router)
        body_summary = ""
        if request.method in ("POST", "PUT", "PATCH"):
            body = await request.body()
            body_summary = _sanitize_body(body)
            # Ricrea il receive callable per non consumare il body
            async def _receive():
                return {"type": "http.request", "body": body, "more_body": False}
            request._receive = _receive  # type: ignore[attr-defined]

        response = await call_next(request)
        duration_ms = round((time.monotonic() - start_ts) * 1000, 2)

        # Recupera il ruolo utente dal DB (best-effort)
        role = "unknown"
        if cn != "anonymous":
            try:
                async with get_db() as db:
                    async with db.execute(
                        "SELECT role FROM users WHERE cert_cn=?", (cn,)
                    ) as cur:
                        row = await cur.fetchone()
                        if row:
                            role = row[0]
            except Exception:
                pass

        # Scrivi audit event (fire-and-forget)
        asyncio.create_task(_write_audit(
            cn, role, request.method, request.url.path,
            body_summary, ip_src, response.status_code, duration_ms
        ))

        return response


async def _write_audit(cn: str, role: str, method: str, path: str,
                       body_summary: str, ip_src: str,
                       status_code: int, duration_ms: float) -> None:
    try:
        async with get_db() as db:
            await db.execute("""
                INSERT INTO audit_events
                  (cert_cn, role, method, path, body_summary, ip_src, status_code, duration_ms)
                VALUES (?,?,?,?,?,?,?,?)
            """, (cn, role, method, path, body_summary, ip_src, status_code, duration_ms))
            await db.commit()
    except Exception as e:
        print(f"[audit] write error: {e}")
