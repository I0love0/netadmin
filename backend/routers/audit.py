"""
routers/audit.py — Query endpoint for audit log.
Admin only.
"""
from fastapi import APIRouter, Depends, Query
from db import get_db
from auth import require_role

router = APIRouter()

def rowfactory(cursor, row):
    return dict(zip([col[0] for col in cursor.description], row))

@router.get("/")
async def list_audit(
    page:   int  = Query(1, ge=1),
    limit:  int  = Query(50, le=200),
    cn:     str  = Query(""),
    method: str  = Query(""),
    path:   str  = Query(""),
    user=Depends(require_role("admin"))
):
    offset = (page - 1) * limit
    clauses, params = [], []
    if cn:
        clauses.append("cert_cn LIKE ?"); params.append(f"%{cn}%")
    if method:
        clauses.append("method=?"); params.append(method)
    if path:
        clauses.append("path LIKE ?"); params.append(f"%{path}%")
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    async with get_db() as db:
        db.row_factory = rowfactory
        async with db.execute(
            f"SELECT * FROM audit_events {where} ORDER BY id DESC LIMIT ? OFFSET ?",
            (*params, limit, offset)
        ) as cur:
            return await cur.fetchall()
