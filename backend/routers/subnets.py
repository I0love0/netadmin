from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from typing import Optional
from db import get_db
from auth import require_role

router = APIRouter()

class SubnetCreate(BaseModel):
    cidr: str
    label: Optional[str] = None
    color: Optional[str] = "#3b82f6"

class SubnetUpdate(BaseModel):
    label: Optional[str] = None
    color: Optional[str] = None

@router.get("/")
async def list_subnets(user=Depends(require_role("viewer"))):
    async with get_db() as db:
        db.row_factory = lambda c, r: dict(zip([col[0] for col in c.description], r))
        async with db.execute("SELECT * FROM subnets ORDER BY id") as cur:
            return await cur.fetchall()

@router.post("/")
async def create_subnet(data: SubnetCreate, user=Depends(require_role("operator"))):
    async with get_db() as db:
        try:
            await db.execute(
                "INSERT INTO subnets (cidr, label, color) VALUES (?,?,?)",
                (data.cidr, data.label or data.cidr, data.color)
            )
            await db.commit()
            async with db.execute("SELECT last_insert_rowid()") as cur:
                row = await cur.fetchone()
            return {"id": row[0], "cidr": data.cidr, "label": data.label or data.cidr, "color": data.color}
        except Exception as e:
            if "UNIQUE" in str(e):
                raise HTTPException(409, "Subnet già esistente")
            raise HTTPException(500, str(e))

@router.delete("/{subnet_id}")
async def delete_subnet(subnet_id: int, user=Depends(require_role("operator"))):
    async with get_db() as db:
        await db.execute("DELETE FROM subnets WHERE id=?", (subnet_id,))
        await db.commit()
        return {"ok": True}

@router.put("/{subnet_id}")
async def update_subnet(subnet_id: int, data: SubnetUpdate, user=Depends(require_role("operator"))):
    async with get_db() as db:
        fields = data.model_dump(exclude_unset=True)
        if not fields:
            raise HTTPException(400, "Nessun campo da aggiornare")
        sets = ", ".join(f"{k}=?" for k in fields)
        await db.execute(f"UPDATE subnets SET {sets} WHERE id=?", (*fields.values(), subnet_id))
        await db.commit()
        return {"ok": True}
