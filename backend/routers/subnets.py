from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Optional
from db import get_db

router = APIRouter()

class SubnetCreate(BaseModel):
    cidr: str
    label: Optional[str] = None
    color: Optional[str] = "#3b82f6"

@router.get("/")
async def list_subnets():
    async with get_db() as db:
        db.row_factory = lambda c, r: dict(zip([col[0] for col in c.description], r))
        async with db.execute("SELECT * FROM subnets ORDER BY id") as cur:
            return await cur.fetchall()

@router.post("/")
async def create_subnet(data: SubnetCreate):
    async with get_db() as db:
        try:
            await db.execute(
                "INSERT INTO subnets (cidr, label, color) VALUES (?,?,?)",
                (data.cidr, data.label or data.cidr, data.color)
            )
            await db.commit()
            async with db.execute("SELECT last_insert_rowid()") as cur:
                row = await cur.fetchone()
                return {"id": row[0], **data.model_dump()}
        except Exception as e:
            raise HTTPException(400, str(e))

@router.delete("/{subnet_id}")
async def delete_subnet(subnet_id: int):
    async with get_db() as db:
        await db.execute("DELETE FROM subnets WHERE id=?", (subnet_id,))
        await db.commit()
        return {"ok": True}

@router.put("/{subnet_id}")
async def update_subnet(subnet_id: int, data: SubnetCreate):
    async with get_db() as db:
        await db.execute(
            "UPDATE subnets SET cidr=?, label=?, color=? WHERE id=?",
            (data.cidr, data.label, data.color, subnet_id)
        )
        await db.commit()
        return {"ok": True}
