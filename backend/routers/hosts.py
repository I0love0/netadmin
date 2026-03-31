from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Optional
from db import get_db

router = APIRouter()

class HostUpdate(BaseModel):
    hostname: Optional[str] = None
    notes: Optional[str] = None
    icon: Optional[str] = None
    subnet_id: Optional[int] = None

def rowfactory(cursor, row):
    return dict(zip([col[0] for col in cursor.description], row))

SEV_WEIGHTS = {"CRITICAL": 30, "HIGH": 20, "MEDIUM": 10, "LOW": 5}

def calc_risk(ports: list, vulns: list) -> tuple:
    score = len(ports) * 4
    for v in vulns:
        score += SEV_WEIGHTS.get(v.get("severity", "LOW") if isinstance(v, dict) else "LOW", 5)
    score = min(score, 100)
    grade = "A" if score < 20 else "B" if score < 40 else "C" if score < 60 else "D" if score < 80 else "F"
    return score, grade


@router.get("/")
async def list_hosts():
    async with get_db() as db:
        db.row_factory = rowfactory
        async with db.execute("""
            SELECT h.*, s.cidr as subnet_cidr, s.label as subnet_label, s.color as subnet_color
            FROM hosts h LEFT JOIN subnets s ON h.subnet_id = s.id
            ORDER BY h.subnet_id, h.ip
        """) as cur:
            hosts = await cur.fetchall()

        for host in hosts:
            async with db.execute(
                "SELECT port, protocol, state, service, version FROM ports WHERE host_id=? AND state='open'",
                (host["id"],)
            ) as cur:
                host["open_ports"] = await cur.fetchall()
            async with db.execute(
                "SELECT cve_id, severity, description, port FROM vulns WHERE host_id=? ORDER BY severity",
                (host["id"],)
            ) as cur:
                host["vulns"] = await cur.fetchall()

            score, grade = calc_risk(host["open_ports"], host["vulns"])
            host["risk_score"] = score
            host["risk_grade"] = grade

        return hosts

@router.get("/{host_id}")
async def get_host(host_id: int):
    async with get_db() as db:
        db.row_factory = rowfactory
        async with db.execute("SELECT * FROM hosts WHERE id=?", (host_id,)) as cur:
            host = await cur.fetchone()
        if not host:
            raise HTTPException(404, "Host non trovato")
        async with db.execute(
            "SELECT * FROM ports WHERE host_id=? ORDER BY port", (host_id,)
        ) as cur:
            host["ports"] = await cur.fetchall()
        async with db.execute(
            "SELECT * FROM vulns WHERE host_id=? ORDER BY severity", (host_id,)
        ) as cur:
            host["vulns"] = await cur.fetchall()
        async with db.execute(
            "SELECT id, username, auth_type, label FROM ssh_credentials WHERE host_id=?", (host_id,)
        ) as cur:
            host["ssh_credentials"] = await cur.fetchall()

        open_ports = [p for p in host["ports"] if p["state"] == "open"]
        score, grade = calc_risk(open_ports, host["vulns"])
        host["risk_score"] = score
        host["risk_grade"] = grade

        return host

@router.put("/{host_id}")
async def update_host(host_id: int, data: HostUpdate):
    async with get_db() as db:
        fields = data.model_dump(exclude_unset=True)  # allow null values (e.g. subnet_id=null)
        if not fields:
            raise HTTPException(400, "Nessun campo da aggiornare")
        sets = ", ".join(f"{k}=?" for k in fields)
        await db.execute(
            f"UPDATE hosts SET {sets} WHERE id=?",
            (*fields.values(), host_id)
        )
        await db.commit()
        return {"ok": True}

@router.delete("/{host_id}")
async def delete_host(host_id: int):
    async with get_db() as db:
        await db.execute("DELETE FROM hosts WHERE id=?", (host_id,))
        await db.commit()
        return {"ok": True}

@router.get("/{host_id}/history")
async def scan_history(host_id: int):
    async with get_db() as db:
        db.row_factory = rowfactory
        async with db.execute(
            "SELECT * FROM scan_history WHERE host_id=? ORDER BY started DESC LIMIT 50",
            (host_id,)
        ) as cur:
            return await cur.fetchall()


# ---------------------------------------------------------------------------
# NEW: POST /api/hosts/{host_id}/wol
# Send Wake-on-LAN magic packet to a host using its stored MAC address.
# ---------------------------------------------------------------------------

@router.post("/{host_id}/wol")
async def wake_on_lan(host_id: int):
    """
    Send a Wake-on-LAN magic packet to the host.
    The host must have a MAC address stored in the database.
    Requires NET_RAW capability (already present in backend container).
    """
    async with get_db() as db:
        db.row_factory = rowfactory
        async with db.execute("SELECT ip, mac FROM hosts WHERE id=?", (host_id,)) as cur:
            host = await cur.fetchone()

    if not host:
        raise HTTPException(404, "Host non trovato")
    if not host["mac"]:
        raise HTTPException(400, "Nessun indirizzo MAC registrato per questo host. Esegui prima una discovery.")

    mac = host["mac"].replace(":", "").replace("-", "").replace(".", "")
    if len(mac) != 12:
        raise HTTPException(400, f"Indirizzo MAC non valido: {host['mac']}")

    try:
        mac_bytes = bytes.fromhex(mac)
        magic = b"\xff" * 6 + mac_bytes * 16

        # Use scapy for reliable broadcast packet
        import subprocess
        import socket

        # Fallback: raw UDP broadcast (no scapy dependency at import time)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.connect(("255.255.255.255", 9))
            sock.send(magic)

        return {
            "ok": True,
            "message": f"Pacchetto WoL inviato a {host['ip']} (MAC: {host['mac']})",
            "mac": host["mac"],
        }
    except Exception as e:
        raise HTTPException(500, f"Errore invio WoL: {str(e)}")
