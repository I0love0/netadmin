from fastapi import APIRouter, BackgroundTasks, HTTPException, Depends
from pydantic import BaseModel
from typing import Optional
import asyncio
import subprocess
import xml.etree.ElementTree as ET
import json
import re
import ipaddress
from datetime import datetime
from db import get_db
from auth import require_role

router = APIRouter()

class DiscoverRequest(BaseModel):
    subnet_id: int
    cidr: str

class PortScanRequest(BaseModel):
    host_id: int
    ip: str
    scan_type: str = "standard"  # standard | deep | vuln | quick

class VulnScanRequest(BaseModel):
    host_id: int
    ip: str

class MasscanRequest(BaseModel):
    cidr: str
    ports: str = "1-1024"      # port range or comma-separated, e.g. "22,80,443" or "1-65535"
    rate: int  = 1000           # packets/sec — capped at 5000 for safety
    subnet_id: Optional[int] = None

# Mappa tipo scan → flags nmap
SCAN_PROFILES = {
    "quick":    ["-T4", "--open", "-F"],
    "standard": ["-T4", "-sV", "-O", "--open", "-p-"],
    "deep":     ["-T3", "-sV", "-sC", "-O", "--open", "-p-", "-A"],
    "vuln":     ["-T4", "--script=vuln,exploit", "--open", "-p-"],
    "udp":      ["-T4", "-sU", "--open", "--top-ports=100"],
}

def parse_nmap_xml(xml_output: str):
    """Parsa output XML di nmap e restituisce lista host con porte"""
    results = []
    try:
        root = ET.fromstring(xml_output)
        for host_el in root.findall("host"):
            status = host_el.find("status")
            if status is None or status.get("state") != "up":
                continue

            ip = None
            mac = None
            vendor = None
            hostname = None

            for addr in host_el.findall("address"):
                if addr.get("addrtype") == "ipv4":
                    ip = addr.get("addr")
                elif addr.get("addrtype") == "mac":
                    mac = addr.get("addr")
                    vendor = addr.get("vendor", "")

            hostnames_el = host_el.find("hostnames")
            if hostnames_el:
                hn = hostnames_el.find("hostname")
                if hn is not None:
                    hostname = hn.get("name")

            os_family = None
            os_detail = None
            os_el = host_el.find("os")
            if os_el:
                match = os_el.find("osmatch")
                if match:
                    os_detail = match.get("name")
                    osclass = match.find("osclass")
                    if osclass is not None:
                        os_family = osclass.get("osfamily")

            ports = []
            ports_el = host_el.find("ports")
            if ports_el:
                for port_el in ports_el.findall("port"):
                    state_el = port_el.find("state")
                    if state_el is None or state_el.get("state") not in ("open", "filtered"):
                        continue
                    svc = port_el.find("service")
                    ports.append({
                        "port":     int(port_el.get("portid")),
                        "protocol": port_el.get("protocol"),
                        "state":    state_el.get("state"),
                        "service":  svc.get("name") if svc is not None else "",
                        "version":  f"{svc.get('product','')} {svc.get('version','')}".strip() if svc is not None else "",
                    })

            # Script output per vuln
            vulns = []
            for port_el in (host_el.find("ports") or []):
                pnum = int(port_el.get("portid", 0))
                for script in port_el.findall("script"):
                    sid = script.get("id", "")
                    output = script.get("output", "")
                    if "CVE" in output or "VULNERABLE" in output.upper():
                        cves = re.findall(r"CVE-\d{4}-\d+", output)
                        severity = "HIGH" if "EXPLOIT" in output.upper() else "MEDIUM"
                        vulns.append({
                            "cve_id":      cves[0] if cves else sid,
                            "severity":    severity,
                            "description": output[:500],
                            "port":        pnum,
                        })

            results.append({
                "ip":        ip,
                "mac":       mac,
                "vendor":    vendor or "",
                "hostname":  hostname or "",
                "os_family": os_family or "",
                "os_detail": os_detail or "",
                "ports":     ports,
                "vulns":     vulns,
            })
    except Exception as e:
        print(f"[parse_nmap_xml] errore: {e}")
    return results

async def run_nmap(args: list) -> tuple[str, str]:
    """Esegue nmap e restituisce (stdout, stderr)"""
    proc = await asyncio.create_subprocess_exec(
        "nmap", *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await proc.communicate()
    return stdout.decode(), stderr.decode()

async def save_host(db, host_data: dict, subnet_id: int):
    """Upsert host + porte nel DB"""
    ip = host_data["ip"]
    if not ip:
        return None

    await db.execute("""
        INSERT INTO hosts (ip, mac, hostname, vendor, os_family, os_detail, subnet_id, status, last_seen)
        VALUES (?,?,?,?,?,?,?,'up', datetime('now'))
        ON CONFLICT(ip) DO UPDATE SET
            mac=excluded.mac, hostname=excluded.hostname, vendor=excluded.vendor,
            os_family=excluded.os_family, os_detail=excluded.os_detail,
            subnet_id=excluded.subnet_id, status='up', last_seen=datetime('now')
    """, (ip, host_data["mac"], host_data["hostname"], host_data["vendor"],
          host_data["os_family"], host_data["os_detail"], subnet_id))

    async with db.execute("SELECT id FROM hosts WHERE ip=?", (ip,)) as cur:
        row = await cur.fetchone()
        host_id = row[0]

    if host_data["ports"]:
        await db.execute("DELETE FROM ports WHERE host_id=?", (host_id,))
        for p in host_data["ports"]:
            await db.execute("""
                INSERT INTO ports (host_id, port, protocol, state, service, version)
                VALUES (?,?,?,?,?,?)
            """, (host_id, p["port"], p["protocol"], p["state"], p["service"], p["version"]))

    for v in host_data.get("vulns", []):
        await db.execute("""
            INSERT OR IGNORE INTO vulns (host_id, cve_id, severity, description, port)
            VALUES (?,?,?,?,?)
        """, (host_id, v["cve_id"], v["severity"], v["description"], v["port"]))

    return host_id


# ---------------------------------------------------------------------------
# Existing endpoints
# ---------------------------------------------------------------------------

@router.post("/discover")
async def discover(req: DiscoverRequest, bg: BackgroundTasks, user=Depends(require_role("operator"))):
    """Host discovery su subnet (nmap -sn)"""
    bg.add_task(_discover_task, req.cidr, req.subnet_id)
    return {"status": "started", "cidr": req.cidr}

async def _discover_task(cidr: str, subnet_id: int):
    stdout, _ = await run_nmap(["-sn", "-T4", "--send-ip", "-oX", "-", cidr])
    hosts = parse_nmap_xml(stdout)
    async with get_db() as db:
        for h in hosts:
            await save_host(db, h, subnet_id)
        await db.commit()
    print(f"[discover] {len(hosts)} host trovati su {cidr}")

@router.post("/portscan")
async def port_scan(req: PortScanRequest, bg: BackgroundTasks, user=Depends(require_role("operator"))):
    """Port scan su host specifico"""
    bg.add_task(_portscan_task, req.host_id, req.ip, req.scan_type)
    return {"status": "started", "ip": req.ip, "type": req.scan_type}

async def _portscan_task(host_id: int, ip: str, scan_type: str):
    flags = SCAN_PROFILES.get(scan_type, SCAN_PROFILES["standard"])
    started = datetime.now().isoformat()

    stdout, stderr = await run_nmap([*flags, "-oX", "-", ip])
    hosts = parse_nmap_xml(stdout)

    async with get_db() as db:
        async with db.execute("SELECT subnet_id FROM hosts WHERE id=?", (host_id,)) as cur:
            row = await cur.fetchone()
            subnet_id = row[0] if row else None

        result_summary = ""
        if hosts:
            h = hosts[0]
            h["ip"] = ip
            await save_host(db, h, subnet_id)
            result_summary = json.dumps({
                "ports": len(h["ports"]),
                "vulns": len(h.get("vulns", [])),
                "os": h["os_detail"],
            })

        await db.execute("""
            INSERT INTO scan_history (host_id, scan_type, result, started, finished)
            VALUES (?,?,?,?,datetime('now'))
        """, (host_id, scan_type, result_summary, started))
        await db.commit()

    print(f"[portscan] {ip} completato ({scan_type})")

@router.get("/status/{ip}")
async def ping_host(ip: str, user=Depends(require_role("viewer"))):
    """Ping rapido per verificare se host è up"""
    result = subprocess.run(
        ["ping", "-c", "1", "-W", "1", ip],
        capture_output=True, timeout=5
    )
    return {"ip": ip, "alive": result.returncode == 0}


# ---------------------------------------------------------------------------
# NEW: POST /api/scan/masscan
# Ultra-fast port sweep using masscan. Stores results in DB.
# ---------------------------------------------------------------------------

@router.post("/masscan")
async def masscan_sweep(req: MasscanRequest, user=Depends(require_role("redteam"))):
    """
    Ultra-fast port sweep using masscan.
    Body: { cidr, ports, rate, subnet_id }
    - cidr: target network, e.g. "10.0.0.0/24"
    - ports: port range, e.g. "1-1024" or "22,80,443"
    - rate: packets/sec, max 5000
    - subnet_id: optional — if set, discovered hosts are linked to this subnet
    """
    # Validate CIDR to prevent injection
    try:
        ipaddress.ip_network(req.cidr, strict=False)
    except ValueError:
        raise HTTPException(400, "CIDR non valido")

    # Sanitize ports — only digits, commas, hyphens
    ports_clean = re.sub(r"[^0-9,\-]", "", req.ports)
    if not ports_clean:
        raise HTTPException(400, "Specifica almeno una porta")

    rate = max(100, min(req.rate, 5000))

    args = [
        "masscan",
        req.cidr,
        f"-p{ports_clean}",
        f"--rate={rate}",
        "-oJ", "-",
        "--wait", "2",
    ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=90)
    except asyncio.TimeoutError:
        proc.kill()
        raise HTTPException(408, "Masscan timeout dopo 90 secondi")

    raw = stdout.decode(errors="replace").strip()

    # Parse masscan JSON output (one JSON array or multiple lines)
    discovered = {}
    try:
        # masscan -oJ outputs a JSON array but may have leading/trailing cruft
        lines = [l.strip() for l in raw.split("\n") if l.strip()]
        # Filter lines that look like JSON objects
        json_lines = [l.rstrip(",") for l in lines if l.startswith("{")]
        for line in json_lines:
            try:
                obj = json.loads(line)
                ip = obj.get("ip", "")
                port_info = obj.get("ports", [{}])[0]
                port_num = port_info.get("port", 0)
                status   = port_info.get("status", "open")
                proto    = port_info.get("proto", "tcp")
                if ip and port_num:
                    if ip not in discovered:
                        discovered[ip] = []
                    discovered[ip].append({
                        "port":     port_num,
                        "protocol": proto,
                        "state":    status,
                        "service":  "",
                        "version":  "",
                    })
            except json.JSONDecodeError:
                continue
    except Exception as e:
        print(f"[masscan] parse error: {e}")

    # Save to DB if subnet_id provided
    saved_count = 0
    if req.subnet_id and discovered:
        async with get_db() as db:
            for ip, ports in discovered.items():
                await save_host(db, {
                    "ip": ip, "mac": None, "vendor": "", "hostname": "",
                    "os_family": "", "os_detail": "", "ports": ports, "vulns": [],
                }, req.subnet_id)
                saved_count += 1
            await db.commit()

    results = [
        {"ip": ip, "open_ports": ports}
        for ip, ports in sorted(discovered.items())
    ]

    return {
        "status":      "completed",
        "cidr":        req.cidr,
        "rate":        rate,
        "hosts_found": len(discovered),
        "saved":       saved_count,
        "results":     results,
    }
