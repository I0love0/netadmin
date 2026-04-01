from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from typing import Optional
import asyncio
import subprocess
import glob
import os
import httpx
from datetime import datetime, timezone
from db import get_db
from auth import require_role
from auth import require_role

router = APIRouter()

# ---------------------------------------------------------------------------
# Risk scoring helpers
# ---------------------------------------------------------------------------

SEV_WEIGHTS = {"CRITICAL": 30, "HIGH": 20, "MEDIUM": 10, "LOW": 5}

def calc_risk(ports: list, vulns: list) -> tuple[int, str]:
    """
    Compute risk score 0-100 and letter grade A-F for a host.
    Formula: open_ports*4 + vuln_severity_weights, capped at 100.
    """
    score = len(ports) * 4
    for v in vulns:
        score += SEV_WEIGHTS.get(v.get("severity", "LOW"), 5)
    score = min(score, 100)
    if score < 20:
        grade = "A"
    elif score < 40:
        grade = "B"
    elif score < 60:
        grade = "C"
    elif score < 80:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def rowfactory(cursor, row):
    return dict(zip([col[0] for col in cursor.description], row))


# ---------------------------------------------------------------------------
# GET /api/network/overview
# Returns aggregate dashboard stats + per-host risk scores
# ---------------------------------------------------------------------------

@router.get("/overview")
async def overview(user=Depends(require_role("viewer"))):
    """
    Aggregate statistics for the dashboard:
    - host counts (up/down), subnet count, port count, vuln count
    - top services by frequency
    - vulnerability breakdown by severity
    - recent scan history
    - per-host risk scores (sorted by score desc)
    """
    async with get_db() as db:
        db.row_factory = rowfactory

        # Host counts
        async with db.execute("SELECT status, COUNT(*) as cnt FROM hosts GROUP BY status") as cur:
            rows = await cur.fetchall()
        status_map = {r["status"]: r["cnt"] for r in rows}
        total_hosts  = sum(status_map.values())
        hosts_up     = status_map.get("up", 0)
        hosts_down   = total_hosts - hosts_up

        # Subnet count
        async with db.execute("SELECT COUNT(*) as cnt FROM subnets") as cur:
            total_subnets = (await cur.fetchone())["cnt"]

        # Port count (open only)
        async with db.execute("SELECT COUNT(*) as cnt FROM ports WHERE state='open'") as cur:
            total_ports = (await cur.fetchone())["cnt"]

        # Vuln count + by severity
        async with db.execute("SELECT severity, COUNT(*) as cnt FROM vulns GROUP BY severity") as cur:
            vsev_rows = await cur.fetchall()
        vuln_by_severity = {r["severity"]: r["cnt"] for r in vsev_rows}
        total_vulns = sum(vuln_by_severity.values())

        # Top services
        async with db.execute(
            "SELECT service, COUNT(*) as cnt FROM ports WHERE state='open' AND service != '' GROUP BY service ORDER BY cnt DESC LIMIT 10"
        ) as cur:
            top_services = [[r["service"], r["cnt"]] for r in await cur.fetchall()]

        # Recent scans
        async with db.execute("""
            SELECT sh.id, h.ip, h.hostname, sh.scan_type, sh.started, sh.finished, sh.result
            FROM scan_history sh
            JOIN hosts h ON sh.host_id = h.id
            ORDER BY sh.started DESC LIMIT 10
        """) as cur:
            recent_scans = await cur.fetchall()

        # Per-host risk scores
        async with db.execute("SELECT id, ip, hostname, status FROM hosts ORDER BY ip") as cur:
            all_hosts = await cur.fetchall()

        hosts_with_risk = []
        for host in all_hosts:
            async with db.execute(
                "SELECT port, service FROM ports WHERE host_id=? AND state='open'", (host["id"],)
            ) as cur:
                ports = await cur.fetchall()
            async with db.execute(
                "SELECT severity FROM vulns WHERE host_id=?", (host["id"],)
            ) as cur:
                vulns = await cur.fetchall()
            score, grade = calc_risk(ports, vulns)
            hosts_with_risk.append({
                "id":       host["id"],
                "ip":       host["ip"],
                "hostname": host["hostname"],
                "status":   host["status"],
                "score":    score,
                "grade":    grade,
            })

        hosts_with_risk.sort(key=lambda x: x["score"], reverse=True)

    return {
        "total_hosts":      total_hosts,
        "hosts_up":         hosts_up,
        "hosts_down":       hosts_down,
        "total_subnets":    total_subnets,
        "total_ports":      total_ports,
        "total_vulns":      total_vulns,
        "vuln_by_severity": vuln_by_severity,
        "top_services":     top_services,
        "recent_scans":     recent_scans,
        "hosts_with_risk":  hosts_with_risk,
    }


# ---------------------------------------------------------------------------
# GET /api/network/heatmap
# Port x Host open/closed matrix for the heatmap visualization
# ---------------------------------------------------------------------------

@router.get("/heatmap")
async def heatmap(user=Depends(require_role("viewer"))):
    """
    Returns a matrix of hosts × ports showing open/closed state.
    Limited to the top 30 most common open ports across the network.
    """
    async with get_db() as db:
        db.row_factory = rowfactory

        # Find top 30 open ports
        async with db.execute("""
            SELECT port FROM ports WHERE state='open'
            GROUP BY port ORDER BY COUNT(*) DESC LIMIT 30
        """) as cur:
            top_ports = [r["port"] for r in await cur.fetchall()]

        if not top_ports:
            return {"ports": [], "hosts": []}

        # All hosts
        async with db.execute("SELECT id, ip, hostname FROM hosts ORDER BY ip") as cur:
            all_hosts = await cur.fetchall()

        result_hosts = []
        for host in all_hosts:
            async with db.execute(
                f"SELECT port, state FROM ports WHERE host_id=? AND port IN ({','.join('?'*len(top_ports))})",
                (host["id"], *top_ports)
            ) as cur:
                port_rows = await cur.fetchall()
            cells = {r["port"]: r["state"] for r in port_rows}
            result_hosts.append({
                "ip":       host["ip"],
                "hostname": host["hostname"] or host["ip"],
                "cells":    cells,
            })

    return {"ports": top_ports, "hosts": result_hosts}


# ---------------------------------------------------------------------------
# GET /api/network/cve/{cve_id}
# Enriches a CVE by proxying OSV.dev API (avoids browser CORS issues)
# ---------------------------------------------------------------------------

@router.get("/cve/{cve_id}")
async def lookup_cve(cve_id: str, user=Depends(require_role("viewer"))):
    """
    Proxy lookup to OSV.dev for CVE enrichment.
    Returns CVSS score, description, affected packages, references.
    """
    cve_id = cve_id.strip().upper()
    if not cve_id.startswith("CVE-"):
        raise HTTPException(400, "ID CVE non valido (deve iniziare con CVE-)")
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(f"https://api.osv.dev/v1/vulns/{cve_id}")
            if resp.status_code == 404:
                raise HTTPException(404, f"CVE {cve_id} non trovata in OSV.dev")
            if resp.status_code != 200:
                raise HTTPException(502, "OSV.dev non raggiungibile")
            data = resp.json()

        # Extract useful fields
        details  = data.get("details", "")
        aliases  = data.get("aliases", [])
        refs     = [r.get("url") for r in data.get("references", []) if r.get("url")][:5]
        severity = data.get("severity", [])
        cvss_score = None
        for s in severity:
            if s.get("type") == "CVSS_V3":
                cvss_score = s.get("score")
                break

        # Affected packages summary
        affected = []
        for pkg in data.get("affected", [])[:5]:
            p = pkg.get("package", {})
            affected.append({
                "name":      p.get("name", ""),
                "ecosystem": p.get("ecosystem", ""),
                "ranges":    [r.get("type") for r in pkg.get("ranges", [])],
            })

        return {
            "id":          cve_id,
            "aliases":     aliases,
            "details":     details[:1000] if details else None,
            "cvss_score":  cvss_score,
            "severity":    severity,
            "affected":    affected,
            "references":  refs,
            "published":   data.get("published"),
            "modified":    data.get("modified"),
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(502, f"Errore lookup CVE: {str(e)}")


# ---------------------------------------------------------------------------
# GET /api/network/certs
# Lists client certificates with their expiry dates
# ---------------------------------------------------------------------------

@router.get("/certs")
async def list_cert_expiry(user=Depends(require_role("admin"))):
    """
    Scans /app/certs/clients/*.crt and returns each certificate's
    CN and notAfter date, with days-until-expiry computed.
    """
    certs_dir = os.getenv("CERTS_PATH", "/app/certs")
    clients_dir = os.path.join(certs_dir, "clients")
    cert_files = glob.glob(os.path.join(clients_dir, "*.crt"))

    result = []
    for cert_path in sorted(cert_files):
        username = os.path.splitext(os.path.basename(cert_path))[0]
        try:
            proc = subprocess.run(
                ["openssl", "x509", "-noout", "-subject", "-dates", "-in", cert_path],
                capture_output=True, text=True, timeout=5
            )
            lines = proc.stdout.strip().split("\n")
            subject = ""
            not_before = None
            not_after = None
            for line in lines:
                if line.startswith("subject="):
                    subject = line.replace("subject=", "").strip()
                elif line.startswith("notBefore="):
                    not_before = line.replace("notBefore=", "").strip()
                elif line.startswith("notAfter="):
                    not_after = line.replace("notAfter=", "").strip()

            days_left = None
            if not_after:
                try:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    now = datetime.now(timezone.utc)
                    days_left = (exp - now).days
                except Exception:
                    pass

            result.append({
                "username":   username,
                "subject":    subject,
                "not_before": not_before,
                "not_after":  not_after,
                "days_left":  days_left,
            })
        except Exception as e:
            result.append({"username": username, "error": str(e)})

    # Also check DB for active users without certs
    async with get_db() as db:
        db.row_factory = rowfactory
        async with db.execute("SELECT username, role, active FROM users ORDER BY username") as cur:
            db_users = await cur.fetchall()

    cert_usernames = {r["username"] for r in result}
    for u in db_users:
        if u["username"] not in cert_usernames:
            result.append({
                "username":  u["username"],
                "role":      u["role"],
                "active":    u["active"],
                "days_left": None,
                "no_cert":   True,
            })

    return result
