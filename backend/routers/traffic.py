from fastapi import APIRouter, HTTPException, UploadFile, File, WebSocket, WebSocketDisconnect, Query, Depends
from pydantic import BaseModel
from typing import Optional
import asyncio
import subprocess
import json
import os
import re
import tempfile
import aiofiles
from auth import require_role

router = APIRouter()

class CaptureRequest(BaseModel):
    interface: str = "any"
    duration: int = 30
    filter: Optional[str] = None

def get_interfaces():
    """Lista interfacce di rete disponibili"""
    result = subprocess.run(
        ["tshark", "-D"],
        capture_output=True, text=True
    )
    interfaces = []
    for line in result.stdout.strip().split("\n"):
        if line.strip():
            parts = line.split(".", 1)
            if len(parts) == 2:
                interfaces.append(parts[1].strip().split(" ")[0])
    return interfaces

async def run_tshark(args: list) -> tuple[str, str]:
    proc = await asyncio.create_subprocess_exec(
        "tshark", *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await proc.communicate()
    return stdout.decode(errors="replace"), stderr.decode(errors="replace")

def parse_tshark_json(raw: str) -> list:
    """Parsa output JSON di tshark -T json"""
    try:
        packets = json.loads(raw)
        result = []
        for pkt in packets[:500]:
            layers = pkt.get("_source", {}).get("layers", {})
            frame = layers.get("frame", {})
            ip = layers.get("ip", {})
            tcp = layers.get("tcp", {})
            udp = layers.get("udp", {})
            dns = layers.get("dns", {})
            http = layers.get("http", {})

            entry = {
                "time":     frame.get("frame.time_relative", ""),
                "proto":    frame.get("frame.protocols", "").split(":")[-1],
                "src_ip":   ip.get("ip.src", ""),
                "dst_ip":   ip.get("ip.dst", ""),
                "src_port": tcp.get("tcp.srcport") or udp.get("udp.srcport", ""),
                "dst_port": tcp.get("tcp.dstport") or udp.get("udp.dstport", ""),
                "length":   int(frame.get("frame.len", 0)),
                "info":     "",
            }

            if dns:
                qname = dns.get("dns.qry.name", "")
                entry["info"] = f"DNS: {qname}"
            elif http:
                method = http.get("http.request.method", "")
                uri = http.get("http.request.uri", "")
                code = http.get("http.response.code", "")
                if method:
                    entry["info"] = f"HTTP {method} {uri}"
                elif code:
                    entry["info"] = f"HTTP {code}"

            result.append(entry)
        return result
    except Exception:
        return []

def summarize_packets(packets: list) -> dict:
    from collections import Counter
    protos = Counter(p["proto"] for p in packets)
    top_src = Counter(p["src_ip"] for p in packets if p["src_ip"])
    top_dst = Counter(p["dst_ip"] for p in packets if p["dst_ip"])
    total_bytes = sum(p["length"] for p in packets)

    return {
        "total_packets": len(packets),
        "total_bytes":   total_bytes,
        "protocols":     dict(protos.most_common(10)),
        "top_sources":   dict(top_src.most_common(10)),
        "top_destinations": dict(top_dst.most_common(10)),
    }

# ---------------------------------------------------------------------------
# Existing endpoints
# ---------------------------------------------------------------------------

@router.get("/interfaces")
async def list_interfaces(user=Depends(require_role("viewer"))):
    return {"interfaces": get_interfaces()}

@router.post("/capture")
async def live_capture(req: CaptureRequest, user=Depends(require_role("operator"))):
    """Cattura traffico live per N secondi"""
    if req.duration > 120:
        raise HTTPException(400, "Durata massima 120 secondi")

    args = [
        "-i", req.interface,
        "-a", f"duration:{req.duration}",
        "-T", "json",
        "-q",
    ]
    if req.filter:
        args += ["-f", req.filter]

    stdout, stderr = await run_tshark(args)
    packets = parse_tshark_json(stdout)
    return {
        "packets": packets,
        "summary": summarize_packets(packets),
        "interface": req.interface,
        "duration": req.duration,
    }

@router.post("/analyze-pcap")
async def analyze_pcap(file: UploadFile = File(...), user=Depends(require_role("operator"))):
    """Analizza un file .pcap caricato"""
    if not file.filename.endswith((".pcap", ".pcapng", ".cap")):
        raise HTTPException(400, "Solo file .pcap / .pcapng")

    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
        content = await file.read()
        tmp.write(content)
        tmp_path = tmp.name

    try:
        stdout, _ = await run_tshark(["-r", tmp_path, "-T", "json", "-q"])
        packets = parse_tshark_json(stdout)
        return {
            "filename": file.filename,
            "packets":  packets,
            "summary":  summarize_packets(packets),
        }
    finally:
        os.unlink(tmp_path)

@router.get("/services/{ip}")
async def scan_services(ip: str, user=Depends(require_role("viewer"))):
    """Analisi rapida servizi attivi su un IP tramite nmap"""
    result = subprocess.run(
        ["nmap", "-T4", "-sV", "--version-intensity", "5", "-p-", "--open", "-oX", "-", ip],
        capture_output=True, text=True, timeout=120
    )
    import xml.etree.ElementTree as ET
    services = []
    try:
        root = ET.fromstring(result.stdout)
        for host in root.findall("host"):
            for port_el in (host.find("ports") or []):
                state_el = port_el.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                svc = port_el.find("service")
                services.append({
                    "port":    int(port_el.get("portid", 0)),
                    "proto":   port_el.get("protocol"),
                    "service": svc.get("name", "") if svc is not None else "",
                    "product": svc.get("product", "") if svc is not None else "",
                    "version": svc.get("version", "") if svc is not None else "",
                    "extra":   svc.get("extrainfo", "") if svc is not None else "",
                })
    except Exception:
        pass

    return {"ip": ip, "services": services}


# ---------------------------------------------------------------------------
# NEW: WebSocket /ws/traffic/stream
# Streams live tshark packet data to the browser in real time.
# ---------------------------------------------------------------------------

@router.websocket("/stream")
async def live_traffic_stream(
    ws: WebSocket,
    interface: str = Query(default="any"),
    filter: Optional[str] = Query(default=None),
):
    """
    WebSocket endpoint: streams live packet summaries from tshark.
    Clients receive one JSON object per packet (or error messages).
    Disconnect closes the tshark subprocess automatically.
    Query params:
      - interface: network interface (default: "any")
      - filter: optional BPF filter string
    """
    await ws.accept()

    # Sanitize interface name — only alphanumerics and common chars
    iface_clean = re.sub(r"[^a-zA-Z0-9_\-\.]", "", interface) or "any"

    args = [
        "tshark",
        "-i", iface_clean,
        "-T", "fields",
        "-e", "frame.time_relative",
        "-e", "frame.protocols",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "udp.srcport",
        "-e", "udp.dstport",
        "-e", "frame.len",
        "-e", "dns.qry.name",
        "-e", "http.request.method",
        "-e", "http.request.uri",
        "-e", "http.response.code",
        "-E", "separator=|",
        "-l",  # line-buffered
        "-q",
    ]
    if filter:
        # Sanitize BPF filter — block shell metacharacters
        safe_filter = re.sub(r"[;&|`$<>]", "", filter)
        args += ["-f", safe_filter]

    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        await ws.send_json({"type": "status", "msg": f"Cattura avviata su {iface_clean}"})

        packet_count = 0
        async for line in proc.stdout:
            line = line.decode(errors="replace").strip()
            if not line:
                continue

            fields = line.split("|")
            if len(fields) < 8:
                continue

            pkt = {
                "t":     fields[0] if len(fields) > 0 else "",
                "proto": fields[1].split(":")[-1] if len(fields) > 1 else "",
                "src":   fields[2] if len(fields) > 2 else "",
                "dst":   fields[3] if len(fields) > 3 else "",
                "sport": fields[4] or fields[6] if len(fields) > 6 else "",
                "dport": fields[5] or fields[7] if len(fields) > 7 else "",
                "len":   int(fields[8]) if len(fields) > 8 and fields[8].isdigit() else 0,
                "info":  "",
            }

            # Enrich info field
            dns_name = fields[9] if len(fields) > 9 else ""
            http_method = fields[10] if len(fields) > 10 else ""
            http_uri = fields[11] if len(fields) > 11 else ""
            http_code = fields[12] if len(fields) > 12 else ""

            if dns_name:
                pkt["info"] = f"DNS {dns_name}"
            elif http_method:
                pkt["info"] = f"{http_method} {http_uri}"
            elif http_code:
                pkt["info"] = f"HTTP {http_code}"

            packet_count += 1
            pkt["n"] = packet_count

            try:
                await ws.send_json({"type": "packet", "data": pkt})
            except Exception:
                break

            # Safety limit — stop after 10000 packets per session
            if packet_count >= 10000:
                await ws.send_json({"type": "status", "msg": "Limite 10000 pacchetti raggiunto. Riconnetti per continuare."})
                break

    except WebSocketDisconnect:
        pass
    except Exception as e:
        try:
            await ws.send_json({"type": "error", "msg": str(e)})
        except Exception:
            pass
    finally:
        if proc and proc.returncode is None:
            proc.kill()
            try:
                await proc.wait()
            except Exception:
                pass
        try:
            await ws.close()
        except Exception:
            pass
