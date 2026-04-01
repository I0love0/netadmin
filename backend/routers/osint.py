from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from typing import Optional
import asyncio
import subprocess
import json
import re
import ipaddress
import httpx
from auth import require_role

router = APIRouter()

def sanitize_domain(domain: str) -> str:
    """Sanitize domain name — allow only valid hostname chars"""
    domain = domain.strip().lower()
    if not re.match(r'^[a-z0-9]([a-z0-9\-\.]*[a-z0-9])?$', domain):
        raise ValueError(f"Dominio non valido: {domain}")
    return domain

def sanitize_ip(ip: str) -> str:
    """Validate IP address"""
    try:
        ipaddress.ip_address(ip.strip())
        return ip.strip()
    except ValueError:
        raise ValueError(f"IP non valido: {ip}")

async def run_tool(args: list, timeout: int = 60, env: dict = None) -> tuple[str, str, int]:
    """Run a CLI tool safely and return stdout, stderr, returncode"""
    import os
    proc_env = {**os.environ, **(env or {})}
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=proc_env,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return stdout.decode(errors='replace'), stderr.decode(errors='replace'), proc.returncode
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise HTTPException(408, f"Timeout dopo {timeout}s")


class DomainRequest(BaseModel):
    domain: str

class IpRequest(BaseModel):
    ip: str

class TargetRequest(BaseModel):
    target: str  # can be domain or IP
    options: Optional[dict] = {}


# ---------------------------------------------------------------------------
# GET /api/osint/whois/{domain}
# WHOIS lookup via system whois command
# ---------------------------------------------------------------------------

@router.get("/whois/{target}")
async def whois_lookup(target: str, user=Depends(require_role("operator"))):
    """
    WHOIS / RDAP lookup for a domain or IP address.
    Returns registrant info, nameservers, dates, netblock.
    """
    target = target.strip()
    # Basic validation — no shell metacharacters
    if not re.match(r'^[a-zA-Z0-9\.\-\_]+$', target):
        raise HTTPException(400, "Target non valido")

    stdout, stderr, rc = await run_tool(['whois', target], timeout=20)

    # Also try python-whois for structured data
    structured = None
    try:
        import whois as pwhois
        w = pwhois.whois(target)
        if w:
            structured = {
                'domain_name':   w.domain_name,
                'registrar':     w.registrar,
                'creation_date': str(w.creation_date) if w.creation_date else None,
                'expiration_date': str(w.expiration_date) if w.expiration_date else None,
                'name_servers':  w.name_servers,
                'status':        w.status,
                'emails':        w.emails,
                'org':           w.org,
                'country':       w.country,
            }
    except Exception:
        pass

    return {
        'target':     target,
        'raw':        stdout[:3000] if stdout else None,
        'structured': structured,
    }


# ---------------------------------------------------------------------------
# POST /api/osint/crtsh
# crt.sh TLS certificate search — passive subdomain enumeration
# ---------------------------------------------------------------------------

@router.post("/crtsh")
async def crtsh_search(req: DomainRequest, user=Depends(require_role("operator"))):
    """
    Search crt.sh for TLS certificates matching a domain.
    Passive subdomain enumeration via certificate transparency logs.
    No packets sent to the target.
    """
    try:
        domain = sanitize_domain(req.domain)
    except ValueError as e:
        raise HTTPException(400, str(e))

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(
                f"https://crt.sh/?q=%.{domain}&output=json",
                headers={'Accept': 'application/json'},
            )
            if resp.status_code != 200:
                raise HTTPException(502, f"crt.sh ha risposto con {resp.status_code}")
            data = resp.json()
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(502, f"Errore crt.sh: {str(e)}")

    # Deduplicate and extract unique subdomains
    seen = set()
    subdomains = []
    for entry in data:
        name = entry.get('name_value', '')
        for sub in name.split('\n'):
            sub = sub.strip().lstrip('*.')
            if sub and sub not in seen and sub.endswith(domain):
                seen.add(sub)
                subdomains.append({
                    'subdomain':  sub,
                    'issuer':     entry.get('issuer_name', ''),
                    'not_before': entry.get('not_before', ''),
                    'not_after':  entry.get('not_after', ''),
                    'id':         entry.get('id'),
                })

    subdomains.sort(key=lambda x: x['subdomain'])
    return {
        'domain':     domain,
        'count':      len(subdomains),
        'subdomains': subdomains[:200],
    }


# ---------------------------------------------------------------------------
# POST /api/osint/dnsrecon
# DNS enumeration: A/AAAA/MX/TXT/NS/SOA records
# ---------------------------------------------------------------------------

@router.post("/dnsrecon")
async def dns_recon(req: DomainRequest, user=Depends(require_role("operator"))):
    """
    DNS enumeration using dnsrecon + dig.
    Returns A, AAAA, MX, TXT, NS, SOA records.
    """
    try:
        domain = sanitize_domain(req.domain)
    except ValueError as e:
        raise HTTPException(400, str(e))

    results = {}

    # Standard DNS records via dig
    for rtype in ['A', 'AAAA', 'MX', 'TXT', 'NS', 'SOA', 'CNAME']:
        stdout, _, _ = await run_tool(
            ['dig', '+short', '+time=3', '+tries=1', rtype, domain],
            timeout=10
        )
        records = [line.strip() for line in stdout.strip().split('\n') if line.strip()]
        if records:
            results[rtype] = records

    # Try zone transfer (will fail for most domains — that's expected)
    zt_output = ''
    if 'NS' in results:
        for ns in results['NS'][:2]:
            ns_host = ns.rstrip('.')
            zo_stdout, _, zo_rc = await run_tool(['dig', 'AXFR', f'@{ns_host}', domain], timeout=10)
            if zo_rc == 0 and 'Transfer failed' not in zo_stdout and len(zo_stdout) > 100:
                zt_output = zo_stdout[:2000]
                break

    return {
        'domain':        domain,
        'records':       results,
        'zone_transfer': zt_output or 'Non consentito (normale)',
    }


# ---------------------------------------------------------------------------
# POST /api/osint/whatweb
# Web technology fingerprinting
# ---------------------------------------------------------------------------

@router.post("/whatweb")
async def whatweb_scan(req: TargetRequest, user=Depends(require_role("operator"))):
    """
    Web fingerprinting using whatweb.
    Identifies CMS, framework, server, CDN, JS libraries.
    """
    target = req.target.strip()
    if not re.match(r'^[a-zA-Z0-9\.\-\_\:\/]+$', target):
        raise HTTPException(400, "Target non valido")

    # Ensure has protocol
    if not target.startswith('http'):
        target = 'http://' + target

    stdout, stderr, rc = await run_tool(
        ['whatweb', '--color=never', '--log-brief=-', '--quiet', target],
        timeout=30
    )

    # Parse whatweb output (format: URL [status] Plugin: ..., Plugin: ...)
    plugins = []
    raw = (stdout + stderr).strip()
    if raw:
        # Extract plugin entries
        matches = re.findall(r'(\w[\w\-\.]+)\[([^\]]*)\]', raw)
        plugins = [{'plugin': m[0], 'detail': m[1][:100]} for m in matches
                   if m[0] not in ('http', 'https', 'www')]

    return {
        'target':  target,
        'plugins': plugins,
        'raw':     raw[:1500],
    }


# ---------------------------------------------------------------------------
# POST /api/osint/wafw00f
# WAF detection
# ---------------------------------------------------------------------------

@router.post("/wafw00f")
async def waf_detect(req: TargetRequest, user=Depends(require_role("operator"))):
    """
    Detect Web Application Firewall using wafw00f.
    """
    target = req.target.strip()
    if not re.match(r'^[a-zA-Z0-9\.\-\_\:\/]+$', target):
        raise HTTPException(400, "Target non valido")
    if not target.startswith('http'):
        target = 'http://' + target

    stdout, stderr, rc = await run_tool(
        ['wafw00f', '-a', '-o', '-', target],
        timeout=30
    )

    raw = (stdout + stderr)
    detected = []
    # Parse output
    for line in raw.split('\n'):
        if 'is behind' in line.lower() or 'detected' in line.lower():
            detected.append(line.strip())

    return {
        'target':   target,
        'detected': detected,
        'raw':      raw[:2000],
    }


# ---------------------------------------------------------------------------
# POST /api/osint/nikto
# Web server vulnerability scan
# ---------------------------------------------------------------------------

@router.post("/nikto")
async def nikto_scan(req: TargetRequest, user=Depends(require_role("redteam"))):
    """
    Web server vulnerability scan using nikto.
    Finds misconfigs, outdated software, missing headers.
    """
    target = req.target.strip()
    if not re.match(r'^[a-zA-Z0-9\.\-\_\:\./]+$', target):
        raise HTTPException(400, "Target non valido")

    stdout, stderr, rc = await run_tool(
        ['nikto', '-h', target, '-Format', 'txt', '-nointeractive', '-maxtime', '45s'],
        timeout=60
    )

    findings = []
    raw = stdout + stderr
    for line in raw.split('\n'):
        line = line.strip()
        if line.startswith('+') or line.startswith('- '):
            findings.append(line)

    return {
        'target':   target,
        'findings': findings[:50],
        'raw':      raw[:3000],
    }


# ---------------------------------------------------------------------------
# POST /api/osint/testssl
# TLS/SSL audit
# ---------------------------------------------------------------------------

@router.post("/testssl")
async def testssl_audit(req: TargetRequest, user=Depends(require_role("operator"))):
    """
    TLS/SSL audit using testssl.sh.
    Checks cipher suites, protocol versions, known vulnerabilities.
    """
    target = req.target.strip()
    if not re.match(r'^[a-zA-Z0-9\.\-\_\:]+$', target):
        raise HTTPException(400, "Target non valido")

    import os
    testssl_path = '/opt/testssl/testssl.sh'
    if not os.path.exists(testssl_path):
        raise HTTPException(503, "testssl.sh non installato")

    stdout, stderr, rc = await run_tool(
        ['bash', testssl_path, '--color', '0', '--fast', '--jsonfile', '/dev/stdout', target],
        timeout=90
    )

    findings = []
    try:
        data = json.loads(stdout)
        for item in data:
            severity = item.get('severity', '')
            if severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'WARNING', 'OK'):
                findings.append({
                    'id':       item.get('id', ''),
                    'finding':  item.get('finding', ''),
                    'severity': severity,
                })
    except Exception:
        # Fallback to raw
        pass

    return {
        'target':   target,
        'findings': findings[:80],
        'raw':      (stdout + stderr)[:3000] if not findings else '',
    }


# ---------------------------------------------------------------------------
# POST /api/osint/arp-scan
# LAN host discovery via ARP
# ---------------------------------------------------------------------------

@router.post("/arp-scan")
async def arp_scan(req: DomainRequest, user=Depends(require_role("operator"))):
    """
    Discover LAN hosts using arp-scan.
    More reliable than ping — works even when ICMP is blocked.
    """
    target = req.domain.strip()
    try:
        ipaddress.ip_network(target, strict=False)
    except ValueError:
        raise HTTPException(400, "CIDR non valido")

    stdout, stderr, rc = await run_tool(
        ['arp-scan', '--localnet', '--numeric', '--ignoredups', target],
        timeout=30
    )

    hosts = []
    for line in (stdout + stderr).split('\n'):
        parts = line.strip().split('\t')
        if len(parts) >= 2:
            ip = parts[0].strip()
            mac = parts[1].strip() if len(parts) > 1 else ''
            vendor = parts[2].strip() if len(parts) > 2 else ''
            try:
                ipaddress.ip_address(ip)
                hosts.append({'ip': ip, 'mac': mac, 'vendor': vendor})
            except ValueError:
                pass

    return {
        'target': target,
        'count':  len(hosts),
        'hosts':  hosts,
        'raw':    (stdout + stderr)[:2000],
    }


# ---------------------------------------------------------------------------
# POST /api/osint/feroxbuster
# Web directory / path brute-force
# ---------------------------------------------------------------------------

class FeroxbusterRequest(BaseModel):
    target: str
    wordlist: str = "/usr/share/dirb/wordlists/common.txt"
    extensions: str = ""
    threads: int = 20

@router.post("/feroxbuster")
async def run_feroxbuster(req: FeroxbusterRequest, user=Depends(require_role("redteam"))):
    import os
    target = req.target.strip()
    if not re.match(r'^[a-zA-Z0-9\.\-\_\:\/]+$', target):
        raise HTTPException(400, "Target non valido")
    if not target.startswith('http'):
        target = f'http://{target}'

    wordlist = req.wordlist
    if not os.path.exists(wordlist):
        wordlist = "/usr/share/dirb/wordlists/common.txt"
    if not os.path.exists(wordlist):
        raise HTTPException(503, "Wordlist non trovata. Installa dirb nel container.")

    cmd = [
        'feroxbuster',
        '-u', target,
        '-w', wordlist,
        '--json',
        '--no-state',
        '-t', str(min(req.threads, 30)),
        '--timeout', '10',
        '--depth', '2',
        '--silent',
    ]
    if req.extensions and re.match(r'^[a-z0-9,]+$', req.extensions):
        cmd += ['-x', req.extensions]

    stdout, stderr, rc = await run_tool(cmd, timeout=120)

    findings = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
            if d.get('type') == 'response' and d.get('status', 0) not in [404]:
                findings.append({
                    'url':    d.get('url', ''),
                    'status': d.get('status', 0),
                    'size':   d.get('content_length', 0),
                    'words':  d.get('word_count', 0),
                })
        except Exception:
            pass

    return {
        'target':   target,
        'wordlist': os.path.basename(wordlist),
        'findings': sorted(findings, key=lambda x: x['status'])[:200],
        'total':    len(findings),
    }


# ---------------------------------------------------------------------------
# POST /api/osint/hydra
# Credential brute-force
# ---------------------------------------------------------------------------

ALLOWED_SERVICES = {"ssh", "ftp", "telnet", "smtp", "pop3", "imap", "rdp", "vnc", "mysql", "mssql"}

class HydraRequest(BaseModel):
    target: str
    service: str = "ssh"
    username: str
    passwords: str
    port: Optional[int] = None

@router.post("/hydra")
async def run_hydra(req: HydraRequest, user=Depends(require_role("redteam"))):
    import tempfile, os

    target = req.target.strip()
    if not re.match(r'^[a-zA-Z0-9\.\-]+$', target):
        raise HTTPException(400, "Target non valido")

    service = req.service.lower().strip()
    if service not in ALLOWED_SERVICES:
        raise HTTPException(400, f"Servizio non supportato: {service}")

    if not req.username or not req.username.strip():
        raise HTTPException(400, "Username richiesto")

    pw_lines = [p.strip() for p in req.passwords.split('\n') if p.strip()][:100]
    if not pw_lines:
        raise HTTPException(400, "Lista password vuota")

    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False, prefix='/tmp/hydra_') as f:
        f.write('\n'.join(pw_lines))
        passfile = f.name

    cmd = ['hydra', '-l', req.username.strip(), '-P', passfile, '-t', '4', '-f']
    if req.port:
        cmd += ['-s', str(int(req.port))]
    cmd.append(f'{service}://{target}')

    try:
        stdout, stderr, rc = await run_tool(cmd, timeout=60)
    finally:
        try:
            os.unlink(passfile)
        except Exception:
            pass

    cracked = []
    for line in (stdout + stderr).split('\n'):
        if 'host:' in line.lower() and 'login:' in line.lower() and 'password:' in line.lower():
            cracked.append(line.strip())

    return {
        'target':  target,
        'service': service,
        'tested':  len(pw_lines),
        'cracked': cracked,
        'raw':     (stdout + stderr)[:3000],
    }


# ─── MTR path trace ───────────────────────────────────────────────────────────

def sanitize_host(host: str) -> str:
    """Accept hostname or IP"""
    host = host.strip()
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-\.]*[a-zA-Z0-9])?$', host):
        return host
    raise ValueError(f"Host non valido: {host}")


@router.get("/mtr/{target}")
async def mtr_trace(target: str, user=Depends(require_role("operator"))):
    try:
        host = sanitize_host(target)
    except ValueError as e:
        raise HTTPException(400, str(e))
    try:
        proc = await asyncio.create_subprocess_exec(
            "mtr", "--json", "--report", "--report-cycles", "5", host,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=60)
    except asyncio.TimeoutError:
        raise HTTPException(504, "MTR timeout (60s)")
    except FileNotFoundError:
        raise HTTPException(500, "mtr non installato")

    raw = stdout.decode(errors="replace")
    try:
        data = json.loads(raw)
        hubs = data.get("report", {}).get("hubs", [])
        hops = []
        for h in hubs:
            hops.append({
                "hop":      h.get("count", "?"),
                "host":     h.get("host", ""),
                "ip":       h.get("host", ""),
                "loss_pct": round(h.get("Loss%", 0), 1),
                "avg_ms":   round(h.get("Avg", 0), 2),
                "best_ms":  round(h.get("Best", 0), 2),
                "worst_ms": round(h.get("Wrst", 0), 2),
            })
        if hops:
            return {"hops": hops}
    except (json.JSONDecodeError, KeyError):
        pass
    # Parse mtr text report: "  1.|-- 192.168.1.1   0.0%   5   0.7   0.5   0.4   0.7  0.2"
    hops = []
    for line in raw.splitlines():
        import re as _re
        m = _re.match(r'\s*(\d+)\.\|--\s+(\S+)\s+(\S+)%\s+\S+\s+\S+\s+(\S+)\s+(\S+)\s+(\S+)', line)
        if m:
            hops.append({
                "hop":      int(m.group(1)),
                "host":     m.group(2),
                "ip":       m.group(2),
                "loss_pct": m.group(3),
                "avg_ms":   m.group(4),
                "best_ms":  m.group(5),
                "worst_ms": m.group(6),
            })
    return {"hops": hops, "raw": raw if not hops else ""}


# ─── SNMP Walk ────────────────────────────────────────────────────────────────

class SnmpWalkRequest(BaseModel):
    target:    str
    community: Optional[str] = "public"
    oid:       Optional[str] = "1.3.6.1.2.1.1"


@router.post("/snmp-walk")
async def snmp_walk(req: SnmpWalkRequest, user=Depends(require_role("operator"))):
    try:
        host = sanitize_host(req.target)
    except ValueError as e:
        raise HTTPException(400, str(e))
    community = re.sub(r"[^a-zA-Z0-9_\-@]", "", req.community or "public")[:64]
    oid = re.sub(r"[^0-9\.]", "", req.oid or "1.3.6.1.2.1.1")[:128]
    try:
        proc = await asyncio.create_subprocess_exec(
            "snmpwalk", "-v2c", "-c", community, host, oid,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
    except asyncio.TimeoutError:
        raise HTTPException(504, "SNMP timeout (30s)")
    raw = stdout.decode(errors="replace")
    err = stderr.decode(errors="replace")
    if not raw.strip() and err:
        raise HTTPException(502, err.split("\n")[0])
    entries = []
    for line in raw.splitlines():
        # Format: OID = Type: Value
        m = re.match(r"^(.+?)\s*=\s*([^:]+):\s*(.*)$", line)
        if m:
            entries.append({"oid": m.group(1).strip(), "type": m.group(2).strip(), "value": m.group(3).strip()})
    return {"entries": entries, "raw": raw[:8000]}


# ─── HTTP Headers ─────────────────────────────────────────────────────────────

@router.get("/http-headers/{target:path}")
async def http_headers(target: str, user=Depends(require_role("operator"))):
    import urllib.parse
    target = urllib.parse.unquote(target).strip()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=10, verify=False) as cli:
            resp = await cli.get(target)
    except httpx.ConnectError:
        raise HTTPException(502, "Connessione rifiutata o host non raggiungibile")
    except httpx.TimeoutException:
        raise HTTPException(504, "Timeout")
    except Exception as e:
        raise HTTPException(500, str(e))

    headers = dict(resp.headers)
    security_issues = []
    checks = [
        ("strict-transport-security", "HSTS mancante (Strict-Transport-Security)"),
        ("x-frame-options",           "X-Frame-Options mancante (clickjacking)"),
        ("x-content-type-options",    "X-Content-Type-Options mancante"),
        ("content-security-policy",   "Content-Security-Policy mancante"),
        ("x-xss-protection",          "X-XSS-Protection mancante"),
    ]
    for header_name, msg in checks:
        if header_name not in headers:
            security_issues.append(msg)
    return {
        "status_code":    resp.status_code,
        "url":            str(resp.url),
        "headers":        headers,
        "security_issues": security_issues,
    }


# ─── Port Test ────────────────────────────────────────────────────────────────

class PortTestRequest(BaseModel):
    host:    str
    port:    int
    proto:   Optional[str] = "tcp"
    timeout: Optional[int] = 3


@router.post("/port-test")
async def port_test(req: PortTestRequest, user=Depends(require_role("operator"))):
    try:
        host = sanitize_host(req.host)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if not (1 <= req.port <= 65535):
        raise HTTPException(400, "Porta non valida")
    timeout = max(1, min(req.timeout or 3, 10))
    import time
    start = time.monotonic()
    reachable = False
    latency_ms = None
    error = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, req.port),
            timeout=timeout
        )
        latency_ms = round((time.monotonic() - start) * 1000, 2)
        reachable = True
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    except asyncio.TimeoutError:
        error = f"Timeout dopo {timeout}s"
    except ConnectionRefusedError:
        error = "Connessione rifiutata"
    except OSError as e:
        error = str(e)
    return {
        "host":       host,
        "port":       req.port,
        "proto":      req.proto,
        "reachable":  reachable,
        "latency_ms": latency_ms,
        "error":      error,
    }
