from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Optional
import asyncio
import subprocess
import json
import re
import ipaddress
import httpx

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
async def whois_lookup(target: str):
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
async def crtsh_search(req: DomainRequest):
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
async def dns_recon(req: DomainRequest):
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
async def whatweb_scan(req: TargetRequest):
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
async def waf_detect(req: TargetRequest):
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
async def nikto_scan(req: TargetRequest):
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
async def testssl_audit(req: TargetRequest):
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
async def arp_scan(req: DomainRequest):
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
async def run_feroxbuster(req: FeroxbusterRequest):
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
async def run_hydra(req: HydraRequest):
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
