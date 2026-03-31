import React, { useState } from 'react';
import api from "../api";


// Tool config — each tool has: id, label, icon, description, fields, endpoint
const TOOLS = [
  {
    id: 'whois', label: 'WHOIS / RDAP', icon: '📋', category: 'Domain Info',
    desc: 'Registrante, netblock owner, nameserver, date di registrazione/scadenza.',
    endpoint: (f) => api.get(`/osint/whois/${encodeURIComponent(f.target)}`),
    fields: [{ key:'target', label:'Dominio o IP', placeholder:'example.com o 8.8.8.8' }],
    renderResult: (r) => (
      <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
        {r.structured && Object.entries(r.structured).filter(([,v]) => v).map(([k,v]) => (
          <div key={k} className="flex gap-8" style={{ fontSize:12 }}>
            <span style={{ color:'var(--text3)', minWidth:130, textTransform:'uppercase', fontSize:10, fontWeight:700, letterSpacing:1 }}>{k.replace(/_/g,' ')}</span>
            <span style={{ color:'var(--text)', fontFamily:'var(--font-mono)', fontSize:11 }}>{Array.isArray(v) ? v.join(', ') : String(v)}</span>
          </div>
        ))}
        {r.raw && <pre className="terminal-output" style={{ maxHeight:300, overflowY:'auto' }}>{r.raw}</pre>}
      </div>
    ),
  },
  {
    id: 'crtsh', label: 'crt.sh — Certificati TLS', icon: '📜', category: 'OSINT Passivo',
    desc: 'Enumerazione passiva sottodomini via Certificate Transparency log. Zero pacchetti inviati al target.',
    endpoint: (f) => api.post('/osint/crtsh', { domain: f.target }),
    fields: [{ key:'target', label:'Dominio', placeholder:'example.com' }],
    renderResult: (r) => (
      <div>
        <div className="flex gap-8 mb-12" style={{ fontSize:12, color:'var(--text2)' }}>
          <span style={{ color:'var(--green)', fontFamily:'var(--font-mono)', fontSize:20, fontWeight:800 }}>{r.count}</span>
          <span style={{ alignSelf:'flex-end' }}>sottodomini trovati</span>
        </div>
        <div style={{ maxHeight:400, overflowY:'auto' }}>
          <table className="table">
            <thead><tr><th>Sottodominio</th><th>Emittente</th><th>Scadenza</th></tr></thead>
            <tbody>
              {(r.subdomains || []).map((s, i) => (
                <tr key={i}>
                  <td style={{ fontFamily:'var(--font-mono)', color:'var(--accent)', fontSize:11 }}>{s.subdomain}</td>
                  <td style={{ fontSize:10, color:'var(--text3)', maxWidth:200, overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>{s.issuer}</td>
                  <td style={{ fontSize:10, color:'var(--text3)', fontFamily:'var(--font-mono)' }}>{s.not_after?.slice(0,10)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    ),
  },
  {
    id: 'dnsrecon', label: 'DNS Recon', icon: '🔍', category: 'DNS',
    desc: 'Enumerazione record DNS: A, AAAA, MX, TXT, NS, SOA. Tenta zone transfer (AXFR).',
    endpoint: (f) => api.post('/osint/dnsrecon', { domain: f.target }),
    fields: [{ key:'target', label:'Dominio', placeholder:'example.com' }],
    renderResult: (r) => (
      <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
        {Object.entries(r.records || {}).map(([type, recs]) => (
          <div key={type}>
            <div className="flex gap-8 mb-4">
              <span className="badge badge-accent">{type}</span>
            </div>
            {recs.map((rec, i) => (
              <div key={i} style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'var(--text)', padding:'3px 8px', background:'var(--bg4)', borderRadius:4, marginBottom:3 }}>{rec}</div>
            ))}
          </div>
        ))}
        {r.zone_transfer && (
          <div>
            <div className="badge badge-info mb-4">Zone Transfer</div>
            <pre className="terminal-output" style={{ maxHeight:200 }}>{r.zone_transfer}</pre>
          </div>
        )}
      </div>
    ),
  },
  {
    id: 'whatweb', label: 'WhatWeb', icon: '🌐', category: 'Web Fingerprinting',
    desc: 'Identifica CMS, framework, server web, CDN, librerie JS — 1800+ plugin.',
    endpoint: (f) => api.post('/osint/whatweb', { target: f.target }),
    fields: [{ key:'target', label:'URL / Host', placeholder:'https://example.com o example.com' }],
    renderResult: (r) => (
      <div>
        <div style={{ display:'flex', flexWrap:'wrap', gap:6, marginBottom:12 }}>
          {(r.plugins || []).map((p, i) => (
            <div key={i} style={{
              padding:'4px 10px', background:'var(--bg4)', border:'1px solid var(--border2)',
              borderRadius:6, fontSize:11,
            }}>
              <span style={{ color:'var(--accent)', fontWeight:700 }}>{p.plugin}</span>
              {p.detail && <span style={{ color:'var(--text3)', marginLeft:5 }}>{p.detail}</span>}
            </div>
          ))}
        </div>
        {r.raw && <pre className="terminal-output" style={{ maxHeight:200 }}>{r.raw}</pre>}
      </div>
    ),
  },
  {
    id: 'wafw00f', label: 'WAF Detection', icon: '🛡', category: 'Web Fingerprinting',
    desc: 'Rileva WAF presenti (Cloudflare, Akamai, F5, ModSecurity, ecc.).',
    endpoint: (f) => api.post('/osint/wafw00f', { target: f.target }),
    fields: [{ key:'target', label:'URL / Host', placeholder:'https://example.com' }],
    renderResult: (r) => (
      <div>
        {r.detected?.length > 0 ? (
          <div style={{ marginBottom:12 }}>
            {r.detected.map((d, i) => (
              <div key={i} style={{ padding:'8px 12px', background:'rgba(255,153,68,0.1)', border:'1px solid rgba(255,153,68,0.3)', borderRadius:6, marginBottom:6, fontSize:12, color:'var(--orange)' }}>{d}</div>
            ))}
          </div>
        ) : (
          <div style={{ color:'var(--green)', fontSize:13, marginBottom:12 }}>✓ Nessun WAF rilevato</div>
        )}
        {r.raw && <pre className="terminal-output" style={{ maxHeight:200 }}>{r.raw}</pre>}
      </div>
    ),
  },
  {
    id: 'nikto', label: 'Nikto', icon: '🔎', category: 'Web Vulnerabilities',
    desc: 'Scan vulnerabilità web: file sensibili, header mancanti, versioni obsolete.',
    endpoint: (f) => api.post('/osint/nikto', { target: f.target }),
    fields: [{ key:'target', label:'Host / URL', placeholder:'192.168.1.1 o https://target.com' }],
    renderResult: (r) => (
      <div>
        {(r.findings || []).length > 0 ? (
          <div style={{ maxHeight:350, overflowY:'auto' }}>
            {r.findings.map((f, i) => (
              <div key={i} style={{ fontSize:11, fontFamily:'var(--font-mono)', color:'var(--text2)', padding:'4px 0', borderBottom:'1px solid var(--border)' }}>{f}</div>
            ))}
          </div>
        ) : (
          <pre className="terminal-output" style={{ maxHeight:350 }}>{r.raw}</pre>
        )}
      </div>
    ),
  },
  {
    id: 'testssl', label: 'testssl.sh', icon: '🔒', category: 'TLS Audit',
    desc: 'Audit TLS completo: cipher deboli, vulnerabilità (BEAST, POODLE, Heartbleed), certificati.',
    endpoint: (f) => api.post('/osint/testssl', { target: f.target }),
    fields: [{ key:'target', label:'Host:port', placeholder:'example.com:443' }],
    renderResult: (r) => {
      const sevColor = { CRITICAL:'var(--red)', HIGH:'var(--orange)', MEDIUM:'var(--yellow)', LOW:'var(--green)', OK:'var(--green)', INFO:'var(--text3)', WARNING:'var(--orange)' };
      return (
        <div>
          {(r.findings || []).length > 0 ? (
            <div style={{ maxHeight:400, overflowY:'auto' }}>
              {r.findings.map((f, i) => (
                <div key={i} style={{ display:'flex', gap:10, padding:'6px 8px', borderBottom:'1px solid var(--border)', fontSize:12, alignItems:'center' }}>
                  <span style={{ color: sevColor[f.severity] || 'var(--text2)', minWidth:70, fontSize:10, fontWeight:700, textTransform:'uppercase' }}>{f.severity}</span>
                  <span style={{ fontFamily:'var(--font-mono)', fontSize:10, color:'var(--text3)', minWidth:120 }}>{f.id}</span>
                  <span style={{ color:'var(--text)' }}>{f.finding}</span>
                </div>
              ))}
            </div>
          ) : (
            <pre className="terminal-output" style={{ maxHeight:400 }}>{r.raw}</pre>
          )}
        </div>
      );
    },
  },
  {
    id: 'arp-scan', label: 'ARP Scan', icon: '📡', category: 'LAN Discovery',
    desc: 'Scopri host attivi via ARP — più affidabile del ping, mostra anche MAC e vendor.',
    endpoint: (f) => api.post('/osint/arp-scan', { domain: f.target }),
    fields: [{ key:'target', label:'Subnet CIDR', placeholder:'192.168.1.0/24' }],
    renderResult: (r) => (
      <div>
        <div style={{ color:'var(--green)', fontFamily:'var(--font-mono)', fontSize:18, fontWeight:800, marginBottom:12 }}>
          {r.count} host
        </div>
        <table className="table">
          <thead><tr><th>IP</th><th>MAC</th><th>Vendor</th></tr></thead>
          <tbody>
            {(r.hosts || []).map((h, i) => (
              <tr key={i}>
                <td style={{ fontFamily:'var(--font-mono)', color:'var(--accent)', fontSize:12 }}>{h.ip}</td>
                <td style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'var(--text2)' }}>{h.mac}</td>
                <td style={{ fontSize:11, color:'var(--text3)' }}>{h.vendor}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    ),
  },
];

const CATEGORIES = [...new Set(TOOLS.map(t => t.category))];

export default function OsintPage() {
  const [activeTool, setActiveTool] = useState(TOOLS[0].id);
  const [fields, setFields]         = useState({});
  const [loading, setLoading]       = useState(false);
  const [result, setResult]         = useState(null);
  const [error, setError]           = useState(null);

  const tool = TOOLS.find(t => t.id === activeTool);

  const handleRun = async () => {
    if (!tool) return;
    setLoading(true); setResult(null); setError(null);
    try {
      const resp = await tool.endpoint(fields);
      setResult(resp.data);
    } catch (e) {
      setError(e.response?.data?.detail || e.message);
    }
    setLoading(false);
  };

  const handleToolChange = (id) => {
    setActiveTool(id);
    setFields({});
    setResult(null);
    setError(null);
  };

  return (
    <div className="page" style={{ overflowY:'auto' }}>
      <div className="page-header">
        <span className="page-title">🔍 OSINT & Ricognizione</span>
        <span style={{ fontSize:11, color:'var(--text3)', marginLeft:8 }}>Solo fonti passive e free — nessun account richiesto</span>
      </div>

      <div style={{ display:'grid', gridTemplateColumns:'220px 1fr', gap:0, flex:1, overflow:'hidden' }}>
        {/* Tool sidebar */}
        <div style={{ borderRight:'1px solid var(--border)', padding:'12px 0', overflowY:'auto', background:'rgba(8,12,18,0.4)' }}>
          {CATEGORIES.map(cat => (
            <div key={cat}>
              <div style={{ padding:'8px 14px 4px', fontSize:9, fontWeight:700, letterSpacing:2, textTransform:'uppercase', color:'var(--text3)' }}>{cat}</div>
              {TOOLS.filter(t => t.category === cat).map(t => (
                <div key={t.id}
                  onClick={() => handleToolChange(t.id)}
                  style={{
                    padding:'9px 16px', cursor:'pointer', display:'flex', gap:10, alignItems:'center',
                    color: activeTool===t.id ? 'var(--accent)' : 'var(--text2)',
                    background: activeTool===t.id ? 'rgba(0,212,255,0.06)' : 'transparent',
                    borderLeft: `2px solid ${activeTool===t.id ? 'var(--accent)' : 'transparent'}`,
                    fontSize: 12, fontWeight: 500, transition:'all 0.15s',
                  }}>
                  <span>{t.icon}</span>
                  <span>{t.label}</span>
                </div>
              ))}
            </div>
          ))}
        </div>

        {/* Tool workspace */}
        <div style={{ overflowY:'auto', padding:20 }}>
          {tool && (
            <>
              <div className="card" style={{ marginBottom:16 }}>
                <div className="card-header">{tool.icon} {tool.label}</div>
                <div style={{ fontSize:12, color:'var(--text2)', marginBottom:16, lineHeight:1.6 }}>{tool.desc}</div>

                <div style={{ display:'flex', gap:12, alignItems:'flex-end', flexWrap:'wrap', marginBottom:12 }}>
                  {tool.fields.map(f => (
                    <div key={f.key} style={{ flex:1, minWidth:220 }}>
                      <label className="label">{f.label}</label>
                      <input className="input" placeholder={f.placeholder}
                        value={fields[f.key] || ''}
                        onChange={e => setFields(fds => ({ ...fds, [f.key]: e.target.value }))}
                        onKeyDown={e => { if (e.key === 'Enter' && !loading) handleRun(); }}
                      />
                    </div>
                  ))}
                  <button className="btn btn-primary" disabled={loading || !Object.values(fields).some(v => v)}
                    onClick={handleRun} style={{ height:38 }}>
                    {loading ? <><div className="loader" style={{ width:12, height:12, borderWidth:2 }} /> Analisi...</> : '▶ Esegui'}
                  </button>
                </div>

                {loading && <div className="scanning-bar" />}
                {error && (
                  <div style={{ padding:'10px 12px', background:'rgba(255,51,102,0.08)', border:'1px solid rgba(255,51,102,0.3)', borderRadius:6, color:'var(--red)', fontSize:12 }}>
                    ❌ {error}
                  </div>
                )}
              </div>

              {result && (
                <div className="card">
                  <div className="card-header">Risultati</div>
                  {tool.renderResult(result)}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
