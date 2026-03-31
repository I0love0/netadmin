import React, { useState } from 'react';
import api from "../api";

const TOOLS = [
  {
    id: 'whois', label: 'WHOIS / RDAP', icon: '>', category: 'Identificazione',
    desc: 'Registrante, netblock owner, nameserver, date registrazione/scadenza.',
    endpoint: (f) => api.get(`/osint/whois/${encodeURIComponent(f.target)}`),
    fields: [{ key:'target', label:'Dominio o IP', placeholder:'example.com o 8.8.8.8' }],
    renderResult: (r) => (
      <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
        {r.structured && Object.entries(r.structured).filter(([,v]) => v).map(([k,v]) => (
          <div key={k} style={{ display:'flex', gap:12, fontSize:12 }}>
            <span style={{ color:'var(--text3)', minWidth:140, textTransform:'uppercase', fontSize:9, fontWeight:700, letterSpacing:1.5, flexShrink:0 }}>{k.replace(/_/g,' ')}</span>
            <span style={{ color:'var(--text)', fontFamily:'var(--font-mono)', fontSize:11 }}>{Array.isArray(v) ? v.join(', ') : String(v)}</span>
          </div>
        ))}
        {r.raw && <pre className="terminal-output" style={{ maxHeight:280 }}>{r.raw}</pre>}
      </div>
    ),
  },
  {
    id: 'dnsrecon', label: 'DNS Recon', icon: '>', category: 'Identificazione',
    desc: 'Enumerazione record DNS: A, AAAA, MX, TXT, NS, SOA. Tenta zone transfer (AXFR).',
    endpoint: (f) => api.post('/osint/dnsrecon', { domain: f.target }),
    fields: [{ key:'target', label:'Dominio', placeholder:'example.com' }],
    renderResult: (r) => (
      <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
        {Object.entries(r.records || {}).map(([type, recs]) => (
          <div key={type}>
            <div style={{ marginBottom:4 }}><span className="badge badge-accent">{type}</span></div>
            {recs.map((rec, i) => (
              <div key={i} style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'var(--text)', padding:'3px 8px', background:'var(--bg4)', marginBottom:2 }}>{rec}</div>
            ))}
          </div>
        ))}
        {r.zone_transfer && (
          <div>
            <div className="badge badge-amber mb-4">Zone Transfer</div>
            <pre className="terminal-output" style={{ maxHeight:200 }}>{r.zone_transfer}</pre>
          </div>
        )}
      </div>
    ),
  },
  {
    id: 'mtr', label: 'MTR — Path Trace', icon: '>', category: 'Diagnostica Rete',
    desc: 'Traccia il percorso verso il target mostrando latenza e packet loss per ogni hop. Essenziale per troubleshooting routing.',
    endpoint: (f) => api.get(`/osint/mtr/${encodeURIComponent(f.target)}`),
    fields: [{ key:'target', label:'Host / IP', placeholder:'8.8.8.8 o example.com' }],
    renderResult: (r) => (
      <div>
        <table className="table">
          <thead>
            <tr>
              <th style={{ width:40 }}>Hop</th>
              <th>Host</th>
              <th>Loss%</th>
              <th>Avg ms</th>
              <th>Best ms</th>
              <th>Worst ms</th>
            </tr>
          </thead>
          <tbody>
            {(r.hops || []).map((h, i) => (
              <tr key={i}>
                <td style={{ color:'var(--text3)', fontFamily:'var(--font-mono)' }}>{h.hop}</td>
                <td style={{ fontFamily:'var(--font-mono)', fontSize:11 }}>
                  <span style={{ color:'var(--accent)' }}>{h.host || h.ip || '???'}</span>
                  {h.host && h.ip && h.host !== h.ip && <span style={{ color:'var(--text3)', marginLeft:8, fontSize:10 }}>{h.ip}</span>}
                </td>
                <td style={{ color: parseFloat(h.loss_pct) > 10 ? 'var(--red)' : parseFloat(h.loss_pct) > 0 ? 'var(--amber)' : 'var(--accent)' }}>{h.loss_pct}%</td>
                <td style={{ fontFamily:'var(--font-mono)', color:'var(--text)' }}>{h.avg_ms}</td>
                <td style={{ fontFamily:'var(--font-mono)', color:'var(--text2)' }}>{h.best_ms}</td>
                <td style={{ fontFamily:'var(--font-mono)', color: parseFloat(h.worst_ms) > 200 ? 'var(--orange)' : 'var(--text2)' }}>{h.worst_ms}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    ),
  },
  {
    id: 'snmp-walk', label: 'SNMP Walk', icon: '>', category: 'Diagnostica Rete',
    desc: 'Interroga dispositivi SNMP (switch, router, AP). Community public di default. OID root: sysDescr, sysUpTime, ifTable.',
    endpoint: (f) => api.post('/osint/snmp-walk', { target: f.target, community: f.community || 'public', oid: f.oid || '1.3.6.1.2.1.1' }),
    fields: [
      { key:'target',    label:'Host / IP',      placeholder:'192.168.1.1' },
      { key:'community', label:'Community',       placeholder:'public' },
      { key:'oid',       label:'OID (opzionale)', placeholder:'1.3.6.1.2.1.1' },
    ],
    renderResult: (r) => (
      <div>
        {r.entries?.length > 0 ? (
          <div style={{ maxHeight:400, overflowY:'auto' }}>
            <table className="table">
              <thead><tr><th>OID</th><th>Tipo</th><th>Valore</th></tr></thead>
              <tbody>
                {r.entries.map((e, i) => (
                  <tr key={i}>
                    <td style={{ fontFamily:'var(--font-mono)', fontSize:10, color:'var(--text3)' }}>{e.oid}</td>
                    <td style={{ fontSize:9, color:'var(--amber)' }}>{e.type}</td>
                    <td style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'var(--text)' }}>{e.value}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <pre className="terminal-output" style={{ maxHeight:350 }}>{r.raw}</pre>
        )}
      </div>
    ),
  },
  {
    id: 'whatweb', label: 'WhatWeb', icon: '>', category: 'Web',
    desc: 'Identifica CMS, framework, server web, CDN, librerie JS — 1800+ plugin.',
    endpoint: (f) => api.post('/osint/whatweb', { target: f.target }),
    fields: [{ key:'target', label:'URL / Host', placeholder:'https://example.com o 192.168.1.1' }],
    renderResult: (r) => (
      <div>
        <div style={{ display:'flex', flexWrap:'wrap', gap:6, marginBottom:12 }}>
          {(r.plugins || []).map((p, i) => (
            <div key={i} style={{ padding:'3px 8px', background:'var(--bg4)', border:'1px solid var(--accent3)', fontSize:11 }}>
              <span style={{ color:'var(--accent)', fontWeight:700 }}>{p.plugin}</span>
              {p.detail && <span style={{ color:'var(--text3)', marginLeft:6 }}>{p.detail}</span>}
            </div>
          ))}
        </div>
        {r.raw && <pre className="terminal-output" style={{ maxHeight:200 }}>{r.raw}</pre>}
      </div>
    ),
  },
  {
    id: 'http-headers', label: 'HTTP Headers', icon: '>', category: 'Web',
    desc: 'Analizza header HTTP di risposta: fingerprint server, verifica header di sicurezza mancanti (HSTS, CSP, ecc.).',
    endpoint: (f) => api.get(`/osint/http-headers/${encodeURIComponent(f.target)}`),
    fields: [{ key:'target', label:'URL / Host', placeholder:'https://192.168.1.1 o example.com' }],
    renderResult: (r) => (
      <div>
        <div style={{ display:'flex', gap:12, alignItems:'center', marginBottom:12 }}>
          <span style={{ fontFamily:'var(--font-mono)', fontSize:13, fontWeight:700, color: r.status_code < 400 ? 'var(--accent)' : 'var(--red)' }}>
            {r.status_code}
          </span>
          <span style={{ color:'var(--text3)', fontSize:11 }}>{r.url}</span>
        </div>
        {r.security_issues?.length > 0 && (
          <div style={{ marginBottom:12 }}>
            <div style={{ fontSize:9, fontWeight:700, textTransform:'uppercase', letterSpacing:1.5, color:'var(--amber)', marginBottom:6 }}>Header sicurezza mancanti</div>
            {r.security_issues.map((issue, i) => (
              <div key={i} style={{ padding:'4px 8px', background:'rgba(255,176,0,0.06)', border:'1px solid rgba(255,176,0,0.25)', fontSize:11, color:'var(--amber)', marginBottom:3 }}>
                {issue}
              </div>
            ))}
          </div>
        )}
        <table className="table">
          <thead><tr><th>Header</th><th>Valore</th></tr></thead>
          <tbody>
            {Object.entries(r.headers || {}).map(([k, v]) => (
              <tr key={k}>
                <td style={{ fontFamily:'var(--font-mono)', fontSize:10, color:'var(--text2)', width:'35%' }}>{k}</td>
                <td style={{ fontFamily:'var(--font-mono)', fontSize:10, color:'var(--text)', wordBreak:'break-all' }}>{v}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    ),
  },
  {
    id: 'testssl', label: 'testssl.sh', icon: '>', category: 'TLS',
    desc: 'Audit TLS completo: cipher deboli, vulnerabilità (BEAST, POODLE, Heartbleed), certificati.',
    endpoint: (f) => api.post('/osint/testssl', { target: f.target }),
    fields: [{ key:'target', label:'Host:port', placeholder:'example.com:443' }],
    renderResult: (r) => {
      const sevColor = { CRITICAL:'var(--red)', HIGH:'var(--orange)', MEDIUM:'var(--amber)', LOW:'var(--text2)', OK:'var(--accent)', INFO:'var(--text3)', WARNING:'var(--amber)' };
      return (
        <div>
          {(r.findings || []).length > 0 ? (
            <div style={{ maxHeight:400, overflowY:'auto' }}>
              {r.findings.map((f, i) => (
                <div key={i} style={{ display:'flex', gap:10, padding:'5px 8px', borderBottom:'1px solid var(--border)', fontSize:11, alignItems:'center' }}>
                  <span style={{ color: sevColor[f.severity] || 'var(--text2)', minWidth:70, fontSize:9, fontWeight:700, textTransform:'uppercase' }}>{f.severity}</span>
                  <span style={{ fontFamily:'var(--font-mono)', fontSize:10, color:'var(--text3)', minWidth:110 }}>{f.id}</span>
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
    id: 'arp-scan', label: 'ARP Scan', icon: '>', category: 'LAN',
    desc: 'Scopri host attivi sulla LAN via ARP — più affidabile del ping, rivela anche MAC e vendor.',
    endpoint: (f) => api.post('/osint/arp-scan', { domain: f.target }),
    fields: [{ key:'target', label:'Subnet CIDR', placeholder:'192.168.1.0/24' }],
    renderResult: (r) => (
      <div>
        <div style={{ color:'var(--accent)', fontFamily:'var(--font-mono)', fontSize:18, fontWeight:700, marginBottom:12 }}>
          {r.count} host attivi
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
  {
    id: 'port-test', label: 'Port Test', icon: '>', category: 'LAN',
    desc: 'Verifica se un host:porta è raggiungibile via TCP. Utile per troubleshooting firewall e connettività.',
    endpoint: (f) => api.post('/osint/port-test', { host: f.host, port: parseInt(f.port), proto: 'tcp' }),
    fields: [
      { key:'host', label:'Host / IP', placeholder:'192.168.1.1 o example.com' },
      { key:'port', label:'Porta',     placeholder:'22, 80, 443...' },
    ],
    renderResult: (r) => (
      <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
        <div style={{ display:'flex', gap:16, alignItems:'center' }}>
          <div style={{
            padding:'6px 16px',
            background: r.reachable ? 'rgba(0,255,65,0.1)' : 'rgba(255,34,68,0.1)',
            border: `1px solid ${r.reachable ? 'var(--accent2)' : 'var(--red)'}`,
            color: r.reachable ? 'var(--accent)' : 'var(--red)',
            fontWeight: 700, fontSize:14, fontFamily:'var(--font-mono)', letterSpacing:2,
          }}>
            {r.reachable ? 'OPEN' : 'CLOSED / FILTERED'}
          </div>
          <span style={{ fontFamily:'var(--font-mono)', fontSize:12, color:'var(--text3)' }}>
            {r.host}:{r.port}/{r.proto}
          </span>
          {r.latency_ms != null && (
            <span style={{ fontFamily:'var(--font-mono)', fontSize:12, color:'var(--text2)' }}>
              {r.latency_ms.toFixed(1)} ms
            </span>
          )}
        </div>
        {r.error && <div style={{ color:'var(--text3)', fontSize:11 }}>{r.error}</div>}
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
      setResult(resp.data !== undefined ? resp.data : resp);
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
        <span className="page-title">// OSINT & DIAGNOSTICA</span>
        <span style={{ fontSize:10, color:'var(--text3)', marginLeft:8 }}>strumenti per rete e recon</span>
      </div>

      <div style={{ display:'grid', gridTemplateColumns:'200px 1fr', gap:0, flex:1, overflow:'hidden' }}>
        {/* Tool sidebar */}
        <div style={{ borderRight:'1px solid var(--accent3)', padding:'8px 0', overflowY:'auto', background:'var(--bg2)' }}>
          {CATEGORIES.map(cat => (
            <div key={cat}>
              <div style={{ padding:'8px 12px 3px', fontSize:9, fontWeight:700, letterSpacing:2, textTransform:'uppercase', color:'var(--text3)' }}>{cat}</div>
              {TOOLS.filter(t => t.category === cat).map(t => (
                <div key={t.id}
                  onClick={() => handleToolChange(t.id)}
                  style={{
                    padding:'7px 14px', cursor:'pointer', display:'flex', gap:8, alignItems:'center',
                    color: activeTool===t.id ? 'var(--accent)' : 'var(--text2)',
                    background: activeTool===t.id ? 'rgba(0,255,65,0.06)' : 'transparent',
                    borderLeft: `3px solid ${activeTool===t.id ? 'var(--accent)' : 'transparent'}`,
                    fontSize: 11, fontWeight: activeTool===t.id ? 700 : 400, transition:'all 0.1s',
                  }}>
                  <span style={{ color: activeTool===t.id ? 'var(--accent)' : 'var(--text3)', fontSize:9 }}>{t.icon}</span>
                  <span>{t.label}</span>
                </div>
              ))}
            </div>
          ))}
        </div>

        {/* Tool workspace */}
        <div style={{ overflowY:'auto', padding:16 }}>
          {tool && (
            <>
              <div className="card" style={{ marginBottom:14 }}>
                <div className="card-header">{tool.label}</div>
                <div style={{ fontSize:11, color:'var(--text2)', marginBottom:14, lineHeight:1.7 }}>{tool.desc}</div>

                <div style={{ display:'flex', gap:10, alignItems:'flex-end', flexWrap:'wrap', marginBottom:10 }}>
                  {tool.fields.map(f => (
                    <div key={f.key} style={{ flex:1, minWidth:200 }}>
                      <label className="label">{f.label}</label>
                      <input className="input" placeholder={f.placeholder}
                        value={fields[f.key] || ''}
                        onChange={e => setFields(fds => ({ ...fds, [f.key]: e.target.value }))}
                        onKeyDown={e => { if (e.key === 'Enter' && !loading) handleRun(); }}
                      />
                    </div>
                  ))}
                  <button className="btn btn-primary" disabled={loading || !tool.fields.some(f => fields[f.key])}
                    onClick={handleRun} style={{ height:36 }}>
                    {loading ? <><div className="loader" style={{ width:11, height:11 }} /> elaborazione...</> : '[ ESEGUI ]'}
                  </button>
                </div>

                {loading && <div className="scanning-bar" />}
                {error && (
                  <div style={{ padding:'8px 10px', background:'rgba(255,34,68,0.06)', border:'1px solid rgba(255,34,68,0.3)', color:'var(--red)', fontSize:11, marginTop:8 }}>
                    ERR: {error}
                  </div>
                )}
              </div>

              {result && (
                <div className="card">
                  <div className="card-header">output</div>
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
