import React, { useState, useEffect, useRef } from 'react';
import { getHost, portScan, getSSHCreds, addSSHCred, deleteSSHCred, updateHost, wakeOnLan, lookupCve } from '../api';
import SSHTerminal from './SSHTerminal';

const SCAN_TYPES = [
  { id:'quick',    label:'Quick Scan',         badge:'~30s',    color:'var(--green)' },
  { id:'standard', label:'Standard',           badge:'~2 min',  color:'var(--accent)' },
  { id:'deep',     label:'Deep Scan',          badge:'~5 min',  color:'var(--purple)' },
  { id:'vuln',     label:'Vulnerabilità',      badge:'~10 min', color:'var(--red)' },
];

const SEV_ORDER  = { CRITICAL:0, HIGH:1, MEDIUM:2, LOW:3, INFO:4 };
const GRADE_COLS = { A:'#00ff88', B:'#00d4ff', C:'#ffd700', D:'#ff9944', F:'#ff3366' };

function CveModal({ cveId, onClose }) {
  const [data, setData]       = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState(null);

  useEffect(() => {
    lookupCve(cveId)
      .then(d => { setData(d); setLoading(false); })
      .catch(e => { setError(e.response?.data?.detail || e.message); setLoading(false); });
  }, [cveId]);

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal" style={{ maxWidth:580 }} onClick={e => e.stopPropagation()}>
        <div className="modal-title">
          <span style={{ color:'var(--red)' }}>⚠</span> {cveId}
          <button onClick={onClose} style={{ marginLeft:'auto', background:'none', border:'none', color:'var(--text2)', cursor:'pointer', fontSize:18 }}>✕</button>
        </div>
        {loading && <div className="flex gap-8" style={{ color:'var(--text2)' }}><div className="loader" /> Ricerca in OSV.dev...</div>}
        {error   && <div style={{ color:'var(--red)', fontSize:13 }}>Errore: {error}</div>}
        {data && (
          <div style={{ display:'flex', flexDirection:'column', gap:14 }}>
            {data.cvss_score != null && (
              <div className="flex gap-12">
                <span style={{ fontSize:11, color:'var(--text3)', textTransform:'uppercase', letterSpacing:1 }}>CVSS v3</span>
                <span style={{
                  fontFamily:'var(--font-mono)', fontWeight:800, fontSize:24,
                  color: data.cvss_score >= 9 ? 'var(--red)' : data.cvss_score >= 7 ? 'var(--orange)' : data.cvss_score >= 4 ? 'var(--yellow)' : 'var(--green)',
                }}>
                  {typeof data.cvss_score === 'string' ? data.cvss_score.split('/').pop() || data.cvss_score : data.cvss_score}
                </span>
              </div>
            )}
            {data.details && (
              <div style={{ fontSize:12, color:'var(--text)', lineHeight:1.7, background:'rgba(0,0,0,0.3)', padding:'12px', borderRadius:8, border:'1px solid var(--border)' }}>
                {data.details}
              </div>
            )}
            {data.references?.length > 0 && (
              <div>
                <div style={{ fontSize:10, color:'var(--text3)', textTransform:'uppercase', letterSpacing:1, marginBottom:6 }}>Riferimenti</div>
                {data.references.map((r, i) => (
                  <div key={i} style={{ fontSize:11, marginBottom:3 }}>
                    <a href={r} target="_blank" rel="noopener noreferrer" style={{ color:'var(--accent)' }}>{r}</a>
                  </div>
                ))}
              </div>
            )}
            {data.published && <div style={{ fontSize:10, color:'var(--text3)' }}>Pubblicata: {data.published?.slice(0,10)}</div>}
          </div>
        )}
      </div>
    </div>
  );
}

export default function HostPanel({ host: initialHost, onClose, onReload }) {
  const [host, setHost]         = useState(initialHost);
  const [tab, setTab]           = useState('info');
  const [creds, setCreds]       = useState([]);
  const [sshOpen, setSSHOpen]   = useState(null);
  const [scanning, setScanning] = useState(false);
  const [scanType, setScanType] = useState('standard');
  const [newCred, setNewCred]   = useState({ username:'', auth_type:'password', secret:'', label:'' });
  const [addingCred, setAddingCred] = useState(false);
  const [notes, setNotes]       = useState(host.notes || '');
  const [wolState, setWolState] = useState(null);
  const [cveModal, setCveModal] = useState(null);
  const scanIntervalRef         = useRef(null);

  const refresh = async () => {
    try { setHost(await getHost(initialHost.id)); } catch {}
  };

  const loadCreds = async () => {
    try { setCreds(await getSSHCreds(host.id)); } catch {}
  };

  useEffect(() => {
    refresh(); loadCreds();
    return () => clearInterval(scanIntervalRef.current);
  }, [host.id]);

  const handleScan = async () => {
    setScanning(true);
    try {
      await portScan({ host_id: host.id, ip: host.ip, scan_type: scanType });
      let checks = 0;
      scanIntervalRef.current = setInterval(async () => {
        await refresh();
        if (++checks > 30) { clearInterval(scanIntervalRef.current); setScanning(false); }
      }, 5000);
    } catch { setScanning(false); }
  };

  const handleAddCred = async () => {
    if (!newCred.username) return;
    try {
      await addSSHCred(host.id, newCred);
      setNewCred({ username:'', auth_type:'password', secret:'', label:'' });
      setAddingCred(false);
      await loadCreds();
    } catch (e) { alert('Errore: ' + (e.response?.data?.detail || e.message)); }
  };

  const handleDeleteCred = async (id) => {
    if (!window.confirm('Eliminare questa credenziale?')) return;
    await deleteSSHCred(id);
    await loadCreds();
  };

  const handleWoL = async () => {
    setWolState('sending');
    try {
      await wakeOnLan(host.id);
      setWolState('sent');
      setTimeout(() => setWolState(null), 4000);
    } catch (e) {
      alert('Errore WoL: ' + (e.response?.data?.detail || e.message));
      setWolState('error');
      setTimeout(() => setWolState(null), 3000);
    }
  };

  const vulns     = (host.vulns || []).sort((a,b) => (SEV_ORDER[a.severity]??9) - (SEV_ORDER[b.severity]??9));
  const ports     = host.ports || host.open_ports || [];
  const openPorts = ports.filter(p => p.state === 'open');
  const gradeColor = GRADE_COLS[host.risk_grade] || 'var(--text3)';

  return (
    <div className="page" style={{ overflow:'hidden', display:'flex', flexDirection:'column' }}>
      {cveModal && <CveModal cveId={cveModal} onClose={() => setCveModal(null)} />}

      {/* Header */}
      <div className="page-header" style={{ flexWrap:'wrap', gap:8 }}>
        <div style={{ width:10, height:10, borderRadius:'50%', background: host.status==='up'?'var(--green)':'var(--text4)', boxShadow: host.status==='up'?'var(--glow-green)':'', flexShrink:0 }} />
        <div>
          <div style={{ fontFamily:'var(--font-mono)', fontSize:15, fontWeight:700, color:'var(--accent)' }}>{host.ip}</div>
          {host.hostname && <div style={{ fontSize:11, color:'var(--text3)' }}>{host.hostname}</div>}
        </div>
        {host.vendor && <span className="badge badge-info">{host.vendor}</span>}
        {host.os_family && <span className="badge badge-info">{host.os_family}</span>}
        {vulns.length > 0 && <span className="badge badge-critical">⚠ {vulns.length} vuln</span>}
        {host.risk_grade && (
          <span style={{ padding:'2px 8px', background:`${gradeColor}18`, border:`1px solid ${gradeColor}44`, borderRadius:4, fontFamily:'var(--font-mono)', fontSize:11, fontWeight:700, color:gradeColor }}>
            Rischio {host.risk_grade} · {host.risk_score ?? 0}
          </span>
        )}
        {host.mac && (
          <button className={`btn btn-sm ${wolState==='sent'?'btn-green':wolState==='error'?'btn-danger':'btn-ghost'}`}
            disabled={wolState==='sending'} onClick={handleWoL} title={`WoL MAC: ${host.mac}`}>
            {wolState==='sending' ? '…' : wolState==='sent' ? '✓ WoL inviato' : wolState==='error' ? '✗ Errore' : '⚡ WoL'}
          </button>
        )}
        <div style={{ flex:1 }} />
        <button className="btn btn-ghost btn-sm" onClick={onClose}>✕ Chiudi</button>
      </div>

      {/* Tabs */}
      <div className="tabs">
        {[
          { id:'info',    label:'Info' },
          { id:'ports',   label:`Porte (${openPorts.length})` },
          { id:'vulns',   label:`Vuln (${vulns.length})` },
          { id:'ssh',     label:'SSH / Terminal' },
          { id:'history', label:'Storico' },
        ].map(t => (
          <div key={t.id} className={`tab ${tab===t.id?'active':''}`} onClick={() => setTab(t.id)}>{t.label}</div>
        ))}
      </div>

      <div style={{ flex:1, overflowY:'auto', padding:20 }}>

        {/* ── Info ── */}
        {tab==='info' && (
          <div className="grid-2" style={{ gap:16 }}>
            <div className="card">
              <div className="card-header">Dettagli host</div>
              <table className="table">
                <tbody>
                  {[['IP',host.ip],['Hostname',host.hostname||'—'],['MAC',host.mac||'—'],['Vendor',host.vendor||'—'],['OS',host.os_detail||host.os_family||'—'],['Stato',host.status],['Subnet',host.subnet_cidr||'—'],['Visto',host.last_seen?.slice(0,16)||'—']].map(([k,v]) => (
                    <tr key={k}>
                      <td style={{ color:'var(--text3)', fontSize:10, textTransform:'uppercase', letterSpacing:0.5, width:90, fontWeight:700 }}>{k}</td>
                      <td style={{ fontFamily:k==='IP'||k==='MAC'?'var(--font-mono)':undefined, fontSize:12 }}>{v}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
              {/* Scan launcher */}
              <div className="card">
                <div className="card-header">Scansione porte</div>
                <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:6, marginBottom:12 }}>
                  {SCAN_TYPES.map(st => (
                    <button key={st.id}
                      className={`btn btn-sm ${scanType===st.id?'btn-primary':'btn-ghost'}`}
                      onClick={() => setScanType(st.id)}
                      style={scanType===st.id ? { borderColor: st.color, color: st.color } : {}}>
                      <span>{st.label}</span>
                      <span style={{ fontSize:9, opacity:0.6, marginLeft:'auto' }}>{st.badge}</span>
                    </button>
                  ))}
                </div>
                {scanning && <div className="scanning-bar mb-8" />}
                <button className="btn btn-primary w-full justify-center" disabled={scanning} onClick={handleScan}>
                  {scanning ? <><div className="loader" style={{ width:12, height:12, borderWidth:2 }} /> Scansione...</> : `▶ Avvia ${scanType}`}
                </button>
              </div>

              {/* Notes */}
              <div className="card">
                <div className="card-header">Note</div>
                <textarea className="input" rows={4} value={notes}
                  onChange={e => setNotes(e.target.value)} placeholder="Note sull'host..." />
                <button className="btn btn-ghost btn-sm mt-8" onClick={() => updateHost(host.id, { notes })}>💾 Salva</button>
              </div>
            </div>
          </div>
        )}

        {/* ── Ports ── */}
        {tab==='ports' && (
          <div className="card">
            <div className="card-header">Porte rilevate — {openPorts.length} aperte</div>
            {ports.length===0
              ? <div style={{ color:'var(--text3)', fontSize:13 }}>Nessuna porta scansionata. Avvia una scansione.</div>
              : (
                <table className="table">
                  <thead><tr><th>Porta</th><th>Proto</th><th>Stato</th><th>Servizio</th><th>Versione</th></tr></thead>
                  <tbody>
                    {ports.map((p,i) => (
                      <tr key={i}>
                        <td><span className="port-pill">{p.port}</span></td>
                        <td style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'var(--text3)' }}>{p.protocol}</td>
                        <td><span className={`badge ${p.state==='open'?'badge-low':'badge-info'}`}>{p.state}</span></td>
                        <td style={{ color:'var(--accent)', fontSize:12 }}>{p.service}</td>
                        <td style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'var(--text2)' }}>{p.version}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
          </div>
        )}

        {/* ── Vulns ── */}
        {tab==='vulns' && (
          <div className="card">
            <div className="card-header">Vulnerabilità rilevate</div>
            {vulns.length===0
              ? <div style={{ color:'var(--green)', fontSize:13 }}>✓ Nessuna vulnerabilità trovata</div>
              : (
                <table className="table">
                  <thead><tr><th>CVE / Script</th><th>Severità</th><th>Porta</th><th>Descrizione</th></tr></thead>
                  <tbody>
                    {vulns.map((v,i) => (
                      <tr key={i}>
                        <td>
                          {v.cve_id?.startsWith('CVE-')
                            ? <button onClick={() => setCveModal(v.cve_id)} style={{ background:'none', border:'none', cursor:'pointer', color:'var(--red)', fontFamily:'var(--font-mono)', fontSize:12, textDecoration:'underline', padding:0 }}>{v.cve_id}</button>
                            : <span style={{ fontFamily:'var(--font-mono)', fontSize:12, color:'var(--text3)' }}>{v.cve_id}</span>}
                        </td>
                        <td><span className={`badge badge-${v.severity?.toLowerCase()||'info'}`}>{v.severity}</span></td>
                        <td style={{ fontFamily:'var(--font-mono)', fontSize:12 }}>{v.port}</td>
                        <td style={{ fontSize:11, color:'var(--text2)', maxWidth:280, overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>{v.description}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
          </div>
        )}

        {/* ── SSH / Terminal ── */}
        {tab==='ssh' && (
          <div>
            {sshOpen && (
              <div style={{ height:400, border:'1px solid var(--border)', borderRadius:10, overflow:'hidden', marginBottom:16 }}>
                <SSHTerminal hostId={host.id} credId={sshOpen} />
              </div>
            )}
            <div className="card">
              <div className="card-header flex justify-between">
                <span>Credenziali SSH</span>
                <button className="btn btn-ghost btn-sm" onClick={() => setAddingCred(v=>!v)}>
                  {addingCred ? '✕' : '+ Aggiungi'}
                </button>
              </div>

              {addingCred && (
                <div style={{ marginBottom:14, padding:14, background:'rgba(0,0,0,0.3)', borderRadius:8, border:'1px solid var(--border)' }}>
                  <div className="grid-2 mb-8">
                    <div>
                      <label className="label">Username</label>
                      <input className="input" value={newCred.username} onChange={e => setNewCred({...newCred, username:e.target.value})} />
                    </div>
                    <div>
                      <label className="label">Tipo</label>
                      <select className="input" value={newCred.auth_type} onChange={e => setNewCred({...newCred, auth_type:e.target.value})}>
                        <option value="password">Password</option>
                        <option value="key">Chiave SSH</option>
                      </select>
                    </div>
                  </div>
                  <div className="mb-8">
                    <label className="label">{newCred.auth_type==='password'?'Password':'Chiave privata PEM'}</label>
                    {newCred.auth_type==='password'
                      ? <input className="input" type="password" value={newCred.secret} onChange={e => setNewCred({...newCred, secret:e.target.value})} />
                      : <textarea className="input" rows={4} value={newCred.secret} onChange={e => setNewCred({...newCred, secret:e.target.value})} placeholder="-----BEGIN RSA PRIVATE KEY-----" />}
                  </div>
                  <button className="btn btn-primary btn-sm" onClick={handleAddCred}>Salva credenziale</button>
                </div>
              )}

              {creds.length===0
                ? <div style={{ color:'var(--text3)', fontSize:13 }}>Nessuna credenziale salvata</div>
                : (
                  <table className="table">
                    <thead><tr><th>Label</th><th>Username</th><th>Tipo</th><th></th></tr></thead>
                    <tbody>
                      {creds.map(c => (
                        <tr key={c.id}>
                          <td style={{ fontSize:12 }}>{c.label}</td>
                          <td style={{ fontFamily:'var(--font-mono)', fontSize:12 }}>{c.username}</td>
                          <td><span className="badge badge-info">{c.auth_type}</span></td>
                          <td className="flex gap-4">
                            <button className="btn btn-ghost btn-sm" onClick={() => setSSHOpen(sshOpen===c.id?null:c.id)}>
                              {sshOpen===c.id ? '✕ Chiudi' : '▶ Connetti'}
                            </button>
                            <button className="btn btn-danger btn-sm" onClick={() => handleDeleteCred(c.id)}>🗑</button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
            </div>
          </div>
        )}

        {/* ── History ── */}
        {tab==='history' && <HistoryTab hostId={host.id} />}
      </div>
    </div>
  );
}

function HistoryTab({ hostId }) {
  const [history, setHistory] = useState([]);
  useEffect(() => {
    import('../api').then(({ getHostHistory }) => {
      getHostHistory(hostId).then(setHistory).catch(() => {});
    });
  }, [hostId]);

  return (
    <div className="card">
      <div className="card-header">Storico scansioni</div>
      {history.length===0
        ? <div style={{ color:'var(--text3)', fontSize:13 }}>Nessuna scansione registrata</div>
        : (
          <table className="table">
            <thead><tr><th>Data</th><th>Tipo</th><th>Risultato</th></tr></thead>
            <tbody>
              {history.map(h => {
                let result = h.result;
                try { const r=JSON.parse(result); result=`${r.ports} porte, ${r.vuln} vuln`; } catch {}
                return (
                  <tr key={h.id}>
                    <td style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'var(--text3)' }}>{h.started?.slice(0,16)}</td>
                    <td><span className="badge badge-info">{h.scan_type}</span></td>
                    <td style={{ fontSize:12, color:'var(--text2)' }}>{result||'—'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
    </div>
  );
}
