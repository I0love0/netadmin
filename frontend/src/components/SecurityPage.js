import React, { useState, useEffect } from 'react';
import { getNetworkOverview, getCertExpiry, lookupCve } from '../api';

const GRADE_COLORS = { A:'#00ff88', B:'#00d4ff', C:'#ffcc00', D:'#ff9944', F:'#ff4466' };
const SEV_COLORS   = { CRITICAL:'#ff4466', HIGH:'#ff9944', MEDIUM:'#ffcc00', LOW:'#00ff88', INFO:'#00d4ff' };

function RiskMeter({ score, grade }) {
  const color = GRADE_COLORS[grade] || 'var(--text3)';
  const pct   = score;
  return (
    <div style={{ display:'flex', alignItems:'center', gap:10 }}>
      <div style={{ flex:1, height:6, background:'var(--bg4)', borderRadius:3, overflow:'hidden' }}>
        <div style={{ width:`${pct}%`, height:'100%', background:color, borderRadius:3, transition:'width 0.6s ease' }} />
      </div>
      <span style={{ color, fontFamily:'var(--font-mono)', fontSize:12, fontWeight:700, minWidth:48 }}>
        {grade} · {score}
      </span>
    </div>
  );
}

function CveModal({ cveId, onClose }) {
  const [data, setData]   = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    lookupCve(cveId)
      .then(d => { setData(d); setLoading(false); })
      .catch(e => { setError(e.response?.data?.detail || e.message); setLoading(false); });
  }, [cveId]);

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal" style={{ maxWidth:620 }} onClick={e => e.stopPropagation()}>
        <div className="modal-title">
          <span style={{ color:'var(--red)' }}>⚠</span> {cveId}
          <button onClick={onClose} style={{ marginLeft:'auto', background:'none', border:'none', color:'var(--text2)', cursor:'pointer', fontSize:16 }}>✕</button>
        </div>

        {loading && <div style={{ display:'flex', gap:10, color:'var(--text2)' }}><div className="loader" /> Ricerca in OSV.dev...</div>}
        {error   && <div style={{ color:'var(--red)', fontSize:13 }}>Errore: {error}</div>}

        {data && (
          <div style={{ display:'flex', flexDirection:'column', gap:14 }}>
            {data.cvss_score && (
              <div style={{ display:'flex', gap:12, alignItems:'center' }}>
                <span style={{ fontSize:11, color:'var(--text2)', textTransform:'uppercase', letterSpacing:1 }}>CVSS Score</span>
                <span style={{
                  fontFamily:'var(--font-mono)', fontWeight:700, fontSize:20,
                  color: data.cvss_score >= 9 ? 'var(--red)' : data.cvss_score >= 7 ? 'var(--orange)' : data.cvss_score >= 4 ? 'var(--yellow)' : 'var(--green)',
                }}>
                  {data.cvss_score}
                </span>
              </div>
            )}

            {data.details && (
              <div>
                <div style={{ fontSize:11, color:'var(--text2)', textTransform:'uppercase', letterSpacing:1, marginBottom:6 }}>Descrizione</div>
                <div style={{ fontSize:12, color:'var(--text)', lineHeight:1.6, background:'var(--bg3)', padding:'10px 12px', borderRadius:6, border:'1px solid var(--border)' }}>
                  {data.details}
                </div>
              </div>
            )}

            {data.affected && data.affected.length > 0 && (
              <div>
                <div style={{ fontSize:11, color:'var(--text2)', textTransform:'uppercase', letterSpacing:1, marginBottom:6 }}>Pacchetti interessati</div>
                <div style={{ display:'flex', flexWrap:'wrap', gap:6 }}>
                  {data.affected.map((a, i) => (
                    <span key={i} className="badge badge-info">{a.ecosystem}/{a.name}</span>
                  ))}
                </div>
              </div>
            )}

            {data.references && data.references.length > 0 && (
              <div>
                <div style={{ fontSize:11, color:'var(--text2)', textTransform:'uppercase', letterSpacing:1, marginBottom:6 }}>Riferimenti</div>
                {data.references.map((ref, i) => (
                  <div key={i} style={{ fontSize:11, color:'var(--accent)', wordBreak:'break-all', marginBottom:3 }}>
                    <a href={ref} target="_blank" rel="noopener noreferrer" style={{ color:'inherit' }}>{ref}</a>
                  </div>
                ))}
              </div>
            )}

            {data.published && (
              <div style={{ fontSize:11, color:'var(--text3)' }}>
                Pubblicata: {data.published?.slice(0,10)} · Aggiornata: {data.modified?.slice(0,10)}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

export default function SecurityPage({ hosts }) {
  const [tab, setTab]           = useState('risk');
  const [overview, setOverview] = useState(null);
  const [certs, setCerts]       = useState([]);
  const [loading, setLoading]   = useState(true);
  const [cveModal, setCveModal] = useState(null);

  useEffect(() => {
    setLoading(true);
    Promise.all([getNetworkOverview(), getCertExpiry()])
      .then(([ov, ce]) => { setOverview(ov); setCerts(ce); setLoading(false); })
      .catch(() => setLoading(false));
  }, [hosts]);

  const allVulns = (hosts || []).flatMap(h =>
    (h.vulns || []).map(v => ({ ...v, host_ip: h.ip, host_id: h.id }))
  );

  if (loading) return (
    <div className="page" style={{ display:'flex', alignItems:'center', justifyContent:'center', gap:10 }}>
      <div className="loader" /> <span style={{ color:'var(--text2)' }}>Caricamento...</span>
    </div>
  );

  const riskHosts = (overview?.hosts_with_risk || []);

  return (
    <div className="page" style={{ overflowY:'auto' }}>
      {cveModal && <CveModal cveId={cveModal} onClose={() => setCveModal(null)} />}

      <div style={{ padding:'10px 16px', borderBottom:'1px solid var(--border)', background:'var(--bg2)', flexShrink:0, display:'flex', alignItems:'center', gap:10 }}>
        <span style={{ fontWeight:600, color:'var(--text2)', fontSize:13 }}>🛡 Centro Sicurezza</span>
      </div>

      <div style={{ padding:20 }}>
        <div className="tabs">
          {['risk','cve','certs'].map(t => (
            <div key={t} className={`tab ${tab===t?'active':''}`} onClick={() => setTab(t)}>
              {t === 'risk' ? '⚠ Risk Score' : t === 'cve' ? '🔍 CVE Center' : '📜 Certificati'}
            </div>
          ))}
        </div>

        {/* ── Risk Score tab ── */}
        {tab === 'risk' && (
          <div className="card">
            <div className="card-header">Punteggio di rischio per host</div>
            {riskHosts.length === 0 ? (
              <div style={{ color:'var(--text3)', fontSize:13, padding:'12px 0' }}>
                Nessun host scansionato. Avvia una discovery prima.
              </div>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>IP</th>
                    <th>Hostname</th>
                    <th>Stato</th>
                    <th style={{ width:280 }}>Rischio</th>
                  </tr>
                </thead>
                <tbody>
                  {riskHosts.map(h => (
                    <tr key={h.id}>
                      <td style={{ fontFamily:'var(--font-mono)', color:'var(--accent)' }}>{h.ip}</td>
                      <td style={{ color:'var(--text2)', fontSize:12 }}>{h.hostname || '—'}</td>
                      <td>
                        <span style={{ color: h.status==='up'?'var(--green)':'var(--text3)', fontSize:12 }}>
                          {h.status==='up' ? '● Online' : '○ Offline'}
                        </span>
                      </td>
                      <td><RiskMeter score={h.score} grade={h.grade} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {/* ── CVE Center tab ── */}
        {tab === 'cve' && (
          <div className="card">
            <div className="card-header">Vulnerabilità rilevate — click su un CVE per dettagli</div>
            {allVulns.length === 0 ? (
              <div style={{ color:'var(--green)', fontSize:13, padding:'12px 0' }}>
                ✓ Nessuna vulnerabilità CVE rilevata nelle scansioni
              </div>
            ) : (
              <table className="table">
                <thead>
                  <tr><th>Host</th><th>CVE ID</th><th>Severità</th><th>Porta</th><th>Descrizione</th></tr>
                </thead>
                <tbody>
                  {allVulns.map((v, i) => (
                    <tr key={i}>
                      <td style={{ fontFamily:'var(--font-mono)', color:'var(--accent)', fontSize:12 }}>{v.host_ip}</td>
                      <td>
                        {v.cve_id?.startsWith('CVE-') ? (
                          <button
                            onClick={() => setCveModal(v.cve_id)}
                            style={{ background:'none', border:'none', cursor:'pointer', color:'var(--red)', fontFamily:'var(--font-mono)', fontSize:12, textDecoration:'underline', padding:0 }}
                          >{v.cve_id}</button>
                        ) : (
                          <span style={{ fontFamily:'var(--font-mono)', fontSize:12, color:'var(--text2)' }}>{v.cve_id}</span>
                        )}
                      </td>
                      <td>
                        <span className={`badge badge-${v.severity?.toLowerCase() || 'info'}`}>{v.severity}</span>
                      </td>
                      <td style={{ fontFamily:'var(--font-mono)', fontSize:12 }}>{v.port}</td>
                      <td style={{ fontSize:11, color:'var(--text2)', maxWidth:300, overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>
                        {v.description}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {/* ── Certificati tab ── */}
        {tab === 'certs' && (
          <div className="card">
            <div className="card-header">Scadenza certificati client</div>
            {certs.length === 0 ? (
              <div style={{ color:'var(--text3)', fontSize:13, padding:'12px 0' }}>Nessun certificato trovato</div>
            ) : (
              <table className="table">
                <thead>
                  <tr><th>Utente</th><th>Subject</th><th>Scadenza</th><th>Giorni rimasti</th></tr>
                </thead>
                <tbody>
                  {certs.map((c, i) => {
                    const d     = c.days_left;
                    const color = c.no_cert ? 'var(--text3)' : d === null ? 'var(--text3)' : d < 30 ? 'var(--red)' : d < 90 ? 'var(--orange)' : 'var(--green)';
                    return (
                      <tr key={i}>
                        <td style={{ fontFamily:'var(--font-mono)', color:'var(--accent)' }}>{c.username}</td>
                        <td style={{ fontSize:11, color:'var(--text2)' }}>{c.subject || '—'}</td>
                        <td style={{ fontSize:11, color:'var(--text2)', fontFamily:'var(--font-mono)' }}>{c.not_after || '—'}</td>
                        <td>
                          {c.no_cert ? (
                            <span style={{ color:'var(--text3)', fontSize:11 }}>Nessun certificato</span>
                          ) : (
                            <span style={{ color, fontFamily:'var(--font-mono)', fontWeight:700, fontSize:13 }}>
                              {d !== null ? `${d} giorni` : '—'}
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
