import React, { useState, useEffect } from 'react';
import { getNetworkHeatmap, discoverSubnet, wakeOnLan } from '../api';

const PORT_COLORS = {
  open:   'var(--green)',
  closed: 'var(--bg4)',
  null:   'var(--bg3)',
};

export default function NetworkOpsPage({ hosts, subnets, onReload }) {
  const [tab, setTab]             = useState('heatmap');

  // Heatmap state
  const [heatmap, setHeatmap]     = useState(null);
  const [hmLoading, setHmLoading] = useState(false);

  // Discovery state
  const [discSubnet, setDiscSubnet] = useState('');
  const [discRunning, setDiscRunning] = useState(false);
  const [discMsg, setDiscMsg]       = useState(null);

  // WoL state
  const [wolStatus, setWolStatus] = useState({});

  const hostsWithMac = hosts.filter(h => h.mac);

  const loadHeatmap = async () => {
    setHmLoading(true);
    try {
      const d = await getNetworkHeatmap();
      setHeatmap(d);
    } catch {}
    setHmLoading(false);
  };

  useEffect(() => { if (tab === 'heatmap') loadHeatmap(); }, [tab]);

  const handleDiscover = async () => {
    const subnet = subnets.find(s => s.cidr === discSubnet);
    if (!subnet) { setDiscMsg({ type:'err', text:'Seleziona una subnet valida' }); return; }
    setDiscRunning(true); setDiscMsg(null);
    try {
      await discoverSubnet({ subnet_id: subnet.id, cidr: subnet.cidr });
      setDiscMsg({ type:'ok', text:`Discovery avviata su ${subnet.cidr} — i risultati appariranno in Mappa Rete entro pochi secondi.` });
      setTimeout(() => onReload(), 5000);
    } catch (e) {
      setDiscMsg({ type:'err', text: e.response?.data?.detail || e.message });
    }
    setDiscRunning(false);
  };

  const handleWol = async (hostId) => {
    setWolStatus(s => ({ ...s, [hostId]: 'sending' }));
    try {
      await wakeOnLan(hostId);
      setWolStatus(s => ({ ...s, [hostId]: 'sent' }));
      setTimeout(() => setWolStatus(s => { const n={...s}; delete n[hostId]; return n; }), 3000);
    } catch {
      setWolStatus(s => ({ ...s, [hostId]: 'error' }));
      setTimeout(() => setWolStatus(s => { const n={...s}; delete n[hostId]; return n; }), 3000);
    }
  };

  return (
    <div className="page" style={{ overflowY:'auto' }}>
      <div style={{ padding:'10px 16px', borderBottom:'1px solid var(--border)', background:'var(--bg2)', flexShrink:0, display:'flex', alignItems:'center', gap:10 }}>
        <span style={{ fontWeight:600, color:'var(--text2)', fontSize:13 }}>⚡ Network Operations</span>
      </div>

      <div style={{ padding:20 }}>
        <div className="tabs">
          <div className={`tab ${tab==='heatmap'?'active':''}`}   onClick={() => setTab('heatmap')}>🔥 Port Heatmap</div>
          <div className={`tab ${tab==='discover'?'active':''}`}  onClick={() => setTab('discover')}>🔍 Discovery</div>
          <div className={`tab ${tab==='wol'?'active':''}`}       onClick={() => setTab('wol')}>⚡ Wake-on-LAN</div>
        </div>

        {/* ── Port Heatmap ── */}
        {tab === 'heatmap' && (
          <div className="card">
            <div className="card-header" style={{ display:'flex', justifyContent:'space-between', alignItems:'center' }}>
              <span>Heatmap porte × host</span>
              <button className="btn btn-ghost btn-sm" onClick={loadHeatmap} disabled={hmLoading}>
                {hmLoading ? <div className="loader" style={{ width:10, height:10, borderWidth:2 }} /> : '⟳ Aggiorna'}
              </button>
            </div>

            {hmLoading ? (
              <div style={{ display:'flex', alignItems:'center', gap:10, padding:'20px 0', color:'var(--text2)' }}>
                <div className="loader" /> Caricamento heatmap...
              </div>
            ) : !heatmap || heatmap.ports.length === 0 ? (
              <div style={{ color:'var(--text3)', fontSize:13, padding:'12px 0' }}>
                Nessun dato di porta disponibile. Avvia una scansione su alcuni host.
              </div>
            ) : (
              <div style={{ overflowX:'auto', overflowY:'auto', maxHeight:500 }}>
                <table style={{ borderCollapse:'separate', borderSpacing:2, fontSize:10 }}>
                  <thead>
                    <tr>
                      <th style={{ color:'var(--text3)', textAlign:'left', padding:'0 8px 6px', fontSize:10, fontWeight:600, minWidth:110 }}>HOST</th>
                      {heatmap.ports.map(p => (
                        <th key={p} style={{ color:'var(--text3)', padding:'0 2px 6px', textAlign:'center', minWidth:36, fontSize:9, fontFamily:'var(--font-mono)' }}>
                          {p}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {heatmap.hosts.map((h, i) => (
                      <tr key={i}>
                        <td style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'var(--accent)', padding:'2px 8px 2px 0', whiteSpace:'nowrap' }}>
                          {h.ip}
                        </td>
                        {heatmap.ports.map(p => {
                          const state = h.cells[p] || null;
                          return (
                            <td key={p} title={`${h.ip}:${p} — ${state || 'unknown'}`}
                              style={{
                                width:32, height:22, padding:1,
                                background: state === 'open' ? '#00ff8844' : state ? '#1c264055' : '#0f152022',
                                borderRadius:3, border: state === 'open' ? '1px solid #00ff8855' : '1px solid transparent',
                                textAlign:'center', lineHeight:'22px', fontSize:8, color: state === 'open' ? 'var(--green)' : 'transparent',
                                cursor: state === 'open' ? 'pointer' : 'default',
                              }}>
                              {state === 'open' ? '●' : ''}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>

                <div style={{ display:'flex', gap:16, marginTop:12, fontSize:11, color:'var(--text3)' }}>
                  <span style={{ display:'flex', alignItems:'center', gap:5 }}>
                    <span style={{ width:12, height:12, background:'#00ff8844', border:'1px solid #00ff8855', borderRadius:2, display:'inline-block' }} /> Aperta
                  </span>
                  <span style={{ display:'flex', alignItems:'center', gap:5 }}>
                    <span style={{ width:12, height:12, background:'#1c264055', borderRadius:2, display:'inline-block' }} /> Chiusa/Filtrata
                  </span>
                  <span style={{ display:'flex', alignItems:'center', gap:5 }}>
                    <span style={{ width:12, height:12, background:'#0f152022', borderRadius:2, display:'inline-block' }} /> Non scansionata
                  </span>
                </div>
              </div>
            )}
          </div>
        )}

        {/* ── Discovery ── */}
        {tab === 'discover' && (
          <div style={{ maxWidth:600 }}>
            <div className="card">
              <div className="card-header">🔍 Host Discovery per Subnet</div>
              <div style={{ fontSize:12, color:'var(--text3)', marginBottom:16 }}>
                Avvia un nmap -sn sulla subnet selezionata per rilevare host attivi.
              </div>

              <div style={{ marginBottom:12 }}>
                <label className="label">Subnet</label>
                <select className="input" value={discSubnet} onChange={e => setDiscSubnet(e.target.value)}>
                  <option value="">— Seleziona subnet —</option>
                  {subnets.map(s => (
                    <option key={s.id} value={s.cidr}>{s.label} ({s.cidr})</option>
                  ))}
                </select>
              </div>

              {discMsg && (
                <div style={{
                  padding:'10px 14px', borderRadius:6, marginBottom:12, fontSize:12,
                  background: discMsg.type==='ok' ? 'rgba(0,255,136,0.08)' : 'rgba(255,68,102,0.08)',
                  border: `1px solid ${discMsg.type==='ok'?'var(--green)':'var(--red)'}`,
                  color: discMsg.type==='ok' ? 'var(--green)' : 'var(--red)',
                }}>
                  {discMsg.text}
                </div>
              )}

              {discRunning && <div className="scanning-bar" style={{ marginBottom:10, borderRadius:2 }} />}

              <button className="btn btn-primary" disabled={discRunning || !discSubnet}
                onClick={handleDiscover} style={{ width:'100%', justifyContent:'center' }}>
                {discRunning ? <><div className="loader" style={{ width:12, height:12, borderWidth:2 }} /> Discovery in corso...</> : '▶ Avvia Discovery'}
              </button>
            </div>

            {/* Host table */}
            {hosts.length > 0 && (
              <div className="card" style={{ marginTop:16 }}>
                <div className="card-header">Host rilevati ({hosts.length})</div>
                <table className="table">
                  <thead><tr><th>IP</th><th>Hostname</th><th>Stato</th><th>Vendor</th></tr></thead>
                  <tbody>
                    {hosts.slice(0,20).map(h => (
                      <tr key={h.id}>
                        <td style={{ fontFamily:'var(--font-mono)', color:'var(--accent)', fontSize:12 }}>{h.ip}</td>
                        <td style={{ color:'var(--text2)', fontSize:12 }}>{h.hostname || '—'}</td>
                        <td>
                          <span style={{ color: h.status==='up'?'var(--green)':'var(--text3)', fontSize:12 }}>
                            {h.status==='up' ? '● Online' : '○ Offline'}
                          </span>
                        </td>
                        <td style={{ color:'var(--text3)', fontSize:11 }}>{h.vendor || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {/* ── WoL ── */}
        {tab === 'wol' && (
          <div style={{ maxWidth:700 }}>
            <div className="card">
              <div className="card-header">⚡ Wake-on-LAN</div>
              <div style={{ fontSize:12, color:'var(--text3)', marginBottom:16 }}>
                Invia pacchetti magic WoL per accendere remotamente i PC sulla rete.
                Funziona solo per host sulla stessa subnet e con WoL abilitato nel BIOS.
              </div>

              {hostsWithMac.length === 0 ? (
                <div style={{ color:'var(--text3)', fontSize:13 }}>
                  Nessun host con MAC noto. Avvia una discovery prima.
                </div>
              ) : (
                <div style={{ display:'grid', gridTemplateColumns:'repeat(auto-fill, minmax(260px, 1fr))', gap:10 }}>
                  {hostsWithMac.map(h => {
                    const st = wolStatus[h.id];
                    return (
                      <div key={h.id} className="card" style={{ padding:'12px 14px', margin:0 }}>
                        <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between', marginBottom:8 }}>
                          <span style={{ fontFamily:'var(--font-mono)', color:'var(--accent)', fontSize:13, fontWeight:700 }}>{h.ip}</span>
                          <span style={{ color: h.status==='up'?'var(--green)':'var(--text3)', fontSize:11 }}>
                            {h.status==='up' ? '● Online' : '○ Offline'}
                          </span>
                        </div>
                        <div style={{ fontSize:11, color:'var(--text3)', fontFamily:'var(--font-mono)', marginBottom:4 }}>{h.mac}</div>
                        {h.hostname && <div style={{ fontSize:11, color:'var(--text2)', marginBottom:10 }}>{h.hostname}</div>}
                        <button
                          className={`btn btn-sm ${st==='sent'?'btn-green':st==='error'?'btn-danger':'btn-ghost'}`}
                          style={{ width:'100%', justifyContent:'center' }}
                          disabled={st === 'sending'}
                          onClick={() => handleWol(h.id)}
                        >
                          {st==='sending' ? '...' : st==='sent' ? '✓ WoL Inviato' : st==='error' ? '✗ Errore' : '⚡ Wake-on-LAN'}
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
