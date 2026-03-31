import React, { useState } from 'react';
import { getHosts, getSubnets, masscanSweep, portScan, wakeOnLan, osintFeroxbuster, osintHydra } from '../api';

const SESSION_KEY = 'netadmin_redteam_confirmed';

function WarningGate({ onConfirm }) {
  return (
    <div className="modal-overlay" style={{ backdropFilter:'blur(8px)' }}>
      <div className="modal" style={{ maxWidth:520, textAlign:'center' }}>
        <div style={{ fontSize:48, marginBottom:16 }}>⚠️</div>
        <div className="modal-title" style={{ justifyContent:'center', fontSize:18, color:'var(--red)' }}>
          Red Team Mode
        </div>
        <div style={{ fontSize:13, color:'var(--text2)', lineHeight:1.7, marginBottom:20 }}>
          Questa sezione contiene strumenti offensivi di analisi della rete.
          <br /><br />
          <strong style={{ color:'var(--orange)' }}>
            L'utilizzo di questi strumenti è consentito SOLO su reti di propria pertinenza
            o per cui si dispone di esplicita autorizzazione scritta.
          </strong>
          <br /><br />
          L'uso non autorizzato su reti di terzi è illegale ai sensi del D.Lgs. 231/01 e art. 615-ter c.p.
        </div>
        <div style={{ display:'flex', gap:12, justifyContent:'center' }}>
          <button className="btn btn-ghost" onClick={() => window.history.back()}>
            ← Torna indietro
          </button>
          <button
            className="btn btn-danger"
            style={{ background:'var(--red)', color:'#fff' }}
            onClick={onConfirm}
          >
            Ho letto e confermo — Procedi
          </button>
        </div>
      </div>
    </div>
  );
}

export default function RedTeamPage({ hosts, subnets }) {
  const [confirmed, setConfirmed] = useState(() => !!sessionStorage.getItem(SESSION_KEY));
  const [tab, setTab]             = useState('masscan');

  // Masscan
  const [msSubnet, setMsSubnet]   = useState('');
  const [msPorts, setMsPorts]     = useState('22,80,443,8080,8443');
  const [msRate, setMsRate]       = useState(500);
  const [msRunning, setMsRunning] = useState(false);
  const [msResult, setMsResult]   = useState(null);
  const [msError, setMsError]     = useState(null);

  // Vuln scan
  const [vsHost, setVsHost]       = useState('');
  const [vsRunning, setVsRunning] = useState(false);
  const [vsMsg, setVsMsg]         = useState(null);

  // WoL
  const [wolStatus, setWolStatus] = useState({});

  // Feroxbuster
  const [fbTarget, setFbTarget]   = useState('');
  const [fbExt, setFbExt]         = useState('php,html,js');
  const [fbRunning, setFbRunning] = useState(false);
  const [fbResult, setFbResult]   = useState(null);
  const [fbError, setFbError]     = useState(null);

  // Hydra
  const [hyTarget, setHyTarget]   = useState('');
  const [hyService, setHyService] = useState('ssh');
  const [hyUser, setHyUser]       = useState('');
  const [hyPasswords, setHyPasswords] = useState('password\n123456\nadmin\nroot\nletmein\nqwerty\n');
  const [hyPort, setHyPort]       = useState('');
  const [hyRunning, setHyRunning] = useState(false);
  const [hyResult, setHyResult]   = useState(null);
  const [hyError, setHyError]     = useState(null);

  const hostsWithMac = hosts.filter(h => h.mac);

  const handleConfirm = () => {
    sessionStorage.setItem(SESSION_KEY, '1');
    setConfirmed(true);
  };

  const handleMasscan = async () => {
    if (!msSubnet.trim()) return;
    setMsRunning(true); setMsResult(null); setMsError(null);
    try {
      const r = await masscanSweep({
        cidr:      msSubnet.trim(),
        ports:     msPorts,
        rate:      parseInt(msRate),
        subnet_id: subnets.find(s => s.cidr === msSubnet.trim())?.id || null,
      });
      setMsResult(r);
    } catch (e) {
      setMsError(e.response?.data?.detail || e.message);
    }
    setMsRunning(false);
  };

  const handleVulnScan = async () => {
    const host = hosts.find(h => h.ip === vsHost);
    if (!host) { setVsMsg({ type:'err', text:'Host non trovato.' }); return; }
    setVsRunning(true); setVsMsg(null);
    try {
      await portScan({ host_id: host.id, ip: host.ip, scan_type: 'vuln' });
      setVsMsg({ type:'ok', text:`Vuln scan avviato su ${host.ip}. Risultati in Mappa Rete → Host dopo ~10 min.` });
    } catch (e) {
      setVsMsg({ type:'err', text: e.response?.data?.detail || e.message });
    }
    setVsRunning(false);
  };

  const handleWol = async (hostId) => {
    setWolStatus(s => ({ ...s, [hostId]: 'sending' }));
    try {
      await wakeOnLan(hostId);
      setWolStatus(s => ({ ...s, [hostId]: 'sent' }));
      setTimeout(() => setWolStatus(s => { const n = {...s}; delete n[hostId]; return n; }), 3000);
    } catch (e) {
      setWolStatus(s => ({ ...s, [hostId]: 'error' }));
      setTimeout(() => setWolStatus(s => { const n = {...s}; delete n[hostId]; return n; }), 3000);
    }
  };

  const handleFeroxbuster = async () => {
    if (!fbTarget.trim()) return;
    setFbRunning(true); setFbResult(null); setFbError(null);
    try {
      const r = await osintFeroxbuster({ target: fbTarget.trim(), extensions: fbExt, threads: 20 });
      setFbResult(r);
    } catch (e) {
      setFbError(e.response?.data?.detail || e.message);
    }
    setFbRunning(false);
  };

  const handleHydra = async () => {
    if (!hyTarget.trim() || !hyUser.trim() || !hyPasswords.trim()) return;
    setHyRunning(true); setHyResult(null); setHyError(null);
    try {
      const r = await osintHydra({
        target:    hyTarget.trim(),
        service:   hyService,
        username:  hyUser.trim(),
        passwords: hyPasswords,
        port:      hyPort ? parseInt(hyPort) : null,
      });
      setHyResult(r);
    } catch (e) {
      setHyError(e.response?.data?.detail || e.message);
    }
    setHyRunning(false);
  };

  const statusColor = (code) => {
    if (code >= 200 && code < 300) return 'var(--green)';
    if (code >= 300 && code < 400) return 'var(--accent)';
    if (code >= 400 && code < 500) return 'var(--orange)';
    return 'var(--red)';
  };

  if (!confirmed) return <WarningGate onConfirm={handleConfirm} />;

  return (
    <div className="page" style={{ overflowY:'auto' }}>
      <div style={{ padding:'10px 16px', borderBottom:'1px solid var(--border)', background:'rgba(255,68,102,0.06)', flexShrink:0, display:'flex', alignItems:'center', gap:10 }}>
        <span style={{ color:'var(--red)', fontSize:13 }}>🔴</span>
        <span style={{ fontWeight:600, color:'var(--red)', fontSize:13 }}>RED TEAM MODE</span>
        <span style={{ fontSize:11, color:'var(--text3)' }}>— Solo su reti autorizzate</span>
      </div>

      <div style={{ padding:20 }}>
        <div className="tabs">
          <div className={`tab ${tab==='masscan' ?'active':''}`} onClick={() => setTab('masscan')}>⚡ Masscan</div>
          <div className={`tab ${tab==='vuln'    ?'active':''}`} onClick={() => setTab('vuln')}>🔍 Vuln Scan</div>
          <div className={`tab ${tab==='ferox'   ?'active':''}`} onClick={() => setTab('ferox')}>🕷 Dir Brute</div>
          <div className={`tab ${tab==='hydra'   ?'active':''}`} onClick={() => setTab('hydra')}>🔑 Hydra</div>
          <div className={`tab ${tab==='wol'     ?'active':''}`} onClick={() => setTab('wol')}>⚡ WoL</div>
        </div>

        {/* ── Masscan ── */}
        {tab === 'masscan' && (
          <div style={{ maxWidth:720 }}>
            <div className="card" style={{ marginBottom:16 }}>
              <div className="card-header">⚡ Masscan — Port Sweep Ultra-Rapido</div>
              <div style={{ fontSize:12, color:'var(--text3)', marginBottom:16 }}>
                Scansiona interi /24 in pochi secondi. Rate cap: 5000 pkt/s.
              </div>
              <div className="grid-3" style={{ marginBottom:12 }}>
                <div>
                  <label className="label">Target CIDR</label>
                  <input className="input" placeholder="10.0.0.0/24" value={msSubnet} onChange={e => setMsSubnet(e.target.value)} />
                </div>
                <div>
                  <label className="label">Porte</label>
                  <input className="input" placeholder="22,80,443 o 1-1024" value={msPorts} onChange={e => setMsPorts(e.target.value)} />
                </div>
                <div>
                  <label className="label">Rate (pkt/s)</label>
                  <input className="input" type="number" min={100} max={5000} value={msRate} onChange={e => setMsRate(e.target.value)} />
                </div>
              </div>
              {msRunning && <div className="scanning-bar" style={{ marginBottom:10, borderRadius:2 }} />}
              {msError && <div style={{ color:'var(--red)', fontSize:12, marginBottom:10 }}>❌ {msError}</div>}
              <button className="btn btn-danger" disabled={msRunning || !msSubnet.trim()} onClick={handleMasscan} style={{ width:'100%', justifyContent:'center' }}>
                {msRunning ? <><div className="loader" style={{ width:12, height:12, borderWidth:2 }} /> Scansione...</> : '▶ Avvia Masscan'}
              </button>
            </div>
            {msResult && (
              <div className="card">
                <div className="card-header">Risultati — {msResult.hosts_found} host · {msResult.results.reduce((a,r) => a + r.open_ports.length, 0)} porte aperte</div>
                {msResult.saved > 0 && <div style={{ fontSize:12, color:'var(--green)', marginBottom:12 }}>✓ {msResult.saved} host salvati</div>}
                <table className="table">
                  <thead><tr><th>IP</th><th>Porte aperte</th></tr></thead>
                  <tbody>
                    {msResult.results.map((r, i) => (
                      <tr key={i}>
                        <td style={{ fontFamily:'var(--font-mono)', color:'var(--accent)' }}>{r.ip}</td>
                        <td><div style={{ display:'flex', flexWrap:'wrap', gap:4 }}>
                          {r.open_ports.map((p, j) => <span key={j} className="port-pill">{p.port}/{p.protocol}</span>)}
                        </div></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {/* ── Vuln Scan ── */}
        {tab === 'vuln' && (
          <div style={{ maxWidth:600 }}>
            <div className="card">
              <div className="card-header">🔍 Nmap Vulnerability Scan</div>
              <div style={{ fontSize:12, color:'var(--text3)', marginBottom:16 }}>
                Esegue <code style={{ color:'var(--accent)', fontSize:11 }}>nmap --script=vuln,exploit</code>. Risultati disponibili nell'host dopo ~10 min.
              </div>
              <div style={{ marginBottom:12 }}>
                <label className="label">Host target</label>
                <select className="input" value={vsHost} onChange={e => setVsHost(e.target.value)}>
                  <option value="">— Seleziona host —</option>
                  {hosts.filter(h => h.status === 'up').map(h => (
                    <option key={h.id} value={h.ip}>{h.ip}{h.hostname ? ` (${h.hostname})` : ''}</option>
                  ))}
                </select>
              </div>
              {vsMsg && (
                <div style={{ padding:'10px 14px', borderRadius:6, marginBottom:12, fontSize:12,
                  background: vsMsg.type==='ok' ? 'rgba(0,255,136,0.08)' : 'rgba(255,68,102,0.08)',
                  border: `1px solid ${vsMsg.type==='ok' ? 'var(--green)' : 'var(--red)'}`,
                  color: vsMsg.type==='ok' ? 'var(--green)' : 'var(--red)' }}>
                  {vsMsg.text}
                </div>
              )}
              {vsRunning && <div className="scanning-bar" style={{ marginBottom:10, borderRadius:2 }} />}
              <button className="btn btn-danger" disabled={vsRunning || !vsHost} onClick={handleVulnScan} style={{ width:'100%', justifyContent:'center' }}>
                {vsRunning ? <><div className="loader" style={{ width:12, height:12, borderWidth:2 }} /> Avvio...</> : '▶ Avvia Vuln Scan'}
              </button>
            </div>
          </div>
        )}

        {/* ── Feroxbuster ── */}
        {tab === 'ferox' && (
          <div style={{ maxWidth:800 }}>
            <div className="card" style={{ marginBottom:16 }}>
              <div className="card-header">🕷 Feroxbuster — Directory Brute-Force</div>
              <div style={{ fontSize:12, color:'var(--text3)', marginBottom:16 }}>
                Enumera path e directory su server web usando la wordlist <code style={{ color:'var(--accent)', fontSize:11 }}>dirb/common.txt</code> (4612 entry).
                Profondità max 2 livelli, 20 thread paralleli.
              </div>
              <div style={{ display:'flex', gap:12, marginBottom:12 }}>
                <div style={{ flex:2 }}>
                  <label className="label">URL target</label>
                  <input className="input" placeholder="http://10.0.0.1 o https://target.local" value={fbTarget}
                    onChange={e => setFbTarget(e.target.value)} />
                </div>
                <div style={{ flex:1 }}>
                  <label className="label">Estensioni (opzionale)</label>
                  <input className="input" placeholder="php,html,js" value={fbExt}
                    onChange={e => setFbExt(e.target.value)} />
                </div>
              </div>
              {fbRunning && (
                <div style={{ marginBottom:10 }}>
                  <div className="scanning-bar" style={{ borderRadius:2 }} />
                  <div style={{ fontSize:11, color:'var(--text3)', marginTop:6 }}>Scansione in corso... (max 120s)</div>
                </div>
              )}
              {fbError && <div style={{ color:'var(--red)', fontSize:12, marginBottom:10 }}>❌ {fbError}</div>}
              <button className="btn btn-danger" disabled={fbRunning || !fbTarget.trim()} onClick={handleFeroxbuster}
                style={{ width:'100%', justifyContent:'center' }}>
                {fbRunning ? <><div className="loader" style={{ width:12, height:12, borderWidth:2 }} /> Scansione...</> : '▶ Avvia Feroxbuster'}
              </button>
            </div>

            {fbResult && (
              <div className="card">
                <div className="card-header">
                  Risultati — {fbResult.total} path trovati su {fbResult.target}
                  <span style={{ fontSize:11, color:'var(--text3)', marginLeft:8 }}>wordlist: {fbResult.wordlist}</span>
                </div>
                {fbResult.total === 0 ? (
                  <div style={{ color:'var(--text3)', fontSize:13 }}>Nessun path trovato (tutti 404).</div>
                ) : (
                  <div style={{ overflowX:'auto' }}>
                    <table className="table">
                      <thead><tr><th>URL</th><th>Status</th><th>Size</th><th>Words</th></tr></thead>
                      <tbody>
                        {fbResult.findings.map((f, i) => (
                          <tr key={i}>
                            <td style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'var(--text)' }}>{f.url}</td>
                            <td><span style={{ color: statusColor(f.status), fontWeight:700, fontSize:12 }}>{f.status}</span></td>
                            <td style={{ color:'var(--text3)', fontSize:11 }}>{f.size > 0 ? `${f.size}B` : '—'}</td>
                            <td style={{ color:'var(--text3)', fontSize:11 }}>{f.words || '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* ── Hydra ── */}
        {tab === 'hydra' && (
          <div style={{ maxWidth:700 }}>
            <div className="card" style={{ marginBottom:16 }}>
              <div className="card-header">🔑 Hydra — Credential Brute-Force</div>
              <div style={{ fontSize:12, color:'var(--text3)', marginBottom:16 }}>
                Testa credenziali su servizi di rete. Max 100 password per run.
                Servizi supportati: SSH, FTP, Telnet, SMTP, POP3, IMAP, RDP, VNC, MySQL, MSSQL.
              </div>
              <div className="grid-3" style={{ marginBottom:12 }}>
                <div>
                  <label className="label">Target IP / Host</label>
                  <input className="input" placeholder="10.0.0.1" value={hyTarget}
                    onChange={e => setHyTarget(e.target.value)} />
                </div>
                <div>
                  <label className="label">Servizio</label>
                  <select className="input" value={hyService} onChange={e => setHyService(e.target.value)}>
                    {['ssh','ftp','telnet','smtp','pop3','imap','rdp','vnc','mysql','mssql'].map(s =>
                      <option key={s} value={s}>{s.toUpperCase()}</option>
                    )}
                  </select>
                </div>
                <div>
                  <label className="label">Porta (opzionale)</label>
                  <input className="input" type="number" placeholder="default" value={hyPort}
                    onChange={e => setHyPort(e.target.value)} />
                </div>
              </div>
              <div style={{ marginBottom:12 }}>
                <label className="label">Username</label>
                <input className="input" placeholder="admin, root, user..." value={hyUser}
                  onChange={e => setHyUser(e.target.value)} />
              </div>
              <div style={{ marginBottom:12 }}>
                <label className="label">Password list (una per riga, max 100)</label>
                <textarea
                  className="input"
                  style={{ fontFamily:'var(--font-mono)', fontSize:12, minHeight:120, resize:'vertical' }}
                  placeholder={'password\n123456\nadmin\nroot'}
                  value={hyPasswords}
                  onChange={e => setHyPasswords(e.target.value)}
                />
                <div style={{ fontSize:11, color:'var(--text3)', marginTop:4 }}>
                  {hyPasswords.split('\n').filter(l => l.trim()).length} password inserite
                </div>
              </div>
              {hyRunning && (
                <div style={{ marginBottom:10 }}>
                  <div className="scanning-bar" style={{ borderRadius:2 }} />
                  <div style={{ fontSize:11, color:'var(--text3)', marginTop:6 }}>Attacco in corso... (max 60s)</div>
                </div>
              )}
              {hyError && <div style={{ color:'var(--red)', fontSize:12, marginBottom:10 }}>❌ {hyError}</div>}
              <button className="btn btn-danger" disabled={hyRunning || !hyTarget.trim() || !hyUser.trim()}
                onClick={handleHydra} style={{ width:'100%', justifyContent:'center' }}>
                {hyRunning ? <><div className="loader" style={{ width:12, height:12, borderWidth:2 }} /> Attacco...</> : '▶ Avvia Hydra'}
              </button>
            </div>

            {hyResult && (
              <div className="card">
                <div className="card-header">
                  Risultati — {hyResult.service.toUpperCase()} @ {hyResult.target}
                  <span style={{ fontSize:11, color:'var(--text3)', marginLeft:8 }}>{hyResult.tested} password testate</span>
                </div>
                {hyResult.cracked.length > 0 ? (
                  <div>
                    <div style={{ color:'var(--red)', fontWeight:700, marginBottom:8 }}>
                      🔓 Credenziali trovate ({hyResult.cracked.length}):
                    </div>
                    {hyResult.cracked.map((c, i) => (
                      <div key={i} style={{ fontFamily:'var(--font-mono)', fontSize:12, color:'var(--green)',
                        background:'rgba(0,255,136,0.06)', padding:'6px 10px', borderRadius:4, marginBottom:4 }}>
                        {c}
                      </div>
                    ))}
                  </div>
                ) : (
                  <div style={{ color:'var(--text3)', fontSize:13 }}>
                    ✗ Nessuna credenziale trovata con la lista fornita.
                  </div>
                )}
                {hyResult.raw && (
                  <details style={{ marginTop:12 }}>
                    <summary style={{ fontSize:11, color:'var(--text3)', cursor:'pointer' }}>Output raw</summary>
                    <pre className="terminal-output" style={{ marginTop:8, maxHeight:200, overflowY:'auto', fontSize:10 }}>{hyResult.raw}</pre>
                  </details>
                )}
              </div>
            )}
          </div>
        )}

        {/* ── Wake-on-LAN ── */}
        {tab === 'wol' && (
          <div style={{ maxWidth:700 }}>
            <div className="card">
              <div className="card-header">⚡ Wake-on-LAN</div>
              <div style={{ fontSize:12, color:'var(--text3)', marginBottom:16 }}>
                Invia magic packet WoL broadcast. L'host deve supportare WoL nel BIOS e trovarsi sulla stessa rete.
              </div>
              {hostsWithMac.length === 0 ? (
                <div style={{ color:'var(--text3)', fontSize:13 }}>
                  Nessun host con MAC address. Esegui una discovery prima.
                </div>
              ) : (
                <table className="table">
                  <thead><tr><th>IP</th><th>MAC</th><th>Hostname</th><th>Azione</th></tr></thead>
                  <tbody>
                    {hostsWithMac.map(h => {
                      const st = wolStatus[h.id];
                      return (
                        <tr key={h.id}>
                          <td style={{ fontFamily:'var(--font-mono)', color:'var(--accent)' }}>{h.ip}</td>
                          <td style={{ fontFamily:'var(--font-mono)', fontSize:12, color:'var(--text2)' }}>{h.mac}</td>
                          <td style={{ color:'var(--text2)', fontSize:12 }}>{h.hostname || '—'}</td>
                          <td>
                            <button
                              className={`btn btn-sm ${st==='sent' ? 'btn-green' : st==='error' ? 'btn-danger' : 'btn-ghost'}`}
                              disabled={st==='sending'}
                              onClick={() => handleWol(h.id)}
                            >
                              {st==='sending' ? '...' : st==='sent' ? '✓ Inviato' : st==='error' ? '✗ Errore' : '⚡ WoL'}
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
