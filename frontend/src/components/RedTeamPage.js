import React, { useState } from 'react';
import { getHosts, getSubnets, masscanSweep, portScan, wakeOnLan, osintNikto, osintHydra } from '../api';

const SESSION_KEY = 'netadmin_redteam_confirmed';

function WarningGate({ onConfirm }) {
  return (
    <div className="modal-overlay">
      <div className="modal" style={{ maxWidth:520, textAlign:'center' }}>
        <div style={{ fontSize:13, fontFamily:'var(--font-mono)', color:'var(--red)', letterSpacing:4, marginBottom:16, fontWeight:700 }}>
          [ ! ] RED TEAM MODE
        </div>
        <div style={{ fontSize:11, color:'var(--text2)', lineHeight:1.8, marginBottom:20 }}>
          Questa sezione contiene strumenti offensivi di analisi della rete.<br /><br />
          <span style={{ color:'var(--amber)', fontWeight:700 }}>
            L'utilizzo e' consentito SOLO su reti di propria pertinenza
            o per cui si dispone di esplicita autorizzazione scritta.
          </span><br /><br />
          <span style={{ color:'var(--text3)', fontSize:10 }}>
            L'uso non autorizzato su reti di terzi e' illegale ai sensi del D.Lgs. 231/01 e art. 615-ter c.p.
          </span>
        </div>
        <div style={{ display:'flex', gap:12, justifyContent:'center' }}>
          <button className="btn btn-ghost" onClick={() => window.history.back()}>
            &lt;- annulla
          </button>
          <button className="btn btn-danger" onClick={onConfirm}>
            [ confermo — procedi ]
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

  // Nikto
  const [nkTarget, setNkTarget]   = useState('');
  const [nkRunning, setNkRunning] = useState(false);
  const [nkResult, setNkResult]   = useState(null);
  const [nkError, setNkError]     = useState(null);

  // Hydra
  const [hyTarget, setHyTarget]       = useState('');
  const [hyService, setHyService]     = useState('ssh');
  const [hyUser, setHyUser]           = useState('');
  const [hyPasswords, setHyPasswords] = useState('password\n123456\nadmin\nroot\nletmein\nqwerty\n');
  const [hyPort, setHyPort]           = useState('');
  const [hyRunning, setHyRunning]     = useState(false);
  const [hyResult, setHyResult]       = useState(null);
  const [hyError, setHyError]         = useState(null);

  // WoL
  const [wolStatus, setWolStatus] = useState({});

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
    } catch (e) { setMsError(e.response?.data?.detail || e.message); }
    setMsRunning(false);
  };

  const handleVulnScan = async () => {
    const host = hosts.find(h => h.ip === vsHost);
    if (!host) { setVsMsg({ type:'err', text:'Host non trovato.' }); return; }
    setVsRunning(true); setVsMsg(null);
    try {
      await portScan({ host_id: host.id, ip: host.ip, scan_type: 'vuln' });
      setVsMsg({ type:'ok', text:`Vuln scan avviato su ${host.ip}. Risultati disponibili in Mappa Rete dopo ~10 min.` });
    } catch (e) { setVsMsg({ type:'err', text: e.response?.data?.detail || e.message }); }
    setVsRunning(false);
  };

  const handleNikto = async () => {
    if (!nkTarget.trim()) return;
    setNkRunning(true); setNkResult(null); setNkError(null);
    try {
      const r = await osintNikto(nkTarget.trim());
      setNkResult(r);
    } catch (e) { setNkError(e.response?.data?.detail || e.message); }
    setNkRunning(false);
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
    } catch (e) { setHyError(e.response?.data?.detail || e.message); }
    setHyRunning(false);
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

  if (!confirmed) return <WarningGate onConfirm={handleConfirm} />;

  return (
    <div className="page" style={{ overflowY:'auto' }}>
      <div style={{ padding:'8px 16px', borderBottom:'1px solid rgba(255,34,68,0.3)', background:'rgba(255,34,68,0.04)', flexShrink:0, display:'flex', alignItems:'center', gap:10 }}>
        <span style={{ color:'var(--red)', fontWeight:700, fontSize:11, letterSpacing:3 }}>[ RED TEAM ]</span>
        <span style={{ fontSize:10, color:'var(--text3)' }}>solo su reti autorizzate</span>
      </div>

      <div style={{ padding:16 }}>
        <div className="tabs">
          <div className={`tab ${tab==='masscan'?'active':''}`} onClick={() => setTab('masscan')}>masscan</div>
          <div className={`tab ${tab==='vuln'   ?'active':''}`} onClick={() => setTab('vuln')}>vuln scan</div>
          <div className={`tab ${tab==='nikto'  ?'active':''}`} onClick={() => setTab('nikto')}>nikto</div>
          <div className={`tab ${tab==='hydra'  ?'active':''}`} onClick={() => setTab('hydra')}>hydra</div>
          <div className={`tab ${tab==='wol'    ?'active':''}`} onClick={() => setTab('wol')}>wol</div>
        </div>

        {/* ── Masscan ── */}
        {tab === 'masscan' && (
          <div style={{ maxWidth:720, paddingTop:16 }}>
            <div className="card" style={{ marginBottom:14 }}>
              <div className="card-header">masscan — port sweep ultra-rapido</div>
              <div style={{ fontSize:11, color:'var(--text3)', marginBottom:14 }}>Scansiona interi /24 in pochi secondi. Rate cap: 5000 pkt/s.</div>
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
              {msRunning && <div className="scanning-bar" style={{ marginBottom:10 }} />}
              {msError && <div style={{ color:'var(--red)', fontSize:11, marginBottom:10 }}>ERR: {msError}</div>}
              <button className="btn btn-danger" disabled={msRunning || !msSubnet.trim()} onClick={handleMasscan} style={{ width:'100%', justifyContent:'center' }}>
                {msRunning ? <><div className="loader" style={{ width:11, height:11 }} /> scansione...</> : '[ avvia masscan ]'}
              </button>
            </div>
            {msResult && (
              <div className="card">
                <div className="card-header">{msResult.hosts_found} host — {msResult.results.reduce((a,r) => a+r.open_ports.length, 0)} porte aperte</div>
                {msResult.saved > 0 && <div style={{ fontSize:11, color:'var(--accent)', marginBottom:10 }}>{msResult.saved} host salvati nel DB</div>}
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
          <div style={{ maxWidth:600, paddingTop:16 }}>
            <div className="card">
              <div className="card-header">nmap vulnerability scan</div>
              <div style={{ fontSize:11, color:'var(--text3)', marginBottom:14 }}>
                Esegue <span style={{ color:'var(--accent)', fontFamily:'var(--font-mono)' }}>nmap --script=vuln,exploit</span>. Risultati disponibili nell'host dopo ~10 min.
              </div>
              <div style={{ marginBottom:12 }}>
                <label className="label">Host target</label>
                <select className="input" value={vsHost} onChange={e => setVsHost(e.target.value)}>
                  <option value="">-- seleziona host --</option>
                  {hosts.filter(h => h.status === 'up').map(h => (
                    <option key={h.id} value={h.ip}>{h.ip}{h.hostname ? ` (${h.hostname})` : ''}</option>
                  ))}
                </select>
              </div>
              {vsMsg && (
                <div style={{ padding:'8px 12px', marginBottom:10, fontSize:11,
                  background: vsMsg.type==='ok' ? 'rgba(0,255,65,0.06)' : 'rgba(255,34,68,0.06)',
                  border: `1px solid ${vsMsg.type==='ok' ? 'var(--accent2)' : 'var(--red)'}`,
                  color: vsMsg.type==='ok' ? 'var(--accent)' : 'var(--red)' }}>
                  {vsMsg.text}
                </div>
              )}
              {vsRunning && <div className="scanning-bar" style={{ marginBottom:10 }} />}
              <button className="btn btn-danger" disabled={vsRunning || !vsHost} onClick={handleVulnScan} style={{ width:'100%', justifyContent:'center' }}>
                {vsRunning ? <><div className="loader" style={{ width:11, height:11 }} /> avvio...</> : '[ avvia vuln scan ]'}
              </button>
            </div>
          </div>
        )}

        {/* ── Nikto ── */}
        {tab === 'nikto' && (
          <div style={{ maxWidth:700, paddingTop:16 }}>
            <div className="card" style={{ marginBottom:14 }}>
              <div className="card-header">nikto — web vulnerability scanner</div>
              <div style={{ fontSize:11, color:'var(--text3)', marginBottom:14 }}>
                Scansione vulnerabilità web: file sensibili, header mancanti, versioni obsolete, CGI pericolosi.
              </div>
              <div style={{ display:'flex', gap:10, alignItems:'flex-end', marginBottom:12 }}>
                <div style={{ flex:1 }}>
                  <label className="label">Host / URL target</label>
                  <input className="input" placeholder="192.168.1.1 o https://target.local"
                    value={nkTarget} onChange={e => setNkTarget(e.target.value)}
                    onKeyDown={e => { if (e.key === 'Enter' && !nkRunning) handleNikto(); }} />
                </div>
                <button className="btn btn-danger" disabled={nkRunning || !nkTarget.trim()} onClick={handleNikto} style={{ height:36 }}>
                  {nkRunning ? <><div className="loader" style={{ width:11, height:11 }} /> scan...</> : '[ esegui ]'}
                </button>
              </div>
              {nkRunning && (
                <div>
                  <div className="scanning-bar" />
                  <div style={{ fontSize:10, color:'var(--text3)', marginTop:6 }}>scansione in corso... (max 120s)</div>
                </div>
              )}
              {nkError && <div style={{ color:'var(--red)', fontSize:11, marginTop:8 }}>ERR: {nkError}</div>}
            </div>
            {nkResult && (
              <div className="card">
                <div className="card-header">{nkResult.findings?.length || 0} risultati</div>
                {nkResult.findings?.length > 0 ? (
                  <div style={{ maxHeight:400, overflowY:'auto' }}>
                    {nkResult.findings.map((f, i) => (
                      <div key={i} style={{ fontSize:11, fontFamily:'var(--font-mono)', color:'var(--text2)', padding:'4px 0', borderBottom:'1px solid var(--border)' }}>{f}</div>
                    ))}
                  </div>
                ) : (
                  <pre className="terminal-output" style={{ maxHeight:400 }}>{nkResult.raw}</pre>
                )}
              </div>
            )}
          </div>
        )}

        {/* ── Hydra ── */}
        {tab === 'hydra' && (
          <div style={{ maxWidth:700, paddingTop:16 }}>
            <div className="card" style={{ marginBottom:14 }}>
              <div className="card-header">hydra — credential brute-force</div>
              <div style={{ fontSize:11, color:'var(--text3)', marginBottom:14 }}>
                Testa credenziali su servizi di rete. Max 100 password per run.
              </div>
              <div className="grid-3" style={{ marginBottom:12 }}>
                <div>
                  <label className="label">Target IP / Host</label>
                  <input className="input" placeholder="10.0.0.1" value={hyTarget} onChange={e => setHyTarget(e.target.value)} />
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
                  <input className="input" type="number" placeholder="default" value={hyPort} onChange={e => setHyPort(e.target.value)} />
                </div>
              </div>
              <div style={{ marginBottom:12 }}>
                <label className="label">Username</label>
                <input className="input" placeholder="admin, root, user..." value={hyUser} onChange={e => setHyUser(e.target.value)} />
              </div>
              <div style={{ marginBottom:12 }}>
                <label className="label">Password list (una per riga, max 100)</label>
                <textarea className="input"
                  style={{ fontFamily:'var(--font-mono)', fontSize:11, minHeight:100, resize:'vertical' }}
                  placeholder={'password\n123456\nadmin\nroot'}
                  value={hyPasswords} onChange={e => setHyPasswords(e.target.value)} />
                <div style={{ fontSize:10, color:'var(--text3)', marginTop:3 }}>
                  {hyPasswords.split('\n').filter(l => l.trim()).length} password
                </div>
              </div>
              {hyRunning && <div><div className="scanning-bar" /><div style={{ fontSize:10, color:'var(--text3)', marginTop:4 }}>attacco in corso... (max 60s)</div></div>}
              {hyError && <div style={{ color:'var(--red)', fontSize:11, margin:'8px 0' }}>ERR: {hyError}</div>}
              <button className="btn btn-danger" disabled={hyRunning || !hyTarget.trim() || !hyUser.trim()}
                onClick={handleHydra} style={{ width:'100%', justifyContent:'center', marginTop:8 }}>
                {hyRunning ? <><div className="loader" style={{ width:11, height:11 }} /> attacco...</> : '[ avvia hydra ]'}
              </button>
            </div>
            {hyResult && (
              <div className="card">
                <div className="card-header">{hyResult.service.toUpperCase()} @ {hyResult.target} — {hyResult.tested} password testate</div>
                {hyResult.cracked.length > 0 ? (
                  <div>
                    <div style={{ color:'var(--red)', fontWeight:700, marginBottom:8, fontSize:12 }}>credenziali trovate ({hyResult.cracked.length}):</div>
                    {hyResult.cracked.map((c, i) => (
                      <div key={i} style={{ fontFamily:'var(--font-mono)', fontSize:12, color:'var(--accent)', background:'rgba(0,255,65,0.06)', padding:'5px 8px', marginBottom:3, border:'1px solid var(--accent3)' }}>{c}</div>
                    ))}
                  </div>
                ) : (
                  <div style={{ color:'var(--text3)', fontSize:12 }}>nessuna credenziale trovata.</div>
                )}
                {hyResult.raw && (
                  <details style={{ marginTop:10 }}>
                    <summary style={{ fontSize:10, color:'var(--text3)', cursor:'pointer' }}>output raw</summary>
                    <pre className="terminal-output" style={{ marginTop:6, maxHeight:200, fontSize:10 }}>{hyResult.raw}</pre>
                  </details>
                )}
              </div>
            )}
          </div>
        )}

        {/* ── WoL ── */}
        {tab === 'wol' && (
          <div style={{ maxWidth:700, paddingTop:16 }}>
            <div className="card">
              <div className="card-header">wake-on-lan</div>
              <div style={{ fontSize:11, color:'var(--text3)', marginBottom:14 }}>
                Invia magic packet WoL broadcast. L'host deve supportare WoL nel BIOS.
              </div>
              {hostsWithMac.length === 0 ? (
                <div style={{ color:'var(--text3)', fontSize:12 }}>Nessun host con MAC address. Esegui una discovery prima.</div>
              ) : (
                <table className="table">
                  <thead><tr><th>IP</th><th>MAC</th><th>Hostname</th><th>Azione</th></tr></thead>
                  <tbody>
                    {hostsWithMac.map(h => {
                      const st = wolStatus[h.id];
                      return (
                        <tr key={h.id}>
                          <td style={{ fontFamily:'var(--font-mono)', color:'var(--accent)' }}>{h.ip}</td>
                          <td style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'var(--text2)' }}>{h.mac}</td>
                          <td style={{ color:'var(--text2)', fontSize:11 }}>{h.hostname || '—'}</td>
                          <td>
                            <button className={`btn btn-sm ${st==='sent'?'btn-green':st==='error'?'btn-danger':'btn-ghost'}`}
                              disabled={st==='sending'} onClick={() => handleWol(h.id)}>
                              {st==='sending' ? '...' : st==='sent' ? 'inviato' : st==='error' ? 'errore' : '[ wol ]'}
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
