import React, { useState, useEffect } from 'react';
import { getUsers, generateCert, revokeCert, downloadCA } from '../api';

export default function CertsPage() {
  const [users, setUsers]   = useState([]);
  const [form, setForm]     = useState({ username:'', role:'user' });
  const [loading, setLoading] = useState(false);
  const [msg, setMsg]       = useState(null);

  const load = async () => {
    try { setUsers(await getUsers()); } catch {}
  };

  useEffect(() => { load(); }, []);

  const handleGenerate = async () => {
    if (!form.username.trim()) return;
    setLoading(true); setMsg(null);
    try {
      const resp = await generateCert({ username: form.username.trim(), role: form.role });
      // Trigger download automatico
      const url  = URL.createObjectURL(new Blob([resp.data], { type:'application/x-pkcs12' }));
      const a    = document.createElement('a');
      a.href     = url;
      a.download = `${form.username}-netadmin.p12`;
      a.click();
      URL.revokeObjectURL(url);
      setMsg({ type:'ok', text:`Certificato per "${form.username}" generato e scaricato. Password: netadmin` });
      setForm({ username:'', role:'user' });
      await load();
    } catch(e) {
      setMsg({ type:'err', text: 'Errore: ' + (e.response?.data?.detail || e.message) });
    }
    setLoading(false);
  };

  const handleRevoke = async (username) => {
    if (!window.confirm(`Revocare il certificato di "${username}"? L'utente perderà immediatamente l'accesso.`)) return;
    try {
      await revokeCert(username);
      setMsg({ type:'ok', text:`Certificato di "${username}" revocato.` });
      await load();
    } catch(e) {
      setMsg({ type:'err', text:'Errore revoca: ' + (e.response?.data?.detail || e.message) });
    }
  };

  return (
    <div className="page" style={{ overflowY:'auto' }}>
      <div style={{ padding:'10px 16px', borderBottom:'1px solid var(--border)', background:'var(--bg2)', flexShrink:0, display:'flex', alignItems:'center', gap:10 }}>
        <span style={{ fontWeight:600, color:'var(--text2)', fontSize:13 }}>🔐 Gestione Accessi & Certificati</span>
      </div>

      <div style={{ padding:20, maxWidth:800 }}>

        {msg && (
          <div style={{
            padding:'10px 14px', borderRadius:6, marginBottom:16, fontSize:13,
            background: msg.type==='ok' ? 'rgba(0,255,136,0.08)' : 'rgba(255,68,102,0.08)',
            border: `1px solid ${msg.type==='ok'?'var(--green)':'var(--red)'}`,
            color: msg.type==='ok' ? 'var(--green)' : 'var(--red)',
            display:'flex', justifyContent:'space-between', alignItems:'center',
          }}>
            {msg.text}
            <button onClick={() => setMsg(null)} style={{ background:'none', border:'none', color:'inherit', cursor:'pointer' }}>✕</button>
          </div>
        )}

        {/* Genera certificato */}
        <div className="card" style={{ marginBottom:20 }}>
          <div className="card-header">➕ Nuovo utente / certificato</div>
          <div style={{ display:'flex', gap:10, marginBottom:14 }}>
            <div style={{ flex:2 }}>
              <label className="label">Username</label>
              <input className="input" placeholder="mario.rossi" value={form.username}
                onChange={e => setForm(p=>({...p, username:e.target.value}))} />
            </div>
            <div style={{ flex:1 }}>
              <label className="label">Ruolo</label>
              <select className="input" value={form.role} onChange={e => setForm(p=>({...p, role:e.target.value}))}>
                <option value="admin">Admin</option>
                <option value="user">User (sola lettura)</option>
                <option value="readonly">Readonly</option>
              </select>
            </div>
          </div>
          <div style={{ background:'var(--bg3)', border:'1px solid var(--border)', borderRadius:6, padding:'10px 14px', marginBottom:14, fontSize:12, color:'var(--text2)' }}>
            <strong style={{ color:'var(--text)' }}>Come funziona:</strong> verrà generato un file <code style={{ color:'var(--accent)' }}>.p12</code> che l'utente installa nel proprio browser.
            Una volta installato, solo i browser con quel certificato potranno accedere a NetAdmin. La password del .p12 è <code style={{ color:'var(--yellow)' }}>netadmin</code> — cambiala dopo l'installazione.
          </div>
          <button className="btn btn-primary" disabled={loading || !form.username.trim()} onClick={handleGenerate}>
            {loading ? <><div className="loader" style={{ width:12, height:12, borderWidth:2 }} /> Generazione...</> : '🔑 Genera & Scarica certificato'}
          </button>
        </div>

        {/* CA pubblica */}
        <div className="card" style={{ marginBottom:20 }}>
          <div className="card-header">🏛 CA Pubblica</div>
          <div style={{ fontSize:12, color:'var(--text2)', marginBottom:12, lineHeight:1.7 }}>
            Per far riconoscere i certificati al browser, ogni PC del reparto deve installare la <strong style={{ color:'var(--text)' }}>CA pubblica</strong>.
            Scaricala e aggiungila alle CA fidate del browser/OS.
          </div>
          <a href={downloadCA()} className="btn btn-ghost" download="netadmin-ca.crt">
            ⬇ Scarica CA (netadmin-ca.crt)
          </a>
          <div style={{ marginTop:12, background:'var(--bg3)', borderRadius:6, padding:'10px 14px', fontSize:11, color:'var(--text3)', fontFamily:'var(--font-mono)' }}>
            <div style={{ color:'var(--text2)', marginBottom:4, fontFamily:'var(--font-ui)', fontWeight:600 }}>Installazione rapida:</div>
            <div>Chrome/Edge: Impostazioni → Privacy → Certificati → Autorità → Importa</div>
            <div>Firefox: Impostazioni → Privacy → Certificati → Visualizza → Importa</div>
            <div>Debian/Ubuntu: <code style={{ color:'var(--accent)' }}>sudo cp netadmin-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates</code></div>
          </div>
        </div>

        {/* Lista utenti */}
        <div className="card">
          <div className="card-header">👥 Utenti registrati ({users.length})</div>
          {users.length === 0 ? (
            <div style={{ color:'var(--text3)', fontSize:12, padding:'8px 0' }}>Nessun utente registrato</div>
          ) : (
            <table className="table">
              <thead>
                <tr><th>Username</th><th>Ruolo</th><th>Stato</th><th>Creato</th><th>Azioni</th></tr>
              </thead>
              <tbody>
                {users.map(u => (
                  <tr key={u.id}>
                    <td style={{ fontFamily:'var(--font-mono)', fontWeight:600 }}>{u.username}</td>
                    <td>
                      <span className={`badge ${u.role==='admin'?'badge-critical':u.role==='user'?'badge-info':'badge-low'}`}>
                        {u.role}
                      </span>
                    </td>
                    <td>
                      <span className={`badge ${u.active?'badge-low':'badge-medium'}`}>
                        {u.active ? '✓ attivo' : '✗ revocato'}
                      </span>
                    </td>
                    <td style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'var(--text3)' }}>
                      {new Date(u.created).toLocaleDateString('it')}
                    </td>
                    <td>
                      <div style={{ display:'flex', gap:6 }}>
                        <a href={`/api/certs/download/${u.username}`} className="btn btn-ghost btn-sm" download>⬇ .p12</a>
                        {u.active && (
                          <button className="btn btn-danger btn-sm" onClick={() => handleRevoke(u.username)}>Revoca</button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

      </div>
    </div>
  );
}
