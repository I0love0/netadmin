import React, { useState, useEffect, useCallback } from 'react';
import { listUsers, createUser, updateUser, deleteUser } from '../api';

const ROLES = ['viewer', 'operator', 'admin', 'redteam'];
const ROLE_COLORS = { viewer:'var(--text2)', operator:'var(--cyan)', admin:'var(--accent)', redteam:'var(--red)' };

export default function UsersPage() {
  const [users, setUsers]     = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError]     = useState('');
  const [form, setForm]       = useState({ username:'', cert_cn:'', role:'viewer' });
  const [editId, setEditId]   = useState(null);
  const [editRole, setEditRole] = useState('');

  const load = useCallback(async () => {
    setLoading(true); setError('');
    try { setUsers(await listUsers()); }
    catch { setError('Accesso negato o errore di rete'); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => { load(); }, [load]);

  const handleCreate = async (e) => {
    e.preventDefault(); setError('');
    try {
      await createUser(form);
      setForm({ username:'', cert_cn:'', role:'viewer' });
      load();
    } catch (err) {
      setError(err.response?.data?.detail || 'Errore creazione utente');
    }
  };

  const handleUpdateRole = async (id) => {
    try { await updateUser(id, { role: editRole }); setEditId(null); load(); }
    catch (err) { setError(err.response?.data?.detail || 'Errore aggiornamento'); }
  };

  const handleToggleActive = async (u) => {
    try { await updateUser(u.id, { active: u.active ? 0 : 1 }); load(); }
    catch (err) { setError(err.response?.data?.detail || 'Errore'); }
  };

  const handleDelete = async (id) => {
    if (!window.confirm('Eliminare utente?')) return;
    try { await deleteUser(id); load(); }
    catch (err) { setError(err.response?.data?.detail || 'Errore eliminazione'); }
  };

  return (
    <div style={{ padding:24, maxWidth:900 }}>
      <h2 style={{ fontFamily:'var(--font-mono)', color:'var(--accent)', marginBottom:4, fontSize:16 }}>
        GESTIONE UTENTI
      </h2>
      <p style={{ color:'var(--text3)', fontSize:12, marginBottom:20 }}>
        Assegna certificati mTLS a ruoli di accesso (viewer / operator / admin / redteam)
      </p>

      {error && (
        <div className="card" style={{ borderColor:'var(--red)', color:'var(--red)', marginBottom:16, padding:'10px 14px', fontSize:12 }}>
          {error}
        </div>
      )}

      {/* Create form */}
      <div className="card" style={{ marginBottom:20, padding:16 }}>
        <div style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'var(--text3)', marginBottom:12 }}>
          AGGIUNGI UTENTE
        </div>
        <form onSubmit={handleCreate} style={{ display:'flex', gap:10, flexWrap:'wrap', alignItems:'flex-end' }}>
          <div>
            <div style={{ fontSize:11, color:'var(--text3)', marginBottom:4 }}>Username</div>
            <input className="input" value={form.username} onChange={e=>setForm({...form,username:e.target.value})}
              placeholder="poldo" required style={{ width:140 }} />
          </div>
          <div>
            <div style={{ fontSize:11, color:'var(--text3)', marginBottom:4 }}>CN certificato</div>
            <input className="input" value={form.cert_cn} onChange={e=>setForm({...form,cert_cn:e.target.value})}
              placeholder="poldo" required style={{ width:140 }} />
          </div>
          <div>
            <div style={{ fontSize:11, color:'var(--text3)', marginBottom:4 }}>Ruolo</div>
            <select className="input" value={form.role} onChange={e=>setForm({...form,role:e.target.value})} style={{ width:120 }}>
              {ROLES.map(r => <option key={r} value={r}>{r}</option>)}
            </select>
          </div>
          <button type="submit" className="btn btn-primary">+ Aggiungi</button>
        </form>
      </div>

      {/* Users table */}
      <div className="card" style={{ padding:0, overflow:'hidden' }}>
        <table style={{ width:'100%', borderCollapse:'collapse', fontSize:12, fontFamily:'var(--font-mono)' }}>
          <thead>
            <tr style={{ borderBottom:'1px solid var(--accent3)', color:'var(--text3)', textTransform:'uppercase', fontSize:10 }}>
              {['ID','Username','Cert CN','Ruolo','Attivo','Creato','Azioni'].map(h => (
                <th key={h} style={{ padding:'10px 14px', textAlign:'left' }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {loading && (
              <tr><td colSpan={7} style={{ padding:16, color:'var(--text3)', textAlign:'center' }}>
                <div className="loader" style={{ display:'inline-block' }} />
              </td></tr>
            )}
            {users.map(u => (
              <tr key={u.id} style={{ borderBottom:'1px solid var(--bg4)' }}>
                <td style={{ padding:'10px 14px', color:'var(--text3)' }}>{u.id}</td>
                <td style={{ padding:'10px 14px', color:'var(--text)' }}>{u.username}</td>
                <td style={{ padding:'10px 14px', color:'var(--cyan)' }}>{u.cert_cn}</td>
                <td style={{ padding:'10px 14px' }}>
                  {editId === u.id ? (
                    <span style={{ display:'flex', gap:6 }}>
                      <select className="input" value={editRole} onChange={e=>setEditRole(e.target.value)}
                        style={{ fontSize:11, padding:'2px 6px' }}>
                        {ROLES.map(r => <option key={r} value={r}>{r}</option>)}
                      </select>
                      <button className="btn btn-primary btn-sm" onClick={()=>handleUpdateRole(u.id)}>✓</button>
                      <button className="btn btn-sm" onClick={()=>setEditId(null)}>✕</button>
                    </span>
                  ) : (
                    <span style={{ color: ROLE_COLORS[u.role] || 'var(--text)' }}>{u.role}</span>
                  )}
                </td>
                <td style={{ padding:'10px 14px' }}>
                  <span style={{ color: u.active ? 'var(--accent)' : 'var(--text3)' }}>
                    {u.active ? 'SI' : 'NO'}
                  </span>
                </td>
                <td style={{ padding:'10px 14px', color:'var(--text3)' }}>{u.created?.slice(0,10)}</td>
                <td style={{ padding:'10px 14px' }}>
                  <span style={{ display:'flex', gap:6 }}>
                    <button className="btn btn-sm" onClick={()=>{ setEditId(u.id); setEditRole(u.role); }}>
                      Ruolo
                    </button>
                    <button className="btn btn-sm" onClick={()=>handleToggleActive(u)}
                      style={{ color: u.active ? 'var(--amber)' : 'var(--accent)' }}>
                      {u.active ? 'Blocca' : 'Sblocca'}
                    </button>
                    <button className="btn btn-sm" onClick={()=>handleDelete(u.id)}
                      style={{ color:'var(--red)' }}>
                      Del
                    </button>
                  </span>
                </td>
              </tr>
            ))}
            {!loading && users.length === 0 && (
              <tr><td colSpan={7} style={{ padding:16, color:'var(--text3)', textAlign:'center' }}>
                Nessun utente registrato
              </td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
