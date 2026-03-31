import React, { useState } from 'react';
import { createSubnet, deleteSubnet, updateSubnet, discoverSubnet } from '../api';

const COLORS = ['#00d4ff','#00ff88','#ff9944','#9966ff','#ff4466','#ffcc00','#4488ff','#ff88aa'];

export default function SubnetsPage({ subnets, onReload }) {
  const [form, setForm]       = useState({ cidr:'', label:'', color:'#00d4ff' });
  const [editing, setEditing] = useState(null);
  const [scanning, setScanning] = useState(null);
  const [msg, setMsg]         = useState(null);

  const handleAdd = async () => {
    if (!form.cidr.trim()) return;
    try {
      const created = await createSubnet({ cidr: form.cidr.trim(), label: form.label || form.cidr, color: form.color });
      setMsg({ type:'ok', text:`Subnet ${form.cidr} aggiunta` });
      setForm({ cidr:'', label:'', color:'#00d4ff' });
      await onReload();
    } catch(e) {
      setMsg({ type:'err', text:'Errore: ' + (e.response?.data?.detail || e.message) });
    }
  };

  const handleDelete = async (id, cidr) => {
    if (!window.confirm(`Eliminare la subnet ${cidr}? Gli host associati rimarranno nel database.`)) return;
    await deleteSubnet(id);
    await onReload();
  };

  const handleDiscover = async (s) => {
    setScanning(s.id);
    try {
      await discoverSubnet({ subnet_id: s.id, cidr: s.cidr });
      setMsg({ type:'ok', text:`Discovery avviata su ${s.cidr} — i risultati appariranno in pochi secondi` });
      setTimeout(() => onReload(), 4000);
    } catch(e) {
      setMsg({ type:'err', text:'Errore discovery: ' + (e.response?.data?.detail || e.message) });
    }
    setScanning(null);
  };

  const handleSaveEdit = async () => {
    if (!editing) return;
    await updateSubnet(editing.id, { cidr: editing.cidr, label: editing.label, color: editing.color });
    setEditing(null);
    await onReload();
  };

  return (
    <div className="page" style={{ overflowY:'auto' }}>
      <div style={{ padding:'10px 16px', borderBottom:'1px solid var(--border)', background:'var(--bg2)', flexShrink:0 }}>
        <span style={{ fontWeight:600, color:'var(--text2)', fontSize:13 }}>🌐 Gestione Subnet</span>
      </div>

      <div style={{ padding:20, maxWidth:800 }}>
        {msg && (
          <div style={{
            padding:'10px 14px', borderRadius:6, marginBottom:16, fontSize:13,
            background: msg.type==='ok' ? 'rgba(0,255,136,0.08)' : 'rgba(255,68,102,0.08)',
            border: `1px solid ${msg.type==='ok'?'var(--green)':'var(--red)'}`,
            color: msg.type==='ok' ? 'var(--green)' : 'var(--red)',
            display:'flex', justifyContent:'space-between',
          }}>
            {msg.text}
            <button onClick={() => setMsg(null)} style={{ background:'none', border:'none', color:'inherit', cursor:'pointer' }}>✕</button>
          </div>
        )}

        {/* Aggiungi */}
        <div className="card" style={{ marginBottom:20 }}>
          <div className="card-header">➕ Aggiungi subnet</div>
          <div style={{ display:'flex', gap:10, alignItems:'flex-end' }}>
            <div style={{ flex:2 }}>
              <label className="label">CIDR</label>
              <input className="input" placeholder="10.0.0.0/24" value={form.cidr}
                onChange={e => setForm(p=>({...p, cidr:e.target.value}))} />
            </div>
            <div style={{ flex:2 }}>
              <label className="label">Label</label>
              <input className="input" placeholder="Server Farm" value={form.label}
                onChange={e => setForm(p=>({...p, label:e.target.value}))} />
            </div>
            <div>
              <label className="label">Colore</label>
              <div style={{ display:'flex', gap:5, padding:'9px 0' }}>
                {COLORS.map(c => (
                  <div key={c} onClick={() => setForm(p=>({...p, color:c}))} style={{
                    width:18, height:18, borderRadius:'50%', background:c, cursor:'pointer',
                    border: form.color===c?'2px solid white':'2px solid transparent',
                    flexShrink:0
                  }} />
                ))}
              </div>
            </div>
            <button className="btn btn-primary" onClick={handleAdd} disabled={!form.cidr.trim()}>Aggiungi</button>
          </div>
        </div>

        {/* Lista subnet */}
        <div className="card">
          <div className="card-header">Subnet configurate ({subnets.length})</div>
          {subnets.length === 0 ? (
            <div style={{ color:'var(--text3)', fontSize:12 }}>Nessuna subnet configurata</div>
          ) : (
            <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
              {subnets.map(s => (
                <div key={s.id}>
                  {editing?.id === s.id ? (
                    <div style={{ display:'flex', gap:10, alignItems:'flex-end', padding:'10px 14px', background:'var(--bg3)', borderRadius:6, border:'1px solid var(--accent)' }}>
                      <input className="input" value={editing.cidr} onChange={e => setEditing(p=>({...p, cidr:e.target.value}))} style={{ flex:1 }} />
                      <input className="input" value={editing.label} onChange={e => setEditing(p=>({...p, label:e.target.value}))} style={{ flex:1 }} />
                      <div style={{ display:'flex', gap:4 }}>
                        {COLORS.map(c => (
                          <div key={c} onClick={() => setEditing(p=>({...p, color:c}))} style={{
                            width:16, height:16, borderRadius:'50%', background:c, cursor:'pointer',
                            border: editing.color===c?'2px solid white':'2px solid transparent',
                          }} />
                        ))}
                      </div>
                      <button className="btn btn-primary btn-sm" onClick={handleSaveEdit}>Salva</button>
                      <button className="btn btn-ghost btn-sm" onClick={() => setEditing(null)}>✕</button>
                    </div>
                  ) : (
                    <div style={{ display:'flex', alignItems:'center', gap:12, padding:'12px 14px', background:'var(--bg3)', borderRadius:6, border:'1px solid var(--border)' }}>
                      <div style={{ width:12, height:12, borderRadius:'50%', background:s.color, flexShrink:0, boxShadow:`0 0 6px ${s.color}` }} />
                      <div style={{ fontFamily:'var(--font-mono)', fontWeight:700, color:'var(--accent)', minWidth:150 }}>{s.cidr}</div>
                      <div style={{ color:'var(--text2)', flex:1 }}>{s.label}</div>
                      <div style={{ fontSize:11, color:'var(--text3)', fontFamily:'var(--font-mono)' }}>
                        aggiunto {new Date(s.created).toLocaleDateString('it')}
                      </div>
                      <div style={{ display:'flex', gap:6 }}>
                        <button className="btn btn-ghost btn-sm" style={{ borderColor:s.color, color:s.color }}
                          disabled={scanning===s.id} onClick={() => handleDiscover(s)}>
                          {scanning===s.id ? <div className="loader" style={{ width:10, height:10, borderWidth:1 }} /> : '⟳'} Discovery
                        </button>
                        <button className="btn btn-ghost btn-sm" onClick={() => setEditing({...s})}>✎ Modifica</button>
                        <button className="btn btn-danger btn-sm" onClick={() => handleDelete(s.id, s.cidr)}>✕</button>
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
