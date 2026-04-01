import React, { useState, useEffect, useCallback } from 'react';
import { getAuditLog } from '../api';

const METHOD_COLORS = { GET:'var(--cyan)', POST:'var(--accent)', PUT:'var(--amber)', DELETE:'var(--red)', PATCH:'var(--amber)' };

export default function AuditPage() {
  const [events, setEvents]   = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError]     = useState('');
  const [page, setPage]       = useState(1);
  const [filter, setFilter]   = useState({ cn:'', method:'', path:'' });

  const load = useCallback(async () => {
    setLoading(true); setError('');
    try {
      const data = await getAuditLog({ page, limit:50, ...filter });
      setEvents(Array.isArray(data) ? data : (data.events || []));
    } catch {
      setError('Accesso negato o errore di rete');
    } finally {
      setLoading(false);
    }
  }, [page, filter]);

  useEffect(() => { load(); }, [load]);

  return (
    <div style={{ padding:24 }}>
      <h2 style={{ fontFamily:'var(--font-mono)', color:'var(--accent)', marginBottom:4, fontSize:16 }}>
        AUDIT LOG
      </h2>
      <p style={{ color:'var(--text3)', fontSize:12, marginBottom:16 }}>
        Registro di tutte le operazioni effettuate sul sistema
      </p>

      {/* Filters */}
      <div style={{ display:'flex', gap:10, marginBottom:16, flexWrap:'wrap' }}>
        <input className="input" placeholder="Filtra CN..." value={filter.cn}
          onChange={e=>setFilter({...filter,cn:e.target.value})}
          style={{ width:140, fontSize:11 }} />
        <select className="input" value={filter.method} onChange={e=>setFilter({...filter,method:e.target.value})}
          style={{ width:100, fontSize:11 }}>
          <option value="">Metodo</option>
          {['GET','POST','PUT','DELETE','PATCH'].map(m=><option key={m} value={m}>{m}</option>)}
        </select>
        <input className="input" placeholder="Filtra path..." value={filter.path}
          onChange={e=>setFilter({...filter,path:e.target.value})}
          style={{ width:180, fontSize:11 }} />
        <button className="btn btn-primary" onClick={()=>{setPage(1);load();}}>Cerca</button>
        <button className="btn" onClick={()=>{setFilter({cn:'',method:'',path:''});setPage(1);}}>Reset</button>
      </div>

      {error && (
        <div className="card" style={{ borderColor:'var(--red)', color:'var(--red)', marginBottom:16, padding:'10px 14px', fontSize:12 }}>
          {error}
        </div>
      )}

      <div className="card" style={{ padding:0, overflow:'hidden' }}>
        <table style={{ width:'100%', borderCollapse:'collapse', fontSize:11, fontFamily:'var(--font-mono)' }}>
          <thead>
            <tr style={{ borderBottom:'1px solid var(--accent3)', color:'var(--text3)', textTransform:'uppercase', fontSize:10 }}>
              {['Timestamp','CN','Ruolo','Metodo','Path','IP','Status','ms'].map(h=>(
                <th key={h} style={{ padding:'8px 12px', textAlign:'left', whiteSpace:'nowrap' }}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {loading && (
              <tr><td colSpan={8} style={{ padding:16, color:'var(--text3)', textAlign:'center' }}>
                <div className="loader" style={{ display:'inline-block' }} />
              </td></tr>
            )}
            {events.map((e,i) => (
              <tr key={i} style={{ borderBottom:'1px solid var(--bg4)' }}>
                <td style={{ padding:'7px 12px', color:'var(--text3)', whiteSpace:'nowrap' }}>
                  {e.timestamp?.slice(0,19)}
                </td>
                <td style={{ padding:'7px 12px', color:'var(--cyan)' }}>{e.cert_cn}</td>
                <td style={{ padding:'7px 12px', color:'var(--text2)' }}>{e.role}</td>
                <td style={{ padding:'7px 12px', color: METHOD_COLORS[e.method] || 'var(--text)' }}>
                  {e.method}
                </td>
                <td style={{ padding:'7px 12px', color:'var(--text)', maxWidth:240, overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>
                  {e.path}
                </td>
                <td style={{ padding:'7px 12px', color:'var(--text3)' }}>{e.ip_src}</td>
                <td style={{ padding:'7px 12px', color: e.status_code < 400 ? 'var(--accent)' : 'var(--red)' }}>
                  {e.status_code}
                </td>
                <td style={{ padding:'7px 12px', color:'var(--text3)' }}>{e.duration_ms}</td>
              </tr>
            ))}
            {!loading && events.length === 0 && (
              <tr><td colSpan={8} style={{ padding:16, color:'var(--text3)', textAlign:'center' }}>
                Nessun evento
              </td></tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      <div style={{ display:'flex', gap:10, marginTop:12, justifyContent:'center' }}>
        <button className="btn btn-sm" disabled={page===1} onClick={()=>setPage(p=>p-1)}>← Prec</button>
        <span style={{ fontFamily:'var(--font-mono)', fontSize:12, color:'var(--text3)', lineHeight:'28px' }}>
          Pagina {page}
        </span>
        <button className="btn btn-sm" disabled={events.length < 50} onClick={()=>setPage(p=>p+1)}>Succ →</button>
      </div>
    </div>
  );
}
