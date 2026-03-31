import React, { useState, useEffect, useRef } from 'react';
import { getInterfaces, captureTraffic, analyzePcap, scanServices } from '../api';
import { BarChart, Bar, XAxis, YAxis, Tooltip, Cell, ResponsiveContainer, PieChart, Pie, Legend } from 'recharts';

const PROTO_COLORS = {
  tcp:'#00d4ff', udp:'#9966ff', dns:'#00ff88', http:'#ffcc00',
  https:'#ff9944', tls:'#ff9944', icmp:'#ff4466', arp:'#4488ff',
  eth:'#7a92b8', ip:'#7a92b8',
};

function TrafficResult({ result, protoData, srcData }) {
  return (
    <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
      <div style={{ display:'grid', gridTemplateColumns:'repeat(4,1fr)', gap:10 }}>
        {[
          ['Pacchetti',   result.summary?.total_packets],
          ['Byte totali', result.summary?.total_bytes && (result.summary.total_bytes > 1024*1024
            ? `${(result.summary.total_bytes/1024/1024).toFixed(1)} MB`
            : result.summary.total_bytes > 1024
              ? `${(result.summary.total_bytes/1024).toFixed(1)} KB`
              : `${result.summary.total_bytes} B`)],
          ['Protocolli',  Object.keys(result.summary?.protocols || {}).length],
          ['Host distinti', Object.keys(result.summary?.top_sources || {}).length],
        ].map(([label, val]) => (
          <div key={label} className="card" style={{ textAlign:'center', padding:'12px 8px' }}>
            <div style={{ fontSize:20, fontWeight:800, color:'var(--accent)', fontFamily:'var(--font-mono)' }}>{val}</div>
            <div style={{ fontSize:11, color:'var(--text2)', marginTop:3 }}>{label}</div>
          </div>
        ))}
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-header">Protocolli</div>
          <ResponsiveContainer width="100%" height={150}>
            <PieChart>
              <Pie data={protoData} cx="50%" cy="50%" outerRadius={55} dataKey="value">
                {protoData.map((entry, i) => (
                  <Cell key={i} fill={PROTO_COLORS[entry.name] || '#7a92b8'} />
                ))}
              </Pie>
              <Tooltip contentStyle={{ background:'var(--bg3)', border:'1px solid var(--border2)', borderRadius:6 }} />
              <Legend formatter={v => <span style={{ color:'var(--text)', fontSize:11 }}>{v}</span>} />
            </PieChart>
          </ResponsiveContainer>
        </div>
        <div className="card">
          <div className="card-header">Top sorgenti</div>
          <ResponsiveContainer width="100%" height={150}>
            <BarChart data={srcData} margin={{ top:5, right:10, left:-15, bottom:5 }}>
              <XAxis dataKey="name" tick={{ fill:'var(--text3)', fontSize:9 }} />
              <YAxis tick={{ fill:'var(--text2)', fontSize:10 }} />
              <Tooltip contentStyle={{ background:'var(--bg3)', border:'1px solid var(--border2)', borderRadius:6 }} />
              <Bar dataKey="value" fill="var(--accent)" radius={[3,3,0,0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {(result.packets || []).length > 0 && (
        <div className="card">
          <div className="card-header">Pacchetti ({result.packets.length})</div>
          <div style={{ overflowX:'auto', maxHeight:300, overflowY:'auto' }}>
            <table className="table" style={{ fontSize:11 }}>
              <thead><tr><th>Tempo</th><th>Proto</th><th>Src</th><th>Dst</th><th>Bytes</th><th>Info</th></tr></thead>
              <tbody>
                {result.packets.slice(0, 200).map((p, i) => (
                  <tr key={i}>
                    <td style={{ fontFamily:'var(--font-mono)', color:'var(--text3)' }}>{parseFloat(p.time||0).toFixed(3)}</td>
                    <td><span style={{ color: PROTO_COLORS[p.proto] || 'var(--text2)', fontFamily:'var(--font-mono)', fontWeight:600 }}>{p.proto}</span></td>
                    <td style={{ fontFamily:'var(--font-mono)' }}>{p.src_ip}{p.src_port ? `:${p.src_port}` : ''}</td>
                    <td style={{ fontFamily:'var(--font-mono)' }}>{p.dst_ip}{p.dst_port ? `:${p.dst_port}` : ''}</td>
                    <td style={{ fontFamily:'var(--font-mono)', color:'var(--text3)' }}>{p.length}</td>
                    <td style={{ color:'var(--text2)', maxWidth:200, overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>{p.info}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

// ─── Live Feed WebSocket component ───────────────────────────
function LiveFeed({ ifaces }) {
  const [iface, setIface]       = useState('any');
  const [filter, setFilter]     = useState('');
  const [connected, setConnected] = useState(false);
  const [packets, setPackets]   = useState([]);
  const [paused, setPaused]     = useState(false);
  const [status, setStatus]     = useState('');
  const wsRef     = useRef(null);
  const listRef   = useRef(null);
  const pausedRef = useRef(false);
  const bufRef    = useRef([]);

  pausedRef.current = paused;

  const connect = () => {
    if (wsRef.current) disconnect();
    setPackets([]);
    bufRef.current = [];
    const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
    const params = new URLSearchParams({ interface: iface });
    if (filter.trim()) params.set('filter', filter.trim());
    const ws = new WebSocket(`${proto}://${window.location.host}/ws/traffic/stream?${params}`);
    wsRef.current = ws;

    ws.onopen  = () => setConnected(true);
    ws.onclose = () => { setConnected(false); setStatus('Disconnesso'); };
    ws.onerror = () => setStatus('Errore connessione WebSocket');

    ws.onmessage = (e) => {
      try {
        const msg = JSON.parse(e.data);
        if (msg.type === 'status') { setStatus(msg.msg); return; }
        if (msg.type === 'error')  { setStatus(`Errore: ${msg.msg}`); return; }
        if (msg.type === 'packet' && !pausedRef.current) {
          bufRef.current.push(msg.data);
        }
      } catch {}
    };
  };

  // Drain buffer every 250ms to avoid flooding React renders
  useEffect(() => {
    const interval = setInterval(() => {
      if (bufRef.current.length === 0) return;
      const newPkts = bufRef.current.splice(0, 50);
      setPackets(prev => {
        const next = [...prev, ...newPkts];
        return next.length > 500 ? next.slice(-500) : next;
      });
    }, 250);
    return () => clearInterval(interval);
  }, []);

  // Auto-scroll
  useEffect(() => {
    if (listRef.current && !paused) {
      listRef.current.scrollTop = listRef.current.scrollHeight;
    }
  }, [packets, paused]);

  const disconnect = () => {
    wsRef.current?.close();
    wsRef.current = null;
    setConnected(false);
  };

  useEffect(() => () => disconnect(), []);

  return (
    <div style={{ maxWidth:900 }}>
      <div className="card" style={{ marginBottom:12 }}>
        <div className="card-header">📺 Live Feed — Cattura in tempo reale</div>
        <div style={{ display:'flex', gap:10, alignItems:'flex-end', flexWrap:'wrap', marginBottom:10 }}>
          <div>
            <label className="label">Interfaccia</label>
            <select className="input" value={iface} onChange={e => setIface(e.target.value)} style={{ width:140 }}>
              <option value="any">any</option>
              {ifaces.map(i => <option key={i} value={i}>{i}</option>)}
            </select>
          </div>
          <div style={{ flex:1, minWidth:160 }}>
            <label className="label">Filtro BPF (opzionale)</label>
            <input className="input" placeholder="es: host 192.168.1.1 or tcp port 80" value={filter}
              onChange={e => setFilter(e.target.value)} />
          </div>
          <div style={{ display:'flex', gap:6 }}>
            {!connected
              ? <button className="btn btn-primary" onClick={connect}>▶ Avvia</button>
              : <button className="btn btn-danger"  onClick={disconnect}>■ Stop</button>}
            <button className="btn btn-ghost" onClick={() => setPaused(p => !p)}>
              {paused ? '▶ Riprendi' : '⏸ Pausa'}
            </button>
            <button className="btn btn-ghost" onClick={() => setPackets([])}>🗑 Pulisci</button>
          </div>
        </div>

        <div style={{ display:'flex', alignItems:'center', gap:10, fontSize:12 }}>
          <div style={{ width:7, height:7, borderRadius:'50%', background: connected ? 'var(--green)' : 'var(--text3)', boxShadow: connected ? '0 0 6px var(--green)' : '', flexShrink:0 }} />
          <span style={{ color: connected ? 'var(--green)' : 'var(--text3)' }}>
            {connected ? 'Connesso' : 'Disconnesso'}
          </span>
          {status && <span style={{ color:'var(--text2)', marginLeft:8 }}>{status}</span>}
          {packets.length > 0 && <span style={{ color:'var(--text3)', marginLeft:'auto' }}>{packets.length} pacchetti</span>}
        </div>
      </div>

      {packets.length > 0 && (
        <div className="card">
          <div ref={listRef} style={{ maxHeight:460, overflowY:'auto', fontSize:11 }}>
            <table className="table" style={{ fontSize:11 }}>
              <thead style={{ position:'sticky', top:0, background:'var(--bg2)', zIndex:1 }}>
                <tr>
                  <th>#</th>
                  <th>Proto</th>
                  <th>Src</th>
                  <th>Dst</th>
                  <th>Bytes</th>
                  <th>Info</th>
                </tr>
              </thead>
              <tbody>
                {packets.map((p, i) => (
                  <tr key={p.n || i}>
                    <td style={{ color:'var(--text3)', fontFamily:'var(--font-mono)' }}>{p.n}</td>
                    <td>
                      <span style={{ color: PROTO_COLORS[p.proto] || 'var(--text2)', fontFamily:'var(--font-mono)', fontWeight:700, fontSize:10 }}>
                        {p.proto}
                      </span>
                    </td>
                    <td style={{ fontFamily:'var(--font-mono)', color:'var(--text)', fontSize:10 }}>
                      {p.src}{p.sport ? `:${p.sport}` : ''}
                    </td>
                    <td style={{ fontFamily:'var(--font-mono)', color:'var(--text)', fontSize:10 }}>
                      {p.dst}{p.dport ? `:${p.dport}` : ''}
                    </td>
                    <td style={{ fontFamily:'var(--font-mono)', color:'var(--text3)', fontSize:10 }}>{p.len}</td>
                    <td style={{ color:'var(--text2)', maxWidth:200, overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>{p.info}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}


export default function TrafficPage({ hosts }) {
  const [tab, setTab]           = useState('capture');
  const [ifaces, setIfaces]     = useState([]);
  const [iface, setIface]       = useState('any');
  const [duration, setDuration] = useState(15);
  const [bpf, setBpf]           = useState('');
  const [capturing, setCapturing] = useState(false);
  const [result, setResult]     = useState(null);
  const [serviceIP, setServiceIP] = useState('');
  const [services, setServices]  = useState(null);
  const [svcLoading, setSvcLoading] = useState(false);

  useEffect(() => {
    getInterfaces().then(r => { setIfaces(r.interfaces || []); }).catch(() => {});
  }, []);

  const handleCapture = async () => {
    setCapturing(true); setResult(null);
    try {
      const r = await captureTraffic({ interface: iface, duration: parseInt(duration), filter: bpf || undefined });
      setResult(r);
    } catch (e) { alert('Errore: ' + (e.response?.data?.detail || e.message)); }
    finally { setCapturing(false); }
  };

  const handlePcap = async (e) => {
    const file = e.target.files?.[0]; if (!file) return;
    const form = new FormData(); form.append('file', file);
    setResult(null);
    try {
      const r = await analyzePcap(form); setResult(r);
    } catch(e) { alert('Errore analisi pcap: ' + (e.response?.data?.detail || e.message)); }
  };

  const handleServiceScan = async () => {
    if (!serviceIP) return;
    setSvcLoading(true); setServices(null);
    try { setServices(await scanServices(serviceIP)); }
    catch(e) { alert('Errore: ' + (e.response?.data?.detail || e.message)); }
    finally { setSvcLoading(false); }
  };

  const protoData  = result ? Object.entries(result.summary?.protocols || {}).map(([k,v])=>({name:k,value:v})) : [];
  const srcData    = result ? Object.entries(result.summary?.top_sources || {}).slice(0,8).map(([k,v])=>({name:k,value:v})) : [];

  return (
    <div className="page" style={{ overflowY:'auto' }}>
      <div style={{ padding:'10px 16px', borderBottom:'1px solid var(--border)', background:'var(--bg2)', flexShrink:0, display:'flex', alignItems:'center', gap:10 }}>
        <span style={{ fontWeight:600, color:'var(--text2)', fontSize:13 }}>📡 Analisi Traffico</span>
      </div>

      <div style={{ padding:20 }}>
        <div className="tabs">
          {['capture','live','pcap','services'].map(t => (
            <div key={t} className={`tab ${tab===t?'active':''}`} onClick={() => setTab(t)}>
              {t === 'capture' ? '📡 Cattura Live' : t === 'live' ? '📺 Live Feed' : t === 'pcap' ? '📂 Analizza PCAP' : '🔎 Servizi'}
            </div>
          ))}
        </div>

        {tab === 'live' && <LiveFeed ifaces={ifaces} />}

        {tab === 'capture' && (
          <div style={{ maxWidth:700 }}>
            <div className="card" style={{ marginBottom:16 }}>
              <div className="card-header">⚙ Configurazione cattura</div>
              <div className="grid-3" style={{ marginBottom:12 }}>
                <div>
                  <label className="label">Interfaccia</label>
                  <select className="input" value={iface} onChange={e => setIface(e.target.value)}>
                    <option value="any">any (tutte)</option>
                    {ifaces.map(i => <option key={i} value={i}>{i}</option>)}
                  </select>
                </div>
                <div>
                  <label className="label">Durata (sec)</label>
                  <input className="input" type="number" min={5} max={120} value={duration}
                    onChange={e => setDuration(e.target.value)} />
                </div>
                <div>
                  <label className="label">Filtro BPF</label>
                  <input className="input" placeholder="es: host 192.168.1.1" value={bpf}
                    onChange={e => setBpf(e.target.value)} />
                </div>
              </div>
              {capturing && <div className="scanning-bar" style={{ marginBottom:10, borderRadius:2 }} />}
              <button className="btn btn-primary" disabled={capturing} onClick={handleCapture} style={{ width:'100%', justifyContent:'center' }}>
                {capturing ? <><div className="loader" style={{ width:12, height:12, borderWidth:2 }} /> Cattura in corso ({duration}s)...</> : '▶ Avvia cattura'}
              </button>
            </div>
            {result && <TrafficResult result={result} protoData={protoData} srcData={srcData} />}
          </div>
        )}

        {tab === 'pcap' && (
          <div style={{ maxWidth:700 }}>
            <div className="card" style={{ marginBottom:16 }}>
              <div className="card-header">📂 Analisi file PCAP</div>
              <label className="label">Seleziona file .pcap / .pcapng</label>
              <input type="file" accept=".pcap,.pcapng,.cap" onChange={handlePcap}
                style={{ color:'var(--text2)', fontSize:13, marginBottom:12 }} />
            </div>
            {result && <TrafficResult result={result} protoData={protoData} srcData={srcData} />}
          </div>
        )}

        {tab === 'services' && (
          <div style={{ maxWidth:700 }}>
            <div className="card" style={{ marginBottom:16 }}>
              <div className="card-header">🔎 Rilevamento servizi</div>
              <div style={{ display:'flex', gap:10, marginBottom:12 }}>
                <div style={{ flex:1 }}>
                  <label className="label">IP host</label>
                  <input className="input" placeholder="192.168.1.1" value={serviceIP}
                    onChange={e => setServiceIP(e.target.value)} />
                </div>
                <div style={{ display:'flex', alignItems:'flex-end' }}>
                  <button className="btn btn-primary" disabled={svcLoading || !serviceIP} onClick={handleServiceScan}>
                    {svcLoading ? <><div className="loader" style={{ width:12, height:12, borderWidth:2 }} /> Scansione...</> : '▶ Analizza'}
                  </button>
                </div>
              </div>
            </div>
            {services && (
              <div className="card">
                <div className="card-header">Servizi su {services.ip}</div>
                <table className="table">
                  <thead><tr><th>Porta</th><th>Proto</th><th>Servizio</th><th>Prodotto</th><th>Versione</th></tr></thead>
                  <tbody>
                    {services.services.map((s, i) => (
                      <tr key={i}>
                        <td className="port-pill" style={{ display:'inline-flex', margin:'4px 0' }}>{s.port}</td>
                        <td style={{ fontFamily:'var(--font-mono)', fontSize:11 }}>{s.proto}</td>
                        <td style={{ color:'var(--accent)', fontSize:12 }}>{s.service}</td>
                        <td style={{ fontSize:12 }}>{s.product}</td>
                        <td style={{ fontFamily:'var(--font-mono)', fontSize:11, color:'var(--text2)' }}>{s.version}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
