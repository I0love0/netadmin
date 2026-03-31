import React, { useState, useEffect } from 'react';
import { getNetworkOverview } from '../api';
import {
  PieChart, Pie, Cell, Tooltip, ResponsiveContainer,
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Legend,
} from 'recharts';

const GRADE_COLORS = { A:'#00ff88', B:'#00d4ff', C:'#ffcc00', D:'#ff9944', F:'#ff4466' };
const SEV_COLORS   = { CRITICAL:'#ff4466', HIGH:'#ff9944', MEDIUM:'#ffcc00', LOW:'#00ff88', INFO:'#00d4ff' };

function KpiCard({ label, value, sub, color }) {
  return (
    <div className="card" style={{ textAlign:'center', padding:'20px 16px' }}>
      <div style={{ fontSize:32, fontWeight:800, color: color || 'var(--accent)', fontFamily:'var(--font-mono)' }}>
        {value ?? '—'}
      </div>
      <div style={{ fontSize:13, fontWeight:600, color:'var(--text)', marginTop:4 }}>{label}</div>
      {sub && <div style={{ fontSize:11, color:'var(--text3)', marginTop:2 }}>{sub}</div>}
    </div>
  );
}

function RiskBadge({ grade, score }) {
  const color = GRADE_COLORS[grade] || 'var(--text3)';
  return (
    <span style={{
      display:'inline-flex', alignItems:'center', gap:5,
      background:`${color}22`, border:`1px solid ${color}55`,
      borderRadius:4, padding:'2px 8px',
      fontFamily:'var(--font-mono)', fontSize:12, fontWeight:700, color,
    }}>
      {grade} · {score}
    </span>
  );
}

export default function DashboardPage({ hosts, subnets }) {
  const [data, setData]     = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]   = useState(null);

  useEffect(() => {
    setLoading(true);
    getNetworkOverview()
      .then(d => { setData(d); setLoading(false); })
      .catch(e => { setError(e.message); setLoading(false); });
  }, [hosts]);

  if (loading) return (
    <div className="page" style={{ display:'flex', alignItems:'center', justifyContent:'center', gap:10 }}>
      <div className="loader" /> <span style={{ color:'var(--text2)' }}>Caricamento dashboard...</span>
    </div>
  );

  if (error) return (
    <div className="page" style={{ padding:24 }}>
      <div style={{ color:'var(--red)' }}>Errore: {error}</div>
    </div>
  );

  if (!data) return null;

  // Charts data
  const statusData = [
    { name:'Online',  value: data.hosts_up,   color:'#00ff88' },
    { name:'Offline', value: data.hosts_down,  color:'#ff4466' },
  ].filter(d => d.value > 0);

  const vulnData = Object.entries(data.vuln_by_severity || {}).map(([k, v]) => ({
    name: k, value: v, fill: SEV_COLORS[k] || '#7a92b8',
  }));

  const servicesData = (data.top_services || []).slice(0, 8).map(([name, cnt]) => ({
    name, count: cnt,
  }));

  const topRisky = (data.hosts_with_risk || []).slice(0, 8);

  return (
    <div className="page" style={{ overflowY:'auto' }}>
      {/* Header */}
      <div style={{ padding:'10px 20px', borderBottom:'1px solid var(--border)', background:'var(--bg2)', flexShrink:0 }}>
        <span style={{ fontWeight:600, color:'var(--text2)', fontSize:13 }}>📊 Dashboard</span>
      </div>

      <div style={{ padding:20, display:'flex', flexDirection:'column', gap:20 }}>

        {/* KPI Cards */}
        <div style={{ display:'grid', gridTemplateColumns:'repeat(4, 1fr)', gap:12 }}>
          <KpiCard label="Host totali"    value={data.total_hosts}  sub={`${data.hosts_up} online`}    color="var(--accent)" />
          <KpiCard label="Subnet"         value={data.total_subnets}                                   color="var(--purple)" />
          <KpiCard label="Porte aperte"   value={data.total_ports}                                     color="var(--green)"  />
          <KpiCard label="Vulnerabilità"  value={data.total_vulns}  sub={data.total_vulns > 0 ? 'Da esaminare' : 'Nessuna'} color={data.total_vulns > 0 ? 'var(--red)' : 'var(--green)'} />
        </div>

        {/* Charts Row */}
        <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:16 }}>

          {/* Host Status Donut */}
          <div className="card">
            <div className="card-header">Stato host</div>
            {statusData.length > 0 ? (
              <ResponsiveContainer width="100%" height={200}>
                <PieChart>
                  <Pie data={statusData} cx="50%" cy="50%" innerRadius={55} outerRadius={80}
                    dataKey="value" paddingAngle={3}>
                    {statusData.map((entry, i) => <Cell key={i} fill={entry.color} />)}
                  </Pie>
                  <Tooltip contentStyle={{ background:'var(--bg3)', border:'1px solid var(--border2)', borderRadius:6, color:'var(--text)' }} />
                  <Legend formatter={(v) => <span style={{ color:'var(--text)', fontSize:12 }}>{v}</span>} />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div style={{ height:200, display:'flex', alignItems:'center', justifyContent:'center', color:'var(--text3)', fontSize:13 }}>
                Nessun host rilevato
              </div>
            )}
          </div>

          {/* Top Services Bar */}
          <div className="card">
            <div className="card-header">Servizi più diffusi</div>
            {servicesData.length > 0 ? (
              <ResponsiveContainer width="100%" height={200}>
                <BarChart data={servicesData} margin={{ top:5, right:10, left:-10, bottom:5 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis dataKey="name" tick={{ fill:'var(--text2)', fontSize:11 }} />
                  <YAxis tick={{ fill:'var(--text2)', fontSize:11 }} />
                  <Tooltip contentStyle={{ background:'var(--bg3)', border:'1px solid var(--border2)', borderRadius:6, color:'var(--text)' }} />
                  <Bar dataKey="count" fill="var(--accent)" radius={[3,3,0,0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div style={{ height:200, display:'flex', alignItems:'center', justifyContent:'center', color:'var(--text3)', fontSize:13 }}>
                Nessuna porta scansionata
              </div>
            )}
          </div>
        </div>

        {/* Second charts row */}
        <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:16 }}>

          {/* Vuln severity */}
          <div className="card">
            <div className="card-header">Vulnerabilità per severità</div>
            {vulnData.length > 0 ? (
              <ResponsiveContainer width="100%" height={160}>
                <BarChart data={vulnData} layout="vertical" margin={{ top:0, right:10, left:10, bottom:0 }}>
                  <XAxis type="number" tick={{ fill:'var(--text2)', fontSize:11 }} />
                  <YAxis type="category" dataKey="name" tick={{ fill:'var(--text2)', fontSize:11 }} width={70} />
                  <Tooltip contentStyle={{ background:'var(--bg3)', border:'1px solid var(--border2)', borderRadius:6, color:'var(--text)' }} />
                  <Bar dataKey="value" radius={[0,3,3,0]}>
                    {vulnData.map((entry, i) => <Cell key={i} fill={entry.fill} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div style={{ height:160, display:'flex', alignItems:'center', justifyContent:'center', color:'var(--green)', fontSize:13 }}>
                ✓ Nessuna vulnerabilità rilevata
              </div>
            )}
          </div>

          {/* Recent scans */}
          <div className="card">
            <div className="card-header">Scansioni recenti</div>
            {(data.recent_scans || []).length === 0 ? (
              <div style={{ color:'var(--text3)', fontSize:13, padding:'12px 0' }}>Nessuna scansione registrata</div>
            ) : (
              <div style={{ overflowY:'auto', maxHeight:160 }}>
                {data.recent_scans.slice(0, 8).map((s, i) => (
                  <div key={i} style={{ display:'flex', alignItems:'center', gap:10, padding:'6px 0', borderBottom:'1px solid var(--border)', fontSize:12 }}>
                    <span style={{ fontFamily:'var(--font-mono)', color:'var(--accent)', minWidth:90, overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>{s.ip}</span>
                    <span className="badge badge-info">{s.scan_type}</span>
                    <span style={{ color:'var(--text3)', fontSize:11 }}>{s.started?.slice(0,16)}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Risk Leaderboard */}
        {topRisky.length > 0 && (
          <div className="card">
            <div className="card-header">⚠ Host più a rischio</div>
            <table className="table">
              <thead>
                <tr>
                  <th>IP</th>
                  <th>Hostname</th>
                  <th>Stato</th>
                  <th>Punteggio rischio</th>
                </tr>
              </thead>
              <tbody>
                {topRisky.map((h, i) => (
                  <tr key={h.id}>
                    <td style={{ fontFamily:'var(--font-mono)', color:'var(--accent)' }}>{h.ip}</td>
                    <td style={{ color:'var(--text2)' }}>{h.hostname || '—'}</td>
                    <td>
                      <span style={{ color: h.status === 'up' ? 'var(--green)' : 'var(--text3)', fontSize:12 }}>
                        {h.status === 'up' ? '● Online' : '○ Offline'}
                      </span>
                    </td>
                    <td><RiskBadge grade={h.grade} score={h.score} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

      </div>
    </div>
  );
}
