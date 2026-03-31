import React, { useState, useEffect } from 'react';
import { getHosts, getSubnets } from '../api';
import DashboardPage  from './DashboardPage';
import NetworkMap     from './NetworkMap';
import HostPanel      from './HostPanel';
import TrafficPage    from './TrafficPage';
import CertsPage      from './CertsPage';
import SubnetsPage    from './SubnetsPage';
import SecurityPage   from './SecurityPage';
import RedTeamPage    from './RedTeamPage';
import NetworkOpsPage from './NetworkOpsPage';
import OsintPage      from './OsintPage';

const NAV = [
  { id:'dashboard', label:'Dashboard',   icon:'📊', section:'main' },
  { id:'map',       label:'Mappa Rete',  icon:'🗺', section:'main' },
  { id:'subnets',   label:'Subnet',      icon:'🌐', section:'main' },
  { id:'traffic',   label:'Traffico',    icon:'📡', section:'main' },
  { id:'security',  label:'Sicurezza',   icon:'🛡', section:'ops' },
  { id:'osint',     label:'OSINT',       icon:'🔍', section:'ops' },
  { id:'netops',    label:'Network Ops', icon:'⚡', section:'ops' },
  { id:'redteam',   label:'Red Team',    icon:'🔴', section:'ops' },
  { id:'certs',     label:'Certificati', icon:'🔐', section:'ops' },
];

export default function Shell() {
  const [page, setPage]         = useState('dashboard');
  const [hosts, setHosts]       = useState([]);
  const [subnets, setSubnets]   = useState([]);
  const [selected, setSelected] = useState(null);
  const [loading, setLoading]   = useState(false);

  const reload = async () => {
    setLoading(true);
    try {
      const [h, s] = await Promise.all([getHosts(), getSubnets()]);
      setHosts(h); setSubnets(s);
    } finally { setLoading(false); }
  };

  useEffect(() => { reload(); }, []);

  const upHosts   = hosts.filter(h => h.status === 'up').length;
  const vulnHosts = hosts.filter(h => (h.vulns?.length ?? 0) > 0).length;
  const mainNav   = NAV.filter(n => n.section === 'main');
  const opsNav    = NAV.filter(n => n.section === 'ops');

  const goPage = (id) => { setPage(id); setSelected(null); };

  return (
    <div className="app-shell">
      {/* Topbar */}
      <div className="topbar">
        <div className="topbar-logo">
          <span className="logo-net">NET</span>
          <span className="logo-admin">ADMIN</span>
          <span className="logo-ver">v2.1</span>
        </div>
        <div style={{ width:1, height:18, background:'var(--border2)', margin:'0 2px' }} />
        <div className="flex gap-12" style={{ fontSize:11, color:'var(--text3)', fontFamily:'var(--font-mono)' }}>
          <span>{subnets.length} subnet</span>
          <span style={{ color:'var(--text4)' }}>·</span>
          <span>{hosts.length} host</span>
          <span style={{ color:'var(--text4)' }}>·</span>
          <span style={{ color:'var(--green)' }}>{upHosts} up</span>
          {vulnHosts > 0 && <><span style={{ color:'var(--text4)' }}>·</span><span style={{ color:'var(--red)' }}>⚠ {vulnHosts} vuln</span></>}
        </div>
        <div className="topbar-spacer" />
        {loading && <div className="loader" />}
        <button className="btn btn-ghost btn-sm" onClick={reload}>↺</button>
        <div className="topbar-status">
          <div className="status-dot" />
          <span>online</span>
        </div>
      </div>

      {/* Sidebar */}
      <div className="sidebar">
        <div className="sidebar-section">Monitoraggio</div>
        {mainNav.map(n => (
          <div key={n.id} className={`sidebar-item ${page===n.id && !selected ? 'active' : ''}`}
            onClick={() => goPage(n.id)}>
            <span style={{ fontSize:13 }}>{n.icon}</span>
            <span>{n.label}</span>
          </div>
        ))}

        <div className="divider" style={{ margin:'10px 12px' }} />
        <div className="sidebar-section">Strumenti</div>
        {opsNav.map(n => (
          <div key={n.id}
            className={`sidebar-item ${page===n.id && !selected ? 'active' : ''}`}
            style={n.id==='redteam' && page!==n.id ? { color:'rgba(255,51,102,0.6)' } : {}}
            onClick={() => goPage(n.id)}>
            <span style={{ fontSize:13 }}>{n.icon}</span>
            <span style={n.id==='redteam' && page===n.id ? { color:'var(--red)' } : {}}>{n.label}</span>
          </div>
        ))}

        {hosts.length > 0 && (
          <>
            <div className="divider" style={{ margin:'10px 12px' }} />
            <div className="sidebar-section">Host recenti</div>
            {hosts.slice(0, 8).map(h => (
              <div key={h.id}
                className={`sidebar-item ${selected?.id===h.id ? 'active' : ''}`}
                onClick={() => { setSelected(h); setPage('map'); }}>
                <span style={{ width:6, height:6, borderRadius:'50%', background: h.status==='up' ? 'var(--green)' : 'var(--text4)', flexShrink:0, boxShadow: h.status==='up' ? '0 0 5px var(--green)' : 'none' }} />
                <span className="truncate" style={{ fontFamily:'var(--font-mono)', fontSize:11 }}>
                  {h.hostname || h.ip}
                </span>
                {(h.vulns?.length ?? 0) > 0 && <span style={{ color:'var(--red)', fontSize:10, marginLeft:'auto', flexShrink:0 }}>⚠</span>}
              </div>
            ))}
          </>
        )}
      </div>

      {/* Main content */}
      <div className="main-content">
        {page==='dashboard' && !selected && <DashboardPage hosts={hosts} subnets={subnets} />}
        {page==='map' && !selected && <NetworkMap hosts={hosts} subnets={subnets} onSelect={h => setSelected(h)} onReload={reload} />}
        {page==='map' && selected && <HostPanel host={selected} onClose={() => setSelected(null)} onReload={reload} />}
        {page==='subnets' && <SubnetsPage subnets={subnets} onReload={reload} />}
        {page==='traffic' && <TrafficPage hosts={hosts} />}
        {page==='security' && <SecurityPage hosts={hosts} />}
        {page==='osint' && <OsintPage />}
        {page==='netops' && <NetworkOpsPage hosts={hosts} subnets={subnets} onReload={reload} />}
        {page==='redteam' && <RedTeamPage hosts={hosts} subnets={subnets} onReload={reload} />}
        {page==='certs' && <CertsPage />}
      </div>
    </div>
  );
}
