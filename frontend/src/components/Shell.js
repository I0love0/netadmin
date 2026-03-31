import React, { useState, useEffect } from 'react';
import { getHosts, getSubnets, getMe } from '../api';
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
import UsersPage      from './UsersPage';
import AuditPage      from './AuditPage';

const ROLE_LEVELS = { viewer:0, operator:1, admin:2, redteam:3 };

const NAV = [
  { id:'dashboard', label:'Dashboard',   section:'main', minRole:'viewer'   },
  { id:'map',       label:'Mappa Rete',  section:'main', minRole:'viewer'   },
  { id:'subnets',   label:'Subnet',      section:'main', minRole:'viewer'   },
  { id:'traffic',   label:'Traffico',    section:'main', minRole:'operator' },
  { id:'security',  label:'Sicurezza',   section:'ops',  minRole:'viewer'   },
  { id:'osint',     label:'OSINT',       section:'ops',  minRole:'operator' },
  { id:'netops',    label:'Network Ops', section:'ops',  minRole:'operator' },
  { id:'redteam',   label:'Red Team',    section:'ops',  minRole:'redteam'  },
  { id:'certs',     label:'Certificati', section:'ops',  minRole:'admin'    },
  { id:'users',     label:'Utenti',      section:'admin', minRole:'admin'   },
  { id:'audit',     label:'Audit Log',   section:'admin', minRole:'admin'   },
];

export default function Shell() {
  const [page, setPage]         = useState('dashboard');
  const [hosts, setHosts]       = useState([]);
  const [subnets, setSubnets]   = useState([]);
  const [selected, setSelected] = useState(null);
  const [loading, setLoading]   = useState(false);
  const [me, setMe]             = useState(null);

  const reload = async () => {
    setLoading(true);
    try {
      const [h, s, user] = await Promise.all([getHosts(), getSubnets(), getMe()]);
      setHosts(h); setSubnets(s); setMe(user);
    } finally { setLoading(false); }
  };

  useEffect(() => { reload(); }, []);

  const upHosts   = hosts.filter(h => h.status === 'up').length;
  const vulnHosts = hosts.filter(h => (h.vulns?.length ?? 0) > 0).length;

  const canSee = (minRole) => {
    if (!me) return true; // optimistic while loading
    return (ROLE_LEVELS[me.role] ?? -1) >= (ROLE_LEVELS[minRole] ?? 999);
  };

  const mainNav  = NAV.filter(n => n.section === 'main'  && canSee(n.minRole));
  const opsNav   = NAV.filter(n => n.section === 'ops'   && canSee(n.minRole));
  const adminNav = NAV.filter(n => n.section === 'admin' && canSee(n.minRole));

  const goPage = (id) => { setPage(id); setSelected(null); };

  const ROLE_COLORS = { viewer:'var(--text3)', operator:'var(--cyan)', admin:'var(--accent)', redteam:'var(--red)' };

  return (
    <div className="app-shell">
      {/* Topbar */}
      <div className="topbar">
        <div className="topbar-logo">
          <span className="logo-net">NET</span>
          <span className="logo-admin">ADMIN</span>
          <span className="logo-ver">[v3.0]</span>
        </div>
        <div style={{ width:1, height:18, background:'var(--accent3)', margin:'0 8px' }} />
        <div style={{ display:'flex', gap:12, fontSize:11, color:'var(--text3)', fontFamily:'var(--font-mono)' }}>
          <span>{subnets.length} subnet</span>
          <span style={{ color:'var(--accent3)' }}>·</span>
          <span>{hosts.length} host</span>
          <span style={{ color:'var(--accent3)' }}>·</span>
          <span style={{ color:'var(--accent)' }}>{upHosts} up</span>
          {vulnHosts > 0 && <>
            <span style={{ color:'var(--accent3)' }}>·</span>
            <span style={{ color:'var(--red)' }}>! {vulnHosts} vuln</span>
          </>}
        </div>
        <div className="topbar-spacer" />
        {loading && <div className="loader" />}
        <button className="btn btn-sm" onClick={reload} style={{ fontSize:13 }}>↺</button>
        {me && (
          <div style={{ fontFamily:'var(--font-mono)', fontSize:11, color: ROLE_COLORS[me.role] || 'var(--text3)', padding:'0 8px' }}>
            {me.username} [{me.role}]
          </div>
        )}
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
            <span>{n.label}</span>
          </div>
        ))}

        {opsNav.length > 0 && <>
          <div className="divider" style={{ margin:'10px 12px' }} />
          <div className="sidebar-section">Strumenti</div>
          {opsNav.map(n => (
            <div key={n.id}
              className={`sidebar-item ${page===n.id && !selected ? 'active' : ''}`}
              style={n.id==='redteam' && page!==n.id ? { color:'rgba(255,34,68,0.6)' } : {}}
              onClick={() => goPage(n.id)}>
              <span style={n.id==='redteam' && page===n.id ? { color:'var(--red)' } : {}}>{n.label}</span>
            </div>
          ))}
        </>}

        {adminNav.length > 0 && <>
          <div className="divider" style={{ margin:'10px 12px' }} />
          <div className="sidebar-section">Amministrazione</div>
          {adminNav.map(n => (
            <div key={n.id}
              className={`sidebar-item ${page===n.id && !selected ? 'active' : ''}`}
              onClick={() => goPage(n.id)}>
              <span style={{ color: page===n.id ? 'var(--accent)' : 'var(--amber)' }}>{n.label}</span>
            </div>
          ))}
        </>}

        {hosts.length > 0 && <>
          <div className="divider" style={{ margin:'10px 12px' }} />
          <div className="sidebar-section">Host recenti</div>
          {hosts.slice(0, 8).map(h => (
            <div key={h.id}
              className={`sidebar-item ${selected?.id===h.id ? 'active' : ''}`}
              onClick={() => { setSelected(h); setPage('map'); }}>
              <span style={{
                width:6, height:6, borderRadius:'50%',
                background: h.status==='up' ? 'var(--accent)' : 'var(--text4)',
                flexShrink:0,
              }} />
              <span style={{ fontFamily:'var(--font-mono)', fontSize:11, overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>
                {h.hostname || h.ip}
              </span>
              {(h.vulns?.length ?? 0) > 0 && <span style={{ color:'var(--red)', fontSize:10, marginLeft:'auto', flexShrink:0 }}>!</span>}
            </div>
          ))}
        </>}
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
        {page==='users' && <UsersPage />}
        {page==='audit' && <AuditPage />}
      </div>
    </div>
  );
}
