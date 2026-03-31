import React, { useState } from 'react';
import { createSubnet, discoverSubnet } from '../api';

const PRESET_COLORS = ['#00d4ff','#00ff88','#ff9944','#9966ff','#ff4466','#ffcc00'];

const STEPS = ['Benvenuto', 'Subnet', 'Discovery'];

export default function SetupWizard({ onComplete }) {
  const [step, setStep]       = useState(0);
  const [subnets, setSubnets] = useState([{ cidr:'', label:'', color:'#00d4ff' }]);
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState('');

  const addSubnet = () =>
    setSubnets(s => [...s, { cidr:'', label:'', color: PRESET_COLORS[s.length % PRESET_COLORS.length] }]);

  const removeSubnet = i =>
    setSubnets(s => s.filter((_, idx) => idx !== i));

  const updateSubnet = (i, k, v) =>
    setSubnets(s => s.map((x, idx) => idx === i ? { ...x, [k]: v } : x));

  const handleStart = async () => {
    const valid = subnets.filter(s => s.cidr.trim());
    if (!valid.length) return;
    setLoading(true);
    setStep(2);
    try {
      for (const s of valid) {
        setProgress(`Salvo subnet ${s.cidr}...`);
        const created = await createSubnet({ cidr: s.cidr.trim(), label: s.label || s.cidr, color: s.color });
        setProgress(`Discovery su ${s.cidr}...`);
        await discoverSubnet({ subnet_id: created.id, cidr: s.cidr.trim() });
      }
      setProgress('Discovery avviata in background ✓');
      setTimeout(() => onComplete(), 1500);
    } catch (e) {
      setProgress('Errore: ' + (e.response?.data?.detail || e.message));
      setLoading(false);
    }
  };

  return (
    <div style={{
      display:'flex', alignItems:'center', justifyContent:'center',
      height:'100vh', background:'var(--bg)',
      backgroundImage:'radial-gradient(ellipse at 20% 50%, rgba(0,212,255,0.04) 0%, transparent 60%), radial-gradient(ellipse at 80% 20%, rgba(0,255,136,0.03) 0%, transparent 50%)'
    }}>
      <div style={{ width: 520 }}>
        {/* Logo */}
        <div style={{ textAlign:'center', marginBottom:32 }}>
          <div style={{ fontFamily:'var(--font-mono)', fontSize:28, fontWeight:700, color:'var(--accent)', letterSpacing:4 }}>
            NET<span style={{ color:'var(--green)' }}>ADMIN</span>
          </div>
          <div style={{ color:'var(--text3)', fontSize:12, marginTop:4, letterSpacing:2 }}>NETWORK ADMINISTRATION PLATFORM</div>
        </div>

        {/* Steps indicator */}
        <div style={{ display:'flex', justifyContent:'center', gap:8, marginBottom:28 }}>
          {STEPS.map((s, i) => (
            <div key={i} style={{ display:'flex', alignItems:'center', gap:8 }}>
              <div style={{
                width:24, height:24, borderRadius:'50%', display:'flex', alignItems:'center', justifyContent:'center',
                fontSize:11, fontWeight:700, fontFamily:'var(--font-mono)',
                background: i < step ? 'var(--green)' : i === step ? 'var(--accent)' : 'var(--bg4)',
                color: i <= step ? '#000' : 'var(--text3)',
                border: i > step ? '1px solid var(--border2)' : 'none',
              }}>{i < step ? '✓' : i+1}</div>
              <span style={{ fontSize:11, color: i === step ? 'var(--text)' : 'var(--text3)', fontWeight: i===step?600:400 }}>{s}</span>
              {i < STEPS.length-1 && <div style={{ width:24, height:1, background:'var(--border2)' }} />}
            </div>
          ))}
        </div>

        <div className="card" style={{ padding:28 }}>

          {/* Step 0 */}
          {step === 0 && (
            <div style={{ textAlign:'center' }}>
              <div style={{ fontSize:40, marginBottom:16 }}>🖧</div>
              <h2 style={{ fontSize:18, marginBottom:10, color:'var(--text)' }}>Benvenuto in NetAdmin</h2>
              <p style={{ color:'var(--text2)', fontSize:13, lineHeight:1.7, marginBottom:24 }}>
                Tool di amministrazione di rete con discovery automatica, port scan, analisi traffico e terminale SSH integrato.
                Prima di iniziare, configura le subnet da monitorare.
              </p>
              <div style={{ display:'flex', gap:10, justifyContent:'center', flexWrap:'wrap', marginBottom:24 }}>
                {['🔍 Host Discovery','🔒 Port Scan','📡 Traffic Capture','💻 SSH Terminal','🛡 Vuln Scan','📜 Cert Manager'].map(f => (
                  <span key={f} style={{ padding:'4px 10px', background:'var(--bg3)', border:'1px solid var(--border2)', borderRadius:4, fontSize:11, color:'var(--text2)' }}>{f}</span>
                ))}
              </div>
              <button className="btn btn-primary" style={{ width:'100%', justifyContent:'center', padding:'10px 0' }} onClick={() => setStep(1)}>
                Inizia configurazione →
              </button>
            </div>
          )}

          {/* Step 1 */}
          {step === 1 && (
            <div>
              <h3 style={{ marginBottom:6, fontSize:15 }}>Configura le subnet</h3>
              <p style={{ color:'var(--text2)', fontSize:12, marginBottom:20 }}>Inserisci le subnet da monitorare in notazione CIDR.</p>

              <div style={{ display:'flex', flexDirection:'column', gap:10, maxHeight:300, overflowY:'auto', paddingRight:4 }}>
                {subnets.map((s, i) => (
                  <div key={i} style={{ display:'grid', gridTemplateColumns:'1fr 1fr auto auto', gap:8, alignItems:'center' }}>
                    <div>
                      {i === 0 && <label className="label">CIDR</label>}
                      <input className="input" placeholder="192.168.1.0/24" value={s.cidr}
                        onChange={e => updateSubnet(i,'cidr',e.target.value)} />
                    </div>
                    <div>
                      {i === 0 && <label className="label">Label</label>}
                      <input className="input" placeholder="LAN Ufficio" value={s.label}
                        onChange={e => updateSubnet(i,'label',e.target.value)} />
                    </div>
                    <div>
                      {i === 0 && <label className="label">Colore</label>}
                      <div style={{ display:'flex', gap:4, marginTop: i===0?0:0 }}>
                        {PRESET_COLORS.map(c => (
                          <div key={c} onClick={() => updateSubnet(i,'color',c)} style={{
                            width:16, height:16, borderRadius:'50%', background:c, cursor:'pointer',
                            border: s.color===c ? '2px solid white' : '2px solid transparent',
                            flexShrink:0
                          }} />
                        ))}
                      </div>
                    </div>
                    <div style={{ paddingTop: i===0?18:0 }}>
                      {subnets.length > 1 &&
                        <button className="btn btn-danger btn-sm" onClick={() => removeSubnet(i)}>✕</button>}
                    </div>
                  </div>
                ))}
              </div>

              <button className="btn btn-ghost btn-sm" style={{ marginTop:12 }} onClick={addSubnet}>
                + Aggiungi subnet
              </button>

              <div className="divider" />
              <div style={{ display:'flex', justifyContent:'space-between' }}>
                <button className="btn btn-ghost" onClick={() => setStep(0)}>← Indietro</button>
                <button className="btn btn-primary"
                  disabled={!subnets.some(s => s.cidr.trim())}
                  onClick={handleStart}>
                  Avvia Discovery →
                </button>
              </div>
            </div>
          )}

          {/* Step 2 */}
          {step === 2 && (
            <div style={{ textAlign:'center', padding:'20px 0' }}>
              <div style={{ marginBottom:20 }}>
                {loading ? <div className="loader" style={{ width:40, height:40, borderWidth:3, margin:'0 auto' }} />
                         : <div style={{ fontSize:40 }}>✓</div>}
              </div>
              <div style={{ fontFamily:'var(--font-mono)', fontSize:13, color:'var(--accent)', marginBottom:8 }}>{progress}</div>
              {loading && <div className="scanning-bar" style={{ marginTop:16, borderRadius:2 }} />}
              {!loading && progress.startsWith('Errore') &&
                <button className="btn btn-ghost" style={{ marginTop:16 }} onClick={() => setStep(1)}>← Riprova</button>}
            </div>
          )}

        </div>
      </div>
    </div>
  );
}
