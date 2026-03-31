import React, { useState, useEffect } from 'react';
import { getSubnets } from './api';
import SetupWizard from './components/SetupWizard';
import Shell from './components/Shell';

export default function App() {
  const [ready, setReady] = useState(null); // null=loading, false=wizard, true=app

  useEffect(() => {
    getSubnets()
      .then(s => setReady(s.length > 0))
      .catch(() => setReady(false));
  }, []);

  if (ready === null) return (
    <div style={{ display:'flex', alignItems:'center', justifyContent:'center', height:'100vh', gap:12, color:'var(--text2)' }}>
      <div className="loader" />
      <span style={{ fontFamily:'var(--font-mono)', fontSize:13 }}>Connessione al backend...</span>
    </div>
  );

  if (!ready) return <SetupWizard onComplete={() => setReady(true)} />;

  return <Shell />;
}
