import React, { useEffect, useRef } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { WebLinksAddon } from '@xterm/addon-web-links';

export default function SSHTerminal({ hostId, credId }) {
  const divRef  = useRef(null);
  const termRef = useRef(null);
  const wsRef   = useRef(null);

  useEffect(() => {
    if (!divRef.current) return;

    const term = new Terminal({
      theme: {
        background:  '#0a0e14',
        foreground:  '#c8d8f0',
        cursor:      '#00d4ff',
        cursorAccent:'#0a0e14',
        black:       '#1c2640',
        red:         '#ff4466',
        green:       '#00ff88',
        yellow:      '#ffcc00',
        blue:        '#00d4ff',
        magenta:     '#9966ff',
        cyan:        '#00ccff',
        white:       '#c8d8f0',
        brightBlack: '#4a6080',
      },
      fontFamily:  "'JetBrains Mono', monospace",
      fontSize:    13,
      lineHeight:  1.4,
      cursorBlink: true,
      cursorStyle: 'block',
      scrollback:  5000,
    });

    const fit   = new FitAddon();
    const links = new WebLinksAddon();
    term.loadAddon(fit);
    term.loadAddon(links);
    term.open(divRef.current);
    fit.fit();
    termRef.current = term;

    // WebSocket SSH
    const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
    const ws = new WebSocket(`${proto}://${window.location.host}/ws/ssh/${hostId}/${credId}`);
    ws.binaryType = 'arraybuffer';
    wsRef.current = ws;

    ws.onopen = () => {
      term.writeln('\x1b[90m[NetAdmin] Apertura connessione SSH...\x1b[0m');
    };
    ws.onmessage = (e) => {
      if (e.data instanceof ArrayBuffer) {
        term.write(new Uint8Array(e.data));
      } else {
        term.write(e.data);
      }
    };
    ws.onerror = () => term.writeln('\x1b[31m[Errore connessione WebSocket]\x1b[0m');
    ws.onclose = () => term.writeln('\x1b[90m\r\n[Connessione chiusa]\x1b[0m');

    term.onData(data => {
      if (ws.readyState === WebSocket.OPEN) ws.send(data);
    });

    const resize = () => fit.fit();
    window.addEventListener('resize', resize);

    return () => {
      window.removeEventListener('resize', resize);
      ws.close();
      term.dispose();
    };
  }, [hostId, credId]);

  return (
    <div style={{
      background:'#0a0e14',
      border:'1px solid var(--border2)',
      borderRadius:6,
      padding:8,
      height:450,
      overflow:'hidden',
    }}>
      <div ref={divRef} style={{ height:'100%' }} />
    </div>
  );
}
