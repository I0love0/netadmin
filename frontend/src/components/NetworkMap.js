import React, { useEffect, useRef, useState, useCallback } from 'react';
import * as d3 from 'd3';
import { discoverSubnet, portScan } from '../api';

const ICON_MAP = { server:'🖥', router:'📡', printer:'🖨', phone:'📱', camera:'📷', laptop:'💻', default:'●' };

// ──────────────────────────────────────────────────────────────────
// Packet Journey: animated SVG dots traveling along paths
// ──────────────────────────────────────────────────────────────────
function usePacketAnimation(svgEl, scanTarget) {
  const animRef = useRef([]);
  const rafRef  = useRef(null);

  const spawnPackets = useCallback((srcX, srcY, dstX, dstY, color, count = 6) => {
    if (!svgEl?.current) return;
    const svg = d3.select(svgEl.current);
    const g = svg.select('.packet-layer');
    if (g.empty()) return;

    for (let i = 0; i < count; i++) {
      const delay = i * 120;
      setTimeout(() => {
        const pkt = g.append('circle')
          .attr('r', 4)
          .attr('fill', color || '#00d4ff')
          .attr('filter', 'url(#glow)')
          .style('opacity', 0);

        // Curved path via control point
        const cx = (srcX + dstX) / 2 + (Math.random() - 0.5) * 60;
        const cy = (srcY + dstY) / 2 - 40 - Math.random() * 40;

        pkt.transition()
          .duration(800)
          .ease(d3.easeCubicInOut)
          .style('opacity', 1)
          .attrTween('cx', () => t => {
            const u = t;
            return (1-u)*(1-u)*srcX + 2*(1-u)*u*cx + u*u*dstX;
          })
          .attrTween('cy', () => t => {
            const u = t;
            return (1-u)*(1-u)*srcY + 2*(1-u)*u*cy + u*u*dstY;
          })
          .transition()
          .duration(200)
          .style('opacity', 0)
          .remove();
      }, delay);
    }
  }, [svgEl]);

  return { spawnPackets };
}

// ──────────────────────────────────────────────────────────────────
// Tooltip component
// ──────────────────────────────────────────────────────────────────
function NodeTooltip({ host, pos }) {
  if (!host || !pos) return null;
  const riskColor = { A:'#00ff88', B:'#00d4ff', C:'#ffd700', D:'#ff9944', F:'#ff3366' }[host.risk_grade] || '#7a92b8';
  return (
    <div style={{
      position: 'absolute',
      left: pos.x + 16, top: pos.y - 10,
      background: 'rgba(8,12,18,0.95)',
      backdropFilter: 'blur(20px)',
      border: '1px solid rgba(255,255,255,0.12)',
      borderRadius: 10,
      padding: '12px 14px',
      pointerEvents: 'none',
      zIndex: 100,
      minWidth: 180,
      boxShadow: '0 8px 32px rgba(0,0,0,0.7)',
    }}>
      <div style={{ fontFamily:'var(--font-mono)', fontSize:14, fontWeight:700, color:'var(--accent)', marginBottom:8 }}>
        {host.ip}
      </div>
      {host.hostname && <div style={{ fontSize:11, color:'var(--text2)', marginBottom:6 }}>{host.hostname}</div>}
      <div style={{ display:'flex', flexDirection:'column', gap:4 }}>
        {host.vendor && (
          <div style={{ fontSize:11, color:'var(--text3)' }}>
            <span style={{ color:'var(--text2)' }}>Vendor: </span>{host.vendor}
          </div>
        )}
        {host.os_family && (
          <div style={{ fontSize:11, color:'var(--text3)' }}>
            <span style={{ color:'var(--text2)' }}>OS: </span>{host.os_family}
          </div>
        )}
        <div style={{ fontSize:11 }}>
          <span style={{ color:'var(--text2)' }}>Porte: </span>
          <span style={{ color:'var(--accent)', fontFamily:'var(--font-mono)', fontWeight:700 }}>
            {(host.open_ports?.length ?? 0)}
          </span>
        </div>
        {host.risk_grade && (
          <div style={{ fontSize:11, display:'flex', alignItems:'center', gap:6, marginTop:2 }}>
            <span style={{ color:'var(--text2)' }}>Rischio: </span>
            <span style={{ color: riskColor, fontFamily:'var(--font-mono)', fontWeight:700 }}>
              {host.risk_grade} · {host.risk_score ?? 0}
            </span>
          </div>
        )}
        {(host.vulns?.length ?? 0) > 0 && (
          <div style={{ fontSize:11, color:'var(--red)', marginTop:2 }}>
            ⚠ {host.vulns.length} vulnerabilità
          </div>
        )}
      </div>
      <div style={{ marginTop:8, fontSize:10, color:'var(--text3)' }}>Click per aprire dettagli</div>
    </div>
  );
}

// ──────────────────────────────────────────────────────────────────
// Main NetworkMap component — single unified D3 force-directed map
// ──────────────────────────────────────────────────────────────────
export default function NetworkMap({ hosts, subnets, onSelect, onReload }) {
  const svgRef     = useRef(null);
  const wrapRef    = useRef(null);
  const simRef     = useRef(null);
  const [tooltip, setTooltip]   = useState({ host: null, pos: null });
  const [scanning, setScanning] = useState(null);
  const [activePackets, setActivePackets] = useState(false);
  const { spawnPackets } = usePacketAnimation(svgRef, null);

  // Build graph data from hosts + subnets
  const buildGraph = useCallback(() => {
    const nodes = [];
    const links = [];
    const hullData = {};

    // One "gateway" node per subnet
    subnets.forEach((s, si) => {
      nodes.push({
        id: `gw_${s.id}`,
        type: 'gateway',
        label: s.label || s.cidr,
        color: s.color || '#00d4ff',
        subnet: s,
        r: 18,
        fixed: false,
      });
      hullData[s.id] = { color: s.color || '#00d4ff', label: s.label || s.cidr, ids: [`gw_${s.id}`] };
    });

    // Host nodes
    hosts.forEach(h => {
      const subnet = subnets.find(s => s.id === h.subnet_id);
      const portCount = h.open_ports?.length ?? 0;
      const hasVuln   = (h.vulns?.length ?? 0) > 0;
      const isUp      = h.status === 'up';
      const color     = hasVuln ? '#ff3366' : isUp ? (subnet?.color || '#00d4ff') : '#2a3f5f';

      nodes.push({
        id: `host_${h.id}`,
        type: 'host',
        label: h.hostname || h.ip,
        ip: h.ip,
        color,
        subnet,
        hostData: h,
        r: 10 + Math.min(portCount * 1.5, 8),
        isUp,
        hasVuln,
        portCount,
      });

      if (h.subnet_id && subnet) {
        links.push({ source: `gw_${h.subnet_id}`, target: `host_${h.id}`, color: subnet.color || '#3b82f6' });
        if (hullData[h.subnet_id]) {
          hullData[h.subnet_id].ids.push(`host_${h.id}`);
        }
      }
    });

    return { nodes, links, hullData };
  }, [hosts, subnets]);

  const renderMap = useCallback(() => {
    if (!svgRef.current || !wrapRef.current) return;
    const el  = svgRef.current;
    const wrap = wrapRef.current;
    const W = wrap.clientWidth;
    const H = wrap.clientHeight;
    if (W < 50 || H < 50) { setTimeout(() => renderMap(), 100); return; }

    d3.select(el).selectAll('*').remove();
    const svg = d3.select(el).attr('width', W).attr('height', H);

    // Defs
    const defs = svg.append('defs');

    // Glow filter
    const glow = defs.append('filter').attr('id','glow').attr('x','-40%').attr('y','-40%').attr('width','180%').attr('height','180%');
    glow.append('feGaussianBlur').attr('in','SourceGraphic').attr('stdDeviation','4').attr('result','blur');
    const m = glow.append('feMerge');
    m.append('feMergeNode').attr('in','blur');
    m.append('feMergeNode').attr('in','SourceGraphic');

    // Strong glow filter for gateways
    const glowStrong = defs.append('filter').attr('id','glow-strong').attr('x','-60%').attr('y','-60%').attr('width','220%').attr('height','220%');
    glowStrong.append('feGaussianBlur').attr('in','SourceGraphic').attr('stdDeviation','8').attr('result','blur');
    const m2 = glowStrong.append('feMerge');
    m2.append('feMergeNode').attr('in','blur');
    m2.append('feMergeNode').attr('in','SourceGraphic');

    // Arrow marker
    defs.append('marker')
      .attr('id','arrow').attr('viewBox','0 0 6 6').attr('refX',5).attr('refY',3)
      .attr('markerWidth',4).attr('markerHeight',4).attr('orient','auto')
      .append('path').attr('d','M0,0 L0,6 L6,3 z').attr('fill','rgba(255,255,255,0.15)');

    // Radial gradient for gateway
    subnets.forEach(s => {
      const grad = defs.append('radialGradient').attr('id', `grad_${s.id}`).attr('cx','50%').attr('cy','40%').attr('r','60%');
      grad.append('stop').attr('offset','0%').attr('stop-color', s.color || '#00d4ff').attr('stop-opacity', 0.8);
      grad.append('stop').attr('offset','100%').attr('stop-color', s.color || '#00d4ff').attr('stop-opacity', 0.3);
    });

    // Main group
    const g = svg.append('g').attr('class','main-layer');
    svg.append('g').attr('class','packet-layer');

    // Zoom + pan
    const zoom = d3.zoom()
      .scaleExtent([0.2, 4])
      .on('zoom', e => g.attr('transform', e.transform));
    svg.call(zoom);
    svg.on('dblclick.zoom', null);

    const { nodes, links: rawLinks, hullData } = buildGraph();
    if (!nodes.length) return;
    const nodeIds = new Set(nodes.map(n => n.id));
    const links = rawLinks.filter(l => nodeIds.has(l.source) && nodeIds.has(l.target));

    // Force simulation
    const simulation = d3.forceSimulation(nodes)
      .force('link', d3.forceLink(links).id(d => d.id).distance(d => d.source.type === 'gateway' ? 90 : 60).strength(0.8))
      .force('charge', d3.forceManyBody().strength(d => d.type === 'gateway' ? -400 : -200))
      .force('center', d3.forceCenter(W/2, H/2).strength(0.05))
      .force('collide', d3.forceCollide(d => d.r + 14).strength(0.7))
      .force('x', d3.forceX(W/2).strength(0.02))
      .force('y', d3.forceY(H/2).strength(0.02));
    simRef.current = simulation;

    // Hull group (subnet backgrounds) — drawn first
    const hullGroup = g.append('g').attr('class','hulls');

    // Link group
    const linkGroup = g.append('g').attr('class','links');
    const linkEl = linkGroup.selectAll('line')
      .data(links).enter().append('line')
      .attr('stroke', d => d.color + '33')
      .attr('stroke-width', 1.5)
      .attr('stroke-dasharray', '4 3')
      .attr('marker-end', 'url(#arrow)');

    // Node group
    const nodeGroup = g.append('g').attr('class','nodes');
    const nodeEl = nodeGroup.selectAll('.node')
      .data(nodes).enter().append('g')
      .attr('class','node')
      .attr('cursor','pointer')
      .call(d3.drag()
        .on('start', (e, d) => { if (!e.active) simulation.alphaTarget(0.3).restart(); d.fx=d.x; d.fy=d.y; })
        .on('drag',  (e, d) => { d.fx=e.x; d.fy=e.y; })
        .on('end',   (e, d) => { if (!e.active) simulation.alphaTarget(0); d.fx=null; d.fy=null; })
      );

    // Gateway nodes
    nodeEl.filter(d => d.type === 'gateway').each(function(d) {
      const el = d3.select(this);
      const c = d.color;
      el.append('circle')
        .attr('r', d.r + 6)
        .attr('fill', c + '11')
        .attr('stroke', c + '22')
        .attr('stroke-width', 1);
      el.append('circle')
        .attr('r', d.r)
        .attr('fill', `url(#grad_${d.subnet?.id})`)
        .attr('stroke', c)
        .attr('stroke-width', 1.5)
        .attr('filter', 'url(#glow-strong)');
      el.append('text')
        .attr('text-anchor','middle').attr('dominant-baseline','central')
        .attr('font-size', 11).attr('fill', '#fff').attr('font-weight', 700)
        .text('●');
    });

    // Host nodes
    nodeEl.filter(d => d.type === 'host').each(function(d) {
      const el = d3.select(this);
      const c  = d.color;

      // Vuln ring
      if (d.hasVuln) {
        el.append('circle')
          .attr('r', d.r + 7)
          .attr('fill', 'none')
          .attr('stroke', '#ff3366')
          .attr('stroke-width', 1.5)
          .attr('stroke-dasharray', '3 2')
          .attr('stroke-opacity', 0.6)
          .attr('filter', 'url(#glow)');
      }

      // Ping ring for online hosts
      if (d.isUp && !d.hasVuln) {
        el.append('circle')
          .attr('r', d.r + 4)
          .attr('fill', 'none')
          .attr('stroke', c)
          .attr('stroke-width', 0.8)
          .attr('stroke-opacity', 0.25);
      }

      // Main circle
      el.append('circle')
        .attr('r', d.r)
        .attr('fill', d.isUp ? '#0f1520' : '#080c12')
        .attr('stroke', d.isUp ? c : '#2a3f5f')
        .attr('stroke-width', d.isUp ? 1.5 : 1)
        .attr('filter', d.isUp ? 'url(#glow)' : null);

      // Port count badge
      if (d.portCount > 0) {
        el.append('circle').attr('cx', d.r - 2).attr('cy', -(d.r - 2)).attr('r', 7)
          .attr('fill','#0a0e14').attr('stroke', c).attr('stroke-width', 1);
        el.append('text').attr('x', d.r - 2).attr('y', -(d.r - 2))
          .attr('text-anchor','middle').attr('dominant-baseline','central')
          .attr('font-size', 7).attr('font-family',"'JetBrains Mono',monospace")
          .attr('fill', c).attr('font-weight', 700).text(d.portCount);
      }

      // Status dot
      el.append('circle')
        .attr('cx', d.r - 1).attr('cy', d.r - 1).attr('r', 4)
        .attr('fill', d.isUp ? '#00ff88' : '#3d5070')
        .attr('stroke', '#0a0e14').attr('stroke-width', 1.5);
    });

    // Labels (shown on all nodes)
    nodeEl.append('text')
      .attr('y', d => d.type === 'gateway' ? d.r + 14 : d.r + 12)
      .attr('text-anchor','middle')
      .attr('font-size', d => d.type === 'gateway' ? 11 : 9)
      .attr('font-family', "'JetBrains Mono', monospace")
      .attr('font-weight', d => d.type === 'gateway' ? 700 : 400)
      .attr('fill', d => d.type === 'gateway' ? d.color : (d.isUp ? '#5a7090' : '#2a3f5f'))
      .text(d => {
        const lbl = d.label || '';
        return lbl.length > 14 ? lbl.slice(0, 13) + '…' : lbl;
      });

    // Tooltip on hover
    nodeEl.on('mouseenter', (e, d) => {
      if (d.type === 'host') {
        const rect = svgRef.current.getBoundingClientRect();
        setTooltip({ host: d.hostData, pos: { x: e.clientX - rect.left, y: e.clientY - rect.top } });
      }
    }).on('mouseleave', () => setTooltip({ host: null, pos: null }));

    // Click to select
    nodeEl.on('click', (e, d) => {
      if (d.type === 'host' && d.hostData) onSelect(d.hostData);
    });

    // Subnet gateway click for discovery
    nodeEl.filter(d => d.type === 'gateway').on('click', (e, d) => {
      e.stopPropagation();
      if (d.subnet) handleDiscover(d.subnet, nodeEl, simulation);
    });

    // Simulation tick
    simulation.on('tick', () => {
      // Draw hull backgrounds
      const nodeById = {};
      nodes.forEach(n => nodeById[n.id] = n);

      hullGroup.selectAll('*').remove();
      Object.entries(hullData).forEach(([sid, data]) => {
        const pts = data.ids.map(id => nodeById[id]).filter(Boolean).map(n => [n.x, n.y]);
        if (pts.length < 2) return;
        const hull = d3.polygonHull(pts);
        if (!hull) return;

        // Expand hull
        const cx = d3.mean(pts, p => p[0]);
        const cy = d3.mean(pts, p => p[1]);
        const expanded = hull.map(p => [
          cx + (p[0] - cx) * 1.3,
          cy + (p[1] - cy) * 1.3,
        ]);

        hullGroup.append('path')
          .attr('d', 'M' + expanded.map(p => p.join(',')).join('L') + 'Z')
          .attr('fill', data.color + '06')
          .attr('stroke', data.color + '22')
          .attr('stroke-width', 1.5)
          .attr('stroke-dasharray', '6 4')
          .attr('stroke-linejoin', 'round')
          .attr('filter', 'url(#glow)');

        // Subnet label
        const minY = d3.min(pts, p => p[1]);
        hullGroup.append('text')
          .attr('x', cx).attr('y', minY - 20)
          .attr('text-anchor', 'middle')
          .attr('font-size', 10).attr('font-weight', 700)
          .attr('font-family', "'JetBrains Mono', monospace")
          .attr('fill', data.color).attr('opacity', 0.7)
          .text(data.label);
      });

      linkEl.attr('x1', d => d.source.x).attr('y1', d => d.source.y)
             .attr('x2', d => d.target.x).attr('y2', d => d.target.y);

      nodeEl.attr('transform', d => `translate(${d.x},${d.y})`);
    });

    // Packet animation helper bound to this simulation
    window._netadmin_spawn = (hostId, gwId) => {
      const src = nodes.find(n => n.id === gwId);
      const dst = nodes.find(n => n.id === hostId);
      if (!src || !dst) return;
      spawnPackets(src.x, src.y, dst.x, dst.y, dst.color, 5);
    };

    // Auto-fit after settle
    simulation.on('end', () => {
      const xs = nodes.map(n => n.x), ys = nodes.map(n => n.y);
      const x0 = Math.min(...xs)-40, y0 = Math.min(...ys)-40;
      const x1 = Math.max(...xs)+40, y1 = Math.max(...ys)+40;
      const scale = Math.min(0.9, W/(x1-x0), H/(y1-y0));
      const tx = (W - (x0+x1)*scale) / 2;
      const ty = (H - (y0+y1)*scale) / 2;
      svg.transition().duration(600).call(
        zoom.transform,
        d3.zoomIdentity.translate(tx, ty).scale(scale)
      );
    });

  }, [hosts, subnets, onSelect, buildGraph, spawnPackets]);

  useEffect(() => {
    const t = setTimeout(() => renderMap(), 0);
    return () => {
      clearTimeout(t);
      if (simRef.current) simRef.current.stop();
    };
  }, [hosts, subnets]);

  useEffect(() => {
    if (!wrapRef.current) return;
    const ro = new ResizeObserver(() => renderMap());
    ro.observe(wrapRef.current);
    return () => ro.disconnect();
  }, [renderMap]);

  const handleDiscover = async (subnet, nodeEl, sim) => {
    setScanning(subnet.id);
    setActivePackets(true);
    try {
      await discoverSubnet({ subnet_id: subnet.id, cidr: subnet.cidr });
      // Animate packets to each host in subnet for 4 seconds
      const gwNodeId = `gw_${subnet.id}`;
      const hostNodes = hosts.filter(h => h.subnet_id === subnet.id);
      const interval = setInterval(() => {
        if (window._netadmin_spawn) {
          const h = hostNodes[Math.floor(Math.random() * hostNodes.length)];
          if (h) window._netadmin_spawn(`host_${h.id}`, gwNodeId);
        }
      }, 200);
      setTimeout(() => {
        clearInterval(interval);
        setActivePackets(false);
        onReload();
        setScanning(null);
      }, 4000);
    } catch {
      setScanning(null);
      setActivePackets(false);
    }
  };

  const statsUp   = hosts.filter(h => h.status === 'up').length;
  const statsVuln = hosts.filter(h => (h.vulns?.length ?? 0) > 0).length;

  return (
    <div style={{ display:'flex', flexDirection:'column', height:'100%', overflow:'hidden' }}>
      {/* Toolbar */}
      <div className="page-header" style={{ justifyContent:'space-between' }}>
        <div className="flex gap-8">
          <span className="page-title">🗺 Mappa Rete</span>
          {/* Stats overlay */}
          <div className="flex gap-8" style={{ fontSize:11, color:'var(--text3)', fontFamily:'var(--font-mono)' }}>
            <span><span style={{ color:'var(--green)' }}>●</span> {statsUp} up</span>
            <span><span style={{ color:'var(--text4)' }}>○</span> {hosts.length - statsUp} down</span>
            {statsVuln > 0 && <span style={{ color:'var(--red)' }}>⚠ {statsVuln} vuln</span>}
          </div>
        </div>

        <div className="flex gap-8">
          {subnets.map(s => (
            <button key={s.id} className="btn btn-ghost btn-sm"
              disabled={scanning === s.id}
              onClick={() => {
                const gwNodeId = `gw_${s.id}`;
                setScanning(s.id);
                setActivePackets(true);
                discoverSubnet({ subnet_id: s.id, cidr: s.cidr }).then(() => {
                  const interval = setInterval(() => {
                    const h = hosts.filter(h => h.subnet_id === s.id);
                    const rh = h[Math.floor(Math.random() * h.length)];
                    if (rh && window._netadmin_spawn) window._netadmin_spawn(`host_${rh.id}`, gwNodeId);
                  }, 250);
                  setTimeout(() => { clearInterval(interval); setActivePackets(false); onReload(); setScanning(null); }, 5000);
                }).catch(() => { setScanning(null); setActivePackets(false); });
              }}
              style={{ borderColor: s.color, color: s.color, fontSize:11 }}>
              {scanning === s.id
                ? <><div className="loader" style={{ width:10, height:10, borderWidth:2, borderTopColor: s.color }} /> Scan...</>
                : `⟳ ${s.label || s.cidr}`}
            </button>
          ))}
          <button className="btn btn-ghost btn-sm" onClick={onReload}>↺ Ricarica</button>
        </div>
      </div>

      {/* Active scan banner */}
      {activePackets && (
        <div className="scanning-bar" />
      )}

      {/* Map area */}
      <div ref={wrapRef} style={{ flex:1, overflow:'hidden', position:'relative', background:'transparent' }}>
        {hosts.length === 0 ? (
          <div className="flex-center" style={{ height:'100%', flexDirection:'column', gap:12 }}>
            <div style={{ fontSize:32 }}>🌐</div>
            <div style={{ color:'var(--text3)', fontSize:13 }}>Nessun host rilevato</div>
            <div style={{ color:'var(--text4)', fontSize:12 }}>Clicca su un pulsante subnet per avviare la discovery</div>
          </div>
        ) : (
          <>
            <svg ref={svgRef} style={{ width:'100%', height:'100%', display:'block' }} />
            <NodeTooltip host={tooltip.host} pos={tooltip.pos} />
          </>
        )}
      </div>
    </div>
  );
}
