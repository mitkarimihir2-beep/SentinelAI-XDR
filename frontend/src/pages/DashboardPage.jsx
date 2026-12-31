import React, { useState, useEffect } from 'react';
import { useWebSocket } from '../context/WebSocketContext';
import { Shield, Activity, AlertTriangle, Zap, CheckCircle2, Clock, Server, TrendingUp, ArrowUpRight, ArrowDownRight } from 'lucide-react';

const API = 'http://localhost:8000';

const KPI_CARDS = [
  { key: 'threats', label: 'Threats Ingested', icon: Activity, color: 'var(--accent-cyan)', fallback: '142', trend: '+14.2%', trendUp: true, sub: 'Last 24 hours' },
  { key: 'mttd', label: 'MTTD', icon: Clock, color: 'var(--accent-blue)', fallback: '1.45s', trend: '-0.3s', trendUp: true, sub: 'Mean Time to Detect' },
  { key: 'mttr', label: 'MTTR', icon: Zap, color: 'var(--accent-purple)', fallback: '4.20s', trend: '-1.1s', trendUp: true, sub: 'Mean Time to Respond' },
  { key: 'containment', label: 'Containment Rate', icon: CheckCircle2, color: 'var(--severity-low)', fallback: '92.5%', trend: '+2.1%', trendUp: true, sub: 'Autonomous Actions' },
];

const RISK_TIERS = [
  { range: '81–100', label: 'Auto Response', desc: 'Executes Firewall & Endpoint Playbooks', color: 'var(--severity-critical)', bg: 'rgba(255,51,102,0.08)' },
  { range: '61–80', label: 'Recommend Response', desc: 'Pushes to SOC Analyst Approval Queue', color: 'var(--severity-high)', bg: 'rgba(255,149,0,0.08)' },
  { range: '41–60', label: 'Alert', desc: 'Dashboard Alert Notification', color: 'var(--severity-medium)', bg: 'rgba(251,191,36,0.08)' },
  { range: '21–40', label: 'Log', desc: 'Telemetry Store Write', color: 'var(--severity-low)', bg: 'rgba(0,204,102,0.08)' },
  { range: '0–20', label: 'Ignore', desc: 'Low noise suppressed', color: 'var(--text-dim)', bg: 'rgba(255,255,255,0.03)' },
];

export const DashboardPage = () => {
  const { liveEvents } = useWebSocket();
  const [incidents, setIncidents] = useState([]);
  const [slaMetrics, setSlaMetrics] = useState(null);
  const [serviceHealth, setServiceHealth] = useState([]);

  useEffect(() => {
    fetch(`${API}/api/v1/incidents`)
      .then(res => res.json())
      .then(data => setIncidents(data.items || []))
      .catch(() => {});

    fetch(`${API}/api/v1/reports/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ incidents: [] })
    })
      .then(r => r.json())
      .then(d => setSlaMetrics(d.metrics))
      .catch(() => {});

    const services = [
      { name: 'Gateway', port: 8000 }, { name: 'Identity', port: 8001 },
      { name: 'Detection', port: 8002 }, { name: 'Intel', port: 8003 },
      { name: 'Decision', port: 8004 }, { name: 'Response', port: 8005 },
      { name: 'Copilot', port: 8006 }, { name: 'Hunting', port: 8007 },
      { name: 'Simulation', port: 8008 }, { name: 'Reports', port: 8009 },
      { name: 'Packets', port: 8010 }, { name: 'Alerts', port: 8011 },
    ];
    Promise.allSettled(
      services.map(s => fetch(`http://localhost:${s.port}/health`).then(r => r.ok))
    ).then(results => {
      setServiceHealth(services.map((s, i) => ({ ...s, up: results[i].status === 'fulfilled' && results[i].value })));
    });
  }, []);

  const getKpiValue = (key) => {
    if (!slaMetrics) return null;
    switch (key) {
      case 'threats': return slaMetrics.total_incidents_processed?.toLocaleString();
      case 'mttd': return slaMetrics.mean_time_to_detect_mttd;
      case 'mttr': return slaMetrics.mean_time_to_respond_mttr;
      case 'containment': return slaMetrics.automation_rate;
      default: return null;
    }
  };

  return (
    <div>
      {/* ── KPI Cards ───────────────────────────── */}
      <div className="grid-4" style={{ marginBottom: '24px' }}>
        {KPI_CARDS.map((kpi, i) => {
          const Icon = kpi.icon;
          return (
            <div key={kpi.key} className={`glass-card glow animate-in stagger-${i + 1}`}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                <div className="stat-label">{kpi.label}</div>
                <div style={{
                  width: 36, height: 36,
                  borderRadius: 'var(--radius-md)',
                  background: `color-mix(in srgb, ${kpi.color} 10%, transparent)`,
                  display: 'flex', alignItems: 'center', justifyContent: 'center'
                }}>
                  <Icon size={18} color={kpi.color} />
                </div>
              </div>
              <div className="stat-value" style={{ color: kpi.color }}>
                {getKpiValue(kpi.key) || kpi.fallback}
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginTop: '4px' }}>
                <span style={{
                  fontSize: '0.72rem',
                  fontWeight: 700,
                  color: kpi.trendUp ? 'var(--severity-low)' : 'var(--severity-critical)',
                  display: 'flex', alignItems: 'center', gap: '2px'
                }}>
                  {kpi.trendUp ? <ArrowUpRight size={12} /> : <ArrowDownRight size={12} />}
                  {kpi.trend}
                </span>
                <span className="stat-sublabel">{kpi.sub}</span>
              </div>
            </div>
          );
        })}
      </div>

      {/* ── Service Health Strip ────────────────── */}
      {serviceHealth.length > 0 && (
        <div className="glass-card no-hover animate-in stagger-3" style={{ marginBottom: '24px', padding: '14px 20px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '10px' }}>
            <Server size={15} color="var(--accent-cyan)" />
            <span style={{ fontSize: '0.72rem', fontWeight: 700, textTransform: 'uppercase', color: 'var(--text-muted)', letterSpacing: '0.8px' }}>
              Microservice Health — {serviceHealth.filter(s => s.up).length}/{serviceHealth.length} Online
            </span>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
            {serviceHealth.map(s => (
              <div key={s.port} style={{
                display: 'flex', alignItems: 'center', gap: '5px',
                padding: '4px 10px',
                background: s.up ? 'rgba(0,204,102,0.06)' : 'rgba(255,51,102,0.06)',
                border: `1px solid ${s.up ? 'rgba(0,204,102,0.2)' : 'rgba(255,51,102,0.2)'}`,
                borderRadius: 'var(--radius-pill)',
                fontSize: '0.72rem',
                transition: 'var(--transition-base)'
              }}>
                <span style={{
                  width: 6, height: 6, borderRadius: '50%',
                  background: s.up ? 'var(--severity-low)' : 'var(--severity-critical)',
                  boxShadow: s.up ? '0 0 6px var(--severity-low)' : '0 0 6px var(--severity-critical)',
                  display: 'inline-block'
                }} />
                <span style={{ fontWeight: 600 }}>{s.name}</span>
                <span style={{ color: 'var(--text-dim)', fontFamily: 'var(--font-code)', fontSize: '0.68rem' }}>:{s.port}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ── Main Content Grid ──────────────────── */}
      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '20px' }}>
        {/* Incident Table */}
        <div className="glass-card animate-in stagger-4">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
            <h3 style={{ fontSize: '1rem', fontWeight: 700, display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Activity size={16} color="var(--accent-cyan)" /> Active Incident Telemetry
            </h3>
            <span className="ws-badge" style={{ fontSize: '0.65rem' }}>
              <span className="ws-dot"></span> Live Stream
            </span>
          </div>

          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Attack Vector</th>
                  <th>Source IP</th>
                  <th>Severity</th>
                  <th>Risk</th>
                  <th>MITRE</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((inc) => (
                  <tr key={inc.incident_id}>
                    <td style={{ fontWeight: 600 }}>{inc.attack_type}</td>
                    <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.78rem', color: 'var(--accent-cyan)' }}>{inc.source_ip}</td>
                    <td><span className={`badge ${inc.severity.toLowerCase()}`}>{inc.severity}</span></td>
                    <td>
                      <span style={{
                        fontWeight: 800, fontFamily: 'var(--font-code)', fontSize: '0.85rem',
                        color: inc.risk_score >= 81 ? 'var(--severity-critical)' : inc.risk_score >= 61 ? 'var(--severity-high)' : 'var(--severity-medium)'
                      }}>
                        {inc.risk_score}
                      </span>
                      <span style={{ fontSize: '0.68rem', color: 'var(--text-dim)' }}>/100</span>
                    </td>
                    <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.72rem', color: 'var(--accent-purple)' }}>{inc.mitre_technique_id}</td>
                    <td>
                      <span className={`badge ${inc.status === 'AUTO_RESPONDED' ? 'low' : 'high'}`} style={{ fontSize: '0.65rem' }}>
                        {inc.status}
                      </span>
                    </td>
                  </tr>
                ))}
                {liveEvents.slice(0, 3).map((evt, idx) => (
                  <tr key={`live-${idx}`} style={{ background: 'rgba(0, 242, 254, 0.03)' }}>
                    <td style={{ fontWeight: 600 }}>{evt.attack_type}</td>
                    <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.78rem', color: 'var(--accent-cyan)' }}>{evt.source_ip}</td>
                    <td><span className={`badge ${evt.severity.toLowerCase()}`}>{evt.severity}</span></td>
                    <td style={{ fontWeight: 800, fontFamily: 'var(--font-code)', color: 'var(--severity-critical)' }}>{evt.risk_score}</td>
                    <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.72rem', color: 'var(--accent-purple)' }}>{evt.mitre_technique_id}</td>
                    <td><span className="badge info" style={{ fontSize: '0.65rem' }}>LIVE</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Risk Matrix Widget */}
        <div className="glass-card animate-in stagger-5">
          <h3 style={{ fontSize: '1rem', fontWeight: 700, marginBottom: '16px', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Shield size={16} color="var(--accent-purple)" /> 5-Tier Decision Matrix
          </h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {RISK_TIERS.map(tier => (
              <div key={tier.range} style={{
                padding: '10px 14px',
                background: tier.bg,
                borderLeft: `3px solid ${tier.color}`,
                borderRadius: 'var(--radius-sm)',
                transition: 'var(--transition-fast)'
              }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: '0.82rem', fontWeight: 700, color: tier.color }}>{tier.label}</span>
                  <span style={{ fontSize: '0.7rem', fontFamily: 'var(--font-code)', color: 'var(--text-dim)' }}>{tier.range}</span>
                </div>
                <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: '2px' }}>{tier.desc}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
