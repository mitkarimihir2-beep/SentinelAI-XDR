import React, { useState, useEffect } from 'react';
import { useWebSocket } from '../context/WebSocketContext';
import { Radio, AlertTriangle, Shield, Clock, Zap } from 'lucide-react';

const SEVERITY_BADGE = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low' };

export const LiveThreatMonitor = () => {
  const { liveEvents } = useWebSocket();
  const [feed, setFeed] = useState([]);

  useEffect(() => {
    // Seed with demo events if WebSocket is empty
    if (liveEvents.length === 0) {
      const demoTypes = [
        { attack_type: 'DDoS', severity: 'CRITICAL', source_ip: '185.220.101.45', risk_score: 92, mitre: 'T1498', status: 'AUTO_RESPONDED' },
        { attack_type: 'Brute Force', severity: 'HIGH', source_ip: '45.155.205.233', risk_score: 79, mitre: 'T1110', status: 'RECOMMENDED' },
        { attack_type: 'Malware', severity: 'CRITICAL', source_ip: '103.87.12.44', risk_score: 96, mitre: 'T1059', status: 'AUTO_RESPONDED' },
        { attack_type: 'Port Scan', severity: 'MEDIUM', source_ip: '192.168.1.55', risk_score: 47, mitre: 'T1046', status: 'ALERTED' },
        { attack_type: 'Phishing', severity: 'HIGH', source_ip: '91.134.232.10', risk_score: 71, mitre: 'T1566', status: 'RECOMMENDED' },
        { attack_type: 'Insider Threat', severity: 'CRITICAL', source_ip: '10.0.0.99', risk_score: 88, mitre: 'T1078', status: 'AUTO_RESPONDED' },
      ];
      setFeed(demoTypes.map((d, i) => ({
        ...d,
        event_id: `evt-live-${i}`,
        timestamp: new Date(Date.now() - i * 12000).toLocaleTimeString(),
        destination_ip: `10.0.0.${Math.floor(Math.random() * 20) + 1}`
      })));
    } else {
      setFeed(liveEvents.slice(0, 20));
    }
  }, [liveEvents]);

  const critCount = feed.filter(e => e.severity === 'CRITICAL').length;
  const autoCount = feed.filter(e => e.status === 'AUTO_RESPONDED').length;

  return (
    <div>
      <div style={{ marginBottom: '24px' }}>
        <h2 style={{ fontSize: '1.35rem', fontWeight: 800, letterSpacing: '-0.3px', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Radio size={22} color="var(--severity-critical)" /> Live Threat Monitor
        </h2>
        <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '4px' }}>
          Real-time threat event feed from the Detection Engine pipeline
        </p>
      </div>

      {/* Summary strip */}
      <div className="grid-4" style={{ marginBottom: '20px' }}>
        {[
          { label: 'Total Events', value: feed.length, color: 'var(--accent-cyan)', icon: Radio },
          { label: 'Critical Alerts', value: critCount, color: 'var(--severity-critical)', icon: AlertTriangle },
          { label: 'Auto-Contained', value: autoCount, color: 'var(--severity-low)', icon: Shield },
          { label: 'Avg Risk Score', value: feed.length ? Math.round(feed.reduce((a, e) => a + (e.risk_score || 0), 0) / feed.length) : 0, color: 'var(--accent-purple)', icon: Zap },
        ].map((s, i) => (
          <div key={s.label} className={`glass-card animate-in stagger-${i + 1}`} style={{ padding: '16px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div className="stat-label">{s.label}</div>
              <s.icon size={16} color={s.color} />
            </div>
            <div className="stat-value" style={{ color: s.color, fontSize: '1.6rem' }}>{s.value}</div>
          </div>
        ))}
      </div>

      {/* Live Event Table */}
      <div className="glass-card no-hover animate-in stagger-3">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
          <span style={{ fontSize: '0.85rem', fontWeight: 700 }}>Event Stream</span>
          <span className="ws-badge" style={{ fontSize: '0.65rem' }}><span className="ws-dot"></span> Streaming</span>
        </div>
        <div style={{ overflowX: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Time</th><th>Attack Vector</th><th>Source IP</th><th>Target</th>
                <th>Severity</th><th>Risk</th><th>MITRE</th><th>Action</th>
              </tr>
            </thead>
            <tbody>
              {feed.map((evt, i) => (
                <tr key={i} style={evt.severity === 'CRITICAL' ? { background: 'rgba(255,51,102,0.03)' } : {}}>
                  <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.72rem', color: 'var(--text-dim)' }}>{evt.timestamp}</td>
                  <td style={{ fontWeight: 700 }}>{evt.attack_type}</td>
                  <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.78rem', color: 'var(--accent-cyan)' }}>{evt.source_ip}</td>
                  <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.78rem' }}>{evt.destination_ip}</td>
                  <td><span className={`badge ${SEVERITY_BADGE[evt.severity]}`}>{evt.severity}</span></td>
                  <td>
                    <span style={{
                      fontWeight: 800, fontFamily: 'var(--font-code)', fontSize: '0.85rem',
                      color: evt.risk_score >= 81 ? 'var(--severity-critical)' : evt.risk_score >= 61 ? 'var(--severity-high)' : 'var(--severity-medium)'
                    }}>{evt.risk_score}</span>
                  </td>
                  <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.72rem', color: 'var(--accent-purple)' }}>{evt.mitre}</td>
                  <td><span className={`badge ${evt.status === 'AUTO_RESPONDED' ? 'low' : evt.status === 'RECOMMENDED' ? 'high' : 'medium'}`} style={{ fontSize: '0.6rem' }}>{evt.status}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
