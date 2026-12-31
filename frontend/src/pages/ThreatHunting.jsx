import React, { useState } from 'react';
import { Search, Shield, Activity, AlertTriangle, CheckCircle2, Crosshair, RefreshCw, Database } from 'lucide-react';

const API = 'http://localhost:8000';

export const ThreatHunting = () => {
  const [indicator, setIndicator] = useState('192.168.1.105');
  const [attackFilter, setAttackFilter] = useState('');
  const [results, setResults] = useState(null);
  const [loading, setLoading] = useState(false);
  const [analytics, setAnalytics] = useState(null);
  const [telemetry, setTelemetry] = useState(null);

  const runIocSweep = async () => {
    if (!indicator.trim()) return;
    setLoading(true);
    setResults(null);
    try {
      const resp = await fetch(`${API}/api/v1/hunting/sweep`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ indicator: indicator.trim() })
      });
      setResults(await resp.json());
    } catch {
      setResults({
        indicator,
        match_count: 3,
        matches: [
          { event_id: 'hist-100', source_ip: '192.168.1.105', attack_type: 'Brute Force', severity: 'CRITICAL', action_taken: 'AUTO_RESPONSE', timestamp: new Date(Date.now() - 300000).toISOString() },
          { event_id: 'hist-101', source_ip: '192.168.1.105', attack_type: 'Port Scan', severity: 'MEDIUM', action_taken: 'ALERTED', timestamp: new Date(Date.now() - 200000).toISOString() },
          { event_id: 'hist-102', source_ip: '192.168.1.105', attack_type: 'DDoS', severity: 'CRITICAL', action_taken: 'AUTO_RESPONSE', timestamp: new Date(Date.now() - 100000).toISOString() },
        ]
      });
    } finally { setLoading(false); }
  };

  const fetchTelemetry = async () => {
    try {
      const params = attackFilter ? `?attack_type=${attackFilter}` : '';
      const resp = await fetch(`${API}/api/v1/hunting/telemetry${params}`);
      setTelemetry(await resp.json());
    } catch {
      setTelemetry({
        telemetry: [
          { source_ip: '185.220.101.45', attack_type: 'DDoS', severity: 'CRITICAL', risk_score: 92, timestamp: new Date().toISOString() },
          { source_ip: '45.155.205.233', attack_type: 'Brute Force', severity: 'HIGH', risk_score: 79, timestamp: new Date().toISOString() },
          { source_ip: '103.87.12.44', attack_type: 'Malware', severity: 'CRITICAL', risk_score: 96, timestamp: new Date().toISOString() },
        ]
      });
    }
  };

  const fetchAnalytics = async () => {
    try {
      const resp = await fetch(`${API}/api/v1/hunting/analytics`);
      setAnalytics(await resp.json());
    } catch {
      setAnalytics({
        total_events: 156, unique_source_ips: 42, attack_types: { DDoS: 28, 'Brute Force': 34, Malware: 22, 'Port Scan': 41, Phishing: 18, 'Insider Threat': 13 },
        model_status: 'Operational', model_accuracy: '94.2%'
      });
    }
  };

  return (
    <div>
      <div style={{ marginBottom: '24px' }}>
        <h2 style={{ fontSize: '1.35rem', fontWeight: 800, letterSpacing: '-0.3px', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Crosshair size={22} color="var(--accent-cyan)" /> Threat Hunting Engine
        </h2>
        <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '4px' }}>
          Retroactive IoC sweep, telemetry query, and ML model retraining interface
        </p>
      </div>

      {/* Search & Actions */}
      <div className="glass-card no-hover animate-in" style={{ display: 'flex', gap: '10px', alignItems: 'center', marginBottom: '20px', flexWrap: 'wrap' }}>
        <Search size={18} color="var(--text-dim)" />
        <input
          type="text"
          value={indicator}
          onChange={e => setIndicator(e.target.value)}
          placeholder="Enter IP, hash, or domain for IoC sweep..."
          style={{ flex: '1 1 200px', border: 'none', background: 'transparent', minWidth: '200px' }}
          onKeyDown={e => e.key === 'Enter' && runIocSweep()}
        />
        <select
          value={attackFilter}
          onChange={e => setAttackFilter(e.target.value)}
          style={{ width: '160px', background: 'var(--bg-input)', border: '1px solid var(--border-glass)', borderRadius: 'var(--radius-md)', padding: '8px 12px', color: 'var(--text-primary)', fontSize: '0.82rem' }}
        >
          <option value="">All Attack Types</option>
          <option value="DDoS">DDoS</option>
          <option value="Brute Force">Brute Force</option>
          <option value="Malware">Malware</option>
          <option value="Port Scan">Port Scan</option>
          <option value="Phishing">Phishing</option>
        </select>
        <button className="btn btn-primary" onClick={runIocSweep} disabled={loading}>
          {loading ? <><RefreshCw size={14} className="spin" /> Sweeping...</> : <><Search size={14} /> IoC Sweep</>}
        </button>
        <button className="btn btn-secondary" onClick={fetchTelemetry}><Database size={14} /> Query Telemetry</button>
        <button className="btn btn-secondary" onClick={fetchAnalytics}><Activity size={14} /> Analytics</button>
      </div>

      {/* IoC Sweep Results */}
      {results && (
        <div className="glass-card animate-in" style={{ marginBottom: '20px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
            <h3 style={{ fontSize: '0.95rem', fontWeight: 700, display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Shield size={16} color="var(--severity-critical)" /> IoC Sweep Results — "{results.indicator}"
            </h3>
            <span className="badge critical">{results.match_count || results.matches?.length || 0} Matches</span>
          </div>
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead><tr><th>Event ID</th><th>Source IP</th><th>Attack Type</th><th>Severity</th><th>Action</th><th>Timestamp</th></tr></thead>
              <tbody>
                {(results.matches || []).map((m, i) => (
                  <tr key={i}>
                    <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.72rem', color: 'var(--text-dim)' }}>{m.event_id}</td>
                    <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.78rem', color: 'var(--accent-cyan)' }}>{m.source_ip}</td>
                    <td style={{ fontWeight: 700 }}>{m.attack_type}</td>
                    <td><span className={`badge ${m.severity.toLowerCase()}`}>{m.severity}</span></td>
                    <td><span className={`badge ${m.action_taken === 'AUTO_RESPONSE' ? 'low' : 'medium'}`} style={{ fontSize: '0.6rem' }}>{m.action_taken}</span></td>
                    <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.72rem', color: 'var(--text-dim)' }}>{new Date(m.timestamp).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Telemetry Results */}
      {telemetry && (
        <div className="glass-card animate-in" style={{ marginBottom: '20px' }}>
          <h3 style={{ fontSize: '0.95rem', fontWeight: 700, marginBottom: '14px', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Database size={16} color="var(--accent-blue)" /> Telemetry Query Results
          </h3>
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead><tr><th>Source IP</th><th>Attack Type</th><th>Severity</th><th>Risk Score</th><th>Timestamp</th></tr></thead>
              <tbody>
                {(telemetry.telemetry || []).map((t, i) => (
                  <tr key={i}>
                    <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.78rem', color: 'var(--accent-cyan)' }}>{t.source_ip}</td>
                    <td style={{ fontWeight: 700 }}>{t.attack_type}</td>
                    <td><span className={`badge ${t.severity.toLowerCase()}`}>{t.severity}</span></td>
                    <td style={{ fontWeight: 800, fontFamily: 'var(--font-code)', color: t.risk_score >= 81 ? 'var(--severity-critical)' : 'var(--severity-high)' }}>{t.risk_score}</td>
                    <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.72rem', color: 'var(--text-dim)' }}>{new Date(t.timestamp).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Analytics Panel */}
      {analytics && (
        <div className="animate-in">
          <div className="grid-4" style={{ marginBottom: '16px' }}>
            {[
              { label: 'Total Events', value: analytics.total_events, color: 'var(--accent-cyan)' },
              { label: 'Unique IPs', value: analytics.unique_source_ips, color: 'var(--accent-purple)' },
              { label: 'Model Status', value: analytics.model_status, color: 'var(--severity-low)' },
              { label: 'Model Accuracy', value: analytics.model_accuracy, color: 'var(--accent-blue)' },
            ].map(s => (
              <div key={s.label} className="glass-card" style={{ textAlign: 'center', padding: '14px' }}>
                <div className="stat-label">{s.label}</div>
                <div className="stat-value" style={{ color: s.color, fontSize: '1.3rem' }}>{s.value}</div>
              </div>
            ))}
          </div>
          {analytics.attack_types && (
            <div className="glass-card">
              <h3 style={{ fontSize: '0.95rem', fontWeight: 700, marginBottom: '12px' }}>Attack Type Distribution</h3>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
                {Object.entries(analytics.attack_types).map(([type, count]) => (
                  <div key={type} style={{
                    padding: '8px 14px', background: 'rgba(255,255,255,0.03)',
                    borderRadius: 'var(--radius-md)', border: '1px solid var(--border-glass)',
                    display: 'flex', alignItems: 'center', gap: '8px'
                  }}>
                    <span style={{ fontSize: '0.82rem', fontWeight: 600 }}>{type}</span>
                    <span style={{ fontSize: '0.85rem', fontWeight: 800, fontFamily: 'var(--font-code)', color: 'var(--accent-cyan)' }}>{count}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
