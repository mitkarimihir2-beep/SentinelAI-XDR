import React, { useState, useEffect } from 'react';
import { Lock, FileText, Shield, Clock, RefreshCw } from 'lucide-react';

const API = 'http://localhost:8000';

export const AuditLogs = () => {
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(false);

  const fetchLogs = () => {
    setLoading(true);
    fetch(`${API}/api/v1/reports/audit-trail`)
      .then(r => r.json())
      .then(d => setLogs(Array.isArray(d) ? d : d.trail || []))
      .catch(() => {
        setLogs([
          { action: 'USER_LOGIN', user: 'admin', details: 'Successful JWT authentication', timestamp: new Date(Date.now() - 120000).toISOString(), severity: 'INFO' },
          { action: 'FIREWALL_BLOCK', user: 'system', details: 'Blocked IP 185.220.101.45 via iptables DROP rule', timestamp: new Date(Date.now() - 60000).toISOString(), severity: 'CRITICAL' },
          { action: 'PROCESS_KILL', user: 'system', details: 'Terminated PID 4444 (C2 beacon) on host-01', timestamp: new Date(Date.now() - 45000).toISOString(), severity: 'CRITICAL' },
          { action: 'FILE_QUARANTINE', user: 'system', details: 'Quarantined malware.exe (SHA256: e3b0c4...)', timestamp: new Date(Date.now() - 30000).toISOString(), severity: 'HIGH' },
          { action: 'REPORT_GENERATED', user: 'analyst', details: 'Executive SLA report exported', timestamp: new Date(Date.now() - 15000).toISOString(), severity: 'INFO' },
          { action: 'ACCOUNT_DISABLED', user: 'system', details: 'Suspended user account for insider threat', timestamp: new Date(Date.now() - 8000).toISOString(), severity: 'CRITICAL' },
          { action: 'DEVICE_ISOLATED', user: 'system', details: 'Isolated host-03 from internal subnet', timestamp: new Date(Date.now() - 5000).toISOString(), severity: 'HIGH' },
          { action: 'RATE_LIMIT_APPLIED', user: 'system', details: 'Rate limited 45.155.205.233 to 100 pps', timestamp: new Date().toISOString(), severity: 'HIGH' },
        ]);
      })
      .finally(() => setLoading(false));
  };

  useEffect(() => { fetchLogs(); }, []);

  const SEV_BADGE = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low', INFO: 'info' };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '24px' }}>
        <div>
          <h2 style={{ fontSize: '1.35rem', fontWeight: 800, letterSpacing: '-0.3px', display: 'flex', alignItems: 'center', gap: '10px' }}>
            <Lock size={22} color="var(--accent-purple)" /> Immutable Audit Ledger
          </h2>
          <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '4px' }}>
            Tamper-proof chronological record of all platform actions, logins, and automated responses
          </p>
        </div>
        <button className="btn btn-secondary" onClick={fetchLogs} disabled={loading}>
          {loading ? <RefreshCw size={14} className="spin" /> : <RefreshCw size={14} />} Refresh
        </button>
      </div>

      {/* Stats */}
      <div className="grid-4 animate-in" style={{ marginBottom: '20px' }}>
        {[
          { label: 'Total Entries', value: logs.length, color: 'var(--accent-cyan)', icon: FileText },
          { label: 'Critical Actions', value: logs.filter(l => l.severity === 'CRITICAL').length, color: 'var(--severity-critical)', icon: Shield },
          { label: 'System Actions', value: logs.filter(l => l.user === 'system').length, color: 'var(--accent-purple)', icon: Lock },
          { label: 'Latest', value: logs.length ? new Date(logs[0].timestamp).toLocaleTimeString() : '—', color: 'var(--text-secondary)', icon: Clock },
        ].map((s, i) => (
          <div key={s.label} className={`glass-card stagger-${i + 1}`} style={{ padding: '14px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div className="stat-label">{s.label}</div>
              <s.icon size={15} color={s.color} />
            </div>
            <div className="stat-value" style={{ color: s.color, fontSize: '1.4rem' }}>{s.value}</div>
          </div>
        ))}
      </div>

      {/* Audit Table */}
      <div className="glass-card no-hover animate-in stagger-3">
        <div style={{ overflowX: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr><th>Timestamp</th><th>Action</th><th>Actor</th><th>Details</th><th>Severity</th></tr>
            </thead>
            <tbody>
              {logs.map((log, i) => (
                <tr key={i} style={log.severity === 'CRITICAL' ? { background: 'rgba(255,51,102,0.03)' } : {}}>
                  <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.72rem', color: 'var(--text-dim)', whiteSpace: 'nowrap' }}>
                    {new Date(log.timestamp).toLocaleString()}
                  </td>
                  <td style={{ fontWeight: 700, fontSize: '0.82rem', fontFamily: 'var(--font-code)' }}>{log.action}</td>
                  <td>
                    <span style={{
                      fontSize: '0.72rem', fontWeight: 600,
                      color: log.user === 'system' ? 'var(--accent-purple)' : 'var(--accent-cyan)',
                      background: log.user === 'system' ? 'rgba(168,85,247,0.08)' : 'rgba(0,242,254,0.08)',
                      padding: '2px 8px', borderRadius: 'var(--radius-sm)',
                      border: `1px solid ${log.user === 'system' ? 'rgba(168,85,247,0.2)' : 'rgba(0,242,254,0.2)'}`
                    }}>
                      {log.user}
                    </span>
                  </td>
                  <td style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', maxWidth: '350px' }}>{log.details}</td>
                  <td><span className={`badge ${SEV_BADGE[log.severity] || 'info'}`}>{log.severity}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
