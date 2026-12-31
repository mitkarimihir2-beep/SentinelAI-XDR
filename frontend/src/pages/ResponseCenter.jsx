import React, { useState, useEffect } from 'react';
import { ShieldAlert, Shield, Zap, Clock, CheckCircle2, XCircle } from 'lucide-react';

const API = 'http://localhost:8000';

const PLAYBOOK_INFO = {
  'pb-brute-force': { name: 'Brute Force Playbook', actions: ['Block Source IP', 'Lock User Account', 'Alert SOC'], color: 'var(--severity-high)' },
  'pb-ddos': { name: 'DDoS Playbook', actions: ['Rate Limit IP', 'Engage WAF', 'Alert NOC'], color: 'var(--severity-critical)' },
  'pb-malware': { name: 'Malware Playbook', actions: ['Kill Process', 'Quarantine File', 'Isolate Host'], color: 'var(--severity-critical)' },
  'pb-phishing': { name: 'Phishing Playbook', actions: ['Block Domain', 'Revoke Tokens', 'Notify User'], color: 'var(--severity-high)' },
  'pb-insider-threat': { name: 'Insider Threat Playbook', actions: ['Disable Account', 'Isolate Device', 'Forensic Capture'], color: 'var(--accent-purple)' },
};

export const ResponseCenter = () => {
  const [executions, setExecutions] = useState([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    fetch(`${API}/api/v1/response/executions`)
      .then(r => r.json())
      .then(d => setExecutions(Array.isArray(d) ? d : d.executions || []))
      .catch(() => {
        setExecutions([
          { execution_id: 'exec-001', playbook_id: 'pb-ddos', attack_type: 'DDoS', source_ip: '185.220.101.45', severity: 'CRITICAL', risk_score: 92, status: 'COMPLETED', actions_taken: 3, timestamp: new Date().toISOString() },
          { execution_id: 'exec-002', playbook_id: 'pb-malware', attack_type: 'Malware', source_ip: '103.87.12.44', severity: 'CRITICAL', risk_score: 96, status: 'COMPLETED', actions_taken: 3, timestamp: new Date().toISOString() },
          { execution_id: 'exec-003', playbook_id: 'pb-brute-force', attack_type: 'Brute Force', source_ip: '45.155.205.233', severity: 'HIGH', risk_score: 82, status: 'COMPLETED', actions_taken: 3, timestamp: new Date().toISOString() },
          { execution_id: 'exec-004', playbook_id: 'pb-phishing', attack_type: 'Phishing', source_ip: '91.134.232.10', severity: 'HIGH', risk_score: 71, status: 'PENDING_APPROVAL', actions_taken: 0, timestamp: new Date().toISOString() },
        ]);
      });
  }, []);

  const completed = executions.filter(e => e.status === 'COMPLETED').length;
  const pending = executions.filter(e => e.status === 'PENDING_APPROVAL').length;

  return (
    <div>
      <div style={{ marginBottom: '24px' }}>
        <h2 style={{ fontSize: '1.35rem', fontWeight: 800, letterSpacing: '-0.3px', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <ShieldAlert size={22} color="var(--severity-critical)" /> Response Center
        </h2>
        <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '4px' }}>
          Automated playbook execution history & manual approval queue
        </p>
      </div>

      {/* Stats */}
      <div className="grid-4" style={{ marginBottom: '20px' }}>
        {[
          { label: 'Total Executions', value: executions.length, icon: Zap, color: 'var(--accent-cyan)' },
          { label: 'Auto-Contained', value: completed, icon: CheckCircle2, color: 'var(--severity-low)' },
          { label: 'Pending Approval', value: pending, icon: Clock, color: 'var(--severity-high)' },
          { label: 'Playbooks Active', value: Object.keys(PLAYBOOK_INFO).length, icon: Shield, color: 'var(--accent-purple)' },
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

      {/* Playbook Cards */}
      <div className="grid-3" style={{ marginBottom: '20px' }}>
        {Object.entries(PLAYBOOK_INFO).map(([id, pb], i) => (
          <div key={id} className={`glass-card animate-in stagger-${(i % 5) + 1}`}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '10px' }}>
              <span style={{ fontSize: '0.88rem', fontWeight: 700 }}>{pb.name}</span>
              <span style={{ fontSize: '0.65rem', fontFamily: 'var(--font-code)', color: 'var(--text-dim)' }}>{id}</span>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
              {pb.actions.map((a, j) => (
                <div key={j} style={{
                  display: 'flex', alignItems: 'center', gap: '8px',
                  padding: '6px 10px',
                  background: 'rgba(255,255,255,0.02)',
                  borderRadius: 'var(--radius-sm)',
                  border: '1px solid var(--border-subtle)',
                  fontSize: '0.76rem'
                }}>
                  <span style={{ color: pb.color, fontWeight: 600 }}>→</span> {a}
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>

      {/* Execution History */}
      <div className="glass-card no-hover animate-in">
        <h3 style={{ fontSize: '0.95rem', fontWeight: 700, marginBottom: '14px' }}>Execution History</h3>
        <div style={{ overflowX: 'auto' }}>
          <table className="data-table">
            <thead><tr><th>ID</th><th>Attack</th><th>Source IP</th><th>Severity</th><th>Risk</th><th>Playbook</th><th>Status</th></tr></thead>
            <tbody>
              {executions.map(ex => (
                <tr key={ex.execution_id}>
                  <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.72rem', color: 'var(--text-dim)' }}>{ex.execution_id}</td>
                  <td style={{ fontWeight: 700 }}>{ex.attack_type}</td>
                  <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.78rem', color: 'var(--accent-cyan)' }}>{ex.source_ip}</td>
                  <td><span className={`badge ${ex.severity.toLowerCase()}`}>{ex.severity}</span></td>
                  <td style={{ fontWeight: 800, fontFamily: 'var(--font-code)', color: ex.risk_score >= 81 ? 'var(--severity-critical)' : 'var(--severity-high)' }}>{ex.risk_score}</td>
                  <td style={{ fontSize: '0.75rem', fontFamily: 'var(--font-code)', color: 'var(--accent-purple)' }}>{ex.playbook_id}</td>
                  <td>
                    <span className={`badge ${ex.status === 'COMPLETED' ? 'low' : 'high'}`} style={{ fontSize: '0.6rem' }}>
                      {ex.status === 'COMPLETED' ? '✓ ' : '⏳ '}{ex.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
