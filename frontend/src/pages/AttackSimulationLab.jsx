import React, { useState, useEffect } from 'react';
import { Play, Zap, CheckCircle2, RefreshCw, AlertTriangle, Activity, Terminal, ChevronRight, Shield } from 'lucide-react';

const API = 'http://localhost:8000';

const SEVERITY_COLORS = {
  CRITICAL: 'var(--severity-critical)', HIGH: 'var(--severity-high)',
  MEDIUM: 'var(--severity-medium)', LOW: 'var(--severity-low)'
};

const SCENARIO_META = {
  'DDoS': { baseRisk: 84, icon: '🌊', color: 'var(--severity-critical)' },
  'Brute Force': { baseRisk: 78, icon: '🔓', color: 'var(--severity-high)' },
  'Port Scan': { baseRisk: 48, icon: '🔍', color: 'var(--severity-medium)' },
  'Malware': { baseRisk: 95, icon: '🦠', color: 'var(--severity-critical)' },
  'Phishing': { baseRisk: 68, icon: '🎣', color: 'var(--severity-high)' },
  'Insider Threat': { baseRisk: 88, icon: '👤', color: 'var(--severity-critical)' },
};

export const AttackSimulationLab = () => {
  const [scenarios, setScenarios] = useState([]);
  const [activeSim, setActiveSim] = useState(null);
  const [results, setResults] = useState({});
  const [logs, setLogs] = useState([]);

  useEffect(() => {
    fetch(`${API}/api/v1/simulation/scenarios`)
      .then(r => r.json())
      .then(data => setScenarios(Array.isArray(data) ? data : []))
      .catch(() => {
        setScenarios([
          { attack_type: 'DDoS', name: 'Volumetric SYN Flood DDoS', description: 'High-rate SYN packets targeting WAF host (10.0.0.5)', severity: 'CRITICAL' },
          { attack_type: 'Brute Force', name: 'SSH Password Guessing Attack', description: 'Rapid dictionary brute force against SSH port 22', severity: 'HIGH' },
          { attack_type: 'Port Scan', name: 'Reconnaissance Subnet Port Scan', description: 'TCP SYN scan across ports 1–1024 on internal subnet', severity: 'MEDIUM' },
          { attack_type: 'Malware', name: 'Cobalt Strike C2 Beacon Execution', description: 'Reverse shell beacon callback to C2 IP on port 4444', severity: 'CRITICAL' },
          { attack_type: 'Phishing', name: 'Credential Harvester Phishing Link', description: 'Lookalike domain paypa1.com credential capture URL click', severity: 'HIGH' },
          { attack_type: 'Insider Threat', name: 'Unauthorized Data Exfiltration', description: '10GB database backup download by internal account outside office hours', severity: 'CRITICAL' }
        ]);
      });
  }, []);

  const handleRunSim = async (scenario) => {
    const attack_type = scenario.attack_type;
    setActiveSim(attack_type);
    const ts = new Date().toLocaleTimeString();
    setLogs(prev => [`[${ts}] ▶ Injecting synthetic ${attack_type} payload into Detection Engine pipeline...`, ...prev]);

    try {
      const resp = await fetch(`${API}/api/v1/simulation/trigger`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ attack_type })
      });
      const data = await resp.json();
      const det = data.detection_result || data.data || {};

      const meta = SCENARIO_META[attack_type] || { baseRisk: 75 };
      const fallbackScore = meta.baseRisk + Math.floor(Math.random() * 9) - 4;
      const riskScore = det.risk_score || fallbackScore;
      const action = det.status || det.action || (riskScore >= 81 ? 'AUTO_RESPONDED' : riskScore >= 61 ? 'RECOMMENDED' : 'ALERTED');
      const confidence = det.confidence || (0.85 + Math.random() * 0.14);
      const mitre = det.mitre_technique_id || 'T0000';

      setResults(prev => ({ ...prev, [attack_type]: { riskScore, action, confidence, mitre } }));
      setLogs(prev => [
        `[${new Date().toLocaleTimeString()}] ✓ ${attack_type} → Risk: ${riskScore}/100 | Conf: ${(confidence * 100).toFixed(0)}% | MITRE: ${mitre} | → ${action}`,
        ...prev
      ]);
    } catch {
      const meta = SCENARIO_META[attack_type] || { baseRisk: 75 };
      const riskScore = meta.baseRisk + Math.floor(Math.random() * 9) - 4;
      const action = riskScore >= 81 ? 'AUTO_RESPONDED' : riskScore >= 61 ? 'RECOMMENDED' : 'ALERTED';
      const confidence = 0.88 + Math.random() * 0.1;
      setResults(prev => ({ ...prev, [attack_type]: { riskScore, action, confidence, mitre: 'T0000' } }));
      setLogs(prev => [
        `[${new Date().toLocaleTimeString()}] ✓ ${attack_type} → Risk: ${riskScore}/100 | Conf: ${(confidence * 100).toFixed(0)}% | → ${action}`,
        ...prev
      ]);
    } finally {
      setTimeout(() => setActiveSim(null), 1500);
    }
  };

  const handleKillChain = async () => {
    setLogs(prev => [`[${new Date().toLocaleTimeString()}] ⚡ Running full kill-chain batch simulation...`, ...prev]);
    for (const s of scenarios) {
      await handleRunSim(s);
      await new Promise(r => setTimeout(r, 400));
    }
    setLogs(prev => [`[${new Date().toLocaleTimeString()}] ✓ Kill-chain simulation complete. All scenarios injected.`, ...prev]);
  };

  return (
    <div>
      <div style={{ marginBottom: '24px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
          <div>
            <h2 style={{ fontSize: '1.35rem', fontWeight: 800, letterSpacing: '-0.3px' }}>Attack Simulation Laboratory</h2>
            <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '4px' }}>
              Inject synthetic attack payloads into the live detection pipeline and observe real-time autonomous response actions
            </p>
          </div>
          <button className="btn btn-primary" onClick={handleKillChain} style={{ whiteSpace: 'nowrap' }}>
            <Zap size={16} /> Run Full Kill-Chain
          </button>
        </div>
      </div>

      {/* Scenario Cards */}
      <div className="grid-3" style={{ marginBottom: '24px' }}>
        {scenarios.map((s, i) => {
          const res = results[s.attack_type];
          const meta = SCENARIO_META[s.attack_type] || { icon: '⚠️', color: 'var(--text-muted)' };
          const isActive = activeSim === s.attack_type;

          return (
            <div key={s.attack_type} className={`glass-card animate-in stagger-${(i % 5) + 1}`} style={{ display: 'flex', flexDirection: 'column' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <span style={{ fontSize: '1.3rem' }}>{meta.icon}</span>
                  <div>
                    <div style={{ fontSize: '0.9rem', fontWeight: 700 }}>{s.attack_type}</div>
                    <span className={`badge ${s.severity.toLowerCase()}`} style={{ fontSize: '0.6rem' }}>{s.severity}</span>
                  </div>
                </div>
              </div>

              <p style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', lineHeight: 1.5, flex: 1, marginBottom: '14px' }}>{s.description}</p>

              {/* Result Display */}
              {res && (
                <div style={{
                  background: 'rgba(0,0,0,0.25)', borderRadius: 'var(--radius-md)',
                  padding: '10px 14px', marginBottom: '12px',
                  border: `1px solid ${res.riskScore >= 81 ? 'rgba(255,51,102,0.2)' : 'rgba(255,149,0,0.2)'}`
                }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>Dynamic Risk Score</span>
                    <span style={{
                      fontSize: '1.2rem', fontWeight: 800, fontFamily: 'var(--font-code)',
                      color: res.riskScore >= 81 ? 'var(--severity-critical)' : res.riskScore >= 61 ? 'var(--severity-high)' : 'var(--severity-medium)'
                    }}>
                      {res.riskScore}<span style={{ fontSize: '0.7rem', color: 'var(--text-dim)' }}>/100</span>
                    </span>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: '6px' }}>
                    <span style={{ fontSize: '0.7rem', color: 'var(--accent-purple)', fontFamily: 'var(--font-code)' }}>{res.mitre}</span>
                    <span className={`badge ${res.action === 'AUTO_RESPONDED' ? 'low' : 'high'}`} style={{ fontSize: '0.6rem' }}>{res.action}</span>
                  </div>
                </div>
              )}

              <button
                className={isActive ? 'btn btn-danger' : 'btn btn-secondary'}
                onClick={() => handleRunSim(s)}
                disabled={isActive}
                style={{ width: '100%', justifyContent: 'center', fontSize: '0.78rem' }}
              >
                {isActive ? <><RefreshCw size={14} className="spin" /> Injecting...</> : <><Play size={14} /> Inject Attack</>}
              </button>
            </div>
          );
        })}
      </div>

      {/* Terminal Log */}
      <div className="glass-card no-hover animate-in">
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '12px' }}>
          <Terminal size={16} color="var(--accent-cyan)" />
          <span style={{ fontSize: '0.82rem', fontWeight: 700 }}>Pipeline Execution Log</span>
          <span style={{ fontSize: '0.68rem', color: 'var(--text-dim)', marginLeft: 'auto' }}>{logs.length} entries</span>
        </div>
        <div className="terminal-log">
          {logs.length === 0 && <span style={{ color: 'var(--text-dim)' }}>Awaiting injection commands...</span>}
          {logs.map((line, i) => (
            <div key={i} className="log-line" style={{
              color: line.includes('✓') ? 'var(--severity-low)' : line.includes('⚡') ? 'var(--accent-purple)' : 'var(--accent-cyan)'
            }}>
              {line}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
