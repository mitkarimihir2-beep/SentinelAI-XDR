import React, { useState, useEffect } from 'react';
import { Sliders, Server, Save, CheckCircle2, RefreshCw } from 'lucide-react';

const API = 'http://localhost:8000';

export const SystemSettings = () => {
  const [autoThreshold, setAutoThreshold] = useState(81);
  const [recommendThreshold, setRecommendThreshold] = useState(61);
  const [saved, setSaved] = useState(false);
  const [services, setServices] = useState([
    { name: 'API Gateway', port: 8000, up: true },
    { name: 'Identity Service', port: 8001, up: true },
    { name: 'Detection Engine', port: 8002, up: true },
    { name: 'Intelligence Engine', port: 8003, up: true },
    { name: 'Decision Engine', port: 8004, up: true },
    { name: 'Response Orchestrator', port: 8005, up: true },
    { name: 'AI Copilot Engine', port: 8006, up: true },
    { name: 'Threat Hunting Engine', port: 8007, up: true },
    { name: 'Simulation Engine', port: 8008, up: true },
    { name: 'Reporting Service', port: 8009, up: true },
    { name: 'Packet Capture Engine', port: 8010, up: true },
    { name: 'Notification Service', port: 8011, up: true },
  ]);

  useEffect(() => {
    // Check real health for all microservices
    Promise.allSettled(
      services.map(s => fetch(`http://localhost:${s.port}/health`).then(r => r.ok))
    ).then(results => {
      setServices(prev =>
        prev.map((s, i) => ({
          ...s,
          up: results[i].status === 'fulfilled' && results[i].value
        }))
      );
    });
  }, []);

  const handleSaveSettings = () => {
    setSaved(true);
    setTimeout(() => setSaved(false), 3000);
  };

  return (
    <div>
      <div style={{ marginBottom: '20px' }}>
        <h2 style={{ fontSize: '1.4rem', fontWeight: 800 }}>System Settings &amp; Platform Health</h2>
        <p style={{ fontSize: '0.875rem', color: 'var(--text-muted)' }}>
          Microservice status monitoring &amp; dynamic 5-tier Risk Matrix threshold tuning
        </p>
      </div>

      {/* Microservices Health Matrix */}
      <div className="glass-card" style={{ marginBottom: '24px' }}>
        <h3 style={{ fontSize: '1.1rem', fontWeight: 700, marginBottom: '16px', display: 'flex', alignItems: 'center', gap: '8px' }}>
          <Server color="var(--accent-cyan)" /> Microservices Health Check Matrix
        </h3>
        <div className="grid-4">
          {services.map((s) => (
            <div key={s.name} style={{ background: 'rgba(255,255,255,0.03)', padding: '12px', borderRadius: '8px', border: '1px solid var(--border-glass)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div>
                <span style={{ fontSize: '0.85rem', fontWeight: 600, display: 'block' }}>{s.name}</span>
                <span style={{ fontSize: '0.72rem', color: 'var(--text-dim)', fontFamily: 'var(--font-code)' }}>Port :{s.port}</span>
              </div>
              <span className={`badge ${s.up ? 'low' : 'critical'}`}>
                {s.up ? 'ONLINE' : 'OFFLINE'}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Threshold Configuration */}
      <div className="glass-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px' }}>
          <h3 style={{ fontSize: '1.1rem', fontWeight: 700, display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Sliders color="var(--accent-purple)" /> Dynamic Risk Matrix Threshold Configuration
          </h3>
          <button className="btn btn-primary" onClick={handleSaveSettings} style={{ padding: '8px 16px', fontSize: '0.82rem' }}>
            {saved ? <><CheckCircle2 size={15} style={{ marginRight: 6 }} /> Saved!</> : <><Save size={15} style={{ marginRight: 6 }} /> Save Configuration</>}
          </button>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
          {/* Slider 1: Auto-Response */}
          <div style={{ background: 'rgba(255, 51, 102, 0.06)', border: '1px solid rgba(255, 51, 102, 0.2)', padding: '16px', borderRadius: '8px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
              <label style={{ fontSize: '0.9rem', color: 'var(--severity-critical)', fontWeight: 700 }}>
                ⚡ Auto-Response Containment Threshold
              </label>
              <span style={{ fontSize: '1.1rem', fontWeight: 800, color: 'var(--severity-critical)', fontFamily: 'var(--font-code)' }}>
                &ge; {autoThreshold} / 100
              </span>
            </div>
            <input
              type="range"
              min="70"
              max="95"
              value={autoThreshold}
              onChange={(e) => {
                const val = parseInt(e.target.value);
                setAutoThreshold(val);
                if (val <= recommendThreshold) {
                  setRecommendThreshold(val - 10);
                }
              }}
              style={{ width: '100%', cursor: 'pointer', accentColor: 'var(--severity-critical)' }}
            />
            <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '8px' }}>
              Events with dynamic Risk Score &ge; <strong>{autoThreshold}</strong> will instantly trigger automated firewall blocks, file quarantines, and process termination playbooks without analyst intervention.
            </p>
          </div>

          {/* Slider 2: Recommend Response */}
          <div style={{ background: 'rgba(255, 153, 0, 0.06)', border: '1px solid rgba(255, 153, 0, 0.2)', padding: '16px', borderRadius: '8px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
              <label style={{ fontSize: '0.9rem', color: 'var(--severity-high)', fontWeight: 700 }}>
                ⚠️ Analyst Recommendation Queue Threshold
              </label>
              <span style={{ fontSize: '1.1rem', fontWeight: 800, color: 'var(--severity-high)', fontFamily: 'var(--font-code)' }}>
                {recommendThreshold} – {autoThreshold - 1} / 100
              </span>
            </div>
            <input
              type="range"
              min="45"
              max={autoThreshold - 5}
              value={recommendThreshold}
              onChange={(e) => setRecommendThreshold(parseInt(e.target.value))}
              style={{ width: '100%', cursor: 'pointer', accentColor: 'var(--severity-high)' }}
            />
            <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '8px' }}>
              Events with Risk Score between <strong>{recommendThreshold}</strong> and <strong>{autoThreshold - 1}</strong> are pushed to the SOC Analyst Approval Queue for 1-click manual response approval.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
