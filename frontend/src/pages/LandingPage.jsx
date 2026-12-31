import React from 'react';
import { Shield, Cpu, Zap, Activity, ChevronRight, Lock, Search, Target, Layers, Globe, Bot, BarChart2 } from 'lucide-react';

const STATS = [
  { value: '< 1.5s', label: 'Mean Time to Detect', color: 'var(--accent-cyan)' },
  { value: '< 4.2s', label: 'Mean Time to Respond', color: 'var(--accent-purple)' },
  { value: '99.2%', label: 'Detection Precision', color: 'var(--severity-low)' },
  { value: '12', label: 'Microservices Active', color: 'var(--accent-amber)' },
];

const FEATURES = [
  { icon: Cpu, color: 'var(--accent-cyan)', title: 'Multi-Vector AI Detection', desc: 'Integrated Random Forest, IsolationForest, and NLP classifiers processing 78 CICIDS2017 flow features for NIDS, malware, phishing, and anomaly detection.' },
  { icon: Zap, color: 'var(--accent-purple)', title: 'Automated Response Playbooks', desc: '5 state-machine playbooks executing Block IP, Quarantine File, Kill Process, Rate Limiting, and Device Isolation in under 4.2 seconds.' },
  { icon: Bot, color: 'var(--accent-blue)', title: 'AI Security Copilot', desc: 'Natural language incident explanations, remediation guidance, and executive summary generation powered by LLM query parser.' },
  { icon: Globe, color: 'var(--severity-high)', title: 'Threat Intelligence Fusion', desc: 'GeoIP geolocation, Tor exit node detection, MITRE ATT&CK mapping, and Abuse.ch threat feed correlation in real time.' },
  { icon: Target, color: 'var(--severity-critical)', title: 'Dynamic Risk Matrix', desc: '5-tier composite risk scoring (0–100) factoring asset criticality, confidence, threat feeds, and lateral movement indicators.' },
  { icon: BarChart2, color: 'var(--severity-low)', title: 'SLA Compliance & Reporting', desc: 'MTTD/MTTR tracking, ISO 27001 / SOC 2 / NIST CSF compliance scoring, CSV telemetry exports, and executive JSON reports.' },
];

export const LandingPage = ({ onNavigate }) => {
  return (
    <div style={{ minHeight: '100vh', background: 'var(--bg-void)', color: '#fff', overflow: 'auto' }}>
      {/* ── Background Orbs ─────────── */}
      <div style={{ position: 'fixed', inset: 0, pointerEvents: 'none', zIndex: 0 }}>
        <div style={{ position: 'absolute', width: '600px', height: '600px', borderRadius: '50%', background: 'radial-gradient(circle, rgba(0,242,254,0.06) 0%, transparent 70%)', top: '-200px', left: '-100px', animation: 'float 8s ease-in-out infinite' }} />
        <div style={{ position: 'absolute', width: '500px', height: '500px', borderRadius: '50%', background: 'radial-gradient(circle, rgba(168,85,247,0.06) 0%, transparent 70%)', bottom: '-150px', right: '-100px', animation: 'float 10s ease-in-out infinite reverse' }} />
      </div>

      {/* ── Navbar ─────────── */}
      <nav style={{ position: 'relative', zIndex: 10, display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '20px 48px', borderBottom: '1px solid var(--border-glass)', backdropFilter: 'blur(12px)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
          <div className="brand-logo"><Shield size={20} /></div>
          <span style={{ fontWeight: 800, fontSize: '1.15rem', letterSpacing: '-0.3px', background: 'linear-gradient(135deg, #fff 40%, var(--accent-cyan))', WebkitBackgroundClip: 'text', WebkitTextFillColor: 'transparent' }}>SentinelAI XDR</span>
        </div>
        <div style={{ display: 'flex', gap: '12px' }}>
          <button onClick={() => onNavigate('login')} className="btn btn-ghost" style={{ fontSize: '0.85rem' }}>Sign In</button>
          <button onClick={() => onNavigate('dashboard')} className="btn btn-primary" style={{ padding: '10px 22px' }}>
            Launch SOC Dashboard <ChevronRight size={16} />
          </button>
        </div>
      </nav>

      {/* ── Hero ─────────── */}
      <div style={{ position: 'relative', zIndex: 5, maxWidth: '1100px', margin: '0 auto', textAlign: 'center', padding: '80px 24px 40px' }}>
        <div className="animate-in">
          <div className="badge info" style={{ marginBottom: '20px', display: 'inline-flex', fontSize: '0.68rem', padding: '5px 14px' }}>
            🏆 SIH Grand Finalist · IEEE Architecture · 12 Microservices
          </div>
          <h1 style={{
            fontSize: 'clamp(2.2rem, 5vw, 3.8rem)',
            fontWeight: 900,
            lineHeight: 1.08,
            marginBottom: '24px',
            letterSpacing: '-1.5px',
            background: 'linear-gradient(135deg, #ffffff 20%, var(--accent-cyan) 60%, var(--accent-purple) 90%)',
            WebkitBackgroundClip: 'text',
            WebkitTextFillColor: 'transparent',
          }}>
            Autonomous Cyber Defense<br />Powered by AI Extended Response
          </h1>
          <p style={{ fontSize: '1.1rem', color: 'var(--text-secondary)', maxWidth: '700px', margin: '0 auto 36px', lineHeight: 1.7 }}>
            Detect threats in <strong style={{ color: 'var(--accent-cyan)' }}>1.5 seconds</strong>, respond in <strong style={{ color: 'var(--accent-purple)' }}>4.2 seconds</strong>. SentinelAI XDR unifies multi-vector AI detection, threat intelligence enrichment, dynamic risk scoring, and automated response playbooks into one closed-loop autonomous platform.
          </p>
        </div>

        <div className="animate-in stagger-2" style={{ display: 'flex', justifyContent: 'center', gap: '14px', marginBottom: '60px' }}>
          <button onClick={() => onNavigate('dashboard')} className="btn btn-primary" style={{ padding: '14px 30px', fontSize: '0.95rem' }}>
            Launch AI-SOC Dashboard <ChevronRight size={18} />
          </button>
          <button onClick={() => onNavigate('simulation-lab')} className="btn btn-secondary" style={{ padding: '14px 30px', fontSize: '0.95rem' }}>
            Attack Simulation Lab <Zap size={18} />
          </button>
        </div>

        {/* Live Stats Row */}
        <div className="grid-4 animate-in stagger-3" style={{ maxWidth: '900px', margin: '0 auto 60px' }}>
          {STATS.map((s) => (
            <div key={s.label} className="glass-card" style={{ textAlign: 'center', padding: '20px 16px' }}>
              <div className="stat-value" style={{ color: s.color }}>{s.value}</div>
              <div className="stat-sublabel">{s.label}</div>
            </div>
          ))}
        </div>
      </div>

      {/* ── Feature Grid ─────────── */}
      <div style={{ position: 'relative', zIndex: 5, maxWidth: '1100px', margin: '0 auto', padding: '0 24px 80px' }}>
        <div style={{ textAlign: 'center', marginBottom: '40px' }}>
          <h2 style={{ fontSize: '1.8rem', fontWeight: 800, letterSpacing: '-0.5px', marginBottom: '10px' }}>Platform Capabilities</h2>
          <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem' }}>End-to-end autonomous threat lifecycle management</p>
        </div>
        <div className="grid-3">
          {FEATURES.map((f, i) => {
            const Icon = f.icon;
            return (
              <div key={f.title} className={`glass-card animate-in stagger-${i % 5 + 1}`} style={{ padding: '28px', cursor: 'default' }}>
                <div style={{
                  width: 44, height: 44,
                  borderRadius: 'var(--radius-md)',
                  background: `${f.color}12`,
                  border: `1px solid ${f.color}30`,
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  marginBottom: '16px'
                }}>
                  <Icon size={22} color={f.color} />
                </div>
                <h3 style={{ fontSize: '1rem', fontWeight: 700, marginBottom: '8px', letterSpacing: '-0.2px' }}>{f.title}</h3>
                <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', lineHeight: 1.6 }}>{f.desc}</p>
              </div>
            );
          })}
        </div>
      </div>

      {/* ── Footer ─────────── */}
      <div style={{ position: 'relative', zIndex: 5, borderTop: '1px solid var(--border-glass)', padding: '24px 48px', textAlign: 'center', color: 'var(--text-dim)', fontSize: '0.75rem' }}>
        SentinelAI XDR v3.0 · Autonomous Cyber Defense Platform · IEEE Architecture
      </div>
    </div>
  );
};
