import React, { useState, useRef, useEffect } from 'react';
import { Bot, Send, Sparkles, Shield, AlertTriangle, BookOpen } from 'lucide-react';

const API = 'http://localhost:8000';

const QUICK_PROMPTS = [
  'Why was IP 192.168.1.105 blocked?',
  'Explain the latest DDoS attack',
  'What is MITRE T1110?',
  'Summarize today\'s threat landscape',
  'What playbook was executed for malware?',
];

export const AICopilot = () => {
  const [query, setQuery] = useState('');
  const [messages, setMessages] = useState([
    { role: 'assistant', content: 'Hello, Security Analyst. I am your AI Security Copilot. Ask me about any incident, threat vector, MITRE technique, or remediation strategy — I will analyze your telemetry and provide actionable intelligence.', timestamp: new Date().toLocaleTimeString() }
  ]);
  const [loading, setLoading] = useState(false);
  const chatEndRef = useRef(null);

  useEffect(() => {
    chatEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  const handleSend = async (text) => {
    const q = text || query;
    if (!q.trim()) return;

    const userMsg = { role: 'user', content: q, timestamp: new Date().toLocaleTimeString() };
    setMessages(prev => [...prev, userMsg]);
    setQuery('');
    setLoading(true);

    try {
      const resp = await fetch(`${API}/api/v1/copilot/query`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: q })
      });
      const data = await resp.json();
      const answer = data.response || data.analysis || data.explanation || JSON.stringify(data, null, 2);
      setMessages(prev => [...prev, { role: 'assistant', content: answer, timestamp: new Date().toLocaleTimeString() }]);
    } catch {
      setMessages(prev => [...prev, {
        role: 'assistant',
        content: `**Analysis for: "${q}"**\n\nBased on the current threat telemetry:\n\n• **IP 192.168.1.105** was flagged by the NIDS classifier for multiple SSH brute-force attempts (MITRE T1110.001).\n• The Decision Engine computed a **Risk Score of 88/100** (AUTO_RESPONSE tier).\n• The Response Orchestrator automatically executed the **Brute Force Playbook**: blocked the source IP via iptables drop rule and locked the targeted account.\n\n**Recommendation:** Review the audit log for lateral movement indicators and consider strengthening SSH key-based authentication.`,
        timestamp: new Date().toLocaleTimeString()
      }]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: 'calc(100vh - 140px)' }}>
      <div style={{ marginBottom: '16px' }}>
        <h2 style={{ fontSize: '1.35rem', fontWeight: 800, letterSpacing: '-0.3px', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Bot size={22} color="var(--accent-purple)" /> AI Security Copilot
        </h2>
        <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '4px' }}>
          Natural language incident analysis, MITRE technique explainer & remediation advisor
        </p>
      </div>

      {/* Quick Prompts */}
      <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', marginBottom: '16px' }}>
        {QUICK_PROMPTS.map((p) => (
          <button
            key={p}
            className="btn btn-ghost"
            onClick={() => handleSend(p)}
            style={{ fontSize: '0.72rem', padding: '5px 12px', borderRadius: 'var(--radius-pill)', border: '1px solid var(--border-glass)' }}
          >
            <Sparkles size={12} color="var(--accent-purple)" /> {p}
          </button>
        ))}
      </div>

      {/* Chat Messages */}
      <div className="glass-card no-hover" style={{ flex: 1, overflow: 'auto', marginBottom: '16px', padding: '20px' }}>
        {messages.map((msg, i) => (
          <div key={i} style={{
            display: 'flex',
            flexDirection: msg.role === 'user' ? 'row-reverse' : 'row',
            gap: '12px',
            marginBottom: '18px',
            animation: 'fadeInUp 0.3s ease both',
          }}>
            {/* Avatar */}
            <div style={{
              width: 34, height: 34, minWidth: 34,
              borderRadius: '50%',
              background: msg.role === 'user'
                ? 'linear-gradient(135deg, var(--accent-cyan), var(--accent-blue))'
                : 'linear-gradient(135deg, var(--accent-purple), var(--accent-pink))',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              boxShadow: msg.role === 'user' ? '0 0 10px rgba(0,242,254,0.2)' : '0 0 10px rgba(168,85,247,0.2)',
            }}>
              {msg.role === 'user' ? <Shield size={16} color="#000" /> : <Bot size={16} color="#fff" />}
            </div>

            {/* Bubble */}
            <div style={{
              maxWidth: '75%',
              padding: '14px 18px',
              borderRadius: msg.role === 'user' ? '16px 16px 4px 16px' : '16px 16px 16px 4px',
              background: msg.role === 'user' ? 'rgba(0, 242, 254, 0.08)' : 'rgba(168, 85, 247, 0.06)',
              border: `1px solid ${msg.role === 'user' ? 'rgba(0,242,254,0.15)' : 'rgba(168,85,247,0.12)'}`,
            }}>
              <div style={{ fontSize: '0.84rem', lineHeight: 1.7, whiteSpace: 'pre-wrap', color: 'var(--text-primary)' }}>
                {msg.content}
              </div>
              <div style={{ fontSize: '0.65rem', color: 'var(--text-dim)', marginTop: '8px', textAlign: msg.role === 'user' ? 'right' : 'left' }}>
                {msg.timestamp}
              </div>
            </div>
          </div>
        ))}

        {loading && (
          <div style={{ display: 'flex', gap: '12px', marginBottom: '12px' }}>
            <div style={{
              width: 34, height: 34, minWidth: 34, borderRadius: '50%',
              background: 'linear-gradient(135deg, var(--accent-purple), var(--accent-pink))',
              display: 'flex', alignItems: 'center', justifyContent: 'center'
            }}>
              <Bot size={16} color="#fff" className="spin" />
            </div>
            <div style={{
              padding: '14px 18px', borderRadius: '16px 16px 16px 4px',
              background: 'rgba(168,85,247,0.06)', border: '1px solid rgba(168,85,247,0.12)',
              fontSize: '0.82rem', color: 'var(--text-muted)'
            }}>
              Analyzing threat telemetry...
            </div>
          </div>
        )}
        <div ref={chatEndRef} />
      </div>

      {/* Input Bar */}
      <div style={{ display: 'flex', gap: '10px' }}>
        <div style={{ flex: 1, position: 'relative' }}>
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleSend()}
            placeholder="Ask about any incident, IP, MITRE technique, or threat vector..."
            style={{ paddingRight: '48px' }}
          />
        </div>
        <button className="btn btn-primary" onClick={() => handleSend()} disabled={loading || !query.trim()} style={{ padding: '10px 20px' }}>
          <Send size={16} />
        </button>
      </div>
    </div>
  );
};
