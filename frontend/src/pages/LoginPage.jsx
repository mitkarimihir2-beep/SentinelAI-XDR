import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { Shield, Lock, User, ArrowRight, Fingerprint, Eye, EyeOff } from 'lucide-react';

export const LoginPage = ({ onNavigate }) => {
  const { login } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await login(username, password);
      if (res.success) {
        onNavigate('dashboard');
      } else {
        setError(res.error || 'Invalid credentials. Check username and password.');
      }
    } catch {
      setError('Authentication service unreachable.');
    } finally {
      setLoading(false);
    }
  };

  const handleQuickLogin = async (user, pass) => {
    setUsername(user);
    setPassword(pass);
    setLoading(true);
    try {
      await login(user, pass);
      onNavigate('dashboard');
    } catch {
      setError('Quick login failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{
      minHeight: '100vh',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      background: 'var(--bg-void)',
      padding: '20px',
      position: 'relative',
      overflow: 'hidden'
    }}>
      {/* Background Orbs */}
      <div style={{ position: 'absolute', width: '400px', height: '400px', borderRadius: '50%', background: 'radial-gradient(circle, rgba(0,242,254,0.07) 0%, transparent 70%)', top: '10%', left: '15%', animation: 'float 8s ease-in-out infinite', pointerEvents: 'none' }} />
      <div style={{ position: 'absolute', width: '350px', height: '350px', borderRadius: '50%', background: 'radial-gradient(circle, rgba(168,85,247,0.07) 0%, transparent 70%)', bottom: '10%', right: '10%', animation: 'float 10s ease-in-out infinite reverse', pointerEvents: 'none' }} />

      <div className="glass-card glow animate-in" style={{
        width: '100%',
        maxWidth: '420px',
        padding: '40px 36px',
        position: 'relative',
        zIndex: 10,
        borderRadius: 'var(--radius-xl)',
      }}>
        {/* Logo & Title */}
        <div style={{ textAlign: 'center', marginBottom: '32px' }}>
          <div className="brand-logo animate-neon" style={{ margin: '0 auto 16px', width: 52, height: 52 }}>
            <Shield size={28} />
          </div>
          <h2 style={{ fontSize: '1.5rem', fontWeight: 800, letterSpacing: '-0.5px', marginBottom: '6px' }}>
            Welcome Back
          </h2>
          <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)' }}>
            Authenticate to access the SOC Command Center
          </p>
        </div>

        {/* Error */}
        {error && (
          <div className="badge critical animate-fade" style={{
            marginBottom: '18px', display: 'block', textAlign: 'center',
            padding: '10px 14px', fontSize: '0.78rem', borderRadius: 'var(--radius-md)'
          }}>
            {error}
          </div>
        )}

        {/* Form */}
        <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
          <div>
            <label style={{ fontSize: '0.72rem', textTransform: 'uppercase', color: 'var(--text-muted)', fontWeight: 700, letterSpacing: '0.8px', marginBottom: '6px', display: 'block' }}>
              Username
            </label>
            <div style={{ position: 'relative' }}>
              <User size={16} style={{ position: 'absolute', left: '14px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-dim)' }} />
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="Enter username"
                style={{ paddingLeft: '42px' }}
                required
              />
            </div>
          </div>

          <div>
            <label style={{ fontSize: '0.72rem', textTransform: 'uppercase', color: 'var(--text-muted)', fontWeight: 700, letterSpacing: '0.8px', marginBottom: '6px', display: 'block' }}>
              Password
            </label>
            <div style={{ position: 'relative' }}>
              <Lock size={16} style={{ position: 'absolute', left: '14px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-dim)' }} />
              <input
                type={showPw ? 'text' : 'password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                style={{ paddingLeft: '42px', paddingRight: '42px' }}
                required
              />
              <div
                onClick={() => setShowPw(!showPw)}
                style={{ position: 'absolute', right: '12px', top: '50%', transform: 'translateY(-50%)', cursor: 'pointer', color: 'var(--text-dim)' }}
              >
                {showPw ? <EyeOff size={16} /> : <Eye size={16} />}
              </div>
            </div>
          </div>

          <button
            type="submit"
            className="btn btn-primary"
            disabled={loading}
            style={{ width: '100%', justifyContent: 'center', padding: '13px', marginTop: '4px', fontSize: '0.9rem' }}
          >
            {loading ? (
              <><Fingerprint size={18} className="spin" /> Authenticating...</>
            ) : (
              <>Sign In <ArrowRight size={18} /></>
            )}
          </button>
        </form>

        {/* Quick Login Presets */}
        <div style={{ marginTop: '28px', paddingTop: '22px', borderTop: '1px solid var(--border-glass)' }}>
          <p style={{ fontSize: '0.7rem', color: 'var(--text-dim)', textAlign: 'center', marginBottom: '12px', textTransform: 'uppercase', letterSpacing: '1px', fontWeight: 600 }}>
            Demo Quick Access
          </p>
          <div style={{ display: 'flex', gap: '8px' }}>
            {[
              { user: 'admin', pass: 'Admin123!', label: 'Admin', color: 'var(--severity-critical)' },
              { user: 'analyst', pass: 'Analyst123!', label: 'Analyst', color: 'var(--accent-cyan)' },
              { user: 'auditor', pass: 'Auditor123!', label: 'Auditor', color: 'var(--accent-purple)' },
            ].map(preset => (
              <button
                key={preset.user}
                onClick={() => handleQuickLogin(preset.user, preset.pass)}
                className="btn btn-secondary"
                style={{ flex: 1, justifyContent: 'center', fontSize: '0.75rem', padding: '8px 10px' }}
              >
                <span style={{ width: 6, height: 6, borderRadius: '50%', background: preset.color, display: 'inline-block' }} />
                {preset.label}
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
