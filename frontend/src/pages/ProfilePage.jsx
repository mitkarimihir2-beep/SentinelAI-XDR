import React from 'react';
import { useAuth } from '../context/AuthContext';
import { User, Shield, Mail, Clock, LogOut, Key } from 'lucide-react';

export const ProfilePage = ({ onNavigate }) => {
  const { user, logout } = useAuth();

  const handleLogout = () => {
    logout();
    onNavigate('login');
  };

  const ROLE_COLOR = {
    ADMIN: 'var(--severity-critical)',
    ANALYST: 'var(--accent-cyan)',
    AUDITOR: 'var(--accent-purple)',
  };

  const roleColor = ROLE_COLOR[user?.role] || 'var(--text-muted)';

  return (
    <div style={{ maxWidth: '640px' }}>
      <div style={{ marginBottom: '24px' }}>
        <h2 style={{ fontSize: '1.35rem', fontWeight: 800, letterSpacing: '-0.3px' }}>Profile</h2>
        <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '4px' }}>Account details & session management</p>
      </div>

      <div className="glass-card glow animate-in" style={{ marginBottom: '20px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '20px', marginBottom: '24px' }}>
          <div style={{
            width: 64, height: 64, borderRadius: '50%',
            background: `linear-gradient(135deg, ${roleColor}, var(--accent-blue))`,
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            fontSize: '1.6rem', fontWeight: 900, color: '#000',
            boxShadow: `0 0 20px color-mix(in srgb, ${roleColor} 30%, transparent)`,
          }}>
            {(user?.username || 'A')[0].toUpperCase()}
          </div>
          <div>
            <div style={{ fontSize: '1.3rem', fontWeight: 800 }}>{user?.username || 'analyst'}</div>
            <span style={{
              fontSize: '0.72rem', fontWeight: 700,
              color: roleColor,
              background: `color-mix(in srgb, ${roleColor} 10%, transparent)`,
              border: `1px solid color-mix(in srgb, ${roleColor} 25%, transparent)`,
              padding: '3px 12px', borderRadius: 'var(--radius-pill)',
              textTransform: 'uppercase', letterSpacing: '0.7px'
            }}>
              {user?.role || 'ANALYST'}
            </span>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          {[
            { icon: Mail, label: 'Email', value: user?.email || 'analyst@sentinel.ai' },
            { icon: Key, label: 'User ID', value: user?.user_id?.slice(0, 12) + '...' || 'uuid-...' },
            { icon: Clock, label: 'Session Started', value: new Date().toLocaleString() },
            { icon: Shield, label: 'JWT Auth', value: 'Active — Bearer Token' },
          ].map(item => (
            <div key={item.label} style={{
              display: 'flex', alignItems: 'center', gap: '14px',
              padding: '12px 14px',
              background: 'rgba(255,255,255,0.02)',
              borderRadius: 'var(--radius-md)',
              border: '1px solid var(--border-subtle)'
            }}>
              <item.icon size={16} color="var(--text-dim)" />
              <div>
                <div style={{ fontSize: '0.7rem', color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.5px', fontWeight: 600 }}>{item.label}</div>
                <div style={{ fontSize: '0.85rem', fontWeight: 600, fontFamily: 'var(--font-code)' }}>{item.value}</div>
              </div>
            </div>
          ))}
        </div>
      </div>

      <button className="btn btn-danger" onClick={handleLogout} style={{ width: '100%', justifyContent: 'center', padding: '12px' }}>
        <LogOut size={16} /> Sign Out & Destroy Session
      </button>
    </div>
  );
};
