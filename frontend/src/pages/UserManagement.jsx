import React from 'react';
import { Users, Shield, UserCheck, UserX } from 'lucide-react';

const DEMO_USERS = [
  { username: 'admin', email: 'admin@sentinel.ai', role: 'ADMIN', active: true },
  { username: 'analyst', email: 'analyst@sentinel.ai', role: 'ANALYST', active: true },
  { username: 'auditor', email: 'auditor@sentinel.ai', role: 'AUDITOR', active: true },
];

const ROLE_COLORS = {
  ADMIN: 'var(--severity-critical)',
  ANALYST: 'var(--accent-cyan)',
  AUDITOR: 'var(--accent-purple)',
};

export const UserManagement = () => {
  return (
    <div>
      <div style={{ marginBottom: '24px' }}>
        <h2 style={{ fontSize: '1.35rem', fontWeight: 800, letterSpacing: '-0.3px', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Users size={22} color="var(--accent-cyan)" /> User & Access Management
        </h2>
        <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '4px' }}>RBAC user accounts, role assignment, and access control</p>
      </div>

      <div className="grid-3" style={{ marginBottom: '24px' }}>
        {[
          { label: 'Total Users', value: DEMO_USERS.length, icon: Users, color: 'var(--accent-cyan)' },
          { label: 'Active Accounts', value: DEMO_USERS.filter(u => u.active).length, icon: UserCheck, color: 'var(--severity-low)' },
          { label: 'Roles Defined', value: 3, icon: Shield, color: 'var(--accent-purple)' },
        ].map(s => (
          <div key={s.label} className="glass-card glow animate-in">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div className="stat-label">{s.label}</div>
              <s.icon size={18} color={s.color} />
            </div>
            <div className="stat-value" style={{ color: s.color }}>{s.value}</div>
          </div>
        ))}
      </div>

      <div className="glass-card no-hover animate-in">
        <table className="data-table">
          <thead>
            <tr><th>Username</th><th>Email</th><th>Role</th><th>Status</th><th>Actions</th></tr>
          </thead>
          <tbody>
            {DEMO_USERS.map(u => (
              <tr key={u.username}>
                <td style={{ fontWeight: 700 }}>{u.username}</td>
                <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.78rem', color: 'var(--text-secondary)' }}>{u.email}</td>
                <td>
                  <span style={{
                    fontSize: '0.72rem', fontWeight: 700,
                    color: ROLE_COLORS[u.role] || 'var(--text-muted)',
                    background: `color-mix(in srgb, ${ROLE_COLORS[u.role] || '#888'} 10%, transparent)`,
                    border: `1px solid color-mix(in srgb, ${ROLE_COLORS[u.role] || '#888'} 25%, transparent)`,
                    padding: '3px 10px', borderRadius: 'var(--radius-sm)',
                    textTransform: 'uppercase', letterSpacing: '0.5px'
                  }}>
                    {u.role}
                  </span>
                </td>
                <td>
                  <span className={`badge ${u.active ? 'low' : 'critical'}`} style={{ fontSize: '0.65rem' }}>
                    {u.active ? 'ACTIVE' : 'DISABLED'}
                  </span>
                </td>
                <td>
                  <button className="btn btn-ghost" style={{ fontSize: '0.72rem', padding: '4px 10px' }}>Edit</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
