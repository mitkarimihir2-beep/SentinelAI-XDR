import React, { useState, useEffect } from 'react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { WebSocketProvider, useWebSocket } from './context/WebSocketContext';
import {
  Shield, LayoutDashboard, Radio, Eye, Globe, Bot, ShieldAlert,
  Search, Zap, FileText, BarChart2, Users, Sliders, Lock, User, LogIn,
  ChevronRight, Bell
} from 'lucide-react';

import { LandingPage } from './pages/LandingPage';
import { LoginPage } from './pages/LoginPage';
import { DashboardPage } from './pages/DashboardPage';
import { LiveThreatMonitor } from './pages/LiveThreatMonitor';
import { PacketViewer } from './pages/PacketViewer';
import { ThreatIntelligence } from './pages/ThreatIntelligence';
import { AICopilot } from './pages/AICopilot';
import { ResponseCenter } from './pages/ResponseCenter';
import { ThreatHunting } from './pages/ThreatHunting';
import { AttackSimulationLab } from './pages/AttackSimulationLab';
import { ReportsPage } from './pages/ReportsPage';
import { AnalyticsPage } from './pages/AnalyticsPage';
import { UserManagement } from './pages/UserManagement';
import { SystemSettings } from './pages/SystemSettings';
import { AuditLogs } from './pages/AuditLogs';
import { ProfilePage } from './pages/ProfilePage';

const NAV_SECTIONS = [
  {
    title: 'Operations',
    items: [
      { id: 'dashboard', label: 'SOC Dashboard', icon: LayoutDashboard },
      { id: 'threat-monitor', label: 'Live Threat Monitor', icon: Radio },
      { id: 'packet-viewer', label: 'Packet Inspector', icon: Eye },
    ]
  },
  {
    title: 'Intelligence',
    items: [
      { id: 'threat-intel', label: 'Threat Intelligence', icon: Globe },
      { id: 'copilot', label: 'AI Security Copilot', icon: Bot },
      { id: 'threat-hunting', label: 'Threat Hunting', icon: Search },
    ]
  },
  {
    title: 'Response',
    items: [
      { id: 'response-center', label: 'Response Center', icon: ShieldAlert },
      { id: 'simulation-lab', label: 'Attack Simulation', icon: Zap },
    ]
  },
  {
    title: 'Analytics',
    items: [
      { id: 'reports', label: 'Reports', icon: FileText },
      { id: 'analytics', label: 'Analytics', icon: BarChart2 },
    ]
  },
  {
    title: 'Administration',
    items: [
      { id: 'user-management', label: 'User Management', icon: Users },
      { id: 'settings', label: 'System Settings', icon: Sliders },
      { id: 'audit-logs', label: 'Audit Logs', icon: Lock },
      { id: 'profile', label: 'Profile', icon: User },
    ]
  }
];

const ALL_NAV_ITEMS = NAV_SECTIONS.flatMap(s => s.items);

const AppShell = () => {
  const [activeTab, setActiveTab] = useState('landing');
  const [pageKey, setPageKey] = useState(0);
  const { user } = useAuth();
  const { isConnected } = useWebSocket();

  const navigate = (tab) => {
    setActiveTab(tab);
    setPageKey(k => k + 1); // triggers fade-in animation
  };

  if (activeTab === 'landing') {
    return <LandingPage onNavigate={navigate} />;
  }

  if (activeTab === 'login') {
    return <LoginPage onNavigate={navigate} />;
  }

  const renderContent = () => {
    switch (activeTab) {
      case 'dashboard': return <DashboardPage />;
      case 'threat-monitor': return <LiveThreatMonitor />;
      case 'packet-viewer': return <PacketViewer />;
      case 'threat-intel': return <ThreatIntelligence />;
      case 'copilot': return <AICopilot />;
      case 'response-center': return <ResponseCenter />;
      case 'threat-hunting': return <ThreatHunting />;
      case 'simulation-lab': return <AttackSimulationLab />;
      case 'reports': return <ReportsPage />;
      case 'analytics': return <AnalyticsPage />;
      case 'user-management': return <UserManagement />;
      case 'settings': return <SystemSettings />;
      case 'audit-logs': return <AuditLogs />;
      case 'profile': return <ProfilePage onNavigate={navigate} />;
      default: return <DashboardPage />;
    }
  };

  const currentLabel = ALL_NAV_ITEMS.find(n => n.id === activeTab)?.label || 'SOC Command Center';

  return (
    <div className="app-container">
      {/* ── Sidebar ────────────────────────────────────── */}
      <div className="sidebar">
        <div className="sidebar-header" onClick={() => navigate('landing')} style={{ cursor: 'pointer' }}>
          <div className="brand-logo"><Shield size={20} /></div>
          <span className="brand-title">SentinelAI XDR</span>
        </div>

        <div className="sidebar-nav">
          {NAV_SECTIONS.map((section) => (
            <div key={section.title} style={{ marginBottom: '6px' }}>
              <div style={{
                fontSize: '0.65rem',
                fontWeight: 700,
                color: 'var(--text-dim)',
                textTransform: 'uppercase',
                letterSpacing: '1.2px',
                padding: '12px 14px 5px',
              }}>
                {section.title}
              </div>
              {section.items.map((item) => {
                const Icon = item.icon;
                return (
                  <div
                    key={item.id}
                    className={`nav-item ${activeTab === item.id ? 'active' : ''}`}
                    onClick={() => navigate(item.id)}
                  >
                    <Icon size={17} />
                    <span>{item.label}</span>
                  </div>
                );
              })}
            </div>
          ))}
        </div>

        {/* Sidebar Footer */}
        <div style={{
          padding: '14px 16px',
          borderTop: '1px solid var(--border-glass)',
          fontSize: '0.68rem',
          color: 'var(--text-dim)',
          textAlign: 'center',
          letterSpacing: '0.3px'
        }}>
          SentinelAI XDR v3.0
        </div>
      </div>

      {/* ── Main Content ──────────────────────────────── */}
      <div className="main-content">
        {/* Top Header */}
        <div className="header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <div className="header-title">{currentLabel}</div>
          </div>

          <div className="header-actions">
            {/* Live Stream Status */}
            <span className="ws-badge">
              <span className="ws-dot" style={!isConnected ? { background: 'var(--severity-critical)', boxShadow: '0 0 8px var(--severity-critical)' } : {}}></span>
              {isConnected ? 'Stream Live' : 'Disconnected'}
            </span>

            {/* Notification Bell */}
            <div style={{
              position: 'relative',
              width: 34, height: 34,
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              borderRadius: 'var(--radius-md)',
              background: 'rgba(255,255,255,0.04)',
              border: '1px solid var(--border-glass)',
              cursor: 'pointer',
              transition: 'var(--transition-base)'
            }}>
              <Bell size={16} color="var(--text-secondary)" />
              <span style={{
                position: 'absolute', top: -3, right: -3,
                width: 16, height: 16,
                borderRadius: '50%',
                background: 'var(--severity-critical)',
                fontSize: '0.6rem',
                fontWeight: 800,
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                color: '#fff',
                boxShadow: '0 0 8px var(--severity-critical)',
              }}>3</span>
            </div>

            {/* User Profile Chip */}
            <div
              onClick={() => navigate('profile')}
              style={{
                display: 'flex', alignItems: 'center', gap: '10px',
                cursor: 'pointer',
                background: 'rgba(255,255,255,0.04)',
                padding: '5px 14px 5px 6px',
                borderRadius: 'var(--radius-pill)',
                border: '1px solid var(--border-glass)',
                transition: 'var(--transition-base)'
              }}
            >
              <div style={{
                width: 30, height: 30,
                borderRadius: '50%',
                background: 'linear-gradient(135deg, var(--accent-cyan), var(--accent-purple))',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                fontSize: '0.72rem', fontWeight: 800, color: '#000'
              }}>
                {(user?.username || 'A')[0].toUpperCase()}
              </div>
              <div>
                <div style={{ fontSize: '0.8rem', fontWeight: 600, lineHeight: 1.2 }}>{user?.username || 'Analyst'}</div>
                <div style={{ fontSize: '0.62rem', color: 'var(--accent-cyan)', fontWeight: 600, letterSpacing: '0.5px' }}>{user?.role || 'ANALYST'}</div>
              </div>
            </div>
          </div>
        </div>

        {/* Dynamic View Body with Animated Transitions */}
        <div className="content-body">
          <div key={pageKey} className="animate-in">
            {renderContent()}
          </div>
        </div>
      </div>
    </div>
  );
};

export default function App() {
  return (
    <AuthProvider>
      <WebSocketProvider>
        <AppShell />
      </WebSocketProvider>
    </AuthProvider>
  );
}
