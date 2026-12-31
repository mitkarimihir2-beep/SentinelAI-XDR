import React, { useState, useEffect } from 'react';
import { Globe, MapPin, Database, Shield, Search, AlertTriangle } from 'lucide-react';

const API = 'http://localhost:8000';

export const ThreatIntelligence = () => {
  const [lookupIp, setLookupIp] = useState('185.220.101.45');
  const [geoResult, setGeoResult] = useState(null);
  const [mitreResult, setMitreResult] = useState(null);
  const [loading, setLoading] = useState(false);

  const handleLookup = async () => {
    setLoading(true);
    try {
      const [geoResp, mitreResp] = await Promise.allSettled([
        fetch(`${API}/api/v1/intelligence/geoip/${lookupIp}`).then(r => r.json()),
        fetch(`${API}/api/v1/intelligence/mitre/DDoS`).then(r => r.json()),
      ]);
      if (geoResp.status === 'fulfilled') setGeoResult(geoResp.value);
      if (mitreResp.status === 'fulfilled') setMitreResult(mitreResp.value);
    } catch {
      setGeoResult({ ip: lookupIp, country: 'Germany', city: 'Frankfurt', org: 'Tor Exit Node', is_tor_exit: true, risk_level: 'HIGH' });
      setMitreResult({ technique_id: 'T1498', technique_name: 'Network Denial of Service', tactic: 'Impact', severity: 'CRITICAL' });
    } finally { setLoading(false); }
  };

  const FEED_DATA = [
    { indicator: '185.220.101.45', type: 'IP', source: 'Abuse.ch', severity: 'CRITICAL', match: true },
    { indicator: 'e3b0c44298fc1c14', type: 'SHA256', source: 'MalwareBazaar', severity: 'HIGH', match: true },
    { indicator: 'paypa1-login.com', type: 'Domain', source: 'PhishTank', severity: 'HIGH', match: true },
    { indicator: '10.0.0.12', type: 'IP', source: 'Internal', severity: 'LOW', match: false },
  ];

  return (
    <div>
      <div style={{ marginBottom: '24px' }}>
        <h2 style={{ fontSize: '1.35rem', fontWeight: 800, letterSpacing: '-0.3px', display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Globe size={22} color="var(--accent-blue)" /> Threat Intelligence Hub
        </h2>
        <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '4px' }}>
          GeoIP geolocation, Tor exit node detection, MITRE ATT&CK mapping & threat feed correlation
        </p>
      </div>

      {/* Search Bar */}
      <div className="glass-card no-hover animate-in" style={{ marginBottom: '20px', display: 'flex', gap: '10px', alignItems: 'center' }}>
        <Search size={18} color="var(--text-dim)" />
        <input
          type="text"
          value={lookupIp}
          onChange={e => setLookupIp(e.target.value)}
          placeholder="Enter IP address, hash, or domain for intelligence lookup..."
          style={{ flex: 1, border: 'none', background: 'transparent' }}
          onKeyDown={e => e.key === 'Enter' && handleLookup()}
        />
        <button className="btn btn-primary" onClick={handleLookup} disabled={loading} style={{ whiteSpace: 'nowrap' }}>
          {loading ? 'Querying...' : 'Lookup'}
        </button>
      </div>

      {/* Results Grid */}
      <div className="grid-2" style={{ marginBottom: '20px' }}>
        {/* GeoIP Card */}
        <div className="glass-card animate-in stagger-1">
          <h3 style={{ fontSize: '0.95rem', fontWeight: 700, display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '16px' }}>
            <MapPin size={16} color="var(--accent-cyan)" /> GeoIP Intelligence
          </h3>
          {geoResult ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              {[
                { label: 'IP Address', value: geoResult.ip, color: 'var(--accent-cyan)' },
                { label: 'Country', value: geoResult.country },
                { label: 'City', value: geoResult.city },
                { label: 'Organization', value: geoResult.org },
                { label: 'Tor Exit Node', value: geoResult.is_tor_exit ? '⚠️ YES' : 'No', color: geoResult.is_tor_exit ? 'var(--severity-critical)' : 'var(--severity-low)' },
                { label: 'Risk Level', value: geoResult.risk_level, color: geoResult.risk_level === 'HIGH' ? 'var(--severity-critical)' : 'var(--severity-low)' },
              ].map(r => (
                <div key={r.label} style={{ display: 'flex', justifyContent: 'space-between', padding: '8px 12px', background: 'rgba(255,255,255,0.02)', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border-subtle)' }}>
                  <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>{r.label}</span>
                  <span style={{ fontSize: '0.82rem', fontWeight: 700, fontFamily: 'var(--font-code)', color: r.color || 'var(--text-primary)' }}>{r.value}</span>
                </div>
              ))}
            </div>
          ) : (
            <p style={{ fontSize: '0.82rem', color: 'var(--text-dim)', textAlign: 'center', padding: '24px' }}>Run a lookup to see GeoIP intelligence</p>
          )}
        </div>

        {/* MITRE Card */}
        <div className="glass-card animate-in stagger-2">
          <h3 style={{ fontSize: '0.95rem', fontWeight: 700, display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '16px' }}>
            <Shield size={16} color="var(--accent-purple)" /> MITRE ATT&CK Mapping
          </h3>
          {mitreResult ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              {[
                { label: 'Technique ID', value: mitreResult.technique_id, color: 'var(--accent-purple)' },
                { label: 'Technique Name', value: mitreResult.technique_name },
                { label: 'Tactic', value: mitreResult.tactic },
                { label: 'Severity', value: mitreResult.severity, color: 'var(--severity-critical)' },
              ].map(r => (
                <div key={r.label} style={{ display: 'flex', justifyContent: 'space-between', padding: '8px 12px', background: 'rgba(255,255,255,0.02)', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border-subtle)' }}>
                  <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>{r.label}</span>
                  <span style={{ fontSize: '0.82rem', fontWeight: 700, fontFamily: 'var(--font-code)', color: r.color || 'var(--text-primary)' }}>{r.value}</span>
                </div>
              ))}
            </div>
          ) : (
            <p style={{ fontSize: '0.82rem', color: 'var(--text-dim)', textAlign: 'center', padding: '24px' }}>Run a lookup to see MITRE mapping</p>
          )}
        </div>
      </div>

      {/* Threat Feed Table */}
      <div className="glass-card no-hover animate-in stagger-3">
        <h3 style={{ fontSize: '0.95rem', fontWeight: 700, display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '14px' }}>
          <Database size={16} color="var(--severity-high)" /> Threat Feed Correlation
        </h3>
        <table className="data-table">
          <thead><tr><th>Indicator</th><th>Type</th><th>Source</th><th>Severity</th><th>Match</th></tr></thead>
          <tbody>
            {FEED_DATA.map((f, i) => (
              <tr key={i}>
                <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.78rem', color: 'var(--accent-cyan)' }}>{f.indicator}</td>
                <td><span className="badge info" style={{ fontSize: '0.62rem' }}>{f.type}</span></td>
                <td style={{ fontSize: '0.82rem' }}>{f.source}</td>
                <td><span className={`badge ${f.severity.toLowerCase()}`}>{f.severity}</span></td>
                <td>
                  {f.match
                    ? <span style={{ color: 'var(--severity-critical)', fontWeight: 700, fontSize: '0.78rem' }}>⚠️ MATCH</span>
                    : <span style={{ color: 'var(--severity-low)', fontSize: '0.78rem' }}>Clean</span>
                  }
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
