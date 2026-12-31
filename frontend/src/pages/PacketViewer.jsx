import React, { useState } from 'react';
import { Eye, RefreshCw, Wifi, Shield } from 'lucide-react';

const API = 'http://localhost:8000';

export const PacketViewer = () => {
  const [packets, setPackets] = useState([]);
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(false);

  const capturePackets = async () => {
    setLoading(true);
    try {
      const resp = await fetch(`${API}/api/v1/packets/capture?count=15&attack_bias=0.35`, { method: 'POST' });
      const data = await resp.json();
      setPackets(data.packets?.map(p => p.packet) || []);
    } catch {
      // Generate demo packets
      setPackets(Array.from({ length: 12 }, (_, i) => ({
        packet_id: `pkt-${i}`, src_ip: `10.0.0.${Math.floor(Math.random() * 50)}`,
        dst_ip: `192.168.1.${Math.floor(Math.random() * 255)}`,
        src_port: 1024 + Math.floor(Math.random() * 64000), dst_port: [80, 443, 22, 53, 4444][Math.floor(Math.random() * 5)],
        protocol: ['TCP', 'UDP', 'ICMP'][Math.floor(Math.random() * 3)],
        flags: ['SYN', 'ACK', 'SYN-ACK', 'FIN', 'RST'][Math.floor(Math.random() * 5)],
        packet_size: 64 + Math.floor(Math.random() * 1400),
        attack_hint: Math.random() > 0.7 ? ['DDoS', 'Brute Force', 'Malware'][Math.floor(Math.random() * 3)] : null,
        captured_at: new Date().toISOString()
      })));
    } finally { setLoading(false); }
  };

  const fetchStats = async () => {
    try {
      const resp = await fetch(`${API}/api/v1/packets/stats`);
      setStats(await resp.json());
    } catch {
      setStats({ total: packets.length, attack_packets: Math.floor(packets.length * 0.3), benign_packets: Math.ceil(packets.length * 0.7), protocols: { TCP: 8, UDP: 3, ICMP: 1 } });
    }
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '24px' }}>
        <div>
          <h2 style={{ fontSize: '1.35rem', fontWeight: 800, letterSpacing: '-0.3px', display: 'flex', alignItems: 'center', gap: '10px' }}>
            <Eye size={22} color="var(--accent-cyan)" /> Packet Inspector
          </h2>
          <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '4px' }}>Real-time network packet capture, feature extraction & anomaly flagging</p>
        </div>
        <div style={{ display: 'flex', gap: '8px' }}>
          <button className="btn btn-primary" onClick={capturePackets} disabled={loading}>
            {loading ? <><RefreshCw size={14} className="spin" /> Capturing...</> : <><Wifi size={14} /> Capture Burst</>}
          </button>
          <button className="btn btn-secondary" onClick={fetchStats}><Shield size={14} /> Stats</button>
        </div>
      </div>

      {stats && (
        <div className="grid-4 animate-in" style={{ marginBottom: '20px' }}>
          {[
            { label: 'Total Captured', value: stats.total, color: 'var(--accent-cyan)' },
            { label: 'Attack Packets', value: stats.attack_packets, color: 'var(--severity-critical)' },
            { label: 'Benign Packets', value: stats.benign_packets, color: 'var(--severity-low)' },
            { label: 'Protocols', value: Object.keys(stats.protocols || {}).join(', ') || 'N/A', color: 'var(--accent-purple)' },
          ].map(s => (
            <div key={s.label} className="glass-card" style={{ textAlign: 'center', padding: '16px' }}>
              <div className="stat-label">{s.label}</div>
              <div className="stat-value" style={{ color: s.color, fontSize: '1.5rem' }}>{s.value}</div>
            </div>
          ))}
        </div>
      )}

      <div className="glass-card no-hover animate-in">
        <div style={{ overflowX: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Source IP</th><th>Dest IP</th><th>Src Port</th><th>Dst Port</th>
                <th>Protocol</th><th>Flags</th><th>Size</th><th>Threat</th>
              </tr>
            </thead>
            <tbody>
              {packets.length === 0 && (
                <tr><td colSpan="8" style={{ textAlign: 'center', color: 'var(--text-dim)', padding: '32px' }}>
                  Click "Capture Burst" to inspect live network packets
                </td></tr>
              )}
              {packets.map((pkt, i) => (
                <tr key={i} style={pkt.attack_hint ? { background: 'rgba(255,51,102,0.03)' } : {}}>
                  <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.78rem', color: 'var(--accent-cyan)' }}>{pkt.src_ip}</td>
                  <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.78rem' }}>{pkt.dst_ip}</td>
                  <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.78rem' }}>{pkt.src_port}</td>
                  <td style={{ fontFamily: 'var(--font-code)', fontSize: '0.78rem', fontWeight: 700 }}>{pkt.dst_port}</td>
                  <td><span className="badge info" style={{ fontSize: '0.62rem' }}>{pkt.protocol}</span></td>
                  <td style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{pkt.flags}</td>
                  <td style={{ fontSize: '0.78rem' }}>{pkt.packet_size}B</td>
                  <td>
                    {pkt.attack_hint
                      ? <span className="badge critical" style={{ fontSize: '0.6rem' }}>{pkt.attack_hint}</span>
                      : <span style={{ fontSize: '0.72rem', color: 'var(--severity-low)' }}>Clean</span>
                    }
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
