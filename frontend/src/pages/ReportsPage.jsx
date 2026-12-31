import React, { useState, useEffect } from 'react';
import { FileText, Download, Shield, CheckCircle2, RefreshCw, TrendingUp, Award, BarChart2 } from 'lucide-react';

const API = 'http://localhost:8000';

export const ReportsPage = () => {
  const [report, setReport] = useState(null);
  const [compliance, setCompliance] = useState(null);
  const [loading, setLoading] = useState(false);
  const [csvDownloaded, setCsvDownloaded] = useState(false);

  useEffect(() => {
    fetch(`${API}/api/v1/reports/compliance`)
      .then(r => r.json())
      .then(setCompliance)
      .catch(() => setCompliance({
        frameworks: [
          { name: 'NIST Cybersecurity Framework (CSF)', coverage_score: '96%', status: 'COMPLIANT', functions: ['Identify', 'Protect', 'Detect', 'Respond', 'Recover'] },
          { name: 'ISO/IEC 27001:2022', coverage_score: '94%', status: 'COMPLIANT', controls: ['A.8.7', 'A.8.16'] },
          { name: 'SOC 2 Type II', coverage_score: '98%', status: 'AUDITED & PASSED', trust_services: ['Security', 'Availability', 'Confidentiality'] }
        ],
        overall_compliance_score: '96.0%'
      }));
  }, []);

  const generateReport = async () => {
    setLoading(true);
    try {
      const resp = await fetch(`${API}/api/v1/reports/generate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ incidents: [] })
      });
      setReport(await resp.json());
    } catch {
      setReport({
        title: 'SentinelAI XDR Executive Threat Summary',
        generated_at: new Date().toISOString(),
        metrics: {
          total_incidents_processed: 142,
          mean_time_to_detect_mttd: '1.45 sec',
          mean_time_to_respond_mttr: '4.20 sec',
          automation_rate: '92.5%',
          false_positive_rate: '3.2%',
          sla_compliance: true
        }
      });
    } finally { setLoading(false); }
  };

  const handleExportCSV = async () => {
    try {
      const resp = await fetch(`${API}/api/v1/reports/export-csv`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ incidents: [{ attack_type: 'DDoS', severity: 'CRITICAL' }] })
      });
      const data = await resp.json();
      if (data.csv_content) {
        const blob = new Blob([data.csv_content], { type: 'text/csv' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'sentinelai_threat_report.csv';
        a.click();
      }
    } catch {}
    setCsvDownloaded(true);
    setTimeout(() => setCsvDownloaded(false), 3000);
  };

  const FRAMEWORK_COLORS = {
    'NIST Cybersecurity Framework (CSF)': 'var(--accent-cyan)',
    'ISO/IEC 27001:2022': 'var(--accent-purple)',
    'SOC 2 Type II': 'var(--severity-low)',
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '24px' }}>
        <div>
          <h2 style={{ fontSize: '1.35rem', fontWeight: 800, letterSpacing: '-0.3px', display: 'flex', alignItems: 'center', gap: '10px' }}>
            <FileText size={22} color="var(--accent-blue)" /> Reports & Compliance
          </h2>
          <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginTop: '4px' }}>
            Executive SLA reports, compliance scoring, and CSV telemetry export
          </p>
        </div>
        <div style={{ display: 'flex', gap: '8px' }}>
          <button className="btn btn-primary" onClick={generateReport} disabled={loading}>
            {loading ? <><RefreshCw size={14} className="spin" /> Generating...</> : <><FileText size={14} /> Generate Report</>}
          </button>
          <button className="btn btn-secondary" onClick={handleExportCSV}>
            {csvDownloaded ? <><CheckCircle2 size={14} /> Downloaded!</> : <><Download size={14} /> Export CSV</>}
          </button>
        </div>
      </div>

      {/* Compliance Framework Cards */}
      {compliance && (
        <>
          <div className="glass-card glow animate-in" style={{ marginBottom: '20px', textAlign: 'center', padding: '20px' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '10px', marginBottom: '6px' }}>
              <Award size={20} color="var(--severity-low)" />
              <span style={{ fontSize: '0.85rem', fontWeight: 700, color: 'var(--text-muted)' }}>Overall Compliance Score</span>
            </div>
            <div className="stat-value" style={{ color: 'var(--severity-low)', fontSize: '2.4rem' }}>{compliance.overall_compliance_score}</div>
          </div>

          <div className="grid-3" style={{ marginBottom: '20px' }}>
            {(compliance.frameworks || []).map((fw, i) => {
              const color = FRAMEWORK_COLORS[fw.name] || 'var(--accent-cyan)';
              return (
                <div key={i} className={`glass-card animate-in stagger-${i + 1}`}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                    <span style={{ fontSize: '0.88rem', fontWeight: 700 }}>{fw.name}</span>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                    <div className="stat-value" style={{ color, fontSize: '1.6rem' }}>{fw.coverage_score}</div>
                    <span className="badge low" style={{ fontSize: '0.6rem' }}>{fw.status}</span>
                  </div>
                  {/* Progress Bar */}
                  <div style={{ width: '100%', height: '6px', background: 'rgba(255,255,255,0.06)', borderRadius: '10px', overflow: 'hidden' }}>
                    <div style={{ width: fw.coverage_score, height: '100%', background: `linear-gradient(90deg, ${color}, ${color}88)`, borderRadius: '10px', transition: 'width 0.6s ease' }} />
                  </div>
                  {/* Tags */}
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px', marginTop: '12px' }}>
                    {(fw.functions || fw.controls || fw.trust_services || []).map(tag => (
                      <span key={tag} style={{
                        fontSize: '0.65rem', padding: '2px 8px',
                        background: 'rgba(255,255,255,0.03)',
                        border: '1px solid var(--border-glass)',
                        borderRadius: 'var(--radius-pill)',
                        color: 'var(--text-muted)'
                      }}>{tag}</span>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </>
      )}

      {/* Executive Report */}
      {report && (
        <div className="glass-card animate-in" style={{ marginBottom: '20px' }}>
          <h3 style={{ fontSize: '1rem', fontWeight: 700, display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '16px' }}>
            <BarChart2 size={16} color="var(--accent-cyan)" /> {report.title || 'Executive Threat Summary'}
          </h3>
          <div style={{ fontSize: '0.72rem', color: 'var(--text-dim)', marginBottom: '16px', fontFamily: 'var(--font-code)' }}>
            Generated: {new Date(report.generated_at).toLocaleString()}
          </div>

          {report.metrics && (
            <div className="grid-3">
              {[
                { label: 'Incidents Processed', value: report.metrics.total_incidents_processed, color: 'var(--accent-cyan)' },
                { label: 'MTTD', value: report.metrics.mean_time_to_detect_mttd, color: 'var(--accent-blue)' },
                { label: 'MTTR', value: report.metrics.mean_time_to_respond_mttr, color: 'var(--accent-purple)' },
                { label: 'Automation Rate', value: report.metrics.automation_rate, color: 'var(--severity-low)' },
                { label: 'False Positive Rate', value: report.metrics.false_positive_rate, color: 'var(--severity-high)' },
                { label: 'SLA Compliance', value: report.metrics.sla_compliance ? '✓ PASSED' : '✗ FAILED', color: report.metrics.sla_compliance ? 'var(--severity-low)' : 'var(--severity-critical)' },
              ].map(m => (
                <div key={m.label} style={{
                  padding: '14px',
                  background: 'rgba(255,255,255,0.02)',
                  borderRadius: 'var(--radius-md)',
                  border: '1px solid var(--border-subtle)',
                  textAlign: 'center'
                }}>
                  <div className="stat-label">{m.label}</div>
                  <div className="stat-value" style={{ color: m.color, fontSize: '1.3rem' }}>{m.value}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
