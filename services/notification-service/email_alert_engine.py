"""
SentinelAI XDR — Email Alert Engine (M17)
Sends SMTP email notifications for CRITICAL and HIGH severity threat events.
Configure SMTP settings via environment variables or the /configure endpoint.
"""

import smtplib
import uuid
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Optional, List

# Default SMTP config — override via environment or /configure API
SMTP_CONFIG = {
    "host": "smtp.gmail.com",
    "port": 587,
    "username": "",        # Set via /configure or env SMTP_USER
    "password": "",        # Set via /configure or env SMTP_PASS
    "from_name": "SentinelAI XDR",
    "from_email": "",      # Set via /configure
    "to_emails": [],       # List of recipient emails
    "enabled": False       # Disabled until credentials configured
}

# In-memory alert log
alert_log: List[dict] = []


def _build_html_email(title: str, severity: str, attack_type: str, source_ip: str,
                      risk_score: int, mitre_id: str, action_taken: str, timestamp: str) -> str:
    """Build a rich HTML email body for threat alerts."""
    SEVERITY_COLOR = {
        "CRITICAL": "#ff3366",
        "HIGH": "#ff9900",
        "MEDIUM": "#ffcc00",
        "LOW": "#00cc66"
    }
    color = SEVERITY_COLOR.get(severity.upper(), "#aaaaaa")

    return f"""
<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body style="margin:0;padding:0;background:#0a0a1a;font-family:Arial,sans-serif;color:#ffffff;">
  <table width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;margin:30px auto;">
    <tr>
      <td style="background:#0d1117;border-radius:12px;overflow:hidden;">
        <!-- Header -->
        <div style="background:linear-gradient(135deg,#0f0c29,#302b63,#24243e);padding:24px 32px;">
          <div style="font-size:22px;font-weight:800;letter-spacing:2px;color:#00f2fe;">
            🛡️ SentinelAI XDR
          </div>
          <div style="font-size:12px;color:#888;margin-top:4px;">Autonomous Cyber Defense Platform</div>
        </div>
        <!-- Alert Badge -->
        <div style="padding:24px 32px;border-bottom:1px solid #1e1e2e;">
          <div style="display:inline-block;background:{color}22;border:1px solid {color};
                      color:{color};padding:6px 16px;border-radius:20px;font-size:13px;
                      font-weight:700;letter-spacing:1px;">
            ⚠ {severity.upper()} THREAT DETECTED
          </div>
          <h2 style="color:#ffffff;margin:16px 0 0;font-size:18px;">{title}</h2>
        </div>
        <!-- Details -->
        <div style="padding:24px 32px;">
          <table width="100%" style="border-collapse:collapse;">
            <tr>
              <td style="padding:10px 0;color:#888;font-size:13px;width:40%;">Attack Type</td>
              <td style="padding:10px 0;color:#fff;font-size:13px;font-weight:700;">{attack_type}</td>
            </tr>
            <tr style="background:#ffffff08;">
              <td style="padding:10px 0;color:#888;font-size:13px;">Source IP</td>
              <td style="padding:10px 0;color:#00f2fe;font-family:monospace;font-size:13px;">{source_ip}</td>
            </tr>
            <tr>
              <td style="padding:10px 0;color:#888;font-size:13px;">Risk Score</td>
              <td style="padding:10px 0;color:{color};font-size:20px;font-weight:800;">{risk_score}<span style="font-size:12px;color:#888;">/100</span></td>
            </tr>
            <tr style="background:#ffffff08;">
              <td style="padding:10px 0;color:#888;font-size:13px;">MITRE Technique</td>
              <td style="padding:10px 0;color:#a78bfa;font-family:monospace;font-size:13px;">{mitre_id}</td>
            </tr>
            <tr>
              <td style="padding:10px 0;color:#888;font-size:13px;">Action Taken</td>
              <td style="padding:10px 0;color:#00cc66;font-size:13px;font-weight:700;">{action_taken}</td>
            </tr>
            <tr style="background:#ffffff08;">
              <td style="padding:10px 0;color:#888;font-size:13px;">Timestamp</td>
              <td style="padding:10px 0;color:#ccc;font-size:12px;">{timestamp}</td>
            </tr>
          </table>
        </div>
        <!-- Footer -->
        <div style="padding:16px 32px;background:#080810;border-top:1px solid #1e1e2e;">
          <p style="color:#555;font-size:11px;margin:0;">
            This is an automated alert from SentinelAI XDR Autonomous Cyber Defense Platform.
            Do not reply to this email. Log in to your dashboard at http://localhost:3000 for full details.
          </p>
        </div>
      </td>
    </tr>
  </table>
</body>
</html>
"""


class EmailAlertEngine:
    """
    SMTP-based email alert engine.
    Sends rich HTML emails for CRITICAL/HIGH severity threat events.
    """

    def __init__(self):
        self.config = SMTP_CONFIG.copy()

    def configure(self, host: str, port: int, username: str, password: str,
                  from_email: str, to_emails: list):
        """Update SMTP configuration at runtime."""
        self.config.update({
            "host": host,
            "port": port,
            "username": username,
            "password": password,
            "from_email": from_email,
            "to_emails": to_emails,
            "enabled": True
        })

    def send_threat_alert(self, title: str, severity: str, attack_type: str,
                          source_ip: str, risk_score: int,
                          mitre_id: str = "T0000",
                          action_taken: str = "AUTO_RESPONSE") -> dict:
        """
        Send an email alert for a threat event.
        Returns a log record regardless of whether sending succeeded.
        """
        alert_id = f"alert-{str(uuid.uuid4())[:8]}"
        timestamp = datetime.utcnow().isoformat()

        log_entry = {
            "alert_id": alert_id,
            "alert_type": "EMAIL",
            "title": title,
            "severity": severity,
            "attack_type": attack_type,
            "source_ip": source_ip,
            "risk_score": risk_score,
            "recipient": self.config.get("to_emails", []),
            "created_at": timestamp,
            "sent_status": "PENDING"
        }

        if not self.config.get("enabled") or not self.config.get("username"):
            log_entry["sent_status"] = "SKIPPED"
            log_entry["reason"] = "SMTP not configured — set credentials via /alerts/configure"
            alert_log.insert(0, log_entry)
            return log_entry

        # Build email
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"🚨 [{severity}] {attack_type} Detected — SentinelAI XDR"
        msg["From"] = f"{self.config['from_name']} <{self.config['from_email']}>"
        msg["To"] = ", ".join(self.config["to_emails"])

        html_body = _build_html_email(
            title=title, severity=severity, attack_type=attack_type,
            source_ip=source_ip, risk_score=risk_score,
            mitre_id=mitre_id, action_taken=action_taken, timestamp=timestamp
        )
        msg.attach(MIMEText(html_body, "html"))

        try:
            with smtplib.SMTP(self.config["host"], self.config["port"], timeout=10) as smtp:
                smtp.ehlo()
                smtp.starttls()
                smtp.login(self.config["username"], self.config["password"])
                smtp.sendmail(
                    self.config["from_email"],
                    self.config["to_emails"],
                    msg.as_string()
                )
            log_entry["sent_status"] = "SENT"
            log_entry["sent_at"] = datetime.utcnow().isoformat()

        except smtplib.SMTPAuthenticationError:
            log_entry["sent_status"] = "FAILED"
            log_entry["reason"] = "SMTP authentication failed — check username/app password"
        except Exception as e:
            log_entry["sent_status"] = "FAILED"
            log_entry["reason"] = str(e)

        alert_log.insert(0, log_entry)
        return log_entry

    def get_alert_log(self, limit: int = 50) -> list:
        """Return the most recent alert records."""
        return alert_log[:limit]

    def get_config_status(self) -> dict:
        """Return masked config status (no passwords exposed)."""
        return {
            "smtp_host": self.config["host"],
            "smtp_port": self.config["port"],
            "from_email": self.config["from_email"],
            "to_emails": self.config["to_emails"],
            "enabled": self.config["enabled"],
            "total_alerts_sent": sum(1 for a in alert_log if a["sent_status"] == "SENT"),
            "total_alerts_failed": sum(1 for a in alert_log if a["sent_status"] == "FAILED"),
        }
