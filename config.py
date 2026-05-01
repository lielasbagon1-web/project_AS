from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class DetectorConfig:
    brute_force_window_seconds: int = 300
    brute_force_threshold: int = 5
    spray_window_seconds: int = 600
    spray_user_threshold: int = 8
    distributed_window_seconds: int = 600
    distributed_ip_threshold: int = 4
    burst_window_seconds: int = 60
    burst_attempt_threshold: int = 12
    alert_history_limit: int = 200


@dataclass(frozen=True)
class MailMonitorConfig:
    enabled: bool = os.getenv("MAIL_MONITOR_ENABLED", "false").lower() == "true"
    imap_host: str = os.getenv("MAIL_IMAP_HOST", "")
    imap_port: int = int(os.getenv("MAIL_IMAP_PORT", "993"))
    username: str = os.getenv("MAIL_USERNAME", "")
    app_password: str = os.getenv("MAIL_APP_PASSWORD", "")
    mailbox: str = os.getenv("MAILBOX_NAME", "INBOX")
    poll_interval_seconds: int = int(os.getenv("MAIL_POLL_INTERVAL_SECONDS", "60"))
    trusted_ips_raw: str = os.getenv("TRUSTED_IPS", "")
    trusted_senders_raw: str = os.getenv(
        "SECURITY_ALERT_SENDERS",
        "no-reply@accounts.google.com,no-reply@steampowered.com,help@accts.epicgames.com,noreply@riotgames.com",
    )
    subject_keywords_raw: str = os.getenv(
        "SECURITY_ALERT_SUBJECT_KEYWORDS",
        "sign-in,login,security alert,verification,password,attempt",
    )

    @property
    def trusted_ips(self) -> list[str]:
        return [item.strip() for item in self.trusted_ips_raw.split(",") if item.strip()]

    @property
    def trusted_senders(self) -> list[str]:
        return [
            item.strip().lower()
            for item in self.trusted_senders_raw.split(",")
            if item.strip()
        ]

    @property
    def subject_keywords(self) -> list[str]:
        return [
            item.strip().lower()
            for item in self.subject_keywords_raw.split(",")
            if item.strip()
        ]

    @property
    def configured(self) -> bool:
        return bool(
            self.enabled
            and self.imap_host
            and self.username
            and self.app_password
            and self.mailbox
        )


DEFAULT_CONFIG = DetectorConfig()
MAIL_CONFIG = MailMonitorConfig()
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "")
