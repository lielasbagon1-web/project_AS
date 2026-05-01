from __future__ import annotations

import email
import imaplib
import ipaddress
import re
import socket
import threading
import time
from collections import deque
from dataclasses import dataclass
from email.message import Message
from email.utils import parseaddr
from typing import Deque

from config import MAIL_CONFIG, MailMonitorConfig
from models import AccountAccessEvent


IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass(slots=True)
class MailMonitorStatus:
    enabled: bool
    configured: bool
    running: bool
    last_poll: str = ""
    last_error: str = ""
    trusted_ips: list[str] | None = None
    local_ips: list[str] | None = None
    username: str = ""

    def to_dict(self) -> dict:
        return {
            "enabled": self.enabled,
            "configured": self.configured,
            "running": self.running,
            "last_poll": self.last_poll,
            "last_error": self.last_error,
            "trusted_ips": self.trusted_ips or [],
            "local_ips": self.local_ips or [],
            "username": self.username,
        }


class EmailLoginMonitor:
    def __init__(self, config: MailMonitorConfig = MAIL_CONFIG) -> None:
        self.config = config
        self._status = MailMonitorStatus(
            enabled=config.enabled,
            configured=config.configured,
            running=False,
            trusted_ips=config.trusted_ips,
            local_ips=self._detect_local_ips(),
            username=config.username,
        )
        self._recent_events: Deque[dict] = deque(maxlen=50)
        self._seen_message_ids: set[str] = set()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()

    def start(self, on_event) -> None:
        if not self.config.configured or self._thread:
            return

        self._stop_event.clear()
        self._status.running = True
        self._thread = threading.Thread(
            target=self._run_loop,
            args=(on_event,),
            daemon=True,
            name="email-login-monitor",
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._status.running = False
        self._thread = None

    def configure(self, payload: dict, on_event) -> dict:
        trusted_ips_raw = str(payload.get("trusted_ips", "")).strip()
        trusted_senders_raw = str(payload.get("trusted_senders", "")).strip()
        subject_keywords_raw = str(payload.get("subject_keywords", "")).strip()

        self.stop()
        self.config = MailMonitorConfig(
            enabled=bool(payload.get("enabled", True)),
            imap_host=str(payload.get("imap_host", "")).strip(),
            imap_port=int(payload.get("imap_port", 993)),
            username=str(payload.get("username", "")).strip(),
            app_password=str(payload.get("app_password", "")).strip(),
            mailbox=str(payload.get("mailbox", "INBOX")).strip() or "INBOX",
            poll_interval_seconds=int(payload.get("poll_interval_seconds", 60)),
            trusted_ips_raw=trusted_ips_raw,
            trusted_senders_raw=trusted_senders_raw or self.config.trusted_senders_raw,
            subject_keywords_raw=subject_keywords_raw or self.config.subject_keywords_raw,
        )
        self._status = MailMonitorStatus(
            enabled=self.config.enabled,
            configured=self.config.configured,
            running=False,
            trusted_ips=self.config.trusted_ips,
            local_ips=self._detect_local_ips(),
            username=self.config.username,
        )
        self._seen_message_ids.clear()
        if self.config.configured:
            self.start(on_event)
        return self.get_status()

    def get_status(self) -> dict:
        return self._status.to_dict()

    def get_recent_events(self) -> list[dict]:
        with self._lock:
            return list(self._recent_events)

    def poll_once(self, on_event) -> list[AccountAccessEvent]:
        if not self.config.configured:
            return []

        connection = imaplib.IMAP4_SSL(self.config.imap_host, self.config.imap_port)
        try:
            connection.login(self.config.username, self.config.app_password)
            connection.select(self.config.mailbox)
            _, data = connection.search(None, "ALL")
            message_ids = data[0].split()[-20:]
            events: list[AccountAccessEvent] = []

            for message_id in message_ids:
                _, raw_data = connection.fetch(message_id, "(RFC822)")
                raw_message = raw_data[0][1]
                message = email.message_from_bytes(raw_message)
                normalized_id = message.get("Message-ID", message_id.decode("utf-8"))
                if normalized_id in self._seen_message_ids:
                    continue

                event = self._parse_message(message)
                if event is None:
                    self._seen_message_ids.add(normalized_id)
                    continue

                self._seen_message_ids.add(normalized_id)
                self._remember_event(event)
                events.append(event)
                on_event(event)

            self._status.last_error = ""
            self._status.last_poll = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            return events
        finally:
            try:
                connection.logout()
            except imaplib.IMAP4.error:
                pass

    def _run_loop(self, on_event) -> None:
        while not self._stop_event.is_set():
            try:
                self.poll_once(on_event)
            except Exception as exc:  # noqa: BLE001
                self._status.last_error = str(exc)
            self._stop_event.wait(self.config.poll_interval_seconds)
        self._status.running = False

    def _parse_message(self, message: Message) -> AccountAccessEvent | None:
        sender = parseaddr(message.get("From", ""))[1].lower()
        subject = self._decode_header(message.get("Subject", ""))
        if not self._looks_like_security_alert(sender, subject):
            return None

        body = self._extract_text_body(message)
        if not body:
            return None

        body_lower = body.lower()
        found_ips = [ip for ip in IP_PATTERN.findall(body) if self._valid_ip(ip)]
        source_ip = found_ips[0] if found_ips else "unknown"
        service_name = self._detect_service_name(sender, subject, body)
        result = self._detect_result(body_lower, subject.lower())
        location = self._detect_location(body)
        suspicious = source_ip != "unknown" and not self._is_trusted_ip(source_ip)

        return AccountAccessEvent.from_dict(
            {
                "service_name": service_name,
                "account_label": self.config.username or "protected-account",
                "source_ip": source_ip,
                "timestamp": None,
                "result": result,
                "location": location,
                "via_email": True,
                "suspicious": suspicious,
                "note": subject,
                "metadata": {
                    "sender": sender,
                    "subject": subject,
                },
            }
        )

    def _remember_event(self, event: AccountAccessEvent) -> None:
        payload = event.to_dict()
        payload["trusted_ip_match"] = self._is_trusted_ip(event.source_ip)
        with self._lock:
            self._recent_events.appendleft(payload)

    def _looks_like_security_alert(self, sender: str, subject: str) -> bool:
        sender_match = any(allowed in sender for allowed in self.config.trusted_senders)
        subject_lower = subject.lower()
        subject_match = any(
            keyword in subject_lower for keyword in self.config.subject_keywords
        )
        return sender_match or subject_match

    def _detect_service_name(self, sender: str, subject: str, body: str) -> str:
        combined = f"{sender} {subject} {body}".lower()
        for marker, label in (
            ("google", "Gmail"),
            ("steam", "Steam"),
            ("epic", "Epic Games"),
            ("riot", "Riot Games"),
            ("discord", "Discord"),
            ("microsoft", "Microsoft"),
        ):
            if marker in combined:
                return label
        return parseaddr(sender)[1] or "Email Security Alert"

    def _detect_result(self, body: str, subject: str) -> str:
        combined = f"{subject} {body}"
        if "successful" in combined or "new login" in combined or "signed in" in combined:
            return "success"
        if "verify" in combined or "challenge" in combined or "two-step" in combined:
            return "challenge"
        return "failed"

    def _detect_location(self, body: str) -> str:
        for pattern in (
            re.compile(r"Location[:\s]+([A-Za-z0-9,\- ]{2,60})"),
            re.compile(r"from\s+([A-Z][A-Za-z]+(?:,\s*[A-Z][A-Za-z]+)?)"),
        ):
            match = pattern.search(body)
            if match:
                return match.group(1).strip()
        return ""

    def _extract_text_body(self, message: Message) -> str:
        if message.is_multipart():
            parts: list[str] = []
            for part in message.walk():
                content_type = part.get_content_type()
                if content_type == "text/plain":
                    payload = part.get_payload(decode=True) or b""
                    charset = part.get_content_charset() or "utf-8"
                    parts.append(payload.decode(charset, errors="ignore"))
            return "\n".join(parts)

        payload = message.get_payload(decode=True) or b""
        charset = message.get_content_charset() or "utf-8"
        return payload.decode(charset, errors="ignore")

    def _decode_header(self, value: str) -> str:
        return str(email.header.make_header(email.header.decode_header(value)))

    def _is_trusted_ip(self, ip_value: str) -> bool:
        if ip_value == "unknown":
            return False
        try:
            candidate = ipaddress.ip_address(ip_value)
        except ValueError:
            return False

        for trusted in self.config.trusted_ips + self._detect_local_ips():
            try:
                if "/" in trusted:
                    if candidate in ipaddress.ip_network(trusted, strict=False):
                        return True
                elif candidate == ipaddress.ip_address(trusted):
                    return True
            except ValueError:
                continue
        return False

    def _detect_local_ips(self) -> list[str]:
        discovered: set[str] = {"127.0.0.1"}
        try:
            hostname = socket.gethostname()
            for item in socket.gethostbyname_ex(hostname)[2]:
                discovered.add(item)
        except OSError:
            pass
        return sorted(discovered)

    def _valid_ip(self, value: str) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False
