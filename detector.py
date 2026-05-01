from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Deque

from config import DEFAULT_CONFIG, DetectorConfig
from models import AccountAccessEvent, Alert, LoginEvent


class AttackDetector:
    def __init__(self, config: DetectorConfig = DEFAULT_CONFIG) -> None:
        self.config = config
        self.events: Deque[LoginEvent] = deque()
        self.account_events: Deque[AccountAccessEvent] = deque()
        self.alerts: Deque[Alert] = deque(maxlen=config.alert_history_limit)

    def ingest(self, event: LoginEvent) -> list[Alert]:
        self.events.append(event)
        self._prune(event.timestamp)
        generated = self._evaluate(event)
        for alert in generated:
            self.alerts.append(alert)
        return generated

    def ingest_account_event(self, event: AccountAccessEvent) -> list[Alert]:
        self.account_events.append(event)
        self._prune_account_events(event.timestamp)
        generated = self._evaluate_account_event(event)
        for alert in generated:
            self.alerts.append(alert)
        return generated

    def reset(self) -> None:
        self.events.clear()
        self.account_events.clear()
        self.alerts.clear()

    def get_alerts(self) -> list[dict]:
        return [alert.to_dict() for alert in reversed(self.alerts)]

    def get_recent_events(self, limit: int = 50) -> list[dict]:
        recent = list(self.events)[-limit:]
        return [event.to_dict() for event in reversed(recent)]

    def get_recent_account_events(self, limit: int = 30) -> list[dict]:
        recent = list(self.account_events)[-limit:]
        return [event.to_dict() for event in reversed(recent)]

    def get_account_overview(self) -> list[dict]:
        latest_by_account: dict[tuple[str, str], AccountAccessEvent] = {}
        for event in self.account_events:
            key = (event.service_name, event.account_label)
            previous = latest_by_account.get(key)
            if previous is None or event.timestamp > previous.timestamp:
                latest_by_account[key] = event

        accounts = sorted(
            latest_by_account.values(),
            key=lambda item: item.timestamp,
            reverse=True,
        )
        return [
            {
                "service_name": event.service_name,
                "account_label": event.account_label,
                "last_result": event.result,
                "last_seen": event.timestamp.isoformat(),
                "location": event.location,
                "via_email": event.via_email,
                "suspicious": event.suspicious,
                "severity": self._account_event_severity(event),
                "note": event.note,
            }
            for event in accounts
        ]

    def get_stats(self) -> dict:
        total_events = len(self.events)
        failed = sum(1 for event in self.events if not event.success)
        successful = total_events - failed
        top_ips: dict[str, int] = defaultdict(int)

        for event in self.events:
            top_ips[event.source_ip] += 1
        for event in self.account_events:
            top_ips[event.source_ip] += 1

        busiest = sorted(top_ips.items(), key=lambda item: item[1], reverse=True)[:5]
        watched_accounts = len(
            {(event.service_name, event.account_label) for event in self.account_events}
        )
        return {
            "events_in_memory": total_events,
            "failed_attempts": failed,
            "successful_attempts": successful,
            "alerts_in_memory": len(self.alerts),
            "watched_accounts": watched_accounts,
            "success_rate": round((successful / total_events) * 100, 2)
            if total_events
            else 0.0,
            "top_source_ips": [
                {"source_ip": source_ip, "attempts": attempts}
                for source_ip, attempts in busiest
            ],
        }

    def _prune(self, now: datetime) -> None:
        max_window = max(
            self.config.brute_force_window_seconds,
            self.config.spray_window_seconds,
            self.config.distributed_window_seconds,
            self.config.burst_window_seconds,
        )
        cutoff = now - timedelta(seconds=max_window)
        while self.events and self.events[0].timestamp < cutoff:
            self.events.popleft()

    def _prune_account_events(self, now: datetime) -> None:
        cutoff = now - timedelta(days=2)
        while self.account_events and self.account_events[0].timestamp < cutoff:
            self.account_events.popleft()

    def _evaluate(self, current: LoginEvent) -> list[Alert]:
        alerts: list[Alert] = []
        if current.success:
            alerts.extend(self._detect_post_bruteforce_success(current))
            return alerts

        alerts.extend(self._detect_bruteforce(current))
        alerts.extend(self._detect_password_spray(current))
        alerts.extend(self._detect_distributed_attack(current))
        alerts.extend(self._detect_burst(current))
        return alerts

    def _detect_bruteforce(self, current: LoginEvent) -> list[Alert]:
        window_start = current.timestamp - timedelta(
            seconds=self.config.brute_force_window_seconds
        )
        matches = [
            event
            for event in self.events
            if (
                event.timestamp >= window_start
                and not event.success
                and event.username == current.username
                and event.source_ip == current.source_ip
            )
        ]
        if len(matches) < self.config.brute_force_threshold:
            return []

        return [
            Alert(
                alert_type="bruteforce",
                severity="high",
                reason="Repeated failed logins from the same IP against one account.",
                first_seen=matches[0].timestamp,
                last_seen=matches[-1].timestamp,
                evidence={
                    "username": current.username,
                    "source_ip": current.source_ip,
                    "failed_attempts": len(matches),
                    "window_seconds": self.config.brute_force_window_seconds,
                },
            )
        ]

    def _detect_password_spray(self, current: LoginEvent) -> list[Alert]:
        window_start = current.timestamp - timedelta(
            seconds=self.config.spray_window_seconds
        )
        matches = [
            event
            for event in self.events
            if (
                event.timestamp >= window_start
                and not event.success
                and event.source_ip == current.source_ip
            )
        ]
        distinct_users = sorted({event.username for event in matches})
        if len(distinct_users) < self.config.spray_user_threshold:
            return []

        return [
            Alert(
                alert_type="password_spray",
                severity="high",
                reason="One IP is failing against many usernames in a short window.",
                first_seen=matches[0].timestamp,
                last_seen=matches[-1].timestamp,
                evidence={
                    "source_ip": current.source_ip,
                    "distinct_usernames": distinct_users,
                    "username_count": len(distinct_users),
                    "window_seconds": self.config.spray_window_seconds,
                },
            )
        ]

    def _detect_distributed_attack(self, current: LoginEvent) -> list[Alert]:
        window_start = current.timestamp - timedelta(
            seconds=self.config.distributed_window_seconds
        )
        matches = [
            event
            for event in self.events
            if (
                event.timestamp >= window_start
                and not event.success
                and event.username == current.username
            )
        ]
        distinct_ips = sorted({event.source_ip for event in matches})
        if len(distinct_ips) < self.config.distributed_ip_threshold:
            return []

        return [
            Alert(
                alert_type="distributed_attack",
                severity="medium",
                reason="Multiple IPs are targeting the same account.",
                first_seen=matches[0].timestamp,
                last_seen=matches[-1].timestamp,
                evidence={
                    "username": current.username,
                    "source_ips": distinct_ips,
                    "source_ip_count": len(distinct_ips),
                    "window_seconds": self.config.distributed_window_seconds,
                },
            )
        ]

    def _detect_burst(self, current: LoginEvent) -> list[Alert]:
        window_start = current.timestamp - timedelta(
            seconds=self.config.burst_window_seconds
        )
        matches = [
            event
            for event in self.events
            if event.timestamp >= window_start and event.source_ip == current.source_ip
        ]
        if len(matches) < self.config.burst_attempt_threshold:
            return []

        return [
            Alert(
                alert_type="recon_burst",
                severity="medium",
                reason="High volume of authentication attempts from a single source.",
                first_seen=matches[0].timestamp,
                last_seen=matches[-1].timestamp,
                evidence={
                    "source_ip": current.source_ip,
                    "attempt_count": len(matches),
                    "window_seconds": self.config.burst_window_seconds,
                },
            )
        ]

    def _detect_post_bruteforce_success(self, current: LoginEvent) -> list[Alert]:
        window_start = current.timestamp - timedelta(
            seconds=self.config.brute_force_window_seconds
        )
        failures = [
            event
            for event in self.events
            if (
                event.timestamp >= window_start
                and not event.success
                and event.username == current.username
                and event.source_ip == current.source_ip
            )
        ]
        if len(failures) < self.config.brute_force_threshold:
            return []

        return [
            Alert(
                alert_type="post_bruteforce_success",
                severity="critical",
                reason="Successful login after repeated failures from the same IP.",
                first_seen=failures[0].timestamp,
                last_seen=current.timestamp,
                evidence={
                    "username": current.username,
                    "source_ip": current.source_ip,
                    "failed_attempts_before_success": len(failures),
                },
            )
        ]

    def _evaluate_account_event(self, current: AccountAccessEvent) -> list[Alert]:
        alerts: list[Alert] = []

        if current.suspicious:
            alerts.append(
                Alert(
                    alert_type="protected_account_suspicious_access",
                    severity="critical" if current.result == "success" else "high",
                    reason="Suspicious access was reported for a protected account.",
                    first_seen=current.timestamp,
                    last_seen=current.timestamp,
                    evidence={
                        "service_name": current.service_name,
                        "account_label": current.account_label,
                        "source_ip": current.source_ip,
                        "location": current.location,
                    },
                )
            )

        if current.via_email and current.result in {"failed", "challenge"}:
            alerts.append(
                Alert(
                    alert_type="email_linked_account_targeting",
                    severity="medium",
                    reason="A protected account linked to the email appears to be targeted.",
                    first_seen=current.timestamp,
                    last_seen=current.timestamp,
                    evidence={
                        "service_name": current.service_name,
                        "account_label": current.account_label,
                        "result": current.result,
                        "source_ip": current.source_ip,
                    },
                )
            )

        recent_failures = [
            event
            for event in self.account_events
            if (
                event.timestamp >= current.timestamp - timedelta(minutes=20)
                and event.service_name == current.service_name
                and event.account_label == current.account_label
                and event.result == "failed"
            )
        ]
        if len(recent_failures) >= 3:
            alerts.append(
                Alert(
                    alert_type="important_account_repeated_failures",
                    severity="high",
                    reason="Repeated failed access attempts were seen against a protected account.",
                    first_seen=recent_failures[0].timestamp,
                    last_seen=recent_failures[-1].timestamp,
                    evidence={
                        "service_name": current.service_name,
                        "account_label": current.account_label,
                        "failed_attempts": len(recent_failures),
                    },
                )
            )

        return alerts

    def _account_event_severity(self, event: AccountAccessEvent) -> str:
        if event.suspicious:
            return "critical" if event.result == "success" else "high"
        if event.result in {"failed", "challenge"}:
            return "medium"
        return "low"
