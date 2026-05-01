from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def parse_timestamp(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)

    normalized = value.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


@dataclass(slots=True)
class LoginEvent:
    username: str
    source_ip: str
    success: bool
    timestamp: datetime
    user_agent: str = ""
    country: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "LoginEvent":
        return cls(
            username=str(payload["username"]),
            source_ip=str(payload["source_ip"]),
            success=bool(payload["success"]),
            timestamp=parse_timestamp(payload.get("timestamp")),
            user_agent=str(payload.get("user_agent", "")),
            country=str(payload.get("country", "")),
            metadata=dict(payload.get("metadata", {})),
        )

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        return data


@dataclass(slots=True)
class Alert:
    alert_type: str
    severity: str
    reason: str
    first_seen: datetime
    last_seen: datetime
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["first_seen"] = self.first_seen.isoformat()
        data["last_seen"] = self.last_seen.isoformat()
        return data


@dataclass(slots=True)
class AccountAccessEvent:
    service_name: str
    account_label: str
    source_ip: str
    timestamp: datetime
    result: str
    location: str = ""
    via_email: bool = False
    suspicious: bool = False
    note: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "AccountAccessEvent":
        return cls(
            service_name=str(payload["service_name"]),
            account_label=str(payload["account_label"]),
            source_ip=str(payload["source_ip"]),
            timestamp=parse_timestamp(payload.get("timestamp")),
            result=str(payload.get("result", "failed")),
            location=str(payload.get("location", "")),
            via_email=bool(payload.get("via_email", False)),
            suspicious=bool(payload.get("suspicious", False)),
            note=str(payload.get("note", "")),
            metadata=dict(payload.get("metadata", {})),
        )

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        return data
