from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass
from http import cookies
from typing import Any


try:
    from google.auth.transport import requests as google_requests
    from google.oauth2 import id_token as google_id_token
except ImportError:  # pragma: no cover
    google_requests = None
    google_id_token = None


@dataclass(slots=True)
class AuthConfig:
    google_client_id: str


class GoogleAuthManager:
    def __init__(self, config: AuthConfig) -> None:
        self.config = config
        self._sessions: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return bool(self.config.google_client_id)

    @property
    def dependency_ready(self) -> bool:
        return google_requests is not None and google_id_token is not None

    def get_frontend_config(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "dependency_ready": self.dependency_ready,
            "google_client_id": self.config.google_client_id,
        }

    def verify_google_login(
        self,
        credential: str,
        csrf_cookie: str | None,
        csrf_body: str | None,
    ) -> dict[str, Any]:
        if not self.enabled:
            raise ValueError("Google login is not configured.")
        if not self.dependency_ready:
            raise ValueError(
                "Missing dependency: install google-auth to enable Google login."
            )
        if not csrf_cookie or not csrf_body or csrf_cookie != csrf_body:
            raise ValueError("Failed CSRF validation for Google login.")

        token_info = google_id_token.verify_oauth2_token(
            credential,
            google_requests.Request(),
            self.config.google_client_id,
        )
        return {
            "sub": token_info["sub"],
            "email": token_info.get("email", ""),
            "name": token_info.get("name", ""),
            "picture": token_info.get("picture", ""),
        }

    def create_session(self, user: dict[str, Any]) -> str:
        session_id = secrets.token_urlsafe(32)
        with self._lock:
            self._sessions[session_id] = user
        return session_id

    def get_user_from_cookie(self, cookie_header: str | None) -> dict[str, Any] | None:
        if not cookie_header:
            return None
        parsed = cookies.SimpleCookie()
        parsed.load(cookie_header)
        session_cookie = parsed.get("asg_session")
        if session_cookie is None:
            return None
        session_id = session_cookie.value
        with self._lock:
            return self._sessions.get(session_id)

    def destroy_session(self, cookie_header: str | None) -> None:
        if not cookie_header:
            return
        parsed = cookies.SimpleCookie()
        parsed.load(cookie_header)
        session_cookie = parsed.get("asg_session")
        if session_cookie is None:
            return
        with self._lock:
            self._sessions.pop(session_cookie.value, None)
