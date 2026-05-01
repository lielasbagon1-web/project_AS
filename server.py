from __future__ import annotations

import json
from pathlib import Path
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from auth import AuthConfig, GoogleAuthManager
from config import GOOGLE_CLIENT_ID
from detector import AttackDetector
from email_monitor import EmailLoginMonitor
from models import AccountAccessEvent, LoginEvent


detector = AttackDetector()
mail_monitor = EmailLoginMonitor()
auth_manager = GoogleAuthManager(AuthConfig(google_client_id=GOOGLE_CLIENT_ID))
BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DASHBOARD_FILE = STATIC_DIR / "index.html"


def _ingest_mail_event(event: AccountAccessEvent) -> None:
    detector.ingest_account_event(event)


mail_monitor.start(_ingest_mail_event)


class GuardianHandler(BaseHTTPRequestHandler):
    server_version = "AttackSurfaceGuardian/1.0"

    def do_GET(self) -> None:
        if self.path in ("/", "/dashboard"):
            self._send_file(DASHBOARD_FILE, "text/html; charset=utf-8")
            return

        if self.path == "/static/styles.css":
            self._send_file(STATIC_DIR / "styles.css", "text/css; charset=utf-8")
            return

        if self.path == "/static/app.js":
            self._send_file(
                STATIC_DIR / "app.js",
                "application/javascript; charset=utf-8",
            )
            return

        if self.path == "/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return

        if self.path == "/alerts":
            self._send_json(HTTPStatus.OK, {"alerts": detector.get_alerts()})
            return

        if self.path == "/events/recent":
            self._send_json(HTTPStatus.OK, {"events": detector.get_recent_events()})
            return

        if self.path == "/accounts/overview":
            self._send_json(HTTPStatus.OK, {"accounts": detector.get_account_overview()})
            return

        if self.path == "/accounts/recent":
            self._send_json(
                HTTPStatus.OK,
                {"events": detector.get_recent_account_events()},
            )
            return

        if self.path == "/mail-monitor/status":
            self._send_json(HTTPStatus.OK, mail_monitor.get_status())
            return

        if self.path == "/mail-monitor/recent":
            self._send_json(
                HTTPStatus.OK,
                {"events": mail_monitor.get_recent_events()},
            )
            return

        if self.path == "/auth/config":
            self._send_json(HTTPStatus.OK, auth_manager.get_frontend_config())
            return

        if self.path == "/auth/me":
            user = auth_manager.get_user_from_cookie(self.headers.get("Cookie"))
            self._send_json(
                HTTPStatus.OK,
                {"authenticated": bool(user), "user": user or {}},
            )
            return

        if self.path == "/stats":
            self._send_json(HTTPStatus.OK, detector.get_stats())
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Route not found"})

    def do_POST(self) -> None:
        if self.path == "/events/login":
            self._handle_login_event()
            return

        if self.path == "/events/account-access":
            self._handle_account_event()
            return

        if self.path == "/mail-monitor/poll":
            self._handle_mail_poll()
            return

        if self.path == "/mail-monitor/configure":
            self._handle_mail_configure()
            return

        if self.path == "/auth/local":
            self._handle_local_login()
            return

        if self.path == "/auth/google":
            self._handle_google_login()
            return

        if self.path == "/auth/logout":
            self._handle_logout()
            return

        if self.path == "/reset":
            detector.reset()
            self._send_json(HTTPStatus.OK, {"status": "reset"})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Route not found"})

    def log_message(self, format: str, *args) -> None:
        return

    def _handle_login_event(self) -> None:
        try:
            payload = self._read_json_body()
            event = LoginEvent.from_dict(payload)
            alerts = [alert.to_dict() for alert in detector.ingest(event)]
        except KeyError as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": f"Missing required field: {exc.args[0]}"},
            )
            return
        except json.JSONDecodeError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
            return
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(
            HTTPStatus.CREATED,
            {
                "status": "ingested",
                "event": event.to_dict(),
                "alerts_generated": alerts,
            },
        )

    def _handle_account_event(self) -> None:
        try:
            payload = self._read_json_body()
            event = AccountAccessEvent.from_dict(payload)
            alerts = [alert.to_dict() for alert in detector.ingest_account_event(event)]
        except KeyError as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": f"Missing required field: {exc.args[0]}"},
            )
            return
        except json.JSONDecodeError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
            return
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(
            HTTPStatus.CREATED,
            {
                "status": "ingested",
                "event": event.to_dict(),
                "alerts_generated": alerts,
            },
        )

    def _handle_mail_poll(self) -> None:
        try:
            events = mail_monitor.poll_once(_ingest_mail_event)
        except Exception as exc:  # noqa: BLE001
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": str(exc), "status": mail_monitor.get_status()},
            )
            return

        self._send_json(
            HTTPStatus.OK,
            {
                "status": "polled",
                "detected_events": [event.to_dict() for event in events],
                "monitor": mail_monitor.get_status(),
            },
        )

    def _handle_mail_configure(self) -> None:
        try:
            payload = self._read_json_body()
            status = mail_monitor.configure(payload, _ingest_mail_event)
            detected = mail_monitor.poll_once(_ingest_mail_event) if status["configured"] else []
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        except Exception as exc:  # noqa: BLE001
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": str(exc), "status": mail_monitor.get_status()},
            )
            return

        self._send_json(
            HTTPStatus.OK,
            {
                "status": status,
                "detected_events": [event.to_dict() for event in detected],
            },
        )

    def _handle_google_login(self) -> None:
        try:
            payload = self._read_json_body()
            user = auth_manager.verify_google_login(
                credential=str(payload["credential"]),
                csrf_cookie=self._cookie_value("g_csrf_token"),
                csrf_body=str(payload.get("g_csrf_token", "")),
            )
            session_id = auth_manager.create_session(user)
        except KeyError as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": f"Missing required field: {exc.args[0]}"},
            )
            return
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(
            HTTPStatus.OK,
            {"authenticated": True, "user": user},
            extra_headers=[
                (
                    "Set-Cookie",
                    f"asg_session={session_id}; HttpOnly; Path=/; SameSite=Lax",
                )
            ],
        )

    def _handle_local_login(self) -> None:
        try:
            payload = self._read_json_body()
            display_name = str(payload["name"]).strip()
            email = str(payload.get("email", "")).strip()
            if not display_name:
                raise ValueError("Name is required.")
            user = {
                "sub": display_name.lower().replace(" ", "-"),
                "email": email,
                "name": display_name,
                "picture": "",
                "provider": "local",
            }
            session_id = auth_manager.create_session(user)
        except KeyError as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": f"Missing required field: {exc.args[0]}"},
            )
            return
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(
            HTTPStatus.OK,
            {"authenticated": True, "user": user},
            extra_headers=[
                (
                    "Set-Cookie",
                    f"asg_session={session_id}; HttpOnly; Path=/; SameSite=Lax",
                )
            ],
        )

    def _handle_logout(self) -> None:
        auth_manager.destroy_session(self.headers.get("Cookie"))
        self._send_json(
            HTTPStatus.OK,
            {"authenticated": False},
            extra_headers=[
                (
                    "Set-Cookie",
                    "asg_session=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax",
                )
            ],
        )

    def _read_json_body(self) -> dict:
        content_length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(content_length).decode("utf-8")
        return json.loads(raw_body or "{}")

    def _cookie_value(self, name: str) -> str | None:
        cookie_header = self.headers.get("Cookie", "")
        for chunk in cookie_header.split(";"):
            part = chunk.strip()
            if part.startswith(f"{name}="):
                return part.split("=", 1)[1]
        return None

    def _send_json(
        self,
        status: HTTPStatus,
        payload: dict,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        data = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for header_name, header_value in extra_headers or []:
            self.send_header(header_name, header_value)
        self.end_headers()
        self.wfile.write(data)

    def _send_file(self, path: Path, content_type: str) -> None:
        if not path.exists():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "File not found"})
            return

        data = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def run(host: str = "127.0.0.1", port: int = 8080) -> None:
    server = ThreadingHTTPServer((host, port), GuardianHandler)
    print(f"Attack Surface Guardian listening on http://{host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    run()
