# Attack Surface Guardian

Attack Surface Guardian is a simple defensive server for monitoring login activity and detecting suspicious authentication behavior.

It receives login events, keeps recent activity in memory, and raises alerts for patterns such as:

- `bruteforce`
- `password_spray`
- `distributed_attack`
- `recon_burst`
- `post_bruteforce_success`

The project also includes a built-in GUI dashboard that shows:

- system health
- alerts
- recent login events
- top source IPs
- live metrics

## Run

Requirements:

- Python 3.10+

Start the server:

```bash
python server.py
```

Open the dashboard in your browser:

```text
http://127.0.0.1:8080/
```

## Safe Mail Monitoring

The app can also watch security alert emails and extract login attempts from them.

It does not need your main password.
Use an `IMAP` app password and set these environment variables before running:

```powershell
$env:MAIL_MONITOR_ENABLED="true"
$env:MAIL_IMAP_HOST="imap.gmail.com"
$env:MAIL_IMAP_PORT="993"
$env:MAIL_USERNAME="your_email@example.com"
$env:MAIL_APP_PASSWORD="your_app_password"
$env:TRUSTED_IPS="127.0.0.1,192.168.1.10,203.0.113.5"
python server.py
```

After that, the dashboard can compare detected login IPs against your trusted IP list.

## Google Login

To enable Google login, set a Google Web Client ID and install `google-auth`.

```powershell
$env:GOOGLE_CLIENT_ID="your_google_web_client_id"
pip install google-auth
python server.py
```

After login, the page shows a welcome message with the Google account name.

## API

- `GET /health`
- `GET /stats`
- `GET /alerts`
- `GET /events/recent`
- `POST /events/login`
- `POST /reset`
