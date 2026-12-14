# Full-Stack SIEM Platform

![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?style=for-the-badge&logo=githubactions)
![FastAPI](https://img.shields.io/badge/Backend-FastAPI%20%7C%20Python%203.10%2B-009688?style=for-the-badge&logo=fastapi)
![React](https://img.shields.io/badge/Frontend-React%2018%20%7C%20Vite%20%7C%20Tailwind-61DAFB?style=for-the-badge&logo=react)
![Database](https://img.shields.io/badge/Database-SQLAlchemy%20%7C%20SQLite%20%7C%20PostgreSQL-4169E1?style=for-the-badge&logo=postgresql)

A Security Information and Event Management (SIEM) platform for learning and demonstration. It ingests server logs, runs 16 rule-based detectors mapped to MITRE ATT&CK, enriches attacker IPs with real threat intelligence, and streams alerts to a React SOC dashboard over WebSockets.

It's a single-node project, not a replacement for Splunk/Elastic/Wazuh. See [Known limitations](#-known-limitations).

---

## 🏛️ Architecture

```
log file ──► parser ──► detection engine ──► SQL database ──► REST API + WebSocket ──► React dashboard
(upload or   (auth,     (16 rules,                            (JWT-protected)
 logs/ dir)  syslog,     MITRE-tagged)          │
             apache,                            ├─► threat intel (ip-api, AbuseIPDB, VirusTotal)
             json, …)                           ├─► notifications (SMTP, Discord, Slack)
                                                └─► PDF / HTML reports
```

```
siem_analyzer/
├── backend/app/
│   ├── api/            # REST endpoints: auth, dashboard, alerts, logs, reports, monitor, intel, health
│   ├── auth/           # JWT issue/verify, bcrypt hashing, role checks
│   ├── database/       # SQLAlchemy engine & session
│   ├── detectors/      # 16-rule detection engine + MITRE ATT&CK mapping
│   ├── models/         # ORM models: User, Alert, Log, Report
│   ├── reports/        # PDF (ReportLab) & HTML report generators
│   ├── schemas/        # Pydantic v2 request/response schemas
│   ├── services/       # Threat intel, notifications, Watchdog file monitor
│   ├── utils/          # Log parsers (auth.log, syslog, Apache, Windows event, JSON, generic)
│   ├── websocket/      # Live alert broadcast manager
│   └── main.py         # App entry point, router wiring, startup seeding
├── frontend/src/
│   ├── components/     # Navbar, Sidebar, StatCard, SeverityBadge, MitreBadge, ThreatIntelModal
│   ├── pages/          # Dashboard, Alerts, Logs, Monitor, Reports, Login, Register
│   └── services/       # Axios client (adds JWT), AuthContext
├── logs/               # Directory watched by the real-time monitor
├── uploads/            # Uploaded log files (git-ignored)
├── reports/            # Generated reports (git-ignored)
└── tests/              # Pytest suite: parsers, every detector, API/auth, threat intel
```

---

## 🔥 Features

- **JWT authentication with roles.** Every API route except login, register and health requires a token, and so does the WebSocket. Public sign-up always creates an `Analyst`. Only an `Admin` can delete alerts.
- **SOC dashboard.** KPI cards, severity breakdown, attack timeline, top attacker IPs and a live alert feed over WebSocket.
- **Real-time monitoring.** A Watchdog service watches `logs/`, then parses new or changed files, runs detection, stores alerts and pushes them to connected dashboards.
- **16 detection rules mapped to MITRE ATT&CK.** Each rule has positive *and* negative tests:

  | Rule | Technique | Rule | Technique |
  |---|---|---|---|
  | SSH brute force | T1110.001 | Suspicious user agent (sqlmap, nikto…) | T1071.001 |
  | Password spraying | T1110.003 | Privilege escalation (sudo/su) | T1548 |
  | SQL injection | T1190 | Off-hours login | T1078 |
  | Cross-site scripting | T1190 | Log volume spike | T1499 |
  | OS command injection | T1059 | Invalid-username probing | T1087 |
  | Web shell upload | T1505.003 | Impossible travel (2 IPs < 60 min) | T1078 |
  | Sensitive file access | T1083 | Known-bad IP list | T1071 |
  | Port scan | T1046 | IOC hash match (EICAR test hashes) | T1204 |

  Web rules URL-decode each line before matching, so encoded payloads such as `UNION%20SELECT` are caught.
- **Threat intelligence.** Real lookups only:
  - **ip-api.com** provides country, ASN and ISP, and needs no key.
  - **AbuseIPDB** provides an abuse confidence score and report count, if `ABUSEIPDB_KEY` is set.
  - **VirusTotal v3** provides the number of engines flagging the IP, if `VIRUSTOTAL_KEY` is set.

  If no reputation provider answers, the IP is shown as `UNKNOWN`. Nothing is guessed. Private and internal IPs are never sent to external services. Results are cached for one hour.
- **Notifications.** New alerts are sent by SMTP email, Discord webhook or Slack webhook. Each channel is optional.
- **Reports.** One-click PDF or HTML reports with summary metrics, top attackers and recommendations.

---

## 🛠️ Tech Stack

- **Backend:** Python 3.10+, FastAPI, SQLAlchemy 2, Pydantic v2, python-jose, bcrypt, Watchdog, ReportLab, Pytest
- **Frontend:** React 18, Vite, Tailwind CSS, Axios, React Router 6, Chart.js, Lucide icons
- **Database:** SQLite by default. Any SQLAlchemy URL works, e.g. PostgreSQL.
- **CI:** GitHub Actions runs the test suite and builds the frontend on every push.

---

## 🚀 Getting Started

### 1. Configure
```bash
cp .env.example .env
# Set SECRET_KEY (see the comment in the file). API keys are optional.
```

### 2. Backend
```bash
pip install -r requirements.txt
uvicorn backend.app.main:app --reload --port 8000
```
- Swagger UI: http://127.0.0.1:8000/docs
- Health check: http://127.0.0.1:8000/api/health

### 3. Frontend
```bash
cd frontend
npm install
npm run dev
```
- Dashboard: http://localhost:5173

On first start, two demo accounts are created: `admin` / `admin123` (Admin) and `analyst` / `analyst123` (Analyst). **Change or remove them before exposing the app anywhere.**

To produce alerts, upload a log file on the **Logs** page, or start the monitor and drop a file into `logs/`.

---

## 🧪 Testing

```bash
pytest
```

The tests use a temporary database, so they never touch `siem.db`. They cover:

- **Detectors:** every rule fires on attack input and stays quiet on benign traffic, including URL-encoded payloads.
- **API and auth:** anonymous requests get 401, role checks, registration, path traversal attempts on report download, and WebSocket authentication.
- **Threat intel:** reputation classification, provider failures and private-IP handling. HTTP calls are mocked.
- **Parsers:** auth.log, Apache access logs and JSON.

---

## 📡 API Reference

| Method | Endpoint | Description | Access |
|---|---|---|---|
| `POST` | `/api/auth/login` | Log in and receive a JWT | Public |
| `POST` | `/api/auth/register` | Create an Analyst account | Public |
| `GET` | `/api/auth/me` | Current user profile | Token |
| `GET` | `/api/health` | Service and database status | Public |
| `GET` | `/api/dashboard` | Summary stats, severity breakdown, top IPs | Token |
| `GET` | `/api/alerts` | Paginated, filterable alerts | Token |
| `GET` | `/api/alerts/{id}` | Alert detail with threat intel | Token |
| `PATCH` | `/api/alerts/{id}` | Update status / analyst notes | Token |
| `DELETE` | `/api/alerts/{id}` | Delete an alert | Admin |
| `GET` | `/api/alerts/export/csv` | Export alerts as CSV | Token |
| `GET` | `/api/intel/{ip}` | Threat intel lookup for an IP | Token |
| `POST` | `/api/logs/upload` | Upload and analyze a log file | Token |
| `POST` | `/api/reports/generate` | Generate a PDF or HTML report | Token |
| `GET` | `/api/reports/{file}/download` | Download a generated report | Token |
| `POST` | `/api/monitor/start` / `stop` | Control the real-time monitor | Token |
| `WS` | `/ws/alerts?token=<jwt>` | Live alert stream | Token |

---

## ⚠️ Known Limitations

Being upfront about scope:

- **Rule-based detection.** Rules use regexes and thresholds over a single batch of events. They aren't stateful across batches and don't support time windows except Impossible Travel. Brute force counts failures per batch, not per time window.
- **Impossible Travel uses IP change as its signal.** It doesn't calculate geographic distance.
- **The known-bad IP and IOC lists are small and static** and exist for demonstration. A real deployment would pull them from a threat feed.
- **Single node.** There's no message queue, no horizontal scaling and no log retention or rotation policy.
- **No schema migrations.** Tables are created on startup.
- **The JWT is stored in `localStorage`.** An httpOnly cookie would be more resistant to XSS.
