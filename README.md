# Eye of Horus

Proprietary software — active development. Eyeofhorus is not open source. Development/evaluation access does not grant production-use rights. A valid Eyeofhorus license is required for authorized production, commercial, or continued licensed use. See LICENSE.

Eyeofhorus is a self-hosted cloud-console application. A fresh installation starts with an empty inventory backed by **PostgreSQL** (Microsoft SQL Server, MySQL/MariaDB, and SQLite are also supported); it does not load demonstration infrastructure. There is no Firebase or other cloud dependency — authentication and all data live in your own database.

## Licensing

Eyeofhorus is privately developed proprietary software. Source availability in this repository does **not** grant permission to copy, redistribute, modify, sublicense, resell, host for third parties, or deploy the software outside expressly authorized development/evaluation use.

The current builds are for authorized development and testing. Production, commercial, enterprise, hosted-service, redistribution, and other operational use require a valid license or separate written authorization from the software owner.

## 🛡️ Core Capabilities

- **Unified Threat Telemetry & SIEM**: Real-time log ingestion, normalized event streams, and behavioral anomaly detection.
- **MITRE ATT&CK® Matrix Mapping**: Live tactical correlation and technique mapping across active security alerts.
- **AI-Powered Incident Triaging**: Autonomous incident summarization, severity scoring, and containment playbooks powered by Gemini.
- **Agent Mesh & Endpoint Monitoring**: Dynamic fleet telemetry with health status, OS tracking, and agent volume distribution.
- **Dark/Light Mode Theme Architecture**: Theme-adaptive vector iconography and high-contrast accessibility across all security dashboards.
- **Whitelabel & Multi-Tenant Branding**: Customizable organization seals, MSSP tenant profiles, and custom CSS color schemes.

---

## 🚀 Technology Stack

- **Frontend**: React 19, TypeScript, Tailwind CSS, Lucide Icons, Recharts
- **Backend & Middleware**: Node.js, Express, Vite
- **AI Intelligence**: Google GenAI SDK (`@google/genai`)
- **Database & Auth**: PostgreSQL (primary) / Microsoft SQL Server / MySQL / MariaDB / SQLite via Knex; local operator accounts with argon2-hashed passwords and server-issued JWT sessions

---

## 📦 Getting Started

### Supported databases

| Database | Status | Connection |
|----------|--------|------------|
| **PostgreSQL 13+** | **Primary / recommended** | `DATABASE_URL=postgres://user:pass@host:5432/eyeofhorus` |
| Microsoft SQL Server 2019+ | Supported | `DATABASE_URL=sqlserver://user:pass@host:1433/eyeofhorus` |
| MySQL 8+ / MariaDB 10.6+ | Supported | `DATABASE_URL=mysql://user:pass@host:3306/eyeofhorus` |
| SQLite | Supported (small / self-hosted, zero-setup default) | `DATABASE_URL=sqlite:./data/eyeofhorus.sqlite` |

One Knex-based data layer and one migration set run on all four; migrations
apply automatically on boot. Instead of `DATABASE_URL` you can set
`DB_CLIENT` (`pg` | `mssql` | `mysql2` | `better-sqlite3`) plus
`DB_HOST` / `DB_PORT` / `DB_NAME` / `DB_USER` / `DB_PASSWORD`.
With nothing configured, the app uses a local SQLite file at
`./data/eyeofhorus.sqlite` so it boots out of the box.

### Development

```bash
npm install
cp .env.example .env   # set DATABASE_URL + ADMIN_EMAIL/ADMIN_PASSWORD
npm run dev
```

Local databases via Docker Compose (PostgreSQL by default; SQL Server and
MySQL under profiles):

```bash
docker compose up -d postgres
DATABASE_URL=postgres://eyeofhorus:eyeofhorus@localhost:5432/eyeofhorus npm run dev

docker compose --profile mssql up -d mssql     # then CREATE DATABASE eyeofhorus;
docker compose --profile mysql up -d mysql
```

### First-run admin

Operator accounts are local (email + argon2-hashed password in the
database). Create the first admin either way:

```bash
# Option 1: seed from environment on boot
ADMIN_EMAIL=you@example.com ADMIN_PASSWORD='choose-a-strong-password' npm run dev

# Option 2: CLI (also supports --reset-password)
npm run create-admin -- --email you@example.com --password 'choose-a-strong-password'
```

Public sign-up is **off by default**. Registration opens only with
`ALLOW_PUBLIC_SIGNUP=true`, or for emails listed in `ALLOWED_USER_EMAILS`.
Set `JWT_SECRET` explicitly in production (otherwise one is generated and
stored in the database).

### Production Build

```bash
npm run build
DATABASE_URL=postgres://user:pass@host:5432/eyeofhorus JWT_SECRET='...' npm start
```

### Environment reference

See `.env.example` for the full list: `DATABASE_URL` / `DB_*` (database),
`ADMIN_EMAIL` / `ADMIN_PASSWORD` / `ADMIN_NAME` (first admin),
`JWT_SECRET`, `AUTH_TOKEN_TTL_HOURS`, `ALLOW_PUBLIC_SIGNUP`,
`ALLOWED_USER_EMAILS` / `ALLOWED_USER_UIDS` (operator allowlist),
`AGENT_ENROLLMENT_KEY` (shared agent enrollment), `CORS_ORIGINS`,
`GEMINI_API_KEY` (server-only), `PORT`.

---

© Cyverax Security. All rights reserved.
