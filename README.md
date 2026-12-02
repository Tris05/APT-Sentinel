# APT Sentinel

APT Sentinel is a security operations application for exploring advanced persistent threat (APT) activity, maintaining detection rules, evaluating telemetry, and triaging alerts. It is built with Next.js App Router, React, and TypeScript.

## What it does

### Analyst workspace

- Browse threat actor profiles, detection rules, MITRE ATT&CK lifecycle stages, recommended data sources, and response guidance.
- Monitor recorded detections by attack group, lifecycle stage, confidence, triage state, and date. Charts are derived from persisted detections; they do not generate activity when the store is empty.
- Search and filter detections, inspect rule matches and RAG citations, update triage state, and request alert email delivery.
- View the sync, deployment, and feedback activity log.

### Detection rules

- Start with built-in rules from the project’s bundled threat and lifecycle content.
- Compile Sigma YAML to Elastic KQL/EQL, reverse-convert supported Elastic queries, and validate rules.
- Add validated rules to the active rule set.
- Fetch Sigma rules from a GitHub repository and compile and persist them.

The compiler and event evaluator support a practical subset of Sigma and Elastic query behavior. Validate the generated query against the fields and mappings in your own logging environment before using it operationally.

### Telemetry and detections

- Submit one or more real telemetry events as JSON from the monitoring workspace.
- Evaluate submitted events against active rules and stored threat intelligence indicators.
- Store matching detections with confidence, matched clauses, context citations, and timestamps.
- Generate deterministic local, clause-aware explanations. If an OpenAI API key is configured, the app can use its optional LLM-assisted explanation path.

Example event shape (replace values with events from your environment):

```json
{
  "category": "process",
  "deviceId": "HOSTNAME",
  "timestamp": "2026-01-15T10:30:00.000Z",
  "processName": "example.exe",
  "parentProcessName": "parent.exe",
  "commandLine": "example.exe --argument",
  "eventCode": 1
}
```

The sample above documents the request format; it is not included in the application’s detection store. Ingestion is available through the authenticated `POST /api/telemetry/ingest` endpoint using an `events` array.

### Threat intelligence and connected services

- Pull threat indicators from CISA KEV and Abuse.ch Feodo Tracker; AlienVault OTX is available when an OTX API key is configured.
- Optionally query a configured Elasticsearch endpoint from the monitoring workspace.
- Send alert email through SMTP when configured. Without SMTP, notifications are recorded in the local outbox and are not delivered externally.

## Run locally

Requirements: Node.js compatible with Next.js 15 and npm.

```bash
npm install
Copy-Item .env.example .env.local
npm run dev
```

Open [http://localhost:3000](http://localhost:3000). Set a strong `AUTH_SECRET` in `.env.local` before sharing or deploying the application. The first store initialization creates local analyst and administrator accounts; use the credentials defined in `lib/store.ts` for local development and change/remove them before deployment.

For local development, the application persists state in `data/sentinel-store.json`. New stores start with built-in rules and empty detection, telemetry, intelligence, feedback, and email-outbox collections. Existing persisted entries are retained across restarts. Back up the JSON store before making manual changes.

## Configuration

Copy `.env.example` to `.env.local` and configure only the integrations you use:

| Variable | Purpose |
| --- | --- |
| `AUTH_SECRET` | Signs authenticated sessions; use a long, random secret. |
| `GITHUB_SIGMA_REPO` | Default repository for Sigma sync. |
| `GITHUB_SIGMA_DIR` | Default rules directory for Sigma sync. |
| `GITHUB_TOKEN` | Optional GitHub token for API access or higher rate limits. |
| `OTX_API_KEY` | Enables AlienVault OTX threat-intelligence retrieval. |
| `ELASTICSEARCH_URL` | Elasticsearch endpoint used by the live query panel. |
| `ELASTICSEARCH_API_KEY` | Optional Elasticsearch API key. |
| `ELASTICSEARCH_USERNAME` / `ELASTICSEARCH_PASSWORD` | Alternative Elasticsearch basic authentication. |
| `ELASTICSEARCH_INDEX` | Default index or index pattern for live queries. |
| `OPENAI_API_KEY` / `OPENAI_MODEL` | Optional LLM-assisted RAG explanation configuration. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | SMTP transport for delivered alert email. |
| `ALERT_EMAIL_TO` | Default alert recipient. |

## API overview

All API routes below require an authenticated session unless otherwise stated by the route implementation.

| Route | Function |
| --- | --- |
| `POST /api/auth/login` | Sign in and create a session. |
| `POST /api/auth/register` | Register an analyst account. |
| `POST /api/auth/logout` | End the current session. |
| `GET /api/auth/me` | Return the current user. |
| `GET /api/rules` | Read rules, indicators, feedback, and activity history. |
| `POST /api/rules` | Validate and store a rule. |
| `POST /api/rules/convert` | Convert Sigma YAML and Elastic queries. |
| `POST /api/sync/github` | Fetch and compile Sigma rules from GitHub. |
| `POST /api/intel/pull` | Retrieve and persist threat indicators. |
| `POST /api/telemetry/ingest` | Evaluate submitted telemetry and persist resulting detections. |
| `GET /api/detections` | Read detections, metrics, and visualization aggregates. |
| `PATCH /api/detections/:id` | Update detection triage state. |
| `POST /api/alerts/email` | Send or queue an alert notification. |
| `POST /api/feedback` | Save analyst feedback and apply supported rule tuning. |
| `POST /api/elastic/query` | Query a configured Elasticsearch index. |

## Development checks

```bash
npm run test:engine
npm run build
```

The JSON file store is intended for local development and a single application instance. For a multi-user production deployment, replace it with a database that supports concurrent access, backups, and deployment-safe persistence. Do not store production credentials or sensitive telemetry in a publicly accessible repository.
