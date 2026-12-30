# APT Sentinel

APT Sentinel is a security operations application for exploring advanced persistent threat (APT) activity, maintaining detection rules, evaluating telemetry, and triaging alerts. It is built with Next.js App Router, React, and TypeScript.

## What it does

### Analyst workspace

- Browse threat actor profiles, detection rules, MITRE ATT&CK lifecycle stages, recommended data sources, and response guidance.
- Monitor recorded detections by attack group, lifecycle stage, confidence, triage state, and date. Charts are derived from persisted detections; they do not generate activity when the store is empty.
- Search and filter detections, inspect rule matches and retrieved context, investigate, resolve, reopen or flag false positives, keep analyst notes, and send alert email.
- View the sync, deployment, and feedback activity log.
- Change your password. Administrators can also change roles and remove accounts.

### Detection rules

- Start with built-in rules from the project’s bundled threat and lifecycle content.
- Compile Sigma YAML to Elastic EQL, convert Elastic queries back to Sigma, and validate rules.
- Add validated rules, and enable or disable any rule. Your own rules can be deleted.
- Fetch Sigma rules from a GitHub repository. Each sync takes the next batch of new or changed files, and rules an analyst disabled stay disabled.
- Turn on automatic sync to repeat this on a schedule, with or without threat intelligence. The schedule runs inside the Node.js server, so the server has to stay up.

Rules and events are evaluated by one parser that supports `and`, `or`, `not`, parentheses, wildcards, `in`, regular expressions, numeric comparison, CIDR ranges, and `sequence by ... with maxspan`. Sequences are matched against retained telemetry, so their stages can arrive in separate requests, in time order.

Sigma rules that use `base64offset`, `fieldref`, or aggregations such as `count()` are refused with a reason instead of being compiled into something different. Validate the generated query against the fields and mappings in your own logging environment before using it operationally.

### Telemetry and detections

- Submit up to 500 telemetry events at a time as JSON. Elastic (ECS or Winlogbeat) documents, raw Sysmon records, and the native format below are all accepted.
- Evaluate submitted events against active rules and stored threat intelligence indicators. An indicator match raises a detection even when no rule fires.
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

- Pull threat indicators from CISA KEV and abuse.ch Feodo Tracker; AlienVault OTX is available when an OTX API key is configured.
- Search Elasticsearch with Lucene syntax and evaluate the results against your rules. The server's stored credentials are only ever sent to `ELASTICSEARCH_URL`. Another endpoint can be searched with its own API key; in production only administrators can do that.
- Send alert email through SMTP when configured. Without SMTP, notifications are recorded in the local outbox and are not delivered externally.

## Run locally

Requirements: Node.js compatible with Next.js 15 and npm.

```bash
npm install
Copy-Item .env.example .env.local
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).

In development, the first start creates an analyst and an administrator account with the public passwords in `lib/store.ts`, and the app asks you to change them. In production:

- `AUTH_SECRET` is required and must be at least 32 characters long.
- The first accounts use `SEED_ADMIN_PASSWORD` and `SEED_ANALYST_PASSWORD`. If one is missing, a random password is generated and printed once in the server log.
- Set `ALLOW_REGISTRATION=false` to stop people creating their own accounts.

For local development, the application persists state in `data/sentinel-store.json`, which git ignores because it holds accounts and telemetry. New stores start with built-in rules and empty detection, telemetry, intelligence, feedback, and email-outbox collections. Existing persisted entries are retained across restarts. Back up the JSON store before making manual changes.

## Configuration

Copy `.env.example` to `.env.local` and configure only the integrations you use:

| Variable | Purpose |
| --- | --- |
| `AUTH_SECRET` | Signs sessions. Required in production, at least 32 characters. |
| `SEED_ADMIN_PASSWORD` / `SEED_ANALYST_PASSWORD` | Passwords for the accounts created on first start. |
| `ALLOW_REGISTRATION` | Set to `false` to turn off self-registration. |
| `SENTINEL_DATA_DIR` | Folder for the JSON store. Defaults to `data`. |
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
| `POST /api/auth/password` | Change your password and end your other sessions. |
| `GET /api/users` | List accounts (administrators). |
| `PATCH` / `DELETE /api/users/:id` | Change a role or remove an account (administrators). |
| `GET /api/rules` | Read rules, indicators, feedback, and activity history. |
| `POST /api/rules` | Validate and store a rule. |
| `PATCH /api/rules/:id` | Enable or disable a rule. |
| `DELETE /api/rules/:id` | Delete a rule an analyst added (its author or an administrator). |
| `POST /api/rules/convert` | Convert Sigma YAML and Elastic queries. |
| `POST /api/sync/github` | Fetch and compile Sigma rules from GitHub. |
| `PUT /api/settings/auto-sync` | Configure automatic sync. |
| `POST /api/intel/pull` | Retrieve and persist threat indicators. |
| `POST /api/telemetry/ingest` | Evaluate submitted telemetry and persist resulting detections. |
| `GET /api/detections` | Read detections, metrics, and visualization aggregates. |
| `DELETE /api/detections` | Remove demo records seeded by older versions (administrators). |
| `PATCH /api/detections/:id` | Update triage state or analyst notes. |
| `POST /api/alerts/email` | Send or queue an alert notification. |
| `POST /api/feedback` | Save analyst feedback and apply supported rule tuning. |
| `POST /api/elastic/query` | Query a configured Elasticsearch index. |

## Development checks

```bash
npm run typecheck
npm run lint
npm test
npm run build
```

The JSON file store is intended for local development and a single application instance. For a multi-user production deployment, replace it with a database that supports concurrent access, backups, and deployment-safe persistence. Do not store production credentials or sensitive telemetry in a publicly accessible repository.
