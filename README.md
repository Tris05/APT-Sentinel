# APT Sentinel

APT Sentinel helps you detect and investigate advanced persistent threats (APTs). It collects security events, checks them against detection rules and threat intelligence, explains what it found, and helps you triage the alerts.

It is built with Next.js, React, and TypeScript, and stores its data in local files. No API key or external database is required. A [demo video](APT%20Demo%20Video.mp4) shows an earlier version.

- [Features](#features)
- [Setup](#setup)
- [Run](#run)
- [First steps in the app](#first-steps-in-the-app)
- [Collect Windows logs](#collect-windows-logs)
- [Optional services](#optional-services)
- [Configuration](#configuration)
- [API overview](#api-overview)
- [Development checks](#development-checks)
- [Limitations](#limitations)

## Features

### Detection

- Built-in rules for APT28, APT29, APT10, Volt Typhoon, and OilRig, and for each stage of the attack lifecycle.
- One rule engine with `and`, `or`, `not`, wildcards, `in`, regular expressions, numeric comparison, CIDR ranges, and `sequence by ... with maxspan`. The stages of a sequence can arrive in separate requests.
- Threat intelligence matching. Contacting a listed address, domain, or link raises a detection even when no rule fires. Being contacted by a listed address does not, unless it signed in, because the internet is full of scanners.
- Repeat counting. The same activity adds to its open detection for 24 hours instead of raising a new alert each time.

### Monitoring and triage

- Dashboard with metrics and charts by attack group, lifecycle stage, and date, drawn only from stored detections.
- Search and filters, with the matched rule clauses and evidence behind every detection.
- Investigate, resolve, reopen, or mark as false positive, and keep analyst notes.
- An explanation for every detection, built from its rule and evidence. If Ollama or OpenAI is available, an AI explanation is added shortly after.

### Alerts

- Notification bell with unread count.
- Desktop alerts, if you turn them on. They appear while the dashboard is open in a browser, on localhost or https.
- Email through your own SMTP server. Without one, messages are only recorded in a local outbox.

### Event collection and search

- PowerShell collector that sends Sysmon, Security, System, PowerShell, and Defender logs from Windows computers.
- Manual upload of up to 500 events at a time as JSON: Elastic (ECS or Winlogbeat) documents, raw Sysmon records, or the [native format](#send-events-yourself).
- Search over stored events by words or with a rule query. Events are kept for 14 days by default.
- Elasticsearch search, with the results checked against your rules.

### Rules

- Convert Sigma YAML to Elastic EQL and Elastic queries back to Sigma.
- Validate, add, enable, and disable rules, and delete the ones you added.
- Sync Sigma rules from a GitHub repository, by hand or on a schedule. Rules you disabled stay disabled.
- Tune rules with analyst feedback, and review the activity log.

### Threat intelligence

| Feed | Contains | Default |
| --- | --- | --- |
| CISA KEV | Vulnerabilities known to be exploited | On |
| Feodo Tracker | Botnet control servers | On |
| CIRCL | Published attack reports, including the tracked groups | On |
| Botvrij | Domains, addresses, and file hashes from recent reports | On |
| OpenPhish | Live phishing links | On |
| Maltrail | Malware and attacker domains | On |
| Spamhaus DROP | Networks run by criminals | On |
| IPsum | Addresses reported by at least four other blocklists | On |
| Emerging Threats | Compromised hosts | On |
| CINS Army | Scanners and attackers | Off, noisy |
| blocklist.de | Reported attack sources | Off, noisy |
| AlienVault OTX | Reports from pulses you subscribe to | Needs `OTX_API_KEY` |

Each feed can be switched on or off. Check a feed's own terms before using it commercially.

### Reference and accounts

- Profiles, rule packs, and response guidance for the tracked groups, and the data sources each detection needs, with MITRE ATT&CK IDs.
- Analyst and administrator accounts, with sign-in, registration, and password changes. Administrators can also change roles, remove accounts, and manage collectors.

## Setup

You need [Node.js](https://nodejs.org) 20 or newer (22 is recommended), and [Git](https://git-scm.com).

1. Get the code and install the packages:

   ```bash
   git clone https://github.com/Tris05/APT-Sentinel.git
   cd APT-Sentinel
   npm install
   ```

2. Create your settings file.

   Windows (PowerShell):

   ```powershell
   Copy-Item .env.example .env.local
   ```

   macOS or Linux:

   ```bash
   cp .env.example .env.local
   ```

3. Open `.env.local` and set these. Everything else in the file is optional.

   - `SEED_ADMIN_PASSWORD` and `SEED_ANALYST_PASSWORD`: passwords for the two accounts created on the first start. Changing them later has no effect, so change the password in the app instead.
   - `SENTINEL_DATA_DIR`: a folder outside OneDrive or Dropbox, if the project is inside one. Otherwise your logs are uploaded and files can be locked while syncing.

   If you leave the passwords empty in development, the accounts get the public passwords listed under `SEED_USERS` in `lib/store.ts`, and the app asks you to change them.

## Run

### Development

```bash
npm run dev
```

Open [http://localhost:3000](http://localhost:3000) and sign in with one of these accounts:

| Account | Email |
| --- | --- |
| Administrator | `admin@apt-sentinel.local` |
| Analyst | `analyst@apt-sentinel.local` |

Press Ctrl+C to stop.

### Production

1. Generate a secret and set it as `AUTH_SECRET` in `.env.local`. It is required, and must be at least 32 characters long.

   ```bash
   node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"
   ```

2. Build and start the app:

   ```bash
   npm run build
   npm start
   ```

If a seed password is empty in production, a random one is generated and printed once in the server log. Set `ALLOW_REGISTRATION=false` to stop people from creating their own accounts. Use https when the app is reached from other computers.

To use another port, run `npm run dev -- -p 3001` or `npm start -- -p 3001`.

## First steps in the app

1. In **Auto Rule Update**, select **Pull latest indicators** to download the threat feeds. You can also sync more Sigma rules here, and turn on automatic sync. The schedule only runs while the server is running.
2. In **Event Logs**, add a computer to [collect its logs](#collect-windows-logs). Or, in **Monitoring Dashboard**, select **Ingest telemetry** to paste events.
3. In **Monitoring Dashboard**, review the detections and open the evidence behind each one.
4. Select the bell to see new detections and turn on desktop alerts.

### Send events yourself

Paste events in the dashboard, or send them to `POST /api/telemetry/ingest` as `{ "events": [...] }`:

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

## Collect Windows logs

1. Sign in as an administrator, open **Event Logs**, and add the computer. Its token is shown only once.
2. Download the script to that computer.
3. Open PowerShell in the folder with the script and run the command shown. Use an administrator window to include the Security log, which holds sign-ins and process creation.

The script only reads logs. It sends new events every 15 seconds until you close it, and catches up after the server was offline. Add `-BackfillMinutes 60` to include the last hour on the first run.

[Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) is optional, but most rules need the process and network details it records. Logs can contain sensitive data such as command lines, so use https when the server is on another computer.

## Optional services

| Service | How to turn it on |
| --- | --- |
| AI explanations with [Ollama](https://ollama.com) | Install Ollama on the server and run `ollama pull llama3`. The app finds it by itself, needs no key, and keeps the data local. |
| AI explanations with OpenAI | Set `OPENAI_API_KEY`. It is used instead of Ollama, and detection details are sent to OpenAI. |
| Email alerts | Set `SMTP_HOST`, the other `SMTP_` settings, and `ALERT_EMAIL_TO`. |
| Elasticsearch search | Set `ELASTICSEARCH_URL` and an API key, or a username and password. |
| AlienVault OTX | Set `OTX_API_KEY`. |
| Higher GitHub limits for rule sync | Set `GITHUB_TOKEN`. |

Restart the app after changing `.env.local`.

The Elasticsearch credentials in `.env.local` are only ever sent to `ELASTICSEARCH_URL`. Another endpoint can be searched with its own API key. In production, only administrators can do that.

## Configuration

All settings go in `.env.local`:

| Variable | Purpose |
| --- | --- |
| `AUTH_SECRET` | Signs sessions. Required in production, at least 32 characters. |
| `SEED_ADMIN_PASSWORD` / `SEED_ANALYST_PASSWORD` | Passwords for the accounts created on first start. |
| `ALLOW_REGISTRATION` | Set to `false` to turn off self-registration. |
| `SENTINEL_DATA_DIR` | Folder for the JSON store and event files. Defaults to `data`. |
| `GITHUB_SIGMA_REPO` | Default repository for Sigma sync. |
| `GITHUB_SIGMA_DIR` | Default rules directory for Sigma sync. |
| `GITHUB_TOKEN` | Optional GitHub token for API access or higher rate limits. |
| `EVENT_RETENTION_DAYS` / `EVENT_MAX_MB` | How long, and how much, to keep for event search. Defaults to 14 days and 500 MB. |
| `OTX_API_KEY` | Enables AlienVault OTX threat-intelligence retrieval. |
| `ELASTICSEARCH_URL` | Elasticsearch endpoint used by the live query panel. |
| `ELASTICSEARCH_API_KEY` | Optional Elasticsearch API key. |
| `ELASTICSEARCH_USERNAME` / `ELASTICSEARCH_PASSWORD` | Alternative Elasticsearch basic authentication. |
| `ELASTICSEARCH_INDEX` | Default index or index pattern for live queries. |
| `OPENAI_API_KEY` / `OPENAI_MODEL` | Write explanations with OpenAI. Sends detection details to OpenAI. |
| `OLLAMA_URL` / `OLLAMA_MODEL` | Ollama address and model for explanations. Defaults to this computer and the first installed model. Set the address to `off` to disable it. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | SMTP transport for delivered alert email. |
| `ALERT_EMAIL_TO` | Default alert recipient. |
| `ALERT_EMAIL_THRESHOLD` | Detections with at least this confidence (0 to 100) are emailed automatically. Defaults to 85. |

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
| `PUT /api/settings/intel-feeds` | Switch threat feeds on or off. |
| `POST /api/telemetry/ingest` | Evaluate submitted telemetry and persist resulting detections. Also accepts a collector token. |
| `GET /api/events` | Search stored events. |
| `GET` / `POST /api/collectors` | List collectors, or add one (administrators). |
| `DELETE /api/collectors/:id` | Remove a collector and its token (administrators). |
| `GET` / `POST /api/notifications` | Read recent detections, or mark them as seen. |
| `GET /api/detections` | Read detections, metrics, and visualization aggregates. |
| `DELETE /api/detections` | Remove demo records seeded by older versions (administrators). |
| `PATCH /api/detections/:id` | Update triage state or analyst notes. |
| `POST /api/detections/:id/explain` | Ask the AI model to explain a detection. |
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

## Limitations

- Data is kept in files: `sentinel-store.json`, `blocklists.json`, and one file of events per day in `events`. They are in `data` by default, which git ignores. This suits one running copy of the app. For a larger deployment, replace it with a database.
- Sigma rules that use `base64offset`, `fieldref`, or aggregations such as `count()` are refused with a reason. Check converted queries against the fields in your own logging system before relying on them.
- AI explanations can be wrong. Check them against the evidence shown with each detection.
- Back up the data folder before changing files in it by hand, and never put real credentials or logs in a public repository.
