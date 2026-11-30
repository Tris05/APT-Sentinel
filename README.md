# APT Sentinel — Automated Threat Detection & Response System

APT Sentinel is a full-stack Next.js (App Router + TypeScript) threat detection, rule-compilation, and incident response platform mapped to the MITRE ATT&CK lifecycle and prevalent APT threat actors (`APT29`, `APT28`, `APT10`, `Volt Typhoon`, `OilRig`).

## Implemented Architecture & Capabilities

1. **Authentication & Route Protection** (`lib/session.ts`, `lib/password.ts`, `middleware.ts`, `app/api/auth/*`):
   - Salted `crypto.scryptSync` password hashing with constant-time verification (`timingSafeEqual`).
   - HMAC-SHA256 signed `HttpOnly` session cookies verified in Next.js Edge Middleware across `/dashboard`, `/rules/*`, and `/mitigation/*`.
   - Seeded analyst account: `analyst@apt-sentinel.local` / `Sentinel@2026!` (plus self-service registration).

2. **Bidirectional Sigma YAML ↔ ELK EQL/KQL Compiler & Validator** (`lib/sigma-converter.ts`, `app/api/rules/convert/route.ts`):
   - Real YAML parsing via `js-yaml` with Sigma schema validation (`title`, `logsource`, `detection.condition`).
   - Compiles Sigma `logsource`, ECS field mappings, modifiers (`|contains`, `|startswith`, `|endswith`, `|all`, `|re`, `|cidr`), and boolean condition ASTs (`and`, `or`, `not`, `1 of ...`, `all of ...`) to Elastic EQL/KQL.
   - Reverse-compiles ELK queries back into Sigma YAML and validates query syntax before deployment.

3. **Telemetry Detection Engine & Clause-Aware RAG Explainer** (`lib/detection-engine.ts`, `lib/rag-explainer.ts`, `app/api/telemetry/ingest/route.ts`):
   - Evaluates ingested Windows/Sysmon/Network/Registry/Email telemetry events against active ELK/Sigma rules.
   - Scores detection confidence using rule severity, multi-clause specificity, live threat-intel IOC correlation, and historical analyst feedback tuning.
   - Retrieves top-ranked context chunks across matched rule clauses, APT TTP profiles, MITRE data sources, IR playbooks, and IOCs to generate grounded alert summaries with explicit citations (`local-rag`, or `llm-rag` when `OPENAI_API_KEY` is configured).

4. **Live GitHub Sigma Sync & Threat Intelligence Enrichment** (`lib/feeds.ts`, `app/api/sync/github/route.ts`, `app/api/intel/pull/route.ts`):
   - Fetches `.yml` Sigma rules live from GitHub (`SigmaHQ/sigma` by default), compiles them to ELK queries, and stores them.
   - Pulls live indicators from **CISA Known Exploited Vulnerabilities (KEV)**, **Abuse.ch Feodo Tracker**, and optionally **AlienVault OTX**.

5. **Persistent Alert Triage, Analyst Feedback Loop & Email Outbox** (`lib/store.ts`, `lib/email.ts`, `app/api/detections/[id]/route.ts`, `app/api/feedback/route.ts`, `app/api/alerts/email/route.ts`):
   - Atomic file-backed persistence at `data/sentinel-store.json`.
   - Triage actions (`Resolve`, `Flag FP`) and analyst feedback (`Approve`, `Tune`, `Discard`) persist and adjust rule confidence modifiers.
   - Dispatches alert emails via SMTP (`nodemailer`) when configured or records full notifications in the persistent outbox.

6. **Optional Live Elasticsearch Query Runner & Embedded Kibana Dashboard** (`app/api/elastic/query/route.ts`).

## Running Locally

```bash
npm install
npm run dev
```

Verify TypeScript types, engine logic, and production build:

```bash
npm run test:engine
npm run build
```
