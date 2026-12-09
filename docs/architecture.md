# Architecture and database design

PHISHIELD is a modular monolith. All application routes and local services run inside one Flask application. MySQL is a separate local database server, and the browser is the user interface. Manual opt-in reputation checks contact VirusTotal; authorized mailbox synchronization contacts Gmail. Mailbox imports never invoke VirusTotal.

![PHISHIELD v3 architecture](architecture_v3.svg)

## Entity relationship diagram

![Complete ER diagram (unchanged in v3)](er_diagram_v2.svg)

```mermaid
erDiagram
    INVESTIGATIONS ||--o{ FINDINGS : contains
    INVESTIGATIONS ||--o| CORRELATION_PROFILES : has
    CORRELATION_PROFILES ||--o{ INVESTIGATION_INDICATORS : contains
    INVESTIGATIONS ||--o| GMAIL_IMPORTS : imports
```

Base tables are defined in `schema.sql`; the two migration scripts add three tables. Every foreign key cascades on delete. `gmail_imports.message_key` is unique by primary key and `investigation_id` is also unique. The indicator table uses a composite primary key and a lookup index. Full types, keys and constraints appear in the standalone diagram. This describes the intended schema; verify live definitions if older tables were created differently.

## Rule weights and interpretation

| Example rule | Weight |
|---|---:|
| Sender missing/invalid | 10 |
| Reply-To differs | 20 |
| Lookalike sender domain | 25 |
| Internationalized sender or link domain | 10 |
| Unencrypted HTTP link | 10 |
| IP-based link | 20 |
| URL user information | 20 |
| URL longer than 100 characters | 5 |
| Known URL shortener | 10 |
| Visible and actual HTML link hosts differ | 35 |
| Reported authentication failure/soft failure | 15 per method |
| VirusTotal malicious verdict(s) | 40 |
| VirusTotal suspicious verdict(s), no malicious verdict | 15 |
| Missing authentication data or online check unavailable | 0 |

Content phrase weights are defined in `analyzers/content.py`. Repeated instances of the same URL rule for the same host are counted once. The score is capped at 100; 0–29 is Low, 30–69 Medium, and 70–100 High. It is an explainable heuristic, not a probability or a validated classifier.

## Data flow and trust boundaries

1. Untrusted email input enters Flask and is parsed without executing attachments or visiting links.
2. Local checks produce category/reason/weight findings.
3. With explicit opt-in and a configured API key, the reputation service retrieves an existing domain report from a fixed VirusTotal endpoint. No complete email or full URL is transmitted. The check has a timeout and an in-process rate limit; failures become zero-weight observations. An eligible public hostname can still disclose information.
4. A parameterized SQL transaction saves the investigation and findings together. No original email body is intentionally saved as a separate field.
5. History, reviews, dashboard and reports use saved data. Jinja escapes untrusted values and report generation escapes markup.

## Routes

| Method | Route | Purpose |
|---|---|---|
| GET | `/` | Email analysis form |
| POST | `/analyze` | Analyze and save (CSRF protected) |
| GET | `/dashboard` | Database-driven analytics |
| GET | `/investigations` | Search, filter, paginate |
| GET | `/investigations/<id>` | Saved result |
| POST | `/investigations/<id>/review` | Update status and notes |
| GET | `/investigations/<id>/report` | Download PDF |

Additional routes: `GET/POST /assurance`, `GET /campaigns/graph`, `GET/POST /evaluation`, `GET /campaigns`, `GET /campaigns/members`, `GET /mailbox`, `POST /mailbox/scan`, `POST /mailbox/disconnect`, and `POST /mailbox/action/<action>`. POST actions are CSRF protected.

## Mailbox and correlation workflow

Gmail OAuth uses the desktop loopback flow. The monitor starts only on user request and checks once immediately, then every 60 seconds after completion. A local account-specific history checkpoint advances after successful processing. Account-scoped message keys, investigations, findings and correlation profiles/indicators are saved in a transaction. The initial scan considers ten inbox messages; later scans use paginated history. Campaigns dynamically match distinct fingerprints sharing origin and link hosts with risk at least 30 and investigations within 30 days. See [monitoring](mailbox_monitoring.md) and [correlation](campaign_correlation.md).

## V3 analysis and assurance

- Static attachment and QR analysis precedes URL scoring; attachment fingerprints and evidence coverage are saved in existing findings. No new tables.
- The investigation UI shows weighted findings first, with full technical evidence expandable. Reports retain full findings.
- Assurance independently compares a bounded Inbox sample with saved import keys; recovery uses the existing importer without modifying history checkpoints.
- Graph correlation reads saved fingerprints, domain indicators and attachment hash metadata. It builds an inverted index and undirected adjacency list, then uses BFS to extract candidate campaigns. No graph database or persisted campaign IDs.
- The evaluation service uses the offline rule engine with preassigned labels and a threshold of 30. No investigation writes or external API calls are made by the benchmark.

See [static analysis and assurance](security_assurance.md) and [graph intelligence and evaluation](advanced_intelligence.md) for exact boundaries.

## Deployment boundary

The application binds to `127.0.0.1` with debug mode disabled. This is a single-user local educational system, not a production or multi-tenant service. Authentication, authorization, HTTPS, database-at-rest encryption, retention policies, operational monitoring and a hardened production server would require further work.
