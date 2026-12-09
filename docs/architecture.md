# Architecture and database design

PHISHIELD is a modular monolith. All application routes and local services run inside one Flask application. MySQL is a separate local database server, and the browser is the user interface. Only the optional reputation check contacts an external service.

```mermaid
flowchart TD
    U[User / browser] --> W[Flask: input limits and CSRF]
    W --> P[Email parser: text or EML]
    P --> S[Sender analyzer]
    P --> L[URL analyzer]
    P --> C[Content analyzer]
    P --> H[Header analyzer]
    P --> O{Online mode requested?}
    O -->|Yes| V[Existing VirusTotal report for one eligible hostname]
    O -->|No| R[Risk engine]
    V --> R
    S --> R
    L --> R
    C --> R
    H --> R
    R --> I[Investigation service]
    I --> DB[(MySQL Connector/Python and MySQL)]
    DB --> D[Dashboard]
    DB --> A[History and review]
    DB --> F[PDF report]
```

## Entity relationship diagram

```mermaid
erDiagram
    INVESTIGATIONS ||--o{ FINDINGS : contains
    INVESTIGATIONS {
        int id PK
        text sender
        text subject
        int risk_score
        varchar risk_level
        varchar status
        text notes
        datetime created_at
    }
    FINDINGS {
        int id PK
        int investigation_id FK
        varchar category
        text reason
        int weight
    }
```

One investigation can contain zero or many findings. Each finding belongs to exactly one investigation. The intended schema uses a foreign key with `ON DELETE CASCADE`, primary keys and CHECK constraints for scores, weights and risk labels. A previously existing database may differ; `CREATE TABLE IF NOT EXISTS` does not migrate old tables. Check with `SHOW CREATE TABLE` if necessary. The review service additionally validates allowed status values and the length of notes.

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

## Deployment boundary

The application binds to `127.0.0.1` with debug mode disabled. This is a single-user local educational system, not a production or multi-tenant service. Authentication, authorization, HTTPS, database-at-rest encryption, retention policies, operational monitoring and a hardened production server would require further work.
