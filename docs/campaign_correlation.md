# Campaign correlation (PHISHIELD v2 development)

Run `migrations/002_campaign_correlation.sql` as the MySQL administrator before starting this version. It adds two tables without changing or deleting the existing investigations and findings. The application user needs its existing SELECT/INSERT/UPDATE/DELETE privileges on `phishield.*`.

## Rule

Each newly analyzed message receives a SHA-256 fingerprint of its raw input with normalized line endings and outer whitespace. It also receives a deduplicated set of normalized sender/Reply-To domains (one signal type) and up to 20 link hostnames. The application stores neither the original message body nor full URLs as part of these new tables. Hostnames can still contain sensitive information. The fingerprint is a matching identifier, not anonymization or proof of authenticity.

The campaign view dynamically groups investigations by an identical pair of origin domain and a different link hostname. Both investigations must have an individual score of at least 30, be within the last 30 days (database creation time), and have different fingerprints. A small list of common shared providers and URL shorteners is excluded. Old investigations have no correlation profile; no historical data is fabricated or backfilled. Groups can overlap. Matching domains suggest a possible relationship, not a confirmed phishing attack. Exact host matching can miss campaigns that rotate domains, and different copies of the same message with different headers can count as distinct fingerprints. The view shows up to 50 groups; drill-down shows the newest 100 matching records. Correlation does not change the existing individual risk score or PDF reports.

## Schema extension

```mermaid
erDiagram
    INVESTIGATIONS ||--o{ FINDINGS : contains
    INVESTIGATIONS ||--o| CORRELATION_PROFILES : has
    CORRELATION_PROFILES ||--o{ INVESTIGATION_INDICATORS : contains
    CORRELATION_PROFILES {
        int investigation_id PK, FK
        char fingerprint
    }
    INVESTIGATION_INDICATORS {
        int investigation_id PK, FK
        varchar indicator_type PK
        varchar indicator_value PK
    }
```

The existing database transaction saves the new investigation, findings, profile and indicators together. All domain-filter values are bound SQL parameters. The campaign view is local-only; no new network service is introduced. Authorized Gmail synchronization now supplies new investigations to the same correlation engine.
