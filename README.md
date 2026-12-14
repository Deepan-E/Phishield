# PHISHIELD

**v3.2 — Email Threat Intelligence & Security Assurance Platform**

This branch retains the v3 feature set with the refreshed visual styling, and adds local threat alerts and security recommendations. No investigator-feedback, historical threat-hunting, configurable rules or additional mailbox providers are required. Only migrations 002 and 003 are needed for the v3 application. Existing later-version tables may remain unused; do not drop them.

PHISHIELD is a local, offline-first email investigation platform that identifies suspicious email characteristics using explainable rules. An optional VirusTotal domain reputation lookup enriches manual investigations. Authorized Gmail inbox monitoring analyzes new messages locally and surfaces high-risk alerts. It is an educational cybersecurity project, not a production email gateway or a guarantee that an email is safe.

## Features

- Paste raw email text or upload an `.eml` file (up to 2 MiB; pasted text up to 16,000 characters).
- Parse sender, subject, body, links and available authentication headers.
- Detect Reply-To mismatches, lookalike sender domains, deceptive HTML links, URL shorteners, IP-based URLs and social-engineering language.
- Display reported SPF, DKIM and DMARC results and distinguish unavailable information from a failure.
- Calculate a weighted risk score from 0 to 100 with supporting evidence.
- Optionally retrieve one eligible link hostname's existing VirusTotal report; fail gracefully without a key, network or available report.
- Search and filter stored investigations; record review status and notes.
- View database-driven analytics and export individual PDF reports.

- Correlate suspicious investigations using matching origin domains and link hostnames, with distinct SHA-256 message fingerprints.
- Connect Gmail with OAuth 2.0 (gmail.modify for optional archiving); scan manually or monitor automatically every 60 seconds after each completed scan.
- Use incremental Gmail history checkpoints and account-scoped message keys to avoid duplicate imports.

- Compare up to 50 current inbox messages from the last seven days with saved Gmail import records; retry up to 10 unaccounted messages per request.
- Show independent local evidence coverage and bounded attachment/embedded-raster QR inspection. See [security assurance and static analysis](docs/security_assurance.md).

- Explore graph-based campaign relationships using BFS, shared domains and recorded attachment hashes.
- Evaluate the offline rule engine against 28 labeled synthetic messages with a confusion matrix and five metrics. See [advanced intelligence and evaluation](docs/advanced_intelligence.md).

## Interface

The screenshots below document earlier V3 demonstrations; the refreshed interface may look different.

![Email analysis](docs/screenshots/homepage.png)

![Advanced detection](docs/screenshots/advanced_detection.png)

![Investigation history](docs/screenshots/investigation_history.png)

![Security dashboard](docs/screenshots/dashboard.png)

![Campaign correlation](docs/screenshots/campaign_correlation.png)

![Automatic mailbox monitoring](docs/screenshots/automatic_monitoring.png)

## V3 interface evidence

See the local `docs/screenshots/` directory for captured investigation, assurance, campaign graph and evaluation screenshots. See [test documentation](docs/testing.md) for verification status.

## Database ER diagram

The five-table schema is unchanged from v2.0.

![PHISHIELD database ER diagram (v3)](docs/er_diagram_v3.svg)

## Architecture and technology

A modular monolith using Python, Flask, Jinja2, HTML/CSS, local SVG charts, MySQL Community Edition, MySQL Connector/Python, python-dotenv, Flask-WTF, ReportLab, google-auth-oauthlib, requests, Pillow, OpenCV (headless), NumPy and pytest. No ORM, machine learning, paid service or cloud infrastructure is required for the local demonstration.

![PHISHIELD v3 architecture](docs/architecture_v3.svg)

See [architecture and database design](docs/architecture.md) for details.

## Local setup (Windows / PowerShell)

Prerequisites: Python, Git, MySQL Server 8.0+ (Community Edition) and a local administrative MySQL connection. MySQL Workbench is optional but useful for setup. The project was developed on Windows; the dependencies are recorded in `requirements.txt`.

1. Clone this repository and open the PHISHIELD root folder in your editor.
2. Create and activate a virtual environment, then install the dependencies:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
   ```

3. Generate a new **application database password** (different from your original MySQL installation/admin password):

   ```powershell
   python -c "import secrets; print(secrets.token_hex(16))"
   ```

4. Open an administrative MySQL connection using your original MySQL password. Execute `schema.sql`, then `migrations/002_campaign_correlation.sql`, `migrations/003_gmail_imports.sql` and `migrations/004_gmail_response.sql` in that order to create all six tables. For an existing v1 database, apply only missing migrations; do not recreate or delete existing data. Then execute the following statements, replacing BOTH occurrences of `YOUR_NEW_APP_PASSWORD` with the generated password from step 3. Use a fresh local installation/account; if these accounts already exist, reuse or deliberately update their credentials rather than recreating them.

   ```sql
   CREATE USER 'phishield_app'@'localhost' IDENTIFIED BY 'YOUR_NEW_APP_PASSWORD';
   CREATE USER 'phishield_app'@'127.0.0.1' IDENTIFIED BY 'YOUR_NEW_APP_PASSWORD';
   GRANT SELECT, INSERT, UPDATE, DELETE ON phishield.* TO 'phishield_app'@'localhost';
   GRANT SELECT, INSERT, UPDATE, DELETE ON phishield.* TO 'phishield_app'@'127.0.0.1';
   ```

5. Copy `.env.example` to `.env` (never commit `.env`). Set `DB_PASSWORD` to the generated application password from step 3 and verify host/port. Generate a separate Flask secret directly into `.env`:

   ```powershell
   Copy-Item .env.example .env
   ```

   Open `.env` and enter the application password in `DB_PASSWORD`. Then run:

   ```powershell
   python -c "import secrets; from dotenv import set_key; set_key('.env', 'SECRET_KEY', secrets.token_hex(32)); print('Flask secret configured')"
   ```

   Leave `VT_API_KEY` empty for offline use. Optionally obtain an authorized VirusTotal Public API key for eligible non-commercial use and save it without printing it:

   ```powershell
   python -c "from getpass import getpass; from dotenv import set_key; set_key('.env', 'VT_API_KEY', getpass('VirusTotal API key: '))"
   ```

6. Test the database connection and launch the local application:

   ```powershell
   python db.py
   python app.py
   ```

7. Open http://127.0.0.1:5000 in a browser. Use only synthetic or authorized email content.

## Optional Gmail setup

Enable the Gmail API in your own Google Cloud project, configure the OAuth audience (add your test Gmail account if in Testing mode), and create a **Desktop app** OAuth client. Store the downloaded JSON as `%LOCALAPPDATA%/PHISHIELD/gmail_client.json` outside the repository. Start Flask and use **Mailbox monitoring → Connect Gmail**, then authorize `gmail.modify`. Start monitoring or scan manually. No Gmail password is collected by PHISHIELD. See [mailbox monitoring](docs/mailbox_monitoring.md) and [campaign correlation](docs/campaign_correlation.md).

## Risk scoring

| Score | Level |
|---|---|
| 0–29 | Low |
| 30–69 | Medium |
| 70–100 | High |

The score is the sum of rule weights capped at 100. Positive-weight findings are shown first; View all findings reveals complete technical evidence, including zero-weight observations. Evidence coverage is a separate measure of completed applicable check groups, not a probability of safety. The score is a heuristic, not a calibrated probability. See [architecture](docs/architecture.md) for details.

## Security and privacy

- Parameterized SQL, restricted database account, transactions and rollback.
- Environment-file credential management and Git ignore rules.
- Server-side input limits, CSRF protection, Jinja escaping and browser security headers.
- No automatic navigation to email links or execution of attachments.
- The complete original email is not persisted; sender, subject, findings and review notes can still contain sensitive information.
- Online mode is opt-in and shares only one eligible link hostname (not the entire email or URL path) with VirusTotal. Hostnames can themselves be sensitive. Enable only with authorization.
- Gmail tokens and history checkpoints remain outside Git; OAuth credentials are protected by local OS permissions, not separately encrypted. VirusTotal is disabled for mailbox scans.
- Localhost-only development server; no multi-user authentication or production deployment hardening.

## Testing

```powershell
python -m pytest -q
```

The automated tests use synthetic emails and mocked database/provider operations where applicable. See [test and evaluation plan](docs/testing.md) for live integration and release checks. Results should be recorded from the actual local run; they are not implied by the presence of tests.

## Limitations

The brand list is small, the rule weights are not calibrated on a labeled dataset, and legitimate emails can trigger warnings. Authentication headers are reported observations, not independently verified cryptographic results. Static attachment and embedded-raster QR inspection are bounded; files are never executed. Archives, PDFs, remote images, redirect chains and destination pages are not inspected. One eligible hostname may be checked by VirusTotal in manual opt-in mode. VirusTotal availability and quota are external dependencies. The optional free public API is not intended for commercial use. No production security or detection-accuracy claim is made.

Monitoring requires the local Python process, MySQL and internet access. Initial scan is limited to 10 inbox messages; subsequent scans use Gmail history. Messages above 2 MiB and messages outside Inbox are skipped. Expired checkpoints require an explicit limited reset. Assurance checks sample up to 50 current Inbox messages from the last seven days and retry up to 10 eligible missing imports. Graph correlation considers up to 200 qualifying records from the last 30 days; up to 12 nodes are displayed per graph. Campaign matches are candidates, not confirmed attacks; older v1 investigations lack indicators. The 28 author-created synthetic evaluation cases do not establish real-world accuracy. No automatic deletion, blocking, remote alerts or mailbox-specific access separation is implemented. Windows notifications are local, best-effort and subject to operating-system settings.

## Project structure

```text
PHISHIELD/
  app.py                 # Flask routes
  config.py              # Local configuration
  db.py                  # Reusable SQL connection/transactions
  schema.sql             # Base database schema
  migrations/            # Campaign and Gmail schema extensions
  gmail_setup.py         # Optional terminal OAuth setup
  analyzers/             # Sender, URL, content, headers, attachment and QR rules
  services/              # Analysis, storage, monitoring, assurance, graph, evaluation and reports
  evaluation/            # Labeled synthetic benchmark
  templates/             # Jinja2 pages
  static/                # Local styles and logo
  tests/                 # Automated tests
  docs/                  # Architecture, testing and screenshots
  .env.example           # Configuration template (no credentials)
  requirements.txt       # Dependencies
```

### V3.1 — Threat prevention and response

Adds local Windows desktop notifications and evidence-driven security recommendations. Configure alert preferences in **Settings**. See [V3.1 prevention guide](docs/prevention_v3_1.md). No database migration or Gmail permission change required.

### V3.2 — Automated threat response

Opt-in automatic archiving of new high-risk Gmail imports, recorded response history, explicit restoration and clickable native investigation alerts. Run migration 004 and reconnect Gmail. See [V3.2 response guide](docs/response_v3_2.md). Archive is not deletion or quarantine. The investigation page checks current Gmail labels to switch between Move to Archive and Restore to Inbox. Mailbox monitoring shows persistent account-verifiable V3.2 security and response metrics, with date filters and expandable diagnostics.
