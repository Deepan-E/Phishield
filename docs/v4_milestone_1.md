# PHISHIELD V4 milestone 1

## Upgrade an existing V3 installation

1. Stop Flask and mailbox monitoring. Back up the `phishield` database in MySQL Workbench via **Server → Data Export**. Select the full database and export its structure and data to a self-contained SQL file in a private folder. The backup can contain email metadata.
2. Open a MySQL Workbench connection using the MySQL administrator password chosen when you installed MySQL. Open and execute [migration 004](../migrations/004_feedback_and_hunting.sql). It creates two InnoDB tables. The V3 schema and rows remain in place, including Gmail import history. MySQL DDL commits each table separately, so execute the same script again if the first attempt is interrupted.
3. Start the application with your existing private `.env`. The application account keeps its existing schema-scoped privileges. When using table-level grants, give it `SELECT, INSERT` on both new tables. Changes to review status continue to use its existing `UPDATE` grant on `investigations`.
4. Open an old investigation and verify the stored assessment. Use **Investigator feedback** to review verdict statistics and **Threat hunting** to search saved evidence.

For a fresh install, run `schema.sql` followed by migrations 002, 003, and 004 in order. For recovery, stop the new app and switch to V3 code. V3 can continue with the additive tables present. Keep them to preserve new verdicts and indicators. If restoration is necessary, validate the backup by restoring it into a separate MySQL instance before replacing any working data.

[Entity relationship diagram](er_diagram_m1.svg)

## Investigator feedback

Record or revise a verdict on any investigation. Verdicts form an append-only history independent of the status and notes. The dashboard uses the latest verdict per investigation and applies the V3 alert threshold of 30 to the saved score. An uncertain verdict has its own count and contributes to none of the four comparison outcomes.

The rule counts include each positive rule once per investigation in a Threat Detected or False Alarm outcome. Grouping uses V3's stored finding messages. The results describe co-occurrence and are intended for review. The rule-versioning work is a later milestone.

## Threat hunting

Search exact normalized indicators, including low-risk and resolved investigations. Sender address lookup preserves local-part case. Host lookup folds case, converts internationalized domain names to ASCII, and can normalize link IP addresses. Searches are submitted in form bodies.

New assessments retain distinct sender and Reply-To domains, up to 100 exact link hostnames including shared hosts, and SHA-256 fingerprints for attachments that passed V3's existing inspection limits. V3 records retain their original coverage. Search using the stored sender, selected campaign link hosts, recorded QR hosts, or fingerprints found in the attachment metadata. The legacy origin search matches the original combined sender or Reply-To indicator. Coverage on older sender records follows their saved domain spelling. Bodies, attachment contents and complete historical URL data are unavailable for retrospective search.

The results show matched evidence, timestamps, risk distribution and current campaign links where available. Campaign availability follows the existing graph window and correlation criteria. Reopening a resolved investigation updates its review status to In Review and preserves its notes, verdict history and assessment.

## Audit and testing

- Preserved V3's engine weights, campaign filters, Gmail synchronization, evidence coverage, and original PDF output.
- Removed unused attachment metadata lookup and unused imports from the Gmail setup script and graph tests. Retained dynamic Flask, template, JavaScript, worker and administrator entry points. Ruff's Pyflakes checks passed. The Vulture findings at 90% confidence were standard-library override parameters retained for call compatibility.
- The V3 baseline passed 94 tests. Milestone 1 passed 108 tests. The additional automated coverage exercises outcomes, exact normalization, evidence extraction, per-case rule counts, validation and CSRF.
- A separate MySQL 8.4 smoke test in a disposable instance applied migration 004 twice against V3 fixture data. It exercised the Flask forms with CSRF enabled, historical indicator coverage, latest verdict and verdict history, HTML escaping, activity across risk levels, a campaign link, original findings, PDF generation and Gmail import identity preservation. No live mailbox was connected.
