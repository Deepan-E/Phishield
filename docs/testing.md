# Testing and evaluation

Run from the project root with the virtual environment active:

```powershell
python -m pytest -q
```

The suite covers the offline rules, optional reputation lookup, validation, history, review, analytics, PDF export security controls, campaign correlation, Gmail imports and automatic monitoring. Mocked tests verify application behavior without inserting records into the live database or consuming API quota. They do not substitute for live integration checks.

## Local release evidence

Record actual results from the local project. Existing successful manual checks from earlier milestones may be reused; do not repeat them merely for screenshots. If any test was not performed, mark it Not run.

| Check | Expected | Actual result / status |
|---|---|---|
| Automated pytest suite | All tests pass | Pending local run |
| MySQL connection | Connected to `phishield` | Verify prior result |
| High / Medium / Low synthetic emails | 100 / 30 / 0 | Verify prior result |
| EML upload | Accepted, result saved | Verify prior result |
| Empty / invalid file submission | Rejected | Verify prior result |
| History and filters | Stored records returned | Verify prior result |
| Incident review | Status and notes persist | Verify prior result |
| Lookalike + deceptive HTML link | 60 points | Verify prior result |
| Optional online lookup | Report or clear fallback | Verify prior result |
| Disconnected network | Offline analysis continues | Verify prior result |
| Dashboard | Real database statistics | Verify prior result |
| PDF export | Valid PDF with findings | Verify prior result |
| Campaign grouping | Two distinct matching suspicious emails grouped; unrelated email excluded | Verify prior result |
| Gmail authorization and manual scan | Authorized mailbox; read-only import | Verify prior result |
| Automatic monitoring | New inbox email imported without manual scan | Observed: 1 imported, 1 high risk, 0 skipped, 0 duplicates (user screenshot, 2026-12-09) |
| Threat alert | High-risk alert shown | Observed in same screenshot |
| Pause / restart / checkpoint recovery | Expected state and safe resume | Verify tests or mark Not run |
| Credential and cache tracking | No secrets or Python caches tracked | Pending release check |

The [redacted monitoring screenshot](screenshots/automatic_monitoring.png) documents the successful live monitoring result. It does not establish real-world detection accuracy. Record the actual final pytest total from the local run.

## Security regression coverage

- SQL user input is passed through placeholders, not embedded into statements.
- HTML evidence is escaped in the rendered interface and PDF markup is escaped.
- Missing CSRF tokens are rejected; a valid browser token is accepted.
- Oversized requests/files and simultaneous paste/upload are rejected.
- Invalid filters and review statuses are rejected.
- Database failures return a generic message without displaying database error details.
- A transaction rolls back when an exception occurs.
- Security headers are applied to normal and error responses.
- Offline mode does not use the reputation service; simulated online failure does not block local scoring.

## Evaluation limitations

The tests validate known cases, not real-world phishing detection accuracy. A meaningful accuracy study needs a separate labeled dataset, independent ground truth and metrics such as precision, recall and false positive rate. Do not claim these metrics without conducting such a study. Live provider verdicts vary over time; a zero verdict count is not a safety guarantee.
