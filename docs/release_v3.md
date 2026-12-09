# PHISHIELD v3.0 release checklist

This release changes documentation only. Existing v3 application code and schema remain unchanged.

- Run full local pytest suite and record actual output.
- Reuse successful manual integration checks; no repeated live email tests solely for screenshots.
- Verify screenshot privacy and absence of tracked secrets, private email files and caches.
- Commit documentation and merge dev to main with a fast-forward-only merge.
- Tag v3.0.0 after successful release checks.

## Scope

Read-only Gmail monitoring, bounded mailbox reconciliation, evidence coverage, static attachment and QR analysis, graph correlation and a labeled synthetic benchmark. All local detection is deterministic; no ML. Gmail and optional VirusTotal need external network access.

## Verification status

Release documentation was reconciled against available milestone archives. The complete local checkout, database and actual final pytest output were not available during documentation preparation. No production security or real-world detection accuracy is asserted.
