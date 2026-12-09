# V3 milestone 1 — Security assurance and advanced static detection

## Monitoring assurance

Pause monitoring and open **Monitoring assurance**. The independent check asks Gmail for the first page of up to 50 current inbox messages matching `newer_than:7d`; it compares account-scoped hashed message identifiers to the existing `gmail_imports` records. This is not an audit of all delivered mail. A next-page token indicates that the sample is incomplete. Spam, Trash, archived, deleted and out-of-window messages are outside the check. The four displayed groups are saved investigations, unaccounted messages within the estimated size limit, oversized and unavailable. The coverage denominator is the observed sample, not all received emails. Empty samples have no percentage. Gmail metadata can change while the check runs.

**Retry** refreshes the sample, then tries up to 10 unaccounted messages using the existing offline importer and atomic duplicate prevention. It does not reset or advance Gmail's history checkpoint. No messages are sent, modified or deleted. Counts are based on import records, not whether an investigation is correct. There is no permanent assurance snapshot history yet. API/network/database errors must not be interpreted as 100% coverage. The check runs synchronously and may take longer for a larger sample.

## Evidence coverage

The existing risk score continues to sum weighted indicators, capped at 100. Coverage is separate: completed applicable local check groups / applicable local check groups, rounded to a whole percent. A completed group can be **Inspected** or **Suspicious**; **Unavailable** is incomplete and **Not applicable** is excluded from the denominator. This is not a confidence probability or independently verified authentication. SPF/DKIM/DMARC fields are only reported values. The scope is the submitted MIME message, not remote images or all original attachments. Optional VirusTotal reputation is excluded from the coverage calculation. Coverage below 80% recommends manual review; this is an illustrative policy threshold, not a validated detection threshold.

Coverage summary and group statuses are zero-weight rows in `findings`; previous investigations remain unchanged and display 'Not recorded'. Reports already include findings, including these new rows.

## Attachments and QR codes

- Email upload and mailbox import limits: 2 MiB raw MIME; pasted text remains 16,000 characters; HTTP request cap is 3 MiB.
- Bounded traversal: up to 100 MIME parts, 20 attachment/inline image candidates and 8 raster image inspections per message. Raster inputs limited to 4 million pixels and resized to at most 1024 pixels on each side. Only the first readable QR per supported single-frame raster is checked.
- Inspect decoded attachment bytes in memory: bounded basename, length, recognizable signature and SHA-256 fingerprint. Flag potentially dangerous extensions, document-like double extensions, MZ executable-like signatures and selected extension/signature mismatches. These are heuristic rules. Repeated instances of the same attachment rule score only once per message.
- PNG, JPEG, GIF, WebP and BMP single-frame rasters can be inspected. A decoded HTTP(S) QR destination is passed into the existing URL analysis and eligible domain correlation. QR payload paths/query parameters are not added to evidence; only the hostname is shown. Non-web payloads are not displayed. QR decoding may miss codes. Unsupported, corrupt, oversized or incomplete checks are reported instead of claiming clean results.
- No remote image loading, execution, archive extraction, PDF rendering, OCR, or malware sandbox. These limits do not establish that untrusted files are safe. Use the supplied synthetic EML for demonstrations. No attachment contents or complete email are written into the database. Evidence can still contain sensitive metadata. VirusTotal remains opt-in for manual analysis and off for mailbox analysis.

## Install and test

Install `opencv-python-headless` and `Pillow` into the existing virtual environment (NumPy is an OpenCV dependency), then freeze requirements. Run `python -m pytest -q`. Do not install conflicting OpenCV wheels. No SQL migration or changes to `.env` are needed. New tests use synthetic data, not a live Gmail account or database. Validate the real Flask/MySQL integration locally before merging.
