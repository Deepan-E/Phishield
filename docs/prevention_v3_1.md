# V3.1 — Threat Prevention & Response

This small extension of V3 keeps all detection, storage and Gmail behavior. It adds evidence-driven security recommendations to the investigation detail page and native Windows notifications (Windows 10/11, Python 3.11+). Recommendations are advisory; they do not replace supporting evidence, change risk or guarantee safety. Gmail remains read-only. No database migration or new account authorization is needed.

Install the optional Windows-only package with `python -m pip install Windows-Toasts==1.4.0` in the existing virtual environment. It is also in requirements.txt with a Windows platform marker. See https://windows-toasts.readthedocs.io/en/stable/getting_started.html.

In **Settings**, save desktop, Gmail, manual, medium-risk and sound preferences. Defaults: enabled, Gmail on, manual on, medium off, sound on. Preferences are stored in `%LOCALAPPDATA%/PHISHIELD/notification_settings.json` (not the repository). Send test notification uses the saved sound preference and bypasses the analysis alert switches for an explicit test. Windows can suppress banners/audio; a successful submission is not proof of display. On non-Windows platforms the detection app continues to run without desktop alerts.

Alerts trigger only after a successful investigation save, for manual text/EML and new Gmail imports (including manual inbox scans or assurance recovery). Duplicate Gmail imports are already prevented by the database ledger. A bounded in-memory cache suppresses repeat notifications for the same source/message key or normalized manual fingerprint for ten minutes (up to 512 recent entries; resets on app restart). Explicit tests bypass deduplication. Notification failures are logged without email data and do not interrupt analysis, storage or synchronization. Notifications display only the source, risk score and investigation ID, not the sender, subject, email content or extracted link. Sound uses native Windows toast audio rather than a separate sound process. There is no automatic link opening. Open the investigation history to review the ID.

Gmail monitoring must be active, Python running, Windows desktop session available and internet connected to retrieve new mail. The browser need not remain open. Evaluation, viewing history and PDF generation do not trigger alerts.

Test locally: open Settings and send a test notification; analyze a high-risk synthetic email; verify the recommendation panel and alert. Upload a distinct high-risk EML file or send a distinct synthetic email to the connected Gmail inbox with active monitoring to verify the other input paths. If banners do not appear, check Windows Settings > System > Notifications, notifications for the registered sender (may appear under Python/Windows-Toasts), Do not disturb, and sound settings. No extra Gmail scope or paid service is required.

## Verification status

Development verification: 75 service/regression tests passed using an unavailable-connector stub and mocked native notification API; all Jinja templates compiled and the new settings/detail pages rendered. Flask-dependent tests and live Windows delivery require the local environment. The full suite has an expected 107 cases if all baseline tests were retained. Record the actual local pytest output.
