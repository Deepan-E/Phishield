# V3.2 — Automated Threat Response

## Upgrade
1. Stop Flask. Preserve/commit your V3.1 branch. Extract the V3.2 update over it.
2. As the MySQL administrator, run `migrations/004_gmail_response.sql` after the existing migrations. It adds one table, does not delete existing data, and can be rerun. The app account's existing database-wide DML grants cover it. No new Python dependencies.
3. Run `python -m pytest -q`, then `python app.py`.
4. In Google Cloud's OAuth consent configuration, add `https://www.googleapis.com/auth/gmail.modify` and use the same authorized test user. In Mailbox monitoring, pause, choose Reconnect / switch Gmail, and grant the new permission. Old read-only tokens cannot be used. Existing account-specific history checkpoints are preserved. If Google declines authorization, leave archiving off and check the OAuth configuration.
5. Settings: automatic archive is OFF by default (including upgraded V3.1 preferences). Enable it only if you accept that rule-based false positives may be archived. Test using a separate test mailbox first. The preference applies to whichever account is connected. Turn it off before switching to an account where you do not want automated actions.

## Behavior
New Gmail imports (automatic, manual scan, initial scan or assurance recovery) save their investigation, findings, import key and new message reference in one transaction. After commit, if auto archive is enabled and score is 70–100/High, the service checks current labels and removes only INBOX using `users.messages.modify`. It skips messages outside Inbox, in Spam/Trash or Draft. No deletes, spam moves, email sends, full threads or manual text/EML mailbox changes. Archive means All Mail, not quarantine. Old imports are not retroactively archived or actionable because their original Gmail message IDs were not saved in V3.1.

The append-only log tracks the imported reference, pending attempt and confirmed/failed/skipped result. A pending row is written before changing Gmail. An API timeout or a database failure after the remote operation can leave the result uncertain. No automatic retry of an existing import. The investigation page reads current Gmail message labels on open or Refresh status, including between automatic scans. If a scan is in progress, status is unavailable until refreshed. The history remains separate. An in-Inbox high-risk email offers Move to Archive; an archived message offers Restore to Inbox. Spam, Trash, Drafts, missing messages and unverified accounts never offer these actions. Response actions require paused monitoring, a valid CSRF token, explicit confirmation, an eligible stored investigation and the original Gmail account (verified via account-scoped message key). Restoration adds INBOX, with no other label changes. A restored message is not re-archived by later scans because deduplication is unchanged. Response history displays the latest 50 events. Deleting an investigation via database administration cascades to its import and response history. The message ID is stored locally, not shown on screen or sent to notifications.

Notifications use Windows-Toasts 1.4.0 `Toast.launch_action`, fixed localhost URLs and the existing registered PHISHIELD app ID/icon. Click an investigation toast to open `/investigations/<id>`; a test toast opens Settings. Old notifications are unchanged. Flask must still be running. The investigation shows saved metadata and evidence, not the full original email. Gmail archive result is included when attempted. Windows may suppress display or sound. No change to the risk engine or evaluation dataset.

## Mailbox security overview

The mailbox page uses persisted, account-verifiable V3.2 records, not the session counters. Verify the Gmail account after a restart if it has not been verified in the current session. The four cards count distinct analyzed, high-risk, successfully archived and successfully restored emails. The response activity section counts failed archive attempts and calculates `successful / (successful + failed) * 100`; pending and skipped attempts do not enter that denominator. No attempts displays a dash. Repeated successful archiving of one message counts once in the archived card, but each successful attempt contributes to the rate. These are historical counts, not live mailbox occupancy. Gmail label changes made outside PHISHIELD do not create response events.

The period selector uses local calendar dates (Today, Last 7 days, Last 30 days, All time). Imports use their import date; archive/restore metrics use their action date, so a response in the selected period may refer to an older import. The account-scoped import hash is verified against the stored V3.2 message reference. Legacy V3.1 imports without a recoverable message reference are excluded rather than mixing accounts. Manual text/EML investigations are excluded. Existing session and last-scan counters remain in expandable Monitoring diagnostics. No new schema or permission changes are required for this refinement.

## Manual checks
- With archive OFF, send a synthetic high-risk message to the connected test inbox; verify it is analyzed but remains in Inbox. Click its toast and verify the exact investigation ID opens.
- With archive ON, send a distinct new high-risk test message. Wait for monitoring, confirm it is absent from Inbox and present in All Mail, and the investigation records archive succeeded. Medium/low messages remain in Inbox.
- Pause monitoring; open the investigation, confirm Restore to Inbox, and verify it returns to Inbox. Verify the button changes to Move to Archive; archive again and verify the reverse. Restore directly in Gmail and use Refresh status to confirm the change is reflected. Start monitoring again and confirm restored emails are not automatically re-archived.
- Verify the mailbox overview counts, date filter and expandable diagnostics. Restart Flask, verify the account and confirm historical totals remain.
- Disable auto archive; test manual text and EML alerts and their investigation links. No Gmail modifications should occur.
- Check failed authorization/operations and account mismatch without accessing unauthorized accounts. Do not delete old data or reset history merely to test.

References: https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/modify and https://windows-toasts.readthedocs.io/en/stable/activation.html

The Flask host allowlist now permits localhost and 127.0.0.1 only, as a defense against DNS rebinding; the existing CSRF protection remains active.
