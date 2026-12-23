# Multi-account monitoring
Use the existing phishield database and .env. Run python check_database.py for a read-only compatibility check.
Run python -m pytest -q then python mail_monitor.py status (read-only).
Existing account IDs and checkpoints are retained. Connect once per account for
this client. DPAPI-encrypted files are stored under LOCALAPPDATA/PHISHIELD.
Microsoft accounts use the existing outlook enum. Monitor results print in the
terminal. Scanning writes investigations. Back up your data before live scans.
Older non-Gmail message hashes may differ, so check for duplicates.
The mailbox_content index is left untouched. No global content deduplication.

Use your own mailbox addresses. V4 credentials are separate and encrypted using
Windows DPAPI for the current Windows login. The older Gmail token remains unchanged.
Gmail uses the existing local gmail_client.json and V3.2 modify scope.
Microsoft needs a public desktop Entra app supporting personal and organizational
accounts with http://localhost redirect, delegated Mail.Read and User.Read.
Set $env:PHISHIELD_MS_CLIENT_ID to its application ID in each new terminal.
Use the primary Graph mail address. Yahoo requires an app password entered at prompt.

    python mail_monitor.py connect gmail user@gmail.com
    python mail_monitor.py connect microsoft user@outlook.com
    python mail_monitor.py connect microsoft user@hotmail.com
    python mail_monitor.py connect microsoft user@company.example
    python mail_monitor.py connect yahoo user@yahoo.com
    python mail_monitor.py status
    python mail_monitor.py scan
    python mail_monitor.py scan
    python mail_monitor.py watch

Connect only accounts you own and want to test. A second scan with unchanged inboxes
should import zero. Check investigation history in the test app. Watch repeats after
120 seconds per account. Ctrl+C stops it. Restart after account changes.
Stop watch before disconnecting, e.g. python mail_monitor.py disconnect yahoo user@yahoo.com
This clears local V4 credentials. Revoke access separately with the provider.

## Preview limits
Only the latest ten Inbox messages per poll, max 2 MiB each. Older messages or bursts
can be missed. No continuous coverage guarantee. Use one watcher. Pause the original
Gmail monitor during testing to avoid racing or suppressing its automatic actions.
V4 saves shared investigations and does not send alerts or move messages. Existing
web controls still operate on the V3.2 Gmail connection only. No quarantine yet.
Tests cover mocked providers, identity, duplicate checks and failure isolation.
Live services, MySQL and Windows setup require local verification.
