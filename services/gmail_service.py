"""Read-only, single-user Gmail import. Never sends message content to VirusTotal."""
import base64
import hashlib
import json
import os
from pathlib import Path
from threading import Lock

from db import fetch_all
from services.risk_engine import analyze_email
from services.investigation_service import save_investigation

SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']
PRIVATE_DIR = Path(os.environ.get('LOCALAPPDATA') or (Path.home() / '.local' / 'share')) / 'PHISHIELD'
CLIENT_FILE = PRIVATE_DIR / 'gmail_client.json'
TOKEN_FILE = PRIVATE_DIR / 'gmail_token.json'
BASE_URL = 'https://gmail.googleapis.com/gmail/v1/users/me'
LIMIT = 10
MAX_BYTES = 32 * 1024
LOCK = Lock()


class MailboxError(Exception):
    pass


def connected():
    return TOKEN_FILE.is_file()


def save_token(credentials):
    PRIVATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = TOKEN_FILE.with_suffix('.tmp')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as file:
        file.write(credentials.to_json())
    temp.replace(TOKEN_FILE)


def authorize():
    from google_auth_oauthlib.flow import InstalledAppFlow
    if not CLIENT_FILE.is_file():
        raise MailboxError('Place gmail_client.json in the private PHISHIELD folder first.')
    flow = InstalledAppFlow.from_client_secrets_file(str(CLIENT_FILE), SCOPES,
                                                     autogenerate_code_verifier=True)
    creds = flow.run_local_server(host='127.0.0.1', port=0, open_browser=True,
                                  timeout_seconds=180, prompt='consent')
    if set(creds.granted_scopes or creds.scopes or []) != set(SCOPES) or not creds.refresh_token:
        raise MailboxError('Read-only authorization with a refresh token is required.')
    save_token(creds)


def disconnect():
    with LOCK:
        TOKEN_FILE.unlink(missing_ok=True)


def gmail_get(session, path, **params):
    with session.get(BASE_URL + path, params=params, timeout=15, allow_redirects=False) as response:
        if response.status_code != 200:
            raise MailboxError('Gmail request failed. Check authorization, network or API quota.')
        return response.json()


def message_key(account, message_id):
    return hashlib.sha256((account.lower() + '\0' + message_id).encode()).hexdigest()


def already_imported(key):
    return bool(fetch_all('SELECT investigation_id FROM gmail_imports WHERE message_key = %s', (key,)))


def scan_messages(session):
    account = gmail_get(session, '/profile')['emailAddress']
    messages = gmail_get(session, '/messages', labelIds='INBOX', maxResults=LIMIT).get('messages', [])
    stats = dict(imported=0, duplicates=0, skipped=0, high=0)
    for message in messages[:LIMIT]:
        mid = message['id']
        # Gmail message IDs are opaque; restrict characters before constructing paths.
        if not mid or not mid.isascii() or not mid.isalnum():
            stats['skipped'] += 1
            continue
        key = message_key(account, mid)
        if already_imported(key):
            stats['duplicates'] += 1
            continue
        path = '/messages/' + mid
        info = gmail_get(session, path, format='metadata', fields='sizeEstimate')
        if info.get('sizeEstimate', MAX_BYTES + 1) > MAX_BYTES:
            stats['skipped'] += 1
            continue
        try:
            encoded = gmail_get(session, path, format='raw')['raw']
            if len(encoded) > ((MAX_BYTES + 2) // 3) * 4:
                stats['skipped'] += 1
                continue
            raw = base64.b64decode(encoded + '=' * (-len(encoded) % 4), altchars=b'-_', validate=True)
            if not raw or len(raw) > MAX_BYTES:
                stats['skipped'] += 1
                continue
            result = analyze_email(raw, online=False)
        except (ValueError, LookupError, TypeError, KeyError):
            stats['skipped'] += 1
            continue
        result['gmail_key'] = key
        save_investigation(result)
        stats['imported'] += 1
        stats['high'] += int(result['risk_level'] == 'High')
    return stats


def scan_inbox():
    if not LOCK.acquire(blocking=False):
        raise MailboxError('A mailbox operation is already running.')
    try:
        if not connected():
            raise MailboxError('Connect Gmail using gmail_setup.py first.')
        from google.oauth2.credentials import Credentials
        from google.auth.transport.requests import AuthorizedSession
        from google.auth.exceptions import GoogleAuthError
        from requests.exceptions import RequestException
        try:
            creds = Credentials.from_authorized_user_file(str(TOKEN_FILE))
            if set(creds.scopes or []) != set(SCOPES):
                raise MailboxError('Reconnect using the read-only Gmail permission.')
            with AuthorizedSession(creds, refresh_timeout=15) as session:
                try:
                    return scan_messages(session)
                finally:
                    save_token(creds)
        except (GoogleAuthError, RequestException, ValueError, KeyError, OSError) as exc:
            raise MailboxError('Mailbox scan unavailable. Check internet or reconnect Gmail.') from exc
    finally:
        LOCK.release()
