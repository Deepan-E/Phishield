"""Local Gmail integration with opt-in reversible archiving; no VirusTotal uploads."""
import base64
import hashlib
import os
from pathlib import Path
from threading import Lock

from db import fetch_all
from services.risk_engine import analyze_email
from services import notification_service as notifications
from services import response_service as responses
from services.investigation_service import save_investigation

SCOPES = ['https://www.googleapis.com/auth/gmail.modify']
PRIVATE_DIR = Path(os.environ.get('LOCALAPPDATA') or (Path.home() / '.local' / 'share')) / 'PHISHIELD'
CLIENT_FILE = PRIVATE_DIR / 'gmail_client.json'
TOKEN_FILE = PRIVATE_DIR / 'gmail_token.json'
BASE_URL = 'https://gmail.googleapis.com/gmail/v1/users/me'
LIMIT = 10
MAX_BYTES = 2 * 1024 * 1024
LOCK = Lock()


class MailboxError(Exception):
    pass


class GmailNotFound(MailboxError):
    pass


def connected():
    return TOKEN_FILE.is_file()


def private_write(path, text):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.with_suffix('.tmp')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as file:
        file.write(text)
    temp.replace(path)


def save_token(credentials):
    private_write(TOKEN_FILE, credentials.to_json())


def authorize():
    from google_auth_oauthlib.flow import InstalledAppFlow
    with LOCK:
        if not CLIENT_FILE.is_file():
            raise MailboxError('Place gmail_client.json in the private PHISHIELD folder first.')
        flow = InstalledAppFlow.from_client_secrets_file(str(CLIENT_FILE), SCOPES,
                                                         autogenerate_code_verifier=True)
        creds = flow.run_local_server(host='127.0.0.1', port=0, open_browser=True,
                                      timeout_seconds=180, prompt='consent select_account')
        if set(creds.granted_scopes or creds.scopes or []) != set(SCOPES) or not creds.refresh_token:
            raise MailboxError('Gmail modify authorization with a refresh token is required.')
        save_token(creds)


def disconnect():
    with LOCK:
        TOKEN_FILE.unlink(missing_ok=True)


def gmail_get(session, path, **params):
    with session.get(BASE_URL + path, params=params, timeout=15, allow_redirects=False) as response:
        if response.status_code == 404:
            raise GmailNotFound('Gmail resource no longer available.')
        if response.status_code != 200:
            raise MailboxError('Gmail request failed. Check authorization, network or API quota.')
        return response.json()


def _checked_labels(data, mid):
    labels = data.get('labelIds')
    if data.get('id') != mid or not isinstance(labels, list) or any(not isinstance(label, str) for label in labels):
        raise MailboxError('Gmail did not return verifiable message labels.')
    return labels


def message_labels(session, mid):
    if not responses.valid_message_id(mid):
        raise MailboxError('Invalid Gmail message identifier.')
    return _checked_labels(gmail_get(session, '/messages/' + mid, format='minimal', fields='id,labelIds'), mid)


def modify_inbox_label(session, mid, restore=False):
    if not responses.valid_message_id(mid):
        raise MailboxError('Invalid Gmail message identifier.')
    payload = {'addLabelIds' if restore else 'removeLabelIds': ['INBOX']}
    with session.post(BASE_URL + '/messages/' + mid + '/modify', json=payload,
                      params={'fields': 'id,labelIds'}, timeout=15, allow_redirects=False) as response:
        if response.status_code != 200:
            raise MailboxError('Gmail label change failed. Review permissions and network.')
        return _checked_labels(response.json(), mid)


def message_key(account, message_id):
    return hashlib.sha256((account.lower() + '\0' + message_id).encode()).hexdigest()


def already_imported(key):
    return bool(fetch_all('SELECT investigation_id FROM gmail_imports WHERE message_key = %s', (key,)))


def process_messages(session, account, messages, inbox_only=False):
    stats = dict(imported=0, duplicates=0, skipped=0, high=0)
    seen = set()
    for message in messages:
        mid = message.get('id', '')
        if not responses.valid_message_id(mid):
            stats['skipped'] += 1
            continue
        if mid in seen:
            continue
        seen.add(mid)
        key = message_key(account, mid)
        if already_imported(key):
            stats['duplicates'] += 1
            continue
        path = '/messages/' + mid
        try:
            info = gmail_get(session, path, format='metadata', fields='sizeEstimate,labelIds')
            if inbox_only and 'INBOX' not in info.get('labelIds', []):
                stats['skipped'] += 1
                continue
            if info.get('sizeEstimate', MAX_BYTES + 1) > MAX_BYTES:
                stats['skipped'] += 1
                continue
            encoded = gmail_get(session, path, format='raw')['raw']
            if len(encoded) > ((MAX_BYTES + 2) // 3) * 4:
                stats['skipped'] += 1
                continue
            raw = base64.b64decode(encoded + '=' * (-len(encoded) % 4), altchars=b'-_', validate=True)
            if not raw or len(raw) > MAX_BYTES:
                stats['skipped'] += 1
                continue
            result = analyze_email(raw, online=False)
        except (GmailNotFound, ValueError, LookupError, TypeError, KeyError, RecursionError):
            stats['skipped'] += 1
            continue
        result['gmail_key'] = key
        result['gmail_message_id'] = mid
        investigation_id = save_investigation(result)
        result['archive_outcome'] = responses.auto_archive(session, account, key, mid, result)
        notifications.notify_investigation(result, investigation_id, 'gmail')
        stats['imported'] += 1
        stats['high'] += int(result['risk_level'] == 'High')
    return stats


def scan_messages(session):
    """Original bounded manual scan, retained for regression tests."""
    account = gmail_get(session, '/profile')['emailAddress']
    messages = gmail_get(session, '/messages', labelIds='INBOX', maxResults=LIMIT).get('messages', [])
    return process_messages(session, account, messages[:LIMIT])


def checkpoint_path(account):
    key = hashlib.sha256(account.lower().encode()).hexdigest()
    return PRIVATE_DIR / ('gmail_history_' + key + '.txt')


def valid_history(value):
    if not isinstance(value, str) or not value.isascii() or not value.isdecimal() or len(value) > 30:
        raise MailboxError('Gmail synchronization position is invalid.')
    return value


def scan_incremental(session, reset=False):
    profile = gmail_get(session, '/profile')
    account = profile['emailAddress']
    path = checkpoint_path(account)
    initial = reset or not path.exists()
    if initial:
        # Capture checkpoint BEFORE listing to avoid losing messages arriving during the initial scan.
        end = valid_history(profile['historyId'])
        messages = gmail_get(session, '/messages', labelIds='INBOX', maxResults=LIMIT).get('messages', [])[:LIMIT]
    else:
        start = valid_history(path.read_text(encoding='utf-8').strip())
        messages, page = [], None
        try:
            for _ in range(20):
                params = dict(startHistoryId=start, labelId='INBOX', historyTypes='messageAdded', maxResults=100)
                if page:
                    params['pageToken'] = page
                result = gmail_get(session, '/history', **params)
                for event in result.get('history', []):
                    messages.extend(item['message'] for item in event.get('messagesAdded', []))
                page = result.get('nextPageToken')
                if not page:
                    end = valid_history(result['historyId'])
                    break
            else:
                raise MailboxError('Too many pending history pages. Position unchanged. Use Reset sync only if you accept a limited new baseline.')
        except GmailNotFound as exc:
            raise MailboxError('Gmail history expired. Reset sync to start from the latest 10 inbox messages; older missed mail will not be recovered.') from exc
    # Do not advance the checkpoint after a failed database or API operation.
    stats = process_messages(session, account, messages, inbox_only=True)
    private_write(path, end)
    return dict(stats, account=account, initial=initial)


def with_gmail(operation):
    if not LOCK.acquire(blocking=False):
        raise MailboxError('A mailbox operation is already running.')
    try:
        if not connected():
            raise MailboxError('Connect Gmail first.')
        from google.oauth2.credentials import Credentials
        from google.auth.transport.requests import AuthorizedSession
        from google.auth.exceptions import GoogleAuthError
        from requests.exceptions import RequestException
        try:
            creds = Credentials.from_authorized_user_file(str(TOKEN_FILE))
            if set(creds.scopes or []) != set(SCOPES):
                raise MailboxError('Reconnect Gmail to grant the new gmail.modify permission.')
            with AuthorizedSession(creds, refresh_timeout=15) as session:
                try:
                    return operation(session)
                finally:
                    save_token(creds)
        except (GoogleAuthError, RequestException, ValueError, KeyError, OSError) as exc:
            raise MailboxError('Mailbox operation unavailable. Check internet or reconnect Gmail.') from exc
    finally:
        LOCK.release()


def account_profile():
    return with_gmail(lambda session: gmail_get(session, '/profile')['emailAddress'])


def scan_inbox(reset=False):
    return with_gmail(lambda session: scan_incremental(session, reset=reset))
