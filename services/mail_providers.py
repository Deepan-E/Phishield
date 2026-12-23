"""Read-only inbox samples. No message body is sent to an external scanner."""
import base64
import imaplib
import os
import re
import ssl
from typing import Protocol, Iterator
from urllib.parse import quote

import requests
from services import gmail_service as gmail

LIMIT = 10
MAX = gmail.MAX_BYTES


class Inbox(Protocol):
    def messages(self) -> Iterator[tuple[str, bytes]]: ...


def check_identity(expected, actual):
    if not actual or expected.casefold() != actual.casefold():
        raise ValueError('Account mismatch')


class Google:
    def __init__(self, session, address):
        self.session = session
        self.address = address

    def messages(self):
        get = gmail.gmail_get
        check_identity(self.address, get(self.session, '/profile')['emailAddress'])
        listing = get(self.session, '/messages', labelIds='INBOX', maxResults=LIMIT)
        for item in listing.get('messages', [])[:LIMIT]:
            mid = item['id']
            if not gmail.responses.valid_message_id(mid):
                continue
            path = '/messages/' + mid
            if get(self.session, path, format='metadata', fields='sizeEstimate')['sizeEstimate'] > MAX:
                continue
            data = get(self.session, path, format='raw')['raw']
            if len(data) <= 4 * ((MAX + 2) // 3):
                yield mid, base64.b64decode(data + '=' * (-len(data) % 4), altchars=b'-_', validate=True)


class Microsoft:
    def __init__(self, token, address):
        self.address = address
        self.headers = {'Authorization': 'Bearer ' + token, 'Prefer': 'IdType="ImmutableId"'}

    def get(self, path, binary=False):
        with requests.get('https://graph.microsoft.com/v1.0/me' + path,
                          headers=self.headers, timeout=20, stream=True, allow_redirects=False) as response:
            if response.status_code != 200:
                raise RuntimeError('Graph unavailable')
            if not binary:
                return response.json()
            data = bytearray()
            for chunk in response.iter_content(65536):
                data.extend(chunk)
                if len(data) > MAX:
                    return b''
            return bytes(data)

    def messages(self):
        profile = self.get('?$select=mail,userPrincipalName')
        check_identity(self.address, profile.get('mail') or profile['userPrincipalName'])
        listing = self.get('/mailFolders/inbox/messages?$select=id&$orderby=receivedDateTime%20desc&$top=10')
        for item in listing['value'][:LIMIT]:
            mid = item['id']
            yield mid, self.get('/messages/' + quote(mid, safe='') + '/$value', True)


class Yahoo:
    def __init__(self, address, password):
        self.address = address
        self.password = password

    def messages(self):
        with imaplib.IMAP4_SSL('imap.mail.yahoo.com', ssl_context=ssl.create_default_context(), timeout=20) as client:
            client.login(self.address, self.password)
            status, count = client.select('INBOX', readonly=True)
            if status != 'OK':
                raise RuntimeError('Inbox unavailable')
            validity = client.response('UIDVALIDITY')[1][0]
            if not validity or not validity.isdigit():
                raise RuntimeError('Missing UID validity')
            total = int(count[0])
            for number in range(total, max(0, total - LIMIT), -1):
                status, parts = client.fetch(str(number), f'(UID BODY.PEEK[]<0.{MAX+1}>)')
                if status != 'OK':
                    raise RuntimeError('Fetch failed')
                for part in parts:
                    if isinstance(part, tuple):
                        uid = re.search(rb'UID (\d+)', part[0], re.I)
                        if uid:
                            yield validity.decode() + ':' + uid[1].decode(), part[1]


def authorize(provider, address, saved, interactive):
    """Return an inbox and updated secret string. Bind sign-ins before persistence."""
    if provider == 'gmail':
        from google.oauth2.credentials import Credentials
        from google.auth.transport.requests import AuthorizedSession
        from google_auth_oauthlib.flow import InstalledAppFlow
        import json
        if interactive:
            flow = InstalledAppFlow.from_client_secrets_file(str(gmail.CLIENT_FILE), gmail.SCOPES,
                                                              autogenerate_code_verifier=True)
            creds = flow.run_local_server(host='127.0.0.1', port=0, timeout_seconds=180,
                                          prompt='consent select_account', login_hint=address)
        else:
            creds = Credentials.from_authorized_user_info(json.loads(saved))
        if not creds.refresh_token:
            raise ValueError('Reconnect Gmail')
        session = AuthorizedSession(creds)
        check_identity(address, gmail.gmail_get(session, '/profile')['emailAddress'])
        return Google(session, address), creds.to_json()
    if provider == 'microsoft':
        import msal
        cache = msal.SerializableTokenCache()
        if saved:
            cache.deserialize(saved)
        app = msal.PublicClientApplication(os.environ['PHISHIELD_MS_CLIENT_ID'],
                                           token_cache=cache, timeout=20)
        scopes = ['User.Read', 'Mail.Read']
        if interactive:
            result = app.acquire_token_interactive(scopes, login_hint=address, timeout=180)
        else:
            accounts = app.get_accounts()
            if len(accounts) != 1:
                raise ValueError('Reconnect Microsoft')
            result = app.acquire_token_silent(scopes, account=accounts[0])
        inbox = Microsoft(result['access_token'], address)
        profile = inbox.get('?$select=mail,userPrincipalName')
        check_identity(address, profile.get('mail') or profile['userPrincipalName'])
        return inbox, cache.serialize()
    if provider == 'yahoo':
        if interactive:
            from getpass import getpass
            saved = getpass('Yahoo app password: ')
            with imaplib.IMAP4_SSL('imap.mail.yahoo.com', ssl_context=ssl.create_default_context(), timeout=20) as c:
                c.login(address, saved)
        return Yahoo(address, saved), saved
    raise ValueError('Unknown provider')
