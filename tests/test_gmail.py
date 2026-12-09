import base64
from contextlib import contextmanager

from services import gmail_service as gmail
from services import investigation_service as investigations


SAMPLE = b'From: alerts@account-notice.example\nSubject: Urgent account notice\n\nVerify your account. Confirm your password. https://portal-check.example/login'


def test_mailbox_dedup_and_offline_analysis(monkeypatch):
    saved = {}
    calls = []
    def api(session, path, **params):
        calls.append((path, params))
        if path == '/profile':
            return {'emailAddress': 'test@example.com'}
        if path == '/messages':
            return {'messages': [{'id': 'abc1'}, {'id': 'abc2'}]}
        if params.get('format') == 'metadata':
            return {'sizeEstimate': len(SAMPLE)}
        return {'raw': base64.urlsafe_b64encode(SAMPLE).decode().rstrip('=')}
    monkeypatch.setattr(gmail, 'gmail_get', api)
    monkeypatch.setattr(gmail, 'already_imported', lambda key: key in saved)
    def analyze(raw, online=False):
        assert raw == SAMPLE and online is False
        return {'risk_level': 'High'}
    monkeypatch.setattr(gmail, 'analyze_email', analyze)
    monkeypatch.setattr(gmail, 'save_investigation', lambda result: saved.update({result['gmail_key']: result}))
    assert gmail.scan_messages(None) == dict(imported=2, duplicates=0, skipped=0, high=2)
    calls.clear()
    assert gmail.scan_messages(None) == dict(imported=0, duplicates=2, skipped=0, high=0)
    assert len(calls) == 2  # Profile and list only; no repeat body fetches.
    assert len(saved) == 2
    assert all(len(key) == 64 for key in saved)


def test_account_scoped_message_key():
    assert gmail.message_key('A@example.com', '1') == gmail.message_key('a@example.com', '1')
    assert gmail.message_key('a@example.com', '1') != gmail.message_key('b@example.com', '1')
    assert gmail.message_key('a@example.com', '1') != gmail.message_key('a@example.com', '2')


def test_skips_oversized_and_invalid_messages(monkeypatch):
    def api(session, path, **params):
        if path == '/profile':
            return {'emailAddress': 'test@example.com'}
        if path == '/messages':
            return {'messages': [{'id': 'big'}, {'id': '../bad'}, {'id': 'invalid'}]}
        if path.endswith('big'):
            assert params['format'] == 'metadata'
            return {'sizeEstimate': gmail.MAX_BYTES + 1}
        if params['format'] == 'metadata':
            return {'sizeEstimate': 10}
        return {'raw': '!!!'}
    monkeypatch.setattr(gmail, 'gmail_get', api)
    monkeypatch.setattr(gmail, 'already_imported', lambda key: False)
    def unexpected(*args, **kwargs):
        raise AssertionError('Invalid email must not be analyzed or saved')
    monkeypatch.setattr(gmail, 'save_investigation', unexpected)
    monkeypatch.setattr(gmail, 'analyze_email', unexpected)
    assert gmail.scan_messages(None) == dict(imported=0, duplicates=0, skipped=3, high=0)


def test_gmail_key_saved_with_investigation(monkeypatch):
    calls = []
    class Cursor:
        lastrowid = 42
        def execute(self, query, params):
            calls.append((query, params))
    @contextmanager
    def transaction():
        yield Cursor()
    monkeypatch.setattr(investigations, 'transaction', transaction)
    key = gmail.message_key('test@example.com', '123')
    result = dict(sender='a@example.com', subject='hello', risk_score=0, risk_level='Low', findings=[], gmail_key=key)
    assert investigations.save_investigation(result) == 42
    assert 'INSERT INTO gmail_imports' in calls[-1][0]
    assert calls[-1][1] == (key, 42)
    assert key not in calls[-1][0]


def test_mailbox_routes_and_csrf(monkeypatch):
    import app as web
    monkeypatch.setattr(gmail, 'connected', lambda: True)
    monkeypatch.setattr(gmail, 'scan_inbox', lambda: dict(imported=1, duplicates=0, skipped=0, high=1))
    monkeypatch.setitem(web.app.config, 'WTF_CSRF_ENABLED', False)
    client = web.app.test_client()
    assert b'Scan inbox' in client.get('/mailbox').data
    assert b'1 imported' in client.post('/mailbox/scan', follow_redirects=True).data
    monkeypatch.setitem(web.app.config, 'WTF_CSRF_ENABLED', True)
    assert client.post('/mailbox/scan').status_code == 400
