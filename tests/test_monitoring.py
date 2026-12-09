from services import gmail_service as gmail, monitor_service as monitor
import pytest


def setup_api(monkeypatch, tmp_path):
    monkeypatch.setattr(gmail, 'PRIVATE_DIR', tmp_path)
    calls = []
    def api(session, path, **params):
        calls.append((path, params))
        if path == '/profile':
            return {'emailAddress': 'test@example.com', 'historyId': '100'}
        if path == '/messages':
            return {'messages': [{'id': 'old'}]}
        if path == '/history' and not params.get('pageToken'):
            return {'history': [{'messagesAdded': [{'message': {'id': 'new1'}}]}], 'nextPageToken': 'p2', 'historyId': '110'}
        return {'history': [{'messagesAdded': [{'message': {'id': 'new2'}}]}], 'historyId': '120'}
    monkeypatch.setattr(gmail, 'gmail_get', api)
    return calls


def test_initial_and_incremental_pagination(monkeypatch, tmp_path):
    calls = setup_api(monkeypatch, tmp_path)
    processed = []
    def process(session, account, messages, inbox_only=False):
        assert inbox_only
        processed.append([m['id'] for m in messages])
        return dict(imported=len(messages), duplicates=0, skipped=0, high=0)
    monkeypatch.setattr(gmail, 'process_messages', process)
    assert gmail.scan_incremental(None)['initial'] is True
    assert gmail.checkpoint_path('test@example.com').read_text() == '100'
    assert gmail.scan_incremental(None)['initial'] is False
    assert processed == [['old'], ['new1', 'new2']]
    assert gmail.checkpoint_path('test@example.com').read_text() == '120'
    assert [p['startHistoryId'] for path,p in calls if path == '/history'] == ['100', '100']


def test_failed_scan_keeps_checkpoint(monkeypatch, tmp_path):
    setup_api(monkeypatch, tmp_path)
    path = gmail.checkpoint_path('test@example.com')
    path.write_text('100')
    def fail(*args, **kwargs):
        raise RuntimeError('database failed')
    monkeypatch.setattr(gmail, 'process_messages', fail)
    with pytest.raises(RuntimeError):
        gmail.scan_incremental(None)
    assert path.read_text() == '100'


def test_expired_history_requires_explicit_reset(monkeypatch, tmp_path):
    setup_api(monkeypatch, tmp_path)
    path = gmail.checkpoint_path('test@example.com')
    path.write_text('99')
    old = gmail.gmail_get
    def api(session, path, **params):
        if path == '/history':
            raise gmail.GmailNotFound('expired')
        return old(session, path, **params)
    monkeypatch.setattr(gmail, 'gmail_get', api)
    with pytest.raises(gmail.MailboxError, match='history expired'):
        gmail.scan_incremental(None)
    assert path.read_text() == '99'
    monkeypatch.setattr(gmail, 'process_messages', lambda *a, **k: dict(imported=1, duplicates=0, skipped=0, high=0))
    assert gmail.scan_incremental(None, reset=True)['initial']
    assert path.read_text() == '100'


def test_checkpoints_separate_accounts(monkeypatch, tmp_path):
    monkeypatch.setattr(gmail, 'PRIVATE_DIR', tmp_path)
    assert gmail.checkpoint_path('a@example.com') != gmail.checkpoint_path('b@example.com')
    assert gmail.checkpoint_path('A@example.com') == gmail.checkpoint_path('a@example.com')


def test_monitor_records_alerts(monkeypatch):
    monkeypatch.setattr(monitor, 'STATE', dict(active=False, busy=False, account=None, last_scan=None, error=None, stats=None, total_imported=0, total_high=0))
    monkeypatch.setattr(gmail, 'scan_inbox', lambda: dict(imported=2, duplicates=1, skipped=0, high=1, account='test@example.com'))
    monitor.manual_scan()
    state = monitor.snapshot()
    assert state['total_high'] == 1 and state['total_imported'] == 2
    assert state['account'] == 'test@example.com' and state['last_scan'] and not state['busy']


def test_monitor_prevents_concurrent_operation(monkeypatch):
    monkeypatch.setattr(monitor, 'STATE', dict(active=True, busy=False))
    with pytest.raises(gmail.MailboxError, match='Pause'):
        monitor.manual_scan()


def test_worker_runs_and_pauses(monkeypatch):
    from threading import Event
    monkeypatch.setattr(monitor, 'STATE', dict(active=False, busy=False, account=None, last_scan=None, error=None, stats=None, total_imported=0, total_high=0))
    monkeypatch.setattr(monitor, 'STOP', Event())
    monkeypatch.setattr(gmail, 'connected', lambda: True)
    def scan():
        monitor.pause()
        return dict(imported=1, duplicates=0, skipped=0, high=1, account='test@example.com')
    monkeypatch.setattr(gmail, 'scan_inbox', scan)
    # Run the real worker synchronously for deterministic testing.
    monitor.STOP.clear()
    monitor.STATE['active'] = True
    monitor._worker()
    assert not monitor.snapshot()['active']
    assert monitor.snapshot()['total_high'] == 1


def test_monitor_actions_require_csrf(monkeypatch):
    import app as web
    monkeypatch.setitem(web.app.config, 'WTF_CSRF_ENABLED', True)
    client = web.app.test_client()
    assert client.post('/mailbox/action/start').status_code == 400
    assert client.post('/mailbox/action/connect').status_code == 400
    monkeypatch.setitem(web.app.config, 'WTF_CSRF_ENABLED', False)
    assert client.post('/mailbox/action/reset').status_code == 400
