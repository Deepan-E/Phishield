"""Regression coverage for actual labels and account-scoped historical metrics."""
from datetime import date, datetime
import sqlite3
import pytest
from services import gmail_service as gmail, monitor_service as monitor
from services import response_service as response, mailbox_overview as stats

ACCOUNT = 'test@example.com'
MID = 'abc123'
KEY = gmail.message_key(ACCOUNT, MID)

@pytest.fixture
def live(monkeypatch):
    labels, events, changes = ['INBOX', 'UNREAD'], [], []
    target = dict(message_key=KEY, message_id=MID, risk_score=85,
                  action='archive', outcome='succeeded')
    monkeypatch.setattr(response, 'latest_target', lambda i: target if i == 42 else None)
    monkeypatch.setattr(gmail, 'with_gmail', lambda operation: operation(None))
    monkeypatch.setattr(gmail, 'gmail_get', lambda *a, **kw: {'emailAddress': ACCOUNT})
    monkeypatch.setattr(gmail, 'message_labels', lambda *a: list(labels))
    monkeypatch.setattr(response, 'record_event', lambda *a: events.append(a))
    def modify(session, mid, restore=False):
        assert mid == MID
        changes.append(restore)
        if restore: labels.append('INBOX')
        else: labels.remove('INBOX')
        return list(labels)
    monkeypatch.setattr(gmail, 'modify_inbox_label', modify)
    return labels, events, changes, target


def test_external_restore_and_rearchive(live):
    labels, events, changes, target = live
    # Stale log says archived, but external Gmail restore is authoritative.
    assert response.current_status(42)['action'] == 'archive'
    assert not events and not changes
    with pytest.raises(gmail.MailboxError, match='status changed'):
        response.respond(42, 'restore')
    assert not events and not changes
    assert response.respond(42, 'archive') == 'succeeded'
    assert response.current_status(42)['action'] == 'restore'
    assert response.respond(42, 'restore') == 'succeeded'
    assert response.current_status(42)['action'] == 'archive'
    assert changes == [False, True]
    assert len(events) == 4

@pytest.mark.parametrize('label', ['SPAM', 'TRASH', 'DRAFT'])
def test_protected_location(live, label):
    labels, events, changes, target = live
    labels.append(label)
    assert response.current_status(42)['action'] is None
    for action in ('archive', 'restore'):
        with pytest.raises(gmail.MailboxError): response.respond(42, action)
    assert not events and not changes


def test_wrong_account_and_missing(live, monkeypatch):
    labels, events, changes, target = live
    monkeypatch.setattr(gmail, 'gmail_get', lambda *a, **kw: {'emailAddress':'other@example.com'})
    with pytest.raises(gmail.MailboxError, match='original Gmail account'):
        response.current_status(42)
    with pytest.raises(gmail.MailboxError): response.respond(42, 'archive')
    assert not events and not changes
    assert response.current_status(999)['action'] is None
    monkeypatch.setattr(gmail, 'gmail_get', lambda *a, **kw: {'emailAddress':ACCOUNT})
    def missing(*a): raise gmail.GmailNotFound('missing')
    monkeypatch.setattr(gmail, 'message_labels', missing)
    assert response.current_status(42)['state'] == 'Message unavailable'


def test_low_risk_no_archive(live):
    labels, events, changes, target = live
    target['risk_score'] = 29
    assert response.current_status(42)['action'] is None
    with pytest.raises(gmail.MailboxError): response.respond(42, 'archive')
    assert not events and not changes


def test_live_read_preserves_monitor_state(live, monkeypatch):
    state = dict(active=False, busy=False, error='Earlier scan error')
    monkeypatch.setattr(monitor, 'STATE', state)
    assert monitor.message_status(42)['action'] == 'archive'
    assert state == dict(active=False,busy=False,error='Earlier scan error')
    state['active'] = True
    assert monitor.message_status(42)['action'] == 'archive'
    assert state['active'] and not state['busy']
    state['busy'] = True
    with pytest.raises(gmail.MailboxError, match='in progress'): monitor.message_status(42)
    assert state['busy']


def test_periods():
    day = date(2026,12,14)
    assert stats.period_start('today', day) == datetime(2026,12,14)
    assert stats.period_start('7', day) == datetime(2026,12,8)
    assert stats.period_start('30', day) == datetime(2026,11,15)
    assert stats.period_start('all', day) is None


def test_overview_real_query_on_sqlite(monkeypatch):
    # SQLite executes the portable GROUP BY and CASE query; MySQL integration
    # remains a separate local test. Use matching account hashes, never addresses.
    db = sqlite3.connect(':memory:')
    db.row_factory = sqlite3.Row
    db.executescript('''CREATE TABLE investigations(id INT,risk_score INT);
    CREATE TABLE gmail_imports(message_key TEXT, investigation_id INT, imported_at TEXT);
    CREATE TABLE gmail_response_events(message_key TEXT,message_id TEXT,action TEXT,outcome TEXT,created_at TEXT);''')
    def add(i, account, mid, score, imported, actions):
        key = gmail.message_key(account,mid)
        db.execute('INSERT INTO investigations VALUES (?,?)',(i,score))
        db.execute('INSERT INTO gmail_imports VALUES (?,?,?)',(key,i,imported))
        for action,outcome,when in actions:
            db.execute('INSERT INTO gmail_response_events VALUES (?,?,?,?,?)',(key,mid,action,outcome,when))
    old, now = '2026-12-01 12:00:00', '2026-12-14 12:00:00'
    add(1, ACCOUNT, 'a', 85, old, [('import','tracked',old),('archive','succeeded',old),('restore','succeeded',now),('archive','succeeded',now)])
    add(2, ACCOUNT, 'b', 95, now, [('import','tracked',now),('archive','failed',now),('archive','pending',now),('archive','skipped',now)])
    add(3, ACCOUNT, 'c', 0, now, [('import','tracked',now)])
    add(4, 'other@example.com', 'a', 100, now, [('import','tracked',now),('archive','succeeded',now)])
    add(5, ACCOUNT, 'legacy', 100, old, [])  # No recoverable message reference.
    monkeypatch.setattr(stats,'fetch_all',lambda sql,params: [dict(r) for r in db.execute(sql.replace('%s','?'),tuple(p.isoformat(sep=' ') if isinstance(p,datetime) else p for p in params))])
    assert stats.overview(ACCOUNT) == dict(analyzed=3,high=2,archived=1,restored=1,archive_ok=2,archive_failed=1,archive_rate=66.7)
    monkeypatch.setattr(stats,'period_start',lambda period:datetime(2026,12,14))
    assert stats.overview(ACCOUNT,'today') == dict(analyzed=2,high=1,archived=1,restored=1,archive_ok=1,archive_failed=1,archive_rate=50.0)
    assert stats.overview('unknown@example.com')['archive_rate'] is None
    assert stats.overview(None) is None
    db.close()


def test_detail_route_live_controls(monkeypatch):
    import app as web
    record = dict(id=42, sender='test@example.com',subject='Test',risk_score=85,risk_level='High',status='Pending',notes='',created_at='2026-12-14',findings=[],response_history=[dict(action='archive',outcome='succeeded',created_at='2026-12-14')])
    monkeypatch.setattr(web,'get_investigation',lambda i:record)
    monkeypatch.setattr(web.monitor,'snapshot',lambda:dict(active=False,busy=False))
    client=web.app.test_client()
    for labels, expected, absent in [(['INBOX'],'Move to Archive','Restore to Inbox'),([], 'Restore to Inbox','Move to Archive')]:
        monkeypatch.setattr(web.monitor,'message_status',lambda i:response.label_status(record,labels))
        page=client.get('/investigations/42')
        assert page.status_code==200 and expected.encode() in page.data and absent.encode() not in page.data
    def fail(i): raise gmail.MailboxError('Pause monitoring')
    monkeypatch.setattr(web.monitor,'message_status',fail)
    page=client.get('/investigations/42')
    assert b'Pause monitoring' in page.data and b'name="action" value="archive"' not in page.data and b'name="action" value="restore"' not in page.data


def test_worker_defers_while_live_read_reserved(monkeypatch):
    from threading import Event
    state = dict(active=True, busy=True, account=None, last_scan=None, error=None,
                 stats=None, total_imported=0, total_high=0)
    monkeypatch.setattr(monitor, 'STATE', state)
    stop = Event()
    waits = []
    def wait(seconds):
        waits.append(seconds)
        if seconds == 0.25:
            state['busy'] = False
        else:
            stop.set()
        return stop.is_set()
    monkeypatch.setattr(stop, 'wait', wait)
    monkeypatch.setattr(monitor, 'STOP', stop)
    monkeypatch.setattr(gmail, 'scan_inbox', lambda: dict(imported=1,high=1,skipped=0,duplicates=0,account=ACCOUNT))
    monitor._worker()
    assert waits == [0.25,monitor.INTERVAL]
    assert state['total_imported'] == 1 and not state['active'] and not state['busy']
