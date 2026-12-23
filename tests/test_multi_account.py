from unittest.mock import MagicMock, patch
import threading
import pytest
import mail_monitor as m
from services import mail_providers as p


def test_account_namespace():
    assert m.identity('gmail','A') == m.identity('gmail','a')
    assert m.identity('gmail','a') != m.identity('microsoft','a')
    assert m.identity('gmail','a') != m.identity('gmail','b')


def test_google(monkeypatch):
    get = MagicMock(side_effect=[{'emailAddress':'a'}, {'messages':[{'id':'abcd1234'}]},
                                 {'sizeEstimate':3}, {'raw':'YWJj'}])
    monkeypatch.setattr(p.gmail,'gmail_get',get)
    assert list(p.Google(None,'a').messages()) == [('abcd1234',b'abc')]


def test_graph():
    box = p.Microsoft('test','u')
    box.get = MagicMock(side_effect=[{'mail':'u'},{'value':[{'id':'a/b'}]},b'raw'])
    assert list(box.messages()) == [('a/b',b'raw')]
    box.get.assert_called_with('/messages/a%2Fb/$value',True)


def test_wrong_account():
    box = p.Microsoft('test','u')
    box.get = MagicMock(return_value={'mail':'wrong'})
    with pytest.raises(ValueError):
        list(box.messages())


@patch('services.mail_providers.imaplib.IMAP4_SSL')
def test_yahoo(client):
    c = client.return_value.__enter__.return_value
    c.select.return_value = ('OK',[b'1'])
    c.response.return_value = ('UIDVALIDITY',[b'52'])
    c.fetch.return_value = ('OK',[(b'1 (UID 9 BODY[]', b'raw')])
    assert list(p.Yahoo('u','test').messages()) == [('52:9', b'raw')]
    c.select.assert_called_once_with('INBOX',readonly=True)


def test_duplicate(monkeypatch):
    inbox = MagicMock()
    inbox.messages.return_value = [('a',b'From: a@example.org\n\nHi'),('a',b'Hi')]
    monkeypatch.setattr(m.db,'fetch_one',MagicMock(side_effect=[None,{'investigation_id':2}]))
    save = MagicMock()
    monkeypatch.setattr(m,'save_investigation',save)
    assert m.ingest(inbox,'key','yahoo','a') == 1
    assert save.call_args.args[0]['mailbox_ref'][0] == 'key'


def test_legacy(monkeypatch):
    inbox = MagicMock()
    inbox.messages.return_value = [('a',b'hi')]
    monkeypatch.setattr(m.db,'fetch_one',lambda *a: None)
    monkeypatch.setattr(m.gmail,'already_imported',lambda k: True)
    assert m.ingest(inbox,'key','gmail','a') == 0


def test_failure_isolation(monkeypatch,capsys):
    barrier = threading.Barrier(2, timeout=3)
    def scan(key):
        barrier.wait()
        if key == 'bad':
            raise ValueError('sensitive')
        return 2
    monkeypatch.setattr(m,'scan',scan)
    monkeypatch.setattr(m.db,'execute',MagicMock())
    workers = [threading.Thread(target=m.worker,args=(k,threading.Event(),True)) for k in ('bad','ok')]
    for t in workers:
        t.start()
    for t in workers:
        t.join()
    output = capsys.readouterr().out
    assert 'ok imported 2' in output and 'bad failed' in output and 'sensitive' not in output


def test_existing_schema(monkeypatch):
    import sqlite3
    from contextlib import contextmanager
    from services import investigation_service as investigations
    conn = sqlite3.connect(':memory:')
    conn.executescript("""
        CREATE TABLE investigations(id INTEGER PRIMARY KEY,sender,subject,risk_score,risk_level);
        CREATE TABLE mailbox_imports(mailbox_id INTEGER,message_key TEXT,gmail_key TEXT,
            investigation_id INTEGER, imported_at TEXT, PRIMARY KEY(mailbox_id,message_key));
    """)
    class Cursor:
        def execute(self, sql, params):
            self.lastrowid = conn.execute(sql.replace('%s','?'), params).lastrowid
    @contextmanager
    def transaction():
        with conn:
            yield Cursor()
    monkeypatch.setattr(investigations,'transaction',transaction)
    investigations.save_investigation(dict(sender='x',subject='a',risk_score=0,risk_level='Low',
                                         findings=[],mailbox_ref=(42,'test')))
    assert conn.execute('SELECT mailbox_id,gmail_key,investigation_id FROM mailbox_imports').fetchone() == (42,None,1)
    conn.close()


def test_reconnect(monkeypatch):
    tx = MagicMock()
    cursor = tx.return_value.__enter__.return_value
    cursor.fetchall.return_value = [{'id':17,'address':'a@example.com'}]
    monkeypatch.setattr(m.db,'transaction',tx)
    monkeypatch.setattr(m,'authorize',MagicMock(return_value=(None,'test')))
    monkeypatch.setattr(m,'protect',MagicMock(return_value=b'test'))
    monkeypatch.setattr(m,'store_token',MagicMock())
    m.connect('microsoft','a@example.com')
    assert cursor.execute.call_args_list[0].args[1] == ('outlook','a@example.com')
    assert cursor.execute.call_args.args == ('UPDATE mailbox_accounts SET connected=1 WHERE id=%s',(17,))
