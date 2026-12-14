"""V3.2 tests with simulated Gmail and Windows, no real mailbox or DB."""
from contextlib import contextmanager
import base64
import json
import pytest
from services import gmail_service as gmail, notification_service as n
from services import response_service as r, investigation_service as inv

ACCOUNT='test@example.com'
MID='abc123'
KEY=gmail.message_key(ACCOUNT,MID)
HIGH={'risk_level':'High','risk_score':85}

@pytest.fixture
def mailbox(monkeypatch):
    events, labels, changes = [], ['INBOX','UNREAD'], []
    monkeypatch.setattr(r,'record_event',lambda k,m,a,o:events.append((k,m,a,o)))
    monkeypatch.setattr(gmail,'message_labels',lambda s,m:list(labels))
    def modify(session,mid,restore=False):
        assert mid==MID
        changes.append(restore)
        if restore: labels.append('INBOX')
        else: labels.remove('INBOX')
        return list(labels)
    monkeypatch.setattr(gmail,'modify_inbox_label',modify)
    return events,labels,changes

def test_upgrade_preferences():
    old={k:v for k,v in n.DEFAULTS.items() if k!='auto_archive'}
    old['sound_alerts']=False
    n.SETTINGS_FILE.write_text(json.dumps(old),encoding='utf-8')
    assert n.load_settings()==dict(old,auto_archive=False)

def test_opt_in_and_threshold(mailbox):
    events,labels,changes=mailbox
    assert r.auto_archive(None,ACCOUNT,KEY,MID,HIGH) is None
    n.save_settings(dict(n.DEFAULTS,auto_archive=True,desktop_enabled=False))
    for result in [dict(risk_level='Medium',risk_score=69),dict(risk_level='High',risk_score=101),dict(risk_level='Low',risk_score=5)]:
        assert r.auto_archive(None,ACCOUNT,KEY,MID,result) is None
    assert events==changes==[]
    assert r.auto_archive(None,ACCOUNT,KEY,MID,HIGH)=='succeeded'
    assert events==[(KEY,MID,'archive','pending'),(KEY,MID,'archive','succeeded')]
    assert labels==['UNREAD'] and changes==[False]

@pytest.mark.parametrize('initial',[['TRASH','INBOX'],['SPAM','INBOX'],['DRAFT','INBOX'],['UNREAD']])
def test_skip_labels(mailbox,initial):
    events,labels,changes=mailbox
    labels[:]=initial
    n.save_settings(dict(n.DEFAULTS,auto_archive=True))
    assert r.auto_archive(None,ACCOUNT,KEY,MID,HIGH)=='skipped'
    assert changes==[] and events[-1][-1]=='skipped'

def test_wrong_account(mailbox):
    events,labels,changes=mailbox
    with pytest.raises(gmail.MailboxError,match='original Gmail account'):
        r._apply(None,'other@example.com',KEY,MID,'restore')
    assert events==changes==[]

def test_restore(mailbox,monkeypatch):
    events,labels,changes=mailbox
    labels.remove('INBOX')
    target=dict(message_key=KEY,message_id=MID,risk_score=85,action='archive',outcome='succeeded')
    monkeypatch.setattr(r,'latest_target',lambda i:target if i==42 else None)
    monkeypatch.setattr(gmail,'with_gmail',lambda operation:operation(None))
    monkeypatch.setattr(gmail,'gmail_get',lambda *a,**kw:{'emailAddress':ACCOUNT})
    assert r.respond(42,'restore')=='succeeded'
    assert labels==['UNREAD','INBOX'] and changes==[True]
    target.update(action='restore',outcome='succeeded')
    with pytest.raises(gmail.MailboxError): r.respond(42,'restore')
    assert r.respond(42,'archive')=='succeeded'
    assert labels==['UNREAD'] and changes==[True,False]
    assert r.respond(42,'restore')=='succeeded'
    with pytest.raises(gmail.MailboxError): r.respond(999,'restore')

def test_failed_verification(mailbox,monkeypatch):
    events,labels,changes=mailbox
    n.save_settings(dict(n.DEFAULTS,auto_archive=True))
    monkeypatch.setattr(gmail,'modify_inbox_label',lambda *a,**kw:['INBOX'])
    assert r.auto_archive(None,ACCOUNT,KEY,MID,HIGH)=='failed'
    assert events[-1]==(KEY,MID,'archive','failed')
    assert r.label_status(dict(risk_score=85), ['UNREAD'])['action']=='restore'

def test_database_intent_failure(mailbox,monkeypatch):
    events,labels,changes=mailbox
    n.save_settings(dict(n.DEFAULTS,auto_archive=True))
    def fail(*a): raise RuntimeError('database unavailable')
    monkeypatch.setattr(r,'record_event',fail)
    assert r.auto_archive(None,ACCOUNT,KEY,MID,HIGH)=='failed'
    assert changes==[] and 'INBOX' in labels

def test_database_failure_after_remote_change(mailbox,monkeypatch):
    events,labels,changes=mailbox
    n.save_settings(dict(n.DEFAULTS,auto_archive=True))
    def log(k,m,a,o):
        if o!='pending': raise RuntimeError('database unavailable')
        events.append((k,m,a,o))
    monkeypatch.setattr(r,'record_event',log)
    assert r.auto_archive(None,ACCOUNT,KEY,MID,HIGH)=='failed'
    assert events==[(KEY,MID,'archive','pending')] and 'INBOX' not in labels

def test_modify_request():
    calls=[]
    class Response:
        status_code=200
        def __enter__(self): return self
        def __exit__(self,*a): pass
        def json(self): return {'id':MID,'labelIds':['UNREAD']}
    class Session:
        def post(self,url,**kwargs): calls.append((url,kwargs)); return Response()
    assert gmail.modify_inbox_label(Session(),MID)==['UNREAD']
    gmail.modify_inbox_label(Session(),MID,restore=True)
    assert calls[0][0]==gmail.BASE_URL+'/messages/'+MID+'/modify'
    assert calls[0][1]['json']=={'removeLabelIds':['INBOX']}
    assert calls[1][1]['json']=={'addLabelIds':['INBOX']}
    assert all(not kw['allow_redirects'] for _,kw in calls)
    with pytest.raises(gmail.MailboxError): gmail.modify_inbox_label(Session(),'../bad')
    with pytest.raises(gmail.MailboxError): gmail._checked_labels({'id':'other','labelIds':[]},MID)

def test_import_reference_transaction(monkeypatch):
    calls=[]
    class Cursor:
        lastrowid=42
        def execute(self,sql,params): calls.append((sql,params))
    @contextmanager
    def tx(): yield Cursor()
    monkeypatch.setattr(inv,'transaction',tx)
    assert inv.save_investigation(dict(HIGH,sender='test@example.com',subject='test',findings=[],gmail_key=KEY,gmail_message_id=MID))==42
    assert 'INSERT INTO gmail_imports' in calls[-2][0]
    assert 'INSERT INTO gmail_response_events' in calls[-1][0]
    assert calls[-1][1]==(KEY,MID)

def test_save_archive_notify_order(monkeypatch):
    events=[]; saved=set(); raw=b'From: test@example.com\nSubject: Synthetic\n\nTest.'
    def get(session,path,**params):
        return {'labelIds':['INBOX'],'sizeEstimate':len(raw)} if params['format']=='metadata' else {'raw':base64.urlsafe_b64encode(raw).decode()}
    def save(result):
        assert result['gmail_message_id']==MID
        events.append('save'); saved.add(result['gmail_key']); return 42
    def archive(*a):
        assert events==['save']; events.append('archive'); return 'succeeded'
    def notify(result,i,source):
        assert result['archive_outcome']=='succeeded' and i==42 and source=='gmail'
        events.append('notify')
    monkeypatch.setattr(gmail,'gmail_get',get)
    monkeypatch.setattr(gmail,'already_imported',lambda key:key in saved)
    monkeypatch.setattr(gmail,'analyze_email',lambda *a,**kw:dict(HIGH))
    monkeypatch.setattr(gmail,'save_investigation',save)
    monkeypatch.setattr(r,'auto_archive',archive)
    monkeypatch.setattr(n,'notify_investigation',notify)
    assert gmail.process_messages(None,ACCOUNT,[{'id':MID}],inbox_only=True)['imported']==1
    assert gmail.process_messages(None,ACCOUNT,[{'id':MID}],inbox_only=True)['duplicates']==1
    assert events==['save','archive','notify']

@pytest.mark.parametrize('source',['manual','gmail'])
def test_notification_link(monkeypatch,source):
    calls=[]
    monkeypatch.setattr(n,'IS_WINDOWS',True)
    monkeypatch.setattr(n,'_show_toast',lambda *a:calls.append(a))
    assert n.notify_investigation(dict(HIGH,archive_outcome='succeeded',subject='private',gmail_key=KEY),42,source)
    assert calls[0][3]=='http://127.0.0.1:5000/investigations/42'
    assert ('Archived from Inbox' in calls[0][1])==(source=='gmail')
    assert 'private' not in calls[0][1]
    assert not n.notify_investigation(HIGH,'../evil',source)
    n.send_test()
    assert calls[-1][3]=='http://127.0.0.1:5000/settings'

def test_response_route_confirmation_and_csrf(monkeypatch):
    import app as web
    monkeypatch.setitem(web.app.config,'WTF_CSRF_ENABLED',False)
    calls=[]
    monkeypatch.setattr(web.monitor,'message_response',lambda i,a:calls.append((i,a)) or 'succeeded')
    client=web.app.test_client()
    assert client.post('/investigations/42/response',data={'action':'restore'}).status_code==400
    assert client.post('/investigations/42/response',data={'action':'delete','confirm':'yes'}).status_code==400
    assert client.get('/investigations/42/response').status_code==405
    assert client.post('/investigations/42/response',data={'action':'restore','confirm':'yes'}).status_code==303
    assert calls==[(42,'restore')]
    monkeypatch.setitem(web.app.config,'WTF_CSRF_ENABLED',True)
    assert client.post('/investigations/42/response',data={'action':'restore','confirm':'yes'}).status_code==400
    assert calls==[(42,'restore')]
