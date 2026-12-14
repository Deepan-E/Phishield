from io import BytesIO
import base64
import pytest

from services import notification_service as n
from services.recommendation_service import recommendations


def test_preferences_round_trip():
    assert n.load_settings() == n.DEFAULTS
    values = dict(n.DEFAULTS, desktop_enabled=False, sound_alerts=False)
    n.save_settings(values)
    assert n.load_settings() == values
    assert not list(n.SETTINGS_FILE.parent.glob('tmp*'))


def test_invalid_preferences_fail_closed(monkeypatch):
    with pytest.raises(n.NotificationError):
        n.save_settings(dict(n.DEFAULTS, desktop_enabled='true'))
    n.SETTINGS_FILE.write_text('{bad', encoding='utf-8')
    with pytest.raises(n.NotificationError):
        n.load_settings()
    monkeypatch.setattr(n, 'IS_WINDOWS', True)
    assert not n.notify_investigation({'risk_level':'High', 'risk_score':80}, 1, 'manual')


@pytest.mark.parametrize('source', ['manual', 'gmail'])
def test_source_and_risk_filters(source):
    assert n.eligible(n.DEFAULTS, source, 'High')
    assert not n.eligible(n.DEFAULTS, source, 'Medium')
    assert not n.eligible(n.DEFAULTS, source, 'Low')
    assert n.eligible(dict(n.DEFAULTS, medium_alerts=True), source, 'Medium')
    assert not n.eligible(dict(n.DEFAULTS, desktop_enabled=False), source, 'High')
    assert not n.eligible(dict(n.DEFAULTS, **{source + '_alerts':False}), source, 'High')
    assert not n.eligible(n.DEFAULTS, 'evaluation', 'High')


def test_toast_dedup_privacy_and_sound(monkeypatch):
    monkeypatch.setattr(n, 'IS_WINDOWS', True)
    calls = []
    monkeypatch.setattr(n, '_show_toast', lambda *args: calls.append(args))
    n.save_settings(dict(n.DEFAULTS, sound_alerts=False))
    result = dict(risk_level='High', risk_score=85, subject='PRIVATE SUBJECT', sender='private@example.com', correlation={'fingerprint':'a'*64})
    assert n.notify_investigation(result, 3, 'manual')
    assert not n.notify_investigation(result, 4, 'manual')
    assert len(calls) == 1
    assert 'PRIVATE' not in str(calls) and 'private@example.com' not in str(calls)
    assert '85/100' in calls[0][1] and '#3' in calls[0][1]
    assert calls[0][2] is False
    assert n.notify_investigation(dict(result, correlation={'fingerprint':'b'*64}), 5, 'manual')
    assert n.notify_investigation(dict(result, gmail_key='g1'), 6, 'gmail')
    assert not n.notify_investigation(dict(result, gmail_key='g1'), 6, 'gmail')


def test_repeat_expiration(monkeypatch):
    monkeypatch.setattr(n, 'IS_WINDOWS', True)
    monkeypatch.setattr(n, 'monotonic', lambda: 10)
    result = dict(risk_level='High', risk_score=80)
    assert n.notify_investigation(result, 1, 'manual')
    assert not n.notify_investigation(result, 1, 'manual')
    monkeypatch.setattr(n, 'monotonic', lambda: 10 + n.DEDUP_SECONDS)
    assert n.notify_investigation(result, 1, 'manual')


def test_toast_failure_is_nonfatal_and_retryable(monkeypatch):
    monkeypatch.setattr(n, 'IS_WINDOWS', True)
    def fail(*args):
        raise RuntimeError('simulated desktop failure')
    monkeypatch.setattr(n, '_show_toast', fail)
    result = dict(risk_level='High', risk_score=80)
    assert not n.notify_investigation(result, 1, 'gmail')
    assert not n.RECENT
    monkeypatch.setattr(n, '_show_toast', lambda *args: None)
    assert n.notify_investigation(result, 1, 'gmail')


def test_test_notification_ignores_alert_switches(monkeypatch):
    n.save_settings(dict(n.DEFAULTS, desktop_enabled=False, sound_alerts=False))
    calls = []
    monkeypatch.setattr(n, '_show_toast', lambda *args: calls.append(args))
    n.send_test()
    n.send_test()
    assert len(calls) == 2 and calls[0][2] is False


def test_recommendations_use_evidence_without_scoring_changes():
    record = {'risk_score':75, 'findings':[
        {'category':'Attachment','reason':'dangerous extension','weight':25},
        {'category':'URL','reason':'IP-based URL','weight':20},
        {'category':'Content','reason':'Suspicious phrase: send your otp','weight':25},
        {'category':'QR code','reason':'qr.png: decoded HTTP(S) destination hostname 192.0.2.10','weight':0},
        {'category':'Evidence coverage','reason':'50% (3/6)','weight':0}]}
    actions = ' '.join(recommendations(record))
    for phrase in ('attachments', 'QR destination', 'suspicious links', 'OTPs', 'incomplete checks'):
        assert phrase in actions
    assert record['risk_score'] == 75
    assert 'low risk score does not establish safety' in recommendations({'findings':[]})[0]
    assert 'attachments' not in ' '.join(recommendations({'findings':[{'category':'Attachment','reason':'hash','weight':0}]}))


def test_gmail_alert_after_saved_import_only(monkeypatch):
    from services import gmail_service as gmail
    raw = b'From: test@example.com\nSubject: Test\n\nSynthetic email.'
    saved, calls = set(), []
    def get(session, path, **params):
        if params.get('format') == 'metadata':
            return {'labelIds':['INBOX'], 'sizeEstimate':len(raw)}
        return {'raw':base64.urlsafe_b64encode(raw).decode()}
    def save(result):
        saved.add(result['gmail_key'])
        return 7
    def alert(result, identity, source):
        assert result['gmail_key'] in saved
        calls.append((identity,source))
    monkeypatch.setattr(gmail, 'gmail_get', get)
    monkeypatch.setattr(gmail, 'already_imported', lambda key: key in saved)
    monkeypatch.setattr(gmail, 'analyze_email', lambda *a, **k: dict(risk_level='High',risk_score=90))
    monkeypatch.setattr(gmail, 'save_investigation', save)
    monkeypatch.setattr(n, 'notify_investigation', alert)
    messages = [{'id':'abc123'}]
    assert gmail.process_messages(None,'test@example.com',messages)['imported'] == 1
    assert gmail.process_messages(None,'test@example.com',messages)['duplicates'] == 1
    assert calls == [(7,'gmail')]
    def failed_save(result):
        raise RuntimeError('database failed')
    monkeypatch.setattr(gmail, 'save_investigation', failed_save)
    with pytest.raises(RuntimeError):
        gmail.process_messages(None,'test@example.com',[{'id':'abc124'}])
    assert calls == [(7,'gmail')]


def test_settings_routes_and_csrf(monkeypatch):
    import app as web
    monkeypatch.setitem(web.app.config,'WTF_CSRF_ENABLED',False)
    client = web.app.test_client()
    assert b'Notification settings' in client.get('/settings').data
    assert client.post('/settings',data={'action':'save','gmail_alerts':'yes'}).status_code == 303
    assert n.load_settings() == dict.fromkeys(n.DEFAULTS,False) | {'gmail_alerts':True}
    assert client.post('/settings',data={'action':'save','desktop_enabled':'bad'}).status_code == 400
    assert client.post('/settings',data={'action':'test'}).status_code == 303
    monkeypatch.setitem(web.app.config,'WTF_CSRF_ENABLED',True)
    assert client.post('/settings',data={'action':'save'}).status_code == 400


def test_manual_text_and_eml_notify_after_save(monkeypatch):
    import app as web
    from mysql.connector import Error
    monkeypatch.setitem(web.app.config,'WTF_CSRF_ENABLED',False)
    sample = 'From: test@example.com\nSubject: Synthetic\n\nUrgent! Confirm your password. Send your OTP. Verify your account.'
    events=[]
    def save(result):
        events.append('save')
        return 11
    monkeypatch.setattr(web,'save_investigation',save)
    monkeypatch.setattr(n,'notify_investigation',lambda result,identity,source:events.append((identity,source)))
    client=web.app.test_client()
    assert client.post('/analyze',data={'email':sample}).status_code == 303
    assert client.post('/analyze',data={'email_file':(BytesIO(sample.encode()),'synthetic.eml')}).status_code == 303
    assert events == ['save',(11,'manual'),'save',(11,'manual')]
    def fail(result):
        raise Error('test')
    monkeypatch.setattr(web,'save_investigation',fail)
    assert client.post('/analyze',data={'email':sample}).status_code == 500
    assert len(events)==4


def test_native_adapter_constructs_toast(monkeypatch):
    import sys
    import types
    # Recover the real adapter without bypassing the autouse test guard globally.
    # Use its saved implementation via a separate module instance, leaving existing
    # test settings and caches untouched.
    import importlib.util
    spec = importlib.util.spec_from_file_location('native_adapter_under_test', n.__file__)
    adapter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(adapter)
    adapter.IS_WINDOWS = True
    calls = []
    class Toast:
        def __init__(self):
            self.images = []
        def AddImage(self, image):
            self.images.append(image)
    class ToastDisplayImage:
        @classmethod
        def fromPath(cls, path, altText=None, position=None):
            if not path.is_file():
                raise FileNotFoundError(path)
            return (path, altText, position)
    class ToastAudio:
        def __init__(self, silent=False):
            self.silent = silent
    class InteractableWindowsToaster:
        def __init__(self, name, notifierAUMID):
            self.name = (name, notifierAUMID)
        def show_toast(self, toast):
            calls.append((self.name, toast.text_fields, toast.audio.silent, toast.images, getattr(toast, "launch_action", None)))
    fake = types.ModuleType('windows_toasts')
    fake.Toast, fake.ToastAudio = Toast, ToastAudio
    fake.InteractableWindowsToaster = InteractableWindowsToaster
    fake.ToastImagePosition = types.SimpleNamespace(AppLogo="appLogoOverride")
    fake.ToastDisplayImage = ToastDisplayImage
    monkeypatch.setitem(sys.modules, 'windows_toasts', fake)
    adapter._show_toast('Test', 'Body', False, 'http://127.0.0.1:5000/investigations/42')
    adapter._show_toast('Test', 'Body', True)
    logo = [(adapter.LOGO_FILE, 'PHISHIELD logo', 'appLogoOverride')]
    identity = ('PHISHIELD', 'PHISHIELD.Security')
    assert calls == [(identity,['Test','Body'],True,logo,'http://127.0.0.1:5000/investigations/42'), (identity,['Test','Body'],False,logo,None)]
    monkeypatch.setattr(adapter, 'LOGO_FILE', adapter.LOGO_FILE.with_name('missing.png'))
    adapter._show_toast('Test', 'Body', True)
    assert calls[-1] == (identity,['Test','Body'],False,[],None)
    adapter.IS_WINDOWS = False
    with pytest.raises(adapter.NotificationError):
        adapter._show_toast('Test', 'Body', True)
