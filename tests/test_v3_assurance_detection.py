"""Synthetic, offline tests for V3 milestone 1."""
from email.message import EmailMessage
from io import BytesIO
import base64
import pytest
from services.risk_engine import analyze_email
from services import assurance_service as assurance, gmail_service as gmail, monitor_service as monitor
from analyzers import attachments

# Small harmless QR fixture generated from a reserved documentation IP.
# No online resource or additional qrcode dependency is used during tests.
QR_PNG = 'iVBORw0KGgoAAAANSUhEUgAAAZoAAAGaAQAAAAAefbjOAAADEElEQVR4nO2cTY6zOBCGnxojZWmkPsB3FLjZnKlvAEfpA0TCy5aM3lnY/KR7MWplhqRDeUGA+BG2qNSfyzHx4zb+9XMGHHLIIYcccsih14SstgbGFqxPDZDMrF8PZmbWP2R4Dh0PdZKkCSCZQfw0IIixDQKCJEm30HHDc+g4qKmfqYXuHazT3Ij0JuuGT4N4NZHAIOTDh+fQ46HRGqyPGQ3pIumjwfr/5UkOPSXUfLsTrw2jAcSMAYj0HzzJod8FRUkDQDcF0U1B0ofZ5j1Iyl+h44bn0NHQaGZmLUCqasN6gqxPDdYzl1DjUcNz6GirsU9lx1UVxE9j/JOBeJvrfvI5OXQPRLEL3QRAkIYoLWf527eSpOHJ5+TQPRD1JcOSlCjuQli0wqIydl1cIl4ZqhJR2hRU3zkAi7YoZ920is+Tz8mhe6DFLiiziYWGzZlYJQJwHXECaJUD2A7FceiUazBaTEdcVIlLxCtDO9+xOJVFC8SMhuJKrmcTriNOANXoc2xDhtRkYG5EajDihHXvb7JOs4mYGx09PIcOh3beQ3EmhrjoiNWjqPc8+jwFVK3GLq4AqhFZRUDKxWC41Xh9iO2d33gPNf7Y9RsILhGngUr5FOlSdcTYzgbpok0O7O9ptpqo+BVzcujufASsPsPaSpdhMSfuR7w+xNcXX3JVUw03N8+yyItLxFmgTtJu2XNsZzP7I1kPQGpKSVW9/B1zcui+DFVYlzj5FniWS9xqnAFa/QhpSUXs0xPsV8jxnOUJoF2dpYGhbpobETMa2yuC2cp3xOvS+cnn5ND90GYSrF/iCusB69NFNTn1cfH9GieAys9+KaAMWTA3dO8tQJAVHZHeMjCbr2ucBurK4saaqyJo2d21D0Ksf8zwHHpArAFbwHGTxd7q65a0lXuWp4JK8TWzlT1dtfw2A2nd3fXb5uTQD9r3PV0EGfGKdUPGiKwbu95wP+I8UKmAgLqTawINqalByBAz1j9yeA4dBu3WNYCbxOW65lUrLuXrGmeATP/e52vzfyZzyCGHHHLIIYcA/gGWRZyDwx71jQAAAABJRU5ErkJggg=='


def coverage(result):
    return next(f['reason'] for f in result['findings'] if f['category'] == 'Evidence coverage')


def make_email():
    msg = EmailMessage()
    msg['From'] = 'test@origin.example'
    msg['Subject'] = 'Static file inspection'
    msg.set_content('Synthetic PHISHIELD test. No action required.')
    return msg


def test_missing_auth_reduces_coverage_without_changing_risk():
    raw = 'From: a@example.com\nSubject: Test\n\nHello.'
    missing = analyze_email(raw)
    reported = analyze_email(raw.replace('Subject: Test\n', 'Subject: Test\nAuthentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass\n'))
    assert missing['risk_score'] == reported['risk_score'] == 0
    assert coverage(missing).startswith('40% (2/5')
    assert coverage(reported).startswith('100% (5/5')
    assert all(f['weight'] == 0 for f in missing['findings'] if f['category'] in ('Evidence coverage','Check status'))


def test_attachment_hash_and_double_extension():
    import hashlib
    msg = make_email()
    data = b'%PDF-1.4\nSynthetic marker, not an executable.'
    msg.add_attachment(data, maintype='application', subtype='octet-stream', filename='invoice.pdf.exe')
    result = analyze_email(msg.as_bytes())
    assert result['risk_score'] == 45
    assert any(hashlib.sha256(data).hexdigest() in f['reason'] for f in result['findings'])
    assert any('double extension' in f['reason'] for f in result['findings'])
    assert 'Synthetic marker' not in str(result)


def test_signature_mismatch():
    msg = make_email()
    msg.add_attachment(b'plain text only', maintype='application', subtype='pdf', filename='document.pdf')
    assert any('expected PDF signature' in f['reason'] for f in analyze_email(msg.as_bytes())['findings'])


def test_actual_qr_decoding_and_url_rules():
    msg = make_email()
    msg.add_attachment(base64.b64decode(QR_PNG), maintype='image', subtype='png', filename='qr.png')
    result = analyze_email(msg.as_bytes())
    assert result['risk_score'] == 30
    assert any('decoded HTTP(S) destination hostname 192.0.2.10' in f['reason'] for f in result['findings'])
    assert any('IP-based URL' in f['reason'] for f in result['findings'])
    assert 'secret-test-value' not in str(result)


def test_invalid_image_is_unavailable():
    msg = make_email()
    msg.add_attachment(b'not a png', maintype='image', subtype='png', filename='broken.png')
    result = analyze_email(msg.as_bytes())
    assert any('Embedded raster QR checks: Unavailable' in f['reason'] for f in result['findings'])


def test_image_pixel_limit():
    from PIL import Image
    out = BytesIO()
    Image.new('1', (2001, 2000)).save(out, format='PNG')
    assert attachments.decode_qr(out.getvalue()) == ('unavailable','')


def test_duplicate_attachment_rule_is_scored_once():
    msg = make_email()
    for i in range(3):
        msg.add_attachment(b'test', maintype='application', subtype='octet-stream', filename=f'{i}.pdf.exe')
    assert analyze_email(msg.as_bytes())['risk_score'] == 45


def test_attachment_limit_marks_incomplete(monkeypatch):
    monkeypatch.setattr(attachments, 'MAX_ATTACHMENTS', 1)
    msg = make_email()
    for i in range(2):
        msg.add_attachment(b'test', maintype='application', subtype='octet-stream', filename=f'{i}.txt')
    assert any('Static attachment checks: Unavailable' in f['reason'] for f in analyze_email(msg.as_bytes())['findings'])


def fake_mailbox(monkeypatch):
    account = 'test@example.com'
    stored = {gmail.message_key(account, 'saved')}
    calls = []
    def api(session, path, **params):
        calls.append((path,params))
        if path == '/profile': return {'emailAddress': account}
        if path == '/messages':
            assert params['q'] == 'newer_than:7d' and params['labelIds'] == 'INBOX'
            return {'messages': [{'id': id} for id in ('saved','missing','big','gone')], 'nextPageToken':'next'}
        if path.endswith('gone'): raise gmail.GmailNotFound('gone')
        return {'labelIds':['INBOX'], 'sizeEstimate': gmail.MAX_BYTES + 1 if path.endswith('big') else 100}
    def fetch(query, params):
        assert all(key not in query for key in params)
        return [{'message_key': key} for key in params if key in stored]
    monkeypatch.setattr(gmail, 'gmail_get', api)
    monkeypatch.setattr(assurance, 'fetch_all', fetch)
    return account, stored, calls


def test_assurance_detects_gap_and_bounded_scope(monkeypatch):
    _, _, calls = fake_mailbox(monkeypatch)
    report = assurance.reconcile(None)
    assert (report['observed'],report['analyzed'],report['unaccounted'],report['oversized'],report['unavailable']) == (4,1,1,1,1)
    assert report['coverage'] == 25 and report['truncated']
    assert all(path != '/history' for path,_ in calls)


def test_assurance_recovery_only_missing(monkeypatch):
    account, stored, _ = fake_mailbox(monkeypatch)
    def process(session, actual_account, messages, inbox_only=False):
        assert actual_account == account and inbox_only
        assert messages == [{'id':'missing'}]
        stored.add(gmail.message_key(account,'missing'))
        return dict(imported=1,duplicates=0,skipped=0,high=0)
    monkeypatch.setattr(gmail,'process_messages',process)
    result = assurance.reconcile(None,recover=True)
    assert result['analyzed'] == 2 and result['unaccounted'] == 0 and result['coverage'] == 50


def test_empty_sample_has_no_percentage(monkeypatch):
    monkeypatch.setattr(gmail,'gmail_get',lambda session,path,**params: {'emailAddress':'test@example.com'} if path == '/profile' else {})
    assert assurance.reconcile(None)['coverage'] is None


def test_assurance_refuses_active_monitor(monkeypatch):
    monkeypatch.setattr(monitor, 'STATE', {'busy':False,'active':True})
    with pytest.raises(gmail.MailboxError, match='Pause'):
        monitor.assurance_check()


def test_assurance_post_requires_csrf(monkeypatch):
    import app as web
    monkeypatch.setitem(web.app.config, 'WTF_CSRF_ENABLED', True)
    assert web.app.test_client().post('/assurance', data={'action':'recover'}).status_code == 400


def test_assurance_page_with_mocked_result(monkeypatch):
    import app as web
    monkeypatch.setitem(web.app.config, 'WTF_CSRF_ENABLED', False)
    monkeypatch.setattr(gmail, 'connected', lambda: True)
    monkeypatch.setattr(monitor, 'STATE', {'busy':False,'active':False})
    monkeypatch.setattr(monitor, 'assurance_check', lambda recover: dict(observed=2,analyzed=1,unaccounted=1,oversized=0,unavailable=0,coverage=50,truncated=False,recovery=None))
    client = web.app.test_client()
    assert client.get('/assurance').status_code == 200
    response = client.post('/assurance',data={'action':'check'})
    assert response.status_code == 200 and b'Retry up to 10' in response.data
