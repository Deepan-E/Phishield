from base64 import urlsafe_b64encode
from email.message import EmailMessage

import pytest
from mysql.connector import IntegrityError, errorcode

from analyzers.content import analyze_content
from services import gmail_service as gmail
from services.risk_engine import analyze_email


def test_html_ignores_hidden_terms_and_extracts_visible_bare_links():
    message = EmailMessage()
    message['From'] = 'analyst@example.com'
    message.set_content('A neutral message.')
    message.add_alternative('''
        <head><title>claim your prize</title></head>
        <script>send your otp</script><style>urgent</style><template>immediate action</template>
        <a href="https://one.example.net">https://display.example.net</a>
        <p>http://two.example.net/report</p>
    ''', subtype='html')
    result = analyze_email(message.as_bytes())
    assert not any(f['category'] == 'Content' for f in result['findings'])
    assert ('link_host', 'two.example.net') in result['hunt_indicators']
    assert ('link_host', 'display.example.net') not in result['hunt_indicators']
    assert any('differs from actual host' in f['reason'] for f in result['findings'])


def test_hidden_html_only_text_cannot_trigger_content_rule():
    result = analyze_email('From: analyst@example.com\nContent-Type: text/html\n\n'
                           '<script>urgent</script><style>send your otp</style><p>Meeting tomorrow</p>')
    assert not any(f['category'] == 'Content' for f in result['findings'])


def test_phrase_matching_uses_boundaries_and_normalized_whitespace():
    findings = analyze_content({'subject': 'Nonurgent overview', 'body': 'Please verify\n your   account.'})
    assert [f['reason'] for f in findings] == ['Suspicious phrase: verify your account']


@pytest.mark.parametrize('duplicate_confirmed', [True, False])
def test_gmail_import_race_only_suppresses_confirmed_duplicate(monkeypatch, duplicate_confirmed):
    imported = iter([False, duplicate_confirmed])
    monkeypatch.setattr(gmail, 'already_imported', lambda key: next(imported))
    monkeypatch.setattr(gmail, 'gmail_get', lambda session, path, **params: {
        'sizeEstimate': 30, 'raw': urlsafe_b64encode(b'From: sender@example.com\n\nHello').decode()
    })

    def save(result):
        raise IntegrityError('duplicate key', errno=errorcode.ER_DUP_ENTRY)

    monkeypatch.setattr(gmail, 'save_investigation', save)
    if duplicate_confirmed:
        assert gmail.process_messages(None, 'owner@example.com', [{'id': '123'}]) == {
            'imported': 0, 'duplicates': 1, 'skipped': 0, 'high': 0,
        }
    else:
        with pytest.raises(IntegrityError):
            gmail.process_messages(None, 'owner@example.com', [{'id': '123'}])


def test_invalid_form_retains_pasted_email_and_reputation_option(monkeypatch):
    from io import BytesIO

    import app as web

    monkeypatch.setitem(web.app.config, 'WTF_CSRF_ENABLED', False)
    result = web.app.test_client().post('/analyze', data={
        'email': 'Subject: Keep this draft\n\nDraft with <markup>',
        'online': 'yes',
        'email_file': (BytesIO(b'Subject: File draft\n\nTest'), 'sample.eml'),
    })
    assert result.status_code == 400
    assert b'Draft with &lt;markup&gt;' in result.data
    assert b'checked' in result.data
    assert b'data-mode="paste"' in result.data
