from io import BytesIO
from urllib.parse import urlparse

import pytest
import app as web

SAMPLE_EMAIL = '''From: support@example.com
Reply-To: contact@example.org
Subject: Urgent

Please contact support.
'''

SAMPLE_RECORD = {
    'id': 1, 'sender': 'support@example.com', 'subject': 'Urgent',
    'risk_score': 30, 'risk_level': 'Medium', 'status': 'Pending',
    'notes': '', 'created_at': '2026-12-09 09:00:00',
    'findings': [{'category': 'Sender', 'reason': 'Sender mismatch', 'weight': 20},
                 {'category': 'Content', 'reason': 'Urgent', 'weight': 10}]
}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(web.app.config, 'TESTING', True)
    monkeypatch.setitem(web.app.config, 'WTF_CSRF_ENABLED', False)
    monkeypatch.setattr(web, 'save_investigation', lambda result: 1)
    monkeypatch.setattr(web, 'get_investigation', lambda i: SAMPLE_RECORD if i == 1 else None)
    monkeypatch.setattr(web, 'list_investigations', lambda *args: ([SAMPLE_RECORD], False))
    monkeypatch.setattr(web, 'update_investigation', lambda i, status, notes: i == 1)
    return web.app.test_client()


def test_homepage(client):
    response = client.get('/')
    assert response.status_code == 200
    assert b'PHISHIELD' in response.data


def test_email_submission(client):
    response = client.post('/analyze', data={'email': SAMPLE_EMAIL})
    assert response.status_code == 303
    assert urlparse(response.location).path == '/investigations/1'
    assert b'Medium Risk' in client.get(response.location).data


def test_empty_email(client):
    assert client.post('/analyze', data={'email': ''}).status_code == 400


def test_eml_upload(client):
    response = client.post('/analyze', data={'email_file': (BytesIO(SAMPLE_EMAIL.encode()), 'test.eml')},
                           content_type='multipart/form-data')
    assert response.status_code == 303
    assert urlparse(response.location).path == '/investigations/1'


def test_invalid_file(client):
    response = client.post('/analyze', data={'email_file': (BytesIO(b'Test'), 'test.txt')},
                           content_type='multipart/form-data')
    assert response.status_code == 400


def test_csrf_protection(client, monkeypatch):
    monkeypatch.setitem(web.app.config, 'WTF_CSRF_ENABLED', True)
    assert client.post('/analyze', data={'email': SAMPLE_EMAIL}).status_code == 400
    assert client.post('/investigations/1/review', data={'status': 'Resolved'}).status_code == 400


def test_history(client):
    response = client.get('/investigations')
    assert response.status_code == 200
    assert b'Investigation history' in response.data
    assert b'support@example.com' in response.data


def test_history_filters(client, monkeypatch):
    def filtered(search, risk, status, page):
        assert (search, risk, status, page) == ('urgent', 'Medium', 'Pending', 2)
        return [], False
    monkeypatch.setattr(web, 'list_investigations', filtered)
    response = client.get('/investigations?q=urgent&risk=Medium&status=Pending&page=2')
    assert response.status_code == 200
    assert b'No investigations match' in response.data


def test_invalid_filter(client):
    assert client.get('/investigations?risk=Unknown').status_code == 400


def test_missing_investigation(client):
    assert client.get('/investigations/999').status_code == 404


def test_review_update(client, monkeypatch):
    calls = []
    def update(i, status, notes):
        calls.append((i, status, notes))
        return True
    monkeypatch.setattr(web, 'update_investigation', update)
    response = client.post('/investigations/1/review', data={'status': 'In Review', 'notes': 'Checked sender.'})
    assert response.status_code == 303
    assert calls == [(1, 'In Review', 'Checked sender.')]
    assert urlparse(response.location).path == '/investigations/1'


def test_invalid_review(client):
    assert client.post('/investigations/1/review', data={'status': 'Invalid'}).status_code == 400
    assert client.post('/investigations/1/review', data={'status': 'Pending', 'notes': 'a' * 2001}).status_code == 400


def test_missing_review(client):
    assert client.post('/investigations/999/review', data={'status': 'Resolved'}).status_code == 404


def test_escaped_evidence(client, monkeypatch):
    record = dict(SAMPLE_RECORD, notes='<script>alert(1)</script>',
                  findings=[{'category': 'Content', 'reason': '<script>alert(1)</script>', 'weight': 10}])
    monkeypatch.setattr(web, 'get_investigation', lambda i: record)
    response = client.get('/investigations/1')
    assert response.status_code == 200
    assert b'<script>alert(1)</script>' not in response.data
    assert b'&lt;script&gt;' in response.data
