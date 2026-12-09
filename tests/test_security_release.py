"""Final regression tests: no live database or network calls."""
import re
from io import BytesIO

import pytest
from mysql.connector import Error

import app as web
import db


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setitem(web.app.config, 'TESTING', True)
    monkeypatch.setitem(web.app.config, 'WTF_CSRF_ENABLED', False)
    return web.app.test_client()


def test_security_headers(client):
    response = client.get('/')
    assert response.status_code == 200
    assert response.headers['X-Content-Type-Options'] == 'nosniff'
    assert response.headers['X-Frame-Options'] == 'DENY'
    assert response.headers['Cache-Control'] == 'no-store'
    assert "default-src 'self'" in response.headers['Content-Security-Policy']
    assert "frame-ancestors 'none'" in response.headers['Content-Security-Policy']


def test_oversized_request(client):
    response = client.post('/analyze', data={'email': 'a' * (3 * 1024 * 1024 + 1)})
    assert response.status_code == 413
    assert response.headers['Cache-Control'] == 'no-store'


def test_oversized_eml(client):
    response = client.post('/analyze', data={'email_file': (BytesIO(b'x' * (2 * 1024 * 1024 + 1)), 'test.eml')})
    assert response.status_code == 400
    assert b'2 MiB' in response.data


def test_dual_input_rejected(client):
    response = client.post('/analyze', data={'email': 'Text', 'email_file': (BytesIO(b'Test'), 'test.eml')})
    assert response.status_code == 400
    assert b'not both' in response.data


def test_long_text_rejected(client):
    assert client.post('/analyze', data={'email': 'a' * 16001}).status_code == 400


def test_valid_csrf_token(client, monkeypatch):
    monkeypatch.setitem(web.app.config, 'WTF_CSRF_ENABLED', True)
    monkeypatch.setattr(web, 'save_investigation', lambda result: 7)
    page = client.get('/').get_data(as_text=True)
    token = re.search(r'name="csrf_token"\s+value="([^"]+)"', page).group(1)
    response = client.post('/analyze', data={'email': 'From: sender@example.com\nSubject: Test\n\nHello.', 'csrf_token': token})
    assert response.status_code == 303
    assert response.location.endswith('/investigations/7')


def test_database_error_is_generic(client, monkeypatch):
    def fail(result):
        raise Error('internal test detail')
    monkeypatch.setattr(web, 'save_investigation', fail)
    response = client.post('/analyze', data={'email': 'From: sender@example.com\nSubject: Test\n\nHello.'})
    assert response.status_code == 500
    assert b'Unable to complete database operation' in response.data
    assert b'internal test detail' not in response.data


def test_transaction_rolls_back_and_closes(monkeypatch):
    calls = []
    class Cursor:
        def close(self):
            calls.append('cursor_close')
    class Connection:
        def cursor(self, **kwargs):
            return Cursor()
        def commit(self):
            calls.append('commit')
        def rollback(self):
            calls.append('rollback')
        def close(self):
            calls.append('connection_close')
    monkeypatch.setattr(db, 'get_connection', Connection)
    with pytest.raises(ValueError):
        with db.transaction():
            raise ValueError('synthetic transaction failure')
    assert calls == ['rollback', 'cursor_close', 'connection_close']
