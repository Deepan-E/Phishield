from services.risk_engine import analyze_email
from services import threat_intelligence as ti
from services.email_parser import parse_email


def email(body, sender='colleague@example.com', extra=''):
    return f'From: {sender}\nSubject: Meeting\n{extra}\n{body}'


def test_lookalike():
    result = analyze_email(email('Hello', 'support@paypa1.com'))
    assert any('resembles paypal.com' in f['reason'] for f in result['findings'])


def test_known_domain():
    assert analyze_email(email('Hello', 'support@paypal.com'))['risk_score'] == 0


def test_html_mismatch():
    result = analyze_email(email('<a href="https://evil.example/login">https://paypal.com</a>', extra='Content-Type: text/html\n'))
    assert result['risk_score'] == 35
    assert any('differs from actual host' in f['reason'] for f in result['findings'])


def test_no_auth_is_not_failure():
    result = analyze_email(email('Hello'))
    assert result['risk_score'] == 0
    assert sum('result unavailable' in f['reason'] for f in result['findings']) == 3


def test_duplicate_auth_headers():
    result = analyze_email(email('Hello', extra='Authentication-Results: mx.example; spf=fail\nAuthentication-Results: mx.example; dkim=fail\n'))
    assert result['risk_score'] == 30


def test_offline_no_request(monkeypatch):
    monkeypatch.setattr(ti, 'get_api_key', lambda: (_ for _ in ()).throw(AssertionError('offline must not load key')))
    assert analyze_email(email('https://google.com'))['risk_score'] == 0


def test_online_mock(monkeypatch):
    monkeypatch.setattr(ti, 'get_api_key', lambda: 'fake-key')
    monkeypatch.setattr(ti, 'CALLS', ti.deque())
    def lookup(host, key):
        assert host == 'google.com'
        assert key == 'fake-key'
        return {'data': {'attributes': {'last_analysis_stats': {'malicious': 2, 'suspicious': 1}}}}
    monkeypatch.setattr(ti, 'lookup_domain', lookup)
    result = analyze_email(email('https://google.com/path?token=secret'), online=True)
    assert result['risk_score'] == 40
    assert all('token=secret' not in f['reason'] for f in result['findings'])


def test_online_missing_key(monkeypatch):
    monkeypatch.setattr(ti, 'get_api_key', lambda: '')
    result = analyze_email(email('https://google.com'), online=True)
    assert result['risk_score'] == 0
    assert any('key not configured' in f['reason'] for f in result['findings'])


def test_online_failure(monkeypatch):
    monkeypatch.setattr(ti, 'get_api_key', lambda: 'fake')
    monkeypatch.setattr(ti, 'CALLS', ti.deque())
    def fail(*args):
        raise OSError('offline')
    monkeypatch.setattr(ti, 'lookup_domain', fail)
    assert any('unavailable' in f['reason'] and f['category'] == 'Threat intelligence' for f in analyze_email(email('https://google.com'), online=True)['findings'])


def test_no_reserved_host():
    for host in ('example.com', 'a.example.org', '192.0.2.10', 'server.local', 'localhost'):
        assert not ti.eligible_host(host)


def test_repeated_url_rule():
    assert analyze_email(email('http://192.0.2.10/a http://192.0.2.10/b'))['risk_score'] == 30


def test_bytes_upload():
    assert parse_email(email('Hello').encode())['body'].strip() == 'Hello'


def test_rate_limit(monkeypatch):
    monkeypatch.setattr(ti, 'get_api_key', lambda: 'fake')
    monkeypatch.setattr(ti, 'CALLS', ti.deque([ti.monotonic()] * 4))
    monkeypatch.setattr(ti, 'lookup_domain', lambda *args: (_ for _ in ()).throw(AssertionError('must not request')))
    assert any('rate limit reached' in f['reason'] for f in analyze_email(email('https://google.com'), online=True)['findings'])


def test_html_reputation_uses_actual_target(monkeypatch):
    monkeypatch.setattr(ti, 'get_api_key', lambda: 'fake')
    monkeypatch.setattr(ti, 'CALLS', ti.deque())
    def lookup(host, key):
        assert host == 'microsoft.com'
        return {'data': {'attributes': {'last_analysis_stats': {'malicious': 0, 'suspicious': 0}}}}
    monkeypatch.setattr(ti, 'lookup_domain', lookup)
    result = analyze_email(email('<a href="https://microsoft.com">https://paypal.com</a>', extra='Content-Type: text/html\n'), online=True)
    assert result['risk_score'] == 35
