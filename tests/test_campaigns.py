"""Offline regression tests; the SQL is also exercised with a SQLite fixture."""
import sqlite3
from services.correlation_indicators import extract_profile, normalize_domain
from services.email_parser import parse_email
from services.risk_engine import analyze_email
from services import campaign_service as campaigns
from services import investigation_service as investigations


def sample(subject='Urgent account notice', host='portal-check.example'):
    return f'From: alerts@account-notice.example\nSubject: {subject}\n\nVerify your account. Confirm your password. https://{host}/login?token=private'


def test_profile_only_domains_and_hash():
    raw = sample()
    profile = extract_profile(raw, parse_email(raw))
    assert len(profile['fingerprint']) == 64
    assert profile['indicators'] == [('origin_domain', 'account-notice.example'), ('link_host', 'portal-check.example')]
    assert 'private' not in str(profile)
    assert '/login' not in str(profile)


def test_fingerprint_duplicate_and_different():
    raw = sample()
    first = extract_profile(raw, parse_email(raw))['fingerprint']
    duplicate = raw.replace('\n', '\r\n').encode()
    assert extract_profile(duplicate, parse_email(duplicate))['fingerprint'] == first
    other = sample('Another notice')
    assert extract_profile(other, parse_email(other))['fingerprint'] != first


def test_common_and_invalid_domains_excluded():
    for domain in ('gmail.com', 'www.google.com', 'bit.ly', '192.0.2.1', 'invalid host', 'a.local'):
        assert normalize_domain(domain) == ''
    assert normalize_domain('PORTAL-CHECK.example.') == 'portal-check.example'


def test_html_uses_actual_target():
    raw = 'From: a@origin.example\nContent-Type: text/html\n\n<a href="https://actual.example/path">https://display.example</a>'
    assert ('link_host', 'actual.example') in extract_profile(raw, parse_email(raw))['indicators']
    assert ('link_host', 'display.example') not in extract_profile(raw, parse_email(raw))['indicators']


def test_risk_score_unchanged():
    result = analyze_email(sample())
    assert result['risk_score'] == 45
    assert result['risk_level'] == 'Medium'
    assert result['correlation']['indicators']


def test_profiles_saved_in_transaction(monkeypatch):
    from contextlib import contextmanager
    calls = []
    class Cursor:
        lastrowid = 17
        def execute(self, query, params):
            calls.append((query, params))
        def executemany(self, query, params):
            calls.append((query, params))
    @contextmanager
    def transaction():
        yield Cursor()
    monkeypatch.setattr(investigations, 'transaction', transaction)
    result = analyze_email(sample())
    assert investigations.save_investigation(result) == 17
    assert calls[2][1] == (17, result['correlation']['fingerprint'])
    assert calls[3][1] == [(17, k, v) for k, v in result['correlation']['indicators']]
    assert all('portal-check.example' not in query for query, _ in calls)


def test_grouping_sql_and_duplicate_prevention(monkeypatch):
    # SQLite fixture exercises the real JOIN/GROUP BY/HAVING logic. Only the
    # MySQL-specific interval expression and placeholders are translated.
    with sqlite3.connect(':memory:') as conn:
        conn.row_factory = sqlite3.Row
        conn.executescript('''
            CREATE TABLE investigations (id INTEGER PRIMARY KEY, sender TEXT,
                subject TEXT, risk_score INTEGER, risk_level TEXT, status TEXT, created_at TEXT);
            CREATE TABLE correlation_profiles (investigation_id INTEGER PRIMARY KEY, fingerprint TEXT);
            CREATE TABLE investigation_indicators (investigation_id INTEGER, indicator_type TEXT, indicator_value TEXT,
                PRIMARY KEY(investigation_id, indicator_type, indicator_value));
        ''')
        def add(i, fingerprint, origin='account-notice.example', link='portal-check.example', score=45, old=False):
            conn.execute('INSERT INTO investigations VALUES (?,?,?,?,?,?,datetime("now",?))',
                         (i, 'a@example.com', 'notice', score, 'Medium', 'Pending', '-40 days' if old else '-1 day'))
            conn.execute('INSERT INTO correlation_profiles VALUES (?,?)', (i, fingerprint))
            conn.executemany('INSERT INTO investigation_indicators VALUES (?,?,?)', [(i,'origin_domain',origin),(i,'link_host',link)])
        def fetch(query, params=()):
            query = query.replace('CURRENT_TIMESTAMP - INTERVAL 30 DAY', "datetime('now','-30 days')").replace('%s', '?')
            return [dict(row) for row in conn.execute(query, params)]
        monkeypatch.setattr(campaigns, 'fetch_all', fetch)
        add(1, 'same')
        add(2, 'same')
        add(3, 'low', score=10)
        add(4, 'old', old=True)
        add(5, 'other', link='unrelated.example')
        add(6, 'single', origin='portal-check.example')  # same origin/link not two signals
        assert campaigns.list_campaigns() == []
        add(7, 'distinct')
        groups = campaigns.list_campaigns()
        assert len(groups) == 1
        assert groups[0]['distinct_emails'] == 2
        assert groups[0]['investigation_count'] == 3
        members, truncated = campaigns.get_campaign_members('account-notice.example', 'portal-check.example')
        assert {m['id'] for m in members} == {1,2,7}
        assert not truncated


def test_campaign_routes(monkeypatch):
    import app as web
    monkeypatch.setattr(web, 'list_campaigns', lambda: [dict(origin_domain='origin.example', link_host='target.example', distinct_emails=2, investigation_count=2, last_seen='2026-12-09')])
    monkeypatch.setattr(web, 'get_campaign_members', lambda a,b: ([], False))
    client = web.app.test_client()
    page = client.get('/campaigns')
    assert page.status_code == 200
    assert b'Threat campaigns' in page.data and b'origin.example' in page.data
    assert client.get('/campaigns/members?origin=origin.example&link=target.example').status_code == 200
    assert client.get('/campaigns/members?origin=bad&link=target.example').status_code == 400
