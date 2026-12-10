from collections import Counter

import pytest

import app as web
from services import feedback_service as feedback
from services.hunt_indicators import normalize_indicator
from services.risk_engine import analyze_email


@pytest.mark.parametrize(('verdict', 'score', 'expected'), [
    ('phishing', 30, 'Threat Detected'),
    ('phishing', 29, 'Threat Missed'),
    ('legitimate', 30, 'False Alarm'),
    ('legitimate', 29, 'Correctly Cleared'),
    ('uncertain', 100, 'Unable to determine'),
])
def test_outcomes(verdict, score, expected):
    assert feedback.outcome(verdict, score) == expected


def test_rule_contributions_count_each_case_once():
    def row(case, verdict, host):
        return dict(investigation_id=case, verdict=verdict, category='URL',
                    reason=f'Unencrypted URL on {host}', weight=10)
    rows = [row(1, 'legitimate', 'one.test'), row(1, 'legitimate', 'two.test'),
            row(2, 'phishing', 'three.test')]
    assert feedback.count_rule_contributions(rows) == [
        ('Unencrypted URL', Counter({'False Alarm': 1, 'Threat Detected': 1}))
    ]


def test_hunt_indicators_include_shared_and_ip_hosts():
    result = analyze_email('From: Mail <User@Gmail.com>\nReply-To: Reply <test@Outlook.com>\n'
                           'Subject: Meeting\n\nhttps://github.com/path https://[2001:db8::1]/')
    assert set(result['hunt_indicators']) == {
        ('sender_address', 'User@gmail.com'), ('sender_domain', 'gmail.com'),
        ('reply_domain', 'outlook.com'), ('link_host', 'github.com'),
        ('link_host', '2001:db8::1'),
    }
    assert not result['correlation']['indicators']


@pytest.mark.parametrize(('kind', 'value', 'expected'), [
    ('sender_address', 'User@MÜNCHEN.example.', 'User@xn--mnchen-3ya.example'),
    ('link_host', '2001:0DB8:0:0::1', '2001:db8::1'),
    ('attachment_hash', 'A' * 64, 'a' * 64),
    ('attachment_hash', 'z' * 64, ''),
    ('link_host', 'https://example.com/path', ''),
    ('unknown', 'example.com', ''),
])
def test_normalize_indicator(kind, value, expected):
    assert normalize_indicator(kind, value) == expected


def test_verdict_and_hunt_validation_with_csrf(monkeypatch):
    monkeypatch.setitem(web.app.config, 'WTF_CSRF_ENABLED', True)
    client = web.app.test_client()
    assert client.post('/investigations/1/verdict', data={'verdict': 'phishing'}).status_code == 400
    assert client.post('/hunt', data={'kind': 'link_host', 'value': 'example.com'}).status_code == 400
    assert client.post('/investigations/1/reopen').status_code == 400
    assert client.get('/hunt').status_code == 200

    monkeypatch.setitem(web.app.config, 'WTF_CSRF_ENABLED', False)
    assert client.post('/investigations/1/verdict', data={'verdict': 'unknown'}).status_code == 400
    assert client.post('/hunt', data={'kind': 'attachment_hash', 'value': 'invalid'}).status_code == 400
    assert client.get('/feedback?page=0').status_code == 400
