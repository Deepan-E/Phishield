from contextlib import contextmanager
from datetime import date

from services import dashboard_service as dashboard
from services.report_generator import generate_report, safe_text


SAMPLE_RECORD = {
    'id': 7, 'sender': 'sender@example.com', 'subject': 'Account notice',
    'risk_score': 60, 'risk_level': 'Medium', 'status': 'In Review',
    'notes': 'Checked sender.', 'created_at': '2026-12-09 09:00:00',
    'findings': [{'category': 'Sender', 'reason': 'Sender domain resembles a known brand', 'weight': 25},
                 {'category': 'URL', 'reason': 'Visible link host differs from actual host', 'weight': 35},
                 {'category': 'Authentication', 'reason': 'SPF result unavailable', 'weight': 0}]
}


def mock_dashboard(monkeypatch, empty=False):
    today = date(2026, 12, 9)
    summary = dict(total=0 if empty else 1, high=0, medium=0 if empty else 1, low=0,
                   pending=0, in_review=0 if empty else 1, resolved=0,
                   average=0 if empty else 60, today=today)
    batches = [[], [], []] if empty else [
        [{'day': today, 'total': 1}], [{'category': 'Sender', 'total': 1}], [SAMPLE_RECORD]]
    queries = []

    class Cursor:
        def execute(self, query, params=()):
            queries.append((query, params))
        def fetchone(self):
            return summary.copy()
        def fetchall(self):
            return batches.pop(0)

    @contextmanager
    def fake_transaction():
        yield Cursor()

    monkeypatch.setattr(dashboard, 'transaction', fake_transaction)
    return queries


def test_dashboard_counts_and_dates(monkeypatch):
    queries = mock_dashboard(monkeypatch)
    result = dashboard.get_dashboard()
    assert result['summary']['total'] == 1
    assert result['summary']['average'] == 60
    assert len(result['activity']) == 7
    assert [row['total'] for row in result['activity']] == [0, 0, 0, 0, 0, 0, 1]
    assert queries[1][0].count('%s') == 2
    assert queries[1][1] == (date(2026, 12, 3), date(2026, 12, 10))
    assert 'weight > 0' in queries[2][0]
    assert result['recent'][0]['id'] == 7


def test_empty_dashboard(monkeypatch):
    mock_dashboard(monkeypatch, empty=True)
    data = dashboard.get_dashboard()
    assert data['summary']['total'] == 0
    assert data['summary']['average'] is None
    assert data['category_max'] == 1
    assert not data['categories']
    assert not any(item['total'] for item in data['activity'])


def test_pdf_generation():
    report = generate_report(SAMPLE_RECORD)
    assert report.read(5) == b'%PDF-'


def test_report_escapes_markup():
    assert '&lt;link' in safe_text('<link href="https://example.com">')
    assert '&amp;' in safe_text('a & b')
    assert '\\u' in safe_text('日本語')


def test_long_report():
    record = dict(SAMPLE_RECORD, subject='Long' * 4000,
                  notes='Observation. ' * 150,
                  findings=[{'category': 'URL', 'reason': 'https://example.com/' + 'a'*12000, 'weight': 10}])
    assert generate_report(record).read(5) == b'%PDF-'


def test_dashboard_route(monkeypatch):
    import app as web
    mock_dashboard(monkeypatch)
    monkeypatch.setattr(web, 'get_dashboard', dashboard.get_dashboard)
    response = web.app.test_client().get('/dashboard')
    assert response.status_code == 200
    assert b'Security overview' in response.data
    assert b'Risk distribution' in response.data
    assert b'Account notice' in response.data


def test_report_route(monkeypatch):
    import app as web
    monkeypatch.setattr(web, 'get_investigation', lambda i: SAMPLE_RECORD if i == 7 else None)
    client = web.app.test_client()
    response = client.get('/investigations/7/report')
    assert response.status_code == 200
    assert response.mimetype == 'application/pdf'
    assert 'PHISHIELD-investigation-7.pdf' in response.headers['Content-Disposition']
    assert response.data.startswith(b'%PDF-')
    assert client.get('/investigations/999/report').status_code == 404
