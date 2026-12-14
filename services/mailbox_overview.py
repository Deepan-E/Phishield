"""Persistent account-verifiable Gmail imports and recorded response activity."""
from datetime import date, datetime, time, timedelta
from db import fetch_all
from services.gmail_service import message_key
from services.response_service import valid_message_id

PERIODS = {'all': 'All time', 'today': 'Today', '7': 'Last 7 days', '30': 'Last 30 days'}


def period_start(period, today=None):
    today = today or date.today()
    days = {'today': 1, '7': 7, '30': 30}.get(period)
    return datetime.combine(today - timedelta(days=days - 1), time.min) if days else None


def overview(account, period='all'):
    if not account:
        return None
    start = period_start(period)
    # Group once per message. The full message ID is only available for imports
    # tracked since V3.2. Verify its account-scoped hash before counting anything.
    rows = fetch_all('''SELECT e.message_key, e.message_id, i.risk_score,
        CASE WHEN (%s IS NULL OR g.imported_at >= %s) THEN 1 ELSE 0 END AS in_period,
        SUM(CASE WHEN e.action = 'archive' AND e.outcome = 'succeeded'
            AND (%s IS NULL OR e.created_at >= %s) THEN 1 ELSE 0 END) AS archive_ok,
        SUM(CASE WHEN e.action = 'archive' AND e.outcome = 'failed'
            AND (%s IS NULL OR e.created_at >= %s) THEN 1 ELSE 0 END) AS archive_failed,
        SUM(CASE WHEN e.action = 'restore' AND e.outcome = 'succeeded'
            AND (%s IS NULL OR e.created_at >= %s) THEN 1 ELSE 0 END) AS restore_ok
        FROM gmail_response_events e
        JOIN gmail_imports g ON g.message_key = e.message_key
        JOIN investigations i ON i.id = g.investigation_id
        GROUP BY e.message_key, e.message_id, i.risk_score, g.imported_at''', (start,) * 8)
    result = dict(analyzed=0, high=0, archived=0, restored=0, archive_ok=0, archive_failed=0,
                  archive_rate=None)
    for row in rows:
        mid = row['message_id']
        if not valid_message_id(mid) or message_key(account, mid) != row['message_key']:
            continue
        if row['in_period']:
            result['analyzed'] += 1
            result['high'] += int(row['risk_score'] >= 70)
        ok, failed = int(row['archive_ok']), int(row['archive_failed'])
        result['archived'] += int(ok > 0)
        result['restored'] += int(row['restore_ok'] > 0)
        result['archive_ok'] += ok
        result['archive_failed'] += failed
    attempts = result['archive_ok'] + result['archive_failed']
    if attempts:
        result['archive_rate'] = round(100 * result['archive_ok'] / attempts, 1)
    return result
