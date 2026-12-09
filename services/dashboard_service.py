"""Read-only summaries of saved investigations."""
from datetime import timedelta
from db import transaction


def get_dashboard():
    with transaction() as cursor:
        cursor.execute('''SELECT COUNT(*) AS total,
            COALESCE(SUM(risk_level = 'High'), 0) AS high,
            COALESCE(SUM(risk_level = 'Medium'), 0) AS medium,
            COALESCE(SUM(risk_level = 'Low'), 0) AS low,
            COALESCE(SUM(status = 'Pending'), 0) AS pending,
            COALESCE(SUM(status = 'In Review'), 0) AS in_review,
            COALESCE(SUM(status = 'Resolved'), 0) AS resolved,
            COALESCE(AVG(risk_score), 0) AS average,
            CURRENT_DATE() AS today
            FROM investigations''')
        summary = cursor.fetchone()
        today = summary.pop('today')
        start = today - timedelta(days=6)
        cursor.execute('''SELECT DATE(created_at) AS day, COUNT(*) AS total
            FROM investigations
            WHERE created_at >= %s AND created_at < %s
            GROUP BY DATE(created_at) ORDER BY day''',
            (start, today + timedelta(days=1)))
        by_day = {row['day']: int(row['total']) for row in cursor.fetchall()}
        cursor.execute('''SELECT category, COUNT(*) AS total FROM findings
            WHERE weight > 0 GROUP BY category ORDER BY total DESC, category ASC''')
        categories = cursor.fetchall()
        cursor.execute('''SELECT id, sender, subject, risk_score, risk_level, status, created_at
            FROM investigations ORDER BY id DESC LIMIT 5''')
        recent = cursor.fetchall()
    activity = [{'label': (start + timedelta(days=i)).strftime('%d %b'),
                 'total': by_day.get(start + timedelta(days=i), 0)} for i in range(7)]
    for key in ('total', 'high', 'medium', 'low', 'pending', 'in_review', 'resolved'):
        summary[key] = int(summary[key])
    summary['average'] = round(float(summary['average']), 1) if summary['total'] else None
    for row in categories:
        row['total'] = int(row['total'])
    return {'summary': summary, 'activity': activity, 'categories': categories, 'recent': recent,
            'activity_max': max(1, *(item['total'] for item in activity)),
            'category_max': max([1] + [item['total'] for item in categories])}
