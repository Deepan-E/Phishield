"""Append-only investigator verdicts and descriptive agreement statistics."""
from collections import Counter

from db import transaction
from services.evaluation_service import THRESHOLD

VERDICTS = {
    'phishing': 'Phishing',
    'legitimate': 'Legitimate',
    'uncertain': 'Unable to determine',
}
OUTCOMES = {
    ('phishing', True): 'Threat Detected',
    ('phishing', False): 'Threat Missed',
    ('legitimate', True): 'False Alarm',
    ('legitimate', False): 'Correctly Cleared',
}
UNCERTAIN = VERDICTS['uncertain']

# V3 persisted evidence text rather than rule identifiers. Recognize its
# emitted messages and group variable values under the original rule.
RULE_PREFIXES = {
    'Sender': ('Missing or invalid sender address', 'Sender and Reply-To addresses differ',
               'Internationalized sender domain', 'Sender domain resembles'),
    'URL': ('Unencrypted URL', 'IP-based URL', 'URL contains user information',
            'Unusually long URL', 'URL shortener', 'Internationalized link domain',
            'Visible link host'),
}
ATTACHMENT_RULES = ('MZ executable-like file signature', 'document-like double extension')


def rule_label(category, reason, weight):
    for prefix in RULE_PREFIXES.get(category, ()):
        if reason.startswith(prefix):
            return prefix
    if category == 'Content' and reason.startswith('Suspicious phrase: '):
        return reason
    if category == 'Authentication' and reason.startswith(('Reported SPF ', 'Reported DKIM ', 'Reported DMARC ')):
        return reason.split(' failure', 1)[0] + ' failure'
    if category == 'Attachment':
        _, _, rule = reason.rpartition(': ')
        if rule in ATTACHMENT_RULES:
            return rule
        if rule.startswith('expected ') and ' signature, observed ' in rule:
            return 'Attachment signature mismatch'
        if rule.startswith('potentially dangerous file extension '):
            return 'Potentially dangerous file extension'
    if category == 'Threat intelligence' and reason.startswith('VirusTotal existing domain report'):
        return 'VirusTotal malicious verdict' if weight == 40 else 'VirusTotal suspicious verdict'
    return f'{category} · other scored evidence'


def outcome(verdict, score):
    return OUTCOMES.get((verdict, score >= THRESHOLD), UNCERTAIN)


def save_verdict(investigation_id, verdict, reasoning):
    if verdict not in VERDICTS or not isinstance(reasoning, str) or len(reasoning) > 2000:
        raise ValueError('Choose a verdict and keep reasoning within 2000 characters.')
    with transaction() as cursor:
        cursor.execute('SELECT id FROM investigations WHERE id = %s FOR UPDATE', (investigation_id,))
        if cursor.fetchone() is None:
            return False
        cursor.execute('''INSERT INTO investigator_verdicts (investigation_id, verdict, reasoning)
                          VALUES (%s, %s, %s)''', (investigation_id, verdict, reasoning.strip()))
    return True


LATEST = '''
    SELECT investigation_id, MAX(id) AS verdict_id
    FROM investigator_verdicts GROUP BY investigation_id
'''


def summarize_feedback(page=1, page_size=25):
    with transaction() as cursor:
        cursor.execute(f'''WITH latest AS ({LATEST})
            SELECT v.verdict, i.risk_score >= %s AS flagged, COUNT(*) AS total
            FROM latest l JOIN investigator_verdicts v ON v.id = l.verdict_id
            JOIN investigations i ON i.id = l.investigation_id
            GROUP BY v.verdict, flagged''', (THRESHOLD,))
        counts = Counter({label: 0 for label in (*OUTCOMES.values(), UNCERTAIN)})
        for row in cursor.fetchall():
            label = OUTCOMES.get((row['verdict'], bool(row['flagged'])), UNCERTAIN)
            counts[label] += row['total']

        cursor.execute(f'''WITH latest AS ({LATEST})
            SELECT i.id, i.subject, i.risk_score, i.risk_level, v.verdict, v.created_at
            FROM latest l JOIN investigator_verdicts v ON v.id = l.verdict_id
            JOIN investigations i ON i.id = l.investigation_id
            ORDER BY v.id DESC LIMIT %s OFFSET %s''', (page_size + 1, (page - 1) * page_size))
        recent = cursor.fetchall()

        cursor.execute(f'''WITH latest AS ({LATEST})
            SELECT l.investigation_id, v.verdict, f.category, f.reason, f.weight
            FROM latest l JOIN investigator_verdicts v ON v.id = l.verdict_id
            JOIN investigations i ON i.id = l.investigation_id
            JOIN findings f ON f.investigation_id = i.id
            WHERE i.risk_score >= %s AND v.verdict IN ('legitimate', 'phishing') AND f.weight > 0
            ORDER BY l.investigation_id''', (THRESHOLD,))
        contributions = count_rule_contributions(cursor)

    return {'counts': counts, 'total': sum(counts.values()), 'recent': recent[:page_size],
            'has_next': len(recent) > page_size, 'rules': contributions}


def count_rule_contributions(rows):
    counts = {}
    previous_id = None
    seen = set()
    for row in rows:
        if row['investigation_id'] != previous_id:
            previous_id = row['investigation_id']
            seen.clear()
        label = rule_label(row['category'], row['reason'], row['weight'])
        if label not in seen:
            hits = counts.setdefault(label, Counter())
            hits[outcome(row['verdict'], THRESHOLD)] += 1
            seen.add(label)
    return sorted(counts.items(), key=lambda item: (-item[1]['False Alarm'],
                                                     -item[1]['Threat Detected'], item[0]))
