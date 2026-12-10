"""Search stored evidence across all risk levels, with explicit legacy sources."""
from db import transaction
from services.graph_service import graph_overview, HASH_RECORD
from services.hunt_indicators import TYPES, normalize_indicator

# Only these fixed statements are selected by the submitted indicator type.
LEGACY_LABELS = {
    'sender_address': 'Saved sender address',
    'sender_domain': 'Domain in saved sender address',
    'origin_domain': 'Saved V3 campaign origin',
    'link_host': 'Saved campaign host or QR destination',
    'attachment_hash': 'SHA-256 in attachment metadata',
}
LEGACY_SOURCES = {
    'sender_address': """
        SELECT id FROM investigations
        WHERE BINARY CONCAT(LEFT(sender, CHAR_LENGTH(sender) - CHAR_LENGTH(SUBSTRING_INDEX(sender, '@', -1)) - 1), '@',
              LOWER(TRIM(TRAILING '.' FROM SUBSTRING_INDEX(sender, '@', -1)))) = BINARY %s
              AND LOCATE('@', sender) > 0
    """,
    'sender_domain': """
        SELECT id FROM investigations WHERE LOCATE('@', sender) > 0
          AND BINARY LOWER(TRIM(TRAILING '.' FROM SUBSTRING_INDEX(sender, '@', -1))) = BINARY %s
    """,
    'origin_domain': """
        SELECT investigation_id FROM investigation_indicators
        WHERE indicator_type = 'origin_domain' AND indicator_value = %s
    """,
    'link_host': """
        SELECT investigation_id FROM investigation_indicators
        WHERE indicator_type = 'link_host' AND indicator_value = %s
        UNION ALL
        SELECT investigation_id FROM findings WHERE category = 'QR code' AND weight = 0
          AND LOCATE(': decoded HTTP(S) destination hostname ', reason) > 0
          AND BINARY SUBSTRING_INDEX(reason, ': decoded HTTP(S) destination hostname ', -1) = BINARY %s
    """,
    'attachment_hash': """
        SELECT investigation_id FROM findings
        WHERE category = 'Attachment' AND weight = 0 AND REGEXP_LIKE(reason, %s, 'c')
          AND BINARY RIGHT(reason, 64) = BINARY %s
    """,
}


def search(kind, submitted, page=1, page_size=25):
    value = normalize_indicator(kind, submitted)
    if not value:
        raise ValueError('Enter a valid value for the selected indicator.')
    evidence = '''
        SELECT investigation_id, 'Indexed indicator' AS source FROM hunt_indicators
        WHERE indicator_type = %s AND indicator_value = %s
    '''
    params = [kind, value]
    if kind in LEGACY_SOURCES:
        evidence += f"""
            UNION ALL SELECT legacy.*, %s FROM ({LEGACY_SOURCES[kind]}) legacy
        """
        params.append(LEGACY_LABELS[kind])
        if kind == 'attachment_hash':
            params.append('^' + HASH_RECORD.pattern + '$')
        if kind == 'link_host':
            params.append(value)
        params.append(value)

    with transaction() as cursor:
        cursor.execute(f'''WITH matches AS ({evidence})
            SELECT i.risk_level, COUNT(DISTINCT i.id) AS total,
                   MIN(i.created_at) AS first_seen, MAX(i.created_at) AS last_seen
            FROM matches m JOIN investigations i ON i.id = m.investigation_id
            GROUP BY i.risk_level''', tuple(params))
        distribution = cursor.fetchall()
        cursor.execute(f'''WITH matches AS ({evidence}),
            sources AS (
                SELECT investigation_id, GROUP_CONCAT(DISTINCT source ORDER BY source SEPARATOR ', ') AS evidence
                FROM matches GROUP BY investigation_id
            )
            SELECT i.id, i.subject, i.sender, i.risk_level, i.risk_score, i.status,
                   i.created_at, p.fingerprint, s.evidence
            FROM sources s JOIN investigations i ON i.id = s.investigation_id
            LEFT JOIN correlation_profiles p ON p.investigation_id = i.id
            ORDER BY i.created_at DESC, i.id DESC LIMIT %s OFFSET %s''',
                       (*params, page_size + 1, (page - 1) * page_size))
        rows = cursor.fetchall()

    rows, has_next = rows[:page_size], len(rows) > page_size
    if any(row['fingerprint'] for row in rows):
        campaign_by_fingerprint = {
            member['fingerprint']: group['id'] for group in graph_overview()['groups']
            for member in group['members']
        }
        for row in rows:
            row['campaign'] = campaign_by_fingerprint.get(row['fingerprint'])
    return {'value': value, 'kind': TYPES[kind], 'rows': rows, 'has_next': has_next,
            'distribution': distribution, 'total': sum(row['total'] for row in distribution)}


def reopen(investigation_id):
    with transaction() as cursor:
        cursor.execute('SELECT status FROM investigations WHERE id = %s FOR UPDATE', (investigation_id,))
        record = cursor.fetchone()
        if record is None:
            return False
        if record['status'] == 'Resolved':
            cursor.execute("UPDATE investigations SET status = 'In Review' WHERE id = %s", (investigation_id,))
        return True
