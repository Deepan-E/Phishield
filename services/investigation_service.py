from db import transaction, fetch_all

RISK_LEVELS = ('Low', 'Medium', 'High')
STATUSES = ('Pending', 'In Review', 'Resolved')
PAGE_SIZE = 25


def save_investigation(result):
    with transaction() as cursor:
        cursor.execute('''
            INSERT INTO investigations (sender, subject, risk_score, risk_level)
            VALUES (%s, %s, %s, %s)
        ''', (result['sender'], result['subject'], result['risk_score'], result['risk_level']))
        investigation_id = cursor.lastrowid
        params = [(investigation_id, f['category'], f['reason'], f['weight'])
                  for f in result['findings']]
        if params:
            cursor.executemany('''
                INSERT INTO findings (investigation_id, category, reason, weight)
                VALUES (%s, %s, %s, %s)
            ''', params)
        # Save profile and indicators in the same transaction as the result.
        profile = result.get('correlation')
        if profile is not None:
            cursor.execute('INSERT INTO correlation_profiles (investigation_id, fingerprint) VALUES (%s, %s)',
                           (investigation_id, profile['fingerprint']))
            if profile['indicators']:
                cursor.executemany('''
                    INSERT INTO investigation_indicators
                    (investigation_id, indicator_type, indicator_value)
                    VALUES (%s, %s, %s)
                ''', [(investigation_id, kind, value) for kind, value in profile['indicators']])
        if result.get('mailbox_ref'):
            cursor.execute('INSERT INTO mailbox_imports (mailbox_id,message_key,gmail_key,investigation_id) VALUES (%s,%s,%s,%s)',
                           (*result['mailbox_ref'], result.get('gmail_key'), investigation_id))
        if result.get('gmail_key'):
            cursor.execute('INSERT INTO gmail_imports (message_key, investigation_id) VALUES (%s, %s)',
                           (result['gmail_key'], investigation_id))
            if result.get('gmail_message_id'):
                cursor.execute('''INSERT INTO gmail_response_events (message_key, message_id, action, outcome)
                                  VALUES (%s, %s, 'import', 'tracked')''',
                               (result['gmail_key'], result['gmail_message_id']))
    return investigation_id


def list_investigations(search='', risk='', status='', page=1):
    conditions, params = [], []
    if search:
        conditions.append('(LOCATE(%s, sender) > 0 OR LOCATE(%s, subject) > 0)')
        params.extend([search, search])
    if risk:
        conditions.append('risk_level = %s')
        params.append(risk)
    if status:
        conditions.append('status = %s')
        params.append(status)
    query = '''SELECT id, sender, subject, risk_score, risk_level, status, created_at
               FROM investigations'''
    # Only fixed SQL fragments are joined; all user values are bound parameters.
    if conditions:
        query += ' WHERE ' + ' AND '.join(conditions)
    query += ' ORDER BY id DESC LIMIT %s OFFSET %s'
    params.extend([PAGE_SIZE + 1, (page - 1) * PAGE_SIZE])
    rows = fetch_all(query, tuple(params))
    return rows[:PAGE_SIZE], len(rows) > PAGE_SIZE


def get_investigation(investigation_id):
    with transaction() as cursor:
        cursor.execute('SELECT * FROM investigations WHERE id = %s', (investigation_id,))
        record = cursor.fetchone()
        if record is None:
            return None
        cursor.execute('''SELECT category, reason, weight FROM findings
                          WHERE investigation_id = %s ORDER BY id''', (investigation_id,))
        record['findings'] = cursor.fetchall()
        cursor.execute('''SELECT e.action, e.outcome, e.created_at FROM gmail_response_events e
                          JOIN gmail_imports g ON g.message_key = e.message_key
                          WHERE g.investigation_id = %s ORDER BY e.id DESC LIMIT 50''', (investigation_id,))
        record['response_history'] = cursor.fetchall()
        return record


def update_investigation(investigation_id, status, notes):
    if status not in STATUSES or not isinstance(notes, str) or len(notes) > 2000:
        raise ValueError('Invalid review information')
    # Check existence independently of rowcount: unchanged values can return 0.
    with transaction() as cursor:
        cursor.execute('SELECT id FROM investigations WHERE id = %s FOR UPDATE', (investigation_id,))
        if cursor.fetchone() is None:
            return False
        cursor.execute('UPDATE investigations SET status = %s, notes = %s WHERE id = %s',
                       (status, notes, investigation_id))
        return True
