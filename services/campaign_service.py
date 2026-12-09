"""Find candidate campaigns using indexed, exact domain-pair matches."""
from db import fetch_all

# Each investigation contributes at most once per pair because the indicator
# primary key is (investigation_id, indicator_type, indicator_value).
# Sender and Reply-To domains are one origin signal, not independent matches.
PAIR_SOURCE = '''
    FROM investigations i
    JOIN correlation_profiles p ON p.investigation_id = i.id
    JOIN investigation_indicators a ON a.investigation_id = i.id
    JOIN investigation_indicators b ON b.investigation_id = i.id
    WHERE a.indicator_type = 'origin_domain'
      AND b.indicator_type = 'link_host'
      AND a.indicator_value <> b.indicator_value
      AND i.risk_score >= 30
      AND i.created_at >= CURRENT_TIMESTAMP - INTERVAL 30 DAY
'''


def list_campaigns():
    query = '''SELECT a.indicator_value AS origin_domain,
                      b.indicator_value AS link_host,
                      COUNT(DISTINCT p.fingerprint) AS distinct_emails,
                      COUNT(*) AS investigation_count,
                      MAX(i.created_at) AS last_seen
               ''' + PAIR_SOURCE + '''
               GROUP BY a.indicator_value, b.indicator_value
               HAVING COUNT(DISTINCT p.fingerprint) >= 2
               ORDER BY distinct_emails DESC, last_seen DESC,
                        origin_domain, link_host
               LIMIT 50'''
    return fetch_all(query)


def get_campaign_members(origin, link):
    query = '''SELECT i.id, i.sender, i.subject, i.risk_score,
                      i.risk_level, i.status, i.created_at
               ''' + PAIR_SOURCE + '''
               AND a.indicator_value = %s AND b.indicator_value = %s
               ORDER BY i.created_at DESC, i.id DESC LIMIT 101'''
    rows = fetch_all(query, (origin, link))
    return rows[:100], len(rows) > 100
