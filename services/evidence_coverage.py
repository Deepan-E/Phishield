"""Count completed local check groups, not probabilities or verified identities."""
import re
from analyzers.url import hostname

CATEGORY = 'Evidence coverage'


def coverage_findings(email, attachment, findings):
    positive = {f['category'] for f in findings if f['weight'] > 0}
    states = []
    def group(name, state, category=None):
        if state == 'Inspected' and category in positive:
            state = 'Suspicious'
        states.append((name, state))
    sender = email['sender']
    group('Sender identity fields', 'Inspected' if '@' in sender else 'Unavailable', 'Sender')
    group('Reply-To comparison', 'Inspected' if '@' in sender and '@' in email['reply_to'] else
          'Unavailable' if email['reply_to'] else 'Not applicable')
    group('Message content', 'Inspected' if email['body'].strip() else 'Unavailable', 'Content')
    group('HTTP(S) link structure', 'Inspected' if any(hostname(u) for u in email['urls']) else
          'Unavailable' if email['urls'] else 'Not applicable', 'URL')
    auth = [v for k,v in email['headers'] if k.lower() == 'authentication-results']
    for method in ('spf','dkim','dmarc'):
        results = set()
        for value in auth:
            results.update(re.findall(rf'\b{method}\s*=\s*([a-z]+)\b', value.lower()))
        state = 'Suspicious' if results & {'fail','softfail'} else 'Inspected' if results else 'Unavailable'
        group(f'Reported {method.upper()} field (unverified)', state)
    group('Static attachment checks', attachment['attachment_state'], 'Attachment')
    group('Embedded raster QR checks', attachment['qr_state'], 'QR code')
    applicable = sum(state != 'Not applicable' for _, state in states)
    completed = sum(state in ('Inspected','Suspicious') for _, state in states)
    percent = round(100 * completed / applicable) if applicable else 0
    summary = f'{percent}% ({completed}/{applicable} applicable local check groups inspected).'
    if percent < 80:
        summary += ' Incomplete evidence; manual review recommended.'
    else:
        summary += ' High coverage is not proof of safety.'
    return [dict(category=CATEGORY, reason=summary, weight=0)] + [
        dict(category='Check status', reason=f'{name}: {state}', weight=0) for name,state in states]
