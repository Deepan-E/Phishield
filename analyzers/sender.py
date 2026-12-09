from difflib import SequenceMatcher

# Small, explicit reference list; not a complete brand directory.
KNOWN_DOMAINS = ('google.com', 'microsoft.com', 'paypal.com', 'amazon.com', 'apple.com')


def analyze_sender(email):
    findings = []
    sender = email['sender'].lower()
    reply = email['reply_to'].lower()

    def add(reason, weight):
        findings.append({'category': 'Sender', 'reason': reason, 'weight': weight})

    if not sender or '@' not in sender:
        add('Missing or invalid sender address', 10)
    if sender and reply and sender != reply:
        add('Sender and Reply-To addresses differ', 20)
    domain = sender.rpartition('@')[2].rstrip('.')
    if not domain:
        return findings
    if any(label.startswith('xn--') for label in domain.split('.')) or not domain.isascii():
        add('Internationalized sender domain; inspect for lookalike characters', 10)
    for known in KNOWN_DOMAINS:
        if domain == known or domain.endswith('.' + known):
            continue
        brand = known.split('.')[0]
        labels = domain.split('.')[:-1]
        for label in labels:
            if label == brand or (len(label) >= 4 and SequenceMatcher(None, label, brand).ratio() >= 0.80):
                add(f'Sender domain resembles {known}: {domain}', 25)
                return findings
    return findings
