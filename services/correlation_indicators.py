"""Extract bounded, local-only correlation indicators from parsed emails."""
import hashlib
import re
import ipaddress
from analyzers.url import hostname, SHORTENERS

# Small conservative list, not a comprehensive public/shared-host database.
SHARED_DOMAINS = frozenset({
    'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com',
    'yahoo.com', 'icloud.com', 'proton.me', 'protonmail.com', 'aol.com',
    'google.com', 'microsoft.com', 'facebook.com', 'linkedin.com',
    'youtube.com', 'github.com', 'amazon.com', 'paypal.com',
}) | frozenset(SHORTENERS)
MAX_LINK_HOSTS = 20


def normalize_domain(value):
    try:
        domain = value.strip().rstrip('.').lower().encode('idna').decode('ascii')
    except (UnicodeError, AttributeError):
        return ''
    if len(domain) > 253 or '.' not in domain:
        return ''
    try:
        ipaddress.ip_address(domain)
        return ''
    except ValueError:
        pass
    if not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part)
               for part in domain.split('.')):
        return ''
    if any(domain == shared or domain.endswith('.' + shared) for shared in SHARED_DOMAINS):
        return ''
    if domain.endswith(('.local', '.localhost', '.internal', '.lan', '.home', '.arpa')):
        return ''
    return domain


def address_domain(address):
    return normalize_domain(address.rsplit('@', 1)[1]) if '@' in address else ''


def extract_profile(raw_email, email):
    # Normalize line endings and BOM, not content. No raw message is persisted.
    raw = raw_email if isinstance(raw_email, bytes) else raw_email.encode('utf-8')
    raw = raw.removeprefix(b'\xef\xbb\xbf').replace(b'\r\n', b'\n').replace(b'\r', b'\n').strip()
    fingerprint = hashlib.sha256(raw).hexdigest()
    origins = {address_domain(email['sender']), address_domain(email['reply_to'])} - {''}
    links = set()
    for url in email['urls']:
        domain = normalize_domain(hostname(url))
        if domain:
            links.add(domain)
        if len(links) >= MAX_LINK_HOSTS:
            break
    indicators = [('origin_domain', domain) for domain in sorted(origins)]
    indicators += [('link_host', domain) for domain in sorted(links)]
    return {'fingerprint': fingerprint, 'indicators': indicators}
