"""Normalize exact-match evidence independently of campaign filtering."""
import ipaddress
import re

from analyzers.url import hostname

HOST_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
SHA256 = re.compile(r'[0-9a-f]{64}')
MAX_HOSTS = 100
TYPES = {
    'sender_address': 'Sender address',
    'sender_domain': 'Sender domain',
    'reply_domain': 'Reply-To domain',
    'link_host': 'Link hostname',
    'attachment_hash': 'Attachment SHA-256',
    'origin_domain': 'Legacy sender or Reply-To domain',
}


def normalize_host(value, allow_ip=False):
    value = value.rstrip('.').lower()
    if allow_ip:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    try:
        host = value.encode('idna').decode('ascii')
    except UnicodeError:
        return ''
    return host if len(host) <= 253 and all(HOST_LABEL.fullmatch(label) for label in host.split('.')) else ''


def normalize_indicator(kind, value):
    value = value.strip()
    if len(value) > 512:
        return ''
    if kind == 'attachment_hash':
        value = value.lower()
        return value if SHA256.fullmatch(value) else ''
    if kind == 'sender_address':
        local, _, domain = value.rpartition('@')
        domain = normalize_host(domain)
        # Exact local-part matching avoids merging distinct mailbox identities.
        if local and domain and not any(ord(char) < 32 or ord(char) == 127 for char in local):
            address = f'{local}@{domain}'
            return address if len(address) <= 512 else ''
        return ''
    if kind in TYPES:
        return normalize_host(value, allow_ip=kind == 'link_host')
    return ''


def extract_hunt_indicators(email, attachment_digests):
    values = [
        ('sender_address', email['sender']),
        ('sender_domain', email['sender'].rpartition('@')[2] if '@' in email['sender'] else ''),
        ('reply_domain', email['reply_to'].rpartition('@')[2] if '@' in email['reply_to'] else ''),
    ]
    values.extend(('attachment_hash', digest) for digest in attachment_digests)
    indicators = {(kind, normalized) for kind, value in values
                  if (normalized := normalize_indicator(kind, value))}
    hosts = set()
    for url in email['urls']:
        host = normalize_host(hostname(url), allow_ip=True)
        if host:
            hosts.add(host)
        if len(hosts) >= MAX_HOSTS:
            break
    indicators.update(('link_host', host) for host in hosts)
    return sorted(indicators)
