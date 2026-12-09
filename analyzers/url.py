import ipaddress
from urllib.parse import urlsplit
from services.email_parser import extract_urls

SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'ow.ly', 'is.gd'}


def hostname(url):
    try:
        parsed = urlsplit(url)
        return (parsed.hostname or '').lower().rstrip('.') if parsed.scheme.lower() in ('http', 'https') else ''
    except ValueError:
        return ''


def analyze_urls(email):
    findings = []
    seen = set()

    def add(rule, domain, reason, weight):
        # Same rule on the same host contributes only once.
        if (rule, domain) not in seen:
            seen.add((rule, domain))
            findings.append({'category': 'URL', 'reason': reason, 'weight': weight})

    for url in email['urls']:
        domain = hostname(url)
        if not domain:
            continue
        parsed = urlsplit(url)
        if parsed.scheme.lower() == 'http':
            add('http', domain, f'Unencrypted URL on {domain}', 10)
        try:
            ipaddress.ip_address(domain)
            add('ip', domain, f'IP-based URL: {domain}', 20)
        except ValueError:
            pass
        if parsed.username is not None:
            add('userinfo', domain, f'URL contains user information before host {domain}', 20)
        if len(url) > 100:
            add('length', domain, f'Unusually long URL on {domain}', 5)
        if domain in SHORTENERS:
            add('shortener', domain, f'URL shortener hides destination: {domain}', 10)
        if any(x.startswith('xn--') for x in domain.split('.')) or not domain.isascii():
            add('idn', domain, f'Internationalized link domain: {domain}', 10)
    for link in email.get('html_links', []):
        target = hostname(link['target'].strip())
        visible = extract_urls(link['label'])
        if target and visible:
            shown = hostname(visible[0])
            if shown and shown.removeprefix('www.') != target.removeprefix('www.'):
                add('mismatch', (shown, target), f'Visible link host {shown} differs from actual host {target}', 35)
    return findings
