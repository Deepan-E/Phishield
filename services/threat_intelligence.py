"""Optional VirusTotal report retrieval. Never submits URLs or opens email links."""
import ipaddress
import json
import re
from collections import deque
from pathlib import Path
from threading import Lock
from time import monotonic
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, HTTPRedirectHandler
from dotenv import dotenv_values
from analyzers.url import hostname

CALLS = deque()
LOCK = Lock()
ENV_FILE = Path(__file__).resolve().parents[1] / '.env'


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def get_api_key():
    return dotenv_values(ENV_FILE, interpolate=False).get('VT_API_KEY') or ''


def eligible_host(host):
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    if len(host) > 253 or '.' not in host:
        return False
    if host.endswith(('.local', '.localhost', '.internal', '.test', '.invalid', '.example', '.onion', '.lan', '.home', '.arpa')):
        return False
    if host in ('example.com', 'example.net', 'example.org') or host.endswith(('.example.com', '.example.net', '.example.org')):
        return False
    return all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in host.split('.'))


def lookup_domain(host, key):
    request = Request('https://www.virustotal.com/api/v3/domains/' + host,
                      headers={'x-apikey': key, 'Accept': 'application/json'})
    with build_opener(NoRedirect()).open(request, timeout=5) as response:
        return json.loads(response.read(1024 * 1024))


def analyze_reputation(email, enabled=False):
    def observation(reason, weight=0):
        return [{'category': 'Threat intelligence', 'reason': reason, 'weight': weight}]
    if not enabled:
        return observation('Online reputation check not requested; offline analysis only.')
    key = get_api_key()
    if not key:
        return observation('Online check unavailable: VirusTotal API key not configured. Offline analysis completed.')
    hosts = list(dict.fromkeys(h for url in email['urls'] if eligible_host(h := hostname(url))))
    if not hosts:
        return observation('No eligible link hostname for online reputation lookup.')
    host = hosts[0]
    with LOCK:
        now = monotonic()
        while CALLS and now - CALLS[0] >= 60:
            CALLS.popleft()
        if len(CALLS) >= 4:
            return observation('Online check skipped: local rate limit reached. Offline analysis completed.')
        CALLS.append(now)
    try:
        report = lookup_domain(host, key)
        stats = report['data']['attributes']['last_analysis_stats']
        malicious = int(stats['malicious'])
        suspicious = int(stats['suspicious'])
        if malicious < 0 or suspicious < 0:
            raise ValueError('Invalid reputation counts')
        reason = f'VirusTotal existing domain report for {host}: {malicious} malicious, {suspicious} suspicious engine verdicts. Checked one link hostname only.'
        return observation(reason, 40 if malicious > 0 else 15 if suspicious > 0 else 0)
    except HTTPError as error:
        message = {401: 'API key rejected', 403: 'access denied', 404: 'no existing domain report', 429: 'provider quota exceeded'}.get(error.code, 'provider error')
        return observation(f'Online check for {host}: {message}. Offline analysis completed.')
    except (URLError, OSError, ValueError, KeyError, TypeError, AttributeError):
        return observation(f'Online check for {host} unavailable. Offline analysis completed.')
