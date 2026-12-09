import re


def analyze_headers(email):
    findings = []
    auth = [value for key, value in email['headers'] if key.lower() == 'authentication-results']
    for method in ('spf', 'dkim', 'dmarc'):
        results = set()
        for value in auth:
            results.update(re.findall(rf'\b{method}\s*=\s*([a-z]+)\b', value.lower()))
        if 'fail' in results or 'softfail' in results:
            findings.append({'category': 'Authentication', 'reason': f'Reported {method.upper()} failure or soft failure (not independently verified)', 'weight': 15})
        elif results:
            findings.append({'category': 'Coverage', 'reason': f'{method.upper()} reported: {", ".join(sorted(results))} (unverified header)', 'weight': 0})
        else:
            findings.append({'category': 'Coverage', 'reason': f'{method.upper()} result unavailable', 'weight': 0})
    return findings
