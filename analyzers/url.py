import ipaddress
from urllib.parse import urlparse


def analyze_urls(email):
    findings = []

    for url in email["urls"]:
        try:
            parsed = urlparse(url)
            domain = parsed.hostname or ""
        except ValueError:
            continue

        if parsed.scheme == "http":
            findings.append({
                "category": "URL",
                "reason": f"Unencrypted URL: {url}",
                "weight": 10
            })

        try:
            ipaddress.ip_address(domain)

            findings.append({
                "category": "URL",
                "reason": f"IP-based URL: {url}",
                "weight": 20
            })

        except ValueError:
            pass

        if parsed.username is not None:
            findings.append({
                "category": "URL",
                "reason": f"URL contains user information: {url}",
                "weight": 20
            })

        if len(url) > 100:
            findings.append({
                "category": "URL",
                "reason": f"Unusually long URL: {url}",
                "weight": 5
            })

    return findings