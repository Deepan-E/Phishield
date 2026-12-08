import re


def analyze_headers(email):
    findings = []

    headers = {
        key.lower(): str(value).lower()
        for key, value in email["headers"].items()
    }

    auth = headers.get("authentication-results", "")

    for method in ["spf", "dkim", "dmarc"]:
        pattern = rf"\b{method}\s*=\s*fail\b"

        if re.search(pattern, auth):
            findings.append({
                "category": "Authentication",
                "reason": f"Reported {method.upper()} failure",
                "weight": 15
            })

    return findings