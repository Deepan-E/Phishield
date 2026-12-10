import re


def analyze_content(email):
    findings = []

    texts = (" ".join(email[key].lower().split()) for key in ("subject", "body"))
    subject, body = texts

    rules = {
        "urgent": 10,
        "verify your account": 15,
        "account suspended": 15,
        "password expires": 10,
        "confirm your password": 20,
        "immediate action": 10,
        "send your otp": 25,
        "wire transfer": 15,
        "claim your prize": 10
    }

    for phrase, weight in rules.items():
        pattern = rf"(?<!\w){re.escape(phrase)}(?!\w)"
        if re.search(pattern, subject) or re.search(pattern, body):
            findings.append({
                "category": "Content",
                "reason": f"Suspicious phrase: {phrase}",
                "weight": weight
            })

    return findings