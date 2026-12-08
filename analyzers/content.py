def analyze_content(email):
    findings = []

    text = (
        email["subject"] + " " + email["body"]
    ).lower()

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
        if phrase in text:
            findings.append({
                "category": "Content",
                "reason": f"Suspicious phrase: {phrase}",
                "weight": weight
            })

    return findings