def analyze_sender(email):
    findings = []

    sender = email["sender"].lower()
    reply_to = email["reply_to"].lower()

    if not sender or "@" not in sender:
        findings.append({
            "category": "Sender",
            "reason": "Missing or invalid sender address",
            "weight": 10
        })

    if sender and reply_to and sender != reply_to:
        findings.append({
            "category": "Sender",
            "reason": "Sender and Reply-To addresses differ",
            "weight": 20
        })

    return findings