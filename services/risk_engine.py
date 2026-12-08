from services.email_parser import parse_email
from analyzers.sender import analyze_sender
from analyzers.url import analyze_urls
from analyzers.content import analyze_content
from analyzers.headers import analyze_headers


def analyze_email(raw_email):
    email = parse_email(raw_email)

    findings = (
        analyze_sender(email)
        + analyze_urls(email)
        + analyze_content(email)
        + analyze_headers(email)
    )

    score = min(
        sum(item["weight"] for item in findings),
        100
    )

    if score >= 70:
        risk = "High"
    elif score >= 30:
        risk = "Medium"
    else:
        risk = "Low"

    return {
        "sender": email["sender"],
        "subject": email["subject"],
        "risk_score": score,
        "risk_level": risk,
        "findings": findings
    }