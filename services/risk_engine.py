from services.email_parser import parse_email
from services.correlation_indicators import extract_profile
from analyzers.sender import analyze_sender
from analyzers.url import analyze_urls
from analyzers.content import analyze_content
from analyzers.headers import analyze_headers
from services.threat_intelligence import analyze_reputation


def analyze_email(raw_email, online=False):
    email = parse_email(raw_email)
    findings = (analyze_sender(email) + analyze_urls(email) + analyze_content(email)
                + analyze_headers(email) + analyze_reputation(email, online))
    score = min(sum(item['weight'] for item in findings), 100)
    risk = 'High' if score >= 70 else 'Medium' if score >= 30 else 'Low'
    return {'sender': email['sender'], 'subject': email['subject'], 'risk_score': score,
            'risk_level': risk, 'findings': findings,
            'correlation': extract_profile(raw_email, email)}
