from services.email_parser import parse_email
from services.hunt_indicators import extract_hunt_indicators
from services.correlation_indicators import extract_profile
from analyzers.sender import analyze_sender
from analyzers.url import analyze_urls
from analyzers.content import analyze_content
from analyzers.headers import analyze_headers
from services.threat_intelligence import analyze_reputation
from analyzers.attachments import analyze_attachments
from services.evidence_coverage import coverage_findings


def analyze_email(raw_email, online=False):
    email = parse_email(raw_email)
    attachments = analyze_attachments(email['_message'])
    email['urls'] = list(dict.fromkeys(email['urls'] + attachments['urls']))
    findings = (analyze_sender(email) + analyze_urls(email) + analyze_content(email)
                + analyze_headers(email) + attachments['findings'] + analyze_reputation(email, online))
    findings += coverage_findings(email, attachments, findings)
    score = min(sum(item['weight'] for item in findings), 100)
    risk = 'High' if score >= 70 else 'Medium' if score >= 30 else 'Low'
    # Keep stored evidence comfortably within the MySQL TEXT byte limit.
    for finding in findings:
        finding['reason'] = finding['reason'][:4000]
    return {'sender': email['sender'][:512], 'subject': email['subject'][:2000], 'risk_score': score,
            'risk_level': risk, 'findings': findings,
            'correlation': extract_profile(raw_email, email),
            'hunt_indicators': extract_hunt_indicators(email, attachments['digests'])}
