import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr


def parse_email(raw_email):
    message = Parser(
        policy=policy.default
    ).parsestr(raw_email)

    body_part = message.get_body(
        preferencelist=("plain", "html")
    )

    body = body_part.get_content() if body_part else ""

    return {
        "sender": parseaddr(message.get("From", ""))[1],
        "reply_to": parseaddr(message.get("Reply-To", ""))[1],
        "subject": str(message.get("Subject", "")),
        "body": body,
        "headers": dict(message.items()),
        "urls": sorted(set(
            re.findall(r'https?://[^\s<>"\']+', body)
        ))
    }