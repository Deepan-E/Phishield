"""Generate short protective actions from saved evidence, without changing scores."""


def recommendations(record):
    findings = record.get('findings', [])
    positive = [f for f in findings if f['weight'] > 0]
    categories = {f['category'] for f in positive}
    content = [f['reason'].lower() for f in positive if f['category'] == 'Content']
    actions = []
    if 'Attachment' in categories:
        actions.append('Do not open, download or execute suspicious attachments.')
    if any(f['category'] == 'QR code' and ': decoded ' in f['reason'] for f in findings):
        actions.append('Verify the QR destination independently before scanning or opening it.')
    if 'URL' in categories or 'Threat intelligence' in categories:
        actions.append('Avoid the suspicious links. Open the official website directly instead.')
    if any(any(word in reason for word in ('password', 'otp', 'verify your account', 'account suspended'))
           for reason in content):
        actions.append('Do not share passwords, OTPs or other account credentials.')
    if any('wire transfer' in reason for reason in content):
        actions.append('Verify payment requests through a known, independent contact before sending money.')
    if 'Sender' in categories or 'Authentication' in categories or content:
        actions.append('Confirm the sender and any unusual requests through a trusted channel.')
    # Only display a coverage warning if the stored evidence actually supports it.
    coverage = next((f for f in findings if f['category'] == 'Evidence coverage'), None)
    if coverage:
        try:
            percent = int(coverage['reason'].split('%', 1)[0])
        except (ValueError, TypeError):
            percent = None
        if percent is not None and 0 <= percent < 80:
            actions.append('Review the incomplete checks before trusting this email.')
    if not actions:
        actions.append('Stay cautious with unexpected requests; a low risk score does not establish safety.')
    return actions
