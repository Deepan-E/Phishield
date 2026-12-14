"""Account-bound, reversible Gmail response. No email deletion or link navigation."""
import logging
from db import execute, fetch_one
from services import notification_service as preferences

LOG = logging.getLogger(__name__)


def valid_message_id(mid):
    return isinstance(mid, str) and 0 < len(mid) <= 128 and mid.isascii() and mid.isalnum()


def record_event(key, mid, action, outcome):
    execute('''INSERT INTO gmail_response_events (message_key, message_id, action, outcome)
               VALUES (%s, %s, %s, %s)''', (key, mid, action, outcome))


def latest_target(investigation_id):
    return fetch_one('''SELECT e.message_key, e.message_id, e.action, e.outcome, i.risk_score
                        FROM gmail_response_events e
                        JOIN gmail_imports g ON g.message_key = e.message_key
                        JOIN investigations i ON i.id = g.investigation_id
                        WHERE g.investigation_id = %s ORDER BY e.id DESC LIMIT 1''',
                     (investigation_id,))


def label_status(target, labels):
    """Only current Gmail labels determine which explicit action is allowed."""
    labels = set(labels)
    if labels & {'SPAM', 'TRASH', 'DRAFT'}:
        return dict(state='Protected mailbox location', tone='medium', action=None,
                    message='This message is in Spam, Trash or Drafts. Manage it in Gmail.')
    if 'INBOX' in labels:
        action = 'archive' if target['risk_score'] >= 70 else None
        return dict(state='In Inbox', tone='medium', action=action,
                    message='Gmail confirmed the Inbox label is present.' +
                    ('' if action else ' Manual archiving is limited to high-risk investigations.'))
    return dict(state='Archived', tone='low', action='restore',
                message='Gmail confirmed the Inbox label is absent. The message is not in Spam, Trash or Drafts.')


def _validate_account(session, target):
    from services import gmail_service as gmail
    account = gmail.gmail_get(session, '/profile')['emailAddress']
    if (not valid_message_id(target['message_id']) or
            gmail.message_key(account, target['message_id']) != target['message_key']):
        raise gmail.MailboxError('Connect the original Gmail account to manage this message.')
    return account


def current_status(investigation_id):
    """Read metadata only; never infer mailbox state from response history."""
    from services import gmail_service as gmail
    target = latest_target(investigation_id)
    if not target:
        return dict(state='Not tracked', tone='neutral', action=None,
                    message='No account-bound Gmail message reference is available.')
    def operation(session):
        _validate_account(session, target)
        try:
            return label_status(target, gmail.message_labels(session, target['message_id']))
        except gmail.GmailNotFound:
            return dict(state='Message unavailable', tone='medium', action=None,
                        message='Gmail could not find this message. It may have been deleted.')
    return gmail.with_gmail(operation)


def _apply(session, account, key, mid, action):
    from services import gmail_service as gmail
    if not valid_message_id(mid) or gmail.message_key(account, mid) != key:
        raise gmail.MailboxError('Connect the original Gmail account to manage this message.')
    # Persist intent before changing any remote state. If the final write fails,
    # the pending event remains visible and the operation can be reviewed/retried.
    record_event(key, mid, action, 'pending')
    try:
        labels = gmail.message_labels(session, mid)
        if set(labels) & {'SPAM', 'TRASH', 'DRAFT'}:
            record_event(key, mid, action, 'skipped')
            return 'skipped'
        if action == 'archive' and 'INBOX' not in labels:
            record_event(key, mid, action, 'skipped')
            return 'skipped'
        if action == 'restore' and 'INBOX' in labels:
            record_event(key, mid, action, 'skipped')
            return 'skipped'
        updated = gmail.modify_inbox_label(session, mid, restore=action == 'restore')
        if set(updated) & {'SPAM', 'TRASH', 'DRAFT'} or ('INBOX' in updated) != (action == 'restore'):
            raise gmail.MailboxError('Gmail did not confirm the requested Inbox label change.')
    except Exception:
        # Network timeout can mean remote state is uncertain. No automatic retry.
        LOG.warning('Gmail response not confirmed; review the investigation.')
        record_event(key, mid, action, 'failed')
        return 'failed'
    record_event(key, mid, action, 'succeeded')
    return 'succeeded'


def auto_archive(session, account, key, mid, result):
    if result.get('risk_level') != 'High' or type(result.get('risk_score')) is not int or not 70 <= result['risk_score'] <= 100:
        return None
    try:
        if not preferences.load_settings()['auto_archive']:
            return None
        return _apply(session, account, key, mid, 'archive')
    except Exception:
        LOG.warning('Automatic archive not confirmed; saved investigation is unaffected.')
        return 'failed'


def respond(investigation_id, action):
    from services import gmail_service as gmail
    def operation(session):
        # Fetch and validate inside the Gmail operation lock, not from form data.
        target = latest_target(investigation_id)
        if not target or action not in ('archive', 'restore'):
            raise gmail.MailboxError('This investigation has no eligible Gmail response.')
        account = _validate_account(session, target)
        labels = gmail.message_labels(session, target['message_id'])
        if label_status(target, labels)['action'] != action:
            raise gmail.MailboxError('Mailbox status changed or action is not eligible. Refresh and review before responding.')
        return _apply(session, account, target['message_key'], target['message_id'], action)
    return gmail.with_gmail(operation)
