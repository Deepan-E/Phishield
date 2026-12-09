"""Independent, bounded current-inbox reconciliation; no checkpoint changes."""
from db import fetch_all
from services import gmail_service as gmail

WINDOW_DAYS = 7
LIMIT = 50
RECOVERY_LIMIT = 10


def imported_keys(keys):
    if not keys:
        return set()
    placeholders = ','.join(['%s'] * len(keys))
    # Only generated parameter placeholders enter the SQL string; keys are bound values.
    return {row['message_key'] for row in fetch_all(
        'SELECT message_key FROM gmail_imports WHERE message_key IN (' + placeholders + ')', tuple(keys))}


def reconcile(session, recover=False):
    account = gmail.gmail_get(session, '/profile')['emailAddress']
    listing = gmail.gmail_get(session, '/messages', q=f'newer_than:{WINDOW_DAYS}d',
                              labelIds='INBOX', maxResults=LIMIT)
    ids = list(dict.fromkeys(item['id'] for item in listing.get('messages', [])
                             if isinstance(item.get('id'), str) and item['id'].isascii() and item['id'].isalnum()))[:LIMIT]
    keys = {mid: gmail.message_key(account, mid) for mid in ids}
    saved = imported_keys(list(keys.values()))
    missing, oversized, unavailable = [], 0, 0
    for mid in ids:
        if keys[mid] in saved:
            continue
        try:
            info = gmail.gmail_get(session, '/messages/' + mid, format='metadata', fields='sizeEstimate,labelIds')
        except gmail.GmailNotFound:
            unavailable += 1
            continue
        size = info.get('sizeEstimate')
        if 'INBOX' not in info.get('labelIds', []) or not isinstance(size, int) or size < 0:
            unavailable += 1
        elif size > gmail.MAX_BYTES:
            oversized += 1
        else:
            missing.append(mid)
    recovered = None
    if recover:
        # Recheck current label/size and use the same deduplication and atomic storage as monitoring.
        recovered = gmail.process_messages(session, account,
                    [{'id': mid} for mid in missing[:RECOVERY_LIMIT]], inbox_only=True)
        saved = imported_keys(list(keys.values()))
        missing = [mid for mid in missing if keys[mid] not in saved]
    count = sum(key in saved for key in keys.values())
    total = len(ids)
    return dict(observed=total, analyzed=count, oversized=oversized, unavailable=unavailable,
                unaccounted=len(missing), coverage=round(100*count/total) if total else None,
                truncated=bool(listing.get('nextPageToken')) or len(listing.get('messages', [])) > LIMIT,
                recovery=recovered, days=WINDOW_DAYS, limit=LIMIT, recovery_limit=RECOVERY_LIMIT)


def run_check(recover=False):
    return gmail.with_gmail(lambda session: reconcile(session, recover=recover))
