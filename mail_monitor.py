from pathlib import Path
"""Opt-in Windows CLI for the V4 multi-account monitor."""
import argparse
import hashlib
import threading

import db
from services import gmail_service as gmail
from services.mail_providers import authorize, Inbox
from services.investigation_service import save_investigation
from services.risk_engine import analyze_email


def identity(provider, address):
    return hashlib.sha256((provider + '\0' + address.casefold()).encode()).hexdigest()


def protect(value, key):
    import win32crypt
    return win32crypt.CryptProtectData(value.encode(), 'PHISHIELD', key.encode(), None, None, 1)


def unlock(blob, key):
    import win32crypt
    return win32crypt.CryptUnprotectData(bytes(blob), key.encode(), None, None, 1)[1].decode()


def db_provider(provider):
    return 'outlook' if provider == 'microsoft' else provider


def token_file(provider, address):
    return gmail.PRIVATE_DIR / ('v4_' + identity(provider, address) + '.bin')


def store_token(path, blob):
    import tempfile
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(blob)
    Path(f.name).replace(path)


def find_account(cursor, provider, address):
    cursor.execute("SELECT id,address FROM mailbox_accounts WHERE provider=%s AND LOWER(address)=%s FOR UPDATE",
                   (db_provider(provider), address.lower()))
    rows = cursor.fetchall()
    if len(rows) > 1 or (rows and rows[0]['address'].lower() != address.lower()):
        raise ValueError('Ambiguous account')
    return rows[0]['id'] if rows else None


def connect(provider, address):
    key = identity(provider, address)
    _, secret = authorize(provider, address, None, True)
    blob = protect(secret, key)
    with db.transaction() as cursor:
        existing = find_account(cursor, provider, address)
        if existing is None:
            cursor.execute("INSERT INTO mailbox_accounts(provider,external_key,address,connected) VALUES (%s,%s,%s,1)",
                           (db_provider(provider), key, address))
        else:
            cursor.execute("UPDATE mailbox_accounts SET connected=1 WHERE id=%s", (existing,))
        store_token(token_file(provider, address), blob)


def disconnect(provider, address):
    path = token_file(provider, address)
    if not path.is_file():
        return
    with db.transaction() as cursor:
        existing = find_account(cursor, provider, address)
        if existing is not None:
            cursor.execute("UPDATE mailbox_accounts SET connected=0 WHERE id=%s", (existing,))
    path.unlink(missing_ok=True)


def ingest(inbox: Inbox, key, provider, address):
    count = 0
    for mid, raw in inbox.messages():
        if not mid or not raw or len(raw) > gmail.MAX_BYTES:
            continue
        digest = gmail.message_key(address, mid)
        if db.fetch_one('SELECT investigation_id FROM mailbox_imports WHERE mailbox_id=%s AND message_key=%s',
                        (key, digest)):
            continue
        if provider == 'gmail' and gmail.already_imported(digest):
            continue
        try:
            result = analyze_email(raw, online=False)
        except (ValueError, LookupError, RecursionError):
            continue
        result['mailbox_ref'] = (key, digest)
        if provider == 'gmail':
            result.update(gmail_key=digest, gmail_message_id=mid)
        save_investigation(result)
        count += 1
    return count


def scan(key):
    row = db.fetch_one('SELECT provider,address FROM mailbox_accounts WHERE id=%s AND connected=1', (key,))
    if not row:
        return None
    provider = 'microsoft' if row['provider'] == 'outlook' else row['provider']
    address = row['address'].lower()
    path = token_file(provider, address)
    if not path.exists():
        return None
    entropy = identity(provider, address)
    secret = unlock(path.read_bytes(), entropy)
    inbox, updated = authorize(provider, address, secret, False)
    if updated != secret:
        store_token(path, protect(updated, entropy))
    return ingest(inbox, key, provider, address)


def worker(key, stop, once):
    while not stop.is_set():
        try:
            count = scan(key)
            if count is None:
                return
            print(str(key)[:10], 'imported', count, flush=True)
        except Exception as exc:
            # Exception messages may contain provider payloads or credentials.
            error = type(exc).__name__[:80]
            print(str(key)[:10], 'failed', error, flush=True)
        if once or stop.wait(120):
            return


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='action', required=True)
    for action in ('connect', 'disconnect'):
        sub = commands.add_parser(action)
        sub.add_argument('provider', choices=['gmail','microsoft','yahoo'])
        sub.add_argument('address')
    for action in ('status','scan','watch'):
        commands.add_parser(action)
    args = parser.parse_args()
    if args.action == 'connect':
        connect(args.provider, args.address.strip().lower())
        print('Connected')
        return
    if args.action == 'disconnect':
        disconnect(args.provider, args.address.strip().lower())
        print('Local credentials cleared if present')
        return
    rows = db.fetch_all('SELECT id,provider,address FROM mailbox_accounts WHERE connected=1')
    rows = [r for r in rows if token_file('microsoft' if r['provider']=='outlook' else r['provider'],
                                         r['address']).is_file()]
    if not rows:
        print('No connected V4 accounts')
        return
    stop = threading.Event()
    threads = []
    for row in rows:
        print(row['id'], row['provider'], row['address'])
        if args.action != 'status':
            thread = threading.Thread(target=worker, args=(row['id'], stop, args.action == 'scan'))
            threads.append(thread)
            thread.start()
    try:
        while any(t.is_alive() for t in threads):
            stop.wait(.25)
    except KeyboardInterrupt:
        stop.set()
        for thread in threads:
            thread.join()


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        raise SystemExit('Operation failed: ' + type(error).__name__ + '. Check setup and authorization.') from None
