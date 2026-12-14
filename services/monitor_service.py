"""Single-process local scheduler. No Flask request context; saved imports may trigger local desktop alerts."""
from datetime import datetime
from threading import Event, Lock, Thread
from services import gmail_service as gmail

INTERVAL = 60
GUARD = Lock()
STOP = Event()
STATE = dict(active=False, busy=False, account=None, last_scan=None, error=None,
             stats=None, total_imported=0, total_high=0)


def snapshot():
    with GUARD:
        return dict(STATE)


def _finish(error=None):
    with GUARD:
        STATE.update(busy=False, error=error)


def record(stats):
    with GUARD:
        STATE.update(last_scan=datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z'),
                     stats=stats, error=None)
        STATE['account'] = stats.get('account', STATE['account'])
        STATE['total_imported'] += stats['imported']
        STATE['total_high'] += stats['high']


def _claim(require_paused=False):
    with GUARD:
        if STATE['busy'] or (require_paused and STATE['active']):
            raise gmail.MailboxError('Pause monitoring and wait for the current operation to finish.')
        STATE.update(busy=True, error=None)


def manual_scan(reset=False):
    _claim(require_paused=True)
    try:
        stats = gmail.scan_inbox(reset=True) if reset else gmail.scan_inbox()
        record(stats)
        return stats
    finally:
        _finish()


def _worker():
    try:
        while not STOP.is_set():
            # A live status read may briefly reserve the mailbox between scans.
            # Defer this scan rather than terminating the worker on contention.
            with GUARD:
                claimed = not STATE['busy']
                if claimed:
                    STATE.update(busy=True, error=None)
            if not claimed:
                STOP.wait(0.25)
                continue
            try:
                record(gmail.scan_inbox())
            except gmail.MailboxError as exc:
                _finish(str(exc))
                STOP.set()
            except Exception:
                _finish('Scan failed. Check MySQL, then start monitoring again.')
                STOP.set()
            else:
                _finish()
            STOP.wait(INTERVAL)
    finally:
        with GUARD:
            STATE['active'] = False


def start():
    with GUARD:
        if STATE['busy'] or STATE['active']:
            raise gmail.MailboxError('A mailbox operation is already running.')
        if not gmail.connected():
            raise gmail.MailboxError('Connect Gmail first.')
        STOP.clear()
        STATE.update(active=True, error=None)
        Thread(target=_worker, daemon=True).start()


def pause():
    STOP.set()
    # Worker finishes in-flight scan and marks itself inactive before another start.


def connect():
    _claim(require_paused=True)
    with GUARD:
        STATE.update(account=None, last_scan=None, stats=None, total_imported=0, total_high=0)
    def run():
        try:
            gmail.authorize()
            account = gmail.account_profile()
            with GUARD:
                STATE.update(account=account, last_scan=None, stats=None,
                             total_imported=0, total_high=0)
        except gmail.MailboxError as exc:
            _finish(str(exc))
        except Exception:
            _finish('Authorization failed or expired. Check Google settings and try again.')
        else:
            _finish()
    Thread(target=run, daemon=True).start()


def verify_account():
    _claim(require_paused=True)
    try:
        account = gmail.account_profile()
        with GUARD:
            STATE['account'] = account
    finally:
        _finish()


def disconnect():
    _claim(require_paused=True)
    try:
        gmail.disconnect()
        with GUARD:
            STATE.update(account=None, last_scan=None, stats=None, total_imported=0, total_high=0)
    finally:
        _finish()


def assurance_check(recover=False):
    from services.assurance_service import run_check
    _claim(require_paused=True)
    try:
        return run_check(recover=recover)
    finally:
        _finish()


def message_response(investigation_id, action):
    from services.response_service import respond
    _claim(require_paused=True)
    try:
        return respond(investigation_id, action)
    finally:
        _finish()


def message_status(investigation_id):
    """Read live labels between scans, without clearing monitoring errors."""
    from services.response_service import current_status
    with GUARD:
        if STATE['busy']:
            raise gmail.MailboxError('A mailbox operation is in progress. Wait for it to finish, then refresh status.')
        STATE['busy'] = True
    try:
        return current_status(investigation_id)
    finally:
        with GUARD:
            STATE['busy'] = False
