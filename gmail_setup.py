"""Run locally with Flask stopped. Google handles the sign-in and consent."""
from services.gmail_service import authorize, PRIVATE_DIR, MailboxError

if __name__ == '__main__':
    try:
        authorize()
        print('Gmail authorization successful. Start PHISHIELD and open Mailbox monitoring.')
    except MailboxError as exc:
        print(str(exc))
        raise SystemExit(1)
    except Exception:
        print('Authorization failed or expired. Check Google settings and retry.')
        raise SystemExit(1)
