"""Local Windows notifications. Alerts are best effort, not part of DB transactions."""
import json
import logging
import os
import sys
import tempfile
from collections import OrderedDict
from pathlib import Path
from threading import RLock
from time import monotonic

DEFAULTS = {
    'desktop_enabled': True,
    'gmail_alerts': True,
    'manual_alerts': True,
    'medium_alerts': False,
    'sound_alerts': True,
    'auto_archive': False,
}
SETTING_FIELDS = (
    ('desktop_enabled', 'Enable desktop notifications', 'Master switch for analysis alerts.'),
    ('gmail_alerts', 'Automatic Gmail analysis alerts', 'Includes manual inbox scans and assurance recovery.'),
    ('manual_alerts', 'Manual email analysis alerts', 'Pasted email text and uploaded EML files.'),
    ('medium_alerts', 'Include medium-risk emails', 'High-risk alerts are always eligible when their source is enabled.'),
    ('sound_alerts', 'Enable sound alerts', 'Use the Windows notification sound; turn off for silent notifications.'),
)
PRIVATE_DIR = Path(os.environ.get('LOCALAPPDATA') or (Path.home() / '.local' / 'share')) / 'PHISHIELD'
SETTINGS_FILE = PRIVATE_DIR / 'notification_settings.json'
LOCK = RLock()
RECENT = OrderedDict()
DEDUP_SECONDS = 600
MAX_RECENT = 512
LOG = logging.getLogger(__name__)
LOGO_FILE = Path(__file__).resolve().parents[1] / 'static' / 'images' / 'notification_logo.png'
APP_ID = 'PHISHIELD.Security'
IS_WINDOWS = sys.platform == 'win32'


class NotificationError(Exception):
    """Safe user-facing message for notification problems."""


def validate_settings(values):
    if (not isinstance(values, dict) or set(values) != set(DEFAULTS)
            or any(type(value) is not bool for value in values.values())):
        raise NotificationError('Invalid notification preferences. Save the settings again.')
    return dict(values)


def load_settings():
    with LOCK:
        try:
            values = json.loads(SETTINGS_FILE.read_text(encoding='utf-8'))
            # Upgrade V3.1 preferences without enabling mailbox modifications.
            if isinstance(values, dict) and set(values) == set(DEFAULTS) - {'auto_archive'}:
                values['auto_archive'] = False
            return validate_settings(values)
        except FileNotFoundError:
            return dict(DEFAULTS)
        except (OSError, ValueError, UnicodeError) as exc:
            raise NotificationError('Notification preferences could not be read. Save the settings again.') from exc


def save_settings(values):
    values = validate_settings(values)
    with LOCK:
        temporary = None
        try:
            SETTINGS_FILE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8',
                                             dir=SETTINGS_FILE.parent, delete=False) as file:
                temporary = Path(file.name)
                json.dump(values, file, indent=2)
            temporary.replace(SETTINGS_FILE)
        except OSError as exc:
            raise NotificationError('Unable to save notification preferences.') from exc
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    LOG.warning('Unable to remove temporary preferences file.')


def eligible(settings, source, level):
    return (settings['desktop_enabled']
            and source in ('manual', 'gmail')
            and settings[source + '_alerts']
            and (level == 'High' or (level == 'Medium' and settings['medium_alerts'])))


def _show_toast(title, body, sound, launch_url=None):
    if not IS_WINDOWS:
        raise NotificationError('Desktop notifications require Windows 10 or 11.')
    try:
        from windows_toasts import (Toast, ToastAudio, ToastDisplayImage,
                                    ToastImagePosition, InteractableWindowsToaster)
    except ImportError as exc:
        raise NotificationError('Install the Windows-Toasts dependency from requirements.txt.') from exc
    try:
        toast = Toast()
        toast.text_fields = [title, body]
        if launch_url:
            toast.launch_action = launch_url
        toast.audio = ToastAudio(silent=not sound)
        # A missing or invalid logo should not prevent an alert.
        try:
            toast.AddImage(ToastDisplayImage.fromPath(
                LOGO_FILE, altText='PHISHIELD logo', position=ToastImagePosition.AppLogo))
        except Exception:
            LOG.warning('Notification logo unavailable; sending alert without an embedded image.', exc_info=True)
        InteractableWindowsToaster('PHISHIELD', notifierAUMID=APP_ID).show_toast(toast)
    except Exception as exc:
        raise NotificationError('Windows could not accept the notification. Check Windows notification settings.') from exc


def send_test():
    """Explicit test bypasses source, risk and duplicate filters; respects saved sound."""
    with LOCK:
        settings = load_settings()
        _show_toast('PHISHIELD test notification', 'Desktop alert test. No email was analyzed.',
                    settings['sound_alerts'], 'http://127.0.0.1:5000/settings')


def notify_investigation(result, investigation_id, source):
    """Called only after a successful save, never by the standalone risk engine."""
    try:
        if not IS_WINDOWS:
            return False
        with LOCK:
            settings = load_settings()
            level = result.get('risk_level')
            if not eligible(settings, source, level):
                return False
            score = result.get('risk_score')
            if type(score) is not int or not 0 <= score <= 100:
                return False
            if type(investigation_id) is not int or investigation_id <= 0:
                return False
            identifier = (result.get('gmail_key') if source == 'gmail'
                          else (result.get('correlation') or {}).get('fingerprint'))
            key = (source, identifier or investigation_id)
            now = monotonic()
            while RECENT and now - next(iter(RECENT.values())) >= DEDUP_SECONDS:
                RECENT.popitem(last=False)
            if key in RECENT:
                return False
            # Never copy raw email text, subjects, sender addresses or links to the lock screen.
            origin = 'Gmail' if source == 'gmail' else 'Manual analysis'
            response_note = {'succeeded': ' Archived from Inbox.', 'failed': ' Archive not confirmed.',
                             'skipped': ' Archive skipped.'}.get(result.get('archive_outcome'), '') if source == 'gmail' else ''
            _show_toast(f'PHISHIELD: {level.lower()}-risk email detected',
                        f'{origin} | Risk {score}/100 | Investigation #{investigation_id}.'
                        + response_note + ' Click to review safely.', settings['sound_alerts'],
                        f'http://127.0.0.1:5000/investigations/{investigation_id}')
            RECENT[key] = now
            while len(RECENT) > MAX_RECENT:
                RECENT.popitem(last=False)
            return True
    except Exception:
        # A Windows failure must not undo a saved investigation or stop Gmail synchronization.
        LOG.warning('Desktop alert unavailable; analysis and storage are unaffected.')
        return False
