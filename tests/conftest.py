"""Prevent test cases from showing real notifications or using local preferences."""
from collections import OrderedDict
import pytest
from services import notification_service as notifications


@pytest.fixture(autouse=True)
def isolate_notifications(monkeypatch, tmp_path):
    monkeypatch.setattr(notifications, 'SETTINGS_FILE', tmp_path / 'notifications.json')
    monkeypatch.setattr(notifications, 'RECENT', OrderedDict())
    monkeypatch.setattr(notifications, '_show_toast', lambda *args: None)
