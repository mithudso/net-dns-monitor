"""Exercise the native callback boundary without registering any real keyboard shortcut."""

import ctypes as c
import threading

import pytest

from netdnsmonitor import freeze_shortcut as hotkey


class Carbon:
    def __init__(self, error=None):
        self.error = error
        self.id = (int.from_bytes(b"NDMF"), 1)
        self.closed = []
        self.handler = None

    def GetApplicationEventTarget(self):
        return None if self.error == "target" else 17

    def RegisterEventHotKey(self, key, modifiers, ident, target, flags, out):
        assert (key, modifiers, target, flags) == (0x03, 0x1900, 17, 1)
        assert (ident.signature, ident.id) == self.id
        if self.error == "conflict":
            return -9878
        c.cast(out, c.POINTER(c.c_void_p))[0] = 101
        return 0

    def InstallEventHandler(self, target, handler, count, events, data, out):
        assert (target, count, data) == (17, 1, None)
        event = c.cast(events, c.POINTER(hotkey._EventType))[0]
        assert (event.event_class, event.kind) == (int.from_bytes(b"keyb"), 5)
        if self.error == "handler":
            return -1
        if self.error == "missing":
            raise OSError
        self.handler = handler
        c.cast(out, c.POINTER(c.c_void_p))[0] = 102
        return 0

    def GetEventParameter(self, event, name, kind, actual, size, used, out):
        assert (name, kind) == (int.from_bytes(b"----"), int.from_bytes(b"hkid"))
        assert (actual, size, used) == (None, 8, None)
        if not event:
            return -1
        c.cast(out, c.POINTER(hotkey._HotKeyID))[0] = hotkey._HotKeyID(*self.id)
        return 0

    def UnregisterEventHotKey(self, key):
        self.closed.append(key.value)
        return 0

    def RemoveEventHandler(self, handler):
        if self.error == "busy":
            return -1
        self.closed.append(handler.value)
        return 0


def test_only_the_reserved_shortcut_reaches_the_mark_action():
    calls = []
    backend = Carbon()
    registration = hotkey.install(lambda: calls.append("freeze"), load=lambda: backend)
    assert registration is not None
    try:
        assert backend.handler(None, None, None) == -9874
        assert backend.handler(None, 9, None) == 0
        for wrong in [(42, 1), (backend.id[0], 2)]:
            backend.id = wrong
            assert backend.handler(None, 9, None) == -9874
        assert calls == ["freeze"]
    finally:
        registration.close()
        registration.close()
    assert backend.closed == [101, 102]
    assert registration not in hotkey._installed


@pytest.mark.parametrize(
    ("error", "released"),
    [("target", []), ("conflict", []), ("missing", [101]), ("handler", [101])],
)
def test_failed_install_releases_any_reservation_and_leaves_the_menu_available(error, released):
    backend = Carbon(error)
    assert hotkey.install(lambda: None, load=lambda: backend) is None
    assert backend.closed == released


def test_no_native_calls_off_the_app_thread_or_when_framework_missing():
    attempted = []

    def missing():
        attempted.append(True)
        raise OSError

    thread = threading.Thread(target=hotkey.install, args=(lambda: None,), kwargs={"load": missing})
    thread.start()
    thread.join()
    assert not attempted
    assert hotkey.install(lambda: None, load=missing) is None
    assert attempted == [True]


def test_callback_exception_is_contained_and_cleanup_can_retry():
    calls = []

    def fail():
        calls.append(True)
        raise ValueError("private details")

    backend = Carbon("busy")
    registration = hotkey.install(fail, load=lambda: backend)
    assert backend.handler(None, 9, None) == -9874
    registration.close()
    assert registration in hotkey._installed
    assert backend.handler(None, 9, None) == -9874
    assert calls == [True]
    backend.error = None
    registration.close()
    assert backend.closed == [101, 102]
    assert registration not in hotkey._installed
