"""One system hot key for marking a freeze, without monitoring keyboard input."""

from __future__ import annotations

import ctypes as c
import threading
from collections.abc import Callable

# Carbon Events constants. Registering exclusively fails on an existing
# reservation instead of making the same press fire two applications.
_ANSI_F = 0x03
_MODIFIERS = (1 << 12) | (1 << 11) | (1 << 8)  # Control, Option, Command
_EXCLUSIVE = 1
_SIGNATURE = int.from_bytes(b"NDMF")
_KEYBOARD = int.from_bytes(b"keyb")
_PRESSED = 5
_DIRECT_OBJECT = int.from_bytes(b"----")
_HOT_KEY_ID = int.from_bytes(b"hkid")
_UNHANDLED = -9874
_API_ERRORS = (AttributeError, OSError, TypeError, c.ArgumentError, MemoryError)


class _HotKeyID(c.Structure):
    _fields_ = [("signature", c.c_uint32), ("id", c.c_uint32)]


class _EventType(c.Structure):
    _fields_ = [("event_class", c.c_uint32), ("kind", c.c_uint32)]


_Handler = c.CFUNCTYPE(c.c_int32, c.c_void_p, c.c_void_p, c.c_void_p)


def _carbon() -> c.CDLL:
    framework = c.CDLL("/System/Library/Frameworks/Carbon.framework/Carbon")
    ref, code, count = c.c_void_p, c.c_uint32, c.c_ulong
    out = c.POINTER(ref)
    framework.GetApplicationEventTarget.argtypes = []
    framework.GetApplicationEventTarget.restype = ref
    # ItemCount and ByteCount are unsigned long in the 64-bit macOS ABI.
    for fn, args in (
        (framework.RegisterEventHotKey, [code, code, _HotKeyID, ref, code, out]),
        (framework.UnregisterEventHotKey, [ref]),
        (framework.InstallEventHandler, [ref, _Handler, count, c.POINTER(_EventType), ref, out]),
        (framework.RemoveEventHandler, [ref]),
        (framework.GetEventParameter, [ref, code, code, ref, count, ref, c.POINTER(_HotKeyID)]),
    ):
        fn.argtypes = args
        fn.restype = c.c_int32
    return framework


# Carbon retains a raw function pointer. Keep the trampoline alive until the
# handler is actually removed, even if a caller drops the registration.
_installed: set[Shortcut] = set()


class Shortcut:
    def __init__(self, framework: c.CDLL, callback: Callable[[], object]):
        self._framework = framework
        self._callback: Callable[[], object] | None = callback
        self._entry = _Handler(self._pressed)
        self._key = c.c_void_p()
        self._handler = c.c_void_p()

    def _start(self) -> bool:
        target = self._framework.GetApplicationEventTarget()
        if not target:
            return False
        status = self._framework.RegisterEventHotKey(
            _ANSI_F, _MODIFIERS, _HotKeyID(_SIGNATURE, 1), target, _EXCLUSIVE, c.byref(self._key)
        )
        if status or not self._key:
            return False
        event = _EventType(_KEYBOARD, _PRESSED)
        status = self._framework.InstallEventHandler(
            target, self._entry, 1, c.byref(event), None, c.byref(self._handler)
        )
        return status == 0 and bool(self._handler)

    def _pressed(self, _next: int, event: int, _data: int) -> int:
        try:
            if self._callback is None:
                return _UNHANDLED
            key = _HotKeyID()
            status = self._framework.GetEventParameter(
                event, _DIRECT_OBJECT, _HOT_KEY_ID, None, c.sizeof(key), None, c.byref(key)
            )
            if status or (key.signature, key.id) != (_SIGNATURE, 1):
                return _UNHANDLED
            self._callback()
        except Exception:  # noqa: BLE001 - never unwind through a native callback
            return _UNHANDLED
        return 0

    def close(self) -> None:
        """Disable callbacks and release both registrations on the app thread."""
        self._callback = None
        if threading.current_thread() is not threading.main_thread():
            return
        for handle, name in (
            (self._key, "UnregisterEventHotKey"),
            (self._handler, "RemoveEventHandler"),
        ):
            try:
                if handle and not getattr(self._framework, name)(handle):
                    handle.value = None
            except _API_ERRORS:
                # Leave the handle pinned so a later close can retry.
                continue
        if not self._handler and not self._key:
            _installed.discard(self)


def install(
    callback: Callable[[], object], *, load: Callable[[], c.CDLL] = _carbon
) -> Shortcut | None:
    """Use the menu fallback if macOS cannot reserve Control-Option-Command-F."""
    if threading.current_thread() is not threading.main_thread():
        return None
    shortcut = None
    try:
        shortcut = Shortcut(load(), callback)
        _installed.add(shortcut)
        if shortcut._start():
            return shortcut
    except _API_ERRORS:
        pass
    if shortcut is not None:
        shortcut.close()
    return None
