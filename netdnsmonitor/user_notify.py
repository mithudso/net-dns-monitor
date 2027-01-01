"""Post a banner through UserNotifications (`UNUserNotificationCenter`).

`rumps.notification` goes through `NSUserNotificationCenter`, deprecated since
macOS 11 and the thing a reviewer can cite under Guideline 2.4.5(viii). This
module replaces it. `requirements.txt` stays at four packages, so there is no
`pyobjc-framework-UserNotifications`: the framework is loaded with
`objc.loadBundle` from the system path, which `pyobjc-framework-Cocoa`'s `objc`
already provides.

**The status is what was handed over, never "delivered".** `post` returns one
of the `STATUS_*` codes or `failed:<ExceptionClassName>`:

- `queued` -- the request reached UserNotifications, or is waiting for the
  authorisation answer and will be sent if it is granted. Whether macOS then
  draws a banner (Focus mode, per-app settings) is not observable here.
- `denied` -- the user refused notifications for this app. Nothing is sent, and
  the caller must not report the alert as delivered.
- `no-bundle` -- the process is not running from an `.app` bundle with a bundle
  identifier. `UNUserNotificationCenter.currentNotificationCenter()` raises or
  crashes the process in that case (plain `python3`, the CLI, pytest), so it is
  never called.
- `unavailable` -- the framework or its classes could not be loaded.

**Authorisation is asynchronous.** `requestAuthorizationWithOptions:` answers on
a background queue, and `post` runs on the main run loop inside a tick, so it
cannot wait. The first call starts the request and holds its notification; the
completion handler sends it on a grant and records `denied` on user refusal.
An authorization error keeps held notifications for a later retry. Later calls
read the recorded answer.

Every side effect enters as a parameter with a real default (`backend_fn`,
`bundle_fn`), so each path is testable offline. Nothing here raises, and no
status carries an exception message.
"""

import contextlib
import sys
import threading
import uuid
from functools import cache
from typing import Callable, Optional, Protocol

from . import notification_links

STATUS_QUEUED = "queued"
STATUS_DENIED = "denied"
STATUS_NO_BUNDLE = "no-bundle"
STATUS_UNAVAILABLE = "unavailable"

FRAMEWORK_PATH = "/System/Library/Frameworks/UserNotifications.framework"
# UNAuthorizationOptionAlert | UNAuthorizationOptionSound (4 | 2).
AUTH_OPTIONS = 4 | 2

_AUTH_UNKNOWN = "unknown"
_AUTH_PENDING = "pending"
_AUTH_GRANTED = "granted"
_AUTH_DENIED = "denied"


class Backend(Protocol):
    """The calls this module needs from UserNotifications."""

    def install_handler(self, handler: Callable[[str], None]) -> object: ...

    def request_authorization(self, handler: Callable[[bool, Optional[str]], None]) -> None: ...

    def deliver(
        self,
        title: str,
        subtitle: str,
        message: str,
        identifier: str,
        handler: Callable[[Optional[str]], None],
    ) -> None: ...


BackendFn = Callable[[], Optional[Backend]]
# (bundle identifier, bundle path) of the running process.
BundleFn = Callable[[], tuple[Optional[str], Optional[str]]]

_lock = threading.Lock()
_auth_state = _AUTH_UNKNOWN
_auth_request: Optional[object] = None
_held: list[tuple[str, str, str, Optional[str]]] = []
_last_outcome = ""
# UNUserNotificationCenter.delegate is weak. Retain it through cold launches
# and subsequent posts, which each get a fresh backend for the same center.
_response_delegate: Optional[object] = None


def _log(message: str) -> None:
    # A diagnostic stream failure must not escape an asynchronous native callback.
    with contextlib.suppress(Exception):
        print(f"[user_notify] {message}", file=sys.stderr, flush=True)


def _main_bundle() -> tuple[Optional[str], Optional[str]]:
    import AppKit

    bundle = AppKit.NSBundle.mainBundle()
    identifier = bundle.bundleIdentifier()
    path = bundle.bundlePath()
    return (str(identifier) if identifier else None, str(path) if path else None)


def has_app_bundle(bundle_fn: BundleFn = _main_bundle) -> bool:
    """True only for an `.app` bundle with an identifier.

    Measured: under a Homebrew framework `python3`, `NSBundle.mainBundle()`
    reports `org.python.python` at `.../Python.framework/.../Python.app`. That
    passes an identifier-and-`.app` test, yet it is the interpreter's launcher,
    not this application: banners would carry Python's identity and the
    authorisation prompt would be for Python. It is treated as no bundle.
    """
    try:
        identifier, path = bundle_fn()
    except Exception:  # noqa: BLE001 - unknown means no bundle
        return False
    if not identifier or not path or not str(path).endswith(".app"):
        return False
    return not (str(identifier).startswith("org.python.") or "/Python.framework/" in str(path))


def _receive(
    response,
    default_action: str,
    handler: Callable[[str], None],
    dispatch: Callable[[Callable[[], None]], None],
    done: Callable[[], None],
) -> None:
    """Route only a click on the notification itself. Never route a dismissal."""
    try:
        if response.actionIdentifier() != default_action:
            return
        key = str(response.notification().request().identifier())
        if not notification_links.valid(key):
            return

        def open_incident() -> None:
            try:
                handler(key)
            except Exception as exc:  # noqa: BLE001 - do not escape the AppKit queue
                _log(f"Cannot open incident ({type(exc).__name__})")

        # The response may arrive on a background thread. Copy only the
        # opaque ID and finish the native callback without waiting for I/O.
        dispatch(open_incident)
    except Exception as exc:  # noqa: BLE001 - always acknowledge a native response
        _log(f"Notification response unavailable ({type(exc).__name__})")
    finally:
        done()


@cache
def _delegate_class():
    import objc
    from Foundation import NSObject

    # Register against the base class before PyObjC constructs the delegate.
    # The response block takes no arguments, the presentation block a mask.
    for method, args in (
        (b"didReceiveNotificationResponse", {}),
        (b"willPresentNotification", {1: {"type": objc._C_NSUInteger}}),
    ):
        objc.registerMetaDataForSelector(
            b"NSObject",
            b"userNotificationCenter:" + method + b":withCompletionHandler:",
            {
                "arguments": {
                    4: {
                        "callable": {
                            "retval": {"type": b"v"},
                            "arguments": {0: {"type": b"^v"}, **args},
                        }
                    }
                }
            },
        )

    class NDMNotificationDelegate(NSObject):
        @objc.typedSelector(b"v@:@@@?")
        def userNotificationCenter_didReceiveNotificationResponse_withCompletionHandler_(
            self, center, response, done
        ):
            _receive(response, self.default_action, self.handler, self.dispatch, done)

        @objc.typedSelector(b"v@:@@@?")
        def userNotificationCenter_willPresentNotification_withCompletionHandler_(
            self, center, notification, done
        ):
            # Keep banners available when this menu bar app has focus.
            done((1 << 3) | (1 << 4))  # List | Banner (macOS 11 and later)

    return NDMNotificationDelegate


class _PyObjCBackend:
    """The real UserNotifications calls. Built only inside an app bundle."""

    def __init__(self, center, content_cls, request_cls) -> None:
        self._center = center
        self._content_cls = content_cls
        self._request_cls = request_cls

    def install_handler(self, handler: Callable[[str], None]) -> object:
        import objc
        from Foundation import NSBundle, NSOperationQueue

        namespace: dict = {}
        name = "UNNotificationDefaultActionIdentifier"
        objc.loadBundleVariables(
            NSBundle.bundleWithPath_(FRAMEWORK_PATH), namespace, [(name, b"@")]
        )
        delegate = _delegate_class().alloc().init()
        delegate.default_action = namespace[name]
        delegate.handler = handler
        delegate.dispatch = NSOperationQueue.mainQueue().addOperationWithBlock_
        self._center.setDelegate_(delegate)
        return delegate

    def request_authorization(self, handler) -> None:
        def completion(granted, error):
            # The error is an NSError; only its presence is reported.
            handler(bool(granted), "error" if error is not None else None)

        self._center.requestAuthorizationWithOptions_completionHandler_(AUTH_OPTIONS, completion)

    def deliver(self, title, subtitle, message, identifier, handler) -> None:
        content = self._content_cls.alloc().init()
        content.setTitle_(title)
        content.setSubtitle_(subtitle)
        content.setBody_(message)
        if identifier.startswith("incident-"):
            content.setThreadIdentifier_("connection-incidents")
        request = self._request_cls.requestWithIdentifier_content_trigger_(
            identifier, content, None
        )

        def completion(error):
            handler("error" if error is not None else None)

        self._center.addNotificationRequest_withCompletionHandler_(request, completion)


def load_backend() -> Optional[Backend]:
    """Load UserNotifications from the system path, or None when it cannot be.

    The completion-handler block signatures are registered by hand: loading a
    framework with `objc.loadBundle` brings no PyObjC metadata, so without it a
    Python callable cannot be turned into the block the selector expects.
    """
    try:
        import objc

        namespace: dict = {}
        objc.loadBundle("UserNotifications", namespace, bundle_path=FRAMEWORK_PATH)
        center_cls = objc.lookUpClass("UNUserNotificationCenter")
        content_cls = objc.lookUpClass("UNMutableNotificationContent")
        request_cls = objc.lookUpClass("UNNotificationRequest")
        objc.registerMetaDataForSelector(
            b"UNUserNotificationCenter",
            b"requestAuthorizationWithOptions:completionHandler:",
            {
                "arguments": {
                    3: {
                        "callable": {
                            "retval": {"type": b"v"},
                            "arguments": {0: {"type": b"^v"}, 1: {"type": b"Z"}, 2: {"type": b"@"}},
                        }
                    }
                }
            },
        )
        objc.registerMetaDataForSelector(
            b"UNUserNotificationCenter",
            b"addNotificationRequest:withCompletionHandler:",
            {
                "arguments": {
                    3: {
                        "callable": {
                            "retval": {"type": b"v"},
                            "arguments": {0: {"type": b"^v"}, 1: {"type": b"@"}},
                        }
                    }
                }
            },
        )
        return _PyObjCBackend(center_cls.currentNotificationCenter(), content_cls, request_cls)
    except Exception as exc:  # noqa: BLE001 - unavailable is a status, not a crash
        _log(f"UserNotifications unavailable ({type(exc).__name__})")
        return None


def install_response_handler(
    handler: Callable[[str], None],
    *,
    backend_fn: Optional[BackendFn] = None,
    bundle_fn: Optional[BundleFn] = None,
) -> bool:
    """Install before the application finishes launching, without requesting permission."""
    global _response_delegate
    try:
        if not has_app_bundle(bundle_fn or _main_bundle):
            return False
        backend = (backend_fn or load_backend)()
        if backend is None:
            return False
        _response_delegate = backend.install_handler(handler)
        return True
    except Exception as exc:  # noqa: BLE001 - ordinary alerts remain usable
        _log(f"Notification click handler unavailable ({type(exc).__name__})")
        return False


def _record(outcome: str) -> None:
    global _last_outcome
    _last_outcome = outcome
    _log(outcome)


def last_outcome() -> str:
    """The most recent asynchronous result, for the log and the owner's check."""
    return _last_outcome


def _hold(notification):
    # While the authorization sheet is open, only the latest state of one
    # incident is useful. Never discard unrelated, individually queued alerts.
    identifier = notification[3]
    if identifier:
        _held[:] = [item for item in _held if item[3] != identifier]
    _held.append(notification)


def _send(backend: Backend, title: str, subtitle: str, message: str, identifier=None) -> None:
    def done(error: Optional[str]) -> None:
        if error:
            _record("delivery request failed")

    backend.deliver(title, subtitle, message, identifier or str(uuid.uuid4()), done)


def post(
    title: str,
    subtitle: str,
    message: str,
    backend_fn: BackendFn = load_backend,
    bundle_fn: BundleFn = _main_bundle,
    *,
    identifier: Optional[str] = None,
) -> str:
    """Hand a banner to UserNotifications and return a status code. Never raises."""
    global _auth_state, _auth_request
    try:
        if not has_app_bundle(bundle_fn):
            return STATUS_NO_BUNDLE
        with _lock:
            if _auth_state == _AUTH_DENIED:
                return STATUS_DENIED
            if _auth_state == _AUTH_PENDING:
                _hold((title, subtitle, message, identifier))
                return STATUS_QUEUED

        backend = backend_fn()
        if backend is None:
            return STATUS_UNAVAILABLE

        notification = (title, subtitle, message, identifier)
        with _lock:
            # Backend construction may yield to another poster. Only one caller
            # may own the pending request, including its failure cleanup.
            if _auth_state == _AUTH_DENIED:
                return STATUS_DENIED
            if _auth_state == _AUTH_PENDING:
                _hold(notification)
                return STATUS_QUEUED
            granted_already = _auth_state == _AUTH_GRANTED
            if not granted_already:
                request = object()
                _auth_request = request
                _auth_state = _AUTH_PENDING
                _hold(notification)

        if granted_already:
            _send(backend, *notification)
            return STATUS_QUEUED

        def answered(granted: bool, error: Optional[str]) -> None:
            global _auth_state, _auth_request
            with _lock:
                if _auth_request is not request:
                    return
                _auth_request = None
                if error is not None:
                    # An API failure is not user refusal. Retain queued banners
                    # for the next authorization attempt, with no error text.
                    _auth_state = _AUTH_UNKNOWN
                    _record("notification authorization failed")
                    return
                _auth_state = _AUTH_GRANTED if granted else _AUTH_DENIED
                held = list(_held)
                _held.clear()
            if not granted:
                _record("notification authorization denied")
                return
            for item in held:
                try:
                    _send(backend, *item)
                except Exception as exc:  # noqa: BLE001 - runs on a framework thread
                    _record(f"delivery failed ({type(exc).__name__})")

        try:
            backend.request_authorization(answered)
        except Exception:
            # Left pending forever would swallow every later alert silently.
            with _lock:
                if _auth_request is request:
                    _auth_request = None
                    _auth_state = _AUTH_UNKNOWN
                    # This post returns failure. Other posts already returned
                    # queued and must survive until a later request can retry.
                    _held[:] = [item for item in _held if item is not notification]
            raise
        return STATUS_QUEUED
    except Exception as exc:  # noqa: BLE001 - nothing may raise out of a tick
        return f"failed:{type(exc).__name__}"


def _reset_for_tests() -> None:
    global _auth_state, _auth_request, _last_outcome, _response_delegate
    with _lock:
        _auth_state = _AUTH_UNKNOWN
        _auth_request = None
        _held.clear()
    _last_outcome = ""
    _response_delegate = None
