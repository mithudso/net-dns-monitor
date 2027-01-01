"""UserNotifications delivery, with the framework and the bundle injected.

Nothing here touches Notification Centre: the backend is a fake and the bundle
probe is a lambda. What these cannot prove is that macOS draws a banner from the
signed app -- that needs the GUI session and is the owner's manual check.
"""

import threading
from types import SimpleNamespace

import pytest

from netdnsmonitor import notification_links, user_notify

APP_BUNDLE = ("com.example.netdnsmonitor", "/Applications/Net-DNS-Monitor.app")


@pytest.fixture(autouse=True)
def fresh_state():
    user_notify._reset_for_tests()
    yield
    user_notify._reset_for_tests()


class FakeBackend:
    """Holds the authorisation handler so a test decides when and how it answers."""

    def __init__(self, deliver_error=None, raise_on_authorize=None):
        self.auth_handler = None
        self.auth_requests = 0
        self.delivered = []
        self.deliver_error = deliver_error
        self.raise_on_authorize = raise_on_authorize

    def request_authorization(self, handler):
        self.auth_requests += 1
        if self.raise_on_authorize:
            raise self.raise_on_authorize
        self.auth_handler = handler

    def deliver(self, title, subtitle, message, identifier, handler):
        self.delivered.append((title, subtitle, message, identifier))
        handler(self.deliver_error)


def post(backend, bundle=APP_BUNDLE, title="T", subtitle="S", message="net down"):
    return user_notify.post(
        title, subtitle, message, backend_fn=lambda: backend, bundle_fn=lambda: bundle
    )


def test_granted_authorization_sends_the_held_banner():
    backend = FakeBackend()
    assert post(backend) == user_notify.STATUS_QUEUED
    # Nothing is sent until the user answers.
    assert backend.delivered == []
    backend.auth_handler(True, None)
    assert [d[:3] for d in backend.delivered] == [("T", "S", "net down")]
    assert backend.delivered[0][3]  # a request identifier


def test_a_second_post_after_a_grant_sends_without_asking_again():
    backend = FakeBackend()
    post(backend)
    backend.auth_handler(True, None)
    assert post(backend, message="again") == user_notify.STATUS_QUEUED
    assert backend.auth_requests == 1
    assert [d[2] for d in backend.delivered] == ["net down", "again"]
    assert backend.delivered[0][3] != backend.delivered[1][3]


def test_posts_while_the_answer_is_pending_are_held_not_dropped_or_duplicated_requests():
    backend = FakeBackend()
    post(backend, message="one")
    assert post(backend, message="two") == user_notify.STATUS_QUEUED
    assert backend.auth_requests == 1
    backend.auth_handler(True, None)
    assert [d[2] for d in backend.delivered] == ["one", "two"]


def test_denied_authorization_sends_nothing_and_later_posts_report_denied(capsys):
    backend = FakeBackend()
    assert post(backend) == user_notify.STATUS_QUEUED  # handed over, answer still unknown
    backend.auth_handler(False, None)
    assert backend.delivered == []
    assert "denied" in user_notify.last_outcome()
    # From here on the answer is known, so the status is never "queued".
    assert post(backend, message="later") == user_notify.STATUS_DENIED
    assert backend.delivered == []
    assert "denied" in capsys.readouterr().err


def test_authorization_error_is_retryable_and_does_not_mean_user_denial(capsys):
    backend = FakeBackend()
    post(backend)
    backend.auth_handler(False, "PRIVATE_MARKER")
    assert "authorization failed" in user_notify.last_outcome()
    assert post(backend, message="retry") == user_notify.STATUS_QUEUED
    assert backend.auth_requests == 2
    backend.auth_handler(True, None)
    assert [d[2] for d in backend.delivered] == ["net down", "retry"]
    assert "PRIVATE_MARKER" not in capsys.readouterr().err


def test_one_held_delivery_exception_does_not_discard_other_banners(capsys):
    class FirstFails(FakeBackend):
        def deliver(self, *args):
            if args[2] == "one":
                raise ValueError("PRIVATE_MARKER")
            super().deliver(*args)

    backend = FirstFails()
    post(backend, message="one")
    post(backend, message="two")
    backend.auth_handler(True, None)
    assert [d[2] for d in backend.delivered] == ["two"]
    assert user_notify.last_outcome() == "delivery failed (ValueError)"
    assert "PRIVATE_MARKER" not in capsys.readouterr().err


def test_concurrent_backend_factories_start_only_one_authorization_request():
    entered = threading.Event()
    release = threading.Event()
    broken = FakeBackend(raise_on_authorize=RuntimeError("PRIVATE_MARKER"))
    healthy = FakeBackend()
    outcomes = []

    def delayed_factory():
        entered.set()
        assert release.wait(5)
        return broken

    thread = threading.Thread(
        target=lambda: outcomes.append(
            user_notify.post(
                "T", "S", "delayed", backend_fn=delayed_factory, bundle_fn=lambda: APP_BUNDLE
            )
        )
    )
    thread.start()
    try:
        assert entered.wait(5)
        assert post(healthy, message="first") == user_notify.STATUS_QUEUED
    finally:
        release.set()
        thread.join(5)
    assert not thread.is_alive()
    assert outcomes == [user_notify.STATUS_QUEUED]
    assert broken.auth_requests == 0
    healthy.auth_handler(True, None)
    assert [d[2] for d in healthy.delivered] == ["first", "delayed"]


def test_failed_authorization_starter_preserves_other_queued_banners():
    entered = threading.Event()
    release = threading.Event()

    class BlockingFailure(FakeBackend):
        def request_authorization(self, handler):
            self.auth_handler = handler
            entered.set()
            assert release.wait(5)
            raise RuntimeError("PRIVATE_MARKER")

    broken = BlockingFailure()
    outcomes = []
    thread = threading.Thread(target=lambda: outcomes.append(post(broken, message="failed")))
    thread.start()
    try:
        assert entered.wait(5)
        assert post(broken, message="held") == user_notify.STATUS_QUEUED
    finally:
        release.set()
        thread.join(5)
    assert not thread.is_alive()
    assert outcomes == ["failed:RuntimeError"]
    healthy = FakeBackend()
    assert post(healthy, message="retry") == user_notify.STATUS_QUEUED
    # A callback from the failed request must not consume the new owner's queue.
    broken.auth_handler(False, None)
    healthy.auth_handler(True, None)
    assert [d[2] for d in healthy.delivered] == ["held", "retry"]


def test_unavailable_framework_is_a_status_not_an_exception():
    status = user_notify.post("T", "S", "m", backend_fn=lambda: None, bundle_fn=lambda: APP_BUNDLE)
    assert status == user_notify.STATUS_UNAVAILABLE


@pytest.mark.parametrize(
    "bundle",
    [
        (None, None),
        ("org.python.python", "/opt/homebrew/bin"),  # identifier but not an .app
        # Measured under Homebrew python3: the interpreter's own launcher bundle.
        (
            "org.python.python",
            "/opt/homebrew/Cellar/python@3.14/3.14.8/Frameworks/Python.framework/Versions/3.14/Resources/Python.app",
        ),
        (None, "/Applications/Net-DNS-Monitor.app"),  # .app but no identifier
        ("", "/Applications/Net-DNS-Monitor.app"),
    ],
)
def test_no_app_bundle_never_loads_or_calls_the_framework(bundle):
    def backend_fn():
        raise AssertionError("the framework must not be loaded without an app bundle")

    status = user_notify.post("T", "S", "m", backend_fn=backend_fn, bundle_fn=lambda: bundle)
    assert status == user_notify.STATUS_NO_BUNDLE


def test_a_bundle_probe_that_raises_means_no_bundle():
    def exploding():
        raise RuntimeError("no NSBundle")

    status = user_notify.post("T", "S", "m", backend_fn=lambda: FakeBackend(), bundle_fn=exploding)
    assert status == user_notify.STATUS_NO_BUNDLE


def test_backend_exception_becomes_a_class_name_never_the_message(capsys):
    backend = FakeBackend(raise_on_authorize=ValueError("webhook https://secret.example/token"))
    status = post(backend)
    assert status == "failed:ValueError"
    assert "secret.example" not in status
    assert "secret.example" not in capsys.readouterr().err


def test_a_failed_authorization_request_does_not_wedge_later_alerts():
    broken = FakeBackend(raise_on_authorize=RuntimeError())
    assert post(broken) == "failed:RuntimeError"
    healthy = FakeBackend()
    assert post(healthy) == user_notify.STATUS_QUEUED
    healthy.auth_handler(True, None)
    assert len(healthy.delivered) == 1


def test_backend_factory_that_raises_is_a_class_name_status():
    def exploding():
        raise OSError("dlopen failed")

    status = user_notify.post("T", "S", "m", backend_fn=exploding, bundle_fn=lambda: APP_BUNDLE)
    assert status == "failed:OSError"


def test_delivery_error_is_recorded_without_its_text():
    backend = FakeBackend(deliver_error="error")
    post(backend)
    backend.auth_handler(True, None)
    assert user_notify.last_outcome() == "delivery request failed"


def test_an_exception_while_sending_after_a_grant_stays_off_the_framework_thread():
    class ExplodingDeliver(FakeBackend):
        def deliver(self, *args):
            raise KeyError("detail that must not leak")

    backend = ExplodingDeliver()
    post(backend)
    backend.auth_handler(True, None)  # must not raise
    assert user_notify.last_outcome() == "delivery failed (KeyError)"


def test_has_app_bundle_requires_an_app_path_and_identifier():
    assert user_notify.has_app_bundle(lambda: APP_BUNDLE)
    assert not user_notify.has_app_bundle(lambda: ("com.example", "/usr/local/bin"))


def test_the_test_suite_stub_keeps_the_real_loader_unreachable():
    """conftest swaps the loader and bundle probe; this proves the swap is live."""
    assert user_notify.load_backend() is None
    assert user_notify._main_bundle() == (None, None)


def test_only_latest_incident_update_survives_authorization_prompt():
    backend = FakeBackend()
    for body, identifier in (
        ("Ping", "incident-A"),
        ("Other", None),
        ("DNS", "incident-A"),
        ("Separate", "incident-B"),
        ("Recovered", "incident-A"),
    ):
        assert (
            user_notify.post(
                "Monitor",
                "",
                body,
                backend_fn=lambda: backend,
                bundle_fn=lambda: APP_BUNDLE,
                identifier=identifier,
            )
            == user_notify.STATUS_QUEUED
        )
    backend.auth_handler(True, None)
    assert backend.auth_requests == 1
    assert [row[2] for row in backend.delivered] == ["Other", "Separate", "Recovered"]
    assert [row[3] for row in backend.delivered[1:]] == ["incident-B", "incident-A"]


def test_successive_native_requests_reuse_the_episode_identifier():
    backend = FakeBackend()
    for body in ("Missed reply", "Confirmed", "Recovered"):
        user_notify.post(
            "Monitor",
            "",
            body,
            backend_fn=lambda: backend,
            bundle_fn=lambda: APP_BUNDLE,
            identifier="incident-A",
        )
        if len(backend.delivered) == 0:
            backend.auth_handler(True, None)
    assert [row[3] for row in backend.delivered] == ["incident-A"] * 3


def _response(action, key):
    request = SimpleNamespace(identifier=lambda: key)
    notification = SimpleNamespace(request=lambda: request)
    return SimpleNamespace(notification=lambda: notification, actionIdentifier=lambda: action)


def test_native_delegate_click_runs_on_main_queue_and_acknowledges_once():
    # Exercise the real ObjC selector and block metadata without constructing
    # a notification center, requesting permission or touching the user's UI.
    import objc

    objc.loadBundle("UserNotifications", {}, bundle_path=user_notify.FRAMEWORK_PATH)
    center = SimpleNamespace()
    center.setDelegate_ = lambda d: setattr(center, "delegate", d)
    backend = user_notify._PyObjCBackend(center, None, None)
    delivered, queued, completed = [], [], []
    assert user_notify.install_response_handler(
        delivered.append, backend_fn=lambda: backend, bundle_fn=lambda: APP_BUNDLE
    )
    delegate = center.delegate
    assert user_notify._response_delegate is delegate
    assert user_notify._auth_state == user_notify._AUTH_UNKNOWN
    delegate.dispatch = queued.append
    click = delegate.userNotificationCenter_didReceiveNotificationResponse_withCompletionHandler_
    present = delegate.userNotificationCenter_willPresentNotification_withCompletionHandler_
    assert len(click.__metadata__()["arguments"][4]["callable"]["arguments"]) == 1
    assert len(present.__metadata__()["arguments"][4]["callable"]["arguments"]) == 2
    key = notification_links.identifier()
    click(None, _response(delegate.default_action, key), lambda: completed.append("click"))
    assert not delivered and completed == ["click"]
    queued.pop()()
    assert delivered == [key]
    present(None, None, completed.append)
    assert completed == ["click", 24]


@pytest.mark.parametrize(
    ("action", "key"),
    [
        ("dismissed", "incident-" + "7" * 32),
        ("open", "incident-../../private.example"),
        ("open", "incident-" + "0" * 33),
        ("open", "unrelated"),
    ],
)
def test_dismissed_unrelated_and_invalid_responses_are_only_acknowledged(action, key):
    queued, completed = [], []
    user_notify._receive(
        _response(action, key), "open", pytest.fail, queued.append, lambda: completed.append(1)
    )
    assert not queued and completed == [1]


def test_response_failure_does_not_raise_or_log_native_error_text(capsys):
    completed = []

    def fail(*_):
        raise OSError("private.example")

    def immediate(callback):
        callback()

    for dispatch in (fail, immediate):
        user_notify._receive(
            _response("open", notification_links.identifier()),
            "open",
            fail,
            dispatch,
            lambda: completed.append(1),
        )
    assert completed == [1, 1]
    err = capsys.readouterr().err
    assert "OSError" in err and "private.example" not in err


def test_click_delegate_unavailable_does_not_block_launch_or_send(capsys):
    attempts = []

    def fail():
        attempts.append(1)
        raise ValueError("private.example")

    assert not user_notify.install_response_handler(
        pytest.fail, backend_fn=fail, bundle_fn=lambda: (None, None)
    )
    assert not attempts
    assert not user_notify.install_response_handler(
        pytest.fail, backend_fn=fail, bundle_fn=lambda: APP_BUNDLE
    )
    assert attempts == [1]
    assert "private.example" not in capsys.readouterr().err
    assert post(FakeBackend()) == user_notify.STATUS_QUEUED
