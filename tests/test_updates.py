"""Offline update tests. Only temporary trees are exchanged, never running apps."""

import hashlib
import io
import json
import plistlib
import sys
from pathlib import Path

import pytest

from netdnsmonitor import updates

IMAGE = b"local image fixture"
DIGEST = hashlib.sha256(IMAGE).hexdigest()
TEAM = "ABCDE12345"


def make_bundle(path, *, edition="free", version="1.2", build=2, team=TEAM):
    (path / "Contents").mkdir(parents=True, exist_ok=True)
    info = dict(
        NDMEdition=edition,
        NDMTeamIdentifier=team,
        CFBundleIdentifier=f"com.net-dns-monitor.{edition}",
        CFBundleVersion=str(build),
        CFBundleShortVersionString=version,
        LSMinimumSystemVersion="26.0",
    )
    (path / "Contents/Info.plist").write_bytes(plistlib.dumps(info))
    return updates._bundle(path)


def feed(**overrides):
    return json.dumps(
        dict(
            dict(
                edition="free",
                version="1.3",
                build=3,
                notes="Improved reports.",
                minimum_macos="26.0",
                sha256=DIGEST,
            ),
            **overrides,
        )
    ).encode()


@pytest.fixture(autouse=True)
def clear_pending():
    yield
    updates.apply_pending(verify=lambda *a: None, swap=lambda *a: None)


def fake_release(tmp_path, edition="free", *, offered=None, candidate=None):
    current = make_bundle(tmp_path / updates.APP_NAME, edition=edition)
    calls = []

    def fetch(channel, *, output=None, key=""):
        calls.append(("fetch", channel, bool(output), bool(key)))
        if output is None:
            assert not key
            return feed(edition=edition, **(offered or {}))
        assert key == ("a" * 64 if edition == "premium" else "")
        output.write_bytes(IMAGE)
        return bytes.fromhex(DIGEST)

    def verify(path, team, identifier, *, disk=False):
        assert team == TEAM
        assert identifier == current.identifier + (".disk" if disk else "")
        calls.append(("verify", "image" if disk else "app"))

    def copy(image, destination):
        assert image.read_bytes() == IMAGE
        calls.append(("copy",))
        attrs = dict(edition=edition, build=3, version="1.3")
        attrs.update(candidate or {})
        make_bundle(destination, **attrs)

    args = dict(
        running=lambda: current,
        fetch=fetch,
        verify=verify,
        copy_image=copy,
        macos=lambda: "26.1",
        order_key=lambda: "a" * 64,
    )
    return current, calls, args


def test_source_and_sandbox_never_open_network(monkeypatch):
    for sandbox in ("", "sandbox"):
        monkeypatch.setenv("APP_SANDBOX_CONTAINER_ID", sandbox)
        assert not updates.is_supported()
        result = updates.check_for_updates(fetch=lambda *args: pytest.fail("unexpected request"))
        assert result.status == "disabled"


@pytest.mark.parametrize(
    "data",
    [
        {"edition": "premium"},
        {"build": True},
        {"build": "3"},
        {"build": 0},
        {"sha256": "bad"},
        {"version": "1.3rc"},
        {"notes": ""},
        {"notes": "a" * 4001},
        {"minimum_macos": "bogus"},
    ],
)
def test_invalid_feed_is_rejected_before_download(tmp_path, data):
    current = make_bundle(tmp_path / updates.APP_NAME)
    with pytest.raises(ValueError):
        updates._offer(current, feed(**data), "26.0")


@pytest.mark.parametrize(
    ("values", "status"),
    [
        ({"version": "1.10"}, "available"),
        ({"version": "1.2.0"}, "available"),
        ({"version": "1.1.9"}, "current"),
        ({"build": 2}, "current"),
        ({"build": 1, "version": "2.0"}, "current"),
        ({"minimum_macos": "27.0"}, "disabled"),
    ],
)
def test_numeric_versions_require_monotonic_build_and_compatible_os(tmp_path, values, status):
    current = make_bundle(tmp_path / updates.APP_NAME)
    assert updates._offer(current, feed(**values), "26.0").status == status


@pytest.mark.parametrize("edition", ["free", "premium"])
def test_confirmed_update_is_verified_before_mount_and_rechecked_on_quit(tmp_path, edition):
    current, calls, args = fake_release(tmp_path, edition)
    result = updates.check_for_updates(**args)
    assert (result.status, result.version, result.notes) == (
        "available",
        "1.3",
        "Improved reports.",
    )
    assert calls == [("verify", "app"), ("fetch", edition, False, False)]
    ready = updates.check_for_updates(**args, install=True, expected=result)
    assert ready.status == "ready"
    assert calls[-4:] == [
        ("fetch", edition, True, edition == "premium"),
        ("verify", "image"),
        ("copy",),
        ("verify", "app"),
    ]
    assert updates._bundle(current.path) == current
    if sys.platform == "darwin":
        assert updates.apply_pending(verify=args["verify"]).status == "installed"
        assert updates._bundle(current.path).build == 3
        assert calls[-1] == ("verify", "app")
        assert updates.apply_pending().status == "disabled"


def test_opt_in_is_checked_before_fetch_and_again_at_quit(tmp_path):
    current, calls, args = fake_release(tmp_path)
    args.update(automatic=True, install=True)
    assert updates.check_for_updates(**args).status == "disabled"
    assert calls == []
    permitted = True
    assert updates.check_for_updates(**args, consent=lambda: permitted).status == "ready"
    permitted = False
    assert (
        updates.apply_pending(
            verify=args["verify"], swap=lambda *a: pytest.fail("consent withdrawn")
        ).status
        == "disabled"
    )
    assert updates._bundle(current.path) == current


def test_manual_approval_is_bound_to_feed_and_release_notes(tmp_path):
    current, calls, args = fake_release(tmp_path)
    old = updates._offer(current, feed(notes="Other version"), "26.0")
    assert updates.check_for_updates(**args, install=True, expected=old).status == "error"
    assert not any(entry[0] == "copy" for entry in calls)


def test_premium_download_rejects_missing_order_key(tmp_path):
    _, calls, args = fake_release(tmp_path, "premium")
    args["order_key"] = lambda: None
    result = updates.check_for_updates(**args, automatic=True, install=True, consent=lambda: True)
    assert result.status == "error" and "order key" in result.message
    assert calls == [("verify", "app"), ("fetch", "premium", False, False)]


@pytest.mark.parametrize(
    "attrs",
    [
        {"edition": "premium"},
        {"team": "OTHER12345"},
        {"version": "1.4"},
        {"build": 2},
        {"build": 4},
    ],
)
def test_wrong_installer_cannot_replace_the_app(tmp_path, attrs):
    current, _, args = fake_release(tmp_path, candidate=attrs)
    assert (
        updates.check_for_updates(**args, automatic=True, install=True, consent=lambda: True).status
        == "error"
    )
    assert updates.apply_pending().status == "disabled"
    assert updates._bundle(current.path) == current


def test_bad_digest_never_mounts_image(tmp_path):
    _, calls, args = fake_release(tmp_path, offered={"sha256": "a" * 64})
    assert (
        updates.check_for_updates(**args, automatic=True, install=True, consent=lambda: True).status
        == "error"
    )
    assert ("copy",) not in calls


def test_invalid_image_signature_never_mounts_or_echoes_errors(tmp_path):
    _, calls, args = fake_release(tmp_path)

    def verify(*args, disk=False):
        if disk:
            raise OSError("private receipt")

    args["verify"] = verify
    result = updates.check_for_updates(**args, automatic=True, install=True, consent=lambda: True)
    assert result.status == "error" and "private receipt" not in repr(result)
    assert ("copy",) not in calls


def test_modified_candidate_is_rejected_at_quit(tmp_path):
    current, _, args = fake_release(tmp_path)
    assert (
        updates.check_for_updates(**args, automatic=True, install=True, consent=lambda: True).status
        == "ready"
    )
    make_bundle(updates._pending.staged, build=4)
    assert (
        updates.apply_pending(verify=args["verify"], swap=lambda *a: pytest.fail("modified")).status
        == "error"
    )
    assert updates._bundle(current.path) == current


def test_replacing_an_independently_upgraded_app_is_refused(tmp_path):
    current, _, args = fake_release(tmp_path)
    assert (
        updates.check_for_updates(**args, automatic=True, install=True, consent=lambda: True).status
        == "ready"
    )
    newer = make_bundle(current.path, build=9)
    assert (
        updates.apply_pending(
            verify=args["verify"], swap=lambda *a: pytest.fail("replaced newer version")
        ).status
        == "error"
    )
    assert updates._bundle(current.path) == newer


@pytest.mark.parametrize("disk", [False, True])
def test_signature_requires_matching_developer_id_and_gatekeeper(disk):
    calls = []
    updates.verify_signature(
        Path("artifact"),
        TEAM,
        "com.net-dns-monitor.free",
        disk=disk,
        run=lambda *args: calls.append(args),
    )
    requirement = calls[0][calls[0].index("-R") + 1]
    assert "anchor apple generic" in requirement
    assert TEAM in requirement and "1.2.840.113635.100.6.1.13" in requirement
    assert 'identifier "com.net-dns-monitor.free"' in requirement
    assert calls[1][0] == "/usr/sbin/spctl"
    assert ("open" if disk else "execute") in calls[1]


@pytest.mark.parametrize(
    ("status", "content", "error"), [(302, b"", OSError), (200, b"0" * 32769, ValueError)]
)
def test_metadata_refuses_redirects_and_large_responses(status, content, error):
    calls = []

    class Connection:
        def __init__(self, host, timeout):
            assert host == "netdnsmonitor.com"

        def request(self, method, path, headers):
            calls.append((method, path, headers))

        def getresponse(self):
            response = io.BytesIO(content)
            response.status = status
            return response

        def close(self):
            calls.append("closed")

    with pytest.raises(error):
        updates._fetch("premium", connect=Connection)
    assert calls == [("GET", "/updates/premium", {}), "closed"]
