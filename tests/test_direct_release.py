"""Exercise the direct builder without invoking Apple's release services."""

from argparse import Namespace
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from scripts import build_direct_release as direct


def test_edition_stamp_and_isolation(tmp_path):
    source = {"netdnsmonitor/app.py": b"# demo\n"}
    direct.stage_source(tmp_path / "free", source, "Free")
    direct.stage_source(tmp_path / "premium", source, "Premium")
    assert (tmp_path / "free" / direct.EDITION_FILE).read_text() == "EDITION = 'free'\n"
    assert (tmp_path / "premium" / direct.EDITION_FILE).read_text() == "EDITION = 'direct'\n"
    assert "updates" in direct.mac.STORE_OMITTED_MODULES


def test_source_zip_compatibility_and_immutable_artifacts(tmp_path, monkeypatch):
    monkeypatch.setattr(direct, "source_paths", lambda: ["setup.py", "netdnsmonitor/app.py"])
    direct.build(tmp_path)
    assert len(list(tmp_path.glob("*.zip"))) == 2
    for path in tmp_path.glob("*.zip"):
        with ZipFile(path) as archive:
            assert archive.testzip() is None
            stamp = archive.read(f"{path.stem}/{direct.EDITION_FILE}")
            assert stamp == (
                b"EDITION = 'free'\n" if "Free" in path.name else b"EDITION = 'direct'\n"
            )
            assert (
                archive.read(f"{path.stem}/config.yaml")
                == direct.read_source("config.example.yaml")[0]
            )
    with pytest.raises(FileExistsError):
        direct.build(tmp_path)


def test_release_identity_must_be_a_matching_developer_id_application():
    label = "Developer ID Application: Demo (ABCDE12345)"
    assert direct.check_release_identity(label, f'1) abc "{label}"') == "ABCDE12345"
    for value in ("-", "Apple Distribution: Demo (ABCDE12345)", label + " trailing"):
        with pytest.raises(SystemExit):
            direct.check_release_identity(value, f'1) abc "{value}"')
    with pytest.raises(SystemExit):
        direct.check_release_identity(label, "0 valid identities")


def test_release_signatures_use_runtime_and_timestamp(monkeypatch):
    calls = []
    monkeypatch.setattr(direct.mac, "run", calls.append)
    direct.sign("library", "Developer ID Application: Demo (ABCDE12345)")
    direct.sign("local", "-")
    assert "--timestamp" in calls[0] and "runtime" in calls[0]
    assert "--timestamp" not in calls[1] and "runtime" not in calls[1]


@pytest.mark.parametrize("status", ["Accepted", "Invalid", "Rejected"])
def test_staple_and_validate_only_accepted_payloads(status, monkeypatch):
    calls = []

    def submit(command, **kwargs):
        assert "--wait" in command and "--keychain-profile" in command
        assert kwargs["check"] is True
        return SimpleNamespace(stdout='{"status":"' + status + '"}')

    monkeypatch.setattr(direct.subprocess, "run", submit)
    monkeypatch.setattr(direct.mac, "run", calls.append)
    if status == "Accepted":
        direct.notarize("image", "image", "profile")
        assert [c[2] for c in calls] == ["staple", "validate"]
    else:
        with pytest.raises(SystemExit):
            direct.notarize(direct.ROOT / "image", direct.ROOT / "image", "profile")
        assert not calls


@pytest.mark.parametrize(
    "overrides",
    [
        {"version": "1/bad"},
        {"build_number": -1},
        {"bundle": "release"},
        {
            "bundle": "release",
            "notes": "notes",
            "include_module": ["local"],
            "notary_profile": "profile",
        },
        {"identity": "signed"},
        {"notary_profile": "profile"},
    ],
)
def test_invalid_build_parameters_fail_before_build_or_submission(tmp_path, overrides):
    args = dict(
        output_directory=tmp_path / "new",
        bundle="adhoc",
        notes=None,
        version="1.0",
        build_number=1,
        identity="-",
        notary_profile=None,
        include_module=[],
    )
    args.update(overrides)
    with pytest.raises(SystemExit):
        direct.build_bundles(Namespace(**args))
    assert not (tmp_path / "new").exists()
