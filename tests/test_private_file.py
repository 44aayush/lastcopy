"""Tests for owner-only output files."""

from __future__ import annotations

import os
from pathlib import Path
import re
import stat
import subprocess

import pytest

from lastcopy.private_file import create_private, replace_private

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows access lists")


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@posix_only
@pytest.mark.parametrize("umask", [0o000, 0o022, 0o277])
def test_mode_is_0600_whatever_the_umask(tmp_path: Path, umask: int) -> None:
    old = os.umask(umask)
    try:
        os.close(create_private(str(tmp_path / "f")))
    finally:
        os.umask(old)
    assert _mode(tmp_path / "f") == 0o600


def test_existing_file_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "f"
    target.write_text("old", encoding="utf-8")
    with pytest.raises(FileExistsError):
        create_private(str(target))
    assert target.read_text(encoding="utf-8") == "old"


def test_replace_overwrites_and_leaves_no_temporary_file(tmp_path: Path) -> None:
    target = tmp_path / "f"
    target.write_text("old", encoding="utf-8")
    if os.name != "nt":
        target.chmod(0o644)
    text = f"new {chr(0xE9)}\n"
    replace_private(str(target), text)
    assert target.read_text(encoding="utf-8") == text
    assert os.listdir(tmp_path) == ["f"]
    if os.name != "nt":
        assert _mode(target) == 0o600


def test_failed_write_keeps_the_old_file(tmp_path: Path) -> None:
    target = tmp_path / "f"
    target.write_text("old", encoding="utf-8")
    lone_surrogate = chr(0xD800)
    with pytest.raises(UnicodeEncodeError):
        replace_private(str(target), lone_surrogate)
    assert target.read_text(encoding="utf-8") == "old"
    assert os.listdir(tmp_path) == ["f"]


@posix_only
def test_symlink_is_followed_and_kept(tmp_path: Path) -> None:
    (tmp_path / "real").write_text("old", encoding="utf-8")
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "real")
    replace_private(str(link), "new")
    assert link.is_symlink()
    assert (tmp_path / "real").read_text(encoding="utf-8") == "new"


@windows_only
def test_windows_access_list_admits_only_user_system_and_administrators(tmp_path: Path) -> None:
    created = tmp_path / "created"
    os.close(create_private(str(created)))
    replaced = tmp_path / "replaced"
    replaced.write_text("inherits the folder's access list", encoding="utf-8")
    replace_private(str(replaced), "secret")

    for path in (created, replaced):
        listing = subprocess.run(
            ["icacls", str(path)], capture_output=True, text=True, check=True
        ).stdout.replace(str(path), "")
        entries = re.findall(r"^\s*(\S.*?):((?:\([A-Z,]+\))+)\s*$", listing, re.MULTILINE)
        # "(F)" alone also shows that nothing is inherited, which would read "(I)(F)".
        assert {rights for _, rights in entries} == {"(F)"}, listing
        names = {name.rsplit("\\", 1)[-1].lower() for name, _ in entries}
        assert names == {"system", "administrators", os.environ["USERNAME"].lower()}, listing
