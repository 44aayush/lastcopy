"""Tests for the lastcopy CLI."""

from __future__ import annotations

import builtins
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from lastcopy import __version__, private_file
from lastcopy.cli import main
from tests.builders import ACCT1, account_dict, inline_policy, s3_dict, snapshot_dict, stmt, user_dict


def _write_snapshot(path: Path, acct_id: str = ACCT1, store_name: str = "bkt") -> Path:
    raw = snapshot_dict(
        account_dict(
            acct_id,
            principals=[user_dict("admin", acct_id, policies=[inline_policy("p", stmt("Allow", "*", "*"))])],
            stores=[s3_dict(store_name)],
        )
    )
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


def test_version_and_module_entrypoint() -> None:
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else src_dir
    proc = subprocess.run(
        [sys.executable, "-m", "lastcopy", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0
    assert __version__ in proc.stdout


def test_analyze_merges_and_fail_on_exit_codes(tmp_path: Path, capsys) -> None:
    s1 = _write_snapshot(tmp_path / "a1.json", "111111111111", "b1")
    s2 = _write_snapshot(tmp_path / "a2.json", "222222222222", "b2")

    assert main(["analyze", str(s1), str(s2), "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["counts"]["erasable"] == 2

    assert main(["analyze", str(s1), "--fail-on", "never", "--no-fixes"]) == 0
    out_txt = capsys.readouterr().out
    assert "Recommended fixes:" not in out_txt

    assert main(["analyze", str(s1), "--fail-on", "erasable"]) == 1
    assert main(["analyze", str(s1), "--fail-on", "conditional"]) == 1
    assert main(["analyze", str(s1), "--fail-on", "delayed"]) == 1


def test_output_file_mode_0600(tmp_path: Path) -> None:
    s1 = _write_snapshot(tmp_path / "a1.json")
    out_file = tmp_path / "report.html"
    rc = main(["analyze", str(s1), "--format", "html", "-o", str(out_file)])
    assert rc == 0
    assert out_file.exists()
    if os.name != "nt":
        assert stat.S_IMODE(out_file.stat().st_mode) == 0o600
    assert "<html lang=\"en\">" in out_file.read_text(encoding="utf-8")


def test_windows_report_needs_no_fchmod(tmp_path: Path, monkeypatch) -> None:
    # os.fchmod does not exist on Windows before Python 3.13.
    monkeypatch.delattr(os, "fchmod", raising=False)
    monkeypatch.setattr(private_file, "WINDOWS", True)
    if os.name != "nt":
        monkeypatch.setattr(
            private_file,
            "_create_windows",
            lambda path: os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
        )
    s1 = _write_snapshot(tmp_path / "a1.json")
    out_file = tmp_path / "report.html"
    for _ in range(2):
        assert main(["analyze", str(s1), "--format", "html", "-o", str(out_file)]) == 0
        assert '<html lang="en">' in out_file.read_text(encoding="utf-8")
    assert main(["analyze", str(s1), "-o", os.devnull]) == 0
    assert sorted(os.listdir(tmp_path)) == ["a1.json", "report.html"]


def test_input_errors_exit_2_with_single_line_no_traceback(tmp_path: Path, capsys) -> None:
    # Missing file
    assert main(["analyze", str(tmp_path / "missing.json")]) == 2
    err = capsys.readouterr().err
    assert len(err.strip().splitlines()) == 1
    assert "Traceback" not in err

    # Bad JSON
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    assert main(["analyze", str(bad_json)]) == 2
    err = capsys.readouterr().err
    assert len(err.strip().splitlines()) == 1
    assert "Traceback" not in err

    # SnapshotError (schema_version 99)
    bad_snap = tmp_path / "bad_snap.json"
    bad_snap.write_text('{"schema_version": 99}', encoding="utf-8")
    assert main(["analyze", str(bad_snap)]) == 2
    err = capsys.readouterr().err
    assert len(err.strip().splitlines()) == 1
    assert "Traceback" not in err


def test_color_respects_tty_and_no_color(tmp_path: Path, monkeypatch, capsys) -> None:
    s1 = _write_snapshot(tmp_path / "a1.json")
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert main(["analyze", str(s1)]) == 0
    assert "\x1b[" in capsys.readouterr().out

    monkeypatch.setenv("NO_COLOR", "1")
    assert main(["analyze", str(s1)]) == 0
    assert "\x1b[" not in capsys.readouterr().out

    monkeypatch.delenv("NO_COLOR", raising=False)
    out_file = tmp_path / "out.txt"
    assert main(["analyze", str(s1), "-o", str(out_file)]) == 0
    assert "\x1b[" not in out_file.read_text(encoding="utf-8")


def _assert_safe_install_hint(text: str) -> None:
    # The PyPI project called "lastcopy" is an unrelated tool: never tell anyone to install it.
    assert "boto3" in text
    assert not re.search(r"(pip install|uvx|pipx \w+|uv tool \w+)[^\n]*\blastcopy\b", text)
    assert "lastcopy[aws]" not in text


def test_no_source_or_doc_suggests_the_unrelated_pypi_package() -> None:
    root = Path(__file__).resolve().parents[1]
    for path in [root / "README.md", *(root / "src").rglob("*.py")]:
        text = path.read_text(encoding="utf-8")
        assert "lastcopy[aws]" not in text, path
        assert not re.search(r"(pip install|uvx|pipx install|uv tool install) '?\"?lastcopy", text), path


def test_collect_without_boto3_names_boto3(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setitem(sys.modules, "boto3", None)
    assert main(["collect", "--region", "us-east-1", "-o", str(tmp_path / "snap.json")]) == 2
    _assert_safe_install_hint(capsys.readouterr().err)


def test_collect_and_collector_policy_missing_dependency_exits_2(tmp_path: Path, monkeypatch, capsys) -> None:
    real_import = builtins.__import__

    def _block_collect(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "lastcopy.collect" or (name == "lastcopy" and "collect" in fromlist):
            raise ModuleNotFoundError("No module named 'lastcopy.collect'")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", _block_collect)

    assert main(["collect", "--region", "us-east-1", "-o", str(tmp_path / "snap.json")]) == 2
    err = capsys.readouterr().err
    _assert_safe_install_hint(err)

    assert main(["collector-policy"]) == 2
    err2 = capsys.readouterr().err
    _assert_safe_install_hint(err2)


def test_broken_pipe_handled(tmp_path: Path, monkeypatch) -> None:
    s1 = _write_snapshot(tmp_path / "a1.json")

    def _raise_broken_pipe(_text: str) -> int:
        raise BrokenPipeError()

    monkeypatch.setattr(sys.stdout, "write", _raise_broken_pipe)
    monkeypatch.setattr(os, "dup2", lambda *_a: 0)
    assert main(["analyze", str(s1)]) == 0


def test_fail_on_empty_stores_exits_2_and_warnings_printed_to_stderr(tmp_path: Path, capsys) -> None:
    empty_p = tmp_path / "empty.json"
    empty_raw = snapshot_dict(
        account_dict(ACCT1, "empty"),
        warnings=["KMS DescribeKey denied\u202e"],
    )
    empty_p.write_text(json.dumps(empty_raw), encoding="utf-8")

    assert main(["analyze", str(empty_p), "--format", "json", "--fail-on", "erasable"]) == 2
    captured = capsys.readouterr()
    assert "no data stores were analysed, so --fail-on cannot pass" in captured.err
    assert "warning: KMS DescribeKey denied" in captured.err
    assert "\u202e" not in captured.err


def test_deep_json_huge_int_and_surrogate_exit_2_single_line(tmp_path: Path, capsys) -> None:
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 2000 + "]" * 2000, encoding="utf-8")
    assert main(["analyze", str(deep)]) == 2
    err = capsys.readouterr().err
    assert len(err.strip().splitlines()) == 1
    assert "Traceback" not in err

    huge = tmp_path / "huge.json"
    huge.write_text('{"schema_version": ' + ("1" * 10000) + "}", encoding="utf-8")
    assert main(["analyze", str(huge)]) == 2
    err2 = capsys.readouterr().err
    assert len(err2.strip().splitlines()) == 1
    assert "Traceback" not in err2

    sur = tmp_path / "surrogate.json"
    sur.write_text('{"schema_version": 1, "collected_at": "2026-12-28T00:00:00Z", "accounts": [], "warnings": ["\\ud800"]}', encoding="utf-8")
    assert main(["analyze", str(sur)]) == 2
    err3 = capsys.readouterr().err
    assert len(err3.strip().splitlines()) == 1
    assert "Traceback" not in err3


def test_narrow_stdout_encoding_uses_replacement_and_non_regular_output_not_chmodded(
    tmp_path: Path, monkeypatch
) -> None:
    s1 = _write_snapshot(tmp_path / "a1.json")

    raw_buf = io.BytesIO()
    ascii_stdout = io.TextIOWrapper(raw_buf, encoding="ascii", errors="strict")
    monkeypatch.setattr(sys, "stdout", ascii_stdout)
    monkeypatch.setenv("NO_COLOR", "1")
    assert main(["analyze", str(s1)]) == 0
    ascii_stdout.flush()
    assert b"1 of 1 data store can be erased" in raw_buf.getvalue()

    if os.name == "nt":
        assert main(["analyze", str(s1), "-o", os.devnull]) == 0
        return
    chmod_calls: list[tuple[int, int]] = []
    real_fchmod = os.fchmod

    def _rec_fchmod(fd: int, mode: int) -> None:
        chmod_calls.append((fd, mode))
        real_fchmod(fd, mode)

    monkeypatch.setattr(os, "fchmod", _rec_fchmod)
    devnull_rc = main(["analyze", str(s1), "-o", os.devnull])
    assert devnull_rc == 0
    assert chmod_calls == []
