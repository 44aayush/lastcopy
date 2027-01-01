"""Command-line interface for lastcopy."""

from __future__ import annotations

import argparse
from importlib import resources
import json
import os
import stat
import sys
from typing import Any, Sequence

from lastcopy import BOTO3_HINT, __version__, private_file
from lastcopy.engine import Analysis, analyze
from lastcopy.model import Snapshot, SnapshotError, merge_snapshots, parse_snapshot
from lastcopy.remedy import Plan, plan_fixes
from lastcopy.report import _CTRL_RE, render_html, render_json, render_text

_FAIL_ON_TRIGGERS: dict[str, frozenset[str]] = {
    "never": frozenset(),
    "erasable": frozenset({"erasable"}),
    "conditional": frozenset({"erasable", "conditional"}),
    "delayed": frozenset({"erasable", "conditional", "delayed"}),
}


class _CliError(Exception):
    """Expected user or input error formatted as a single line on stderr."""


def _one_line(text: str) -> str:
    return " ".join(_CTRL_RE.sub("", text).splitlines()).strip()


def _write_stderr_line(text: str) -> None:
    line = text if text.endswith("\n") else text + "\n"
    try:
        sys.stderr.write(line)
    except UnicodeEncodeError:
        enc = getattr(sys.stderr, "encoding", None) or "ascii"
        safe = line.encode(enc, errors="replace").decode(enc, errors="replace")
        sys.stderr.write(safe)


def _check_no_surrogates(obj: Any) -> None:
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            cur.encode("utf-8")
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str):
                    k.encode("utf-8")
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)


def _load_snapshot_file(path: str) -> Snapshot:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
            _check_no_surrogates(raw)
    except OSError as exc:
        raise _CliError(f"cannot read snapshot {path!r}: {exc.strerror or exc}") from exc
    except RecursionError as exc:
        raise _CliError(f"invalid JSON in {path!r}: JSON nesting too deep") from exc
    except (UnicodeDecodeError, UnicodeEncodeError, json.JSONDecodeError, ValueError) as exc:
        raise _CliError(f"invalid JSON in {path!r}: {_one_line(str(exc))}") from exc

    if not isinstance(raw, dict):
        raise _CliError(f"invalid snapshot in {path!r}: top-level JSON value must be an object")
    try:
        return parse_snapshot(raw)
    except SnapshotError as exc:
        raise _CliError(f"invalid snapshot {path!r}: {exc}") from exc


def _load_demo_snapshot(*, fixed: bool) -> Snapshot:
    filename = "clinic-fixed.json" if fixed else "clinic.json"
    try:
        text = resources.files("lastcopy.examples").joinpath(filename).read_text(encoding="utf-8")
        raw = json.loads(text)
        return parse_snapshot(raw)
    except (OSError, json.JSONDecodeError, SnapshotError) as exc:
        raise _CliError(f"failed to load bundled example {filename!r}: {exc}") from exc


def _use_color(output_path: str | None) -> bool:
    if output_path is not None:
        return False
    if "NO_COLOR" in os.environ and os.environ["NO_COLOR"] != "":
        return False
    if "NO_COLOR" in os.environ:
        # Respect NO_COLOR whenever set (even empty if user exported NO_COLOR=).
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _render_output(
    analysis: Analysis,
    plan: Plan | None,
    fmt: str,
    *,
    color: bool,
) -> str:
    if fmt == "text":
        return render_text(analysis, plan, color=color)
    if fmt == "json":
        return render_json(analysis, plan)
    if fmt == "html":
        return render_html(analysis, plan)
    raise _CliError(f"unknown output format {fmt!r}")


def _write_output(content: str, output_path: str | None) -> None:
    text = content if content.endswith("\n") else content + "\n"
    if output_path is None:
        try:
            try:
                sys.stdout.write(text)
            except UnicodeEncodeError:
                enc = getattr(sys.stdout, "encoding", None) or "ascii"
                safe_text = text.encode(enc, errors="replace").decode(enc, errors="replace")
                sys.stdout.write(safe_text)
            sys.stdout.flush()
        except BrokenPipeError:
            devnull: int | None = None
            try:
                devnull = os.open(os.devnull, os.O_WRONLY)
                os.dup2(devnull, sys.stdout.fileno())
            except (OSError, ValueError):
                pass
            finally:
                if devnull is not None:
                    try:
                        os.close(devnull)
                    except OSError:
                        pass
        return

    try:
        if not private_file.WINDOWS:
            _write_in_place(output_path, text)
        elif os.path.exists(output_path) and not os.path.isfile(output_path):
            # A device such as NUL has no access list to set.
            with open(output_path, "w", encoding="utf-8", errors="replace") as fh:
                fh.write(text)
        else:
            private_file.replace_private(output_path, text, errors="replace")
    except OSError as exc:
        raise _CliError(f"cannot write output {output_path!r}: {exc.strerror or exc}") from exc


def _write_in_place(output_path: str, text: str) -> None:
    """Write without replacing the file, so that `-o /dev/stdout > file` works."""
    fd = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            os.fchmod(fd, 0o600)
    except OSError:
        pass
    with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as fh:
        fh.write(text)


def _cmd_analyze(args: argparse.Namespace) -> int:
    if args.min_lock_days < 0:
        raise _CliError("--min-lock-days must be >= 0")

    snapshots = [_load_snapshot_file(p) for p in args.snapshots]
    try:
        merged = snapshots[0] if len(snapshots) == 1 else merge_snapshots(snapshots)
    except SnapshotError as exc:
        raise _CliError(f"cannot merge snapshots: {exc}") from exc

    for warning in merged.warnings:
        _write_stderr_line(f"warning: {_CTRL_RE.sub('', warning)}")

    analysis = analyze(merged, min_lock_days=args.min_lock_days)
    plan = None if args.no_fixes else plan_fixes(analysis)
    rendered = _render_output(
        analysis,
        plan,
        args.format,
        color=_use_color(args.output),
    )
    _write_output(rendered, args.output)

    if args.fail_on != "never" and not analysis.stores:
        raise _CliError("no data stores were analysed, so --fail-on cannot pass")

    triggers = _FAIL_ON_TRIGGERS[args.fail_on]
    if any(sr.verdict in triggers for sr in analysis.stores):
        return 1
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    snap = _load_demo_snapshot(fixed=args.fixed)
    analysis = analyze(snap)
    plan = plan_fixes(analysis)
    rendered = _render_output(
        analysis,
        plan,
        args.format,
        color=_use_color(args.output),
    )
    _write_output(rendered, args.output)
    return 0


def _cmd_collect(args: argparse.Namespace) -> int:
    try:
        from lastcopy import collect
    except ImportError as exc:
        raise _CliError(BOTO3_HINT) from exc

    try:
        ret = collect.run(args)
    except ImportError as exc:
        raise _CliError(BOTO3_HINT) from exc
    return ret if isinstance(ret, int) else 0


def _cmd_collector_policy(_args: argparse.Namespace) -> int:
    try:
        from lastcopy import collect
    except ImportError as exc:
        raise _CliError(BOTO3_HINT) from exc

    policy = collect.POLICY
    out = policy if isinstance(policy, str) else json.dumps(policy, indent=2)
    _write_output(out, None)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level lastcopy argument parser."""
    parser = argparse.ArgumentParser(
        prog="lastcopy",
        description="Check whether one stolen AWS credential can erase a data store and all its backups.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"lastcopy {__version__}",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Analyze one or more snapshot JSON files.")
    p_analyze.add_argument("snapshots", nargs="+", metavar="SNAPSHOT", help="Snapshot JSON file(s).")
    p_analyze.add_argument(
        "--format",
        choices=("text", "json", "html"),
        default="text",
        help="Output format (default: text).",
    )
    p_analyze.add_argument("-o", "--output", default=None, metavar="FILE", help="Write report to FILE.")
    p_analyze.add_argument(
        "--min-lock-days",
        type=int,
        default=14,
        metavar="N",
        help="Minimum immutable retention days considered safe (default: 14).",
    )
    p_analyze.add_argument(
        "--fail-on",
        choices=("never", "erasable", "conditional", "delayed"),
        default="never",
        help="Exit 1 if any store has verdict X or worse (default: never).",
    )
    p_analyze.add_argument(
        "--no-fixes",
        action="store_true",
        help="Skip remediation planning.",
    )
    p_analyze.set_defaults(func=_cmd_analyze)

    p_demo = sub.add_parser("demo", help="Analyze the bundled Riverside Community Clinic example.")
    p_demo.add_argument(
        "--format",
        choices=("text", "json", "html"),
        default="text",
        help="Output format (default: text).",
    )
    p_demo.add_argument("-o", "--output", default=None, metavar="FILE", help="Write report to FILE.")
    p_demo.add_argument(
        "--fixed",
        action="store_true",
        help="Analyze the remediated clinic-fixed example.",
    )
    p_demo.set_defaults(func=_cmd_demo)

    p_collect = sub.add_parser("collect", help="Collect a read-only AWS snapshot (requires boto3).")
    p_collect.add_argument("--profile", default=None, help="AWS CLI profile name.")
    p_collect.add_argument(
        "--region",
        action="append",
        default=[],
        help="AWS region to scan (repeatable).",
    )
    p_collect.add_argument(
        "-o",
        "--output",
        required=True,
        metavar="FILE",
        help="Output snapshot JSON path.",
    )
    p_collect.set_defaults(func=_cmd_collect)

    p_pol = sub.add_parser(
        "collector-policy",
        help="Print the minimum read-only IAM policy required for collection.",
    )
    p_pol.set_defaults(func=_cmd_collector_policy)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the lastcopy CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except _CliError as exc:
        _write_stderr_line(f"lastcopy: {_one_line(str(exc))}")
        return 2
