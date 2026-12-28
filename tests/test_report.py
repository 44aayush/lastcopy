"""Tests for text, JSON, and HTML report rendering."""

from __future__ import annotations

import json
import re

from lastcopy.engine import analyze
from lastcopy.model import parse_snapshot
from lastcopy.remedy import plan_fixes
from lastcopy.report import render_html, render_json, render_text
from tests.builders import (
    ACCT1,
    account_dict,
    inline_policy,
    key_dict,
    rds_dict,
    role_dict,
    rp_dict,
    s3_dict,
    snapshot_dict,
    stmt,
    trust_account,
    user_dict,
    vault_dict,
)


def _sample_analysis_and_plan():
    cmk = key_dict("cmk1", manager="CUSTOMER", origin="AWS_KMS")
    role_ops = role_dict(
        "ops",
        ACCT1,
        trust=trust_account(ACCT1),
        policies=[inline_policy("ops", stmt("Allow", "*", "*"))],
    )
    ci = user_dict(
        "ci",
        ACCT1,
        policies=[inline_policy("ci", stmt("Allow", "sts:AssumeRole", role_ops["arn"]))],
    )
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            org_member=False,
            principals=[ci, role_ops],
            keys=[cmk],
            stores=[
                s3_dict("raw-bkt"),
                s3_dict(
                    "locked-cmk",
                    versioning="Enabled",
                    object_lock={"mode": "COMPLIANCE", "days": 30},
                    kms_key_arn=cmk["arn"],
                ),
                s3_dict(
                    "safe-bkt",
                    versioning="Enabled",
                    object_lock={"mode": "COMPLIANCE", "days": 365},
                ),
            ],
        ),
        warnings=["Sample warning"],
    )
    analysis = analyze(parse_snapshot(raw))
    plan = plan_fixes(analysis)
    return analysis, plan


def test_text_report_structure_and_empty_snapshot() -> None:
    analysis, plan = _sample_analysis_and_plan()
    txt = render_text(analysis, plan, color=False)

    assert "\x1b" not in txt
    assert "1 of 3 data stores can be erased, backups included, with one stolen credential" in txt
    # Worst first: raw-bkt (erasable) before locked-cmk (delayed) before safe-bkt (survives)
    assert txt.index("raw-bkt") < txt.index("locked-cmk") < txt.index("safe-bkt")
    assert "One stolen credential can erase this and every backup." in txt
    assert "Possible, but it takes at least 7 days, so you could catch it." in txt
    assert "No single credential can erase every copy." in txt
    assert "1. " in txt
    assert "Most dangerous credentials:" in txt
    assert "Recommended fixes:" in txt
    assert "Collection warnings:" in txt
    assert "Sample warning" in txt

    # Color mode emits ANSI escapes only when color=True.
    colored = render_text(analysis, plan, color=True)
    assert "\x1b[" in colored

    # Empty snapshot does not imply safety.
    empty_analysis = analyze(parse_snapshot(snapshot_dict(account_dict(ACCT1, "empty"))))
    empty_txt = render_text(empty_analysis, plan_fixes(empty_analysis), color=False)
    assert "No data stores were analysed." in empty_txt


def test_json_report_round_trips_counts_and_schema() -> None:
    analysis, plan = _sample_analysis_and_plan()
    raw_json = render_json(analysis, plan)
    data = json.loads(raw_json)

    assert data["schema_version"] == 1
    assert data["counts"] == analysis.counts()
    assert data["plan"]["final_counts"] == plan.final_counts
    assert data["collected_at"].endswith("+00:00")
    assert [s["name"] for s in data["stores"]] == ["raw-bkt", "locked-cmk", "safe-bkt"]
    assert data["warnings"] == ["Sample warning"]


def test_html_report_csp_no_http_palette_matrix_and_details() -> None:
    # Include > 12 principals to verify matrix caps at 12 and notes remaining.
    principals = [
        user_dict(f"u-{i:02d}", ACCT1, policies=[inline_policy("p", stmt("Allow", "*", "*"))])
        for i in range(15)
    ]
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            principals=principals,
            stores=[s3_dict("bkt-a"), rds_dict("db-b")],
        )
    )
    analysis = analyze(parse_snapshot(raw))
    plan = plan_fixes(analysis)
    doc = render_html(analysis, plan)

    assert doc.startswith("<!DOCTYPE html>")
    assert '<html lang="en">' in doc
    assert (
        '<meta http-equiv="Content-Security-Policy" '
        'content="default-src \'none\'; style-src \'unsafe-inline\'">'
    ) in doc
    assert "<script" not in doc.lower()
    assert "http://" not in doc.lower()
    assert "https://" not in doc.lower()
    assert "<details>" in doc
    assert "Showing top 12 of 15 credentials (3 not shown)." in doc

    # Required CSS custom properties & rules.
    for token in (
        "--bg: #f9f9f9",
        "--surface: #ffffff",
        "--ink: #191919",
        "--muted: #666666",
        "--hairline: #e7e7e7",
        "--bg: #0b0b0b",
        "--surface: #191919",
        "--ink: #efefef",
        "--muted: #9c9c9c",
        "--hairline: #303030",
        "--survives: #0aac23",
        "--delayed: #fbb315",
        "--conditional: #f18a59",
        "--erasable: #dc3c3d",
        "system-ui",
        "ui-monospace",
    ):
        assert token in doc
    assert "gradient" not in doc.lower()
    assert "box-shadow" not in doc.lower()
    assert "text-transform: uppercase" not in doc.lower()


def test_hostile_store_name_inert_in_text_and_html() -> None:
    hostile = '<script>alert(1)</script>"\'$(rm -rf /)\x1b[31mRED\x1b[0m\x9bCSI\x07'
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[user_dict("admin", ACCT1, policies=[inline_policy("a", stmt("Allow", "*", "*"))])],
            stores=[s3_dict(hostile, arn=f"arn:aws:s3:::{hostile}")],
        )
    )
    analysis = analyze(parse_snapshot(raw))
    plan = plan_fixes(analysis)

    txt = render_text(analysis, plan, color=False)
    assert "\x1b" not in txt
    assert "\x9b" not in txt
    assert "\x07" not in txt
    assert not re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", txt)
    assert "RED[0mCSI" in txt

    doc = render_html(analysis, plan)
    assert "<script>alert(1)</script>" not in doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in doc
    assert "\x1b" not in doc
    assert "\x9b" not in doc
