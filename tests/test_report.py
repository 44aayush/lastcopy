"""Tests for text, JSON, and HTML report rendering."""

from __future__ import annotations

import json
import re

from lastcopy.engine import Analysis, Copy, CopyResult, Route, StoreResult, Threat, analyze
from lastcopy.iam import Access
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
    s3_dict,
    snapshot_dict,
    stmt,
    trust_account,
    user_dict,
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
        access_keys=1,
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
                    object_lock={
                        "mode": "COMPLIANCE",
                        "days": 30,
                        "all_locked_until": "2027-12-28T00:00:00Z",
                    },
                    kms_key_arn=cmk["arn"],
                ),
                s3_dict(
                    "safe-bkt",
                    versioning="Enabled",
                    object_lock={
                        "mode": "COMPLIANCE",
                        "days": 365,
                        "all_locked_until": "2027-12-28T00:00:00Z",
                    },
                ),
            ],
        ),
        warnings=["Sample warning"],
    )
    analysis = analyze(parse_snapshot(raw))
    plan = plan_fixes(analysis)
    return analysis, plan


def _assert_no_banned_words(text: str) -> None:
    lower = text.lower()
    for banned in ("threat", "blast radius", "principal", "verified", "basis"):
        assert banned not in lower, f"found banned term {banned!r}"


def test_text_report_structure_and_empty_snapshot() -> None:
    analysis, plan = _sample_analysis_and_plan()
    txt = render_text(analysis, plan, color=False)

    assert "\x1b" not in txt
    assert "1 of 3 data stores can be erased, backups included, with one stolen credential, and 1 more might be" in txt
    assert "The access key of ci is enough: whoever holds it can erase raw-bkt, with every backup." in txt
    assert "1 store survives" in txt
    # Worst first: raw-bkt (erasable) before locked-cmk (delayed) before safe-bkt (survives)
    assert txt.index("raw-bkt") < txt.index("locked-cmk") < txt.index("safe-bkt")
    assert "One stolen credential can erase this and every backup." in txt
    assert "Possible, but it takes more than 2 days, so you could catch it." in txt
    assert "No single credential can erase every copy." in txt
    assert "1. " in txt
    assert "Then, for each copy:" in txt
    assert "Locked: nobody can delete it before its lock ends" in txt
    assert "Live data can still be lost; the copy above is what you would restore from." in txt
    assert "Who can erase what:" in txt
    assert "Recommended fixes:" in txt
    assert (
        "Each fix was checked by re-running the analysis as if it were fully in place. "
        "Locks protect only after their 3-day grace period, and new backups only once the first one has completed."
    ) in txt
    assert "Collection warnings:" in txt
    assert "Sample warning" in txt
    assert "28 Dec 2026 at 00:00 UTC" in txt
    _assert_no_banned_words(txt)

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
    for cred in data["credentials"]:
        assert "access_keys" in cred


def test_html_report_csp_no_http_palette_matrix_and_details() -> None:
    # Include > 12 active principals and 2 read-only principals to test cap and omission.
    principals = [
        user_dict(
            f"u-{i:02d}",
            ACCT1,
            access_keys=1,
            policies=[inline_policy("p", stmt("Allow", "*", "*"))],
        )
        for i in range(15)
    ] + [
        user_dict(
            f"ro-{i}",
            ACCT1,
            access_keys=0,
            policies=[inline_policy("ro", stmt("Allow", "s3:GetObject", "*"))],
        )
        for i in range(2)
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
    assert "<h2>Who can erase what</h2>" in doc
    assert '<caption class="sr-only">' in doc
    assert 'scope="col"' in doc
    assert 'scope="row"' in doc
    assert "Showing top 12 of 15 credentials (3 not shown)." in doc
    assert "2 other credentials cannot erase any store and are omitted." in doc
    assert "ro-0" not in doc
    assert "ro-1" not in doc
    assert "<svg" in doc
    assert "can erase it and every backup now" in doc
    assert "could, if a condition we cannot check holds" in doc
    assert "could, after a wait of days" in doc
    assert "has an active access key" in doc
    assert "Each fix was checked by re-running the analysis as if it were fully in place." in doc
    assert "28 Dec 2026 at 00:00 UTC" in doc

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
        "color-mix(in srgb, var(--erasable) 14%, var(--surface))",
        "print-color-adjust: exact",
        "break-inside: avoid",
        "white-space: pre-wrap",
        "overflow-wrap: anywhere",
    ):
        assert token in doc
    assert "gradient" not in doc.lower()
    assert "box-shadow" not in doc.lower()
    assert "text-transform: uppercase" not in doc.lower()
    _assert_no_banned_words(doc)


def test_overflow_containers_have_position_relative_in_css() -> None:
    analysis, plan = _sample_analysis_and_plan()
    doc = render_html(analysis, plan)
    style_match = re.search(r"<style>(.*?)</style>", doc, re.DOTALL)
    assert style_match is not None
    css = style_match.group(1)

    rule_blocks = re.findall(r"([^{}]+)\{([^{}]+)\}", css)
    overflow_rules = [
        (sel.strip(), body)
        for sel, body in rule_blocks
        if re.search(r"overflow(?:-x|-y)?\s*:\s*(?:auto|scroll)", body)
    ]
    assert overflow_rules, "expected at least one overflow container rule"
    for sel, body in overflow_rules:
        assert re.search(r"position\s*:\s*relative", body), (
            f"overflow container {sel!r} missing position: relative"
        )
    assert "min-width: 0" in css


def test_display_order_puts_access_key_user_ahead_of_admin_role() -> None:
    # Name the role "aaa-admin" so alphabetical order would put it first.
    admin_role = role_dict(
        "aaa-admin",
        ACCT1,
        trust=trust_account(ACCT1),
        policies=[inline_policy("admin", stmt("Allow", "*", "*"))],
    )
    console_user = user_dict(
        "bbb-console",
        ACCT1,
        access_keys=0,
        console_password=True,
        mfa=False,
        policies=[inline_policy("cu", stmt("Allow", "*", "*"))],
    )
    key_user = user_dict(
        "zzz-ci",
        ACCT1,
        access_keys=1,
        policies=[inline_policy("ku", stmt("Allow", "*", "*"))],
    )
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[admin_role, console_user, key_user],
            stores=[s3_dict("clinic-files")],
        )
    )
    analysis = analyze(parse_snapshot(raw))
    txt = render_text(analysis, None, color=False)
    doc = render_html(analysis, None)

    assert "The access key of zzz-ci is enough: whoever holds it can erase clinic-files, with every backup." in txt
    assert "The access key of zzz-ci is enough: whoever holds it can erase clinic-files, with every backup." in doc

    # Matrix order: zzz-ci before bbb-console before aaa-admin.
    matrix_section = doc.split("<h2>Who can erase what</h2>", 1)[1].split("<h2>Data stores</h2>", 1)[0]
    assert matrix_section.index("zzz-ci") < matrix_section.index("bbb-console") < matrix_section.index("aaa-admin")

    # Open store attack path leads with zzz-ci, and other credentials are in details.
    store_section = doc.split("<h2>Data stores</h2>", 1)[1]
    assert store_section.index("zzz-ci") < store_section.index("Other credentials that can do the same")
    assert "aaa-admin" in store_section
    assert "bbb-console" in store_section

    # Text report also puts zzz-ci first in path.
    assert txt.index("the access key of zzz-ci") < txt.index("Other credentials that can do the same:")


def test_defensive_lookup_for_threat_arn_not_in_snapshot() -> None:
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, principals=[user_dict("someone", ACCT1)], stores=[s3_dict("bkt")])
        )
    )
    store = snap.accounts[0].stores[0]
    copy = Copy(id=f"{store.arn}#live", kind="live", label="live data", created_at=None, verified=True)
    route = Route(
        actions=("s3:DeleteObject",),
        access=Access.YES,
        speed="fast",
        steps=(),
        explanation="Delete objects in bkt",
    )
    synthetic_arn = f"arn:aws:iam::{ACCT1}:role/synthetic-external"
    threat = Threat(
        principal_arn=synthetic_arn,
        principal_name="synthetic-external",
        fast=Access.YES,
        eventual=Access.YES,
        results=[CopyResult(copy=copy, fast=Access.YES, eventual=Access.YES, fast_route=route, eventual_route=route)],
    )
    analysis = Analysis(
        snapshot=snap,
        stores=[
            StoreResult(
                store=store,
                verdict="erasable",
                no_backup=True,
                basis=None,
                copies=[copy],
                survivors=[],
                threats=[threat],
                notes=[],
            )
        ],
        reach={},
        min_lock_days=14,
    )

    txt = render_text(analysis, None, color=False)
    doc = render_html(analysis, None)
    data = json.loads(render_json(analysis, None))

    assert "synthetic-external" in txt
    assert "synthetic-external" in doc
    assert data["credentials"][0]["name"] == "synthetic-external"
    assert data["credentials"][0]["access_keys"] == 0


def test_copies_collapsed_dates_surviving_permissions_and_unverified_replica() -> None:
    snaps = [
        {"arn": f"arn:aws:rds:us-east-1:{ACCT1}:snapshot:s1", "created_at": "2026-12-20T03:00:00Z"},
        {"arn": f"arn:aws:rds:us-east-1:{ACCT1}:snapshot:s2", "created_at": "2026-12-27T03:00:00Z"},
    ]
    admin = user_dict("admin", ACCT1, access_keys=1, policies=[inline_policy("a", stmt("Allow", "*", "*"))])
    reader = user_dict("reader", ACCT1, access_keys=1, policies=[inline_policy("r", stmt("Allow", "rds:Describe*", "*"))])

    # 1. Collapsed RDS snapshots on an erasable DB
    raw_risk = snapshot_dict(
        account_dict(ACCT1, principals=[admin], stores=[rds_dict("clinic-db", snapshots=snaps)])
    )
    doc_risk = render_html(analyze(parse_snapshot(raw_risk)), None)
    assert "RDS snapshot \u00d7 2" in doc_risk
    assert "20 Dec to 27 Dec 2026" in doc_risk
    assert "<th>Kind</th>" not in doc_risk
    assert "<th>Verified</th>" not in doc_risk
    assert "rds_snapshot" not in doc_risk
    assert ">How it is destroyed</th>" in doc_risk

    # 2. Surviving store by permissions only (should not list live data as survives)
    raw_perm = snapshot_dict(
        account_dict(ACCT1, principals=[reader], stores=[rds_dict("safe-db", snapshots=snaps)])
    )
    doc_perm = render_html(analyze(parse_snapshot(raw_perm)), None)
    assert "Protected by permissions only: a policy change could undo this" in doc_perm
    assert "Live data can still be lost; the copy above is what you would restore from." in doc_perm
    assert "live data" not in doc_perm.split("<h2>Data stores</h2>", 1)[1]

    # 3. Unverified replica outside snapshot
    raw_unv = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[admin],
            stores=[s3_dict("web-bkt", replicates_to=[{"arn": "arn:aws:s3:::external-replica", "complete": False}])],
        )
    )
    doc_unv = render_html(analyze(parse_snapshot(raw_unv)), None)
    assert "could not be checked" in doc_unv
    _assert_no_banned_words(doc_unv)


def test_hostile_names_inert_in_text_and_html() -> None:
    hostile = '<script>alert(1)</script>"\'$(rm -rf /)\x1b[31mRED\x1b[0m\x9bCSI\x07'
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[
                user_dict(
                    hostile,
                    ACCT1,
                    access_keys=1,
                    policies=[inline_policy("a", stmt("Allow", "*", "*"))],
                )
            ],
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
    assert doc.count("&lt;script&gt;alert(1)&lt;/script&gt;") >= 3
    assert "\x1b" not in doc
    assert "\x9b" not in doc


def test_report_warnings_banner_regions_covered_and_safe_restore_disclaimer() -> None:
    analysis, plan = _sample_analysis_and_plan()
    txt = render_text(analysis, plan, color=False)
    doc = render_html(analysis, plan)
    data = json.loads(render_json(analysis, plan))

    # Warning count banner right under the lead paragraph, plus "not recorded" when regions empty.
    assert "1 thing could not be read or needs attention, so the picture may be incomplete. See Limits and warnings." in txt
    assert "1 thing could not be read or needs attention, so the picture may be incomplete. See Limits and warnings." in doc
    assert "Regions covered: not recorded" in txt
    assert "Regions covered: not recorded" in doc
    assert data["regions"] == []
    _assert_no_banned_words(txt)
    _assert_no_banned_words(doc)

    # Multi-region, safe snapshot, and 3 warnings.
    safe_raw = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[user_dict("ro", ACCT1, policies=[inline_policy("ro", stmt("Allow", "s3:Get*", "*"))])],
            stores=[
                s3_dict(
                    "safe-bkt",
                    versioning="Enabled",
                    object_lock={
                        "mode": "COMPLIANCE",
                        "days": 30,
                        "all_locked_until": "2027-12-28T00:00:00Z",
                    },
                )
            ],
        ),
        warnings=["W1", "W2", "W3"],
        regions=["us-east-1", "eu-west-1"],
    )
    safe_analysis = analyze(parse_snapshot(safe_raw))
    safe_txt = render_text(safe_analysis, None, color=False)
    safe_doc = render_html(safe_analysis, None)
    safe_json = json.loads(render_json(safe_analysis, None))

    assert "This does not prove that the backups restore. Test a restore." in safe_txt
    assert "This does not prove that the backups restore. Test a restore." in safe_doc
    assert "3 things could not be read or need attention, so the picture may be incomplete. See Limits and warnings." in safe_txt
    assert "3 things could not be read or need attention, so the picture may be incomplete. See Limits and warnings." in safe_doc
    assert "Regions covered: us-east-1, eu-west-1" in safe_txt
    assert "Regions covered: us-east-1, eu-west-1" in safe_doc
    assert safe_json["regions"] == ["us-east-1", "eu-west-1"]
    _assert_no_banned_words(safe_txt)
    _assert_no_banned_words(safe_doc)


def test_headlines_conditional_delayed_text_limits_and_bidi_stripping() -> None:
    admin = user_dict("admin", ACCT1, access_keys=1, policies=[inline_policy("a", stmt("Allow", "*", "*"))])
    cmk = key_dict("cmk1", manager="CUSTOMER", origin="AWS_KMS")

    # 1. Conditional only -> "might be erased" + text says "Credentials that could erase it"
    cond_snap = parse_snapshot(
        snapshot_dict(
            account_dict(
                ACCT1,
                principals=[admin],
                stores=[s3_dict("cond1", versioning="Enabled", mfa_delete=True), s3_dict("cond2", versioning="Enabled", mfa_delete=True)],
            )
        )
    )
    cond_txt = render_text(analyze(cond_snap), None, color=False)
    assert "2 of 2 data stores might be erased, backups included, with one stolen credential" in cond_txt
    assert "Credentials that could erase it: 1 credential" in cond_txt

    # 2. Delayed only -> "could be erased ... by an attacker who waits"
    del_snap = parse_snapshot(
        snapshot_dict(
            account_dict(
                ACCT1,
                principals=[admin],
                keys=[cmk],
                stores=[
                    s3_dict(
                        "del1",
                        versioning="Enabled",
                        object_lock={"mode": "COMPLIANCE", "days": 30, "all_locked_until": "2027-12-28T00:00:00Z"},
                        kms_key_arn=cmk["arn"],
                    )
                ],
            )
        )
    )
    del_txt = render_text(analyze(del_snap), None, color=False)
    assert "1 of 1 data store could be erased, backups included, by an attacker who waits" in del_txt
    assert "It does bind the root user of member accounts" in del_txt
    assert "It does bind the root user of member accounts" in render_html(analyze(del_snap), None)

    # 3. Text report states how many credentials are not listed (> 12 threatening)
    many_admins = [
        user_dict(f"u-{i:02d}", ACCT1, policies=[inline_policy("p", stmt("Allow", "*", "*"))])
        for i in range(15)
    ]
    many_txt = render_text(
        analyze(parse_snapshot(snapshot_dict(account_dict(ACCT1, principals=many_admins, stores=[s3_dict("b")])))),
        None,
        color=False,
    )
    assert "Showing top 12 of 15 credentials (3 not shown)." in many_txt

    # 4. Bidirectional control chars stripped in text & HTML, preserved in JSON
    bidi = "\u202e\u2066\u200f\u200e\u202a\u2069"
    bidi_snap = parse_snapshot(
        snapshot_dict(
            account_dict(
                ACCT1,
                principals=[user_dict(f"bob{bidi}", ACCT1, policies=[inline_policy("a", stmt("Allow", "*", "*"))])],
                stores=[s3_dict(f"bkt{bidi}", arn=f"arn:aws:s3:::bkt{bidi}")],
            ),
            warnings=[f"warn{bidi}"],
            regions=[f"us-east-1{bidi}"],
        )
    )
    bidi_an = analyze(bidi_snap)
    bidi_txt = render_text(bidi_an, None, color=False)
    bidi_html = render_html(bidi_an, None)
    bidi_json = render_json(bidi_an, None)
    for ch in bidi:
        assert ch not in bidi_txt
        assert ch not in bidi_html
        assert ch in json.loads(bidi_json)["warnings"][0]
    _assert_no_banned_words(bidi_txt)
    _assert_no_banned_words(bidi_html)
