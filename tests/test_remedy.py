"""Tests for remediation planning and independent re-analysis verification."""

from __future__ import annotations

import copy
import json
import shlex

from lastcopy.engine import analyze
from lastcopy.model import ObjectLock, parse_snapshot
from lastcopy.remedy import Fix, _apply_lock_vault, _apply_new_backup_vault, _apply_s3_object_lock, _apply_scp_deny_kms, plan_fixes
from tests.builders import (
    ACCT1,
    account_dict,
    dynamo_dict,
    ebs_dict,
    inline_policy,
    key_dict,
    rds_dict,
    rp_dict,
    s3_dict,
    snapshot_dict,
    stmt,
    user_dict,
    vault_dict,
)


def _admin_user() -> dict:
    return user_dict("admin", ACCT1, policies=[inline_policy("admin", stmt("Allow", "*", "*"))])


def _apply_fix_independently(snap, fix: Fix) -> None:
    """Apply a Fix independently to a snapshot using its fix.id to verify claimed verdicts."""
    kind, rest = fix.id.split(":", 1)
    if kind == "lock-vault":
        acct_id, vault_name = rest.split(":", 1)
        vault_arn = next(
            v.arn
            for a in snap.accounts
            if a.account_id == acct_id
            for v in a.vaults
            if v.name == vault_name
        )
        _apply_lock_vault(snap, acct_id, vault_arn)
    elif kind == "s3-object-lock":
        acct_id, store_name = rest.split(":", 1)
        store_arn = next(
            s.arn
            for a in snap.accounts
            if a.account_id == acct_id
            for s in a.stores
            if s.name == store_name
        )
        _apply_s3_object_lock(snap, acct_id, store_arn)
    elif kind == "scp-deny-kms":
        _apply_scp_deny_kms(snap, rest)
    elif kind == "backup-vault":
        acct_id, store_name = rest.split(":", 1)
        store_arn = next(
            s.arn
            for a in snap.accounts
            if a.account_id == acct_id
            for s in a.stores
            if s.name == store_name
        )
        # Extract created vault name from the first command.
        tokens = shlex.split(fix.commands[0])
        vname = tokens[tokens.index("--backup-vault-name") + 1]
        _apply_new_backup_vault(snap, acct_id, store_arn, vname)
    else:
        raise AssertionError(f"Unexpected fix id: {fix.id}")


def test_every_fix_matches_independent_reanalysis_and_input_unchanged() -> None:
    cmk = key_dict("cmk1", manager="CUSTOMER", origin="AWS_KMS")
    rds_store = rds_dict("db1", automated_backup_days=7)
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            org_member=True,
            principals=[_admin_user()],
            keys=[cmk],
            vaults=[vault_dict("v1", recovery_points=[rp_dict("rp1", rds_store["arn"])])],
            stores=[
                rds_store,
                s3_dict("plain-bkt"),
                s3_dict(
                    "locked-kms-bkt",
                    versioning="Enabled",
                    object_lock={"mode": "COMPLIANCE", "days": 30},
                    kms_key_arn=cmk["arn"],
                ),
                dynamo_dict("tbl1", pitr=True),
                ebs_dict("vol-1"),
            ],
        )
    )
    snap = parse_snapshot(raw)
    snap_before = copy.deepcopy(snap)

    analysis = analyze(snap)
    plan = plan_fixes(analysis)

    # Input snapshot must not be mutated by planning.
    assert snap == snap_before
    assert len(plan.fixes) >= 4

    # Independently apply each fix one-by-one and verify claimed before/after verdicts.
    indep_snap = copy.deepcopy(snap)
    indep_analysis = analyze(indep_snap)
    for fix in plan.fixes:
        assert fix.changes
        assert fix.commands
        assert fix.caution
        before_by_name = {sr.store.name: sr.verdict for sr in indep_analysis.stores}
        _apply_fix_independently(indep_snap, fix)
        indep_analysis = analyze(indep_snap)
        after_by_name = {sr.store.name: sr.verdict for sr in indep_analysis.stores}

        for store_name, claimed_before, claimed_after in fix.changes:
            assert before_by_name[store_name] == claimed_before
            assert after_by_name[store_name] == claimed_after
            assert claimed_before != claimed_after

    assert plan.final_counts == indep_analysis.counts()
    assert plan.final_counts["erasable"] == 0
    assert plan.final_counts["conditional"] == 0
    assert plan.final_counts["delayed"] == 0


def test_no_fix_offered_when_nothing_improves() -> None:
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            org_member=True,
            principals=[_admin_user()],
            stores=[
                s3_dict(
                    "safe-bkt",
                    versioning="Enabled",
                    object_lock={"mode": "COMPLIANCE", "days": 30},
                )
            ],
        )
    )
    snap = parse_snapshot(raw)
    plan = plan_fixes(analyze(snap))
    assert plan.fixes == ()
    assert plan.final_counts == {"erasable": 0, "conditional": 0, "delayed": 0, "survives": 1}


def test_scp_not_offered_unless_org_member_true_and_advises_alert() -> None:
    for org_val in (False, None):
        cmk = key_dict("cmk1", manager="CUSTOMER", origin="AWS_KMS")
        raw = snapshot_dict(
            account_dict(
                ACCT1,
                org_member=org_val,
                principals=[_admin_user()],
                keys=[cmk],
                stores=[
                    ebs_dict("vol-1", kms_key_arn=cmk["arn"]),
                ],
            )
        )
        snap = parse_snapshot(raw)
        plan = plan_fixes(analyze(snap))
        assert not any(f.id.startswith("scp-deny-kms:") for f in plan.fixes)
        assert plan.final_counts["delayed"] == 1
        assert any("ScheduleKeyDeletion" in adv for adv in plan.advice)


def test_compliance_lock_cautions_and_vault_lock_command() -> None:
    rds_store = rds_dict("db1")
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[_admin_user()],
            vaults=[vault_dict("clinic-vault", recovery_points=[rp_dict("rp1", rds_store["arn"])])],
            stores=[rds_store, s3_dict("bkt1")],
        )
    )
    plan = plan_fixes(analyze(parse_snapshot(raw)))
    vault_fix = next(f for f in plan.fixes if f.id.startswith("lock-vault:"))
    assert vault_fix.commands == (
        "aws backup put-backup-vault-lock-configuration "
        "--backup-vault-name clinic-vault --min-retention-days 30 --changeable-for-days 3",
    )
    assert "grace period" in vault_fix.caution.lower()
    assert "billed" in vault_fix.caution.lower()
    assert "test" in vault_fix.caution.lower()

    s3_fix = next(f for f in plan.fixes if f.id.startswith("s3-object-lock:"))
    assert "retention period" in s3_fix.caution.lower()
    assert "billed" in s3_fix.caution.lower()
    assert "test" in s3_fix.caution.lower()
    assert "s3 batch operations" in s3_fix.caution.lower()


def test_hostile_store_name_quoted_in_commands() -> None:
    hostile_s3 = '<script>alert(1)</script>"\'$(rm -rf /)'
    hostile_rds = "db$(touch /tmp/pwn)'\";<script>"
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[_admin_user()],
            stores=[
                s3_dict(hostile_s3, arn=f"arn:aws:s3:::{hostile_s3}"),
                rds_dict(hostile_rds, arn=f"arn:aws:rds:us-east-1:{ACCT1}:db:{hostile_rds}"),
            ],
        )
    )
    plan = plan_fixes(analyze(parse_snapshot(raw)))
    assert len(plan.fixes) == 2
    for fix in plan.fixes:
        for cmd in fix.commands:
            # shlex.split parses each command into safe tokens where $(...) is literal inside an argument.
            tokens = shlex.split(cmd)
            assert tokens[0] == "aws"
            assert any(
                "$(rm -rf /)" in tok or "$(touch /tmp/pwn)" in tok
                for tok in tokens
            )
            # And in the raw command string, the shell metacharacters must be single-quoted.
            if "put-object-lock-configuration" in cmd or "put-bucket-versioning" in cmd:
                assert shlex.quote(hostile_s3) in cmd
            if "create-backup-selection" in cmd:
                sel_json = tokens[tokens.index("--backup-selection") + 1]
                parsed = json.loads(sel_json)
                assert parsed["IamRoleArn"] == "<BACKUP_ROLE_ARN>"
                assert parsed["Resources"][0].endswith(hostile_rds)
