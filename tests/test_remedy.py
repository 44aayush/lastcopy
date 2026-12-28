"""Tests for remediation planning and independent re-analysis verification."""

from __future__ import annotations

import copy
import json
import shlex
import time

from lastcopy.engine import analyze
from lastcopy.model import S3Store, parse_snapshot
from lastcopy.remedy import (
    _SEVERITY,
    Fix,
    Plan,
    _apply_lock_vault,
    _apply_new_backup_vault,
    _apply_scp_deny_kms,
    _build_candidates,
    _collect_advice,
    plan_fixes,
)
from tests.builders import (
    ACCT1,
    ACCT2,
    account_dict,
    dynamo_dict,
    ebs_dict,
    inline_policy,
    key_dict,
    policy_doc,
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
    if kind in ("lock-vault", "await-lock"):
        acct_id, region, vault_name = rest.split(":", 2)
        vault_arn = next(
            v.arn
            for a in snap.accounts
            if a.account_id == acct_id
            for v in a.vaults
            if v.name == vault_name and v.arn.split(":")[3] == region
        )
        _apply_lock_vault(snap, acct_id, vault_arn)
    elif kind == "scp-deny-kms":
        target_ids = []
        for cmd in fix.commands:
            if "attach-policy" in cmd:
                tokens = shlex.split(cmd)
                target_ids.append(tokens[tokens.index("--target-id") + 1])
        _apply_scp_deny_kms(snap, target_ids or [rest])
    elif kind == "backup-vault":
        acct_id, region = rest.split(":", 1)
        create_cmd = next(
            c for c in fix.commands if "create-backup-vault" in c
        )
        sel_cmd = next(
            c for c in fix.commands if "create-backup-selection" in c
        )
        c_tokens = shlex.split(create_cmd)
        vname = c_tokens[c_tokens.index("--backup-vault-name") + 1]
        s_tokens = shlex.split(sel_cmd)
        sel_json = json.loads(s_tokens[s_tokens.index("--backup-selection") + 1])
        _apply_new_backup_vault(snap, acct_id, sel_json["Resources"], vname, region=region)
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
                    object_lock={
                        "mode": "COMPLIANCE",
                        "days": 30,
                        "all_locked_until": "2027-01-27T00:00:00Z",
                    },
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
    assert len(plan.fixes) >= 3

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
                    object_lock={
                        "mode": "COMPLIANCE",
                        "days": 30,
                        "all_locked_until": "2027-01-27T00:00:00Z",
                    },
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
        "aws backup list-recovery-points-by-backup-vault --region us-east-1 --backup-vault-name clinic-vault",
        "aws backup put-backup-vault-lock-configuration "
        "--region us-east-1 --backup-vault-name clinic-vault "
        "--changeable-for-days 3",
    )
    assert "--min-retention-days" not in vault_fix.commands[1]
    assert "grace period" in vault_fix.caution.lower()
    assert "billed" in vault_fix.caution.lower()
    assert "as long as the account exists" in vault_fix.caution.lower()
    assert "test" in vault_fix.caution.lower()

    s3_fix = next(f for f in plan.fixes if f.id == f"backup-vault:{ACCT1}:us-east-1")
    assert s3_fix.commands[0].startswith("aws s3api put-bucket-versioning ")
    assert "grace period" in s3_fix.caution.lower()
    assert "billed" in s3_fix.caution.lower()
    assert "completes" in s3_fix.caution.lower()
    assert "AWSBackupServiceRolePolicyForBackup" in s3_fix.caution
    assert "AWSBackupServiceRolePolicyForS3Backup" in s3_fix.caution
    assert "test" in s3_fix.caution.lower()
    assert "bucket's own region" in s3_fix.caution.lower()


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
    assert len(plan.fixes) == 1
    fix = plan.fixes[0]
    saw_s3 = False
    saw_selection = False
    for cmd in fix.commands:
        # shlex.split parses each command into safe tokens where $(...) is literal inside an argument.
        tokens = shlex.split(cmd)
        assert tokens[0] == "aws"
        assert sum(1 for tok in tokens if "$(rm -rf /)" in tok) <= 1
        assert sum(1 for tok in tokens if "$(touch /tmp/pwn)" in tok) <= 1
        if "put-bucket-versioning" in cmd:
            saw_s3 = True
            assert shlex.quote(hostile_s3) in cmd
            assert tokens[tokens.index("--bucket") + 1] == hostile_s3
        if "create-backup-selection" in cmd:
            saw_selection = True
            sel_json = tokens[tokens.index("--backup-selection") + 1]
            parsed = json.loads(sel_json)
            assert parsed["IamRoleArn"] == "<BACKUP_ROLE_ARN>"
            assert any(r.endswith(hostile_s3) for r in parsed["Resources"])
            assert any(r.endswith(hostile_rds) for r in parsed["Resources"])
    assert saw_s3 and saw_selection


def test_no_object_lock_fix_and_s3_new_vault_enables_versioning_first() -> None:
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[_admin_user()],
            stores=[s3_dict("bkt", versioning="Off")],
        )
    )
    snap = parse_snapshot(raw)
    plan = plan_fixes(analyze(snap))
    assert not any(f.id.startswith("s3-object-lock:") for f in plan.fixes)
    assert len(plan.fixes) == 1
    fix = plan.fixes[0]
    assert fix.id == f"backup-vault:{ACCT1}:us-east-1"
    assert fix.title == "Back up bkt daily into a new compliance-locked vault in us-east-1"
    assert fix.commands[0] == (
        "aws s3api put-bucket-versioning --bucket bkt --versioning-configuration Status=Enabled"
    )
    assert "--region us-east-1" in fix.commands[1]
    assert "create-backup-vault" in fix.commands[1]
    assert all("--region us-east-1" in c for c in fix.commands[1:])

    # Simulated apply also enables versioning first.
    _apply_new_backup_vault(snap, ACCT1, "arn:aws:s3:::bkt", "v-new")
    s3_store = snap.accounts[0].stores[0]
    assert isinstance(s3_store, S3Store)
    assert s3_store.versioning == "Enabled"


def test_shared_vault_covers_25_stores_skips_unimprovable_and_infers_s3_region() -> None:
    cmk = key_dict("cmk1", ACCT1, manager="CUSTOMER", origin="AWS_KMS")
    cmk_vol = ebs_dict(
        "vol-cmk-locked",
        ACCT1,
        kms_key_arn=cmk["arn"],
        arn=f"arn:aws:ec2:eu-west-1:{ACCT1}:volume/vol-cmk-locked",
    )
    existing_locked = vault_dict(
        "lastcopy-locked",
        ACCT1,
        locked=True,
        lock_date="2026-12-01T00:00:00Z",
        min_retention_days=30,
        arn=f"arn:aws:backup:eu-west-1:{ACCT1}:backup-vault:lastcopy-locked",
        recovery_points=[
            {
                "arn": f"arn:aws:backup:eu-west-1:{ACCT1}:recovery-point:rp-cmk",
                "resource_arn": cmk_vol["arn"],
                "created_at": "2026-12-20T00:00:00Z",
                "delete_at": "2027-02-01T00:00:00Z",
                "kms_key_arn": cmk["arn"],
            }
        ],
    )
    stores = [cmk_vol]
    for i in range(23):
        stores.append(
            rds_dict(
                f"db-{i}",
                ACCT1,
                arn=f"arn:aws:rds:eu-west-1:{ACCT1}:db:db-{i}",
            )
        )
    stores.append(s3_dict("bkt-a", region=None))
    stores.append(s3_dict("bkt-b", region=None))

    raw = snapshot_dict(
        account_dict(
            ACCT1,
            org_member=False,
            principals=[_admin_user()],
            keys=[cmk],
            vaults=[existing_locked],
            stores=stores,
        ),
        regions=["eu-west-1"],
    )
    plan = plan_fixes(analyze(parse_snapshot(raw)))
    # 25 improvable stores (23 RDS + 2 S3) in eu-west-1 share 1 fix; vol-cmk-locked is left out.
    assert len(plan.fixes) == 1
    fix = plan.fixes[0]
    assert fix.id == f"backup-vault:{ACCT1}:eu-west-1"
    assert fix.title == "Back up 25 data stores daily into a new compliance-locked vault in eu-west-1"
    create_tokens = shlex.split(next(c for c in fix.commands if "create-backup-vault" in c))
    assert create_tokens[create_tokens.index("--backup-vault-name") + 1] == "lastcopy-locked-2"
    sel_tokens = shlex.split(next(c for c in fix.commands if "create-backup-selection" in c))
    sel = json.loads(sel_tokens[sel_tokens.index("--backup-selection") + 1])
    assert len(sel["Resources"]) == 25
    assert cmk_vol["arn"] not in sel["Resources"]
    assert plan.final_counts == {"erasable": 0, "conditional": 0, "delayed": 1, "survives": 25}


def test_simulated_arns_use_store_region() -> None:
    eu_ddb = dynamo_dict(
        "eu-tbl",
        ACCT1,
        pitr=True,
        arn=f"arn:aws:dynamodb:eu-west-1:{ACCT1}:table/eu-tbl",
    )
    raw = snapshot_dict(
        account_dict(ACCT1, principals=[_admin_user()], stores=[eu_ddb])
    )
    snap = parse_snapshot(raw)
    _apply_new_backup_vault(snap, ACCT1, eu_ddb["arn"], "v-eu")
    assert snap.accounts[0].vaults[0].arn.startswith(f"arn:aws:backup:eu-west-1:{ACCT1}:")
    assert snap.accounts[0].vaults[0].recovery_points[0].arn.startswith(
        f"arn:aws:backup:eu-west-1:{ACCT1}:"
    )
    assert snap.accounts[0].keys[0].arn.startswith(f"arn:aws:kms:eu-west-1:{ACCT1}:")


def _naive_plan_fixes(analysis, *, limit: int = 20) -> Plan:
    sim_snap = copy.deepcopy(analysis.snapshot)
    current = analyze(sim_snap, min_lock_days=analysis.min_lock_days)
    chosen: list[Fix] = []
    for _ in range(max(0, limit)):
        candidates = _build_candidates(sim_snap, current)
        if not candidates:
            break
        before_sev = sum(_SEVERITY[sr.verdict] for sr in current.stores)
        best_tuple = None
        best_cand = None
        best_snap = None
        best_analysis = None
        best_changes = ()
        for cand in candidates:
            trial_snap = copy.deepcopy(sim_snap)
            cand.apply_fn(trial_snap)
            trial_analysis = analyze(trial_snap, min_lock_days=analysis.min_lock_days)
            for b, a in zip(current.stores, trial_analysis.stores):
                assert _SEVERITY[a.verdict] <= _SEVERITY[b.verdict]
            after_sev = sum(_SEVERITY[sr.verdict] for sr in trial_analysis.stores)
            delta = before_sev - after_sev
            if delta <= 0:
                continue
            changes = tuple(
                (a.store.name, b.verdict, a.verdict)
                for b, a in zip(current.stores, trial_analysis.stores)
                if b.verdict != a.verdict
            )
            if not changes:
                continue
            score = (-cand.priority, delta, len(changes), cand.fix_id)
            if best_tuple is None or (
                (score[0], score[1], score[2]) > (best_tuple[0], best_tuple[1], best_tuple[2])
                or (
                    (score[0], score[1], score[2]) == (best_tuple[0], best_tuple[1], best_tuple[2])
                    and cand.fix_id < best_tuple[3]
                )
            ):
                best_tuple = score
                best_cand = cand
                best_snap = trial_snap
                best_analysis = trial_analysis
                best_changes = changes
        if best_cand is None:
            break
        chosen.append(
            Fix(
                id=best_cand.fix_id,
                title=best_cand.title,
                why=best_cand.why,
                changes=best_changes,
                commands=best_cand.commands,
                caution=best_cand.caution,
            )
        )
        sim_snap = best_snap
        current = best_analysis
    return Plan(fixes=tuple(chosen), final_counts=current.counts(), advice=_collect_advice(current))


def test_plan_fixes_matches_naive_full_reanalysis_on_mixed_snapshot() -> None:
    cmk1 = key_dict("cmk1", ACCT1, manager="CUSTOMER", origin="AWS_KMS")
    cmk2 = key_dict("cmk2", ACCT2, manager="CUSTOMER", origin="EXTERNAL")
    rds1 = rds_dict("db1", ACCT1, automated_backup_days=7)
    ebs1 = ebs_dict("vol1", ACCT1, kms_key_arn=cmk1["arn"])
    s3_src = s3_dict("src-bkt", replicates_to=[{"arn": "arn:aws:s3:::dst-bkt", "complete": True}])
    s3_dst = s3_dict("dst-bkt", versioning="Off")
    ddb1 = dynamo_dict("tbl1", ACCT1, pitr=True)
    rds2 = rds_dict("db2", ACCT2, kms_key_arn=cmk2["arn"])

    raw = snapshot_dict(
        account_dict(
            ACCT1,
            "prod",
            org_member=True,
            principals=[_admin_user()],
            keys=[cmk1],
            vaults=[vault_dict("v1", ACCT1, recovery_points=[rp_dict("rp1", rds1["arn"], ACCT1)])],
            stores=[rds1, ebs1, s3_src, s3_dst, ddb1],
        ),
        account_dict(
            ACCT2,
            "other",
            org_member=False,
            principals=[user_dict("adm2", ACCT2, policies=[inline_policy("a", stmt("Allow", "*", "*"))])],
            keys=[cmk2],
            stores=[rds2],
        ),
    )
    analysis = analyze(parse_snapshot(raw))
    fast_plan = plan_fixes(analysis)
    naive_plan = _naive_plan_fixes(analysis)

    assert [f.id for f in fast_plan.fixes] == [f.id for f in naive_plan.fixes]
    assert [f.changes for f in fast_plan.fixes] == [f.changes for f in naive_plan.fixes]
    assert fast_plan.final_counts == naive_plan.final_counts
    assert fast_plan.advice == naive_plan.advice


def test_performance_plan_fixes_120_principals_10_pct_admins_30_rds_5_rps() -> None:
    principals = [
        user_dict(f"adm-{i}", ACCT1, policies=[inline_policy("a", stmt("Allow", "*", "*"))])
        for i in range(12)
    ] + [
        user_dict(f"ro-{i}", ACCT1, policies=[inline_policy("r", stmt("Allow", "rds:Describe*", "*"))])
        for i in range(108)
    ]
    stores = []
    rps = []
    for i in range(30):
        st = rds_dict(f"db-{i}")
        stores.append(st)
        for j in range(5):
            rps.append(rp_dict(f"rp-{i}-{j}", st["arn"]))
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(
                ACCT1,
                principals=principals,
                vaults=[vault_dict("v1", recovery_points=rps)],
                stores=stores,
            )
        )
    )
    t0 = time.monotonic()
    analysis = analyze(snap)
    plan = plan_fixes(analysis)
    elapsed = time.monotonic() - t0
    assert plan.final_counts["survives"] == 30
    assert elapsed < 15.0


def test_same_vault_name_in_two_regions_gets_two_fixes() -> None:
    stores, vaults = [], []
    for region in ("us-east-1", "eu-west-1"):
        db = rds_dict(f"db-{region}", arn=f"arn:aws:rds:{region}:{ACCT1}:db:db-{region}")
        stores.append(db)
        vaults.append(
            vault_dict(
                "Default",
                arn=f"arn:aws:backup:{region}:{ACCT1}:backup-vault:Default",
                recovery_points=[rp_dict(f"rp-{region}", db["arn"])],
            )
        )
    raw = snapshot_dict(
        account_dict(ACCT1, principals=[_admin_user()], vaults=vaults, stores=stores)
    )
    plan = plan_fixes(analyze(parse_snapshot(raw)))
    assert {f.id for f in plan.fixes} == {
        f"lock-vault:{ACCT1}:us-east-1:Default",
        f"lock-vault:{ACCT1}:eu-west-1:Default",
    }
    assert plan.final_counts["survives"] == 2


def test_scp_fix_blocks_leave_organization() -> None:
    cmk = key_dict("cmk1", manager="CUSTOMER", origin="AWS_KMS")
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            org_member=True,
            principals=[_admin_user()],
            keys=[cmk],
            stores=[
                s3_dict(
                    "locked-cmk",
                    versioning="Enabled",
                    object_lock={
                        "mode": "COMPLIANCE",
                        "days": 30,
                        "all_locked_until": "2027-01-27T00:00:00Z",
                    },
                    kms_key_arn=cmk["arn"],
                )
            ],
        )
    )
    plan = plan_fixes(analyze(parse_snapshot(raw)))
    scp_fix = next(f for f in plan.fixes if f.id.startswith("scp-deny-kms:"))
    assert "organizations:LeaveOrganization" in scp_fix.commands[0]
    assert plan.final_counts == {"erasable": 0, "conditional": 0, "delayed": 0, "survives": 1}


def test_scp_fix_deny_only_preserves_allow_list_and_groups_org_accounts() -> None:
    mgmt_id = "333333333333"
    cmk1 = key_dict("cmk1", ACCT1, manager="CUSTOMER", origin="AWS_KMS")
    cmk2 = key_dict("cmk2", ACCT2, manager="CUSTOMER", origin="AWS_KMS")
    allow_list_scp = [[policy_doc(stmt("Allow", ["s3:*", "kms:*"], "*"))]]

    raw = snapshot_dict(
        account_dict(
            ACCT1,
            "prod",
            org_member=True,
            management_account_id=mgmt_id,
            scps=allow_list_scp,
            principals=[_admin_user()],
            keys=[cmk1],
            stores=[
                s3_dict(
                    "b1",
                    versioning="Enabled",
                    object_lock={
                        "mode": "COMPLIANCE",
                        "days": 30,
                        "all_locked_until": "2027-01-27T00:00:00Z",
                    },
                    kms_key_arn=cmk1["arn"],
                ),
                dynamo_dict("ddb1", pitr=True),
            ],
        ),
        account_dict(
            ACCT2,
            "dr",
            org_member=True,
            management_account_id=mgmt_id,
            principals=[user_dict("adm2", ACCT2, policies=[inline_policy("a", stmt("Allow", "*", "*"))])],
            keys=[cmk2],
            stores=[
                s3_dict(
                    "b2",
                    versioning="Enabled",
                    object_lock={
                        "mode": "COMPLIANCE",
                        "days": 30,
                        "all_locked_until": "2027-01-27T00:00:00Z",
                    },
                    kms_key_arn=cmk2["arn"],
                )
            ],
        ),
    )
    snap = parse_snapshot(raw)
    plan = plan_fixes(analyze(snap))

    scp_fixes = [f for f in plan.fixes if f.id.startswith("scp-deny-kms:")]
    assert len(scp_fixes) == 1
    scp_fix = scp_fixes[0]
    create_tokens = shlex.split(scp_fix.commands[0])
    doc_str = create_tokens[create_tokens.index("--content") + 1]
    assert '"Allow"' not in doc_str
    doc = json.loads(doc_str)
    assert [s["Effect"] for s in doc["Statement"]] == ["Deny"]
    attach_cmds = [c for c in scp_fix.commands if "attach-policy" in c]
    assert len(attach_cmds) == 2
    assert "does not bind the management account" in scp_fix.caution.lower()
    assert "member account root" in scp_fix.caution.lower()

    # Applying the SCP fix preserves ddb1's allow-list protection (does not become erasable).
    _apply_scp_deny_kms(snap, [ACCT1, ACCT2])
    after_res = analyze(snap)
    by_name = {sr.store.name: sr for sr in after_res.stores}
    assert by_name["b1"].verdict == "survives"
    assert by_name["b2"].verdict == "survives"
    assert by_name["ddb1"].verdict == "survives"


def test_lock_vault_caution_names_no_expiry_points_and_keeps_min_retention_none() -> None:
    db = rds_dict("db1")
    rps = [rp_dict(f"rp-{i}", db["arn"], delete_at=None) for i in range(5)]
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[_admin_user()],
            vaults=[vault_dict("no-exp-v", recovery_points=rps)],
            stores=[db],
        )
    )
    snap = parse_snapshot(raw)
    plan = plan_fixes(analyze(snap))
    vf = next(f for f in plan.fixes if f.id.startswith("lock-vault:"))
    assert "existing and future backups" in vf.caution.lower()
    assert "as long as the account exists" in vf.caution.lower()
    assert "rp-0" in vf.caution and "rp-1" in vf.caution and "rp-2" in vf.caution
    assert "and 2 more" in vf.caution
    assert "rp-3" not in vf.caution

    _apply_lock_vault(snap, ACCT1, snap.accounts[0].vaults[0].arn)
    assert snap.accounts[0].vaults[0].min_retention_days is None


def test_s3_new_vault_region_rules_and_placeholder() -> None:
    # 1. Explicit bucket region
    s_reg = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, principals=[_admin_user()], stores=[s3_dict("b1", region="eu-west-2")]),
            regions=["us-east-1", "eu-west-2"],
        )
    )
    p1 = plan_fixes(analyze(s_reg))
    assert p1.fixes[0].id == f"backup-vault:{ACCT1}:eu-west-2"

    # 2. Missing bucket region, single regions entry -> uses that entry
    s_one = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, principals=[_admin_user()], stores=[s3_dict("b2", region=None)]),
            regions=["ap-southeast-1"],
        )
    )
    p2 = plan_fixes(analyze(s_one))
    assert p2.fixes[0].id == f"backup-vault:{ACCT1}:ap-southeast-1"

    # 3. Missing bucket region, multiple/empty regions -> <REGION> placeholder
    s_multi = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, principals=[_admin_user()], stores=[s3_dict("b3", region=None)]),
            regions=["us-east-1", "eu-west-1"],
        )
    )
    p3 = plan_fixes(analyze(s_multi))
    assert p3.fixes[0].id == f"backup-vault:{ACCT1}:<REGION>:arn:aws:s3:::b3"
    assert "--region '<REGION>'" in p3.fixes[0].commands[1]
    assert "<REGION>" in p3.fixes[0].caution


def _plan_for_vault(**vault_kwargs) -> Plan:
    db = rds_dict("db")
    point = rp_dict(
        "r", db["arn"], created_at="2026-12-27T00:00:00Z", delete_at="2027-04-01T00:00:00Z"
    )
    vault = vault_dict("v", recovery_points=[point], **vault_kwargs)
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, principals=[_admin_user()], stores=[db], vaults=[vault]),
            collected_at="2026-12-28T00:00:00Z",
        )
    )
    return plan_fixes(analyze(snap))


def test_locking_a_governance_vault_keeps_its_minimum_retention() -> None:
    fix = _plan_for_vault(locked=True, min_retention_days=90).fixes[0]
    assert "--min-retention-days 90 --changeable-for-days 3" in fix.commands[1]
    assert "keeps its minimum retention of 90 days" in fix.caution
    assert "--max-retention-days" in fix.caution

    fresh = _plan_for_vault().fixes[0]
    assert "--min-retention-days" not in fresh.commands[1]
    assert "replaces" not in fresh.caution


def test_pending_lock_is_waited_for_not_restarted() -> None:
    plan = _plan_for_vault(locked=True, lock_date="2026-12-30T12:00:00Z", min_retention_days=30)
    assert [f.id.split(":")[0] for f in plan.fixes] == ["await-lock"]
    assert plan.fixes[0].commands == ()
    assert "30 Dec 2026" in plan.fixes[0].title

    # A lock that only becomes permanent in months protects nothing now.
    late = _plan_for_vault(locked=True, lock_date="2027-03-30T12:00:00Z", min_retention_days=30)
    assert [f.id.split(":")[0] for f in late.fixes] == ["backup-vault"]


def test_fix_without_commands_has_no_empty_command_block() -> None:
    from lastcopy.report import render_html, render_text

    db = rds_dict("db")
    vault = vault_dict(
        "v",
        locked=True,
        lock_date="2026-12-30T00:00:00Z",
        recovery_points=[rp_dict("r", db["arn"], delete_at="2027-04-01T00:00:00Z")],
    )
    analysis = analyze(
        parse_snapshot(
            snapshot_dict(
                account_dict(ACCT1, principals=[_admin_user()], stores=[db], vaults=[vault]),
                collected_at="2026-12-28T00:00:00Z",
            )
        )
    )
    plan = plan_fixes(analysis)
    assert "  Commands:" not in render_text(analysis, plan)
    assert "<pre>" not in render_html(analysis, plan)


def test_buckets_of_unknown_region_get_separate_vaults() -> None:
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(
                ACCT1,
                principals=[_admin_user()],
                stores=[s3_dict("b1", region=None), s3_dict("b2", region=None)],
            ),
            regions=["us-east-1", "eu-west-1"],
        )
    )
    fixes = plan_fixes(analyze(snap)).fixes
    assert len(fixes) == 2
    for fix in fixes:
        selection = next(c for c in fix.commands if "create-backup-selection" in c)
        assert ("b1" in selection) != ("b2" in selection)
        assert "lifecycle rule" in fix.caution
