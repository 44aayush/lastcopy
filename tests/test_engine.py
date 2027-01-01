"""Tests for destruction routes, verdicts, survivors, and notes."""

from __future__ import annotations

import time

from lastcopy.engine import analyze
from lastcopy.iam import Access
from lastcopy.model import parse_snapshot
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
    role_dict,
    rp_dict,
    s3_dict,
    snapshot_dict,
    stmt,
    trust_account,
    trust_principal,
    trust_service,
    user_dict,
    vault_dict,
)


def _admin(account_id: str = ACCT1) -> dict:
    return user_dict("admin", account_id, policies=[inline_policy("admin", stmt("Allow", "*", "*"))])


def _readonly(account_id: str = ACCT1) -> dict:
    return user_dict(
        "reader",
        account_id,
        policies=[inline_policy("ro", stmt("Allow", ["s3:Get*", "rds:Describe*", "ec2:Describe*", "dynamodb:Get*"], "*"))],
    )


def _analyze_one(
    store: dict,
    *,
    principals=None,
    keys=None,
    vaults=None,
    extra_accounts=None,
    min_lock_days=14,
    org_member=None,
    management_account_id=None,
    scps=None,
):
    accts = [
        account_dict(
            ACCT1,
            org_member=org_member,
            management_account_id=management_account_id,
            scps=scps,
            principals=principals if principals is not None else [_admin()],
            keys=keys or [],
            vaults=vaults or [],
            stores=[store],
        )
    ]
    if extra_accounts:
        accts.extend(extra_accounts)
    snap = parse_snapshot(snapshot_dict(*accts))
    return analyze(snap, min_lock_days=min_lock_days)


# --- Live data routes (positive and negative) ---


def test_live_s3_routes() -> None:
    res = _analyze_one(s3_dict("bkt"))
    assert res.stores[0].verdict == "erasable"
    assert res.stores[0].no_backup is True

    res_neg = _analyze_one(s3_dict("bkt"), principals=[_readonly()])
    assert res_neg.stores[0].verdict == "survives"
    assert res_neg.stores[0].basis == "permissions"


def test_live_rds_with_and_without_deletion_protection() -> None:
    # Protected RDS: needs ModifyDBInstance + DeleteDBInstance
    u_del_only = user_dict("del", ACCT1, policies=[inline_policy("d", stmt("Allow", "rds:DeleteDBInstance", "*"))])
    u_both = user_dict(
        "both",
        ACCT1,
        policies=[inline_policy("b", stmt("Allow", ["rds:DeleteDBInstance", "rds:ModifyDBInstance"], "*"))],
    )
    assert _analyze_one(rds_dict("db", deletion_protection=True), principals=[u_del_only]).stores[0].verdict == "survives"
    assert _analyze_one(rds_dict("db", deletion_protection=True), principals=[u_both]).stores[0].verdict == "erasable"
    assert _analyze_one(rds_dict("db", deletion_protection=False), principals=[u_del_only]).stores[0].verdict == "erasable"


def test_live_dynamodb_routes() -> None:
    u_del_tbl = user_dict("dt", ACCT1, policies=[inline_policy("p", stmt("Allow", "dynamodb:DeleteTable", "*"))])
    u_del_item = user_dict("di", ACCT1, policies=[inline_policy("p", stmt("Allow", "dynamodb:DeleteItem", "*"))])

    assert _analyze_one(dynamo_dict("t", deletion_protection=True), principals=[u_del_tbl]).stores[0].verdict == "survives"
    assert _analyze_one(dynamo_dict("t", deletion_protection=True), principals=[u_del_item]).stores[0].verdict == "erasable"
    assert _analyze_one(dynamo_dict("t", deletion_protection=False), principals=[u_del_tbl]).stores[0].verdict == "erasable"
    assert _analyze_one(dynamo_dict("t"), principals=[_readonly()]).stores[0].verdict == "survives"


def test_live_ebs_routes() -> None:
    u_del = user_dict("del", ACCT1, policies=[inline_policy("p", stmt("Allow", "ec2:DeleteVolume", "*"))])
    assert _analyze_one(ebs_dict("vol-1"), principals=[u_del]).stores[0].verdict == "erasable"
    assert _analyze_one(ebs_dict("vol-1"), principals=[_readonly()]).stores[0].verdict == "survives"


# --- Copy routes (positive and negative) ---


def test_s3_versions_mfa_delete_and_locks() -> None:
    # Versioning Enabled without locks -> erasable
    r_plain = _analyze_one(s3_dict("bkt", versioning="Enabled"))
    assert r_plain.stores[0].verdict == "erasable"
    assert r_plain.stores[0].no_backup is False

    # MFA delete -> conditional (even if user has PutLifecycleConfiguration, lifecycle is unavailable)
    r_mfa = _analyze_one(s3_dict("bkt", versioning="Enabled", mfa_delete=True))
    assert r_mfa.stores[0].verdict == "conditional"

    # Object Lock default retention without all_locked_until -> fast MAYBE -> conditional
    r_default_only = _analyze_one(
        s3_dict("bkt", versioning="Enabled", object_lock={"mode": "COMPLIANCE", "days": 30})
    )
    assert r_default_only.stores[0].verdict == "conditional"
    assert r_default_only.stores[0].survivors == []

    # Compliance lock with all_locked_until >= 14d ahead + admin -> survives / immutable
    r_comp = _analyze_one(
        s3_dict(
            "bkt",
            versioning="Enabled",
            object_lock={
                "mode": "COMPLIANCE",
                "days": 30,
                "all_locked_until": "2027-01-27T00:00:00Z",
            },
        )
    )
    assert r_comp.stores[0].verdict == "survives"
    assert r_comp.stores[0].basis == "immutable"
    assert len(r_comp.stores[0].survivors) == 1
    assert r_comp.stores[0].survivors[0].kind == "s3_versions"

    # Short remaining compliance lock (5 days remaining < min_lock_days 14) -> delayed
    r_short = _analyze_one(
        s3_dict(
            "bkt",
            versioning="Enabled",
            object_lock={
                "mode": "COMPLIANCE",
                "days": 30,
                "all_locked_until": "2027-01-02T00:00:00Z",
            },
        )
    )
    assert r_short.stores[0].verdict == "delayed"

    # Compliance lock expiring within 48 hours -> erasable
    r_imminent = _analyze_one(
        s3_dict(
            "bkt",
            versioning="Enabled",
            object_lock={
                "mode": "COMPLIANCE",
                "days": 30,
                "all_locked_until": "2026-12-29T00:00:00Z",
            },
        )
    )
    assert r_imminent.stores[0].verdict == "erasable"

    # Governance lock + admin -> erasable; without BypassGovernanceRetention and all_locked_until -> survives
    r_gov = _analyze_one(
        s3_dict(
            "bkt",
            versioning="Enabled",
            object_lock={
                "mode": "GOVERNANCE",
                "days": 30,
                "all_locked_until": "2027-01-27T00:00:00Z",
            },
        )
    )
    assert r_gov.stores[0].verdict == "erasable"

    u_no_bypass = user_dict(
        "u",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", ["s3:DeleteObject", "s3:DeleteObjectVersion"], "*"))],
    )
    r_gov_neg = _analyze_one(
        s3_dict(
            "bkt",
            versioning="Enabled",
            object_lock={
                "mode": "GOVERNANCE",
                "days": 30,
                "all_locked_until": "2027-01-27T00:00:00Z",
            },
        ),
        principals=[u_no_bypass],
    )
    assert r_gov_neg.stores[0].verdict == "survives"
    assert r_gov_neg.stores[0].basis == "permissions"


def test_s3_replica_verified_and_unverified() -> None:
    # Unverified replica outside snapshot is never a survivor
    r_unv = _analyze_one(
        s3_dict("src", replicates_to=[{"arn": "arn:aws:s3:::outside-bucket", "complete": True}])
    )
    assert r_unv.stores[0].verdict == "erasable"
    assert r_unv.stores[0].no_backup is True
    assert r_unv.stores[0].survivors == []

    # Verified immutable replica in another account with complete=True -> survives / immutable
    dest = s3_dict(
        "dst",
        versioning="Enabled",
        object_lock={
            "mode": "COMPLIANCE",
            "days": 30,
            "all_locked_until": "2027-01-27T00:00:00Z",
        },
    )
    r_ver = _analyze_one(
        s3_dict("src", replicates_to=[{"arn": dest["arn"], "complete": True}]),
        extra_accounts=[account_dict(ACCT2, "dr", principals=[_readonly(ACCT2)], stores=[dest])],
    )
    assert r_ver.stores[0].verdict == "survives"
    assert r_ver.stores[0].basis == "immutable"
    assert any(c.kind == "s3_replica" and c.verified for c in r_ver.stores[0].survivors)

    # Replica with complete=False gives at least fast MAYBE -> conditional
    r_incomp = _analyze_one(
        s3_dict("src", replicates_to=[{"arn": dest["arn"], "complete": False}]),
        extra_accounts=[account_dict(ACCT2, "dr", principals=[_readonly(ACCT2)], stores=[dest])],
    )
    assert r_incomp.stores[0].verdict == "conditional"
    assert r_incomp.stores[0].survivors == []


def test_rds_automated_and_snapshots() -> None:
    u_auto = user_dict(
        "u",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", ["rds:DeleteDBInstance", "rds:DeleteDBInstanceAutomatedBackup"], "*"))],
    )
    assert _analyze_one(rds_dict("db", automated_backup_days=7), principals=[u_auto]).stores[0].verdict == "erasable"
    assert _analyze_one(rds_dict("db", automated_backup_days=7), principals=[_readonly()]).stores[0].verdict == "survives"

    snap_entry = {"arn": f"arn:aws:rds:us-east-1:{ACCT1}:snapshot:s1", "created_at": "2026-12-27T00:00:00Z"}
    assert _analyze_one(rds_dict("db", snapshots=[snap_entry])).stores[0].verdict == "erasable"
    u_no_snap = user_dict("u2", ACCT1, policies=[inline_policy("p", stmt("Allow", "rds:DeleteDBInstance", "*"))])
    assert _analyze_one(rds_dict("db", snapshots=[snap_entry]), principals=[u_no_snap]).stores[0].verdict == "survives"


def test_dynamodb_pitr_and_backups() -> None:
    # Deleting the table alone does NOT delete PITR
    u_tbl = user_dict("u", ACCT1, policies=[inline_policy("p", stmt("Allow", "dynamodb:DeleteTable", "*"))])
    assert _analyze_one(dynamo_dict("t", pitr=True), principals=[u_tbl]).stores[0].verdict == "survives"

    assert _analyze_one(dynamo_dict("t", pitr=True)).stores[0].verdict == "erasable"

    bak = {"arn": f"arn:aws:dynamodb:us-east-1:{ACCT1}:table/t/backup/b1", "created_at": "2026-12-27T00:00:00Z"}
    assert _analyze_one(dynamo_dict("t", backups=[bak])).stores[0].verdict == "erasable"
    assert _analyze_one(dynamo_dict("t", backups=[bak]), principals=[u_tbl]).stores[0].verdict == "survives"


def test_ebs_snapshots_and_locks() -> None:
    plain_snap = {"arn": f"arn:aws:ec2:us-east-1:{ACCT1}:snapshot/s1", "created_at": "2026-12-27T00:00:00Z"}
    assert _analyze_one(ebs_dict("vol", snapshots=[plain_snap])).stores[0].verdict == "erasable"
    assert _analyze_one(ebs_dict("vol", snapshots=[plain_snap]), principals=[_readonly()]).stores[0].verdict == "survives"

    gov_snap = {
        **plain_snap,
        "lock": {"mode": "governance", "expires_at": "2027-03-01T00:00:00Z"},
    }
    assert _analyze_one(ebs_dict("vol", snapshots=[gov_snap])).stores[0].verdict == "erasable"

    comp_snap = {
        **plain_snap,
        "lock": {"mode": "compliance", "expires_at": "2027-03-01T00:00:00Z"},
    }
    r_comp = _analyze_one(ebs_dict("vol", snapshots=[comp_snap]))
    assert r_comp.stores[0].verdict == "survives"
    assert r_comp.stores[0].basis == "immutable"

    # No expiry date on a lock means treat it as ending now -> erasable (fast)
    no_exp_snap = {**plain_snap, "lock": {"mode": "compliance", "expires_at": None}}
    assert _analyze_one(ebs_dict("vol", snapshots=[no_exp_snap])).stores[0].verdict == "erasable"

    # Short remaining lock (5 days remaining) -> delayed
    short_snap = {**plain_snap, "lock": {"mode": "compliance", "expires_at": "2027-01-02T00:00:00Z"}}
    assert _analyze_one(ebs_dict("vol", snapshots=[short_snap])).stores[0].verdict == "delayed"


def test_aws_backup_recovery_points_and_lock_dates() -> None:
    vol = ebs_dict("vol")
    # Unlocked vault -> erasable
    v_unlocked = vault_dict("v1", recovery_points=[rp_dict("rp1", vol["arn"])])
    assert _analyze_one(vol, vaults=[v_unlocked]).stores[0].verdict == "erasable"

    # lock_date in the future is not compliance -> erasable (via DeleteBackupVaultLockConfiguration)
    v_future = vault_dict(
        "v1",
        locked=True,
        lock_date="2027-01-05T00:00:00Z",
        recovery_points=[rp_dict("rp1", vol["arn"])],
    )
    assert _analyze_one(vol, vaults=[v_future]).stores[0].verdict == "erasable"

    # lock_date in the past, long/no delete_at -> survives / immutable
    v_past = vault_dict(
        "v1",
        locked=True,
        lock_date="2026-12-01T00:00:00Z",
        recovery_points=[rp_dict("rp1", vol["arn"], created_at="2026-12-20T00:00:00Z", delete_at="2027-02-01T00:00:00Z")],
    )
    r_past = _analyze_one(vol, vaults=[v_past])
    assert r_past.stores[0].verdict == "survives"
    assert r_past.stores[0].basis == "immutable"

    # Short remaining retention (< 14 days from collected_at 2026-12-28) -> delayed (needs no permission)
    v_short = vault_dict(
        "v1",
        locked=True,
        lock_date="2026-12-01T00:00:00Z",
        recovery_points=[rp_dict("rp1", vol["arn"], created_at="2026-12-01T00:00:00Z", delete_at="2027-01-02T00:00:00Z")],
    )
    assert _analyze_one(vol, vaults=[v_short]).stores[0].verdict == "delayed"

    # Cross-account locked vault protects a store in ACCT1
    v_cross = vault_dict(
        "v-dr",
        account_id=ACCT2,
        locked=True,
        lock_date="2026-12-01T00:00:00Z",
        recovery_points=[rp_dict("rp-dr", vol["arn"], account_id=ACCT2)],
    )
    r_cross = _analyze_one(
        vol, extra_accounts=[account_dict(ACCT2, "dr", principals=[_readonly(ACCT2)], vaults=[v_cross])]
    )
    assert r_cross.stores[0].verdict == "survives"
    assert r_cross.stores[0].basis == "immutable"


def test_threat_sorting_worst_then_fewest_steps_then_name() -> None:
    r_admin = role_dict(
        "adm-role",
        ACCT1,
        trust=trust_account(ACCT1),
        policies=[inline_policy("p", stmt("Allow", "s3:*", "*"))],
    )
    u_direct_b = user_dict("beta", ACCT1, policies=[inline_policy("p", stmt("Allow", "s3:*", "*"))])
    u_direct_a = user_dict("alpha", ACCT1, policies=[inline_policy("p", stmt("Allow", "s3:*", "*"))])
    u_hop = user_dict(
        "aaa-hopper",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", "sts:AssumeRole", r_admin["arn"]))],
    )
    u_cond = user_dict(
        "aaa-cond",
        ACCT1,
        policies=[
            inline_policy(
                "p",
                stmt("Allow", "s3:*", "*", condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}),
            )
        ],
    )
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(
                ACCT1,
                principals=[u_cond, u_hop, u_direct_b, u_direct_a, r_admin],
                stores=[s3_dict("bkt")],
            )
        )
    )
    res = analyze(snap)
    names = [t.principal_name for t in res.stores[0].threats]
    # YES+0-step ("adm-role" is role with 0 steps, "alpha", "beta") before YES+1-step ("aaa-hopper") before MAYBE ("aaa-cond")
    assert names.index("alpha") < names.index("beta") < names.index("aaa-hopper") < names.index("aaa-cond")


def test_encryption_keys_customer_external_aws_and_missing() -> None:
    locked_s3 = lambda k_arn: s3_dict(
        "bkt",
        versioning="Enabled",
        object_lock={
            "mode": "COMPLIANCE",
            "days": 30,
            "all_locked_until": "2027-01-27T00:00:00Z",
        },
        kms_key_arn=k_arn,
    )

    # Customer KMS key + admin -> delayed (ScheduleKeyDeletion)
    k_cust = key_dict("k1", manager="CUSTOMER", origin="AWS_KMS")
    assert _analyze_one(locked_s3(k_cust["arn"]), keys=[k_cust]).stores[0].verdict == "delayed"

    # EXTERNAL key + admin -> erasable (DeleteImportedKeyMaterial)
    k_ext = key_dict("k2", manager="CUSTOMER", origin="EXTERNAL")
    assert _analyze_one(locked_s3(k_ext["arn"]), keys=[k_ext]).stores[0].verdict == "erasable"

    # AWS-managed key + admin -> survives / immutable
    k_aws = key_dict("k3", manager="AWS", origin="AWS_KMS")
    r_aws = _analyze_one(locked_s3(k_aws["arn"]), keys=[k_aws])
    assert r_aws.stores[0].verdict == "survives"
    assert r_aws.stores[0].basis == "immutable"

    # Missing key -> delayed
    missing_arn = f"arn:aws:kms:us-east-1:{ACCT1}:key/missing"
    assert _analyze_one(locked_s3(missing_arn), keys=[]).stores[0].verdict == "delayed"


def test_split_permissions_vs_assume_role_bridge() -> None:
    # Two half-powered principals not reachable from each other -> survives / permissions
    u_live = user_dict("live-killer", ACCT1, policies=[inline_policy("p", stmt("Allow", "rds:DeleteDBInstance", "*"))])
    u_bak = user_dict("bak-killer", ACCT1, policies=[inline_policy("p", stmt("Allow", "rds:DeleteDBSnapshot", "*"))])
    store = rds_dict(
        "db",
        snapshots=[{"arn": f"arn:aws:rds:us-east-1:{ACCT1}:snapshot:s1", "created_at": "2026-12-27T00:00:00Z"}],
    )

    res_split = _analyze_one(store, principals=[u_live, u_bak])
    assert res_split.stores[0].verdict == "survives"
    assert res_split.stores[0].basis == "permissions"
    assert res_split.stores[0].survivors == []

    # One credential that reaches both halves via assume-role -> erasable
    r_bak = role_dict(
        "bak-role",
        ACCT1,
        trust=trust_account(ACCT1),
        policies=[inline_policy("p", stmt("Allow", "rds:DeleteDBSnapshot", "*"))],
    )
    u_bridge = user_dict(
        "bridge",
        ACCT1,
        policies=[
            inline_policy(
                "p",
                stmt("Allow", "rds:DeleteDBInstance", "*"),
                stmt("Allow", "sts:AssumeRole", r_bak["arn"]),
            )
        ],
    )
    res_bridge = _analyze_one(store, principals=[u_bridge, r_bak])
    assert res_bridge.stores[0].verdict == "erasable"
    assert res_bridge.stores[0].threats[0].principal_name == "bridge"
    assert res_bridge.stores[0].threats[0].fast == Access.YES


def test_unlocked_snapshot_with_readonly_survives_by_permissions_not_immutable() -> None:
    snap_entry = {"arn": f"arn:aws:ec2:us-east-1:{ACCT1}:snapshot/s1", "created_at": "2026-12-27T00:00:00Z"}
    res = _analyze_one(ebs_dict("vol", snapshots=[snap_entry]), principals=[_readonly()])
    assert res.stores[0].verdict == "survives"
    assert res.stores[0].basis == "permissions"
    assert res.stores[0].survivors == []


def test_analysis_counts_and_delayed_store() -> None:
    fresh_snap = {
        "arn": f"arn:aws:ec2:us-east-1::snapshot/fresh",
        "created_at": "2026-12-20T00:00:00Z",
        "lock": {"mode": "compliance", "expires_at": "2027-06-01T00:00:00Z"},
    }
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(
                ACCT1,
                principals=[_admin()],
                keys=[key_dict("k-cust", manager="CUSTOMER", origin="AWS_KMS")],
                stores=[
                    s3_dict("erasable-bkt"),
                    s3_dict("cond-bkt", versioning="Enabled", mfa_delete=True),
                    s3_dict(
                        "delayed-bkt",
                        versioning="Enabled",
                        object_lock={
                            "mode": "COMPLIANCE",
                            "days": 30,
                            "all_locked_until": "2027-01-27T00:00:00Z",
                        },
                        kms_key_arn=f"arn:aws:kms:us-east-1:{ACCT1}:key/k-cust",
                    ),
                    ebs_dict("survives-vol", snapshots=[fresh_snap]),
                ],
            )
        )
    )
    res = analyze(snap)
    assert res.counts() == {"erasable": 1, "conditional": 1, "delayed": 1, "survives": 1}
    surv_res = res.stores[3]
    assert surv_res.verdict == "survives"
    assert surv_res.basis == "immutable"


# --- Security review regression tests ---


def test_allow_star_plus_identity_deny_on_rds_snapshot_not_survives() -> None:
    u = user_dict(
        "denied-admin",
        ACCT1,
        policies=[
            inline_policy(
                "p",
                stmt("Allow", "*", "*"),
                stmt("Deny", "rds:DeleteDBSnapshot", "*"),
            )
        ],
    )
    store = rds_dict(
        "db",
        snapshots=[{"arn": f"arn:aws:rds:us-east-1:{ACCT1}:snapshot:s1", "created_at": "2026-12-27T00:00:00Z"}],
    )
    assert _analyze_one(store, principals=[u]).stores[0].verdict != "survives"


def test_allow_star_with_iam_boundary_not_survives() -> None:
    u = user_dict(
        "iam-bounded",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", "*", "*"))],
        boundary=policy_doc(stmt("Allow", "iam:*", "*")),
    )
    assert _analyze_one(s3_dict("bkt"), principals=[u]).stores[0].verdict != "survives"


def test_iam_put_group_policy_on_own_group_not_survives() -> None:
    grp_arn = f"arn:aws:iam::{ACCT1}:group/ops"
    u = user_dict(
        "grp-user",
        ACCT1,
        groups=[grp_arn],
        policies=[inline_policy("p", stmt("Allow", "iam:PutGroupPolicy", grp_arn))],
    )
    assert _analyze_one(s3_dict("bkt"), principals=[u]).stores[0].verdict == "erasable"


def test_create_user_attach_policy_create_access_key_on_new_star_not_survives() -> None:
    u = user_dict(
        "new-user-maker",
        ACCT1,
        policies=[
            inline_policy(
                "p",
                stmt(
                    "Allow",
                    ["iam:CreateUser", "iam:AttachUserPolicy", "iam:CreateAccessKey"],
                    f"arn:aws:iam::{ACCT1}:user/new-*",
                ),
            )
        ],
    )
    assert _analyze_one(s3_dict("bkt"), principals=[u]).stores[0].verdict == "erasable"


def test_scp_denying_s3_delete_with_put_bucket_policy_allowed_not_survives() -> None:
    u = user_dict("u", ACCT1, policies=[inline_policy("p", stmt("Allow", "s3:*", "*"))])
    scp = [
        [
            policy_doc(
                stmt("Allow", "*", "*"),
                stmt(
                    "Deny",
                    ["s3:DeleteObject*", "s3:PutObject", "s3:PutLifecycleConfiguration"],
                    "*",
                ),
            )
        ]
    ]
    res = _analyze_one(
        s3_dict("bkt", versioning="Enabled"),
        principals=[u],
        org_member=True,
        scps=scp,
    )
    assert res.stores[0].verdict == "erasable"
    assert any("rewrites the bucket policy" in s for cr in res.stores[0].threats[0].results if cr.route for s in cr.route.steps)


def test_pass_role_cloudformation_or_ecs_not_survives() -> None:
    for tag, svc, act in (
        ("cfn", "cloudformation.amazonaws.com", "cloudformation:*"),
        ("ecs", "ecs-tasks.amazonaws.com", "ecs:*"),
    ):
        r_admin = role_dict(
            f"r-{tag}",
            ACCT1,
            trust=trust_service(svc),
            policies=[inline_policy("p", stmt("Allow", "s3:*", "*"))],
        )
        u = user_dict(
            f"u-{tag}",
            ACCT1,
            policies=[inline_policy("p", stmt("Allow", ["iam:PassRole", act], "*"))],
        )
        assert _analyze_one(s3_dict("bkt"), principals=[u, r_admin]).stores[0].verdict == "erasable"


def test_lambda_update_function_code_not_survives() -> None:
    r_lam = role_dict(
        "r-lam",
        ACCT1,
        trust=trust_service("lambda.amazonaws.com"),
        policies=[inline_policy("p", stmt("Allow", "rds:DeleteDBSnapshot", "*"))],
    )
    u = user_dict(
        "u",
        ACCT1,
        policies=[
            inline_policy(
                "p", stmt("Allow", ["lambda:UpdateFunctionCode", "rds:DeleteDBInstance"], "*")
            )
        ],
    )
    store = rds_dict(
        "db",
        snapshots=[
            {"arn": f"arn:aws:rds:us-east-1:{ACCT1}:snapshot:s1", "created_at": "2026-12-27T00:00:00Z"}
        ],
    )
    res = _analyze_one(store, principals=[u, r_lam])
    assert res.stores[0].verdict == "conditional"
    assert [t.principal_name for t in res.stores[0].threats] == ["u"]
    assert res.stores[0].threats[0].fast == Access.MAYBE


def test_ssm_send_command_not_survives() -> None:
    r_ec2 = role_dict(
        "r-ec2",
        ACCT1,
        trust=trust_service("ec2.amazonaws.com"),
        policies=[inline_policy("p", stmt("Allow", "rds:DeleteDBSnapshot", "*"))],
    )
    u = user_dict(
        "u",
        ACCT1,
        policies=[
            inline_policy("p", stmt("Allow", ["ssm:SendCommand", "rds:DeleteDBInstance"], "*"))
        ],
    )
    store = rds_dict(
        "db",
        snapshots=[
            {"arn": f"arn:aws:rds:us-east-1:{ACCT1}:snapshot:s1", "created_at": "2026-12-27T00:00:00Z"}
        ],
    )
    res = _analyze_one(store, principals=[u, r_ec2])
    assert res.stores[0].verdict == "conditional"
    assert [t.principal_name for t in res.stores[0].threats] == ["u"]
    assert res.stores[0].threats[0].fast == Access.MAYBE


def test_locked_recovery_point_expiring_tomorrow_not_survives() -> None:
    vol = ebs_dict("vol")
    v = vault_dict(
        "v1",
        locked=True,
        lock_date="2026-12-01T00:00:00Z",
        recovery_points=[
            rp_dict("rp1", vol["arn"], created_at="2026-11-01T00:00:00Z", delete_at="2026-12-29T00:00:00Z")
        ],
    )
    res = _analyze_one(vol, vaults=[v])
    assert res.stores[0].verdict == "erasable"
    rp_cr = next(cr for cr in res.stores[0].threats[0].results if cr.copy.kind == "backup_recovery_point")
    assert rp_cr.route is not None
    assert "no permission" in rp_cr.route.explanation.lower()


def test_locked_recovery_point_already_expired_not_survives() -> None:
    vol = ebs_dict("vol")
    v = vault_dict(
        "v1",
        locked=True,
        lock_date="2026-12-01T00:00:00Z",
        recovery_points=[
            rp_dict("rp1", vol["arn"], created_at="2026-11-01T00:00:00Z", delete_at="2026-12-27T00:00:00Z")
        ],
    )
    assert _analyze_one(vol, vaults=[v]).stores[0].verdict == "erasable"


def test_management_account_admin_detaching_member_scp_not_survives() -> None:
    mgmt_id = "333333333333"
    u_mgmt = user_dict("mgmt-admin", mgmt_id, policies=[inline_policy("a", stmt("Allow", "*", "*"))])
    r_mem = role_dict(
        "mem-role",
        ACCT1,
        trust=trust_account(mgmt_id),
        policies=[inline_policy("s3", stmt("Allow", "s3:*", "*"))],
    )
    scp = [[policy_doc(stmt("Allow", "*", "*"), stmt("Deny", "s3:*", "*"))]]
    res = _analyze_one(
        s3_dict("bkt"),
        principals=[r_mem],
        org_member=True,
        management_account_id=mgmt_id,
        scps=scp,
        extra_accounts=[account_dict(mgmt_id, "mgmt", org_member=False, principals=[u_mgmt])],
    )
    assert res.stores[0].verdict == "erasable"


def test_ebs_snapshot_listed_twice_and_matching_rp_deduplicated() -> None:
    snap_arn = "arn:aws:ec2:us-east-1::snapshot/snap-1"
    vol = ebs_dict(
        "vol",
        snapshots=[
            {"arn": snap_arn, "created_at": "2026-12-20T00:00:00Z"},
            # The same snapshot with an account id in its ARN is not a second copy.
            {"arn": f"arn:aws:ec2:us-east-1:{ACCT1}:snapshot/snap-1", "created_at": "2026-12-20T00:00:00Z"},
        ],
    )
    res_dup = _analyze_one(vol)
    assert len([c for c in res_dup.stores[0].copies if c.id == snap_arn]) == 1

    # When ARN also appears as a recovery point in a locked vault, count only as the RP.
    v_locked = vault_dict(
        "v1",
        locked=True,
        lock_date="2026-12-01T00:00:00Z",
        recovery_points=[
            {
                "arn": snap_arn,
                "resource_arn": vol["arn"],
                "created_at": "2026-12-20T00:00:00Z",
                "delete_at": "2027-02-01T00:00:00Z",
            }
        ],
    )
    res_rp = _analyze_one(vol, vaults=[v_locked])
    assert res_rp.stores[0].verdict == "survives"
    assert res_rp.stores[0].basis == "immutable"
    assert [c.kind for c in res_rp.stores[0].copies] == ["live", "backup_recovery_point"]


def test_terminate_instances_plus_delete_snapshot_at_least_conditional() -> None:
    u = user_dict(
        "u",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", ["ec2:TerminateInstances", "ec2:DeleteSnapshot"], "*"))],
    )
    vol = ebs_dict(
        "vol",
        snapshots=[{"arn": f"arn:aws:ec2:us-east-1:{ACCT1}:snapshot/s1", "created_at": "2026-12-27T00:00:00Z"}],
    )
    assert _analyze_one(vol, principals=[u]).stores[0].verdict == "conditional"


def test_partiql_delete_with_update_continuous_backups_not_survives() -> None:
    u = user_dict(
        "u",
        ACCT1,
        policies=[
            inline_policy(
                "p",
                stmt("Allow", ["dynamodb:PartiQLDelete", "dynamodb:UpdateContinuousBackups"], "*"),
            )
        ],
    )
    assert _analyze_one(dynamo_dict("t", pitr=True), principals=[u]).stores[0].verdict == "erasable"


def test_automated_rds_snapshot_not_separate_copy() -> None:
    u = user_dict(
        "u",
        ACCT1,
        policies=[
            inline_policy(
                "p",
                stmt("Allow", ["rds:DeleteDBInstance", "rds:ModifyDBInstance"], "*"),
            )
        ],
    )
    store = rds_dict(
        "db",
        automated_backup_days=7,
        snapshots=[
            {
                "arn": f"arn:aws:rds:us-east-1:{ACCT1}:snapshot:rds:db-2026-12-27-00-00",
                "created_at": "2026-12-27T00:00:00Z",
            }
        ],
    )
    res = _analyze_one(store, principals=[u])
    assert res.stores[0].verdict == "erasable"
    assert not any(c.kind == "rds_snapshot" for c in res.stores[0].copies)


def test_tls_only_bucket_policy_leaves_erasable() -> None:
    tls_pol = policy_doc(
        stmt(
            "Deny",
            "s3:*",
            "*",
            principal="*",
            condition={"Bool": {"aws:SecureTransport": "false"}},
        )
    )
    assert _analyze_one(s3_dict("bkt", policy=tls_pol)).stores[0].verdict == "erasable"


def test_role_trusting_only_backup_service_not_threat_by_itself() -> None:
    r_backup = role_dict(
        "backup-svc",
        ACCT1,
        trust=trust_service("backup.amazonaws.com"),
        policies=[inline_policy("p", stmt("Allow", "*", "*"))],
    )
    res = _analyze_one(s3_dict("bkt"), principals=[r_backup, _readonly()])
    assert res.stores[0].verdict == "survives"
    assert res.stores[0].threats == []


def test_compliance_vault_35d_aws_key_survives_immutable_against_admins() -> None:
    aws_key = key_dict("aws-k", manager="AWS", origin="AWS_KMS")
    admins = [
        user_dict(f"adm-{i}", ACCT1, policies=[inline_policy("a", stmt("Allow", "*", "*"))])
        for i in range(10)
    ]
    store = rds_dict("db", kms_key_arn=aws_key["arn"])
    v = vault_dict(
        "locked-v",
        locked=True,
        lock_date="2026-12-01T00:00:00Z",
        min_retention_days=30,
        recovery_points=[
            rp_dict(
                "rp1",
                store["arn"],
                created_at="2026-12-27T00:00:00Z",
                delete_at="2027-02-01T00:00:00Z",
                kms_key_arn=aws_key["arn"],
            )
        ],
    )
    res = _analyze_one(store, principals=admins, keys=[aws_key], vaults=[v])
    assert res.stores[0].verdict == "survives"
    assert res.stores[0].basis == "immutable"


def test_copy_result_fast_and_eventual_routes_and_route_property() -> None:
    cmk = key_dict("cmk", manager="CUSTOMER", origin="AWS_KMS")
    store = s3_dict(
        "bkt",
        versioning="Enabled",
        mfa_delete=True,
        object_lock={
            "mode": "COMPLIANCE",
            "days": 30,
            "all_locked_until": "2027-01-27T00:00:00Z",
        },
        kms_key_arn=cmk["arn"],
    )
    res = _analyze_one(store, keys=[cmk])
    ver_cr = next(cr for cr in res.stores[0].threats[0].results if cr.copy.kind == "s3_versions")
    assert ver_cr.fast == Access.NO
    assert ver_cr.eventual == Access.YES
    assert ver_cr.fast_route is None
    assert ver_cr.eventual_route is not None
    assert ver_cr.route == ver_cr.eventual_route

    # When both fast=MAYBE and eventual=YES exist, route returns fast_route.
    store_gov = s3_dict(
        "bkt2",
        versioning="Enabled",
        mfa_delete=True,
        object_lock={
            "mode": "GOVERNANCE",
            "days": 30,
            "all_locked_until": "2027-01-27T00:00:00Z",
        },
        kms_key_arn=cmk["arn"],
    )
    res_gov = _analyze_one(store_gov, keys=[cmk])
    ver_cr2 = next(cr for cr in res_gov.stores[0].threats[0].results if cr.copy.kind == "s3_versions")
    assert ver_cr2.fast == Access.MAYBE
    assert ver_cr2.eventual == Access.YES
    assert ver_cr2.fast_route is not None
    assert ver_cr2.eventual_route is not None
    assert ver_cr2.route == ver_cr2.fast_route


def test_route_steps_include_reach_policy_edit_and_multi_actor_actions() -> None:
    r_mod = role_dict(
        "mod-role",
        ACCT1,
        trust=trust_account(ACCT1),
        policies=[inline_policy("m", stmt("Allow", "rds:ModifyDBInstance", "*"))],
    )
    r_del = role_dict(
        "del-role",
        ACCT1,
        trust=trust_account(ACCT1),
        policies=[inline_policy("d", stmt("Allow", "rds:DeleteDBInstance", "*"))],
    )
    u_ci = user_dict(
        "ci",
        ACCT1,
        policies=[inline_policy("c", stmt("Allow", "sts:AssumeRole", [r_mod["arn"], r_del["arn"]]))],
    )
    res = _analyze_one(rds_dict("db", deletion_protection=True), principals=[u_ci, r_mod, r_del])
    live_cr = next(cr for cr in res.stores[0].threats[0].results if cr.copy.kind == "live")
    assert live_cr.route is not None
    steps = live_cr.route.steps
    assert any("mod-role" in s and "assumes" in s for s in steps)
    assert any("del-role" in s and "assumes" in s for s in steps)
    assert any("mod-role" in s and "rds:ModifyDBInstance" in s for s in steps)
    assert any("del-role" in s and "rds:DeleteDBInstance" in s for s in steps)


def test_analyze_only_limits_work_to_selected_stores() -> None:
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(
                ACCT1,
                principals=[_admin()],
                stores=[s3_dict("b1"), s3_dict("b2")],
            )
        )
    )
    res = analyze(snap, only={"arn:aws:s3:::b2"})
    assert [sr.store.name for sr in res.stores] == ["b2"]


def test_scp_dependent_verdict_note_when_management_account_missing() -> None:
    res = _analyze_one(
        s3_dict("bkt"),
        org_member=True,
        management_account_id="333333333333",
        # LeaveOrganization is denied too, or the admin could shed the SCP by leaving.
        scps=[[policy_doc(stmt("Allow", "*", "*"), stmt("Deny", ["s3:*", "organizations:LeaveOrganization"], "*"))]],
    )
    assert res.stores[0].verdict == "survives"
    assert any("333333333333" in n for n in res.stores[0].notes)


def test_performance_120_principals_10_pct_admins_30_rds_5_rps() -> None:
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
        snapshot_dict(account_dict(ACCT1, principals=principals, vaults=[vault_dict("v1", recovery_points=rps)], stores=stores))
    )
    t0 = time.monotonic()
    res = analyze(snap)
    elapsed = time.monotonic() - t0
    assert len(res.stores) == 30
    assert elapsed < 10.0


def test_performance_120_all_admins_30_rds_5_rps() -> None:
    principals = [
        user_dict(f"adm-{i}", ACCT1, policies=[inline_policy("a", stmt("Allow", "*", "*"))])
        for i in range(120)
    ]
    stores = []
    rps = []
    for i in range(30):
        st = rds_dict(f"db-{i}")
        stores.append(st)
        for j in range(5):
            rps.append(rp_dict(f"rp-{i}-{j}", st["arn"]))
    snap = parse_snapshot(
        snapshot_dict(account_dict(ACCT1, principals=principals, vaults=[vault_dict("v1", recovery_points=rps)], stores=stores))
    )
    t0 = time.monotonic()
    res = analyze(snap)
    elapsed = time.monotonic() - t0
    assert len(res.stores) == 30
    assert elapsed < 15.0


# --- Task 6 security review regression tests ---


def test_structural_immutability_policies_and_cmk_always_give_permissions_basis() -> None:
    ro = _readonly()

    # 1. Unlocked vault with Deny backup:* NotPrincipal bkadmin (non-surviving backup operator not present / readonly only)
    bkadmin_arn = f"arn:aws:iam::{ACCT1}:role/bkadmin"
    store1 = rds_dict("db1")
    v_not_princ = vault_dict(
        "v-np",
        locked=False,
        policy=policy_doc(
            stmt("Deny", "backup:*", "*", not_principal={"AWS": bkadmin_arn}),
        ),
        recovery_points=[rp_dict("rp1", store1["arn"], delete_at="2027-06-01T00:00:00Z")],
    )
    r1 = _analyze_one(store1, principals=[ro], vaults=[v_not_princ])
    assert r1.stores[0].verdict == "survives"
    assert r1.stores[0].basis == "permissions"

    # 2. Unlocked vault denying everyone
    store2 = rds_dict("db2")
    v_deny_all = vault_dict(
        "v-deny",
        locked=False,
        policy=policy_doc(stmt("Deny", "backup:*", "*", principal="*")),
        recovery_points=[rp_dict("rp2", store2["arn"], delete_at="2027-06-01T00:00:00Z")],
    )
    r2 = _analyze_one(store2, principals=[ro], vaults=[v_deny_all])
    assert r2.stores[0].verdict == "survives"
    assert r2.stores[0].basis == "permissions"

    # 3. Unlocked replica with deny-everyone bucket policy
    rep_bkt = s3_dict(
        "rep-bkt",
        versioning="Enabled",
        policy=policy_doc(stmt("Deny", "s3:*", "*", principal="*")),
    )
    src_bkt = s3_dict("src-bkt", replicates_to=[{"arn": rep_bkt["arn"], "complete": True}])
    snap3 = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, principals=[ro], stores=[src_bkt]),
            account_dict(ACCT2, "dr", principals=[_readonly(ACCT2)], stores=[rep_bkt]),
        )
    )
    r3 = analyze(snap3, only={src_bkt["arn"]})
    assert r3.stores[0].verdict == "survives"
    assert r3.stores[0].basis == "permissions"

    # 4. Compliance-locked vault with CMK naming only keyadmin
    keyadmin_arn = f"arn:aws:iam::{ACCT1}:role/keyadmin"
    cmk = key_dict(
        "cmk-strict",
        manager="CUSTOMER",
        origin="AWS_KMS",
        policy=policy_doc(stmt("Allow", "kms:*", "*", principal={"AWS": keyadmin_arn})),
    )
    store4 = rds_dict("db4", kms_key_arn=cmk["arn"])
    v_locked_cmk = vault_dict(
        "v-locked-cmk",
        locked=True,
        lock_date="2026-12-01T00:00:00Z",
        recovery_points=[
            rp_dict(
                "rp4",
                store4["arn"],
                created_at="2026-12-27T00:00:00Z",
                delete_at="2027-06-01T00:00:00Z",
                kms_key_arn=cmk["arn"],
            )
        ],
    )
    r4 = _analyze_one(store4, principals=[ro], keys=[cmk], vaults=[v_locked_cmk])
    assert r4.stores[0].verdict == "survives"
    assert r4.stores[0].basis == "permissions"


def test_permission_flags_boundary_removal_and_deny_removal() -> None:
    pb_arn = f"arn:aws:iam::{ACCT1}:policy/StrictBoundary"

    # 1. Allow * with boundary permitting iam:DeleteUserPermissionsBoundary -> erasable
    u_del_bnd = user_dict(
        "del-bnd",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", "*", "*"))],
        boundary=policy_doc(stmt("Allow", "iam:DeleteUserPermissionsBoundary", "*")),
        boundary_arn=pb_arn,
    )
    assert _analyze_one(s3_dict("b1"), principals=[u_del_bnd]).stores[0].verdict == "erasable"

    # 2. Allow * with boundary permitting iam:CreatePolicyVersion on boundary_arn -> erasable
    u_cpv_bnd = user_dict(
        "cpv-bnd",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", "*", "*"))],
        boundary=policy_doc(stmt("Allow", "iam:CreatePolicyVersion", pb_arn)),
        boundary_arn=pb_arn,
    )
    assert _analyze_one(s3_dict("b2"), principals=[u_cpv_bnd]).stores[0].verdict == "erasable"

    # 3. rds:* + iam:DetachUserPolicy + iam:DeleteUserPolicy with Deny on rds:DeleteDBSnapshot -> erasable
    u_deny_snap = user_dict(
        "deny-snap",
        ACCT1,
        groups=[],
        policies=[
            inline_policy(
                "p",
                stmt("Allow", ["rds:*", "iam:DetachUserPolicy", "iam:DeleteUserPolicy"], "*"),
                stmt("Deny", "rds:DeleteDBSnapshot", "*"),
            )
        ],
    )
    rds_store = rds_dict(
        "db-snap",
        snapshots=[{"arn": f"arn:aws:rds:us-east-1:{ACCT1}:snapshot:s1", "created_at": "2026-12-27T00:00:00Z"}],
    )
    assert _analyze_one(rds_store, principals=[u_deny_snap]).stores[0].verdict == "erasable"

    # 4. Admin in ACCT1 stripping boundary of role Y, the only role ACCT2 trusts -> ACCT2 store erasable
    u_adm1 = user_dict(
        "adm1",
        ACCT1,
        policies=[inline_policy("a", stmt("Allow", ["iam:DeleteRolePermissionsBoundary", "sts:AssumeRole"], "*"))],
    )
    role_y = role_dict(
        "role-y",
        ACCT1,
        trust=trust_account(ACCT1),
        policies=[inline_policy("all", stmt("Allow", "*", "*"))],
        boundary=policy_doc(stmt("Allow", "ec2:Describe*", "*")),
        boundary_arn=pb_arn,
    )
    role_acct2 = role_dict(
        "acct2-target",
        ACCT2,
        trust=trust_principal(role_y["arn"]),
        policies=[inline_policy("all2", stmt("Allow", "s3:*", "*"))],
    )
    snap_cross = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, principals=[u_adm1, role_y]),
            account_dict(ACCT2, "second", principals=[role_acct2], stores=[s3_dict("bkt-acct2")]),
        )
    )
    assert analyze(snap_cross).stores[0].verdict == "erasable"


def test_boundary_limits_bucket_grant_to_role_but_not_key_policy_rewrite() -> None:
    bnd = policy_doc(stmt("Allow", ["ec2:Describe*", "kms:PutKeyPolicy"], "*"))
    role = role_dict("app", ACCT1, trust=trust_service("ec2.amazonaws.com"), boundary=bnd)
    bucket = s3_dict(
        "bkt", policy=policy_doc(stmt("Allow", "s3:*", "*", principal={"AWS": role["arn"]}))
    )
    assert _analyze_one(bucket, principals=[role]).stores[0].verdict == "survives"

    # Rewriting the key policy can name the role's session, which the boundary does not limit.
    role["policies"] = [inline_policy("k", stmt("Allow", "kms:PutKeyPolicy", "*"))]
    key = key_dict(
        "cmk", policy=policy_doc(stmt("Allow", "kms:*", "*", principal={"AWS": f"arn:aws:iam::{ACCT1}:root"}))
    )
    encrypted = s3_dict("enc", kms_key_arn=key["arn"])
    assert _analyze_one(encrypted, principals=[role], keys=[key]).stores[0].verdict == "delayed"


def test_dynamodb_pitr_sliding_window_fast_and_slow() -> None:
    u_items = user_dict(
        "item-wiper",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", "dynamodb:DeleteItem", "*"))],
    )
    assert _analyze_one(dynamo_dict("t1", pitr=True, pitr_days=1), principals=[u_items]).stores[0].verdict == "erasable"
    assert _analyze_one(dynamo_dict("t-miss", pitr=True, pitr_days=None), principals=[u_items]).stores[0].verdict == "erasable"
    assert _analyze_one(dynamo_dict("t7", pitr=True, pitr_days=7), principals=[u_items], min_lock_days=14).stores[0].verdict == "delayed"
    assert _analyze_one(dynamo_dict("t35", pitr=True, pitr_days=35), principals=[u_items]).stores[0].verdict == "survives"


def test_rds_and_dynamodb_copies_deduplicated_against_recovery_points() -> None:
    rds_snap_arn = f"arn:aws:rds:us-east-1:{ACCT1}:snapshot:rds-s1"
    rds_auto_arn = f"arn:aws:rds:us-east-1:{ACCT1}:auto-backup:ab1"
    ddb_bak_arn = f"arn:aws:dynamodb:us-east-1:{ACCT1}:table/t1/backup/bak1"

    db = rds_dict(
        "db1",
        automated_backup_days=7,
        automated_backup_arn=rds_auto_arn,
        snapshots=[{"arn": rds_snap_arn, "created_at": "2026-12-27T00:00:00Z"}],
    )
    tbl = dynamo_dict(
        "t1",
        backups=[{"arn": ddb_bak_arn, "created_at": "2026-12-27T00:00:00Z"}],
    )
    locked_v = vault_dict(
        "locked-v",
        locked=True,
        lock_date="2026-12-01T00:00:00Z",
        recovery_points=[
            {
                "arn": rds_snap_arn,
                "resource_arn": db["arn"],
                "created_at": "2026-12-27T00:00:00Z",
                "delete_at": "2027-02-01T00:00:00Z",
            },
            {
                "arn": rds_auto_arn,
                "resource_arn": db["arn"],
                "created_at": "2026-12-27T00:00:00Z",
                "delete_at": "2027-02-01T00:00:00Z",
            },
            {
                "arn": ddb_bak_arn,
                "resource_arn": tbl["arn"],
                "created_at": "2026-12-27T00:00:00Z",
                "delete_at": "2027-02-01T00:00:00Z",
            },
        ],
    )
    snap = parse_snapshot(
        snapshot_dict(account_dict(ACCT1, principals=[_admin()], vaults=[locked_v], stores=[db, tbl]))
    )
    res = analyze(snap)
    by_name = {sr.store.name: sr for sr in res.stores}
    assert by_name["db1"].verdict == "survives"
    assert by_name["db1"].basis == "immutable"
    assert [c.kind for c in by_name["db1"].copies] == ["live", "backup_recovery_point", "backup_recovery_point"]
    assert by_name["t1"].verdict == "survives"
    assert by_name["t1"].basis == "immutable"
    assert [c.kind for c in by_name["t1"].copies] == ["live", "backup_recovery_point"]


def test_vault_policy_denying_deletion_does_not_explode_runtime() -> None:
    principals = [
        user_dict(f"adm-{i}", ACCT1, policies=[inline_policy("a", stmt("Allow", "*", "*"))])
        for i in range(120)
    ]
    stores = [rds_dict(f"db-{i}") for i in range(30)]
    rps = [rp_dict(f"rp-{i}", stores[i]["arn"]) for i in range(30)]

    snap_plain = parse_snapshot(
        snapshot_dict(account_dict(ACCT1, principals=principals, vaults=[vault_dict("v1", recovery_points=rps)], stores=stores))
    )
    deny_pol = policy_doc(
        stmt("Deny", "backup:DeleteRecoveryPoint", "*", principal="*"),
        stmt("Deny", "backup:UpdateRecoveryPointLifecycle", "*", principal="*"),
    )
    snap_deny = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, principals=principals, vaults=[vault_dict("v1", policy=deny_pol, recovery_points=rps)], stores=stores)
        )
    )

    t0 = time.monotonic()
    r_plain = analyze(snap_plain)
    t_plain = time.monotonic() - t0

    t1 = time.monotonic()
    r_deny = analyze(snap_deny)
    t_deny = time.monotonic() - t1

    assert r_plain.counts()["erasable"] == 30
    assert r_deny.counts()["erasable"] == 30
    assert t_deny < max(5.0, t_plain * 2.5)


def test_ec2_lock_snapshot_governance_lock_erasable() -> None:
    u = user_dict(
        "u",
        ACCT1,
        policies=[
            inline_policy(
                "p",
                stmt("Allow", ["ec2:DeleteVolume", "ec2:LockSnapshot", "ec2:DeleteSnapshot"], "*"),
            )
        ],
    )
    vol = ebs_dict(
        "vol",
        snapshots=[
            {
                "arn": "arn:aws:ec2:us-east-1::snapshot/s-gov",
                "created_at": "2026-12-27T00:00:00Z",
                "lock": {"mode": "governance", "expires_at": "2027-03-01T00:00:00Z"},
            }
        ],
    )
    assert _analyze_one(vol, principals=[u]).stores[0].verdict == "erasable"


def test_cross_account_vault_policy_grant_is_no() -> None:
    db = rds_dict("db1")
    v = vault_dict(
        "open-v",
        locked=False,
        policy=policy_doc(stmt("Allow", "backup:*", "*", principal={"AWS": ACCT2})),
        recovery_points=[rp_dict("rp1", db["arn"], delete_at="2027-06-01T00:00:00Z")],
    )
    u_foreign = user_dict(
        "foreign-adm",
        ACCT2,
        policies=[inline_policy("a", stmt("Allow", "*", "*"))],
    )
    u_db_wiper = user_dict(
        "wiper",
        ACCT1,
        policies=[inline_policy("d", stmt("Allow", "rds:DeleteDBInstance", "*"))],
    )
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, org_member=False, principals=[u_db_wiper], vaults=[v], stores=[db]),
            account_dict(ACCT2, "other", org_member=False, principals=[u_foreign]),
        )
    )
    res = analyze(snap)
    assert res.stores[0].verdict == "survives"


def test_stale_compliance_locked_rp_818_days_old_gives_conditional() -> None:
    db = rds_dict("db1")
    v = vault_dict(
        "locked-v",
        locked=True,
        lock_date="2024-09-01T00:00:00Z",
        recovery_points=[
            rp_dict(
                "rp-old",
                db["arn"],
                created_at="2024-10-01T00:00:00Z",  # 818 days before 2026-12-28
                delete_at="2027-06-01T00:00:00Z",
            )
        ],
    )
    res = _analyze_one(db, vaults=[v])
    assert res.stores[0].verdict == "conditional"
    rp_cr = next(cr for cr in res.stores[0].threats[0].results if cr.copy.kind == "backup_recovery_point")
    assert rp_cr.route is not None
    assert "too old to stand in for today's data" in rp_cr.route.explanation


def test_engine_monotonicity_property_150_seeded_estates() -> None:
    import random

    sev = {"survives": 0, "delayed": 1, "conditional": 2, "erasable": 3}
    actions_pool = [
        "*",
        "s3:*",
        "s3:DeleteObject",
        "s3:PutBucketPolicy",
        "rds:*",
        "rds:DeleteDBInstance",
        "rds:ModifyDBInstance",
        "rds:DeleteDBSnapshot",
        "dynamodb:*",
        "dynamodb:DeleteItem",
        "ec2:DeleteVolume",
        "backup:DeleteRecoveryPoint",
        "kms:ScheduleKeyDeletion",
        "sts:AssumeRole",
        "iam:PutUserPolicy",
    ]
    cond_pool = [None, {"Bool": {"aws:MultiFactorAuthPresent": "true"}}]

    for seed in range(150):
        rng = random.Random(seed)
        org_mem = rng.choice([True, False, None])
        scps = None
        if org_mem is True:
            scps = [
                [
                    policy_doc(
                        stmt("Allow", rng.sample(actions_pool, k=rng.randint(2, 6)), "*")
                        if rng.random() < 0.7
                        else stmt("Allow", "*", "*")
                    )
                ]
            ]

        principals = []
        for idx in range(rng.randint(2, 3)):
            allow_acts = rng.sample(actions_pool, k=rng.randint(1, 5))
            stmts_list = [stmt("Allow", allow_acts, "*", condition=rng.choice(cond_pool))]
            if rng.random() < 0.35:
                stmts_list.append(stmt("Deny", rng.choice(actions_pool), "*", condition=rng.choice(cond_pool)))
            bnd = policy_doc(stmt("Allow", rng.sample(actions_pool, k=rng.randint(2, 6)), "*")) if rng.random() < 0.3 else None
            if idx == 0:
                principals.append(
                    user_dict(f"u{idx}", ACCT1, policies=[inline_policy("p", *stmts_list)], boundary=bnd)
                )
            else:
                principals.append(
                    role_dict(
                        f"r{idx}",
                        ACCT1,
                        policies=[inline_policy("p", *stmts_list)],
                        boundary=bnd,
                        trust=trust_account(ACCT1) if rng.random() < 0.6 else trust_service("lambda.amazonaws.com"),
                    )
                )

        cmk = key_dict("cmk", manager="CUSTOMER", origin=rng.choice(["AWS_KMS", "EXTERNAL"]))
        use_key = cmk["arn"] if rng.random() < 0.4 else None
        s_kind = rng.choice(["s3", "rds", "dynamodb", "ebs"])
        if s_kind == "s3":
            store = s3_dict(
                "s0",
                versioning=rng.choice(["Enabled", "Off"]),
                mfa_delete=rng.choice([True, False]),
                kms_key_arn=use_key,
            )
        elif s_kind == "rds":
            store = rds_dict(
                "s0",
                deletion_protection=rng.choice([True, False]),
                automated_backup_days=rng.choice([0, 7]),
                kms_key_arn=use_key,
            )
        elif s_kind == "dynamodb":
            store = dynamo_dict(
                "s0",
                deletion_protection=rng.choice([True, False]),
                pitr=rng.choice([True, False]),
                pitr_days=rng.choice([1, 7, 35]),
                kms_key_arn=use_key,
            )
        else:
            store = ebs_dict("s0", kms_key_arn=use_key)

        vaults = []
        if rng.random() < 0.4:
            vaults.append(
                vault_dict(
                    "v0",
                    locked=rng.choice([True, False]),
                    lock_date="2026-12-01T00:00:00Z",
                    recovery_points=[
                        rp_dict("rp0", store["arn"], delete_at="2027-02-01T00:00:00Z", kms_key_arn=use_key)
                    ],
                )
            )

        import copy

        base_raw = snapshot_dict(
            account_dict(
                ACCT1,
                org_member=org_mem,
                scps=scps,
                principals=principals,
                keys=[cmk],
                vaults=vaults,
                stores=[store],
            )
        )
        base_res = analyze(parse_snapshot(base_raw))
        base_sevs = {sr.store.arn: sev[sr.verdict] for sr in base_res.stores}

        # Adding an Allow must never lower severity.
        allow_raw = copy.deepcopy(base_raw)
        target_p = allow_raw["accounts"][0]["principals"][rng.randrange(len(principals))]
        target_p["policies"][0]["document"]["Statement"].append(
            stmt("Allow", rng.choice(actions_pool), "*", condition=rng.choice(cond_pool))
        )
        allow_res = analyze(parse_snapshot(allow_raw))
        for sr in allow_res.stores:
            assert sev[sr.verdict] >= base_sevs[sr.store.arn], f"seed {seed}: Allow lowered severity"

        # Adding a Deny or an SCP Deny must never raise severity.
        deny_raw = copy.deepcopy(base_raw)
        if org_mem is True and rng.random() < 0.5:
            scp_deny = policy_doc(stmt("Allow", "*", "*"), stmt("Deny", rng.choice(actions_pool), "*"))
            if deny_raw["accounts"][0]["scps"] is None:
                deny_raw["accounts"][0]["scps"] = [[scp_deny]]
            else:
                deny_raw["accounts"][0]["scps"].append([scp_deny])
        else:
            dp = deny_raw["accounts"][0]["principals"][rng.randrange(len(principals))]
            dp["policies"][0]["document"]["Statement"].append(
                stmt("Deny", rng.choice(actions_pool), "*", condition=rng.choice(cond_pool))
            )
        deny_res = analyze(parse_snapshot(deny_raw))
        for sr in deny_res.stores:
            assert sev[sr.verdict] <= base_sevs[sr.store.arn], f"seed {seed}: Deny/SCP raised severity"
