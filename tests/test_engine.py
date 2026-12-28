"""Tests for destruction routes, verdicts, survivors, and notes."""

from __future__ import annotations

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


def _admin(account_id: str = ACCT1) -> dict:
    return user_dict("admin", account_id, policies=[inline_policy("admin", stmt("Allow", "*", "*"))])


def _readonly(account_id: str = ACCT1) -> dict:
    return user_dict(
        "reader",
        account_id,
        policies=[inline_policy("ro", stmt("Allow", ["s3:Get*", "rds:Describe*", "ec2:Describe*", "dynamodb:Get*"], "*"))],
    )


def _analyze_one(store: dict, *, principals=None, keys=None, vaults=None, extra_accounts=None, min_lock_days=14):
    accts = [
        account_dict(
            ACCT1,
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

    # Compliance lock + admin -> survives / immutable
    r_comp = _analyze_one(
        s3_dict("bkt", versioning="Enabled", object_lock={"mode": "COMPLIANCE", "days": 30})
    )
    assert r_comp.stores[0].verdict == "survives"
    assert r_comp.stores[0].basis == "immutable"
    assert len(r_comp.stores[0].survivors) == 1
    assert r_comp.stores[0].survivors[0].kind == "s3_versions"

    # Short compliance lock (< min_lock_days) -> delayed
    r_short = _analyze_one(
        s3_dict("bkt", versioning="Enabled", object_lock={"mode": "COMPLIANCE", "days": 5})
    )
    assert r_short.stores[0].verdict == "delayed"

    # Governance lock + admin -> erasable; without BypassGovernanceRetention -> survives
    r_gov = _analyze_one(
        s3_dict("bkt", versioning="Enabled", object_lock={"mode": "GOVERNANCE", "days": 30})
    )
    assert r_gov.stores[0].verdict == "erasable"

    u_no_bypass = user_dict(
        "u",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", ["s3:DeleteObject", "s3:DeleteObjectVersion"], "*"))],
    )
    r_gov_neg = _analyze_one(
        s3_dict("bkt", versioning="Enabled", object_lock={"mode": "GOVERNANCE", "days": 30}),
        principals=[u_no_bypass],
    )
    assert r_gov_neg.stores[0].verdict == "survives"


def test_s3_replica_verified_and_unverified() -> None:
    # Unverified replica outside snapshot is never a survivor
    r_unv = _analyze_one(s3_dict("src", replicates_to=["arn:aws:s3:::outside-bucket"]))
    assert r_unv.stores[0].verdict == "erasable"
    assert r_unv.stores[0].no_backup is True
    assert r_unv.stores[0].survivors == []

    # Verified immutable replica in another account -> survives / immutable
    dest = s3_dict("dst", versioning="Enabled", object_lock={"mode": "COMPLIANCE", "days": 30})
    r_ver = _analyze_one(
        s3_dict("src", replicates_to=[dest["arn"]]),
        extra_accounts=[account_dict(ACCT2, "dr", stores=[dest])],
    )
    assert r_ver.stores[0].verdict == "survives"
    assert r_ver.stores[0].basis == "immutable"
    assert any(c.kind == "s3_replica" and c.verified for c in r_ver.stores[0].survivors)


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

    # No expiry date on a lock means treat it as expiring now -> delayed
    no_exp_snap = {**plain_snap, "lock": {"mode": "compliance", "expires_at": None}}
    assert _analyze_one(ebs_dict("vol", snapshots=[no_exp_snap])).stores[0].verdict == "delayed"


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

    # Short retention (< 14 days) -> delayed
    v_short = vault_dict(
        "v1",
        locked=True,
        lock_date="2026-12-01T00:00:00Z",
        recovery_points=[rp_dict("rp1", vol["arn"], created_at="2026-12-20T00:00:00Z", delete_at="2026-12-25T00:00:00Z")],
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
    r_cross = _analyze_one(vol, extra_accounts=[account_dict(ACCT2, "dr", vaults=[v_cross])])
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
        object_lock={"mode": "COMPLIANCE", "days": 30},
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


def test_no_principals_adds_snapshot_warning() -> None:
    slr = role_dict(
        "AWSServiceRoleForS3",
        ACCT1,
        arn=f"arn:aws:iam::{ACCT1}:role/aws-service-role/s3.amazonaws.com/AWSServiceRoleForS3",
    )
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, "empty-iam", principals=[slr], stores=[s3_dict("bkt")]),
            account_dict(ACCT2, "no-stores", principals=[], stores=[]),
        )
    )
    res = analyze(snap)
    assert len(res.snapshot.warnings) == 1
    assert ACCT1 in res.snapshot.warnings[0]
    assert ACCT2 not in res.snapshot.warnings[0]


def test_stale_survivor_note_and_analysis_counts() -> None:
    old_snap = {
        "arn": f"arn:aws:ec2:us-east-1:{ACCT1}:snapshot/old",
        "created_at": "2026-10-01T00:00:00Z",  # > 35 days before 2026-12-28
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
                        object_lock={"mode": "COMPLIANCE", "days": 30},
                        kms_key_arn=f"arn:aws:kms:us-east-1:{ACCT1}:key/k-cust",
                    ),
                    ebs_dict("survives-vol", snapshots=[old_snap]),
                ],
            )
        )
    )
    res = analyze(snap)
    assert res.counts() == {"erasable": 1, "conditional": 1, "delayed": 1, "survives": 1}
    surv_res = res.stores[3]
    assert surv_res.verdict == "survives"
    assert any("35 days" in n for n in surv_res.notes)
