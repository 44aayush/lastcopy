"""Tests for snapshot parsing, validation, defaults, and merging."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from lastcopy.model import (
    DynamoStore,
    EbsStore,
    RdsStore,
    S3Replica,
    S3Store,
    SnapshotError,
    account_of,
    merge_snapshots,
    parse_snapshot,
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
    role_dict,
    rp_dict,
    s3_dict,
    snapshot_dict,
    stmt,
    user_dict,
    vault_dict,
)


def test_account_of() -> None:
    assert account_of("arn:aws:iam::111111111111:user/alice") == "111111111111"
    assert account_of("arn:aws:s3:::my-bucket") == ""
    assert account_of("not-an-arn") == ""


def test_parse_sets_account_ids_and_aware_datetimes() -> None:
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[user_dict("alice")],
            keys=[key_dict("k1")],
            vaults=[vault_dict("v1", recovery_points=[rp_dict("rp1", "arn:aws:s3:::bkt")])],
            stores=[
                s3_dict("bkt"),
                rds_dict("db", snapshots=[{"arn": "arn:aws:rds:us-east-1:111111111111:snapshot:s1", "created_at": "2026-12-01T00:00:00+02:00"}]),
                dynamo_dict("tbl", backups=[{"arn": "arn:aws:dynamodb:us-east-1:111111111111:table/tbl/backup/b1", "created_at": "2026-12-01T00:00:00Z"}]),
                ebs_dict("vol-1", snapshots=[{"arn": "arn:aws:ec2:us-east-1:111111111111:snapshot/snap-1", "created_at": "2026-12-01T00:00:00Z"}]),
            ],
        )
    )
    snap = parse_snapshot(raw)
    assert snap.collected_at.tzinfo == timezone.utc
    acct = snap.accounts[0]
    assert acct.keys[0].account_id == ACCT1
    assert acct.vaults[0].account_id == ACCT1
    assert acct.vaults[0].recovery_points[0].created_at.tzinfo is not None
    assert isinstance(acct.stores[0], S3Store)
    assert acct.stores[0].account_id == ACCT1
    assert isinstance(acct.stores[1], RdsStore)
    assert acct.stores[1].snapshots[0].created_at == datetime(2026, 11, 30, 22, 0, tzinfo=timezone.utc)
    assert isinstance(acct.stores[2], DynamoStore)
    assert isinstance(acct.stores[3], EbsStore)


def test_least_safe_defaults_for_missing_optional_fields() -> None:
    raw = {
        "schema_version": 1,
        "collected_at": "2026-12-28T00:00:00Z",
        "accounts": [
            {
                "account_id": ACCT1,
                "principals": [user_dict("alice")],
                "stores": [
                    {
                        "type": "s3",
                        "arn": "arn:aws:s3:::bkt",
                        "object_lock": {"mode": "COMPLIANCE", "days": 30},
                        "replicates_to": [{"arn": "arn:aws:s3:::rep"}],
                    },
                    {"type": "rds", "arn": "arn:aws:rds:us-east-1:111111111111:db:db1"},
                    {"type": "dynamodb", "arn": "arn:aws:dynamodb:us-east-1:111111111111:table/t1"},
                    {"type": "ebs", "arn": "arn:aws:ec2:us-east-1:111111111111:volume/vol-1"},
                ],
                "vaults": [{"arn": "arn:aws:backup:us-east-1:111111111111:backup-vault:v1"}],
            }
        ],
    }
    snap = parse_snapshot(raw)
    acct = snap.accounts[0]
    assert acct.management_account_id is None
    assert acct.principals[0].groups is None
    s3, rds, ddb, ebs = acct.stores
    assert isinstance(s3, S3Store)
    assert s3.versioning == "Off"
    assert s3.mfa_delete is False
    assert s3.object_lock is not None
    assert s3.object_lock.all_locked_until is None
    assert s3.replicates_to == [S3Replica(arn="arn:aws:s3:::rep", complete=False)]
    assert isinstance(rds, RdsStore)
    assert rds.deletion_protection is False
    assert rds.automated_backup_days == 0
    assert isinstance(ddb, DynamoStore)
    assert ddb.deletion_protection is False
    assert ddb.pitr is False
    assert isinstance(ebs, EbsStore)
    assert ebs.snapshots == []
    assert acct.vaults[0].locked is False


@pytest.mark.parametrize(
    ("mutator", "expected_path"),
    [
        (lambda d: d.update({"schema_version": 2}), "schema_version"),
        (lambda d: d.update({"schema_version": True}), "schema_version"),
        (lambda d: d.update({"warnings": "not-a-list"}), "warnings"),
        (lambda d: d.update({"collected_at": "2026-12-28T00:00:00"}), "collected_at"),
        (lambda d: d["accounts"][0].update({"principals": "not-a-list"}), "accounts[0].principals"),
        (lambda d: d["accounts"][0]["stores"][0].update({"type": "redshift"}), "accounts[0].stores[0].type"),
        (lambda d: d["accounts"][0]["stores"][0].pop("arn"), "accounts[0].stores[0].arn"),
        (lambda d: d["accounts"][0]["stores"][0].update({"mfa_delete": "yes"}), "accounts[0].stores[0].mfa_delete"),
        (lambda d: d["accounts"][0]["principals"][0].update({"access_keys": True}), "accounts[0].principals[0].access_keys"),
    ],
)
def test_validation_errors_include_path(mutator, expected_path: str) -> None:
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[user_dict("alice")],
            stores=[s3_dict("bkt")],
        )
    )
    mutator(raw)
    with pytest.raises(SnapshotError) as exc_info:
        parse_snapshot(raw)
    assert expected_path in str(exc_info.value)


def test_merge_snapshots() -> None:
    s1 = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, "a1"),
            collected_at="2026-12-28T06:00:00Z",
            warnings=["w1"],
        )
    )
    s2 = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT2, "a2"),
            collected_at="2026-12-28T12:00:00Z",
            warnings=["w2"],
        )
    )
    merged = merge_snapshots([s1, s2])
    assert [a.account_id for a in merged.accounts] == [ACCT1, ACCT2]
    assert merged.collected_at == datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
    assert merged.warnings == ["w1", "w2"]


def test_merge_snapshots_rejects_duplicate_account() -> None:
    s1 = parse_snapshot(snapshot_dict(account_dict(ACCT1, "a1")))
    s2 = parse_snapshot(snapshot_dict(account_dict(ACCT1, "a1-dup")))
    with pytest.raises(SnapshotError):
        merge_snapshots([s1, s2])


def test_duplicate_account_id_within_snapshot_rejected() -> None:
    raw = snapshot_dict(account_dict(ACCT1, "a1"), account_dict(ACCT1, "a1-dup"))
    with pytest.raises(SnapshotError, match="duplicate"):
        parse_snapshot(raw)


def test_non_commercial_partition_arn_rejected() -> None:
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[
                user_dict("alice") | {"arn": f"arn:aws-us-gov:iam::{ACCT1}:user/alice"}
            ],
        )
    )
    with pytest.raises(SnapshotError, match="arn:aws:"):
        parse_snapshot(raw)

    raw_cn = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[user_dict("alice")],
            stores=[s3_dict("bkt", kms_key_arn=f"arn:aws-cn:kms:cn-north-1:{ACCT1}:key/k1")],
        )
    )
    with pytest.raises(SnapshotError, match="arn:aws:"):
        parse_snapshot(raw_cn)


def test_malformed_policy_statements_and_fields_rejected() -> None:
    base_pol = {"Version": "2012-10-17", "Statement": ["not-an-object"]}
    with pytest.raises(SnapshotError, match="Statement"):
        parse_snapshot(
            snapshot_dict(
                account_dict(
                    ACCT1,
                    principals=[user_dict("a", policies=[{"name": "p", "arn": None, "document": base_pol}])],
                )
            )
        )

    for bad_stmt in (
        {"Effect": "Allow", "Action": 123, "Resource": "*"},
        {"Effect": "Allow", "Action": "*", "Resource": [123]},
        {"Effect": "Allow", "Principal": ["*"], "Action": "*", "Resource": "*"},
        {"Effect": "Allow", "Principal": {"AWS": 123}, "Action": "*", "Resource": "*"},
    ):
        with pytest.raises(SnapshotError):
            parse_snapshot(
                snapshot_dict(
                    account_dict(
                        ACCT1,
                        principals=[user_dict("a", policies=[inline_policy("p", bad_stmt)])],
                    )
                )
            )


def test_oversized_policy_over_256kb_rejected() -> None:
    huge_doc = policy_doc(stmt("Allow", "s3:GetObject", "arn:aws:s3:::bkt/" + ("a" * (256 * 1024 + 100))))
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[user_dict("a", policies=[{"name": "huge", "arn": None, "document": huge_doc}])],
        )
    )
    with pytest.raises(SnapshotError, match="256 KB"):
        parse_snapshot(raw)


def test_empty_scp_level_rejected() -> None:
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            org_member=True,
            scps=[[policy_doc(stmt("Allow", "*", "*"))], []],
            principals=[user_dict("alice")],
        )
    )
    with pytest.raises(SnapshotError, match="SCP level"):
        parse_snapshot(raw)


def test_account_with_stores_vaults_or_keys_and_no_principals_rejected() -> None:
    slr = role_dict(
        "AWSServiceRoleForS3",
        ACCT1,
        arn=f"arn:aws:iam::{ACCT1}:role/aws-service-role/s3.amazonaws.com/AWSServiceRoleForS3",
    )
    for extra in (
        {"stores": [s3_dict("bkt")]},
        {"vaults": [vault_dict("v1")]},
        {"keys": [key_dict("k1")]},
    ):
        with pytest.raises(SnapshotError, match="no principals"):
            parse_snapshot(snapshot_dict(account_dict(ACCT1, principals=[slr], **extra)))

    # Account with no stores, vaults, keys and no principals is allowed.
    snap = parse_snapshot(snapshot_dict(account_dict(ACCT1, principals=[])))
    assert len(snap.accounts) == 1


def test_unrepresentable_utc_datetime_rejected() -> None:
    raw = snapshot_dict(account_dict(ACCT1), collected_at="0001-01-01T00:00:00+23:00")
    with pytest.raises(SnapshotError, match="UTC"):
        parse_snapshot(raw)


def test_replicates_to_requires_objects() -> None:
    raw = snapshot_dict(
        account_dict(
            ACCT1,
            principals=[user_dict("alice")],
            stores=[s3_dict("bkt", replicates_to=["arn:aws:s3:::other"])],  # type: ignore[list-item]
        )
    )
    with pytest.raises(SnapshotError, match="replicates_to"):
        parse_snapshot(raw)


def test_empty_account_in_ebs_snapshot_arn_and_boundary_arn_and_pitr_days_and_regions() -> None:
    from lastcopy.model import DynamoStore, EbsStore, account_of

    assert account_of("arn:aws:ec2:us-east-1::snapshot/snap-1") == ""
    assert account_of("arn:aws:s3:::my-bucket") == ""

    pb_arn = f"arn:aws:iam::{ACCT1}:policy/MyBoundary"
    s1 = parse_snapshot(
        snapshot_dict(
            account_dict(
                ACCT1,
                "a1",
                principals=[
                    user_dict(
                        "alice",
                        ACCT1,
                        boundary=policy_doc(stmt("Allow", "*", "*")),
                        boundary_arn=pb_arn,
                    )
                ],
                stores=[
                    dynamo_dict("tbl-default-pitr", pitr=True, pitr_days=None),
                    dynamo_dict("tbl-35", pitr=True, pitr_days=35),
                    ebs_dict(
                        "vol-1",
                        snapshots=[
                            {
                                "arn": "arn:aws:ec2:us-east-1::snapshot/snap-1",
                                "created_at": "2026-12-20T00:00:00Z",
                            }
                        ],
                    ),
                ],
            ),
            regions=["us-east-1", "eu-west-1"],
        )
    )
    s2 = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT2, "a2"),
            regions=["eu-west-1", "us-west-2"],
        )
    )
    assert s1.accounts[0].principals[0].boundary_arn == pb_arn
    d_default, d_35, ebs_s = s1.accounts[0].stores
    assert isinstance(d_default, DynamoStore) and d_default.pitr_days == 1
    assert isinstance(d_35, DynamoStore) and d_35.pitr_days == 35
    assert isinstance(ebs_s, EbsStore) and ebs_s.snapshots[0].arn == "arn:aws:ec2:us-east-1::snapshot/snap-1"
    merged = merge_snapshots([s1, s2])
    assert merged.regions == ["us-east-1", "eu-west-1", "us-west-2"]

    with pytest.raises(SnapshotError, match="pitr_days"):
        parse_snapshot(
            snapshot_dict(
                account_dict(ACCT1, stores=[dynamo_dict("bad", pitr=True, pitr_days=-1)])
            )
        )


def test_ebs_snapshot_arn_with_account_id_is_canonicalised() -> None:
    vol = ebs_dict(
        "vol-1",
        snapshots=[
            {
                "arn": f"arn:aws:ec2:us-east-1:{ACCT1}:snapshot/snap-1",
                "created_at": "2026-12-27T00:00:00Z",
            }
        ],
    )
    snap = parse_snapshot(
        snapshot_dict(account_dict(ACCT1, principals=[user_dict("u", ACCT1)], stores=[vol]))
    )
    assert snap.accounts[0].stores[0].snapshots[0].arn == "arn:aws:ec2:us-east-1::snapshot/snap-1"


def test_merge_snapshots_clears_pending_lock_date_and_warns_when_over_24h() -> None:
    from lastcopy.engine import analyze

    db = rds_dict("db1")
    v = vault_dict(
        "pending-v",
        locked=True,
        lock_date="2026-12-22T00:00:00Z",
        recovery_points=[
            rp_dict(
                "rp1",
                db["arn"],
                created_at="2026-12-19T00:00:00Z",
                delete_at="2027-06-01T00:00:00Z",
            )
        ],
    )
    s1 = parse_snapshot(
        snapshot_dict(
            account_dict(
                ACCT1,
                principals=[user_dict("adm", ACCT1, policies=[inline_policy("a", stmt("Allow", "*", "*"))])],
                vaults=[v],
                stores=[db],
            ),
            collected_at="2026-12-20T00:00:00Z",
        )
    )
    s2 = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT2, "other"),
            collected_at="2026-12-25T00:00:00Z",
        )
    )
    merged = merge_snapshots([s1, s2])
    assert merged.accounts[0].vaults[0].lock_date is None
    assert s1.accounts[0].vaults[0].lock_date is not None
    assert len(merged.warnings) == 1
    assert "apart" in merged.warnings[0].lower()

    res = analyze(merged)
    assert res.stores[0].verdict == "erasable"


def test_s3_store_region_parsed_and_empty_rejected() -> None:
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(
                ACCT1,
                principals=[user_dict("u", ACCT1)],
                stores=[s3_dict("b1", region="eu-west-1"), s3_dict("b2", region=None)],
            )
        )
    )
    assert snap.accounts[0].stores[0].region == "eu-west-1"
    assert snap.accounts[0].stores[1].region is None

    with pytest.raises(SnapshotError, match="region"):
        parse_snapshot(
            snapshot_dict(
                account_dict(
                    ACCT1,
                    principals=[user_dict("u", ACCT1)],
                    stores=[s3_dict("bad", region="")],
                )
            )
        )
