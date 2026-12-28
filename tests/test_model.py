"""Tests for snapshot parsing, validation, defaults, and merging."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from lastcopy.model import (
    DynamoStore,
    EbsStore,
    RdsStore,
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
    key_dict,
    rds_dict,
    rp_dict,
    s3_dict,
    snapshot_dict,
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
                "stores": [
                    {"type": "s3", "arn": "arn:aws:s3:::bkt"},
                    {"type": "rds", "arn": "arn:aws:rds:us-east-1:111111111111:db:db1"},
                    {"type": "dynamodb", "arn": "arn:aws:dynamodb:us-east-1:111111111111:table/t1"},
                    {"type": "ebs", "arn": "arn:aws:ec2:us-east-1:111111111111:volume/vol-1"},
                ],
                "vaults": [{"arn": "arn:aws:backup:us-east-1:111111111111:backup-vault:v1"}],
            }
        ],
    }
    snap = parse_snapshot(raw)
    s3, rds, ddb, ebs = snap.accounts[0].stores
    assert isinstance(s3, S3Store)
    assert s3.versioning == "Off"
    assert s3.mfa_delete is False
    assert s3.object_lock is None
    assert isinstance(rds, RdsStore)
    assert rds.deletion_protection is False
    assert rds.automated_backup_days == 0
    assert isinstance(ddb, DynamoStore)
    assert ddb.deletion_protection is False
    assert ddb.pitr is False
    assert isinstance(ebs, EbsStore)
    assert ebs.snapshots == []
    assert snap.accounts[0].vaults[0].locked is False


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
            collected_at="2026-12-27T00:00:00Z",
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
