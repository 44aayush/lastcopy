"""Tests for the read-only AWS collector (moto + botocore Stubber)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import stat
import types
import urllib.parse

import pytest

boto3 = pytest.importorskip("boto3")
pytest.importorskip("moto")

from botocore.exceptions import ClientError  # noqa: E402
from botocore.stub import Stubber  # noqa: E402
from moto import mock_aws  # noqa: E402

from lastcopy.collect import (  # noqa: E402
    CollectionError,
    POLICY,
    _collect_org_administrators,
    collect,
    run,
)
from lastcopy.engine import analyze  # noqa: E402
from lastcopy.model import EbsStore, S3Replica, S3Store, parse_snapshot  # noqa: E402
from lastcopy.org import IDENTITY_CENTER, STACKSETS  # noqa: E402
from tests.aws_calls import (  # noqa: E402
    assert_calls_readonly_and_in_policy,
    attach_call_recorder,
    policy_actions,
)

def test_policy_structure() -> None:
    assert POLICY["Version"] == "2012-10-17"
    actions = policy_actions()
    assert "sts:GetCallerIdentity" in actions
    assert "iam:GetAccountAuthorizationDetails" in actions
    assert "s3:ListAllMyBuckets" in actions
    assert "s3:GetEncryptionConfiguration" in actions
    assert "s3:GetBucketObjectLockConfiguration" in actions
    assert "s3:GetReplicationConfiguration" in actions


@mock_aws
def test_collect_full_moto_estate_and_analyze() -> None:
    region = "us-east-1"
    setup = boto3.Session(region_name=region)

    iam = setup.client("iam")
    # Group + user with access key & login profile; group grants destructive access
    iam.create_group(GroupName="ops-group")
    iam.put_group_policy(
        GroupName="ops-group",
        PolicyName="ops-destroy",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "s3:*",
                            "rds:DeleteDBInstance",
                            "rds:DeleteDBSnapshot",
                            "dynamodb:*",
                            "ec2:DeleteVolume",
                            "ec2:DeleteSnapshot",
                            "backup:DeleteRecoveryPoint",
                        ],
                        "Resource": "*",
                    }
                ],
            }
        ),
    )
    iam.create_user(UserName="alice")
    iam.add_user_to_group(GroupName="ops-group", UserName="alice")
    iam.create_access_key(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="TempPassword123!")

    iam.create_user(UserName="reader")
    iam.put_user_policy(
        UserName="reader",
        PolicyName="ro",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["s3:Get*", "rds:Describe*", "dynamodb:Get*", "ec2:Describe*"],
                        "Resource": "*",
                    }
                ],
            }
        ),
    )

    acct_id = setup.client("sts").get_caller_identity()["Account"]
    iam.create_role(
        RoleName="ops-role",
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": f"arn:aws:iam::{acct_id}:root"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
    )
    # Service-linked role must be skipped by the collector
    iam.create_role(
        RoleName="AWSServiceRoleForS3",
        Path="/aws-service-role/s3.amazonaws.com/",
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "s3.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
    )

    # KMS key + alias
    kms = setup.client("kms")
    key_meta = kms.create_key(Description="data key")["KeyMetadata"]
    key_arn = key_meta["Arn"]
    kms.create_alias(AliasName="alias/data-key", TargetKeyId=key_meta["KeyId"])

    # S3 versioned bucket (encrypted via KMS alias) + immutable compliance-locked bucket
    s3 = setup.client("s3")
    s3.create_bucket(Bucket="versioned-bkt")
    s3.put_bucket_versioning(
        Bucket="versioned-bkt",
        VersioningConfiguration={"Status": "Enabled"},
    )
    s3.put_bucket_encryption(
        Bucket="versioned-bkt",
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": "alias/data-key",
                    }
                }
            ]
        },
    )

    s3.create_bucket(Bucket="locked-bkt", ObjectLockEnabledForBucket=True)
    s3.put_bucket_versioning(
        Bucket="locked-bkt",
        VersioningConfiguration={"Status": "Enabled"},
    )
    s3.put_object_lock_configuration(
        Bucket="locked-bkt",
        ObjectLockConfiguration={
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 30}},
        },
    )

    # RDS instance + manual snapshot
    rds = setup.client("rds")
    rds.create_db_instance(
        DBInstanceIdentifier="app-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        BackupRetentionPeriod=0,
        DeletionProtection=False,
    )
    rds.create_db_snapshot(DBSnapshotIdentifier="app-db-snap", DBInstanceIdentifier="app-db")

    # DynamoDB table + PITR
    ddb = setup.client("dynamodb")
    ddb.create_table(
        TableName="orders",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ddb.update_continuous_backups(
        TableName="orders",
        PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
    )

    # EBS volume + snapshot + AWS Backup-managed snapshot (must be skipped)
    ec2 = setup.client("ec2")
    vol_id = ec2.create_volume(AvailabilityZone="us-east-1a", Size=10)["VolumeId"]
    ec2.create_snapshot(VolumeId=vol_id, Description="manual snap")
    ec2.create_snapshot(
        VolumeId=vol_id,
        Description="backup managed snap",
        TagSpecifications=[
            {
                "ResourceType": "snapshot",
                "Tags": [{"Key": "aws:backup:source-resource", "Value": f"arn:aws:ec2:us-east-1:{acct_id}:volume/{vol_id}"}],
            }
        ],
    )

    # AWS Backup vault
    backup = setup.client("backup")
    backup.create_backup_vault(BackupVaultName="main-vault")

    collect_session = boto3.Session(region_name=region)
    calls = attach_call_recorder(collect_session)
    fixed_now = datetime(2026, 12, 28, 0, 0, 0, tzinfo=timezone.utc)

    raw = collect(collect_session, [region], now=fixed_now)
    assert_calls_readonly_and_in_policy(calls)

    snap = parse_snapshot(raw)
    acct = snap.accounts[0]

    assert acct.org_member is False
    assert acct.scps is None
    assert all(":role/aws-service-role/" not in p.arn for p in acct.principals)

    alice = next(p for p in acct.principals if p.name == "alice")
    assert alice.access_keys == 1
    assert alice.console_password is True
    assert alice.mfa is False
    assert alice.groups == [f"arn:aws:iam::{acct_id}:group/ops-group"]
    assert any(pol.name.startswith("ops-group/") for pol in alice.policies)

    reader = next(p for p in acct.principals if p.name == "reader")
    assert reader.access_keys == 0
    assert reader.console_password is False
    assert reader.groups == []

    ver_bkt = next(s for s in acct.stores if isinstance(s, S3Store) and s.name == "versioned-bkt")
    assert ver_bkt.kms_key_arn == key_arn
    assert ver_bkt.region == region

    ebs_store = next(s for s in acct.stores if isinstance(s, EbsStore) and s.name == vol_id)
    assert len(ebs_store.snapshots) == 1  # aws:backup:source-resource snapshot skipped
    assert ebs_store.snapshots[0].arn.startswith(f"arn:aws:ec2:{region}::snapshot/")
    assert raw["regions"] == [region]

    assert any(v.name == "main-vault" for v in acct.vaults)

    analysis = analyze(snap)
    verdicts = {sr.store.name: sr for sr in analysis.stores}
    assert verdicts["versioned-bkt"].verdict == "erasable"
    assert verdicts["versioned-bkt"].no_backup is False
    assert verdicts["locked-bkt"].verdict == "conditional"
    assert verdicts["app-db"].verdict == "erasable"
    assert verdicts["orders"].verdict == "erasable"
    assert verdicts[vol_id].verdict == "erasable"


class _StubSession:
    """Session wrapper attaching botocore Stubbers per (service, region) client."""

    def __init__(self, real_session: boto3.Session) -> None:
        self._real = real_session
        self.region_name = real_session.region_name
        self._clients: dict[tuple[str, str], object] = {}
        self.stubbers: dict[tuple[str, str], Stubber] = {}
        self.calls: list[tuple[str, str]] = []

    def client(self, service: str, region_name: str | None = None, config=None):
        reg = region_name or self.region_name or "us-east-1"
        key = (service, reg)
        if key not in self._clients:
            c = self._real.client(service, region_name=reg, config=config)
            # Not "before-call": Stubber answers that event from a more specific
            # handler, which ends the emit before a generic handler runs.
            c.meta.events.register(
                "before-parameter-build",
                lambda model, **kwargs: self.calls.append(
                    (model.service_model.service_name, model.name)
                ),
            )
            stub = Stubber(c)
            stub.activate()
            self._clients[key] = c
            self.stubbers[key] = stub
        return self._clients[key]


def _setup_minimal_iam(stub_session: _StubSession, region: str = "us-east-1", acct: str = "111111111111") -> None:
    sts = stub_session.client("sts", region)
    stub_session.stubbers[("sts", region)].add_response(
        "get_caller_identity",
        {"UserId": "AIDATEST1234567890", "Account": acct, "Arn": f"arn:aws:iam::{acct}:user/alice"},
    )
    iam = stub_session.client("iam", region)
    iam_stub = stub_session.stubbers[("iam", region)]
    iam_stub.add_response(
        "get_account_authorization_details",
        {
            "UserDetailList": [
                {
                    "Path": "/",
                    "UserName": "alice",
                    "UserId": "AIDATEST1234567890",
                    "Arn": f"arn:aws:iam::{acct}:user/alice",
                    "CreateDate": datetime(2026, 1, 1, tzinfo=timezone.utc),
                    "GroupList": [],
                    "AttachedManagedPolicies": [],
                    "UserPolicyList": [],
                }
            ],
            "GroupDetailList": [],
            "RoleDetailList": [],
            "Policies": [],
            "IsTruncated": False,
        },
    )
    iam_stub.add_response("list_access_keys", {"AccessKeyMetadata": [], "IsTruncated": False}, {"UserName": "alice"})
    iam_stub.add_response("list_mfa_devices", {"MFADevices": [], "IsTruncated": False}, {"UserName": "alice"})
    iam_stub.add_client_error("get_login_profile", service_error_code="NoSuchEntity", http_status_code=404)
    _ = (sts, iam)


def test_stubbed_org_scps_locks_pagination_kms_and_fallbacks() -> None:
    real = boto3.Session(region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test")
    ss = _StubSession(real)
    acct = "111111111111"
    now = datetime(2026, 12, 28, 0, 0, 0, tzinfo=timezone.utc)

    # STS
    ss.client("sts", "us-east-1")
    ss.stubbers[("sts", "us-east-1")].add_response(
        "get_caller_identity",
        {"UserId": "AIDATEST1234567890", "Account": acct, "Arn": f"arn:aws:iam::{acct}:user/alice"},
    )

    # IAM with pagination, URL-encoded policy docs, managed policy default version, and fallback errors
    ss.client("iam", "us-east-1")
    iam_s = ss.stubbers[("iam", "us-east-1")]
    encoded_doc = urllib.parse.quote(
        json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})
    )
    iam_s.add_response(
        "get_account_authorization_details",
        {
            "UserDetailList": [
                {
                    "Path": "/",
                    "UserName": "alice",
                    "UserId": "AIDATEST1234567890",
                    "Arn": f"arn:aws:iam::{acct}:user/alice",
                    "CreateDate": now,
                    "GroupList": [],
                    "AttachedManagedPolicies": [
                        {"PolicyName": "CustPol", "PolicyArn": f"arn:aws:iam::{acct}:policy/CustPol"}
                    ],
                    "UserPolicyList": [
                        {"PolicyName": "inline-enc", "PolicyDocument": encoded_doc}
                    ],
                }
            ],
            "GroupDetailList": [],
            "RoleDetailList": [],
            "Policies": [],
            "IsTruncated": True,
            "Marker": "page2",
        },
    )
    iam_s.add_response(
        "get_account_authorization_details",
        {
            "UserDetailList": [],
            "GroupDetailList": [],
            "RoleDetailList": [
                {
                    "Path": "/aws-service-role/s3.amazonaws.com/",
                    "RoleName": "AWSServiceRoleForS3",
                    "RoleId": "AROATEST1234567890",
                    "Arn": f"arn:aws:iam::{acct}:role/aws-service-role/s3.amazonaws.com/AWSServiceRoleForS3",
                    "CreateDate": now,
                    "AssumeRolePolicyDocument": encoded_doc,
                    "RolePolicyList": [],
                    "AttachedManagedPolicies": [],
                }
            ],
            "Policies": [
                {
                    "PolicyName": "CustPol",
                    "PolicyId": "ANPATEST1234567890",
                    "Arn": f"arn:aws:iam::{acct}:policy/CustPol",
                    "DefaultVersionId": "v2",
                    "PolicyVersionList": [
                        {
                            "Document": urllib.parse.quote(json.dumps({"Version": "2012-10-17", "Statement": []})),
                            "VersionId": "v1",
                            "IsDefaultVersion": False,
                        },
                        {
                            "Document": encoded_doc,
                            "VersionId": "v2",
                            "IsDefaultVersion": True,
                        },
                    ],
                }
            ],
            "IsTruncated": False,
        },
    )
    # AccessDenied fallbacks on alice's keys, MFA, login profile
    iam_s.add_client_error("list_access_keys", service_error_code="AccessDenied", http_status_code=403)
    iam_s.add_client_error("list_mfa_devices", service_error_code="AccessDenied", http_status_code=403)
    iam_s.add_client_error("get_login_profile", service_error_code="AccessDenied", http_status_code=403)

    # Organizations: member account with root -> OU -> account SCP walk
    ss.client("organizations", "us-east-1")
    org_s = ss.stubbers[("organizations", "us-east-1")]
    org_s.add_response(
        "describe_organization",
        {"Organization": {"Id": "o-exampleorgid", "MasterAccountId": "999999999999"}},
    )
    org_s.add_response(
        "list_parents",
        {"Parents": [{"Id": "ou-abcd-12345678", "Type": "ORGANIZATIONAL_UNIT"}]},
        {"ChildId": acct},
    )
    org_s.add_response(
        "list_parents",
        {"Parents": [{"Id": "r-examplerootid111", "Type": "ROOT"}]},
        {"ChildId": "ou-abcd-12345678"},
    )
    scp_root = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    scp_ou = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    scp_acct = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    org_s.add_response(
        "list_policies_for_target",
        {"Policies": [{"Id": "p-examplerootid111", "Name": "RootFull"}]},
        {"TargetId": "r-examplerootid111", "Filter": "SERVICE_CONTROL_POLICY"},
    )
    org_s.add_response(
        "describe_policy",
        {"Policy": {"PolicySummary": {"Id": "p-examplerootid111", "Name": "RootFull"}, "Content": scp_root}},
        {"PolicyId": "p-examplerootid111"},
    )
    org_s.add_response(
        "list_policies_for_target",
        {"Policies": [{"Id": "p-exampleouid11111", "Name": "OuPol"}]},
        {"TargetId": "ou-abcd-12345678", "Filter": "SERVICE_CONTROL_POLICY"},
    )
    org_s.add_response(
        "describe_policy",
        {"Policy": {"PolicySummary": {"Id": "p-exampleouid11111", "Name": "OuPol"}, "Content": scp_ou}},
        {"PolicyId": "p-exampleouid11111"},
    )
    org_s.add_response(
        "list_policies_for_target",
        {"Policies": [{"Id": "p-exampleacctid111", "Name": "AcctPol"}]},
        {"TargetId": acct, "Filter": "SERVICE_CONTROL_POLICY"},
    )
    org_s.add_response(
        "describe_policy",
        {"Policy": {"PolicySummary": {"Id": "p-exampleacctid111", "Name": "AcctPol"}, "Content": scp_acct}},
        {"PolicyId": "p-exampleacctid111"},
    )

    # KMS: 1 pending deletion (skipped with warning) + 1 active with AccessDenied GetKeyPolicy + 1 alias resolution
    ss.client("kms", "us-east-1")
    kms_s = ss.stubbers[("kms", "us-east-1")]
    k_del_id = "11111111-1111-1111-1111-111111111111"
    k_ok_id = "22222222-2222-2222-2222-222222222222"
    k_del_arn = f"arn:aws:kms:us-east-1:{acct}:key/{k_del_id}"
    k_ok_arn = f"arn:aws:kms:us-east-1:{acct}:key/{k_ok_id}"
    kms_s.add_response(
        "list_keys",
        {
            "Keys": [
                {"KeyId": k_del_id, "KeyArn": k_del_arn},
                {"KeyId": k_ok_id, "KeyArn": k_ok_arn},
            ],
            "Truncated": False,
        },
    )
    kms_s.add_response(
        "describe_key",
        {"KeyMetadata": {"KeyId": k_del_id, "Arn": k_del_arn, "KeyState": "PendingDeletion", "KeyManager": "CUSTOMER", "Origin": "AWS_KMS"}},
    )
    kms_s.add_response(
        "describe_key",
        {"KeyMetadata": {"KeyId": k_ok_id, "Arn": k_ok_arn, "KeyState": "Enabled", "KeyManager": "CUSTOMER", "Origin": "EXTERNAL"}},
    )
    kms_s.add_client_error("get_key_policy", service_error_code="AccessDeniedException", http_status_code=403)
    # Alias resolution call from S3 encryption below
    kms_s.add_response(
        "describe_key",
        {"KeyMetadata": {"KeyId": k_ok_id, "Arn": k_ok_arn}},
        {"KeyId": "alias/my-key"},
    )

    # S3: bucket in eu-west-1, object lock enabled without default rule, replication (1 enabled, 1 disabled)
    ss.client("s3", "us-east-1")
    s3_global = ss.stubbers[("s3", "us-east-1")]
    s3_global.add_response("list_buckets", {"Buckets": [{"Name": "eu-bkt"}, {"Name": "yr-bkt"}]})
    s3_global.add_response("get_bucket_location", {"LocationConstraint": "EU"}, {"Bucket": "eu-bkt"})
    s3_global.add_response("get_bucket_location", {"LocationConstraint": ""}, {"Bucket": "yr-bkt"})

    ss.client("s3", "eu-west-1")
    s3_eu = ss.stubbers[("s3", "eu-west-1")]
    s3_eu.add_response("get_bucket_versioning", {"Status": "Enabled", "MFADelete": "Enabled"}, {"Bucket": "eu-bkt"})
    s3_eu.add_response(
        "get_object_lock_configuration",
        {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}},  # no Rule
        {"Bucket": "eu-bkt"},
    )
    s3_eu.add_client_error("get_bucket_encryption", service_error_code="ServerSideEncryptionConfigurationNotFoundError", http_status_code=404)
    s3_eu.add_client_error("get_bucket_policy", service_error_code="NoSuchBucketPolicy", http_status_code=404)
    s3_eu.add_response(
        "get_bucket_replication",
        {
            "ReplicationConfiguration": {
                "Role": f"arn:aws:iam::{acct}:role/rep",
                "Rules": [
                    {"Status": "Enabled", "Priority": 1, "Filter": {"Prefix": ""}, "Destination": {"Bucket": "arn:aws:s3:::dr-bkt"}},
                    {"Status": "Disabled", "Priority": 2, "Filter": {"Prefix": ""}, "Destination": {"Bucket": "arn:aws:s3:::disabled-bkt"}},
                ],
            }
        },
        {"Bucket": "eu-bkt"},
    )

    # yr-bkt in us-east-1: Object lock Years=2 -> 730 days, encryption via alias -> resolved to key-active ARN
    s3_global.add_response("get_bucket_versioning", {"Status": "Enabled"}, {"Bucket": "yr-bkt"})
    s3_global.add_response(
        "get_object_lock_configuration",
        {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Years": 2}}}},
        {"Bucket": "yr-bkt"},
    )
    s3_global.add_response(
        "get_bucket_encryption",
        {"ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": "alias/my-key"}}]}},
        {"Bucket": "yr-bkt"},
    )
    s3_global.add_client_error("get_bucket_policy", service_error_code="NoSuchBucketPolicy", http_status_code=404)
    s3_global.add_client_error("get_bucket_replication", service_error_code="ReplicationConfigurationNotFoundError", http_status_code=404)

    # RDS: 2 Aurora cluster members (1 warning total) + 1 standalone instance with automated backup ARN
    ss.client("rds", "us-east-1")
    rds_s = ss.stubbers[("rds", "us-east-1")]
    rds_s.add_response(
        "describe_db_instances",
        {
            "DBInstances": [
                {"DBInstanceIdentifier": "aur-1", "DBInstanceArn": f"arn:aws:rds:us-east-1:{acct}:db:aur-1", "Engine": "aurora-postgresql", "DBClusterIdentifier": "aur-cluster"},
                {"DBInstanceIdentifier": "aur-2", "DBInstanceArn": f"arn:aws:rds:us-east-1:{acct}:db:aur-2", "Engine": "aurora-postgresql", "DBClusterIdentifier": "aur-cluster"},
                {
                    "DBInstanceIdentifier": "pg-main",
                    "DBInstanceArn": f"arn:aws:rds:us-east-1:{acct}:db:pg-main",
                    "Engine": "postgres",
                    "DeletionProtection": True,
                    "BackupRetentionPeriod": 7,
                },
            ]
        },
    )
    rds_s.add_response(
        "describe_db_instance_automated_backups",
        {
            "DBInstanceAutomatedBackups": [
                {
                    "DBInstanceIdentifier": "pg-main",
                    "DBInstanceArn": f"arn:aws:rds:us-east-1:{acct}:db:pg-main",
                    "DBInstanceAutomatedBackupsArn": f"arn:aws:rds:us-east-1:{acct}:auto-backup:ab-1",
                }
            ]
        },
    )
    rds_s.add_response("describe_db_snapshots", {"DBSnapshots": []}, {"SnapshotType": "manual"})

    # DynamoDB: table with PolicyNotFoundException (no warning)
    ss.client("dynamodb", "us-east-1")
    ddb_s = ss.stubbers[("dynamodb", "us-east-1")]
    ddb_s.add_response("list_tables", {"TableNames": []})

    # EC2: 1 volume, 4 snapshots with compliance, compliance-cooloff, governance, expired locks
    ss.client("ec2", "us-east-1")
    ec2_s = ss.stubbers[("ec2", "us-east-1")]
    ec2_s.add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-1", "Encrypted": False}]})
    ec2_s.add_response(
        "describe_snapshots",
        {
            "Snapshots": [
                {"SnapshotId": f"snap-{i}", "VolumeId": "vol-1", "State": "completed", "StartTime": now - timedelta(days=i), "Encrypted": False, "Tags": []}
                for i in range(1, 5)
            ]
        },
        {"OwnerIds": ["self"]},
    )
    ec2_s.add_response(
        "describe_locked_snapshots",
        {
            "Snapshots": [
                {"SnapshotId": "snap-1", "LockState": "compliance", "LockExpiresOn": now + timedelta(days=30)},
                {"SnapshotId": "snap-2", "LockState": "compliance-cooloff", "LockExpiresOn": now + timedelta(days=30)},
                {"SnapshotId": "snap-3", "LockState": "governance", "LockExpiresOn": now + timedelta(days=30)},
                {"SnapshotId": "snap-4", "LockState": "expired"},
            ]
        },
    )

    # Backup: locked vault, ResourceNotFoundException on policy (no warning), 7 recovery points (6 COMPLETED + 1 FAILED) -> newest 5 kept
    ss.client("backup", "us-east-1")
    bkp_s = ss.stubbers[("backup", "us-east-1")]
    v_arn = f"arn:aws:backup:us-east-1:{acct}:backup-vault:v1"
    bkp_s.add_response(
        "list_backup_vaults",
        {
            "BackupVaultList": [
                {
                    "BackupVaultName": "v1",
                    "BackupVaultArn": v_arn,
                    "Locked": True,
                    "LockDate": now - timedelta(days=10),
                    "MinRetentionDays": 30,
                }
            ]
        },
    )
    bkp_s.add_client_error("get_backup_vault_access_policy", service_error_code="ResourceNotFoundException", http_status_code=404)
    rps = [
        {
            "RecoveryPointArn": f"arn:aws:backup:us-east-1:{acct}:recovery-point:rp-{i}",
            "ResourceArn": f"arn:aws:ec2:us-east-1:{acct}:volume/vol-1",
            "CreationDate": now - timedelta(days=i),
            "Status": "COMPLETED",
            "CalculatedLifecycle": {"DeleteAt": now + timedelta(days=40 - i)},
        }
        for i in range(6)
    ]
    rps.append(
        {
            "RecoveryPointArn": f"arn:aws:backup:us-east-1:{acct}:recovery-point:rp-failed",
            "ResourceArn": f"arn:aws:ec2:us-east-1:{acct}:volume/vol-1",
            "CreationDate": now,
            "Status": "FAILED",
        }
    )
    bkp_s.add_response("list_recovery_points_by_backup_vault", {"RecoveryPoints": rps}, {"BackupVaultName": "v1"})

    raw = collect(ss, ["us-east-1"], now=now)
    assert_calls_readonly_and_in_policy(ss.calls)

    snap = parse_snapshot(raw)
    a = snap.accounts[0]

    # Organizations SCP levels: root -> OU -> account
    assert a.org_member is True
    assert a.management_account_id == "999999999999"
    assert a.scps is not None
    assert len(a.scps) == 3

    # IAM fallbacks + default version v2
    alice = a.principals[0]
    assert alice.access_keys == 1
    assert alice.mfa is None
    assert alice.console_password is True
    cust_pol = next(p for p in alice.policies if p.name == "CustPol")
    assert len(cust_pol.document["Statement"]) == 1

    # KMS pending deletion skipped with warning; AccessDenied key policy -> unreadable-resource doc
    assert len(a.keys) == 1
    assert a.keys[0].arn == k_ok_arn
    assert a.keys[0].policy is not None
    assert a.keys[0].policy["Statement"][0]["Condition"] == {"Null": {"lastcopy:unreadable": "true"}}
    assert any(k_del_id in w and "pending deletion" in w.lower() for w in snap.warnings)
    assert all(":role/aws-service-role/" not in p.arn for p in a.principals)

    # S3 details
    eu_bkt = next(s for s in a.stores if isinstance(s, S3Store) and s.name == "eu-bkt")
    assert eu_bkt.region == "eu-west-1"
    assert eu_bkt.mfa_delete is True
    assert eu_bkt.object_lock is None
    assert eu_bkt.replicates_to == [S3Replica(arn="arn:aws:s3:::dr-bkt", complete=False)]
    assert any("eu-bkt" in w and "default retention" in w.lower() for w in snap.warnings)

    yr_bkt = next(s for s in a.stores if isinstance(s, S3Store) and s.name == "yr-bkt")
    assert yr_bkt.object_lock is not None
    assert yr_bkt.object_lock.mode == "GOVERNANCE"
    assert yr_bkt.object_lock.days == 730
    assert yr_bkt.kms_key_arn == k_ok_arn

    # RDS Aurora skipped with one warning + automated backup ARN captured
    rds_stores = [s for s in a.stores if s.type == "rds"]
    assert len(rds_stores) == 1
    assert rds_stores[0].automated_backup_arn == f"arn:aws:rds:us-east-1:{acct}:auto-backup:ab-1"
    aurora_warnings = [w for w in snap.warnings if "Aurora" in w or "cluster" in w.lower()]
    assert len(aurora_warnings) == 1

    # EC2 snapshot locks
    ebs = next(s for s in a.stores if isinstance(s, EbsStore))
    locks_by_id = {s.arn.rsplit("/", 1)[-1]: s.lock for s in ebs.snapshots}
    assert locks_by_id["snap-1"].mode == "compliance"
    assert locks_by_id["snap-2"].mode == "governance"
    assert locks_by_id["snap-3"].mode == "governance"
    assert locks_by_id["snap-4"] is None

    # Backup recovery points: COMPLETED only, newest 5, CalculatedLifecycle.DeleteAt
    vault = a.vaults[0]
    assert vault.locked is True
    assert len(vault.recovery_points) == 5
    rp_ids = {rp.arn.rsplit(":", 1)[-1] for rp in vault.recovery_points}
    assert rp_ids == {"rp-0", "rp-1", "rp-2", "rp-3", "rp-4"}
    assert vault.recovery_points[0].delete_at is not None


def test_organizations_denied_sets_null_and_warns() -> None:
    real = boto3.Session(region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test")
    ss = _StubSession(real)
    _setup_minimal_iam(ss)

    ss.client("organizations", "us-east-1")
    ss.stubbers[("organizations", "us-east-1")].add_client_error(
        "describe_organization", service_error_code="AccessDeniedException", http_status_code=403
    )
    ss.client("kms", "us-east-1")
    ss.stubbers[("kms", "us-east-1")].add_response("list_keys", {"Keys": []})
    ss.client("s3", "us-east-1")
    ss.stubbers[("s3", "us-east-1")].add_response("list_buckets", {"Buckets": []})
    ss.client("rds", "us-east-1")
    ss.stubbers[("rds", "us-east-1")].add_response("describe_db_instances", {"DBInstances": []})
    ss.client("dynamodb", "us-east-1")
    ss.stubbers[("dynamodb", "us-east-1")].add_response("list_tables", {"TableNames": []})
    ss.client("ec2", "us-east-1")
    ss.stubbers[("ec2", "us-east-1")].add_response("describe_volumes", {"Volumes": []})
    ss.client("backup", "us-east-1")
    ss.stubbers[("backup", "us-east-1")].add_response("list_backup_vaults", {"BackupVaultList": []})

    raw = collect(ss, ["us-east-1"])
    assert_calls_readonly_and_in_policy(ss.calls)
    acct = raw["accounts"][0]
    assert acct["org_member"] is None
    assert acct["scps"] is None
    assert any("over-report" in w for w in raw["warnings"])


def test_fatal_calls_abort_with_clear_error() -> None:
    real = boto3.Session(region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test")

    # Failure of sts:GetCallerIdentity
    ss1 = _StubSession(real)
    ss1.client("sts", "us-east-1")
    ss1.stubbers[("sts", "us-east-1")].add_client_error(
        "get_caller_identity", service_error_code="AccessDenied", http_status_code=403
    )
    with pytest.raises(CollectionError, match="GetCallerIdentity"):
        collect(ss1, ["us-east-1"])

    # Failure of iam:GetAccountAuthorizationDetails
    ss2 = _StubSession(real)
    ss2.client("sts", "us-east-1")
    ss2.stubbers[("sts", "us-east-1")].add_response(
        "get_caller_identity",
        {"UserId": "AIDATEST1234567890", "Account": "111111111111", "Arn": "arn:aws:iam::111111111111:user/a"},
    )
    ss2.client("iam", "us-east-1")
    ss2.stubbers[("iam", "us-east-1")].add_client_error(
        "get_account_authorization_details", service_error_code="AccessDenied", http_status_code=403
    )
    with pytest.raises(CollectionError, match="GetAccountAuthorizationDetails"):
        collect(ss2, ["us-east-1"])


@mock_aws
def test_run_writes_0600_and_reports_to_stderr(tmp_path: Path, capsys, monkeypatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")

    out_file = tmp_path / "out.snapshot.json"
    args = types.SimpleNamespace(profile=None, region=None, output=str(out_file))
    rc = run(args)
    assert rc == 0
    assert out_file.exists()
    if os.name != "nt":
        assert stat.S_IMODE(out_file.stat().st_mode) == 0o600
    snap = parse_snapshot(json.loads(out_file.read_text(encoding="utf-8")))
    assert len(snap.accounts) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Collected account" in captured.err

    # Missing region without default fails cleanly with exit code 2
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    monkeypatch.delenv("AWS_REGION", raising=False)
    bad_args = types.SimpleNamespace(profile=None, region=None, output=str(tmp_path / "bad.json"))
    assert run(bad_args) == 2
    assert not (tmp_path / "bad.json").exists()


def test_stubbed_dynamodb_and_no_org_account() -> None:
    real = boto3.Session(region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test")
    ss = _StubSession(real)
    acct = "111111111111"
    now = datetime(2026, 12, 28, 0, 0, 0, tzinfo=timezone.utc)
    _setup_minimal_iam(ss, acct=acct)

    # Not in an organization -> org_member False, scps None, no over-report warning
    ss.client("organizations", "us-east-1")
    ss.stubbers[("organizations", "us-east-1")].add_client_error(
        "describe_organization",
        service_error_code="AWSOrganizationsNotInUseException",
        http_status_code=400,
    )

    k_id = "44444444-4444-4444-4444-444444444444"
    k_arn = f"arn:aws:kms:us-east-1:{acct}:key/{k_id}"
    ss.client("kms", "us-east-1")
    kms_s = ss.stubbers[("kms", "us-east-1")]
    kms_s.add_response("list_keys", {"Keys": [{"KeyId": k_id, "KeyArn": k_arn}]})
    kms_s.add_response(
        "describe_key",
        {"KeyMetadata": {"KeyId": k_id, "Arn": k_arn, "KeyState": "Enabled", "KeyManager": "CUSTOMER", "Origin": "AWS_KMS"}},
    )
    kms_s.add_response(
        "get_key_policy",
        {"Policy": json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{acct}:root"}, "Action": "kms:*", "Resource": "*"}]})},
    )
    ss.client("s3", "us-east-1")
    ss.stubbers[("s3", "us-east-1")].add_response("list_buckets", {"Buckets": []})
    ss.client("rds", "us-east-1")
    ss.stubbers[("rds", "us-east-1")].add_response("describe_db_instances", {"DBInstances": []})

    # DynamoDB with pagination across list_tables, backup filtering, and PolicyNotFoundException vs policy
    ss.client("dynamodb", "us-east-1")
    ddb_s = ss.stubbers[("dynamodb", "us-east-1")]
    ddb_s.add_response("list_tables", {"TableNames": ["tb1"], "LastEvaluatedTableName": "tb1"})
    ddb_s.add_response("list_tables", {"TableNames": ["tb2"]})

    ddb_s.add_response(
        "describe_table",
        {
            "Table": {
                "TableName": "tb1",
                "TableArn": f"arn:aws:dynamodb:us-east-1:{acct}:table/tb1",
                "DeletionProtectionEnabled": True,
                "SSEDescription": {"Status": "ENABLED", "KMSMasterKeyArn": k_arn},
            }
        },
        {"TableName": "tb1"},
    )
    ddb_s.add_response(
        "describe_continuous_backups",
        {"ContinuousBackupsDescription": {"ContinuousBackupsStatus": "ENABLED", "PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "ENABLED"}}},
        {"TableName": "tb1"},
    )
    ddb_s.add_response(
        "list_backups",
        {
            "BackupSummaries": [
                {
                    "BackupArn": f"arn:aws:dynamodb:us-east-1:{acct}:table/tb1/backup/b1",
                    "BackupStatus": "AVAILABLE",
                    "BackupCreationDateTime": now - timedelta(days=1),
                },
                {
                    "BackupArn": f"arn:aws:dynamodb:us-east-1:{acct}:table/tb1/backup/b-deleted",
                    "BackupStatus": "DELETED",
                    "BackupCreationDateTime": now,
                },
            ]
        },
        {"TableName": "tb1", "BackupType": "USER"},
    )
    ddb_s.add_client_error("get_resource_policy", service_error_code="PolicyNotFoundException", http_status_code=404)

    tb2_pol = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Principal": "*", "Action": "dynamodb:*", "Resource": "*"}]})
    ddb_s.add_response(
        "describe_table",
        {"Table": {"TableName": "tb2", "TableArn": f"arn:aws:dynamodb:us-east-1:{acct}:table/tb2", "DeletionProtectionEnabled": False}},
        {"TableName": "tb2"},
    )
    ddb_s.add_response(
        "describe_continuous_backups",
        {"ContinuousBackupsDescription": {"ContinuousBackupsStatus": "ENABLED", "PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "DISABLED"}}},
        {"TableName": "tb2"},
    )
    ddb_s.add_response("list_backups", {"BackupSummaries": []}, {"TableName": "tb2", "BackupType": "USER"})
    ddb_s.add_response("get_resource_policy", {"Policy": tb2_pol}, {"ResourceArn": f"arn:aws:dynamodb:us-east-1:{acct}:table/tb2"})

    ss.client("ec2", "us-east-1")
    ss.stubbers[("ec2", "us-east-1")].add_response("describe_volumes", {"Volumes": []})
    ss.client("backup", "us-east-1")
    ss.stubbers[("backup", "us-east-1")].add_response("list_backup_vaults", {"BackupVaultList": []})

    raw = collect(ss, ["us-east-1"], now=now)
    assert_calls_readonly_and_in_policy(ss.calls)

    snap = parse_snapshot(raw)
    a = snap.accounts[0]
    assert a.org_member is False
    assert a.scps is None
    assert not any("over-report" in w for w in snap.warnings)
    assert not any("PolicyNotFoundException" in w for w in snap.warnings)

    tb1, tb2 = a.stores
    assert tb1.name == "tb1" and tb1.pitr is True and tb1.deletion_protection is True and tb1.kms_key_arn == k_arn
    assert len(tb1.backups) == 1
    assert tb2.name == "tb2" and tb2.policy is not None


def test_collect_importable_without_boto3_and_clear_error_when_missing(monkeypatch, tmp_path: Path, capsys) -> None:
    import ast
    import sys

    collect_path = Path(__file__).resolve().parents[1] / "src" / "lastcopy" / "collect.py"
    tree = ast.parse(collect_path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith(("boto3", "botocore"))
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith(("boto3", "botocore"))

    monkeypatch.setitem(sys.modules, "boto3", None)
    with pytest.raises(CollectionError, match="needs boto3"):
        collect(object(), ["us-east-1"])

    rc = run(types.SimpleNamespace(profile=None, region=["us-east-1"], output=str(tmp_path / "x.json")))
    assert rc == 2
    assert "needs boto3" in capsys.readouterr().err


def test_unknown_encryption_sentinels() -> None:
    real = boto3.Session(region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test")
    ss = _StubSession(real)
    acct = "111111111111"
    now = datetime(2026, 12, 28, 0, 0, 0, tzinfo=timezone.utc)
    _setup_minimal_iam(ss, acct=acct)

    ss.client("organizations", "us-east-1")
    ss.stubbers[("organizations", "us-east-1")].add_client_error(
        "describe_organization", service_error_code="AWSOrganizationsNotInUseException", http_status_code=400
    )
    ss.client("kms", "us-east-1")
    ss.stubbers[("kms", "us-east-1")].add_response("list_keys", {"Keys": []})

    # S3 GetBucketEncryption AccessDenied -> unknown-key:<bucket arn>
    ss.client("s3", "us-east-1")
    s3_s = ss.stubbers[("s3", "us-east-1")]
    s3_s.add_response("list_buckets", {"Buckets": [{"Name": "locked-enc-unknown"}]})
    s3_s.add_response("get_bucket_location", {"LocationConstraint": ""}, {"Bucket": "locked-enc-unknown"})
    s3_s.add_response("get_bucket_versioning", {"Status": "Enabled"}, {"Bucket": "locked-enc-unknown"})
    s3_s.add_response(
        "get_object_lock_configuration",
        {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 30}}}},
        {"Bucket": "locked-enc-unknown"},
    )
    s3_s.add_client_error("get_bucket_encryption", service_error_code="AccessDenied", http_status_code=403)
    s3_s.add_client_error("get_bucket_policy", service_error_code="NoSuchBucketPolicy", http_status_code=404)
    s3_s.add_client_error("get_bucket_replication", service_error_code="ReplicationConfigurationNotFoundError", http_status_code=404)

    # RDS StorageEncrypted/Encrypted True without KmsKeyId -> unknown-key:<arn>
    db_arn = f"arn:aws:rds:us-east-1:{acct}:db:enc-db"
    rds_snap_arn = f"arn:aws:rds:us-east-1:{acct}:snapshot:enc-snap"
    ss.client("rds", "us-east-1")
    rds_s = ss.stubbers[("rds", "us-east-1")]
    rds_s.add_response(
        "describe_db_instances",
        {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "enc-db",
                    "DBInstanceArn": db_arn,
                    "Engine": "postgres",
                    "StorageEncrypted": True,
                    "BackupRetentionPeriod": 0,
                }
            ]
        },
    )
    rds_s.add_response("describe_db_instance_automated_backups", {"DBInstanceAutomatedBackups": []})
    rds_s.add_response(
        "describe_db_snapshots",
        {
            "DBSnapshots": [
                {
                    "DBSnapshotIdentifier": "enc-snap",
                    "DBSnapshotArn": rds_snap_arn,
                    "DBInstanceIdentifier": "enc-db",
                    "Status": "available",
                    "SnapshotCreateTime": now,
                    "Encrypted": True,
                }
            ]
        },
    )

    # DynamoDB DescribeTable AccessDenied -> unknown-key:<table arn>
    tbl_arn = f"arn:aws:dynamodb:us-east-1:{acct}:table/enc-tbl"
    ss.client("dynamodb", "us-east-1")
    ddb_s = ss.stubbers[("dynamodb", "us-east-1")]
    ddb_s.add_response("list_tables", {"TableNames": ["enc-tbl"]})
    ddb_s.add_client_error("describe_table", service_error_code="AccessDeniedException", http_status_code=403)
    ddb_s.add_response(
        "describe_continuous_backups",
        {"ContinuousBackupsDescription": {"ContinuousBackupsStatus": "ENABLED", "PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "DISABLED"}}},
    )
    ddb_s.add_response("list_backups", {"BackupSummaries": []})
    ddb_s.add_client_error("get_resource_policy", service_error_code="PolicyNotFoundException", http_status_code=404)

    # EC2 Encrypted volume & snapshot without KmsKeyId -> unknown-key:<arn>
    vol_arn = f"arn:aws:ec2:us-east-1:{acct}:volume/vol-enc"
    ebs_snap_arn = "arn:aws:ec2:us-east-1::snapshot/snap-enc"
    ss.client("ec2", "us-east-1")
    ec2_s = ss.stubbers[("ec2", "us-east-1")]
    ec2_s.add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-enc", "Encrypted": True}]})
    ec2_s.add_response(
        "describe_snapshots",
        {
            "Snapshots": [
                {
                    "SnapshotId": "snap-enc",
                    "VolumeId": "vol-enc",
                    "State": "completed",
                    "StartTime": now,
                    "Encrypted": True,
                    "Tags": [],
                }
            ]
        },
    )
    ec2_s.add_response("describe_locked_snapshots", {"Snapshots": []})

    ss.client("backup", "us-east-1")
    ss.stubbers[("backup", "us-east-1")].add_response("list_backup_vaults", {"BackupVaultList": []})

    raw = collect(ss, ["us-east-1"], now=now)
    assert_calls_readonly_and_in_policy(ss.calls)
    snap = parse_snapshot(raw)
    stores_by_name = {s.name: s for s in snap.accounts[0].stores}

    assert stores_by_name["locked-enc-unknown"].kms_key_arn == "unknown-key:arn:aws:s3:::locked-enc-unknown"
    assert stores_by_name["enc-db"].kms_key_arn == f"unknown-key:{db_arn}"
    assert stores_by_name["enc-db"].snapshots[0].kms_key_arn == f"unknown-key:{rds_snap_arn}"
    assert stores_by_name["enc-tbl"].kms_key_arn == f"unknown-key:{tbl_arn}"
    assert stores_by_name["vol-enc"].kms_key_arn == f"unknown-key:{vol_arn}"
    assert stores_by_name["vol-enc"].snapshots[0].kms_key_arn == f"unknown-key:{ebs_snap_arn}"

    # An immutable compliance-locked bucket with unknown encryption must be delayed (slow MAYBE), not survives
    analysis = analyze(snap)
    bkt_res = next(sr for sr in analysis.stores if sr.store.name == "locked-enc-unknown")
    assert bkt_res.verdict == "delayed"


def test_unreadable_permissions_yield_conditional_maybe() -> None:
    real = boto3.Session(region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test")
    ss = _StubSession(real)
    acct = "111111111111"
    now = datetime(2026, 12, 28, 0, 0, 0, tzinfo=timezone.utc)

    ss.client("sts", "us-east-1")
    ss.stubbers[("sts", "us-east-1")].add_response(
        "get_caller_identity",
        {"UserId": "AIDATEST1234567890", "Account": acct, "Arn": f"arn:aws:iam::{acct}:user/bob"},
    )
    ss.client("iam", "us-east-1")
    iam_s = ss.stubbers[("iam", "us-east-1")]
    iam_s.add_response(
        "get_account_authorization_details",
        {
            "UserDetailList": [
                {
                    "Path": "/",
                    "UserName": "bob",
                    "UserId": "AIDABOB12345678901",
                    "Arn": f"arn:aws:iam::{acct}:user/bob",
                    "CreateDate": now,
                    "GroupList": [],
                    "AttachedManagedPolicies": [
                        {"PolicyName": "MissingPol", "PolicyArn": f"arn:aws:iam::{acct}:policy/MissingPol"}
                    ],
                    "UserPolicyList": [
                        {"PolicyName": "bad-inline", "PolicyDocument": "{not-valid-json"}
                    ],
                },
                {
                    "Path": "/",
                    "UserName": "carol",
                    "UserId": "AIDACAROL123456789",
                    "Arn": f"arn:aws:iam::{acct}:user/carol",
                    "CreateDate": now,
                    "GroupList": [],
                    "AttachedManagedPolicies": [],
                    "UserPolicyList": [],
                },
            ],
            "GroupDetailList": [],
            "RoleDetailList": [
                {
                    "Path": "/",
                    "RoleName": "broken-trust",
                    "RoleId": "AROATRUST123456789",
                    "Arn": f"arn:aws:iam::{acct}:role/broken-trust",
                    "CreateDate": now,
                    "AssumeRolePolicyDocument": "{not-valid-json",
                    "RolePolicyList": [],
                    "AttachedManagedPolicies": [],
                }
            ],
            "Policies": [],
            "IsTruncated": False,
        },
    )
    for uname in ("bob", "carol"):
        iam_s.add_response("list_access_keys", {"AccessKeyMetadata": [], "IsTruncated": False}, {"UserName": uname})
        iam_s.add_response("list_mfa_devices", {"MFADevices": [], "IsTruncated": False}, {"UserName": uname})
        iam_s.add_client_error("get_login_profile", service_error_code="NoSuchEntity", http_status_code=404)

    ss.client("organizations", "us-east-1")
    ss.stubbers[("organizations", "us-east-1")].add_client_error(
        "describe_organization", service_error_code="AWSOrganizationsNotInUseException", http_status_code=400
    )
    ss.client("kms", "us-east-1")
    ss.stubbers[("kms", "us-east-1")].add_response("list_keys", {"Keys": []})

    # S3 bucket with AccessDenied on GetBucketPolicy -> conditional allow-all resource policy
    ss.client("s3", "us-east-1")
    s3_s = ss.stubbers[("s3", "us-east-1")]
    s3_s.add_response("list_buckets", {"Buckets": [{"Name": "guarded-bkt"}]})
    s3_s.add_response("get_bucket_location", {"LocationConstraint": ""}, {"Bucket": "guarded-bkt"})
    s3_s.add_response("get_bucket_versioning", {"Status": "Off"}, {"Bucket": "guarded-bkt"})
    s3_s.add_client_error("get_object_lock_configuration", service_error_code="ObjectLockConfigurationNotFoundError", http_status_code=404)
    s3_s.add_client_error("get_bucket_encryption", service_error_code="ServerSideEncryptionConfigurationNotFoundError", http_status_code=404)
    s3_s.add_client_error("get_bucket_policy", service_error_code="AccessDenied", http_status_code=403)
    s3_s.add_client_error("get_bucket_replication", service_error_code="ReplicationConfigurationNotFoundError", http_status_code=404)

    ss.client("rds", "us-east-1")
    ss.stubbers[("rds", "us-east-1")].add_response("describe_db_instances", {"DBInstances": []})

    # DynamoDB table with AccessDeniedException on GetResourcePolicy -> conditional allow-all resource policy
    ss.client("dynamodb", "us-east-1")
    ddb_s = ss.stubbers[("dynamodb", "us-east-1")]
    ddb_s.add_response("list_tables", {"TableNames": ["guarded-tbl"]})
    ddb_s.add_response(
        "describe_table",
        {"Table": {"TableName": "guarded-tbl", "TableArn": f"arn:aws:dynamodb:us-east-1:{acct}:table/guarded-tbl"}},
    )
    ddb_s.add_response(
        "describe_continuous_backups",
        {"ContinuousBackupsDescription": {"ContinuousBackupsStatus": "ENABLED", "PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "DISABLED"}}},
    )
    ddb_s.add_response("list_backups", {"BackupSummaries": []})
    ddb_s.add_client_error("get_resource_policy", service_error_code="AccessDeniedException", http_status_code=403)

    ss.client("ec2", "us-east-1")
    ss.stubbers[("ec2", "us-east-1")].add_response("describe_volumes", {"Volumes": []})

    # Backup vault with AccessDeniedException on GetBackupVaultAccessPolicy -> stays None
    ss.client("backup", "us-east-1")
    bkp_s = ss.stubbers[("backup", "us-east-1")]
    bkp_s.add_response(
        "list_backup_vaults",
        {"BackupVaultList": [{"BackupVaultName": "v-denied", "BackupVaultArn": f"arn:aws:backup:us-east-1:{acct}:backup-vault:v-denied"}]},
    )
    bkp_s.add_client_error("get_backup_vault_access_policy", service_error_code="AccessDeniedException", http_status_code=403)
    bkp_s.add_response("list_recovery_points_by_backup_vault", {"RecoveryPoints": []})

    raw = collect(ss, ["us-east-1"], now=now)
    snap = parse_snapshot(raw)
    a = snap.accounts[0]

    bob = next(p for p in a.principals if p.name == "bob")
    assert len(bob.policies) == 2
    for pol in bob.policies:
        assert pol.document["Statement"][0]["Condition"] == {"Null": {"lastcopy:unreadable": "true"}}

    role = next(p for p in a.principals if p.name == "broken-trust")
    assert role.trust is not None
    assert role.trust["Statement"][0]["Principal"] == "*"
    assert "Resource" not in role.trust["Statement"][0]

    bkt = next(s for s in a.stores if s.name == "guarded-bkt")
    assert bkt.policy is not None
    assert bkt.policy["Statement"][0]["Principal"] == "*"
    assert bkt.policy["Statement"][0]["Resource"] == "*"

    tbl = next(s for s in a.stores if s.name == "guarded-tbl")
    assert tbl.policy is not None
    assert tbl.policy["Statement"][0]["Principal"] == "*"

    assert a.vaults[0].policy is not None
    assert a.vaults[0].policy["Statement"][0]["Principal"] == "*"
    assert a.vaults[0].policy["Statement"][0]["Condition"] == {"Null": {"lastcopy:unreadable": "true"}}

    # Unreadable bucket/table/identity policies must yield conditional (not survives)
    analysis = analyze(snap)
    for sr in analysis.stores:
        assert sr.verdict == "conditional"


def test_cross_region_referenced_key_collected_and_pending_deletion_not_retried() -> None:
    real = boto3.Session(region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test")
    ss = _StubSession(real)
    acct = "111111111111"
    now = datetime(2026, 12, 28, 0, 0, 0, tzinfo=timezone.utc)
    _setup_minimal_iam(ss, acct=acct)

    ss.client("organizations", "us-east-1")
    ss.stubbers[("organizations", "us-east-1")].add_client_error(
        "describe_organization", service_error_code="AWSOrganizationsNotInUseException", http_status_code=400
    )

    k_del_id = "11111111-1111-1111-1111-111111111111"
    k_del_arn = f"arn:aws:kms:us-east-1:{acct}:key/{k_del_id}"
    k_eu_id = "33333333-3333-3333-3333-333333333333"
    k_eu_arn = f"arn:aws:kms:eu-west-1:{acct}:key/{k_eu_id}"

    ss.client("kms", "us-east-1")
    kms_us = ss.stubbers[("kms", "us-east-1")]
    kms_us.add_response("list_keys", {"Keys": [{"KeyId": k_del_id, "KeyArn": k_del_arn}]})
    kms_us.add_response(
        "describe_key",
        {"KeyMetadata": {"KeyId": k_del_id, "Arn": k_del_arn, "KeyState": "PendingDeletion", "KeyManager": "CUSTOMER", "Origin": "AWS_KMS"}},
    )

    # eu-west-1 is NOT in regions=["us-east-1"], but an S3 bucket in eu-west-1 uses k_eu_arn
    ss.client("kms", "eu-west-1")
    kms_eu = ss.stubbers[("kms", "eu-west-1")]
    kms_eu.add_response(
        "describe_key",
        {"KeyMetadata": {"KeyId": k_eu_id, "Arn": k_eu_arn, "KeyState": "Enabled", "KeyManager": "CUSTOMER", "Origin": "AWS_KMS"}},
        {"KeyId": k_eu_arn},
    )
    eu_key_pol = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{acct}:root"}, "Action": "kms:*", "Resource": "*"}]})
    kms_eu.add_response("get_key_policy", {"Policy": eu_key_pol}, {"KeyId": k_eu_arn, "PolicyName": "default"})

    ss.client("s3", "us-east-1")
    s3_us = ss.stubbers[("s3", "us-east-1")]
    s3_us.add_response("list_buckets", {"Buckets": [{"Name": "eu-kms-bkt"}]})
    s3_us.add_response("get_bucket_location", {"LocationConstraint": "EU"}, {"Bucket": "eu-kms-bkt"})

    ss.client("s3", "eu-west-1")
    s3_eu = ss.stubbers[("s3", "eu-west-1")]
    s3_eu.add_response("get_bucket_versioning", {"Status": "Off"}, {"Bucket": "eu-kms-bkt"})
    s3_eu.add_client_error("get_object_lock_configuration", service_error_code="ObjectLockConfigurationNotFoundError", http_status_code=404)
    s3_eu.add_response(
        "get_bucket_encryption",
        {"ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": k_eu_arn}}]}},
        {"Bucket": "eu-kms-bkt"},
    )
    s3_eu.add_client_error("get_bucket_policy", service_error_code="NoSuchBucketPolicy", http_status_code=404)
    s3_eu.add_client_error("get_bucket_replication", service_error_code="ReplicationConfigurationNotFoundError", http_status_code=404)

    ss.client("rds", "us-east-1")
    ss.stubbers[("rds", "us-east-1")].add_response("describe_db_instances", {"DBInstances": []})
    ss.client("dynamodb", "us-east-1")
    ss.stubbers[("dynamodb", "us-east-1")].add_response("list_tables", {"TableNames": []})

    # Volume in us-east-1 references k_del_arn (pending deletion): must NOT be retried in KMS
    ss.client("ec2", "us-east-1")
    ec2_s = ss.stubbers[("ec2", "us-east-1")]
    ec2_s.add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-1", "Encrypted": True, "KmsKeyId": k_del_arn}]})
    ec2_s.add_response("describe_snapshots", {"Snapshots": []})

    ss.client("backup", "us-east-1")
    ss.stubbers[("backup", "us-east-1")].add_response("list_backup_vaults", {"BackupVaultList": []})

    raw = collect(ss, ["us-east-1"], now=now)
    assert_calls_readonly_and_in_policy(ss.calls)
    kms_eu.assert_no_pending_responses()
    kms_us.assert_no_pending_responses()

    snap = parse_snapshot(raw)
    keys_by_arn = {k.arn: k for k in snap.accounts[0].keys}
    assert k_eu_arn in keys_by_arn
    assert keys_by_arn[k_eu_arn].policy is not None
    assert k_del_arn not in keys_by_arn


@pytest.mark.parametrize(
    "caller_arn",
    [
        "arn:aws-us-gov:iam::111111111111:user/alice",
        "arn:aws-cn:iam::111111111111:user/alice",
    ],
)
def test_non_commercial_partition_rejected(caller_arn: str, tmp_path: Path, capsys, monkeypatch) -> None:
    real = boto3.Session(region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test")
    ss = _StubSession(real)
    ss.client("sts", "us-east-1")
    ss.stubbers[("sts", "us-east-1")].add_response(
        "get_caller_identity",
        {"UserId": "AIDATEST1234567890", "Account": "111111111111", "Arn": caller_arn},
    )
    ss.stubbers[("sts", "us-east-1")].add_response(
        "get_caller_identity",
        {"UserId": "AIDATEST1234567890", "Account": "111111111111", "Arn": caller_arn},
    )
    with pytest.raises(CollectionError, match="arn:aws:"):
        collect(ss, ["us-east-1"])

    monkeypatch.setattr("boto3.Session", lambda *a, **kw: ss)
    rc = run(types.SimpleNamespace(profile=None, region=["us-east-1"], output=str(tmp_path / "gov.json")))
    assert rc == 2
    assert "arn:aws:" in capsys.readouterr().err


def _empty_account(ss: _StubSession, **overrides: list) -> None:
    """Queue responses for an account with one user and nothing else, except `overrides`."""
    _setup_minimal_iam(ss)
    ss.client("organizations", "us-east-1")
    ss.stubbers[("organizations", "us-east-1")].add_client_error(
        "describe_organization", service_error_code="AWSOrganizationsNotInUseException", http_status_code=400
    )
    for service, operation, key in (
        ("kms", "list_keys", "Keys"),
        ("s3", "list_buckets", "Buckets"),
        ("rds", "describe_db_instances", "DBInstances"),
        ("dynamodb", "list_tables", "TableNames"),
        ("ec2", "describe_volumes", "Volumes"),
        ("backup", "list_backup_vaults", "BackupVaultList"),
    ):
        ss.client(service, "us-east-1")
        ss.stubbers[(service, "us-east-1")].add_response(operation, {key: overrides.get(service, [])})


def _new_stub_session() -> _StubSession:
    return _StubSession(
        boto3.Session(region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test")
    )


def test_failed_describe_key_assumes_imported_material() -> None:
    ss = _new_stub_session()
    key_id = "55555555-5555-5555-5555-555555555555"
    key_arn = f"arn:aws:kms:us-east-1:111111111111:key/{key_id}"
    _empty_account(ss, kms=[{"KeyId": key_id, "KeyArn": key_arn}])
    kms_s = ss.stubbers[("kms", "us-east-1")]
    kms_s.add_client_error("describe_key", service_error_code="AccessDeniedException", http_status_code=403)
    kms_s.add_client_error("get_key_policy", service_error_code="AccessDeniedException", http_status_code=403)

    raw = collect(ss, ["us-east-1"])
    assert_calls_readonly_and_in_policy(ss.calls)

    assert raw["accounts"][0]["keys"] == [
        {
            "arn": key_arn,
            "manager": "CUSTOMER",
            "origin": "EXTERNAL",
            "policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "*",
                        "Resource": "*",
                        "Condition": {"Null": {"lastcopy:unreadable": "true"}},
                    }
                ],
            },
        }
    ]
    assert any(key_arn in w and "DescribeKey" in w for w in raw["warnings"])


def test_unparseable_boundary_is_ignored_not_made_conditional() -> None:
    ss = _new_stub_session()
    acct = "111111111111"
    boundary_arn = f"arn:aws:iam::{acct}:policy/Boundary"
    ss.client("sts", "us-east-1")
    ss.stubbers[("sts", "us-east-1")].add_response(
        "get_caller_identity",
        {"UserId": "AIDATEST1234567890", "Account": acct, "Arn": f"arn:aws:iam::{acct}:user/alice"},
    )
    ss.client("iam", "us-east-1")
    iam_s = ss.stubbers[("iam", "us-east-1")]
    iam_s.add_response(
        "get_account_authorization_details",
        {
            "UserDetailList": [
                {
                    "UserName": "alice",
                    "Arn": f"arn:aws:iam::{acct}:user/alice",
                    "PermissionsBoundary": {"PermissionsBoundaryArn": boundary_arn},
                }
            ],
            "Policies": [
                {
                    "Arn": boundary_arn,
                    "DefaultVersionId": "v1",
                    "PolicyVersionList": [
                        {"Document": "{not-valid-json", "VersionId": "v1", "IsDefaultVersion": True}
                    ],
                }
            ],
        },
    )
    iam_s.add_response("list_access_keys", {"AccessKeyMetadata": []})
    iam_s.add_response("list_mfa_devices", {"MFADevices": []})
    iam_s.add_client_error("get_login_profile", service_error_code="NoSuchEntity", http_status_code=404)
    ss.client("organizations", "us-east-1")
    ss.stubbers[("organizations", "us-east-1")].add_client_error(
        "describe_organization", service_error_code="AWSOrganizationsNotInUseException", http_status_code=400
    )
    for service, operation, key in (
        ("kms", "list_keys", "Keys"),
        ("s3", "list_buckets", "Buckets"),
        ("rds", "describe_db_instances", "DBInstances"),
        ("dynamodb", "list_tables", "TableNames"),
        ("ec2", "describe_volumes", "Volumes"),
        ("backup", "list_backup_vaults", "BackupVaultList"),
    ):
        ss.client(service, "us-east-1")
        ss.stubbers[(service, "us-east-1")].add_response(operation, {key: []})

    raw = collect(ss, ["us-east-1"])

    assert raw["accounts"][0]["principals"][0]["boundary"] is None
    assert any(boundary_arn in w and "over-report" in w for w in raw["warnings"])


def test_encrypted_recovery_point_without_key_arn_is_unknown() -> None:
    ss = _new_stub_session()
    prefix = "arn:aws:backup:us-east-1:111111111111"
    _empty_account(ss, backup=[{"BackupVaultName": "v1", "BackupVaultArn": f"{prefix}:backup-vault:v1"}])
    bkp_s = ss.stubbers[("backup", "us-east-1")]
    bkp_s.add_client_error(
        "get_backup_vault_access_policy", service_error_code="ResourceNotFoundException", http_status_code=404
    )
    base = {
        "ResourceArn": "arn:aws:ec2:us-east-1:111111111111:volume/vol-1",
        "CreationDate": datetime(2026, 12, 1, tzinfo=timezone.utc),
        "Status": "COMPLETED",
        "IsEncrypted": True,
    }
    bkp_s.add_response(
        "list_recovery_points_by_backup_vault",
        {
            "RecoveryPoints": [
                {**base, "RecoveryPointArn": f"{prefix}:recovery-point:unknown"},
                {
                    **base,
                    "RecoveryPointArn": f"{prefix}:recovery-point:owned",
                    "EncryptionKeyType": "AWS_OWNED_KMS_KEY",
                },
            ]
        },
    )

    raw = collect(ss, ["us-east-1"])

    keys = {rp["arn"]: rp["kms_key_arn"] for rp in raw["accounts"][0]["vaults"][0]["recovery_points"]}
    assert keys == {
        f"{prefix}:recovery-point:unknown": f"unknown-key:{prefix}:recovery-point:unknown",
        f"{prefix}:recovery-point:owned": None,
    }


@pytest.mark.parametrize("status", ["ENABLING", "DISABLING"])
def test_dynamodb_key_kept_while_encryption_changes(status: str) -> None:
    ss = _new_stub_session()
    key_arn = "arn:aws:kms:us-east-1:222222222222:key/66666666-6666-6666-6666-666666666666"
    _empty_account(ss, dynamodb=["orders"])
    ddb_s = ss.stubbers[("dynamodb", "us-east-1")]
    ddb_s.add_response("describe_table", {"Table": {"SSEDescription": {"Status": status, "KMSMasterKeyArn": key_arn}}})
    ddb_s.add_response("describe_continuous_backups", {})
    ddb_s.add_response("list_backups", {})
    ddb_s.add_client_error("get_resource_policy", service_error_code="PolicyNotFoundException", http_status_code=404)

    raw = collect(ss, ["us-east-1"])

    assert raw["accounts"][0]["stores"][0]["kms_key_arn"] == key_arn


def test_empty_scp_level_sets_scps_null_with_warning() -> None:
    ss = _new_stub_session()
    acct = "111111111111"
    _setup_minimal_iam(ss, acct=acct)
    ss.client("organizations", "us-east-1")
    org_s = ss.stubbers[("organizations", "us-east-1")]
    org_s.add_response(
        "describe_organization",
        {"Organization": {"Id": "o-org", "MasterAccountId": "999999999999"}},
    )
    org_s.add_response(
        "list_parents",
        {"Parents": [{"Id": "r-root1", "Type": "ROOT"}]},
        {"ChildId": acct},
    )
    org_s.add_response(
        "list_policies_for_target",
        {"Policies": []},
        {"TargetId": "r-root1", "Filter": "SERVICE_CONTROL_POLICY"},
    )
    for service, operation, key in (
        ("kms", "list_keys", "Keys"),
        ("s3", "list_buckets", "Buckets"),
        ("rds", "describe_db_instances", "DBInstances"),
        ("dynamodb", "list_tables", "TableNames"),
        ("ec2", "describe_volumes", "Volumes"),
        ("backup", "list_backup_vaults", "BackupVaultList"),
    ):
        ss.client(service, "us-east-1")
        ss.stubbers[(service, "us-east-1")].add_response(operation, {key: []})

    raw = collect(ss, ["us-east-1"])
    a = raw["accounts"][0]
    assert a["org_member"] is True
    assert a["management_account_id"] == "999999999999"
    assert a["scps"] is None
    assert any("empty" in w.lower() for w in raw["warnings"])
    snap = parse_snapshot(raw)
    assert snap.accounts[0].scps is None


def test_boundary_arn_collected_on_iam_principals() -> None:
    ss = _new_stub_session()
    acct = "111111111111"
    pb_arn = f"arn:aws:iam::{acct}:policy/TeamBoundary"
    pb_doc = json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    )
    ss.client("sts", "us-east-1")
    ss.stubbers[("sts", "us-east-1")].add_response(
        "get_caller_identity",
        {"UserId": "AIDATEST1234567890", "Account": acct, "Arn": f"arn:aws:iam::{acct}:user/alice"},
    )
    ss.client("iam", "us-east-1")
    iam_s = ss.stubbers[("iam", "us-east-1")]
    iam_s.add_response(
        "get_account_authorization_details",
        {
            "UserDetailList": [
                {
                    "UserName": "alice",
                    "Arn": f"arn:aws:iam::{acct}:user/alice",
                    "PermissionsBoundary": {"PermissionsBoundaryArn": pb_arn},
                }
            ],
            "Policies": [
                {
                    "Arn": pb_arn,
                    "DefaultVersionId": "v1",
                    "PolicyVersionList": [{"Document": pb_doc, "VersionId": "v1", "IsDefaultVersion": True}],
                }
            ],
        },
    )
    iam_s.add_response("list_access_keys", {"AccessKeyMetadata": []})
    iam_s.add_response("list_mfa_devices", {"MFADevices": []})
    iam_s.add_client_error("get_login_profile", service_error_code="NoSuchEntity", http_status_code=404)
    ss.client("organizations", "us-east-1")
    ss.stubbers[("organizations", "us-east-1")].add_client_error(
        "describe_organization", service_error_code="AWSOrganizationsNotInUseException", http_status_code=400
    )
    for service, operation, key in (
        ("kms", "list_keys", "Keys"),
        ("s3", "list_buckets", "Buckets"),
        ("rds", "describe_db_instances", "DBInstances"),
        ("dynamodb", "list_tables", "TableNames"),
        ("ec2", "describe_volumes", "Volumes"),
        ("backup", "list_backup_vaults", "BackupVaultList"),
    ):
        ss.client(service, "us-east-1")
        ss.stubbers[(service, "us-east-1")].add_response(operation, {key: []})

    snap = parse_snapshot(collect(ss, ["us-east-1"]))
    assert snap.accounts[0].principals[0].boundary_arn == pb_arn


def test_rp_lifecycle_delete_after_days_missing_is_encrypted_and_unresolvable_kms_alias() -> None:
    ss = _new_stub_session()
    acct = "111111111111"
    created = datetime(2026, 12, 1, tzinfo=timezone.utc)
    prefix = f"arn:aws:backup:us-east-1:{acct}"
    _empty_account(
        ss,
        s3=[{"Name": "alias-bkt"}],
        dynamodb=["t-pitr"],
        backup=[{"BackupVaultName": "v1", "BackupVaultArn": f"{prefix}:backup-vault:v1"}],
    )

    s3_s = ss.stubbers[("s3", "us-east-1")]
    s3_s.add_response("get_bucket_location", {"LocationConstraint": ""}, {"Bucket": "alias-bkt"})
    s3_s.add_response("get_bucket_versioning", {"Status": "Off"})
    s3_s.add_client_error("get_object_lock_configuration", service_error_code="ObjectLockConfigurationNotFoundError", http_status_code=404)
    s3_s.add_response(
        "get_bucket_encryption",
        {"ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": "alias/missing"}}]}},
    )
    ss.stubbers[("kms", "us-east-1")].add_client_error("describe_key", service_error_code="NotFoundException", http_status_code=404)
    s3_s.add_client_error("get_bucket_policy", service_error_code="NoSuchBucketPolicy", http_status_code=404)
    s3_s.add_client_error("get_bucket_replication", service_error_code="ReplicationConfigurationNotFoundError", http_status_code=404)

    ddb_s = ss.stubbers[("dynamodb", "us-east-1")]
    ddb_s.add_response("describe_table", {"Table": {"TableArn": f"arn:aws:dynamodb:us-east-1:{acct}:table/t-pitr"}})
    ddb_s.add_response(
        "describe_continuous_backups",
        {
            "ContinuousBackupsDescription": {
                "ContinuousBackupsStatus": "ENABLED",
                "PointInTimeRecoveryDescription": {
                    "PointInTimeRecoveryStatus": "ENABLED",
                    "RecoveryPeriodInDays": 14,
                }
            }
        },
    )
    ddb_s.add_response("list_backups", {"BackupSummaries": []})
    ddb_s.add_client_error("get_resource_policy", service_error_code="PolicyNotFoundException", http_status_code=404)

    bkp_s = ss.stubbers[("backup", "us-east-1")]
    bkp_s.add_client_error("get_backup_vault_access_policy", service_error_code="ResourceNotFoundException", http_status_code=404)
    bkp_s.add_response(
        "list_recovery_points_by_backup_vault",
        {
            "RecoveryPoints": [
                {
                    "RecoveryPointArn": f"{prefix}:recovery-point:days-only",
                    "ResourceArn": "arn:aws:s3:::alias-bkt",
                    "CreationDate": created,
                    "Status": "COMPLETED",
                    "Lifecycle": {"DeleteAfterDays": 10},
                    # IsEncrypted omitted -> unknown-key:...
                },
                {
                    "RecoveryPointArn": f"{prefix}:recovery-point:explicit-plain",
                    "ResourceArn": "arn:aws:s3:::alias-bkt",
                    "CreationDate": created - timedelta(days=1),
                    "Status": "COMPLETED",
                    "IsEncrypted": False,
                },
            ]
        },
    )

    raw = collect(ss, ["us-east-1"])
    snap = parse_snapshot(raw)
    stores_by_name = {s.name: s for s in snap.accounts[0].stores}
    assert stores_by_name["alias-bkt"].kms_key_arn == "unknown-key:arn:aws:s3:::alias-bkt"
    assert stores_by_name["t-pitr"].pitr_days == 14

    rps = {rp.arn.rsplit(":", 1)[-1]: rp for rp in snap.accounts[0].vaults[0].recovery_points}
    assert rps["days-only"].delete_at == created + timedelta(days=10)
    assert rps["days-only"].kms_key_arn == f"unknown-key:{prefix}:recovery-point:days-only"
    assert rps["explicit-plain"].kms_key_arn is None


def test_rds_mismatched_dbi_resource_id_and_pre_creation_recovery_points_ignored() -> None:
    ss = _new_stub_session()
    acct = "111111111111"
    res_created = datetime(2026, 12, 10, 0, 0, 0, tzinfo=timezone.utc)
    prefix = f"arn:aws:backup:us-east-1:{acct}"
    db_arn = f"arn:aws:rds:us-east-1:{acct}:db:db1"
    _empty_account(
        ss,
        s3=[{"Name": "recreated-bkt", "CreationDate": res_created}],
        rds=[
            {
                "DBInstanceIdentifier": "db1",
                "DBInstanceArn": db_arn,
                "DbiResourceId": "db-CURRENT",
                "Engine": "postgres",
                "InstanceCreateTime": res_created,
            }
        ],
        dynamodb=["recreated-tbl"],
        ec2=[{"VolumeId": "vol-1", "CreateTime": res_created, "Encrypted": False}],
        backup=[{"BackupVaultName": "v1", "BackupVaultArn": f"{prefix}:backup-vault:v1"}],
    )

    s3_s = ss.stubbers[("s3", "us-east-1")]
    s3_s.add_response("get_bucket_location", {"LocationConstraint": ""})
    s3_s.add_response("get_bucket_versioning", {"Status": "Off"})
    s3_s.add_client_error("get_object_lock_configuration", service_error_code="ObjectLockConfigurationNotFoundError", http_status_code=404)
    s3_s.add_client_error("get_bucket_encryption", service_error_code="ServerSideEncryptionConfigurationNotFoundError", http_status_code=404)
    s3_s.add_client_error("get_bucket_policy", service_error_code="NoSuchBucketPolicy", http_status_code=404)
    s3_s.add_client_error("get_bucket_replication", service_error_code="ReplicationConfigurationNotFoundError", http_status_code=404)

    rds_s = ss.stubbers[("rds", "us-east-1")]
    rds_s.add_response("describe_db_instance_automated_backups", {"DBInstanceAutomatedBackups": []})
    rds_s.add_response(
        "describe_db_snapshots",
        {
            "DBSnapshots": [
                {
                    "DBSnapshotIdentifier": "old-db-snap",
                    "DBSnapshotArn": f"arn:aws:rds:us-east-1:{acct}:snapshot:old-db-snap",
                    "DBInstanceIdentifier": "db1",
                    "DbiResourceId": "db-OLD-INSTANCE",
                    "Status": "available",
                    "SnapshotCreateTime": res_created + timedelta(days=1),
                },
                {
                    "DBSnapshotIdentifier": "cur-db-snap",
                    "DBSnapshotArn": f"arn:aws:rds:us-east-1:{acct}:snapshot:cur-db-snap",
                    "DBInstanceIdentifier": "db1",
                    "DbiResourceId": "db-CURRENT",
                    "Status": "available",
                    "SnapshotCreateTime": res_created + timedelta(days=2),
                },
            ]
        },
    )

    tbl_arn = f"arn:aws:dynamodb:us-east-1:{acct}:table/recreated-tbl"
    ddb_s = ss.stubbers[("dynamodb", "us-east-1")]
    ddb_s.add_response("describe_table", {"Table": {"TableArn": tbl_arn, "CreationDateTime": res_created}})
    ddb_s.add_response("describe_continuous_backups", {})
    ddb_s.add_response("list_backups", {"BackupSummaries": []})
    ddb_s.add_client_error("get_resource_policy", service_error_code="PolicyNotFoundException", http_status_code=404)

    ec2_s = ss.stubbers[("ec2", "us-east-1")]
    ec2_s.add_response("describe_snapshots", {"Snapshots": []})

    vol_arn = f"arn:aws:ec2:us-east-1:{acct}:volume/vol-1"
    bkp_s = ss.stubbers[("backup", "us-east-1")]
    bkp_s.add_client_error("get_backup_vault_access_policy", service_error_code="ResourceNotFoundException", http_status_code=404)
    bkp_s.add_response(
        "list_recovery_points_by_backup_vault",
        {
            "RecoveryPoints": [
                {
                    "RecoveryPointArn": f"{prefix}:recovery-point:rp-old-s3",
                    "ResourceArn": "arn:aws:s3:::recreated-bkt",
                    "CreationDate": res_created - timedelta(days=5),
                    "Status": "COMPLETED",
                    "IsEncrypted": False,
                },
                {
                    "RecoveryPointArn": f"{prefix}:recovery-point:rp-old-rds",
                    "ResourceArn": db_arn,
                    "CreationDate": res_created - timedelta(days=5),
                    "Status": "COMPLETED",
                    "IsEncrypted": False,
                },
                {
                    "RecoveryPointArn": f"{prefix}:recovery-point:rp-old-ddb",
                    "ResourceArn": tbl_arn,
                    "CreationDate": res_created - timedelta(days=5),
                    "Status": "COMPLETED",
                    "IsEncrypted": False,
                },
                {
                    "RecoveryPointArn": f"{prefix}:recovery-point:rp-old-ebs",
                    "ResourceArn": vol_arn,
                    "CreationDate": res_created - timedelta(days=5),
                    "Status": "COMPLETED",
                    "IsEncrypted": False,
                },
            ]
        },
    )

    raw = collect(ss, ["us-east-1"])
    snap = parse_snapshot(raw)
    db_store = next(s for s in snap.accounts[0].stores if s.name == "db1")
    assert [s.arn.rsplit(":", 1)[-1] for s in db_store.snapshots] == ["cur-db-snap"]
    assert snap.accounts[0].vaults[0].recovery_points == []
    for r_arn in ("arn:aws:s3:::recreated-bkt", db_arn, tbl_arn, vol_arn):
        assert any(r_arn in w and "created before" in w.lower() for w in raw["warnings"])


@mock_aws
def test_collector_access_denied_property() -> None:
    region = "us-east-1"
    setup = boto3.Session(region_name=region)

    iam = setup.client("iam")
    iam.create_group(GroupName="ops-group")
    iam.put_group_policy(
        GroupName="ops-group",
        PolicyName="ops-destroy",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
            }
        ),
    )
    iam.create_user(UserName="alice")
    iam.add_user_to_group(GroupName="ops-group", UserName="alice")
    iam.create_access_key(UserName="alice")
    iam.create_user(UserName="reader")

    kms = setup.client("kms")
    key_meta = kms.create_key(Description="data key")["KeyMetadata"]
    kms.create_alias(AliasName="alias/data-key", TargetKeyId=key_meta["KeyId"])

    s3 = setup.client("s3")
    s3.create_bucket(Bucket="versioned-bkt")
    s3.put_bucket_versioning(Bucket="versioned-bkt", VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket="versioned-bkt",
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": "alias/data-key",
                    }
                }
            ]
        },
    )
    s3.create_bucket(Bucket="locked-bkt", ObjectLockEnabledForBucket=True)
    s3.put_bucket_versioning(Bucket="locked-bkt", VersioningConfiguration={"Status": "Enabled"})
    s3.put_object_lock_configuration(
        Bucket="locked-bkt",
        ObjectLockConfiguration={
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 30}},
        },
    )

    rds = setup.client("rds")
    rds.create_db_instance(
        DBInstanceIdentifier="app-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        BackupRetentionPeriod=0,
        DeletionProtection=False,
    )
    rds.create_db_snapshot(DBSnapshotIdentifier="app-db-snap", DBInstanceIdentifier="app-db")

    ddb = setup.client("dynamodb")
    ddb.create_table(
        TableName="orders",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    ddb.update_continuous_backups(
        TableName="orders",
        PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
    )

    ec2 = setup.client("ec2")
    vol_id = ec2.create_volume(AvailabilityZone="us-east-1a", Size=10)["VolumeId"]
    ec2.create_snapshot(VolumeId=vol_id, Description="manual snap")

    backup = setup.client("backup")
    backup.create_backup_vault(BackupVaultName="main-vault")

    fixed_now = datetime(2026, 12, 28, 0, 0, 0, tzinfo=timezone.utc)
    base_session = boto3.Session(region_name=region)
    recorded_calls = attach_call_recorder(base_session)
    base_raw = collect(base_session, [region], now=fixed_now)
    base_analysis = analyze(parse_snapshot(base_raw))
    base_by_name = {sr.store.name: sr for sr in base_analysis.stores}

    fatal_ops = {("sts", "GetCallerIdentity"), ("iam", "GetAccountAuthorizationDetails")}
    non_fatal_ops = [op for op in dict.fromkeys(recorded_calls) if op not in fatal_ops]
    assert non_fatal_ops

    for fail_svc, fail_op in non_fatal_ops:
        fail_session = boto3.Session(region_name=region)

        def _deny(model, **kwargs) -> None:
            if model.service_model.service_name == fail_svc and model.name == fail_op:
                raise ClientError(
                    {"Error": {"Code": "AccessDenied", "Message": "Simulated AccessDenied"}},
                    model.name,
                )

        fail_session.events.register("before-call", _deny)
        fail_raw = collect(fail_session, [region], now=fixed_now)
        fail_analysis = analyze(parse_snapshot(fail_raw))
        fail_by_name = {sr.store.name: sr for sr in fail_analysis.stores}

        for store_name, base_sr in base_by_name.items():
            if store_name not in fail_by_name:
                assert any(fail_op in w for w in fail_raw["warnings"]), (
                    f"{store_name} disappeared on {fail_svc}:{fail_op} without warning naming {fail_op}"
                )
            else:
                fail_sr = fail_by_name[store_name]
                if base_sr.verdict != "survives":
                    assert fail_sr.verdict != "survives", (
                        f"{store_name} became survives when {fail_svc}:{fail_op} denied"
                    )
                if base_sr.basis != "immutable":
                    assert fail_sr.basis != "immutable", (
                        f"{store_name} became immutable when {fail_svc}:{fail_op} denied"
                    )


# --- Organisation administrators ---


def _org_admins(*responses, org_member: bool | None = True, account_id: str = "111111111111"):
    client = boto3.Session(
        region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test"
    ).client("organizations")
    warnings: list[str] = []
    with Stubber(client) as stub:
        for operation, result in responses:
            if isinstance(result, str):
                stub.add_client_error(
                    operation,
                    service_error_code="AccessDeniedException",
                    service_message=result,
                    http_status_code=400,
                )
            else:
                stub.add_response(operation, result)
        found = _collect_org_administrators(client, account_id, org_member, warnings, (ClientError,))
        stub.assert_no_pending_responses()
    return (*found, warnings)


def _admins(*ids: str) -> tuple[str, dict]:
    return "list_delegated_administrators", {"DelegatedAdministrators": [{"Id": i} for i in ids]}


_NOT_AN_ADMINISTRATOR = "You don't have permissions to access this resource."
_IAM_DENIED = (
    "User: arn:aws:iam::111111111111:user/a is not authorized to perform: "
    "organizations:ListDelegatedAdministrators on resource: * because no identity-based policy "
    "allows the organizations:ListDelegatedAdministrators action"
)


def test_org_administrators_listed_for_management_and_delegated_accounts() -> None:
    enabled = (
        "list_aws_service_access_for_organization",
        {"EnabledServicePrincipals": [{"ServicePrincipal": STACKSETS}]},
    )
    own, services, warnings = _org_admins(_admins("111111111111"), _admins("222222222222"), enabled)
    assert own == [STACKSETS]
    assert services == {
        "trusted": [STACKSETS],
        "delegated_admins": {"111111111111": [STACKSETS], "222222222222": [IDENTITY_CENTER]},
    }
    assert warnings == []


def test_org_administrators_ordinary_member_versus_missing_permission() -> None:
    assert _org_admins(("list_delegated_administrators", _NOT_AN_ADMINISTRATOR)) == ([], None, [])

    own, services, warnings = _org_admins(("list_delegated_administrators", _IAM_DENIED))
    assert own is None and services is None
    assert "ListDelegatedAdministrators failed" in warnings[0]

    # The management account is always an administrator, whatever the message says.
    own, _, warnings = _org_admins(
        ("list_delegated_administrators", _NOT_AN_ADMINISTRATOR), org_member=False
    )
    assert own is None and warnings


def test_org_administrators_unknown_service_access_and_unknown_membership() -> None:
    own, services, warnings = _org_admins(
        _admins(), _admins(), ("list_aws_service_access_for_organization", _IAM_DENIED)
    )
    assert own == []
    assert services == {"trusted": None, "delegated_admins": {}}
    assert "ListAWSServiceAccessForOrganization failed" in warnings[0]
    assert _org_admins(org_member=None) == (None, None, [])
