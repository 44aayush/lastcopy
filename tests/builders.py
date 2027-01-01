"""Small helpers for building valid snapshot dicts in tests."""

from __future__ import annotations

from typing import Any

ACCT1 = "111111111111"
ACCT2 = "222222222222"
NOW = "2026-12-28T00:00:00Z"


def stmt(
    effect: str = "Allow",
    action: str | list[str] | None = "*",
    resource: str | list[str] | None = "*",
    *,
    principal: str | dict[str, Any] | None = None,
    not_action: str | list[str] | None = None,
    not_resource: str | list[str] | None = None,
    not_principal: str | dict[str, Any] | None = None,
    condition: dict[str, Any] | None = None,
) -> dict[str, Any]:
    s: dict[str, Any] = {"Effect": effect}
    if principal is not None:
        s["Principal"] = principal
    if not_principal is not None:
        s["NotPrincipal"] = not_principal
    if not_action is not None:
        s["NotAction"] = not_action
    elif action is not None:
        s["Action"] = action
    if not_resource is not None:
        s["NotResource"] = not_resource
    elif resource is not None:
        s["Resource"] = resource
    if condition is not None:
        s["Condition"] = condition
    return s


def policy_doc(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def inline_policy(name: str, *statements: dict[str, Any], arn: str | None = None) -> dict[str, Any]:
    return {"name": name, "arn": arn, "document": policy_doc(*statements)}


def user_dict(
    name: str,
    account_id: str = ACCT1,
    *,
    policies: list[dict[str, Any]] | None = None,
    groups: list[str] | None = None,
    boundary: dict[str, Any] | None = None,
    boundary_arn: str | None = None,
    access_keys: int = 1,
    console_password: bool = False,
    mfa: bool | None = None,
) -> dict[str, Any]:
    return {
        "arn": f"arn:aws:iam::{account_id}:user/{name}",
        "type": "user",
        "name": name,
        "policies": policies or [],
        "groups": groups,
        "boundary": boundary,
        "boundary_arn": boundary_arn,
        "trust": None,
        "access_keys": access_keys,
        "console_password": console_password,
        "mfa": mfa,
    }


def role_dict(
    name: str,
    account_id: str = ACCT1,
    *,
    policies: list[dict[str, Any]] | None = None,
    boundary: dict[str, Any] | None = None,
    boundary_arn: str | None = None,
    trust: dict[str, Any] | None = None,
    arn: str | None = None,
) -> dict[str, Any]:
    return {
        "arn": arn or f"arn:aws:iam::{account_id}:role/{name}",
        "type": "role",
        "name": name,
        "policies": policies or [],
        "boundary": boundary,
        "boundary_arn": boundary_arn,
        "trust": trust,
        "access_keys": 0,
        "console_password": False,
        "mfa": None,
    }


def trust_account(account_id: str = ACCT1, *, condition: dict[str, Any] | None = None) -> dict[str, Any]:
    return policy_doc(
        stmt(
            "Allow",
            "sts:AssumeRole",
            None,
            principal={"AWS": f"arn:aws:iam::{account_id}:root"},
            condition=condition,
        )
    )


def trust_principal(arn: str, *, condition: dict[str, Any] | None = None) -> dict[str, Any]:
    return policy_doc(
        stmt(
            "Allow",
            "sts:AssumeRole",
            None,
            principal={"AWS": arn},
            condition=condition,
        )
    )


def trust_service(service: str | list[str], *, condition: dict[str, Any] | None = None) -> dict[str, Any]:
    return policy_doc(
        stmt(
            "Allow",
            "sts:AssumeRole",
            None,
            principal={"Service": service},
            condition=condition,
        )
    )


def key_dict(
    key_id: str = "k1",
    account_id: str = ACCT1,
    *,
    manager: str = "CUSTOMER",
    origin: str = "AWS_KMS",
    policy: dict[str, Any] | None = None,
    arn: str | None = None,
) -> dict[str, Any]:
    return {
        "arn": arn or f"arn:aws:kms:us-east-1:{account_id}:key/{key_id}",
        "manager": manager,
        "origin": origin,
        "policy": policy,
    }


def s3_dict(
    name: str = "bkt",
    *,
    region: str | None = "us-east-1",
    versioning: str = "Off",
    mfa_delete: bool = False,
    object_lock: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
    replicates_to: list[dict[str, Any]] | None = None,
    kms_key_arn: str | None = None,
    arn: str | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "type": "s3",
        "arn": arn or f"arn:aws:s3:::{name}",
        "name": name,
        "kms_key_arn": kms_key_arn,
        "versioning": versioning,
        "mfa_delete": mfa_delete,
        "object_lock": object_lock,
        "policy": policy,
        "replicates_to": replicates_to or [],
    }
    if region is not None:
        out["region"] = region
    return out


def rds_dict(
    name: str = "db",
    account_id: str = ACCT1,
    *,
    deletion_protection: bool = False,
    automated_backup_days: int = 0,
    automated_backup_arn: str | None = None,
    snapshots: list[dict[str, Any]] | None = None,
    kms_key_arn: str | None = None,
    arn: str | None = None,
) -> dict[str, Any]:
    return {
        "type": "rds",
        "arn": arn or f"arn:aws:rds:us-east-1:{account_id}:db:{name}",
        "name": name,
        "kms_key_arn": kms_key_arn,
        "deletion_protection": deletion_protection,
        "automated_backup_days": automated_backup_days,
        "automated_backup_arn": automated_backup_arn,
        "snapshots": snapshots or [],
    }


def dynamo_dict(
    name: str = "tbl",
    account_id: str = ACCT1,
    *,
    deletion_protection: bool = False,
    pitr: bool = False,
    pitr_days: int | None = 35,
    policy: dict[str, Any] | None = None,
    backups: list[dict[str, Any]] | None = None,
    kms_key_arn: str | None = None,
    arn: str | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "type": "dynamodb",
        "arn": arn or f"arn:aws:dynamodb:us-east-1:{account_id}:table/{name}",
        "name": name,
        "kms_key_arn": kms_key_arn,
        "deletion_protection": deletion_protection,
        "pitr": pitr,
        "policy": policy,
        "backups": backups or [],
    }
    if pitr_days is not None:
        out["pitr_days"] = pitr_days
    return out


def ebs_dict(
    name: str = "vol-1",
    account_id: str = ACCT1,
    *,
    snapshots: list[dict[str, Any]] | None = None,
    kms_key_arn: str | None = None,
    arn: str | None = None,
) -> dict[str, Any]:
    return {
        "type": "ebs",
        "arn": arn or f"arn:aws:ec2:us-east-1:{account_id}:volume/{name}",
        "name": name,
        "kms_key_arn": kms_key_arn,
        "snapshots": snapshots or [],
    }


def vault_dict(
    name: str = "v1",
    account_id: str = ACCT1,
    *,
    locked: bool = False,
    lock_date: str | None = None,
    min_retention_days: int | None = None,
    policy: dict[str, Any] | None = None,
    recovery_points: list[dict[str, Any]] | None = None,
    arn: str | None = None,
) -> dict[str, Any]:
    return {
        "arn": arn or f"arn:aws:backup:us-east-1:{account_id}:backup-vault:{name}",
        "name": name,
        "locked": locked,
        "lock_date": lock_date,
        "min_retention_days": min_retention_days,
        "policy": policy,
        "recovery_points": recovery_points or [],
    }


def rp_dict(
    rp_id: str,
    resource_arn: str,
    account_id: str = ACCT1,
    *,
    created_at: str = "2026-12-20T00:00:00Z",
    delete_at: str | None = None,
    kms_key_arn: str | None = None,
) -> dict[str, Any]:
    return {
        "arn": f"arn:aws:backup:us-east-1:{account_id}:recovery-point:{rp_id}",
        "resource_arn": resource_arn,
        "created_at": created_at,
        "delete_at": delete_at,
        "kms_key_arn": kms_key_arn,
    }


def account_dict(
    account_id: str = ACCT1,
    name: str = "prod",
    *,
    org_member: bool | None = None,
    management_account_id: str | None = None,
    scps: list[list[dict[str, Any]]] | None = None,
    delegated_admin_for: list[str] | None = None,
    org_services: dict[str, Any] | None = None,
    principals: list[dict[str, Any]] | None = None,
    keys: list[dict[str, Any]] | None = None,
    vaults: list[dict[str, Any]] | None = None,
    stores: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "account_id": account_id,
        "name": name,
        "org_member": org_member,
        "management_account_id": management_account_id,
        "scps": scps,
        "delegated_admin_for": delegated_admin_for,
        "org_services": org_services,
        "principals": principals or [],
        "keys": keys or [],
        "vaults": vaults or [],
        "stores": stores or [],
    }


def snapshot_dict(
    *accounts: dict[str, Any],
    collected_at: str = NOW,
    warnings: list[str] | None = None,
    regions: list[str] | None = None,
    schema_version: int = 1,
) -> dict[str, Any]:
    return {
        "schema_version": schema_version,
        "collected_at": collected_at,
        "warnings": warnings or [],
        "regions": regions if regions is not None else [],
        "accounts": list(accounts),
    }
