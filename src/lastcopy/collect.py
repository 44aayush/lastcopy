"""Read-only AWS collector producing schema_version 1 snapshots."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sys
from typing import Any, Callable
import urllib.parse

from lastcopy import BOTO3_HINT
from lastcopy.model import SnapshotError, parse_snapshot
from lastcopy.org import IDENTITY_CENTER, STACKSETS
from lastcopy.private_file import replace_private

POLICY: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "LastcopyReadOnly",
            "Effect": "Allow",
            "Action": [
                "backup:GetBackupVaultAccessPolicy",
                "backup:ListBackupVaults",
                "backup:ListRecoveryPointsByBackupVault",
                "dynamodb:DescribeContinuousBackups",
                "dynamodb:DescribeTable",
                "dynamodb:GetResourcePolicy",
                "dynamodb:ListBackups",
                "dynamodb:ListTables",
                "ec2:DescribeLockedSnapshots",
                "ec2:DescribeSnapshots",
                "ec2:DescribeVolumes",
                "iam:GetAccountAuthorizationDetails",
                "iam:GetLoginProfile",
                "iam:ListAccessKeys",
                "iam:ListMFADevices",
                "kms:DescribeKey",
                "kms:GetKeyPolicy",
                "kms:ListKeys",
                "organizations:DescribeOrganization",
                "organizations:DescribePolicy",
                "organizations:ListAWSServiceAccessForOrganization",
                "organizations:ListDelegatedAdministrators",
                "organizations:ListParents",
                "organizations:ListPoliciesForTarget",
                "rds:DescribeDBInstanceAutomatedBackups",
                "rds:DescribeDBInstances",
                "rds:DescribeDBSnapshots",
                "s3:GetBucketLocation",
                "s3:GetBucketObjectLockConfiguration",
                "s3:GetBucketPolicy",
                "s3:GetBucketVersioning",
                "s3:GetEncryptionConfiguration",
                "s3:GetReplicationConfiguration",
                "s3:ListAllMyBuckets",
                "sts:GetCallerIdentity",
            ],
            "Resource": "*",
        }
    ],
}


class CollectionError(RuntimeError):
    """Raised when a fatal AWS collection or configuration error occurs."""


def _import_boto() -> tuple[Any, Any, tuple[type[Exception], ...]]:
    try:
        import boto3
        from botocore.config import Config
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError as exc:
        raise CollectionError(BOTO3_HINT) from exc
    return boto3, Config, (ClientError, BotoCoreError)


def _iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _error_code(exc: Exception) -> str:
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):
        err = resp.get("Error")
        if isinstance(err, dict):
            code = err.get("Code")
            if isinstance(code, str) and code:
                return code
    return type(exc).__name__


def _unreadable_identity_doc() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "*",
                "Resource": "*",
                "Condition": {"Null": {"lastcopy:unreadable": "true"}},
            }
        ],
    }


def _unreadable_trust_doc() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "*",
                "Condition": {"Null": {"lastcopy:unreadable": "true"}},
            }
        ],
    }


def _unreadable_resource_doc() -> dict[str, Any]:
    return {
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
    }


def _decode_policy_doc(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
        try:
            parsed = json.loads(urllib.parse.unquote(raw))
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return None
    return None


def _paginate(client: Any, operation: str, result_key: str, **kwargs: Any) -> list[Any]:
    items: list[Any] = []
    if client.can_paginate(operation):
        paginator = client.get_paginator(operation)
        for page in paginator.paginate(**kwargs):
            items.extend(page.get(result_key, []))
        return items

    call_kwargs = dict(kwargs)
    while True:
        resp = getattr(client, operation)(**call_kwargs)
        items.extend(resp.get(result_key, []))
        token = resp.get("NextToken")
        if not token:
            break
        call_kwargs["NextToken"] = token
    return items


def _paginate_pages(client: Any, operation: str, **kwargs: Any) -> list[dict[str, Any]]:
    if client.can_paginate(operation):
        paginator = client.get_paginator(operation)
        return list(paginator.paginate(**kwargs))
    return [getattr(client, operation)(**kwargs)]


def _list_dynamodb_backups(ddb: Any, table_name: str) -> list[dict[str, Any]]:
    if ddb.can_paginate("list_backups"):
        return _paginate(
            ddb,
            "list_backups",
            "BackupSummaries",
            TableName=table_name,
            BackupType="USER",
        )
    items: list[dict[str, Any]] = []
    call_kwargs: dict[str, Any] = {"TableName": table_name, "BackupType": "USER"}
    while True:
        resp = ddb.list_backups(**call_kwargs)
        items.extend(resp.get("BackupSummaries", []))
        last = resp.get("LastEvaluatedBackupArn")
        if not last:
            break
        call_kwargs["ExclusiveStartBackupArn"] = last
    return items


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _arn_region(arn: str, default_region: str) -> str:
    if arn.startswith("arn:"):
        parts = arn.split(":", 5)
        if len(parts) >= 4 and parts[3]:
            return parts[3]
    return default_region


def _resolve_kms_key(
    raw_key: str | None,
    resource_arn: str,
    region: str,
    get_client: Callable[[str, str], Any],
    known_keys: dict[tuple[str, str], str],
    resolved_cache: dict[tuple[str, str], str],
    warnings: list[str],
    error_types: tuple[type[Exception], ...],
    context: str,
) -> str | None:
    if not raw_key:
        return None
    if raw_key.startswith("arn:") and ":key/" in raw_key:
        return raw_key

    target_region = _arn_region(raw_key, region)
    cache_key = (target_region, raw_key)
    if cache_key in resolved_cache:
        cached = resolved_cache[cache_key]
        return cached if cached else f"unknown-key:{resource_arn}"
    if cache_key in known_keys:
        arn = known_keys[cache_key]
        resolved_cache[cache_key] = arn
        return arn

    try:
        kms = get_client("kms", target_region)
        meta = kms.describe_key(KeyId=raw_key).get("KeyMetadata", {})
        arn = meta.get("Arn")
        if isinstance(arn, str) and arn:
            resolved_cache[cache_key] = arn
            return arn
    except (*error_types, NotImplementedError) as exc:
        warnings.append(
            f"KMS DescribeKey failed for {raw_key} ({context}, {target_region}): {_error_code(exc)}; treating key as unknown"
        )
    else:
        warnings.append(
            f"KMS key {raw_key} ({context}, {target_region}) could not be resolved; treating key as unknown"
        )
    resolved_cache[cache_key] = ""
    return f"unknown-key:{resource_arn}"


def _collect_iam(
    iam: Any,
    warnings: list[str],
    error_types: tuple[type[Exception], ...],
) -> list[dict[str, Any]]:
    try:
        pages = _paginate_pages(iam, "get_account_authorization_details")
    except (*error_types, NotImplementedError) as exc:
        raise CollectionError(
            f"Fatal: iam:GetAccountAuthorizationDetails failed ({_error_code(exc)}): {exc}"
        ) from exc

    users_raw: list[dict[str, Any]] = []
    groups_by_name: dict[str, dict[str, Any]] = {}
    roles_raw: list[dict[str, Any]] = []
    managed_policies: dict[str, dict[str, Any]] = {}
    unparsed_policies: set[str] = set()

    for page in pages:
        users_raw.extend(page.get("UserDetailList", []))
        for grp in page.get("GroupDetailList", []):
            gname = grp.get("GroupName")
            if gname:
                groups_by_name[gname] = grp
        roles_raw.extend(page.get("RoleDetailList", []))
        for pol in page.get("Policies", []):
            arn = pol.get("Arn")
            if not arn:
                continue
            default_vid = pol.get("DefaultVersionId")
            versions = pol.get("PolicyVersionList", [])
            chosen_doc: dict[str, Any] | None = None
            for ver in versions:
                if ver.get("IsDefaultVersion") or (
                    default_vid and ver.get("VersionId") == default_vid
                ):
                    chosen_doc = _decode_policy_doc(ver.get("Document"))
                    break
            if chosen_doc is not None:
                managed_policies[arn] = chosen_doc
            elif versions:
                warnings.append(
                    f"IAM managed policy {arn} default version could not be parsed; treating as conditional allow"
                )
                managed_policies[arn] = _unreadable_identity_doc()
                unparsed_policies.add(arn)

    def _attached_policy_entries(
        attached: list[dict[str, Any]], owner_label: str
    ) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        for item in attached:
            pol_arn = item.get("PolicyArn")
            pol_name = item.get("PolicyName") or pol_arn or ""
            if not pol_arn:
                continue
            doc = managed_policies.get(pol_arn)
            if doc is None:
                warnings.append(
                    f"IAM managed policy {pol_arn} attached to {owner_label} was not returned by GetAccountAuthorizationDetails; treating as conditional allow"
                )
                doc = _unreadable_identity_doc()
            entries.append({"name": pol_name, "arn": pol_arn, "document": doc})
        return entries

    def _boundary_info(
        raw_boundary: dict[str, Any] | None, owner_label: str
    ) -> tuple[dict[str, Any] | None, str | None]:
        if not raw_boundary:
            return None, None
        pb_arn = raw_boundary.get("PermissionsBoundaryArn")
        if not pb_arn:
            return None, None
        doc = managed_policies.get(pb_arn)
        # A boundary only restricts, so a conditional stand-in would make verdicts safer: drop it.
        if doc is None or pb_arn in unparsed_policies:
            warnings.append(
                f"IAM permissions boundary {pb_arn} on {owner_label} could not be read; ignoring it, results may over-report"
            )
            return None, None
        return doc, pb_arn

    principals: list[dict[str, Any]] = []

    for u in users_raw:
        uname = u["UserName"]
        uarn = u["Arn"]
        pols: list[dict[str, Any]] = []
        seen_managed: set[str] = set()

        for ip in u.get("UserPolicyList", []):
            doc = _decode_policy_doc(ip.get("PolicyDocument"))
            if doc is None:
                warnings.append(
                    f"IAM inline policy {ip.get('PolicyName')} on user {uname} could not be parsed; treating as conditional allow"
                )
                doc = _unreadable_identity_doc()
            pols.append({"name": ip.get("PolicyName", ""), "arn": None, "document": doc})

        for entry in _attached_policy_entries(u.get("AttachedManagedPolicies", []), f"user {uname}"):
            if entry["arn"] not in seen_managed:
                seen_managed.add(entry["arn"])
                pols.append(entry)

        user_groups: list[str] | None = []
        seen_group_arns: set[str] = set()
        for gname in u.get("GroupList", []):
            grp = groups_by_name.get(gname)
            if grp is None:
                user_groups = None
                warnings.append(
                    f"IAM group {gname} for user {uname} was not returned by GetAccountAuthorizationDetails; treating as conditional allow"
                )
                pols.append(
                    {
                        "name": f"{gname}/unreadable",
                        "arn": None,
                        "document": _unreadable_identity_doc(),
                    }
                )
                continue
            g_arn = grp.get("Arn")
            if user_groups is not None:
                if isinstance(g_arn, str) and g_arn:
                    if g_arn not in seen_group_arns:
                        seen_group_arns.add(g_arn)
                        user_groups.append(g_arn)
                else:
                    user_groups = None
            for gp in grp.get("GroupPolicyList", []):
                doc = _decode_policy_doc(gp.get("PolicyDocument"))
                if doc is None:
                    warnings.append(
                        f"IAM group policy {gname}/{gp.get('PolicyName')} could not be parsed; treating as conditional allow"
                    )
                    doc = _unreadable_identity_doc()
                pols.append(
                    {
                        "name": f"{gname}/{gp.get('PolicyName', '')}",
                        "arn": None,
                        "document": doc,
                    }
                )
            for entry in _attached_policy_entries(grp.get("AttachedManagedPolicies", []), f"group {gname}"):
                if entry["arn"] not in seen_managed:
                    seen_managed.add(entry["arn"])
                    pols.append(entry)

        boundary, boundary_arn = _boundary_info(u.get("PermissionsBoundary"), f"user {uname}")

        try:
            keys_meta = _paginate(iam, "list_access_keys", "AccessKeyMetadata", UserName=uname)
            access_keys = sum(1 for k in keys_meta if k.get("Status") == "Active")
        except (*error_types, NotImplementedError) as exc:
            warnings.append(f"IAM ListAccessKeys failed for user {uname}: {_error_code(exc)}")
            access_keys = 1

        try:
            mfa_devices = _paginate(iam, "list_mfa_devices", "MFADevices", UserName=uname)
            mfa: bool | None = len(mfa_devices) > 0
        except (*error_types, NotImplementedError) as exc:
            warnings.append(f"IAM ListMFADevices failed for user {uname}: {_error_code(exc)}")
            mfa = None

        try:
            iam.get_login_profile(UserName=uname)
            console_password = True
        except (*error_types, NotImplementedError) as exc:
            code = _error_code(exc)
            if code == "NoSuchEntity":
                console_password = False
            else:
                warnings.append(f"IAM GetLoginProfile failed for user {uname}: {code}")
                console_password = True

        principals.append(
            {
                "arn": uarn,
                "type": "user",
                "name": uname,
                "policies": pols,
                "groups": user_groups,
                "boundary": boundary,
                "boundary_arn": boundary_arn,
                "trust": None,
                "access_keys": access_keys,
                "console_password": console_password,
                "mfa": mfa,
            }
        )

    for r in roles_raw:
        rarn = r["Arn"]
        rpath = r.get("Path", "")
        if ":role/aws-service-role/" in rarn or rpath.startswith("/aws-service-role/"):
            continue
        rname = r["RoleName"]
        pols = []
        for ip in r.get("RolePolicyList", []):
            doc = _decode_policy_doc(ip.get("PolicyDocument"))
            if doc is None:
                warnings.append(
                    f"IAM inline policy {ip.get('PolicyName')} on role {rname} could not be parsed; treating as conditional allow"
                )
                doc = _unreadable_identity_doc()
            pols.append({"name": ip.get("PolicyName", ""), "arn": None, "document": doc})
        pols.extend(_attached_policy_entries(r.get("AttachedManagedPolicies", []), f"role {rname}"))

        boundary, boundary_arn = _boundary_info(r.get("PermissionsBoundary"), f"role {rname}")
        raw_trust = r.get("AssumeRolePolicyDocument")
        trust = _decode_policy_doc(raw_trust) if raw_trust is not None else None
        if trust is None:
            warnings.append(
                f"IAM trust policy on role {rname} is missing or could not be parsed; treating as conditional allow"
            )
            trust = _unreadable_trust_doc()

        principals.append(
            {
                "arn": rarn,
                "type": "role",
                "name": rname,
                "policies": pols,
                "groups": None,
                "boundary": boundary,
                "boundary_arn": boundary_arn,
                "trust": trust,
                "access_keys": 0,
                "console_password": False,
                "mfa": None,
            }
        )

    return principals


def _collect_organizations(
    org: Any,
    account_id: str,
    warnings: list[str],
    error_types: tuple[type[Exception], ...],
) -> tuple[bool | None, str | None, list[list[dict[str, Any]]] | None]:
    try:
        desc = org.describe_organization()
    except (*error_types, NotImplementedError) as exc:
        code = _error_code(exc)
        if code == "AWSOrganizationsNotInUseException":
            return False, None, None
        warnings.append(
            f"Organizations DescribeOrganization failed ({code}); SCPs not collected and results may over-report"
        )
        return None, None, None

    master_id = (desc.get("Organization") or {}).get("MasterAccountId") or None
    if master_id == account_id:
        return False, master_id, None

    org_member = True
    try:
        # Walk from the account up to the organization root, then reverse so levels go root -> OU -> account.
        targets_bottom_up: list[str] = [account_id]
        seen: set[str] = {account_id}
        cur = account_id
        while True:
            parents = _paginate(org, "list_parents", "Parents", ChildId=cur)
            if not parents:
                break
            parent = parents[0]
            parent_id = parent["Id"]
            if parent_id in seen:
                break
            seen.add(parent_id)
            targets_bottom_up.append(parent_id)
            if parent.get("Type") == "ROOT":
                break
            cur = parent_id

        scps: list[list[dict[str, Any]]] = []
        for target_id in reversed(targets_bottom_up):
            pol_summaries = _paginate(
                org,
                "list_policies_for_target",
                "Policies",
                TargetId=target_id,
                Filter="SERVICE_CONTROL_POLICY",
            )
            if not pol_summaries:
                warnings.append(
                    f"Organizations SCP list for target {target_id} came back empty; SCPs set to null and results may over-report"
                )
                return org_member, master_id, None
            level_docs: list[dict[str, Any]] = []
            for summary in pol_summaries:
                pol_resp = org.describe_policy(PolicyId=summary["Id"])
                content = (pol_resp.get("Policy") or {}).get("Content")
                doc = _decode_policy_doc(content)
                if doc is None:
                    raise CollectionError(f"Unparseable SCP document for policy {summary['Id']}")
                level_docs.append(doc)
            scps.append(level_docs)
        return org_member, master_id, scps
    except (*error_types, CollectionError, NotImplementedError) as exc:
        warnings.append(
            f"Organizations SCP collection failed ({_error_code(exc)}); SCPs set to null and results may over-report"
        )
        return org_member, master_id, None


def _collect_org_administrators(
    org: Any,
    account_id: str,
    org_member: bool | None,
    warnings: list[str],
    error_types: tuple[type[Exception], ...],
) -> tuple[list[str] | None, dict[str, Any] | None]:
    """Return (services this account administers for its organisation, organisation settings)."""
    if org_member is None:
        return None, None
    admins: dict[str, list[str]] = {}
    try:
        for service in (STACKSETS, IDENTITY_CENTER):
            for admin in _paginate(
                org,
                "list_delegated_administrators",
                "DelegatedAdministrators",
                ServicePrincipal=service,
            ):
                admins.setdefault(admin["Id"], []).append(service)
    except (*error_types, NotImplementedError) as exc:
        if org_member and _is_not_org_administrator(exc):
            return [], None
        warnings.append(
            f"Organizations ListDelegatedAdministrators failed ({_error_code(exc)}); "
            "takeover of member accounts by delegated administrators is uncertain"
        )
        return None, None

    trusted: list[str] | None = None
    try:
        trusted = [
            item["ServicePrincipal"]
            for item in _paginate(
                org, "list_aws_service_access_for_organization", "EnabledServicePrincipals"
            )
        ]
    except (*error_types, NotImplementedError) as exc:
        warnings.append(
            f"Organizations ListAWSServiceAccessForOrganization failed ({_error_code(exc)}); "
            "takeover through StackSets may be over-reported"
        )
    return admins.get(account_id, []), {"trusted": trusted, "delegated_admins": admins}


def _is_not_org_administrator(exc: Exception) -> bool:
    """True if AWS refused because of what this account is, not because of an IAM policy.

    Only the management account and delegated administrators may list delegated administrators.
    A missing IAM permission reads "... is not authorized to perform ..." instead, and leaves
    the question open.
    """
    resp = getattr(exc, "response", None)
    message = (resp.get("Error") or {}).get("Message") if isinstance(resp, dict) else None
    return (
        _error_code(exc) == "AccessDeniedException"
        and isinstance(message, str)
        and "don't have permissions to access this resource" in message
    )


def _fetch_kms_key_entry(
    kms: Any,
    key_id_or_arn: str,
    fallback_arn: str,
    region: str,
    known_keys: dict[tuple[str, str], str],
    seen_key_arns: set[str],
    warnings: list[str],
    error_types: tuple[type[Exception], ...],
) -> dict[str, Any] | None:
    key_id = "" if key_id_or_arn.startswith("arn:") else key_id_or_arn
    key_arn = fallback_arn
    manager = "CUSTOMER"
    origin = "AWS_KMS"
    try:
        meta = kms.describe_key(KeyId=key_id_or_arn).get("KeyMetadata", {})
        key_arn = meta.get("Arn") or key_arn
        key_id = meta.get("KeyId") or key_id
        if meta.get("KeyState") == "PendingDeletion":
            warnings.append(
                f"KMS key {key_arn or key_id} in {region} is pending deletion (skipped; may indicate an attack in progress)"
            )
            if key_arn:
                seen_key_arns.add(key_arn)
            return None
        manager = meta.get("KeyManager") or "CUSTOMER"
        origin = meta.get("Origin") or "AWS_KMS"
    except (*error_types, NotImplementedError) as exc:
        # Imported key material can be deleted at once, so an unknown origin is assumed EXTERNAL.
        origin = "EXTERNAL"
        warnings.append(
            f"KMS DescribeKey failed for {key_arn or key_id_or_arn} in {region}: {_error_code(exc)}; assuming a customer key with imported material"
        )

    if not key_arn:
        return None
    seen_key_arns.add(key_arn)
    if key_id:
        known_keys[(region, key_id)] = key_arn

    policy_doc: dict[str, Any] | None = None
    try:
        pol_resp = kms.get_key_policy(KeyId=key_arn, PolicyName="default")
        raw_pol = pol_resp.get("Policy")
        policy_doc = _decode_policy_doc(raw_pol)
        if raw_pol is None or policy_doc is None:
            warnings.append(
                f"KMS key policy for {key_arn} in {region} could not be parsed; treating as conditional allow"
            )
            policy_doc = _unreadable_resource_doc()
    except (*error_types, NotImplementedError) as exc:
        warnings.append(
            f"KMS GetKeyPolicy failed for {key_arn} in {region}: {_error_code(exc)}"
        )
        policy_doc = _unreadable_resource_doc()

    return {
        "arn": key_arn,
        "manager": manager,
        "origin": origin,
        "policy": policy_doc,
    }


def _collect_kms_region(
    kms: Any,
    region: str,
    known_keys: dict[tuple[str, str], str],
    seen_key_arns: set[str],
    warnings: list[str],
    error_types: tuple[type[Exception], ...],
) -> list[dict[str, Any]]:
    try:
        key_items = _paginate(kms, "list_keys", "Keys")
    except (*error_types, NotImplementedError) as exc:
        warnings.append(f"KMS ListKeys failed in {region}: {_error_code(exc)}")
        return []

    keys: list[dict[str, Any]] = []
    for item in key_items:
        key_id = item.get("KeyId", "")
        key_arn = item.get("KeyArn", "")
        entry = _fetch_kms_key_entry(
            kms,
            key_id or key_arn,
            key_arn,
            region,
            known_keys,
            seen_key_arns,
            warnings,
            error_types,
        )
        if entry is not None:
            keys.append(entry)
    return keys


def _collect_s3(
    get_client: Callable[[str, str], Any],
    default_region: str,
    known_keys: dict[tuple[str, str], str],
    resolved_kms: dict[tuple[str, str], str],
    resource_created_at: dict[str, datetime],
    warnings: list[str],
    error_types: tuple[type[Exception], ...],
) -> list[dict[str, Any]]:
    s3_global = get_client("s3", default_region)
    try:
        buckets = _paginate(s3_global, "list_buckets", "Buckets")
    except (*error_types, NotImplementedError) as exc:
        warnings.append(f"S3 ListBuckets failed: {_error_code(exc)}")
        return []

    stores: list[dict[str, Any]] = []
    for b in buckets:
        bname = b["Name"]
        barn = f"arn:aws:s3:::{bname}"
        if isinstance(b.get("CreationDate"), datetime):
            resource_created_at[barn] = b["CreationDate"]

        try:
            loc = s3_global.get_bucket_location(Bucket=bname).get("LocationConstraint")
            if not loc:
                bucket_region = "us-east-1"
            elif loc == "EU":
                bucket_region = "eu-west-1"
            else:
                bucket_region = loc
            store_region: str | None = bucket_region
        except (*error_types, NotImplementedError) as exc:
            warnings.append(
                f"S3 GetBucketLocation failed for bucket {bname}: {_error_code(exc)}; using {default_region}"
            )
            bucket_region = default_region
            store_region = None

        s3 = get_client("s3", bucket_region)

        versioning = "Off"
        mfa_delete = False
        try:
            ver = s3.get_bucket_versioning(Bucket=bname)
            status = ver.get("Status")
            if status in ("Enabled", "Suspended"):
                versioning = status
            mfa_delete = ver.get("MFADelete") == "Enabled"
        except (*error_types, NotImplementedError) as exc:
            warnings.append(f"S3 GetBucketVersioning failed for bucket {bname}: {_error_code(exc)}")

        object_lock: dict[str, Any] | None = None
        try:
            lock_cfg = s3.get_object_lock_configuration(Bucket=bname).get("ObjectLockConfiguration", {})
            if lock_cfg.get("ObjectLockEnabled") == "Enabled":
                default_ret = (lock_cfg.get("Rule") or {}).get("DefaultRetention")
                if isinstance(default_ret, dict) and default_ret.get("Mode") in ("COMPLIANCE", "GOVERNANCE"):
                    if default_ret.get("Days") is not None:
                        days = int(default_ret["Days"])
                        object_lock = {"mode": default_ret["Mode"], "days": days}
                    elif default_ret.get("Years") is not None:
                        days = int(default_ret["Years"]) * 365
                        object_lock = {"mode": default_ret["Mode"], "days": days}
                    else:
                        warnings.append(
                            f"S3 bucket {bname} has Object Lock enabled without Days or Years default retention"
                        )
                else:
                    warnings.append(
                        f"S3 bucket {bname} has Object Lock enabled without a default retention rule"
                    )
        except (*error_types, NotImplementedError) as exc:
            code = _error_code(exc)
            if code != "ObjectLockConfigurationNotFoundError":
                warnings.append(
                    f"S3 GetObjectLockConfiguration failed for bucket {bname}: {code}"
                )

        kms_key_arn: str | None = None
        try:
            enc_cfg = s3.get_bucket_encryption(Bucket=bname).get(
                "ServerSideEncryptionConfiguration", {}
            )
            for rule in enc_cfg.get("Rules", []):
                default_sse = rule.get("ApplyServerSideEncryptionByDefault") or {}
                raw_key_id = default_sse.get("KMSMasterKeyID")
                if raw_key_id:
                    kms_key_arn = _resolve_kms_key(
                        raw_key_id,
                        barn,
                        bucket_region,
                        get_client,
                        known_keys,
                        resolved_kms,
                        warnings,
                        error_types,
                        f"S3 bucket {bname}",
                    )
                    break
        except (*error_types, NotImplementedError) as exc:
            code = _error_code(exc)
            if code != "ServerSideEncryptionConfigurationNotFoundError":
                warnings.append(f"S3 GetBucketEncryption failed for bucket {bname}: {code}")
                kms_key_arn = f"unknown-key:{barn}"

        policy_doc: dict[str, Any] | None = None
        try:
            pol_resp = s3.get_bucket_policy(Bucket=bname)
            raw_pol = pol_resp.get("Policy")
            policy_doc = _decode_policy_doc(raw_pol)
            if raw_pol is not None and policy_doc is None:
                warnings.append(
                    f"S3 bucket policy for {bname} could not be parsed; treating as conditional allow"
                )
                policy_doc = _unreadable_resource_doc()
        except (*error_types, NotImplementedError) as exc:
            code = _error_code(exc)
            if code != "NoSuchBucketPolicy":
                warnings.append(f"S3 GetBucketPolicy failed for bucket {bname}: {code}")
                policy_doc = _unreadable_resource_doc()

        replicates_to: list[dict[str, Any]] = []
        seen_reps: set[str] = set()
        try:
            rep_cfg = s3.get_bucket_replication(Bucket=bname).get(
                "ReplicationConfiguration", {}
            )
            for rule in rep_cfg.get("Rules", []):
                if rule.get("Status") != "Enabled":
                    continue
                dest_bucket = (rule.get("Destination") or {}).get("Bucket")
                if isinstance(dest_bucket, str) and dest_bucket:
                    dest_arn = (
                        dest_bucket
                        if dest_bucket.startswith("arn:")
                        else f"arn:aws:s3:::{dest_bucket}"
                    )
                    if dest_arn not in seen_reps:
                        seen_reps.add(dest_arn)
                        replicates_to.append({"arn": dest_arn, "complete": False})
        except (*error_types, NotImplementedError) as exc:
            code = _error_code(exc)
            if code != "ReplicationConfigurationNotFoundError":
                warnings.append(f"S3 GetBucketReplication failed for bucket {bname}: {code}")

        stores.append(
            {
                "type": "s3",
                "arn": barn,
                "name": bname,
                "region": store_region,
                "kms_key_arn": kms_key_arn,
                "versioning": versioning,
                "mfa_delete": mfa_delete,
                "object_lock": object_lock,
                "policy": policy_doc,
                "replicates_to": replicates_to,
            }
        )

    return stores


def _collect_rds_region(
    get_client: Callable[[str, str], Any],
    region: str,
    known_keys: dict[tuple[str, str], str],
    resolved_kms: dict[tuple[str, str], str],
    resource_created_at: dict[str, datetime],
    warnings: list[str],
    error_types: tuple[type[Exception], ...],
    skipped_cluster_members: list[str],
) -> list[dict[str, Any]]:
    rds = get_client("rds", region)
    try:
        instances = _paginate(rds, "describe_db_instances", "DBInstances")
    except (*error_types, NotImplementedError) as exc:
        warnings.append(f"RDS DescribeDBInstances failed in {region}: {_error_code(exc)}")
        return []

    by_id: dict[str, dict[str, Any]] = {}
    by_arn: dict[str, dict[str, Any]] = {}
    inst_resource_ids: dict[str, str] = {}
    stores: list[dict[str, Any]] = []

    for inst in instances:
        db_id = inst.get("DBInstanceIdentifier", "")
        engine = str(inst.get("Engine", ""))
        if inst.get("DBClusterIdentifier") or engine.startswith("aurora"):
            skipped_cluster_members.append(db_id)
            continue

        db_arn = inst["DBInstanceArn"]
        if isinstance(inst.get("InstanceCreateTime"), datetime):
            resource_created_at[db_arn] = inst["InstanceCreateTime"]
        dbi_rid = inst.get("DbiResourceId")
        if isinstance(dbi_rid, str) and dbi_rid:
            inst_resource_ids[db_id] = dbi_rid
        if inst.get("StorageEncrypted") and not inst.get("KmsKeyId"):
            kms_arn: str | None = f"unknown-key:{db_arn}"
            warnings.append(
                f"RDS instance {db_id} in {region} has StorageEncrypted=true without KmsKeyId; treating key as unknown"
            )
        else:
            kms_arn = _resolve_kms_key(
                inst.get("KmsKeyId"),
                db_arn,
                region,
                get_client,
                known_keys,
                resolved_kms,
                warnings,
                error_types,
                f"RDS instance {db_id}",
            )
        store: dict[str, Any] = {
            "type": "rds",
            "arn": db_arn,
            "name": db_id,
            "kms_key_arn": kms_arn,
            "deletion_protection": bool(inst.get("DeletionProtection", False)),
            "automated_backup_days": int(inst.get("BackupRetentionPeriod", 0) or 0),
            "automated_backup_arn": None,
            "snapshots": [],
        }
        stores.append(store)
        by_id[db_id] = store
        by_arn[db_arn] = store

    if not stores:
        return []

    try:
        auto_backups = _paginate(
            rds, "describe_db_instance_automated_backups", "DBInstanceAutomatedBackups"
        )
        for ab in auto_backups:
            ab_arn = ab.get("DBInstanceAutomatedBackupsArn")
            if not ab_arn:
                continue
            target = by_arn.get(ab.get("DBInstanceArn", "")) or by_id.get(
                ab.get("DBInstanceIdentifier", "")
            )
            if target is not None and target["automated_backup_arn"] is None:
                target["automated_backup_arn"] = ab_arn
    except (*error_types, NotImplementedError) as exc:
        warnings.append(
            f"RDS DescribeDBInstanceAutomatedBackups failed in {region}: {_error_code(exc)}"
        )

    try:
        snaps = _paginate(
            rds, "describe_db_snapshots", "DBSnapshots", SnapshotType="manual"
        )
        for snap in snaps:
            if snap.get("Status") != "available":
                continue
            db_id = snap.get("DBInstanceIdentifier", "")
            target = by_id.get(db_id)
            if target is None:
                continue
            expected_rid = inst_resource_ids.get(db_id)
            snap_rid = snap.get("DbiResourceId")
            if expected_rid and isinstance(snap_rid, str) and snap_rid and snap_rid != expected_rid:
                warnings.append(
                    f"Ignored RDS snapshot {snap.get('DBSnapshotArn', '')} for {db_id} in {region}: DbiResourceId differs from instance"
                )
                continue
            created = snap.get("SnapshotCreateTime")
            if not isinstance(created, datetime):
                continue
            snap_arn = snap["DBSnapshotArn"]
            if snap.get("Encrypted") and not snap.get("KmsKeyId"):
                snap_kms: str | None = f"unknown-key:{snap_arn}"
                warnings.append(
                    f"RDS snapshot {snap.get('DBSnapshotIdentifier', '')} in {region} is encrypted without KmsKeyId; treating key as unknown"
                )
            else:
                snap_kms = _resolve_kms_key(
                    snap.get("KmsKeyId"),
                    snap_arn,
                    region,
                    get_client,
                    known_keys,
                    resolved_kms,
                    warnings,
                    error_types,
                    f"RDS snapshot {snap.get('DBSnapshotIdentifier', '')}",
                )
            target["snapshots"].append(
                {
                    "arn": snap_arn,
                    "created_at": _iso(created),
                    "kms_key_arn": snap_kms,
                }
            )
    except (*error_types, NotImplementedError) as exc:
        warnings.append(f"RDS DescribeDBSnapshots failed in {region}: {_error_code(exc)}")

    return stores


def _collect_dynamodb_region(
    get_client: Callable[[str, str], Any],
    region: str,
    account_id: str,
    known_keys: dict[tuple[str, str], str],
    resolved_kms: dict[tuple[str, str], str],
    resource_created_at: dict[str, datetime],
    warnings: list[str],
    error_types: tuple[type[Exception], ...],
) -> list[dict[str, Any]]:
    ddb = get_client("dynamodb", region)
    try:
        table_names = _paginate(ddb, "list_tables", "TableNames")
    except (*error_types, NotImplementedError) as exc:
        warnings.append(f"DynamoDB ListTables failed in {region}: {_error_code(exc)}")
        return []

    stores: list[dict[str, Any]] = []
    for tname in table_names:
        table_arn = f"arn:aws:dynamodb:{region}:{account_id}:table/{tname}"
        deletion_protection = False
        kms_key_arn: str | None = None
        try:
            tbl = ddb.describe_table(TableName=tname).get("Table", {})
            table_arn = tbl.get("TableArn") or table_arn
            if isinstance(tbl.get("CreationDateTime"), datetime):
                resource_created_at[table_arn] = tbl["CreationDateTime"]
            deletion_protection = bool(tbl.get("DeletionProtectionEnabled", False))
            sse = tbl.get("SSEDescription") or {}
            # ENABLING and DISABLING tables may still depend on the KMS key.
            if sse and sse.get("Status") != "DISABLED":
                if sse.get("KMSMasterKeyArn"):
                    kms_key_arn = _resolve_kms_key(
                        sse.get("KMSMasterKeyArn"),
                        table_arn,
                        region,
                        get_client,
                        known_keys,
                        resolved_kms,
                        warnings,
                        error_types,
                        f"DynamoDB table {tname}",
                    )
                elif sse.get("SSEType") == "KMS":
                    kms_key_arn = f"unknown-key:{table_arn}"
        except (*error_types, NotImplementedError) as exc:
            warnings.append(
                f"DynamoDB DescribeTable failed for {tname} in {region}: {_error_code(exc)}"
            )
            kms_key_arn = f"unknown-key:{table_arn}"

        pitr = False
        pitr_days = 35
        try:
            cb = ddb.describe_continuous_backups(TableName=tname).get(
                "ContinuousBackupsDescription", {}
            )
            pitr_desc = cb.get("PointInTimeRecoveryDescription") or {}
            pitr = pitr_desc.get("PointInTimeRecoveryStatus") == "ENABLED"
            raw_days = pitr_desc.get("RecoveryPeriodInDays")
            if isinstance(raw_days, int) and not isinstance(raw_days, bool) and raw_days >= 0:
                pitr_days = raw_days
        except (*error_types, NotImplementedError) as exc:
            warnings.append(
                f"DynamoDB DescribeContinuousBackups failed for {tname} in {region}: {_error_code(exc)}"
            )
            pitr_days = 1

        backups: list[dict[str, Any]] = []
        try:
            for bak in _list_dynamodb_backups(ddb, tname):
                if bak.get("BackupStatus") != "AVAILABLE":
                    continue
                created = bak.get("BackupCreationDateTime")
                if not isinstance(created, datetime):
                    continue
                backups.append(
                    {
                        "arn": bak["BackupArn"],
                        "created_at": _iso(created),
                    }
                )
        except (*error_types, NotImplementedError) as exc:
            warnings.append(
                f"DynamoDB ListBackups failed for {tname} in {region}: {_error_code(exc)}"
            )

        policy_doc: dict[str, Any] | None = None
        try:
            pol_resp = ddb.get_resource_policy(ResourceArn=table_arn)
            raw_pol = pol_resp.get("Policy")
            policy_doc = _decode_policy_doc(raw_pol)
            if raw_pol is not None and policy_doc is None:
                warnings.append(
                    f"DynamoDB resource policy for {tname} in {region} could not be parsed; treating as conditional allow"
                )
                policy_doc = _unreadable_resource_doc()
        except (*error_types, NotImplementedError) as exc:
            code = _error_code(exc)
            if code != "PolicyNotFoundException":
                warnings.append(
                    f"DynamoDB GetResourcePolicy failed for {tname} in {region}: {code}"
                )
                policy_doc = _unreadable_resource_doc()

        stores.append(
            {
                "type": "dynamodb",
                "arn": table_arn,
                "name": tname,
                "kms_key_arn": kms_key_arn,
                "deletion_protection": deletion_protection,
                "pitr": pitr,
                "pitr_days": pitr_days,
                "policy": policy_doc,
                "backups": backups,
            }
        )

    return stores


def _collect_ec2_region(
    get_client: Callable[[str, str], Any],
    region: str,
    account_id: str,
    known_keys: dict[tuple[str, str], str],
    resolved_kms: dict[tuple[str, str], str],
    resource_created_at: dict[str, datetime],
    warnings: list[str],
    error_types: tuple[type[Exception], ...],
) -> list[dict[str, Any]]:
    ec2 = get_client("ec2", region)
    try:
        volumes = _paginate(ec2, "describe_volumes", "Volumes")
    except (*error_types, NotImplementedError) as exc:
        warnings.append(f"EC2 DescribeVolumes failed in {region}: {_error_code(exc)}")
        return []

    by_vol_id: dict[str, dict[str, Any]] = {}
    stores: list[dict[str, Any]] = []
    for vol in volumes:
        vol_id = vol["VolumeId"]
        vol_arn = f"arn:aws:ec2:{region}:{account_id}:volume/{vol_id}"
        if isinstance(vol.get("CreateTime"), datetime):
            resource_created_at[vol_arn] = vol["CreateTime"]
        if vol.get("Encrypted"):
            if vol.get("KmsKeyId"):
                kms_arn: str | None = _resolve_kms_key(
                    vol.get("KmsKeyId"),
                    vol_arn,
                    region,
                    get_client,
                    known_keys,
                    resolved_kms,
                    warnings,
                    error_types,
                    f"EBS volume {vol_id}",
                )
            else:
                kms_arn = f"unknown-key:{vol_arn}"
                warnings.append(
                    f"EBS volume {vol_id} in {region} is encrypted without KmsKeyId; treating key as unknown"
                )
        else:
            kms_arn = None
        store: dict[str, Any] = {
            "type": "ebs",
            "arn": vol_arn,
            "name": vol_id,
            "kms_key_arn": kms_arn,
            "snapshots": [],
        }
        stores.append(store)
        by_vol_id[vol_id] = store

    if not stores:
        return []

    snaps_by_id: dict[str, dict[str, Any]] = {}
    try:
        snaps = _paginate(ec2, "describe_snapshots", "Snapshots", OwnerIds=["self"])
        for snap in snaps:
            if snap.get("State") != "completed":
                continue
            tags = {t.get("Key"): t.get("Value") for t in snap.get("Tags", [])}
            if "aws:backup:source-resource" in tags:
                continue
            vol_id = snap.get("VolumeId", "")
            target = by_vol_id.get(vol_id)
            if target is None:
                continue
            start_time = snap.get("StartTime")
            if not isinstance(start_time, datetime):
                continue
            snap_id = snap["SnapshotId"]
            snap_arn = f"arn:aws:ec2:{region}::snapshot/{snap_id}"
            if snap.get("Encrypted"):
                if snap.get("KmsKeyId"):
                    snap_kms: str | None = _resolve_kms_key(
                        snap.get("KmsKeyId"),
                        snap_arn,
                        region,
                        get_client,
                        known_keys,
                        resolved_kms,
                        warnings,
                        error_types,
                        f"EBS snapshot {snap_id}",
                    )
                else:
                    snap_kms = f"unknown-key:{snap_arn}"
                    warnings.append(
                        f"EBS snapshot {snap_id} in {region} is encrypted without KmsKeyId; treating key as unknown"
                    )
            else:
                snap_kms = None
            snap_entry: dict[str, Any] = {
                "arn": snap_arn,
                "created_at": _iso(start_time),
                "kms_key_arn": snap_kms,
                "lock": None,
            }
            target["snapshots"].append(snap_entry)
            snaps_by_id[snap_id] = snap_entry
    except (*error_types, NotImplementedError) as exc:
        warnings.append(f"EC2 DescribeSnapshots failed in {region}: {_error_code(exc)}")

    if snaps_by_id:
        try:
            locked = _paginate(ec2, "describe_locked_snapshots", "Snapshots")
            for item in locked:
                snap_entry = snaps_by_id.get(item.get("SnapshotId", ""))
                if snap_entry is None:
                    continue
                state = item.get("LockState")
                if state == "compliance":
                    mode: str | None = "compliance"
                elif state in ("compliance-cooloff", "governance"):
                    mode = "governance"
                else:
                    # "expired" or absent -> none
                    mode = None
                if mode is None:
                    snap_entry["lock"] = None
                else:
                    exp = item.get("LockExpiresOn")
                    snap_entry["lock"] = {
                        "mode": mode,
                        "expires_at": _iso(exp) if isinstance(exp, datetime) else None,
                    }
        except (*error_types, NotImplementedError) as exc:
            warnings.append(
                f"EC2 DescribeLockedSnapshots failed in {region}: {_error_code(exc)}"
            )

    return stores


def _collect_backup_region(
    get_client: Callable[[str, str], Any],
    region: str,
    known_keys: dict[tuple[str, str], str],
    resolved_kms: dict[tuple[str, str], str],
    resource_created_at: dict[str, datetime],
    collected_at: datetime,
    warnings: list[str],
    error_types: tuple[type[Exception], ...],
) -> list[dict[str, Any]]:
    backup = get_client("backup", region)
    try:
        vault_items = _paginate(backup, "list_backup_vaults", "BackupVaultList")
    except (*error_types, NotImplementedError) as exc:
        warnings.append(f"Backup ListBackupVaults failed in {region}: {_error_code(exc)}")
        return []

    vaults: list[dict[str, Any]] = []
    for v in vault_items:
        vname = v["BackupVaultName"]
        varn = v["BackupVaultArn"]
        locked = bool(v.get("Locked", False))
        raw_lock_date = v.get("LockDate")
        lock_date = _iso(raw_lock_date) if isinstance(raw_lock_date, datetime) else None
        raw_min_ret = v.get("MinRetentionDays")
        min_ret = int(raw_min_ret) if raw_min_ret is not None else None

        policy_doc: dict[str, Any] | None = None
        try:
            pol_resp = backup.get_backup_vault_access_policy(BackupVaultName=vname)
            raw_pol = pol_resp.get("Policy")
            policy_doc = _decode_policy_doc(raw_pol)
            if raw_pol is None or policy_doc is None:
                warnings.append(
                    f"Backup vault policy for {vname} in {region} could not be parsed; treating as conditional allow"
                )
                policy_doc = _unreadable_resource_doc()
        except (*error_types, NotImplementedError) as exc:
            code = _error_code(exc)
            if code != "ResourceNotFoundException":
                warnings.append(
                    f"Backup GetBackupVaultAccessPolicy failed for {vname} in {region}: {code}"
                )
                policy_doc = _unreadable_resource_doc()

        recovery_points: list[dict[str, Any]] = []
        try:
            raw_rps = _paginate(
                backup,
                "list_recovery_points_by_backup_vault",
                "RecoveryPoints",
                BackupVaultName=vname,
            )
            by_resource: dict[str, list[dict[str, Any]]] = {}
            for rp in raw_rps:
                if rp.get("Status") != "COMPLETED":
                    continue
                res_arn = rp.get("ResourceArn")
                if not res_arn:
                    continue
                created = rp.get("CreationDate")
                if not isinstance(created, datetime):
                    continue
                res_created = resource_created_at.get(res_arn)
                if res_created is not None and _as_utc(created) < _as_utc(res_created):
                    warnings.append(
                        f"Ignored backup recovery point {rp.get('RecoveryPointArn', '')} in {vname} created before resource {res_arn}"
                    )
                    continue
                by_resource.setdefault(res_arn, []).append(rp)

            for res_arn, rps in by_resource.items():
                rps.sort(
                    key=lambda item: _as_utc(item["CreationDate"]),
                    reverse=True,
                )
                for rp in rps[:5]:
                    created = rp["CreationDate"]
                    del_at = (rp.get("CalculatedLifecycle") or {}).get("DeleteAt")
                    if not isinstance(del_at, datetime):
                        del_after = (rp.get("Lifecycle") or {}).get("DeleteAfterDays")
                        if isinstance(del_after, (int, float)) and not isinstance(del_after, bool):
                            del_at = _as_utc(created) + timedelta(days=int(del_after))
                    if rp.get("IsEncrypted") is False:
                        kms_arn: str | None = None
                    elif rp.get("EncryptionKeyType") == "AWS_OWNED_KMS_KEY" and not rp.get(
                        "EncryptionKeyArn"
                    ):
                        kms_arn = None
                    elif rp.get("EncryptionKeyArn"):
                        kms_arn = _resolve_kms_key(
                            rp.get("EncryptionKeyArn"),
                            rp["RecoveryPointArn"],
                            region,
                            get_client,
                            known_keys,
                            resolved_kms,
                            warnings,
                            error_types,
                            f"Backup recovery point {rp.get('RecoveryPointArn', '')}",
                        )
                    else:
                        kms_arn = f"unknown-key:{rp['RecoveryPointArn']}"
                        warnings.append(
                            f"Backup recovery point {rp['RecoveryPointArn']} has unknown encryption key; treating key as unknown"
                        )
                    recovery_points.append(
                        {
                            "arn": rp["RecoveryPointArn"],
                            "resource_arn": res_arn,
                            "created_at": _iso(created),
                            "delete_at": _iso(del_at) if isinstance(del_at, datetime) else None,
                            "kms_key_arn": kms_arn,
                        }
                    )
        except (*error_types, NotImplementedError) as exc:
            warnings.append(
                f"Backup ListRecoveryPointsByBackupVault failed for {vname} in {region}: {_error_code(exc)}"
            )

        vaults.append(
            {
                "arn": varn,
                "name": vname,
                "locked": locked,
                "lock_date": lock_date,
                "min_retention_days": min_ret,
                "policy": policy_doc,
                "recovery_points": recovery_points,
            }
        )

    return vaults


def collect(
    session: Any,
    regions: list[str],
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Collect a schema_version 1 snapshot from AWS using read-only calls."""
    _, Config, error_types = _import_boto()
    retry_config = Config(retries={"max_attempts": 8, "mode": "standard"})

    unique_regions: list[str] = []
    for r in regions:
        if r and r not in unique_regions:
            unique_regions.append(r)
    if not unique_regions:
        default_reg = getattr(session, "region_name", None)
        if not default_reg:
            raise CollectionError("No regions provided and session has no default region")
        unique_regions = [default_reg]

    default_region = unique_regions[0]
    collected_at = now if now is not None else datetime.now(timezone.utc)
    if collected_at.tzinfo is None:
        collected_at = collected_at.replace(tzinfo=timezone.utc)
    else:
        collected_at = collected_at.astimezone(timezone.utc)

    clients: dict[tuple[str, str], Any] = {}

    def get_client(service: str, region_name: str) -> Any:
        key = (service, region_name)
        if key not in clients:
            clients[key] = session.client(service, region_name=region_name, config=retry_config)
        return clients[key]

    try:
        identity = get_client("sts", default_region).get_caller_identity()
        account_id = identity["Account"]
        caller_arn = identity["Arn"]
    except (*error_types, KeyError, NotImplementedError) as exc:
        raise CollectionError(
            f"Fatal: sts:GetCallerIdentity failed ({_error_code(exc)}): {exc}"
        ) from exc

    if not isinstance(caller_arn, str) or not caller_arn.startswith("arn:aws:"):
        raise CollectionError(
            f"Unsupported AWS partition in caller identity ARN {caller_arn!r}: only the commercial 'aws' partition (arn:aws:) is supported in v1"
        )

    warnings: list[str] = []
    principals = _collect_iam(get_client("iam", default_region), warnings, error_types)

    org = get_client("organizations", "us-east-1")
    org_member, management_account_id, scps = _collect_organizations(
        org, account_id, warnings, error_types
    )
    delegated_admin_for: list[str] | None = []
    org_services: dict[str, Any] | None = None
    if org_member is not False or management_account_id is not None:
        delegated_admin_for, org_services = _collect_org_administrators(
            org, account_id, org_member, warnings, error_types
        )

    keys: list[dict[str, Any]] = []
    known_keys: dict[tuple[str, str], str] = {}
    seen_key_arns: set[str] = set()
    resolved_kms: dict[tuple[str, str], str] = {}
    for region in unique_regions:
        keys.extend(
            _collect_kms_region(
                get_client("kms", region),
                region,
                known_keys,
                seen_key_arns,
                warnings,
                error_types,
            )
        )

    resource_created_at: dict[str, datetime] = {}
    stores: list[dict[str, Any]] = []
    stores.extend(
        _collect_s3(
            get_client,
            default_region,
            known_keys,
            resolved_kms,
            resource_created_at,
            warnings,
            error_types,
        )
    )

    skipped_cluster_members: list[str] = []
    for region in unique_regions:
        stores.extend(
            _collect_rds_region(
                get_client,
                region,
                known_keys,
                resolved_kms,
                resource_created_at,
                warnings,
                error_types,
                skipped_cluster_members,
            )
        )
        stores.extend(
            _collect_dynamodb_region(
                get_client,
                region,
                account_id,
                known_keys,
                resolved_kms,
                resource_created_at,
                warnings,
                error_types,
            )
        )
        stores.extend(
            _collect_ec2_region(
                get_client,
                region,
                account_id,
                known_keys,
                resolved_kms,
                resource_created_at,
                warnings,
                error_types,
            )
        )

    if skipped_cluster_members:
        warnings.append(
            f"Skipped {len(skipped_cluster_members)} RDS instance(s) in Aurora/DB clusters (not supported in v1)"
        )

    vaults: list[dict[str, Any]] = []
    for region in unique_regions:
        vaults.extend(
            _collect_backup_region(
                get_client,
                region,
                known_keys,
                resolved_kms,
                resource_created_at,
                collected_at,
                warnings,
                error_types,
            )
        )

    # Fetch any referenced customer KMS keys in this account outside the scanned regions.
    referenced_key_arns: list[str] = []
    for store in stores:
        k = store.get("kms_key_arn")
        if isinstance(k, str):
            referenced_key_arns.append(k)
        for snap in store.get("snapshots", []):
            sk = snap.get("kms_key_arn")
            if isinstance(sk, str):
                referenced_key_arns.append(sk)
    for vault in vaults:
        for rp in vault.get("recovery_points", []):
            rk = rp.get("kms_key_arn")
            if isinstance(rk, str):
                referenced_key_arns.append(rk)

    for key_arn in dict.fromkeys(referenced_key_arns):
        if key_arn in seen_key_arns or not key_arn.startswith("arn:aws:kms:"):
            continue
        parts = key_arn.split(":", 5)
        if len(parts) < 6 or parts[4] != account_id or not parts[5].startswith("key/"):
            continue
        key_region = parts[3]
        if not key_region:
            continue
        entry = _fetch_kms_key_entry(
            get_client("kms", key_region),
            key_arn,
            key_arn,
            key_region,
            known_keys,
            seen_key_arns,
            warnings,
            error_types,
        )
        if entry is not None:
            keys.append(entry)

    dedup_warnings = list(dict.fromkeys(warnings))
    return {
        "schema_version": 1,
        "collected_at": _iso(collected_at),
        "warnings": dedup_warnings,
        "regions": list(unique_regions),
        "accounts": [
            {
                "account_id": account_id,
                "name": account_id,
                "org_member": org_member,
                "management_account_id": management_account_id,
                "scps": scps,
                "delegated_admin_for": delegated_admin_for,
                "org_services": org_services,
                "principals": principals,
                "keys": keys,
                "vaults": vaults,
                "stores": stores,
            }
        ],
    }


def run(args: Any) -> int:
    """CLI entrypoint for `lastcopy collect`."""
    try:
        boto3, _, error_types = _import_boto()
    except CollectionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    profile = getattr(args, "profile", None)
    try:
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    except (*error_types, Exception) as exc:
        print(f"error: failed to create AWS session: {exc}", file=sys.stderr)
        return 2

    regions = getattr(args, "region", None)
    if not regions:
        if session.region_name:
            regions = [session.region_name]
        else:
            print(
                "error: no region specified and AWS session has no default region",
                file=sys.stderr,
            )
            return 2

    try:
        raw = collect(session, list(regions))
        snap = parse_snapshot(raw)
    except (CollectionError, SnapshotError, *error_types) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    replace_private(str(out_path), json.dumps(raw, indent=2) + "\n")

    for warning in snap.warnings:
        print(f"warning: {warning}", file=sys.stderr)

    acct = snap.accounts[0]
    print(
        f"Collected account {acct.account_id}: "
        f"{len(acct.principals)} principals, {len(acct.keys)} keys, "
        f"{len(acct.vaults)} vaults, {len(acct.stores)} stores -> {out_path}",
        file=sys.stderr,
    )
    return 0
