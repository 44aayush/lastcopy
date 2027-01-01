"""Snapshot data model, strict validation, parsing, and merging."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
import json
from typing import Any


class SnapshotError(ValueError):
    """Raised when a snapshot dict is malformed or snapshots cannot be merged."""


def account_of(arn: str) -> str:
    """Extract the AWS account ID from an ARN, or '' if absent (e.g. S3 buckets)."""
    parts = arn.split(":", 5)
    if len(parts) >= 5 and parts[0] == "arn":
        return parts[4]
    return ""


@dataclass
class Policy:
    """An IAM policy (inline, managed, or group-attached) on a principal."""

    name: str
    arn: str | None
    document: dict[str, Any]


@dataclass
class Principal:
    """An IAM user or role."""

    arn: str
    type: str
    name: str
    account_id: str = ""
    policies: list[Policy] = field(default_factory=list)
    groups: list[str] | None = None
    boundary: dict[str, Any] | None = None
    boundary_arn: str | None = None
    trust: dict[str, Any] | None = None
    access_keys: int = 0
    console_password: bool = False
    mfa: bool | None = None

    def __post_init__(self) -> None:
        if not self.account_id:
            self.account_id = account_of(self.arn)


@dataclass
class Key:
    """A KMS key."""

    arn: str
    account_id: str
    manager: str = "CUSTOMER"
    origin: str = "AWS_KMS"
    policy: dict[str, Any] | None = None


@dataclass
class RecoveryPoint:
    """An AWS Backup recovery point inside a backup vault."""

    arn: str
    resource_arn: str
    created_at: datetime
    delete_at: datetime | None = None
    kms_key_arn: str | None = None


@dataclass
class Vault:
    """An AWS Backup vault."""

    arn: str
    name: str
    account_id: str
    locked: bool = False
    lock_date: datetime | None = None
    min_retention_days: int | None = None
    policy: dict[str, Any] | None = None
    recovery_points: list[RecoveryPoint] = field(default_factory=list)


@dataclass
class ObjectLock:
    """S3 default Object Lock configuration."""

    mode: str
    days: int
    all_locked_until: datetime | None = None


@dataclass(frozen=True)
class S3Replica:
    """An S3 bucket replication destination."""

    arn: str
    complete: bool = False


@dataclass
class S3Store:
    """An S3 bucket store."""

    arn: str
    name: str
    account_id: str
    kms_key_arn: str | None = None
    versioning: str = "Off"
    mfa_delete: bool = False
    object_lock: ObjectLock | None = None
    policy: dict[str, Any] | None = None
    replicates_to: list[S3Replica] = field(default_factory=list)
    region: str | None = None
    type: str = "s3"


@dataclass
class RdsSnapshot:
    """A manual or automated RDS DB snapshot."""

    arn: str
    created_at: datetime
    kms_key_arn: str | None = None


@dataclass
class RdsStore:
    """An RDS DB instance store."""

    arn: str
    name: str
    account_id: str
    kms_key_arn: str | None = None
    deletion_protection: bool = False
    automated_backup_days: int = 0
    automated_backup_arn: str | None = None
    snapshots: list[RdsSnapshot] = field(default_factory=list)
    type: str = "rds"


@dataclass
class DynamoBackup:
    """An on-demand or AWS Backup-managed DynamoDB table backup."""

    arn: str
    created_at: datetime


@dataclass
class DynamoStore:
    """A DynamoDB table store."""

    arn: str
    name: str
    account_id: str
    kms_key_arn: str | None = None
    deletion_protection: bool = False
    pitr: bool = False
    pitr_days: int = 1
    policy: dict[str, Any] | None = None
    backups: list[DynamoBackup] = field(default_factory=list)
    type: str = "dynamodb"


@dataclass
class EbsSnapshotLock:
    """An EBS snapshot lock configuration."""

    mode: str
    expires_at: datetime | None = None


@dataclass
class EbsSnapshot:
    """An EBS volume snapshot."""

    arn: str
    created_at: datetime
    kms_key_arn: str | None = None
    lock: EbsSnapshotLock | None = None


@dataclass
class EbsStore:
    """An EBS volume store."""

    arn: str
    name: str
    account_id: str
    kms_key_arn: str | None = None
    snapshots: list[EbsSnapshot] = field(default_factory=list)
    type: str = "ebs"


Store = S3Store | RdsStore | DynamoStore | EbsStore


@dataclass
class OrgServices:
    """Organisation-wide service settings, readable only by its administrator accounts."""

    trusted: list[str] | None = None
    delegated_admins: dict[str, list[str]] | None = None


@dataclass
class Account:
    """A single AWS account within a snapshot."""

    account_id: str
    name: str
    org_member: bool | None = None
    management_account_id: str | None = None
    scps: list[list[dict[str, Any]]] | None = None
    delegated_admin_for: list[str] | None = None
    org_services: OrgServices | None = None
    principals: list[Principal] = field(default_factory=list)
    keys: list[Key] = field(default_factory=list)
    vaults: list[Vault] = field(default_factory=list)
    stores: list[Store] = field(default_factory=list)


@dataclass
class Snapshot:
    """A point-in-time offline snapshot of one or more AWS accounts."""

    schema_version: int
    collected_at: datetime
    warnings: list[str] = field(default_factory=list)
    regions: list[str] = field(default_factory=list)
    accounts: list[Account] = field(default_factory=list)


def _req_dict(val: Any, path: str) -> dict[str, Any]:
    if not isinstance(val, dict):
        raise SnapshotError(f"{path}: expected object, got {type(val).__name__}")
    return val


def _opt_dict(val: Any, path: str) -> dict[str, Any] | None:
    if val is None:
        return None
    if not isinstance(val, dict):
        raise SnapshotError(f"{path}: expected object or null, got {type(val).__name__}")
    return val


def _req_list(val: Any, path: str) -> list[Any]:
    if not isinstance(val, list):
        raise SnapshotError(f"{path}: expected list, got {type(val).__name__}")
    return val


def _req_str(val: Any, path: str, *, allow_empty: bool = False) -> str:
    if not isinstance(val, str):
        raise SnapshotError(f"{path}: expected string, got {type(val).__name__}")
    if not allow_empty and not val:
        raise SnapshotError(f"{path}: expected non-empty string")
    return val


def _opt_str(val: Any, path: str) -> str | None:
    if val is None:
        return None
    if not isinstance(val, str):
        raise SnapshotError(f"{path}: expected string or null, got {type(val).__name__}")
    return val


def _req_bool(val: Any, path: str) -> bool:
    if not isinstance(val, bool):
        raise SnapshotError(f"{path}: expected boolean, got {type(val).__name__}")
    return val


def _opt_bool(val: Any, path: str) -> bool | None:
    if val is None:
        return None
    if not isinstance(val, bool):
        raise SnapshotError(f"{path}: expected boolean or null, got {type(val).__name__}")
    return val


def _req_int(val: Any, path: str) -> int:
    # bool is a subclass of int in Python, so reject bool explicitly.
    if isinstance(val, bool) or not isinstance(val, int):
        raise SnapshotError(f"{path}: expected integer, got {type(val).__name__}")
    return val


def _opt_int(val: Any, path: str) -> int | None:
    if val is None:
        return None
    return _req_int(val, path)


def _req_datetime(val: Any, path: str) -> datetime:
    raw = _req_str(val, path)
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise SnapshotError(f"{path}: invalid ISO-8601 datetime {raw!r}") from exc
    if dt.tzinfo is None:
        raise SnapshotError(f"{path}: datetime must be timezone-aware, got {raw!r}")
    try:
        return dt.astimezone(timezone.utc)
    except (OverflowError, ValueError) as exc:
        raise SnapshotError(f"{path}: datetime {raw!r} cannot be represented in UTC") from exc


def _opt_datetime(val: Any, path: str) -> datetime | None:
    if val is None:
        return None
    return _req_datetime(val, path)


_MAX_POLICY_BYTES = 256 * 1024


def _validate_arn(arn: str, path: str, *, allow_unknown_key: bool = False) -> str:
    if allow_unknown_key:
        if arn.startswith("unknown-key:"):
            inner = arn[len("unknown-key:") :]
            if inner.startswith("arn:aws:"):
                return arn
            raise SnapshotError(
                f"{path}: ARN must be in the commercial 'arn:aws:' partition, got {arn!r}"
            )
        if arn.startswith("alias/aws/"):
            return arn
    if not arn.startswith("arn:aws:"):
        raise SnapshotError(
            f"{path}: ARN must be in the commercial 'arn:aws:' partition, got {arn!r}"
        )
    return arn


def _req_arn(val: Any, path: str, *, allow_unknown_key: bool = False) -> str:
    return _validate_arn(_req_str(val, path), path, allow_unknown_key=allow_unknown_key)


def _opt_arn(val: Any, path: str, *, allow_unknown_key: bool = False) -> str | None:
    s = _opt_str(val, path)
    if s is None:
        return None
    if not s:
        raise SnapshotError(f"{path}: expected non-empty ARN or null")
    return _validate_arn(s, path, allow_unknown_key=allow_unknown_key)


def _check_str_or_str_list(val: Any, path: str) -> None:
    if isinstance(val, str):
        return
    if isinstance(val, list):
        for i, item in enumerate(val):
            if not isinstance(item, str):
                raise SnapshotError(
                    f"{path}[{i}]: expected string, got {type(item).__name__}"
                )
        return
    raise SnapshotError(
        f"{path}: expected string or list of strings, got {type(val).__name__}"
    )


def _check_principal_field(val: Any, path: str) -> None:
    if isinstance(val, str):
        return
    if isinstance(val, dict):
        for k, v in val.items():
            if not isinstance(k, str):
                raise SnapshotError(f"{path}: expected string key, got {type(k).__name__}")
            _check_str_or_str_list(v, f"{path}.{k}")
        return
    raise SnapshotError(
        f"{path}: expected string or object of strings/lists, got {type(val).__name__}"
    )


def _validate_policy_doc(doc: dict[str, Any], path: str) -> dict[str, Any]:
    try:
        encoded = json.dumps(doc, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise SnapshotError(f"{path}: policy document is not JSON-serialisable") from exc
    if len(encoded) > _MAX_POLICY_BYTES:
        raise SnapshotError(
            f"{path}: policy document exceeds 256 KB when serialised ({len(encoded)} bytes)"
        )

    raw_stmts = doc.get("Statement")
    if isinstance(raw_stmts, dict):
        stmts = [(f"{path}.Statement", raw_stmts)]
    elif isinstance(raw_stmts, list):
        stmts = []
        for idx, item in enumerate(raw_stmts):
            sp = f"{path}.Statement[{idx}]"
            if not isinstance(item, dict):
                raise SnapshotError(
                    f"{sp}: statement must be an object, got {type(item).__name__}"
                )
            stmts.append((sp, item))
    else:
        raise SnapshotError(
            f"{path}.Statement: expected object or list of objects, got {type(raw_stmts).__name__}"
        )

    for sp, stmt in stmts:
        for field_name in ("Action", "NotAction", "Resource", "NotResource"):
            if field_name in stmt:
                _check_str_or_str_list(stmt[field_name], f"{sp}.{field_name}")
        for field_name in ("Principal", "NotPrincipal"):
            if field_name in stmt:
                _check_principal_field(stmt[field_name], f"{sp}.{field_name}")
    return doc


def _opt_policy_doc(val: Any, path: str) -> dict[str, Any] | None:
    doc = _opt_dict(val, path)
    if doc is None:
        return None
    return _validate_policy_doc(doc, path)


def _parse_policy(raw: Any, path: str) -> Policy:
    d = _req_dict(raw, path)
    name = _req_str(d.get("name", ""), f"{path}.name", allow_empty=True)
    arn = _opt_arn(d.get("arn"), f"{path}.arn")
    if "document" not in d:
        raise SnapshotError(f"{path}.document: missing required field")
    doc = _validate_policy_doc(_req_dict(d["document"], f"{path}.document"), f"{path}.document")
    return Policy(name=name, arn=arn, document=doc)


def _parse_principal(raw: Any, path: str, account_id: str) -> Principal:
    d = _req_dict(raw, path)
    arn = _req_arn(d.get("arn"), f"{path}.arn")
    ptype = _req_str(d.get("type"), f"{path}.type")
    if ptype not in ("user", "role"):
        raise SnapshotError(f"{path}.type: expected 'user' or 'role', got {ptype!r}")
    name = _req_str(
        d["name"] if "name" in d else arn.rsplit("/", 1)[-1],
        f"{path}.name",
    )
    policies_raw = _req_list(d.get("policies", []), f"{path}.policies")
    policies = [_parse_policy(p, f"{path}.policies[{i}]") for i, p in enumerate(policies_raw)]
    groups_raw = d.get("groups")
    groups: list[str] | None = None
    if groups_raw is not None:
        groups_list = _req_list(groups_raw, f"{path}.groups")
        groups = [_req_arn(g, f"{path}.groups[{i}]") for i, g in enumerate(groups_list)]
    boundary = _opt_policy_doc(d.get("boundary"), f"{path}.boundary")
    boundary_arn = _opt_arn(d.get("boundary_arn"), f"{path}.boundary_arn")
    trust = _opt_policy_doc(d.get("trust"), f"{path}.trust")
    access_keys = _req_int(d.get("access_keys", 0), f"{path}.access_keys")
    if access_keys < 0:
        raise SnapshotError(f"{path}.access_keys: must be >= 0")
    console_password = _req_bool(d.get("console_password", False), f"{path}.console_password")
    mfa = _opt_bool(d.get("mfa"), f"{path}.mfa")
    return Principal(
        arn=arn,
        type=ptype,
        name=name,
        account_id=account_id,
        policies=policies,
        groups=groups,
        boundary=boundary,
        boundary_arn=boundary_arn,
        trust=trust,
        access_keys=access_keys,
        console_password=console_password,
        mfa=mfa,
    )


def _parse_key(raw: Any, path: str, account_id: str) -> Key:
    d = _req_dict(raw, path)
    arn = _req_arn(d.get("arn"), f"{path}.arn")
    manager = _req_str(d.get("manager", "CUSTOMER"), f"{path}.manager")
    if manager not in ("CUSTOMER", "AWS"):
        raise SnapshotError(f"{path}.manager: expected 'CUSTOMER' or 'AWS', got {manager!r}")
    origin = _req_str(d.get("origin", "AWS_KMS"), f"{path}.origin")
    policy = _opt_policy_doc(d.get("policy"), f"{path}.policy")
    return Key(arn=arn, account_id=account_id, manager=manager, origin=origin, policy=policy)


def _parse_recovery_point(raw: Any, path: str) -> RecoveryPoint:
    d = _req_dict(raw, path)
    arn = _canonical_snapshot_arn(_req_arn(d.get("arn"), f"{path}.arn"))
    resource_arn = _req_arn(d.get("resource_arn"), f"{path}.resource_arn")
    created_at = _req_datetime(d.get("created_at"), f"{path}.created_at")
    delete_at = _opt_datetime(d.get("delete_at"), f"{path}.delete_at")
    kms_key_arn = _opt_arn(d.get("kms_key_arn"), f"{path}.kms_key_arn", allow_unknown_key=True)
    return RecoveryPoint(
        arn=arn,
        resource_arn=resource_arn,
        created_at=created_at,
        delete_at=delete_at,
        kms_key_arn=kms_key_arn,
    )


def _parse_vault(raw: Any, path: str, account_id: str) -> Vault:
    d = _req_dict(raw, path)
    arn = _req_arn(d.get("arn"), f"{path}.arn")
    name = _req_str(
        d["name"] if "name" in d else arn.rsplit(":", 1)[-1],
        f"{path}.name",
    )
    locked = _req_bool(d.get("locked", False), f"{path}.locked")
    lock_date = _opt_datetime(d.get("lock_date"), f"{path}.lock_date")
    min_ret = _opt_int(d.get("min_retention_days"), f"{path}.min_retention_days")
    if min_ret is not None and min_ret < 0:
        raise SnapshotError(f"{path}.min_retention_days: must be >= 0")
    policy = _opt_policy_doc(d.get("policy"), f"{path}.policy")
    rps_raw = _req_list(d.get("recovery_points", []), f"{path}.recovery_points")
    rps = [_parse_recovery_point(rp, f"{path}.recovery_points[{i}]") for i, rp in enumerate(rps_raw)]
    return Vault(
        arn=arn,
        name=name,
        account_id=account_id,
        locked=locked,
        lock_date=lock_date,
        min_retention_days=min_ret,
        policy=policy,
        recovery_points=rps,
    )


def _parse_s3_store(d: dict[str, Any], path: str, arn: str, name: str, account_id: str, kms: str | None) -> S3Store:
    region = _opt_str(d.get("region"), f"{path}.region")
    if region == "":
        raise SnapshotError(f"{path}.region: expected non-empty string or null")
    versioning = _req_str(d.get("versioning", "Off"), f"{path}.versioning")
    if versioning not in ("Enabled", "Suspended", "Off"):
        raise SnapshotError(
            f"{path}.versioning: expected 'Enabled', 'Suspended', or 'Off', got {versioning!r}"
        )
    mfa_delete = _req_bool(d.get("mfa_delete", False), f"{path}.mfa_delete")
    lock_raw = _opt_dict(d.get("object_lock"), f"{path}.object_lock")
    object_lock: ObjectLock | None = None
    if lock_raw is not None:
        mode = _req_str(lock_raw.get("mode"), f"{path}.object_lock.mode")
        if mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise SnapshotError(
                f"{path}.object_lock.mode: expected 'COMPLIANCE' or 'GOVERNANCE', got {mode!r}"
            )
        days = _req_int(lock_raw.get("days"), f"{path}.object_lock.days")
        if days < 0:
            raise SnapshotError(f"{path}.object_lock.days: must be >= 0")
        all_locked_until = _opt_datetime(
            lock_raw.get("all_locked_until"), f"{path}.object_lock.all_locked_until"
        )
        object_lock = ObjectLock(mode=mode, days=days, all_locked_until=all_locked_until)
    policy = _opt_policy_doc(d.get("policy"), f"{path}.policy")
    reps_raw = _req_list(d.get("replicates_to", []), f"{path}.replicates_to")
    replicates_to: list[S3Replica] = []
    for i, r in enumerate(reps_raw):
        rp = f"{path}.replicates_to[{i}]"
        rd = _req_dict(r, rp)
        r_arn = _req_arn(rd.get("arn"), f"{rp}.arn")
        r_complete = _req_bool(rd.get("complete", False), f"{rp}.complete")
        replicates_to.append(S3Replica(arn=r_arn, complete=r_complete))
    return S3Store(
        arn=arn,
        name=name,
        account_id=account_id,
        kms_key_arn=kms,
        versioning=versioning,
        mfa_delete=mfa_delete,
        object_lock=object_lock,
        policy=policy,
        replicates_to=replicates_to,
        region=region,
    )


def _parse_rds_store(d: dict[str, Any], path: str, arn: str, name: str, account_id: str, kms: str | None) -> RdsStore:
    deletion_protection = _req_bool(d.get("deletion_protection", False), f"{path}.deletion_protection")
    automated_backup_days = _req_int(d.get("automated_backup_days", 0), f"{path}.automated_backup_days")
    if automated_backup_days < 0:
        raise SnapshotError(f"{path}.automated_backup_days: must be >= 0")
    automated_backup_arn = _opt_arn(d.get("automated_backup_arn"), f"{path}.automated_backup_arn")
    snaps_raw = _req_list(d.get("snapshots", []), f"{path}.snapshots")
    snapshots: list[RdsSnapshot] = []
    for i, s in enumerate(snaps_raw):
        sp = f"{path}.snapshots[{i}]"
        sd = _req_dict(s, sp)
        snapshots.append(
            RdsSnapshot(
                arn=_req_arn(sd.get("arn"), f"{sp}.arn"),
                created_at=_req_datetime(sd.get("created_at"), f"{sp}.created_at"),
                kms_key_arn=_opt_arn(sd.get("kms_key_arn"), f"{sp}.kms_key_arn", allow_unknown_key=True),
            )
        )
    return RdsStore(
        arn=arn,
        name=name,
        account_id=account_id,
        kms_key_arn=kms,
        deletion_protection=deletion_protection,
        automated_backup_days=automated_backup_days,
        automated_backup_arn=automated_backup_arn,
        snapshots=snapshots,
    )


def _parse_dynamodb_store(
    d: dict[str, Any], path: str, arn: str, name: str, account_id: str, kms: str | None
) -> DynamoStore:
    deletion_protection = _req_bool(d.get("deletion_protection", False), f"{path}.deletion_protection")
    pitr = _req_bool(d.get("pitr", False), f"{path}.pitr")
    pitr_days = _req_int(d.get("pitr_days", 1), f"{path}.pitr_days")
    if pitr_days < 0:
        raise SnapshotError(f"{path}.pitr_days: must be >= 0")
    policy = _opt_policy_doc(d.get("policy"), f"{path}.policy")
    baks_raw = _req_list(d.get("backups", []), f"{path}.backups")
    backups: list[DynamoBackup] = []
    for i, b in enumerate(baks_raw):
        bp = f"{path}.backups[{i}]"
        bd = _req_dict(b, bp)
        backups.append(
            DynamoBackup(
                arn=_req_arn(bd.get("arn"), f"{bp}.arn"),
                created_at=_req_datetime(bd.get("created_at"), f"{bp}.created_at"),
            )
        )
    return DynamoStore(
        arn=arn,
        name=name,
        account_id=account_id,
        kms_key_arn=kms,
        deletion_protection=deletion_protection,
        pitr=pitr,
        pitr_days=pitr_days,
        policy=policy,
        backups=backups,
    )


def _canonical_snapshot_arn(arn: str) -> str:
    """Blank the account field of an EBS snapshot ARN, as AWS writes it.

    Policies use `arn:aws:ec2:*::snapshot/*`; an ARN with an account id would never match
    them, and a snapshot someone can delete would look safe.
    """
    parts = arn.split(":", 5)
    if len(parts) == 6 and parts[2] == "ec2" and parts[5].startswith("snapshot/"):
        parts[4] = ""
    return ":".join(parts)


def _parse_ebs_store(d: dict[str, Any], path: str, arn: str, name: str, account_id: str, kms: str | None) -> EbsStore:
    snaps_raw = _req_list(d.get("snapshots", []), f"{path}.snapshots")
    snapshots: list[EbsSnapshot] = []
    for i, s in enumerate(snaps_raw):
        sp = f"{path}.snapshots[{i}]"
        sd = _req_dict(s, sp)
        lock_raw = _opt_dict(sd.get("lock"), f"{sp}.lock")
        lock: EbsSnapshotLock | None = None
        if lock_raw is not None:
            mode = _req_str(lock_raw.get("mode"), f"{sp}.lock.mode")
            if mode not in ("compliance", "governance"):
                raise SnapshotError(
                    f"{sp}.lock.mode: expected 'compliance' or 'governance', got {mode!r}"
                )
            expires_at = _opt_datetime(lock_raw.get("expires_at"), f"{sp}.lock.expires_at")
            lock = EbsSnapshotLock(mode=mode, expires_at=expires_at)
        snapshots.append(
            EbsSnapshot(
                arn=_canonical_snapshot_arn(_req_arn(sd.get("arn"), f"{sp}.arn")),
                created_at=_req_datetime(sd.get("created_at"), f"{sp}.created_at"),
                kms_key_arn=_opt_arn(sd.get("kms_key_arn"), f"{sp}.kms_key_arn", allow_unknown_key=True),
                lock=lock,
            )
        )
    return EbsStore(
        arn=arn,
        name=name,
        account_id=account_id,
        kms_key_arn=kms,
        snapshots=snapshots,
    )


def _parse_store(raw: Any, path: str, account_id: str) -> Store:
    d = _req_dict(raw, path)
    stype = _req_str(d.get("type"), f"{path}.type")
    arn = _req_arn(d.get("arn"), f"{path}.arn")
    name = _req_str(
        d["name"] if "name" in d else arn.rsplit(":", 1)[-1].rsplit("/", 1)[-1],
        f"{path}.name",
    )
    kms = _opt_arn(d.get("kms_key_arn"), f"{path}.kms_key_arn", allow_unknown_key=True)
    if stype == "s3":
        return _parse_s3_store(d, path, arn, name, account_id, kms)
    if stype == "rds":
        return _parse_rds_store(d, path, arn, name, account_id, kms)
    if stype == "dynamodb":
        return _parse_dynamodb_store(d, path, arn, name, account_id, kms)
    if stype == "ebs":
        return _parse_ebs_store(d, path, arn, name, account_id, kms)
    raise SnapshotError(f"{path}.type: unknown store type {stype!r}")


def _parse_scps(raw: Any, path: str) -> list[list[dict[str, Any]]] | None:
    if raw is None:
        return None
    outer = _req_list(raw, path)
    levels: list[list[dict[str, Any]]] = []
    for i, lvl in enumerate(outer):
        lp = f"{path}[{i}]"
        lvl_list = _req_list(lvl, lp)
        if not lvl_list:
            raise SnapshotError(f"{lp}: SCP level must not be empty")
        levels.append(
            [
                _validate_policy_doc(_req_dict(pol, f"{lp}[{j}]"), f"{lp}[{j}]")
                for j, pol in enumerate(lvl_list)
            ]
        )
    return levels


def _opt_str_list(val: Any, path: str) -> list[str] | None:
    if val is None:
        return None
    return [_req_str(s, f"{path}[{i}]") for i, s in enumerate(_req_list(val, path))]


def _parse_org_services(raw: Any, path: str) -> OrgServices | None:
    d = _opt_dict(raw, path)
    if d is None:
        return None
    admins_raw = _opt_dict(d.get("delegated_admins"), f"{path}.delegated_admins")
    admins: dict[str, list[str]] | None = None
    if admins_raw is not None:
        admins = {
            acct: _opt_str_list(services, f"{path}.delegated_admins.{acct}") or []
            for acct, services in admins_raw.items()
        }
    return OrgServices(
        trusted=_opt_str_list(d.get("trusted"), f"{path}.trusted"), delegated_admins=admins
    )


def _parse_account(raw: Any, path: str) -> Account:
    d = _req_dict(raw, path)
    account_id = _req_str(d.get("account_id"), f"{path}.account_id")
    name = _req_str(d["name"] if "name" in d else account_id, f"{path}.name")
    org_member = _opt_bool(d.get("org_member"), f"{path}.org_member")
    management_account_id = _opt_str(d.get("management_account_id"), f"{path}.management_account_id")
    if management_account_id == "":
        raise SnapshotError(f"{path}.management_account_id: expected non-empty string or null")
    scps = _parse_scps(d.get("scps"), f"{path}.scps")
    delegated_admin_for = _opt_str_list(d.get("delegated_admin_for"), f"{path}.delegated_admin_for")
    org_services = _parse_org_services(d.get("org_services"), f"{path}.org_services")
    principals_raw = _req_list(d.get("principals", []), f"{path}.principals")
    keys_raw = _req_list(d.get("keys", []), f"{path}.keys")
    vaults_raw = _req_list(d.get("vaults", []), f"{path}.vaults")
    stores_raw = _req_list(d.get("stores", []), f"{path}.stores")
    principals = [_parse_principal(p, f"{path}.principals[{i}]", account_id) for i, p in enumerate(principals_raw)]
    keys = [_parse_key(k, f"{path}.keys[{i}]", account_id) for i, k in enumerate(keys_raw)]
    vaults = [_parse_vault(v, f"{path}.vaults[{i}]", account_id) for i, v in enumerate(vaults_raw)]
    stores = [_parse_store(s, f"{path}.stores[{i}]", account_id) for i, s in enumerate(stores_raw)]
    if (stores or vaults or keys) and not any(
        ":role/aws-service-role/" not in p.arn for p in principals
    ):
        raise SnapshotError(
            f"{path}: account {account_id!r} has stores, vaults or keys but no principals"
        )
    return Account(
        account_id=account_id,
        name=name,
        org_member=org_member,
        management_account_id=management_account_id,
        scps=scps,
        delegated_admin_for=delegated_admin_for,
        org_services=org_services,
        principals=principals,
        keys=keys,
        vaults=vaults,
        stores=stores,
    )


def parse_snapshot(data: dict[str, Any]) -> Snapshot:
    """Parse and strictly validate a raw snapshot dictionary."""
    d = _req_dict(data, "root")
    version = _req_int(d.get("schema_version"), "schema_version")
    if version != 1:
        raise SnapshotError(f"schema_version: unsupported version {version!r}, expected 1")
    collected_at = _req_datetime(d.get("collected_at"), "collected_at")
    warnings_raw = _req_list(d.get("warnings", []), "warnings")
    warnings = [_req_str(w, f"warnings[{i}]", allow_empty=True) for i, w in enumerate(warnings_raw)]
    regions_raw = _req_list(d.get("regions", []), "regions")
    regions = [_req_str(r, f"regions[{i}]") for i, r in enumerate(regions_raw)]
    if "accounts" not in d:
        raise SnapshotError("accounts: missing required field")
    accounts_raw = _req_list(d["accounts"], "accounts")
    accounts: list[Account] = []
    seen_accounts: set[str] = set()
    for i, a in enumerate(accounts_raw):
        acct = _parse_account(a, f"accounts[{i}]")
        if acct.account_id in seen_accounts:
            raise SnapshotError(
                f"accounts[{i}].account_id: duplicate account_id {acct.account_id!r}"
            )
        seen_accounts.add(acct.account_id)
        accounts.append(acct)
    return Snapshot(
        schema_version=version,
        collected_at=collected_at,
        warnings=warnings,
        regions=regions,
        accounts=accounts,
    )


def merge_snapshots(snapshots: list[Snapshot]) -> Snapshot:
    """Merge multiple single- or multi-account snapshots, rejecting duplicate accounts."""
    if not snapshots:
        raise SnapshotError("merge_snapshots: expected at least one snapshot")
    seen_accounts: set[str] = set()
    accounts: list[Account] = []
    warnings: list[str] = []
    regions: list[str] = []
    seen_regions: set[str] = set()
    max_dt = max(s.collected_at for s in snapshots)
    for snap in snapshots:
        if snap.schema_version != 1:
            raise SnapshotError(f"merge_snapshots: unsupported schema_version {snap.schema_version!r}")
        warnings.extend(snap.warnings)
        for reg in snap.regions:
            if reg not in seen_regions:
                seen_regions.add(reg)
                regions.append(reg)
        for acct in snap.accounts:
            if acct.account_id in seen_accounts:
                raise SnapshotError(f"merge_snapshots: duplicate account_id {acct.account_id!r}")
            seen_accounts.add(acct.account_id)
            normalized_vaults = [
                Vault(
                    arn=v.arn,
                    name=v.name,
                    account_id=v.account_id,
                    locked=v.locked,
                    lock_date=(
                        None
                        if v.locked
                        and v.lock_date is not None
                        and snap.collected_at < v.lock_date <= max_dt
                        else v.lock_date
                    ),
                    min_retention_days=v.min_retention_days,
                    policy=v.policy,
                    recovery_points=list(v.recovery_points),
                )
                for v in acct.vaults
            ]
            accounts.append(replace(acct, vaults=normalized_vaults))
    min_dt = min(s.collected_at for s in snapshots)
    if len(snapshots) > 1 and (max_dt - min_dt) > timedelta(hours=24):
        diff = max_dt - min_dt
        hours = int(diff.total_seconds() // 3600)
        warnings.append(
            f"Merged snapshots were collected {hours}h apart "
            f"({min_dt.isoformat()} to {max_dt.isoformat()}); using {max_dt.isoformat()}"
        )
    return Snapshot(
        schema_version=1,
        collected_at=max_dt,
        warnings=warnings,
        regions=regions,
        accounts=accounts,
    )
