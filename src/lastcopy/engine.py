"""Evaluate destruction routes and compute per-store verdicts."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from lastcopy.iam import Access, Evaluator, Resource
from lastcopy.model import (
    DynamoStore,
    EbsStore,
    Key,
    RdsStore,
    RecoveryPoint,
    S3Store,
    Snapshot,
    Store,
    Vault,
)
from lastcopy.reach import Foothold, compute_reach

Speed = Literal["fast", "slow"]


@dataclass(frozen=True)
class Route:
    """A concrete path by which a credential can destroy a copy (or live data)."""

    actions: tuple[str, ...]
    access: Access
    speed: Speed
    steps: tuple[str, ...]
    explanation: str


@dataclass(frozen=True)
class Copy:
    """Live data or a backup copy of a store."""

    id: str
    kind: str
    label: str
    created_at: datetime | None
    verified: bool


@dataclass(frozen=True)
class CopyResult:
    """How well one credential can destroy one copy."""

    copy: Copy
    fast: Access
    eventual: Access
    route: Route | None


@dataclass(frozen=True)
class Threat:
    """A credential that can eventually destroy a store and all verified backups."""

    principal_arn: str
    principal_name: str
    fast: Access
    eventual: Access
    results: list[CopyResult]


@dataclass
class StoreResult:
    """Analysis verdict and evidence for a single data store."""

    store: Store
    verdict: str
    no_backup: bool
    basis: str | None
    copies: list[Copy]
    survivors: list[Copy]
    threats: list[Threat]
    notes: list[str]


@dataclass
class Analysis:
    """Complete offline blast-radius analysis of a snapshot."""

    snapshot: Snapshot
    stores: list[StoreResult]
    reach: dict[str, list[Foothold]]
    min_lock_days: int

    def counts(self) -> dict[str, int]:
        """Return store counts across all four verdict buckets."""
        out = {"erasable": 0, "conditional": 0, "delayed": 0, "survives": 0}
        for sr in self.stores:
            out[sr.verdict] = out.get(sr.verdict, 0) + 1
        return out


def _best_action(
    footholds: list[Foothold],
    evaluator: Evaluator,
    action: str,
    resource: Resource,
    *,
    cap: Access = Access.YES,
) -> tuple[Access, tuple[str, ...], str]:
    """Find the strongest, shortest-path foothold for a single action."""
    best_acc = Access.NO
    best_steps: tuple[str, ...] = ()
    best_actor = ""
    for fh in footholds:
        if fh.access <= best_acc and best_acc > Access.NO:
            # Footholds are ordered (-access, len(steps)), so once fh.access < best_acc
            # no remaining foothold can improve best_acc.
            if fh.access < best_acc:
                break
        perm = evaluator.access(fh.principal, action, resource, elevated=fh.elevated)
        acc = min(cap, fh.access, perm)
        if acc > best_acc or (acc == best_acc and acc > Access.NO and len(fh.steps) < len(best_steps)):
            best_acc = acc
            best_steps = fh.steps
            best_actor = fh.principal.name
    return best_acc, best_steps, best_actor


def _merge_steps(step_lists: list[tuple[str, ...]]) -> tuple[str, ...]:
    """Concatenate distinct steps across multiple footholds while preserving order."""
    seen: set[str] = set()
    merged: list[str] = []
    for steps in step_lists:
        for step in steps:
            if step not in seen:
                seen.add(step)
                merged.append(step)
    return tuple(merged)


def _route_all(
    parts: list[tuple[str, Resource, Access]],
    footholds: list[Foothold],
    evaluator: Evaluator,
    *,
    speed: Speed,
    explanation: str,
) -> Route | None:
    """Evaluate a conjunction of (action, resource, cap) requirements."""
    # Prefer a single foothold if one achieves the same best access on all parts.
    chosen_parts: list[tuple[Access, tuple[str, ...], str]] = []
    for action, res, cap in parts:
        acc, steps, actor = _best_action(footholds, evaluator, action, res, cap=cap)
        if acc == Access.NO:
            return None
        chosen_parts.append((acc, steps, actor))

    overall_acc = min(p[0] for p in chosen_parts)
    merged_steps = _merge_steps([p[1] for p in chosen_parts])

    for fh in footholds:
        if fh.access < overall_acc:
            break
        single_acc = fh.access
        for action, res, cap in parts:
            perm = evaluator.access(fh.principal, action, res, elevated=fh.elevated)
            single_acc = min(single_acc, cap, perm)
            if single_acc < overall_acc:
                break
        if single_acc == overall_acc and len(fh.steps) <= len(merged_steps):
            merged_steps = fh.steps
            break

    return Route(
        actions=tuple(act for act, _, _ in parts),
        access=overall_acc,
        speed=speed,
        steps=merged_steps,
        explanation=explanation,
    )


def _route_single(
    action: str,
    resource: Resource,
    footholds: list[Foothold],
    evaluator: Evaluator,
    *,
    speed: Speed,
    explanation: str,
    cap: Access = Access.YES,
) -> Route | None:
    acc, steps, _ = _best_action(footholds, evaluator, action, resource, cap=cap)
    if acc == Access.NO:
        return None
    return Route(
        actions=(action,),
        access=acc,
        speed=speed,
        steps=steps,
        explanation=explanation,
    )


def _pick_best_route(routes: list[Route]) -> Route | None:
    best: Route | None = None
    best_key: tuple[int, int, int] = (0, 0, 0)
    for r in routes:
        if r.access == Access.NO:
            continue
        key = (int(r.access), 1 if r.speed == "fast" else 0, -len(r.steps))
        if best is None or key > best_key:
            best = r
            best_key = key
    return best


def _key_routes(
    kms_key_arn: str | None,
    keys_by_arn: dict[str, Key],
    footholds: list[Foothold],
    evaluator: Evaluator,
) -> list[Route]:
    if kms_key_arn is None:
        return []
    key = keys_by_arn.get(kms_key_arn)
    if key is None:
        return [
            Route(
                actions=(),
                access=Access.MAYBE,
                speed="slow",
                steps=(),
                explanation=f"KMS key {kms_key_arn} is missing from snapshot",
            )
        ]
    if key.manager == "AWS":
        return []
    key_res = Resource(arn=key.arn, account_id=key.account_id, policy=key.policy, kind="kms")
    routes: list[Route] = []
    sched = _route_single(
        "kms:ScheduleKeyDeletion",
        key_res,
        footholds,
        evaluator,
        speed="slow",
        explanation=f"Schedule deletion of KMS key {key.arn}",
    )
    if sched is not None:
        routes.append(sched)
    if key.origin == "EXTERNAL":
        del_mat = _route_single(
            "kms:DeleteImportedKeyMaterial",
            key_res,
            footholds,
            evaluator,
            speed="fast",
            explanation=f"Delete imported key material on EXTERNAL key {key.arn}",
        )
        if del_mat is not None:
            routes.append(del_mat)
    return routes


def _s3_live_routes(
    store: S3Store, footholds: list[Foothold], evaluator: Evaluator
) -> list[Route]:
    obj_res = Resource(
        arn=f"{store.arn}/*",
        account_id=store.account_id,
        policy=store.policy,
        kind="s3",
        guard_arn=store.arn,
    )
    bkt_res = Resource(
        arn=store.arn,
        account_id=store.account_id,
        policy=store.policy,
        kind="s3",
    )
    routes: list[Route] = []
    for act, res, desc in (
        ("s3:DeleteObject", obj_res, f"Delete objects in {store.name}"),
        ("s3:PutObject", obj_res, f"Overwrite objects in {store.name}"),
        ("s3:DeleteObjectVersion", obj_res, f"Delete object versions in {store.name}"),
        ("s3:PutLifecycleConfiguration", bkt_res, f"Expire objects via lifecycle on {store.name}"),
    ):
        r = _route_single(act, res, footholds, evaluator, speed="fast", explanation=desc)
        if r is not None:
            routes.append(r)
    return routes


def _s3_versions_routes(
    store: S3Store,
    footholds: list[Foothold],
    evaluator: Evaluator,
    min_lock_days: int,
) -> list[Route]:
    obj_res = Resource(
        arn=f"{store.arn}/*",
        account_id=store.account_id,
        policy=store.policy,
        kind="s3",
        guard_arn=store.arn,
    )
    bkt_res = Resource(
        arn=store.arn,
        account_id=store.account_id,
        policy=store.policy,
        kind="s3",
    )
    cap = Access.MAYBE if store.mfa_delete else Access.YES
    routes: list[Route] = []

    def _add_unlocked_routes(speed: Speed, note: str) -> None:
        r_del = _route_single(
            "s3:DeleteObjectVersion",
            obj_res,
            footholds,
            evaluator,
            speed=speed,
            explanation=f"Delete object versions in {store.name}{note}",
            cap=cap,
        )
        if r_del is not None:
            routes.append(r_del)
        if not store.mfa_delete:
            r_lc = _route_single(
                "s3:PutLifecycleConfiguration",
                bkt_res,
                footholds,
                evaluator,
                speed=speed,
                explanation=f"Expire object versions via lifecycle on {store.name}{note}",
            )
            if r_lc is not None:
                routes.append(r_lc)

    if store.object_lock is None:
        _add_unlocked_routes("fast", " (MFA delete uncertain)" if store.mfa_delete else "")
    elif store.object_lock.mode == "GOVERNANCE":
        r_gov = _route_all(
            [
                ("s3:DeleteObjectVersion", obj_res, cap),
                ("s3:BypassGovernanceRetention", obj_res, Access.YES),
            ],
            footholds,
            evaluator,
            speed="fast",
            explanation=f"Bypass governance lock and delete versions in {store.name}",
        )
        if r_gov is not None:
            routes.append(r_gov)
        if store.object_lock.days < min_lock_days:
            _add_unlocked_routes(
                "slow",
                f" after {store.object_lock.days}d governance lock expires",
            )
    elif store.object_lock.mode == "COMPLIANCE":
        if store.object_lock.days < min_lock_days:
            _add_unlocked_routes(
                "slow",
                f" after {store.object_lock.days}d compliance lock expires",
            )

    return routes


def _rds_live_routes(
    store: RdsStore, footholds: list[Foothold], evaluator: Evaluator
) -> list[Route]:
    db_res = Resource(arn=store.arn, account_id=store.account_id, policy=None, kind="other")
    if store.deletion_protection:
        r = _route_all(
            [
                ("rds:ModifyDBInstance", db_res, Access.YES),
                ("rds:DeleteDBInstance", db_res, Access.YES),
            ],
            footholds,
            evaluator,
            speed="fast",
            explanation=f"Disable deletion protection and delete RDS instance {store.name}",
        )
    else:
        r = _route_single(
            "rds:DeleteDBInstance",
            db_res,
            footholds,
            evaluator,
            speed="fast",
            explanation=f"Delete RDS instance {store.name}",
        )
    return [r] if r is not None else []


def _rds_automated_routes(
    store: RdsStore, footholds: list[Foothold], evaluator: Evaluator
) -> list[Route]:
    db_res = Resource(arn=store.arn, account_id=store.account_id, policy=None, kind="other")
    auto_res = Resource(
        arn=store.automated_backup_arn or store.arn,
        account_id=store.account_id,
        policy=None,
        kind="other",
    )
    routes: list[Route] = []
    r_mod = _route_single(
        "rds:ModifyDBInstance",
        db_res,
        footholds,
        evaluator,
        speed="fast",
        explanation=f"Set automated backup retention to 0 on {store.name}",
    )
    if r_mod is not None:
        routes.append(r_mod)
    routes.extend(_rds_live_routes(store, footholds, evaluator))
    r_del = _route_single(
        "rds:DeleteDBInstanceAutomatedBackup",
        auto_res,
        footholds,
        evaluator,
        speed="fast",
        explanation=f"Delete RDS automated backups for {store.name}",
    )
    if r_del is not None:
        routes.append(r_del)
    return routes


def _dynamodb_live_routes(
    store: DynamoStore, footholds: list[Foothold], evaluator: Evaluator
) -> list[Route]:
    tbl_res = Resource(
        arn=store.arn, account_id=store.account_id, policy=store.policy, kind="dynamodb"
    )
    routes: list[Route] = []
    if store.deletion_protection:
        r_tbl = _route_all(
            [
                ("dynamodb:UpdateTable", tbl_res, Access.YES),
                ("dynamodb:DeleteTable", tbl_res, Access.YES),
            ],
            footholds,
            evaluator,
            speed="fast",
            explanation=f"Disable deletion protection and delete table {store.name}",
        )
    else:
        r_tbl = _route_single(
            "dynamodb:DeleteTable",
            tbl_res,
            footholds,
            evaluator,
            speed="fast",
            explanation=f"Delete DynamoDB table {store.name}",
        )
    if r_tbl is not None:
        routes.append(r_tbl)

    for act in (
        "dynamodb:DeleteItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:BatchWriteItem",
    ):
        r = _route_single(
            act,
            tbl_res,
            footholds,
            evaluator,
            speed="fast",
            explanation=f"Destroy table data in {store.name} via {act}",
        )
        if r is not None:
            routes.append(r)
    return routes


def _ebs_snapshot_routes(
    store: EbsStore,
    snap_idx: int,
    footholds: list[Foothold],
    evaluator: Evaluator,
    collected_at: datetime,
    min_lock_days: int,
) -> list[Route]:
    snap = store.snapshots[snap_idx]
    snap_res = Resource(arn=snap.arn, account_id=store.account_id, policy=None, kind="other")
    routes: list[Route] = []
    if snap.lock is None:
        r = _route_single(
            "ec2:DeleteSnapshot",
            snap_res,
            footholds,
            evaluator,
            speed="fast",
            explanation=f"Delete EBS snapshot {snap.arn}",
        )
        if r is not None:
            routes.append(r)
    else:
        expires_soon = (
            snap.lock.expires_at is None
            or (snap.lock.expires_at - collected_at) < timedelta(days=min_lock_days)
        )
        if snap.lock.mode == "governance":
            r_gov = _route_all(
                [
                    ("ec2:UnlockSnapshot", snap_res, Access.YES),
                    ("ec2:DeleteSnapshot", snap_res, Access.YES),
                ],
                footholds,
                evaluator,
                speed="fast",
                explanation=f"Unlock governance lock and delete EBS snapshot {snap.arn}",
            )
            if r_gov is not None:
                routes.append(r_gov)
            if expires_soon:
                r_slow = _route_single(
                    "ec2:DeleteSnapshot",
                    snap_res,
                    footholds,
                    evaluator,
                    speed="slow",
                    explanation=f"Delete EBS snapshot {snap.arn} after short governance lock expires",
                )
                if r_slow is not None:
                    routes.append(r_slow)
        elif snap.lock.mode == "compliance":
            if expires_soon:
                r_slow = _route_single(
                    "ec2:DeleteSnapshot",
                    snap_res,
                    footholds,
                    evaluator,
                    speed="slow",
                    explanation=f"Delete EBS snapshot {snap.arn} after short compliance lock expires",
                )
                if r_slow is not None:
                    routes.append(r_slow)
    return routes


def _recovery_point_routes(
    rp: RecoveryPoint,
    vault: Vault,
    footholds: list[Foothold],
    evaluator: Evaluator,
    collected_at: datetime,
    min_lock_days: int,
) -> list[Route]:
    rp_res = Resource(
        arn=rp.arn,
        account_id=vault.account_id,
        policy=vault.policy,
        kind="vault",
        guard_arn=vault.arn,
    )
    vault_res = Resource(
        arn=vault.arn,
        account_id=vault.account_id,
        policy=vault.policy,
        kind="vault",
    )
    routes: list[Route] = []

    is_immutable = (
        vault.locked
        and vault.lock_date is not None
        and vault.lock_date <= collected_at
    )
    short_retention = (
        rp.delete_at is not None
        and (rp.delete_at - rp.created_at) < timedelta(days=min_lock_days)
    )

    if not vault.locked:
        for act in ("backup:DeleteRecoveryPoint", "backup:UpdateRecoveryPointLifecycle"):
            r = _route_single(
                act,
                rp_res,
                footholds,
                evaluator,
                speed="fast",
                explanation=f"Delete recovery point {rp.arn} in vault {vault.name}",
            )
            if r is not None:
                routes.append(r)
    elif not is_immutable:
        for act in ("backup:DeleteRecoveryPoint", "backup:UpdateRecoveryPointLifecycle"):
            r = _route_all(
                [
                    ("backup:DeleteBackupVaultLockConfiguration", vault_res, Access.YES),
                    (act, rp_res, Access.YES),
                ],
                footholds,
                evaluator,
                speed="fast",
                explanation=f"Remove pending vault lock on {vault.name} and delete {rp.arn}",
            )
            if r is not None:
                routes.append(r)
        if short_retention:
            for act in ("backup:DeleteRecoveryPoint", "backup:UpdateRecoveryPointLifecycle"):
                r = _route_single(
                    act,
                    rp_res,
                    footholds,
                    evaluator,
                    speed="slow",
                    explanation=f"Wait for short retention on {rp.arn} in vault {vault.name}",
                )
                if r is not None:
                    routes.append(r)
    elif short_retention:
        for act in ("backup:DeleteRecoveryPoint", "backup:UpdateRecoveryPointLifecycle"):
            r = _route_single(
                act,
                rp_res,
                footholds,
                evaluator,
                speed="slow",
                explanation=f"Wait for short retention on {rp.arn} in locked vault {vault.name}",
            )
            if r is not None:
                routes.append(r)

    return routes


def _threat_steps_count(threat: Threat) -> int:
    seen: set[str] = set()
    for cr in threat.results:
        if cr.copy.verified and cr.route is not None:
            seen.update(cr.route.steps)
    return len(seen)


def analyze(
    snapshot: Snapshot,
    *,
    min_lock_days: int = 14,
    reach: dict[str, list[Foothold]] | None = None,
) -> Analysis:
    """Analyze every store in snapshot to determine verdicts, survivors, and threats."""
    evaluator = Evaluator(snapshot)
    if reach is None:
        reach = compute_reach(snapshot, evaluator)

    keys_by_arn: dict[str, Key] = {
        k.arn: k for acct in snapshot.accounts for k in acct.keys
    }
    s3_by_arn: dict[str, S3Store] = {
        s.arn: s
        for acct in snapshot.accounts
        for s in acct.stores
        if isinstance(s, S3Store)
    }
    rps_by_resource: dict[str, list[tuple[Vault, RecoveryPoint]]] = {}
    for acct in snapshot.accounts:
        for vault in acct.vaults:
            for rp in vault.recovery_points:
                rps_by_resource.setdefault(rp.resource_arn, []).append((vault, rp))

    principals_by_arn = {
        p.arn: p
        for acct in snapshot.accounts
        for p in acct.principals
        if p.arn in reach
    }

    store_results: list[StoreResult] = []
    collected_at = snapshot.collected_at

    for acct in snapshot.accounts:
        if acct.stores and not any(
            ":role/aws-service-role/" not in p.arn for p in acct.principals
        ):
            msg = (
                f"Account {acct.account_id} ({acct.name}) has data stores but no principals; "
                "verdicts mean nothing"
            )
            if msg not in snapshot.warnings:
                snapshot.warnings.append(msg)

        for store in acct.stores:
            copies: list[Copy] = []
            # Each entry: (Copy, route_builder(footholds) -> list[Route])
            copy_entries: list[tuple[Copy, object]] = []
            notes: list[str] = []

            live_copy = Copy(
                id=f"{store.arn}#live",
                kind="live",
                label="live data",
                created_at=None,
                verified=True,
            )

            if isinstance(store, S3Store):
                copies.append(live_copy)
                copy_entries.append((live_copy, ("s3_live", store)))
                if store.versioning == "Enabled":
                    ver_copy = Copy(
                        id=f"{store.arn}#versions",
                        kind="s3_versions",
                        label="S3 object versions",
                        created_at=None,
                        verified=True,
                    )
                    copies.append(ver_copy)
                    copy_entries.append((ver_copy, ("s3_versions", store)))
                for dest_arn in store.replicates_to:
                    dest = s3_by_arn.get(dest_arn)
                    if dest is not None:
                        rep_copy = Copy(
                            id=dest_arn,
                            kind="s3_replica",
                            label=f"S3 replica ({dest.name})",
                            created_at=None,
                            verified=True,
                        )
                        copies.append(rep_copy)
                        copy_entries.append((rep_copy, ("s3_replica", dest)))
                    else:
                        rep_copy = Copy(
                            id=dest_arn,
                            kind="s3_replica",
                            label=f"S3 replica ({dest_arn})",
                            created_at=None,
                            verified=False,
                        )
                        copies.append(rep_copy)
                        copy_entries.append((rep_copy, ("unverified", None)))
                        notes.append(f"Unverified replica {dest_arn} is outside the snapshot")

            elif isinstance(store, RdsStore):
                copies.append(live_copy)
                copy_entries.append((live_copy, ("rds_live", store)))
                if store.automated_backup_days > 0:
                    auto_copy = Copy(
                        id=store.automated_backup_arn or f"{store.arn}#automated",
                        kind="rds_automated",
                        label=f"RDS automated backups ({store.automated_backup_days}d)",
                        created_at=None,
                        verified=True,
                    )
                    copies.append(auto_copy)
                    copy_entries.append((auto_copy, ("rds_auto", store)))
                for idx, snap in enumerate(store.snapshots):
                    snap_copy = Copy(
                        id=snap.arn,
                        kind="rds_snapshot",
                        label="RDS snapshot",
                        created_at=snap.created_at,
                        verified=True,
                    )
                    copies.append(snap_copy)
                    copy_entries.append((snap_copy, ("rds_snap", (store, idx))))

            elif isinstance(store, DynamoStore):
                copies.append(live_copy)
                copy_entries.append((live_copy, ("ddb_live", store)))
                if store.pitr:
                    pitr_copy = Copy(
                        id=f"{store.arn}#pitr",
                        kind="dynamodb_pitr",
                        label="DynamoDB PITR",
                        created_at=None,
                        verified=True,
                    )
                    copies.append(pitr_copy)
                    copy_entries.append((pitr_copy, ("ddb_pitr", store)))
                for idx, bak in enumerate(store.backups):
                    bak_copy = Copy(
                        id=bak.arn,
                        kind="dynamodb_backup",
                        label="DynamoDB backup",
                        created_at=bak.created_at,
                        verified=True,
                    )
                    copies.append(bak_copy)
                    copy_entries.append((bak_copy, ("ddb_bak", (store, idx))))

            elif isinstance(store, EbsStore):
                copies.append(live_copy)
                copy_entries.append((live_copy, ("ebs_live", store)))
                for idx, snap in enumerate(store.snapshots):
                    snap_copy = Copy(
                        id=snap.arn,
                        kind="ebs_snapshot",
                        label="EBS snapshot",
                        created_at=snap.created_at,
                        verified=True,
                    )
                    copies.append(snap_copy)
                    copy_entries.append((snap_copy, ("ebs_snap", (store, idx))))

            for vault, rp in rps_by_resource.get(store.arn, ()):
                rp_copy = Copy(
                    id=rp.arn,
                    kind="backup_recovery_point",
                    label=f"AWS Backup ({vault.name})",
                    created_at=rp.created_at,
                    verified=True,
                )
                copies.append(rp_copy)
                copy_entries.append((rp_copy, ("backup_rp", (vault, rp))))

            def _eval_copy_routes(spec: tuple[str, object], footholds: list[Foothold]) -> list[Route]:
                kind_tag, payload = spec
                if kind_tag == "unverified":
                    return []
                if kind_tag == "s3_live":
                    s: S3Store = payload  # type: ignore[assignment]
                    return _s3_live_routes(s, footholds, evaluator) + _key_routes(
                        s.kms_key_arn, keys_by_arn, footholds, evaluator
                    )
                if kind_tag == "s3_versions":
                    s = payload  # type: ignore[assignment]
                    return _s3_versions_routes(
                        s, footholds, evaluator, min_lock_days
                    ) + _key_routes(s.kms_key_arn, keys_by_arn, footholds, evaluator)
                if kind_tag == "s3_replica":
                    dest_s: S3Store = payload  # type: ignore[assignment]
                    base = (
                        _s3_versions_routes(dest_s, footholds, evaluator, min_lock_days)
                        if dest_s.versioning == "Enabled"
                        else _s3_live_routes(dest_s, footholds, evaluator)
                    )
                    return base + _key_routes(
                        dest_s.kms_key_arn, keys_by_arn, footholds, evaluator
                    )
                if kind_tag == "rds_live":
                    rs: RdsStore = payload  # type: ignore[assignment]
                    return _rds_live_routes(rs, footholds, evaluator) + _key_routes(
                        rs.kms_key_arn, keys_by_arn, footholds, evaluator
                    )
                if kind_tag == "rds_auto":
                    rs = payload  # type: ignore[assignment]
                    return _rds_automated_routes(rs, footholds, evaluator) + _key_routes(
                        rs.kms_key_arn, keys_by_arn, footholds, evaluator
                    )
                if kind_tag == "rds_snap":
                    rs, idx = payload  # type: ignore[misc]
                    snap = rs.snapshots[idx]
                    snap_res = Resource(
                        arn=snap.arn, account_id=rs.account_id, policy=None, kind="other"
                    )
                    r = _route_single(
                        "rds:DeleteDBSnapshot",
                        snap_res,
                        footholds,
                        evaluator,
                        speed="fast",
                        explanation=f"Delete RDS snapshot {snap.arn}",
                    )
                    return ([r] if r is not None else []) + _key_routes(
                        snap.kms_key_arn, keys_by_arn, footholds, evaluator
                    )
                if kind_tag == "ddb_live":
                    ds: DynamoStore = payload  # type: ignore[assignment]
                    return _dynamodb_live_routes(ds, footholds, evaluator) + _key_routes(
                        ds.kms_key_arn, keys_by_arn, footholds, evaluator
                    )
                if kind_tag == "ddb_pitr":
                    ds = payload  # type: ignore[assignment]
                    tbl_res = Resource(
                        arn=ds.arn,
                        account_id=ds.account_id,
                        policy=ds.policy,
                        kind="dynamodb",
                    )
                    r = _route_single(
                        "dynamodb:UpdateContinuousBackups",
                        tbl_res,
                        footholds,
                        evaluator,
                        speed="fast",
                        explanation=f"Disable DynamoDB PITR on {ds.name}",
                    )
                    return ([r] if r is not None else []) + _key_routes(
                        ds.kms_key_arn, keys_by_arn, footholds, evaluator
                    )
                if kind_tag == "ddb_bak":
                    ds, idx = payload  # type: ignore[misc]
                    bak = ds.backups[idx]
                    bak_res = Resource(
                        arn=bak.arn, account_id=ds.account_id, policy=None, kind="other"
                    )
                    r = _route_single(
                        "dynamodb:DeleteBackup",
                        bak_res,
                        footholds,
                        evaluator,
                        speed="fast",
                        explanation=f"Delete DynamoDB backup {bak.arn}",
                    )
                    return ([r] if r is not None else []) + _key_routes(
                        ds.kms_key_arn, keys_by_arn, footholds, evaluator
                    )
                if kind_tag == "ebs_live":
                    es: EbsStore = payload  # type: ignore[assignment]
                    vol_res = Resource(
                        arn=es.arn, account_id=es.account_id, policy=None, kind="other"
                    )
                    r = _route_single(
                        "ec2:DeleteVolume",
                        vol_res,
                        footholds,
                        evaluator,
                        speed="fast",
                        explanation=f"Delete EBS volume {es.name}",
                    )
                    return ([r] if r is not None else []) + _key_routes(
                        es.kms_key_arn, keys_by_arn, footholds, evaluator
                    )
                if kind_tag == "ebs_snap":
                    es, idx = payload  # type: ignore[misc]
                    snap = es.snapshots[idx]
                    return _ebs_snapshot_routes(
                        es, idx, footholds, evaluator, collected_at, min_lock_days
                    ) + _key_routes(snap.kms_key_arn, keys_by_arn, footholds, evaluator)
                if kind_tag == "backup_rp":
                    vault, rp = payload  # type: ignore[misc]
                    return _recovery_point_routes(
                        rp, vault, footholds, evaluator, collected_at, min_lock_days
                    ) + _key_routes(rp.kms_key_arn, keys_by_arn, footholds, evaluator)
                return []

            # Track per-copy worst eventual access across all credentials for survivors.
            copy_destroyed_eventually: dict[str, bool] = {
                c.id: False for c in copies if c.verified and c.kind != "live"
            }
            threats: list[Threat] = []

            for cred_arn, footholds in reach.items():
                cred_principal = principals_by_arn.get(cred_arn)
                cred_name = cred_principal.name if cred_principal else cred_arn.rsplit("/", 1)[-1]
                copy_results: list[CopyResult] = []
                verified_fast = Access.YES
                verified_eventual = Access.YES

                for copy, spec in copy_entries:
                    routes = _eval_copy_routes(spec, footholds)
                    fast = max((r.access for r in routes if r.speed == "fast"), default=Access.NO)
                    eventual = max((r.access for r in routes), default=Access.NO)
                    best_route = _pick_best_route(routes)
                    copy_results.append(
                        CopyResult(copy=copy, fast=fast, eventual=eventual, route=best_route)
                    )
                    if copy.verified:
                        verified_fast = min(verified_fast, fast)
                        verified_eventual = min(verified_eventual, eventual)
                        if copy.kind != "live" and eventual > Access.NO:
                            copy_destroyed_eventually[copy.id] = True

                if verified_eventual > Access.NO:
                    threats.append(
                        Threat(
                            principal_arn=cred_arn,
                            principal_name=cred_name,
                            fast=verified_fast,
                            eventual=verified_eventual,
                            results=copy_results,
                        )
                    )

            threats.sort(
                key=lambda t: (-int(t.fast), -int(t.eventual), _threat_steps_count(t), t.principal_name)
            )

            no_backup = not any(c.verified and c.kind != "live" for c in copies)
            survivors = [
                c
                for c in copies
                if c.verified and c.kind != "live" and not copy_destroyed_eventually[c.id]
            ]

            store_fast = max((t.fast for t in threats), default=Access.NO)
            store_eventual = max((t.eventual for t in threats), default=Access.NO)

            if store_fast == Access.YES:
                verdict = "erasable"
            elif store_fast == Access.MAYBE:
                verdict = "conditional"
            elif store_eventual >= Access.MAYBE:
                verdict = "delayed"
            else:
                verdict = "survives"

            basis: str | None = None
            if verdict == "survives":
                basis = "immutable" if survivors else "permissions"

            if survivors and all(c.created_at is not None for c in survivors):
                newest = max(c.created_at for c in survivors if c.created_at is not None)
                age = collected_at - newest
                if age > timedelta(days=35):
                    notes.append(
                        f"Newest surviving recovery date is {age.days} days old (> 35 days)"
                    )

            store_results.append(
                StoreResult(
                    store=store,
                    verdict=verdict,
                    no_backup=no_backup,
                    basis=basis,
                    copies=copies,
                    survivors=survivors,
                    threats=threats,
                    notes=notes,
                )
            )

    return Analysis(
        snapshot=snapshot,
        stores=store_results,
        reach=reach,
        min_lock_days=min_lock_days,
    )
