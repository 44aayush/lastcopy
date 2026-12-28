"""Candidate remediation planning, each verified by independent re-analysis."""

from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import timedelta
import json
import re
import shlex
from typing import Any

from lastcopy.engine import Analysis, StoreResult, analyze
from lastcopy.model import (
    Account,
    EbsStore,
    Key,
    RdsStore,
    RecoveryPoint,
    S3Store,
    Snapshot,
    Store,
    Vault,
)

_SEVERITY: dict[str, int] = {
    "erasable": 3,
    "conditional": 2,
    "delayed": 1,
    "survives": 0,
}

_KMS_DELETE_ACTIONS: frozenset[str] = frozenset(
    {"kms:ScheduleKeyDeletion", "kms:DeleteImportedKeyMaterial"}
)


@dataclass(frozen=True)
class Fix:
    """A concrete remediation step verified against the blast-radius engine."""

    id: str
    title: str
    why: str
    changes: tuple[tuple[str, str, str], ...]
    commands: tuple[str, ...]
    caution: str


@dataclass(frozen=True)
class Plan:
    """Greedy verified remediation plan and remaining-risk advice."""

    fixes: tuple[Fix, ...]
    final_counts: dict[str, int]
    advice: tuple[str, ...]


@dataclass(frozen=True)
class _Candidate:
    priority: int
    fix_id: str
    cache_tag: str
    title: str
    why: str
    commands: tuple[str, ...]
    caution: str
    affects_reach: bool
    affected_stores: frozenset[str]
    apply_fn: object


def _slugify(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-")
    return cleaned[:40] if cleaned else "resource"


def _arn_region(arn: str, default: str = "us-east-1") -> str:
    parts = arn.split(":", 5)
    if len(parts) >= 4 and parts[3]:
        return parts[3]
    return default


def _vault_is_locked_now(vault: Vault, collected_at) -> bool:
    return (
        vault.locked
        and vault.lock_date is not None
        and vault.lock_date <= collected_at
    )


def _find_account(snap: Snapshot, account_id: str) -> Account:
    for acct in snap.accounts:
        if acct.account_id == account_id:
            return acct
    raise KeyError(account_id)


def _clone_snapshot_for_trial(snap: Snapshot) -> Snapshot:
    """Clone mutable account/vault/store/key state while sharing immutable principals."""
    cloned_accounts: list[Account] = []
    for acct in snap.accounts:
        cloned_accounts.append(
            Account(
                account_id=acct.account_id,
                name=acct.name,
                org_member=acct.org_member,
                management_account_id=acct.management_account_id,
                scps=copy.deepcopy(acct.scps),
                principals=acct.principals,
                keys=copy.deepcopy(acct.keys),
                vaults=copy.deepcopy(acct.vaults),
                stores=copy.deepcopy(acct.stores),
            )
        )
    return Snapshot(
        schema_version=snap.schema_version,
        collected_at=snap.collected_at,
        warnings=list(snap.warnings),
        accounts=cloned_accounts,
    )


def _apply_lock_vault(snap: Snapshot, account_id: str, vault_arn: str) -> None:
    acct = _find_account(snap, account_id)
    for vault in acct.vaults:
        if vault.arn == vault_arn:
            vault.locked = True
            vault.lock_date = snap.collected_at - timedelta(days=1)
            vault.min_retention_days = max(vault.min_retention_days or 0, 30)
            return


def _apply_new_backup_vault(
    snap: Snapshot, account_id: str, store_arn: str, vault_name: str
) -> None:
    acct = _find_account(snap, account_id)
    target_store: Store | None = None
    for store in acct.stores:
        if store.arn == store_arn:
            target_store = store
            break
    if target_store is None:
        return

    if isinstance(target_store, S3Store):
        target_store.versioning = "Enabled"

    region = _arn_region(target_store.arn)
    if target_store.type in ("rds", "ebs"):
        rp_kms = target_store.kms_key_arn
    else:
        aws_key_arn = f"arn:aws:kms:{region}:{account_id}:key/lastcopy-aws-backup"
        existing = next((k for k in acct.keys if k.arn == aws_key_arn), None)
        if existing is None:
            acct.keys.append(
                Key(
                    arn=aws_key_arn,
                    account_id=account_id,
                    manager="AWS",
                    origin="AWS_KMS",
                    policy=None,
                )
            )
        rp_kms = aws_key_arn

    vault_arn = f"arn:aws:backup:{region}:{account_id}:backup-vault:{vault_name}"
    rp_arn = (
        f"arn:aws:backup:{region}:{account_id}:recovery-point:"
        f"lastcopy-{_slugify(target_store.name)}"
    )
    rp = RecoveryPoint(
        arn=rp_arn,
        resource_arn=target_store.arn,
        created_at=snap.collected_at,
        delete_at=snap.collected_at + timedelta(days=35),
        kms_key_arn=rp_kms,
    )
    acct.vaults.append(
        Vault(
            arn=vault_arn,
            name=vault_name,
            account_id=account_id,
            locked=True,
            lock_date=snap.collected_at - timedelta(days=1),
            min_retention_days=30,
            policy=None,
            recovery_points=[rp],
        )
    )


def _apply_scp_deny_kms(snap: Snapshot, account_id: str) -> None:
    acct = _find_account(snap, account_id)
    scp_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AllowAll", "Effect": "Allow", "Action": "*", "Resource": "*"},
            {
                "Sid": "DenyKmsKeyDeletion",
                "Effect": "Deny",
                "Action": [
                    "kms:ScheduleKeyDeletion",
                    "kms:DeleteImportedKeyMaterial",
                ],
                "Resource": "*",
            },
        ],
    }
    if acct.scps is None:
        acct.scps = [[scp_doc]]
    else:
        acct.scps.append([scp_doc])


def _build_candidates(snap: Snapshot, current: Analysis) -> list[_Candidate]:
    candidates: list[_Candidate] = []
    non_surviving_accounts: set[str] = {
        sr.store.account_id for sr in current.stores if sr.verdict != "survives"
    }
    store_by_arn: dict[str, Store] = {
        sr.store.arn: sr.store for sr in current.stores
    }

    s3_replicators: dict[str, set[str]] = {}
    for acct in snap.accounts:
        for s in acct.stores:
            if isinstance(s, S3Store):
                for rep in s.replicates_to:
                    s3_replicators.setdefault(rep.arn, set()).add(s.arn)

    # 1. Compliance-lock an existing vault holding recovery points.
    for acct in snap.accounts:
        for vault in acct.vaults:
            if not vault.recovery_points or _vault_is_locked_now(vault, snap.collected_at):
                continue
            rp_store_arns = {
                rp.resource_arn
                for rp in vault.recovery_points
                if rp.resource_arn in store_by_arn
            }
            if not rp_store_arns:
                continue
            q_vault = shlex.quote(vault.name)
            candidates.append(
                _Candidate(
                    priority=0,
                    fix_id=f"lock-vault:{acct.account_id}:{vault.name}",
                    cache_tag="",
                    title=f"Compliance-lock backup vault {vault.name}",
                    why=(
                        "Existing recovery points in an unlocked vault can be deleted by "
                        "privileged credentials; locking the vault makes them immutable "
                        "after the grace period."
                    ),
                    commands=(
                        (
                            "aws backup put-backup-vault-lock-configuration "
                            f"--backup-vault-name {q_vault} "
                            "--min-retention-days 30 --changeable-for-days 3"
                        ),
                    ),
                    caution=(
                        "Compliance vault lock cannot be undone after the 3-day grace period, "
                        "storage is billed until each recovery point expires, and you should "
                        "try this on a test resource first."
                    ),
                    affects_reach=False,
                    affected_stores=frozenset(rp_store_arns),
                    apply_fn=lambda s, aid=acct.account_id, varn=vault.arn: _apply_lock_vault(
                        s, aid, varn
                    ),
                )
            )

    # 2. SCP denying KMS key deletion (only for org_member: true).
    for acct in snap.accounts:
        if acct.org_member is not True or acct.account_id not in non_surviving_accounts:
            continue
        acct_key_arns = {k.arn for k in acct.keys}
        acct_rp_resources = {
            rp.resource_arn for v in acct.vaults for rp in v.recovery_points
        }
        acct_s3_arns = {s.arn for s in acct.stores if isinstance(s, S3Store)}
        scp_affected: set[str] = set()
        for sr in current.stores:
            st = sr.store
            if (
                st.account_id == acct.account_id
                or st.arn in acct_rp_resources
                or st.kms_key_arn in acct_key_arns
                or (
                    isinstance(st, S3Store)
                    and any(rep.arn in acct_s3_arns for rep in st.replicates_to)
                )
                or (
                    isinstance(st, (RdsStore, EbsStore))
                    and any(sn.kms_key_arn in acct_key_arns for sn in st.snapshots)
                )
            ):
                scp_affected.add(st.arn)

        scp_doc = json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Sid": "AllowAll", "Effect": "Allow", "Action": "*", "Resource": "*"},
                    {
                        "Sid": "DenyKmsKeyDeletion",
                        "Effect": "Deny",
                        "Action": [
                            "kms:ScheduleKeyDeletion",
                            "kms:DeleteImportedKeyMaterial",
                        ],
                        "Resource": "*",
                    },
                ],
            },
            separators=(",", ":"),
        )
        candidates.append(
            _Candidate(
                priority=1,
                fix_id=f"scp-deny-kms:{acct.account_id}",
                cache_tag="",
                title=f"Attach SCP denying KMS key deletion in account {acct.account_id}",
                why=(
                    "Even immutable backups become unreadable if their customer-managed "
                    "KMS key is deleted; an SCP blocks key deletion across IAM principals."
                ),
                commands=(
                    (
                        "aws organizations create-policy "
                        "--name lastcopy-deny-kms-deletion "
                        "--type SERVICE_CONTROL_POLICY "
                        "--description 'Block KMS key deletion' "
                        f"--content {shlex.quote(scp_doc)}"
                    ),
                    (
                        "aws organizations attach-policy "
                        f"--policy-id {shlex.quote('<SCP_POLICY_ID>')} "
                        f"--target-id {shlex.quote(acct.account_id)}"
                    ),
                ),
                caution=(
                    "An SCP does not bind the AWS Organizations management account or the "
                    "account root user; verify no key-decommissioning automation relies on "
                    "these actions and test on a non-production account first."
                ),
                affects_reach=True,
                affected_stores=frozenset(scp_affected),
                apply_fn=lambda s, aid=acct.account_id: _apply_scp_deny_kms(s, aid),
            )
        )

    # 3. Add a daily backup into a new compliance-locked vault.
    existing_vault_names = {v.name for acct in snap.accounts for v in acct.vaults}
    for idx, sr in enumerate(current.stores):
        store = sr.store
        if sr.verdict == "survives":
            continue
        base_vname = f"lastcopy-locked-{_slugify(store.name)}"
        vault_name = base_vname
        if vault_name in existing_vault_names:
            vault_name = f"{base_vname}-{idx}"
        plan_json = json.dumps(
            {
                "BackupPlanName": f"daily-{_slugify(store.name)}",
                "Rules": [
                    {
                        "RuleName": "daily-immutable",
                        "TargetBackupVaultName": vault_name,
                        "ScheduleExpression": "cron(0 5 * * ? *)",
                        "Lifecycle": {"DeleteAfterDays": 35},
                    }
                ],
            },
            separators=(",", ":"),
        )
        selection_json = json.dumps(
            {
                "SelectionName": f"protect-{_slugify(store.name)}",
                "IamRoleArn": "<BACKUP_ROLE_ARN>",
                "Resources": [store.arn],
            },
            separators=(",", ":"),
        )
        q_vault = shlex.quote(vault_name)
        cmds: list[str] = []
        affected: set[str] = {store.arn}
        if isinstance(store, S3Store):
            if store.versioning != "Enabled":
                cmds.append(
                    f"aws s3api put-bucket-versioning --bucket {shlex.quote(store.name)} "
                    "--versioning-configuration Status=Enabled"
                )
                affected.update(s3_replicators.get(store.arn, ()))
        cmds.extend(
            (
                f"aws backup create-backup-vault --backup-vault-name {q_vault}",
                (
                    "aws backup put-backup-vault-lock-configuration "
                    f"--backup-vault-name {q_vault} "
                    "--min-retention-days 30 --changeable-for-days 3"
                ),
                f"aws backup create-backup-plan --backup-plan {shlex.quote(plan_json)}",
                (
                    "aws backup create-backup-selection "
                    f"--backup-plan-id {shlex.quote('<BACKUP_PLAN_ID>')} "
                    f"--backup-selection {shlex.quote(selection_json)}"
                ),
            )
        )
        candidates.append(
            _Candidate(
                priority=2,
                fix_id=f"backup-vault:{store.account_id}:{store.name}",
                cache_tag=vault_name,
                title=f"Back up {store.name} daily into a new compliance-locked vault",
                why=(
                    "Creates an independent, immutable backup copy with a 30-day "
                    "minimum retention lock that no credential can delete early."
                ),
                commands=tuple(cmds),
                caution=(
                    "Compliance vault lock cannot be undone after the 3-day grace period, "
                    "backup storage is billed until recovery points expire, and you should "
                    "try this on a test resource first."
                ),
                affects_reach=False,
                affected_stores=frozenset(affected),
                apply_fn=lambda s, aid=store.account_id, sarn=store.arn, vn=vault_name: _apply_new_backup_vault(
                    s, aid, sarn, vn
                ),
            )
        )

    return candidates


def _collect_advice(current: Analysis) -> tuple[str, ...]:
    accounts_by_id = {a.account_id: a for a in current.snapshot.accounts}
    warned_accounts: set[str] = set()
    advice: list[str] = []

    for sr in current.stores:
        if sr.verdict == "survives":
            continue
        acct = accounts_by_id.get(sr.store.account_id)
        if acct is None or acct.org_member is True:
            continue
        has_key_risk = False
        for threat in sr.threats:
            for cr in threat.results:
                if cr.route is None:
                    continue
                if any(act in _KMS_DELETE_ACTIONS for act in cr.route.actions) or (
                    "KMS key" in cr.route.explanation
                ):
                    has_key_risk = True
                    break
            if has_key_risk:
                break
        if has_key_risk and acct.account_id not in warned_accounts:
            warned_accounts.add(acct.account_id)
            advice.append(
                f"Account {acct.account_id} ({acct.name}) is not an AWS Organizations member "
                "(or membership is unknown), so SCPs cannot block KMS key deletion. "
                "Create an EventBridge/CloudTrail alert on ScheduleKeyDeletion so you can "
                "cancel unauthorized key deletion during the waiting window."
            )

    return tuple(advice)


def plan_fixes(analysis: Analysis, *, limit: int = 20) -> Plan:
    """Greedily select and verify fixes that reduce store blast-radius severity."""
    sim_snap = copy.deepcopy(analysis.snapshot)
    total_stores = sum(len(a.stores) for a in sim_snap.accounts)
    if len(analysis.stores) == total_stores:
        current = Analysis(
            snapshot=sim_snap,
            stores=list(analysis.stores),
            reach=analysis.reach,
            min_lock_days=analysis.min_lock_days,
        )
    else:
        current = analyze(
            sim_snap,
            min_lock_days=analysis.min_lock_days,
            reach=analysis.reach,
        )
    chosen_fixes: list[Fix] = []

    score_cache: dict[
        tuple[str, str],
        tuple[
            int,
            tuple[tuple[str, str, str], ...],
            tuple[int, int, int, str],
            frozenset[str],
        ],
    ] = {}

    for _ in range(max(0, limit)):
        candidates = _build_candidates(sim_snap, current)
        if not candidates:
            break

        current_by_arn: dict[str, StoreResult] = {
            sr.store.arn: sr for sr in current.stores
        }
        best_tuple: tuple[int, int, int, str] | None = None
        best_cand: _Candidate | None = None
        best_changes: tuple[tuple[str, str, str], ...] = ()

        for cand in candidates:
            ckey = (cand.fix_id, cand.cache_tag)
            cached = score_cache.get(ckey)
            if cached is not None:
                delta, changes, score, _ = cached
            else:
                trial_snap = _clone_snapshot_for_trial(sim_snap)
                cand.apply_fn(trial_snap)  # type: ignore[operator]
                trial_partial = analyze(
                    trial_snap,
                    min_lock_days=analysis.min_lock_days,
                    reach=None if cand.affects_reach else current.reach,
                    only=cand.affected_stores,
                )
                delta = 0
                changes_list: list[tuple[str, str, str]] = []
                for after_sr in trial_partial.stores:
                    before_sr = current_by_arn[after_sr.store.arn]
                    if before_sr.verdict != after_sr.verdict:
                        delta += _SEVERITY[before_sr.verdict] - _SEVERITY[after_sr.verdict]
                        changes_list.append(
                            (after_sr.store.name, before_sr.verdict, after_sr.verdict)
                        )
                changes = tuple(changes_list)
                score = (delta, -cand.priority, len(changes), cand.fix_id)
                score_cache[ckey] = (delta, changes, score, cand.affected_stores)

            if delta <= 0 or not changes:
                continue

            if best_tuple is None or (
                (score[0], score[1], score[2]) > (best_tuple[0], best_tuple[1], best_tuple[2])
                or (
                    (score[0], score[1], score[2]) == (best_tuple[0], best_tuple[1], best_tuple[2])
                    and cand.fix_id < best_tuple[3]
                )
            ):
                best_tuple = score
                best_cand = cand
                best_changes = changes

        if best_cand is None:
            break

        chosen_fixes.append(
            Fix(
                id=best_cand.fix_id,
                title=best_cand.title,
                why=best_cand.why,
                changes=best_changes,
                commands=best_cand.commands,
                caution=best_cand.caution,
            )
        )

        best_cand.apply_fn(sim_snap)  # type: ignore[operator]
        updated_partial = analyze(
            sim_snap,
            min_lock_days=analysis.min_lock_days,
            reach=None if best_cand.affects_reach else current.reach,
            only=best_cand.affected_stores,
        )
        updated_by_arn = {sr.store.arn: sr for sr in updated_partial.stores}
        current = Analysis(
            snapshot=sim_snap,
            stores=[updated_by_arn.get(sr.store.arn, sr) for sr in current.stores],
            reach=updated_partial.reach,
            min_lock_days=analysis.min_lock_days,
        )

        if best_cand.affects_reach:
            score_cache.clear()
        else:
            touched = best_cand.affected_stores
            to_drop = [
                k
                for k, (_, _, _, c_affected) in score_cache.items()
                if k[0] == best_cand.fix_id or (c_affected & touched)
            ]
            for k in to_drop:
                del score_cache[k]

    return Plan(
        fixes=tuple(chosen_fixes),
        final_counts=current.counts(),
        advice=_collect_advice(current),
    )
