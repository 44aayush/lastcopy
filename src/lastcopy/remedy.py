"""Candidate remediation planning, each verified by independent re-analysis."""

from __future__ import annotations

from collections.abc import Sequence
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
    precomputed_changes: tuple[tuple[str, str, str], ...] | None = None
    precomputed_delta: int | None = None


def _slugify(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-")
    return cleaned[:40] if cleaned else "resource"


def _arn_region(arn: str) -> str:
    parts = arn.split(":", 5)
    if len(parts) >= 4 and parts[3]:
        return parts[3]
    return ""


def _store_region(store: Store, snap: Snapshot) -> str:
    if isinstance(store, S3Store):
        if store.region:
            return store.region
        if len(snap.regions) == 1:
            return snap.regions[0]
        return _UNKNOWN_REGION
    return _arn_region(store.arn) or "us-east-1"


def _unique_vault_name(acct: Account, region: str, base: str = "lastcopy-locked") -> str:
    existing = {
        v.name
        for v in acct.vaults
        if (_arn_region(v.arn) or "us-east-1") == region
    }
    if base not in existing:
        return base
    idx = 2
    while f"{base}-{idx}" in existing:
        idx += 1
    return f"{base}-{idx}"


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
        regions=list(snap.regions),
        accounts=cloned_accounts,
    )


def _apply_lock_vault(snap: Snapshot, account_id: str, vault_arn: str) -> None:
    acct = _find_account(snap, account_id)
    for vault in acct.vaults:
        if vault.arn == vault_arn:
            vault.locked = True
            vault.lock_date = snap.collected_at - timedelta(days=1)
            return


def _apply_new_backup_vault(
    snap: Snapshot,
    account_id: str,
    store_arns: str | Sequence[str],
    vault_name: str,
    region: str | None = None,
) -> None:
    acct = _find_account(snap, account_id)
    arn_list = [store_arns] if isinstance(store_arns, str) else list(store_arns)
    stores_by_arn = {s.arn: s for s in acct.stores}
    targets = [stores_by_arn[a] for a in arn_list if a in stores_by_arn]
    if not targets:
        return

    if region is None:
        region = _store_region(targets[0], snap)

    aws_key_arn = f"arn:aws:kms:{region}:{account_id}:key/lastcopy-aws-backup"
    need_aws_key = any(t.type not in ("rds", "ebs") for t in targets)
    if need_aws_key and not any(k.arn == aws_key_arn for k in acct.keys):
        acct.keys.append(
            Key(
                arn=aws_key_arn,
                account_id=account_id,
                manager="AWS",
                origin="AWS_KMS",
                policy=None,
            )
        )

    existing_rp_arns = {rp.arn for v in acct.vaults for rp in v.recovery_points}
    rps: list[RecoveryPoint] = []
    for target_store in targets:
        if isinstance(target_store, S3Store):
            target_store.versioning = "Enabled"
        rp_kms = (
            target_store.kms_key_arn
            if target_store.type in ("rds", "ebs")
            else aws_key_arn
        )
        base_rp_arn = (
            f"arn:aws:backup:{region}:{account_id}:recovery-point:"
            f"lastcopy-{_slugify(target_store.name)}"
        )
        rp_arn = base_rp_arn
        suffix = 2
        while rp_arn in existing_rp_arns:
            rp_arn = f"{base_rp_arn}-{suffix}"
            suffix += 1
        existing_rp_arns.add(rp_arn)
        rps.append(
            RecoveryPoint(
                arn=rp_arn,
                resource_arn=target_store.arn,
                created_at=snap.collected_at,
                delete_at=snap.collected_at + timedelta(days=35),
                kms_key_arn=rp_kms,
            )
        )

    vault_arn = f"arn:aws:backup:{region}:{account_id}:backup-vault:{vault_name}"
    acct.vaults.append(
        Vault(
            arn=vault_arn,
            name=vault_name,
            account_id=account_id,
            locked=True,
            lock_date=snap.collected_at - timedelta(days=1),
            min_retention_days=30,
            policy=None,
            recovery_points=rps,
        )
    )


# A lock that becomes permanent later than this is no reason to hold off on a new vault.
_MAX_LOCK_WAIT = timedelta(days=7)
_UNKNOWN_REGION = "<REGION>"

_SCP_DENY_DOC: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DenyKmsKeyDeletion",
            "Effect": "Deny",
            "Action": [
                "kms:ScheduleKeyDeletion",
                "kms:DeleteImportedKeyMaterial",
                "organizations:LeaveOrganization",
            ],
            "Resource": "*",
        }
    ],
}


def _apply_scp_deny_kms(snap: Snapshot, account_ids: str | Sequence[str]) -> None:
    ids = [account_ids] if isinstance(account_ids, str) else list(account_ids)
    for account_id in ids:
        acct = _find_account(snap, account_id)
        deny_doc = copy.deepcopy(_SCP_DENY_DOC)
        if not acct.scps:
            allow_all = {
                "Version": "2012-10-17",
                "Statement": [
                    {"Sid": "AllowAll", "Effect": "Allow", "Action": "*", "Resource": "*"}
                ],
            }
            acct.scps = [[allow_all, deny_doc]]
        else:
            acct.scps[-1].append(deny_doc)


def _store_key_arns(
    store: Store,
    s3_by_arn: dict[str, S3Store],
    rps_by_resource: dict[str, list[tuple[Vault, RecoveryPoint]]],
) -> set[str]:
    out: set[str] = set()
    if store.kms_key_arn:
        out.add(store.kms_key_arn)
    if isinstance(store, S3Store):
        for rep in store.replicates_to:
            dest = s3_by_arn.get(rep.arn)
            if dest is not None and dest.kms_key_arn:
                out.add(dest.kms_key_arn)
    elif isinstance(store, (RdsStore, EbsStore)):
        for sn in store.snapshots:
            if sn.kms_key_arn:
                out.add(sn.kms_key_arn)
    for _, rp in rps_by_resource.get(store.arn, ()):
        if rp.kms_key_arn:
            out.add(rp.kms_key_arn)
    return out


def _build_candidates(
    snap: Snapshot,
    current: Analysis,
    *,
    vault_filter_cache: dict[tuple[str, str, frozenset[str], str], tuple[list[Store], tuple[tuple[str, str, str], ...], int]] | None = None,
) -> list[_Candidate]:
    candidates: list[_Candidate] = []
    current_by_arn: dict[str, StoreResult] = {
        sr.store.arn: sr for sr in current.stores
    }
    s3_by_arn: dict[str, S3Store] = {
        s.arn: s
        for a in snap.accounts
        for s in a.stores
        if isinstance(s, S3Store)
    }
    rps_by_resource: dict[str, list[tuple[Vault, RecoveryPoint]]] = {}
    for a in snap.accounts:
        for v in a.vaults:
            for rp in v.recovery_points:
                rps_by_resource.setdefault(rp.resource_arn, []).append((v, rp))

    s3_replicators: dict[str, set[str]] = {}
    for acct in snap.accounts:
        for s in acct.stores:
            if isinstance(s, S3Store):
                for rep in s.replicates_to:
                    s3_replicators.setdefault(rep.arn, set()).add(s.arn)

    # 1. Compliance-lock an existing vault holding recovery points for non-surviving stores.
    for acct in snap.accounts:
        for vault in acct.vaults:
            if not vault.recovery_points or _vault_is_locked_now(vault, snap.collected_at):
                continue
            rp_store_arns = {
                rp.resource_arn
                for rp in vault.recovery_points
                if rp.resource_arn in current_by_arn
                and current_by_arn[rp.resource_arn].verdict != "survives"
            }
            if not rp_store_arns:
                continue
            q_vault = shlex.quote(vault.name)
            # Vault names repeat across regions ("Default" exists in each), so the region is
            # part of both the id, which keys the score cache, and the command.
            region = vault.arn.split(":")[3]
            q_reg = shlex.quote(region)
            pending = vault.locked and vault.lock_date is not None
            if pending and vault.lock_date - snap.collected_at > _MAX_LOCK_WAIT:
                continue
            if pending:
                day = f"{vault.lock_date.day} {vault.lock_date:%b %Y}"
                candidates.append(
                    _Candidate(
                        priority=0,
                        fix_id=f"await-lock:{acct.account_id}:{region}:{vault.name}",
                        cache_tag="",
                        title=f"Wait for the lock on backup vault {vault.name} in {region} ({day})",
                        why=(
                            "This vault already has a compliance lock, still in its grace period. "
                            f"It becomes permanent on {day}. There is nothing to run."
                        ),
                        commands=(),
                        caution=(
                            "Until then an attacker with enough access can still remove the lock. "
                            "Do not set the lock again: that restarts the grace period. Collect a "
                            "new snapshot after that date to confirm."
                        ),
                        affects_reach=False,
                        affected_stores=frozenset(rp_store_arns),
                        apply_fn=lambda s, aid=acct.account_id, varn=vault.arn: _apply_lock_vault(
                            s, aid, varn
                        ),
                    )
                )
                continue
            min_ret = vault.min_retention_days
            keep_min = f"--min-retention-days {min_ret} " if min_ret is not None else ""
            no_expiry = [rp.arn for rp in vault.recovery_points if rp.delete_at is None]
            vault_caution = (
                "After the 3-day grace period, compliance lock cannot be undone: existing and "
                "future backups in this vault can then not be deleted before their own expiry; "
                "ones without an expiry are kept, and billed, for as long as the account exists. "
                "The lock also applies to recovery points not shown in this snapshot; try this on "
                "a test vault first."
            )
            if vault.locked:
                vault_caution += (
                    " The command replaces the lock settings this vault has now"
                    + (f" and keeps its minimum retention of {min_ret} days" if keep_min else "")
                    + ". The snapshot does not record a maximum retention: if the vault has one, "
                    "add --max-retention-days with the same value."
                )
            if no_expiry:
                shown = no_expiry[:3]
                extra = len(no_expiry) - 3
                more_str = f" and {extra} more" if extra > 0 else ""
                names_str = ", ".join(shown) + more_str
                vault_caution += f" Known recovery points without an expiry: {names_str}."
            candidates.append(
                _Candidate(
                    priority=0,
                    fix_id=f"lock-vault:{acct.account_id}:{region}:{vault.name}",
                    cache_tag="",
                    title=f"Compliance-lock backup vault {vault.name} in {region}",
                    why=(
                        "Existing recovery points in an unlocked vault can be deleted by "
                        "privileged credentials; locking the vault makes them immutable "
                        "after the grace period."
                    ),
                    commands=(
                        (
                            "aws backup list-recovery-points-by-backup-vault "
                            f"--region {q_reg} --backup-vault-name {q_vault}"
                        ),
                        (
                            "aws backup put-backup-vault-lock-configuration "
                            f"--region {q_reg} --backup-vault-name {q_vault} "
                            f"{keep_min}--changeable-for-days 3"
                        ),
                    ),
                    caution=vault_caution,
                    affects_reach=False,
                    affected_stores=frozenset(rp_store_arns),
                    apply_fn=lambda s, aid=acct.account_id, varn=vault.arn: _apply_lock_vault(
                        s, aid, varn
                    ),
                )
            )

    # 2. SCP denying KMS key deletion (only for org_member: true; one fix per organisation).
    org_scp_groups: dict[str, tuple[str | None, list[str], set[str]]] = {}
    for acct in snap.accounts:
        if acct.org_member is not True:
            continue
        cust_key_arns = {k.arn for k in acct.keys if k.manager == "CUSTOMER"}
        if not cust_key_arns:
            continue
        acct_affected: set[str] = set()
        for sr in current.stores:
            if sr.verdict == "survives":
                continue
            if _store_key_arns(sr.store, s3_by_arn, rps_by_resource) & cust_key_arns:
                acct_affected.add(sr.store.arn)
        if not acct_affected:
            continue
        gkey = (
            f"org:{acct.management_account_id}"
            if acct.management_account_id
            else f"acct:{acct.account_id}"
        )
        if gkey not in org_scp_groups:
            org_scp_groups[gkey] = (acct.management_account_id, [acct.account_id], set(acct_affected))
        else:
            _, aids, aff = org_scp_groups[gkey]
            aids.append(acct.account_id)
            aff.update(acct_affected)

    if org_scp_groups:
        scp_doc = json.dumps(_SCP_DENY_DOC, separators=(",", ":"))
        create_scp_cmd = (
            "aws organizations create-policy "
            "--name lastcopy-deny-kms-deletion "
            "--type SERVICE_CONTROL_POLICY "
            "--description 'Block KMS key deletion' "
            f"--content {shlex.quote(scp_doc)}"
        )
        for mgmt_id, acct_ids, scp_affected in org_scp_groups.values():
            sorted_ids = tuple(sorted(acct_ids))
            attach_cmds = [
                (
                    "aws organizations attach-policy "
                    f"--policy-id {shlex.quote('<SCP_POLICY_ID>')} "
                    f"--target-id {shlex.quote(aid)}"
                )
                for aid in sorted_ids
            ]
            if len(sorted_ids) == 1:
                scp_title = f"Attach SCP denying KMS key deletion in account {sorted_ids[0]}"
            else:
                org_lbl = mgmt_id or sorted_ids[0]
                scp_title = (
                    f"Attach SCP denying KMS key deletion across {len(sorted_ids)} "
                    f"accounts in organisation {org_lbl}"
                )
            fix_suffix = mgmt_id if (mgmt_id is not None) else sorted_ids[0]
            candidates.append(
                _Candidate(
                    priority=1,
                    fix_id=f"scp-deny-kms:{fix_suffix}",
                    cache_tag="",
                    title=scp_title,
                    why=(
                        "Even immutable backups become unreadable if their customer-managed "
                        "KMS key is deleted; a Deny-only SCP blocks key deletion across IAM "
                        "users, roles, and member account root users. It also blocks leaving "
                        "the organisation, which would lift the policy."
                    ),
                    commands=(create_scp_cmd, *attach_cmds),
                    caution=(
                        "Run this from the management account with SCPs enabled. An SCP does "
                        "not bind the management account, though it does bind member account "
                        "root users. While it is attached, the accounts cannot leave the "
                        "organisation. Verify no key-decommissioning automation relies on these "
                        "actions and test on a non-production account first."
                    ),
                    affects_reach=True,
                    affected_stores=frozenset(scp_affected),
                    apply_fn=lambda s, aids=sorted_ids: _apply_scp_deny_kms(s, aids),
                )
            )

    # 3. One shared compliance-locked vault per (account, region) covering all stores that improve.
    for acct in snap.accounts:
        # Buckets whose region is unknown may be in different regions, so each gets its own vault.
        stores_by_region: dict[tuple[str, str], list[Store]] = {}
        for store in acct.stores:
            sr = current_by_arn.get(store.arn)
            if sr is None or sr.verdict == "survives":
                continue
            reg = _store_region(store, snap)
            alone = store.arn if reg == _UNKNOWN_REGION else ""
            stores_by_region.setdefault((reg, alone), []).append(store)

        for (region, alone), group_stores in sorted(
            stores_by_region.items(), key=lambda item: item[0]
        ):
            vault_name = _unique_vault_name(acct, region)
            group_arn_set = frozenset(s.arn for s in group_stores)
            vf_key = (acct.account_id, region, group_arn_set, vault_name)

            cached_vf = vault_filter_cache.get(vf_key) if vault_filter_cache is not None else None
            if cached_vf is not None:
                improved_stores, pre_changes, pre_delta = cached_vf
            else:
                trial_snap = _clone_snapshot_for_trial(snap)
                _apply_new_backup_vault(
                    trial_snap,
                    acct.account_id,
                    [s.arn for s in group_stores],
                    vault_name,
                    region=region,
                )
                trial_partial = analyze(
                    trial_snap,
                    min_lock_days=current.min_lock_days,
                    reach=current.reach,
                    only=group_arn_set,
                )
                improved_stores = []
                changes_list: list[tuple[str, str, str]] = []
                pre_delta = 0
                for after_sr in trial_partial.stores:
                    before_sr = current_by_arn[after_sr.store.arn]
                    diff = _SEVERITY[before_sr.verdict] - _SEVERITY[after_sr.verdict]
                    if diff > 0:
                        # The trial's own copy already has versioning on; commands need the real state.
                        improved_stores.append(before_sr.store)
                        pre_delta += diff
                        changes_list.append(
                            (after_sr.store.name, before_sr.verdict, after_sr.verdict)
                        )
                pre_changes = tuple(changes_list)
                if vault_filter_cache is not None:
                    vault_filter_cache[vf_key] = (improved_stores, pre_changes, pre_delta)

            if not improved_stores:
                continue

            covered_arns = tuple(s.arn for s in improved_stores)
            affected: set[str] = set(covered_arns)
            has_s3 = False
            cmds: list[str] = []
            for s in improved_stores:
                if isinstance(s, S3Store):
                    has_s3 = True
                    if s.versioning != "Enabled":
                        cmds.append(
                            f"aws s3api put-bucket-versioning --bucket {shlex.quote(s.name)} "
                            "--versioning-configuration Status=Enabled"
                        )
                        for rep_src_arn in s3_replicators.get(s.arn, ()):
                            if (
                                rep_src_arn in current_by_arn
                                and current_by_arn[rep_src_arn].verdict != "survives"
                            ):
                                affected.add(rep_src_arn)

            plan_json = json.dumps(
                {
                    "BackupPlanName": f"daily-{vault_name}-{region}",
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
                    "SelectionName": f"protect-{region}",
                    "IamRoleArn": "<BACKUP_ROLE_ARN>",
                    "Resources": list(covered_arns),
                },
                separators=(",", ":"),
            )
            q_vault = shlex.quote(vault_name)
            q_reg = shlex.quote(region)
            cmds.extend(
                (
                    f"aws backup create-backup-vault --region {q_reg} --backup-vault-name {q_vault}",
                    (
                        "aws backup put-backup-vault-lock-configuration "
                        f"--region {q_reg} --backup-vault-name {q_vault} "
                        "--min-retention-days 30 --changeable-for-days 3"
                    ),
                    f"aws backup create-backup-plan --region {q_reg} --backup-plan {shlex.quote(plan_json)}",
                    (
                        "aws backup create-backup-selection "
                        f"--region {q_reg} "
                        f"--backup-plan-id {shlex.quote('<BACKUP_PLAN_ID>')} "
                        f"--backup-selection {shlex.quote(selection_json)}"
                    ),
                )
            )
            if len(improved_stores) == 1:
                title = (
                    f"Back up {improved_stores[0].name} daily into a new "
                    f"compliance-locked vault in {region}"
                )
            else:
                title = (
                    f"Back up {len(improved_stores)} data stores daily into a new "
                    f"compliance-locked vault in {region}"
                )
            caution = (
                "Compliance vault lock protects backups only after the 3-day grace period "
                "and cannot be undone after that; new backups do not protect against deletion "
                "until the first backup completes. Storage is billed until recovery points "
                "expire, and you should try this on a test resource first. "
                "Use an IAM role with AWSBackupServiceRolePolicyForBackup"
            )
            if has_s3:
                caution += " and AWSBackupServiceRolePolicyForS3Backup."
                if region == _UNKNOWN_REGION:
                    caution += (
                        " Replace <REGION> with the bucket's own region before running "
                        "these commands."
                    )
                else:
                    caution += (
                        " A bucket's backup vault must be in the bucket's own region "
                        "(S3 ARNs carry no region, so verify each bucket's region first)."
                    )
                if any("put-bucket-versioning" in c for c in cmds):
                    caution += (
                        " Versioning keeps old versions of changed and deleted objects, and "
                        "they are billed: add a lifecycle rule that expires them."
                    )
            else:
                caution += "."

            affected_frozen = frozenset(affected)
            # Only use precomputed delta/changes when no extra non-surviving S3 replicator needs evaluation.
            use_precomputed = affected_frozen == group_arn_set

            candidates.append(
                _Candidate(
                    priority=2,
                    fix_id=f"backup-vault:{acct.account_id}:{region}" + (f":{alone}" if alone else ""),
                    cache_tag=f"{vault_name}:{len(covered_arns)}",
                    title=title,
                    why=(
                        "Creates an independent, immutable backup copy with a 30-day "
                        "minimum retention lock that no credential can delete early."
                    ),
                    commands=tuple(cmds),
                    caution=caution,
                    affects_reach=False,
                    affected_stores=affected_frozen,
                    apply_fn=lambda s, aid=acct.account_id, sarns=covered_arns, vn=vault_name, reg=region: _apply_new_backup_vault(
                        s, aid, sarns, vn, region=reg
                    ),
                    precomputed_changes=pre_changes if use_precomputed else None,
                    precomputed_delta=pre_delta if use_precomputed else None,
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
    """Select verified fixes, cheapest kind first, then by total severity removed.

    Locking a vault that already holds backups or denying key deletion costs nothing to
    store, so new backups are only proposed for what those cannot protect.
    """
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
    vault_filter_cache: dict[
        tuple[str, str, frozenset[str], str],
        tuple[list[Store], tuple[tuple[str, str, str], ...], int],
    ] = {}

    for _ in range(max(0, limit)):
        candidates = _build_candidates(
            sim_snap, current, vault_filter_cache=vault_filter_cache
        )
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
            elif cand.precomputed_delta is not None and cand.precomputed_changes is not None:
                delta = cand.precomputed_delta
                changes = cand.precomputed_changes
                score = (-cand.priority, delta, len(changes), cand.fix_id)
                score_cache[ckey] = (delta, changes, score, cand.affected_stores)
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
                score = (-cand.priority, delta, len(changes), cand.fix_id)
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
            vault_filter_cache.clear()
        else:
            touched = best_cand.affected_stores
            to_drop = [
                k
                for k, (_, _, _, c_affected) in score_cache.items()
                if k[0] == best_cand.fix_id or (c_affected & touched)
            ]
            for k in to_drop:
                del score_cache[k]
            vf_to_drop = [
                k
                for k in vault_filter_cache
                if k[2] & touched
            ]
            for k in vf_to_drop:
                del vault_filter_cache[k]

    return Plan(
        fixes=tuple(chosen_fixes),
        final_counts=current.counts(),
        advice=_collect_advice(current),
    )
