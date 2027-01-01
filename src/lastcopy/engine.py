"""Evaluate destruction routes and compute per-store verdicts."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal

from lastcopy.iam import Access, Evaluator, Resource
from lastcopy.model import (
    Account,
    DynamoStore,
    EbsStore,
    Key,
    Principal,
    RdsStore,
    RecoveryPoint,
    S3Store,
    Snapshot,
    Store,
    Vault,
)
from lastcopy.org import OrgMap
from lastcopy.reach import Foothold, compute_reach, is_synthetic_admin

Speed = Literal["fast", "slow"]

_GUARD_ACTIONS: dict[str, tuple[str, str | None]] = {
    "s3": ("s3:PutBucketPolicy", "s3:DeleteBucketPolicy"),
    "kms": ("kms:PutKeyPolicy", None),
    "vault": ("backup:PutBackupVaultAccessPolicy", "backup:DeleteBackupVaultAccessPolicy"),
    "dynamodb": ("dynamodb:PutResourcePolicy", "dynamodb:DeleteResourcePolicy"),
}

_GUARD_ALLOW_ACTIONS: dict[str, str] = {
    "s3": "s3:*",
    "kms": "kms:*",
    "vault": "backup:*",
    "dynamodb": "dynamodb:*",
}

_GUARD_POLICY_LABELS: dict[str, str] = {
    "s3": "bucket policy",
    "kms": "key policy",
    "vault": "access policy",
    "dynamodb": "resource policy",
}

_DYNAMO_ITEM_ACTIONS: frozenset[str] = frozenset(
    {
        "dynamodb:deleteitem",
        "dynamodb:putitem",
        "dynamodb:updateitem",
        "dynamodb:batchwriteitem",
        "dynamodb:partiqldelete",
        "dynamodb:partiqlupdate",
        "dynamodb:partiqlinsert",
    }
)

_ActorKey = tuple[str, bool, bool, bool, bool]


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
    fast_route: Route | None
    eventual_route: Route | None

    @property
    def route(self) -> Route | None:
        """Return fast_route if fast > NO else eventual_route."""
        return self.fast_route if self.fast > Access.NO else self.eventual_route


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


@dataclass(frozen=True)
class _ActionOption:
    """One pre-evaluated way a reach group can execute (action, resource)."""

    access: Access
    edit_cost: int  # 0 = direct, 1 = delete policy, 2 = put policy, 3 = delete + put
    # Independent actor key pools per role (del, put, exec) achieving `access`.
    del_actors: tuple[_ActorKey, ...]
    put_actors: tuple[_ActorKey, ...]
    exec_actors: tuple[_ActorKey, ...]
    guard_kind: str
    guard_target: str
    action: str


@dataclass(frozen=True)
class _RoutePlan:
    """Route outcome computed once per reach equivalence class."""

    actions: tuple[str, ...]
    access: Access
    speed: Speed
    explanation: str
    # Either static zero-permission route (part_options=()) or per-part chosen _ActionOption
    part_options: tuple[_ActionOption, ...]


def _speed_from_remaining(remaining: timedelta, min_lock_days: int) -> Speed | None:
    if remaining <= timedelta(hours=48):
        return "fast"
    if remaining < timedelta(days=min_lock_days):
        return "slow"
    return None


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


class _EngineCtx:
    """Shared caches and precomputed actor capability maps for one analyze() call."""

    def __init__(
        self,
        snapshot: Snapshot,
        evaluator: Evaluator,
        reach: dict[str, list[Foothold]],
        extra_actors: list[tuple[Principal, bool, bool, bool, bool]] = (),  # type: ignore[assignment]
    ) -> None:
        self.snapshot = snapshot
        self.evaluator = evaluator
        self.multi_account = len(snapshot.accounts) > 1
        self.actors: dict[_ActorKey, tuple[Principal, bool, bool, bool, bool]] = {}

        for footholds in reach.values():
            for fh in footholds:
                akey: _ActorKey = (
                    fh.principal.arn,
                    fh.elevated,
                    fh.ignore_scps,
                    fh.denies_removed,
                    fh.boundary_removed,
                )
                if akey not in self.actors:
                    self.actors[akey] = (
                        fh.principal,
                        fh.elevated,
                        fh.ignore_scps,
                        fh.denies_removed,
                        fh.boundary_removed,
                    )

        for p, elev, ign, den_rem, bnd_rem in extra_actors:
            akey = (p.arn, elev, ign, den_rem, bnd_rem)
            if akey not in self.actors:
                self.actors[akey] = (p, elev, ign, den_rem, bnd_rem)

        self._capable_cache: dict[
            tuple[Any, ...], tuple[dict[str, Any] | None, dict[_ActorKey, Access]]
        ] = {}
        self._allow_all_pol_cache: dict[str, dict[str, Any]] = {}
        self._allow_all_eval_cache: dict[
            tuple[Any, ...], tuple[dict[str, Any] | None, dict[_ActorKey, Access]]
        ] = {}

    def label(self, p: Principal) -> str:
        if is_synthetic_admin(p):
            return p.name
        if self.multi_account:
            return f"{p.name} ({p.account_id})"
        return p.name

    def _allow_all_policy(self, kind: str) -> dict[str, Any]:
        """The policy an attacker would write. It can name a role session, so no boundary limits it."""
        pol = self._allow_all_pol_cache.get(kind)
        if pol is None:
            pol = {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": _GUARD_ALLOW_ACTIONS[kind],
                        "Resource": "*",
                    }
                ],
            }
            self._allow_all_pol_cache[kind] = pol
        return pol

    def capable(self, action: str, resource: Resource) -> dict[_ActorKey, Access]:
        key = (
            action.lower(),
            resource.arn,
            resource.account_id,
            resource.kind,
            resource.any_resource,
            id(resource.policy),
        )
        entry = self._capable_cache.get(key)
        if entry is not None and entry[0] is resource.policy:
            return entry[1]

        out: dict[_ActorKey, Access] = {}
        ev = self.evaluator
        for akey, (p, elev, ign, den_rem, bnd_rem) in self.actors.items():
            acc = ev.access(
                p,
                action,
                resource,
                elevated=elev,
                ignore_scps=ign,
                denies_removed=den_rem,
                boundary_removed=bnd_rem,
            )
            if acc > Access.NO:
                out[akey] = acc
        self._capable_cache[key] = (resource.policy, out)
        return out

    def capable_with_put_allow(self, action: str, resource: Resource) -> dict[_ActorKey, Access]:
        key = (
            action.lower(),
            resource.arn,
            resource.account_id,
            resource.kind,
            resource.any_resource,
        )
        entry = self._allow_all_eval_cache.get(key)
        if entry is not None:
            return entry[1]

        out: dict[_ActorKey, Access] = {}
        ev = self.evaluator
        for akey, (p, elev, ign, den_rem, bnd_rem) in self.actors.items():
            pol = self._allow_all_policy(resource.kind)
            allow_res = Resource(
                arn=resource.arn,
                account_id=resource.account_id,
                policy=pol,
                kind=resource.kind,
                guard_arn=resource.guard_arn,
                any_resource=resource.any_resource,
            )
            acc = ev.access(
                p,
                action,
                allow_res,
                elevated=elev,
                ignore_scps=ign,
                denies_removed=den_rem,
                boundary_removed=bnd_rem,
            )
            if acc > Access.NO:
                out[akey] = acc
        self._allow_all_eval_cache[key] = (None, out)
        return out


@dataclass(frozen=True)
class _ReachGroup:
    """Credentials sharing identical (actor_key -> access) reachabilities."""

    reach_map: dict[_ActorKey, Access]
    ordered_keys: tuple[_ActorKey, ...]


def _eval_action_for_group(
    ctx: _EngineCtx,
    group: _ReachGroup,
    action: str,
    resource: Resource,
    cap: Access = Access.YES,
) -> _ActionOption | None:
    """Find best access and winning actor tuples for (action, resource) over group."""
    reach_map = group.reach_map
    direct_cap = ctx.capable(action, resource)

    best_direct = Access.NO
    direct_actors: list[_ActorKey] = []

    if len(direct_cap) <= len(reach_map):
        for akey, perm in direct_cap.items():
            r_acc = reach_map.get(akey)
            if r_acc is None:
                continue
            acc = min(cap, r_acc, perm)
            if acc > best_direct:
                best_direct = acc
                direct_actors = [akey]
            elif acc == best_direct and acc > Access.NO:
                direct_actors.append(akey)
    else:
        for akey in group.ordered_keys:
            r_acc = reach_map[akey]
            if r_acc < best_direct:
                break
            perm = direct_cap.get(akey)
            if perm is None:
                continue
            acc = min(cap, r_acc, perm)
            if acc > best_direct:
                best_direct = acc
                direct_actors = [akey]
            elif acc == best_direct and acc > Access.NO:
                direct_actors.append(akey)

    if best_direct == cap or best_direct == Access.YES or resource.kind not in _GUARD_ACTIONS:
        if best_direct == Access.NO:
            return None
        return _ActionOption(
            access=best_direct,
            edit_cost=0,
            del_actors=(),
            put_actors=(),
            exec_actors=tuple(direct_actors),
            guard_kind=resource.kind,
            guard_target=resource.guard_arn or resource.arn,
            action=action,
        )

    # Guard editing (property of the credential's whole reach).
    put_act, del_act = _GUARD_ACTIONS[resource.kind]
    guard_arn = resource.guard_arn or resource.arn
    guard_res = Resource(
        arn=guard_arn,
        account_id=resource.account_id,
        policy=resource.policy,
        kind=resource.kind,
    )

    def _best_in_cap(cap_map: dict[_ActorKey, Access]) -> tuple[Access, list[_ActorKey]]:
        b = Access.NO
        ks: list[_ActorKey] = []
        if len(cap_map) <= len(reach_map):
            for ak, pm in cap_map.items():
                ra = reach_map.get(ak)
                if ra is None:
                    continue
                v = min(ra, pm)
                if v > b:
                    b = v
                    ks = [ak]
                elif v == b and v > Access.NO:
                    ks.append(ak)
        else:
            for ak in group.ordered_keys:
                ra = reach_map[ak]
                if ra < b:
                    break
                pm = cap_map.get(ak)
                if pm is None:
                    continue
                v = min(ra, pm)
                if v > b:
                    b = v
                    ks = [ak]
                elif v == b and v > Access.NO:
                    ks.append(ak)
        return b, ks

    best_acc = best_direct
    best_cost = 0
    best_del: list[_ActorKey] = []
    best_put: list[_ActorKey] = []
    best_exec: list[_ActorKey] = list(direct_actors)

    del_acc = Access.NO
    del_keys: list[_ActorKey] = []
    if del_act is not None and resource.policy is not None:
        del_acc, del_keys = _best_in_cap(ctx.capable(del_act, guard_res))
        if del_acc > best_direct:
            no_pol_res = Resource(
                arn=resource.arn,
                account_id=resource.account_id,
                policy=None,
                kind=resource.kind,
                guard_arn=resource.guard_arn,
                any_resource=resource.any_resource,
            )
            exec_acc, exec_keys = _best_in_cap(ctx.capable(action, no_pol_res))
            after_del = min(cap, del_acc, exec_acc)
            if after_del > best_acc:
                best_acc = after_del
                best_cost = 1
                best_del = list(del_keys)
                best_put = []
                best_exec = list(exec_keys)

    put_acc, put_keys = _best_in_cap(ctx.capable(put_act, guard_res))
    put_del_keys: list[_ActorKey] = []
    put_via_del_acc = Access.NO
    if del_acc > put_acc and resource.policy is not None:
        no_pol_guard = Resource(
            arn=guard_arn,
            account_id=resource.account_id,
            policy=None,
            kind=resource.kind,
        )
        p2_acc, p2_keys = _best_in_cap(ctx.capable(put_act, no_pol_guard))
        cand_via_del = min(del_acc, p2_acc)
        if cand_via_del > put_acc:
            put_via_del_acc = cand_via_del
            put_del_keys = p2_keys

    eff_put_acc = max(put_acc, put_via_del_acc)
    if eff_put_acc > best_acc:
        use_del = put_via_del_acc > put_acc
        active_put_keys = put_del_keys if use_del else put_keys
        active_del_keys = list(del_keys) if use_del else []
        edit_cost = 3 if use_del else 2

        is_outside_bypass = (resource.kind == "s3") or (
            resource.kind == "dynamodb" and action.lower() in _DYNAMO_ITEM_ACTIONS
        )
        if is_outside_bypass:
            after_put = min(cap, eff_put_acc)
            if after_put > best_acc:
                best_acc = after_put
                best_cost = edit_cost
                best_del = active_del_keys
                best_put = list(active_put_keys)
                best_exec = []
        else:
            allow_acc, allow_keys = _best_in_cap(ctx.capable_with_put_allow(action, resource))
            after_put = min(cap, eff_put_acc, allow_acc)
            if after_put > best_acc:
                best_acc = after_put
                best_cost = edit_cost
                best_del = active_del_keys
                best_put = list(active_put_keys)
                best_exec = list(allow_keys)

    if best_acc == Access.NO:
        return None
    return _ActionOption(
        access=best_acc,
        edit_cost=best_cost,
        del_actors=tuple(best_del),
        put_actors=tuple(best_put),
        exec_actors=tuple(best_exec),
        guard_kind=resource.kind,
        guard_target=guard_arn,
        action=action,
    )


def _plan_single(
    ctx: _EngineCtx,
    group: _ReachGroup,
    action: str,
    resource: Resource,
    *,
    speed: Speed,
    explanation: str,
    cap: Access = Access.YES,
) -> _RoutePlan | None:
    opt = _eval_action_for_group(ctx, group, action, resource, cap=cap)
    if opt is None:
        return None
    return _RoutePlan(
        actions=(action,),
        access=opt.access,
        speed=speed,
        explanation=explanation,
        part_options=(opt,),
    )


def _plan_all(
    ctx: _EngineCtx,
    group: _ReachGroup,
    parts: list[tuple[str, Resource, Access]],
    *,
    speed: Speed,
    explanation: str,
) -> _RoutePlan | None:
    opts: list[_ActionOption] = []
    for action, res, cap in parts:
        opt = _eval_action_for_group(ctx, group, action, res, cap=cap)
        if opt is None:
            return None
        opts.append(opt)
    overall_acc = min(o.access for o in opts)
    return _RoutePlan(
        actions=tuple(act for act, _, _ in parts),
        access=overall_acc,
        speed=speed,
        explanation=explanation,
        part_options=tuple(opts),
    )


def _materialize_route(
    plan: _RoutePlan,
    ctx: _EngineCtx,
    fh_by_actor: dict[_ActorKey, Foothold],
    footholds: list[Foothold],
) -> Route:
    """Resolve concrete Route.steps for a specific credential from a _RoutePlan."""
    if not plan.part_options:
        return Route(
            actions=plan.actions,
            access=plan.access,
            speed=plan.speed,
            steps=(),
            explanation=plan.explanation,
        )

    def _fh_sort_key(k: _ActorKey) -> tuple[Any, ...]:
        fh = fh_by_actor[k]
        return (
            len(fh.steps),
            fh.elevated,
            fh.denies_removed,
            fh.boundary_removed,
            fh.ignore_scps,
            fh.principal.arn,
        )

    # Check if a single direct foothold achieves plan.access on all parts (no policy edits).
    if all(opt.edit_cost == 0 for opt in plan.part_options):
        exec_sets = [set(opt.exec_actors) for opt in plan.part_options]
        common = set.intersection(*exec_sets) if exec_sets else set()
        if common:
            best_fh = fh_by_actor[min(common, key=_fh_sort_key)]
            return Route(
                actions=plan.actions,
                access=plan.access,
                speed=plan.speed,
                steps=best_fh.steps,
                explanation=plan.explanation,
            )

    reach_step_lists: list[tuple[str, ...]] = []
    edit_steps: list[str] = []
    edit_seen: set[str] = set()
    actor_actions: list[tuple[str, str]] = []
    distinct_actors: set[str] = set()

    for opt in plan.part_options:
        d_k = min(opt.del_actors, key=_fh_sort_key) if opt.del_actors else None
        p_k = min(opt.put_actors, key=_fh_sort_key) if opt.put_actors else None
        e_k = min(opt.exec_actors, key=_fh_sort_key) if opt.exec_actors else None

        pol_label = _GUARD_POLICY_LABELS.get(opt.guard_kind, "policy")
        put_act, del_act = _GUARD_ACTIONS.get(opt.guard_kind, ("", None))

        if d_k is not None:
            fh_d = fh_by_actor[d_k]
            reach_step_lists.append(fh_d.steps)
            d_lbl = ctx.label(fh_d.principal)
            distinct_actors.add(fh_d.principal.arn)
            step = f"{d_lbl} deletes the {pol_label} of {opt.guard_target}"
            if step not in edit_seen:
                edit_seen.add(step)
                edit_steps.append(step)
            if del_act is not None:
                actor_actions.append((d_lbl, del_act))

        if p_k is not None:
            fh_p = fh_by_actor[p_k]
            reach_step_lists.append(fh_p.steps)
            p_lbl = ctx.label(fh_p.principal)
            distinct_actors.add(fh_p.principal.arn)
            step = f"{p_lbl} rewrites the {pol_label} of {opt.guard_target}"
            if step not in edit_seen:
                edit_seen.add(step)
                edit_steps.append(step)
            if e_k is not None:
                actor_actions.append((p_lbl, put_act))

        if e_k is not None:
            fh_e = fh_by_actor[e_k]
            reach_step_lists.append(fh_e.steps)
            e_lbl = ctx.label(fh_e.principal)
            distinct_actors.add(fh_e.principal.arn)
            actor_actions.append((e_lbl, opt.action))

    final_steps = list(_merge_steps(reach_step_lists))
    final_steps.extend(edit_steps)
    if len(distinct_actors) > 1:
        seen_aa: set[tuple[str, str]] = set()
        for actor_lbl, act in actor_actions:
            if (actor_lbl, act) not in seen_aa:
                seen_aa.add((actor_lbl, act))
                final_steps.append(f"{actor_lbl} runs {act}")

    return Route(
        actions=plan.actions,
        access=plan.access,
        speed=plan.speed,
        steps=tuple(final_steps),
        explanation=plan.explanation,
    )


def _pick_best_plan(plans: list[_RoutePlan]) -> _RoutePlan | None:
    best: _RoutePlan | None = None
    best_key: tuple[int, int, int] = (0, 0, 0)
    for p in plans:
        if p.access == Access.NO:
            continue
        edit_penalty = -sum(o.edit_cost for o in p.part_options)
        key = (int(p.access), 1 if p.speed == "fast" else 0, edit_penalty)
        if best is None or key > best_key:
            best = p
            best_key = key
    return best


def _key_plans(
    kms_key_arn: str | None,
    keys_by_arn: dict[str, Key],
    ctx: _EngineCtx,
    group: _ReachGroup,
) -> list[_RoutePlan]:
    if kms_key_arn is None:
        return []
    if ":alias/aws/" in kms_key_arn or kms_key_arn.startswith("alias/aws/"):
        return []
    key = keys_by_arn.get(kms_key_arn)
    if key is None:
        return [
            _RoutePlan(
                actions=(),
                access=Access.MAYBE,
                speed="slow",
                explanation=f"KMS key {kms_key_arn} is missing from snapshot (no permission needed)",
                part_options=(),
            )
        ]
    if key.manager == "AWS":
        return []
    key_res = Resource(arn=key.arn, account_id=key.account_id, policy=key.policy, kind="kms")
    plans: list[_RoutePlan] = []
    sched = _plan_single(
        ctx,
        group,
        "kms:ScheduleKeyDeletion",
        key_res,
        speed="slow",
        explanation=f"Schedule deletion of KMS key {key.arn}",
    )
    if sched is not None:
        plans.append(sched)
    if key.origin == "EXTERNAL":
        del_mat = _plan_single(
            ctx,
            group,
            "kms:DeleteImportedKeyMaterial",
            key_res,
            speed="fast",
            explanation=f"Delete imported key material on EXTERNAL key {key.arn}",
        )
        if del_mat is not None:
            plans.append(del_mat)
    return plans


def _s3_live_plans(
    store: S3Store, ctx: _EngineCtx, group: _ReachGroup
) -> list[_RoutePlan]:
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
    plans: list[_RoutePlan] = []
    for act, res, desc in (
        ("s3:DeleteObject", obj_res, f"Delete objects in {store.name}"),
        ("s3:PutObject", obj_res, f"Overwrite objects in {store.name}"),
        ("s3:DeleteObjectVersion", obj_res, f"Delete object versions in {store.name}"),
        ("s3:PutLifecycleConfiguration", bkt_res, f"Expire objects via lifecycle on {store.name}"),
    ):
        p = _plan_single(ctx, group, act, res, speed="fast", explanation=desc)
        if p is not None:
            plans.append(p)
    return plans


def _s3_versions_plans(
    store: S3Store,
    ctx: _EngineCtx,
    group: _ReachGroup,
    collected_at: datetime,
    min_lock_days: int,
) -> list[_RoutePlan]:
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
    cap_del = Access.MAYBE if store.mfa_delete else Access.YES
    plans: list[_RoutePlan] = []

    def _add_unlocked_plans(speed: Speed, note: str, extra_cap: Access = Access.YES) -> None:
        p_del = _plan_single(
            ctx,
            group,
            "s3:DeleteObjectVersion",
            obj_res,
            speed=speed,
            explanation=f"Delete object versions in {store.name}{note}",
            cap=min(cap_del, extra_cap),
        )
        if p_del is not None:
            plans.append(p_del)
        if not store.mfa_delete:
            p_lc = _plan_single(
                ctx,
                group,
                "s3:PutLifecycleConfiguration",
                bkt_res,
                speed=speed,
                explanation=f"Expire object versions via lifecycle on {store.name}{note}",
                cap=extra_cap,
            )
            if p_lc is not None:
                plans.append(p_lc)

    if store.object_lock is None:
        _add_unlocked_plans("fast", " (MFA delete uncertain)" if store.mfa_delete else "")
    else:
        if store.object_lock.mode == "GOVERNANCE":
            p_gov = _plan_all(
                ctx,
                group,
                [
                    ("s3:DeleteObjectVersion", obj_res, cap_del),
                    ("s3:BypassGovernanceRetention", obj_res, Access.YES),
                ],
                speed="fast",
                explanation=f"Bypass governance lock and delete versions in {store.name}",
            )
            if p_gov is not None:
                plans.append(p_gov)

        if store.object_lock.all_locked_until is None:
            _add_unlocked_plans(
                "fast",
                " (default Object Lock only; older versions may be unlocked)",
                extra_cap=Access.MAYBE,
            )
        else:
            rem = store.object_lock.all_locked_until - collected_at
            spd = _speed_from_remaining(rem, min_lock_days)
            if spd is not None:
                _add_unlocked_plans(
                    spd,
                    f" after Object Lock expires on {store.object_lock.all_locked_until.isoformat()}",
                )

    return plans


def _rds_live_plans(
    store: RdsStore, ctx: _EngineCtx, group: _ReachGroup
) -> list[_RoutePlan]:
    db_res = Resource(arn=store.arn, account_id=store.account_id, policy=None, kind="other")
    if store.deletion_protection:
        p = _plan_all(
            ctx,
            group,
            [
                ("rds:ModifyDBInstance", db_res, Access.YES),
                ("rds:DeleteDBInstance", db_res, Access.YES),
            ],
            speed="fast",
            explanation=f"Disable deletion protection and delete RDS instance {store.name}",
        )
    else:
        p = _plan_single(
            ctx,
            group,
            "rds:DeleteDBInstance",
            db_res,
            speed="fast",
            explanation=f"Delete RDS instance {store.name}",
        )
    return [p] if p is not None else []


def _rds_automated_plans(
    store: RdsStore, ctx: _EngineCtx, group: _ReachGroup
) -> list[_RoutePlan]:
    db_res = Resource(arn=store.arn, account_id=store.account_id, policy=None, kind="other")
    auto_res = Resource(
        arn=store.automated_backup_arn or store.arn,
        account_id=store.account_id,
        policy=None,
        kind="other",
    )
    plans: list[_RoutePlan] = []
    p_mod = _plan_single(
        ctx,
        group,
        "rds:ModifyDBInstance",
        db_res,
        speed="fast",
        explanation=f"Set automated backup retention to 0 on {store.name}",
    )
    if p_mod is not None:
        plans.append(p_mod)
    plans.extend(_rds_live_plans(store, ctx, group))
    p_del = _plan_single(
        ctx,
        group,
        "rds:DeleteDBInstanceAutomatedBackup",
        auto_res,
        speed="fast",
        explanation=f"Delete RDS automated backups for {store.name}",
    )
    if p_del is not None:
        plans.append(p_del)
    return plans


def _dynamodb_live_plans(
    store: DynamoStore, ctx: _EngineCtx, group: _ReachGroup
) -> list[_RoutePlan]:
    tbl_res = Resource(
        arn=store.arn, account_id=store.account_id, policy=store.policy, kind="dynamodb"
    )
    plans: list[_RoutePlan] = []
    if store.deletion_protection:
        p_tbl = _plan_all(
            ctx,
            group,
            [
                ("dynamodb:UpdateTable", tbl_res, Access.YES),
                ("dynamodb:DeleteTable", tbl_res, Access.YES),
            ],
            speed="fast",
            explanation=f"Disable deletion protection and delete table {store.name}",
        )
    else:
        p_tbl = _plan_single(
            ctx,
            group,
            "dynamodb:DeleteTable",
            tbl_res,
            speed="fast",
            explanation=f"Delete DynamoDB table {store.name}",
        )
    if p_tbl is not None:
        plans.append(p_tbl)

    for act in (
        "dynamodb:DeleteItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:BatchWriteItem",
        "dynamodb:PartiQLDelete",
        "dynamodb:PartiQLUpdate",
        "dynamodb:PartiQLInsert",
    ):
        p = _plan_single(
            ctx,
            group,
            act,
            tbl_res,
            speed="fast",
            explanation=f"Destroy table data in {store.name} via {act}",
        )
        if p is not None:
            plans.append(p)
    return plans


def _ebs_live_plans(
    store: EbsStore, ctx: _EngineCtx, group: _ReachGroup
) -> list[_RoutePlan]:
    vol_res = Resource(arn=store.arn, account_id=store.account_id, policy=None, kind="other")
    inst_res = Resource(
        arn=f"arn:aws:ec2:*:{store.account_id}:instance/*",
        account_id=store.account_id,
        policy=None,
        kind="other",
        any_resource=True,
    )
    plans: list[_RoutePlan] = []
    p_del = _plan_single(
        ctx,
        group,
        "ec2:DeleteVolume",
        vol_res,
        speed="fast",
        explanation=f"Delete EBS volume {store.name}",
    )
    if p_del is not None:
        plans.append(p_del)
    p_term = _plan_single(
        ctx,
        group,
        "ec2:TerminateInstances",
        inst_res,
        speed="fast",
        explanation=f"Terminate instance attached to {store.name} (may delete volume on termination)",
        cap=Access.MAYBE,
    )
    if p_term is not None:
        plans.append(p_term)
    return plans


def _ebs_snapshot_plans(
    store: EbsStore,
    snap_idx: int,
    ctx: _EngineCtx,
    group: _ReachGroup,
    collected_at: datetime,
    min_lock_days: int,
) -> list[_RoutePlan]:
    snap = store.snapshots[snap_idx]
    snap_res = Resource(arn=snap.arn, account_id=store.account_id, policy=None, kind="other")
    plans: list[_RoutePlan] = []
    if snap.lock is None:
        p = _plan_single(
            ctx,
            group,
            "ec2:DeleteSnapshot",
            snap_res,
            speed="fast",
            explanation=f"Delete EBS snapshot {snap.arn}",
        )
        if p is not None:
            plans.append(p)
    else:
        if snap.lock.mode == "governance":
            for unlock_act, desc in (
                ("ec2:UnlockSnapshot", f"Unlock governance lock and delete EBS snapshot {snap.arn}"),
                ("ec2:LockSnapshot", f"Shorten governance lock and delete EBS snapshot {snap.arn}"),
            ):
                p_gov = _plan_all(
                    ctx,
                    group,
                    [
                        (unlock_act, snap_res, Access.YES),
                        ("ec2:DeleteSnapshot", snap_res, Access.YES),
                    ],
                    speed="fast",
                    explanation=desc,
                )
                if p_gov is not None:
                    plans.append(p_gov)
        rem = (
            (snap.lock.expires_at - collected_at)
            if snap.lock.expires_at is not None
            else timedelta(0)
        )
        spd = _speed_from_remaining(rem, min_lock_days)
        if spd is not None:
            p_exp = _plan_single(
                ctx,
                group,
                "ec2:DeleteSnapshot",
                snap_res,
                speed=spd,
                explanation=f"Delete EBS snapshot {snap.arn} ({'expired/no-expiry' if spd == 'fast' else 'short'} lock)",
            )
            if p_exp is not None:
                plans.append(p_exp)
    return plans


def _recovery_point_plans(
    rp: RecoveryPoint,
    vault: Vault,
    ctx: _EngineCtx,
    group: _ReachGroup,
    collected_at: datetime,
    min_lock_days: int,
) -> list[_RoutePlan]:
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
    plans: list[_RoutePlan] = []

    is_locked_now = (
        vault.locked
        and vault.lock_date is not None
        and vault.lock_date <= collected_at
    )

    if not vault.locked:
        for act in ("backup:DeleteRecoveryPoint", "backup:UpdateRecoveryPointLifecycle"):
            p = _plan_single(
                ctx,
                group,
                act,
                rp_res,
                speed="fast",
                explanation=f"Delete recovery point {rp.arn} in vault {vault.name}",
            )
            if p is not None:
                plans.append(p)
    elif not is_locked_now:
        for act in ("backup:DeleteRecoveryPoint", "backup:UpdateRecoveryPointLifecycle"):
            p = _plan_all(
                ctx,
                group,
                [
                    ("backup:DeleteBackupVaultLockConfiguration", vault_res, Access.YES),
                    (act, rp_res, Access.YES),
                ],
                speed="fast",
                explanation=f"Remove pending vault lock on {vault.name} and delete {rp.arn}",
            )
            if p is not None:
                plans.append(p)

    # Natural expiry applies in every vault (locked or not) and needs no permission.
    if rp.delete_at is not None:
        rem = rp.delete_at - collected_at
        spd = _speed_from_remaining(rem, min_lock_days)
        if spd is not None:
            plans.append(
                _RoutePlan(
                    actions=(),
                    access=Access.YES,
                    speed=spd,
                    explanation=(
                        f"Recovery point {rp.arn} in vault {vault.name} expires on "
                        f"{rp.delete_at.isoformat()} (no permission needed)"
                    ),
                    part_options=(),
                )
            )

    return plans


def _threat_steps_count(threat: Threat) -> int:
    seen: set[str] = set()
    for cr in threat.results:
        if cr.copy.verified and cr.route is not None:
            seen.update(cr.route.steps)
    return len(seen)


def _is_stale_copy(created_at: datetime | None, collected_at: datetime) -> bool:
    return created_at is not None and (collected_at - created_at) > timedelta(days=35)


def _stale_plan(label: str, created_at: datetime, collected_at: datetime) -> _RoutePlan:
    age_days = (collected_at - created_at).days
    return _RoutePlan(
        actions=(),
        access=Access.MAYBE,
        speed="fast",
        explanation=(
            f"{label} is {age_days} days old: too old to stand in for today's data "
            "(no permission needed)"
        ),
        part_options=(),
    )


def _is_safe_key(kms_key_arn: str | None, keys_by_arn: dict[str, Key]) -> bool:
    if kms_key_arn is None:
        return True
    if ":alias/aws/" in kms_key_arn or kms_key_arn.startswith("alias/aws/"):
        return True
    key = keys_by_arn.get(kms_key_arn)
    return key is not None and key.manager == "AWS"


def _is_copy_immutable(
    spec: tuple[str, object],
    keys_by_arn: dict[str, Key],
    collected_at: datetime,
    min_lock_days: int,
) -> bool:
    """Return True if this backup copy survives structurally from locks alone."""
    kind_tag, payload = spec
    if kind_tag == "s3_versions":
        s: S3Store = payload  # type: ignore[assignment]
        return (
            s.versioning == "Enabled"
            and s.object_lock is not None
            and s.object_lock.mode == "COMPLIANCE"
            and s.object_lock.all_locked_until is not None
            and (s.object_lock.all_locked_until - collected_at) >= timedelta(days=min_lock_days)
            and _is_safe_key(s.kms_key_arn, keys_by_arn)
        )
    if kind_tag == "s3_replica":
        dest_s: S3Store = payload[0]  # type: ignore[index]
        complete: bool = payload[1]  # type: ignore[index]
        return (
            complete
            and dest_s.versioning == "Enabled"
            and dest_s.object_lock is not None
            and dest_s.object_lock.mode == "COMPLIANCE"
            and dest_s.object_lock.all_locked_until is not None
            and (dest_s.object_lock.all_locked_until - collected_at) >= timedelta(days=min_lock_days)
            and _is_safe_key(dest_s.kms_key_arn, keys_by_arn)
        )
    if kind_tag == "ebs_snap":
        es, idx = payload  # type: ignore[misc]
        snap = es.snapshots[idx]
        return (
            not _is_stale_copy(snap.created_at, collected_at)
            and snap.lock is not None
            and snap.lock.mode == "compliance"
            and snap.lock.expires_at is not None
            and (snap.lock.expires_at - collected_at) >= timedelta(days=min_lock_days)
            and _is_safe_key(snap.kms_key_arn, keys_by_arn)
        )
    if kind_tag == "backup_rp":
        vault, rp = payload  # type: ignore[misc]
        return (
            not _is_stale_copy(rp.created_at, collected_at)
            and vault.locked
            and vault.lock_date is not None
            and vault.lock_date <= collected_at
            and (rp.delete_at is None or (rp.delete_at - collected_at) >= timedelta(days=min_lock_days))
            and _is_safe_key(rp.kms_key_arn, keys_by_arn)
        )
    return False


def _copy_plans(
    spec: tuple[str, object],
    ctx: _EngineCtx,
    group: _ReachGroup,
    keys_by_arn: dict[str, Key],
    collected_at: datetime,
    min_lock_days: int,
) -> list[_RoutePlan]:
    kind_tag, payload = spec
    if kind_tag == "unverified":
        return []
    if kind_tag == "s3_live":
        s: S3Store = payload  # type: ignore[assignment]
        return _s3_live_plans(s, ctx, group) + _key_plans(s.kms_key_arn, keys_by_arn, ctx, group)
    if kind_tag == "s3_versions":
        s = payload  # type: ignore[assignment]
        return _s3_versions_plans(s, ctx, group, collected_at, min_lock_days) + _key_plans(
            s.kms_key_arn, keys_by_arn, ctx, group
        )
    if kind_tag == "s3_replica":
        dest_s: S3Store = payload[0]  # type: ignore[index]
        complete: bool = payload[1]  # type: ignore[index]
        base = (
            _s3_versions_plans(dest_s, ctx, group, collected_at, min_lock_days)
            if dest_s.versioning == "Enabled"
            else _s3_live_plans(dest_s, ctx, group)
        )
        extra: list[_RoutePlan] = []
        if not complete:
            extra.append(
                _RoutePlan(
                    actions=(),
                    access=Access.MAYBE,
                    speed="fast",
                    explanation=(
                        f"Replica {dest_s.name} has complete=false; pre-replication objects "
                        "may be missing (no permission needed)"
                    ),
                    part_options=(),
                )
            )
        return base + extra + _key_plans(dest_s.kms_key_arn, keys_by_arn, ctx, group)
    if kind_tag == "rds_live":
        rs: RdsStore = payload  # type: ignore[assignment]
        return _rds_live_plans(rs, ctx, group) + _key_plans(rs.kms_key_arn, keys_by_arn, ctx, group)
    if kind_tag == "rds_auto":
        rs = payload  # type: ignore[assignment]
        return _rds_automated_plans(rs, ctx, group) + _key_plans(
            rs.kms_key_arn, keys_by_arn, ctx, group
        )
    if kind_tag == "rds_snap":
        rs, idx = payload  # type: ignore[misc]
        snap = rs.snapshots[idx]
        snap_res = Resource(arn=snap.arn, account_id=rs.account_id, policy=None, kind="other")
        p = _plan_single(
            ctx,
            group,
            "rds:DeleteDBSnapshot",
            snap_res,
            speed="fast",
            explanation=f"Delete RDS snapshot {snap.arn}",
        )
        stale = (
            [_stale_plan(f"RDS snapshot {snap.arn}", snap.created_at, collected_at)]
            if _is_stale_copy(snap.created_at, collected_at)
            else []
        )
        return ([p] if p is not None else []) + stale + _key_plans(
            snap.kms_key_arn, keys_by_arn, ctx, group
        )
    if kind_tag == "ddb_live":
        ds: DynamoStore = payload  # type: ignore[assignment]
        return _dynamodb_live_plans(ds, ctx, group) + _key_plans(
            ds.kms_key_arn, keys_by_arn, ctx, group
        )
    if kind_tag == "ddb_pitr":
        ds = payload  # type: ignore[assignment]
        tbl_res = Resource(
            arn=ds.arn, account_id=ds.account_id, policy=ds.policy, kind="dynamodb"
        )
        pitr_plans: list[_RoutePlan] = []
        p = _plan_single(
            ctx,
            group,
            "dynamodb:UpdateContinuousBackups",
            tbl_res,
            speed="fast",
            explanation=f"Disable DynamoDB PITR on {ds.name}",
        )
        if p is not None:
            pitr_plans.append(p)
        pitr_spd = _speed_from_remaining(timedelta(days=ds.pitr_days), min_lock_days)
        if pitr_spd is not None:
            pitr_plans.append(
                _RoutePlan(
                    actions=(),
                    access=Access.YES,
                    speed=pitr_spd,
                    explanation=(
                        f"DynamoDB PITR window on {ds.name} ({ds.pitr_days}d) slides past good data "
                        "(no permission needed)"
                    ),
                    part_options=(),
                )
            )
        return pitr_plans + _key_plans(ds.kms_key_arn, keys_by_arn, ctx, group)
    if kind_tag == "ddb_bak":
        ds, idx = payload  # type: ignore[misc]
        bak = ds.backups[idx]
        bak_res = Resource(arn=bak.arn, account_id=ds.account_id, policy=None, kind="other")
        p = _plan_single(
            ctx,
            group,
            "dynamodb:DeleteBackup",
            bak_res,
            speed="fast",
            explanation=f"Delete DynamoDB backup {bak.arn}",
        )
        stale = (
            [_stale_plan(f"DynamoDB backup {bak.arn}", bak.created_at, collected_at)]
            if _is_stale_copy(bak.created_at, collected_at)
            else []
        )
        return ([p] if p is not None else []) + stale + _key_plans(
            ds.kms_key_arn, keys_by_arn, ctx, group
        )
    if kind_tag == "ebs_live":
        es: EbsStore = payload  # type: ignore[assignment]
        return _ebs_live_plans(es, ctx, group) + _key_plans(
            es.kms_key_arn, keys_by_arn, ctx, group
        )
    if kind_tag == "ebs_snap":
        es, idx = payload  # type: ignore[misc]
        snap = es.snapshots[idx]
        stale = (
            [_stale_plan(f"EBS snapshot {snap.arn}", snap.created_at, collected_at)]
            if _is_stale_copy(snap.created_at, collected_at)
            else []
        )
        return (
            _ebs_snapshot_plans(es, idx, ctx, group, collected_at, min_lock_days)
            + stale
            + _key_plans(snap.kms_key_arn, keys_by_arn, ctx, group)
        )
    if kind_tag == "backup_rp":
        vault, rp = payload  # type: ignore[misc]
        stale = (
            [_stale_plan(f"Recovery point {rp.arn} in vault {vault.name}", rp.created_at, collected_at)]
            if _is_stale_copy(rp.created_at, collected_at)
            else []
        )
        return (
            _recovery_point_plans(rp, vault, ctx, group, collected_at, min_lock_days)
            + stale
            + _key_plans(rp.kms_key_arn, keys_by_arn, ctx, group)
        )
    return []


def _verdict_from_access(fast: Access, eventual: Access) -> str:
    if fast == Access.YES:
        return "erasable"
    if fast == Access.MAYBE:
        return "conditional"
    if eventual >= Access.MAYBE:
        return "delayed"
    return "survives"


def analyze(
    snapshot: Snapshot,
    *,
    min_lock_days: int = 14,
    reach: dict[str, list[Foothold]] | None = None,
    only: Collection[str] | None = None,
) -> Analysis:
    """Analyze every store (or only those in `only`) in snapshot."""
    evaluator = Evaluator(snapshot)
    if reach is None:
        reach = compute_reach(snapshot, evaluator)

    only_set: set[str] | None = set(only) if only is not None else None

    accounts_by_id: dict[str, Account] = {a.account_id: a for a in snapshot.accounts}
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

    ctx = _EngineCtx(snapshot, evaluator, reach)

    # Group credentials whose footholds are identical apart from path (steps).
    cred_groups: dict[frozenset[tuple[_ActorKey, Access]], list[str]] = {}
    group_specs: dict[frozenset[tuple[_ActorKey, Access]], _ReachGroup] = {}
    cred_fh_maps: dict[str, dict[_ActorKey, Foothold]] = {}

    for cred_arn, footholds in reach.items():
        rmap: dict[_ActorKey, Access] = {}
        fh_map: dict[_ActorKey, Foothold] = {}
        ordered: list[_ActorKey] = []
        for fh in footholds:
            akey: _ActorKey = (
                fh.principal.arn,
                fh.elevated,
                fh.ignore_scps,
                fh.denies_removed,
                fh.boundary_removed,
            )
            if akey not in rmap or fh.access > rmap[akey]:
                rmap[akey] = fh.access
                fh_map[akey] = fh
                ordered.append(akey)
        sig = frozenset(rmap.items())
        cred_fh_maps[cred_arn] = fh_map
        if sig not in group_specs:
            group_specs[sig] = _ReachGroup(reach_map=rmap, ordered_keys=tuple(ordered))
            cred_groups[sig] = [cred_arn]
        else:
            cred_groups[sig].append(cred_arn)

    org_map = OrgMap(snapshot)

    # Lazily computed reach & ctx ignoring SCPs for accounts whose management account is missing.
    missing_mgmt_accts: frozenset[str] = frozenset(
        a.account_id
        for a in snapshot.accounts
        if a.org_member is True
        and a.scps is not None
        and (a.management_account_id is None or a.management_account_id not in accounts_by_id)
    )
    lifted_missing_cache: list[tuple[_EngineCtx, list[_ReachGroup]] | None] = [None]

    def _get_no_scp_eval(self_unused: None = None) -> tuple[_EngineCtx, list[_ReachGroup]]:
        if lifted_missing_cache[0] is None:
            l_reach = compute_reach(
                snapshot, evaluator, ignore_scps_accounts=missing_mgmt_accts
            )
            l_ctx = _EngineCtx(snapshot, evaluator, l_reach)
            seen_sigs: set[frozenset[tuple[_ActorKey, Access]]] = set()
            out_groups: list[_ReachGroup] = []
            for fhs in l_reach.values():
                rmap: dict[_ActorKey, Access] = {}
                ordered: list[_ActorKey] = []
                for fh in fhs:
                    akey: _ActorKey = (
                        fh.principal.arn,
                        fh.elevated,
                        fh.ignore_scps,
                        fh.denies_removed,
                        fh.boundary_removed,
                    )
                    if akey not in rmap or fh.access > rmap[akey]:
                        rmap[akey] = fh.access
                        ordered.append(akey)
                sig = frozenset(rmap.items())
                if sig not in seen_sigs:
                    seen_sigs.add(sig)
                    out_groups.append(_ReachGroup(reach_map=rmap, ordered_keys=tuple(ordered)))
            lifted_missing_cache[0] = (l_ctx, out_groups)
        return lifted_missing_cache[0]

    store_results: list[StoreResult] = []
    collected_at = snapshot.collected_at

    for acct in snapshot.accounts:
        for store in acct.stores:
            if only_set is not None and store.arn not in only_set:
                continue

            copies: list[Copy] = []
            copy_entries: list[tuple[Copy, tuple[str, object]]] = []
            seen_copy_ids: set[str] = set()
            notes: list[str] = []
            relevant_accounts: set[str] = {store.account_id}

            live_copy = Copy(
                id=f"{store.arn}#live",
                kind="live",
                label="live data",
                created_at=None,
                verified=True,
            )

            rps_for_store = rps_by_resource.get(store.arn, ())
            rp_arns = {rp.arn for _, rp in rps_for_store}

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
                for rep in store.replicates_to:
                    if rep.arn in seen_copy_ids:
                        continue
                    seen_copy_ids.add(rep.arn)
                    dest = s3_by_arn.get(rep.arn)
                    if dest is not None:
                        relevant_accounts.add(dest.account_id)
                        rep_copy = Copy(
                            id=rep.arn,
                            kind="s3_replica",
                            label=f"S3 replica ({dest.name})",
                            created_at=None,
                            verified=True,
                        )
                        copies.append(rep_copy)
                        copy_entries.append((rep_copy, ("s3_replica", (dest, rep.complete))))
                    else:
                        rep_copy = Copy(
                            id=rep.arn,
                            kind="s3_replica",
                            label=f"S3 replica ({rep.arn})",
                            created_at=None,
                            verified=False,
                        )
                        copies.append(rep_copy)
                        copy_entries.append((rep_copy, ("unverified", None)))
                        notes.append(f"Unverified replica {rep.arn} is outside the snapshot")

            elif isinstance(store, RdsStore):
                copies.append(live_copy)
                copy_entries.append((live_copy, ("rds_live", store)))
                if store.automated_backup_days > 0 and not (
                    store.automated_backup_arn and store.automated_backup_arn in rp_arns
                ):
                    auto_id = store.automated_backup_arn or f"{store.arn}#automated"
                    seen_copy_ids.add(auto_id)
                    auto_copy = Copy(
                        id=auto_id,
                        kind="rds_automated",
                        label=f"RDS automated backups ({store.automated_backup_days}d)",
                        created_at=None,
                        verified=True,
                    )
                    copies.append(auto_copy)
                    copy_entries.append((auto_copy, ("rds_auto", store)))
                for idx, snap in enumerate(store.snapshots):
                    if ":snapshot:rds:" in snap.arn or snap.arn in rp_arns or snap.arn in seen_copy_ids:
                        continue
                    seen_copy_ids.add(snap.arn)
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
                    if bak.arn in rp_arns or bak.arn in seen_copy_ids:
                        continue
                    seen_copy_ids.add(bak.arn)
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
                    if snap.arn in rp_arns or snap.arn in seen_copy_ids:
                        continue
                    seen_copy_ids.add(snap.arn)
                    snap_copy = Copy(
                        id=snap.arn,
                        kind="ebs_snapshot",
                        label="EBS snapshot",
                        created_at=snap.created_at,
                        verified=True,
                    )
                    copies.append(snap_copy)
                    copy_entries.append((snap_copy, ("ebs_snap", (store, idx))))

            for vault, rp in rps_for_store:
                if rp.arn in seen_copy_ids:
                    continue
                seen_copy_ids.add(rp.arn)
                relevant_accounts.add(vault.account_id)
                rp_copy = Copy(
                    id=rp.arn,
                    kind="backup_recovery_point",
                    label=f"AWS Backup ({vault.name})",
                    created_at=rp.created_at,
                    verified=True,
                )
                copies.append(rp_copy)
                copy_entries.append((rp_copy, ("backup_rp", (vault, rp))))

            threats: list[Threat] = []
            store_fast = Access.NO
            store_eventual = Access.NO

            for sig, cred_arns in cred_groups.items():
                group = group_specs[sig]
                verified_fast = Access.YES
                verified_eventual = Access.YES
                per_copy_summary: list[
                    tuple[Copy, Access, Access, _RoutePlan | None, _RoutePlan | None]
                ] = []

                for copy_obj, spec in copy_entries:
                    plans = _copy_plans(spec, ctx, group, keys_by_arn, collected_at, min_lock_days)
                    fast_plan = _pick_best_plan([p for p in plans if p.speed == "fast"])
                    eventual_plan = _pick_best_plan(plans)
                    fast = fast_plan.access if fast_plan is not None else Access.NO
                    eventual = eventual_plan.access if eventual_plan is not None else Access.NO
                    per_copy_summary.append((copy_obj, fast, eventual, fast_plan, eventual_plan))
                    if copy_obj.verified:
                        verified_fast = min(verified_fast, fast)
                        verified_eventual = min(verified_eventual, eventual)

                if verified_eventual > Access.NO:
                    store_fast = max(store_fast, verified_fast)
                    store_eventual = max(store_eventual, verified_eventual)
                    for cred_arn in cred_arns:
                        cred_principal = principals_by_arn.get(cred_arn)
                        cred_name = (
                            cred_principal.name
                            if cred_principal
                            else cred_arn.rsplit("/", 1)[-1]
                        )
                        fh_map = cred_fh_maps[cred_arn]
                        footholds = reach[cred_arn]
                        copy_results: list[CopyResult] = []
                        for copy_obj, fast, eventual, fast_plan, eventual_plan in per_copy_summary:
                            f_route = (
                                _materialize_route(fast_plan, ctx, fh_map, footholds)
                                if fast_plan is not None
                                else None
                            )
                            if eventual_plan is None:
                                e_route = None
                            elif eventual_plan is fast_plan:
                                e_route = f_route
                            else:
                                e_route = _materialize_route(
                                    eventual_plan, ctx, fh_map, footholds
                                )
                            copy_results.append(
                                CopyResult(
                                    copy=copy_obj,
                                    fast=fast,
                                    eventual=eventual,
                                    fast_route=f_route,
                                    eventual_route=e_route,
                                )
                            )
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
                key=lambda t: (
                    -int(t.fast),
                    -int(t.eventual),
                    _threat_steps_count(t),
                    t.principal_name,
                )
            )

            no_backup = not any(c.verified and c.kind != "live" for c in copies)

            # Immutability: decided structurally from locks alone and never from policies.
            survivors: list[Copy] = [
                copy_obj
                for copy_obj, spec in copy_entries
                if copy_obj.verified
                and copy_obj.kind != "live"
                and _is_copy_immutable(spec, keys_by_arn, collected_at, min_lock_days)
            ]

            verdict = _verdict_from_access(store_fast, store_eventual)

            basis: str | None = None
            if verdict == "survives":
                basis = "immutable" if survivors else "permissions"

            # Only a lock holds against an administrator of the whole organisation.
            if basis == "permissions":
                for aid in sorted(relevant_accounts):
                    missing_admins = org_map.missing_administrators(aid)
                    if missing_admins:
                        notes.append(
                            f"Not checked, because not in the snapshot: {'; '.join(missing_admins)}. "
                            f"An administrator there can take over account {aid} through StackSets "
                            "or IAM Identity Center"
                        )

            # Note if verdict depends on an SCP and the management account is missing.
            missing_rel = sorted(relevant_accounts & missing_mgmt_accts)
            if missing_rel and verdict != "erasable":
                l_ctx, lifted_groups = _get_no_scp_eval()
                lifted_fast = Access.NO
                lifted_eventual = Access.NO
                for lg in lifted_groups:
                    lf = Access.YES
                    le = Access.YES
                    for copy_obj, spec in copy_entries:
                        if not copy_obj.verified:
                            continue
                        plans = _copy_plans(
                            spec, l_ctx, lg, keys_by_arn, collected_at, min_lock_days
                        )
                        f_acc = max(
                            (p.access for p in plans if p.speed == "fast"), default=Access.NO
                        )
                        e_acc = max((p.access for p in plans), default=Access.NO)
                        lf = min(lf, f_acc)
                        le = min(le, e_acc)
                    lifted_fast = max(lifted_fast, lf)
                    lifted_eventual = max(lifted_eventual, le)
                lifted_verdict = _verdict_from_access(lifted_fast, lifted_eventual)
                if lifted_verdict != verdict:
                    acct_desc = ", ".join(
                        f"{aid} (management account {accounts_by_id[aid].management_account_id or 'unknown'})"
                        for aid in missing_rel
                    )
                    notes.append(
                        f"Verdict depends on an SCP in {acct_desc}, which is not in the snapshot"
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
