"""Compute which principals a single stolen credential can reach."""

from __future__ import annotations

from dataclasses import dataclass
import heapq
from typing import Any

from lastcopy.iam import (
    Access,
    Evaluator,
    Resource,
    as_list,
    statements_of,
    wildcard_match,
)
from lastcopy.model import Principal, Snapshot


@dataclass(frozen=True)
class Foothold:
    """A principal (optionally elevated) reachable from a starting credential."""

    principal: Principal
    elevated: bool
    access: Access
    steps: tuple[str, ...]


def _is_service_linked(arn: str) -> bool:
    return ":role/aws-service-role/" in arn


def _action_matches(stmt: dict[str, Any], action: str) -> bool:
    if "Action" in stmt:
        return any(
            wildcard_match(p, action, case_sensitive=False)
            for p in as_list(stmt["Action"])
            if isinstance(p, str)
        )
    if "NotAction" in stmt:
        return not any(
            wildcard_match(p, action, case_sensitive=False)
            for p in as_list(stmt["NotAction"])
            if isinstance(p, str)
        )
    return False


def _could_allow_id_action(principal: Principal, action: str) -> bool:
    """Fast pre-filter: True if any Allow statement in principal's policies matches action."""
    for pol in principal.policies:
        for stmt in statements_of(pol.document):
            if stmt.get("Effect") == "Allow" and _action_matches(stmt, action):
                return True
    return False


def _trusts_service(trust: dict[str, Any] | None, service: str) -> Access:
    """Check whether a role trust policy allows sts:AssumeRole from an AWS service."""
    if trust is None:
        return Access.NO
    uncond_deny = False
    cond_deny = False
    uncond_allow = False
    cond_allow = False
    for stmt in statements_of(trust):
        effect = stmt.get("Effect")
        if effect not in ("Allow", "Deny"):
            continue
        if not _action_matches(stmt, "sts:AssumeRole"):
            continue
        p = stmt.get("Principal")
        matched = False
        if p == "*":
            matched = True
        elif isinstance(p, dict):
            svc_vals = [v for v in as_list(p.get("Service")) if isinstance(v, str)]
            matched = ("*" in svc_vals) or (service in svc_vals)
        if not matched:
            continue
        conditional = bool(stmt.get("Condition"))
        if effect == "Deny":
            if conditional:
                cond_deny = True
            else:
                uncond_deny = True
        else:
            if conditional:
                cond_allow = True
            else:
                uncond_allow = True
    if uncond_deny:
        return Access.NO
    if uncond_allow:
        return Access.MAYBE if cond_deny else Access.YES
    if cond_allow:
        return Access.MAYBE
    return Access.NO


def _trust_targets(trust: dict[str, Any] | None) -> tuple[bool, set[str], set[str]]:
    """Extract (has_star_or_notprincipal, direct_arns, root_accounts) from Allow statements."""
    if trust is None:
        return False, set(), set()
    has_star = False
    arns: set[str] = set()
    accounts: set[str] = set()
    for stmt in statements_of(trust):
        if stmt.get("Effect") != "Allow":
            continue
        if not _action_matches(stmt, "sts:AssumeRole"):
            continue
        if "NotPrincipal" in stmt:
            has_star = True
            continue
        p = stmt.get("Principal")
        if p == "*":
            has_star = True
            continue
        if isinstance(p, dict):
            for val in as_list(p.get("AWS")):
                if not isinstance(val, str):
                    continue
                if val == "*":
                    has_star = True
                elif val.endswith(":root") and val.startswith("arn:aws:iam::"):
                    parts = val.split(":")
                    if len(parts) >= 5:
                        accounts.add(parts[4])
                elif val.startswith("arn:"):
                    arns.add(val)
                else:
                    accounts.add(val)
    return has_star, arns, accounts


def _combine_steps(steps_x: tuple[str, ...], steps_y: tuple[str, ...], final: str) -> tuple[str, ...]:
    """Merge two step tuples without repeating an identical prefix, then append final."""
    shared = 0
    for a, b in zip(steps_x, steps_y):
        if a == b:
            shared += 1
        else:
            break
    return steps_x + steps_y[shared:] + (final,)


class _ReachGraph:
    """Lazy, cached reachability edge builder across all principals in a snapshot."""

    def __init__(self, snapshot: Snapshot, evaluator: Evaluator) -> None:
        self.evaluator = evaluator
        self.principals: list[Principal] = []
        self.by_arn: dict[str, Principal] = {}
        self.users_by_acct: dict[str, list[Principal]] = {}
        self.roles_by_acct: dict[str, list[Principal]] = {}

        self._star_roles: list[Principal] = []
        self._direct_roles: dict[str, list[Principal]] = {}
        self._account_root_roles: dict[str, list[Principal]] = {}
        self._ec2_trust: dict[str, Access] = {}
        self._lambda_trust: dict[str, Access] = {}

        for acct in snapshot.accounts:
            for p in acct.principals:
                if _is_service_linked(p.arn):
                    continue
                self.principals.append(p)
                self.by_arn[p.arn] = p
                if p.type == "user":
                    self.users_by_acct.setdefault(acct.account_id, []).append(p)
                else:
                    self.roles_by_acct.setdefault(acct.account_id, []).append(p)
                    has_star, arns, root_accts = _trust_targets(p.trust)
                    if has_star:
                        self._star_roles.append(p)
                    for target_arn in arns:
                        self._direct_roles.setdefault(target_arn, []).append(p)
                    for target_acct in root_accts:
                        self._account_root_roles.setdefault(target_acct, []).append(p)
                    ec2_t = _trusts_service(p.trust, "ec2.amazonaws.com")
                    if ec2_t > Access.NO:
                        self._ec2_trust[p.arn] = ec2_t
                    lam_t = _trusts_service(p.trust, "lambda.amazonaws.com")
                    if lam_t > Access.NO:
                        self._lambda_trust[p.arn] = lam_t

        self._adj_cache: dict[tuple[str, bool], list[tuple[str, bool, Access, str]]] = {}
        self._elev_cache: dict[tuple[str, bool], list[tuple[str, Access, str]]] = {}
        self._id_action_cache: dict[tuple[str, str], bool] = {}

    def _could_id(self, principal: Principal, action: str, elevated: bool) -> bool:
        if elevated:
            return True
        key = (principal.arn, action)
        res = self._id_action_cache.get(key)
        if res is None:
            res = _could_allow_id_action(principal, action)
            self._id_action_cache[key] = res
        return res

    def _build_node_edges(
        self, x: Principal, elev_x: bool
    ) -> tuple[list[tuple[str, bool, Access, str]], list[tuple[str, Access, str]]]:
        edges: list[tuple[str, bool, Access, str]] = []
        elev_targets: list[tuple[str, Access, str]] = []

        # 1. AssumeRole (same-account and cross-account)
        candidate_roles: dict[str, Principal] = {}
        for r in self._star_roles:
            candidate_roles[r.arn] = r
        for r in self._direct_roles.get(x.arn, ()):
            candidate_roles[r.arn] = r
        if self._could_id(x, "sts:AssumeRole", elev_x):
            for r in self._account_root_roles.get(x.account_id, ()):
                candidate_roles[r.arn] = r

        for role in candidate_roles.values():
            if role.arn == x.arn and not elev_x:
                continue
            acc = self.evaluator.access(
                x,
                "sts:AssumeRole",
                Resource(arn=role.arn, account_id=role.account_id, policy=role.trust, kind="role"),
                elevated=elev_x,
            )
            if acc > Access.NO:
                edges.append((role.arn, False, acc, f"{x.name} assumes {role.name}"))

        acct_users = self.users_by_acct.get(x.account_id, ())
        acct_roles = self.roles_by_acct.get(x.account_id, ())

        # 2. Take over a user (same account)
        takeover_actions = [
            act
            for act in ("iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile")
            if self._could_id(x, act, elev_x)
        ]
        if takeover_actions:
            for user in acct_users:
                if user.arn == x.arn and not elev_x:
                    continue
                best_acc = Access.NO
                best_act = ""
                for act in takeover_actions:
                    acc = self.evaluator.access(
                        x,
                        act,
                        Resource(arn=user.arn, account_id=user.account_id, policy=None, kind="other"),
                        elevated=elev_x,
                    )
                    if acc > best_acc:
                        best_acc = acc
                        best_act = act
                        if best_acc == Access.YES:
                            break
                if best_acc > Access.NO:
                    edges.append(
                        (user.arn, False, best_acc, f"{x.name} takes over {user.name} via {best_act}")
                    )

        # 3. Rewrite trust (same account)
        if self._could_id(x, "iam:UpdateAssumeRolePolicy", elev_x):
            for role in acct_roles:
                if role.arn == x.arn and not elev_x:
                    continue
                acc = self.evaluator.access(
                    x,
                    "iam:UpdateAssumeRolePolicy",
                    Resource(arn=role.arn, account_id=role.account_id, policy=None, kind="role"),
                    elevated=elev_x,
                )
                if acc > Access.NO:
                    edges.append(
                        (
                            role.arn,
                            False,
                            acc,
                            f"{x.name} rewrites trust of {role.name} via iam:UpdateAssumeRolePolicy",
                        )
                    )

        # 4. Pass role (same account)
        if self._could_id(x, "iam:PassRole", elev_x):
            ec2_run = Access.NO
            if self._could_id(x, "ec2:RunInstances", elev_x):
                ec2_run = self.evaluator.access(
                    x,
                    "ec2:RunInstances",
                    Resource(
                        arn=f"arn:aws:ec2:*:{x.account_id}:instance/*",
                        account_id=x.account_id,
                        policy=None,
                        kind="other",
                        any_resource=True,
                    ),
                    elevated=elev_x,
                )
            lam_acc = Access.NO
            if self._could_id(x, "lambda:CreateFunction", elev_x) and self._could_id(
                x, "lambda:InvokeFunction", elev_x
            ):
                lam_res = Resource(
                    arn=f"arn:aws:lambda:*:{x.account_id}:function:*",
                    account_id=x.account_id,
                    policy=None,
                    kind="other",
                    any_resource=True,
                )
                c_acc = self.evaluator.access(
                    x, "lambda:CreateFunction", lam_res, elevated=elev_x
                )
                if c_acc > Access.NO:
                    i_acc = self.evaluator.access(
                        x, "lambda:InvokeFunction", lam_res, elevated=elev_x
                    )
                    lam_acc = min(c_acc, i_acc)

            if ec2_run > Access.NO or lam_acc > Access.NO:
                for role in acct_roles:
                    if role.arn == x.arn and not elev_x:
                        continue
                    ec2_via = min(ec2_run, self._ec2_trust.get(role.arn, Access.NO))
                    lam_via = min(lam_acc, self._lambda_trust.get(role.arn, Access.NO))
                    svc_max = max(ec2_via, lam_via)
                    if svc_max == Access.NO:
                        continue
                    pass_acc = self.evaluator.access(
                        x,
                        "iam:PassRole",
                        Resource(arn=role.arn, account_id=role.account_id, policy=None, kind="role"),
                        elevated=elev_x,
                    )
                    if pass_acc == Access.NO:
                        continue
                    ec2_total = min(pass_acc, ec2_via)
                    lam_total = min(pass_acc, lam_via)
                    if ec2_total >= lam_total and ec2_total > Access.NO:
                        edges.append(
                            (role.arn, False, ec2_total, f"{x.name} passes {role.name} to EC2")
                        )
                    elif lam_total > Access.NO:
                        edges.append(
                            (role.arn, False, lam_total, f"{x.name} passes {role.name} to Lambda")
                        )

        # 5. Self-elevation (same account)
        user_elev_acts = [
            act
            for act in ("iam:PutUserPolicy", "iam:AttachUserPolicy")
            if self._could_id(x, act, elev_x)
        ]
        role_elev_acts = [
            act
            for act in ("iam:PutRolePolicy", "iam:AttachRolePolicy")
            if self._could_id(x, act, elev_x)
        ]
        can_create_ver = self._could_id(x, "iam:CreatePolicyVersion", elev_x)

        if user_elev_acts or role_elev_acts or can_create_ver:
            for y in (*acct_users, *acct_roles):
                best_acc = Access.NO
                best_act = ""
                acts = user_elev_acts if y.type == "user" else role_elev_acts
                kind = "other" if y.type == "user" else "role"
                for act in acts:
                    acc = self.evaluator.access(
                        x,
                        act,
                        Resource(arn=y.arn, account_id=y.account_id, policy=None, kind=kind),
                        elevated=elev_x,
                    )
                    if acc > best_acc:
                        best_acc = acc
                        best_act = act
                        if best_acc == Access.YES:
                            break
                if best_acc < Access.YES and can_create_ver:
                    for pol in y.policies:
                        if pol.arn is None or pol.arn.startswith("arn:aws:iam::aws:policy/"):
                            continue
                        acc = self.evaluator.access(
                            x,
                            "iam:CreatePolicyVersion",
                            Resource(
                                arn=pol.arn,
                                account_id=y.account_id,
                                policy=None,
                                kind="other",
                            ),
                            elevated=elev_x,
                        )
                        if acc > best_acc:
                            best_acc = acc
                            best_act = "iam:CreatePolicyVersion"
                            if best_acc == Access.YES:
                                break
                if best_acc > Access.NO:
                    if y.arn == x.arn:
                        if not elev_x:
                            step = f"{x.name} elevates self via {best_act}"
                            edges.append((y.arn, True, best_acc, step))
                    else:
                        step = f"{x.name} elevates {y.name} via {best_act}"
                        elev_targets.append((y.arn, best_acc, step))

        return edges, elev_targets

    def outgoing(
        self, arn: str, elev: bool
    ) -> tuple[list[tuple[str, bool, Access, str]], list[tuple[str, Access, str]]]:
        key = (arn, elev)
        if key not in self._adj_cache:
            edges, elevs = self._build_node_edges(self.by_arn[arn], elev)
            self._adj_cache[key] = edges
            self._elev_cache[key] = elevs
        return self._adj_cache[key], self._elev_cache[key]


def compute_reach(snapshot: Snapshot, evaluator: Evaluator) -> dict[str, list[Foothold]]:
    """Compute widest-path reachability from every non-service-linked principal."""
    graph = _ReachGraph(snapshot, evaluator)
    result: dict[str, list[Foothold]] = {}

    for start in graph.principals:
        best: dict[tuple[str, bool], tuple[Access, tuple[str, ...]]] = {
            (start.arn, False): (Access.YES, ())
        }
        settled: dict[tuple[str, bool], tuple[Access, tuple[str, ...]]] = {}
        elev_sources_by_target: dict[str, list[tuple[str, bool, Access, str]]] = {}
        seq = 0
        heap: list[tuple[int, int, int, str, bool, tuple[str, ...]]] = [
            (-int(Access.YES), 0, seq, start.arn, False, ())
        ]

        def _consider(
            node_arn: str, node_elev: bool, acc: Access, steps: tuple[str, ...]
        ) -> None:
            nonlocal seq
            node = (node_arn, node_elev)
            if node in settled:
                return
            prev = best.get(node)
            if prev is not None:
                prev_acc, prev_steps = prev
                if (int(acc), -len(steps)) <= (int(prev_acc), -len(prev_steps)):
                    return
            best[node] = (acc, steps)
            seq += 1
            heapq.heappush(heap, (-int(acc), len(steps), seq, node_arn, node_elev, steps))

        while heap:
            neg_acc, _, _, cur_arn, cur_elev, cur_steps = heapq.heappop(heap)
            cur_node = (cur_arn, cur_elev)
            if cur_node in settled:
                continue
            cur_acc = Access(-neg_acc)
            settled[cur_node] = (cur_acc, cur_steps)

            edges, elev_targets = graph.outgoing(cur_arn, cur_elev)
            for nxt_arn, nxt_elev, edge_acc, step_desc in edges:
                new_acc = min(cur_acc, edge_acc)
                _consider(nxt_arn, nxt_elev, new_acc, cur_steps + (step_desc,))

            # Cross-principal elevation: (X, elev_X) + (Y, False) -> (Y, True)
            for target_arn, elev_acc, step_desc in elev_targets:
                elev_sources_by_target.setdefault(target_arn, []).append(
                    (cur_arn, cur_elev, elev_acc, step_desc)
                )
                y_settled = settled.get((target_arn, False))
                if y_settled is not None:
                    y_acc, y_steps = y_settled
                    _consider(
                        target_arn,
                        True,
                        min(cur_acc, y_acc, elev_acc),
                        _combine_steps(cur_steps, y_steps, step_desc),
                    )

            if not cur_elev:
                for src_arn, src_elev, elev_acc, step_desc in elev_sources_by_target.get(
                    cur_arn, ()
                ):
                    x_settled = settled.get((src_arn, src_elev))
                    if x_settled is not None:
                        x_acc, x_steps = x_settled
                        _consider(
                            cur_arn,
                            True,
                            min(x_acc, cur_acc, elev_acc),
                            _combine_steps(x_steps, cur_steps, step_desc),
                        )

        footholds = [
            Foothold(
                principal=graph.by_arn[node_arn],
                elevated=node_elev,
                access=acc,
                steps=steps,
            )
            for (node_arn, node_elev), (acc, steps) in settled.items()
        ]
        footholds.sort(key=lambda f: (-int(f.access), len(f.steps), f.elevated, f.principal.arn))
        result[start.arn] = footholds

    return result
