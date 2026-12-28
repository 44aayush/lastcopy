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
from lastcopy.model import Policy, Principal, Snapshot


@dataclass(frozen=True)
class Foothold:
    """A principal (optionally elevated) reachable from a starting credential."""

    principal: Principal
    elevated: bool
    access: Access
    steps: tuple[str, ...]
    ignore_scps: bool = False


_CONTROL_PLANE_SERVICES: frozenset[str] = frozenset(
    {
        "backup.amazonaws.com",
        "dlm.amazonaws.com",
        "config.amazonaws.com",
        "cloudtrail.amazonaws.com",
        "monitoring.rds.amazonaws.com",
        "vpc-flow-logs.amazonaws.com",
        "s3.amazonaws.com",
        "events.amazonaws.com",
        "scheduler.amazonaws.com",
        "application-autoscaling.amazonaws.com",
        "autoscaling.amazonaws.com",
        "support.amazonaws.com",
        "trustedadvisor.amazonaws.com",
    }
)

_PASS_ROLE_SERVICES: tuple[tuple[str, str, tuple[tuple[str, str], ...]], ...] = (
    ("ec2.amazonaws.com", "EC2", (("ec2:RunInstances", "arn:aws:ec2:*:{acct}:instance/*"),)),
    (
        "lambda.amazonaws.com",
        "Lambda",
        (
            ("lambda:CreateFunction", "arn:aws:lambda:*:{acct}:function:*"),
            ("lambda:InvokeFunction", "arn:aws:lambda:*:{acct}:function:*"),
        ),
    ),
    (
        "cloudformation.amazonaws.com",
        "CloudFormation",
        (("cloudformation:CreateStack", "arn:aws:cloudformation:*:{acct}:stack/*"),),
    ),
    (
        "ecs-tasks.amazonaws.com",
        "ECS",
        (
            ("ecs:RegisterTaskDefinition", "arn:aws:ecs:*:{acct}:*"),
            ("ecs:RunTask", "arn:aws:ecs:*:{acct}:*"),
        ),
    ),
    (
        "glue.amazonaws.com",
        "Glue",
        (
            ("glue:CreateJob", "arn:aws:glue:*:{acct}:job/*"),
            ("glue:StartJobRun", "arn:aws:glue:*:{acct}:job/*"),
        ),
    ),
    (
        "codebuild.amazonaws.com",
        "CodeBuild",
        (
            ("codebuild:CreateProject", "arn:aws:codebuild:*:{acct}:project/*"),
            ("codebuild:StartBuild", "arn:aws:codebuild:*:{acct}:project/*"),
        ),
    ),
    (
        "sagemaker.amazonaws.com",
        "SageMaker",
        (("sagemaker:CreateNotebookInstance", "arn:aws:sagemaker:*:{acct}:notebook-instance/*"),),
    ),
    (
        "states.amazonaws.com",
        "Step Functions",
        (
            ("states:CreateStateMachine", "arn:aws:states:*:{acct}:stateMachine:*"),
            ("states:StartExecution", "arn:aws:states:*:{acct}:stateMachine:*"),
        ),
    ),
    (
        "ssm.amazonaws.com",
        "SSM",
        (("ssm:StartAutomationExecution", "arn:aws:ssm:*:{acct}:*"),),
    ),
)

_HIJACK_SERVICES: tuple[tuple[str, tuple[tuple[str, tuple[str, ...]], ...]], ...] = (
    (
        "lambda.amazonaws.com",
        (("lambda:UpdateFunctionCode", ("arn:aws:lambda:*:{acct}:function:*",)),),
    ),
    (
        "ec2.amazonaws.com",
        (
            (
                "ssm:SendCommand",
                ("arn:aws:ec2:*:{acct}:instance/*", "arn:aws:ssm:*:{acct}:managed-instance/*"),
            ),
            (
                "ssm:StartSession",
                ("arn:aws:ec2:*:{acct}:instance/*", "arn:aws:ssm:*:{acct}:managed-instance/*"),
            ),
        ),
    ),
    ("ecs-tasks.amazonaws.com", (("ecs:ExecuteCommand", ("arn:aws:ecs:*:{acct}:*",)),)),
    (
        "cloudformation.amazonaws.com",
        (("cloudformation:UpdateStack", ("arn:aws:cloudformation:*:{acct}:stack/*",)),),
    ),
    ("glue.amazonaws.com", (("glue:UpdateJob", ("arn:aws:glue:*:{acct}:job/*",)),)),
    (
        "codebuild.amazonaws.com",
        (("codebuild:UpdateProject", ("arn:aws:codebuild:*:{acct}:project/*",)),),
    ),
)


def synthetic_admin(account_id: str) -> Principal:
    """Return the synthetic account-admin principal for account_id."""
    return Principal(
        arn=f"arn:aws:iam::{account_id}:user/lastcopy-synthetic-admin",
        type="user",
        name=f"new admin in {account_id}",
        account_id=account_id,
        policies=[
            Policy(
                name="lastcopy-synthetic-admin",
                arn=None,
                document={
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                },
            )
        ],
        boundary=None,
        trust=None,
    )


def _is_synthetic_admin(arn: str) -> bool:
    return arn.endswith(":user/lastcopy-synthetic-admin")


def _is_service_linked(arn: str) -> bool:
    return ":role/aws-service-role/" in arn


def _is_control_plane_only_role(p: Principal) -> bool:
    if p.type != "role" or p.trust is None:
        return False
    saw_allow = False
    for stmt in statements_of(p.trust):
        if stmt.get("Effect") != "Allow":
            continue
        saw_allow = True
        if "NotPrincipal" in stmt:
            return False
        pr = stmt.get("Principal")
        if not isinstance(pr, dict) or set(pr.keys()) != {"Service"}:
            return False
        svcs = [v for v in as_list(pr.get("Service")) if isinstance(v, str)]
        if not svcs or any(s not in _CONTROL_PLANE_SERVICES for s in svcs):
            return False
    return saw_allow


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
                elif val.startswith("arn:aws:sts::") and ":assumed-role/" in val:
                    parts = val.split(":", 5)
                    if len(parts) >= 6:
                        sub = parts[5].split("/")
                        if len(sub) >= 3:
                            arns.add(f"arn:aws:iam::{parts[4]}:role/{sub[1]}")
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


def _merge_lift_steps(lift_steps: tuple[str, ...], path_steps: tuple[str, ...]) -> tuple[str, ...]:
    seen = set(lift_steps)
    return lift_steps + tuple(s for s in path_steps if s not in seen)


class _ReachGraph:
    """Lazy, cached reachability edge builder across all principals in a snapshot."""

    def __init__(self, snapshot: Snapshot, evaluator: Evaluator) -> None:
        self.evaluator = evaluator
        self.multi_account = len(snapshot.accounts) > 1
        self.start_principals: list[Principal] = []
        self.by_arn: dict[str, Principal] = {}
        self.syn_by_acct: dict[str, Principal] = {}
        self.users_by_acct: dict[str, list[Principal]] = {}
        self.roles_by_acct: dict[str, list[Principal]] = {}

        self._star_roles: list[Principal] = []
        self._direct_roles: dict[str, list[Principal]] = {}
        self._account_root_roles: dict[str, list[Principal]] = {}
        self._service_trusts: dict[str, dict[str, Access]] = {}

        for acct in snapshot.accounts:
            syn = synthetic_admin(acct.account_id)
            self.syn_by_acct[acct.account_id] = syn
            self.by_arn[syn.arn] = syn

            for p in acct.principals:
                if _is_service_linked(p.arn):
                    continue
                self.by_arn[p.arn] = p
                if not _is_control_plane_only_role(p):
                    self.start_principals.append(p)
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
                    svc_map: dict[str, Access] = {}
                    for svc, _, _ in _PASS_ROLE_SERVICES:
                        t = _trusts_service(p.trust, svc)
                        if t > Access.NO:
                            svc_map[svc] = t
                    for svc, _ in _HIJACK_SERVICES:
                        if svc not in svc_map:
                            t = _trusts_service(p.trust, svc)
                            if t > Access.NO:
                                svc_map[svc] = t
                    if svc_map:
                        self._service_trusts[p.arn] = svc_map

        # If a role has a path in its ARN (e.g. role/team/ops), assumed-role STS ARN
        # maps to arn:aws:iam::ACCT:role/ops; also attach direct_roles by role name ARN.
        for acct in snapshot.accounts:
            for p in self.roles_by_acct.get(acct.account_id, ()):
                short_arn = f"arn:aws:iam::{acct.account_id}:role/{p.name}"
                if short_arn != p.arn and short_arn in self._direct_roles:
                    self._direct_roles.setdefault(p.arn, []).extend(self._direct_roles[short_arn])

        self._adj_cache: dict[tuple[str, bool, bool], list[tuple[str, bool, Access, str]]] = {}
        self._elev_cache: dict[tuple[str, bool, bool], list[tuple[str, Access, str]]] = {}
        self._id_action_cache: dict[tuple[str, str], bool] = {}

    def _label(self, p: Principal) -> str:
        if _is_synthetic_admin(p.arn):
            return p.name
        if self.multi_account:
            return f"{p.name} ({p.account_id})"
        return p.name

    def _could_id(self, principal: Principal, action: str, elevated: bool) -> bool:
        if elevated:
            return True
        key = (principal.arn, action)
        res = self._id_action_cache.get(key)
        if res is None:
            res = _could_allow_id_action(principal, action)
            self._id_action_cache[key] = res
        return res

    def _become_admin_edge(
        self, x: Principal, elev_x: bool, ignore_scps: bool
    ) -> tuple[Access, str]:
        if _is_synthetic_admin(x.arn):
            return Access.NO, ""
        acct = x.account_id
        x_lbl = self._label(x)
        best_acc = Access.NO
        best_step = ""

        # Path 1: create user + attach/put user policy + create access key
        if (
            self._could_id(x, "iam:CreateUser", elev_x)
            and (
                self._could_id(x, "iam:AttachUserPolicy", elev_x)
                or self._could_id(x, "iam:PutUserPolicy", elev_x)
            )
            and self._could_id(x, "iam:CreateAccessKey", elev_x)
        ):
            user_res = Resource(
                arn=f"arn:aws:iam::{acct}:user/*",
                account_id=acct,
                policy=None,
                kind="other",
                any_resource=True,
            )
            c_acc = self.evaluator.access(
                x, "iam:CreateUser", user_res, elevated=elev_x, ignore_scps=ignore_scps
            )
            if c_acc > Access.NO:
                p_acc = max(
                    self.evaluator.access(
                        x,
                        "iam:AttachUserPolicy",
                        user_res,
                        elevated=elev_x,
                        ignore_scps=ignore_scps,
                    ),
                    self.evaluator.access(
                        x,
                        "iam:PutUserPolicy",
                        user_res,
                        elevated=elev_x,
                        ignore_scps=ignore_scps,
                    ),
                )
                if p_acc > Access.NO:
                    k_acc = self.evaluator.access(
                        x,
                        "iam:CreateAccessKey",
                        user_res,
                        elevated=elev_x,
                        ignore_scps=ignore_scps,
                    )
                    u_acc = min(c_acc, p_acc, k_acc)
                    if u_acc > best_acc:
                        best_acc = u_acc
                        best_step = f"{x_lbl} creates new admin in {acct}"

        # Path 2: create role + attach/put role policy
        if best_acc < Access.YES and (
            self._could_id(x, "iam:CreateRole", elev_x)
            and (
                self._could_id(x, "iam:AttachRolePolicy", elev_x)
                or self._could_id(x, "iam:PutRolePolicy", elev_x)
            )
        ):
            role_res = Resource(
                arn=f"arn:aws:iam::{acct}:role/*",
                account_id=acct,
                policy=None,
                kind="role",
                any_resource=True,
            )
            c_acc = self.evaluator.access(
                x, "iam:CreateRole", role_res, elevated=elev_x, ignore_scps=ignore_scps
            )
            if c_acc > Access.NO:
                p_acc = max(
                    self.evaluator.access(
                        x,
                        "iam:AttachRolePolicy",
                        role_res,
                        elevated=elev_x,
                        ignore_scps=ignore_scps,
                    ),
                    self.evaluator.access(
                        x,
                        "iam:PutRolePolicy",
                        role_res,
                        elevated=elev_x,
                        ignore_scps=ignore_scps,
                    ),
                )
                r_acc = min(c_acc, p_acc)
                if r_acc > best_acc:
                    best_acc = r_acc
                    best_step = f"{x_lbl} creates new admin in {acct} via iam:CreateRole"

        # Path 3: elevated principal freeing itself from own policies and boundary
        if best_acc < Access.YES and elev_x:
            x_res = Resource(
                arn=x.arn,
                account_id=acct,
                policy=None,
                kind="role" if x.type == "role" else "other",
            )
            pol_acts = (
                ("iam:DetachUserPolicy", "iam:DeleteUserPolicy")
                if x.type == "user"
                else ("iam:DetachRolePolicy", "iam:DeleteRolePolicy")
            )
            pol_acc = max(
                self.evaluator.access(
                    x, act, x_res, elevated=True, ignore_scps=ignore_scps
                )
                for act in pol_acts
            )
            if pol_acc > Access.NO:
                if x.boundary is None:
                    bnd_acc = Access.YES
                else:
                    bnd_act = (
                        "iam:DeleteUserPermissionsBoundary"
                        if x.type == "user"
                        else "iam:DeleteRolePermissionsBoundary"
                    )
                    bnd_acc = self.evaluator.access(
                        x, bnd_act, x_res, elevated=True, ignore_scps=ignore_scps
                    )
                free_acc = min(pol_acc, bnd_acc)
                if free_acc > best_acc:
                    best_acc = free_acc
                    best_step = f"{x_lbl} removes own restrictions to become new admin in {acct}"

        return best_acc, best_step

    def _build_node_edges(
        self, x: Principal, elev_x: bool, ignore_scps: bool
    ) -> tuple[list[tuple[str, bool, Access, str]], list[tuple[str, Access, str]]]:
        edges: list[tuple[str, bool, Access, str]] = []
        elev_targets: list[tuple[str, Access, str]] = []
        x_lbl = self._label(x)
        is_syn = _is_synthetic_admin(x.arn)

        # 0. Become account admin (condensed: if YES, synthetic admin handles same-account & root edges)
        syn_acc, syn_step = self._become_admin_edge(x, elev_x, ignore_scps)
        if syn_acc > Access.NO:
            edges.append((self.syn_by_acct[x.account_id].arn, False, syn_acc, syn_step))

        # 1. AssumeRole (same-account and cross-account)
        candidate_roles: dict[str, Principal] = {}
        for r in self._direct_roles.get(x.arn, ()):
            candidate_roles[r.arn] = r
        if is_syn or syn_acc < Access.YES:
            for r in self._star_roles:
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
                ignore_scps=ignore_scps,
            )
            if acc > Access.NO:
                edges.append((role.arn, False, acc, f"{x_lbl} assumes {self._label(role)}"))

        # If x becomes account admin at YES, synthetic_admin(x.account_id) covers all
        # same-account takeover, trust rewrite, pass-role, hijack, and elevation edges.
        if not is_syn and syn_acc == Access.YES:
            return edges, elev_targets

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
                        ignore_scps=ignore_scps,
                    )
                    if acc > best_acc:
                        best_acc = acc
                        best_act = act
                        if best_acc == Access.YES:
                            break
                if best_acc > Access.NO:
                    edges.append(
                        (
                            user.arn,
                            False,
                            best_acc,
                            f"{x_lbl} takes over {self._label(user)} via {best_act}",
                        )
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
                    ignore_scps=ignore_scps,
                )
                if acc > Access.NO:
                    edges.append(
                        (
                            role.arn,
                            False,
                            acc,
                            f"{x_lbl} rewrites trust of {self._label(role)} via iam:UpdateAssumeRolePolicy",
                        )
                    )

        # 4. Pass role (same account)
        if self._could_id(x, "iam:PassRole", elev_x):
            svc_pass_access: dict[str, tuple[str, Access]] = {}
            for svc_dom, svc_label, reqs in _PASS_ROLE_SERVICES:
                if not all(self._could_id(x, act, elev_x) for act, _ in reqs):
                    continue
                svc_acc = Access.YES
                for act, res_tmpl in reqs:
                    a = self.evaluator.access(
                        x,
                        act,
                        Resource(
                            arn=res_tmpl.format(acct=x.account_id),
                            account_id=x.account_id,
                            policy=None,
                            kind="other",
                            any_resource=True,
                        ),
                        elevated=elev_x,
                        ignore_scps=ignore_scps,
                    )
                    svc_acc = min(svc_acc, a)
                    if svc_acc == Access.NO:
                        break
                if svc_acc > Access.NO:
                    svc_pass_access[svc_dom] = (svc_label, svc_acc)

            if svc_pass_access:
                for role in acct_roles:
                    if role.arn == x.arn and not elev_x:
                        continue
                    trusts = self._service_trusts.get(role.arn)
                    if not trusts:
                        continue
                    best_svc_acc = Access.NO
                    best_svc_label = ""
                    for svc_dom, (svc_label, svc_acc) in svc_pass_access.items():
                        t_acc = trusts.get(svc_dom, Access.NO)
                        if t_acc == Access.NO:
                            continue
                        cand = min(svc_acc, t_acc)
                        if cand > best_svc_acc:
                            best_svc_acc = cand
                            best_svc_label = svc_label
                    if best_svc_acc == Access.NO:
                        continue
                    pass_acc = self.evaluator.access(
                        x,
                        "iam:PassRole",
                        Resource(arn=role.arn, account_id=role.account_id, policy=None, kind="role"),
                        elevated=elev_x,
                        ignore_scps=ignore_scps,
                    )
                    total = min(pass_acc, best_svc_acc)
                    if total > Access.NO:
                        edges.append(
                            (
                                role.arn,
                                False,
                                total,
                                f"{x_lbl} passes {self._label(role)} to {best_svc_label}",
                            )
                        )

        # 5. Hijack running code (same account, always MAYBE)
        svc_hijack_access: dict[str, tuple[str, Access]] = {}
        for svc_dom, action_specs in _HIJACK_SERVICES:
            best_h_acc = Access.NO
            best_h_act = ""
            for act, res_tmpls in action_specs:
                if not self._could_id(x, act, elev_x):
                    continue
                for res_tmpl in res_tmpls:
                    a = self.evaluator.access(
                        x,
                        act,
                        Resource(
                            arn=res_tmpl.format(acct=x.account_id),
                            account_id=x.account_id,
                            policy=None,
                            kind="other",
                            any_resource=True,
                        ),
                        elevated=elev_x,
                        ignore_scps=ignore_scps,
                    )
                    if a > best_h_acc:
                        best_h_acc = a
                        best_h_act = act
            if best_h_acc > Access.NO:
                svc_hijack_access[svc_dom] = (best_h_act, min(Access.MAYBE, best_h_acc))

        if svc_hijack_access:
            for role in acct_roles:
                if role.arn == x.arn and not elev_x:
                    continue
                trusts = self._service_trusts.get(role.arn)
                if not trusts:
                    continue
                best_acc = Access.NO
                best_act = ""
                for svc_dom, (act, h_acc) in svc_hijack_access.items():
                    t_acc = trusts.get(svc_dom, Access.NO)
                    if t_acc == Access.NO:
                        continue
                    cand = min(h_acc, t_acc)
                    if cand > best_acc:
                        best_acc = cand
                        best_act = act
                if best_acc > Access.NO:
                    edges.append(
                        (
                            role.arn,
                            False,
                            best_acc,
                            f"{x_lbl} hijacks {self._label(role)} via {best_act}",
                        )
                    )

        # 6. Elevate (same account)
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
        grp_elev_acts = [
            act
            for act in ("iam:PutGroupPolicy", "iam:AttachGroupPolicy")
            if self._could_id(x, act, elev_x)
        ]
        can_add_grp = self._could_id(x, "iam:AddUserToGroup", elev_x)
        can_create_ver = self._could_id(x, "iam:CreatePolicyVersion", elev_x)
        can_set_def_ver = self._could_id(x, "iam:SetDefaultPolicyVersion", elev_x)

        if (
            user_elev_acts
            or role_elev_acts
            or grp_elev_acts
            or can_add_grp
            or can_create_ver
            or can_set_def_ver
        ):
            grp_star_res = Resource(
                arn=f"arn:aws:iam::{x.account_id}:group/*",
                account_id=x.account_id,
                policy=None,
                kind="other",
            )
            grp_any_res = Resource(
                arn=f"arn:aws:iam::{x.account_id}:group/*",
                account_id=x.account_id,
                policy=None,
                kind="other",
                any_resource=True,
            )
            null_grp_acc = Access.NO
            null_grp_act = ""
            if grp_elev_acts:
                for act in grp_elev_acts:
                    a = min(
                        Access.MAYBE,
                        self.evaluator.access(
                            x, act, grp_star_res, elevated=elev_x, ignore_scps=ignore_scps
                        ),
                    )
                    if a > null_grp_acc:
                        null_grp_acc = a
                        null_grp_act = act

            add_grp_acc = (
                min(
                    Access.MAYBE,
                    self.evaluator.access(
                        x,
                        "iam:AddUserToGroup",
                        grp_any_res,
                        elevated=elev_x,
                        ignore_scps=ignore_scps,
                    ),
                )
                if can_add_grp
                else Access.NO
            )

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
                        ignore_scps=ignore_scps,
                    )
                    if acc > best_acc:
                        best_acc = acc
                        best_act = act
                        if best_acc == Access.YES:
                            break

                if best_acc < Access.YES and y.type == "user" and grp_elev_acts:
                    if y.groups is None:
                        if null_grp_acc > best_acc:
                            best_acc = null_grp_acc
                            best_act = null_grp_act
                    else:
                        for g_arn in y.groups:
                            g_res = Resource(
                                arn=g_arn, account_id=y.account_id, policy=None, kind="other"
                            )
                            for act in grp_elev_acts:
                                acc = self.evaluator.access(
                                    x, act, g_res, elevated=elev_x, ignore_scps=ignore_scps
                                )
                                if acc > best_acc:
                                    best_acc = acc
                                    best_act = act
                                    if best_acc == Access.YES:
                                        break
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
                            ignore_scps=ignore_scps,
                        )
                        if acc > best_acc:
                            best_acc = acc
                            best_act = "iam:CreatePolicyVersion"
                            if best_acc == Access.YES:
                                break

                if best_acc == Access.NO and can_set_def_ver:
                    for pol in y.policies:
                        if pol.arn is None or pol.arn.startswith("arn:aws:iam::aws:policy/"):
                            continue
                        acc = min(
                            Access.MAYBE,
                            self.evaluator.access(
                                x,
                                "iam:SetDefaultPolicyVersion",
                                Resource(
                                    arn=pol.arn,
                                    account_id=y.account_id,
                                    policy=None,
                                    kind="other",
                                ),
                                elevated=elev_x,
                                ignore_scps=ignore_scps,
                            ),
                        )
                        if acc > best_acc:
                            best_acc = acc
                            best_act = "iam:SetDefaultPolicyVersion"

                if best_acc == Access.NO and y.type == "user" and add_grp_acc > Access.NO:
                    best_acc = add_grp_acc
                    best_act = "iam:AddUserToGroup"

                if best_acc > Access.NO:
                    if y.arn == x.arn:
                        if not elev_x:
                            step = f"{x_lbl} elevates self via {best_act}"
                            edges.append((y.arn, True, best_acc, step))
                    else:
                        step = f"{x_lbl} elevates {self._label(y)} via {best_act}"
                        elev_targets.append((y.arn, best_acc, step))

        return edges, elev_targets

    def outgoing(
        self, arn: str, elev: bool, ignore_scps: bool
    ) -> tuple[list[tuple[str, bool, Access, str]], list[tuple[str, Access, str]]]:
        key = (arn, elev, ignore_scps)
        if key not in self._adj_cache:
            edges, elevs = self._build_node_edges(self.by_arn[arn], elev, ignore_scps)
            self._adj_cache[key] = edges
            self._elev_cache[key] = elevs
        return self._adj_cache[key], self._elev_cache[key]


def _run_dijkstra(
    graph: _ReachGraph,
    start: Principal,
    lifted_accts: frozenset[str],
) -> dict[tuple[str, bool], tuple[Access, tuple[str, ...]]]:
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

        cur_acct = graph.by_arn[cur_arn].account_id
        edges, elev_targets = graph.outgoing(cur_arn, cur_elev, cur_acct in lifted_accts)
        for nxt_arn, nxt_elev, edge_acc, step_desc in edges:
            new_acc = min(cur_acc, edge_acc)
            _consider(nxt_arn, nxt_elev, new_acc, cur_steps + (step_desc,))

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

    return settled


def compute_reach(
    snapshot: Snapshot,
    evaluator: Evaluator,
    *,
    ignore_scps_accounts: frozenset[str] = frozenset(),
) -> dict[str, list[Foothold]]:
    """Compute widest-path reachability from every eligible starting principal."""
    graph = _ReachGraph(snapshot, evaluator)

    org_members_by_mgmt: dict[str, set[str]] = {}
    for acct in snapshot.accounts:
        if (
            acct.management_account_id
            and acct.org_member is True
            and acct.scps is not None
            and acct.account_id not in ignore_scps_accounts
        ):
            org_members_by_mgmt.setdefault(acct.management_account_id, set()).add(
                acct.account_id
            )

    result: dict[str, list[Foothold]] = {}

    for start in graph.start_principals:
        settled_base = _run_dijkstra(graph, start, ignore_scps_accounts)
        fh_map: dict[tuple[str, bool, bool], tuple[Access, tuple[str, ...]]] = {
            (node_arn, node_elev, graph.by_arn[node_arn].account_id in ignore_scps_accounts): (
                acc,
                steps,
            )
            for (node_arn, node_elev), (acc, steps) in settled_base.items()
        }

        if org_members_by_mgmt:
            best_lift_by_mgmt: dict[str, tuple[Access, tuple[str, ...]]] = {}
            for (node_arn, node_elev), (node_acc, node_steps) in settled_base.items():
                node_p = graph.by_arn[node_arn]
                mgmt_id = node_p.account_id
                if mgmt_id not in org_members_by_mgmt:
                    continue
                if not graph._could_id(
                    node_p, "organizations:DetachPolicy", node_elev
                ) and not graph._could_id(node_p, "organizations:UpdatePolicy", node_elev):
                    continue
                org_res = Resource(
                    arn=f"arn:aws:organizations::{mgmt_id}:*",
                    account_id=mgmt_id,
                    policy=None,
                    kind="other",
                    any_resource=True,
                )
                d_acc = evaluator.access(
                    node_p, "organizations:DetachPolicy", org_res, elevated=node_elev
                )
                u_acc = evaluator.access(
                    node_p, "organizations:UpdatePolicy", org_res, elevated=node_elev
                )
                if d_acc >= u_acc:
                    lift_act = "organizations:DetachPolicy"
                    perm_acc = d_acc
                else:
                    lift_act = "organizations:UpdatePolicy"
                    perm_acc = u_acc
                lift_acc = min(node_acc, perm_acc)
                if lift_acc == Access.NO:
                    continue
                lift_steps = node_steps + (
                    f"{graph._label(node_p)} lifts SCPs in org {mgmt_id} via {lift_act}",
                )
                prev_lift = best_lift_by_mgmt.get(mgmt_id)
                if prev_lift is None or (int(lift_acc), -len(lift_steps)) > (
                    int(prev_lift[0]),
                    -len(prev_lift[1]),
                ):
                    best_lift_by_mgmt[mgmt_id] = (lift_acc, lift_steps)

            for mgmt_id, (lift_acc, lift_steps) in best_lift_by_mgmt.items():
                lifted_set = ignore_scps_accounts | frozenset(org_members_by_mgmt[mgmt_id])
                settled_lifted = _run_dijkstra(graph, start, lifted_set)
                for (node_arn, node_elev), (acc2, steps2) in settled_lifted.items():
                    node_p = graph.by_arn[node_arn]
                    node_ignore = node_p.account_id in lifted_set
                    final_acc = min(lift_acc, acc2)
                    merged_steps = _merge_lift_steps(lift_steps, steps2)
                    fkey = (node_arn, node_elev, node_ignore)
                    prev_fh = fh_map.get(fkey)
                    if prev_fh is None or (int(final_acc), -len(merged_steps)) > (
                        int(prev_fh[0]),
                        -len(prev_fh[1]),
                    ):
                        fh_map[fkey] = (final_acc, merged_steps)

        footholds = [
            Foothold(
                principal=graph.by_arn[node_arn],
                elevated=node_elev,
                access=acc,
                steps=steps,
                ignore_scps=node_ignore,
            )
            for (node_arn, node_elev, node_ignore), (acc, steps) in fh_map.items()
        ]
        footholds.sort(
            key=lambda f: (
                -int(f.access),
                len(f.steps),
                f.elevated,
                f.ignore_scps,
                f.principal.arn,
            )
        )
        result[start.arn] = footholds

    return result
