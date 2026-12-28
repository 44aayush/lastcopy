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
    policy_has_nontrivial_deny,
    statements_of,
    wildcard_match,
)
from lastcopy.model import Policy, Principal, Snapshot


@dataclass(frozen=True)
class Foothold:
    """A principal (optionally with modified permissions) reachable from a starting credential."""

    principal: Principal
    elevated: bool
    access: Access
    steps: tuple[str, ...]
    ignore_scps: bool = False
    denies_removed: bool = False
    boundary_removed: bool = False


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
    (
        "scheduler.amazonaws.com",
        "Scheduler",
        (("scheduler:CreateSchedule", "arn:aws:scheduler:*:{acct}:schedule/*"),),
    ),
    (
        "events.amazonaws.com",
        "EventBridge",
        (
            ("events:PutRule", "arn:aws:events:*:{acct}:rule/*"),
            ("events:PutTargets", "arn:aws:events:*:{acct}:rule/*"),
        ),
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


class _SyntheticAdmin(Principal):
    """Sentinel Principal subclass so no real user ARN/name can ever collide with it."""


def synthetic_admin(account_id: str) -> Principal:
    """Return the synthetic account-admin principal for account_id."""
    return _SyntheticAdmin(
        arn=f"lastcopy-synthetic-admin:{account_id}",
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


def is_synthetic_admin(principal: Principal) -> bool:
    """Return True if principal is a synthetic admin created by synthetic_admin()."""
    return isinstance(principal, _SyntheticAdmin)


def _is_synthetic_admin(principal: Principal) -> bool:
    return isinstance(principal, _SyntheticAdmin)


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
        self._deny_pols_by_arn: dict[str, tuple[Policy, ...]] = {}
        self._deny_principals_by_acct: dict[str, list[Principal]] = {}
        self._bnd_principals_by_acct: dict[str, list[Principal]] = {}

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
                deny_pols = tuple(
                    pol for pol in p.policies if policy_has_nontrivial_deny(pol.document)
                )
                self._deny_pols_by_arn[p.arn] = deny_pols
                if deny_pols:
                    self._deny_principals_by_acct.setdefault(acct.account_id, []).append(p)
                if p.boundary is not None:
                    self._bnd_principals_by_acct.setdefault(acct.account_id, []).append(p)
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

        self._adj_cache: dict[
            tuple[str, bool, bool, bool, bool], list[tuple[str, bool, bool, bool, Access, str]]
        ] = {}
        self._elev_cache: dict[
            tuple[str, bool, bool, bool, bool], list[tuple[str, Access, str]]
        ] = {}
        self._deny_rem_cache: dict[
            tuple[str, bool, bool, bool, bool], list[tuple[str, Access, str]]
        ] = {}
        self._bnd_rem_cache: dict[
            tuple[str, bool, bool, bool, bool], list[tuple[str, Access, str]]
        ] = {}
        self._id_action_cache: dict[tuple[str, str], bool] = {}

    def _label(self, p: Principal) -> str:
        if _is_synthetic_admin(p):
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
        self,
        x: Principal,
        elev_x: bool,
        denies_x: bool,
        bnd_x: bool,
        ignore_scps: bool,
    ) -> tuple[Access, str]:
        if _is_synthetic_admin(x):
            return Access.NO, ""
        acct = x.account_id
        x_lbl = self._label(x)

        # Principal with all three permission-changing flags effectively set becomes account admin.
        has_denies = bool(self._deny_pols_by_arn.get(x.arn))
        if elev_x and (denies_x or not has_denies) and (bnd_x or x.boundary is None):
            return Access.YES, f"{x_lbl} becomes new admin in {acct}"

        best_acc = Access.NO
        best_step = ""

        # Path 1: create user + attach/put user policy + create access key or login profile
        has_cred = self._could_id(x, "iam:CreateAccessKey", elev_x) or self._could_id(
            x, "iam:CreateLoginProfile", elev_x
        )
        if (
            self._could_id(x, "iam:CreateUser", elev_x)
            and (
                self._could_id(x, "iam:AttachUserPolicy", elev_x)
                or self._could_id(x, "iam:PutUserPolicy", elev_x)
            )
            and has_cred
        ):
            user_res = Resource(
                arn=f"arn:aws:iam::{acct}:user/*",
                account_id=acct,
                policy=None,
                kind="other",
                any_resource=True,
            )
            c_acc = self.evaluator.access(
                x,
                "iam:CreateUser",
                user_res,
                elevated=elev_x,
                ignore_scps=ignore_scps,
                denies_removed=denies_x,
                boundary_removed=bnd_x,
            )
            if c_acc > Access.NO:
                p_acc = max(
                    self.evaluator.access(
                        x,
                        "iam:AttachUserPolicy",
                        user_res,
                        elevated=elev_x,
                        ignore_scps=ignore_scps,
                        denies_removed=denies_x,
                        boundary_removed=bnd_x,
                    ),
                    self.evaluator.access(
                        x,
                        "iam:PutUserPolicy",
                        user_res,
                        elevated=elev_x,
                        ignore_scps=ignore_scps,
                        denies_removed=denies_x,
                        boundary_removed=bnd_x,
                    ),
                )
                if p_acc > Access.NO:
                    k_acc = Access.NO
                    if self._could_id(x, "iam:CreateAccessKey", elev_x):
                        k_acc = self.evaluator.access(
                            x,
                            "iam:CreateAccessKey",
                            user_res,
                            elevated=elev_x,
                            ignore_scps=ignore_scps,
                            denies_removed=denies_x,
                            boundary_removed=bnd_x,
                        )
                    if k_acc < Access.YES and self._could_id(x, "iam:CreateLoginProfile", elev_x):
                        k_acc = max(
                            k_acc,
                            self.evaluator.access(
                                x,
                                "iam:CreateLoginProfile",
                                user_res,
                                elevated=elev_x,
                                ignore_scps=ignore_scps,
                                denies_removed=denies_x,
                                boundary_removed=bnd_x,
                            ),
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
                x,
                "iam:CreateRole",
                role_res,
                elevated=elev_x,
                ignore_scps=ignore_scps,
                denies_removed=denies_x,
                boundary_removed=bnd_x,
            )
            if c_acc > Access.NO:
                p_acc = max(
                    self.evaluator.access(
                        x,
                        "iam:AttachRolePolicy",
                        role_res,
                        elevated=elev_x,
                        ignore_scps=ignore_scps,
                        denies_removed=denies_x,
                        boundary_removed=bnd_x,
                    ),
                    self.evaluator.access(
                        x,
                        "iam:PutRolePolicy",
                        role_res,
                        elevated=elev_x,
                        ignore_scps=ignore_scps,
                        denies_removed=denies_x,
                        boundary_removed=bnd_x,
                    ),
                )
                r_acc = min(c_acc, p_acc)
                if r_acc > best_acc:
                    best_acc = r_acc
                    best_step = f"{x_lbl} creates new admin in {acct} via iam:CreateRole"

        return best_acc, best_step

    def _build_node_edges(
        self,
        x: Principal,
        elev_x: bool,
        denies_x: bool,
        bnd_x: bool,
        ignore_scps: bool,
    ) -> tuple[
        list[tuple[str, bool, bool, bool, Access, str]],
        list[tuple[str, Access, str]],
        list[tuple[str, Access, str]],
        list[tuple[str, Access, str]],
    ]:
        edges: list[tuple[str, bool, bool, bool, Access, str]] = []
        elev_targets: list[tuple[str, Access, str]] = []
        deny_rem_targets: list[tuple[str, Access, str]] = []
        bnd_rem_targets: list[tuple[str, Access, str]] = []
        x_lbl = self._label(x)
        is_syn = _is_synthetic_admin(x)

        # 0. Become account admin (condensed: if YES, synthetic admin handles same-account & root edges)
        syn_acc, syn_step = self._become_admin_edge(x, elev_x, denies_x, bnd_x, ignore_scps)
        if syn_acc > Access.NO:
            edges.append((self.syn_by_acct[x.account_id].arn, False, False, False, syn_acc, syn_step))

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
            if role.arn == x.arn and not (elev_x or denies_x or bnd_x):
                continue
            acc = self.evaluator.access(
                x,
                "sts:AssumeRole",
                Resource(arn=role.arn, account_id=role.account_id, policy=role.trust, kind="role"),
                elevated=elev_x,
                ignore_scps=ignore_scps,
                denies_removed=denies_x,
                boundary_removed=bnd_x,
            )
            if acc > Access.NO:
                edges.append(
                    (role.arn, False, False, False, acc, f"{x_lbl} assumes {self._label(role)}")
                )

        # If x becomes account admin at YES, synthetic_admin(x.account_id) covers all
        # same-account takeover, trust rewrite, pass-role, hijack, and permission-change edges.
        if not is_syn and syn_acc == Access.YES:
            return edges, elev_targets, deny_rem_targets, bnd_rem_targets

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
                if user.arn == x.arn and not (elev_x or denies_x or bnd_x):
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
                        denies_removed=denies_x,
                        boundary_removed=bnd_x,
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
                            False,
                            False,
                            best_acc,
                            f"{x_lbl} takes over {self._label(user)} via {best_act}",
                        )
                    )

        # 3. Rewrite trust (same account)
        if self._could_id(x, "iam:UpdateAssumeRolePolicy", elev_x):
            for role in acct_roles:
                if role.arn == x.arn and not (elev_x or denies_x or bnd_x):
                    continue
                acc = self.evaluator.access(
                    x,
                    "iam:UpdateAssumeRolePolicy",
                    Resource(arn=role.arn, account_id=role.account_id, policy=None, kind="role"),
                    elevated=elev_x,
                    ignore_scps=ignore_scps,
                    denies_removed=denies_x,
                    boundary_removed=bnd_x,
                )
                if acc > Access.NO:
                    edges.append(
                        (
                            role.arn,
                            False,
                            False,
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
                        denies_removed=denies_x,
                        boundary_removed=bnd_x,
                    )
                    svc_acc = min(svc_acc, a)
                    if svc_acc == Access.NO:
                        break
                if svc_acc > Access.NO:
                    svc_pass_access[svc_dom] = (svc_label, svc_acc)

            if svc_pass_access:
                for role in acct_roles:
                    if role.arn == x.arn and not (elev_x or denies_x or bnd_x):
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
                        denies_removed=denies_x,
                        boundary_removed=bnd_x,
                    )
                    total = min(pass_acc, best_svc_acc)
                    if total > Access.NO:
                        edges.append(
                            (
                                role.arn,
                                False,
                                False,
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
                        denies_removed=denies_x,
                        boundary_removed=bnd_x,
                    )
                    if a > best_h_acc:
                        best_h_acc = a
                        best_h_act = act
            if best_h_acc > Access.NO:
                svc_hijack_access[svc_dom] = (best_h_act, min(Access.MAYBE, best_h_acc))

        if svc_hijack_access:
            for role in acct_roles:
                if role.arn == x.arn and not (elev_x or denies_x or bnd_x):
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
                            False,
                            False,
                            best_acc,
                            f"{x_lbl} hijacks {self._label(role)} via {best_act}",
                        )
                    )

        # 6. Flag 1: elevated (same account)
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

        if (
            user_elev_acts
            or role_elev_acts
            or grp_elev_acts
            or can_add_grp
            or can_create_ver
            or can_set_def_ver
        ):
            null_grp_acc = Access.NO
            null_grp_act = ""
            if grp_elev_acts:
                for act in grp_elev_acts:
                    a = min(
                        Access.MAYBE,
                        self.evaluator.access(
                            x,
                            act,
                            grp_star_res,
                            elevated=elev_x,
                            ignore_scps=ignore_scps,
                            denies_removed=denies_x,
                            boundary_removed=bnd_x,
                        ),
                    )
                    if a > null_grp_acc:
                        null_grp_acc = a
                        null_grp_act = act

            add_full_acc = (
                self.evaluator.access(
                    x,
                    "iam:AddUserToGroup",
                    grp_any_res,
                    elevated=elev_x,
                    ignore_scps=ignore_scps,
                    denies_removed=denies_x,
                    boundary_removed=bnd_x,
                )
                if can_add_grp
                else Access.NO
            )
            add_put_grp_acc = Access.NO
            add_put_grp_act = ""
            if add_full_acc > Access.NO and grp_elev_acts:
                for act in grp_elev_acts:
                    a = self.evaluator.access(
                        x,
                        act,
                        grp_any_res,
                        elevated=elev_x,
                        ignore_scps=ignore_scps,
                        denies_removed=denies_x,
                        boundary_removed=bnd_x,
                    )
                    cand = min(add_full_acc, a)
                    if cand > add_put_grp_acc:
                        add_put_grp_acc = cand
                        add_put_grp_act = f"iam:AddUserToGroup + {act}"
                        if add_put_grp_acc == Access.YES:
                            break
            add_grp_acc = min(Access.MAYBE, add_full_acc)

            for y in (*acct_users, *acct_roles):
                if y.arn == x.arn and elev_x:
                    continue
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
                        denies_removed=denies_x,
                        boundary_removed=bnd_x,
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
                                    x,
                                    act,
                                    g_res,
                                    elevated=elev_x,
                                    ignore_scps=ignore_scps,
                                    denies_removed=denies_x,
                                    boundary_removed=bnd_x,
                                )
                                if acc > best_acc:
                                    best_acc = acc
                                    best_act = act
                                    if best_acc == Access.YES:
                                        break
                            if best_acc == Access.YES:
                                break

                if best_acc < Access.YES and y.type == "user" and add_put_grp_acc > best_acc:
                    best_acc = add_put_grp_acc
                    best_act = add_put_grp_act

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
                            denies_removed=denies_x,
                            boundary_removed=bnd_x,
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
                                denies_removed=denies_x,
                                boundary_removed=bnd_x,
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
                        step = f"{x_lbl} elevates self via {best_act}"
                    else:
                        step = f"{x_lbl} elevates {self._label(y)} via {best_act}"
                    elev_targets.append((y.arn, best_acc, step))

        # 7. Flag 2: denies_removed (same account)
        deny_ps = self._deny_principals_by_acct.get(x.account_id, ())
        if deny_ps:
            can_det_u = self._could_id(x, "iam:DetachUserPolicy", elev_x)
            can_del_u = self._could_id(x, "iam:DeleteUserPolicy", elev_x)
            can_put_u = self._could_id(x, "iam:PutUserPolicy", elev_x)
            can_det_r = self._could_id(x, "iam:DetachRolePolicy", elev_x)
            can_del_r = self._could_id(x, "iam:DeleteRolePolicy", elev_x)
            can_put_r = self._could_id(x, "iam:PutRolePolicy", elev_x)
            can_rem_g = self._could_id(x, "iam:RemoveUserFromGroup", elev_x)
            can_del_gp = self._could_id(x, "iam:DeleteGroupPolicy", elev_x)
            can_det_gp = self._could_id(x, "iam:DetachGroupPolicy", elev_x)
            can_put_gp = self._could_id(x, "iam:PutGroupPolicy", elev_x)
            if (
                can_det_u
                or can_del_u
                or can_put_u
                or can_det_r
                or can_del_r
                or can_put_r
                or can_rem_g
                or can_del_gp
                or can_det_gp
                or can_put_gp
                or can_create_ver
            ):
                any_grp_rem = Access.NO
                for act in ("iam:RemoveUserFromGroup", "iam:DeleteGroupPolicy", "iam:DetachGroupPolicy"):
                    if self._could_id(x, act, elev_x):
                        a = min(
                            Access.MAYBE,
                            self.evaluator.access(
                                x,
                                act,
                                grp_any_res,
                                elevated=elev_x,
                                ignore_scps=ignore_scps,
                                denies_removed=denies_x,
                                boundary_removed=bnd_x,
                            ),
                        )
                        if a > any_grp_rem:
                            any_grp_rem = a

                any_grp_inline_rem = any_grp_rem
                if can_put_gp and any_grp_inline_rem < Access.MAYBE:
                    a = min(
                        Access.MAYBE,
                        self.evaluator.access(
                            x,
                            "iam:PutGroupPolicy",
                            grp_any_res,
                            elevated=elev_x,
                            ignore_scps=ignore_scps,
                            denies_removed=denies_x,
                            boundary_removed=bnd_x,
                        ),
                    )
                    if a > any_grp_inline_rem:
                        any_grp_inline_rem = a

                for y in deny_ps:
                    if y.arn == x.arn and denies_x:
                        continue
                    deny_pols = self._deny_pols_by_arn[y.arn]
                    y_res = Resource(
                        arn=y.arn,
                        account_id=y.account_id,
                        policy=None,
                        kind="role" if y.type == "role" else "other",
                    )
                    total_acc = Access.YES
                    acts_used: list[str] = []

                    det_u_cached: Access | None = None
                    del_u_cached: Access | None = None
                    det_r_cached: Access | None = None
                    del_r_cached: Access | None = None
                    all_grps_rem_cached: Access | None = None

                    def _det_u() -> Access:
                        nonlocal det_u_cached
                        if det_u_cached is None:
                            det_u_cached = (
                                self.evaluator.access(
                                    x,
                                    "iam:DetachUserPolicy",
                                    y_res,
                                    elevated=elev_x,
                                    ignore_scps=ignore_scps,
                                    denies_removed=denies_x,
                                    boundary_removed=bnd_x,
                                )
                                if can_det_u
                                else Access.NO
                            )
                        return det_u_cached

                    def _del_u() -> tuple[Access, str]:
                        nonlocal del_u_cached
                        if del_u_cached is None:
                            best_a = Access.NO
                            best_s = ""
                            for act in ("iam:DeleteUserPolicy", "iam:PutUserPolicy"):
                                if (can_del_u if act == "iam:DeleteUserPolicy" else can_put_u):
                                    ua = self.evaluator.access(
                                        x,
                                        act,
                                        y_res,
                                        elevated=elev_x,
                                        ignore_scps=ignore_scps,
                                        denies_removed=denies_x,
                                        boundary_removed=bnd_x,
                                    )
                                    if ua > best_a:
                                        best_a = ua
                                        best_s = act
                                        if best_a == Access.YES:
                                            break
                            del_u_cached = (best_a, best_s)  # type: ignore[assignment]
                        return del_u_cached  # type: ignore[return-value]

                    def _det_r() -> Access:
                        nonlocal det_r_cached
                        if det_r_cached is None:
                            det_r_cached = (
                                self.evaluator.access(
                                    x,
                                    "iam:DetachRolePolicy",
                                    y_res,
                                    elevated=elev_x,
                                    ignore_scps=ignore_scps,
                                    denies_removed=denies_x,
                                    boundary_removed=bnd_x,
                                )
                                if can_det_r
                                else Access.NO
                            )
                        return det_r_cached

                    def _del_r() -> tuple[Access, str]:
                        nonlocal del_r_cached
                        if del_r_cached is None:
                            best_a = Access.NO
                            best_s = ""
                            for act in ("iam:DeleteRolePolicy", "iam:PutRolePolicy"):
                                if (can_del_r if act == "iam:DeleteRolePolicy" else can_put_r):
                                    ra = self.evaluator.access(
                                        x,
                                        act,
                                        y_res,
                                        elevated=elev_x,
                                        ignore_scps=ignore_scps,
                                        denies_removed=denies_x,
                                        boundary_removed=bnd_x,
                                    )
                                    if ra > best_a:
                                        best_a = ra
                                        best_s = act
                                        if best_a == Access.YES:
                                            break
                            del_r_cached = (best_a, best_s)  # type: ignore[assignment]
                        return del_r_cached  # type: ignore[return-value]

                    def _grp_act(g_arn: str, inline_kind: bool) -> tuple[Access, str]:
                        g_res = Resource(
                            arn=g_arn, account_id=y.account_id, policy=None, kind="other"
                        )
                        best_ga = Access.NO
                        best_act = ""
                        acts_to_try = (
                            ("iam:RemoveUserFromGroup", "iam:DeleteGroupPolicy", "iam:PutGroupPolicy")
                            if inline_kind
                            else ("iam:RemoveUserFromGroup", "iam:DetachGroupPolicy")
                        )
                        for act in acts_to_try:
                            if self._could_id(x, act, elev_x):
                                ga = self.evaluator.access(
                                    x,
                                    act,
                                    g_res,
                                    elevated=elev_x,
                                    ignore_scps=ignore_scps,
                                    denies_removed=denies_x,
                                    boundary_removed=bnd_x,
                                )
                                if ga > best_ga:
                                    best_ga = ga
                                    best_act = act
                                    if best_ga == Access.YES:
                                        break
                        return best_ga, best_act

                    def _all_grps_rem() -> Access:
                        nonlocal all_grps_rem_cached
                        if all_grps_rem_cached is None:
                            if not y.groups:
                                all_grps_rem_cached = Access.NO
                            else:
                                acc_all = Access.YES
                                for g_arn in y.groups:
                                    ga, _ = _grp_act(g_arn, False)
                                    acc_all = min(acc_all, ga)
                                    if acc_all == Access.NO:
                                        break
                                all_grps_rem_cached = acc_all
                        return all_grps_rem_cached

                    for pol in deny_pols:
                        pol_acc = Access.NO
                        pol_act = ""
                        cpv_acc = Access.NO
                        if (
                            can_create_ver
                            and pol.arn is not None
                            and not pol.arn.startswith("arn:aws:iam::aws:policy/")
                        ):
                            cpv_acc = self.evaluator.access(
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
                                denies_removed=denies_x,
                                boundary_removed=bnd_x,
                            )

                        if y.type == "role":
                            if pol.arn is None:
                                del_acc, del_act_name = _del_r()
                                if del_acc > pol_acc:
                                    pol_acc = del_acc
                                    pol_act = del_act_name
                            else:
                                det_acc = _det_r()
                                if det_acc >= cpv_acc:
                                    pol_acc = det_acc
                                    pol_act = "iam:DetachRolePolicy"
                                else:
                                    pol_acc = cpv_acc
                                    pol_act = "iam:CreatePolicyVersion"
                        else:
                            # user
                            if pol.arn is None and "/" in pol.name:
                                gname = pol.name.split("/", 1)[0]
                                matched_g = next(
                                    (g for g in (y.groups or ()) if g.rsplit("/", 1)[-1] == gname),
                                    None,
                                )
                                if y.groups is not None and matched_g is not None:
                                    ga, g_act_name = _grp_act(matched_g, True)
                                    if ga > pol_acc:
                                        pol_acc = ga
                                        pol_act = g_act_name
                                else:
                                    if any_grp_inline_rem > pol_acc:
                                        pol_acc = any_grp_inline_rem
                                        pol_act = "iam:RemoveUserFromGroup"
                            elif pol.arn is None:
                                del_acc, del_act_name = _del_u()
                                if del_acc > pol_acc:
                                    pol_acc = del_acc
                                    pol_act = del_act_name
                            else:
                                if cpv_acc > pol_acc:
                                    pol_acc = cpv_acc
                                    pol_act = "iam:CreatePolicyVersion"
                                if y.groups == []:
                                    du = _det_u()
                                    if du > pol_acc:
                                        pol_acc = du
                                        pol_act = "iam:DetachUserPolicy"
                                elif y.groups:
                                    du = _det_u()
                                    agr = _all_grps_rem()
                                    both = min(du, agr)
                                    if both > pol_acc:
                                        pol_acc = both
                                        pol_act = "iam:DetachUserPolicy + iam:RemoveUserFromGroup"
                                    unclear = min(Access.MAYBE, max(du, agr))
                                    if unclear > pol_acc:
                                        pol_acc = unclear
                                        pol_act = (
                                            "iam:DetachUserPolicy"
                                            if du >= agr
                                            else "iam:RemoveUserFromGroup"
                                        )
                                else:
                                    # groups is None: could be user-attached or from uncollected group
                                    unclear = min(Access.MAYBE, max(_det_u(), any_grp_rem))
                                    if unclear > pol_acc:
                                        pol_acc = unclear
                                        pol_act = "iam:DetachUserPolicy"

                        total_acc = min(total_acc, pol_acc)
                        if pol_act and pol_act not in acts_used:
                            acts_used.append(pol_act)
                        if total_acc == Access.NO:
                            break

                    if total_acc > Access.NO:
                        act_str = " + ".join(acts_used)
                        step = (
                            f"{x_lbl} removes own denies via {act_str}"
                            if y.arn == x.arn
                            else f"{x_lbl} removes denies on {self._label(y)} via {act_str}"
                        )
                        deny_rem_targets.append((y.arn, total_acc, step))

        # 8. Flag 3: boundary_removed (same account)
        bnd_ps = self._bnd_principals_by_acct.get(x.account_id, ())
        if bnd_ps:
            bnd_u_acts = [
                act
                for act in ("iam:DeleteUserPermissionsBoundary", "iam:PutUserPermissionsBoundary")
                if self._could_id(x, act, elev_x)
            ]
            bnd_r_acts = [
                act
                for act in ("iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary")
                if self._could_id(x, act, elev_x)
            ]
            if bnd_u_acts or bnd_r_acts or can_create_ver or can_set_def_ver:
                any_pol_res = Resource(
                    arn=f"arn:aws:iam::{x.account_id}:policy/*",
                    account_id=x.account_id,
                    policy=None,
                    kind="other",
                    any_resource=True,
                )
                any_pol_cpv = (
                    min(
                        Access.MAYBE,
                        self.evaluator.access(
                            x,
                            "iam:CreatePolicyVersion",
                            any_pol_res,
                            elevated=elev_x,
                            ignore_scps=ignore_scps,
                            denies_removed=denies_x,
                            boundary_removed=bnd_x,
                        ),
                    )
                    if can_create_ver
                    else Access.NO
                )
                any_pol_sdv = (
                    min(
                        Access.MAYBE,
                        self.evaluator.access(
                            x,
                            "iam:SetDefaultPolicyVersion",
                            any_pol_res,
                            elevated=elev_x,
                            ignore_scps=ignore_scps,
                            denies_removed=denies_x,
                            boundary_removed=bnd_x,
                        ),
                    )
                    if can_set_def_ver
                    else Access.NO
                )

                for y in bnd_ps:
                    if y.arn == x.arn and bnd_x:
                        continue
                    best_acc = Access.NO
                    best_act = ""
                    acts = bnd_u_acts if y.type == "user" else bnd_r_acts
                    kind = "other" if y.type == "user" else "role"
                    for act in acts:
                        acc = self.evaluator.access(
                            x,
                            act,
                            Resource(arn=y.arn, account_id=y.account_id, policy=None, kind=kind),
                            elevated=elev_x,
                            ignore_scps=ignore_scps,
                            denies_removed=denies_x,
                            boundary_removed=bnd_x,
                        )
                        if acc > best_acc:
                            best_acc = acc
                            best_act = act
                            if best_acc == Access.YES:
                                break
                    if best_acc < Access.YES and can_create_ver:
                        if y.boundary_arn is not None:
                            if not y.boundary_arn.startswith("arn:aws:iam::aws:policy/"):
                                acc = self.evaluator.access(
                                    x,
                                    "iam:CreatePolicyVersion",
                                    Resource(
                                        arn=y.boundary_arn,
                                        account_id=y.account_id,
                                        policy=None,
                                        kind="other",
                                    ),
                                    elevated=elev_x,
                                    ignore_scps=ignore_scps,
                                    denies_removed=denies_x,
                                    boundary_removed=bnd_x,
                                )
                                if acc > best_acc:
                                    best_acc = acc
                                    best_act = "iam:CreatePolicyVersion"
                        elif any_pol_cpv > best_acc:
                            best_acc = any_pol_cpv
                            best_act = "iam:CreatePolicyVersion"
                    if best_acc < Access.MAYBE and can_set_def_ver:
                        if y.boundary_arn is not None:
                            if not y.boundary_arn.startswith("arn:aws:iam::aws:policy/"):
                                acc = min(
                                    Access.MAYBE,
                                    self.evaluator.access(
                                        x,
                                        "iam:SetDefaultPolicyVersion",
                                        Resource(
                                            arn=y.boundary_arn,
                                            account_id=y.account_id,
                                            policy=None,
                                            kind="other",
                                        ),
                                        elevated=elev_x,
                                        ignore_scps=ignore_scps,
                                        denies_removed=denies_x,
                                        boundary_removed=bnd_x,
                                    ),
                                )
                                if acc > best_acc:
                                    best_acc = acc
                                    best_act = "iam:SetDefaultPolicyVersion"
                        elif any_pol_sdv > best_acc:
                            best_acc = any_pol_sdv
                            best_act = "iam:SetDefaultPolicyVersion"
                    if best_acc > Access.NO:
                        step = (
                            f"{x_lbl} removes own permissions boundary via {best_act}"
                            if y.arn == x.arn
                            else f"{x_lbl} removes permissions boundary on {self._label(y)} via {best_act}"
                        )
                        bnd_rem_targets.append((y.arn, best_acc, step))

        return edges, elev_targets, deny_rem_targets, bnd_rem_targets

    def outgoing(
        self,
        arn: str,
        elev: bool,
        denies_rem: bool,
        bnd_rem: bool,
        ignore_scps: bool,
    ) -> tuple[
        list[tuple[str, bool, bool, bool, Access, str]],
        list[tuple[str, Access, str]],
        list[tuple[str, Access, str]],
        list[tuple[str, Access, str]],
    ]:
        key = (arn, elev, denies_rem, bnd_rem, ignore_scps)
        if key not in self._adj_cache:
            edges, elevs, deny_rems, bnd_rems = self._build_node_edges(
                self.by_arn[arn], elev, denies_rem, bnd_rem, ignore_scps
            )
            self._adj_cache[key] = edges
            self._elev_cache[key] = elevs
            self._deny_rem_cache[key] = deny_rems
            self._bnd_rem_cache[key] = bnd_rems
        return (
            self._adj_cache[key],
            self._elev_cache[key],
            self._deny_rem_cache[key],
            self._bnd_rem_cache[key],
        )


def _run_dijkstra(
    graph: _ReachGraph,
    start: Principal,
    lifted_accts: frozenset[str],
) -> dict[tuple[str, bool, bool, bool], tuple[Access, tuple[str, ...]]]:
    best: dict[tuple[str, bool, bool, bool], tuple[Access, tuple[str, ...]]] = {
        (start.arn, False, False, False): (Access.YES, ())
    }
    settled: dict[tuple[str, bool, bool, bool], tuple[Access, tuple[str, ...]]] = {}
    settled_by_arn: dict[str, list[tuple[bool, bool, bool, Access, tuple[str, ...]]]] = {}
    elev_sources: dict[str, list[tuple[tuple[str, bool, bool, bool], Access, str]]] = {}
    deny_sources: dict[str, list[tuple[tuple[str, bool, bool, bool], Access, str]]] = {}
    bnd_sources: dict[str, list[tuple[tuple[str, bool, bool, bool], Access, str]]] = {}
    seq = 0
    heap: list[tuple[int, int, int, str, bool, bool, bool, tuple[str, ...]]] = [
        (-int(Access.YES), 0, seq, start.arn, False, False, False, ())
    ]

    def _consider(
        node_arn: str,
        node_elev: bool,
        node_d: bool,
        node_b: bool,
        acc: Access,
        steps: tuple[str, ...],
    ) -> None:
        nonlocal seq
        node = (node_arn, node_elev, node_d, node_b)
        if node in settled:
            return
        prev = best.get(node)
        if prev is not None:
            prev_acc, prev_steps = prev
            if (int(acc), -len(steps)) <= (int(prev_acc), -len(prev_steps)):
                return
        best[node] = (acc, steps)
        seq += 1
        heapq.heappush(
            heap, (-int(acc), len(steps), seq, node_arn, node_elev, node_d, node_b, steps)
        )

    while heap:
        neg_acc, _, _, cur_arn, cur_elev, cur_d, cur_b, cur_steps = heapq.heappop(heap)
        cur_node = (cur_arn, cur_elev, cur_d, cur_b)
        if cur_node in settled:
            continue
        cur_acc = Access(-neg_acc)
        settled[cur_node] = (cur_acc, cur_steps)
        settled_by_arn.setdefault(cur_arn, []).append((cur_elev, cur_d, cur_b, cur_acc, cur_steps))

        cur_acct = graph.by_arn[cur_arn].account_id
        edges, elev_targets, deny_targets, bnd_targets = graph.outgoing(
            cur_arn, cur_elev, cur_d, cur_b, cur_acct in lifted_accts
        )
        for nxt_arn, nxt_e, nxt_d, nxt_b, edge_acc, step_desc in edges:
            _consider(nxt_arn, nxt_e, nxt_d, nxt_b, min(cur_acc, edge_acc), cur_steps + (step_desc,))

        for target_arn, flag_acc, step_desc in elev_targets:
            elev_sources.setdefault(target_arn, []).append((cur_node, flag_acc, step_desc))
            for ye, yd, yb, y_acc, y_steps in settled_by_arn.get(target_arn, ()):
                if not ye:
                    _consider(
                        target_arn,
                        True,
                        yd,
                        yb,
                        min(cur_acc, y_acc, flag_acc),
                        _combine_steps(cur_steps, y_steps, step_desc),
                    )

        for target_arn, flag_acc, step_desc in deny_targets:
            deny_sources.setdefault(target_arn, []).append((cur_node, flag_acc, step_desc))
            for ye, yd, yb, y_acc, y_steps in settled_by_arn.get(target_arn, ()):
                if not yd:
                    _consider(
                        target_arn,
                        ye,
                        True,
                        yb,
                        min(cur_acc, y_acc, flag_acc),
                        _combine_steps(cur_steps, y_steps, step_desc),
                    )

        for target_arn, flag_acc, step_desc in bnd_targets:
            bnd_sources.setdefault(target_arn, []).append((cur_node, flag_acc, step_desc))
            for ye, yd, yb, y_acc, y_steps in settled_by_arn.get(target_arn, ()):
                if not yb:
                    _consider(
                        target_arn,
                        ye,
                        yd,
                        True,
                        min(cur_acc, y_acc, flag_acc),
                        _combine_steps(cur_steps, y_steps, step_desc),
                    )

        if not cur_elev:
            for src_node, flag_acc, step_desc in elev_sources.get(cur_arn, ()):
                x_res = settled.get(src_node)
                if x_res is not None:
                    x_acc, x_steps = x_res
                    _consider(
                        cur_arn,
                        True,
                        cur_d,
                        cur_b,
                        min(x_acc, cur_acc, flag_acc),
                        _combine_steps(x_steps, cur_steps, step_desc),
                    )

        if not cur_d:
            for src_node, flag_acc, step_desc in deny_sources.get(cur_arn, ()):
                x_res = settled.get(src_node)
                if x_res is not None:
                    x_acc, x_steps = x_res
                    _consider(
                        cur_arn,
                        cur_elev,
                        True,
                        cur_b,
                        min(x_acc, cur_acc, flag_acc),
                        _combine_steps(x_steps, cur_steps, step_desc),
                    )

        if not cur_b:
            for src_node, flag_acc, step_desc in bnd_sources.get(cur_arn, ()):
                x_res = settled.get(src_node)
                if x_res is not None:
                    x_acc, x_steps = x_res
                    _consider(
                        cur_arn,
                        cur_elev,
                        cur_d,
                        True,
                        min(x_acc, cur_acc, flag_acc),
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
    member_scps_accts: set[str] = set()
    for acct in snapshot.accounts:
        if (
            acct.org_member is True
            and acct.scps is not None
            and acct.account_id not in ignore_scps_accounts
        ):
            member_scps_accts.add(acct.account_id)
            if acct.management_account_id:
                org_members_by_mgmt.setdefault(acct.management_account_id, set()).add(
                    acct.account_id
                )

    result: dict[str, list[Foothold]] = {}

    for start in graph.start_principals:
        fh_map: dict[tuple[str, bool, bool, bool, bool], tuple[Access, tuple[str, ...]]] = {}
        best_lift_states: dict[frozenset[str], tuple[Access, tuple[str, ...]]] = {
            ignore_scps_accounts: (Access.YES, ())
        }
        explored_states: set[frozenset[str]] = set()
        lseq = 0
        lift_heap: list[tuple[int, int, int, frozenset[str], tuple[str, ...]]] = [
            (-int(Access.YES), 0, lseq, ignore_scps_accounts, ())
        ]

        while lift_heap:
            neg_lacc, _, _, cur_lifted, cur_lift_steps = heapq.heappop(lift_heap)
            if cur_lifted in explored_states:
                continue
            explored_states.add(cur_lifted)
            cur_lift_acc = Access(-neg_lacc)

            settled = _run_dijkstra(graph, start, cur_lifted)
            for (node_arn, node_e, node_d, node_b), (node_acc, node_steps) in settled.items():
                node_p = graph.by_arn[node_arn]
                node_ignore = node_p.account_id in cur_lifted
                final_acc = min(cur_lift_acc, node_acc)
                merged_steps = (
                    _merge_lift_steps(cur_lift_steps, node_steps)
                    if cur_lift_steps
                    else node_steps
                )
                fkey = (node_arn, node_e, node_d, node_b, node_ignore)
                prev_fh = fh_map.get(fkey)
                if prev_fh is None or (int(final_acc), -len(merged_steps)) > (
                    int(prev_fh[0]),
                    -len(prev_fh[1]),
                ):
                    fh_map[fkey] = (final_acc, merged_steps)

            lifted_from_mgmt: dict[str, Access] = {}
            if org_members_by_mgmt:
                best_lift_by_mgmt: dict[str, tuple[Access, tuple[str, ...]]] = {}
                for (node_arn, node_e, node_d, node_b), (node_acc, node_steps) in settled.items():
                    node_p = graph.by_arn[node_arn]
                    mgmt_id = node_p.account_id
                    members = org_members_by_mgmt.get(mgmt_id)
                    if not members or not (members - cur_lifted):
                        continue
                    if not graph._could_id(
                        node_p, "organizations:DetachPolicy", node_e
                    ) and not graph._could_id(node_p, "organizations:UpdatePolicy", node_e):
                        continue
                    org_res = Resource(
                        arn=f"arn:aws:organizations::{mgmt_id}:*",
                        account_id=mgmt_id,
                        policy=None,
                        kind="other",
                        any_resource=True,
                    )
                    mgmt_ign = mgmt_id in cur_lifted
                    d_acc = evaluator.access(
                        node_p,
                        "organizations:DetachPolicy",
                        org_res,
                        elevated=node_e,
                        ignore_scps=mgmt_ign,
                        denies_removed=node_d,
                        boundary_removed=node_b,
                    )
                    u_acc = evaluator.access(
                        node_p,
                        "organizations:UpdatePolicy",
                        org_res,
                        elevated=node_e,
                        ignore_scps=mgmt_ign,
                        denies_removed=node_d,
                        boundary_removed=node_b,
                    )
                    if d_acc >= u_acc:
                        lift_act = "organizations:DetachPolicy"
                        perm_acc = d_acc
                    else:
                        lift_act = "organizations:UpdatePolicy"
                        perm_acc = u_acc
                    lift_acc = min(cur_lift_acc, node_acc, perm_acc)
                    if lift_acc == Access.NO:
                        continue
                    step = f"{graph._label(node_p)} lifts SCPs in org {mgmt_id} via {lift_act}"
                    new_steps = _merge_lift_steps(
                        cur_lift_steps,
                        node_steps + (step,),
                    )
                    prev_lift = best_lift_by_mgmt.get(mgmt_id)
                    if prev_lift is None or (int(lift_acc), -len(new_steps)) > (
                        int(prev_lift[0]),
                        -len(prev_lift[1]),
                    ):
                        best_lift_by_mgmt[mgmt_id] = (lift_acc, new_steps)

                for mgmt_id, (lift_acc, next_steps) in best_lift_by_mgmt.items():
                    members = org_members_by_mgmt[mgmt_id]
                    for m_id in members:
                        if lift_acc > lifted_from_mgmt.get(m_id, Access.NO):
                            lifted_from_mgmt[m_id] = lift_acc
                    next_lifted = cur_lifted | frozenset(members)
                    prev_st = best_lift_states.get(next_lifted)
                    if prev_st is None or (int(lift_acc), -len(next_steps)) > (
                        int(prev_st[0]),
                        -len(prev_st[1]),
                    ):
                        best_lift_states[next_lifted] = (lift_acc, next_steps)
                        lseq += 1
                        heapq.heappush(
                            lift_heap,
                            (-int(lift_acc), len(next_steps), lseq, next_lifted, next_steps),
                        )

            remaining_members = member_scps_accts - cur_lifted
            if remaining_members:
                best_leave_by_acct: dict[str, tuple[Access, tuple[str, ...]]] = {}
                for (node_arn, node_e, node_d, node_b), (node_acc, node_steps) in settled.items():
                    node_p = graph.by_arn[node_arn]
                    acct_id = node_p.account_id
                    if acct_id not in remaining_members:
                        continue
                    if lifted_from_mgmt.get(acct_id, Access.NO) == Access.YES:
                        continue
                    if not graph._could_id(node_p, "organizations:LeaveOrganization", node_e):
                        continue
                    leave_res = Resource(
                        arn=f"arn:aws:organizations::{acct_id}:*",
                        account_id=acct_id,
                        policy=None,
                        kind="other",
                        any_resource=True,
                    )
                    perm_acc = evaluator.access(
                        node_p,
                        "organizations:LeaveOrganization",
                        leave_res,
                        elevated=node_e,
                        denies_removed=node_d,
                        boundary_removed=node_b,
                    )
                    leave_acc = min(cur_lift_acc, node_acc, perm_acc, Access.MAYBE)
                    if leave_acc == Access.NO:
                        continue
                    step = f"{graph._label(node_p)} lifts SCPs in {acct_id} via organizations:LeaveOrganization"
                    new_steps = _merge_lift_steps(
                        cur_lift_steps,
                        node_steps + (step,),
                    )
                    prev_leave = best_leave_by_acct.get(acct_id)
                    if prev_leave is None or -len(new_steps) > -len(prev_leave[1]):
                        best_leave_by_acct[acct_id] = (leave_acc, new_steps)

                for acct_id, (leave_acc, next_steps) in best_leave_by_acct.items():
                    next_lifted = cur_lifted | frozenset({acct_id})
                    prev_st = best_lift_states.get(next_lifted)
                    if prev_st is None or (int(leave_acc), -len(next_steps)) > (
                        int(prev_st[0]),
                        -len(prev_st[1]),
                    ):
                        best_lift_states[next_lifted] = (leave_acc, next_steps)
                        lseq += 1
                        heapq.heappush(
                            lift_heap,
                            (-int(leave_acc), len(next_steps), lseq, next_lifted, next_steps),
                        )

        footholds = [
            Foothold(
                principal=graph.by_arn[node_arn],
                elevated=node_e,
                denies_removed=node_d,
                boundary_removed=node_b,
                access=acc,
                steps=steps,
                ignore_scps=node_ignore,
            )
            for (node_arn, node_e, node_d, node_b, node_ignore), (acc, steps) in fh_map.items()
        ]
        footholds.sort(
            key=lambda f: (
                -int(f.access),
                len(f.steps),
                f.elevated,
                f.denies_removed,
                f.boundary_removed,
                f.ignore_scps,
                f.principal.arn,
            )
        )
        result[start.arn] = footholds

    return result
