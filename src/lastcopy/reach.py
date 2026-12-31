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
from lastcopy.org import IDENTITY_CENTER, STACKSETS, OrgMap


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
        "cloudformation.amazonaws.com",
        "CloudFormation StackSets",
        (
            ("cloudformation:CreateStackSet", "arn:aws:cloudformation:*:{acct}:stackset/*"),
            ("cloudformation:CreateStackInstances", "arn:aws:cloudformation:*:{acct}:stackset/*"),
        ),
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


_Settled = dict[tuple[str, bool, bool, bool], tuple[Access, tuple[str, ...]]]

# (principal ARN, elevated, denies removed, boundary removed, access, step)
_Edge = tuple[str, bool, bool, bool, Access, str]
# (principal ARN whose permissions change, access, step)
_Target = tuple[str, Access, str]
# (access, action that gives it)
_Option = tuple[Access, str]

_TAKEOVER_ACTIONS = ("iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile")
_GROUP_ELEVATION_ACTIONS = ("iam:PutGroupPolicy", "iam:AttachGroupPolicy")
_ELEVATION_ACTIONS = (
    "iam:PutUserPolicy",
    "iam:AttachUserPolicy",
    "iam:PutRolePolicy",
    "iam:AttachRolePolicy",
    *_GROUP_ELEVATION_ACTIONS,
    "iam:AddUserToGroup",
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
)
_DENY_REMOVAL_ACTIONS = (
    "iam:DetachUserPolicy",
    "iam:DeleteUserPolicy",
    "iam:PutUserPolicy",
    "iam:DetachRolePolicy",
    "iam:DeleteRolePolicy",
    "iam:PutRolePolicy",
    "iam:RemoveUserFromGroup",
    "iam:DeleteGroupPolicy",
    "iam:DetachGroupPolicy",
    "iam:PutGroupPolicy",
    "iam:CreatePolicyVersion",
)
_BOUNDARY_REMOVAL_ACTIONS = (
    "iam:DeleteUserPermissionsBoundary",
    "iam:PutUserPermissionsBoundary",
    "iam:DeleteRolePermissionsBoundary",
    "iam:PutRolePermissionsBoundary",
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
)

_SSO_ROLE_PATH = ":role/aws-reserved/sso.amazonaws.com/"
_PERMISSION_SETS = "arn:aws:sso:::permissionSet/*"
_DIRECTORY_ACTIONS = (
    "identitystore:CreateGroupMembership",
    "sso-directory:AddMemberToGroup",
    "sso-directory:UpdatePassword",
)
_SET_GRANT_ACTIONS = (
    "sso:PutInlinePolicyToPermissionSet",
    "sso:AttachManagedPolicyToPermissionSet",
    "sso:AttachCustomerManagedPolicyReferenceToPermissionSet",
)
_SET_INLINE_ACTIONS = (
    "sso:PutInlinePolicyToPermissionSet",
    "sso:DeleteInlinePolicyFromPermissionSet",
)
_SET_DETACH_ACTIONS = (
    "sso:DetachManagedPolicyFromPermissionSet",
    "sso:DetachCustomerManagedPolicyReferenceFromPermissionSet",
)
_SET_BOUNDARY_ACTIONS = (
    "sso:DeletePermissionsBoundaryFromPermissionSet",
    "sso:PutPermissionsBoundaryToPermissionSet",
)


@dataclass(frozen=True)
class _Actor:
    """A reached principal together with the changes already made to its permissions."""

    principal: Principal
    elevated: bool
    denies_removed: bool
    boundary_removed: bool
    ignore_scps: bool

    def gains_nothing_from(self, y: Principal) -> bool:
        """True if y is this same principal, unchanged. A changed one can still reset itself."""
        changed = self.elevated or self.denies_removed or self.boundary_removed
        return y.arn == self.principal.arn and not changed


@dataclass(frozen=True)
class _GroupOptions:
    """Ways to elevate a user through groups that do not depend on the user."""

    unknown_groups: _Option
    join_and_edit: _Option
    join: _Option


def _edge(arn: str, access: Access, step: str) -> _Edge:
    return arn, False, False, False, access, step


def _stronger(current: _Option, candidate: _Option) -> _Option:
    """The candidate if it gives strictly more access, else the current option."""
    return candidate if candidate[0] > current[0] else current


def _is_customer_managed(policy_arn: str | None) -> bool:
    return policy_arn is not None and not policy_arn.startswith("arn:aws:iam::aws:policy/")


def _merge_lift_steps(lift_steps: tuple[str, ...], path_steps: tuple[str, ...]) -> tuple[str, ...]:
    seen = set(lift_steps)
    return lift_steps + tuple(s for s in path_steps if s not in seen)


class _ReachGraph:
    """Lazy, cached reachability edge builder across all principals in a snapshot."""

    def __init__(self, snapshot: Snapshot, evaluator: Evaluator) -> None:
        self.evaluator = evaluator
        self.multi_account = len(snapshot.accounts) > 1
        self.org = OrgMap(snapshot)
        self.sso_roles: list[Principal] = []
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
                if p.type == "role" and _SSO_ROLE_PATH in p.arn:
                    self.sso_roles.append(p)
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

        self._outgoing_cache: dict[
            tuple[str, bool, bool, bool, bool],
            tuple[list[_Edge], list[_Target], list[_Target], list[_Target]],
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

    def _could(self, x: _Actor, action: str) -> bool:
        return self._could_id(x.principal, action, x.elevated)

    def _can(
        self,
        x: _Actor,
        action: str,
        arn: str,
        *,
        kind: str = "other",
        any_resource: bool = False,
    ) -> Access:
        """Access for x on a resource of its own account that has no resource policy."""
        if not self._could(x, action):
            return Access.NO
        return self._evaluate(
            x,
            action,
            Resource(
                arn=arn,
                account_id=x.principal.account_id,
                policy=None,
                kind=kind,
                any_resource=any_resource,
            ),
        )

    def _evaluate(self, x: _Actor, action: str, resource: Resource) -> Access:
        return self.evaluator.access(
            x.principal,
            action,
            resource,
            elevated=x.elevated,
            ignore_scps=x.ignore_scps,
            denies_removed=x.denies_removed,
            boundary_removed=x.boundary_removed,
        )

    def _best(
        self,
        x: _Actor,
        actions: tuple[str, ...],
        arn: str,
        *,
        kind: str = "other",
        any_resource: bool = False,
        cap: Access = Access.YES,
    ) -> _Option:
        """The strongest of several actions on one resource; the first wins a tie."""
        best: _Option = (Access.NO, "")
        for action in actions:
            acc = min(cap, self._can(x, action, arn, kind=kind, any_resource=any_resource))
            best = _stronger(best, (acc, action))
            if best[0] == cap:
                break
        return best

    def _become_admin_edge(self, x: _Actor) -> _Option:
        """How surely x can hold a new, unrestricted admin in its own account."""
        p = x.principal
        if _is_synthetic_admin(p):
            return Access.NO, ""
        acct = p.account_id
        x_lbl = self._label(p)

        # Principal with all three permission-changing flags effectively set becomes account admin.
        has_denies = bool(self._deny_pols_by_arn.get(p.arn))
        if (
            x.elevated
            and (x.denies_removed or not has_denies)
            and (x.boundary_removed or p.boundary is None)
        ):
            return Access.YES, f"{x_lbl} becomes new admin in {acct}"

        users = f"arn:aws:iam::{acct}:user/*"
        roles = f"arn:aws:iam::{acct}:role/*"
        user_acc = self._can(x, "iam:CreateUser", users, any_resource=True)
        for actions in (
            ("iam:AttachUserPolicy", "iam:PutUserPolicy"),
            ("iam:CreateAccessKey", "iam:CreateLoginProfile"),
        ):
            if user_acc > Access.NO:
                user_acc = min(user_acc, self._best(x, actions, users, any_resource=True)[0])
        role_acc = Access.NO
        if user_acc < Access.YES:
            role_acc = self._can(x, "iam:CreateRole", roles, kind="role", any_resource=True)
        if role_acc > Access.NO:
            attach = ("iam:AttachRolePolicy", "iam:PutRolePolicy")
            role_acc = min(
                role_acc, self._best(x, attach, roles, kind="role", any_resource=True)[0]
            )

        if role_acc > user_acc:
            return role_acc, f"{x_lbl} creates new admin in {acct} via iam:CreateRole"
        if user_acc > Access.NO:
            return user_acc, f"{x_lbl} creates new admin in {acct}"
        return Access.NO, ""

    def _build_node_edges(
        self,
        x: Principal,
        elev_x: bool,
        denies_x: bool,
        bnd_x: bool,
        ignore_scps: bool,
    ) -> tuple[list[_Edge], list[_Target], list[_Target], list[_Target]]:
        actor = _Actor(x, elev_x, denies_x, bnd_x, ignore_scps)
        edges: list[_Edge] = []

        syn_acc, syn_step = self._become_admin_edge(actor)
        if syn_acc > Access.NO:
            edges.append(_edge(self.syn_by_acct[x.account_id].arn, syn_acc, syn_step))
        edges += self._assume_role_edges(actor, surely_admin=syn_acc == Access.YES)

        # The new admin node covers every other route of an actor that surely becomes one.
        if syn_acc == Access.YES:
            return edges, [], [], []

        edges += self._user_takeover_edges(actor)
        edges += self._trust_rewrite_edges(actor)
        edges += self._pass_role_edges(actor)
        edges += self._hijack_edges(actor)
        edges += self._register_administrator_edges(actor)
        edges += self._stackset_edges(actor)
        edges += self._identity_center_edges(actor)
        elevated, denies, boundaries = self._permission_set_targets(actor)
        return (
            edges,
            self._elevation_targets(actor) + elevated,
            self._deny_removal_targets(actor) + denies,
            self._boundary_removal_targets(actor) + boundaries,
        )

    def _assume_role_edges(self, x: _Actor, *, surely_admin: bool) -> list[_Edge]:
        """Same-account and cross-account sts:AssumeRole."""
        p = x.principal
        candidates = {r.arn: r for r in self._direct_roles.get(p.arn, ())}
        if not surely_admin:
            candidates.update((r.arn, r) for r in self._star_roles)
            if self._could(x, "sts:AssumeRole"):
                candidates.update((r.arn, r) for r in self._account_root_roles.get(p.account_id, ()))

        edges: list[_Edge] = []
        for role in candidates.values():
            if x.gains_nothing_from(role):
                continue
            # No pre-filter: a trust policy can admit a caller that has no policy of its own.
            acc = self._evaluate(
                x,
                "sts:AssumeRole",
                Resource(arn=role.arn, account_id=role.account_id, policy=role.trust, kind="role"),
            )
            if acc > Access.NO:
                edges.append(
                    _edge(role.arn, acc, f"{self._label(p)} assumes {self._label(role)}")
                )
        return edges

    def _user_takeover_edges(self, x: _Actor) -> list[_Edge]:
        """New credentials for an existing user."""
        actions = tuple(a for a in _TAKEOVER_ACTIONS if self._could(x, a))
        if not actions:
            return []
        x_lbl = self._label(x.principal)
        edges: list[_Edge] = []
        for user in self.users_by_acct.get(x.principal.account_id, ()):
            if x.gains_nothing_from(user):
                continue
            acc, act = self._best(x, actions, user.arn)
            if acc > Access.NO:
                step = f"{x_lbl} takes over {self._label(user)} via {act}"
                edges.append(_edge(user.arn, acc, step))
        return edges

    def _trust_rewrite_edges(self, x: _Actor) -> list[_Edge]:
        """Change who may assume a role."""
        action = "iam:UpdateAssumeRolePolicy"
        if not self._could(x, action):
            return []
        x_lbl = self._label(x.principal)
        edges: list[_Edge] = []
        for role in self.roles_by_acct.get(x.principal.account_id, ()):
            if x.gains_nothing_from(role):
                continue
            acc = self._can(x, action, role.arn, kind="role")
            if acc > Access.NO:
                step = f"{x_lbl} rewrites trust of {self._label(role)} via {action}"
                edges.append(_edge(role.arn, acc, step))
        return edges

    def _pass_role_edges(self, x: _Actor) -> list[_Edge]:
        """Start new code or infrastructure that runs as a role."""
        if not self._could(x, "iam:PassRole"):
            return []
        acct = x.principal.account_id
        services: list[tuple[str, str, Access]] = []
        for svc_dom, svc_label, reqs in _PASS_ROLE_SERVICES:
            svc_acc = Access.YES
            for act, res_tmpl in reqs:
                svc_acc = min(
                    svc_acc, self._can(x, act, res_tmpl.format(acct=acct), any_resource=True)
                )
                if svc_acc == Access.NO:
                    break
            if svc_acc > Access.NO:
                services.append((svc_dom, svc_label, svc_acc))
        # Updating a StackSet also needs iam:PassRole. MAYBE, because one has to exist already.
        update = self._can(
            x,
            "cloudformation:UpdateStackSet",
            f"arn:aws:cloudformation:*:{acct}:stackset/*",
            any_resource=True,
        )
        if update > Access.NO:
            services.append(
                ("cloudformation.amazonaws.com", "an existing StackSet", Access.MAYBE)
            )

        edges: list[_Edge] = []
        for role, svc_acc, svc_label in self._roles_run_by(x, services):
            total = min(svc_acc, self._can(x, "iam:PassRole", role.arn, kind="role"))
            if total > Access.NO:
                step = f"{self._label(x.principal)} passes {self._label(role)} to {svc_label}"
                edges.append(_edge(role.arn, total, step))
        return edges

    def _hijack_edges(self, x: _Actor) -> list[_Edge]:
        """Change code that already runs. Always MAYBE: we do not know which role it uses."""
        acct = x.principal.account_id
        services: list[tuple[str, str, Access]] = []
        for svc_dom, action_specs in _HIJACK_SERVICES:
            best: _Option = (Access.NO, "")
            for act, res_tmpls in action_specs:
                for res_tmpl in res_tmpls:
                    acc = self._can(x, act, res_tmpl.format(acct=acct), any_resource=True)
                    best = _stronger(best, (acc, act))
            if best[0] > Access.NO:
                services.append((svc_dom, best[1], min(Access.MAYBE, best[0])))

        edges: list[_Edge] = []
        for role, acc, act in self._roles_run_by(x, services):
            step = f"{self._label(x.principal)} hijacks {self._label(role)} via {act}"
            edges.append(_edge(role.arn, acc, step))
        return edges

    def _roles_run_by(
        self, x: _Actor, services: list[tuple[str, str, Access]]
    ) -> list[tuple[Principal, Access, str]]:
        """Roles of x's account that trust one of (service, name, access), with the best of them."""
        if not services:
            return []
        out: list[tuple[Principal, Access, str]] = []
        for role in self.roles_by_acct.get(x.principal.account_id, ()):
            trusts = self._service_trusts.get(role.arn)
            if not trusts or x.gains_nothing_from(role):
                continue
            best: _Option = (Access.NO, "")
            for svc_dom, name, svc_acc in services:
                best = _stronger(best, (min(svc_acc, trusts.get(svc_dom, Access.NO)), name))
            if best[0] > Access.NO:
                out.append((role, *best))
        return out

    def _elevation_targets(self, x: _Actor) -> list[_Target]:
        """Principals of the same account that x can give full permissions."""
        if not any(self._could(x, a) for a in _ELEVATION_ACTIONS):
            return []
        acct = x.principal.account_id
        any_group = f"arn:aws:iam::{acct}:group/*"
        add_acc = self._can(x, "iam:AddUserToGroup", any_group, any_resource=True)
        put_acc, put_act = self._best(
            x, _GROUP_ELEVATION_ACTIONS, any_group, any_resource=True, cap=add_acc
        )
        groups = _GroupOptions(
            unknown_groups=self._best(
                x, _GROUP_ELEVATION_ACTIONS, any_group, cap=Access.MAYBE
            ),
            join_and_edit=(put_acc, f"iam:AddUserToGroup + {put_act}"),
            join=(min(Access.MAYBE, add_acc), "iam:AddUserToGroup"),
        )

        targets: list[_Target] = []
        for y in (*self.users_by_acct.get(acct, ()), *self.roles_by_acct.get(acct, ())):
            if y.arn == x.principal.arn and x.elevated:
                continue
            acc, act = self._elevate_option(x, y, groups)
            if acc > Access.NO:
                step = f"{self._label(x.principal)} elevates {self._target_label(x, y)} via {act}"
                targets.append((y.arn, acc, step))
        return targets

    def _elevate_option(self, x: _Actor, y: Principal, groups: _GroupOptions) -> _Option:
        is_user = y.type == "user"
        best = (
            self._best(x, ("iam:PutUserPolicy", "iam:AttachUserPolicy"), y.arn)
            if is_user
            else self._best(x, ("iam:PutRolePolicy", "iam:AttachRolePolicy"), y.arn, kind="role")
        )
        if best[0] == Access.YES:
            return best
        if is_user:
            if y.groups is None:
                best = _stronger(best, groups.unknown_groups)
            for g_arn in y.groups or ():
                best = _stronger(best, self._best(x, _GROUP_ELEVATION_ACTIONS, g_arn))
            best = _stronger(best, groups.join_and_edit)
        for action, cap in (
            ("iam:CreatePolicyVersion", Access.YES),
            ("iam:SetDefaultPolicyVersion", Access.MAYBE),
        ):
            if best[0] >= cap or not self._could(x, action):
                continue
            for pol in y.policies:
                if _is_customer_managed(pol.arn):
                    best = _stronger(best, self._best(x, (action,), pol.arn, cap=cap))
        return _stronger(best, groups.join) if is_user else best

    def _deny_removal_targets(self, x: _Actor) -> list[_Target]:
        """Principals of the same account whose identity-side denies x can remove."""
        deny_ps = self._deny_principals_by_acct.get(x.principal.account_id, ())
        if not deny_ps or not any(self._could(x, a) for a in _DENY_REMOVAL_ACTIONS):
            return []
        any_group = f"arn:aws:iam::{x.principal.account_id}:group/*"
        any_grp, _ = self._best(
            x,
            ("iam:RemoveUserFromGroup", "iam:DeleteGroupPolicy", "iam:DetachGroupPolicy"),
            any_group,
            any_resource=True,
            cap=Access.MAYBE,
        )
        any_grp_inline, _ = _stronger(
            (any_grp, ""),
            self._best(
                x, ("iam:PutGroupPolicy",), any_group, any_resource=True, cap=Access.MAYBE
            ),
        )

        targets: list[_Target] = []
        for y in deny_ps:
            if y.arn == x.principal.arn and x.denies_removed:
                continue
            total = Access.YES
            acts_used: list[str] = []
            for pol in self._deny_pols_by_arn[y.arn]:
                if y.type == "role":
                    acc, act = self._remove_role_deny(x, y, pol)
                else:
                    acc, act = self._remove_user_deny(x, y, pol, any_grp, any_grp_inline)
                total = min(total, acc)
                if total == Access.NO:
                    break
                if act not in acts_used:
                    acts_used.append(act)
            if total > Access.NO:
                whose = (
                    "removes own denies"
                    if y.arn == x.principal.arn
                    else f"removes denies on {self._label(y)}"
                )
                step = f"{self._label(x.principal)} {whose} via {' + '.join(acts_used)}"
                targets.append((y.arn, total, step))
        return targets

    def _new_version_option(self, x: _Actor, pol: Policy) -> _Option:
        if not _is_customer_managed(pol.arn):
            return Access.NO, ""
        return self._best(x, ("iam:CreatePolicyVersion",), pol.arn)

    def _remove_role_deny(self, x: _Actor, y: Principal, pol: Policy) -> _Option:
        if pol.arn is None:
            return self._best(x, ("iam:DeleteRolePolicy", "iam:PutRolePolicy"), y.arn, kind="role")
        return _stronger(
            self._best(x, ("iam:DetachRolePolicy",), y.arn, kind="role"),
            self._new_version_option(x, pol),
        )

    def _remove_user_deny(
        self,
        x: _Actor,
        y: Principal,
        pol: Policy,
        any_grp: Access,
        any_grp_inline: Access,
    ) -> _Option:
        if pol.arn is None:
            if "/" not in pol.name:
                return self._best(x, ("iam:DeleteUserPolicy", "iam:PutUserPolicy"), y.arn)
            # The collector names a group's inline policy "group/policy".
            gname = pol.name.split("/", 1)[0]
            for g_arn in y.groups or ():
                if g_arn.rsplit("/", 1)[-1] == gname:
                    return self._best(
                        x,
                        ("iam:RemoveUserFromGroup", "iam:DeleteGroupPolicy", "iam:PutGroupPolicy"),
                        g_arn,
                    )
            return any_grp_inline, "iam:RemoveUserFromGroup"

        best = self._new_version_option(x, pol)
        detach = self._can(x, "iam:DetachUserPolicy", y.arn)
        if y.groups is None:
            # Attached to the user, or to a group that was not collected.
            unclear = min(Access.MAYBE, max(detach, any_grp))
            return _stronger(best, (unclear, "iam:DetachUserPolicy"))
        if not y.groups:
            return _stronger(best, (detach, "iam:DetachUserPolicy"))

        leave_all = min(
            self._best(x, ("iam:RemoveUserFromGroup", "iam:DetachGroupPolicy"), g_arn)[0]
            for g_arn in y.groups
        )
        best = _stronger(
            best, (min(detach, leave_all), "iam:DetachUserPolicy + iam:RemoveUserFromGroup")
        )
        likelier = "iam:DetachUserPolicy" if detach >= leave_all else "iam:RemoveUserFromGroup"
        return _stronger(best, (min(Access.MAYBE, max(detach, leave_all)), likelier))

    def _boundary_removal_targets(self, x: _Actor) -> list[_Target]:
        """Principals of the same account whose permissions boundary x can remove."""
        bnd_ps = self._bnd_principals_by_acct.get(x.principal.account_id, ())
        if not bnd_ps or not any(self._could(x, a) for a in _BOUNDARY_REMOVAL_ACTIONS):
            return []
        any_policy = f"arn:aws:iam::{x.principal.account_id}:policy/*"
        unknown_policy = self._best(
            x,
            ("iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"),
            any_policy,
            any_resource=True,
            cap=Access.MAYBE,
        )

        targets: list[_Target] = []
        for y in bnd_ps:
            if y.arn == x.principal.arn and x.boundary_removed:
                continue
            kind, noun = ("other", "User") if y.type == "user" else ("role", "Role")
            best = self._best(
                x,
                (f"iam:Delete{noun}PermissionsBoundary", f"iam:Put{noun}PermissionsBoundary"),
                y.arn,
                kind=kind,
            )
            if y.boundary_arn is None:
                best = _stronger(best, unknown_policy)
            elif _is_customer_managed(y.boundary_arn):
                best = _stronger(best, self._best(x, ("iam:CreatePolicyVersion",), y.boundary_arn))
                best = _stronger(
                    best,
                    self._best(
                        x, ("iam:SetDefaultPolicyVersion",), y.boundary_arn, cap=Access.MAYBE
                    ),
                )
            if best[0] > Access.NO:
                whose = (
                    "removes own permissions boundary"
                    if y.arn == x.principal.arn
                    else f"removes permissions boundary on {self._label(y)}"
                )
                step = f"{self._label(x.principal)} {whose} via {best[1]}"
                targets.append((y.arn, best[0], step))
        return targets

    def _register_administrator_edges(self, x: _Actor) -> list[_Edge]:
        """Hand organisation-wide power to an account the attacker controls.

        MAYBE, because we do not check that the attacker has one. They could invite their own.
        """
        acct = x.principal.account_id
        action = "organizations:RegisterDelegatedAdministrator"
        if not self.org.is_management(acct) or not self._can(x, action, "*", any_resource=True):
            return []
        x_lbl = self._label(x.principal)
        return [
            _edge(
                syn.arn,
                Access.MAYBE,
                f"{x_lbl} registers a delegated administrator to become {syn.name}",
            )
            for target, syn in self.syn_by_acct.items()
            if target != acct and self.org.administers(acct, STACKSETS, target) > Access.NO
        ]

    def _stackset_edges(self, x: _Actor) -> list[_Edge]:
        """Stacks deployed into member accounts, where they run with full permissions."""
        acct = x.principal.account_id
        stacksets = f"arn:aws:cloudformation:*:{acct}:stackset/*"

        def can(action: str) -> Access:
            return self._can(x, action, stacksets, any_resource=True)

        # Changing an existing StackSet only helps where one is already deployed.
        deploy = max(
            min(can("cloudformation:CreateStackSet"), can("cloudformation:CreateStackInstances")),
            min(Access.MAYBE, can("cloudformation:UpdateStackSet")),
        )
        if deploy == Access.NO:
            return []

        enabled = self.org.service_enabled(acct, STACKSETS)
        service_acc = Access.YES if enabled else Access.NO
        if not enabled and self.org.is_management(acct):
            trust_acc = self._can(x, "organizations:EnableAWSServiceAccess", "*", any_resource=True)
            service_acc = min(
                can("cloudformation:ActivateOrganizationsAccess"), max(Access.MAYBE, trust_acc)
            )
        if enabled is None:
            service_acc = max(Access.MAYBE, service_acc)

        edges: list[_Edge] = []
        for target, syn in self.syn_by_acct.items():
            # AWS never deploys these stacks to the management account.
            if self.org.is_management(target) or syn is x.principal:
                continue
            acc = min(deploy, service_acc, self.org.administers(acct, STACKSETS, target))
            if acc > Access.NO:
                step = f"{self._label(x.principal)} deploys {syn.name} via CloudFormation StackSets"
                edges.append(_edge(syn.arn, acc, step))
        return edges

    def _identity_center_reach(self, x: _Actor, target: str) -> Access:
        """Whether x's account can edit and assign permission sets in a target account."""
        acct = x.principal.account_id
        if self.org.is_management(target) and not self.org.is_management(acct):
            return Access.NO
        return self.org.administers(acct, IDENTITY_CENTER, target)

    def _identity_center_edges(self, x: _Actor) -> list[_Edge]:
        """Sign-in access through IAM Identity Center.

        MAYBE at best: the attacker needs a directory user to sign in as, and we cannot see
        whether the directory is managed in AWS or elsewhere.
        """
        x_lbl = self._label(x.principal)
        edges: list[_Edge] = []
        if self._could(x, "sso:CreateAccountAssignment"):
            for target, syn in self.syn_by_acct.items():
                reach = self._identity_center_reach(x, target)
                if reach == Access.NO or syn is x.principal:
                    continue
                acc = min(
                    Access.MAYBE,
                    reach,
                    *(
                        self._can(x, "sso:CreateAccountAssignment", arn, any_resource=True)
                        for arn in (
                            f"arn:aws:sso:::account/{target}",
                            _PERMISSION_SETS,
                            "arn:aws:sso:::instance/*",
                        )
                    ),
                )
                if acc > Access.NO:
                    step = f"{x_lbl} assigns {syn.name} via IAM Identity Center"
                    edges.append(_edge(syn.arn, acc, step))

        sign_in = max(self._can(x, a, "*", any_resource=True) for a in _DIRECTORY_ACTIONS)
        if sign_in > Access.NO:
            for role in self.sso_roles:
                # A delegated administrator can also change groups that open the management account.
                reach = self.org.administers(
                    x.principal.account_id, IDENTITY_CENTER, role.account_id
                )
                if reach > Access.NO and not x.gains_nothing_from(role):
                    step = f"{x_lbl} signs in as {self._label(role)} via IAM Identity Center"
                    edges.append(_edge(role.arn, Access.MAYBE, step))
        return edges

    def _permission_set_targets(
        self, x: _Actor
    ) -> tuple[list[_Target], list[_Target], list[_Target]]:
        """Changes to Identity Center roles made by editing the permission set behind them."""
        elevated: list[_Target] = []
        denies: list[_Target] = []
        boundaries: list[_Target] = []
        # Not any_resource: we do not know which permission set belongs to which role.
        provision = self._can(x, "sso:ProvisionPermissionSet", _PERMISSION_SETS)
        if provision == Access.NO:
            return elevated, denies, boundaries

        x_lbl = self._label(x.principal)
        for role in self.sso_roles:
            cap = min(provision, self._identity_center_reach(x, role.account_id))
            if cap == Access.NO:
                continue
            is_self = role.arn == x.principal.arn
            lbl = self._target_label(x, role)

            acc, act = self._best(x, _SET_GRANT_ACTIONS, _PERMISSION_SETS, cap=cap)
            if acc > Access.NO and not (is_self and x.elevated):
                elevated.append((role.arn, acc, f"{x_lbl} elevates {lbl} via {act}"))

            deny_pols = self._deny_pols_by_arn[role.arn]
            if deny_pols and not (is_self and x.denies_removed):
                acc = min(
                    self._best(
                        x,
                        _SET_INLINE_ACTIONS if pol.arn is None else _SET_DETACH_ACTIONS,
                        _PERMISSION_SETS,
                        cap=cap,
                    )[0]
                    for pol in deny_pols
                )
                if acc > Access.NO:
                    step = f"{x_lbl} removes denies on {lbl} via IAM Identity Center"
                    denies.append((role.arn, acc, step))

            if role.boundary is not None and not (is_self and x.boundary_removed):
                acc, act = self._best(x, _SET_BOUNDARY_ACTIONS, _PERMISSION_SETS, cap=cap)
                if acc > Access.NO:
                    step = f"{x_lbl} removes permissions boundary on {lbl} via {act}"
                    boundaries.append((role.arn, acc, step))
        return elevated, denies, boundaries

    def _target_label(self, x: _Actor, y: Principal) -> str:
        return "self" if y.arn == x.principal.arn else self._label(y)

    def outgoing(
        self,
        arn: str,
        elev: bool,
        denies_rem: bool,
        bnd_rem: bool,
        ignore_scps: bool,
    ) -> tuple[list[_Edge], list[_Target], list[_Target], list[_Target]]:
        key = (arn, elev, denies_rem, bnd_rem, ignore_scps)
        if key not in self._outgoing_cache:
            self._outgoing_cache[key] = self._build_node_edges(
                self.by_arn[arn], elev, denies_rem, bnd_rem, ignore_scps
            )
        return self._outgoing_cache[key]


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
        lifted = ignore_scps_accounts
        lift_steps: dict[str, tuple[str, ...]] = {}

        def _with_lifts(node_p: Principal, node_steps: tuple[str, ...]) -> tuple[str, ...]:
            """Prefix the lifts of every account this path touches, and no others."""
            if not lift_steps:
                return node_steps
            touched = " ".join(node_steps)
            needed: tuple[str, ...] = ()
            for acct_id, acct_steps in lift_steps.items():
                if acct_id in (start.account_id, node_p.account_id) or acct_id in touched:
                    needed = _merge_lift_steps(needed, acct_steps)
            return _merge_lift_steps(needed, node_steps)

        # Lifting an SCP never reduces reach, so one growing set of lifted accounts is enough:
        # first everything that can surely be lifted, then everything that might be.
        # Trying combinations instead would double the work with each member account.
        settled: _Settled = {}
        for level in (Access.YES, Access.MAYBE):
            fresh = level == Access.YES
            while True:
                if fresh:
                    settled = _run_dijkstra(graph, start, lifted)
                    for (node_arn, node_e, node_d, node_b), (node_acc, node_steps) in settled.items():
                        node_p = graph.by_arn[node_arn]
                        final_acc = min(level, node_acc)
                        merged_steps = _with_lifts(node_p, node_steps)
                        fkey = (node_arn, node_e, node_d, node_b, node_p.account_id in lifted)
                        prev_fh = fh_map.get(fkey)
                        if prev_fh is None or (int(final_acc), -len(merged_steps)) > (
                            int(prev_fh[0]),
                            -len(prev_fh[1]),
                        ):
                            fh_map[fkey] = (final_acc, merged_steps)

                if member_scps_accts <= lifted:
                    break
                found: dict[str, tuple[str, ...]] = {}
                for (node_arn, node_e, node_d, node_b), (node_acc, node_steps) in settled.items():
                    if node_acc < level:
                        continue
                    node_p = graph.by_arn[node_arn]
                    acct_id = node_p.account_id
                    options: list[tuple[str, set[str], str]] = []
                    members = org_members_by_mgmt.get(acct_id, set()) - lifted
                    if members:
                        for act in ("organizations:DetachPolicy", "organizations:UpdatePolicy"):
                            options.append((act, members, f"org {acct_id}"))
                    if level == Access.MAYBE and acct_id in member_scps_accts - lifted:
                        options.append(("organizations:LeaveOrganization", {acct_id}, acct_id))
                    for act, targets, where in options:
                        if not graph._could_id(node_p, act, node_e):
                            continue
                        perm_acc = evaluator.access(
                            node_p,
                            act,
                            Resource(
                                arn=f"arn:aws:organizations::{acct_id}:*",
                                account_id=acct_id,
                                policy=None,
                                kind="other",
                                any_resource=True,
                            ),
                            elevated=node_e,
                            ignore_scps=acct_id in lifted,
                            denies_removed=node_d,
                            boundary_removed=node_b,
                        )
                        if perm_acc < level:
                            continue
                        step = f"{graph._label(node_p)} lifts SCPs in {where} via {act}"
                        new_steps = _with_lifts(node_p, node_steps) + (step,)
                        for target in sorted(targets):
                            if target not in found or len(new_steps) < len(found[target]):
                                found[target] = new_steps
                if not found:
                    break
                lift_steps.update(found)
                lifted = lifted | frozenset(found)
                fresh = True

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
