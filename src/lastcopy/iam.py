"""Three-valued AWS IAM policy evaluator."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from functools import lru_cache
import re
from typing import Any

from lastcopy.model import Account, Principal, Snapshot


class Access(IntEnum):
    """Three-valued access outcome ordered NO < MAYBE < YES."""

    NO = 0
    MAYBE = 1
    YES = 2


@dataclass(frozen=True)
class Resource:
    """Target AWS resource for policy evaluation."""

    arn: str
    account_id: str
    policy: dict[str, Any] | None
    kind: str  # "s3" | "kms" | "vault" | "dynamodb" | "role" | "other"
    guard_arn: str | None = None
    any_resource: bool = False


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

_ANY_RESOURCE_ACTIONS: frozenset[str] = frozenset(
    {"ec2:runinstances", "lambda:createfunction", "lambda:invokefunction"}
)

_VAR_RE = re.compile(r"\$\{[^}]+\}")
_USERNAME_VAR_RE = re.compile(r"\$\{aws:username\}", re.IGNORECASE)


def _collapse_stars(pattern: str) -> str:
    if "**" not in pattern:
        return pattern
    out: list[str] = []
    prev_star = False
    for ch in pattern:
        if ch == "*":
            if not prev_star:
                out.append(ch)
            prev_star = True
        else:
            out.append(ch)
            prev_star = False
    return "".join(out)


def glob_matches(pattern: str, text: str, *, case_sensitive: bool = True) -> bool:
    """Match an AWS glob pattern (* and ? only; [ is literal) in O(N*M) time."""
    if not case_sensitive:
        pattern = pattern.lower()
        text = text.lower()
    pi = 0
    ti = 0
    star_pi = -1
    star_ti = 0
    plen = len(pattern)
    tlen = len(text)
    while ti < tlen:
        if pi < plen and (pattern[pi] == "?" or pattern[pi] == text[ti]):
            pi += 1
            ti += 1
        elif pi < plen and pattern[pi] == "*":
            star_pi = pi
            star_ti = ti
            pi += 1
        elif star_pi != -1:
            pi = star_pi + 1
            star_ti += 1
            ti = star_ti
        else:
            return False
    while pi < plen and pattern[pi] == "*":
        pi += 1
    return pi == plen


@lru_cache(maxsize=8192)
def globs_overlap(p1: str, p2: str, *, case_sensitive: bool = True) -> bool:
    """Return True iff there exists at least one string matched by both globs."""
    if not case_sensitive:
        p1 = p1.lower()
        p2 = p2.lower()
    p1 = _collapse_stars(p1)
    p2 = _collapse_stars(p2)
    n, m = len(p1), len(p2)
    next_row = [False] * (m + 1)
    next_row[m] = True
    for j in range(m - 1, -1, -1):
        next_row[j] = (p2[j] == "*") and next_row[j + 1]

    for i in range(n - 1, -1, -1):
        cur_row = [False] * (m + 1)
        cur_row[m] = (p1[i] == "*") and next_row[m]
        c1 = p1[i]
        for j in range(m - 1, -1, -1):
            c2 = p2[j]
            if c1 == "*" or c2 == "*":
                cur_row[j] = next_row[j] or cur_row[j + 1]
            elif c1 == "?" or c2 == "?" or c1 == c2:
                cur_row[j] = next_row[j + 1]
        next_row = cur_row
    return next_row[0]


def _match_tokens(pattern: str, tokens: list[str | None]) -> bool:
    """Match a literal-normalized glob against tokens where None is an alien char."""
    pi = 0
    ti = 0
    star_pi = -1
    star_ti = 0
    plen = len(pattern)
    tlen = len(tokens)
    while ti < tlen:
        tok = tokens[ti]
        if pi < plen and (pattern[pi] == "?" or (tok is not None and pattern[pi] == tok)):
            pi += 1
            ti += 1
        elif pi < plen and pattern[pi] == "*":
            star_pi = pi
            star_ti = ti
            pi += 1
        elif star_pi != -1:
            pi = star_pi + 1
            star_ti += 1
            ti = star_ti
        else:
            return False
    while pi < plen and pattern[pi] == "*":
        pi += 1
    return pi == plen


@lru_cache(maxsize=8192)
def glob_covers(outer: str, inner: str, *, case_sensitive: bool = True) -> bool:
    """Return True iff every string matched by inner is also matched by outer."""
    if not case_sensitive:
        outer = outer.lower()
        inner = inner.lower()
    outer = _collapse_stars(outer)
    inner = _collapse_stars(inner)
    outer_parts = outer.split("*")
    inner_parts = inner.split("*")

    if len(outer_parts) == 1:
        if len(inner_parts) > 1 or len(outer) != len(inner):
            return False
        return all(oc == "?" or (ic != "?" and oc == ic) for oc, ic in zip(outer, inner))

    if len(inner_parts) == 1:
        tokens: list[str | None] = [None if ch == "?" else ch for ch in inner]
        return _match_tokens(outer, tokens)

    # Both outer and inner contain at least one '*'.
    q_tokens: list[str | None] = []
    seg_of: list[int] = []
    for seg_idx, part in enumerate(inner_parts):
        for ch in part:
            q_tokens.append(None if ch == "?" else ch)
            seg_of.append(seg_idx)

    p0 = outer_parts[0]
    trail_q0 = len(p0) - len(p0.rstrip("?"))
    fixed_prefix = p0[: len(p0) - trail_q0]
    if len(fixed_prefix) > len(inner_parts[0]):
        return False
    for oc, ic in zip(fixed_prefix, inner_parts[0]):
        if oc != "?" and (ic == "?" or oc != ic):
            return False
    cursor = len(fixed_prefix) + trail_q0

    pr = outer_parts[-1]
    lead_qr = len(pr) - len(pr.lstrip("?"))
    fixed_suffix = pr[lead_qr:]
    if len(fixed_suffix) > len(inner_parts[-1]):
        return False
    if fixed_suffix:
        for oc, ic in zip(fixed_suffix, inner_parts[-1][-len(fixed_suffix) :]):
            if oc != "?" and (ic == "?" or oc != ic):
                return False
    end_limit = len(q_tokens) - len(fixed_suffix) - lead_qr
    if cursor > end_limit:
        return False

    for pk in outer_parts[1:-1]:
        lead_q = len(pk) - len(pk.lstrip("?"))
        if lead_q == len(pk):
            cursor += len(pk)
            if cursor > end_limit:
                return False
            continue
        trail_q = len(pk) - len(pk.rstrip("?"))
        core = pk[lead_q : len(pk) - trail_q]
        cursor += lead_q
        core_len = len(core)
        if cursor + core_len > end_limit:
            return False

        found = -1
        idx = cursor
        while idx + core_len <= end_limit:
            if seg_of[idx] == seg_of[idx + core_len - 1]:
                matched = True
                for offset, oc in enumerate(core):
                    tok = q_tokens[idx + offset]
                    if oc != "?" and (tok is None or oc != tok):
                        matched = False
                        break
                if matched:
                    found = idx
                    break
            idx += 1
        if found == -1:
            return False
        cursor = found + core_len + trail_q
        if cursor > end_limit:
            return False

    return True


def wildcard_match(pattern: str, value: str, *, case_sensitive: bool) -> bool:
    """Match an AWS policy wildcard pattern against value."""
    return glob_matches(pattern, value, case_sensitive=case_sensitive)


def as_list(val: Any) -> list[Any]:
    """Normalize a policy field that may be a scalar or a list."""
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def statements_of(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract statement dicts from a policy document (Statement may be dict or list)."""
    raw = doc.get("Statement")
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return [s for s in raw if isinstance(s, dict)]
    return []


def _action_matches(stmt: dict[str, Any], action: str) -> bool:
    if "Action" in stmt:
        patterns = [p for p in as_list(stmt["Action"]) if isinstance(p, str)]
        return any(glob_matches(p, action, case_sensitive=False) for p in patterns)
    if "NotAction" in stmt:
        patterns = [p for p in as_list(stmt["NotAction"]) if isinstance(p, str)]
        return not any(glob_matches(p, action, case_sensitive=False) for p in patterns)
    return False


def _expand_resource_pattern(pattern: str, principal: Principal) -> tuple[str, bool]:
    """Substitute ${aws:username} for users; replace other variables with * (uncertain)."""
    pat = pattern
    if principal.type == "user":
        pat = _USERNAME_VAR_RE.sub(principal.name, pat)
    if _VAR_RE.search(pat):
        return _VAR_RE.sub("*", pat), True
    return pat, False


def _resource_matches(
    stmt: dict[str, Any],
    resource_arn: str,
    principal: Principal,
    *,
    is_resource_policy: bool,
    any_resource: bool,
) -> tuple[bool, bool]:
    """Return (matched, uncertain_coverage_or_variable)."""
    effect = stmt.get("Effect")

    if "Resource" in stmt:
        patterns = [p for p in as_list(stmt["Resource"]) if isinstance(p, str)]
        uncertain_hit = False
        for raw in patterns:
            pat, has_var = _expand_resource_pattern(raw, principal)
            if not globs_overlap(pat, resource_arn, case_sensitive=True):
                continue
            if any_resource:
                if effect == "Allow":
                    if not has_var:
                        return True, False
                    uncertain_hit = True
                else:
                    # A partial or variable-based Deny does not help on any-resource checks.
                    if not has_var and glob_covers(pat, resource_arn, case_sensitive=True):
                        return True, False
            else:
                if not has_var and glob_covers(pat, resource_arn, case_sensitive=True):
                    return True, False
                uncertain_hit = True
        return (True, True) if uncertain_hit else (False, False)

    if "NotResource" in stmt:
        patterns = [p for p in as_list(stmt["NotResource"]) if isinstance(p, str)]
        any_overlap = False
        any_var_overlap = False
        for raw in patterns:
            pat, has_var = _expand_resource_pattern(raw, principal)
            if not has_var and glob_covers(pat, resource_arn, case_sensitive=True):
                return False, False
            if globs_overlap(pat, resource_arn, case_sensitive=True):
                any_overlap = True
                if has_var:
                    any_var_overlap = True
        if not any_overlap:
            return True, False
        if any_resource:
            if effect == "Allow":
                return True, any_var_overlap
            return False, False
        return True, True

    # Trust policies in AWS normally omit Resource.
    if is_resource_policy:
        return True, False
    return False, False


def _principal_matches(stmt: dict[str, Any], principal: Principal) -> tuple[bool, bool]:
    """Return (direct_match, root_delegation_match) for a resource-policy statement."""
    if "Principal" in stmt:
        p = stmt["Principal"]
        if p == "*":
            return True, False
        if isinstance(p, dict):
            aws_vals = [v for v in as_list(p.get("AWS")) if isinstance(v, str)]
            direct = ("*" in aws_vals) or (principal.arn in aws_vals)
            root_arn = f"arn:aws:iam::{principal.account_id}:root"
            delegated = (not direct) and ((root_arn in aws_vals) or (principal.account_id in aws_vals))
            return direct, delegated
        return False, False

    if "NotPrincipal" in stmt:
        np = stmt["NotPrincipal"]
        if np == "*":
            return False, False
        if isinstance(np, dict):
            aws_vals = [v for v in as_list(np.get("AWS")) if isinstance(v, str)]
            if "*" in aws_vals or principal.arn in aws_vals:
                return False, False
            return True, False
        return False, False

    return False, False


@dataclass
class _Flags:
    uncond_deny: bool = False
    cond_deny: bool = False
    uncond_allow: bool = False
    cond_allow: bool = False

    def record(self, effect: str, conditional: bool) -> None:
        if effect == "Deny":
            if conditional:
                self.cond_deny = True
            else:
                self.uncond_deny = True
        elif effect == "Allow":
            if conditional:
                self.cond_allow = True
            else:
                self.uncond_allow = True

    @property
    def allow_level(self) -> Access:
        if self.uncond_allow:
            return Access.YES
        if self.cond_allow:
            return Access.MAYBE
        return Access.NO


def _eval_identity_docs(
    docs: list[dict[str, Any]],
    action: str,
    resource_arn: str,
    principal: Principal,
    *,
    any_resource: bool,
) -> _Flags:
    flags = _Flags()
    for doc in docs:
        for stmt in statements_of(doc):
            effect = stmt.get("Effect")
            if effect not in ("Allow", "Deny"):
                continue
            if not _action_matches(stmt, action):
                continue
            matched, uncertain = _resource_matches(
                stmt,
                resource_arn,
                principal,
                is_resource_policy=False,
                any_resource=any_resource,
            )
            if not matched:
                continue
            conditional = bool(stmt.get("Condition")) or uncertain
            flags.record(effect, conditional)
    return flags


def _eval_resource_doc(
    doc: dict[str, Any],
    action: str,
    resource_arn: str,
    principal: Principal,
    *,
    any_resource: bool,
) -> tuple[_Flags, _Flags]:
    """Return (direct_flags, delegated_flags) for a resource policy."""
    direct_flags = _Flags()
    delegated_flags = _Flags()
    for stmt in statements_of(doc):
        effect = stmt.get("Effect")
        if effect not in ("Allow", "Deny"):
            continue
        direct, delegated = _principal_matches(stmt, principal)
        if not direct and not delegated:
            continue
        if not _action_matches(stmt, action):
            continue
        matched, uncertain = _resource_matches(
            stmt,
            resource_arn,
            principal,
            is_resource_policy=True,
            any_resource=any_resource,
        )
        if not matched:
            continue
        conditional = bool(stmt.get("Condition")) or uncertain
        if direct:
            direct_flags.record(effect, conditional)
        elif delegated:
            delegated_flags.record(effect, conditional)
    return direct_flags, delegated_flags


class Evaluator:
    """Evaluates three-valued IAM access for principals over a snapshot."""

    def __init__(self, snapshot: Snapshot) -> None:
        self.snapshot = snapshot
        self._accounts: dict[str, Account] = {a.account_id: a for a in snapshot.accounts}
        self._cache: dict[tuple[Any, ...], tuple[Principal, dict[str, Any] | None, Access]] = {}

    def _raw_access(
        self, principal: Principal, action: str, resource: Resource, elevated: bool
    ) -> Access:
        acct = self._accounts.get(principal.account_id)
        any_res = resource.any_resource or (action.lower() in _ANY_RESOURCE_ACTIONS)

        id_flags = _eval_identity_docs(
            [p.document for p in principal.policies],
            action,
            resource.arn,
            principal,
            any_resource=any_res,
        )
        if elevated:
            id_flags.uncond_allow = True

        boundary_flags = (
            _eval_identity_docs(
                [principal.boundary],
                action,
                resource.arn,
                principal,
                any_resource=any_res,
            )
            if principal.boundary is not None
            else _Flags(uncond_allow=True)
        )

        scp_uncond_deny = False
        scp_cond_deny = False
        scp_allow = Access.YES
        if acct is not None and acct.org_member is True and acct.scps is not None:
            for level in acct.scps:
                lvl_flags = _eval_identity_docs(
                    level,
                    action,
                    resource.arn,
                    principal,
                    any_resource=any_res,
                )
                scp_uncond_deny |= lvl_flags.uncond_deny
                scp_cond_deny |= lvl_flags.cond_deny
                scp_allow = min(scp_allow, lvl_flags.allow_level)

        if resource.policy is not None:
            res_direct, res_deleg = _eval_resource_doc(
                resource.policy,
                action,
                resource.arn,
                principal,
                any_resource=any_res,
            )
        else:
            res_direct, res_deleg = _Flags(), _Flags()

        if (
            id_flags.uncond_deny
            or boundary_flags.uncond_deny
            or scp_uncond_deny
            or res_direct.uncond_deny
            or res_deleg.uncond_deny
        ):
            return Access.NO

        any_cond_deny = (
            id_flags.cond_deny
            or boundary_flags.cond_deny
            or scp_cond_deny
            or res_direct.cond_deny
            or res_deleg.cond_deny
        )

        id_side = min(id_flags.allow_level, boundary_flags.allow_level, scp_allow)

        if principal.account_id == resource.account_id:
            if resource.kind == "kms":
                if resource.policy is None:
                    # Unreadable KMS key policies are assumed to delegate to account root.
                    allow = id_side
                else:
                    direct_grant = min(res_direct.allow_level, scp_allow)
                    deleg_grant = min(id_side, res_deleg.allow_level)
                    allow = max(direct_grant, deleg_grant)
            elif resource.kind == "role" and action.lower() == "sts:assumerole":
                if resource.policy is None:
                    return Access.NO
                direct_grant = min(res_direct.allow_level, scp_allow)
                deleg_grant = min(id_side, res_deleg.allow_level)
                allow = max(direct_grant, deleg_grant)
            else:
                direct_grant = min(res_direct.allow_level, scp_allow)
                allow = max(direct_grant, id_side)
        else:
            if resource.policy is None:
                return Access.NO
            res_side = max(res_direct.allow_level, res_deleg.allow_level)
            allow = min(id_side, res_side)

        if any_cond_deny and allow == Access.YES:
            return Access.MAYBE
        return allow

    def access(
        self,
        principal: Principal,
        action: str,
        resource: Resource,
        elevated: bool = False,
    ) -> Access:
        """Compute Access for principal performing action on resource, including guard-editing."""
        key = (
            id(principal),
            action.lower(),
            resource.arn,
            resource.account_id,
            resource.kind,
            resource.guard_arn,
            resource.any_resource,
            id(resource.policy),
            elevated,
        )
        cached = self._cache.get(key)
        if cached is not None:
            return cached[2]

        result = self._raw_access(principal, action, resource, elevated)

        if result < Access.YES and resource.kind in _GUARD_ACTIONS:
            put_action, del_action = _GUARD_ACTIONS[resource.kind]
            guard_res = Resource(
                arn=resource.guard_arn or resource.arn,
                account_id=resource.account_id,
                policy=resource.policy,
                kind=resource.kind,
            )

            x_del = Access.NO
            if del_action is not None and resource.policy is not None:
                x_del = self._raw_access(principal, del_action, guard_res, elevated)
                if x_del > Access.NO:
                    no_pol_res = Resource(
                        arn=resource.arn,
                        account_id=resource.account_id,
                        policy=None,
                        kind=resource.kind,
                        guard_arn=resource.guard_arn,
                        any_resource=resource.any_resource,
                    )
                    after_del = self._raw_access(principal, action, no_pol_res, elevated)
                    result = max(result, min(x_del, after_del))

            x_put = self._raw_access(principal, put_action, guard_res, elevated)
            if x_del > Access.NO and resource.policy is not None and x_put < x_del:
                no_pol_guard = Resource(
                    arn=guard_res.arn,
                    account_id=guard_res.account_id,
                    policy=None,
                    kind=guard_res.kind,
                )
                x_put = max(
                    x_put,
                    min(x_del, self._raw_access(principal, put_action, no_pol_guard, elevated)),
                )

            if x_put > Access.NO:
                allow_all_policy: dict[str, Any] = {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": principal.arn},
                            "Action": _GUARD_ALLOW_ACTIONS[resource.kind],
                            "Resource": "*",
                        }
                    ],
                }
                allow_res = Resource(
                    arn=resource.arn,
                    account_id=resource.account_id,
                    policy=allow_all_policy,
                    kind=resource.kind,
                    guard_arn=resource.guard_arn,
                    any_resource=resource.any_resource,
                )
                after_put = self._raw_access(principal, action, allow_res, elevated)
                result = max(result, min(x_put, after_put))

        self._cache[key] = (principal, resource.policy, result)
        return result
