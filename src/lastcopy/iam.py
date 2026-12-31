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


_ANY_RESOURCE_ACTIONS: frozenset[str] = frozenset(
    {"ec2:runinstances", "lambda:createfunction", "lambda:invokefunction"}
)

_SAME_ACCOUNT_ONLY_KMS: frozenset[str] = frozenset(
    {"kms:schedulekeydeletion", "kms:deleteimportedkeymaterial", "kms:putkeypolicy"}
)

_VAR_RE = re.compile(r"\$\{[^{}]+\}")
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


def _parse_float(val: Any) -> float | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        try:
            return float(val)
        except ValueError:
            return None
    return None


def _is_bool_val(val: Any, expected: bool) -> bool:
    if val is expected:
        return True
    if isinstance(val, str):
        return val.lower() == ("true" if expected else "false")
    return False


def _is_trivial_condition(condition: Any, effect: str) -> bool:
    """Return True if condition only checks TLS/SecureTransport in a caller-satisfiable way."""
    if not isinstance(condition, dict) or not condition:
        return False
    for op, kmap in condition.items():
        if not isinstance(op, str) or not isinstance(kmap, dict) or not kmap:
            return False
        op_l = op.lower()
        for key, raw_val in kmap.items():
            if not isinstance(key, str):
                return False
            key_l = key.lower()
            vals = as_list(raw_val)
            if not vals:
                return False
            if effect == "Deny":
                if key_l == "aws:securetransport":
                    if op_l in (
                        "bool",
                        "boolifexists",
                        "stringequals",
                        "stringequalsifexists",
                        "stringequalsignorecase",
                        "stringequalsignorecaseifexists",
                    ):
                        if not all(_is_bool_val(v, False) for v in vals):
                            return False
                    elif op_l in (
                        "stringnotequals",
                        "stringnotequalsifexists",
                        "stringnotequalsignorecase",
                        "stringnotequalsignorecaseifexists",
                    ):
                        if not all(_is_bool_val(v, True) for v in vals):
                            return False
                    else:
                        return False
                elif key_l == "s3:tlsversion":
                    if op_l in ("numericlessthan", "numericlessthanifexists"):
                        for v in vals:
                            num = _parse_float(v)
                            if num is None or num > 1.3:
                                return False
                    elif op_l in ("numericlessthanequals", "numericlessthanequalsifexists"):
                        for v in vals:
                            num = _parse_float(v)
                            if num is None or num >= 1.3:
                                return False
                    else:
                        return False
                else:
                    return False
            else:  # Allow
                if key_l == "aws:securetransport":
                    if op_l in (
                        "bool",
                        "boolifexists",
                        "stringequals",
                        "stringequalsifexists",
                        "stringequalsignorecase",
                        "stringequalsignorecaseifexists",
                    ):
                        if not all(_is_bool_val(v, True) for v in vals):
                            return False
                    else:
                        return False
                elif key_l == "s3:tlsversion":
                    if op_l in (
                        "numericgreaterthanequals",
                        "numericgreaterthanequalsifexists",
                    ):
                        for v in vals:
                            num = _parse_float(v)
                            if num is None or num > 1.3:
                                return False
                    elif op_l in ("numericgreaterthan", "numericgreaterthanifexists"):
                        for v in vals:
                            num = _parse_float(v)
                            if num is None or num >= 1.3:
                                return False
                    else:
                        return False
                else:
                    return False
    return True


@dataclass(frozen=True)
class _CompiledStmt:
    effect: str
    conditional: bool
    has_not_action: bool
    action_patterns: tuple[str, ...]
    exact_actions: frozenset[str]
    resource_mode: str  # "resource" | "not_resource" | "none"
    resource_patterns: tuple[str, ...]
    principal_mode: str  # "principal" | "not_principal" | "none"
    principal_raw: Any

    def matches_action(self, action_lower: str) -> bool:
        if self.has_not_action:
            if action_lower in self.exact_actions:
                return False
            return not any(glob_matches(p, action_lower, case_sensitive=True) for p in self.action_patterns)
        if action_lower in self.exact_actions:
            return True
        return any(glob_matches(p, action_lower, case_sensitive=True) for p in self.action_patterns)


@dataclass(frozen=True)
class _CompiledDoc:
    by_service: dict[str, tuple[_CompiledStmt, ...]]
    wildcard_stmts: tuple[_CompiledStmt, ...]

    def candidates(self, service_lower: str) -> tuple[_CompiledStmt, ...]:
        svc_stmts = self.by_service.get(service_lower)
        if not svc_stmts:
            return self.wildcard_stmts
        if not self.wildcard_stmts:
            return svc_stmts
        return svc_stmts + self.wildcard_stmts


def policy_has_nontrivial_deny(doc: dict[str, Any]) -> bool:
    """Return True if doc has any Deny statement without a trivially avoidable condition."""
    for stmt in statements_of(doc):
        if stmt.get("Effect") != "Deny":
            continue
        raw_cond = stmt.get("Condition")
        if raw_cond and _is_trivial_condition(raw_cond, "Deny"):
            continue
        return True
    return False


def _compile_doc(doc: dict[str, Any]) -> _CompiledDoc:
    by_service_lists: dict[str, list[_CompiledStmt]] = {}
    wildcard_list: list[_CompiledStmt] = []

    for stmt in statements_of(doc):
        effect = stmt.get("Effect")
        if effect not in ("Allow", "Deny"):
            continue

        raw_cond = stmt.get("Condition")
        if raw_cond:
            if _is_trivial_condition(raw_cond, effect):
                if effect == "Deny":
                    # Trivially avoidable Deny is no obstacle at all.
                    continue
                conditional = False
            else:
                conditional = True
        else:
            conditional = False

        if "Action" in stmt:
            has_not_action = False
            raw_pats = [p.lower() for p in as_list(stmt["Action"]) if isinstance(p, str)]
        elif "NotAction" in stmt:
            has_not_action = True
            raw_pats = [p.lower() for p in as_list(stmt["NotAction"]) if isinstance(p, str)]
        else:
            continue

        exact_actions = frozenset(p for p in raw_pats if "*" not in p and "?" not in p)
        wildcard_pats = tuple(p for p in raw_pats if "*" in p or "?" in p)

        if "Resource" in stmt:
            resource_mode = "resource"
            resource_patterns = tuple(p for p in as_list(stmt["Resource"]) if isinstance(p, str))
        elif "NotResource" in stmt:
            resource_mode = "not_resource"
            resource_patterns = tuple(p for p in as_list(stmt["NotResource"]) if isinstance(p, str))
        else:
            resource_mode = "none"
            resource_patterns = ()

        if "Principal" in stmt:
            principal_mode = "principal"
            principal_raw = stmt["Principal"]
        elif "NotPrincipal" in stmt:
            principal_mode = "not_principal"
            principal_raw = stmt["NotPrincipal"]
        else:
            principal_mode = "none"
            principal_raw = None

        cstmt = _CompiledStmt(
            effect=effect,
            conditional=conditional,
            has_not_action=has_not_action,
            action_patterns=wildcard_pats if not has_not_action else tuple(raw_pats),
            exact_actions=exact_actions,
            resource_mode=resource_mode,
            resource_patterns=resource_patterns,
            principal_mode=principal_mode,
            principal_raw=principal_raw,
        )

        if has_not_action:
            wildcard_list.append(cstmt)
            continue

        services: set[str] = set()
        is_wild = False
        for pat in raw_pats:
            if ":" in pat:
                prefix = pat.split(":", 1)[0]
                if "*" in prefix or "?" in prefix:
                    is_wild = True
                    break
                services.add(prefix)
            else:
                is_wild = True
                break
        if is_wild or not raw_pats:
            wildcard_list.append(cstmt)
        else:
            for svc in services:
                by_service_lists.setdefault(svc, []).append(cstmt)

    return _CompiledDoc(
        by_service={k: tuple(v) for k, v in by_service_lists.items()},
        wildcard_stmts=tuple(wildcard_list),
    )


def _expand_resource_pattern(pattern: str, principal: Principal) -> tuple[str, bool]:
    """Substitute ${aws:username} for users; replace other variables with * (uncertain)."""
    pat = pattern
    if principal.type == "user":
        pat = _USERNAME_VAR_RE.sub(lambda _m: principal.name, pat)
    if _VAR_RE.search(pat):
        return _VAR_RE.sub("*", pat), True
    return pat, False


def _resource_matches(
    cstmt: _CompiledStmt,
    resource_arn: str,
    principal: Principal,
    *,
    is_resource_policy: bool,
    any_resource: bool,
) -> tuple[bool, bool]:
    """Return (matched, uncertain_coverage_or_variable)."""
    effect = cstmt.effect

    if cstmt.resource_mode == "resource":
        uncertain_hit = False
        for raw in cstmt.resource_patterns:
            pat, has_var = _expand_resource_pattern(raw, principal)
            if not globs_overlap(pat, resource_arn, case_sensitive=True):
                continue
            if any_resource:
                if effect == "Allow":
                    if not has_var:
                        return True, False
                    uncertain_hit = True
                else:
                    if not has_var and glob_covers(pat, resource_arn, case_sensitive=True):
                        return True, False
            else:
                if not has_var and glob_covers(pat, resource_arn, case_sensitive=True):
                    return True, False
                uncertain_hit = True
        return (True, True) if uncertain_hit else (False, False)

    if cstmt.resource_mode == "not_resource":
        any_overlap = False
        any_var_overlap = False
        for raw in cstmt.resource_patterns:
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

    if is_resource_policy:
        return True, False
    return False, False


def _assumed_role_match(val: str, principal: Principal) -> bool:
    if principal.type != "role" or not val.startswith("arn:aws:sts::"):
        return False
    parts = val.split(":", 5)
    if len(parts) < 6 or parts[4] != principal.account_id:
        return False
    res = parts[5]
    if not res.startswith("assumed-role/"):
        return False
    sub = res.split("/")
    return len(sub) >= 3 and sub[1] == principal.name


def _principal_matches(cstmt: _CompiledStmt, principal: Principal) -> str | None:
    """How a resource-policy statement names the principal, strongest match first.

    "direct": a user ARN, a role session or everyone. An Allow is not limited by a boundary.
    "role": the role's own ARN. An Allow is limited by the role's permissions boundary.
    "root": the principal's account. An Allow only delegates to IAM.
    """
    if cstmt.principal_mode == "principal":
        p = cstmt.principal_raw
        if p == "*":
            return "direct"
        if isinstance(p, dict):
            aws_vals = [v for v in as_list(p.get("AWS")) if isinstance(v, str)]
            if any(v == "*" or _assumed_role_match(v, principal) for v in aws_vals):
                return "direct"
            if principal.arn in aws_vals:
                return "role" if principal.type == "role" else "direct"
            root_arn = f"arn:aws:iam::{principal.account_id}:root"
            if root_arn in aws_vals or principal.account_id in aws_vals:
                return "root"
        return None

    if cstmt.principal_mode == "not_principal":
        np = cstmt.principal_raw
        if np == "*":
            return None
        if isinstance(np, dict):
            aws_vals = [v for v in as_list(np.get("AWS")) if isinstance(v, str)]
            if any(
                v == "*" or v == principal.arn or _assumed_role_match(v, principal)
                for v in aws_vals
            ):
                return None
            return "direct"
        return None

    return None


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


class Evaluator:
    """Evaluates three-valued IAM access for principals over a snapshot."""

    def __init__(self, snapshot: Snapshot) -> None:
        self.snapshot = snapshot
        self._accounts: dict[str, Account] = {a.account_id: a for a in snapshot.accounts}
        self._doc_cache: dict[int, tuple[dict[str, Any], _CompiledDoc]] = {}
        self._cache: dict[tuple[Any, ...], tuple[Principal, dict[str, Any] | None, Access]] = {}

    def _compile(self, doc: dict[str, Any]) -> _CompiledDoc:
        did = id(doc)
        entry = self._doc_cache.get(did)
        if entry is not None and entry[0] is doc:
            return entry[1]
        compiled = _compile_doc(doc)
        self._doc_cache[did] = (doc, compiled)
        return compiled

    def _eval_identity_docs(
        self,
        docs: list[dict[str, Any]],
        action_lower: str,
        service_lower: str,
        resource_arn: str,
        principal: Principal,
        *,
        any_resource: bool,
    ) -> _Flags:
        flags = _Flags()
        for doc in docs:
            for cstmt in self._compile(doc).candidates(service_lower):
                if not cstmt.matches_action(action_lower):
                    continue
                matched, uncertain = _resource_matches(
                    cstmt,
                    resource_arn,
                    principal,
                    is_resource_policy=False,
                    any_resource=any_resource,
                )
                if not matched:
                    continue
                flags.record(cstmt.effect, cstmt.conditional or uncertain)
        return flags

    def _eval_resource_doc(
        self,
        doc: dict[str, Any],
        action_lower: str,
        service_lower: str,
        resource_arn: str,
        principal: Principal,
        *,
        any_resource: bool,
    ) -> tuple[_Flags, _Flags, _Flags]:
        """Return flags for grants to (the principal, its role ARN, its account root)."""
        flags = {"direct": _Flags(), "role": _Flags(), "root": _Flags()}
        for cstmt in self._compile(doc).candidates(service_lower):
            match = _principal_matches(cstmt, principal)
            if match is None:
                continue
            if not cstmt.matches_action(action_lower):
                continue
            matched, uncertain = _resource_matches(
                cstmt,
                resource_arn,
                principal,
                is_resource_policy=True,
                any_resource=any_resource,
            )
            if not matched:
                continue
            flags[match].record(cstmt.effect, cstmt.conditional or uncertain)
        return flags["direct"], flags["role"], flags["root"]

    def _raw_access(
        self,
        principal: Principal,
        action: str,
        resource: Resource,
        elevated: bool,
        ignore_scps: bool,
        denies_removed: bool = False,
        boundary_removed: bool = False,
    ) -> Access:
        action_lower = action.lower()
        if principal.account_id != resource.account_id and (
            action_lower in _SAME_ACCOUNT_ONLY_KMS or resource.kind == "vault"
        ):
            return Access.NO

        service_lower = action_lower.split(":", 1)[0] if ":" in action_lower else ""
        acct = self._accounts.get(principal.account_id)
        any_res = resource.any_resource or (action_lower in _ANY_RESOURCE_ACTIONS)

        id_flags = self._eval_identity_docs(
            [p.document for p in principal.policies],
            action_lower,
            service_lower,
            resource.arn,
            principal,
            any_resource=any_res,
        )
        if elevated:
            id_flags.uncond_allow = True
        if denies_removed:
            id_flags.uncond_deny = False
            id_flags.cond_deny = False

        boundary_flags = (
            self._eval_identity_docs(
                [principal.boundary],
                action_lower,
                service_lower,
                resource.arn,
                principal,
                any_resource=any_res,
            )
            if (principal.boundary is not None and not boundary_removed)
            else _Flags(uncond_allow=True)
        )

        scp_uncond_deny = False
        scp_cond_deny = False
        scp_allow = Access.YES
        if not ignore_scps and acct is not None and acct.org_member is True and acct.scps is not None:
            for level in acct.scps:
                lvl_flags = self._eval_identity_docs(
                    level,
                    action_lower,
                    service_lower,
                    resource.arn,
                    principal,
                    any_resource=any_res,
                )
                scp_uncond_deny |= lvl_flags.uncond_deny
                scp_cond_deny |= lvl_flags.cond_deny
                scp_allow = min(scp_allow, lvl_flags.allow_level)

        if resource.policy is not None:
            res_direct, res_role, res_deleg = self._eval_resource_doc(
                resource.policy,
                action_lower,
                service_lower,
                resource.arn,
                principal,
                any_resource=any_res,
            )
        else:
            res_direct, res_role, res_deleg = _Flags(), _Flags(), _Flags()

        if (
            id_flags.uncond_deny
            or boundary_flags.uncond_deny
            or scp_uncond_deny
            or res_direct.uncond_deny
            or res_role.uncond_deny
            or res_deleg.uncond_deny
        ):
            return Access.NO

        any_cond_deny = (
            id_flags.cond_deny
            or boundary_flags.cond_deny
            or scp_cond_deny
            or res_direct.cond_deny
            or res_role.cond_deny
            or res_deleg.cond_deny
        )

        id_side = min(id_flags.allow_level, boundary_flags.allow_level, scp_allow)
        # A grant to a role's ARN stays inside its boundary; any other direct grant does not.
        direct_grant = min(
            max(res_direct.allow_level, min(res_role.allow_level, boundary_flags.allow_level)),
            scp_allow,
        )

        if principal.account_id == resource.account_id:
            if resource.kind == "kms":
                if resource.policy is None:
                    # Unknown KMS key policy: could allow directly within SCP limits.
                    allow = max(id_side, min(Access.MAYBE, scp_allow))
                else:
                    deleg_grant = min(id_side, res_deleg.allow_level)
                    allow = max(direct_grant, deleg_grant)
            elif resource.kind == "role" and action_lower == "sts:assumerole":
                if resource.policy is None:
                    return Access.NO
                deleg_grant = min(id_side, res_deleg.allow_level)
                allow = max(direct_grant, deleg_grant)
            else:
                allow = max(direct_grant, id_side)
        else:
            if resource.policy is None:
                return Access.NO
            res_side = max(res_direct.allow_level, res_role.allow_level, res_deleg.allow_level)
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
        ignore_scps: bool = False,
        denies_removed: bool = False,
        boundary_removed: bool = False,
    ) -> Access:
        """Compute Access for principal performing action on resource."""
        key = (
            id(principal),
            action.lower(),
            resource.arn,
            resource.account_id,
            resource.kind,
            resource.any_resource,
            id(resource.policy),
            elevated,
            ignore_scps,
            denies_removed,
            boundary_removed,
        )
        cached = self._cache.get(key)
        if cached is not None:
            return cached[2]

        result = self._raw_access(
            principal,
            action,
            resource,
            elevated,
            ignore_scps,
            denies_removed,
            boundary_removed,
        )
        self._cache[key] = (principal, resource.policy, result)
        return result
