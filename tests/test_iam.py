"""Tests for three-valued IAM policy evaluation."""

from __future__ import annotations

import time

from lastcopy.iam import Access, Evaluator, Resource, glob_covers, glob_matches, globs_overlap
from lastcopy.model import parse_snapshot
from tests.builders import (
    ACCT1,
    ACCT2,
    account_dict,
    inline_policy,
    policy_doc,
    role_dict,
    s3_dict,
    snapshot_dict,
    stmt,
    trust_account,
    trust_principal,
    trust_service,
    user_dict,
)


def _eval_single(
    *,
    policies=None,
    boundary=None,
    scps=None,
    org_member=None,
    res_policy=None,
    res_kind="s3",
    res_arn="arn:aws:s3:::bkt/obj",
    res_guard_arn="arn:aws:s3:::bkt",
    res_acct=ACCT1,
    action="s3:DeleteObject",
    user_name="alice",
    elevated=False,
    ignore_scps=False,
) -> Access:
    accts = [
        account_dict(
            ACCT1,
            org_member=org_member,
            scps=scps,
            principals=[user_dict(user_name, ACCT1, policies=policies, boundary=boundary)],
            stores=[s3_dict("bkt")] if res_acct == ACCT1 else [],
        )
    ]
    if res_acct != ACCT1:
        accts.append(account_dict(res_acct, "other"))
    snap = parse_snapshot(snapshot_dict(*accts))
    ev = Evaluator(snap)
    principal = snap.accounts[0].principals[0]
    res = Resource(
        arn=res_arn,
        account_id=res_acct,
        policy=res_policy,
        kind=res_kind,
        guard_arn=res_guard_arn,
    )
    return ev.access(principal, action, res, elevated=elevated, ignore_scps=ignore_scps)


def test_wildcard_case_and_literal_bracket() -> None:
    pol = inline_policy(
        "p",
        stmt("Allow", "S3:Delete?bject*", "arn:aws:s3:::bkt/[test]/*"),
    )
    assert (
        _eval_single(
            policies=[pol],
            action="s3:deleteobject",
            res_arn="arn:aws:s3:::bkt/[test]/file.txt",
        )
        == Access.YES
    )
    # Resource matching is case-sensitive.
    assert (
        _eval_single(
            policies=[pol],
            action="s3:deleteobject",
            res_arn="arn:aws:s3:::bkt/[TEST]/file.txt",
        )
        == Access.NO
    )
    # '[' is literal, not a character class matching 't'.
    assert (
        _eval_single(
            policies=[pol],
            action="s3:deleteobject",
            res_arn="arn:aws:s3:::bkt/t/file.txt",
        )
        == Access.NO
    )


def test_not_action_and_not_resource_and_string_vs_list() -> None:
    # Single-object Statement (not list) and scalar string Action/Resource.
    pol_single_stmt = {
        "name": "p",
        "arn": None,
        "document": {
            "Version": "2012-10-17",
            "Statement": {
                "Effect": "Allow",
                "NotAction": "iam:*",
                "NotResource": "arn:aws:s3:::protected/*",
            },
        },
    }
    assert (
        _eval_single(
            policies=[pol_single_stmt],
            action="s3:DeleteObject",
            res_arn="arn:aws:s3:::other/key",
        )
        == Access.YES
    )
    assert (
        _eval_single(
            policies=[pol_single_stmt],
            action="iam:DeleteUser",
            res_arn="arn:aws:s3:::other/key",
        )
        == Access.NO
    )
    assert (
        _eval_single(
            policies=[pol_single_stmt],
            action="s3:DeleteObject",
            res_arn="arn:aws:s3:::protected/key",
            res_kind="other",  # no guard: NotAction would also allow rewriting a bucket policy
        )
        == Access.NO
    )

    pol_list = inline_policy(
        "plist",
        stmt("Allow", ["s3:GetObject", "s3:DeleteObject"], ["arn:aws:s3:::a/*", "arn:aws:s3:::bkt/*"]),
    )
    assert _eval_single(policies=[pol_list]) == Access.YES


def test_conditions_and_unconditional_deny() -> None:
    cond = {"StringEquals": {"aws:PrincipalTag/env": "prod"}}
    # Conditional allow -> MAYBE
    assert (
        _eval_single(policies=[inline_policy("p", stmt("Allow", "s3:*", "*", condition=cond))])
        == Access.MAYBE
    )
    # Conditional deny lowers YES to MAYBE
    assert (
        _eval_single(
            policies=[
                inline_policy(
                    "p",
                    stmt("Allow", "s3:*", "*"),
                    stmt("Deny", "s3:DeleteObject", "*", condition=cond),
                )
            ]
        )
        == Access.MAYBE
    )
    # Unconditional deny wins over allow
    assert (
        _eval_single(
            policies=[
                inline_policy(
                    "p",
                    stmt("Allow", "s3:*", "*"),
                    stmt("Deny", "s3:DeleteObject", "*"),
                )
            ]
        )
        == Access.NO
    )


def test_policy_variables() -> None:
    pol_user = inline_policy("p", stmt("Allow", "s3:*", "arn:aws:s3:::home/${aws:username}/*"))
    assert (
        _eval_single(
            policies=[pol_user],
            user_name="alice",
            res_arn="arn:aws:s3:::home/alice/x",
        )
        == Access.YES
    )
    assert (
        _eval_single(
            policies=[pol_user],
            user_name="alice",
            res_arn="arn:aws:s3:::home/bob/x",
        )
        == Access.NO
    )

    # Other variables match as '*' with MAYBE on Allow and are not relied on for Deny.
    pol_other = inline_policy(
        "p2",
        stmt("Allow", "s3:*", "arn:aws:s3:::dept/${aws:PrincipalTag/dept}/*"),
    )
    assert (
        _eval_single(policies=[pol_other], res_arn="arn:aws:s3:::dept/hr/x")
        == Access.MAYBE
    )
    pol_deny_var = inline_policy(
        "p3",
        stmt("Allow", "s3:*", "*"),
        stmt("Deny", "s3:*", "arn:aws:s3:::dept/${aws:PrincipalTag/dept}/*"),
    )
    assert (
        _eval_single(policies=[pol_deny_var], res_arn="arn:aws:s3:::dept/hr/x")
        == Access.MAYBE
    )


def test_boundary_and_scp_levels_and_null_scp() -> None:
    allow_all = [inline_policy("admin", stmt("Allow", "*", "*"))]
    # Boundary implicit deny blocks
    assert (
        _eval_single(
            policies=allow_all,
            boundary=policy_doc(stmt("Allow", "ec2:*", "*")),
        )
        == Access.NO
    )
    # Boundary allowing s3:* permits
    assert (
        _eval_single(
            policies=allow_all,
            boundary=policy_doc(stmt("Allow", "s3:*", "*")),
        )
        == Access.YES
    )
    # SCP levels: every level must allow
    assert (
        _eval_single(
            policies=allow_all,
            org_member=True,
            scps=[
                [policy_doc(stmt("Allow", "*", "*"))],
                [policy_doc(stmt("Allow", "ec2:*", "*"))],
            ],
        )
        == Access.NO
    )
    assert (
        _eval_single(
            policies=allow_all,
            org_member=True,
            scps=[
                [policy_doc(stmt("Allow", "*", "*"))],
                [policy_doc(stmt("Allow", "s3:*", "*"))],
            ],
        )
        == Access.YES
    )
    # Null SCP treated as absent
    assert _eval_single(policies=allow_all, org_member=True, scps=None) == Access.YES


def test_resource_policy_bypasses_boundary_and_root_delegates_only() -> None:
    alice_arn = f"arn:aws:iam::{ACCT1}:user/alice"
    boundary = policy_doc(stmt("Allow", "ec2:*", "*"))  # implicitly denies s3

    # By principal ARN in resource policy -> bypasses boundary implicit deny
    res_pol_arn = policy_doc(stmt("Allow", "s3:DeleteObject", "*", principal={"AWS": alice_arn}))
    assert (
        _eval_single(policies=[], boundary=boundary, res_policy=res_pol_arn) == Access.YES
    )

    # By account root -> delegates only, grants nothing on its own
    res_pol_root = policy_doc(
        stmt("Allow", "s3:DeleteObject", "*", principal={"AWS": f"arn:aws:iam::{ACCT1}:root"})
    )
    assert _eval_single(policies=[], res_policy=res_pol_root) == Access.NO
    # With identity allow (and no blocking boundary), delegated works
    assert (
        _eval_single(
            policies=[inline_policy("s3", stmt("Allow", "s3:*", "*"))],
            res_policy=res_pol_root,
        )
        == Access.YES
    )


def _role_with_boundary(boundary: dict, **kwargs):
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, principals=[role_dict("ops", ACCT1, boundary=boundary, **kwargs)]),
        )
    )
    return Evaluator(snap), snap.accounts[0].principals[0]


def test_boundary_limits_resource_policy_grants_to_a_role_arn() -> None:
    # AWS: a grant to a role ARN is limited by an implicit deny in the role's boundary;
    # a grant to a role session, or to everyone, is not.
    no_s3 = policy_doc(stmt("Allow", "ec2:*", "*"))
    role_arn = f"arn:aws:iam::{ACCT1}:role/ops"
    session_arn = f"arn:aws:sts::{ACCT1}:assumed-role/ops/session"

    def access(principal, boundary=no_s3, **flags) -> Access:
        ev, role = _role_with_boundary(boundary)
        res = Resource(
            arn="arn:aws:s3:::bkt/*",
            account_id=ACCT1,
            policy=policy_doc(stmt("Allow", "s3:DeleteObject", "*", principal=principal)),
            kind="s3",
        )
        return ev.access(role, "s3:DeleteObject", res, **flags)

    assert access({"AWS": role_arn}) == Access.NO
    assert access({"AWS": role_arn}, boundary_removed=True) == Access.YES
    assert access({"AWS": role_arn}, boundary=policy_doc(stmt("Allow", "s3:*", "*"))) == Access.YES
    assert (
        access(
            {"AWS": role_arn},
            boundary=policy_doc(stmt("Allow", "s3:*", "*", condition={"Bool": {"aws:x": "true"}})),
        )
        == Access.MAYBE
    )
    assert access({"AWS": session_arn}) == Access.YES
    assert access({"AWS": [role_arn, session_arn]}) == Access.YES
    assert access("*") == Access.YES
    assert access({"AWS": "*"}) == Access.YES


def test_boundary_limits_key_policy_and_trust_policy_grants_to_a_role_arn() -> None:
    ev, role = _role_with_boundary(policy_doc(stmt("Allow", "ec2:*", "*")))
    key = Resource(
        arn=f"arn:aws:kms:us-east-1:{ACCT1}:key/k1",
        account_id=ACCT1,
        policy=policy_doc(stmt("Allow", "kms:*", "*", principal={"AWS": role.arn})),
        kind="kms",
    )
    target = Resource(
        arn=f"arn:aws:iam::{ACCT1}:role/target",
        account_id=ACCT1,
        policy=trust_principal(role.arn),
        kind="role",
    )
    assert ev.access(role, "kms:ScheduleKeyDeletion", key) == Access.NO
    assert ev.access(role, "sts:AssumeRole", target) == Access.NO
    assert ev.access(role, "kms:ScheduleKeyDeletion", key, boundary_removed=True) == Access.YES
    assert ev.access(role, "sts:AssumeRole", target, boundary_removed=True) == Access.YES


def test_explicit_deny_naming_a_role_arn_still_applies() -> None:
    ev, role = _role_with_boundary(
        policy_doc(stmt("Allow", "*", "*")), policies=[inline_policy("a", stmt("Allow", "*", "*"))]
    )
    res = Resource(
        arn="arn:aws:s3:::bkt/*",
        account_id=ACCT1,
        policy=policy_doc(stmt("Deny", "s3:*", "*", principal={"AWS": role.arn})),
        kind="s3",
    )
    assert ev.access(role, "s3:DeleteObject", res) == Access.NO


def test_kms_requires_root_delegation() -> None:
    kms_arn = f"arn:aws:kms:us-east-1:{ACCT1}:key/k1"
    id_pol = [inline_policy("kms", stmt("Allow", "kms:*", "*"))]

    # Key policy that does NOT delegate to account root -> ignores identity policy
    key_pol_no_root = policy_doc(
        stmt("Allow", "kms:*", "*", principal={"AWS": f"arn:aws:iam::{ACCT1}:user/bob"})
    )
    assert (
        _eval_single(
            policies=id_pol,
            res_policy=key_pol_no_root,
            res_kind="kms",
            res_arn=kms_arn,
            res_guard_arn=None,
            action="kms:ScheduleKeyDeletion",
        )
        == Access.NO
    )

    # Key policy delegating to account root -> allows
    key_pol_root = policy_doc(
        stmt("Allow", "kms:*", "*", principal={"AWS": f"arn:aws:iam::{ACCT1}:root"})
    )
    assert (
        _eval_single(
            policies=id_pol,
            res_policy=key_pol_root,
            res_kind="kms",
            res_arn=kms_arn,
            res_guard_arn=None,
            action="kms:ScheduleKeyDeletion",
        )
        == Access.YES
    )

    # Null KMS key policy is assumed to delegate
    assert (
        _eval_single(
            policies=id_pol,
            res_policy=None,
            res_kind="kms",
            res_arn=kms_arn,
            res_guard_arn=None,
            action="kms:ScheduleKeyDeletion",
        )
        == Access.YES
    )


def test_cross_account_needs_both_and_ignores_target_scp() -> None:
    alice_arn = f"arn:aws:iam::{ACCT1}:user/alice"
    id_pol = [inline_policy("s3", stmt("Allow", "s3:*", "*"))]
    res_pol = policy_doc(stmt("Allow", "s3:*", "*", principal={"AWS": alice_arn}))
    res_pol_root = policy_doc(
        stmt("Allow", "s3:*", "*", principal={"AWS": f"arn:aws:iam::{ACCT1}:root"})
    )

    # Both allow -> YES
    assert _eval_single(policies=id_pol, res_policy=res_pol, res_acct=ACCT2) == Access.YES
    assert _eval_single(policies=id_pol, res_policy=res_pol_root, res_acct=ACCT2) == Access.YES
    # Resource allows, identity does not -> NO
    assert _eval_single(policies=[], res_policy=res_pol, res_acct=ACCT2) == Access.NO
    # Identity allows, resource policy None -> NO
    assert _eval_single(policies=id_pol, res_policy=None, res_acct=ACCT2) == Access.NO


def test_evaluator_does_not_rewrite_guard_policies_itself() -> None:
    id_pol = [inline_policy("s3", stmt("Allow", "s3:*", "*"))]
    bkt_pol = policy_doc(
        stmt("Deny", "s3:DeleteObject", "arn:aws:s3:::bkt/*", principal="*"),
        stmt("Allow", "s3:PutBucketPolicy", "arn:aws:s3:::bkt", principal="*"),
    )
    # Guard-editing is evaluated at the reach/engine layer, not inside Evaluator.access.
    assert _eval_single(policies=id_pol, res_policy=bkt_pol) == Access.NO
    assert (
        _eval_single(
            policies=id_pol,
            res_policy=bkt_pol,
            action="s3:PutBucketPolicy",
            res_arn="arn:aws:s3:::bkt",
        )
        == Access.YES
    )


def test_role_trust_policy_required_for_assume_role() -> None:
    admin_pol = [inline_policy("admin", stmt("Allow", "*", "*"))]
    bob_arn = f"arn:aws:iam::{ACCT1}:user/bob"
    role_arn = f"arn:aws:iam::{ACCT1}:role/target"

    # Admin cannot assume a role trusting only a service or only another user.
    assert (
        _eval_single(
            policies=admin_pol,
            res_policy=trust_service("ec2.amazonaws.com"),
            res_kind="role",
            res_arn=role_arn,
            res_guard_arn=None,
            action="sts:AssumeRole",
        )
        == Access.NO
    )
    assert (
        _eval_single(
            policies=admin_pol,
            res_policy=trust_principal(bob_arn),
            res_kind="role",
            res_arn=role_arn,
            res_guard_arn=None,
            action="sts:AssumeRole",
        )
        == Access.NO
    )
    # Missing trust policy allows nothing for sts:AssumeRole.
    assert (
        _eval_single(
            policies=admin_pol,
            res_policy=None,
            res_kind="role",
            res_arn=role_arn,
            res_guard_arn=None,
            action="sts:AssumeRole",
        )
        == Access.NO
    )
    # Conditional root delegation gives MAYBE.
    assert (
        _eval_single(
            policies=admin_pol,
            res_policy=trust_account(ACCT1, condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}),
            res_kind="role",
            res_arn=role_arn,
            res_guard_arn=None,
            action="sts:AssumeRole",
        )
        == Access.MAYBE
    )
    # Other iam:* actions on a role stay identity-only (resource policy=None).
    assert (
        _eval_single(
            policies=admin_pol,
            res_policy=None,
            res_kind="role",
            res_arn=role_arn,
            res_guard_arn=None,
            action="iam:PassRole",
        )
        == Access.YES
    )


def test_deny_naming_account_root_applies_to_all_principals_of_that_account() -> None:
    # Not s3:*, which would also let alice rewrite the bucket policy and lift the Deny.
    id_pol = [inline_policy("s3", stmt("Allow", "s3:DeleteObject", "*"))]
    bkt_pol_root_arn = policy_doc(
        stmt("Allow", "s3:DeleteObject", "*", principal="*"),
        stmt("Deny", "s3:DeleteObject", "*", principal={"AWS": f"arn:aws:iam::{ACCT1}:root"}),
    )
    bkt_pol_bare_acct = policy_doc(
        stmt("Allow", "s3:DeleteObject", "*", principal="*"),
        stmt("Deny", "s3:DeleteObject", "*", principal={"AWS": ACCT1}),
    )
    assert _eval_single(policies=id_pol, res_policy=bkt_pol_root_arn) == Access.NO
    assert _eval_single(policies=id_pol, res_policy=bkt_pol_bare_acct) == Access.NO

    # Does not deny a principal from ACCT2 when Deny names ACCT1 root.
    bob = user_dict("bob", ACCT2, policies=id_pol)
    snap = parse_snapshot(snapshot_dict(account_dict(ACCT2, principals=[bob]), account_dict(ACCT1, "other")))
    ev = Evaluator(snap)
    res = Resource(arn="arn:aws:s3:::bkt/obj", account_id=ACCT1, policy=bkt_pol_root_arn, kind="s3", guard_arn="arn:aws:s3:::bkt")
    assert ev.access(snap.accounts[0].principals[0], "s3:DeleteObject", res) == Access.YES


def test_partial_coverage_resource_and_not_resource() -> None:
    # Allow on b/2024/* for target b/* -> MAYBE (partially exposed)
    assert (
        _eval_single(
            policies=[inline_policy("p", stmt("Allow", "s3:DeleteObject", "arn:aws:s3:::bkt/2024/*"))],
            res_arn="arn:aws:s3:::bkt/*",
        )
        == Access.MAYBE
    )
    # Allow on b/* for target b/2024/* -> YES (covers target)
    assert (
        _eval_single(
            policies=[inline_policy("p", stmt("Allow", "s3:DeleteObject", "arn:aws:s3:::bkt/*"))],
            res_arn="arn:aws:s3:::bkt/2024/*",
        )
        == Access.YES
    )
    # Allow with NotResource overlapping target -> MAYBE
    assert (
        _eval_single(
            policies=[inline_policy("p", stmt("Allow", "s3:DeleteObject", None, not_resource="arn:aws:s3:::bkt/safe/*"))],
            res_arn="arn:aws:s3:::bkt/*",
        )
        == Access.MAYBE
    )
    # Deny on b/2024/* for target b/* -> not relied on (lowers YES to MAYBE)
    assert (
        _eval_single(
            policies=[
                inline_policy(
                    "p",
                    stmt("Allow", "s3:DeleteObject", "*"),
                    stmt("Deny", "s3:DeleteObject", "arn:aws:s3:::bkt/2024/*"),
                )
            ],
            res_arn="arn:aws:s3:::bkt/*",
        )
        == Access.MAYBE
    )
    # Deny on b/* for target b/2024/* -> covers whole target -> NO
    assert (
        _eval_single(
            policies=[
                inline_policy(
                    "p",
                    stmt("Allow", "s3:DeleteObject", "*"),
                    stmt("Deny", "s3:DeleteObject", "arn:aws:s3:::bkt/*"),
                )
            ],
            res_arn="arn:aws:s3:::bkt/2024/*",
        )
        == Access.NO
    )
    # Deny with NotResource overlapping target -> not relied on (lowers YES to MAYBE)
    assert (
        _eval_single(
            policies=[
                inline_policy(
                    "p",
                    stmt("Allow", "s3:DeleteObject", "*"),
                    stmt("Deny", "s3:DeleteObject", None, not_resource="arn:aws:s3:::bkt/safe/*"),
                )
            ],
            res_arn="arn:aws:s3:::bkt/*",
        )
        == Access.MAYBE
    )
    # Deny with NotResource disjoint from target -> covers whole target -> NO
    assert (
        _eval_single(
            policies=[
                inline_policy(
                    "p",
                    stmt("Allow", "s3:DeleteObject", "*"),
                    stmt("Deny", "s3:DeleteObject", None, not_resource="arn:aws:s3:::other/*"),
                )
            ],
            res_arn="arn:aws:s3:::bkt/*",
        )
        == Access.NO
    )


def test_glob_overlap_cover_and_non_exponential_runtime() -> None:
    assert globs_overlap("arn:aws:s3:::b/2024/*", "arn:aws:s3:::b/*") is True
    assert globs_overlap("arn:aws:s3:::b/2024/*", "arn:aws:s3:::b/2025/*") is False
    assert globs_overlap("a?b*", "*c") is True
    assert globs_overlap("a?b", "axc") is False

    assert glob_covers("arn:aws:s3:::b/*", "arn:aws:s3:::b/2024/*") is True
    assert glob_covers("arn:aws:s3:::b/2024/*", "arn:aws:s3:::b/*") is False
    assert glob_covers("??*", "?*?") is True
    assert glob_covers("??*", "*?*") is False
    assert glob_covers("*a*", "*a*b*") is True
    assert glob_covers("*ab*", "*a*b*") is False
    assert glob_covers("*?a?*", "?*a*?") is True
    assert glob_covers("a??*", "a?*b") is True

    # Adversarial backtracking pattern must finish nearly instantaneously.
    t0 = time.monotonic()
    pat = "*a" * 12 + "*b"
    assert glob_matches(pat, "a" * 80) is False
    assert globs_overlap(pat, "*a" * 12 + "*c") is False  # must end in both b and c
    assert glob_covers(pat, "a" * 40 + "*") is False
    assert time.monotonic() - t0 < 0.5


def test_trivially_satisfiable_tls_conditions() -> None:
    id_pol = [inline_policy("s3", stmt("Allow", "s3:*", "*"))]
    tls_deny = policy_doc(
        stmt(
            "Deny",
            "s3:*",
            "*",
            principal="*",
            condition={"Bool": {"aws:SecureTransport": "false"}},
        )
    )
    assert _eval_single(policies=id_pol, res_policy=tls_deny) == Access.YES

    tls_ver_deny = policy_doc(
        stmt(
            "Deny",
            "s3:*",
            "*",
            principal="*",
            condition={"NumericLessThan": {"s3:TlsVersion": "1.2"}},
        )
    )
    assert _eval_single(policies=id_pol, res_policy=tls_ver_deny) == Access.YES

    tls_allow = inline_policy(
        "tls",
        stmt("Allow", "s3:*", "*", condition={"Bool": {"aws:SecureTransport": "true"}}),
    )
    assert _eval_single(policies=[tls_allow]) == Access.YES

    # Mixed condition is NOT trivially satisfiable.
    mixed_deny = policy_doc(
        stmt(
            "Deny",
            "s3:*",
            "*",
            principal="*",
            condition={
                "Bool": {"aws:SecureTransport": "false"},
                "IpAddress": {"aws:SourceIp": "10.0.0.0/8"},
            },
        )
    )
    assert _eval_single(policies=id_pol, res_policy=mixed_deny) == Access.MAYBE


def test_assumed_role_session_principal_matches_role() -> None:
    r = role_dict("ops-role", ACCT1)
    bkt_pol = policy_doc(
        stmt(
            "Allow",
            "s3:DeleteObject",
            "*",
            principal={"AWS": f"arn:aws:sts::{ACCT1}:assumed-role/ops-role/ci-session"},
        )
    )
    snap = parse_snapshot(snapshot_dict(account_dict(ACCT1, principals=[r], stores=[s3_dict("bkt")])))
    ev = Evaluator(snap)
    res = Resource(arn="arn:aws:s3:::bkt/obj", account_id=ACCT1, policy=bkt_pol, kind="s3")
    assert ev.access(snap.accounts[0].principals[0], "s3:DeleteObject", res) == Access.YES


def test_kms_destructive_actions_blocked_across_accounts() -> None:
    id_pol = [inline_policy("kms", stmt("Allow", "kms:*", "*"))]
    key_pol = policy_doc(stmt("Allow", "kms:*", "*", principal={"AWS": f"arn:aws:iam::{ACCT1}:root"}))
    for act in ("kms:ScheduleKeyDeletion", "kms:DeleteImportedKeyMaterial", "kms:PutKeyPolicy"):
        assert (
            _eval_single(
                policies=id_pol,
                res_policy=key_pol,
                res_kind="kms",
                res_arn=f"arn:aws:kms:us-east-1:{ACCT2}:key/k1",
                res_guard_arn=None,
                res_acct=ACCT2,
                action=act,
            )
            == Access.NO
        )


def test_ignore_scps_flag() -> None:
    id_pol = [inline_policy("s3", stmt("Allow", "*", "*"))]
    scp = [[policy_doc(stmt("Allow", "*", "*"), stmt("Deny", "s3:DeleteObject", "*"))]]
    assert _eval_single(policies=id_pol, org_member=True, scps=scp, ignore_scps=False) == Access.NO
    assert _eval_single(policies=id_pol, org_member=True, scps=scp, ignore_scps=True) == Access.YES


def test_backslash_in_username_and_linear_malformed_variables() -> None:
    pol_user = inline_policy("p", stmt("Allow", "s3:*", "arn:aws:s3:::home/${aws:username}/*"))
    assert (
        _eval_single(
            policies=[pol_user],
            user_name=r"alice\1",
            res_arn=r"arn:aws:s3:::home/alice\1/x",
        )
        == Access.YES
    )

    t0 = time.monotonic()
    evil_pol = inline_policy("evil", stmt("Allow", "s3:*", "arn:aws:s3:::bkt/" + ("${" * 40000)))
    assert _eval_single(policies=[evil_pol], res_arn="arn:aws:s3:::bkt/x") == Access.NO
    assert time.monotonic() - t0 < 0.5


def test_null_key_policy_is_unknown_and_unreadable_allows_conditional() -> None:
    readonly = [inline_policy("ro", stmt("Allow", "s3:GetObject", "*"))]
    admin = [inline_policy("a", stmt("Allow", "kms:*", "*"))]
    # null KMS key policy same-account: max(id_side, MAYBE) when SCP allows (or absent).
    assert (
        _eval_single(
            policies=readonly,
            res_policy=None,
            res_kind="kms",
            res_arn=f"arn:aws:kms:us-east-1:{ACCT1}:key/k1",
            res_guard_arn=None,
            action="kms:ScheduleKeyDeletion",
        )
        == Access.MAYBE
    )
    assert (
        _eval_single(
            policies=admin,
            res_policy=None,
            res_kind="kms",
            res_arn=f"arn:aws:kms:us-east-1:{ACCT1}:key/k1",
            res_guard_arn=None,
            action="kms:ScheduleKeyDeletion",
        )
        == Access.YES
    )
    # SCP Deny still blocks even when KMS key policy is null.
    scp_deny = [[policy_doc(stmt("Allow", "*", "*"), stmt("Deny", "kms:ScheduleKeyDeletion", "*"))]]
    assert (
        _eval_single(
            policies=admin,
            org_member=True,
            scps=scp_deny,
            res_policy=None,
            res_kind="kms",
            res_arn=f"arn:aws:kms:us-east-1:{ACCT1}:key/k1",
            res_guard_arn=None,
            action="kms:ScheduleKeyDeletion",
        )
        == Access.NO
    )


def test_cross_account_vault_actions_always_no() -> None:
    id_pol = [inline_policy("bkp", stmt("Allow", "backup:*", "*"))]
    open_vault_pol = policy_doc(stmt("Allow", "backup:*", "*", principal="*"))
    for act in (
        "backup:DeleteRecoveryPoint",
        "backup:UpdateRecoveryPointLifecycle",
        "backup:PutBackupVaultAccessPolicy",
        "backup:DeleteBackupVaultAccessPolicy",
        "backup:DeleteBackupVaultLockConfiguration",
    ):
        assert (
            _eval_single(
                policies=id_pol,
                res_policy=open_vault_pol,
                res_kind="vault",
                res_arn=f"arn:aws:backup:us-east-1:{ACCT2}:backup-vault:v1",
                res_guard_arn=f"arn:aws:backup:us-east-1:{ACCT2}:backup-vault:v1",
                res_acct=ACCT2,
                action=act,
            )
            == Access.NO
        )


def test_denies_removed_and_boundary_removed_flags() -> None:
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(
                ACCT1,
                org_member=True,
                scps=[[policy_doc(stmt("Allow", "*", "*"), stmt("Deny", "ec2:*", "*"))]],
                principals=[
                    user_dict(
                        "alice",
                        ACCT1,
                        policies=[
                            inline_policy(
                                "p",
                                stmt("Allow", "*", "*"),
                                stmt("Deny", "s3:DeleteObject", "*"),
                            )
                        ],
                        boundary=policy_doc(stmt("Allow", "s3:*", "*")),
                    )
                ],
                stores=[s3_dict("bkt")],
            )
        )
    )
    ev = Evaluator(snap)
    alice = snap.accounts[0].principals[0]
    s3_res = Resource(arn="arn:aws:s3:::bkt/o", account_id=ACCT1, policy=None, kind="s3")
    rds_res = Resource(arn="*", account_id=ACCT1, policy=None, kind="other")
    ec2_res = Resource(arn="*", account_id=ACCT1, policy=None, kind="other")

    assert ev.access(alice, "s3:DeleteObject", s3_res) == Access.NO
    assert ev.access(alice, "s3:DeleteObject", s3_res, denies_removed=True) == Access.YES
    assert ev.access(alice, "rds:DeleteDBInstance", rds_res) == Access.NO
    assert ev.access(alice, "rds:DeleteDBInstance", rds_res, boundary_removed=True) == Access.YES
    # SCP Deny is unaffected by denies_removed.
    assert (
        ev.access(
            alice,
            "ec2:DeleteVolume",
            ec2_res,
            denies_removed=True,
            boundary_removed=True,
        )
        == Access.NO
    )
