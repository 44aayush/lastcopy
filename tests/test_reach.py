"""Tests for credential reachability graph computation."""

from __future__ import annotations

import time

from lastcopy.iam import Access, Evaluator, Resource
from lastcopy.model import parse_snapshot
from lastcopy.reach import compute_reach
from tests.builders import (
    ACCT1,
    ACCT2,
    account_dict,
    inline_policy,
    policy_doc,
    role_dict,
    snapshot_dict,
    stmt,
    trust_account,
    trust_principal,
    trust_service,
    user_dict,
)


def _fh_map(reach, start_arn: str) -> dict[tuple[str, bool], object]:
    return {(fh.principal.arn, fh.elevated): fh for fh in reach[start_arn]}


def test_assume_role_same_and_cross_account_and_trust_condition() -> None:
    alice = user_dict("alice", ACCT1, policies=[inline_policy("assume", stmt("Allow", "sts:AssumeRole", "*"))])
    r_same = role_dict("r-same", ACCT1, trust=trust_account(ACCT1))
    r_cross = role_dict("r-cross", ACCT2, trust=trust_account(ACCT1))
    r_cond = role_dict(
        "r-cond",
        ACCT1,
        trust=trust_account(ACCT1, condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}),
    )

    snap = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, principals=[alice, r_same, r_cond]),
            account_dict(ACCT2, "other", principals=[r_cross]),
        )
    )
    reach = compute_reach(snap, Evaluator(snap))
    fhs = _fh_map(reach, alice["arn"])

    assert fhs[(alice["arn"], False)].access == Access.YES
    assert fhs[(alice["arn"], False)].steps == ()
    assert fhs[(r_same["arn"], False)].access == Access.YES
    assert fhs[(r_cross["arn"], False)].access == Access.YES
    assert fhs[(r_cond["arn"], False)].access == Access.MAYBE


def test_chain_of_three_ordered_steps_and_shorter_path_preference() -> None:
    # A -> B -> C (2 steps), and A -> D -> C (also 2 steps), plus A -> E (1 step) -> B?
    u_a = user_dict("a", ACCT1, policies=[inline_policy("p", stmt("Allow", "sts:AssumeRole", "*"))])
    r_b = role_dict(
        "b",
        ACCT1,
        trust=trust_principal(u_a["arn"]),
        policies=[inline_policy("p", stmt("Allow", "sts:AssumeRole", "*"))],
    )
    r_c = role_dict("c", ACCT1, trust=trust_principal(r_b["arn"]))

    snap = parse_snapshot(snapshot_dict(account_dict(ACCT1, principals=[u_a, r_b, r_c])))
    reach = compute_reach(snap, Evaluator(snap))
    fhs = _fh_map(reach, u_a["arn"])

    fh_c = fhs[(r_c["arn"], False)]
    assert fh_c.access == Access.YES
    assert len(fh_c.steps) == 2
    assert "a" in fh_c.steps[0] and "b" in fh_c.steps[0]
    assert "b" in fh_c.steps[1] and "c" in fh_c.steps[1]

    # Prefer shorter path among equally strong paths (direct A->C vs A->B->C).
    r_c_direct = role_dict(
        "c",
        ACCT1,
        trust=policy_doc(
            stmt("Allow", "sts:AssumeRole", None, principal={"AWS": [r_b["arn"], u_a["arn"]]})
        ),
    )
    snap2 = parse_snapshot(snapshot_dict(account_dict(ACCT1, principals=[u_a, r_b, r_c_direct])))
    reach2 = compute_reach(snap2, Evaluator(snap2))
    assert len(_fh_map(reach2, u_a["arn"])[(r_c_direct["arn"], False)].steps) == 1


def test_cycle_terminates() -> None:
    r_a = role_dict("a", ACCT1, policies=[inline_policy("p", stmt("Allow", "sts:AssumeRole", "*"))])
    r_b = role_dict("b", ACCT1, policies=[inline_policy("p", stmt("Allow", "sts:AssumeRole", "*"))])
    r_a["trust"] = trust_principal(r_b["arn"])
    r_b["trust"] = trust_principal(r_a["arn"])

    snap = parse_snapshot(snapshot_dict(account_dict(ACCT1, principals=[r_a, r_b])))
    reach = compute_reach(snap, Evaluator(snap))
    assert (r_b["arn"], False) in _fh_map(reach, r_a["arn"])
    assert (r_a["arn"], False) in _fh_map(reach, r_b["arn"])


def test_user_takeover_and_rewrite_trust() -> None:
    u_atk = user_dict(
        "attacker",
        ACCT1,
        policies=[
            inline_policy(
                "p",
                stmt("Allow", ["iam:CreateAccessKey", "iam:UpdateAssumeRolePolicy"], "*"),
            )
        ],
    )
    u_victim = user_dict("victim", ACCT1)
    u_foreign = user_dict("foreign", ACCT2)
    r_target = role_dict("target", ACCT1)  # no trust initially

    snap = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, principals=[u_atk, u_victim, r_target]),
            account_dict(ACCT2, "other", principals=[u_foreign]),
        )
    )
    reach = compute_reach(snap, Evaluator(snap))
    fhs = _fh_map(reach, u_atk["arn"])

    assert fhs[(u_victim["arn"], False)].access == Access.YES
    assert fhs[(r_target["arn"], False)].access == Access.YES
    assert (u_foreign["arn"], False) not in fhs


def test_pass_role_ec2_and_lambda() -> None:
    u_ec2 = user_dict(
        "u-ec2",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", ["iam:PassRole", "ec2:RunInstances"], "*"))],
    )
    u_lam_ok = user_dict(
        "u-lam-ok",
        ACCT1,
        policies=[
            inline_policy(
                "p",
                stmt(
                    "Allow",
                    ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
                    "*",
                ),
            )
        ],
    )
    u_lam_partial = user_dict(
        "u-lam-partial",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", ["iam:PassRole", "lambda:CreateFunction"], "*"))],
    )
    r_ec2 = role_dict("r-ec2", ACCT1, trust=trust_service("ec2.amazonaws.com"))
    r_lam = role_dict("r-lam", ACCT1, trust=trust_service("lambda.amazonaws.com"))

    snap = parse_snapshot(
        snapshot_dict(account_dict(ACCT1, principals=[u_ec2, u_lam_ok, u_lam_partial, r_ec2, r_lam]))
    )
    reach = compute_reach(snap, Evaluator(snap))

    fhs_ec2 = _fh_map(reach, u_ec2["arn"])
    assert fhs_ec2[(r_ec2["arn"], False)].access == Access.YES
    assert (r_lam["arn"], False) not in fhs_ec2

    fhs_lam_ok = _fh_map(reach, u_lam_ok["arn"])
    assert fhs_lam_ok[(r_lam["arn"], False)].access == Access.YES
    assert (r_ec2["arn"], False) not in fhs_lam_ok

    fhs_lam_partial = _fh_map(reach, u_lam_partial["arn"])
    assert (r_lam["arn"], False) not in fhs_lam_partial


def test_pass_role_uses_any_resource_rule() -> None:
    u_eu_lam = user_dict(
        "u-eu-lam",
        ACCT1,
        policies=[
            inline_policy(
                "p",
                stmt("Allow", "iam:PassRole", "*"),
                stmt(
                    "Allow",
                    ["lambda:CreateFunction", "lambda:InvokeFunction"],
                    f"arn:aws:lambda:eu-west-1:{ACCT1}:function:app-*",
                ),
                stmt(
                    "Deny",
                    ["lambda:CreateFunction", "lambda:InvokeFunction"],
                    f"arn:aws:lambda:eu-west-1:{ACCT1}:function:app-prod-*",
                ),
            )
        ],
    )
    u_eu_ec2 = user_dict(
        "u-eu-ec2",
        ACCT1,
        policies=[
            inline_policy(
                "p",
                stmt("Allow", "iam:PassRole", "*"),
                stmt(
                    "Allow",
                    "ec2:RunInstances",
                    f"arn:aws:ec2:eu-west-1:{ACCT1}:instance/web-*",
                ),
            )
        ],
    )
    r_lam = role_dict("r-lam", ACCT1, trust=trust_service("lambda.amazonaws.com"))
    r_ec2 = role_dict("r-ec2", ACCT1, trust=trust_service("ec2.amazonaws.com"))

    snap = parse_snapshot(
        snapshot_dict(account_dict(ACCT1, principals=[u_eu_lam, u_eu_ec2, r_lam, r_ec2]))
    )
    reach = compute_reach(snap, Evaluator(snap))
    assert _fh_map(reach, u_eu_lam["arn"])[(r_lam["arn"], False)].access == Access.YES
    assert _fh_map(reach, u_eu_ec2["arn"])[(r_ec2["arn"], False)].access == Access.YES


def test_self_elevation_and_scp_or_deny_still_blocks() -> None:
    cust_pol_arn = f"arn:aws:iam::{ACCT1}:policy/CustomPol"
    aws_pol_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"

    u_self = user_dict(
        "self-elev",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", "iam:PutUserPolicy", "*"))],
    )
    u_cpv_cust = user_dict(
        "cpv-cust",
        ACCT1,
        policies=[
            inline_policy("p", stmt("Allow", "iam:CreatePolicyVersion", cust_pol_arn)),
            inline_policy("cust", stmt("Allow", "ec2:DescribeInstances", "*"), arn=cust_pol_arn),
        ],
    )
    u_cpv_aws = user_dict(
        "cpv-aws",
        ACCT1,
        policies=[
            inline_policy("p", stmt("Allow", "iam:CreatePolicyVersion", "*")),
            inline_policy("aws", stmt("Allow", "ec2:DescribeInstances", "*"), arn=aws_pol_arn),
        ],
    )

    snap = parse_snapshot(
        snapshot_dict(
            account_dict(
                ACCT1,
                org_member=True,
                scps=[[policy_doc(stmt("Allow", "*", "*"), stmt("Deny", "s3:DeleteObject", "*"))]],
                principals=[u_self, u_cpv_cust, u_cpv_aws],
            )
        )
    )
    ev = Evaluator(snap)
    reach = compute_reach(snap, ev)

    assert (u_self["arn"], True) in _fh_map(reach, u_self["arn"])
    assert (u_cpv_cust["arn"], True) in _fh_map(reach, u_cpv_cust["arn"])
    # AWS-managed policy cannot have a new version created to self-elevate.
    assert (u_cpv_aws["arn"], True) not in _fh_map(reach, u_cpv_aws["arn"])

    # Elevated foothold gains non-denied actions, but SCP explicit deny still holds.
    elev_p = _fh_map(reach, u_self["arn"])[(u_self["arn"], True)].principal
    assert (
        ev.access(
            elev_p,
            "rds:DeleteDBInstance",
            Resource(arn="*", account_id=ACCT1, policy=None, kind="other"),
            elevated=True,
        )
        == Access.YES
    )
    assert (
        ev.access(
            elev_p,
            "s3:DeleteObject",
            Resource(arn="arn:aws:s3:::bkt/x", account_id=ACCT1, policy=None, kind="s3"),
            elevated=True,
        )
        == Access.NO
    )


def test_service_linked_roles_ignored() -> None:
    u = user_dict("alice", ACCT1, policies=[inline_policy("admin", stmt("Allow", "*", "*"))])
    slr = role_dict(
        "AWSServiceRoleForRDS",
        ACCT1,
        arn=f"arn:aws:iam::{ACCT1}:role/aws-service-role/rds.amazonaws.com/AWSServiceRoleForRDS",
        trust=trust_account(ACCT1),
    )
    snap = parse_snapshot(snapshot_dict(account_dict(ACCT1, principals=[u, slr])))
    reach = compute_reach(snap, Evaluator(snap))
    assert slr["arn"] not in reach
    assert all(":role/aws-service-role/" not in fh.principal.arn for fh in reach[u["arn"]])


def test_300_principal_performance() -> None:
    principals = []
    for i in range(150):
        principals.append(
            user_dict(
                f"user-{i}",
                ACCT1,
                policies=[
                    inline_policy("p", stmt("Allow", "sts:AssumeRole", f"arn:aws:iam::{ACCT1}:role/role-{i}"))
                ],
            )
        )
    for i in range(150):
        next_role = f"arn:aws:iam::{ACCT1}:role/role-{(i + 1) % 150}"
        principals.append(
            role_dict(
                f"role-{i}",
                ACCT1,
                trust=trust_account(ACCT1),
                policies=[inline_policy("p", stmt("Allow", "sts:AssumeRole", next_role))],
            )
        )
    snap = parse_snapshot(snapshot_dict(account_dict(ACCT1, principals=principals)))
    t0 = time.monotonic()
    reach = compute_reach(snap, Evaluator(snap))
    elapsed = time.monotonic() - t0
    assert len(reach) == 300
    assert elapsed < 10.0
