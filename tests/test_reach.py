"""Tests for credential reachability graph computation."""

from __future__ import annotations

import time

from lastcopy.iam import Access, Evaluator, Resource
from lastcopy.model import parse_snapshot
from lastcopy.reach import compute_reach, is_synthetic_admin, synthetic_admin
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


def _fh_full_map(reach, start_arn: str) -> dict[tuple[str, bool, bool], object]:
    return {(fh.principal.arn, fh.elevated, fh.ignore_scps): fh for fh in reach[start_arn]}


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


def test_excluded_control_plane_starting_roles_still_reachable() -> None:
    r_backup = role_dict(
        "backup-svc",
        ACCT1,
        trust=trust_service("backup.amazonaws.com"),
        policies=[inline_policy("p", stmt("Allow", "s3:*", "*"))],
    )
    r_ec2 = role_dict(
        "ec2-svc",
        ACCT1,
        trust=trust_service("ec2.amazonaws.com"),
    )
    u_rewriter = user_dict(
        "rewriter",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", "iam:UpdateAssumeRolePolicy", r_backup["arn"]))],
    )
    snap = parse_snapshot(
        snapshot_dict(account_dict(ACCT1, principals=[r_backup, r_ec2, u_rewriter]))
    )
    reach = compute_reach(snap, Evaluator(snap))
    assert r_backup["arn"] not in reach
    assert r_ec2["arn"] in reach
    assert (r_backup["arn"], False) in _fh_map(reach, u_rewriter["arn"])


def test_pass_role_expanded_services() -> None:
    cases = [
        ("cloudformation", "cloudformation.amazonaws.com", ["cloudformation:CreateStack"]),
        ("ecs", "ecs-tasks.amazonaws.com", ["ecs:RegisterTaskDefinition", "ecs:RunTask"]),
        ("glue", "glue.amazonaws.com", ["glue:CreateJob", "glue:StartJobRun"]),
        ("codebuild", "codebuild.amazonaws.com", ["codebuild:CreateProject", "codebuild:StartBuild"]),
        ("sagemaker", "sagemaker.amazonaws.com", ["sagemaker:CreateNotebookInstance"]),
        ("states", "states.amazonaws.com", ["states:CreateStateMachine", "states:StartExecution"]),
        ("ssm", "ssm.amazonaws.com", ["ssm:StartAutomationExecution"]),
    ]
    principals = []
    for tag, svc, acts in cases:
        principals.append(
            user_dict(
                f"u-{tag}",
                ACCT1,
                policies=[inline_policy("p", stmt("Allow", ["iam:PassRole", *acts], "*"))],
            )
        )
        principals.append(role_dict(f"r-{tag}", ACCT1, trust=trust_service(svc)))
    snap = parse_snapshot(snapshot_dict(account_dict(ACCT1, principals=principals)))
    reach = compute_reach(snap, Evaluator(snap))
    for tag, _, _ in cases:
        u_arn = f"arn:aws:iam::{ACCT1}:user/u-{tag}"
        r_arn = f"arn:aws:iam::{ACCT1}:role/r-{tag}"
        assert _fh_map(reach, u_arn)[(r_arn, False)].access == Access.YES


def test_hijack_running_code_edges() -> None:
    cases = [
        ("lam", "lambda.amazonaws.com", "lambda:UpdateFunctionCode"),
        ("ssm-cmd", "ec2.amazonaws.com", "ssm:SendCommand"),
        ("ssm-sess", "ec2.amazonaws.com", "ssm:StartSession"),
        ("ecs-exec", "ecs-tasks.amazonaws.com", "ecs:ExecuteCommand"),
        ("cfn-upd", "cloudformation.amazonaws.com", "cloudformation:UpdateStack"),
        ("glue-upd", "glue.amazonaws.com", "glue:UpdateJob"),
        ("cb-upd", "codebuild.amazonaws.com", "codebuild:UpdateProject"),
    ]
    principals = []
    for tag, svc, act in cases:
        principals.append(
            user_dict(f"u-{tag}", ACCT1, policies=[inline_policy("p", stmt("Allow", act, "*"))])
        )
        principals.append(role_dict(f"r-{tag}", ACCT1, trust=trust_service(svc)))
    snap = parse_snapshot(snapshot_dict(account_dict(ACCT1, principals=principals)))
    reach = compute_reach(snap, Evaluator(snap))
    for tag, _, _ in cases:
        u_arn = f"arn:aws:iam::{ACCT1}:user/u-{tag}"
        r_arn = f"arn:aws:iam::{ACCT1}:role/r-{tag}"
        assert _fh_map(reach, u_arn)[(r_arn, False)].access == Access.MAYBE


def test_group_set_default_version_and_add_user_to_group_elevation() -> None:
    grp_arn = f"arn:aws:iam::{ACCT1}:group/devs"
    cust_pol_arn = f"arn:aws:iam::{ACCT1}:policy/AppPol"

    u_grp_known = user_dict(
        "grp-known",
        ACCT1,
        groups=[grp_arn],
        policies=[inline_policy("p", stmt("Allow", "iam:PutGroupPolicy", grp_arn))],
    )
    u_grp_null = user_dict(
        "grp-null",
        ACCT1,
        groups=None,
        policies=[inline_policy("p", stmt("Allow", "iam:PutGroupPolicy", grp_arn))],
    )
    u_set_def = user_dict(
        "set-def",
        ACCT1,
        policies=[
            inline_policy("p", stmt("Allow", "iam:SetDefaultPolicyVersion", cust_pol_arn)),
            inline_policy("app", stmt("Allow", "s3:GetObject", "*"), arn=cust_pol_arn),
        ],
    )
    u_add_grp = user_dict(
        "add-grp",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", "iam:AddUserToGroup", "*"))],
    )

    snap = parse_snapshot(
        snapshot_dict(account_dict(ACCT1, principals=[u_grp_known, u_grp_null, u_set_def, u_add_grp]))
    )
    reach = compute_reach(snap, Evaluator(snap))
    assert _fh_map(reach, u_grp_known["arn"])[(u_grp_known["arn"], True)].access == Access.YES
    assert _fh_map(reach, u_grp_null["arn"])[(u_grp_null["arn"], True)].access == Access.MAYBE
    assert _fh_map(reach, u_set_def["arn"])[(u_set_def["arn"], True)].access == Access.MAYBE
    assert _fh_map(reach, u_add_grp["arn"])[(u_add_grp["arn"], True)].access == Access.MAYBE


def test_synthetic_admin_never_starting_and_non_arn_identity() -> None:
    syn = synthetic_admin(ACCT1)
    assert not syn.arn.startswith("arn:")
    assert syn.name == f"new admin in {ACCT1}"
    assert is_synthetic_admin(syn)

    real_spoof = user_dict("lastcopy-synthetic-admin", ACCT1)
    u_create = user_dict(
        "creator",
        ACCT1,
        policies=[
            inline_policy(
                "p",
                stmt(
                    "Allow",
                    ["iam:CreateUser", "iam:AttachUserPolicy", "iam:CreateAccessKey"],
                    f"arn:aws:iam::{ACCT1}:user/new-*",
                ),
            )
        ],
    )
    u_free = user_dict(
        "freer",
        ACCT1,
        policies=[
            inline_policy(
                "p",
                stmt("Allow", "*", "*"),
                stmt("Deny", "rds:DeleteDBSnapshot", "*"),
            )
        ],
        boundary=policy_doc(stmt("Allow", "iam:*", "*")),
    )
    snap = parse_snapshot(snapshot_dict(account_dict(ACCT1, principals=[real_spoof, u_create, u_free])))
    reach = compute_reach(snap, Evaluator(snap))
    assert syn.arn not in reach
    assert not is_synthetic_admin(next(p for p in snap.accounts[0].principals if p.name == "lastcopy-synthetic-admin"))
    assert _fh_map(reach, u_create["arn"])[(syn.arn, False)].access == Access.YES
    assert _fh_map(reach, u_free["arn"])[(syn.arn, False)].access == Access.YES
    # Real user named lastcopy-synthetic-admin has no special rights and gains nothing from synthetic_admin.
    assert [fh for fh in reach[real_spoof["arn"]] if fh.access == Access.YES] == [
        next(fh for fh in reach[real_spoof["arn"]] if fh.principal.arn == real_spoof["arn"])
    ]


def test_lift_scps_through_management_account() -> None:
    mgmt_id = "333333333333"
    u_mgmt = user_dict(
        "mgmt-admin",
        mgmt_id,
        policies=[inline_policy("admin", stmt("Allow", "*", "*"))],
    )
    r_member = role_dict(
        "member-ops",
        ACCT1,
        trust=trust_account(mgmt_id),
        policies=[inline_policy("s3", stmt("Allow", "s3:*", "*"))],
    )
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(mgmt_id, "mgmt", org_member=False, principals=[u_mgmt]),
            account_dict(
                ACCT1,
                "member",
                org_member=True,
                management_account_id=mgmt_id,
                scps=[[policy_doc(stmt("Allow", "*", "*"), stmt("Deny", "s3:*", "*"))]],
                principals=[r_member],
            ),
        )
    )
    reach = compute_reach(snap, Evaluator(snap))
    fhs = _fh_full_map(reach, u_mgmt["arn"])
    assert (r_member["arn"], False, True) in fhs
    fh = fhs[(r_member["arn"], False, True)]
    assert fh.access == Access.YES
    assert any("lifts SCPs" in s for s in fh.steps)


def test_pass_role_scheduler_and_events_keep_starting_exclusion() -> None:
    r_sched = role_dict("sched-exec", ACCT1, trust=trust_service("scheduler.amazonaws.com"))
    r_events = role_dict("events-exec", ACCT1, trust=trust_service("events.amazonaws.com"))
    u_sched = user_dict(
        "u-sched",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", ["iam:PassRole", "scheduler:CreateSchedule"], "*"))],
    )
    u_events = user_dict(
        "u-events",
        ACCT1,
        policies=[
            inline_policy("p", stmt("Allow", ["iam:PassRole", "events:PutRule", "events:PutTargets"], "*"))
        ],
    )
    snap = parse_snapshot(
        snapshot_dict(account_dict(ACCT1, principals=[r_sched, r_events, u_sched, u_events]))
    )
    reach = compute_reach(snap, Evaluator(snap))
    assert r_sched["arn"] not in reach
    assert r_events["arn"] not in reach
    assert _fh_map(reach, u_sched["arn"])[(r_sched["arn"], False)].access == Access.YES
    assert _fh_map(reach, u_events["arn"])[(r_events["arn"], False)].access == Access.YES


def test_create_login_profile_and_add_user_plus_put_group_policy_full_strength() -> None:
    u_login = user_dict(
        "login-maker",
        ACCT1,
        policies=[
            inline_policy(
                "p",
                stmt("Allow", ["iam:CreateUser", "iam:PutUserPolicy", "iam:CreateLoginProfile"], "*"),
            )
        ],
    )
    u_grp_combo = user_dict(
        "grp-combo",
        ACCT1,
        groups=[],
        policies=[
            inline_policy("p", stmt("Allow", ["iam:AddUserToGroup", "iam:PutGroupPolicy"], "*"))
        ],
    )
    snap = parse_snapshot(snapshot_dict(account_dict(ACCT1, principals=[u_login, u_grp_combo])))
    reach = compute_reach(snap, Evaluator(snap))
    syn = synthetic_admin(ACCT1)
    assert _fh_map(reach, u_login["arn"])[(syn.arn, False)].access == Access.YES
    assert _fh_map(reach, u_grp_combo["arn"])[(u_grp_combo["arn"], True)].access == Access.YES


def test_leave_organization_lifts_member_scps_at_maybe() -> None:
    u = user_dict(
        "leaver",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", "*", "*"))],
    )
    scp = [[policy_doc(stmt("Allow", "*", "*"), stmt("Deny", "s3:*", "*"))]]
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, org_member=True, management_account_id="333333333333", scps=scp, principals=[u])
        )
    )
    reach = compute_reach(snap, Evaluator(snap))
    fhs = _fh_full_map(reach, u["arn"])
    assert (u["arn"], False, True) in fhs
    assert fhs[(u["arn"], False, True)].access == Access.MAYBE
    assert any("LeaveOrganization" in s for s in fhs[(u["arn"], False, True)].steps)


def test_put_policy_removes_inline_denies_and_set_default_version_boundary_maybe() -> None:
    pb_arn = f"arn:aws:iam::{ACCT1}:policy/TeamBoundary"
    grp_arn = f"arn:aws:iam::{ACCT1}:group/eng"

    # PutUserPolicy overwrites inline Deny on user (denies_removed=True)
    u_put_inline = user_dict(
        "put-inline",
        ACCT1,
        groups=[],
        policies=[
            inline_policy(
                "p",
                stmt("Allow", ["s3:*", "iam:PutUserPolicy"], "*"),
                stmt("Deny", "s3:DeleteObject", "*"),
            )
        ],
    )
    # PutGroupPolicy overwrites group inline Deny
    u_put_grp = user_dict(
        "put-grp",
        ACCT1,
        groups=[grp_arn],
        policies=[
            inline_policy("allow", stmt("Allow", ["s3:*", "iam:PutGroupPolicy"], "*")),
            {"name": "eng/deny-pol", "arn": None, "document": policy_doc(stmt("Deny", "s3:DeleteObject", "*"))},
        ],
    )
    # PutRolePolicy overwrites inline Deny on role
    r_put_inline = role_dict(
        "put-role",
        ACCT1,
        trust=trust_account(ACCT1),
        policies=[
            inline_policy(
                "p",
                stmt("Allow", ["s3:*", "iam:PutRolePolicy"], "*"),
                stmt("Deny", "s3:DeleteObject", "*"),
            )
        ],
    )
    # SetDefaultPolicyVersion on boundary_arn gives boundary_removed at MAYBE
    u_sdv_bnd = user_dict(
        "sdv-bnd",
        ACCT1,
        policies=[inline_policy("p", stmt("Allow", "*", "*"))],
        boundary=policy_doc(stmt("Allow", "iam:SetDefaultPolicyVersion", pb_arn)),
        boundary_arn=pb_arn,
    )

    snap = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, principals=[u_put_inline, u_put_grp, r_put_inline, u_sdv_bnd])
        )
    )
    reach = compute_reach(snap, Evaluator(snap))

    assert any(
        fh.principal.arn == u_put_inline["arn"] and fh.denies_removed and fh.access == Access.YES
        for fh in reach[u_put_inline["arn"]]
    )
    assert any(
        fh.principal.arn == u_put_grp["arn"] and fh.denies_removed and fh.access == Access.YES
        for fh in reach[u_put_grp["arn"]]
    )
    assert any(
        fh.principal.arn == r_put_inline["arn"] and fh.denies_removed and fh.access == Access.YES
        for fh in reach[r_put_inline["arn"]]
    )
    assert any(
        fh.principal.arn == u_sdv_bnd["arn"] and fh.boundary_removed and fh.access == Access.MAYBE
        for fh in reach[u_sdv_bnd["arn"]]
    )


def test_scp_lifts_iterate_to_fixpoint() -> None:
    acct3 = "333333333333"
    mgmt1 = "444444444444"
    mgmt2 = "555555555555"

    # u1 starts in ACCT1 whose SCP denies sts:AssumeRole, so u1 must LeaveOrganization (MAYBE),
    # then assume r_m1 in mgmt1 -> DetachPolicy unlocks ACCT2 -> assume r_m2 in mgmt2 ->
    # DetachPolicy unlocks ACCT3 -> assume r3 in ACCT3!
    r3 = role_dict("r3", acct3, trust=trust_account(mgmt2))
    r_m2 = role_dict(
        "r-m2",
        mgmt2,
        trust=trust_account(ACCT2),
        policies=[inline_policy("a", stmt("Allow", "*", "*"))],
    )
    r2 = role_dict(
        "r2",
        ACCT2,
        trust=trust_account(mgmt1),
        policies=[inline_policy("a", stmt("Allow", "*", "*"))],
    )
    r_m1 = role_dict(
        "r-m1",
        mgmt1,
        trust=trust_account(ACCT1),
        policies=[inline_policy("a", stmt("Allow", "*", "*"))],
    )
    u1 = user_dict("u1", ACCT1, policies=[inline_policy("a", stmt("Allow", "*", "*"))])

    deny_assume_scp = [[policy_doc(stmt("Allow", "*", "*"), stmt("Deny", "sts:AssumeRole", "*"))]]
    snap = parse_snapshot(
        snapshot_dict(
            account_dict(ACCT1, "a1", org_member=True, management_account_id=mgmt1, scps=deny_assume_scp, principals=[u1]),
            account_dict(ACCT2, "a2", org_member=True, management_account_id=mgmt1, scps=deny_assume_scp, principals=[r2]),
            account_dict(acct3, "a3", org_member=True, management_account_id=mgmt2, scps=deny_assume_scp, principals=[r3]),
            account_dict(mgmt1, "m1", org_member=False, principals=[r_m1]),
            account_dict(mgmt2, "m2", org_member=False, principals=[r_m2]),
        )
    )
    reach = compute_reach(snap, Evaluator(snap))
    fhs = _fh_full_map(reach, u1["arn"])
    assert (r3["arn"], False, True) in fhs
    assert fhs[(r3["arn"], False, True)].access == Access.MAYBE


def test_scp_lifts_scale_and_paths_name_only_the_lifts_they_use() -> None:
    ids = [str(100000000000 + i) for i in range(30)]
    hub = f"arn:aws:iam::{ids[0]}:role/hub"
    admin = [inline_policy("p", stmt("Allow", "*", "*"))]
    trust_hub = policy_doc(
        {"Effect": "Allow", "Principal": {"AWS": hub}, "Action": "sts:AssumeRole"}
    )
    trust_ec2 = policy_doc(
        {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    )
    accounts = []
    for i in ids:
        roles = [role_dict("admin", i, trust=trust_hub, policies=admin)]
        if i == ids[0]:
            roles.append(role_dict("hub", i, trust=trust_ec2, policies=admin))
        accounts.append(
            account_dict(
                i,
                org_member=True,
                management_account_id="999999999999",
                scps=[[policy_doc(stmt("Allow", "*", "*"), stmt("Deny", "rds:*", "*"))]],
                principals=roles,
            )
        )
    snap = parse_snapshot(snapshot_dict(*accounts))
    started = time.perf_counter()
    reach = compute_reach(snap, Evaluator(snap))
    assert time.perf_counter() - started < 20  # trying combinations would never finish

    target = f"arn:aws:iam::{ids[7]}:role/admin"
    lifted = [f for f in reach[hub] if f.principal.arn == target and f.ignore_scps]
    assert lifted and all(f.access == Access.MAYBE for f in lifted)
    leaves = [s for s in lifted[0].steps if "LeaveOrganization" in s]
    assert any(ids[7] in s for s in leaves)
    assert len(leaves) <= 2
