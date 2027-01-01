"""Takeover through CloudFormation StackSets and IAM Identity Center."""

from __future__ import annotations

import copy
import itertools

import pytest

from lastcopy.engine import Analysis, analyze
from lastcopy.iam import Access, Evaluator
from lastcopy.model import SnapshotError, merge_snapshots, parse_snapshot
from lastcopy.org import IDENTITY_CENTER, STACKSETS, OrgMap
from lastcopy.reach import compute_reach
from lastcopy.remedy import plan_fixes
from lastcopy.report import render_html, render_text
from tests.builders import (
    ACCT1,
    ACCT2,
    account_dict,
    inline_policy,
    policy_doc,
    role_dict,
    rp_dict,
    s3_dict,
    snapshot_dict,
    stmt,
    trust_account,
    trust_principal,
    trust_service,
    user_dict,
    vault_dict,
)

MGMT = "999999999999"
DEPLOY = ["cloudformation:CreateStackSet", "cloudformation:CreateStackInstances"]
BOTH_ON = {"trusted": [STACKSETS, IDENTITY_CENTER], "delegated_admins": {}}


def _user(account_id: str, *actions: str, resource="*") -> dict:
    return user_dict("eve", account_id, policies=[inline_policy("p", stmt("Allow", list(actions), resource))])


def _analyze(*accounts: dict) -> Analysis:
    return analyze(parse_snapshot(snapshot_dict(*accounts)))


def _member(account_id: str = ACCT1, **kwargs) -> dict:
    """A member account with one bucket that nobody inside it can touch."""
    kwargs.setdefault("principals", [user_dict("reader", account_id)])
    kwargs.setdefault("stores", [s3_dict(f"bkt-{account_id}")])
    kwargs.setdefault("org_member", True)
    kwargs.setdefault("management_account_id", MGMT)
    kwargs.setdefault("delegated_admin_for", [])
    return account_dict(account_id, **kwargs)


def _mgmt(*principals: dict, **kwargs) -> dict:
    kwargs.setdefault("org_services", BOTH_ON)
    return account_dict(
        MGMT, "mgmt", org_member=False, management_account_id=MGMT, principals=list(principals), **kwargs
    )


def _verdict(*accounts: dict) -> str:
    return _analyze(*accounts).stores[0].verdict


def _level(start_arn: str, target_arn: str, *accounts: dict) -> Access:
    snap = parse_snapshot(snapshot_dict(*accounts))
    footholds = compute_reach(snap, Evaluator(snap))[start_arn]
    return max((f.access for f in footholds if f.principal.arn == target_arn), default=Access.NO)


# --- StackSets with service-managed permissions ---


def test_management_account_stackset_erases_member_store() -> None:
    res = _analyze(_member(), _mgmt(_user(MGMT, *DEPLOY)))
    assert res.stores[0].verdict == "erasable"
    text = render_text(res, None, color=False)
    assert f"uses CloudFormation StackSets to create an administrator in account {ACCT1}" in text


def test_stackset_needs_both_actions_and_update_alone_is_conditional() -> None:
    assert _verdict(_member(), _mgmt(_user(MGMT, DEPLOY[0]))) == "survives"
    assert _verdict(_member(), _mgmt(_user(MGMT, "cloudformation:UpdateStackSet"))) == "conditional"


def test_stackset_trusted_access_off_unknown_or_switchable() -> None:
    off = {"trusted": [], "delegated_admins": {}}
    unknown = {"trusted": None, "delegated_admins": {}}
    enable = ["cloudformation:ActivateOrganizationsAccess", "organizations:EnableAWSServiceAccess"]
    assert _verdict(_member(), _mgmt(_user(MGMT, *DEPLOY), org_services=off)) == "survives"
    assert _verdict(_member(), _mgmt(_user(MGMT, *DEPLOY, *enable), org_services=off)) == "erasable"
    assert _verdict(_member(), _mgmt(_user(MGMT, *DEPLOY, enable[0]), org_services=off)) == "conditional"
    assert _verdict(_member(), _mgmt(_user(MGMT, *DEPLOY), org_services=unknown)) == "conditional"
    assert _verdict(_member(), _mgmt(_user(MGMT, *DEPLOY), org_services=None)) == "conditional"


def test_delegated_administrator_known_unknown_and_known_not() -> None:
    attacker = {"principals": [_user(ACCT2, *DEPLOY)], "stores": []}
    known = _member(ACCT2, delegated_admin_for=[STACKSETS], **attacker)
    unknown = _member(ACCT2, delegated_admin_for=None, **attacker)
    not_one = _member(ACCT2, delegated_admin_for=[], **attacker)
    assert _verdict(_member(), known) == "erasable"
    assert _verdict(_member(), unknown) == "conditional"
    assert _verdict(_member(), not_one) == "survives"

    # The organisation's own list settles it. If files disagree, the claim of power wins.
    listed = {"trusted": [STACKSETS], "delegated_admins": {ACCT2: [STACKSETS]}}
    empty = {"trusted": [STACKSETS], "delegated_admins": {}}
    assert _verdict(_member(), unknown, _mgmt(org_services=listed)) == "erasable"
    assert _verdict(_member(), unknown, _mgmt(org_services=empty)) == "survives"
    assert _verdict(_member(), not_one, _mgmt(org_services=listed)) == "erasable"
    assert _verdict(_member(), known, _mgmt(org_services=empty)) == "erasable"


def test_delegated_administrator_can_take_over_its_own_account() -> None:
    acct = _member(principals=[_user(ACCT1, *DEPLOY)], delegated_admin_for=[STACKSETS])
    assert _verdict(acct) == "erasable"


def test_registering_a_delegated_administrator_is_conditional() -> None:
    register = "organizations:RegisterDelegatedAdministrator"
    # Register an account the attacker already controls, or one invited for the purpose.
    helper = role_dict(
        "helper", ACCT2, policies=[inline_policy("a", stmt("Allow", "*", "*"))], trust=trust_account(MGMT)
    )
    second = _member(ACCT2, principals=[helper], stores=[])
    eve = _user(MGMT, register, "sts:AssumeRole")
    res = _analyze(_member(), second, _mgmt(eve))
    assert res.stores[0].verdict == "conditional"
    assert "registers a delegated administrator" in render_text(res, None, color=False)
    assert _verdict(_member(), _mgmt(_user(MGMT, "organizations:*"))) == "conditional"

    # Only the management account can register one.
    member_eve = _member(ACCT2, principals=[_user(ACCT2, register)], stores=[])
    assert _verdict(_member(), member_eve, _mgmt()) == "survives"


def test_conflicting_trusted_access_does_not_depend_on_file_order() -> None:
    stale = _member(org_services={"trusted": [], "delegated_admins": {}})
    current = _mgmt(_user(MGMT, *DEPLOY))
    assert _verdict(stale, current) == "erasable"
    assert _analyze(current, stale).stores[0].verdict == "erasable"


def test_short_stacksets_service_name_also_means_trusted_access() -> None:
    short = {"trusted": ["stacksets.cloudformation.amazonaws.com"], "delegated_admins": {}}
    assert _verdict(_member(), _mgmt(_user(MGMT, *DEPLOY), org_services=short)) == "erasable"


def test_accounts_outside_the_organisation_are_not_linked() -> None:
    attacker = _user(MGMT, "cloudformation:*", "sso:*", "sso-directory:*", "organizations:*")
    other_org = _member(management_account_id="888888888888")
    no_org = _member(org_member=False, management_account_id=None)
    assert _verdict(other_org, _mgmt(attacker)) == "survives"
    assert _verdict(no_org, _mgmt(attacker)) == "survives"


def test_unknown_organisation_is_conditional_not_survives() -> None:
    unknown = {"org_member": None, "management_account_id": None, "delegated_admin_for": None}
    attacker = _member(ACCT2, principals=[_user(ACCT2, *DEPLOY)], stores=[], **unknown)
    assert _verdict(_member(**unknown), attacker) == "conditional"


@pytest.mark.parametrize("actions", [["organizations:RegisterDelegatedAdministrator"], DEPLOY])
@pytest.mark.parametrize("target_member", [None, True])
@pytest.mark.parametrize("delegated", [None, []])
def test_account_that_may_be_the_management_account_is_conditional(
    actions: list[str], target_member: bool | None, delegated: list[str] | None
) -> None:
    target = _member(org_member=target_member, management_account_id=None)
    maybe_mgmt = _member(
        ACCT2,
        org_member=None,
        management_account_id=None,
        delegated_admin_for=delegated,
        principals=[_user(ACCT2, *actions)],
        stores=[],
    )
    assert _verdict(target, maybe_mgmt) == "conditional"


def test_account_known_not_to_be_the_management_account_cannot_register() -> None:
    # The target names another management account, so this unknown account is not it.
    other = _member(
        ACCT2,
        org_member=None,
        management_account_id=None,
        principals=[_user(ACCT2, "organizations:RegisterDelegatedAdministrator")],
        stores=[],
    )
    assert _verdict(_member(), other) == "survives"


def test_stacksets_do_not_deploy_to_the_management_account() -> None:
    mgmt = _mgmt(_user(MGMT, *DEPLOY), stores=[s3_dict("mgmt-bkt")])
    assert _verdict(mgmt, _member()) == "survives"


def test_member_scps_still_bind_the_admin_a_stackset_creates() -> None:
    scps = [[policy_doc(stmt("Allow", "*", "*"), stmt("Deny", ["s3:*", "organizations:LeaveOrganization"], "*"))]]
    assert _verdict(_member(scps=scps), _mgmt(_user(MGMT, *DEPLOY))) == "survives"


# --- StackSets with self-managed permissions ---


def test_self_managed_stackset_reaches_execution_role_in_other_account() -> None:
    no_org = {"org_member": False, "management_account_id": None}
    admin_role = role_dict(
        "AWSCloudFormationStackSetAdministrationRole",
        ACCT2,
        policies=[inline_policy("a", stmt("Allow", "sts:AssumeRole", "arn:aws:iam::*:role/AWSCloudFormationStackSetExecutionRole"))],
        trust=trust_service("cloudformation.amazonaws.com"),
    )
    exec_role = role_dict(
        "AWSCloudFormationStackSetExecutionRole",
        ACCT1,
        policies=[inline_policy("x", stmt("Allow", "*", "*"))],
        trust=trust_principal(admin_role["arn"]),
    )
    # A credential for the execution role itself would do, so look at eve's reach only.
    def level(*actions: str) -> Access:
        eve = _user(ACCT2, *actions)
        return _level(
            eve["arn"],
            exec_role["arn"],
            _member(principals=[exec_role], **no_org),
            _member(ACCT2, principals=[eve, admin_role], stores=[], **no_org),
        )

    assert level(*DEPLOY, "iam:PassRole") == Access.YES
    assert level(*DEPLOY) == Access.NO
    assert level("cloudformation:UpdateStackSet", "iam:PassRole") == Access.MAYBE


# --- IAM Identity Center ---

_SSO = "aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_Ops_0123456789abcdef"


def _sso_role(account_id: str = ACCT1, *, statements=None, **kwargs) -> dict:
    return role_dict(
        "AWSReservedSSO_Ops_0123456789abcdef",
        account_id,
        arn=f"arn:aws:iam::{account_id}:role/{_SSO}",
        policies=[inline_policy("AwsSSOInlinePolicy", *(statements or [stmt("Allow", "s3:List*", "*")]))],
        trust=policy_doc(
            stmt("Allow", "sts:AssumeRoleWithSAML", None, principal={"Federated": f"arn:aws:iam::{account_id}:saml-provider/x"})
        ),
        **kwargs,
    )


def test_identity_center_assignment_is_conditional() -> None:
    res = _analyze(_member(), _mgmt(_user(MGMT, "sso:CreateAccountAssignment")))
    assert res.stores[0].verdict == "conditional"
    text = render_text(res, None, color=False)
    assert f"uses IAM Identity Center to give itself administrator access to account {ACCT1}" in text


def test_identity_center_assignment_limited_to_other_accounts() -> None:
    resources = [f"arn:aws:sso:::account/{ACCT2}", "arn:aws:sso:::permissionSet/*", "arn:aws:sso:::instance/*"]
    eve = _user(MGMT, "sso:CreateAccountAssignment", resource=resources)
    assert _verdict(_member(), _mgmt(eve)) == "survives"
    assert _verdict(_member(ACCT2), _mgmt(eve)) == "conditional"


@pytest.mark.parametrize(
    "action",
    ["identitystore:CreateGroupMembership", "sso-directory:AddMemberToGroup", "sso-directory:UpdatePassword"],
)
def test_directory_changes_reach_existing_identity_center_roles(action: str) -> None:
    eve = _user(MGMT, action)
    role = _sso_role()
    assert _level(eve["arn"], role["arn"], _member(principals=[role]), _mgmt(eve)) == Access.MAYBE


def test_delegated_identity_center_admin_and_the_management_account() -> None:
    def level(action: str, target: str) -> Access:
        eve = _user(ACCT2, action)
        return _level(
            eve["arn"],
            target,
            _member(ACCT2, principals=[eve], delegated_admin_for=[IDENTITY_CENTER], stores=[]),
            _mgmt(_sso_role(MGMT), org_services=None),
        )

    mgmt_role = f"arn:aws:iam::{MGMT}:role/{_SSO}"
    # Groups that open the management account can be changed; its assignments cannot.
    assert level("identitystore:CreateGroupMembership", mgmt_role) == Access.MAYBE
    assert level("sso:CreateAccountAssignment", f"lastcopy-synthetic-admin:{MGMT}") == Access.NO


def test_permission_set_edit_elevates_the_attackers_own_identity_center_role() -> None:
    edit = ["sso:PutInlinePolicyToPermissionSet", "sso:ProvisionPermissionSet"]
    own = _mgmt(_sso_role(MGMT, statements=[stmt("Allow", edit, "*")]), stores=[s3_dict("mgmt-bkt")])
    assert _verdict(own) == "erasable"
    half = _mgmt(_sso_role(MGMT, statements=[stmt("Allow", edit[:1], "*")]), stores=[s3_dict("mgmt-bkt")])
    assert _verdict(half) == "survives"
    # Allowed on one permission set only: we cannot tell which role that is.
    one = _mgmt(
        _sso_role(MGMT, statements=[stmt("Allow", edit, "arn:aws:sso:::permissionSet/ssoins-1/ps-1")]),
        stores=[s3_dict("mgmt-bkt")],
    )
    assert _verdict(one) == "conditional"


def test_permission_set_edit_removes_deny_and_boundary() -> None:
    actions = ["sso:PutInlinePolicyToPermissionSet", "sso:ProvisionPermissionSet"]
    statements = [stmt("Allow", actions, "*"), stmt("Deny", "s3:Delete*", "*"), stmt("Deny", "s3:Put*", "*")]
    boundary = policy_doc(stmt("Allow", actions, "*"))
    denied = _mgmt(_sso_role(MGMT, statements=statements), stores=[s3_dict("b")])
    assert _verdict(denied) == "erasable"
    bounded = _mgmt(_sso_role(MGMT, statements=statements, boundary=boundary), stores=[s3_dict("b")])
    assert _verdict(bounded) == "survives"
    # The boundary allows its own removal, and the role can grant itself the rest.
    boundary = policy_doc(stmt("Allow", "sso:*", "*"))
    unbounded = _mgmt(_sso_role(MGMT, statements=statements, boundary=boundary), stores=[s3_dict("b")])
    assert _verdict(unbounded) == "erasable"


# --- Notes, snapshot format and everything built on it ---


def test_note_when_an_administrator_account_is_not_in_the_snapshot() -> None:
    def notes(*accounts: dict) -> str:
        return " ".join(_analyze(*accounts).stores[0].notes)

    assert f"management account {MGMT}" in notes(_member())
    assert "the management account (unknown)" in notes(_member(management_account_id=None))
    assert "Not checked" not in notes(_member(org_member=False, management_account_id=None))
    assert "Not checked" not in notes(_member(), _mgmt())
    # Unknown is not the same as none.
    assert "any delegated administrators" in notes(_member(), _mgmt(org_services=None))
    assert "any delegated administrators" in notes(
        _member(), _mgmt(org_services={"trusted": [], "delegated_admins": None})
    )
    assert "membership unknown" in notes(_member(org_member=None, management_account_id=None))
    listed = {"trusted": None, "delegated_admins": {"444444444444": [STACKSETS], "555555555555": ["x"]}}
    with_admin = notes(_member(), _mgmt(org_services=listed))
    assert "delegated administrator 444444444444" in with_admin
    assert "555555555555" not in with_admin


def test_no_note_when_a_lock_protects_the_store() -> None:
    bucket = s3_dict("bkt")
    vault = vault_dict(
        locked=True, lock_date="2026-12-01T00:00:00Z", recovery_points=[rp_dict("r", bucket["arn"])]
    )
    res = _analyze(_member(stores=[bucket], vaults=[vault]))
    assert res.stores[0].basis == "immutable"
    assert not res.stores[0].notes


def test_new_fields_are_optional_validated_and_survive_merge() -> None:
    raw = snapshot_dict(_member(delegated_admin_for=[STACKSETS]))
    other = snapshot_dict(_mgmt())
    merged = merge_snapshots([parse_snapshot(raw), parse_snapshot(other)])
    assert merged.accounts[0].delegated_admin_for == [STACKSETS]
    assert merged.accounts[1].org_services is not None
    assert merged.accounts[1].org_services.trusted == [STACKSETS, IDENTITY_CENTER]

    old = copy.deepcopy(raw)
    del old["accounts"][0]["delegated_admin_for"]
    del old["accounts"][0]["org_services"]
    parsed = parse_snapshot(old).accounts[0]
    assert parsed.delegated_admin_for is None and parsed.org_services is None

    for field_name, bad in (
        ("delegated_admin_for", "sso.amazonaws.com"),
        ("delegated_admin_for", [1]),
        ("org_services", []),
        ("org_services", {"trusted": "x"}),
        ("org_services", {"delegated_admins": {ACCT1: "x"}}),
    ):
        broken = copy.deepcopy(raw)
        broken["accounts"][0][field_name] = bad
        with pytest.raises(SnapshotError, match=field_name):
            parse_snapshot(broken)


def test_fix_planning_keeps_the_organisation_routes() -> None:
    bucket = s3_dict("bkt")
    member = _member(stores=[bucket], vaults=[vault_dict(recovery_points=[rp_dict("r", bucket["arn"])])])
    analysis = _analyze(member, _mgmt(_user(MGMT, *DEPLOY)))
    plan = plan_fixes(analysis)
    assert analysis.stores[0].verdict == "erasable"
    assert plan.fixes[0].title.startswith("Compliance-lock backup vault")
    assert "StackSets" in render_html(analysis, plan)


def test_forgetting_a_fact_never_turns_power_into_safety() -> None:
    facts = {
        "org_member": [True, False],
        "management_account_id": [MGMT, "888888888888"],
        "delegated_admin_for": [[], [STACKSETS]],
        "org_services": [BOTH_ON, {"trusted": [], "delegated_admins": {ACCT2: [STACKSETS]}}],
    }

    def powers(first: dict, second: dict) -> dict[tuple[str, str], Access]:
        org = OrgMap(
            parse_snapshot(snapshot_dict(account_dict(ACCT1, **first), account_dict(ACCT2, **second)))
        )
        pairs = itertools.product((ACCT1, ACCT2), repeat=2)
        return {(a, b): org.administers(a, STACKSETS, b) for a, b in pairs}

    states = [dict(zip(facts, values)) for values in itertools.product(*facts.values())]
    for first, second in itertools.product(states, repeat=2):
        if {first["org_member"], second["org_member"]} == {True, False}:
            continue
        known = powers(first, second)
        for names in (["org_member"], ["management_account_id"], ["delegated_admin_for", "org_services"]):
            forgotten = dict.fromkeys(names)
            blank = powers({**first, **forgotten}, {**second, **forgotten})
            for pair, access in known.items():
                assert access == Access.NO or blank[pair] > Access.NO, (first, second, names, pair)
