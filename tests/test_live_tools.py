"""Offline tests for the comparison used by the live check."""

from __future__ import annotations

from lastcopy.iam import Access
from lastcopy.model import parse_snapshot
from tests.builders import account_dict, inline_policy, s3_dict, snapshot_dict, stmt, user_dict
from tests.live.simulator import compare


class _FakeIam:
    def __init__(self, decision: str) -> None:
        self.decision = decision
        self.questions: list[tuple[str, str, str]] = []

    def simulate_principal_policy(self, *, PolicySourceArn, ActionNames, ResourceArns):
        self.questions.append((PolicySourceArn, ActionNames[0], ResourceArns[0]))
        return {"EvaluationResults": [{"EvalDecision": self.decision}]}


def _snapshot(*statements: dict):
    user = user_dict("u", policies=[inline_policy("p", *statements)] if statements else [])
    return parse_snapshot(snapshot_dict(account_dict(principals=[user], stores=[s3_dict("b")])))


def test_agreement_and_both_kinds_of_difference() -> None:
    admin = _snapshot(stmt("Allow", "*", "*"))
    nobody = _snapshot()
    asked, differences = compare(_FakeIam("allowed"), admin)
    assert asked == 9 and differences == []
    assert compare(_FakeIam("implicitDeny"), nobody)[1] == []

    missed = compare(_FakeIam("allowed"), nobody)[1]
    assert len(missed) == 9 and all(d.unsafe for d in missed)
    overstated = compare(_FakeIam("explicitDeny"), admin)[1]
    assert len(overstated) == 9 and not any(d.unsafe for d in overstated)


def test_maybe_agrees_with_either_answer() -> None:
    maybe = _snapshot(stmt("Allow", "*", "*", condition={"Bool": {"aws:x": "true"}}))
    assert compare(_FakeIam("allowed"), maybe)[1] == []
    assert compare(_FakeIam("implicitDeny"), maybe)[1] == []


def test_store_question_names_an_object_in_the_bucket() -> None:
    iam = _FakeIam("allowed")
    compare(iam, _snapshot(stmt("Allow", "*", "*")))
    assert iam.questions[-1][1:] == ("s3:DeleteObjectVersion", "arn:aws:s3:::b/lastcopy-probe")
    assert Access.NO < Access.MAYBE < Access.YES
