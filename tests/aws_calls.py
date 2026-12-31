"""Record AWS API calls and check them against the collector's published policy."""

from __future__ import annotations

from typing import Any

from lastcopy.collect import POLICY

_OP_TO_IAM: dict[tuple[str, str], str] = {
    ("s3", "ListBuckets"): "s3:ListAllMyBuckets",
    ("s3", "GetBucketEncryption"): "s3:GetEncryptionConfiguration",
    ("s3", "GetObjectLockConfiguration"): "s3:GetBucketObjectLockConfiguration",
    ("s3", "GetBucketReplication"): "s3:GetReplicationConfiguration",
}


def policy_actions() -> set[str]:
    actions: set[str] = set()
    for stmt in POLICY["Statement"]:
        act = stmt["Action"]
        if isinstance(act, str):
            actions.add(act)
        else:
            actions.update(act)
    return actions


def attach_call_recorder(session: Any) -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []

    def _on_before_call(model, **kwargs) -> None:
        calls.append((model.service_model.service_name, model.name))

    session.events.register("before-call", _on_before_call)
    return calls


def assert_calls_readonly_and_in_policy(calls: list[tuple[str, str]]) -> None:
    allowed = policy_actions()
    assert calls, "expected at least one AWS API call to be recorded"
    for service, op in calls:
        assert op.startswith(("Get", "List", "Describe", "Head")), (
            f"Non-read-only AWS operation called: {service}:{op}"
        )
        iam_action = _OP_TO_IAM.get((service, op), f"{service}:{op}")
        assert iam_action in allowed, (
            f"AWS operation {service}:{op} ({iam_action}) is not covered by POLICY"
        )
