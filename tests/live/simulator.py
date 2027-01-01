"""Compare our policy evaluator with AWS's own IAM policy simulator."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from lastcopy.iam import Access, Evaluator, Resource
from lastcopy.model import Principal, Snapshot

# One harmful action per kind of store, and the resource it acts on.
_STORE_ACTIONS = {
    "s3": ("s3:DeleteObjectVersion", "/lastcopy-probe"),
    "rds": ("rds:DeleteDBInstance", ""),
    "dynamodb": ("dynamodb:DeleteTable", ""),
    "ebs": ("ec2:DeleteVolume", ""),
}
_ACCOUNT_ACTIONS = (
    "iam:CreateUser",
    "iam:PassRole",
    "iam:PutRolePolicy",
    "sts:AssumeRole",
    "backup:DeleteRecoveryPoint",
    "kms:ScheduleKeyDeletion",
    "cloudformation:CreateStackSet",
    "sso:CreateAccountAssignment",
)


@dataclass(frozen=True)
class Difference:
    """One question to which lastcopy and AWS give answers that cannot both be right."""

    principal_arn: str
    action: str
    resource: str
    ours: Access
    aws: str

    @property
    def unsafe(self) -> bool:
        """True if AWS allows something that lastcopy calls impossible."""
        return self.ours == Access.NO


def probes(snapshot: Snapshot, max_principals: int) -> Iterator[tuple[Principal, str, str]]:
    """Yield (principal, action, resource ARN) questions about the first account."""
    acct = snapshot.accounts[0]
    targets = [(action, "*") for action in _ACCOUNT_ACTIONS]
    seen_types: set[str] = set()
    for store in acct.stores:
        if store.type not in seen_types:
            seen_types.add(store.type)
            action, suffix = _STORE_ACTIONS[store.type]
            targets.append((action, store.arn + suffix))
    candidates = [p for p in acct.principals if ":role/aws-service-role/" not in p.arn]
    for principal in candidates[:max_principals]:
        for action, arn in targets:
            yield principal, action, arn


def compare(iam: Any, snapshot: Snapshot, max_principals: int = 25) -> tuple[int, list[Difference]]:
    """Ask both evaluators the same questions. Returns (questions asked, differences).

    Only identity policies, boundaries and SCPs are compared. MAYBE agrees with either answer.
    """
    evaluator = Evaluator(snapshot)
    acct_id = snapshot.accounts[0].account_id
    asked = 0
    differences: list[Difference] = []
    for principal, action, arn in probes(snapshot, max_principals):
        asked += 1
        reply = iam.simulate_principal_policy(
            PolicySourceArn=principal.arn, ActionNames=[action], ResourceArns=[arn]
        )
        aws = reply["EvaluationResults"][0]["EvalDecision"]
        ours = evaluator.access(
            principal, action, Resource(arn=arn, account_id=acct_id, policy=None, kind="other")
        )
        if (ours == Access.NO and aws == "allowed") or (ours == Access.YES and aws != "allowed"):
            differences.append(Difference(principal.arn, action, arn, ours, aws))
    return asked, differences
