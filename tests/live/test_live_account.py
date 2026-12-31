"""Read-only check against a real AWS account. Skipped unless you name a profile.

LASTCOPY_LIVE_PROFILE  AWS profile to use (required)
LASTCOPY_LIVE_REGIONS  comma-separated regions (default: the profile's region)

The profile needs the policy printed by `lastcopy collector-policy`, plus
iam:SimulatePrincipalPolicy. Nothing is written to AWS or to disk.
"""

from __future__ import annotations

import os

import pytest

from lastcopy.engine import analyze
from lastcopy.model import parse_snapshot
from lastcopy.remedy import plan_fixes
from lastcopy.report import render_html

PROFILE = os.environ.get("LASTCOPY_LIVE_PROFILE")
pytestmark = pytest.mark.skipif(not PROFILE, reason="LASTCOPY_LIVE_PROFILE is not set")


@pytest.fixture(scope="module")
def live():
    boto3 = pytest.importorskip("boto3")
    from lastcopy.collect import collect
    from tests.aws_calls import attach_call_recorder

    session = boto3.Session(profile_name=PROFILE)
    regions = [r.strip() for r in os.environ.get("LASTCOPY_LIVE_REGIONS", "").split(",") if r.strip()]
    calls = attach_call_recorder(session)
    raw = collect(session, regions)
    return session, list(calls), raw


def test_only_published_read_only_calls_are_made(live) -> None:
    from tests.aws_calls import assert_calls_readonly_and_in_policy

    assert_calls_readonly_and_in_policy(live[1])


def test_snapshot_is_complete_and_can_be_analysed(live) -> None:
    raw = live[2]
    # Only the management account and delegated administrators may read SCPs.
    problems = [w for w in raw["warnings"] if "failed" in w and "SCP collection" not in w]
    assert not problems, problems
    # Pins how AWS words the refusal that marks an ordinary member account.
    assert raw["accounts"][0]["delegated_admin_for"] is not None

    analysis = analyze(parse_snapshot(raw))
    assert render_html(analysis, plan_fixes(analysis))
    print(f"\n{len(raw['accounts'][0]['principals'])} principals, verdicts: {analysis.counts()}")


def test_policy_evaluator_agrees_with_aws(live) -> None:
    from tests.live.simulator import compare

    session, _, raw = live
    asked, differences = compare(session.client("iam"), parse_snapshot(raw))
    print(f"\n{asked} questions, {len(differences)} differences")
    assert asked
    acct = raw["accounts"][0]
    if acct["org_member"] and acct["scps"] is None:
        # Member accounts cannot read their SCPs, so we may say yes where AWS says no.
        for difference in differences:
            if not difference.unsafe:
                print("over-reported, SCPs not readable:", difference)
        differences = [d for d in differences if d.unsafe]
    assert not differences, "\n".join(map(str, differences))
