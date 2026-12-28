"""Tests for bundled Riverside Community Clinic demo snapshots."""

from __future__ import annotations

from importlib import resources
import json

from lastcopy.cli import main
from lastcopy.engine import analyze
from lastcopy.model import parse_snapshot
from lastcopy.remedy import plan_fixes


def _load_example(name: str):
    raw = json.loads(resources.files("lastcopy.examples").joinpath(name).read_text(encoding="utf-8"))
    return parse_snapshot(raw)


def test_clinic_demo_verdicts_and_threats() -> None:
    snap = _load_example("clinic.json")
    res = analyze(snap)
    by_name = {sr.store.name: sr for sr in res.stores}

    assert set(by_name) == {
        "patient-records",
        "appointments",
        "xray-images",
        "donor-archive",
        "website-assets",
    }

    pr = by_name["patient-records"]
    assert pr.verdict == "erasable"
    ci_threat = next((t for t in pr.threats if t.principal_name == "ci-deploy"), None)
    assert ci_threat is not None
    assert any("ops-role" in step for cr in ci_threat.results if cr.route for step in cr.route.steps)

    assert by_name["appointments"].verdict == "erasable"

    xray = by_name["xray-images"]
    assert xray.verdict == "delayed"
    assert any(
        "kms:ScheduleKeyDeletion" in cr.route.actions
        for t in xray.threats
        for cr in t.results
        if cr.route is not None
    )

    donor = by_name["donor-archive"]
    assert donor.verdict == "survives"
    assert donor.basis == "immutable"

    web = by_name["website-assets"]
    assert web.verdict == "erasable"
    assert web.no_backup is True

    # Planning fixes on clinic.json resolves everything.
    plan = plan_fixes(res)
    assert plan.final_counts == {"erasable": 0, "conditional": 0, "delayed": 0, "survives": 5}


def test_clinic_fixed_demo_verdicts() -> None:
    snap = _load_example("clinic-fixed.json")
    res = analyze(snap)
    by_name = {sr.store.name: sr for sr in res.stores}

    assert res.counts() == {"erasable": 0, "conditional": 0, "delayed": 0, "survives": 5}
    assert by_name["xray-images"].verdict == "survives"
    assert by_name["xray-images"].basis == "permissions"
    assert any("management account" in n.lower() for n in by_name["xray-images"].notes)
    assert by_name["donor-archive"].basis == "immutable"
    assert by_name["website-assets"].basis == "immutable"
    assert by_name["appointments"].basis == "immutable"
    # appointments and website-assets share one vault (lastcopy-locked).
    shared_vaults = [v for v in snap.accounts[0].vaults if v.name == "lastcopy-locked"]
    assert len(shared_vaults) == 1
    assert {rp.resource_arn for rp in shared_vaults[0].recovery_points} == {
        by_name["appointments"].store.arn,
        by_name["website-assets"].store.arn,
    }
    # Verify xray-images survives because the SCP is present on account 111111111111.
    assert snap.accounts[0].scps is not None


def test_cli_demo_and_demo_fixed(capsys) -> None:
    assert main(["demo"]) == 0
    txt = capsys.readouterr().out
    assert "3 of 5 data stores can be erased" in txt
    assert "patient-records" in txt

    assert main(["demo", "--fixed", "--format", "json"]) == 0
    fixed_json = json.loads(capsys.readouterr().out)
    assert fixed_json["counts"] == {"erasable": 0, "conditional": 0, "delayed": 0, "survives": 5}


def test_demo_plan_prefers_cheap_fixes_and_enables_versioning() -> None:
    raw = json.loads(resources.files("lastcopy.examples").joinpath("clinic.json").read_text("utf-8"))
    plan = plan_fixes(analyze(parse_snapshot(raw)))
    kinds = [f.id.split(":", 1)[0] for f in plan.fixes]
    assert kinds == ["lock-vault", "scp-deny-kms", "backup-vault"]
    assert {name for name, _, _ in plan.fixes[2].changes} == {"appointments", "website-assets"}
    assert "put-bucket-versioning --bucket website-assets" in plan.fixes[2].commands[0]
    assert plan.final_counts == {"erasable": 0, "conditional": 0, "delayed": 0, "survives": 5}
