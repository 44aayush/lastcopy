"""Text, JSON, and self-contained HTML reports for lastcopy analyses."""

from __future__ import annotations

from datetime import datetime, timezone
import html
import json
import re
from typing import Any

from lastcopy import __version__
from lastcopy.engine import Analysis, Copy, CopyResult, StoreResult, Threat
from lastcopy.iam import Access
from lastcopy.model import Principal
from lastcopy.remedy import Plan

_VERDICT_ORDER: dict[str, int] = {
    "erasable": 0,
    "conditional": 1,
    "delayed": 2,
    "survives": 3,
}

_VERDICT_SENTENCES: dict[str, str] = {
    "erasable": "One stolen credential can erase this and every backup.",
    "conditional": "Possible if a condition we cannot check holds.",
    "delayed": "Possible, but it takes more than 2 days, so you could catch it.",
    "survives": "No single credential can erase every copy.",
}

_LIMIT_NOTES: tuple[str, ...] = (
    "An SCP does not bind the AWS Organizations management account. It does bind the root user of member accounts, but root credentials are otherwise not analysed.",
    "A compliance lock can be removed during its 3-day grace period. After that, closing the AWS account deletes contents after 90 days unless reopened within that time.",
    "Only the commercial AWS partition is supported.",
    "S3 Object Lock default retention covers only objects written after it was set; existing objects need S3 Batch Operations.",
    "Pass-role and code-hijack routes cover the supported AWS services, not every AWS service.",
    "Analysis assumes setting RDS automated backup retention to 0 deletes existing automated backups.",
    "The tool cannot show that a backup restores. Test restores regularly.",
    "A snapshot describes one moment in time, and only the regions listed in it.",
)

_LEGEND_ITEMS: tuple[tuple[str, str], ...] = (
    ("erasable", "can erase it and every backup now"),
    ("conditional", "could, if a condition we cannot check holds"),
    ("delayed", "could, after a wait of days"),
    ("cannot", "cannot"),
)

_CELL_SR_TEXT: dict[str, str] = {
    "erasable": "can erase it and every backup now",
    "conditional": "could, if a condition we cannot check holds",
    "delayed": "could, after a wait of days",
    "cannot": "cannot",
}

_ANSI_COLORS: dict[str, str] = {
    "erasable": "\x1b[31m",
    "conditional": "\x1b[33m",
    "delayed": "\x1b[33m",
    "survives": "\x1b[32m",
}
_ANSI_BOLD = "\x1b[1m"
_ANSI_DIM = "\x1b[2m"
_ANSI_RESET = "\x1b[0m"

# Strip C0 (0x00-0x1F, includes ESC 0x1B), DEL (0x7F), C1 (0x80-0x9F), and bidi controls.
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_ARN_RE = re.compile(r"arn:aws:[^\s,;)\]]+")

_STEP_PATTERNS: tuple[tuple[re.Pattern[str], Any], ...] = (
    (
        re.compile(r"^(.+?) assumes (.+)$"),
        lambda m: f"{m.group(1)} switches into role {m.group(2)}",
    ),
    (
        re.compile(r"^(.+?) takes over (.+?) via .+$"),
        lambda m: f"{m.group(1)} takes over user {m.group(2)}",
    ),
    (
        re.compile(r"^(.+?) rewrites trust of (.+?) via .+$"),
        lambda m: f"{m.group(1)} changes who can use role {m.group(2)}",
    ),
    (
        re.compile(r"^(.+?) passes (.+?) to EC2$"),
        lambda m: f"{m.group(1)} starts an EC2 server using role {m.group(2)}",
    ),
    (
        re.compile(r"^(.+?) passes (.+?) to Lambda$"),
        lambda m: f"{m.group(1)} runs a Lambda function using role {m.group(2)}",
    ),
    (
        re.compile(r"^(.+?) deploys new admin in (.+?) via CloudFormation StackSets$"),
        lambda m: f"{m.group(1)} uses CloudFormation StackSets to create an administrator in account {m.group(2)}",
    ),
    (
        re.compile(r"^(.+?) registers a delegated administrator to become new admin in (.+)$"),
        lambda m: f"{m.group(1)} registers a delegated administrator that can take over account {m.group(2)}",
    ),
    (
        re.compile(r"^(.+?) assigns new admin in (.+?) via IAM Identity Center$"),
        lambda m: f"{m.group(1)} uses IAM Identity Center to give itself administrator access to account {m.group(2)}",
    ),
    (
        re.compile(r"^(.+?) signs in as (.+?) via IAM Identity Center$"),
        lambda m: f"{m.group(1)} changes Identity Center users or groups to sign in as {m.group(2)}",
    ),
    (
        re.compile(r"^(.+?) elevates self via .+$"),
        lambda m: f"{m.group(1)} grants itself full permissions",
    ),
    (
        re.compile(r"^(.+?) elevates (.+?) via .+$"),
        lambda m: f"{m.group(1)} grants full permissions to {m.group(2)}",
    ),
)

_SVGS: dict[str, str] = {
    "erasable": (
        '<svg class="ico" width="18" height="18" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="2.4" '
        'stroke-linecap="round" aria-hidden="true">'
        '<line x1="6" y1="6" x2="18" y2="18"/>'
        '<line x1="18" y1="6" x2="6" y2="18"/></svg>'
    ),
    "conditional": (
        '<svg class="ico" width="18" height="18" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="2.2" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<path d="M9.5 9a2.8 2.8 0 0 1 5.3 1.2c0 1.8-2.8 2.3-2.8 4.1"/>'
        '<circle cx="12" cy="18.2" r="1.1" fill="currentColor" stroke="none"/></svg>'
    ),
    "delayed": (
        '<svg class="ico" width="18" height="18" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="2.2" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<circle cx="12" cy="12" r="9"/>'
        '<polyline points="12 7 12 12 15.5 14"/></svg>'
    ),
    "survives": (
        '<svg class="ico" width="18" height="18" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="2.4" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<polyline points="5 12.5 10 17.5 19 7"/></svg>'
    ),
    "cannot": (
        '<svg class="ico" width="18" height="18" viewBox="0 0 24 24" '
        'aria-hidden="true">'
        '<circle cx="12" cy="12" r="2.5" fill="currentColor"/></svg>'
    ),
    "key": (
        '<svg class="ico ico-key" width="16" height="16" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="2.2" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<circle cx="7.5" cy="14.5" r="4"/>'
        '<path d="M10.5 11.5L19 3"/>'
        '<path d="M16 6l3 3"/>'
        '<path d="M14 8l2 2"/></svg>'
    ),
    "warning": (
        '<svg class="ico ico-warn" width="18" height="18" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="2.2" '
        'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<path d="M12 3L2 20h20L12 3z"/>'
        '<line x1="12" y1="9.5" x2="12" y2="14"/>'
        '<circle cx="12" cy="17.2" r="1.1" fill="currentColor" stroke="none"/></svg>'
    ),
}


def _clean(text: str) -> str:
    return _CTRL_RE.sub("", text)


def _h(text: str) -> str:
    return html.escape(_clean(text), quote=True)


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    word = singular if count == 1 else (plural or f"{singular}s")
    return f"{count} {word}"


def _stores_survive_phrase(count: int) -> str:
    return "1 store survives" if count == 1 else f"{count} stores survive"


def _join_names(names: list[str]) -> str:
    if not names:
        return ""
    if len(names) == 1:
        return names[0]
    if len(names) == 2:
        return f"{names[0]} and {names[1]}"
    return f"{', '.join(names[:-1])} and {names[-1]}"


def _format_date(dt: datetime) -> str:
    utc_dt = dt.astimezone(timezone.utc)
    return f"{utc_dt.day} {utc_dt.strftime('%b %Y')}"


def _format_date_range(d1: datetime, d2: datetime) -> str:
    u1 = d1.astimezone(timezone.utc)
    u2 = d2.astimezone(timezone.utc)
    if (u1.year, u1.month, u1.day) == (u2.year, u2.month, u2.day):
        return _format_date(u1)
    if u1.year == u2.year:
        return f"{u1.day} {u1.strftime('%b')} to {u2.day} {u2.strftime('%b %Y')}"
    return f"{_format_date(u1)} to {_format_date(u2)}"


def _format_utc_datetime(dt: datetime) -> str:
    utc_dt = dt.astimezone(timezone.utc)
    return f"{utc_dt.day} {utc_dt.strftime('%b %Y')} at {utc_dt.strftime('%H:%M')} UTC"


def _headline(analysis: Analysis) -> str:
    total = len(analysis.stores)
    if total == 0:
        return "No data stores were analysed."
    counts = analysis.counts()
    erasable = counts["erasable"]
    conditional = counts["conditional"]
    delayed = counts["delayed"]
    more = conditional + delayed
    noun = "data store" if total == 1 else "data stores"
    if erasable > 0:
        base = (
            f"{erasable} of {total} {noun} can be erased, "
            "backups included, with one stolen credential"
        )
        if more > 0:
            return f"{base}, and {more} more might be"
        return base
    if conditional > 0:
        return (
            f"{more} of {total} {noun} might be erased, "
            "backups included, with one stolen credential"
        )
    if delayed > 0:
        return (
            f"{delayed} of {total} {noun} could be erased, "
            "backups included, by an attacker who waits"
        )
    return (
        f"0 of {total} {noun} can be erased, "
        "backups included, with one stolen credential"
    )


def _principals_by_arn(analysis: Analysis) -> dict[str, Principal]:
    out: dict[str, Principal] = {}
    for acct in analysis.snapshot.accounts:
        for p in acct.principals:
            out[p.arn] = p
    return out


def _credential_tier(principal: Principal | None) -> int:
    if principal is not None:
        if principal.access_keys > 0:
            return 0
        if (
            principal.type == "user"
            and principal.console_password
            and principal.mfa is False
        ):
            return 1
    return 2


def _has_access_key(principal: Principal | None) -> bool:
    return principal is not None and principal.access_keys > 0


def _credential_subject(name: str, arn: str, principal: Principal | None) -> str:
    clean_name = _clean(name)
    if principal is not None:
        if principal.access_keys > 0:
            return f"The access key of {clean_name}"
        if principal.type == "user" and principal.console_password:
            return f"The password of {clean_name}"
        if principal.type == "user":
            return f"The credential of {clean_name}"
        return f"A role session of {clean_name}"
    if ":role/" in arn:
        return f"A role session of {clean_name}"
    if ":user/" in arn:
        return f"The credential of {clean_name}"
    return f"The credential {clean_name}"


def _sorted_stores(analysis: Analysis) -> list[StoreResult]:
    return sorted(
        analysis.stores,
        key=lambda sr: (
            _VERDICT_ORDER.get(sr.verdict, 99),
            sr.store.name,
            sr.store.arn,
        ),
    )


def _threat_verdict(threat: Threat) -> str:
    if threat.fast == Access.YES:
        return "erasable"
    if threat.fast == Access.MAYBE:
        return "conditional"
    if threat.eventual >= Access.MAYBE:
        return "delayed"
    return "survives"


def _threat_steps_count(threat: Threat) -> int:
    seen: set[str] = set()
    for cr in threat.results:
        if cr.copy.verified and cr.route is not None:
            seen.update(cr.route.steps)
    return len(seen)


def _sorted_threats(
    threats: list[Threat], principals_by_arn: dict[str, Principal]
) -> list[Threat]:
    return sorted(
        threats,
        key=lambda t: (
            _VERDICT_ORDER.get(_threat_verdict(t), 99),
            _credential_tier(principals_by_arn.get(t.principal_arn)),
            _threat_steps_count(t),
            t.principal_name,
            t.principal_arn,
        ),
    )


def _credential_rows(analysis: Analysis) -> list[dict[str, Any]]:
    """Aggregate and order starting credentials by risk and realism."""
    principals = _principals_by_arn(analysis)
    names: dict[str, str] = {}
    erasable_cnt: dict[str, int] = {}
    conditional_cnt: dict[str, int] = {}
    delayed_cnt: dict[str, int] = {}
    min_steps_by_verdict: dict[str, tuple[int, int]] = {}

    for acct in analysis.snapshot.accounts:
        for p in acct.principals:
            if p.arn in analysis.reach:
                names[p.arn] = p.name
                erasable_cnt.setdefault(p.arn, 0)
                conditional_cnt.setdefault(p.arn, 0)
                delayed_cnt.setdefault(p.arn, 0)

    for sr in analysis.stores:
        for t in sr.threats:
            names.setdefault(t.principal_arn, t.principal_name)
            v = _threat_verdict(t)
            v_ord = _VERDICT_ORDER.get(v, 99)
            steps_cnt = _threat_steps_count(t)
            prev = min_steps_by_verdict.get(t.principal_arn)
            cand = (v_ord, steps_cnt)
            if prev is None or cand < prev:
                min_steps_by_verdict[t.principal_arn] = cand
            if v == "erasable":
                erasable_cnt[t.principal_arn] = erasable_cnt.get(t.principal_arn, 0) + 1
            elif v == "conditional":
                conditional_cnt[t.principal_arn] = conditional_cnt.get(t.principal_arn, 0) + 1
            elif v == "delayed":
                delayed_cnt[t.principal_arn] = delayed_cnt.get(t.principal_arn, 0) + 1

    rows: list[dict[str, Any]] = []
    for arn, name in names.items():
        p = principals.get(arn)
        e = erasable_cnt.get(arn, 0)
        c = conditional_cnt.get(arn, 0)
        d = delayed_cnt.get(arn, 0)
        min_steps = min_steps_by_verdict.get(arn, (99, 0))[1]
        rows.append(
            {
                "arn": arn,
                "name": name,
                "erasable": e,
                "conditional": c,
                "delayed": d,
                "any_threat": e + c + d,
                "access_keys": p.access_keys if p is not None else 0,
                "_tier": _credential_tier(p),
                "_min_steps": min_steps,
            }
        )
    rows.sort(
        key=lambda r: (
            -r["erasable"],
            -r["conditional"],
            -r["delayed"],
            r["_tier"],
            r["_min_steps"],
            r["name"],
            r["arn"],
        )
    )
    return rows


def _credential_summary(analysis: Analysis) -> list[dict[str, Any]]:
    """Public credential summary for JSON output."""
    return [
        {
            "access_keys": r["access_keys"],
            "any_threat": r["any_threat"],
            "arn": r["arn"],
            "conditional": r["conditional"],
            "delayed": r["delayed"],
            "erasable": r["erasable"],
            "name": r["name"],
        }
        for r in _credential_rows(analysis)
    ]


def _lead_paragraph(
    analysis: Analysis,
    cred_rows: list[dict[str, Any]],
    principals_by_arn: dict[str, Principal],
) -> str | None:
    if not analysis.stores:
        return None
    threatening = [r for r in cred_rows if r["any_threat"] > 0]
    if not threatening:
        return (
            "No single credential can erase any data store and all of its backups. "
            "This does not prove that the backups restore. Test a restore."
        )

    top = threatening[0]
    arn = top["arn"]
    name = top["name"]
    subj = _credential_subject(name, arn, principals_by_arn.get(arn))

    buckets: dict[str, list[str]] = {"erasable": [], "conditional": [], "delayed": []}
    for sr in sorted(analysis.stores, key=lambda s: (s.store.name, s.store.arn)):
        for t in sr.threats:
            if t.principal_arn == arn:
                v = _threat_verdict(t)
                if v in buckets:
                    buckets[v].append(_clean(sr.store.name))
                break

    if buckets["erasable"]:
        stores_str = _join_names(buckets["erasable"])
        return (
            f"{subj} is enough: whoever holds it can erase "
            f"{stores_str}, with every backup."
        )
    if buckets["conditional"]:
        stores_str = _join_names(buckets["conditional"])
        return (
            f"{subj} could erase {stores_str}, with every backup, "
            "if a condition we cannot check holds."
        )
    if buckets["delayed"]:
        stores_str = _join_names(buckets["delayed"])
        return (
            f"{subj} could erase {stores_str}, with every backup, "
            "after a wait of days."
        )
    return None


def _warnings_summary(warnings: list[str]) -> str | None:
    n = len(warnings)
    if n == 0:
        return None
    noun = "1 thing" if n == 1 else f"{n} things"
    verb = "needs" if n == 1 else "need"
    return (
        f"{noun} could not be read or {verb} attention, so the picture may be incomplete. "
        "See Limits and warnings."
    )


def _threat_steps_for_store(threat: Threat) -> list[str]:
    steps: list[str] = []
    seen: set[str] = set()
    for cr in threat.results:
        if cr.route is None or not cr.copy.verified:
            continue
        for step in cr.route.steps:
            if step not in seen:
                seen.add(step)
                steps.append(step)
    return steps


def _plain_step(step: str) -> str:
    cleaned = _clean(step)
    for pattern, formatter in _STEP_PATTERNS:
        m = pattern.match(cleaned)
        if m is not None:
            return formatter(m)
    return cleaned


def _plain_note(note: str) -> str:
    cleaned = _clean(note)
    if cleaned.lower().startswith("unverified replica "):
        rest = cleaned[len("Unverified replica "):]
        return f"External replica {rest} (could not be checked)"
    return cleaned


def _strip_label_from_desc(desc: str, label: str) -> str:
    if not label:
        return desc
    pattern = re.compile(re.escape(label), re.IGNORECASE)
    stripped = pattern.sub("", desc)
    stripped = re.sub(r"\s{2,}", " ", stripped).strip(" ,:")
    return stripped or desc


def _route_timing_phrase(cr: CopyResult) -> str:
    assert cr.route is not None
    if cr.eventual == Access.YES and cr.route.speed == "fast":
        return "now"
    if cr.eventual == Access.YES and cr.route.speed == "slow":
        return "after a wait of days"
    if cr.route.speed == "slow" and cr.fast == Access.NO:
        return "after a wait of days, if a condition we cannot check holds"
    return "if a condition we cannot check holds"


def _destruction_details(cr: CopyResult, *, collapsed_count: int) -> tuple[str, str | None]:
    """Return (plain description without label, optional ARN for monospace display)."""
    copy = cr.copy
    if not copy.verified:
        return "could not be checked", None
    if cr.eventual == Access.NO or cr.route is None:
        return "cannot be deleted by this credential", None

    route = cr.route
    acts = set(route.actions)
    timing = _route_timing_phrase(cr)
    arn_match = _ARN_RE.search(_clean(route.explanation))
    opt_arn: str | None = None

    if "kms:ScheduleKeyDeletion" in acts:
        desc = "Schedule deletion of its KMS encryption key"
        if arn_match is not None:
            opt_arn = arn_match.group(0)
    elif "kms:DeleteImportedKeyMaterial" in acts:
        desc = "Delete imported KMS key material"
        if arn_match is not None:
            opt_arn = arn_match.group(0)
    elif not acts and cr.eventual == Access.MAYBE:
        expl = _clean(route.explanation).lower()
        if "complete=false" in expl:
            desc = "Replica may miss pre-replication objects"
        elif "too old to stand in for today's data" in expl:
            desc = "Copy is over 35 days old and too old to stand in for today's data"
        else:
            desc = "Encryption key is missing from snapshot"
            if arn_match is not None:
                opt_arn = arn_match.group(0)
    elif "s3:DeleteObject" in acts:
        desc = "Delete objects"
    elif "s3:PutObject" in acts:
        desc = "Overwrite objects"
    elif "s3:BypassGovernanceRetention" in acts and "s3:DeleteObjectVersion" in acts:
        desc = "Bypass governance lock and delete all versions"
    elif "s3:DeleteObjectVersion" in acts:
        desc = "Delete all versions directly"
    elif "s3:PutLifecycleConfiguration" in acts:
        desc = "Set a lifecycle rule to expire versions"
    elif "rds:ModifyDBInstance" in acts and "rds:DeleteDBInstance" in acts:
        desc = "Turn off deletion protection and delete the database"
    elif "rds:DeleteDBInstance" in acts:
        desc = "Delete the database"
    elif acts == {"rds:ModifyDBInstance"}:
        desc = "Set retention to 0 days"
    elif "rds:DeleteDBInstanceAutomatedBackup" in acts:
        desc = "Delete directly"
    elif "rds:DeleteDBSnapshot" in acts:
        desc = "Delete directly"
    elif "dynamodb:UpdateTable" in acts and "dynamodb:DeleteTable" in acts:
        desc = "Turn off deletion protection and delete the table"
    elif "dynamodb:DeleteTable" in acts:
        desc = "Delete the table"
    elif any(a.startswith("dynamodb:") and a.endswith("Item") for a in acts):
        desc = "Overwrite or delete table items"
    elif "dynamodb:UpdateContinuousBackups" in acts:
        desc = "Turn off continuous backups"
    elif "dynamodb:DeleteBackup" in acts:
        desc = "Delete directly"
    elif "ec2:DeleteVolume" in acts:
        desc = "Delete the volume"
    elif "ec2:UnlockSnapshot" in acts and "ec2:DeleteSnapshot" in acts:
        desc = "Unlock governance lock and delete directly"
    elif "ec2:LockSnapshot" in acts and "ec2:DeleteSnapshot" in acts:
        desc = "Shorten governance lock and delete directly"
    elif "ec2:DeleteSnapshot" in acts:
        desc = "Delete directly"
    elif "backup:DeleteBackupVaultLockConfiguration" in acts:
        desc = "Remove pending vault lock and delete"
    elif "backup:DeleteRecoveryPoint" in acts or "backup:UpdateRecoveryPointLifecycle" in acts:
        desc = "Wait for short retention to expire" if route.speed == "slow" else "Delete directly"
    else:
        raw = _clean(route.explanation)
        if collapsed_count > 1:
            raw = _ARN_RE.sub("", raw).strip()
        desc = _strip_label_from_desc(raw, copy.label)

    desc = _strip_label_from_desc(desc, copy.label)
    return f"{desc}, {timing}", opt_arn


def _taken_label(copies: list[Copy]) -> str:
    dates = [c.created_at for c in copies if c.created_at is not None]
    if dates:
        return _format_date_range(min(dates), max(dates))
    if copies and copies[0].kind in (
        "live",
        "s3_versions",
        "s3_replica",
        "rds_automated",
        "dynamodb_pitr",
    ):
        return "Ongoing"
    return ""


def _collapse_threat_copies(results: list[CopyResult]) -> list[dict[str, Any]]:
    groups: list[tuple[tuple[Any, ...], list[CopyResult]]] = []
    index_by_key: dict[tuple[Any, ...], int] = {}

    for cr in results:
        if not cr.copy.verified:
            route_key: tuple[Any, ...] = ("unverified",)
        elif cr.eventual == Access.NO or cr.route is None:
            route_key = ("survives",)
        else:
            route_key = (
                "route",
                tuple(cr.route.actions),
                cr.route.speed,
                int(cr.fast),
                int(cr.eventual),
            )
        full_key = (cr.copy.label, route_key)
        idx = index_by_key.get(full_key)
        if idx is None:
            index_by_key[full_key] = len(groups)
            groups.append((full_key, [cr]))
        else:
            groups[idx][1].append(cr)

    collapsed: list[dict[str, Any]] = []
    for _, grp in groups:
        count = len(grp)
        base_label = _clean(grp[0].copy.label)
        label = f"{base_label} \u00d7 {count}" if count > 1 else base_label
        taken = _taken_label([cr.copy for cr in grp])
        how_text, opt_arn = _destruction_details(grp[0], collapsed_count=count)
        if count > 1 and opt_arn is not None:
            arns = {_ARN_RE.search(_clean(cr.route.explanation)).group(0) for cr in grp if cr.route and _ARN_RE.search(_clean(cr.route.explanation))}
            if len(arns) > 1:
                opt_arn = None
        collapsed.append(
            {
                "label": label,
                "taken": taken,
                "how": how_text,
                "arn": opt_arn,
            }
        )
    return collapsed


def _collapse_surviving_copies(sr: StoreResult) -> list[dict[str, str]]:
    backup_copies = [c for c in sr.copies if c.kind != "live"]
    target_copies = backup_copies if backup_copies else list(sr.copies)
    survivor_ids = {c.id for c in sr.survivors}

    groups: list[tuple[tuple[Any, ...], list[Copy]]] = []
    index_by_key: dict[tuple[Any, ...], int] = {}

    for c in target_copies:
        if not c.verified:
            status = "could not be checked"
        elif sr.basis == "immutable" and c.id in survivor_ids:
            status = "Locked: nobody can delete it before its lock ends"
        elif sr.basis == "immutable" and c.kind != "live":
            status = "Not locked (another backup copy is locked)"
        else:
            status = "Protected by permissions only: a policy change could undo this"

        key = (c.label, status)
        idx = index_by_key.get(key)
        if idx is None:
            index_by_key[key] = len(groups)
            groups.append((key, [c]))
        else:
            groups[idx][1].append(c)

    out: list[dict[str, str]] = []
    for (_, status), grp in groups:
        count = len(grp)
        base_label = _clean(grp[0].label)
        label = f"{base_label} \u00d7 {count}" if count > 1 else base_label
        out.append(
            {
                "label": label,
                "taken": _taken_label(grp),
                "status": status,
            }
        )
    return out


def _paint(text: str, verdict: str, color: bool) -> str:
    if not color:
        return text
    code = _ANSI_COLORS.get(verdict, "")
    return f"{code}{text}{_ANSI_RESET}" if code else text


def render_text(analysis: Analysis, plan: Plan | None = None, *, color: bool = False) -> str:
    """Render a plain-language terminal report."""
    principals = _principals_by_arn(analysis)
    cred_rows = _credential_rows(analysis)
    lines: list[str] = []

    headline = _headline(analysis)
    lines.append(f"{_ANSI_BOLD}{headline}{_ANSI_RESET}" if color else headline)

    lead = _lead_paragraph(analysis, cred_rows, principals)
    if lead:
        lines.append(lead)

    warn_line = _warnings_summary(analysis.snapshot.warnings)
    if warn_line:
        lines.append(warn_line)

    counts = analysis.counts()
    if analysis.stores:
        lines.append(
            f"Summary: {counts['erasable']} erasable, "
            f"{counts['conditional']} conditional, "
            f"{counts['delayed']} delayed, "
            f"{_stores_survive_phrase(counts['survives'])}"
        )
    else:
        lines.append(
            "No stores are present in the snapshot; verify collection scope before assuming safety."
        )
    lines.append("")

    if analysis.stores:
        lines.append("Data stores (worst first):")
        for sr in _sorted_stores(analysis):
            store = sr.store
            verdict_tag = _paint(sr.verdict.upper(), sr.verdict, color)
            flags: list[str] = []
            if sr.no_backup:
                flags.append("no backup")
            flag_str = f" ({', '.join(flags)})" if flags else ""
            lines.append(
                f"* {_clean(store.name)} [{store.type}, account {_clean(store.account_id)}]: "
                f"{verdict_tag}{flag_str}"
            )
            lines.append(f"  {_VERDICT_SENTENCES[sr.verdict]}")

            if sr.threats:
                ordered = _sorted_threats(sr.threats, principals)
                primary = ordered[0]
                others = ordered[1:]
                cred_verb = "can" if sr.verdict == "erasable" else "could"
                lines.append(
                    f"  Credentials that {cred_verb} erase it: {_plural(len(ordered), 'credential')}"
                )
                p_obj = principals.get(primary.principal_arn)
                subj = _credential_subject(primary.principal_name, primary.principal_arn, p_obj)
                lines.append("  Path:")
                lines.append(f"    1. Start with {subj[0].lower()}{subj[1:]}")
                for idx, step in enumerate(_threat_steps_for_store(primary), start=2):
                    lines.append(f"    {idx}. {_plain_step(step)}")
                lines.append("  Then, for each copy:")
                for row in _collapse_threat_copies(primary.results):
                    taken_part = f" ({row['taken']})" if row["taken"] else ""
                    arn_part = f" [{_clean(row['arn'])}]" if row["arn"] else ""
                    lines.append(
                        f"    * {row['label']}{taken_part}: {row['how']}{arn_part}"
                    )
                if others:
                    other_names = _join_names([_clean(t.principal_name) for t in others])
                    lines.append(f"  Other credentials that can do the same: {other_names}")
            else:
                for row in _collapse_surviving_copies(sr):
                    taken_part = f" ({row['taken']})" if row["taken"] else ""
                    lines.append(f"  * {row['label']}{taken_part}: {row['status']}")
                if not sr.no_backup:
                    lines.append(
                        "  Live data can still be lost; the copy above is what you would restore from."
                    )
                else:
                    lines.append(
                        "  No backup copy exists; live data can still be lost if permissions change."
                    )

            for note in sr.notes:
                lines.append(f"  Note: {_plain_note(note)}")
        lines.append("")

    threatening_creds = [c for c in cred_rows if c["any_threat"] > 0]
    hidden_threatening = max(0, len(threatening_creds) - 12)
    omitted_safe = len(cred_rows) - len(threatening_creds)
    lines.append("Who can erase what:")
    if threatening_creds:
        for row in threatening_creds[:12]:
            key_note = " [active access key]" if row["access_keys"] > 0 else ""
            lines.append(
                f"* {_clean(row['name'])}{key_note}: can erase {row['erasable']} "
                f"(+{row['conditional']} conditional, +{row['delayed']} delayed)"
            )
        if hidden_threatening > 0:
            lines.append(
                f"  Showing top 12 of {len(threatening_creds)} credentials ({hidden_threatening} not shown)."
            )
        if omitted_safe > 0:
            lines.append(
                f"  {_plural(omitted_safe, 'other credential')} cannot erase any store (omitted)."
            )
    else:
        lines.append(
            f"* None of the {_plural(len(cred_rows), 'analysed credential')} can erase a store."
            if cred_rows
            else "* None of the analysed credentials can erase a store."
        )
    lines.append("")

    if plan is not None:
        lines.append("Recommended fixes:")
        lines.append(
            "Each fix was checked by re-running the analysis as if it were fully in place. "
            "Locks protect only after their 3-day grace period, and new backups only once the "
            "first one has completed."
        )
        fc = plan.final_counts
        lines.append(
            f"End state: {fc['erasable']} erasable, "
            f"{fc['conditional']} conditional, "
            f"{fc['delayed']} delayed, "
            f"{_stores_survive_phrase(fc['survives'])}"
        )
        if plan.fixes:
            for idx, fix in enumerate(plan.fixes, start=1):
                lines.append(f"{idx}. {_clean(fix.title)}")
                for store_name, before_v, after_v in fix.changes:
                    lines.append(f"  Effect: {_clean(store_name)}: {before_v} \u2192 {after_v}")
                lines.append(f"  Why: {_clean(fix.why)}")
                if fix.commands:
                    lines.append("  Commands:")
                for cmd in fix.commands:
                    lines.append(f"    {_clean(cmd)}")
                lines.append(f"  Caution: {_clean(fix.caution)}")
        else:
            lines.append("* No additional fixes improved remaining verdicts.")
        for adv in plan.advice:
            lines.append(f"Advice: {_clean(adv)}")
        lines.append("")

    regions_str = (
        ", ".join(_clean(r) for r in analysis.snapshot.regions)
        if analysis.snapshot.regions
        else "not recorded"
    )
    lines.append("Limits and warnings:")
    lines.append(f"* Regions covered: {regions_str}")
    for limit_note in _LIMIT_NOTES:
        lines.append(f"* {limit_note}")
    if analysis.snapshot.warnings:
        lines.append("Collection warnings:")
        for w in analysis.snapshot.warnings:
            lines.append(f"* {_clean(w)}")
    lines.append("")

    footer = f"Snapshot: {_format_utc_datetime(analysis.snapshot.collected_at)} | lastcopy {__version__}"
    lines.append(f"{_ANSI_DIM}{footer}{_ANSI_RESET}" if color else footer)
    return "\n".join(lines)


def _access_str(acc: Access) -> str:
    if acc == Access.YES:
        return "yes"
    if acc == Access.MAYBE:
        return "maybe"
    return "no"


def render_json(analysis: Analysis, plan: Plan | None = None) -> str:
    """Render a deterministic, versioned JSON report."""
    stores_payload: list[dict[str, Any]] = []
    for sr in _sorted_stores(analysis):
        stores_payload.append(
            {
                "account_id": sr.store.account_id,
                "arn": sr.store.arn,
                "basis": sr.basis,
                "copies": [
                    {
                        "created_at": c.created_at.isoformat() if c.created_at else None,
                        "id": c.id,
                        "kind": c.kind,
                        "label": c.label,
                        "verified": c.verified,
                    }
                    for c in sr.copies
                ],
                "name": sr.store.name,
                "no_backup": sr.no_backup,
                "notes": list(sr.notes),
                "survivors": [c.id for c in sr.survivors],
                "threat_count": len(sr.threats),
                "threats": [
                    {
                        "eventual": _access_str(t.eventual),
                        "fast": _access_str(t.fast),
                        "principal_arn": t.principal_arn,
                        "principal_name": t.principal_name,
                        "results": [
                            {
                                "copy_id": cr.copy.id,
                                "eventual": _access_str(cr.eventual),
                                "fast": _access_str(cr.fast),
                                "route": (
                                    {
                                        "actions": list(cr.route.actions),
                                        "explanation": cr.route.explanation,
                                        "speed": cr.route.speed,
                                        "steps": list(cr.route.steps),
                                    }
                                    if cr.route is not None
                                    else None
                                ),
                            }
                            for cr in t.results
                        ],
                    }
                    for t in sr.threats
                ],
                "type": sr.store.type,
                "verdict": sr.verdict,
                "verdict_sentence": _VERDICT_SENTENCES[sr.verdict],
            }
        )

    plan_payload: dict[str, Any] | None = None
    if plan is not None:
        plan_payload = {
            "advice": list(plan.advice),
            "final_counts": dict(plan.final_counts),
            "fixes": [
                {
                    "caution": f.caution,
                    "changes": [
                        {"after": a, "before": b, "store": s}
                        for s, b, a in f.changes
                    ],
                    "commands": list(f.commands),
                    "id": f.id,
                    "title": f.title,
                    "why": f.why,
                }
                for f in plan.fixes
            ],
        }

    payload: dict[str, Any] = {
        "accounts": [
            {
                "account_id": a.account_id,
                "name": a.name,
                "org_member": a.org_member,
            }
            for a in sorted(analysis.snapshot.accounts, key=lambda x: x.account_id)
        ],
        "collected_at": analysis.snapshot.collected_at.isoformat(),
        "counts": analysis.counts(),
        "credentials": _credential_summary(analysis),
        "min_lock_days": analysis.min_lock_days,
        "plan": plan_payload,
        "regions": list(analysis.snapshot.regions),
        "schema_version": 1,
        "stores": stores_payload,
        "tool_version": __version__,
        "warnings": list(analysis.snapshot.warnings),
    }
    return json.dumps(payload, indent=2, sort_keys=True)


_HTML_CSS = """
:root {
  --bg: #f9f9f9;
  --surface: #ffffff;
  --ink: #191919;
  --muted: #666666;
  --hairline: #e7e7e7;
  --survives: #0aac23;
  --delayed: #fbb315;
  --conditional: #f18a59;
  --erasable: #dc3c3d;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0b0b0b;
    --surface: #191919;
    --ink: #efefef;
    --muted: #9c9c9c;
    --hairline: #303030;
  }
}
@media print {
  :root {
    --bg: #ffffff;
    --surface: #ffffff;
    --ink: #191919;
    --muted: #666666;
    --hairline: #e7e7e7;
  }
  * {
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }
  .card { break-inside: avoid; }
  h2, h3 { break-after: avoid; }
}
* { box-sizing: border-box; }
html, body { max-width: 100%; }
body {
  position: relative;
  overflow-x: clip;
  margin: 0;
  padding: 1.5rem 1rem 3rem;
  background: var(--bg);
  color: var(--ink);
  font-family: system-ui, -apple-system, sans-serif;
  line-height: 1.5;
}
main { max-width: 68rem; margin: 0 auto; min-width: 0; }
section { min-width: 0; }
h1 { font-size: 1.5rem; margin: 0 0 0.75rem; line-height: 1.25; overflow-wrap: anywhere; }
h2 { font-size: 1.2rem; margin: 2rem 0 0.75rem; overflow-wrap: anywhere; }
h3 { font-size: 1.05rem; margin: 0 0 0.4rem; overflow-wrap: anywhere; }
p, li { margin: 0.4rem 0; overflow-wrap: anywhere; }
.lead { font-size: 1.05rem; margin: 0 0 1.25rem; }
.muted { color: var(--muted); }
code, pre { font-family: ui-monospace, monospace; font-size: 0.875rem; }
.arn {
  font-family: ui-monospace, monospace;
  font-size: 0.78rem;
  color: var(--muted);
  overflow-wrap: anywhere;
}
pre {
  position: relative;
  max-width: 100%;
  background: var(--bg);
  border: 1px solid var(--hairline);
  padding: 0.75rem;
  overflow-x: auto;
  border-radius: 4px;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
pre code { white-space: pre-wrap; overflow-wrap: anywhere; }
.counts {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
  gap: 0.75rem;
  margin: 1rem 0 1.5rem;
}
.counts > *, .legend > *, .caution > * { min-width: 0; }
.card {
  background: var(--surface);
  border: 1px solid var(--hairline);
  border-radius: 6px;
  padding: 0.9rem 1rem;
  margin-bottom: 1rem;
  min-width: 0;
}
.count-num { font-size: 1.6rem; font-weight: 700; display: block; }
.ico {
  display: inline-block;
  vertical-align: middle;
  width: 18px;
  height: 18px;
  flex-shrink: 0;
}
.ico-key { width: 15px; height: 15px; color: var(--ink); vertical-align: -2px; }
.ico-warn { width: 18px; height: 18px; color: var(--ink); margin-top: 0.15rem; }
.mark {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 24px;
  height: 24px;
  border-radius: 4px;
  margin-right: 0.35rem;
  vertical-align: middle;
}
.mark-erasable { background: color-mix(in srgb, var(--erasable) 14%, var(--surface)); color: var(--ink); }
.mark-conditional { background: color-mix(in srgb, var(--conditional) 14%, var(--surface)); color: var(--ink); }
.mark-delayed { background: color-mix(in srgb, var(--delayed) 14%, var(--surface)); color: var(--ink); }
.mark-survives { background: color-mix(in srgb, var(--survives) 14%, var(--surface)); color: var(--ink); }
.mark-cannot { color: var(--muted); }
.legend { display: flex; flex-wrap: wrap; gap: 0.85rem 1.25rem; margin: 0.5rem 0 0.75rem; align-items: center; }
.legend-item { display: inline-flex; align-items: center; gap: 0.35rem; }
.table-wrap {
  position: relative;
  width: 100%;
  max-width: 100%;
  overflow-x: auto;
  margin: 0.6rem 0;
}
table { width: 100%; border-collapse: collapse; background: var(--surface); }
th, td {
  border: 1px solid var(--hairline);
  padding: 0.45rem 0.6rem;
  text-align: left;
  vertical-align: top;
}
th { font-weight: 600; }
td.cell { text-align: center; white-space: nowrap; vertical-align: middle; color: var(--ink); }
td.cell-erasable { background: color-mix(in srgb, var(--erasable) 14%, var(--surface)); }
td.cell-conditional { background: color-mix(in srgb, var(--conditional) 14%, var(--surface)); }
td.cell-delayed { background: color-mix(in srgb, var(--delayed) 14%, var(--surface)); }
td.cell-cannot { color: var(--muted); }
.caution {
  display: flex;
  align-items: flex-start;
  gap: 0.45rem;
  color: var(--ink);
  margin-top: 0.6rem;
}
ol.steps { padding-left: 1.4rem; margin: 0.5rem 0; }
details { margin-top: 0.75rem; }
summary { cursor: pointer; font-weight: 600; }
.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}
footer {
  margin-top: 2.5rem;
  padding-top: 1rem;
  border-top: 1px solid var(--hairline);
  color: var(--muted);
  font-size: 0.9rem;
}
""".strip()


def _status_badge_html(status: str) -> str:
    return f'<span class="mark mark-{status}">{_SVGS[status]}</span>'


def _matrix_cell_html(status: str, store_name: str, cred_name: str) -> str:
    sr_label = _CELL_SR_TEXT[status]
    title = f"{store_name} / {cred_name}: {sr_label}"
    return (
        f'<td class="cell cell-{status}" title="{_h(title)}">'
        f"{_SVGS[status]}"
        f'<span class="sr-only">{_h(sr_label)}</span>'
        "</td>"
    )


def _render_how_cell_html(row: dict[str, Any]) -> str:
    how = _h(row["how"])
    if row["arn"]:
        return f'{how} <code class="arn">{_h(row["arn"])}</code>'
    return how


def render_html(analysis: Analysis, plan: Plan | None = None) -> str:
    """Render a self-contained, JS-free HTML report."""
    principals = _principals_by_arn(analysis)
    counts = analysis.counts()
    sorted_stores = _sorted_stores(analysis)
    all_creds = _credential_rows(analysis)
    threatening_creds = [c for c in all_creds if c["any_threat"] > 0]
    top_creds = threatening_creds[:12]
    hidden_threatening = max(0, len(threatening_creds) - len(top_creds))
    omitted_safe = len(all_creds) - len(threatening_creds)

    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
        f"<title>{_h(_headline(analysis))}</title>",
        f"<style>{_HTML_CSS}</style>",
        "</head>",
        "<body>",
        "<main>",
        f"<h1>{_h(_headline(analysis))}</h1>",
    ]

    lead = _lead_paragraph(analysis, all_creds, principals)
    if lead:
        parts.append(f'<p class="lead">{_h(lead)}</p>')

    warn_line = _warnings_summary(analysis.snapshot.warnings)
    if warn_line:
        parts.append(f'<p class="lead-warning">{_h(warn_line)}</p>')

    if not analysis.stores:
        parts.append(
            '<div class="card"><p>No data stores were present in the snapshot. '
            "Verify collection permissions and regions before assuming safety.</p></div>"
        )

    # Row of four counts
    parts.append('<div class="counts" role="region" aria-label="Store verdict counts">')
    for v, label in (
        ("erasable", "Erasable"),
        ("conditional", "Conditional"),
        ("delayed", "Delayed"),
        ("survives", "Survives"),
    ):
        parts.append(
            '<div class="card">'
            f"{_status_badge_html(v)}"
            f"<span>{_h(label)}</span>"
            f'<span class="count-num">{counts[v]}</span>'
            "</div>"
        )
    parts.append("</div>")

    # Matrix table ("Who can erase what")
    parts.append("<section>")
    parts.append("<h2>Who can erase what</h2>")
    parts.append('<div class="legend" aria-label="Legend">')
    for status, legend_text in _LEGEND_ITEMS:
        parts.append(
            f'<span class="legend-item">{_status_badge_html(status)}'
            f"<span>{_h(legend_text)}</span></span>"
        )
    parts.append(
        f'<span class="legend-item">{_SVGS["key"]}'
        "<span>has an active access key</span></span>"
    )
    parts.append("</div>")

    if threatening_creds:
        if hidden_threatening > 0:
            summary_msg = (
                f"Showing top {len(top_creds)} of {len(threatening_creds)} "
                f"credentials ({hidden_threatening} not shown)."
            )
        else:
            summary_msg = (
                f"Showing all {_plural(len(threatening_creds), 'credential')} "
                "that can erase at least one store."
            )
        if omitted_safe > 0:
            summary_msg += (
                f" {_plural(omitted_safe, 'other credential')} "
                "cannot erase any store and "
                f"{'is' if omitted_safe == 1 else 'are'} omitted."
            )
        else:
            summary_msg += " 0 credentials cannot erase any store."
        parts.append(f'<p class="muted">{_h(summary_msg)}</p>')
    else:
        parts.append(
            f'<p class="muted">{_plural(len(all_creds), "analysed credential")} '
            "cannot erase any store (0 columns shown).</p>"
        )

    if sorted_stores and top_creds:
        pair_verdict: dict[tuple[str, str], str] = {}
        for sr in sorted_stores:
            for t in sr.threats:
                pair_verdict[(sr.store.arn, t.principal_arn)] = _threat_verdict(t)

        parts.append('<div class="table-wrap"><table>')
        parts.append(
            '<caption class="sr-only">Whether each dangerous credential can erase each data store and all its backups</caption>'
        )
        parts.append('<thead><tr><th scope="col">Data store</th>')
        for cred in top_creds:
            p_obj = principals.get(cred["arn"])
            key_badge = (
                f' {_SVGS["key"]}<span class="sr-only"> (active access key)</span>'
                if _has_access_key(p_obj)
                else ""
            )
            parts.append(
                f'<th scope="col" title="{_h(cred["arn"])}">'
                f'{_h(cred["name"])}{key_badge}</th>'
            )
        parts.append("</tr></thead><tbody>")
        for sr in sorted_stores:
            parts.append(f'<tr><th scope="row">{_h(sr.store.name)}</th>')
            for cred in top_creds:
                status = pair_verdict.get((sr.store.arn, cred["arn"]), "cannot")
                parts.append(_matrix_cell_html(status, sr.store.name, cred["name"]))
            parts.append("</tr>")
        parts.append("</tbody></table></div>")
    parts.append("</section>")

    # One section per store
    parts.append("<section>")
    parts.append("<h2>Data stores</h2>")
    for sr in sorted_stores:
        store = sr.store
        parts.append('<article class="card">')
        parts.append(f"<h3>{_status_badge_html(sr.verdict)}{_h(store.name)}</h3>")
        meta = [
            sr.verdict,
            store.type,
            f"account {store.account_id}",
        ]
        if sr.threats:
            verb = "can erase it" if sr.verdict == "erasable" else "could erase it"
            meta.append(f"{_plural(len(sr.threats), 'credential')} {verb}")
        if sr.no_backup:
            meta.append("no backup")
        meta_line = _h(" \u00b7 ".join(meta))
        parts.append(f'<p class="muted">{meta_line}</p>')
        parts.append(f"<p>{_h(_VERDICT_SENTENCES[sr.verdict])}</p>")

        for note in sr.notes:
            parts.append(f"<p>Note: {_h(_plain_note(note))}</p>")

        if sr.threats:
            ordered = _sorted_threats(sr.threats, principals)
            primary = ordered[0]
            others = ordered[1:]
            p_obj = principals.get(primary.principal_arn)
            subj = _credential_subject(primary.principal_name, primary.principal_arn, p_obj)
            key_badge = f' {_SVGS["key"]}' if _has_access_key(p_obj) else ""

            parts.append('<ol class="steps">')
            parts.append(
                f"<li>Start with {_h(subj[0].lower() + subj[1:])}{key_badge} "
                f'<code class="arn">{_h(primary.principal_arn)}</code></li>'
            )
            for step in _threat_steps_for_store(primary):
                parts.append(f"<li>{_h(_plain_step(step))}</li>")
            parts.append("</ol>")

            parts.append("<p>Then, for each copy:</p>")
            parts.append('<div class="table-wrap"><table>')
            parts.append(
                "<thead><tr>"
                '<th scope="col">Copy</th>'
                '<th scope="col">Taken</th>'
                '<th scope="col">How it is destroyed</th>'
                "</tr></thead><tbody>"
            )
            for row in _collapse_threat_copies(primary.results):
                parts.append(
                    "<tr>"
                    f"<td>{_h(row['label'])}</td>"
                    f"<td>{_h(row['taken'])}</td>"
                    f"<td>{_render_how_cell_html(row)}</td>"
                    "</tr>"
                )
            parts.append("</tbody></table></div>")

            if others:
                other_names = _join_names([_clean(t.principal_name) for t in others])
                parts.append(
                    f'<p class="muted">Other credentials that can do the same: {_h(other_names)}.</p>'
                )
                parts.append("<details>")
                parts.append(
                    f"<summary>Paths for {_plural(len(others), 'other credential')}</summary>"
                )
                for t in others:
                    tp = principals.get(t.principal_arn)
                    tsubj = _credential_subject(t.principal_name, t.principal_arn, tp)
                    tkey = f' {_SVGS["key"]}' if _has_access_key(tp) else ""
                    parts.append(
                        f"<p><strong>{_h(t.principal_name)}</strong>{tkey} "
                        f'<code class="arn">{_h(t.principal_arn)}</code></p>'
                    )
                    parts.append('<ol class="steps">')
                    parts.append(f"<li>Start with {_h(tsubj[0].lower() + tsubj[1:])}</li>")
                    for step in _threat_steps_for_store(t):
                        parts.append(f"<li>{_h(_plain_step(step))}</li>")
                    parts.append("</ol>")
                    parts.append("<p>Then, for each copy:</p>")
                    parts.append("<ul>")
                    for row in _collapse_threat_copies(t.results):
                        taken_part = f" ({row['taken']})" if row["taken"] else ""
                        parts.append(
                            f"<li>{_h(row['label'])}{_h(taken_part)}: {_render_how_cell_html(row)}</li>"
                        )
                    parts.append("</ul>")
                parts.append("</details>")
        else:
            parts.append('<div class="table-wrap"><table>')
            parts.append(
                "<thead><tr>"
                '<th scope="col">Copy</th>'
                '<th scope="col">Taken</th>'
                '<th scope="col">Why it survives</th>'
                "</tr></thead><tbody>"
            )
            for row in _collapse_surviving_copies(sr):
                parts.append(
                    "<tr>"
                    f"<td>{_h(row['label'])}</td>"
                    f"<td>{_h(row['taken'])}</td>"
                    f"<td>{_h(row['status'])}</td>"
                    "</tr>"
                )
            parts.append("</tbody></table></div>")
            if not sr.no_backup:
                parts.append(
                    "<p>Live data can still be lost; the copy above is what you would restore from.</p>"
                )
            else:
                parts.append(
                    "<p>No backup copy exists; live data can still be lost if permissions change.</p>"
                )

        parts.append("</article>")
    parts.append("</section>")

    # Fixes
    if plan is not None:
        parts.append("<section>")
        parts.append("<h2>Recommended fixes</h2>")
        fc = plan.final_counts
        end_state = (
            f"{fc['erasable']} erasable, {fc['conditional']} conditional, "
            f"{fc['delayed']} delayed, {_stores_survive_phrase(fc['survives'])}"
        )
        parts.append(
            "<p>Each fix was checked by re-running the analysis as if it were fully in place. "
            "Locks protect only after their 3-day grace period, and new backups only once the "
            f"first one has completed. End state: {_h(end_state)}.</p>"
        )
        if plan.fixes:
            for idx, fix in enumerate(plan.fixes, start=1):
                parts.append('<article class="card">')
                parts.append(f"<h3>{idx}. {_h(fix.title)}</h3>")
                parts.append("<ul>")
                for store_name, before_v, after_v in fix.changes:
                    parts.append(
                        f"<li><strong>{_h(store_name)}</strong>: "
                        f"{_h(before_v)} &rarr; {_h(after_v)}</li>"
                    )
                parts.append("</ul>")
                parts.append(f"<p>{_h(fix.why)}</p>")
                cmds_block = "\n".join(_h(c) for c in fix.commands)
                if fix.commands:
                    parts.append(f"<pre><code>{cmds_block}</code></pre>")
                parts.append(
                    f'<p class="caution">{_SVGS["warning"]}'
                    f"<span><strong>Caution:</strong> {_h(fix.caution)}</span></p>"
                )
                parts.append("</article>")
        else:
            parts.append('<div class="card"><p>No additional fixes improved remaining verdicts.</p></div>')
        for adv in plan.advice:
            parts.append(f'<div class="card"><p>{_h(adv)}</p></div>')
        parts.append("</section>")

    # Limits and warnings
    regions_str = (
        ", ".join(analysis.snapshot.regions)
        if analysis.snapshot.regions
        else "not recorded"
    )
    regions_line = _h(f"Regions covered: {regions_str}")
    parts.append("<section>")
    parts.append("<h2>Limits and warnings</h2>")
    parts.append('<div class="card"><ul>')
    for w in analysis.snapshot.warnings:
        parts.append(f"<li>Warning: {_h(w)}</li>")
    parts.append(f"<li>{regions_line}</li>")
    for limit_note in _LIMIT_NOTES:
        parts.append(f"<li>{_h(limit_note)}</li>")
    parts.append("</ul></div>")
    parts.append("</section>")

    parts.append(
        "<footer>"
        f"Snapshot collected {_h(_format_utc_datetime(analysis.snapshot.collected_at))} "
        f"&middot; lastcopy {_h(__version__)}"
        "</footer>"
    )
    parts.append("</main></body></html>")
    return "\n".join(parts)
