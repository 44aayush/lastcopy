"""Text, JSON, and self-contained HTML reports for lastcopy analyses."""

from __future__ import annotations

import html
import json
import re
from typing import Any

from lastcopy import __version__
from lastcopy.engine import Analysis, CopyResult, StoreResult, Threat
from lastcopy.iam import Access
from lastcopy.remedy import Plan

_VERDICT_ORDER: dict[str, int] = {
    "erasable": 0,
    "conditional": 1,
    "delayed": 2,
    "survives": 3,
}

_VERDICT_SENTENCES: dict[str, str] = {
    "erasable": "One stolen credential can erase this and every backup.",
    "conditional": "Possible if an unverified condition holds.",
    "delayed": "Possible, but it takes at least 7 days, so you could catch it.",
    "survives": "No single credential can erase every copy.",
}

_VERDICT_LABELS: dict[str, str] = {
    "erasable": "erasable",
    "conditional": "conditional",
    "delayed": "delayed",
    "survives": "survives",
}

_GLYPHS: dict[str, str] = {
    "erasable": "\u00d7",      # multiplication sign ×
    "conditional": "?",
    "delayed": "\u25f7",       # circle with upper right quadrant ◷
    "survives": "\u2713",      # check mark ✓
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

# Strip C0 (0x00-0x1F, includes ESC 0x1B), DEL (0x7F), and C1 (0x80-0x9F).
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _clean(text: str) -> str:
    return _CTRL_RE.sub("", text)


def _h(text: str) -> str:
    return html.escape(_clean(text), quote=True)


def _headline(analysis: Analysis) -> str:
    total = len(analysis.stores)
    if total == 0:
        return "No data stores were analysed."
    erasable = analysis.counts()["erasable"]
    noun = "data store" if total == 1 else "data stores"
    return (
        f"{erasable} of {total} {noun} can be erased, "
        "backups included, with one stolen credential"
    )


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


def _credential_summary(analysis: Analysis) -> list[dict[str, Any]]:
    """Aggregate how many stores each starting credential can erase or threaten."""
    names: dict[str, str] = {}
    erasable_cnt: dict[str, int] = {}
    conditional_cnt: dict[str, int] = {}
    delayed_cnt: dict[str, int] = {}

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
            if v == "erasable":
                erasable_cnt[t.principal_arn] = erasable_cnt.get(t.principal_arn, 0) + 1
            elif v == "conditional":
                conditional_cnt[t.principal_arn] = conditional_cnt.get(t.principal_arn, 0) + 1
            elif v == "delayed":
                delayed_cnt[t.principal_arn] = delayed_cnt.get(t.principal_arn, 0) + 1

    rows: list[dict[str, Any]] = []
    for arn, name in names.items():
        e = erasable_cnt.get(arn, 0)
        c = conditional_cnt.get(arn, 0)
        d = delayed_cnt.get(arn, 0)
        rows.append(
            {
                "arn": arn,
                "name": name,
                "erasable": e,
                "conditional": c,
                "delayed": d,
                "any_threat": e + c + d,
            }
        )
    rows.sort(key=lambda r: (-r["erasable"], -r["conditional"], -r["delayed"], r["name"], r["arn"]))
    return rows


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
    if not steps:
        steps.append(f"Use credential {threat.principal_name} directly")
    return steps


def _copy_destruction_line(cr: CopyResult) -> str:
    label = _clean(cr.copy.label)
    if not cr.copy.verified:
        return f"{label}: unverified (outside snapshot, not counted as surviving)"
    if cr.eventual == Access.NO or cr.route is None:
        return f"{label}: survives (no credential route)"
    qual = "confirmed" if cr.eventual == Access.YES else "conditional (MAYBE)"
    return f"{label}: {_clean(cr.route.explanation)} [{cr.route.speed}, {qual}]"


def _paint(text: str, verdict: str, color: bool) -> str:
    if not color:
        return text
    code = _ANSI_COLORS.get(verdict, "")
    return f"{code}{text}{_ANSI_RESET}" if code else text


def render_text(analysis: Analysis, plan: Plan | None = None, *, color: bool = False) -> str:
    """Render a plain-language terminal report."""
    lines: list[str] = []
    headline = _headline(analysis)
    lines.append(f"{_ANSI_BOLD}{headline}{_ANSI_RESET}" if color else headline)

    counts = analysis.counts()
    if analysis.stores:
        lines.append(
            f"Summary: {counts['erasable']} erasable, "
            f"{counts['conditional']} conditional, "
            f"{counts['delayed']} delayed, "
            f"{counts['survives']} survives"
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
            if sr.basis:
                flags.append(f"basis: {sr.basis}")
            flag_str = f" ({', '.join(flags)})" if flags else ""
            lines.append(
                f"- {_clean(store.name)} [{store.type}, account {_clean(store.account_id)}]: "
                f"{verdict_tag}{flag_str}"
            )
            lines.append(f"  {_VERDICT_SENTENCES[sr.verdict]}")

            copy_labels = [
                f"{_clean(c.label)}{' [unverified]' if not c.verified else ''}"
                for c in sr.copies
            ]
            lines.append(f"  Copies ({len(sr.copies)}): {', '.join(copy_labels)}")
            lines.append(f"  Credentials that can destroy it: {len(sr.threats)}")

            if sr.threats:
                first = sr.threats[0]
                lines.append(
                    f"  First threat: {_clean(first.principal_name)} ({_clean(first.principal_arn)})"
                )
                for idx, step in enumerate(_threat_steps_for_store(first), start=1):
                    lines.append(f"    {idx}. {_clean(step)}")
                for cr in first.results:
                    lines.append(f"    - {_copy_destruction_line(cr)}")
            else:
                for c in sr.copies:
                    if not c.verified:
                        lines.append(f"    - {_clean(c.label)}: unverified (outside snapshot)")
                    elif c in sr.survivors:
                        lines.append(f"    - {_clean(c.label)}: survives (immutable)")
                    else:
                        lines.append(f"    - {_clean(c.label)}: survives (no single credential can destroy all copies)")

            for note in sr.notes:
                lines.append(f"  Note: {_clean(note)}")
        lines.append("")

    creds = [c for c in _credential_summary(analysis) if c["any_threat"] > 0]
    lines.append("Most dangerous credentials:")
    if creds:
        for row in creds[:12]:
            lines.append(
                f"- {_clean(row['name'])}: can erase {row['erasable']} "
                f"(+{row['conditional']} conditional, +{row['delayed']} delayed)"
            )
    else:
        lines.append("- None of the analysed credentials can erase a store.")
    lines.append("")

    if plan is not None:
        lines.append("Recommended fixes:")
        if plan.fixes:
            for fix in plan.fixes:
                lines.append(f"- {_clean(fix.title)}")
                lines.append(f"  Why: {_clean(fix.why)}")
                for store_name, before_v, after_v in fix.changes:
                    lines.append(f"  Effect: {_clean(store_name)}: {before_v} -> {after_v}")
                lines.append("  Commands:")
                for cmd in fix.commands:
                    lines.append(f"    {_clean(cmd)}")
                lines.append(f"  Caution: {_clean(fix.caution)}")
            fc = plan.final_counts
            lines.append(
                f"After fixes: {fc['erasable']} erasable, "
                f"{fc['conditional']} conditional, "
                f"{fc['delayed']} delayed, "
                f"{fc['survives']} survives"
            )
        else:
            lines.append("- No additional fixes improved remaining verdicts.")
        for adv in plan.advice:
            lines.append(f"Advice: {_clean(adv)}")
        lines.append("")

    if analysis.snapshot.warnings:
        lines.append("Collection warnings:")
        for w in analysis.snapshot.warnings:
            lines.append(f"- {_clean(w)}")
        lines.append("")

    footer = f"Snapshot: {analysis.snapshot.collected_at.isoformat()} | lastcopy {__version__}"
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
  .card, section { break-inside: avoid; }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 1.5rem 1rem 3rem;
  background: var(--bg);
  color: var(--ink);
  font-family: system-ui, -apple-system, sans-serif;
  line-height: 1.5;
}
main { max-width: 68rem; margin: 0 auto; }
h1 { font-size: 1.5rem; margin: 0 0 1rem; line-height: 1.25; }
h2 { font-size: 1.2rem; margin: 2rem 0 0.75rem; }
h3 { font-size: 1.05rem; margin: 0 0 0.4rem; }
p { margin: 0.4rem 0; }
.muted { color: var(--muted); }
code, pre { font-family: ui-monospace, monospace; font-size: 0.875rem; }
pre {
  background: var(--bg);
  border: 1px solid var(--hairline);
  padding: 0.75rem;
  overflow-x: auto;
  border-radius: 4px;
}
.counts {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
  gap: 0.75rem;
  margin: 1rem 0 1.5rem;
}
.card {
  background: var(--surface);
  border: 1px solid var(--hairline);
  border-radius: 6px;
  padding: 0.9rem 1rem;
  margin-bottom: 1rem;
}
.count-num { font-size: 1.6rem; font-weight: 700; display: block; }
.mark {
  display: inline-block;
  width: 1.15rem;
  text-align: center;
  font-weight: 700;
  margin-right: 0.25rem;
}
.mark-erasable { color: var(--erasable); }
.mark-conditional { color: var(--conditional); }
.mark-delayed { color: var(--delayed); }
.mark-survives { color: var(--survives); }
.legend { display: flex; flex-wrap: wrap; gap: 1rem; margin: 0.5rem 0; }
.table-wrap { width: 100%; overflow-x: auto; margin: 0.5rem 0; }
table { width: 100%; border-collapse: collapse; background: var(--surface); }
th, td {
  border: 1px solid var(--hairline);
  padding: 0.45rem 0.6rem;
  text-align: left;
  vertical-align: top;
}
th { font-weight: 600; }
td.cell { text-align: center; white-space: nowrap; }
details { margin-top: 0.6rem; }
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


def _verdict_mark_html(verdict: str, *, sr_text: str | None = None) -> str:
    glyph = _GLYPHS[verdict]
    sr = f'<span class="sr-only">{_h(sr_text)}</span>' if sr_text else ""
    return f'<span class="mark mark-{verdict}" aria-hidden="true">{glyph}</span>{sr}'


def render_html(analysis: Analysis, plan: Plan | None = None) -> str:
    """Render a self-contained, JS-free HTML report."""
    counts = analysis.counts()
    sorted_stores = _sorted_stores(analysis)
    all_creds = _credential_summary(analysis)
    top_creds = all_creds[:12]
    hidden_creds = max(0, len(all_creds) - len(top_creds))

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
            f"{_verdict_mark_html(v)}"
            f"<span>{_h(label)}</span>"
            f'<span class="count-num">{counts[v]}</span>'
            "</div>"
        )
    parts.append("</div>")

    # Matrix table (stores x top 12 credentials)
    parts.append("<section>")
    parts.append("<h2>Credential blast-radius matrix</h2>")
    parts.append('<div class="legend" aria-label="Legend">')
    for v in ("erasable", "conditional", "delayed", "survives"):
        parts.append(f"<span>{_verdict_mark_html(v)} {_h(_VERDICT_LABELS[v])}</span>")
    parts.append("</div>")
    if all_creds:
        parts.append(
            f'<p class="muted">Showing top {len(top_creds)} of {len(all_creds)} credentials '
            f"({hidden_creds} not shown).</p>"
        )
    else:
        parts.append('<p class="muted">0 credentials analysed (0 not shown).</p>')

    if sorted_stores and top_creds:
        # Lookup (store_arn, principal_arn) -> verdict
        pair_verdict: dict[tuple[str, str], str] = {}
        for sr in sorted_stores:
            for t in sr.threats:
                pair_verdict[(sr.store.arn, t.principal_arn)] = _threat_verdict(t)

        parts.append('<div class="table-wrap"><table>')
        parts.append("<thead><tr><th>Store</th>")
        for cred in top_creds:
            parts.append(f'<th scope="col" title="{_h(cred["arn"])}">{_h(cred["name"])}</th>')
        parts.append("</tr></thead><tbody>")
        for sr in sorted_stores:
            parts.append(f'<tr><th scope="row">{_h(sr.store.name)}</th>')
            for cred in top_creds:
                v = pair_verdict.get((sr.store.arn, cred["arn"]), "survives")
                title = f"{sr.store.name} / {cred['name']}: {v}"
                parts.append(
                    f'<td class="cell" title="{_h(title)}">'
                    f"{_verdict_mark_html(v, sr_text=v)}"
                    "</td>"
                )
            parts.append("</tr>")
        parts.append("</tbody></table></div>")
    parts.append("</section>")

    # One section per store
    parts.append("<section>")
    parts.append("<h2>Data stores</h2>")
    for sr in sorted_stores:
        store = sr.store
        parts.append('<article class="card">')
        parts.append(
            f"<h3>{_verdict_mark_html(sr.verdict)}"
            f"{_h(store.name)}</h3>"
        )
        meta = [
            f"Verdict: {sr.verdict}",
            f"Type: {store.type}",
            f"Account: {store.account_id}",
            f"Threats: {len(sr.threats)} credential{'s' if len(sr.threats) != 1 else ''}",
        ]
        if sr.no_backup:
            meta.append("No verified backup")
        if sr.basis:
            meta.append(f"Basis: {sr.basis}")
        parts.append(f'<p class="muted">{_h(" | ".join(meta))}</p>')
        parts.append(f"<p>{_h(_VERDICT_SENTENCES[sr.verdict])}</p>")

        for note in sr.notes:
            parts.append(f"<p>Note: {_h(note)}</p>")

        parts.append('<div class="table-wrap"><table>')
        parts.append(
            "<thead><tr><th>Copy</th><th>Kind</th><th>Verified</th>"
            "<th>Created</th><th>Status</th></tr></thead><tbody>"
        )
        first_results = (
            {cr.copy.id: cr for cr in sr.threats[0].results} if sr.threats else {}
        )
        for c in sr.copies:
            created = c.created_at.isoformat() if c.created_at else "-"
            cr = first_results.get(c.id)
            if cr is not None:
                status_text = _copy_destruction_line(cr)
            elif not c.verified:
                status_text = "Unverified (outside snapshot)"
            elif c in sr.survivors:
                status_text = "Survives (immutable)"
            else:
                status_text = "Survives (split permissions)"
            parts.append(
                "<tr>"
                f"<td>{_h(c.label)}</td>"
                f"<td>{_h(c.kind)}</td>"
                f"<td>{'yes' if c.verified else 'no'}</td>"
                f"<td>{_h(created)}</td>"
                f"<td>{_h(status_text)}</td>"
                "</tr>"
            )
        parts.append("</tbody></table></div>")

        if sr.threats:
            parts.append("<details>")
            parts.append(
                f"<summary>Evidence ({len(sr.threats)} credential"
                f"{'s' if len(sr.threats) != 1 else ''})</summary>"
            )
            for t in sr.threats:
                parts.append(
                    f"<p><strong>{_h(t.principal_name)}</strong> "
                    f'<span class="muted">({_h(t.principal_arn)})</span></p>'
                )
                parts.append("<ol>")
                for step in _threat_steps_for_store(t):
                    parts.append(f"<li>{_h(step)}</li>")
                parts.append("</ol><ul>")
                for cr in t.results:
                    parts.append(f"<li>{_h(_copy_destruction_line(cr))}</li>")
                parts.append("</ul>")
            parts.append("</details>")
        parts.append("</article>")
    parts.append("</section>")

    # Fixes
    if plan is not None:
        parts.append("<section>")
        parts.append("<h2>Recommended fixes</h2>")
        if plan.fixes:
            for fix in plan.fixes:
                parts.append('<article class="card">')
                parts.append(f"<h3>{_h(fix.title)}</h3>")
                parts.append(f"<p>{_h(fix.why)}</p>")
                parts.append("<ul>")
                for store_name, before_v, after_v in fix.changes:
                    parts.append(f"<li>{_h(store_name)}: {_h(before_v)} &rarr; {_h(after_v)}</li>")
                parts.append("</ul>")
                cmds_block = "\n".join(_h(c) for c in fix.commands)
                parts.append(f"<pre><code>{cmds_block}</code></pre>")
                parts.append(f'<p class="muted">Caution: {_h(fix.caution)}</p>')
                parts.append("</article>")
            fc = plan.final_counts
            parts.append(
                f"<p>Projected counts after fixes: {fc['erasable']} erasable, "
                f"{fc['conditional']} conditional, {fc['delayed']} delayed, "
                f"{fc['survives']} survives.</p>"
            )
        else:
            parts.append('<div class="card"><p>No fixes improved remaining verdicts.</p></div>')
        for adv in plan.advice:
            parts.append(f'<div class="card"><p>{_h(adv)}</p></div>')
        parts.append("</section>")

    # Limits and warnings
    parts.append("<section>")
    parts.append("<h2>Limits and warnings</h2>")
    parts.append('<div class="card"><ul>')
    for w in analysis.snapshot.warnings:
        parts.append(f"<li>Warning: {_h(w)}</li>")
    for limit_note in (
        "An SCP does not bind the AWS Organizations management account, and nothing but immutability binds the account root user.",
        "S3 Object Lock default retention covers only objects written after it was set; existing objects need S3 Batch Operations.",
        "Analysis assumes setting RDS automated backup retention to 0 deletes existing automated backups.",
        "A snapshot describes one moment in time.",
    ):
        parts.append(f"<li>{_h(limit_note)}</li>")
    parts.append("</ul></div>")
    parts.append("</section>")

    parts.append(
        "<footer>"
        f"Snapshot collected at {_h(analysis.snapshot.collected_at.isoformat())} "
        f"&middot; lastcopy {_h(__version__)}"
        "</footer>"
    )
    parts.append("</main></body></html>")
    return "\n".join(parts)
