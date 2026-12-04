"""Render the review console directly from the local audit store."""

from html import escape
from typing import Literal
from urllib.parse import urlencode

from domain.policy import Policy
from domain.models import StoredAudit
from ledger.store import Verification

_LABELS = {"pass": ("Compliant", "green"), "warning": ("Needs review", "amber"), "critical": ("Critical breach", "red")}


def tag(value: str) -> str:
    label, color = _LABELS[value]
    return f'<span class="tag {color}"><i class="dot {color}" aria-hidden="true"></i>{label}</span>'


def page(title: str, content: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} in Call Ledger</title><link rel="stylesheet" href="/assets/style.css">
</head><body><main class="workspace">
<header class="page-header">
  <div class="heading"><h1>{title}</h1><span class="environment">Local engine</span></div>
  <details class="view-switch"><summary class="control">Views <span class="chevron" aria-hidden="true"></span></summary>
    <nav class="view-options" aria-label="Workspace views"><a href="/#audits">Call audits</a><a href="/policy">Policy pack</a><a href="/ledger">Ledger integrity</a></nav>
  </details>
</header>{content}
<footer class="page-footer"><span>Call Ledger</span><span>The engine redacts evidence before it saves the audit.</span></footer>
</main></body></html>"""


def audit_list(
    counts: dict[str, int],
    days: list[tuple[str, int]],
    latency: float,
    rows: list[StoredAudit],
    verdict: str | None,
    offset: int,
    limit: int,
) -> str:
    total = sum(counts.values())
    pass_rate = 100 * counts.get("pass", 0) / total if total else 0
    stats = (
        ("Calls audited", f"{total:,}"),
        ("Compliance rate", f"{pass_rate:.1f}%"),
        ("Critical breaches", f"{counts.get('critical', 0):,}"),
        ("Audit latency at p95", f"{latency:.1f} ms"),
    )
    tiles = "".join(
        f'<div class="metric"><span class="metric-title">{label}</span><span class="metric-value">{value}</span></div>'
        for label, value in stats
    )
    recent = days[-14:]
    max_count = max((count for _, count in recent), default=1)
    bars = "".join(
        f'<div class="chart-column"><div class="plot-cell" style="--height:{count / max_count:%}" title="{count:,} calls on {escape(day)}"><span class="bar"></span></div>'
        + (f'<span class="chart-date">{escape(day[5:])}</span>' if index % 3 == 0 else "")
        + "</div>"
        for index, (day, count) in enumerate(recent)
    )
    outcomes = "".join(
        f'<a class="outcome-row" href="/?{urlencode({"verdict": key})}#audits">{tag(key)}'
        f'<span class="outcome-count">{counts.get(key, 0):,}</span><span class="outcome-share">'
        f'{100 * counts.get(key, 0) / total if total else 0:.1f}%</span></a>'
        for key in _LABELS
    )
    options = '<option value="">All verdicts</option>' + "".join(
        f'<option value="{code}" {"selected" if code == verdict else ""}>{label}</option>'
        for code, (label, _) in _LABELS.items()
    )
    body = []
    for entry in rows:
        call = entry.audit
        identifier = escape(call.call_id)
        finding = escape(call.findings[0].rule) if call.findings else "No findings"
        body.append(
            f'<tr><td><a class="call-link mono" href="/calls/{identifier}">{identifier}</a></td>'
            f'<td class="mono time-cell">{escape(call.started_at.strftime("%b %d %H:%M"))}</td>'
            f'<td>{escape(call.agent.title())}</td><td>{finding}</td><td>{tag(call.verdict)}</td>'
            f'<td class="numeric mono">{entry.latency_ms:.1f} ms</td></tr>'
        )
    table_rows = "".join(body) or '<tr><td class="empty" colspan="6">No calls in this view.</td></tr>'
    matches = counts.get(verdict, 0) if verdict else total
    navigation = ""
    for label, target in (("Previous", max(0, offset - limit)), ("Next", offset + limit)):
        if (label == "Previous" and offset) or (label == "Next" and target < matches):
            query = urlencode({"verdict": verdict or "", "offset": target, "limit": limit})
            navigation += f'<a class="control small" href="/?{escape(query)}#audits">{label}</a>'
    return page("Call audits", f"""
<section id="audits" class="metrics" aria-label="Audit statistics">{tiles}</section>
<div class="analysis-grid">
  <section class="panel"><div class="panel-header"><div><h2>Audit volume</h2><p>The chart counts audits by call date.</p></div>
    <span class="chart-key">Peak {max_count if recent else 0:,} calls</span></div>
    <div class="chart"><div class="chart-bars" style="--columns:{max(1, len(recent))}">{bars}</div></div>
  </section>
  <section class="panel outcome-panel"><div class="panel-header"><div><h2>Policy outcomes</h2><p>Each call takes the severity of its most serious finding.</p></div></div>
    <div id="outcomes">{outcomes}</div></section>
</div>
<section class="records-panel">
  <div class="panel-header records-header"><div><h2>Stored audits</h2><p>Open a record for redacted transcript evidence.</p></div>
    <form class="filter-controls" action="/#audits"><label class="select control">
    <select name="verdict" aria-label="Verdict">{options}</select><span class="chevron" aria-hidden="true"></span></label>
    <button class="control" type="submit">Filter</button></form></div>
  <div class="table-wrap" role="region" aria-label="Stored audit records" tabindex="0"><table><thead><tr>
    <th>Call ID</th><th>Call start (UTC)</th><th>Voice agent</th><th>First finding</th><th>Verdict</th><th class="numeric">Latency</th>
  </tr></thead><tbody>{table_rows}</tbody></table></div>
  <div class="table-footer"><span>{matches:,} matching calls</span><div class="pagination">{navigation}</div></div>
</section>""")


def details(entry: StoredAudit, policy: Policy) -> str:
    audit = entry.audit
    findings = []
    for finding in audit.findings:
        rule = policy.rules.get(finding.rule)
        description = rule.title if rule else finding.rule
        evidence = "".join(
            f'<blockquote><span class="mono">Turn {span.turn + 1}</span><p>{escape(audit.turns[span.turn].text[span.start:span.end])}</p></blockquote>'
            for span in finding.spans
        )
        guidance = escape(rule.remediation) if rule else ""
        findings.append(
            f'<section class="drawer-section evidence"><p class="eyebrow">{escape(finding.method)} for {escape(finding.rule)}</p>'
            f'<h3>{escape(description)}</h3><p>{guidance}</p>{evidence}</section>'
        )
    redacted = "".join(
        f'<blockquote><span class="mono">{escape(turn.speaker.title())} at turn {index}</span><p>{escape(turn.text)}</p></blockquote>'
        for index, turn in enumerate(audit.turns, 1)
    )
    return page(escape(audit.call_id), f"""<section class="drawer-meta">{tag(audit.verdict)}
<dl><div><dt>Policy pack</dt><dd>{escape(audit.policy_version)}</dd></div>
<div><dt>Latency</dt><dd>{entry.latency_ms:.1f} ms</dd></div></dl></section>
{"".join(findings) or '<section class="drawer-section"><h3>No findings</h3></section>'}
<section class="drawer-section evidence"><h2>Redacted transcript</h2>{redacted}</section>
<p><a class="text-action" href="/#audits">Return to call audits</a></p>""")


def policy_view(policy: Policy) -> str:
    items = "".join(
        f'<details class="policy-item"><summary><div><h3>{escape(rule.title)}</h3>'
        f'<p>{escape(rule.method)} for {escape(identifier)}</p></div>{tag(rule.severity)}'
        f'<span class="chevron" aria-hidden="true"></span></summary><ul><li>{escape(rule.remediation)}</li></ul></details>'
        for identifier, rule in policy.rules.items()
    )
    return page("Policy pack", f'<div class="section-banner"><h2>Signed financial voice policy</h2><span class="mono">{escape(policy.version)}</span></div>{items}')


def ledger_view(status: Verification) -> str:
    color: Literal["green", "red"] = "green" if status.valid else "red"
    message = (
        f"The verifier checked {status.count:,} records and confirmed every link."
        if status.valid
        else f"The verifier found a mismatch after {status.count:,} valid records."
    )
    return page(
        "Ledger integrity",
        f'<div class="section-banner"><h2>Audit record integrity</h2></div><p class="chain-status {color}">{message}</p>'
        '<details><summary>Ledger fingerprint</summary>'
        '<p>The final valid record has this SHA-256 fingerprint.</p>'
        f'<code class="mono" style="overflow-wrap:anywhere">{escape(status.head)}</code></details>',
    )
