"""Render findings as Markdown for the team, and a short notification line per owner."""
from __future__ import annotations

from trustflow.findings.domain.findings import Finding
from trustflow.contracts.validation import RunRecord

_BADGE = {"proven": "PROVEN", "partially-proven": "PARTIAL", "unproven": "UNPROVEN", "refuted": "REFUTED"}


def findings_markdown(findings: list[Finding], rec: RunRecord, changes: list[str]) -> str:
    lines = [f"# Validation findings — {rec.graph}", ""]
    lines.append(f"Run `{rec.id}` · playbook `{rec.playbook}` · operator **{rec.operator}** ({rec.operator_kind})"
                 + (f" · approved by **{rec.approved_by}**" if rec.approved_by else "")
                 + f" · {'live' if rec.live else 'read-only'}")
    proven = [f for f in findings if f.status == "proven"]
    lines += ["", f"**{len(proven)} of {len(findings)}** reported paths are proven end to end. "
                  f"{sum(len(c.split()) and 1 for c in changes)} edge statuses changed.", ""]
    if not findings:
        lines += ["This run exercised no path to a crown jewel.", ""]
    for f in findings:
        lines += [f"## {_BADGE[f.status]} — {f.title}", ""]
        lines.append(f"- **Crown jewel:** {f.jewel} ({f.jewel_value}) · owner **{f.owner}**")
        lines.append(f"- **SLA tier:** {f.tier} · path likelihood {f.likelihood}")
        if f.validated_edges:
            lines.append(f"- **Validated edges:** {', '.join(f.validated_edges)}")
        if f.refuted_edges:
            lines.append(f"- **Refuted edges:** {', '.join(f.refuted_edges)}")
        if f.recommended_fix:
            lines.append(f"- **Recommended fix:** {f.recommended_fix}")
        lines += ["", "| Hop | Edge | Status | Proven this run |", "| --- | --- | --- | --- |"]
        for h in f.hops:
            mark = "yes" if h["proven"] else ""
            lines.append(f"| {h['from']} → {h['to']} | {h['edge']} | {h['status']} | {mark} |")
        lines.append("")
    if changes:
        lines += ["## Graph changes", "", *[f"- {c}" for c in changes], ""]
    denied = {k: v for k, v in rec.denied.items() if v}
    if denied:
        lines += ["## Checks not run", ""]
        for cid, why in denied.items():
            lines.append(f"- **{cid}:** {'; '.join(why)}")
        lines.append("")
    lines += ["---", "_Evidence holds names, lengths and 12-char hashes only; no secret values. "
              "Logs are in the kit's `evidence/" + rec.id + "/`._"]
    return "\n".join(lines)


def owner_notifications(findings: list[Finding], rec: RunRecord) -> dict[str, str]:
    """One message per owner who has a proven or partially-proven finding."""
    msgs: dict[str, list[str]] = {}
    for f in findings:
        if f.status in ("proven", "partially-proven"):
            msgs.setdefault(f.owner, []).append(
                f"- [{_BADGE[f.status]}] {f.title} (tier {f.tier}). Fix: {f.recommended_fix or 'see finding'}")
    return {owner: f"TrustFlow validation {rec.id}: paths to your crown jewels are confirmed.\n" + "\n".join(items)
            for owner, items in msgs.items()}
