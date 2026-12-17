"""Graph diff for the CI gate: what a change does to the paths that reach crown jewels.

    trustflow diff base.yaml head.yaml --fail-on track --format md

A path is identified by its node sequence. The gate fails when the head snapshot contains a path to a
crown jewel that the base snapshot did not, at or above the chosen SLA tier (track < attend < act).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from trustflow.exposure.domain.analysis import Analysis, analyze
from trustflow.exposure.domain.model import Assumptions
from trustflow.exposure.domain.rules import tier_rank
from trustflow.contracts.graph import GraphSnapshot

@dataclass
class PathChange:
    nodes: list[str]
    tier: str
    likelihood: float
    labels: list[str]
    before_tier: str | None = None
    before_likelihood: float | None = None


@dataclass
class GraphDiff:
    exposure_before: float
    exposure_after: float
    new_paths: list[PathChange] = field(default_factory=list)
    removed_paths: list[PathChange] = field(default_factory=list)
    escalated_paths: list[PathChange] = field(default_factory=list)
    new_pairs: list[tuple[str, str]] = field(default_factory=list)
    closed_pairs: list[tuple[str, str]] = field(default_factory=list)
    added_edges: list[str] = field(default_factory=list)
    removed_edges: list[str] = field(default_factory=list)

    def gate(self, fail_on: str = "Track") -> tuple[bool, list[str]]:
        """Return (passed, reasons). New or escalated paths at or above `fail_on` fail the gate."""
        floor = tier_rank(fail_on)
        reasons = [f"new path ({p.tier}, p={p.likelihood:.3f}): {' > '.join(p.nodes)}"
                   for p in self.new_paths if tier_rank(p.tier) >= floor]
        reasons += [f"path escalated {p.before_tier} -> {p.tier}: {' > '.join(p.nodes)}"
                    for p in self.escalated_paths if tier_rank(p.tier) >= floor]
        return (not reasons, reasons)


def _edge_key(e) -> str:
    return f"{e.from_.id} -[{e.kind}]-> {e.to.id}"


def diff(base: GraphSnapshot, head: GraphSnapshot, a: Assumptions | None = None) -> GraphDiff:
    a = a or Assumptions()
    rb: Analysis = analyze(base, a)
    rh: Analysis = analyze(head, a)
    before = {tuple(p.nodes): p for p in rb.paths}
    after = {tuple(p.nodes): p for p in rh.paths}
    d = GraphDiff(exposure_before=rb.exposure, exposure_after=rh.exposure)
    for key, p in after.items():
        if key not in before:
            d.new_paths.append(PathChange(list(key), p.tier, p.likelihood, p.labels))
        elif tier_rank(p.tier) > tier_rank(before[key].tier):
            b = before[key]
            d.escalated_paths.append(PathChange(list(key), p.tier, p.likelihood, p.labels, b.tier, b.likelihood))
    for key, p in before.items():
        if key not in after:
            d.removed_paths.append(PathChange(list(key), p.tier, p.likelihood, p.labels))
    pb, ph = set(rb.pairs), set(rh.pairs)
    d.new_pairs = sorted(ph - pb)
    d.closed_pairs = sorted(pb - ph)
    eb = {_edge_key(e) for e in base.edges}
    eh = {_edge_key(e) for e in head.edges}
    d.added_edges = sorted(eh - eb)
    d.removed_edges = sorted(eb - eh)
    return d


def render_markdown(d: GraphDiff, fail_on: str = "Track") -> str:
    passed, reasons = d.gate(fail_on)
    delta = d.exposure_after - d.exposure_before
    lines = [f"### TrustFlow graph gate: {'passed' if passed else 'FAILED'}", "",
             f"Exposure {d.exposure_before:.2f} -> {d.exposure_after:.2f} ({delta:+.2f}). "
             f"Gate fails on new or escalated paths at tier {fail_on} or above.", ""]
    if d.new_paths or d.escalated_paths or d.removed_paths:
        lines += ["| Change | Tier | Likelihood | Path |", "| --- | --- | --- | --- |"]
        for p in d.new_paths:
            lines.append(f"| new | {p.tier} | {p.likelihood:.3f} | {' → '.join(p.nodes)} |")
        for p in d.escalated_paths:
            lines.append(f"| escalated from {p.before_tier} | {p.tier} | {p.likelihood:.3f} | {' → '.join(p.nodes)} |")
        for p in d.removed_paths:
            lines.append(f"| removed | {p.tier} | {p.likelihood:.3f} | {' → '.join(p.nodes)} |")
        lines.append("")
    else:
        lines += ["No path to a crown jewel changed.", ""]
    if d.added_edges or d.removed_edges:
        lines.append(f"Edges: {len(d.added_edges)} added, {len(d.removed_edges)} removed.")
    return "\n".join(lines) + "\n"
