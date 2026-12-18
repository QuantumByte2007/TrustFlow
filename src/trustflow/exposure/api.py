"""Public interface of the exposure module (docs/design/modules/exposure.md).

Other modules, the web layer and the CLI import from here, never from exposure.domain or exposure.adapters.
"""
from trustflow.exposure.adapters.opengraph import to_opengraph
from trustflow.exposure.domain import views
from trustflow.exposure.domain.analysis import (Analysis, AttackPath, Path, analyze, exhaustive_min_cuts, exposure_score,
                                                weighted_min_cut)
from trustflow.exposure.domain.diff import GraphDiff, PathChange, diff, render_markdown
from trustflow.exposure.domain.evidence import EdgeProof, apply_proofs
from trustflow.exposure.domain.evidence import apply_to_graph as apply_evidence
from trustflow.exposure.domain.merge import merge
from trustflow.exposure.domain.results import ChokePoint, CutFix, CutPlan, FixRank, Sensitivity
from trustflow.exposure.domain.model import Assumptions, edge_likelihood, entries, jewels, pivots, to_networkx
from trustflow.exposure.domain.rules import Tier, merge_takes_other, run_outcome, tier_rank
from trustflow.exposure.ports import SnapshotRepository

__all__ = [
    "EdgeProof", "apply_proofs",
    "Analysis", "Assumptions", "AttackPath", "ChokePoint", "CutFix", "CutPlan", "FixRank", "Sensitivity", "GraphDiff", "Path", "PathChange", "SnapshotRepository", "Tier", "analyze",
    "apply_evidence", "diff", "edge_likelihood", "entries", "exhaustive_min_cuts", "exposure_score", "jewels",
    "merge", "merge_takes_other", "pivots", "render_markdown", "run_outcome", "tier_rank", "to_networkx",
    "to_opengraph", "views", "weighted_min_cut",
]
