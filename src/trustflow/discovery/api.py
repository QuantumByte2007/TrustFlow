"""Public interface of the discovery module (docs/design/modules/discovery.md).

A collector adapter turns one tool's report into a GraphSnapshot. Adding a tool = one adapter + one line in
ADAPTERS; nothing else changes (the CLI's `adapt` command lists the tools from here).
"""
from __future__ import annotations

from pathlib import Path
from typing import Callable

from trustflow.contracts.graph import GraphSnapshot
from trustflow.discovery.adapters import kubehound, kubehound_scan, kubescape, kubescape_scan

# tool name -> function(report path, snapshot name) -> (snapshot, summary)
ADAPTERS: dict[str, Callable[[str | Path, str | None], tuple[GraphSnapshot, dict]]] = {
    "kubescape": kubescape.load,
    "kubehound": kubehound.load,
}


def supported_tools() -> list[str]:
    return sorted(ADAPTERS)


def ingest(tool: str, report: str | Path, name: str | None = None) -> tuple[GraphSnapshot, dict]:
    """Convert one tool report into a snapshot. Raises ValueError for a tool without an adapter."""
    if tool not in ADAPTERS:
        raise ValueError(f"no adapter for {tool!r}; supported: {', '.join(supported_tools())}")
    return ADAPTERS[tool](report, name)


def scan_kubescape(**kwargs) -> Path:
    """Run Kubescape in a container against a cluster; returns the report's path (kubescape_scan.scan)."""
    return kubescape_scan.scan(**kwargs)


def scan_kubehound(**kwargs) -> Path:
    """Run KubeHound against one kubectl context; returns the report's path (kubehound_scan.scan)."""
    return kubehound_scan.scan(**kwargs)


__all__ = ["ADAPTERS", "ingest", "scan_kubehound", "scan_kubescape", "supported_tools"]
