from pathlib import Path

from trustflow.cli import main
from trustflow.exposure.domain import load_snapshot
from trustflow.exposure.domain.diff import diff, render_markdown

FIX = Path(__file__).parent.parent / "fixtures" / "safeops"
BEFORE = FIX / "snapshots" / "2026-12-14T23-00Z.yaml"
AFTER = FIX / "graph.yaml"


def test_new_path_g_fails_the_gate():
    d = diff(load_snapshot(BEFORE), load_snapshot(AFTER))
    assert [p.nodes for p in d.new_paths] == [["POD_ANY", "LOKI", "CAP_IDS", "BOOKINGS"]]
    assert d.new_pairs == [("POD_ANY", "BOOKINGS")]
    assert len(d.added_edges) == 3 and not d.removed_edges
    passed, reasons = d.gate("Track")
    assert not passed and "LOKI" in reasons[0]


def test_gate_threshold():
    d = diff(load_snapshot(BEFORE), load_snapshot(AFTER))
    assert d.gate("Act")[0] is True       # path G is Attend
    assert d.gate("Attend")[0] is False


def test_removing_a_path_passes():
    d = diff(load_snapshot(AFTER), load_snapshot(BEFORE))
    assert len(d.removed_paths) == 1 and not d.new_paths
    assert d.gate()[0] is True
    assert d.exposure_after < d.exposure_before


def test_identical_snapshots():
    d = diff(load_snapshot(AFTER), load_snapshot(AFTER))
    assert not (d.new_paths or d.removed_paths or d.escalated_paths or d.added_edges)
    assert "No path to a crown jewel changed" in render_markdown(d)


def test_cli_exit_codes(capsys):
    assert main(["diff", str(BEFORE), str(AFTER)]) == 1
    assert main(["diff", str(AFTER), str(BEFORE)]) == 0
    assert main(["diff", str(BEFORE), str(AFTER), "--fail-on", "act"]) == 0
    main(["diff", str(BEFORE), str(AFTER), "--format", "md"])
    assert "FAILED" in capsys.readouterr().out
