"""The server picks up a changed project without a restart, and survives a half-written file."""
import os
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from trustflow.web.app import create_app

FIX = Path(__file__).parent.parent / "fixtures" / "safeops"


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "safeops"
    shutil.copytree(FIX, root)
    return root


def _touch_later(path: Path):
    """Edits within one filesystem tick must still count as a change."""
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))


def test_new_graph_is_served_without_restart(project):
    client = TestClient(create_app(str(project / "graph.yaml"), str(project / "connections.yaml")))
    before = client.get("/api/overview").json()
    graph = project / "graph.yaml"
    graph.write_text(graph.read_text(encoding="utf-8").replace(f"name: {before['snapshot']}", "name: renamed", 1),
                     encoding="utf-8")
    _touch_later(graph)
    assert client.get("/api/overview").json()["snapshot"] == "renamed"


def test_broken_file_keeps_last_good_state(project):
    app = create_app(str(project / "graph.yaml"), str(project / "connections.yaml"))
    client = TestClient(app)
    before = client.get("/api/overview").json()
    graph = project / "graph.yaml"
    graph.write_text("nodes: [this is not a snapshot", encoding="utf-8")
    _touch_later(graph)
    assert client.get("/api/overview").json() == before
    assert app.state.projects.default.files.last_error
