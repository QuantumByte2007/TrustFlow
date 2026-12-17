import pytest
from pathlib import Path

from trustflow.discovery.adapters import kubescape
from trustflow.exposure.domain import analyze, load_snapshot
from trustflow.exposure.domain.merge import merge

FIX = Path(__file__).parent.parent / "fixtures" / "kubescape"


def snap():
    return kubescape.load(FIX / "synthetic-report-v2.json")


def edges_by_kind(s):
    return {(e.from_.id, e.to.id): e for e in s.edges}


def test_only_failed_mapped_controls_become_edges():
    s, summary = snap()
    # failed: frontend 4 (C-0256, C-0260, C-0034, C-0016), debug-tools 3, sa 1, configmap 1 = 9
    assert summary["failed"] == 9
    assert summary["mapped"] == 8
    assert summary["ignored_controls"] == {"C-0016": "Allow privilege escalation"}
    assert len(s.edges) == 8  # passed C-0057 and skipped C-0048 produce nothing


def test_edge_mapping():
    s, _ = snap()
    e = edges_by_kind(s)
    fe = "k8s/Deployment/demo/frontend"
    dbg = "k8s/Pod/observability/debug-tools"
    assert e[("INTERNET", fe)].kind == "EXPOSED_TO_INTERNET" and e[("INTERNET", fe)].attack == ["T1190"]
    assert e[("ANY_POD", fe)].kind == "NO_NETWORK_POLICY"
    assert e[(fe, "k8s/ServiceAccount/demo/frontend-sa")].kind == "TOKEN_STEAL"   # from the pod template
    priv = [x for x in s.edges if x.from_.id == dbg and x.kind == "CE_PRIVILEGED"][0]
    assert priv.status == "static" and priv.to.id == "k8s/Node/*"
    pid = [x for x in s.edges if x.from_.id == dbg and x.kind == "CE_HOST_PID_IPC"][0]
    assert pid.status == "conditional" and pid.precondition_likelihood == 0.4
    assert e[("k8s/ServiceAccount/demo/orders-api-sa", "k8s/Secret/demo/*")].kind == "CAN_LIST_SECRETS"
    assert e[("k8s/ConfigMap/demo/orders-config", "k8s/Credential/demo/orders-config")].kind == "CREDENTIALS_IN_CONFIG"


def test_evidence_points_back_to_kubescape():
    s, _ = snap()
    priv = [x for x in s.edges if x.kind == "CE_PRIVILEGED"][0]
    assert priv.evidence[0] == "kubescape:C-0057:/v1/observability/Pod/debug-tools"
    assert "failedPath=spec.containers[0].securityContext.privileged" in priv.evidence
    assert priv.controls == ["Kubescape C-0057 Privileged container"]


def test_entry_points_are_declared():
    s, _ = snap()
    n = {x.id: x for x in s.nodes}
    assert n["INTERNET"].entry.profile == "internet" and n["ANY_POD"].entry.weight == 0.6


def test_merge_with_declarations_produces_paths():
    s, _ = snap()
    decl = load_snapshot(FIX / "declarations.yaml")
    g = merge([s, decl], "demo")
    res = analyze(g)
    routes = {tuple(p.nodes) for p in res.paths}
    assert ("INTERNET", "k8s/Deployment/demo/frontend", "k8s/ServiceAccount/demo/frontend-sa",
            "k8s/ServiceAccount/demo/orders-api-sa", "k8s/Secret/demo/*") in routes
    assert ("ANY_POD", "k8s/Pod/observability/debug-tools", "k8s/Node/*") in routes


def test_merge_keeps_strongest_status_and_unites_evidence():
    s, _ = snap()
    validated = s.model_copy(deep=True)
    for e in validated.edges:
        e.status = "validated"
        e.precondition, e.precondition_likelihood = None, None
        e.evidence = ["ev-1"]
    m = merge([s, validated], "m")
    assert all(e.status == "validated" for e in m.edges)
    assert all("ev-1" in e.evidence and len(e.evidence) >= 2 for e in m.edges)


def test_min_cut_without_known_fixes_flags_fixes_to_design():
    s, _ = snap()
    res = analyze(merge([s, load_snapshot(FIX / "declarations.yaml")], "demo"))
    assert res.min_cut["nodes"] and res.min_cut["fixToDesign"] == res.min_cut["nodes"]
    assert res.min_cut["uncuttable"] == []


# ---- real scan: Kubescape v3.0.46 on the Kubernetes Goat lab (lab/kind-cluster.yaml), 2026-12-17 ----

GOAT_REPORT = FIX / "goat-lab-kubescape-v3.0.46.json"
GOAT_DECLARATIONS = Path(__file__).parent.parent / "lab" / "goat" / "declarations.yaml"
NODE = "k8s/Node/*"


def goat_result():
    scan, summary = kubescape.load(GOAT_REPORT, "goat-lab")
    return analyze(merge([scan, load_snapshot(GOAT_DECLARATIONS)], "goat-lab")), summary


def test_real_goat_report_converts():
    _, summary = goat_result()
    assert summary["mapped"] >= 40


def test_real_goat_scan_finds_both_documented_container_escapes():
    """Ground truth: Goat's 'DIND exploitation' (health-check) and 'container escape' (system-monitor) scenarios."""
    res, _ = goat_result()
    to_node = {p.nodes[1] for p in res.paths if p.jewel == NODE}
    assert "k8s/Deployment/default/health-check-deployment" in to_node
    assert "k8s/Deployment/default/system-monitor-deployment" in to_node


@pytest.mark.xfail(strict=True, reason="Kubescape C-0015 passes a Role with resources ['*']: needs the KubeHound adapter")
def test_real_goat_scan_finds_the_rbac_path_to_secrets():
    """Ground truth: Goat's 'RBAC least privileges misconfiguration' (big-monolith-sa can read every secret)."""
    res, _ = goat_result()
    assert any("k8s/ServiceAccount/big-monolith/big-monolith-sa" in p.nodes for p in res.paths)
