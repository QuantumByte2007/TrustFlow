"""KubeHound adapter: its graph folded onto TrustFlow's nodes, so it merges with Kubescape's.

A small export in KubeHound 1.6.7's shapes checks each rule; the real Goat export (fixtures/kubehound) checks the
result against the lab's ground truth.
"""
from __future__ import annotations

from pathlib import Path

from trustflow.discovery.adapters import kubehound, kubehound_graph
from trustflow.exposure.api import Assumptions, analyze, merge

from trustflow.discovery.adapters import kubescape
from trustflow.bootstrap import load_snapshot

from test_kubescape import GOAT_DECLARATIONS, GOAT_REPORT


def V(i, cls, **props):
    return {"id": i, "label": "vertex", "class": cls, "runID": "01JABCDEFGHJKMNPQRSTVWXYZ0", "cluster": "kind-lab", **props}


def E(label, out, in_, tid=None):
    return {"label": label, "out": out, "in": in_, "props": {"attckTechniqueID": tid} if tid else {}}


EXPORT = {
    "runID": "01JABCDEFGHJKMNPQRSTVWXYZ0", "cluster": "kind-lab",
    "vertices": [
        V(1, "Container", name="app", pod="big-monolith-7d9f8c-x2k4q", namespace="big-monolith"),
        V(2, "Pod", name="big-monolith-7d9f8c-x2k4q", namespace="big-monolith", serviceAccount="big-monolith-sa"),
        V(3, "Identity", name="big-monolith-sa", namespace="big-monolith", type="ServiceAccount"),
        V(4, "PermissionSet", name="secret-reader", namespace="big-monolith",
          rules="[API()::R(*)::N()::V(get,watch,list)]"),
        V(5, "Identity", name="vault-sa", namespace="big-monolith", type="ServiceAccount"),
        V(6, "Node", name="trustflow-lab-worker"),
        V(7, "Container", name="sys", pod="system-monitor-abc12", namespace="default"),
        V(8, "Volume", name="host-root", type="HostPath", sourcePath="/", mountPath="/host"),
        V(9, "Endpoint", name="web::TCP::http", namespace="default", exposure=3, port=80, serviceEndpoint="web"),
        V(10, "Endpoint", name="internal", namespace="default", exposure=1, port=8080),
        V(11, "PermissionSet", name="pod-reader", namespace="default", rules="[API()::R(pods)::N()::V(get,list)]"),
    ],
    "edges": [
        E("IDENTITY_ASSUME", 1, 3), E("PERMISSION_DISCOVER", 3, 4), E("TOKEN_LIST", 4, 5),
        E("PERMISSION_DISCOVER", 5, 11),                   # reads pods only: no secrets edge
        E("CONTAINER_ATTACH", 2, 1),                       # pod -> its own container: a self-loop once folded
        E("VOLUME_DISCOVER", 7, 8), E("EXPLOIT_HOST_WRITE", 8, 6, "T1611"),
        E("POD_ATTACH", 6, 2),                             # out of a node: not modelled
        E("ENDPOINT_EXPLOIT", 9, 7), E("ENDPOINT_EXPLOIT", 10, 1),
    ],
}
WORKLOADS = {"big-monolith/big-monolith-7d9f8c-x2k4q": {"kind": "Deployment", "name": "big-monolith"},
             "default/system-monitor-abc12": {"kind": "DaemonSet", "name": "system-monitor"}}


def edges(snap):
    return {(e.from_.id, e.kind, e.to.id): e for e in snap.edges}


def test_containers_fold_onto_workloads_and_permission_sets_and_volumes_become_one_edge():
    snap, summary = kubehound.convert(EXPORT, WORKLOADS)
    es = edges(snap)
    dep, sa = "k8s/Deployment/big-monolith/big-monolith", "k8s/ServiceAccount/big-monolith/big-monolith-sa"
    assert (dep, "IDENTITY_ASSUME", sa) in es
    assert (sa, "TOKEN_LIST", "k8s/ServiceAccount/big-monolith/vault-sa") in es
    secrets = es[(sa, "CAN_LIST_SECRETS", "k8s/Secret/*/*")]
    assert secrets.attack == ["T1552.007"] and "reads secrets in big-monolith" in secrets.evidence
    escape = es[("k8s/DaemonSet/default/system-monitor", "EXPLOIT_HOST_WRITE", "k8s/Node/*")]
    assert escape.attack == ["T1611"] and "VOLUME_DISCOVER Volume:host-root" in escape.evidence[0]
    exploit = es[("ANY_POD", "ENDPOINT_EXPLOIT", "k8s/DaemonSet/default/system-monitor")]   # behind a Service
    assert exploit.status == "conditional" and exploit.precondition_likelihood == 0.5
    assert not any(k[0] == "ANY_POD" and k[2] == dep for k in es)       # a container port only: left out
    assert not any(k[0] == "k8s/ServiceAccount/big-monolith/vault-sa" for k in es)   # reads pods, not secrets
    assert not any(k[0] == "k8s/Node/*" for k in es)                    # nothing out of a node
    assert summary["failed"] == 10 and summary["ignored_controls"]["CONTAINER_ATTACH"] == 1


def test_a_pod_without_an_owner_stays_a_pod():
    snap, _ = kubehound.convert(EXPORT, {})
    assert "k8s/Pod/big-monolith/big-monolith-7d9f8c-x2k4q" in {n.id for n in snap.nodes}


GOAT_KUBEHOUND = Path(__file__).parent.parent / "fixtures" / "kubehound" / "goat-lab-kubehound-v1.6.7.json"


def test_real_goat_export_converts():
    snap, summary = kubehound.load(GOAT_KUBEHOUND)
    es = edges(snap)
    sa = "k8s/ServiceAccount/big-monolith/big-monolith-sa"
    assert (sa, "CAN_LIST_SECRETS", "k8s/Secret/*/*") in es               # Goat's secret-reader Role (R(*))
    assert ("k8s/Deployment/big-monolith/hunger-check-deployment", "IDENTITY_ASSUME", sa) in es
    assert any(k[1].startswith("CE_") and k[2] == "k8s/Node/*" for k in es)
    assert all(e.attack for e in snap.edges)
    assert not any(n.id.startswith("k8s/Node/") and n.id != "k8s/Node/*" for n in snap.nodes)   # static pods
    assert summary["failed"] > 400 and summary["mapped"] > 200


def test_merged_with_kubescape_the_rbac_path_to_secrets_appears():
    """The gap Kubescape leaves (test_kubescape xfail): big-monolith-sa reads every secret."""
    ks, _ = kubescape.load(GOAT_REPORT, "goat-lab")
    kh, _ = kubehound.load(GOAT_KUBEHOUND)
    res = analyze(merge([ks, kh, load_snapshot(GOAT_DECLARATIONS)], "goat"), Assumptions())
    on_path = [p for p in res.paths if "k8s/ServiceAccount/big-monolith/big-monolith-sa" in p.nodes]
    assert on_path and all(p.nodes[-1] == "k8s/Secret/*/*" for p in on_path)


def test_graphson3_decoding():
    typed = {"@type": "g:List", "@value": [
        {"@type": "g:Map", "@value": [{"@type": "g:T", "@value": "id"}, {"@type": "g:Int64", "@value": 4136},
                                      "class", "Pod", "rules", {"@type": "g:List", "@value": ["a", "b"]}]},
        {"@type": "janusgraph:RelationIdentifier", "@value": {"relationId": "6c4-36g-..."}},
    ]}
    assert kubehound_graph.decode(typed) == [{"id": 4136, "class": "Pod", "rules": ["a", "b"]}, "6c4-36g-..."]
