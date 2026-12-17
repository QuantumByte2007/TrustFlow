from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from trustflow.cli import load_connections
from trustflow.governance.domain.scope import Action, check
from trustflow.exposure.adapters.opengraph import to_opengraph
from trustflow.exposure.domain import load_snapshot
from trustflow.contracts import Connection, Edge, GraphSnapshot, Node, SecretFingerprint

FIX = Path(__file__).parent.parent / "fixtures" / "safeops"


def edge(**kw):
    base = {"id": "e1", "from": {"kind": "Pod", "id": "a"}, "to": {"kind": "Secret", "id": "b"},
            "kind": "READ", "source": "test"}
    base.update(kw)
    return base


def test_conditional_edge_needs_precondition():
    with pytest.raises(ValidationError):
        Edge.model_validate(edge(status="conditional"))
    Edge.model_validate(edge(status="conditional", precondition="x", preconditionLikelihood=0.5))


def test_snapshot_rejects_unknown_node():
    with pytest.raises(ValidationError):
        GraphSnapshot.model_validate({"name": "t", "nodes": [{"id": "a", "kind": "Pod", "name": "a"}],
                                      "edges": [edge()]})


def test_node_cannot_be_entry_and_jewel():
    with pytest.raises(ValidationError):
        Node.model_validate({"id": "a", "kind": "X", "name": "a", "entry": {"profile": "internet", "weight": 1},
                             "crownJewel": {"value": "high"}})


def test_secret_fingerprint_never_keeps_value():
    f = SecretFingerprint.of("TIKO_CONTEXT_KEY", "s3cr3t-value")
    assert "s3cr3t" not in f.model_dump_json() and f.length == 12 and len(f.sha256_prefix) == 12


def test_validation_connection_needs_sandbox_and_approval():
    c = {"id": "x1", "name": "x", "type": "eks_cluster", "mode": "validation", "owner": "o",
         "auth": {"method": "kube_exec", "clusterEndpoint": "https://e", "execCommand": ["true"]}, "scope": {}}
    with pytest.raises(ValidationError):
        Connection.model_validate(c)
    Connection.model_validate({**c, "sandbox": True, "approvedBy": "me", "expiresAt": "2030-01-01T00:00:00Z"})


def test_auth_must_match_target_type():
    with pytest.raises(ValidationError):
        Connection.model_validate({"id": "x1", "name": "x", "type": "aws_account", "owner": "o", "scope": {},
                                   "auth": {"method": "github_app", "appId": 1, "installationId": 2,
                                            "privateKeyRef": "vault://k"}})


def test_impersonation_only_for_validation():
    with pytest.raises(ValidationError):
        Connection.model_validate({"id": "x1", "name": "x", "type": "eks_cluster", "owner": "o", "scope": {},
                                   "auth": {"method": "kube_exec", "clusterEndpoint": "https://e",
                                            "execCommand": ["true"], "impersonate": "system:admin"}})


@pytest.fixture(scope="module")
def conns():
    return load_connections(FIX / "connections.yaml")


@pytest.mark.parametrize("kw,allow,reason", [
    (dict(operation="validate", namespace="demo", technique="k8s.privilege-escalation.privileged-pod"), True, "in scope"),
    (dict(operation="validate", namespace="kube-system", technique="k8s.privilege-escalation.privileged-pod"), False, "excluded"),
    (dict(operation="validate", namespace="demo", technique="aws.persistence.iam-create-admin-user"), False, "allowlist"),
    (dict(operation="validate", namespace="demo", technique="k8s.privilege-escalation.privileged-pod", dryRun=False), False, "approval"),
    (dict(operation="validate", namespace="demo", technique="k8s.privilege-escalation.privileged-pod", dryRun=False, runApprovedBy="hiba"), True, "in scope"),
    (dict(operation="validate", ip="10.42.3.4", technique="k8s.credential-access.dump-secrets"), True, "in scope"),
    (dict(operation="validate", ip="10.0.3.4", technique="k8s.credential-access.dump-secrets"), False, "CIDR"),
    (dict(operation="validate", technique="k8s.credential-access.dump-secrets"), False, "unscoped"),
    (dict(operation="collect", cluster="other-cluster"), False, "cluster"),
])
def test_scope_policy_sandbox(conns, kw, allow, reason):
    d = check(Action(connectionId="sandbox-eks", **kw), conns, now=datetime(2026, 12, 15, tzinfo=timezone.utc))
    assert d.allow is allow
    assert any(reason in r for r in d.reasons)


def test_policy_denies_after_expiry(conns):
    d = check(Action(connectionId="sandbox-eks", operation="collect", cluster="tiko-sandbox"), conns,
              now=datetime(2027, 6, 1, tzinfo=timezone.utc))
    assert not d.allow and "expired" in d.reasons[0]


def test_read_only_connection_cannot_validate(conns):
    d = check(Action(connectionId="sandbox-aws", operation="validate", account="123456789012", technique="t"), conns)
    assert not d.allow and any("read_only" in r for r in d.reasons)


def test_opengraph_export_shape():
    og = to_opengraph(load_snapshot(FIX / "graph.yaml"))
    g = og["graph"]
    assert len(g["nodes"]) == 28 and len(g["edges"]) == 29
    assert all(k.startswith("TF") for n in g["nodes"] for k in n["kinds"])
    assert all(e["kind"].startswith("TF_") and e["start"]["match_by"] == "id" for e in g["edges"])
    for n in g["nodes"]:
        for v in n["properties"].values():
            assert isinstance(v, (str, int, float, bool))
