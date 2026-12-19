"""AccessReviewer over kubectl: the questions go to the cluster as SubjectAccessReviews, in one call per batch.

A SubjectAccessReview asks the API server's authorizer "may this user, in these groups, do this?" and stores
nothing. The analyst's own kubectl context sends it, so the caller needs `create subjectaccessreviews`
(authorization.k8s.io), which cluster admins have; nobody is impersonated and nothing in the cluster changes.
"""
from __future__ import annotations

import json
import subprocess

from trustflow.validation.domain.permissions import Answer, Question

BATCH = 200


def _review(q: Question) -> dict:
    attrs = {"verb": q.verb, "resource": q.resource, "namespace": q.namespace}
    if q.subresource:
        attrs["subresource"] = q.subresource
    if q.group:
        attrs["group"] = q.group
    if q.name:
        attrs["name"] = q.name
    return {"apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview",
            "spec": {"user": q.subject.user, "groups": list(q.subject.groups), "resourceAttributes": attrs}}


def _objects(text: str) -> list[dict]:
    """kubectl prints one JSON object per created item, back to back."""
    dec, i, out = json.JSONDecoder(), 0, []
    while i < len(text):
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        obj, i = dec.raw_decode(text, i)
        out.append(obj)
    return out


class KubectlAccessReview:
    def __init__(self, context: str, kubeconfig: str | None = None, kubectl: str = "kubectl", timeout: int = 120):
        self.context, self.kubeconfig, self.kubectl, self.timeout = context, kubeconfig, kubectl, timeout

    def review(self, questions: list[Question]) -> list[Answer]:
        out: list[Answer] = []
        for i in range(0, len(questions), BATCH):
            out += self._batch(questions[i:i + BATCH])
        return out

    def _batch(self, qs: list[Question]) -> list[Answer]:
        cmd = [self.kubectl, "--context", self.context, "create", "-f", "-", "-o", "json"]
        if self.kubeconfig:
            cmd[1:1] = ["--kubeconfig", self.kubeconfig]
        body = json.dumps({"apiVersion": "v1", "kind": "List", "items": [_review(q) for q in qs]})
        r = subprocess.run(cmd, input=body, capture_output=True, text=True, encoding="utf-8", timeout=self.timeout)
        if r.returncode != 0:
            raise RuntimeError(f"kubectl could not ask the cluster: {(r.stderr or r.stdout).strip()[:400]}")
        got = _objects(r.stdout)
        if len(got) != len(qs):
            raise RuntimeError(f"kubectl answered {len(got)} of {len(qs)} access reviews")
        answers = []
        for obj in got:
            st = obj.get("status") or {}
            answers.append(Answer(allowed=bool(st.get("allowed")), reason=str(st.get("reason") or ""),
                                  error=str(st.get("evaluationError") or "") if not st.get("allowed") else ""))
        return answers
