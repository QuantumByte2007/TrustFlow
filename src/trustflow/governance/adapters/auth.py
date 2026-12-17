"""Credential acquisition for connections (ADR 0003).

`describe()` is what the UI and the CLI show before anything runs. `aws_credentials()` performs the
real AssumeRoleWithWebIdentity exchange; it is not exercised by unit tests and needs a sandbox account
with an OIDC provider that trusts the token issuer.
"""
from __future__ import annotations

import os

from trustflow.contracts.connection import AwsWebIdentity, Connection, GithubApp, KubeExec, KubeOidc


def describe(conn: Connection) -> str:
    a = conn.auth
    if isinstance(a, AwsWebIdentity):
        return (f"OIDC token from {a.token_source} exchanged with AWS STS AssumeRoleWithWebIdentity for "
                f"{a.role_arn}, sessions of {a.session_seconds}s; no stored keys")
    if isinstance(a, KubeExec):
        who = f", impersonating {a.impersonate}" if a.impersonate else ""
        return f"Short-lived token from `{' '.join(a.exec_command)}` for {a.cluster_endpoint}{who}"
    if isinstance(a, KubeOidc):
        who = f", impersonating {a.impersonate}" if a.impersonate else ""
        return f"OIDC token from {a.issuer_url} (client {a.client_id}) for {a.cluster_endpoint}{who}"
    if isinstance(a, GithubApp):
        return f"GitHub App {a.app_id}, installation {a.installation_id}, key from {a.private_key_ref}"
    raise TypeError(type(a))


def _read_token(a: AwsWebIdentity) -> str:
    if a.token_source == "kubernetes_sa":
        path = a.token_file or "/var/run/secrets/eks.amazonaws.com/serviceaccount/token"
    elif a.token_source == "file":
        if not a.token_file:
            raise ValueError("tokenFile is required when tokenSource is 'file'")
        path = a.token_file
    else:  # github_actions: the runner exposes a request URL/token; fetching it is done by the workflow
        path = os.environ.get("TRUSTFLOW_OIDC_TOKEN_FILE", "")
        if not path:
            raise RuntimeError("set TRUSTFLOW_OIDC_TOKEN_FILE to the OIDC token written by the workflow")
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


def aws_credentials(conn: Connection) -> dict:
    """Exchange an OIDC token for temporary AWS credentials. Requires the 'aws' extra (boto3)."""
    if not isinstance(conn.auth, AwsWebIdentity):
        raise TypeError(f"connection {conn.id} does not use aws_web_identity")
    import boto3  # optional dependency

    resp = boto3.client("sts").assume_role_with_web_identity(
        RoleArn=conn.auth.role_arn,
        RoleSessionName=f"trustflow-{conn.id}"[:64],
        WebIdentityToken=_read_token(conn.auth),
        DurationSeconds=conn.auth.session_seconds,
    )
    return resp["Credentials"]
