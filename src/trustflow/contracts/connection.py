"""Connection schema: a target TrustFlow may read or test, how it authenticates, and its scope (ADR 0003)."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Annotated, Literal, Union

from pydantic import BaseModel, ConfigDict, Field, model_validator


class _Model(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", use_enum_values=True)


class TargetType(str, Enum):
    aws_account = "aws_account"
    eks_cluster = "eks_cluster"
    kubernetes = "kubernetes"
    github_repo = "github_repo"


class ConnectionMode(str, Enum):
    read_only = "read_only"
    validation = "validation"


# ---- authentication methods: federated only, never a static key -------------------------------

class AwsWebIdentity(_Model):
    method: Literal["aws_web_identity"] = "aws_web_identity"
    role_arn: str = Field(alias="roleArn", pattern=r"^arn:aws:iam::\d{12}:role/.+$")
    token_source: Literal["github_actions", "kubernetes_sa", "file"] = Field(alias="tokenSource")
    token_file: str | None = Field(default=None, alias="tokenFile")
    audience: str = "sts.amazonaws.com"
    session_seconds: int = Field(default=900, alias="sessionSeconds", ge=900, le=3600)


class KubeExec(_Model):
    method: Literal["kube_exec"] = "kube_exec"
    cluster_endpoint: str = Field(alias="clusterEndpoint")
    exec_command: list[str] = Field(alias="execCommand", description="e.g. ['aws','eks','get-token','--cluster-name','tiko']")
    impersonate: str | None = Field(default=None, description="Validation only: test an edge as this identity")


class KubeOidc(_Model):
    method: Literal["kube_oidc"] = "kube_oidc"
    cluster_endpoint: str = Field(alias="clusterEndpoint")
    issuer_url: str = Field(alias="issuerUrl")
    client_id: str = Field(alias="clientId")
    impersonate: str | None = None


class GithubApp(_Model):
    method: Literal["github_app"] = "github_app"
    app_id: int = Field(alias="appId")
    installation_id: int = Field(alias="installationId")
    private_key_ref: str = Field(alias="privateKeyRef", description="Reference to a secret store entry, never the key")


Auth = Annotated[Union[AwsWebIdentity, KubeExec, KubeOidc, GithubApp], Field(discriminator="method")]


# ---- scope ------------------------------------------------------------------------------------

class Scope(_Model):
    accounts: list[str] = Field(default_factory=list)
    regions: list[str] = Field(default_factory=list)
    clusters: list[str] = Field(default_factory=list)
    namespaces: list[str] = Field(default_factory=list, description="Allowed namespaces; '*' = all")
    exclude_namespaces: list[str] = Field(default_factory=list, alias="excludeNamespaces")
    cidrs: list[str] = Field(default_factory=list, description="Network ranges probes may touch")
    repos: list[str] = Field(default_factory=list)
    techniques: list[str] = Field(default_factory=list, description="Allowlisted technique ids (validation only)")


class Connection(_Model):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    name: str
    type: TargetType
    mode: ConnectionMode = ConnectionMode.read_only
    sandbox: bool = Field(default=False, description="Declared sandbox; validation connections must be sandboxes")
    auth: Auth
    scope: Scope
    owner: str
    approved_by: str | None = Field(default=None, alias="approvedBy")
    expires_at: datetime | None = Field(default=None, alias="expiresAt")

    @model_validator(mode="after")
    def _rules(self) -> "Connection":
        auth_ok = {
            "aws_account": {"aws_web_identity"},
            "eks_cluster": {"kube_exec", "kube_oidc"},
            "kubernetes": {"kube_exec", "kube_oidc"},
            "github_repo": {"github_app"},
        }[self.type]
        if self.auth.method not in auth_ok:
            raise ValueError(f"connection {self.id}: {self.auth.method} cannot authenticate a {self.type}")
        if self.mode == ConnectionMode.validation.value:
            if not self.sandbox:
                raise ValueError(f"connection {self.id}: validation connections must target a sandbox")
            if not (self.approved_by and self.expires_at):
                raise ValueError(f"connection {self.id}: validation connections need approvedBy and expiresAt")
        if getattr(self.auth, "impersonate", None) and self.mode != ConnectionMode.validation.value:
            raise ValueError(f"connection {self.id}: impersonation is only allowed on validation connections")
        return self
