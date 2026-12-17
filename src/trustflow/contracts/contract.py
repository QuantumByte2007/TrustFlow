"""SecurityContract (trustflow.io/v1alpha1).

The full contract is owned by axis 2 (compiler). This module holds the part the exposure graph
needs today: identity, declared calls and cloud access (the intended edges) and the `exposure`
block (crown jewel value and owner). Unknown fields are kept so the compiler can extend the model.
"""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from .graph import Value


class _Open(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="allow")


class Call(_Open):
    service: str
    port: int
    protocol: str = "TCP"


class CloudAccess(_Open):
    provider: str
    resource_type: str = Field(alias="resourceType")
    resource: str
    actions: list[str]


class Identity(_Open):
    service_account: str = Field(alias="serviceAccount")


class Network(_Open):
    calls: list[Call] = Field(default_factory=list)


class Exposure(_Open):
    crown_jewel: bool = Field(default=False, alias="crownJewel")
    value: Value = Value.medium
    owner: str | None = None


class Spec(_Open):
    identity: Identity
    network: Network = Field(default_factory=Network)
    cloud_access: list[CloudAccess] = Field(default_factory=list, alias="cloudAccess")
    exposure: Exposure | None = None


class Metadata(_Open):
    name: str
    namespace: str


class SecurityContract(_Open):
    api_version: str = Field(alias="apiVersion", pattern=r"^trustflow\.io/v1alpha1$")
    kind: str = Field(pattern=r"^SecurityContract$")
    metadata: Metadata
    spec: Spec
