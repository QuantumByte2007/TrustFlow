"""What the core hands the agent runtime to start one agentic session (docs/design/modules/agents.md)."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class _M(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")


class AgentBudget(_M):
    max_steps: int = Field(default=24, ge=1, le=200, alias="maxSteps", description="LLM turns, tool calls included")
    max_seconds: int = Field(default=900, ge=30, le=7200, alias="maxSeconds")


class AgentRun(_M):
    """One agent on one session. The agent reaches the cluster only through mcp_url, with mcp_token."""

    session_id: str = Field(alias="sessionId")
    campaign_id: str = Field(alias="campaignId")
    title: str
    live: bool
    techniques: list[str] = Field(default_factory=list, description="Stratus technique ids the policy allows")
    paths: list[str] = Field(default_factory=list, description="attack paths the campaign sets out to prove")
    mcp_url: str = Field(alias="mcpUrl")
    mcp_token: str = Field(alias="mcpToken", repr=False)
    budget: AgentBudget = AgentBudget()


class AgentStatus(_M):
    session_id: str = Field(alias="sessionId")
    state: str = Field(description="running | finished | cancelled | failed | lost")
    steps: int = 0
    verdicts: dict[str, str] = Field(default_factory=dict, description="technique -> holds | blocked | error")
    detail: str = ""
