"""Public interface of the governance module (docs/design/modules/governance.md)."""
from trustflow.governance.adapters.auth import describe as describe_auth
from trustflow.governance.domain.four_eyes import authorize_live
from trustflow.governance.domain.scope import Action, Decision, Operation, check as check_scope

__all__ = ["Action", "Decision", "Operation", "authorize_live", "check_scope", "describe_auth"]
