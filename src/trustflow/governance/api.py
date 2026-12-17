"""Public interface of the governance module (docs/design/modules/governance.md)."""
from trustflow.governance.adapters.auth import describe as describe_auth
from trustflow.governance.adapters.signing import generate_keypair, key_id, sign_policy
from trustflow.governance.domain.four_eyes import authorize_live
from trustflow.governance.domain.scope import Action, Decision, Operation, check as check_scope
from trustflow.governance.domain.session_policy import MAX_TTL, PolicyRefused, issue_policy

__all__ = ["MAX_TTL", "Action", "Decision", "Operation", "PolicyRefused", "authorize_live", "check_scope",
           "describe_auth", "generate_keypair", "issue_policy", "key_id", "sign_policy"]
