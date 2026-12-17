"""TrustFlow validation sandbox (docs/design/modules/sandbox.md).

Runs inside one disposable container per session. Two programs share the same tool pipeline:
the MCP server (for the agent, over HTTP) and the console (for the technician, in a terminal).
Depends on `trustflow.contracts` only.
"""
