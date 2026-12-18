"""trustflow-agents serve: the agent runtime the core starts agentic sessions on."""
from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path


def token_from(path: Path) -> str:
    """Shared with the core (sandbox.yaml agents.tokenFile). Created on first start, readable by the owner only."""
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(secrets.token_urlsafe(32), encoding="utf-8")
        os.chmod(path, 0o600)
    return path.read_text(encoding="utf-8").strip()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="trustflow-agents")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run the agent runtime on 127.0.0.1")
    s.add_argument("--port", type=int, default=5100)
    s.add_argument("--token-file", type=Path, default=Path("out/keys/agents.token"))
    s.add_argument("--model", default="qwen2.5:7b")
    s.add_argument("--ollama", default="http://127.0.0.1:11434")
    s.add_argument("--num-ctx", type=int, default=8192)
    a = ap.parse_args(argv)

    import uvicorn

    from trustflow_agents.llm import LLMError, OllamaProvider
    from trustflow_agents.runtime import AgentRuntime
    from trustflow_agents.service import create_app

    llm = OllamaProvider(a.model, a.ollama, num_ctx=a.num_ctx)
    try:
        llm.check()
    except LLMError as exc:
        print(f"trustflow-agents: {exc}", file=sys.stderr)
        return 2
    print(f"agent runtime on http://127.0.0.1:{a.port} with {llm.name}")
    uvicorn.run(create_app(AgentRuntime(llm), token_from(a.token_file)), host="127.0.0.1", port=a.port,
                log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
