#!/usr/bin/env bash
# One command to run TrustFlow locally. Needs Python 3.12+.
set -euo pipefail
cd "$(dirname "$0")"
PROJECT="${1:-fixtures/safeops}"
python3 -m venv .venv 2>/dev/null || true
# shellcheck disable=SC1091
source .venv/bin/activate
pip -q install -e ".[dev]" >/dev/null
echo "TrustFlow — attack-path exposure, validation and findings"
echo "project: $PROJECT"
python3 -m pytest -q >/dev/null && echo "self-test: all green"
echo "opening http://127.0.0.1:8080  (Ctrl-C to stop)"
exec trustflow serve --graph "$PROJECT/graph.yaml" --connections "$PROJECT/connections.yaml"
