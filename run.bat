@echo off
REM One command to run TrustFlow locally on Windows. Needs Python 3.12+.
cd /d "%~dp0"
if not exist .venv python -m venv .venv
call .venv\Scripts\activate
pip -q install -e ".[dev]"
echo Opening http://127.0.0.1:8080  (Ctrl-C to stop)
trustflow serve --graph fixtures/safeops/graph.yaml --connections fixtures/safeops/connections.yaml
