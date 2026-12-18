#!/usr/bin/env bash
# Open one sandbox session against the kind lab: mint a 30-minute token, issue and sign the session policy,
# start the hardened sandbox container.  Usage:
#   lab/sandbox/session.sh                # manual mode: the console, in this terminal
#   lab/sandbox/session.sh mcp            # agentic mode: MCP over HTTP on 127.0.0.1:8811 (token printed)
# Env: OPERATOR (technician), APPROVER (lab-owner), TTL (30m), IMAGE (trustflow-sandbox:dev)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MODE="${1:-console}"
CTX=kind-trustflow-lab
OUT="$ROOT/out/session"
IMAGE="${IMAGE:-trustflow-sandbox:dev}"
TTL="${TTL:-30m}"
TF="$ROOT/.venv/bin/trustflow"; [ -x "$TF" ] || TF="$ROOT/.venv/Scripts/trustflow"
mkdir -p "$OUT"
host_path() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }

kubectl --context "$CTX" apply -f "$ROOT/src/trustflow/workspace/validator-rbac.yaml" >/dev/null
TOKEN="$(kubectl --context "$CTX" -n trustflow create token trustflow-validator --duration "$TTL")"
CA="$(kind get kubeconfig --name trustflow-lab --internal | awk '/certificate-authority-data/ {print $2}')"
umask 077
cat > "$OUT/kubeconfig" <<KC
apiVersion: v1
kind: Config
clusters: [{name: lab, cluster: {server: "https://trustflow-lab-control-plane:6443", certificate-authority-data: "$CA"}}]
users: [{name: trustflow-validator, user: {token: "$TOKEN"}}]
contexts: [{name: lab, context: {cluster: lab, user: trustflow-validator}}]
current-context: lab
KC

[ -f "$ROOT/out/keys/policy-signing.key" ] || "$TF" keygen -o "$ROOT/out/keys"
SESSION_MODE=manual; [ "$MODE" = mcp ] && SESSION_MODE=agentic
OPERATOR="${OPERATOR:-technician}"; [ "$MODE" = mcp ] && OPERATOR="${OPERATOR_AGENT:-validator-agent}"
"$TF" session-policy --connections "$ROOT/lab/goat/connections.yaml" --team "$ROOT/lab/goat/team.yaml" \
  --connection kind-lab --operator "$OPERATOR" --live --approved-by "${APPROVER:-lab-owner}" \
  --mode "$SESSION_MODE" --ttl "$TTL" --key "$ROOT/out/keys/policy-signing.key" -o "$OUT/policy.json"

RUN=(docker run --rm --name "trustflow-session-$$" --network kind
     --read-only --tmpfs /tmp:rw,exec,size=128m --tmpfs /work:rw,exec,size=1g,uid=10001,gid=10001,mode=0700
     --cap-drop ALL --security-opt no-new-privileges --memory 1g --cpus 1 --pids-limit 256
     -e "TRUSTFLOW_IMAGE=$IMAGE@$(docker image inspect "$IMAGE" --format '{{.Id}}')"
     -v "$(host_path "$OUT/policy.json"):/etc/trustflow/policy.json:ro"
     -v "$(host_path "$ROOT/out/keys/policy-signing.pub"):/etc/trustflow/policy.pub:ro"
     -v "$(host_path "$OUT/kubeconfig"):/etc/trustflow/kubeconfig:ro")
if [ "$MODE" = mcp ]; then
  SESSION_TOKEN="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  echo "MCP: http://127.0.0.1:8811/mcp   Authorization: Bearer $SESSION_TOKEN"
  MSYS_NO_PATHCONV=1 "${RUN[@]}" -e "TRUSTFLOW_SESSION_TOKEN=$SESSION_TOKEN" -p 127.0.0.1:8811:8811 "$IMAGE" mcp --http
else
  TTY=(-i); [ -t 0 ] && TTY=(-it)
  MSYS_NO_PATHCONV=1 "${RUN[@]}" "${TTY[@]}" "$IMAGE" console
fi
