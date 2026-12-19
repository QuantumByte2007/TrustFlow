#!/bin/sh
# Prepare the session's writable places (the root file system is read-only), then run the sandbox.
#   /work/tools-home  the tools' home for this session only: Stratus state, Terraform, Kubescape caches
#   $HOME             the operator's home: a persistent volume per project when the box has one, else on /work
set -eu
T=/work/tools-home
mkdir -p "$T/.kube" "$T/.stratus-red-team" "$HOME" "$HOME/.kube" /work/recordings /work/evidence
# Stratus's Terraform reads ~/.kube/config, not $KUBECONFIG; the session's kubeconfig changes every session
ln -sfn "$KUBECONFIG" "$T/.kube/config"
ln -sfn "$KUBECONFIG" "$HOME/.kube/config"
# the pinned Terraform, so Stratus does not download one
ln -sfn /usr/local/bin/terraform "$T/.stratus-red-team/terraform"
exec trustflow-sandbox "$@"
