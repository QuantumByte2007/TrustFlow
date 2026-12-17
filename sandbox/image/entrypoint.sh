#!/bin/sh
# Prepare the session's writable home on /work (the root file system is read-only), then run the sandbox.
set -eu
mkdir -p "$HOME/.kube" "$HOME/.stratus-red-team"
# Stratus's Terraform reads ~/.kube/config, not $KUBECONFIG
[ -e "$HOME/.kube/config" ] || ln -s "$KUBECONFIG" "$HOME/.kube/config"
# the pinned Terraform, so Stratus does not download one
[ -e "$HOME/.stratus-red-team/terraform" ] || ln -s /usr/local/bin/terraform "$HOME/.stratus-red-team/terraform"
exec trustflow-sandbox "$@"
