#!/bin/sh
# Stratus keeps its attack state in $HOME/.stratus-red-team. Run by hand or by tf, it uses the session's own
# (on /work, gone with the container), so session cleanup sees and reverts everything this session detonated.
HOME=/work/tools-home exec /usr/local/lib/trustflow/stratus "$@"
