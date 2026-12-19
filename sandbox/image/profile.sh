# TrustFlow attack box: every login shell of the operator (/etc/profile.d). The home folder persists between this
# project's sessions; these settings stay in the image so a persistent home never carries stale copies.
export PATH="$HOME/bin:$HOME/.local/bin:$PATH"
export EDITOR=vim PAGER=less LESS=-R
export HISTFILE="$HOME/.bash_history" HISTSIZE=10000 HISTFILESIZE=50000 HISTCONTROL=ignoredups HISTTIMEFORMAT='%F %T '
if [ -n "$BASH_VERSION" ] && [ -n "$PS1" ]; then
  [ -f /usr/share/bash-completion/bash_completion ] && . /usr/share/bash-completion/bash_completion
  . <(kubectl completion bash 2>/dev/null)
  alias k=kubectl ll='ls -la' ..='cd ..'
  complete -o default -F __start_kubectl k
  shopt -s histappend checkwinsize
  PROMPT_COMMAND='history -a'
  PS1='\[\e[1;36m\]tf\[\e[0m\] \[\e[33m\]${TRUSTFLOW_SESSION:-box}\[\e[0m\] \[\e[1;34m\]\w\[\e[0m\] \$ '
  if [ -z "$TRUSTFLOW_MOTD_SHOWN" ]; then
    export TRUSTFLOW_MOTD_SHOWN=1
    cat /etc/trustflow-motd
  fi
  [ -f "$HOME/.bashrc" ] && . "$HOME/.bashrc"
fi
