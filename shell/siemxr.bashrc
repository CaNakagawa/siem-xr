# SIEM XR preconfigured shell (shell/siemxr.bashrc). Runs as the gateway's user, started from
# the headset when the owner sets SIEMXR_SHELL=1. It has no SIEM tokens in its environment.
# Edit this file to add your own tools; keep secrets out of it.

stty cols "${COLUMNS:-96}" rows "${LINES:-28}" 2>/dev/null
[ -r "$HOME/.bashrc" ] && SIEMXR_NESTED=1 . "$HOME/.bashrc" >/dev/null 2>&1
export HISTFILE="$HOME/.siemxr_shell_history" HISTSIZE=2000
PS1='\[\e[1;35m\]hunt\[\e[0m\]@\h:\[\e[36m\]\w\[\e[0m\]\$ '
alias ll='ls -alF --color=auto' ls='ls --color=auto' grep='grep --color=auto'

# --- Hunting helpers (read-only; each one says what it runs) ---------------------------------
_run() { printf '\e[2m$ %s\e[0m\n' "$*"; "$@"; }
have() { command -v "$1" >/dev/null 2>&1; }

# Who is this address? Reverse DNS, WHOIS summary, and local connections to it.
ip-info() {
  [ -n "$1" ] || { echo "usage: ip-info <address>"; return 1; }
  have dig && _run dig +short -x "$1"
  have whois && _run whois "$1" | grep -Ei '^(netname|orgname|org-name|country|descr|cidr|abuse-mailbox):' | head -n 12
  _run ss -tunp dst "$1" 2>/dev/null
}
# Names: A/AAAA/MX/TXT records.
dns-info() { [ -n "$1" ] || { echo "usage: dns-info <name>"; return 1; }; have dig && for t in A AAAA MX TXT; do _run dig +short "$1" "$t"; done; }
# Open connections and listening services on this host.
net-now() { _run ss -tunap 2>/dev/null | head -n 60; }
listening() { _run ss -tulpn 2>/dev/null; }
# Processes as a tree, optionally filtered.
ptree() { if [ -n "$1" ]; then _run ps -eo pid,ppid,user,etime,args --forest | grep -i --color=auto -E "PID|$1"; else _run ps -eo pid,ppid,user,etime,args --forest | head -n 80; fi; }
# Recent sign-ins and failures (needs read access to the logs).
logins() { _run last -n 20 2>/dev/null; }
failed-logins() { _run journalctl -q --since "-24h" -g 'Failed password|authentication failure' --no-pager 2>/dev/null | tail -n 40; }
# Hash a file.
hash-file() { [ -n "$1" ] || { echo "usage: hash-file <file>"; return 1; }; _run sha256sum "$1"; }
# Recently changed files under a path (default: /tmp).
recent-files() { _run find "${1:-/tmp}" -xdev -type f -mmin -"${2:-60}" -printf '%TY-%Tm-%Td %TH:%TM  %u  %p\n' 2>/dev/null | sort | tail -n 40; }

hunt-help() {
  cat <<'HELP'
Hunting helpers:
  ip-info <ip>        reverse DNS, WHOIS summary, local connections
  dns-info <name>     A, AAAA, MX, TXT records
  net-now             open connections        listening   listening services
  ptree [filter]      process tree            logins / failed-logins
  hash-file <file>    SHA-256                 recent-files [path] [minutes]
Type `exit` or press Close to end the shell.
HELP
}

printf '\e[1;35mSIEM XR hunt shell\e[0m on %s — type \e[1mhunt-help\e[0m for helpers.\n' "$(hostname)"
