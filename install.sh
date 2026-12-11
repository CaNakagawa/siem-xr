#!/usr/bin/env bash
# SIEM XR installer and launcher for the gateway host (Linux or macOS).
#
#   ./install.sh                 set up: check Node.js, create .env with a new admin token, run the tests
#   ./install.sh quest [name]    connect a Quest over adb, start the gateway, print a pairing code
#   ./install.sh qr              show a one-scan pairing QR over configured Wi-Fi HTTPS or connected adb
#                                (no host access unless --rdp / --shell; --analyst=<person>, --lead)
#   ./install.sh start           start the gateway in the background
#   ./install.sh stop            stop it
#   ./install.sh status          gateway, sources, paired devices, connected headsets
#   ./install.sh wifi [ip]       switch the USB-connected Quest to Wi-Fi adb, connect, forward the port
#   ./install.sh reconnect [ip]  after the headset slept: connect again over Wi-Fi and forward the port
#   ./install.sh doctor          check this installation and print the fix for each problem
#   ./install.sh service         start the gateway with the computer (systemd user service)
#                                (service --print shows the unit; service --remove takes it away)
#
# Nothing is downloaded or installed system-wide. The script only writes inside this folder:
# .env (owner-only), data/ (owner-only: gateway state, audit log, gateway.log, gateway.pid), and,
# for `service` only, ~/.config/systemd/user/siem-xr.service. It never prints the admin token.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
DATA="$ROOT/data"
PID_FILE="$DATA/gateway.pid"
LOG_FILE="$DATA/gateway.log"

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
ok() { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
fail() { printf '  \033[31m✗\033[0m %s\n' "$*" >&2; exit 1; }

env_value() { # value of KEY in .env, or the default
  local value=""
  [[ -f .env ]] && value="$(grep -E "^$1=" .env | tail -n 1 | cut -d= -f2- || true)"
  printf '%s' "${value:-$2}"
}
port() { env_value SIEMXR_PORT 8780; }
host() { env_value SIEMXR_HOST 127.0.0.1; }
base_url() {
  local scheme=http
  [[ -n "$(env_value SIEMXR_TLS_CERT '')" ]] && scheme=https
  printf '%s://%s:%s' "$scheme" "$(host)" "$(port)"
}

gateway_up() {
  if [[ -n "$(env_value SIEMXR_TLS_CERT '')" ]]; then
    node --env-file-if-exists=.env services/gateway/src/cli.mjs health >/dev/null 2>&1
  else
    curl -fsS --max-time 2 "$(base_url)/api/health" >/dev/null 2>&1
  fi
}

check_node() {
  command -v node >/dev/null || fail "Node.js not found. Install Node.js 22.9 or later (https://nodejs.org or your package manager), then run ./install.sh again."
  local version major minor
  version="$(node -p 'process.versions.node')"
  major="${version%%.*}"
  minor="$(cut -d. -f2 <<<"$version")"
  if (( major < 22 || (major == 22 && minor < 9) )); then
    fail "Node.js $version is too old. SIEM XR needs 22.9 or later."
  fi
  ok "Node.js $version"
  command -v curl >/dev/null || fail "curl not found. Install curl (used to check the gateway), then run ./install.sh again."
}

make_data_dir() {
  # The gateway refuses a group- or world-writable data folder, so create it owner-only.
  if [[ ! -d "$DATA" ]]; then
    mkdir -m 700 "$DATA"
  else
    chmod 700 "$DATA"
  fi
}

create_env() {
  if [[ -f .env ]]; then
    ok ".env already exists (kept as is)"
  else
    local token
    token="$(node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('base64url'))")"
    (umask 077 && sed "s|^SIEMXR_ADMIN_TOKEN=.*|SIEMXR_ADMIN_TOKEN=$token|" .env.example > .env)
    unset token
    ok ".env created with a new admin token (owner-only; the token is not shown)"
  fi
  chmod 600 .env
  local length
  length="$(env_value SIEMXR_ADMIN_TOKEN '' | tr -d '\n' | wc -c | tr -d ' ')"
  (( length >= 32 )) || fail "SIEMXR_ADMIN_TOKEN in .env is shorter than 32 characters. Put the output of 'npm run token' there."
}

check_adb() {
  if command -v adb >/dev/null; then
    ok "adb $(adb version 2>/dev/null | head -n 1 | awk '{print $NF}')"
  else
    warn "adb not found. It is needed to connect the Quest over USB. On Ubuntu: sudo apt install adb"
  fi
}

cmd_setup() {
  bold "SIEM XR $(node -p "require('./package.json').version" 2>/dev/null || echo '') setup"
  check_node
  create_env
  make_data_dir
  ok "data/ is owner-only"
  if [[ "${SKIP_TESTS:-0}" != 1 ]]; then
    local output
    output="$(mktemp)"
    if npm test --silent >"$output" 2>&1; then
      ok "self-test passed ($(grep -E '^ℹ pass' "$output" | awk '{print $3}') tests)"
      rm -f "$output"
    else
      tail -n 30 "$output" >&2
      rm -f "$output"
      fail "self-test failed (output above)"
    fi
  fi
  check_adb
  echo
  bold "Installed. Next:"
  echo "  1. Without a SIEM, the gateway shows a synthetic incident. To connect Splunk, Elasticsearch or"
  echo "     Wazuh, fill in .env (docs/CONNECTORS.md) and store the passwords with npm run secrets -- set NAME."
  echo "  2. Check everything:  ./install.sh doctor"
  echo "  3. Connect the Quest 3 with USB (developer mode on) and run:  ./install.sh quest"
  echo "  4. Or try it in a desktop browser:  ./install.sh start, then npm run pair -- --name desktop"
}

service_active() { command -v systemctl >/dev/null && systemctl --user is-active --quiet siem-xr 2>/dev/null; }

cmd_start() {
  [[ -f .env ]] || cmd_setup
  make_data_dir
  if service_active; then ok "gateway runs as the siem-xr user service (systemctl --user restart siem-xr to restart it)"; return; fi
  if gateway_up; then
    # After an update the old process would keep serving old server code: restart it.
    local running installed
    running="$(curl -fsS --max-time 2 "$(base_url)/api/health" 2>/dev/null | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{process.stdout.write(JSON.parse(s).version||"")}catch{}})')"
    installed="$(node -p "require('./package.json').version")"
    if [[ "$running" == "$installed" ]]; then
      ok "gateway already running at $(base_url)"
      return
    fi
    if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
      warn "gateway $running is running but $installed is installed; restarting it"
      cmd_stop
    else
      warn "a gateway $running answers at $(base_url) but was not started by this script; stop it and run ./install.sh start"
      return
    fi
  fi
  (
    umask 077
    nohup node --env-file=.env services/gateway/src/server.mjs >>"$LOG_FILE" 2>&1 &
    echo $! >"$PID_FILE"
  )
  for _ in $(seq 1 40); do
    gateway_up && { ok "gateway running at $(base_url) (log: data/gateway.log)"; return; }
    sleep 0.25
  done
  tail -n 20 "$LOG_FILE" >&2 || true
  fail "the gateway did not start (log above)"
}

cmd_stop() {
  if service_active; then
    systemctl --user stop siem-xr && ok "siem-xr user service stopped (it starts again with the computer; ./install.sh service --remove takes it away)"
    return
  fi
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
    local pid
    pid="$(cat "$PID_FILE")"
    kill "$pid"
    for _ in $(seq 1 40); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
    rm -f "$PID_FILE"
    ok "gateway stopped"
  elif gateway_up; then
    warn "a gateway answers at $(base_url) but was not started by this script; stop it where it runs"
  else
    ok "gateway not running"
    rm -f "$PID_FILE"
  fi
}

cmd_quest() {
  local name="quest3"
  local qr=false
  local pairing=()
  for arg in "$@"; do
    case "$arg" in
      --qr) qr=true ;;
      --rdp) pairing+=(--rdp) ;;
      --shell) pairing+=(--shell) ;;
      --lead) pairing+=(--lead) ;;
      --analyst=*) pairing+=(--analyst "${arg#--analyst=}") ;;
      --*) fail "Unknown Quest option: $arg" ;;
      *) name="$arg" ;;
    esac
  done
  bold "Connecting the Quest"
  command -v adb >/dev/null || fail "adb not found. On Ubuntu: sudo apt install adb"
  adb start-server >/dev/null 2>&1 || true
  local devices
  devices="$(adb devices | awk 'NR > 1 && NF >= 2 {print $1, $2}')"
  if ! grep -q ' device$' <<<"$devices"; then
    if grep -q ' unauthorized$' <<<"$devices"; then
      fail "the headset is connected but not authorised. Put it on, accept 'Allow USB debugging', then run ./install.sh quest again."
    fi
    fail "no headset found. Turn on developer mode, connect the USB cable, accept 'Allow USB debugging', then run ./install.sh quest again."
  fi
  if (( $(grep -c ' device$' <<<"$devices") > 1 )); then
    warn "more than one device connected; using the first. Set ANDROID_SERIAL to choose."
  fi
  ok "headset connected: $(grep ' device$' <<<"$devices" | head -n 1 | cut -d' ' -f1)"
  cmd_start
  local p
  p="$(port)"
  adb reverse "tcp:$p" "tcp:$p" >/dev/null
  ok "headset localhost:$p → gateway (adb reverse)"
  echo
  if "$qr"; then
    npm run --silent pair:qr -- --adb --name "$name" "${pairing[@]}"
    return
  fi
  npm run --silent pair -- --name "$name" "${pairing[@]}"
  echo
  bold "On the Quest:"
  echo "  1. Open the Browser and go to  http://localhost:$p"
  echo "  2. Enter the pairing code above."
  echo "  3. Install the app: Browser menu (⋮) → Install app (or the install icon in the address bar)."
  echo "     SIEM XR then appears in your app library. It still needs this computer: run"
  echo "     ./install.sh quest whenever you reconnect the headset."
  echo "  4. Press 'Enter mixed reality'."
}

cmd_qr() {
  local origin="${SIEMXR_PUBLIC_ORIGIN:-$(env_value SIEMXR_PUBLIC_ORIGIN '')}"
  local name=quest3
  local grants=()
  while (( $# )); do
    case "$1" in
      --origin) [[ -n "${2:-}" ]] || fail "Supply the HTTPS gateway origin."; origin="$2"; shift 2 ;;
      --name) [[ -n "${2:-}" ]] || fail "Supply a device name."; name="$2"; shift 2 ;;
      --rdp|--shell|--lead) grants+=("$1"); shift ;;
      --analyst) [[ -n "${2:-}" ]] || fail "Supply the analyst's name."; grants+=("--analyst=$2"); shift 2 ;;
      *) fail "Use ./install.sh qr [--origin https://gateway] [--name quest3] [--analyst <person>] [--lead] [--rdp] [--shell]" ;;
    esac
  done
  if [[ -z "$origin" ]]; then
    echo "No Wi-Fi HTTPS origin configured; checking for an adb-connected headset."
    echo "For Wi-Fi without adb, set SIEMXR_PUBLIC_ORIGIN or pass --origin."
    cmd_quest "$name" --qr "${grants[@]}"
  else
    SIEMXR_PUBLIC_ORIGIN="$origin" cmd_start
    local pass=()
    for grant in "${grants[@]}"; do [[ "$grant" == --analyst=* ]] && pass+=(--analyst "${grant#--analyst=}") || pass+=("$grant"); done
    npm run --silent pair:qr -- --origin "$origin" --name "$name" "${pass[@]}"
  fi
}

# ---- Wi-Fi adb (no cable while testing) ------------------------------------------------------
# Only adb commands: nothing on this computer's network or firewall changes. The headset's address
# is remembered in data/quest-wifi (owner-only) for `reconnect`.
WIFI_FILE="$DATA/quest-wifi"
valid_ipv4() { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; }

wifi_forward() {
  local ip="$1" p
  adb connect "$ip:5555" | grep -qE '^(connected|already connected)' || fail "could not reach $ip:5555. Is the headset awake and on the same Wi-Fi? (Run ./install.sh wifi with the cable to switch it to Wi-Fi again.)"
  for _ in 1 2 3 4 5; do adb -s "$ip:5555" get-state 2>/dev/null | grep -q device && break; sleep 1; done
  adb -s "$ip:5555" get-state 2>/dev/null | grep -q device || fail "$ip:5555 is not authorised. Put the headset on and accept 'Allow USB debugging', then run ./install.sh reconnect."
  cmd_start
  p="$(port)"
  adb -s "$ip:5555" reverse "tcp:$p" "tcp:$p" >/dev/null
  mkdir -p "$DATA" && chmod 700 "$DATA"
  ( umask 077; printf '%s\n' "$ip" > "$WIFI_FILE" )
  ok "headset on Wi-Fi at $ip:5555; http://localhost:$p on the headset reaches the gateway"
  echo "  For ./install.sh quest or qr over Wi-Fi: export ANDROID_SERIAL=$ip:5555"
}

cmd_wifi() {
  bold "Quest over Wi-Fi"
  command -v adb >/dev/null || fail "adb not found. On Ubuntu: sudo apt install adb"
  adb start-server >/dev/null 2>&1 || true
  local ip="${1:-}" usb
  usb="$(adb devices | awk 'NR > 1 && $2 == "device" && $1 !~ /:/ {print $1; exit}')"
  if [[ -z "$ip" ]]; then
    [[ -n "$usb" ]] || fail "connect the headset with the USB cable first (or pass its address: ./install.sh wifi <headset-address>)"
    ip="$(adb -s "$usb" shell ip -f inet addr show wlan0 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1 | head -n 1)"
    [[ -n "$ip" ]] || fail "the headset reports no Wi-Fi address. Connect it to Wi-Fi and try again."
  fi
  valid_ipv4 "$ip" || fail "'$ip' is not an IPv4 address"
  if [[ -n "$usb" ]]; then
    adb -s "$usb" tcpip 5555 >/dev/null || fail "could not switch the headset to Wi-Fi adb"
    ok "adb on the headset now listens on port 5555 (until it restarts)"
    sleep 2
  fi
  wifi_forward "$ip"
}

cmd_reconnect() {
  command -v adb >/dev/null || fail "adb not found. On Ubuntu: sudo apt install adb"
  local ip="${1:-}"
  [[ -n "$ip" ]] || ip="$(cat "$WIFI_FILE" 2>/dev/null || true)"
  [[ -n "$ip" ]] || fail "no saved address. Run ./install.sh wifi first (with the cable), or pass the address."
  valid_ipv4 "$ip" || fail "'$ip' is not an IPv4 address"
  wifi_forward "$ip"
}

SERVICE_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/siem-xr.service"

service_unit() {
  # The gateway reads the local credential store itself (docs/SECRETS.md), so the unit needs no
  # secret. Filesystem sandboxing (ProtectSystem=, PrivateTmp=) is left out: user services often
  # cannot set up mount namespaces (it was silently ignored on the Ubuntu test host).
  cat <<UNIT
[Unit]
Description=SIEM XR gateway
Documentation=file://$ROOT/docs/INSTALL.md
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$ROOT
ExecStart=$(command -v node) --env-file-if-exists=.env services/gateway/src/server.mjs
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes

[Install]
WantedBy=default.target
UNIT
}

cmd_service() {
  case "${1:-}" in
    --print) service_unit; return ;;
    --remove)
      command -v systemctl >/dev/null || fail "systemctl not found"
      systemctl --user disable --now siem-xr 2>/dev/null || true
      rm -f "$SERVICE_FILE"
      systemctl --user daemon-reload
      ok "siem-xr user service removed (./install.sh start runs the gateway by hand again)"
      return ;;
    "") ;;
    *) fail "unknown option '$1' (service, service --print, service --remove)" ;;
  esac
  command -v systemctl >/dev/null || fail "systemctl not found. On macOS or without systemd, use ./install.sh start."
  [[ -f .env ]] || cmd_setup
  make_data_dir
  # A gateway started by this script would hold the port.
  if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then cmd_stop; fi
  mkdir -p "$(dirname "$SERVICE_FILE")"
  (umask 077 && service_unit > "$SERVICE_FILE")
  systemctl --user daemon-reload
  systemctl --user enable --now siem-xr
  for _ in $(seq 1 40); do
    gateway_up && break
    sleep 0.25
  done
  if gateway_up; then ok "gateway runs as the siem-xr user service at $(base_url)"; else warn "the service did not answer yet: journalctl --user -u siem-xr -n 30"; fi
  echo "  It starts when you log in. To start it at boot before anyone logs in: loginctl enable-linger \$USER"
  echo "  Logs: journalctl --user -u siem-xr    Stop: ./install.sh stop    Remove: ./install.sh service --remove"
}

cmd_status() {
  if service_active; then ok "siem-xr user service active"; fi
  if gateway_up; then
    ok "gateway running at $(base_url)"
    npm run --silent devices || true
  else
    warn "gateway not running (./install.sh start)"
  fi
  if command -v adb >/dev/null; then
    adb devices 2>/dev/null | awk 'NR > 1 && NF >= 2 && $1 != "*" {print "  headset: " $1 " (" $2 ")"}'
    adb reverse --list 2>/dev/null | sed 's/^/  forwarding: /' || true
  fi
}

case "${1:-setup}" in
  setup|install) cmd_setup ;;
  start)
    cmd_start
    # Show a pairing code right away when run in a terminal (never written to the log).
    if [[ -t 1 && "$(env_value SIEMXR_CODE_PAIRING true)" != false && "$(env_value SIEMXR_START_PAIRING true)" != false ]]; then
      npm run --silent pair -- --name headset || warn "no pairing code shown; create one with: npm run pair"
    fi ;;
  stop) cmd_stop ;;
  qr)
    shift
    if [[ $# -eq 0 && -z "$(env_value SIEMXR_PUBLIC_ORIGIN "")" && -z "${SIEMXR_PUBLIC_ORIGIN:-}" ]]; then
      cmd_quest --qr
    else
      cmd_start
      npm run --silent pair:qr -- "$@"
    fi ;;
  quest) shift; cmd_quest "$@" ;;
  status) cmd_status ;;
  wifi) shift; cmd_wifi "$@" ;;
  reconnect) shift; cmd_reconnect "$@" ;;
  doctor) shift; node --env-file-if-exists=.env scripts/doctor.mjs "$@" ;;
  service) shift; cmd_service "$@" ;;
  -h|--help|help) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//' ;;
  *) fail "unknown command '$1' (try ./install.sh help)" ;;
esac
