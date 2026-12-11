#!/usr/bin/env bash
# Certificate for the gateway's HTTPS listener on the private LAN (Quest over Wi-Fi), from a CA of
# its own that is limited to the gateway's names (X.509 name constraints).
#
#   scripts/gateway-cert.sh <ip-or-dns-name> [more names...]
#
# Creates, in ~/.config/siem-xr/tls (or $SIEMXR_TLS_DIR), owner-only and outside the repository:
#   gateway-ca.crt / gateway-ca.key   the CA. Only gateway-ca.crt goes to the headset.
#   gateway.crt / gateway.key         the server certificate (397 days) and its key
# Nothing is installed or sent anywhere: the steps for the Quest and .env are printed.
# Run it again to renew the server certificate; the CA (and the headset's trust) is kept.
# A CA that does not cover every name given is refused; --new-ca replaces it.

set -euo pipefail
NEW_CA=false
NAMES=()
for arg in "$@"; do
  case "$arg" in
    --new-ca) NEW_CA=true ;;
    -*) echo "unknown option: $arg" >&2; exit 2 ;;
    *) NAMES+=("$arg") ;;
  esac
done
[[ ${#NAMES[@]} -gt 0 ]] || { echo "usage: scripts/gateway-cert.sh [--new-ca] <ip-or-dns-name> [more names...]" >&2; exit 2; }
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }

SAN=()
PERMITTED=()
OCTET='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])' # 0-255, no leading zero (010 reads as octal elsewhere)
for name in "${NAMES[@]}"; do
  if [[ "$name" =~ ^$OCTET\.$OCTET\.$OCTET\.$OCTET$ ]]; then
    SAN+=("IP:$name")
    PERMITTED+=("permitted;IP:$name/255.255.255.255")
  elif [[ "$name" =~ ^[0-9.]+$ ]]; then # digits and dots only: a mistyped address, not a DNS name
    echo "invalid address: $name (four numbers from 0 to 255, without leading zeros)" >&2; exit 2
  elif [[ "$name" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$ && ${#name} -le 253 ]]; then
    SAN+=("DNS:$name")
    PERMITTED+=("permitted;DNS:$name")
  else
    echo "invalid name: $name (an IPv4 address or a DNS name)" >&2; exit 2
  fi
done
join() { local IFS=,; echo "$*"; }

DIR="${SIEMXR_TLS_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/siem-xr/tls}"
umask 077
mkdir -p "$DIR"
chmod 700 "$DIR"
cd "$DIR"

ca_covers() { # the existing CA's name constraints include every name asked for
  local text
  text="$(openssl x509 -in gateway-ca.crt -noout -ext nameConstraints 2>/dev/null || true)"
  for name in "${NAMES[@]}"; do
    if [[ "$name" =~ ^[0-9.]+$ ]]; then grep -q "IP:$name/255.255.255.255" <<<"$text" || return 1
    else grep -qx "[[:space:]]*DNS:$name" <<<"$text" || return 1; fi
  done
}

if [[ -f gateway-ca.key && "$NEW_CA" == false ]]; then
  ca_covers || { echo "The CA in $DIR does not cover ${NAMES[*]}. Run again with --new-ca (the headset must then trust the new CA)." >&2; exit 1; }
  echo "Using the existing CA: $DIR/gateway-ca.crt"
else
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 825 \
    -subj "/CN=SIEM XR gateway CA ($(join "${NAMES[@]}"))" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=critical,$(join "${PERMITTED[@]}")" \
    -keyout gateway-ca.key -out gateway-ca.crt 2>/dev/null
  rm -f gateway-ca.srl
  echo "Created the CA: $DIR/gateway-ca.crt (valid 825 days, limited to ${NAMES[*]})"
fi

openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -subj "/CN=${NAMES[0]}" \
  -keyout gateway.key.new -out gateway.csr 2>/dev/null
openssl x509 -req -in gateway.csr -CA gateway-ca.crt -CAkey gateway-ca.key -CAcreateserial -days 397 -sha256 \
  -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' "$(join "${SAN[@]}")") \
  -out gateway.crt.new 2>/dev/null
rm -f gateway.csr
openssl verify -CAfile gateway-ca.crt gateway.crt.new >/dev/null
mv gateway.key.new gateway.key
mv gateway.crt.new gateway.crt
chmod 600 gateway-ca.key gateway.key gateway.crt gateway-ca.crt

FINGERPRINT="$(openssl x509 -in gateway-ca.crt -noout -fingerprint -sha256 | cut -d= -f2)"
FIRST="${NAMES[0]}"
PORT="${SIEMXR_PORT:-8780}"
cat <<STEPS
Created the server certificate: $DIR/gateway.crt (for $(join "${SAN[@]}"), valid 397 days)
CA fingerprint (SHA-256): $FINGERPRINT

Trust the CA on the Quest (once per CA; you confirm it on the headset):
  1. adb push $DIR/gateway-ca.crt /sdcard/Download/siemxr-gateway-ca.crt
     Only this public certificate goes to the headset. Never copy gateway-ca.key or gateway.key.
  2. Android Settings -> Security and privacy -> Encryption and credentials -> Install a certificate
     -> CA certificate, and pick the file (docs/QUEST_SETUP.md, Option B). Check the name shown.
  3. The CA can sign only for $(join "${NAMES[@]}") (name constraints). Remove it under
     User credentials when you stop using SIEM XR over Wi-Fi, together with any older test CA.

Use it in the gateway's .env (paths only, never the contents):
  SIEMXR_HOST=$FIRST
  SIEMXR_TLS_CERT=$DIR/gateway.crt
  SIEMXR_TLS_KEY=$DIR/gateway.key
  SIEMXR_PUBLIC_ORIGIN=https://$FIRST:$PORT
  SIEMXR_GATEWAY_CA=$DIR/gateway-ca.crt
Then restart the gateway. Renew before the server certificate expires by running this script again.
STEPS
