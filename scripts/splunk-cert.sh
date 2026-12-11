#!/usr/bin/env bash
# Give Splunk's management port (8089) a certificate from your own CA, instead of the default
# SplunkCommonCA that ships with every Splunk install (security review finding SEC-TLS-008).
#
#   scripts/splunk-cert.sh <splunk-host-name> [ip-address]
#
# Creates, in certs/ (owner-only, never packaged or committed):
#   siemxr-ca.pem / siemxr-ca.key        a private CA (keep the key offline once done)
#   splunk-<host>.pem                    server certificate + key + CA chain, for Splunk
# Nothing is sent anywhere and Splunk is not changed: the steps to install it are printed.

set -euo pipefail
HOST="${1:?usage: scripts/splunk-cert.sh <splunk-host-name> [ip-address]}"
IP="${2:-}"
[[ "$HOST" =~ ^[A-Za-z0-9.-]{1,253}$ ]] || { echo "invalid host name: $HOST" >&2; exit 2; }
[[ -z "$IP" || "$IP" =~ ^[0-9a-fA-F:.]{2,45}$ ]] || { echo "invalid address: $IP" >&2; exit 2; }
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIR="${SIEMXR_CERT_DIR:-$ROOT/certs}"
umask 077
mkdir -p "$DIR"
cd "$DIR"

if [[ ! -f siemxr-ca.key ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 1825 \
    -subj "/CN=SIEM XR private CA" -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout siemxr-ca.key -out siemxr-ca.pem 2>/dev/null
  echo "Created the private CA: $DIR/siemxr-ca.pem"
fi

SAN="DNS:$HOST"
[[ -n "$IP" ]] && SAN="$SAN,IP:$IP"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -subj "/CN=$HOST" \
  -keyout "splunk-$HOST.key" -out "splunk-$HOST.csr" 2>/dev/null
openssl x509 -req -in "splunk-$HOST.csr" -CA siemxr-ca.pem -CAkey siemxr-ca.key -CAcreateserial -days 397 -sha256 \
  -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=CA:FALSE\n' "$SAN") \
  -out "splunk-$HOST.crt" 2>/dev/null
cat "splunk-$HOST.crt" "splunk-$HOST.key" siemxr-ca.pem > "splunk-$HOST.pem"
rm -f "splunk-$HOST.csr" "splunk-$HOST.key" "splunk-$HOST.crt"
openssl verify -CAfile siemxr-ca.pem <(sed -n '1,/END CERTIFICATE/p' "splunk-$HOST.pem") >/dev/null
echo "Created the Splunk certificate: $DIR/splunk-$HOST.pem (for $SAN, valid 397 days)"
cat <<STEPS

Install it on the Splunk server (you do this; SIEM XR does not touch Splunk):
  1. Copy splunk-$HOST.pem to \$SPLUNK_HOME/etc/auth/mycerts/ on the Splunk host (mode 600, owner splunk).
  2. In \$SPLUNK_HOME/etc/system/local/server.conf:
       [sslConfig]
       serverCert = \$SPLUNK_HOME/etc/auth/mycerts/splunk-$HOST.pem
  3. Restart Splunk, then check:  openssl s_client -connect $HOST:8089 -CAfile $DIR/siemxr-ca.pem </dev/null | grep 'Verify return code: 0'
  4. In the gateway's .env:  SPLUNK_URL=https://$HOST:8089   SPLUNK_CA_FILE=certs/siemxr-ca.pem
     and delete SPLUNK_TLS_SERVERNAME. Restart the gateway: the Splunk source no longer shows the default-CA warning.
Keep certs/siemxr-ca.key off the gateway once you have issued what you need.
STEPS
