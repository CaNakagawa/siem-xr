#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
target="${SIEMXR_DATA_DIR:-data}"
mkdir -p -m 700 "$target"
tmp="$(mktemp "$target/.rdp-XXXXXX")"
trap 'rm -f "$tmp"' EXIT
pkg-config --exists freerdp3 winpr3 openssl || { echo 'FreeRDP 3, WinPR 3 and OpenSSL development headers are required.' >&2; exit 1; }
# FreeRDP 3.3x headers mark some of their own fields deprecated; those warnings are not about this code.
cc -std=gnu11 -O2 -Wall -Wextra -Wno-deprecated-declarations services/rdp/desktop.c $(pkg-config --cflags --libs freerdp3 winpr3 openssl) -o "$tmp"
chmod 700 "$tmp"
mv "$tmp" "$target/rdp-client"
# What this build of the helper understands (the gateway sends a saved login only with "login").
printf 'login\n' > "$target/rdp-client.features"
chmod 600 "$target/rdp-client.features"
