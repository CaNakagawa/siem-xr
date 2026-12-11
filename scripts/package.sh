#!/usr/bin/env bash
# Build the single-file installer: dist/siem-xr-<version>-installer.sh (+ .sha256).
#
#   npm run package
#
# The installer is a shell script with the project archive appended (base64). It checks the
# archive's SHA-256, extracts it into a folder (default ~/siem-xr), keeps an existing .env and
# data/, and runs ./install.sh. Secrets and local state are never packaged: .env, data/, dist/,
# certificates, keys, node_modules, nor the internal working notes. It is built from the last Git
# commit when the folder is a repository, and refused when it would carry private lab details.

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
VERSION="$(node -p "require('./package.json').version")"
mkdir -p dist
OUT="dist/siem-xr-$VERSION-installer.sh"
ARCHIVE="$(mktemp)"

# Internal working notes, if present, are never shipped.
INTERNAL=(docs/internal)
# What a release contains when the folder is not a Git repository.
SHIPPED=(LICENSE NOTICE AGENTS.md README.md CHANGELOG.md package.json install.sh .env.example .gitignore apps packages services shell scripts fixtures hunts playbooks test docs)

STAGE="$(mktemp -d)"
trap 'rm -f "$ARCHIVE"; rm -rf "$STAGE"' EXIT
repo_root="$(git -C "$ROOT" rev-parse --show-toplevel 2>/dev/null || true)"
if [[ -n "$repo_root" && "$repo_root" != "$ROOT" ]]; then
  echo "refusing to package from inside a parent repository" >&2
  exit 1
fi
if git -C "$ROOT" rev-parse --verify -q HEAD >/dev/null 2>&1; then
  # From the last commit, so uncommitted or untracked files never reach a release.
  if [[ -n "$(git -C "$ROOT" status --porcelain)" ]]; then
    echo "note: uncommitted changes are not packaged (building from $(git -C "$ROOT" rev-parse --short HEAD))" >&2
  fi
  git -C "$ROOT" archive --format=tar HEAD | tar --extract --directory "$STAGE"
  SOURCE="commit $(git -C "$ROOT" rev-parse --short HEAD)"
else
  for item in "${SHIPPED[@]}"; do [[ -e "$item" ]] && cp -a "$item" "$STAGE/"; done
  SOURCE="working folder (not a Git repository)"
fi
for item in "${INTERNAL[@]}"; do rm -rf "${STAGE:?}/$item"; done
rm -rf "$STAGE/.env" "$STAGE/data" "$STAGE/dist" "$STAGE/node_modules" "$STAGE/certs" "$STAGE/.package-deny"
find "$STAGE" \( -name '*.pem' -o -name '*.key' -o -name '*.crt' -o -name '*.p12' -o -name '*.pfx' -o \( -name '.env.*' ! -name '.env.example' \) -o -name '.*.sw[a-p]' \) -delete

if [[ -n "$(find "$STAGE" \( -type l -o -name .git -o -name .ssh -o -name .aws -o -name .npmrc -o -name .netrc -o -name .vscode -o -name .idea -o -name '*.kdbx' -o -name '*.sqlite' -o -name '*.sqlite3' -o -name '*.log' \) -print -quit)" ]]; then
  echo "refusing to package: local metadata, database, log or symbolic link" >&2
  exit 1
fi

# Every release states its terms (LICENSE, NOTICE), and three.js keeps its MIT notice.
[[ -f "$STAGE/LICENSE" ]] || { echo "refusing to package: no LICENSE file (state the terms before sharing)" >&2; exit 1; }

# Refuse to ship anything that looks like a secret, a private address, or a home folder path.
if find "$STAGE" \( -name '.env' -o -path '*/data/*' -o -name '*.pem' -o -name '*.key' -o -name '*.crt' \) | grep . ; then
  echo "refusing to package: the files listed above look like secrets or local state" >&2
  exit 1
fi
PRIVATE='192\.168\.[0-9]+\.[0-9]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[0-9]+|/home/[a-z_][a-z0-9_-]*/|/Users/[A-Za-z][A-Za-z0-9_-]*/'
# Owner-specific words (lab host names, internal addresses, repository hosts): one pattern per line.
if [[ -f "$ROOT/.package-deny" ]]; then
  while IFS= read -r line; do [[ -n "$line" && "$line" != \#* ]] && PRIVATE="$PRIVATE|$line"; done < "$ROOT/.package-deny"
fi
# A line that must keep a generic private address (a test of the private-range check) says so with
# the marker "package-scan: allow".
# Range literals such as 192.168.0.0/16 (in hunts that tell internal from external) are not addresses.
CIDR='(192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.0\.0/[0-9.]+'
# Inspect every match. Short-circuiting this pipeline can hide matches under pipefail.
# Distinguish grep's no-match status from an unreadable input or invalid pattern.
MATCHES="$(mktemp)"
trap 'rm -f "$ARCHIVE" "$MATCHES"; rm -rf "$STAGE"' EXIT
grep -rInE "$PRIVATE" "$STAGE" --exclude-dir=vendor > "$MATCHES" || [[ $? == 1 ]]
if awk -v cidr="$CIDR" -v private="$PRIVATE" '
  /package-scan: allow/ { next }
  { gsub(cidr, ""); if ($0 ~ private) found=1 }
  END { exit !found }
' "$MATCHES"; then
  echo "refusing to package: private lab details detected" >&2
  exit 1
fi

# Reproducible-ish archive: fixed owner, order and timestamps.
tar --create --gzip --file "$ARCHIVE" --directory "$STAGE" \
  --owner=0 --group=0 --numeric-owner --sort=name --mtime='2026-01-01 00:00Z' \
  .

SHA="$(sha256sum "$ARCHIVE" | cut -d' ' -f1)"

cat > "$OUT" <<HEADER
#!/usr/bin/env bash
# SIEM XR $VERSION installer (self-extracting).
#
#   bash $(basename "$OUT")                 install into ~/siem-xr and run the setup
#   bash $(basename "$OUT") --dir <folder>  install somewhere else
#   bash $(basename "$OUT") --no-setup      only extract
#
# Updating: run a newer installer with the same folder. .env and data/ are kept.
# Nothing is downloaded; everything needed is inside this file. Requires Node.js 22.9+, tar, and
# base64. After installing, connect the Quest 3 with USB and run ./install.sh quest in the folder.

set -euo pipefail
VERSION="$VERSION"
ARCHIVE_SHA256="$SHA"
DIR="\$HOME/siem-xr"
SETUP=1
while (( \$# )); do
  case "\$1" in
    --dir) DIR="\$2"; shift 2 ;;
    --no-setup) SETUP=0; shift ;;
    -h|--help) sed -n '2,11p' "\$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: \$1" >&2; exit 2 ;;
  esac
done

SELF="\$(cd "\$(dirname "\$0")" && pwd)/\$(basename "\$0")"
LINE="\$(awk '/^__SIEMXR_ARCHIVE_BELOW__\$/ { print NR + 1; exit }' "\$SELF")"
TMP="\$(mktemp)"
trap 'rm -f "\$TMP"' EXIT
tail -n +"\$LINE" "\$SELF" | base64 -d > "\$TMP"
ACTUAL="\$( (command -v sha256sum >/dev/null && sha256sum "\$TMP" || shasum -a 256 "\$TMP") | cut -d' ' -f1)"
if [[ "\$ACTUAL" != "\$ARCHIVE_SHA256" ]]; then
  echo "The installer is damaged (checksum mismatch). Download or copy it again." >&2
  exit 1
fi

echo "Installing SIEM XR \$VERSION into \$DIR"
mkdir -p "\$DIR"
if [[ -f "\$DIR/.env" ]]; then echo "  keeping the existing .env and data/"; fi
tar --extract --gzip --file "\$TMP" --directory "\$DIR" --no-same-owner
chmod 755 "\$DIR/install.sh"
if (( SETUP )); then
  cd "\$DIR" && ./install.sh setup
else
  echo "Extracted. Run: cd \"\$DIR\" && ./install.sh"
fi
exit 0
__SIEMXR_ARCHIVE_BELOW__
HEADER

base64 "$ARCHIVE" >> "$OUT"
chmod 755 "$OUT"
(cd dist && sha256sum "$(basename "$OUT")" > "$(basename "$OUT").sha256")
echo "Built $OUT from $SOURCE ($(du -h "$OUT" | cut -f1)), archive sha256 $SHA"
echo "Checksum of the installer: dist/$(basename "$OUT").sha256 (detects damage only, not tampering)"
# Signature: SIEMXR_SIGNING_KEY=<ssh private key> signs the installer for docs/INSTALL.md verification.
if [[ -n "${SIEMXR_SIGNING_KEY:-}" ]]; then
  ssh-keygen -Y sign -q -f "$SIEMXR_SIGNING_KEY" -n siem-xr-installer "$OUT"
  echo "Signed: $OUT.sig (namespace siem-xr-installer)"
else
  echo "Not signed: set SIEMXR_SIGNING_KEY to an SSH key to sign releases you share."
fi
