#!/bin/sh
# Packages the extension into a store-ready zip: dist/phishnet-extension-v<version>.zip,
# with manifest.json at the root of the archive, as both the Chrome Web Store and
# addons.mozilla.org expect. The same zip is uploaded to both stores.
#
# Usage: ./build.sh    (from any directory)
#
# Only the files the extension needs at runtime are packaged; docs, store assets,
# icon sources, and this script are left out.

set -eu

cd "$(dirname "$0")"

# Everything the browser loads. Keep this in step with the files the extension uses.
FILES="manifest.json
popup.html popup.css popup.js
options.html options.css options.js
styles.css
lib/api.js lib/i18n.js
_locales/en/messages.json _locales/tr/messages.json
icons/icon-16.png icons/icon-32.png icons/icon-48.png icons/icon-64.png icons/icon-96.png icons/icon-128.png"

VERSION=$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' manifest.json | head -n 1)
if [ -z "$VERSION" ]; then
  echo "build.sh: no \"version\" in manifest.json" >&2
  exit 1
fi
# The stores accept 1-4 dot-separated numbers; releases use plain MAJOR.MINOR.PATCH.
if ! printf '%s\n' "$VERSION" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
  echo "build.sh: manifest version \"$VERSION\" is not MAJOR.MINOR.PATCH" >&2
  exit 1
fi

fail() {
  echo "build.sh: $*" >&2
  exit 1
}

for file in $FILES; do
  [ -f "$file" ] || fail "missing $file"
done

OUT_DIR=dist
ZIP="$OUT_DIR/phishnet-extension-v$VERSION.zip"

mkdir -p "$OUT_DIR"
rm -f "$ZIP"
# shellcheck disable=SC2086 # FILES is a whitespace-separated list on purpose
zip -q -X "$ZIP" $FILES

echo "Built $ZIP"
