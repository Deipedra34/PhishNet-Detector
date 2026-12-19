#!/bin/sh
# Packages the extension into a store-ready zip, phishnet-extension-v<version>.zip,
# with manifest.json at the root of the archive, as both the Chrome Web Store and
# addons.mozilla.org expect. The same zip is uploaded to both stores.
#
# Usage: ./build.sh [--out DIR]
#
#   --out DIR   where to write the zip (default: dist/ next to this script). A relative
#               DIR is taken from the directory you run the script in.
#
# Only the files the extension needs at runtime are packaged; docs, store assets,
# icon sources, and this script are left out.

set -eu

usage() {
  sed -n 's/^# \{0,1\}//; 2,12p' "$0"
}

OUT_DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out)
      [ $# -ge 2 ] || { echo "build.sh: --out needs a directory" >&2; exit 2; }
      OUT_DIR=$2
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "build.sh: unknown option $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done
case "$OUT_DIR" in
  "") ;;
  /*) ;;
  *) OUT_DIR="$(pwd)/$OUT_DIR" ;;
esac

cd "$(dirname "$0")"

# Everything the browser loads. Keep this in step with the files the extension uses.
FILES="manifest.json
popup.html popup.css popup.js
options.html options.css options.js
styles.css
lib/api.js lib/i18n.js
_locales/en/messages.json _locales/tr/messages.json
icons/icon-16.png icons/icon-32.png icons/icon-48.png icons/icon-64.png icons/icon-96.png icons/icon-128.png"

fail() {
  echo "build.sh: $*" >&2
  exit 1
}

VERSION=$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' manifest.json | head -n 1)
[ -n "$VERSION" ] || fail "no \"version\" in manifest.json"
# The stores accept 1-4 dot-separated numbers; releases use plain MAJOR.MINOR.PATCH.
if ! printf '%s\n' "$VERSION" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
  fail "manifest version \"$VERSION\" is not MAJOR.MINOR.PATCH"
fi

for file in $FILES; do
  [ -f "$file" ] || fail "missing $file"
done

# Every page and icon the manifest names has to be in the package, or the store rejects it.
for ref in $(grep -oE '"[A-Za-z0-9_./-]+\.(html|png|js|css)"' manifest.json | tr -d '"' | sort -u); do
  case " $(echo $FILES) " in
    *" $ref "*) ;;
    *) fail "manifest.json refers to $ref, which isn't in FILES" ;;
  esac
done

# A JSON syntax error only shows up when the store (or the browser) loads the package.
if command -v python3 >/dev/null 2>&1; then
  for file in $FILES; do
    case "$file" in
      *.json) python3 -c 'import json, sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$file" 2>/dev/null \
                || fail "$file is not valid JSON" ;;
    esac
  done
  # Every language needs every message, or the stores show a raw key such as __MSG_extName__.
  python3 - _locales/*/messages.json <<'PY' || fail "the _locales messages.json files don't have the same keys"
import json, sys
paths = sys.argv[1:]
keys = {path: set(json.load(open(path, encoding="utf-8"))) for path in paths}
reference = keys[paths[0]]
ok = True
for path in paths[1:]:
    for key in sorted(reference - keys[path]):
        print(f"build.sh: {path} is missing {key}", file=sys.stderr)
        ok = False
    for key in sorted(keys[path] - reference):
        print(f"build.sh: {path} has {key}, which {paths[0]} lacks", file=sys.stderr)
        ok = False
sys.exit(0 if ok else 1)
PY
  # The Chrome Web Store rejects a name over 75 characters or a description over 132.
  python3 - _locales/*/messages.json <<'PY' || fail "a localized name or description is too long for the stores"
import json, sys
limits = {"extName": 75, "extDescription": 132}
ok = True
for path in sys.argv[1:]:
    messages = json.load(open(path, encoding="utf-8"))
    for key, limit in limits.items():
        text = messages.get(key, {}).get("message", "")
        if len(text) > limit:
            print(f"build.sh: {key} in {path} is {len(text)} characters, over {limit}", file=sys.stderr)
            ok = False
sys.exit(0 if ok else 1)
PY
else
  echo "build.sh: python3 not found, skipping the JSON checks" >&2
fi

[ -n "$OUT_DIR" ] || OUT_DIR=dist
ZIP="$OUT_DIR/phishnet-extension-v$VERSION.zip"

mkdir -p "$OUT_DIR"
rm -f "$ZIP"

# Reproducible: the files are copied to a staging folder with a fixed timestamp and
# zipped in a fixed order, so the same source always gives a byte-identical zip.
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
for file in $FILES; do
  mkdir -p "$STAGE/$(dirname "$file")"
  cp "$file" "$STAGE/$file"
  TZ=UTC touch -t 202001010000 "$STAGE/$file"
done
case "$ZIP" in
  /*) ABS_ZIP=$ZIP ;;
  *) ABS_ZIP="$(pwd)/$ZIP" ;;
esac
# shellcheck disable=SC2086 # FILES is a whitespace-separated list on purpose
(cd "$STAGE" && TZ=UTC zip -q -X -D "$ABS_ZIP" $FILES)

COUNT=$(echo $FILES | wc -w | tr -d ' ')
SIZE=$(wc -c < "$ZIP" | tr -d ' ')
if command -v sha256sum >/dev/null 2>&1; then
  SHA=$(sha256sum "$ZIP" | cut -d ' ' -f 1)
else
  SHA=$(shasum -a 256 "$ZIP" | cut -d ' ' -f 1)
fi

echo "Built $ZIP"
echo "  version $VERSION, $COUNT files, $SIZE bytes"
echo "  sha256  $SHA"
