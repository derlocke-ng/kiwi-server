#!/bin/bash
# Pictures of the control page's header bar (the owner, 8 Dec 2026: "the webui should look and work like an app"):
# the same places before (REF, default origin/popup-menus) and after (this checkout), at desktop and at phone width,
# from the made-up network (tests/drills/app-bar-files.py), taken offline by tests/drills/add-shots.sh.
#
#   tests/drills/app-bar-shots.sh OUT [REF]
#
# OUT gets NN-before-PLACE.png, NN-after-PLACE.png and the same with -phone. Nothing real is asked: the pages are
# made in the control image without a network, the pictures by Chromium without one.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
ref=${2:-origin/popup-menus}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/before" "$work/html" "$work/phone"
git -C "$root" archive "$ref" | tar -x -C "$work/before"
cp "$here/app-bar-files.py" "$work/before/tests/drills/"           # the same places, from the code before
for side in before after; do
    src=$root
    [ "$side" = before ] && src=$work/before
    podman run --rm --network none -v "$src":/src:ro,z -v "$work/html":/out:z -w /src --entrypoint python3 \
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/app-bar-files.py /out "$side"
done
for f in "$work/html"/*.html; do
    cp "$f" "$work/phone/$(basename "$f" .html)-phone.html"
done
KIWI_SHOTS_MIN=860 "$here/add-shots.sh" "$work/html" "$out" 1280x2600
"$here/add-shots.sh" "$work/phone" "$out" 390x844
