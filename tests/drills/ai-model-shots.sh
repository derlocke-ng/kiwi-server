#!/bin/bash
# Pictures of the local AI's Model row on a machine's Services tab (backlog 41, 18 Dec 2026): guava of the made-up
# network on (KIWI_PREVIEW_AI), its Studio with three models, one loaded. The control page, offline:
#
#   tests/drills/ai-model-shots.sh OUT
#
# OUT/01-page-guava-services.png       the row as it is
# OUT/02-page-guava-models-open.png    its choice open (a picture without a screen cannot click: the list shown as a
#                                      listbox of four lines instead)
# The page's HTML is made in the control image without a network (shared-ui-files.py), the pictures by Chromium
# without a network in a private session (add-shots.sh).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/html" "$work/open"
podman run --rm --network none -v "$root":/src:ro,z -v "$work/html":/out:z -w /src --entrypoint python3 \
    -e PYTHONPATH=/src/lib -e KIWI_UI=shared -e KIWI_PREVIEW_AI=1 -e "KIWI_SHOTS_PLACES=guava-services=/hosts/guava?tab=services" \
    ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/shared-ui-files.py /out page >"$work/page.log" 2>&1 \
    || { tail -n 20 "$work/page.log" >&2; exit 1; }
python3 - "$work" <<'PY'
import os, sys
work = sys.argv[1]
text = open(os.path.join(work, "html", "01-page-guava-services.html")).read()
opened = text.replace('<select class="adw-combo" name="at">', '<select class="adw-combo" name="at" size="4" style="max-width:none">', 1)
assert opened != text, "no Model row on guava's Services tab"
open(os.path.join(work, "open", "02-page-guava-models-open.html"), "w").write(opened)
PY
KIWI_SHOTS_MIN=700 "$here/add-shots.sh" "$work/html" "$out" 1280x1000 >/dev/null
KIWI_SHOTS_MIN=700 "$here/add-shots.sh" "$work/open" "$out" 1280x1000 >/dev/null
ls "$out"
