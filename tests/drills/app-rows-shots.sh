#!/bin/bash
# Pictures of the inside of the control page as Kiwi Server's (the owner, 8 Dec 2026: the page should look and work like
# the app): the same places before (REF, default origin/app-bar) and after (this checkout), at desktop and at phone
# width, from the made-up network (tests/drills/app-rows-files.py), taken offline by tests/drills/add-shots.sh. With
# APP, a folder of Kiwi Server's pictures named NN-app-PLACE.png (tests/drills/app-shots.py takes them), each place
# also side by side: Kiwi Server on the left, the page after on the right, in OUT/side.
#
#   tests/drills/app-rows-shots.sh OUT [REF] [APP]
#
# OUT gets NN-before-PLACE.png, NN-after-PLACE.png and the same with -phone. Nothing real is asked: the pages are
# made in the control image without a network, the pictures by Chromium without one.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
ref=${2:-origin/app-bar}
app=${3:-}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/before" "$work/html" "$work/phone"
git -C "$root" archive "$ref" | tar -x -C "$work/before"
cp "$here/app-rows-files.py" "$work/before/tests/drills/"           # the same places, from the code before
for side in before after; do
    src=$root
    [ "$side" = before ] && src=$work/before
    podman run --rm --network none -v "$src":/src:ro,z -v "$work/html":/out:z -w /src --entrypoint python3 \
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/app-rows-files.py /out "$side"
done
for f in "$work/html"/*.html; do
    cp "$f" "$work/phone/$(basename "$f" .html)-phone.html"
done
KIWI_SHOTS_MIN=860 "$here/add-shots.sh" "$work/html" "$out" 1280x2600
"$here/add-shots.sh" "$work/phone" "$out" 390x844
[ -n "$app" ] || exit 0
mkdir -p "$out/side"
python3 - "$app" "$out" <<'PY'
import glob, os, sys
from PIL import Image, ImageDraw, ImageFont
app, out = sys.argv[1:]
try:
    font = ImageFont.truetype("DejaVuSans.ttf", 13)
except OSError:
    font = ImageFont.load_default()
for after in sorted(glob.glob(os.path.join(out, "[0-9][0-9]-after-*.png"))):
    name = os.path.basename(after)
    if name.endswith("-phone.png"):
        continue
    number, place = name[:2], name[len("NN-after-"):-4]
    left = glob.glob(os.path.join(app, "*-app-%s.png" % place))
    if not left:
        continue
    a, b = Image.open(left[0]).convert("RGB"), Image.open(after).convert("RGB")
    h = a.size[1]                       # as much of the page as Kiwi Server's window shows: two windows side by side
    b = b.crop((0, 0, b.size[0], min(h, b.size[1])))
    sheet = Image.new("RGB", (a.size[0] + b.size[0] + 24, h + 28), "white")
    sheet.paste(a, (0, 28))
    sheet.paste(b, (a.size[0] + 24, 28))
    draw = ImageDraw.Draw(sheet)
    draw.text((8, 7), "Kiwi Server", fill="black", font=font)
    draw.text((a.size[0] + 32, 7), "control page", fill="black", font=font)
    sheet.save(os.path.join(out, "side", "%s-%s.png" % (number, place)))
    print("wrote side/%s-%s.png" % (number, place))
PY
