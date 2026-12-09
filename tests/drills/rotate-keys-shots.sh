#!/bin/bash
# Pictures of Rotate keys (kiwiserver.ui.rotate_keys): Kiwi Server's dialog beside the control page's /controllers/lost,
# with nothing under way and with a bit of everything (madeup.rotation), and Controllers' row while it is under way:
#
#   tests/drills/rotate-keys-shots.sh OUT
#
# OUT/app/   Kiwi Server (tests/drills/rotate-keys-app.py through app-preview.sh: a private session, no network)
# OUT/page/  the control page (tests/drills/shared-ui-files.py in the control image, no network; Chromium, no network)
# OUT/side/  NN-NAME.png: Kiwi Server left, the page right; *-whole.png: the whole of each, cut at the longer one
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out/app" "$out/page" "$out/side" "$work/page" "$work/whole"
size=1280x860
for t in "$HOME/.local/share/icons/Papirus" /usr/share/icons/Papirus; do [ -d "$t" ] && export KIWI_PREVIEW_ICONS=${KIWI_PREVIEW_ICONS:-$t}; done
if [ -z "${KIWI_SHOTS_NO_APP:-}" ]; then
    KIWI_SHOTS="$out/app" KIWI_SHOTS_SIZE=$size "$here/app-preview.sh" "$here/rotate-keys-app.py" >"$work/app.log" 2>&1 \
        || { tail -n 20 "$work/app.log" >&2; exit 1; }
fi
for state in idle busy; do
    mkdir -p "$work/html-$state"
    podman run --rm --network none -v "$root":/src:ro,z -v "$work/html-$state":/out:z -w /src --entrypoint python3 \
        -e PYTHONPATH=/src/lib -e KIWI_UI=shared -e KIWI_SHOTS_ROTATION=$state \
        -e "KIWI_SHOTS_PLACES=rotate=/controllers/lost|controllers=/controllers" \
        ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/shared-ui-files.py /out page >"$work/page-$state.log" 2>&1 \
        || { tail -n 20 "$work/page-$state.log" >&2; exit 1; }
done
cp "$work/html-idle/01-page-rotate.html" "$work/page/01-rotate-keys.html"
cp "$work/html-busy/01-page-rotate.html" "$work/page/02-rotate-keys-busy.html"
cp "$work/html-busy/02-page-controllers.html" "$work/page/03-controllers-busy.html"
cp "$work/page/"*.html "$work/whole/"
KIWI_SHOTS_MIN=860 "$here/add-shots.sh" "$work/page" "$out/page" $size >/dev/null
"$here/add-shots.sh" "$work/whole" "$out/page-whole" 1280x2600 >/dev/null
python3 - "$out" <<'PY'
import os, sys
from PIL import Image, ImageDraw, ImageFont
out = sys.argv[1]
try:
    font = ImageFont.truetype("DejaVuSans.ttf", 14)
except OSError:
    font = ImageFont.load_default()
def pair(name, pa, pb, whole=False):
    if not (os.path.exists(pa) and os.path.exists(pb)):
        print("rotate-keys-shots: no pair for", name)
        return
    left, right = Image.open(pa).convert("RGB"), Image.open(pb).convert("RGB")
    if whole:                                   # (the page's whole content, without its sidebar, cut below its end)
        right = right.crop((340, 0, right.size[0], right.size[1]))
        px = right.load()
        end = right.size[1]
        while end > 1 and all(px[x, end - 1] == px[0, end - 1] for x in range(0, right.size[0], 7)):
            end -= 1
        right = right.crop((0, 0, right.size[0], min(right.size[1], end + 24)))
    h = max(left.size[1], right.size[1]) if whole else left.size[1]
    right = right.crop((0, 0, right.size[0], min(h, right.size[1])))
    sheet = Image.new("RGB", (left.size[0] + right.size[0] + 24, h + 30), "white")
    sheet.paste(left, (0, 30))
    sheet.paste(right, (left.size[0] + 24, 30))
    draw = ImageDraw.Draw(sheet)
    draw.text((8, 8), "Kiwi Server", fill="black", font=font)
    draw.text((left.size[0] + 32, 8), "control page", fill="black", font=font)
    sheet.save(os.path.join(out, "side", name + ".png"))
    print("wrote side/%s.png" % name)
for name in ("01-rotate-keys", "02-rotate-keys-busy", "03-controllers-busy"):
    pair(name, os.path.join(out, "app", name + ".png"), os.path.join(out, "page", name + ".png"))
    pair(name + "-whole", os.path.join(out, "app", name + "-whole.png"), os.path.join(out, "page-whole", name + ".png"), True)
PY
