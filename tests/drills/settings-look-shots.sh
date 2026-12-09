#!/bin/bash
# A machine's Settings, a few sections, in Kiwi Server and on the control page side by side (the owner, 9 Dec 2026:
# "question mark sucks in the gtk gui … the webui looks cleaner since we see what changes"):
#
#   tests/drills/settings-look-shots.sh OUT [CHECKOUT]
#
# CHECKOUT: the kiwi-server checkout whose code is pictured (default: this one), to take the same pictures of an
# earlier commit (a worktree) with this checkout's drivers. OUT/app, OUT/page, OUT/side/NN-settings-SECTION.png.
# KIWI_SHOTS_SECTIONS: base:NBDE,base:LAN by default. Nothing reaches a network: app-preview.sh, podman --network none.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "${2:-$here/../..}" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
sections=${KIWI_SHOTS_SECTIONS:-base:NBDE,base:LAN}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out/app" "$out/page" "$out/side" "$work/html" "$work/page"
cp "$here/settings-look-app.py" "$here/shared-ui-files.py" "$src/tests/drills/" 2>/dev/null || true
for t in "$HOME/.local/share/icons/Papirus" /usr/share/icons/Papirus; do [ -d "$t" ] && export KIWI_PREVIEW_ICONS=${KIWI_PREVIEW_ICONS:-$t}; done
KIWI_SHOTS_SECTIONS=$sections KIWI_SHOTS="$out/app" KIWI_SHOTS_SIZE=1280x860 "$src/tests/drills/app-preview.sh" \
    "$src/tests/drills/settings-look-app.py" >"$work/app.log" 2>&1 || { tail -n 20 "$work/app.log" >&2; exit 1; }
places=$(echo "$sections" | tr ',' '\n' | awk '{n=$0; sub(/^[^:]*:/, "", n); gsub(/ /, "-", n); print "settings-" tolower(n) "=/hosts/quince/settings?section=" $0}' | paste -sd'|')
podman run --rm --network none -v "$src":/src:ro,z -v "$work/html":/out:z -w /src --entrypoint python3 -e PYTHONPATH=/src/lib \
    -e KIWI_UI=shared -e "KIWI_SHOTS_PLACES=$places" ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/shared-ui-files.py /out page \
    >"$work/page.log" 2>&1 || { tail -n 20 "$work/page.log" >&2; exit 1; }
mv "$work/html/"*.html "$work/page/"
KIWI_SHOTS_MIN=860 "$src/tests/drills/add-shots.sh" "$work/page" "$out/page" 1280x860 >/dev/null
python3 - "$out" <<'PY'
import glob, os, sys
from PIL import Image, ImageDraw, ImageFont
out = sys.argv[1]
try:
    font = ImageFont.truetype("DejaVuSans.ttf", 14)
except OSError:
    font = ImageFont.load_default()
for a in sorted(glob.glob(os.path.join(out, "app", "*.png"))):
    n, name = os.path.basename(a)[:2], os.path.basename(a)[3:-4]
    b = next(iter(glob.glob(os.path.join(out, "page", "%s-page-%s.png" % (n, name)))), None)
    if not b:
        print("settings-look-shots: no page picture for", name)
        continue
    left, right = Image.open(a).convert("RGB"), Image.open(b).convert("RGB")
    h = left.size[1]
    right = right.crop((0, 0, right.size[0], h))
    sheet = Image.new("RGB", (left.size[0] + right.size[0] + 24, h + 30), "white")
    sheet.paste(left, (0, 30))
    sheet.paste(right, (left.size[0] + 24, 30))
    d = ImageDraw.Draw(sheet)
    d.text((8, 8), "Kiwi Server", fill="black", font=font)
    d.text((left.size[0] + 32, 8), "control page", fill="black", font=font)
    sheet.save(os.path.join(out, "side", "%s-%s.png" % (n, name)))
    print("wrote side/%s-%s.png" % (n, name))
PY
grep -q ' /run/user/1000/doc ' /proc/mounts || echo "settings-look-shots: the doc portal's mount is gone: systemctl --user restart xdg-document-portal.service" >&2
