#!/bin/bash
# Pictures of Reinstall over the network… in a machine's ⋮, its question, and the line a machine shows while it waits
# (or when it did not happen), Kiwi Server beside the control page, from the made-up network (madeup.netboot):
#
#   tests/drills/netboot-row-shots.sh OUT
#
# OUT/app/   Kiwi Server (tests/drills/netboot-row-app.py through app-preview.sh: a private session, no network)
# OUT/page/  the control page (tests/drills/shared-ui-files.py in the control image, no network; Chromium, no network)
# OUT/side/  NN-NAME.png: Kiwi Server left, the page right
#
# A picture taken without a screen cannot click: the page's ⋮ is opened as a click leaves it (<details open>), and its
# question as the page's script shows it (the dialog filled from the button's data-ask, open, with its backdrop).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out/app" "$out/page" "$out/side" "$work/html" "$work/page"
size=1280x860
for t in "$HOME/.local/share/icons/Papirus" /usr/share/icons/Papirus; do [ -d "$t" ] && export KIWI_PREVIEW_ICONS=${KIWI_PREVIEW_ICONS:-$t}; done
if [ -z "${KIWI_SHOTS_NO_APP:-}" ]; then
    KIWI_SHOTS="$out/app" KIWI_SHOTS_SIZE=$size "$here/app-preview.sh" "$here/netboot-row-app.py" >"$work/app.log" 2>&1 \
        || { tail -n 20 "$work/app.log" >&2; exit 1; }
fi
podman run --rm --network none -v "$root":/src:ro,z -v "$work/html":/out:z -w /src --entrypoint python3 \
    -e PYTHONPATH=/src/lib -e KIWI_UI=shared -e "KIWI_SHOTS_PLACES=quince=/hosts/quince|lime=/hosts/lime|medlar=/hosts/medlar|kumquat=/hosts/kumquat" \
    ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/shared-ui-files.py /out page >"$work/page.log" 2>&1 \
    || { tail -n 20 "$work/page.log" >&2; exit 1; }
python3 - "$work/html" "$work/page" <<'PY'
import html, json, os, re, sys
src, dst = sys.argv[1:3]
def read(n, name):
    return open(os.path.join(src, "%02d-page-%s.html" % (n, name))).read()
def write(name, text):
    open(os.path.join(dst, name + ".html"), "w").write(text)
MENU = '<details class="pm flat" data-menu="machine">'
quince, lime, medlar, kumquat = read(1, "quince"), read(2, "lime"), read(3, "medlar"), read(4, "kumquat")
write("01-quince", quince)
write("02-quince-menu", quince.replace(MENU, MENU.replace("<details ", "<details open "), 1))
# the question, as the page's script shows it for the ⋮ entry's form (its data-ask), with its switch
m = re.search(r'<form class="mf" method="post" action="/hosts/quince/netboot" data-ask="([^"]*)"', quince)
ask = json.loads(html.unescape(m.group(1)))
dialog = ('<dialog open id="adw-alert" class="adw-alert" aria-labelledby="adw-alert-h" style="position:fixed;inset:0;margin:auto;height:fit-content;z-index:9">'
          '<h2 id="adw-alert-h" class="heading">%s</h2><p>%s</p><label class="adw-alert-sw"><span>%s</span>'
          '<input class="adw-sw" type="checkbox" role="switch"></label><div class="adw-alert-b"><button type="button" class="adw-btn cancel">Cancel</button>'
          '<button type="button" class="adw-btn verb %s">%s</button></div></dialog>'
          '<div style="position:fixed;inset:0;background:rgb(0 0 6/32%%);z-index:8"></div>') % (
    html.escape(ask[0]), html.escape(ask[1]), html.escape(ask[4]["label"]), "destructive-t" if ask[3] else "suggested-t", html.escape(ask[2]))
asked = re.sub(r'<dialog id="adw-alert".*?</dialog>', lambda _m: dialog, quince, count=1, flags=re.S)
write("03-quince-ask", asked)
write("04-lime-waits", lime)
write("05-medlar-not-reinstalled", medlar)
write("06-kumquat-menu", kumquat.replace(MENU, MENU.replace("<details ", "<details open "), 1))
PY
KIWI_SHOTS_MIN=860 "$here/add-shots.sh" "$work/page" "$out/page" $size >/dev/null
python3 - "$out" <<'PY'
import os, sys
from PIL import Image, ImageDraw, ImageFont
out = sys.argv[1]
try:
    font = ImageFont.truetype("DejaVuSans.ttf", 14)
except OSError:
    font = ImageFont.load_default()
for name in ("01-quince", "02-quince-menu", "03-quince-ask", "04-lime-waits", "05-medlar-not-reinstalled", "06-kumquat-menu"):
    pa, pb = os.path.join(out, "app", name + ".png"), os.path.join(out, "page", name + ".png")
    if not (os.path.exists(pa) and os.path.exists(pb)):
        print("netboot-row-shots: no pair for", name)
        continue
    left, right = Image.open(pa).convert("RGB"), Image.open(pb).convert("RGB")
    h = left.size[1]
    right = right.crop((0, 0, right.size[0], h))
    sheet = Image.new("RGB", (left.size[0] + right.size[0] + 24, h + 30), "white")
    sheet.paste(left, (0, 30))
    sheet.paste(right, (left.size[0] + 24, 30))
    draw = ImageDraw.Draw(sheet)
    draw.text((8, 8), "Kiwi Server", fill="black", font=font)
    draw.text((left.size[0] + 32, 8), "control page", fill="black", font=font)
    sheet.save(os.path.join(out, "side", name + ".png"))
    print("wrote side/%s.png" % name)
PY
