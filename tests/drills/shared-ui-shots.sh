#!/bin/bash
# Pictures of the places said once in kiwiserver.ui, Kiwi Server beside the control page at the same width (the owner,
# 8 Dec 2026: "like i prefer the gtk gui": Kiwi Server is the reference, the page its copy):
#
#   tests/drills/shared-ui-shots.sh OUT
#
# OUT/app/        Kiwi Server (tests/drills/shared-ui-app.py, through app-preview.sh: a private session, no network)
# OUT/app-classic Kiwi Server drawn by its old code (KIWI_UI=classic): the same pictures, or the model changed the app
# OUT/page/       the control page (tests/drills/shared-ui-files.py in the control image, no network; Chromium, no network)
# OUT/page-classic the page before (its own templates)
# OUT/page-whole/ the long places of the page whole (Controllers, Machines), beside Kiwi Server's *-whole pictures
# OUT/page-phone/ the page at a phone's width (390 px)
# OUT/side/       NN-PLACE.png: Kiwi Server left, the page right, both 1280 px wide and as high as the window
# OUT/crops/      the same rectangles of both at 1:1: the sidebar's head and foot, a row with its button, tiles, the hero
#
# The page's menus and Find cannot be clicked in a picture taken without a screen: their HTML is opened as a click
# would open it (the menu's <details open>, Find's list filled from the page's own /find answer).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out/app" "$out/app-classic" "$out/page" "$out/page-classic" "$out/side" "$out/crops" "$work/html"
size=1280x860
# Kiwi Server with the owner's icon theme where this computer has it (Papirus; the page bundles the same icons)
for t in "$HOME/.local/share/icons/Papirus" /usr/share/icons/Papirus; do [ -d "$t" ] && export KIWI_PREVIEW_ICONS=${KIWI_PREVIEW_ICONS:-$t}; done
if [ -z "${KIWI_SHOTS_NO_APP:-}" ]; then
    KIWI_SHOTS="$out/app" KIWI_SHOTS_SIZE=$size "$here/app-preview.sh" "$here/shared-ui-app.py" >"$work/app.log" 2>&1 \
        || { tail -n 20 "$work/app.log" >&2; exit 1; }
    KIWI_UI=classic KIWI_SHOTS="$out/app-classic" KIWI_SHOTS_SIZE=$size "$here/app-preview.sh" "$here/shared-ui-app.py" >"$work/app2.log" 2>&1 \
        || { tail -n 20 "$work/app2.log" >&2; exit 1; }
fi
for tag in page page-classic; do
    ui=shared; [ "$tag" = page-classic ] && ui=
    podman run --rm --network none -v "$root":/src:ro,z -v "$work/html":/out:z -w /src --entrypoint python3 \
        -e PYTHONPATH=/src/lib -e KIWI_UI=$ui -e KIWI_SHOTS_ROTATION_WAITS="${KIWI_SHOTS_ROTATION_WAITS:-}" ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/shared-ui-files.py /out "$tag" >"$work/$tag.log" 2>&1 \
        || { tail -n 20 "$work/$tag.log" >&2; exit 1; }
done
# the menus open, Find with its answer, as a click would leave them
python3 - "$work/html" <<'PY'
import html, json, os, sys
d = sys.argv[1]
for tag in ("page", "page-classic"):
    home = open(os.path.join(d, "01-%s-home.html" % tag)).read()
    mach = open(os.path.join(d, "03-%s-machine.html" % tag)).read()
    found = json.load(open(os.path.join(d, "04-%s-find.json" % tag))).get("found") or []
    def write(n, name, text):
        open(os.path.join(d, "%02d-%s-%s.html" % (n, tag, name)), "w").write(text)
    write(10, "machine-menu", mach.replace('<details class="pm flat" data-menu="machine">', '<details open class="pm flat" data-menu="machine">', 1))
    write(11, "add-menu", home.replace('<details class="pm start add" data-menu="add">', '<details open class="pm start add" data-menu="add">', 1))
    write(12, "main-menu", home.replace('<details class="pm start" data-menu="main">', '<details open class="pm start" data-menu="main">', 1))
    rows = "".join('<a href="#"%s><span>%s</span><small>%s</small></a>' % (' class="first"' if not i else "", html.escape(h["title"]),
                                                                           html.escape(" · ".join(x for x in (h["kind"], h["where"]) if x)))
                   for i, h in enumerate(found))
    f = home.replace('<aside class="side adw-side"', '<aside class="side adw-side finding"', 1).replace(
        '<div class="adw-found" role="listbox" aria-label="Found"></div>', '<div class="adw-found" role="listbox" aria-label="Found">%s</div>' % rows, 1).replace(
        'placeholder="Find…  (Ctrl+K)"', 'placeholder="Find…  (Ctrl+K)" value="back"', 1)
    write(13, "find", f)
PY
mkdir -p "$work/page" "$work/page-classic"
mv "$work/html/"*-page-classic-*.html "$work/page-classic/"
mv "$work/html/"*-page-*.html "$work/page/"
# (as high as Kiwi Server's window: the sidebar's foot stands at the window's foot)
KIWI_SHOTS_MIN=860 "$here/add-shots.sh" "$work/page" "$out/page" $size >/dev/null
KIWI_SHOTS_MIN=860 "$here/add-shots.sh" "$work/page-classic" "$out/page-classic" $size >/dev/null
# the page at a phone's width too (Kiwi Server has no phone)
"$here/add-shots.sh" "$work/page" "$out/page-phone" 390x844 >/dev/null
# the long places whole, to lie beside Kiwi Server's whole pictures (*-whole.png)
mkdir -p "$work/whole"
cp "$work/page/02-page-controllers.html" "$work/page/07-page-machines.html" "$work/page/08-page-services.html" \
   "$work/page/10-page-recovery.html" "$work/page/11-page-nbde.html" "$work/page/12-page-devices.html" \
   "$work/page/17-page-accounts.html" "$work/page/18-page-access.html" "$work/page/23-page-desktop-settings.html" "$work/whole/"
"$here/add-shots.sh" "$work/whole" "$out/page-whole" 1280x2600 >/dev/null
python3 - "$out" <<'PY'
import glob, os, sys
from PIL import Image, ImageDraw, ImageFont
out = sys.argv[1]
try:
    font = ImageFont.truetype("DejaVuSans.ttf", 14)
except OSError:
    font = ImageFont.load_default()
# Kiwi Server's picture -> the page's: (app name, page name)
PAIRS = (("01-home", "01-page-home"), ("02-controllers", "02-page-controllers"), ("03-machine", "03-page-machine"),
         ("04-machine-menu", "10-page-machine-menu"), ("05-add-menu", "11-page-add-menu"), ("06-main-menu", "12-page-main-menu"),
         ("07-find", "13-page-find"), ("11-backups", "09-page-backups"), ("08-help", "06-page-help"), ("09-machines", "07-page-machines"), ("10-services", "08-page-services"),
         ("02-controllers-whole", "02-page-controllers"), ("09-machines-whole", "07-page-machines"),
         ("10-services-whole", "08-page-services"), ("12-recovery", "10-page-recovery"), ("13-nbde", "11-page-nbde"),
         ("14-devices", "12-page-devices"), ("12-recovery-whole", "10-page-recovery"), ("13-nbde-whole", "11-page-nbde"),
         ("14-devices-whole", "12-page-devices"), ("15-audit-log", "13-page-audit-log"), ("16-sources", "14-page-sources"),
         ("17-settings", "15-page-settings"), ("18-machine-settings", "16-page-machine-settings"),
         ("19-accounts", "17-page-accounts"), ("20-access", "18-page-access"), ("21-federation", "19-page-federation"),
         ("22-machine-services", "20-page-machine-services"), ("23-machine-backups", "21-page-machine-backups"),
         ("19-accounts-whole", "17-page-accounts"), ("20-access-whole", "18-page-access"),
         ("24-desktop", "22-page-desktop"), ("25-desktop-settings", "23-page-desktop-settings"),
         ("26-machine-audit-log", "24-page-machine-audit-log"), ("27-machine-unreachable", "25-page-machine-unreachable"))
for n, (a, b) in enumerate(PAIRS, 1):
    pa, pb = os.path.join(out, "app", a + ".png"), os.path.join(out, "page-whole" if a.endswith("-whole") else "page", b + ".png")
    if not (os.path.exists(pa) and os.path.exists(pb)):
        print("shared-ui-shots: no pair for", a)
        continue
    left, right = Image.open(pa).convert("RGB"), Image.open(pb).convert("RGB")
    if a.endswith("-whole"):        # (a place as a whole: the page's content beside it, without its sidebar, cut below its end)
        right = right.crop((340, 0, right.size[0], right.size[1]))
        bg, px = right.getpixel((right.size[0] - 3, right.size[1] - 3)), right.load()
        last = next((y for y in range(right.size[1] - 1, -1, -1) if any(px[x, y] != bg for x in range(0, right.size[0] - 10, 3))), 0)
        right = right.crop((0, 0, right.size[0], min(right.size[1], last + 30)))
    h = max(left.size[1], right.size[1]) if a.endswith("-whole") else left.size[1]
    right = right.crop((0, 0, right.size[0], h))
    sheet = Image.new("RGB", (left.size[0] + right.size[0] + 24, h + 30), "white")
    sheet.paste(left, (0, 30))
    sheet.paste(right, (left.size[0] + 24, 30))
    draw = ImageDraw.Draw(sheet)
    draw.text((8, 8), "Kiwi Server", fill="black", font=font)
    draw.text((left.size[0] + 32, 8), "control page", fill="black", font=font)
    place = a[3:]
    sheet.save(os.path.join(out, "side", "%02d-%s.png" % (n, place)))
    print("wrote side/%02d-%s.png" % (n, place))
# the same rectangles of both at 1:1, one above the other
CROPS = (("sidebar-head", "01-home", "01-page-home", (0, 0, 340, 230)),
         ("sidebar-foot", "01-home", "01-page-home", (0, 700, 340, 860)),
         ("tiles", "01-home", "01-page-home", (340, 50, 1280, 150)),
         ("problems", "01-home", "01-page-home", (340, 280, 1280, 530)),
         ("controllers-list", "02-controllers", "02-page-controllers", (340, 40, 1280, 420)),
         ("controllers-buttons", "02-controllers", "02-page-controllers", (840, 470, 1280, 700)),
         ("machine-hero", "03-machine", "03-page-machine", (340, 0, 1280, 220)),
         ("machines-top", "09-machines", "07-page-machines", (340, 40, 1280, 200)),
         ("machines-rows", "09-machines", "07-page-machines", (340, 190, 1280, 560)),
         ("machine-actions", "03-machine", "03-page-machine", (340, 440, 1280, 700)))
for name, a, b, box in CROPS:
    pa, pb = os.path.join(out, "app", a + ".png"), os.path.join(out, "page", b + ".png")
    if not (os.path.exists(pa) and os.path.exists(pb)):
        continue
    x = Image.open(pa).convert("RGB").crop(box)
    y = Image.open(pb).convert("RGB").crop(box)
    sheet = Image.new("RGB", (x.size[0], x.size[1] * 2 + 50), "white")
    draw = ImageDraw.Draw(sheet)
    draw.text((6, 4), "Kiwi Server", fill="black", font=font)
    sheet.paste(x, (0, 22))
    draw.text((6, x.size[1] + 28), "control page", fill="black", font=font)
    sheet.paste(y, (0, x.size[1] + 48))
    sheet.save(os.path.join(out, "crops", name + ".png"))
    print("wrote crops/%s.png" % name)
PY
