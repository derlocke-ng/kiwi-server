#!/bin/bash
# The places a change of names shows in (22 Dec 2026: the menu's groups, Overview, Disk unlock, Network settings, Find
# by the old words), Kiwi Server beside the control page, light and dark:
#
#   tests/drills/names-shots.sh OUT [CHECKOUT]
#   tests/drills/names-shots.sh --sheets BEFORE AFTER OUT
#
# CHECKOUT: the kiwi-server checkout whose code is pictured (default: this one), to take the same pictures of an
# earlier commit (an export or a worktree) with this checkout's drivers. OUT/app, OUT/app-dark, OUT/page, OUT/page-dark:
# 01-overview, 02-machine-disk-unlock, 03-disk-unlock, 04-settings, 05-find, 06-activity, 07-recovery-plan, 08-help,
# 09-runbook, 10-notifications, 11-network-disk-unlock, 12-add-phone, 13-machine-menu, 14-move-app, 15-setup-steps; OUT/page-whole: the long places whole;
# OUT/side/NN-PLACE.png: Kiwi Server left, the page right; OUT/menu.png: the menu of both, light and dark.
# --sheets: BEFORE and AFTER (two OUTs) side by side into OUT, one sheet per place and one of the menus.
# KIWI_SHOTS_FIND: what is typed into Find (disk unlock). Nothing reaches a network: app-preview.sh, podman --network none.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
if [ "${1:-}" = --sheets ]; then
    before=$(cd "$2" && pwd); after=$(cd "$3" && pwd); out=$(mkdir -p "$4" && cd "$4" && pwd)
    python3 - "$before" "$after" "$out" <<'PY'
import glob, os, sys
from PIL import Image, ImageDraw, ImageFont
before, after, out = sys.argv[1:4]
try:
    font = ImageFont.truetype("DejaVuSans-Bold.ttf", 16)
except OSError:
    font = ImageFont.load_default()
def sheet(name, pairs, dark=False):
    """[(words, picture)] beside each other, each under its words."""
    ims = [(w, Image.open(p).convert("RGB")) for w, p in pairs if os.path.exists(p)]
    if len(ims) != len(pairs):
        print("names-shots: no pair for", name)
        return
    gap, head = 24, 34
    bg, fg = ("#1d1d20", "white") if dark else ("white", "black")
    im = Image.new("RGB", (sum(i.size[0] for _w, i in ims) + gap * (len(ims) - 1), max(i.size[1] for _w, i in ims) + head), bg)
    d, x = ImageDraw.Draw(im), 0
    for words, i in ims:
        d.text((x + 8, 8), words, fill=fg, font=font)
        im.paste(i, (x, head))
        x += i.size[0] + gap
    im.save(os.path.join(out, name + ".png"))
    print("wrote %s.png" % name)
for kind, words in (("app", "Kiwi Server"), ("page", "control page")):
    for tag, dark in (("", False), ("-dark", True)):
        for p in sorted(glob.glob(os.path.join(after, kind + tag, "*.png"))):
            b = os.path.basename(p)
            if b.endswith("-whole.png") or (tag and not b.startswith("01-")):
                continue
            sheet("%s-%s%s" % (b[:-4], kind, tag), [("%s, before" % words, os.path.join(before, kind + tag, b)),
                                                   ("%s, after" % words, p)], dark)
    b = "03-disk-unlock" + ("-whole" if kind == "app" else "") + ".png"
    sheet("03-disk-unlock-whole-" + kind, [("%s, before" % words, os.path.join(before, "page-whole" if kind == "page" else "app", b)),
                                           ("%s, after" % words, os.path.join(after, "page-whole" if kind == "page" else "app", b))])
for tag, dark in (("", False), ("-dark", True)):
    sheet("00-menu" + tag, [(w, os.path.join(d, "menu-%s%s.png" % (k, tag))) for k, kw in (("app", "Kiwi Server"), ("page", "control page"))
                            for d, w in ((before, kw + ", before"), (after, kw + ", after"))], dark)
PY
    exit 0
fi
src=$(cd "${2:-$here/../..}" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
work=$(mktemp -d "$out/.work.XXXXXX")           # (not /tmp: it is RAM)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out/app" "$out/app-dark" "$out/page" "$out/page-dark" "$out/page-whole" "$out/side" "$work/html" "$work/page" "$work/dark" "$work/whole"
[ "$src" -ef "$here/../.." ] || cp "$here/names-app-shots.py" "$here/shared-ui-files.py" "$src/tests/drills/"
for t in "$HOME/.local/share/icons/Papirus" /usr/share/icons/Papirus; do [ -d "$t" ] && export KIWI_PREVIEW_ICONS=${KIWI_PREVIEW_ICONS:-$t}; done
size=${KIWI_SHOTS_SIZE:-1280x1000}; high=${size#*x}; export KIWI_SCREEN=$size      # (as high as the menu is long: every area in sight)
find=${KIWI_SHOTS_FIND:-disk unlock}
if [ -z "${KIWI_SHOTS_NO_APP:-}" ]; then
    KIWI_SHOTS="$out/app" KIWI_SHOTS_SIZE=$size KIWI_SHOTS_FIND=$find "$src/tests/drills/app-preview.sh" "$src/tests/drills/names-app-shots.py" \
        >"$work/app.log" 2>&1 || { tail -n 20 "$work/app.log" >&2; exit 1; }
    KIWI_SHOTS_DARK=1 KIWI_SHOTS="$out/app-dark" KIWI_SHOTS_SIZE=$size KIWI_SHOTS_FIND=$find "$src/tests/drills/app-preview.sh" \
        "$src/tests/drills/names-app-shots.py" >"$work/app-dark.log" 2>&1 || { tail -n 20 "$work/app-dark.log" >&2; exit 1; }
fi
# a machine's section by the name the checkout has for it (the old address opens it too, tests/test_place_names.py)
sec=base:NBDE; grep -q '^    ("Disk unlock", \[' "$src/lib/kiwiserver/form.py" && sec=base:Disk%20unlock
places="overview=/|machine-disk-unlock=/hosts/quince/settings?section=$sec|disk-unlock=/unlock|settings=/settings|find=/find?q=${find// /%20}"
book=base:Machine%20gone; grep -q '^    ("Runbook", \[' "$src/lib/kiwiserver/form.py" && book=base:Runbook
places="$places|activity=/activity|recovery-plan=/recovery|help=/help|runbook=/settings?section=$book"
places="$places|notifications=/settings?section=base:Notifications|network-disk-unlock=/settings?section=$sec|add-phone=/add?kind=phone"
places="$places|machine-menu=/hosts/quince|move-app=/hosts/papaya/move?part=cloud&to=lychee|setup-steps=/hosts/guava"
podman run --rm --network none -v "$src":/src:ro,z -v "$work/html":/out:z -w /src --entrypoint python3 -e PYTHONPATH=/src/lib \
    -e KIWI_SERVER_HOME=/src -e KIWI_UI=shared -e KIWI_SHOTS_NBDE=1 -e "KIWI_SHOTS_PLACES=$places" ghcr.io/derlocke-ng/kiwi-server-control:2 \
    tests/drills/shared-ui-files.py /out page >"$work/page.log" 2>&1 || { tail -n 20 "$work/page.log" >&2; exit 1; }
# Find with its answer, as typing would leave it; then every page in the dark style too
python3 - "$work/html" "$work/page" "$work/dark" "$work/whole" "$find" <<'PY'
import html, json, os, re, sys
d, page, dark, whole, typed = sys.argv[1:6]
names = ("overview", "machine-disk-unlock", "disk-unlock", "settings", "find", "activity", "recovery-plan", "help", "runbook",
         "notifications", "network-disk-unlock", "add-phone", "machine-menu", "move-app", "setup-steps")
texts = {n: open(os.path.join(d, "%02d-page-%s.html" % (i, n))).read() for i, n in enumerate(names, 1) if n != "find"}
found = json.load(open(os.path.join(d, "05-page-find.json"))).get("found") or []
rows = "".join('<a href="#"%s><span>%s</span><small>%s</small></a>' % (' class="first"' if not i else "", html.escape(h["title"]),
                                                                       html.escape(" · ".join(x for x in (h["kind"], h["where"]) if x)))
               for i, h in enumerate(found))
none = '<p class="caption dim">Nothing of that name: a machine, an area, an app, a service, a setting, or something to do.</p>'      # (uihtml.FIND_JS)
texts["find"] = texts["overview"].replace('<aside class="side adw-side"', '<aside class="side adw-side finding"', 1).replace(
    '<div class="adw-found" role="listbox" aria-label="Found"></div>',
    '<div class="adw-found" role="listbox" aria-label="Found">%s</div>' % (rows or none), 1).replace(
    'placeholder="Find…  (Ctrl+K)"', 'placeholder="Find…  (Ctrl+K)" value="%s"' % html.escape(typed), 1)
texts["machine-menu"] = texts["machine-menu"].replace('<details class="pm flat" data-menu="machine">',
                                                     '<details open class="pm flat" data-menu="machine">', 1)
print("names-shots: Find, %r: %d found on the page" % (typed, len(found)))
for i, n in enumerate(names, 1):
    name = "%02d-%s.html" % (i, n)
    open(os.path.join(page, name), "w").write(texts[n])
    open(os.path.join(dark, name), "w").write(re.sub(r"<html\b", '<html data-theme="dark"', texts[n], 1))
open(os.path.join(whole, "03-disk-unlock.html"), "w").write(texts["disk-unlock"])
PY
KIWI_SHOTS_MIN=$high "$here/add-shots.sh" "$work/page" "$out/page" $size >/dev/null
KIWI_SHOTS_MIN=$high "$here/add-shots.sh" "$work/dark" "$out/page-dark" $size >/dev/null
"$here/add-shots.sh" "$work/whole" "$out/page-whole" 1280x2600 >/dev/null
python3 - "$out" "$high" <<'PY'
import glob, os, sys
from PIL import Image, ImageDraw, ImageFont
out, high = sys.argv[1], int(sys.argv[2])
try:
    font = ImageFont.truetype("DejaVuSans.ttf", 14)
except OSError:
    font = ImageFont.load_default()
for a in sorted(glob.glob(os.path.join(out, "app", "[0-9][0-9]-*.png"))):
    name = os.path.basename(a)
    b = os.path.join(out, "page", name)
    if name.endswith("-whole.png") or not os.path.exists(b):
        continue
    left, right = Image.open(a).convert("RGB"), Image.open(b).convert("RGB")
    h = left.size[1]
    sheet = Image.new("RGB", (left.size[0] + right.size[0] + 24, h + 30), "white")
    sheet.paste(left, (0, 30))
    sheet.paste(right.crop((0, 0, right.size[0], h)), (left.size[0] + 24, 30))
    d = ImageDraw.Draw(sheet)
    d.text((8, 8), "Kiwi Server", fill="black", font=font)
    d.text((left.size[0] + 32, 8), "control page", fill="black", font=font)
    sheet.save(os.path.join(out, "side", name))
    print("wrote side/" + name)
# the menu: the sidebar of the first area, each side in both styles
for kind in ("app", "page"):
    for tag in ("", "-dark"):
        p = os.path.join(out, kind + tag, "01-overview.png")
        if os.path.exists(p):
            Image.open(p).convert("RGB").crop((0, 0, 340, high)).save(os.path.join(out, "menu-%s%s.png" % (kind, tag)))
            print("wrote menu-%s%s.png" % (kind, tag))
PY
grep -q ' /run/user/1000/doc ' /proc/mounts || echo "names-shots: the doc portal's mount is gone: systemctl --user restart xdg-document-portal.service" >&2
