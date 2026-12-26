#!/bin/bash
# Pictures of Disk unlock (docs/design/unlock.md), Kiwi Server beside the control page, from the made-up network (madeup.py):
#
#   tests/drills/disk-unlock-shots.sh OUT
#
# OUT/app, OUT/page, OUT/side/NN-NAME.png (Kiwi Server left, the page right): 01-closed, 02-on-demand (quince opened), 03-both-needed
# (lychee opened), 04-boot-ssh (medlar opened), 05-waiting, 06-waiting-overview, 07-waiting-machine (KIWI_PREVIEW_WAIT=quince),
# 08-paused (KIWI_PREVIEW_PAUSE=1), 10-ram-alone (KIWI_PREVIEW_RAM=alone: no control node), 11-tang-off (KIWI_PREVIEW_TANG_OFF=1),
# and the controls in a machine's row (unlockset.py): 13-one-tang (lime's Tang opened), 14-two-needed (lychee's), 15-boot-ssh-set
# (medlar's Boot SSH opened), 16-refused (lychee: one of its two required Tang servers turned off, refused; nothing is saved).
# Nothing reaches a network: app-preview.sh, podman --network none.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
work=$(mktemp -d "$out/.work.XXXXXX")           # (not /tmp: it is RAM)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out/app" "$out/page" "$out/side" "$work/page"
size=1280x900
for t in "$HOME/.local/share/icons/Papirus" /usr/share/icons/Papirus; do [ -d "$t" ] && export KIWI_PREVIEW_ICONS=${KIWI_PREVIEW_ICONS:-$t}; done
places="unlock=/unlock|home=/|quince=/hosts/quince"
for state in plain wait pause ram tangoff refused; do
    wait=; pause=; ram=; off=; [ "$state" != wait ] || wait=quince; [ "$state" != pause ] || pause=1
    [ "$state" != ram ] || ram=alone; [ "$state" != tangoff ] || off=1
    at=$places; [ "$state" != refused ] || at="unlock=POST /unlock /unlock/set name=lychee&what=tang-off&value=lime-tang"
    if [ -z "${KIWI_SHOTS_NO_APP:-}" ]; then
        KIWI_PREVIEW_WAIT=$wait KIWI_PREVIEW_PAUSE=$pause KIWI_PREVIEW_RAM=$ram KIWI_PREVIEW_TANG_OFF=$off KIWI_SHOTS_STATE=$state KIWI_SHOTS="$out/app" KIWI_SHOTS_SIZE=$size \
            "$here/app-preview.sh" "$here/disk-unlock-app-shots.py" >"$work/app-$state.log" 2>&1 || { tail -n 30 "$work/app-$state.log" >&2; exit 1; }
    fi
    mkdir -p "$work/html-$state"
    podman run --rm --network none -v "$root":/src:ro,z -v "$work/html-$state":/out:z -w /src --entrypoint python3 -e PYTHONPATH=/src/lib \
        -e KIWI_SERVER_HOME=/src -e KIWI_UI=shared -e KIWI_SHOTS_NBDE=1 -e "KIWI_PREVIEW_WAIT=$wait" -e "KIWI_PREVIEW_PAUSE=$pause" -e "KIWI_PREVIEW_RAM=$ram" -e "KIWI_PREVIEW_TANG_OFF=$off" \
        -e "KIWI_SHOTS_PLACES=$at" ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/shared-ui-files.py /out page >"$work/page.log" 2>&1 \
        || { tail -n 30 "$work/page.log" >&2; exit 1; }
done
python3 - "$work" "$work/page" <<'PY'
import os, sys
src, dst = sys.argv[1:3]
def read(state, n, name):
    with open(os.path.join(src, "html-" + state, "%02d-page-%s.html" % (n, name))) as fh:
        return fh.read()
def write(name, text):
    with open(os.path.join(dst, name + ".html"), "w") as fh:
        fh.write(text)
def opened(text, name, inner=""):
    """The row of this machine opened (its <details by its id: a Tang server's row inside another machine has its name too);
    `inner`: its row of that title too."""
    i = text.index('<details class="adw-exp" id="machine-%s"' % name)
    text = text[:i] + "<details open" + text[i + len("<details"):]
    if inner:
        j = text.rindex("<details", 0, text.index('<span class="title">%s</span>' % inner, i))
        text = text[:j] + "<details open" + text[j + len("<details"):]
    return text
unlock = read("plain", 1, "unlock")
write("01-closed", unlock)
write("02-on-demand", opened(unlock, "quince"))
write("03-both-needed", opened(unlock, "lychee"))
write("04-boot-ssh", opened(unlock, "medlar"))
write("05-waiting", read("wait", 1, "unlock"))
write("06-waiting-overview", read("wait", 2, "home"))
write("07-waiting-machine", read("wait", 3, "quince"))
write("08-paused", read("pause", 1, "unlock"))
write("10-ram-alone", read("ram", 1, "unlock"))
write("11-tang-off", read("tangoff", 1, "unlock"))
write("13-one-tang", opened(unlock, "lime", "Tang"))
write("14-two-needed", opened(unlock, "lychee", "Tang"))
write("15-boot-ssh-set", opened(unlock, "medlar", "Boot SSH"))
write("16-refused", opened(read("refused", 1, "unlock"), "lychee", "Tang"))
PY
KIWI_SHOTS_MIN=900 "$here/add-shots.sh" "$work/page" "$out/page" $size >/dev/null
python3 - "$out" <<'PY'
import glob, os, sys
from PIL import Image, ImageDraw, ImageFont
out = sys.argv[1]
try:
    font = ImageFont.truetype("DejaVuSans.ttf", 14)
except OSError:
    font = ImageFont.load_default()
for a in sorted(glob.glob(os.path.join(out, "page", "[0-9][0-9]-*.png"))):
    name = os.path.basename(a)
    b = os.path.join(out, "app", name)
    if not os.path.exists(b):
        print("disk-unlock-shots: no pair for", name)
        continue
    left, right = Image.open(b).convert("RGB"), Image.open(a).convert("RGB")
    h = max(left.size[1], right.size[1])
    sheet = Image.new("RGB", (left.size[0] + right.size[0] + 24, h + 30), "white")
    sheet.paste(left, (0, 30))
    sheet.paste(right, (left.size[0] + 24, 30))
    draw = ImageDraw.Draw(sheet)
    draw.text((8, 8), "Kiwi Server", fill="black", font=font)
    draw.text((left.size[0] + 32, 8), "control page", fill="black", font=font)
    sheet.save(os.path.join(out, "side", name))
    print("wrote side/" + name)
PY
