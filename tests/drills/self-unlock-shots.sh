#!/bin/bash
# Pictures of Self-unlock, Kiwi Server beside the control page, from the made-up network (madeup.py, KIWI_PREVIEW_SELF):
#
#   tests/drills/self-unlock-shots.sh OUT
#
# OUT/app, OUT/page, OUT/side/NN-NAME.png (Kiwi Server left, the page right): 01-menu, 02-menu-question, 03-once-off (as after it was
# taken back), 04-once-question, 05-no-tpm, 06-control-node, 07-once-on, 08-machine-while-on, 09-stuck, 10-machine-stuck,
# 11-settings-quince, 12-settings-papaya. Nothing reaches a network: app-preview.sh, podman --network none.
#
# A picture taken without a screen cannot click: a ⋮ or a row of the page is opened as a click leaves it (<details open>), and its
# question as the page's script shows it (the dialog filled from the button's data-ask).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
work=$(mktemp -d "$out/.work.XXXXXX")           # (not /tmp: it is RAM)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out/app" "$out/page" "$out/side" "$work/page"
size=1280x860
for t in "$HOME/.local/share/icons/Papirus" /usr/share/icons/Papirus; do [ -d "$t" ] && export KIWI_PREVIEW_ICONS=${KIWI_PREVIEW_ICONS:-$t}; done
places="quince=/hosts/quince|unlock=/unlock|settings-quince=/hosts/quince/settings?section=base:Disk%20unlock|settings-papaya=/hosts/papaya/settings?section=base:Disk%20unlock"
for state in "" on stuck; do
    if [ -z "${KIWI_SHOTS_NO_APP:-}" ]; then
        KIWI_PREVIEW_SELF=$state KIWI_SHOTS="$out/app" KIWI_SHOTS_SIZE=$size "$here/app-preview.sh" "$here/self-unlock-app-shots.py" >"$work/app.log" 2>&1 \
            || { tail -n 20 "$work/app.log" >&2; exit 1; }
    fi
    mkdir -p "$work/html$state"
    podman run --rm --network none -v "$root":/src:ro,z -v "$work/html$state":/out:z -w /src --entrypoint python3 -e PYTHONPATH=/src/lib -e KIWI_SERVER_HOME=/src \
        -e KIWI_UI=shared -e KIWI_SHOTS_NBDE=1 -e "KIWI_PREVIEW_SELF=$state" -e "KIWI_SHOTS_PLACES=$places" ghcr.io/derlocke-ng/kiwi-server-control:2 \
        tests/drills/shared-ui-files.py /out page >"$work/page.log" 2>&1 || { tail -n 20 "$work/page.log" >&2; exit 1; }
done
python3 - "$work" "$work/page" <<'PY'
import html, json, os, re, sys
src, dst = sys.argv[1:3]
def read(state, n, name):
    with open(os.path.join(src, "html" + state, "%02d-page-%s.html" % (n, name))) as fh:
        return fh.read()
def write(name, text):
    with open(os.path.join(dst, name + ".html"), "w") as fh:
        fh.write(text)
def opened(text, name):
    """The row of this machine opened: the last <details of a row before its title."""
    at = text.index(">%s<" % name, text.index("Each machine"))
    i = text.rindex("<details", 0, at)
    return text[:i] + "<details open" + text[i + len("<details"):]
def asked(text, near):
    """The question of the button or form with these words, as the page's script shows it."""
    at = text.index(near)
    m = [m for m in re.finditer(r'data-ask="([^"]*)"', text) if m.start() < at][-1]
    ask = json.loads(html.unescape(m.group(1)))
    dialog = ('<dialog open id="adw-alert" class="adw-alert" aria-labelledby="adw-alert-h" style="position:fixed;inset:0;margin:auto;height:fit-content;z-index:9">'
              '<h2 id="adw-alert-h" class="heading">%s</h2><p>%s</p><div class="adw-alert-b"><button type="button" class="adw-btn cancel">Cancel</button>'
              '<button type="button" class="adw-btn verb %s">%s</button></div></dialog>'
              '<div style="position:fixed;inset:0;background:rgb(0 0 6/32%%);z-index:8"></div>') % (
        html.escape(ask[0]), html.escape(ask[1]), "destructive-t" if ask[3] else "suggested-t", html.escape(ask[2]))
    return re.sub(r'<dialog id="adw-alert".*?</dialog>', lambda _m: dialog, text, count=1, flags=re.S)
MENU = '<details class="pm flat" data-menu="machine">'
quince, unlock = read("", 1, "quince"), read("", 2, "unlock")
write("01-menu", quince.replace(MENU, MENU.replace("<details ", "<details open "), 1))
write("02-menu-question", asked(quince, "Reboot with self-unlock…"))
write("03-once-off", opened(unlock, "quince"))
row = unlock[unlock.index(">quince<", unlock.index("Each machine")):]
write("04-once-question", asked(opened(unlock, "quince"), "Turn on Self-unlock for quince"))
write("05-no-tpm", opened(unlock, "lychee"))
write("06-control-node", opened(unlock, "papaya"))
write("13-each-machine", unlock)
write("14-servers", opened(unlock, "Tang servers and control node"))
write("07-once-on", opened(read("on", 2, "unlock"), "quince"))
write("08-machine-while-on", read("on", 1, "quince"))
write("09-stuck", opened(read("stuck", 2, "unlock"), "quince"))
write("10-machine-stuck", read("stuck", 1, "quince"))
# (its last fields, as the app's picture is scrolled to them: those before them left out)
END = ('<style>%s{display:none!important}</style>' % ",".join('[id="f-unlock.%s"]' % f for f in ("opens", "rings", "threshold", "via", "dedicated")))
write("11-settings-quince", read("", 3, "settings-quince").replace("</head>", END + "</head>"))
write("12-settings-papaya", read("", 4, "settings-papaya").replace("</head>", END + "</head>"))
PY
KIWI_SHOTS_MIN=860 "$here/add-shots.sh" "$work/page" "$out/page" $size >/dev/null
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
        print("self-unlock-shots: no pair for", name)
        continue
    left, right = Image.open(b).convert("RGB"), Image.open(a).convert("RGB")
    h = left.size[1]
    sheet = Image.new("RGB", (left.size[0] + right.size[0] + 24, h + 30), "white")
    sheet.paste(left, (0, 30))
    sheet.paste(right.crop((0, 0, right.size[0], h)), (left.size[0] + 24, 30))
    draw = ImageDraw.Draw(sheet)
    draw.text((8, 8), "Kiwi Server", fill="black", font=font)
    draw.text((left.size[0] + 32, 8), "control page", fill="black", font=font)
    sheet.save(os.path.join(out, "side", name))
    print("wrote side/" + name)
PY
