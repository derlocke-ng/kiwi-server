#!/bin/bash
# Pictures of the control page's pages that tests/drills/add-pages.py saved (HTML files), taken by Chromium
# without a screen and without any network, in a private session (the owner's rules, 19 Nov 2026;
# tools/private-session.sh says why):
#
#   tests/drills/add-shots.sh IN OUT [WIDTHxHEIGHT]
#
# IN: the folder of NN-page-*.html; OUT: where NN-page-*.png go (each cut below its last line, but not shorter than
# KIWI_SHOTS_MIN pixels when that is set: a short page then shows its whole menu, like a window would).
# Chromium is the Flatpak org.chromium.Chromium; it only ever opens the files given, by file://.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
[ "${KIWI_PRIVATE_SESSION:-}" = 1 ] || exec "$root/tools/private-session.sh" "$0" "$@"
if [ "${KIWI_NONET:-}" != 1 ]; then
    if bwrap --dev-bind / / --unshare-net -- true 2>/dev/null; then
        exec bwrap --dev-bind / / --unshare-net -- env KIWI_NONET=1 "$0" "$@"
    elif unshare -r -n true 2>/dev/null; then
        exec unshare -r -n env KIWI_NONET=1 "$0" "$@"
    fi
    echo "add-shots: neither bwrap nor unshare can cut Chromium off from the network here" >&2; exit 77
fi
in=$(cd "$1" && pwd); out=$(mkdir -p "$2" && cd "$2" && pwd); size=${3:-1280x2600}
# Nothing but lo in here. Except the kernel's fallback tunnel devices: where a tunnel module is loaded (a VPN on this
# computer), the kernel puts its fallback device into every new network namespace. While it is down nothing goes through
# it. Known by these names only, and only while down: any other device, or one of these that is up, ends the run.
links=$(ip -o link show | awk -F': ' '{
    name = $2; sub(/@.*/, "", name); flags = $3; sub(/>.*/, "", flags); sub(/^</, "", flags)
    if (name ~ /^(ip6tnl0|tunl0|sit0|gre0|ip6gre0|ip_vti0|ip6_vti0)$/ && ("," flags ",") !~ /,UP,/) next
    print name }' | tr '\n' ' ')
[ "$links" = "lo " ] || { echo "add-shots: this namespace has more than lo: $links" >&2; exit 2; }
prof=$(mktemp -d "$XDG_RUNTIME_DIR/chromium.XXXXXX")
for f in "$in"/[0-9][0-9]-*.html; do
    b=$(basename "$f" .html)
    # its own binary, not the launcher: the launcher's sandbox helper asks the Flatpak portal, which a private
    # session's bus does not start (Flatpak's own sandbox and the empty network namespace stay around it)
    flatpak run --command=/app/chromium/chrome --filesystem="$in":ro --filesystem="$out" --filesystem="$prof" org.chromium.Chromium \
        --headless=new --no-sandbox --disable-gpu --hide-scrollbars --no-first-run --user-data-dir="$prof" \
        --window-size="${size/x/,}" --screenshot="$out/$b.png" "file://$f" >"$prof/log" 2>&1 || { [ -n "${KIWI_SHOTS_DEBUG:-}" ] && tail -n 20 "$prof/log" >&2; true; }
    [ -s "$out/$b.png" ] || { echo "add-shots: no picture of $b" >&2; continue; }
    if [ -n "${KIWI_SHOTS_DOM:-}" ]; then
        # what a script in the page says (phone-width-shots.sh) at the picture's size: in a frame of that size, since a
        # window without a screen is not narrower than 500 px; the page posts its answer up, the frame's page keeps it
        printf '<!doctype html><body style="margin:0"><iframe src="file://%s" style="width:%spx;height:%spx;border:0"></iframe><pre id="kiwi-said"></pre><script>addEventListener("message",function(e){document.getElementById("kiwi-said").textContent=e.data})</script></body>' \
            "$f" "${size%x*}" "${size#*x}" >"$prof/frame.html"
        flatpak run --command=/app/chromium/chrome --filesystem="$in":ro --filesystem="$prof" org.chromium.Chromium \
            --headless=new --no-sandbox --disable-gpu --hide-scrollbars --no-first-run --user-data-dir="$prof" \
            --window-size=1280,1000 --virtual-time-budget=4000 --dump-dom "file://$prof/frame.html" >"$out/$b.dom" 2>"$prof/log" || true
    fi
    python3 - "$out/$b.png" "${KIWI_SHOTS_MIN:-0}" <<'PY'
import sys
from PIL import Image
p = sys.argv[1]
im = Image.open(p).convert("RGB")
w, h = im.size
bg = im.getpixel((w - 3, h - 3))
px = im.load()
last = 0
for y in range(h - 1, -1, -1):           # the last line of the main column that is not the background
    if any(px[x, y] != bg for x in range(300, w - 10, 3)):
        last = y
        break
im.crop((0, 0, w, min(h, max(last + 36, int(sys.argv[2]))))).save(p)
PY
    echo "wrote $b.png"
done
rm -rf "$prof"
