#!/bin/bash
# The control page at a phone's width (390 px) beside Kiwi Server at its narrowest (480 px, the least its window takes:
# under 760 px its sidebar is a page of its own and its tables leave out columns), the places of the UX review's
# finding 14 (8 Dec 2026), and a check that nothing on the page reaches past the phone's width:
#
#   tests/drills/phone-width-shots.sh OUT [BEFORE]
#
# OUT/app-narrow/ Kiwi Server at 480x844 (tests/drills/shared-ui-app.py through app-preview.sh: private session, no network)
# OUT/page-phone/ the page at 390x844: Home, Machines, a machine, Settings, Devices, Controllers, Access rules; then the
#                 sidebar opened from the header bar, Find in it, a section of Settings opened, a machine's ⋮, a question
#                 (the alert dialog), and the end of adding a phone as controller
# OUT/side/       NN-PLACE.png: Kiwi Server | the page now | the page in BEFORE (an earlier OUT), when given
# OUT/overflow.txt what reaches past 390 px or scrolls sideways, and buttons and links under 44 px (touch targets)
#
# Exit 1 when something reaches past the width or scrolls sideways. KIWI_SHOTS_NO_APP=1: the page only.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
before=${2:+$(cd "$2" && pwd)}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out/app-narrow" "$out/page-phone" "$out/side" "$work/html" "$work/page"
for t in "$HOME/.local/share/icons/Papirus" /usr/share/icons/Papirus; do [ -d "$t" ] && export KIWI_PREVIEW_ICONS=${KIWI_PREVIEW_ICONS:-$t}; done
if [ -z "${KIWI_SHOTS_NO_APP:-}" ]; then
    KIWI_SHOTS="$out/app-narrow" KIWI_SHOTS_SIZE=480x844 "$here/app-preview.sh" "$here/shared-ui-app.py" >"$work/app.log" 2>&1 \
        || { tail -n 20 "$work/app.log" >&2; exit 1; }
fi
places="home=/|machines=/machines|machine=/hosts/quince|settings=/settings|devices=/devices|controllers=/controllers|access=/access"
places="$places|find=/find?q=back|add-phone=POST /add?kind=phone /add/phone name=bens-tablet&group=admins&manage=yes"
podman run --rm --network none -v "$root":/src:ro,z -v "$work/html":/out:z -w /src --entrypoint python3 \
    -e PYTHONPATH=/src/lib -e KIWI_UI=shared -e KIWI_SHOTS_PLACES="$places" \
    ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/shared-ui-files.py /out page >"$work/page.log" 2>&1 \
    || { tail -n 20 "$work/page.log" >&2; exit 1; }
# the states a tap leaves (a picture without a screen cannot tap): the same HTML as the tap would leave it
python3 - "$work/html" <<'PY'
import html, json, os, sys
d = sys.argv[1]
def read(n, name):
    p = os.path.join(d, "%02d-page-%s.html" % (n, name))
    return open(p).read() if os.path.exists(p) else ""
def write(n, name, text, was):
    if text != was:         # (only where the page has that state: an older page may not)
        open(os.path.join(d, "%02d-page-%s.html" % (n, name)), "w").write(text)
home, mach, sets = read(1, "home"), read(3, "machine"), read(4, "settings")
found = json.load(open(os.path.join(d, "08-page-find.json"))).get("found") or []
side = home.replace('<html lang="en">', '<html lang="en" class="adw-sideopen">', 1)
write(10, "sidebar", side, home)
rows = "".join('<a href="#"%s><span>%s</span><small>%s</small></a>' % (' class="first"' if not i else "", html.escape(h["title"]),
                                                                       html.escape(" · ".join(x for x in (h["kind"], h["where"]) if x)))
               for i, h in enumerate(found))
write(11, "find", side.replace('<aside class="side adw-side"', '<aside class="side adw-side finding"', 1).replace(
    '<div class="adw-found" role="listbox" aria-label="Found"></div>', '<div class="adw-found" role="listbox" aria-label="Found">%s</div>' % rows, 1).replace(
    'placeholder="Find…  (Ctrl+K)"', 'placeholder="Find…  (Ctrl+K)" value="back"', 1), home)
write(12, "settings-section", sets.replace('class="adw-settings"', 'class="adw-settings adw-in"', 1), sets)
write(13, "machine-menu", mach.replace('<details class="pm flat" data-menu="machine">', '<details open class="pm flat" data-menu="machine">', 1), mach)
ask = ('<script>addEventListener("load",function(){if(window.adwAsk)adwAsk(["Reboot quince?","It is gone for a minute or two.",'
       '"Reboot",true],function(){})})</script></body>')
write(14, "alert", mach.replace("</body>", ask, 1), mach)
PY
rm -f "$work/html/"*.json
mv "$work/html/"*-page-*.html "$work/page/"
# what reaches past the width, what scrolls sideways, what is too small to tap: written into the page by a script at
# its end, read back from the DOM Chromium leaves
python3 - "$work/page" <<'PY'
import glob, sys
CHECK = r"""<script>addEventListener('load',function(){var W=document.documentElement.clientWidth,out=[],small=[];
function name(e){var s=e.tagName.toLowerCase();if(e.id)s+='#'+e.id;if(e.classList.length)s+='.'+[].slice.call(e.classList).join('.');
var t=(e.getAttribute('aria-label')||e.textContent||'').trim().replace(/\s+/g,' ').slice(0,40);return s+(t?' "'+t+'"':'')}
function clipped(e){for(var p=e.parentElement;p&&p!=document.body;p=p.parentElement){var c=getComputedStyle(p);
if(c.overflowX!='visible'&&p.getBoundingClientRect().right<=W+1)return true;if(c.position=='fixed')return false}return false}
function shown(e){var r=e.getBoundingClientRect();if(!r.width||!r.height)return false;for(var p=e;p;p=p.parentElement){var c=getComputedStyle(p);
if(c.visibility=='hidden'||c.display=='none'||c.opacity=='0')return false;
if(p.parentElement&&p.parentElement.tagName=='DETAILS'&&!p.parentElement.open&&p.tagName!='SUMMARY')return false}return true}
function hit(e){var r=e.getBoundingClientRect(),w=r.width,h=r.height,b=getComputedStyle(e,'::before');
if(b.content&&b.content!='none'&&b.position=='absolute'){w-=parseFloat(b.left)+parseFloat(b.right);h-=parseFloat(b.top)+parseFloat(b.bottom)}
for(var p=e.parentElement;p&&p!=document.body;p=p.parentElement){if(p.matches('label,[data-go],a.row')){var q=p.getBoundingClientRect();
if(q.width>=43.5&&q.height>=43.5)return [q.width,q.height]}}return [w,h]}
if(document.documentElement.scrollWidth>W+1)out.push('the page is '+document.documentElement.scrollWidth+' px wide');
document.querySelectorAll('body *').forEach(function(e){if(!shown(e))return;var r=e.getBoundingClientRect(),c=getComputedStyle(e);
if((c.overflowX=='auto'||c.overflowX=='scroll')&&e.scrollWidth>e.clientWidth+1)out.push('scrolls sideways: '+name(e));
if(r.right>W+1&&r.left<W&&!clipped(e))out.push('reaches '+Math.round(r.right)+' px: '+name(e));
if(e.matches('a,button,summary,select,input:not([type=hidden]),label.adw-row')&&!e.closest('p,li,dd,.caption,small,.adw-desc,.subtitle,pre')){
var z=hit(e);if(z[0]<43.5||z[1]<43.5)small.push(Math.round(z[0])+'x'+Math.round(z[1])+' '+name(e))}});
if(parent===window)return;var acts=[],h=document.documentElement;
function say(ok,yes,no){acts.push(ok?'ok '+yes:'BAD '+no)}
/* what a tap does (only in the check's frame, not in the picture): the sidebar opens and closes, a section of Settings
   opens and its back button returns, Save comes up once something changed, a menu is a sheet as wide as the screen */
var b=document.querySelector('.adw-sidebtn');if(b&&!h.classList.contains('adw-sideopen')){b.click();say(h.classList.contains('adw-sideopen')&&getComputedStyle(document.getElementById('adw-side')).visibility=='visible',
'the sidebar opens','the sidebar does not open');document.querySelector('.adw-scrim').click();say(!h.classList.contains('adw-sideopen'),'the shade closes it','the sidebar stays open')}
var f=document.querySelector('form.adw-settings:not(.adw-in)');if(f){var a=f.querySelectorAll('.adw-snav a[data-sec]')[1];a.click();
var pg=f.querySelector('.adw-spage[data-sec="'+a.dataset.sec+'"]');say(f.classList.contains('adw-in')&&!pg.hidden&&pg.getBoundingClientRect().height>0,
'a section opens: '+a.textContent,'a section does not open');f.querySelector('[data-sback]').click()}   /* (back is the browser's: a moment later) */
var sb=document.querySelector('form>.adw-sbar');if(sb){var g=sb.parentElement,x=g.querySelector('input:not([type=hidden]),select');
say(getComputedStyle(sb).position!='sticky','Save stays in its place before a change','Save covers the page before a change');
if(x){x.dispatchEvent(new Event('change',{bubbles:true}));say(g.classList.contains('adw-dirty')&&getComputedStyle(sb).position=='sticky',
'Save comes up once something changed','Save does not come up after a change')}}
var m=document.querySelector('header.hb details.pm');if(m)m.open=true;
setTimeout(function(){if(f)say(!f.classList.contains('adw-in')&&f.querySelector('.adw-snav').getBoundingClientRect().height>0,'back returns to the sections','back does not return');
if(m){var pp=m.querySelector('.pop').getBoundingClientRect();say(Math.round(pp.width)==W&&Math.round(pp.bottom)==innerHeight,
'the menu is a sheet at the foot','the menu is not a sheet: '+Math.round(pp.left)+','+Math.round(pp.width)+','+Math.round(pp.bottom))}
parent.postMessage('W='+W+'\n'+out.join('\n')+'\n--small--\n'+small.join('\n')+'\n--acts--\n'+acts.join('\n'),'*')},300)})</script>"""
for f in glob.glob(sys.argv[1] + "/*.html"):
    text = open(f).read()
    open(f, "w").write(text.replace("</body>", CHECK + "</body>", 1) if "</body>" in text else text + CHECK)
PY
KIWI_SHOTS_DOM=1 KIWI_SHOTS_MIN=844 "$here/add-shots.sh" "$work/page" "$out/page-phone" 390x844 >/dev/null
status=0
python3 - "$out" "$out/page-phone" <<'PY' || status=$?
import glob, html, os, re, sys
out, phone = sys.argv[1], sys.argv[2]
bad, lines = 0, []
for f in sorted(glob.glob(phone + "/*.dom")):
    m = re.search(r'<pre id="kiwi-said">W=390\n(.*?)</pre>', open(f).read(), re.S)
    os.remove(f)
    name = os.path.basename(f)[:-4]
    if not m:
        lines.append("%s: no answer from the check at 390 px" % name)
        bad += 1
        continue
    wide, _, small = html.unescape(m.group(1)).partition("\n--small--\n")
    small, _, acts = small.partition("\n--acts--\n")
    wide = [x for x in wide.split("\n") if x]
    small = [x for x in small.split("\n") if x]
    acts = [x for x in acts.split("\n") if x]
    bad += len(wide) + sum(1 for x in acts if x.startswith("BAD"))
    lines.append("%s: %s; %d under 44 px%s" % (name, "%d too wide" % len(wide) if wide else "fits", len(small),
                                               "".join("; " + x for x in acts)))
    lines += ["    " + x for x in wide] + ["    small " + x for x in small]
open(os.path.join(out, "overflow.txt"), "w").write("\n".join(lines) + "\n")
print("\n".join(x for x in lines if not x.startswith("    small")))
sys.exit(1 if bad else 0)
PY
python3 - "$out" "${before:-}" <<'PY'
import os, sys
from PIL import Image, ImageDraw, ImageFont
out, before = sys.argv[1], sys.argv[2]
try:
    font = ImageFont.truetype("DejaVuSans.ttf", 14)
except OSError:
    font = ImageFont.load_default()
PAIRS = (("01-home", "01-page-home"), ("02-machines", "02-page-machines"), ("03-machine", "03-page-machine"),
         ("04-settings", "04-page-settings"), ("05-devices", "05-page-devices"), ("06-controllers", "06-page-controllers"),
         ("07-access", "07-page-access"), ("00-sidebar", "10-page-sidebar"), ("00-sidebar", "11-page-find"),
         ("04-settings", "12-page-settings-section"), ("03-machine", "13-page-machine-menu"), ("03-machine", "14-page-alert"),
         (None, "09-page-add-phone"))
for a, b in PAIRS:
    cols = []
    pa = os.path.join(out, "app-narrow", a + ".png") if a else ""
    if pa and os.path.exists(pa):
        cols.append(("Kiwi Server (480 px, its narrowest)", Image.open(pa).convert("RGB")))
    pb = os.path.join(out, "page-phone", b + ".png")
    if not os.path.exists(pb):
        continue
    cols.append(("control page (390 px)" + (", now" if before else ""), Image.open(pb).convert("RGB")))
    pc = os.path.join(before, "page-phone", b + ".png") if before else ""
    if pc and os.path.exists(pc):
        cols.append(("control page, before", Image.open(pc).convert("RGB")))
    h = max(im.size[1] for _t, im in cols)
    sheet = Image.new("RGB", (sum(im.size[0] for _t, im in cols) + 24 * (len(cols) - 1), h + 30), "white")
    x, draw = 0, ImageDraw.Draw(sheet)
    for title, im in cols:
        sheet.paste(im, (x, 30))
        draw.text((x + 6, 8), title, fill="black", font=font)
        x += im.size[0] + 24
    sheet.save(os.path.join(out, "side", b.replace("-page", "") + ".png"))
    print("wrote side/%s.png" % b.replace("-page", ""))
PY
exit $status
