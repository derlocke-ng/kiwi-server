#!/usr/bin/env python3
"""Sections of the control page's Settings with the made-up network, each saved as an HTML file that shows
only those sections, opened, for pictures taken without a network (tests/drills/add-shots.sh). A node
(quince) and the control node (papaya) get NBDE settings first, as madeup.nbde() describes them.

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/settings-section-files.py /out
    tests/drills/add-shots.sh OUT OUT

OUT gets 01-quince-nbde.html … 06-every-machine-every-section.html (no sections named: the machine's own, without its apps, opened). A section is found by its title, so
the same run works for an older checkout whose titles were others (SECTIONS lists both). Nothing real is asked
or changed: `list` and `status` come from madeup.py, `roles` and `targets` from this checkout.
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path[:0] = [os.path.join(ROOT, "lib"), os.path.join(HERE, ".."), HERE]
os.environ["KIWI_SERVER_HOME"] = ROOT        # the image's own kiwi-server is an older release
import test_kiwiserver as t                                  # noqa: E402
import madeup                                                # noqa: E402

STAND_IN = r'''import json, os, sys
sys.path[:0] = [%(lib)r, %(here)r]
os.environ["KIWI_SERVER_HOME"] = %(root)r
what = sys.argv[1] if len(sys.argv) > 1 else ""
if what in ("roles", "targets"):             # the settings every role and module has: this checkout's
    from kiwiserver import cli
    sys.exit(cli.main(sys.argv[1:]))
import madeup
if what == "access" and "--porcelain" in sys.argv:
    print(json.dumps(madeup.access(json.loads(%(listed)r))))
else:
    print(%(listed)r if what == "list" else %(status)r if what == "status" else "ran " + " ".join(sys.argv[1:]))
'''

# the machines' NBDE settings, as madeup.nbde() shows them on the NBDE page
HOSTS = {
    "quince": {"role": "node", "target": "ucore", "modules": ["vpn-client", "reverse-proxy", "vault", "gateway", "backup"]},
    "papaya": {"role": "node", "target": "ucore", "modules": ["vpn-client", "reverse-proxy", "cloud", "control", "accounts", "backup"]},
}
for _name, _unlock in madeup.nbde_settings().items():
    HOSTS[_name]["unlock"] = _unlock
# the sections to show, by their titles now and before 8 Dec 2026's word list
SECTIONS = {"nbde": ["NBDE", "Disk unlock"], "gone": ["Machine gone", "Runbook"], "machine": ["Machine"], "lan": ["Network", "LAN"]}
PAGES = (("quince-nbde", "/hosts/quince/settings", ["nbde"]), ("papaya-nbde", "/hosts/papaya/settings", ["nbde"]),
         ("quince-machine-lan", "/hosts/quince/settings", ["machine", "lan"]), ("every-machine-gone", "/settings", ["gone"]),
         ("quince-every-section", "/hosts/quince/settings", []), ("every-machine-every-section", "/settings", []))
# of these pages only these fields (by name): the ones the word list changed
FIELDS = {"quince-machine-lan": ["hostname", "motd", "network.wol", "network.mac"], "every-machine-gone": ["recovery.unlock"]}
KEEP = r'''<script>(function(){var want=%s, only=%s;
document.querySelectorAll('form [id^="s-"]').forEach(function(e){var h=e.querySelector("h2,summary");
var t=h?h.textContent.trim():"";if(want.length?want.indexOf(t)<0:e.id.indexOf("s-base-")!=0){e.remove();return}
if(e.tagName=="DETAILS")e.open=true;e.querySelectorAll("details").forEach(function(d){d.open=true});
if(only.length)e.querySelectorAll("div.q").forEach(function(q){var l=q.querySelector("label[for]");
if(!l||only.indexOf(l.getAttribute("for").slice(2))<0)q.remove()})});
document.querySelectorAll("main > p.muted, main > p.small").forEach(function(p){p.remove()})})()</script>'''


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    case = t.TestWeb("test_the_page_changes_its_password_and_replaces_the_keys")
    case.setUp()
    listed, status = madeup.answers()
    stand_in = os.path.join(case.tmp, "stand-in.py")
    with open(stand_in, "w") as fh:
        fh.write(STAND_IN % {"lib": os.path.join(ROOT, "lib"), "here": HERE, "root": ROOT,
                             "listed": json.dumps(listed), "status": json.dumps(status)})
    case.c.kiwi = [sys.executable, stand_in]
    case.ask("/login", {"password": case.PW})
    case.c.refresh_status()
    with open(case.c.health_file, "w") as fh:
        json.dump(madeup.health(time.time()), fh)
    from kiwiserver import fleettext, util
    path = os.path.realpath(case.c.fleet_path)
    text = util.read_text(path)
    for name, block in HOSTS.items():
        text = fleettext.put(text, ["hosts", name], block)
    util.write_text(path, text, 0o600)
    for n, (name, page, keys) in enumerate(PAGES, 1):
        code, body = case.ask(page)
        want = [title for k in keys for title in SECTIONS[k]]
        body = body.replace("</body>", (KEEP % (json.dumps(want), json.dumps(FIELDS.get(name, [])))) + "</body>", 1)
        with open(os.path.join(out, "%02d-%s.html" % (n, name)), "w") as fh:
            fh.write(body)
        print("wrote %02d-%s.html (%d)" % (n, name, code), flush=True)
    case.doCleanups()
    case.tearDown()


if __name__ == "__main__":
    main()
