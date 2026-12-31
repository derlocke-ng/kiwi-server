#!/usr/bin/env python3
"""Add a phone or computer on the control page, step by step, with the made-up network (madeup.py): each
page as the control node answers it, saved as an HTML file in the order a person sees them. The pictures
are taken from these files by a browser without a network (tests/drills/add-shots.sh).

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/add-pages.py /out

Nothing real is asked or changed: the stand-in for kiwi-server answers `list`, `status` and `access`
from madeup.py, and `enroll` writes a made-up config (its keys are words) into the throwaway fleet.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "lib"), os.path.join(HERE, ".."), HERE]
import test_kiwiserver as t                                  # noqa: E402
import madeup                                                # noqa: E402

STAND_IN = r'''import json, os, sys
sys.path.insert(0, %(here)r)
import madeup
what = sys.argv[1] if len(sys.argv) > 1 else ""
if what == "access" and "--porcelain" in sys.argv:
    print(json.dumps(madeup.access(json.loads(%(listed)r))))
elif what == "enroll":              # a made-up config, written where the master's would be; --remove takes it away
    d = os.path.join(os.path.dirname(sys.argv[2]), "secrets", "devices")
    os.makedirs(d, exist_ok=True)
    f = os.path.join(d, sys.argv[3] + ".conf")
    if "--remove" in sys.argv:
        os.remove(f)
    else:
        split = "--split" in sys.argv
        group = sys.argv[sys.argv.index("--group") + 1] if "--group" in sys.argv else "family"
        net = dict(madeup.GROUPS).get(group, "10.9.3.0/24").rsplit(".", 1)[0]       # an address in its group's range
        open(f, "w").write("[Interface]\nPrivateKey = made-up\nAddress = %%s.%%d/32\nDNS = 10.9.0.1\n\n[Peer]\n"
                           "PublicKey = made-up\nAllowedIPs = %%s\nEndpoint = sorbet.example:51820\n"
                           %% (net, 20 + len(os.listdir(d)), "10.9.0.0/16" if split else "0.0.0.0/0, ::/0"))
else:
    print(%(listed)r if what == "list" else %(status)r if what == "status" else "ran " + " ".join(sys.argv[1:]))
'''


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "/out"
    os.makedirs(out, exist_ok=True)
    case = t.TestWeb("test_the_page_changes_its_password_and_replaces_the_keys")
    case.setUp()
    listed, status = madeup.answers()
    stand_in = os.path.join(case.tmp, "stand-in.py")
    with open(stand_in, "w") as fh:
        fh.write(STAND_IN % {"here": HERE, "listed": json.dumps(listed), "status": json.dumps(status)})
    case.c.kiwi = [sys.executable, stand_in]
    case.ask("/login", {"password": case.PW})
    case.c.refresh_status()
    os.makedirs(os.path.join(case.f.dir, "secrets", "devices"), exist_ok=True)
    for d, text in madeup.devices():
        with open(os.path.join(case.f.dir, "secrets", "devices", d + ".conf"), "w") as fh:
            fh.write(text)
    from kiwiserver import clientagent, config, fleettext, util
    path = os.path.realpath(case.c.fleet_path)
    # three people's computers that report, as on the page preview
    machine = sorted(config.Fleet.load(case.c.fleet_path).hosts)[-1]
    block, said, box = madeup.page_clients(machine)
    util.write_text(path, fleettext.put(util.read_text(path), ["clients"], block), 0o600)
    for c, text in said.items():
        clientagent.keep(case.c.reports_dir, c, text.encode())
    util.write_text(os.path.join(case.c.reports_dir, machine + ".txt"), "now=1\nbox=%s\n" % box, 0o600)

    def add_computer(name, vpn=False, group="", full=False, user="admin", managed=False):
        """A desktop into the fleet's file, as `client add` writes it; its join code made up."""
        import yaml
        text = util.read_text(path)
        clients = dict((yaml.safe_load(text) or {}).get("clients") or {})
        clients[name] = dict({"kind": "managed"} if managed else {}, vpn=bool(vpn))
        util.write_text(path, fleettext.put(text, ["clients"], clients), 0o600)
        return "", "", "control.papaya.example/7K2QX-M0PD9-RTA4H-PCW3N-B5E8G"
    case.c.add_computer = add_computer

    def ask(where, form=None):
        """As the page is asked through the proxy at its own name: the links it makes carry that name."""
        import urllib.error
        import urllib.parse
        import urllib.request
        headers = {"Cookie": case.cookie, "Host": "control.papaya.example", "X-Forwarded-Proto": "https"}
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        if form is not None:
            headers["Origin"] = "null"

        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        try:
            with urllib.request.build_opener(Stay).open(urllib.request.Request(case.url + where, data=data, headers=headers)) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers.get("location") or e.read().decode()
    case.ask = ask
    tok = re.search(r'name="csrf" value="([0-9a-f]{64})"', case.ask("/")[1]).group(1)
    n = [0]

    def keep(name, body, fix=None):
        n[0] += 1
        if fix:
            body = fix(body)
        with open(os.path.join(out, "%02d-page-%s.html" % (n[0], name)), "w") as fh:
            fh.write(body)
        print("wrote %02d-page-%s.html" % (n[0], name), flush=True)

    def pick_admins(body):     # what the page's script does when Controller is switched on: a group with the admin services
        body = body.replace(' selected>', '>').replace('<option value="admins" data-admin="1"', '<option value="admins" data-admin="1" selected')
        return body.replace('name="manage" value="yes">', 'name="manage" value="yes" checked>', 1)

    keep("home", case.ask("/")[1])
    keep("devices", case.ask("/devices")[1])
    keep("add", case.ask("/add")[1])
    keep("phone", case.ask("/add?kind=phone")[1])
    keep("phone-admins", case.ask("/add?kind=phone")[1], pick_admins)
    # the first phone code: the group of the one-time places is made and applied first (here: said, nothing applied)
    from kiwiserver import util as kutil
    case.c.join_group = lambda user="admin": (_ for _ in ()).throw(kutil.NamedError(
        "join-group-pending", "the first phone code needs the group kiwi-join on papaya, sorbet: they take it now "
                              "(Activity, job 4f2a). Make the code again when that is done, in a few minutes"))
    keep("phone-code-first", case.ask("/add/phone", {"name": "annas-pixel", "group": "admins", "manage": "yes", "csrf": tok})[1])
    case.c.join_group = lambda user="admin": None
    keep("phone-code", case.ask("/add/phone", {"name": "annas-pixel", "group": "admins", "manage": "yes", "csrf": tok})[1])
    keep("phone-family", case.ask("/add/phone", {"name": "kids-phone", "group": "family", "traffic": "everything", "csrf": tok})[1])
    keep("pc", case.ask("/add?kind=pc")[1])
    keep("pc-desktop", case.ask("/add?kind=pc&way=desktop")[1])
    keep("pc-desktop-made", case.ask("/devices/computer-add", {"name": "annas-pc", "group": "admins", "vpn": "yes",
                                                              "traffic": "everything", "manage": "yes", "back": "add",
                                                              "csrf": tok})[1])
    keep("pc-managed", case.ask("/add?kind=pc&way=managed")[1])
    keep("pc-vpn", case.ask("/add?kind=pc&way=vpn")[1])
    keep("pc-vpn-made", case.ask("/add/vpn", {"name": "work-laptop", "group": "admins", "traffic": "network",
                                                   "manage": "yes", "csrf": tok})[1])
    keep("devices-after", case.ask("/devices")[1])
    keep("controllers", case.ask("/controllers")[1])
    case.doCleanups()
    case.tearDown()


if __name__ == "__main__":
    main()
