#!/usr/bin/env python3
"""The control page's main pages with the made-up network (madeup.py), each saved as an HTML file in
the order of its menu, for pictures of a change in words or looks before it is merged. The pictures are
taken from these files by a browser without a network (tests/drills/add-shots.sh).

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/page-tour.py /out
    tests/drills/add-shots.sh OUT PICTURES

Nothing real is asked or changed: the stand-in for kiwi-server answers `list`, `status`, `access`, `move`
and `unlock` from madeup.py, and hands `roles` and `targets` (the module catalogue, read from this
checkout) to the real CLI, inside the container's empty network.
"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "lib"), os.path.join(HERE, ".."), HERE]
import test_kiwiserver as t                                  # noqa: E402
import madeup                                                # noqa: E402

BIN = os.path.join(HERE, "..", "..", "bin", "kiwi-server")

STAND_IN = r'''import json, os, sys
sys.path.insert(0, %(here)r)
import madeup
what = sys.argv[1] if len(sys.argv) > 1 else ""
if what in ("roles", "targets", "recovery"):          # the module catalogue, the recovery report: this checkout's own
    os.execv("/bin/bash", ["bash", %(bin)r] + sys.argv[1:])
elif what == "move" and "--porcelain" in sys.argv:
    print(json.dumps(madeup.move_plan(*sys.argv[3:6])))
elif what == "access" and "--porcelain" in sys.argv:
    print(json.dumps(madeup.access(json.loads(%(listed)r))))
elif what == "unlock" and "--porcelain" in sys.argv:
    print(json.dumps({"machines": madeup.nbde()}))
else:
    print(%(listed)r if what == "list" else %(status)r if what == "status" else "ran " + " ".join(sys.argv[1:]))
'''

PAGES = (("home", "/"), ("machines", "/machines"), ("machine", "/hosts/quince"), ("machine-pending", "/hosts/papaya"),
         ("machine-down", "/hosts/medlar"), ("desktop", "/desktops/laptop"),
         ("services", "/services"), ("devices", "/devices"), ("add", "/add"), ("add-pc", "/add?kind=pc"),
         ("add-machine", "/machines/add"), ("add-machine-node", "/machines/add?kind=home&way=media"),
         ("access", "/access"), ("controllers", "/controllers"), ("nbde", "/unlock"), ("backups", "/backups"),
         ("recovery", "/recovery"), ("settings", "/settings"), ("audit-log", "/activity"), ("help", "/help"))


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "/out"
    os.makedirs(out, exist_ok=True)
    case = t.TestWeb("test_the_page_changes_its_password_and_replaces_the_keys")
    case.setUp()
    listed, status = madeup.answers()
    # one change not applied yet: Home and its page say so (not in Disk unlock's pictures: Kiwi Server's stand-in has none)
    listed["changed"] = [] if os.environ.get("KIWI_SHOTS_NBDE") else ["papaya"]
    stand_in = os.path.join(case.tmp, "stand-in.py")
    with open(stand_in, "w") as fh:
        fh.write(STAND_IN % {"here": HERE, "bin": BIN, "listed": json.dumps(listed), "status": json.dumps(status)})
    case.c.kiwi = [sys.executable, stand_in]
    case.c.onion = lambda: {"%s.%s" % (x["service"], x["host"]): x for x in madeup.hidden()["services"]}
    case.c.accounts = madeup.accounts
    case.c.has_jabber_join = lambda: True
    case.c.has_public_accounts = lambda: "accounts-public" in listed["accounts_at"]
    case.ask("/login", {"password": case.PW})
    case.c.refresh_status()
    with open(case.c.health_file, "w") as fh:
        json.dump(madeup.health(time.time()), fh)
    os.makedirs(os.path.join(case.f.dir, "secrets", "devices"), exist_ok=True)
    for d, text in madeup.devices():
        with open(os.path.join(case.f.dir, "secrets", "devices", d + ".conf"), "w") as fh:
            fh.write(text)
    from kiwiserver import clientagent, config, fleettext, util
    machine = sorted(config.Fleet.load(case.c.fleet_path).hosts)[-1]
    block, said, box = madeup.page_clients(machine)
    path = os.path.realpath(case.c.fleet_path)
    util.write_text(path, fleettext.put(util.read_text(path), ["clients"], block), 0o600)
    for n, text in said.items():
        clientagent.keep(case.c.reports_dir, n, text.encode())
    util.write_text(os.path.join(case.c.reports_dir, machine + ".txt"), "now=1\nbox=%s\n" % box, 0o600)

    def ask(where):
        """As the page is asked through the proxy at its own name: the links it makes carry that name. "POST FORM
        ADDRESS FIELDS": the form at FORM sent to ADDRESS with FIELDS (a=1&b=2) and its own token, as a click sends it."""
        import urllib.error
        import urllib.parse
        import urllib.request
        headers = {"Cookie": case.cookie, "Host": "control.papaya.example", "X-Forwarded-Proto": "https"}
        data = None
        if where.startswith("POST "):
            _post, page, where, fields = where.split(" ", 3)
            tok = re.search(r'name="csrf" value="([^"]+)"', ask(page)).group(1)
            data = urllib.parse.urlencode(dict(urllib.parse.parse_qsl(fields), csrf=tok)).encode()
            headers = dict(headers, **{"Content-Type": "application/x-www-form-urlencoded"})
        try:
            with urllib.request.urlopen(urllib.request.Request(case.url + where, data=data, headers=headers)) as r:
                return r.read().decode()
        except urllib.error.HTTPError as e:
            with e:
                return e.read().decode()
    for n, (name, where) in enumerate(PAGES, 1):
        body = re.sub(r"<script>setTimeout\(function\(\)\{location\.replace[^<]*</script>", "", ask(where))
        with open(os.path.join(out, "%02d-%s.html" % (n, name)), "w") as fh:
            fh.write(body)
        print("wrote %02d-%s.html" % (n, name), flush=True)
    case.doCleanups()
    case.tearDown()


if __name__ == "__main__":
    main()
