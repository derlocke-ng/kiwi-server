#!/usr/bin/env python3
"""The control page with a made-up network, to look at and click on this computer.

A throwaway fleet in a temporary folder, the page on 127.0.0.1 and machines that exist only
as the answers of a stand-in for `kiwi-server list` and `status` (madeup.py): four that are
fine, two that want a look, one that does not answer, one that is asleep. Nothing real is asked
or changed.

    podman run --rm --network host -v "$PWD":/src:ro,z -w /src --entrypoint python3 -e PYTHONPATH=/src/lib \
        ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/page-preview.py [port]

The control image has what the page needs (FastAPI, uvicorn, age). Then open
http://127.0.0.1:8741: the password is printed. `-e KIWI_PREVIEW_TWO=1` (or `=failover`) gives
the network a second master in use (madeup.py); `-e KIWI_JOIN_APPROVAL=1 -e KIWI_PREVIEW_JOIN=2` two devices that ask
to manage the network with one code; `-e KIWI_PREVIEW_ROTATE=1` a rotation of the CA and of a
master's WireGuard key under way (Controllers, Lost controller).
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "lib"), os.path.join(HERE, ".."), HERE]
import test_kiwiserver as t                                  # noqa: E402
import madeup                                                # noqa: E402


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8741
    t.WebBase.PORT = port                                    # the page on this port, not on any free one
    case = t.TestWeb("test_the_page_changes_its_password_and_replaces_the_keys")
    case.setUp()
    listed, status = madeup.answers()
    stand_in = os.path.join(case.tmp, "stand-in.py")
    with open(stand_in, "w") as fh:
        fh.write("import json, sys\nsys.path.insert(0, %r)\nimport madeup\nwhat = sys.argv[1] if len(sys.argv) > 1 else ''\n"
                 "if what == 'move' and '--porcelain' in sys.argv:      # the plan the Move page shows\n"
                 "    print(json.dumps(madeup.move_plan(*sys.argv[3:6])))\n"
                 "elif what == 'access' and '--porcelain' in sys.argv:  # the groups and the sites, for Access rules\n"
                 "    print(json.dumps(madeup.access(json.loads(%r))))\n"
                 "elif what == 'disks':                                 # Disks it has: a system disk and one not mounted\n"
                 "    print(json.dumps({'host': sys.argv[3], 'mounts': [], 'disks': ["
                 "{'NAME': 'nvme0n1', 'SIZE': '512G', 'TYPE': 'disk', 'FSTYPE': '', 'LABEL': '', 'MOUNTPOINT': ''}, "
                 "{'NAME': 'nvme0n1p3', 'SIZE': '510G', 'TYPE': 'part', 'FSTYPE': 'crypto_LUKS', 'LABEL': 'root', 'MOUNTPOINT': ''}, "
                 "{'NAME': 'sda1', 'SIZE': '3.6T', 'TYPE': 'part', 'FSTYPE': 'xfs', 'LABEL': 'data', 'MOUNTPOINT': '', "
                 "'mounts': 'LABEL=data /mnt/data'}]}))\n"
                 "else:\n"
                 "    print(%r if what == 'list' else %r if what == 'status' else 'ran ' + ' '.join(sys.argv[1:]))\n"
                 % (HERE, json.dumps(listed), json.dumps(listed), json.dumps(status)))
    case.c.kiwi = [sys.executable, stand_in]
    # two hidden services, made up: the Services page shows their addresses
    case.c.onion = lambda: {"%s.%s" % (x["service"], x["host"]): x for x in madeup.hidden()["services"]}
    case.c.accounts = madeup.accounts                         # a made-up sign-up: people, requests, codes
    case.c.compliance_checks = madeup.compliance              # Compliance: the made-up network's measures
    case.c.has_jabber_join = lambda: True
    case.ask("/login", {"password": case.PW})               # the store opens: the devices go into it, not beside it
    case.c.refresh_status()
    with open(case.c.health_file, "w") as fh:                # for /status, and for Home's services that do not answer
        json.dump(madeup.health(time.time()), fh)
    os.makedirs(os.path.join(case.f.dir, "secrets", "devices"), exist_ok=True)
    for d, text in madeup.devices():
        with open(os.path.join(case.f.dir, "secrets", "devices", d + ".conf"), "w") as fh:
            fh.write(text)
    # three people's computers that report: one runs on a machine's hardware, one is away
    from kiwiserver import clientagent, config, fleettext, util
    machine = sorted(config.Fleet.load(case.c.fleet_path).hosts)[-1]     # a machine of the page's own fleet
    block, said, box = madeup.page_clients(machine)
    path = os.path.realpath(case.c.fleet_path)
    util.write_text(path, fleettext.put(util.read_text(path), ["clients"], block), 0o600)
    for n, text in said.items():
        clientagent.keep(case.c.reports_dir, n, text.encode())
    away = os.path.join(case.c.reports_dir, "clients", "laptop.txt")
    os.utime(away, (time.time() - 3 * 86400,) * 2)
    util.write_text(os.path.join(case.c.reports_dir, machine + ".txt"), "now=1\nbox=%s\n" % box, 0o600)
    if os.environ.get("KIWI_PREVIEW_ROTATE"):
        # Controllers, Lost controller (docs/design/rotate-ca-vpn.md): a rotation of the CA under way, one master's new
        # WireGuard key announced, the other's never rotated. Files only: what the page reads, nothing that signs
        sec = os.path.join(case.f.dir, "secrets")
        for rel, text in (("ca/kiwiCA.pem", "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n"), ("ca/kiwiCA.cross.pem", "x"),
                          ("wg-easy/sorbet.json", "{}"), ("wg-easy/crumble.json", "{}")):
            util.write_text(os.path.join(sec, rel), text, 0o600)
        old = next((t.split("PublicKey = ")[1].split()[0] for _d, t in madeup.devices() if "PublicKey = " in t), "O" * 43 + "=")
        util.write_text(os.path.join(sec, "rotation.json"), json.dumps({
            "ca": {"begun": time.strftime("%Y-%m-%dT%H:%M:%S"), "kind": "ecdsa-p384"},
            "wireguard": {"sorbet": {"address": "10.10.0.1", "old": old, "new": "N" * 43 + "=",
                                     "begun": time.strftime("%Y-%m-%dT%H:%M:%S"), "switched": None}}}), 0o600)
    if os.environ.get("KIWI_PREVIEW_JOIN"):     # devices that ask to manage the network (docs/design/controllers.md): 1, or 2 with one code
        import threading
        from kiwiserver import addone, store as storemod
        many = int(os.environ["KIWI_PREVIEW_JOIN"])

        def ask(code, waits=0.0):               # `many` phones with one code, one after the other
            for n in range(many):
                time.sleep(waits)
                case.c.join(code, "", storemod.keygen(case.c.store.pq())[1], "10.9.1.%d" % (5 + 27 * n), "kiwi-app")

        def add_one(kind, name, group, manage, traffic, user, url, **kw):
            """Add device, Smartphone, Controller: its QR code without a VPN (no masters here), scanned after a few seconds."""
            code = case.c.new_invite(url, user, {"as": name}).split("#join=", 1)[1]
            threading.Thread(target=ask, args=(code, 6), daemon=True).start()
            return {"name": name, "kind": "phone", "link": addone.phone_link(url, code, name, group), "vpn": False}
        case.c.add_one = add_one
        ask(case.c.new_invite("http://127.0.0.1", "admin", {"as": "pixel"}).split("#join=", 1)[1])
    print("http://127.0.0.1:%d   password: %s   (Ctrl+C ends it)" % (port, case.PW), flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        case.doCleanups()
        case.tearDown()


if __name__ == "__main__":
    main()
