#!/usr/bin/env python3
"""The control page's Controllers, Lost controller, while the CA and a master's WireGuard key are being rotated
(docs/design/rotate-ca-vpn.md), saved as HTML files; the pictures are taken from them by a browser without a
network (tests/drills/add-shots.sh):

    01-page-rotation-overlap.html   the CA under way, nothing waits: it finishes by itself on a date, Finish now;
                                    sorbet's new WireGuard key announced, it switches in its maintenance window;
                                    crumble never rotated
    02-page-finish-waits.html       the same, but Finish waits for lychee (an old machine agent) and papaya (an app
                                    that restarts in its maintenance window)

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/rotate-pages.py /out

A throwaway network with a real CA rotation under way; the agents' reports are written as they would come. Nothing
real is asked or changed.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "lib"), os.path.join(HERE, ".."), HERE]
import test_kiwiserver as t                                  # noqa: E402


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "/out"
    os.makedirs(out, exist_ok=True)
    case = t.TestWeb("test_the_page_changes_its_password_and_replaces_the_keys")
    case.setUp()
    from kiwiserver import certs, pieces, rotate, util, wgeasy
    import yaml
    path = os.path.realpath(case.c.fleet_path)
    data = yaml.safe_load(util.read_text(path))
    data["defaults"]["domain"] = "home"
    data["defaults"]["timezone"] = "Europe/Vienna"
    data["defaults"]["updates"] = {"enabled": True, "days": ["Sun"], "time": "03:30", "length_minutes": 90}
    data["hosts"] = {n: {"role": "bare"} for n in ("sorbet", "crumble", "papaya", "lychee", "quince")}
    data["clients"] = {"annas-laptop": {}}
    util.write_text(path, yaml.safe_dump(data, sort_keys=False), 0o600)
    case.ask("/login", {"password": case.PW})
    d = case.c.fleet_dir
    ca = os.path.join(d, "secrets", "ca")
    say = util.say
    util.say = lambda *a, **k: None
    certs.ensure_ca(ca)
    for n in ("sorbet", "papaya", "lychee", "quince"):
        certs.ensure_host_cert(ca, "%s.home" % n)
    old_ca = rotate.pem_prints(certs.first_cert(util.read_text(os.path.join(ca, "kiwiCA.pem"))))[0]
    from kiwiserver import config
    rotate.ca(config.Fleet.load(path), key_type="ecdsa-p384", say=lambda *a: None)
    util.say = say
    new_ca = rotate.pem_prints(certs.first_cert(util.read_text(os.path.join(ca, "kiwiCA.pem"))))[0]
    # sorbet's new WireGuard key announced (the control node switches it in its window), crumble's never rotated
    old_key = wgeasy.public_key(rotate.new_private_key())
    new_key = wgeasy.public_key(rotate.new_private_key())
    for m in ("sorbet", "crumble"):
        util.write_text(os.path.join(d, "secrets", "wg-easy", m + ".json"), "{}", 0o600)
    st = json.loads(util.read_text(os.path.join(d, "secrets", "rotation.json")))
    st["wireguard"] = {"sorbet": {"address": "10.9.0.1", "old": old_key, "new": new_key, "begun": st["ca"]["begun"],
                                  "switched": None, "why": "", "switch": "window"}}
    util.write_text(os.path.join(d, "secrets", "rotation.json"), json.dumps(st), 0o600)
    util.write_text(os.path.join(d, "secrets", "devices", "annas-pixel.conf"),
                    "[Interface]\nPrivateKey = made-up\n\n[Peer]\nPublicKey = %s\n" % old_key, 0o600)
    reports = case.c.reports_dir
    os.makedirs(os.path.join(reports, "clients"), exist_ok=True)

    def report(name, *lines, desktop=False):
        util.write_text(os.path.join(reports, "clients" if desktop else "", name + ".txt"), "\n".join(lines) + "\n", 0o600)

    def everyone_has_it():
        both = "%s %s" % (new_ca, old_ca)
        report("sorbet", "kiwi-engine agent 3", "kiwi-engine ca " + both, "kiwi-engine wg", "kiwi-engine server " + old_key)
        report("crumble", "kiwi-engine agent 3", "kiwi-engine ca " + both, "kiwi-engine wg", "kiwi-engine server Z")
        for n in ("papaya", "lychee", "quince"):
            report(n, "kiwi-engine agent 3", "kiwi-engine ca " + both, "kiwi-engine wg " + old_key, "kiwi-engine next " + new_key)
        report("annas-laptop", "agent 20", "ca " + both, "wg " + old_key, "next " + new_key, desktop=True)
    everyone_has_it()
    case.c.rotation_tick()                      # since when nothing waits: the day counts from here

    def keep(n, name):
        body = case.ask("/controllers")[1]
        with open(os.path.join(out, "%02d-page-%s.html" % (n, name)), "w") as fh:
            fh.write(body)
        print("wrote %02d-page-%s.html" % (n, name), flush=True)
    keep(1, "rotation-overlap")
    # lychee still runs an old machine agent, papaya's Kanidm restarts in its maintenance window
    report("lychee", "kiwi-engine agent 1")
    report("papaya", "kiwi-engine agent 3", "kiwi-engine ca %s %s" % (new_ca, old_ca), "kiwi-engine wg " + old_key,
           "kiwi-engine next " + new_key, "kiwi-engine held kn-accounts kn-signup")
    pieces.keep(case.c.pieces_dir, "papaya", {"plain": b"p", "secret": b"s", "parts": {"kn-accounts": "accounts",
                                                                                      "kn-signup": "accounts"}}, "k" * 32, "x", 0)
    keep(2, "finish-waits")
    case.doCleanups()
    case.tearDown()


if __name__ == "__main__":
    main()
