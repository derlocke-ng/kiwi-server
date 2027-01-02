"""A person makes the spare control node the control node (takeover.py), with both machines as folders here: their ssh,
systemctl and systemd-run are stand-ins, the command line, the store and the scripts are the real ones. A restart after each
step leaves exactly one that can act (backlog 16, docs/design/control-twice.md)."""
import contextlib
import itertools
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_kiwiserver import ROOT, have, _have_web, serve_app, write  # noqa: E402
from test_control_name import Net  # noqa: E402

from kiwiserver import VERSION, charge, control as controlmod, controlsync, fleetstate, machineagent as agent, modules as modmod, shape, spare, store as storemod, takeover, ui, util, web  # noqa: E402

PASSWORD = "seven words for a test only"
# the command line, with the machines beside it: one that is "off" does not answer, the others run the script here, in
# their own folder in place of the paths of a real machine
SHIM = '''import os, sys
sys.path.insert(0, %(lib)r)
from kiwiserver import cli, remote
from kiwiserver.util import KiwiError
def reach(host, override=None):
    if os.path.exists(os.path.join(%(tmp)r, host.name, "off")):
        raise KiwiError("%%s does not answer" %% host.name)
    return "core@" + host.name
remote.reach = reach
sys.exit(cli.main(sys.argv[1:]))
'''
SSH = '''#!/bin/bash
host=${@: -2:1}; host=${host#core@}; here=%(tmp)s/$host
[ -e "$here/off" ] && exit 255
script=${@: -1}; script=${script//\\/dev\\/shm\\/kn-control/$here/ram}; script=${script//\\/var\\/lib\\/kiwi-server\\/control/$here/register}
script=${script//\\/etc\\/kiwi-server\\/stack.env/$here/stack.env}
[ -e "$here/drops" ] && { HERE=$here eval "$script" | head -c 200; exit 255; }        # (the connection breaks after 200 bytes)
HERE=$here eval "$script"
'''
SYSTEMCTL = '''#!/bin/bash
echo "systemctl $*" >> "$HERE/did"
case "$*" in *kn-control.service) grep -qs docker "$HERE/stack.env" && { echo "Unit kn-control.service not loaded." >&2; exit 5; } ;; esac
[ -e "$HERE/broken" ] && [ "$1" = "$(cat "$HERE/broken")" ] && exit 1
case "$1 $2" in
    "stop kn-control.service") rm -f "$HERE/runs" ;;
    "start kn-control.service"|"restart kn-control.service") : > "$HERE/runs" ;;
    "is-active --quiet") [ -e "$HERE/runs" ] ;;
    "stop kiwi-control-back.timer") rm -f "$HERE/back" ;;
esac
'''
DOCKER = '''#!/bin/bash
echo "docker $*" >> "$HERE/did"
grep -qs docker "$HERE/stack.env" || { echo "Cannot connect to the Docker daemon" >&2; exit 1; }
[ "${@: -1}" = kn-control ] || { echo "No such container" >&2; exit 1; }
case "$1" in
    inspect) if [ -e "$HERE/runs" ]; then echo true; else echo false; fi ;;
    stop) rm -f "$HERE/runs"; echo kn-control ;;
    start|restart) : > "$HERE/runs"; echo kn-control ;;
esac
'''
SYSTEMD_RUN = '''#!/bin/bash
echo "systemd-run $*" >> "$HERE/did"; : > "$HERE/back"
'''


def modules_with_spare(tmp):
    """The modules folder; with a control-spare made of the control app's files while the vendored modules have none."""
    if spare.MODULE in modmod.discover().modules:
        return None
    folder = os.path.join(tmp, "modules")
    shutil.copytree(os.path.join(ROOT, "modules"), folder)
    shutil.copytree(os.path.join(folder, "control"), os.path.join(folder, spare.MODULE))
    path = os.path.join(folder, spare.MODULE, "module.yaml")
    data = yaml.safe_load(util.read_text(path))
    data["module"]["name"] = spare.MODULE
    data["named_by"] = {"setting": "spare_hostname", "word": spare.MODULE}
    data.pop("pages", None)
    data["nginx"]["server_name"] = "{{ spare_hostname }}"
    for key in ("spare_hostname", "control_hostname"):
        data["settings"] = [s for s in data["settings"] if s["key"] != key] + [{"key": key, "label": key, "help": "x", "default": ""}]
    util.write_text(path, yaml.safe_dump(data, sort_keys=False))
    return folder


class Cut(BaseException):
    """The machine lost its power."""


@unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
class Two(Net):
    """papaya is the control node, quince its spare, gate a master."""

    def setUp(self):
        super().setUp()
        folder = modules_with_spare(self.tmp)
        ram = os.path.join(self.tmp, "store-ram")
        os.makedirs(ram)
        shim, bin_ = os.path.join(self.tmp, "shim.py"), os.path.join(self.tmp, "bin")
        write(shim, SHIM % {"lib": os.path.join(ROOT, "lib"), "tmp": self.tmp})
        for name, text in (("ssh", SSH % {"tmp": self.tmp}), ("systemctl", SYSTEMCTL), ("docker", DOCKER), ("systemd-run", SYSTEMD_RUN), ("sudo", '#!/bin/bash\nexec "$@"\n')):
            write(os.path.join(bin_, name), text)
            os.chmod(os.path.join(bin_, name), 0o755)
        env = {"PATH": bin_ + ":" + os.environ["PATH"], "KIWI_STORE_RAM": ram, "KIWI_CONTROL_HOST": "papaya"}
        if folder:
            env["KIWI_SERVER_MODULES"] = folder
        self.enterContext(mock.patch.dict(os.environ, env))
        self.kiwi = [sys.executable, shim]
        self.enterContext(mock.patch.object(controlmod.Control, "arm_auto", lambda self: None))
        f = self.net(papaya={"docker_dir": self.at("papaya", "docker"), "control": {"allow_from": "192.168.1.0/24"}},
                     quince={"role": "node", "network": {"dhcp": False, "address": "192.168.1.40/24"},
                             "node": self.node("10.8.0.40", "control-spare", docker_dir=self.at("quince", "docker"))},
                     groups={"phones": {"subnet": "10.8.6.0/24", "reach": ["control.papaya"]}})
        self.old, self.new = (self.at(n, "docker", "kn-control") for n in ("papaya", "quince"))
        for folder in (self.old, self.new, self.at("gate")):
            os.makedirs(folder)
        shutil.copy(f.path, os.path.join(self.old, "fleet.yaml"))
        shutil.copytree(os.path.join(self.tmp, "secrets"), os.path.join(self.old, "secrets"))
        write(os.path.join(self.old, "secrets", "accounts", "papaya-control-page.json"), "{}")
        write(self.at("papaya", "runs"), "")
        st = storemod.Store(self.old)
        st.init()
        c = self.control("papaya")
        c.set_password(PASSWORD)
        util.write_bytes(os.path.join(self.old, "fleet.yaml.age"), storemod.encrypt_bytes(st.recipients, util.read_bytes(f.path)), 0o600)
        c.store.lock()
        self.assertIsNotNone(c.login(PASSWORD))
        self.assertTrue(os.path.islink(c.fleet_path))       # (as on a control node: the open file lies in RAM)
        self.c = c
        self.starts = []

    def at(self, *parts):
        return os.path.join(self.tmp, *parts)

    def control(self, name):
        os.environ["KIWI_CONTROL_HOST"] = name
        return controlmod.Control(self.at(name, "docker", "kn-control", "fleet.yaml"), kiwi_cmd=self.kiwi, run_dir=self.at(name, "run"))

    def did(self, name):
        path = self.at(name, "did")
        return util.read_text(path).splitlines() if os.path.exists(path) else []

    def sent(self):
        os.environ["KIWI_CONTROL_HOST"] = "papaya"
        self.c.spare_tick()
        self.assertEqual(self.c._spare.get("why"), "", self.c._spare)
        self.assertEqual(spare.received(self.new)["wrong"], "")

    def close_old(self):
        """papaya's process is gone and its RAM with it."""
        self.c.store.lock()

    def taker(self):
        os.environ["KIWI_CONTROL_HOST"] = "quince"
        return takeover.Taker(os.path.join(self.new, "fleet.yaml"), "quince", kiwi=self.kiwi, again=lambda: self.starts.append(1))

    def take(self, password=PASSWORD, **more):
        t = self.taker()
        th = t.start(password, "10.8.6.2", **more)
        th.join(120)
        self.assertFalse(th.is_alive())
        return t

    def who(self):
        return {n: charge.read(d, spare=n == "quince") for n, d in (("papaya", self.old), ("quince", self.new))}

    def round(self, c, why=None, real=()):
        """What one round of the control node `c`'s loop did. `why`: what holds it ("": nothing), None: as its charge says.
        `real`: what is not a stand-in."""
        did = []

        class Stop:                         # (one round: its wait at the end sets it)
            over = False

            def is_set(self):
                return self.over

            def wait(self, _seconds):
                self.over = True
        names = [n for n in dir(c) if n.endswith("_tick")]
        names += [n for n in ("sweep_soon", "recover", "start", "riseup_due", "certificates_due", "backups_due", "offboarding",
                              "refresh_status", "tell", "coming_back") if hasattr(c, n)]
        with contextlib.ExitStack() as on:
            for n in [n for n in names if n not in real]:
                on.enter_context(mock.patch.object(c, n, lambda *a, _n=n, **k: did.append(_n) or mock.MagicMock()))
            if why is not None:
                on.enter_context(mock.patch.object(c.charge, "holds", lambda: why))
            on.enter_context(mock.patch.object(c, "has_ram_masters", lambda: False))
            c.loop(Stop())
        return did


class TestTakingOver(Two):
    def test_the_control_node_answers_and_hands_over(self):
        self.sent()
        # a change the spare has not got yet goes along
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, util.read_text(path) + "# the last change\n")
        self.c.save_fleet()
        self.close_old()
        write(os.path.join(self.old, "control", "open-due"), "{}")          # (what waits for the store's opening keys: here alone)
        t = self.take()
        self.assertEqual((t.error, self.starts), ("", [1]))
        self.assertEqual(util.read_text(os.path.join(self.new, "control", "open-due")), "{}")
        os.remove(os.path.join(self.new, "control", "open-due"))
        roles = self.who()
        self.assertEqual((roles["quince"]["role"], roles["quince"]["number"], roles["quince"]["before"]), (charge.ACTING, 1, "papaya"))
        self.assertTrue(roles["quince"]["free"])            # it said so itself: nobody waits
        self.assertEqual((roles["papaya"]["role"], charge.rank(roles["papaya"])), (charge.SPARE, (1, "quince")))
        did = self.did("papaya")
        self.assertLess(next(i for i, x in enumerate(did) if x.startswith("systemd-run")), did.index("systemctl stop kn-control.service"))
        # once stopped, it asks quince while it waits, at quince's own addresses (backlog 465)
        soon = next(i for i, x in enumerate(did) if x.startswith("systemd-run --quiet --collect --unit=kiwi-control-soon sh -c"))
        self.assertLess(did.index("systemctl stop kn-control.service"), soon)
        self.assertEqual(did[soon - 1 + len(takeover.SOON.splitlines())].rpartition("/kn-control/")[2], "control/ca.pem "
                         "control-spare.kiwi:443:192.168.1.40 control-spare.kiwi:443:10.8.0.40 control.kiwi:443:192.168.1.40 "
                         "control.kiwi:443:10.8.0.40")      # (its CA, then both names: on the way back the other name has it)
        self.assertTrue(os.path.exists(self.at("papaya", "runs")))      # it runs again, as the spare
        self.assertFalse(os.path.exists(self.at("papaya", "back")))     # and its way back is not needed any more
        self.assertFalse(os.path.exists(os.path.join(self.new, takeover.TAKING)))
        # the next process on quince: the store is open, the network's settings name it
        c = self.control("quince")
        c._adopt_open()
        self.assertFalse(c.locked())
        self.assertIn("# the last change", util.read_text(c.fleet_path))
        # (one from an earlier turn here is old: the account login's client may have a new secret since; review of 25 Dec 2026)
        write(os.path.join(self.new, "secrets", "accounts", "quince-control-page.json"), '{"secret": "from before"}')
        self.assertTrue(c.name_me())
        data = yaml.safe_load(util.read_text(c.fleet_path))["hosts"]
        self.assertIn("control", data["quince"]["node"]["modules"])
        self.assertNotIn("control-spare", data["quince"]["node"]["modules"])
        self.assertIn("control-spare", data["papaya"]["node"]["modules"])
        self.assertNotIn("control", data["papaya"]["node"]["modules"])
        self.assertEqual(data["quince"]["node"]["control"], {"allow_from": "192.168.1.0/24"})
        # one machine has the page, so its name stays the network's (names.plan: two of them would each get their machine's)
        from kiwiserver import config, names
        fleet = config.Fleet.load(c.fleet_path)
        ms = modmod.discover()
        self.assertEqual([n for n, h in sorted(data.items()) if "control" in ((h.get(h.get("role") or "") or {}).get("modules") or [])], ["quince"])
        names.assign(fleet, ms)
        self.assertEqual(agent.url(fleet, ms), "https://control.kiwi")
        self.assertEqual(spare.url(fleet, ms), "https://control-spare.kiwi")
        self.assertEqual(data["gate"]["master"]["vpn-server"]["groups"]["phones"]["reach"], ["control.quince"])
        self.assertEqual(util.read_text(os.path.join(self.new, "secrets", "accounts", "quince-control-page.json")), "{}")
        self.assertFalse(c.name_me())                       # once
        self.assertEqual(fleetstate.read(self.new)["control_number"], 1)
        self.assertEqual(c.spare_name(), "papaya")
        self.assertIn("quince is the control node now, papaya its spare", [e["what"] for e in c.audit_tail(10)])
        # and papaya gets the data from now on
        c.spare_tick()
        self.assertEqual((c._spare.get("did"), c._spare.get("why")), ("sent", ""))
        got = spare.received(self.old)
        self.assertEqual((got["control"], got["number"], got["wrong"]), ("quince", 1, ""))

    def test_a_replaced_one_knows_where_to_go_on_also_without_its_note(self):
        """The note of its spare is damaged, or this is a copy that was restored: the network file names the spare."""
        from kiwiserver import spareweb
        self.sent()
        both = ("https://control.kiwi", "https://control-spare.kiwi")
        write(os.path.join(self.old, charge.HOLDERS), "{")
        self.assertEqual((charge.pages(self.old), self.c.pages()), (("", ""), both))
        with mock.patch.object(self.c, "start_anew", lambda: None):
            self.c.stand_down({"role": charge.ACTING, "number": 1, "name": "quince"})
        self.assertTrue(self.c.locked())
        self.assertEqual(spareweb.pages(self.old), both)

    def test_where_its_page_answers_until_the_names_follow(self):
        """GET /api/charge's `url`: the spare's name until every master that answers leads the page's name here."""
        from kiwiserver import names
        self.sent()
        self.close_old()
        self.take()
        c = self.control("quince")
        c._adopt_open()
        page, own = "https://control.kiwi", "https://control-spare.kiwi"
        self.assertFalse(c.looks_first())                   # it took over a moment ago: nobody waits for a look
        self.assertTrue(c.name_me())
        info = dict(c.fleet_info(), masters=[{"name": "gate", "address": "10.8.0.1"}, {"name": "fig", "address": "10.9.0.1"}])
        info["hosts"] = [dict(h, places=[{"master": "gate", "address": "10.8.0.40"}, {"master": "fig", "address": "10.9.0.40"}])
                         if h["name"] == "quince" else h for h in info["hosts"]]
        said, asked = {}, []
        self.enterContext(mock.patch.object(names, "asked", lambda at, name, *a: asked.append((at, name)) or said.get(at)))
        with mock.patch.object(c, "fleet_info", lambda fresh=False: info):
            with mock.patch.dict(os.environ, {"KIWI_CONTROL_SPARE": ""}):
                self.assertEqual(c.page_url(), page)        # applied: its web server has the page's name only
            self.enterContext(mock.patch.dict(os.environ, {"KIWI_CONTROL_SPARE": "1"}))
            for said, leads in (({}, False), ({"10.8.0.1": ["10.8.0.30"]}, False), ({"10.8.0.1": []}, False),
                                ({"10.8.0.1": ["10.8.0.40"], "10.9.0.1": ["10.9.0.30"]}, False), ({"10.8.0.1": ["10.8.0.40"]}, True)):
                c._named = False
                c.names_tick()
                self.assertEqual(c.page_url(), page if leads else own, said)
            self.assertEqual(set(asked), {("10.8.0.1", "control.kiwi"), ("10.9.0.1", "control.kiwi")})
            asked.clear()
            c.names_tick()
            self.assertEqual(asked, [])                     # once they do, nobody is asked again
        c.store.lock()
        c._named = False
        c.names_tick()
        self.assertEqual((asked, c.page_url()), ([], own))  # also with the store closed

    def test_the_spares_page_has_a_certificate_before_and_after(self):
        """The app sends the password to a machine only that shows a certificate of the network's CA for this very name."""
        from kiwiserver import certs, cli, config, names, roles as rolesmod
        both = {"control.kiwi", "control-spare.kiwi"}

        def shown(path):
            fleet, ms = config.Fleet.load(path), modmod.discover()
            names.assign(fleet, ms)
            r = cli.Renderer(fleet, rolesmod.discover(), os.path.join(self.tmp, "out"), None, ms)
            r.scan()
            leads, out = {n: ip for ip, n in r._records if n in both}, {}
            for name in ("papaya", "quince"):
                host = fleet.hosts[name]
                r.prepare(host)
                r.tls_for(host)
                web = "\n".join(v[0] for v in r.bundle(host, r.roles["node"]).files.values() if isinstance(v[0], str) and "server_name" in v[0])
                out[name] = {n for n in both if "server_name %s;" % n in web}
                self.assertLessEqual(out[name], set(certs.cert_names(os.path.join(r.ca_dir(host), "hosts", host.hostname, "cert.pem"))), name)
            return leads, out
        ready = {"control-spare.kiwi"} if os.environ.get("KIWI_SERVER_MODULES", "").startswith(self.tmp) else both       # (the stand-in module has its own name only)
        leads, has = shown(self.c.fleet_path)
        self.assertEqual(leads, {"control.kiwi": "10.8.0.30", "control-spare.kiwi": "10.8.0.40"})
        self.assertEqual(has, {"papaya": {"control.kiwi"}, "quince": ready})      # (at both names while it takes over)
        self.sent()
        self.close_old()
        self.take()
        c = self.control("quince")
        c._adopt_open()
        self.assertTrue(c.name_me())
        leads, has = shown(c.fleet_path)
        self.assertEqual(leads, {"control.kiwi": "10.8.0.40", "control-spare.kiwi": "10.8.0.30"})
        self.assertEqual(has, {"quince": {"control.kiwi"}, "papaya": ready})

    def test_nothing_readable_stays_in_ram_or_on_the_disk(self):
        self.sent()
        self.close_old()
        self.take()
        self.assertEqual([n for n in os.listdir(os.environ["KIWI_STORE_RAM"]) if n.startswith("take-")], [])
        for name in ("fleet.yaml.age", "secrets.age", "control/salt", "control/password.json", ".kiwi-state.json"):
            path = os.path.join(self.new, name)
            if os.path.exists(path):
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o077, 0, name)
        self.assertTrue(os.path.islink(os.path.join(self.new, "fleet.yaml")))       # (it lies in RAM)

    def test_the_control_node_is_off(self):
        fleetstate.change(self.old, lambda state: state.update(boot_ssh={"papaya": "there 1800000000"}, applied={"papaya": 1800000000}))
        self.sent()
        self.close_old()
        write(self.at("papaya", "off"), "")
        t = self.take()
        self.assertEqual((t.error, self.starts), ("", [1]))
        state = fleetstate.read(self.new)       # as old as its last copy: Boot SSH may have gone since, and would count as a way in
        self.assertEqual((state.get("applied"), state.get("boot_ssh")), ({"papaya": 1800000000}, None))
        roles = self.who()
        self.assertEqual((roles["quince"]["role"], roles["quince"]["number"], roles["quince"]["free"]), (charge.ACTING, 1, False))
        self.assertEqual(roles["papaya"]["role"], charge.ACTING)            # it does not know yet
        c = self.control("quince")
        c._adopt_open()
        self.assertIn("no master knows", c.charge.holds())
        with self.assertRaisesRegex(util.KiwiError, "no master knows"):
            c.start("apply", ["quince"], user="certificate")
        c.charge.tick(None)
        self.assertEqual(util.read_text(self.at("gate", "register", "charge")).strip(), "1 quince")
        self.assertIn("papaya may still run", c.charge.holds())
        self.assertEqual(c.emergencies()[0]["key"], "control:charge")
        # papaya comes back: its first question gets the higher number, and it becomes the spare
        os.remove(self.at("papaya", "off"))
        old = self.control("papaya")
        old.charge.ask = lambda urls, at, ca, timeout=8: dict(charge.read(self.new), unsent=[])
        with mock.patch.object(old, "start_anew", lambda: self.starts.append("papaya")):
            self.assertNotEqual(old.charge.holds(), "")
            old.charge.tick(None)
        self.assertEqual(self.starts, [1, "papaya"])
        self.assertEqual(charge.read(self.old)["role"], charge.SPARE)
        self.assertTrue(old.locked())

    def test_changes_the_spare_never_got_are_kept_and_said(self):
        self.sent()
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, util.read_text(path) + "# never sent\n")
        self.c.save_fleet()
        os.environ["KIWI_CONTROL_HOST"] = "papaya"
        with mock.patch.object(self.c, "start_anew", lambda: None):
            self.c.stand_down({"role": charge.ACTING, "number": 1, "name": "quince"})
        self.assertEqual(len(takeover.unsent(self.old)), 1)
        kept = os.path.join(self.old, takeover.UNSENT, os.listdir(os.path.join(self.old, takeover.UNSENT))[0])
        self.assertIn(b"# never sent", storemod.decrypt_file(self.c._password_key(PASSWORD), os.path.join(kept, "fleet.yaml.age")))
        self.assertNotIn(b"never sent", util.read_bytes(os.path.join(kept, "fleet.yaml.age")))

    def test_it_becomes_the_spare_also_beside_a_push_that_stalled(self):
        import fcntl
        self.sent()
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, util.read_text(path) + "# never saved\n")
        os.environ["KIWI_CONTROL_HOST"] = "papaya"
        self.c.PUSH_WAIT = 0.2
        before, went = util.read_bytes(os.path.join(self.old, "fleet.yaml.age")), []
        with open(os.path.join(self.old, ".push.lock"), "a") as push, mock.patch.object(self.c, "start_anew", lambda: went.append(1)):
            fcntl.flock(push, fcntl.LOCK_EX)
            t = threading.Thread(target=self.c.stand_down, args=({"role": charge.ACTING, "number": 1, "name": "quince"},), daemon=True)
            t.start()
            t.join(30)
            self.assertEqual(went, [1])
        self.assertEqual(charge.read(self.old)["role"], charge.SPARE)
        self.assertEqual(util.read_bytes(os.path.join(self.old, "fleet.yaml.age")), before)
        self.assertIn("the network data here was not saved before quince took over", [e["what"] for e in self.c.audit_tail(10)])

    def test_what_was_never_sent_is_copied_as_one_revision(self):
        """No push puts its files in while they are read; beside one that stalled the copy is made all the same."""
        import fcntl
        self.sent()
        os.environ["KIWI_CONTROL_HOST"] = "papaya"
        self.c.PUSH_WAIT = self.c.EXPORT_WAIT = 0.2
        for stalled in (False, True):
            held = []

            def keep(*_a):
                with open(os.path.join(self.old, ".push.lock"), "a") as again:
                    try:
                        fcntl.flock(again, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        held.append(False)
                    except BlockingIOError:
                        held.append(True)
            with open(os.path.join(self.old, ".push.lock"), "a") as push, mock.patch.object(self.c, "start_anew", lambda: None), \
                    mock.patch.object(takeover, "keep_unsent", keep):
                if stalled:
                    fcntl.flock(push, fcntl.LOCK_EX)
                self.c.stand_down({"role": charge.ACTING, "number": 1, "name": "quince"})
            self.assertEqual(held, [True], stalled)

    def test_nothing_is_kept_when_the_spare_has_it_all(self):
        self.sent()
        os.environ["KIWI_CONTROL_HOST"] = "papaya"
        with mock.patch.object(self.c, "start_anew", lambda: None):
            self.c.stand_down({"role": charge.ACTING, "number": 1, "name": "quince"})
        self.assertEqual(takeover.unsent(self.old), [])
        self.assertTrue(self.c.locked())

    KEPT = {"kiwi-phones.json": '{"annas-phone": {"seen": 1, "told": []}}', "moves.json": '{"cancelled": ["%s"]}' % ("ab" * 16),
            "restored.json": '{"at": 1000}', "offboard.json": '[{"person": "x"}]', "a-later-release.json": "{}", "pieces/papaya/sums": "{}"}
    STAY = {"auto.key": "x", "health.json": "{}", "handed-over.json": "{}", "spare-has": "x", "jobs/1.json": "{}", "exports/a.zip": "x"}

    def on_the_spare(self):
        """The names in control/ that the spare could bring back without the control node."""
        got, tmp = spare.received(self.new), self.at("ram-look")
        shutil.rmtree(tmp, ignore_errors=True)
        takeover.opened(tmp, {n: util.read_bytes(os.path.join(got["dir"], n)) for n in controlsync.ON_NODE + (spare.STATE_FILE,)
                              if os.path.isfile(os.path.join(got["dir"], n))}, PASSWORD)
        top = os.path.join(tmp, "control")
        return {os.path.relpath(os.path.join(base, n), top) for base, _d, files in os.walk(top) for n in files}

    def test_what_the_control_node_knows_goes_along(self):
        """The phones that do not know a master's new WireGuard key yet, a rekey somebody gave up, the pause of a network
        restored from a network backup, which bundle each machine had (without it a change is applied at once, not in its window), and a file that
        only a later release writes: all but what is named in STAYS. Also what is known of the machines' boot systems: it is of now."""
        fleetstate.change(self.old, lambda state: state.update(boot_ssh={"papaya": "there 1800000000"}))
        for name, text in dict(self.KEPT, **self.STAY).items():
            write(os.path.join(self.old, "control", name), text)
        write(os.path.join(self.old, "control", "roles.json.1-2.tmp"), "half")
        self.sent()
        there = self.on_the_spare()                     # for the day the control node is gone
        self.assertEqual((there & set(self.KEPT), there & set(self.STAY)), (set(self.KEPT), set()))
        self.assertFalse([n for n in there if n.endswith(".tmp")])
        self.close_old()
        self.assertEqual(self.take().error, "")         # and handed over by the control node itself
        for name, text in self.KEPT.items():
            self.assertEqual(util.read_text(os.path.join(self.new, "control", name)), text)
        for name in list(self.STAY)[1:]:                # (auto.key: this machine makes its own)
            self.assertFalse(os.path.exists(os.path.join(self.new, "control", name)), name)
        self.assertEqual(fleetstate.read(self.new).get("boot_ssh"), {"papaya": "there 1800000000"})
        c = self.control("quince")
        self.assertEqual((c.restored(), c._given_up()), ({"at": 1000}, ["ab" * 16]))

    def test_what_a_machine_knew_from_its_own_time_before_is_gone(self):
        """quince was the control node once: a restored network it had not published then, and an offboarding that ended since."""
        for name in ("restored.json", "offboard.json", "kiwi-phones.json"):
            write(os.path.join(self.new, "control", name), '{"at": 1}')
        self.sent()
        self.close_old()
        self.assertEqual(self.take().error, "")
        self.assertEqual([n for n in ("restored.json", "offboard.json", "kiwi-phones.json") if os.path.exists(os.path.join(self.new, "control", n))], [])
        self.assertTrue(os.path.isfile(os.path.join(self.new, "control", "audit.jsonl")))
        # an update that waited for the restart of the one before starts nothing when that one is in charge again
        write(os.path.join(self.old, "control", "handed-over.json"), '{"user": "x", "from": "1.0.0", "to": "9.9.9", "at": %d}' % time.time())
        takeover.tidy(self.old)
        self.assertFalse(os.path.exists(os.path.join(self.old, "control", "handed-over.json")))

    def test_a_wrong_password_changes_nothing_and_five_wait(self):
        self.sent()
        t = self.taker()
        for _ in range(5):
            with self.assertRaisesRegex(util.KiwiError, "wrong password"):
                t.start("not it", "10.8.6.2")
        with self.assertRaisesRegex(util.KiwiError, "wait ten minutes"):
            t.start(PASSWORD, "10.8.6.2")
        self.assertEqual(self.did("papaya"), [])
        self.assertEqual(self.who()["quince"]["role"], charge.SPARE)
        self.assertEqual([n for n in os.listdir(os.environ["KIWI_STORE_RAM"]) if n.startswith("take-")], [])

    def test_a_network_password_where_admins_have_accounts_names_the_recovery_key(self):
        """Backlog 720: it said "wrong password", or that the key did not open the store. It is no try either."""
        self.sent()
        write(os.path.join(spare.received(self.new)["dir"], "control", "open.json"), "{}")
        t = self.taker()
        for _ in range(3):
            for typed in ({"password": PASSWORD}, {"recovery": PASSWORD}, {"recovery": ""}):
                with self.assertRaises(util.NamedError) as e:
                    t.start(address="10.8.6.2", **typed)
                self.assertEqual((e.exception.name, str(e.exception)), ("recovery-key-asked", "Admins log in with accounts here. Enter the recovery key."))
        with self.assertRaisesRegex(util.KiwiError, "The key did not open the store"):      # (a recovery key, another one's)
            t.start(address="10.8.6.2", recovery="age-secret-key-1" + "q" * 58)
        self.assertEqual(len(t.failures["10.8.6.2"]), 1)
        self.assertEqual(self.who()["quince"]["role"], charge.SPARE)

    def test_a_job_cut_by_the_takeover_has_its_end_in_the_audit_log(self):
        """The lab, 25 Dec 2026: a running job's record is in the machine's memory, so after a takeover in the middle of it (or a
        control node that died) only its beginning was left, and nobody could tell that it never ended."""
        self.c.audit("anna", "apply", hosts=["gate"], job="1-done")
        self.c.audit("anna", "apply", hosts=["gate"], job="1-done", result="ok")
        self.c.audit("anna", "status", job="2-look")                    # (changes nothing)
        self.c.audit("anna", "apply", hosts=["gate", "quince"], job="3-cut", person="anna")
        self.sent()
        self.close_old()
        self.assertEqual(self.take().error, "")
        c = self.control("quince")
        ends = [(e["job"], e["user"], e["what"], e["hosts"], e["result"], e.get("person"), e.get("left")) for e in c.audit_tail(50) if e.get("result")]
        self.assertEqual(ends, [("3-cut", "anna", "apply", ["gate", "quince"], "restarted", "anna", ["gate", "quince"]),
                                ("1-done", "anna", "apply", ["gate"], "ok", None, None)])

    def test_the_one_before_stays_a_holder_while_the_settings_are_not_known(self):
        """Review of 25 Dec 2026: with the list of the network's machines failed (fleet_info None), or before name_me swapped the
        settings after a takeover, nobody was known, the machine before was forgotten without a word, and the control node
        stopped asking its spare whether it took over."""
        self.sent()
        self.close_old()
        self.assertEqual(self.take().error, "")
        c = self.control("quince")
        self.assertIn("papaya", charge.holders(self.new))
        asked = []
        c._charge_cli = lambda what, *more: asked.append((what,) + more) or {"state": "gone"}
        for info in (None, {"hosts": []}, {"hosts": [{"name": "quince", "modules": ["control-spare"]}, {"name": "papaya", "modules": ["control"]}]}):
            with mock.patch.object(c, "fleet_info", lambda fresh=False, _i=info: _i):
                c._forget_others("")
            self.assertIn("papaya", charge.holders(self.new), info)
        self.assertEqual(asked, [])
        swapped = {"hosts": [{"name": "quince", "modules": ["control"]}, {"name": "papaya", "modules": []}]}
        with mock.patch.object(c, "fleet_info", lambda fresh=False: swapped):
            c._forget_others("")                # (no spare any more: it is asked to drop the data, and says so)
        self.assertEqual(asked, [("forget", "--name", "papaya")])
        self.assertNotIn("papaya", charge.holders(self.new))

    def test_a_job_that_runs_there_is_not_cut_off(self):
        self.sent()
        write(self.at("papaya", "ram", "working"), "apply gate\n")
        t = self.take()
        self.assertIn("papaya answers and does not hand over: apply gate", t.error)
        self.assertEqual((t.busy, self.starts), ("busy", []))
        self.assertEqual(self.who()["quince"]["role"], charge.SPARE)
        self.assertTrue(os.path.exists(self.at("papaya", "runs")))
        self.close_old()
        self.assertEqual(self.take(anyway=True).error, "")
        self.assertEqual(self.who()["quince"]["role"], charge.ACTING)

    def test_a_command_beside_the_page_leaves_the_mark_of_a_running_job(self):
        """`kiwi-server` on the control node opens the same folder: the page's job still counts for a handover."""
        mark = os.path.join(os.environ["KIWI_STORE_RAM"], "working")
        with self.c._working_on({"id": "1", "action": "apply", "hosts": ["gate"]}):
            self.control("papaya")
            self.assertEqual(util.read_text(mark), "apply gate\n")
        self.assertFalse(os.path.exists(mark))
        write(mark, "apply gate\n")                 # the page's process ended in the middle of it
        self.control("papaya").forget_working()
        self.assertFalse(os.path.exists(mark))

    def test_without_data_there_is_nothing_to_take(self):
        with self.assertRaisesRegex(util.KiwiError, "no network data came here yet"):
            self.taker().start(PASSWORD)

    def test_a_number_a_master_knows_is_outranked(self):
        self.sent()
        self.close_old()
        write(self.at("gate", "register", "charge"), "7 papaya\n")
        self.take()
        self.assertEqual(self.who()["quince"]["number"], 8)


    def test_a_master_with_a_number_out_of_reach_is_not_believed(self):
        """A rented machine that says 999999999: the number after it cannot be kept, and both would be spares."""
        self.sent()
        self.close_old()
        write(self.at("gate", "register", "charge"), "999999999 nobody\n")
        self.assertEqual(self.take().error, "")
        got = self.who()
        self.assertEqual((got["quince"]["role"], got["quince"]["number"], got["papaya"]["role"]), (charge.ACTING, 1, charge.SPARE))
        self.assertTrue(os.path.isfile(os.path.join(self.new, "fleet.yaml.age")))

    def test_a_number_that_cannot_be_kept_is_never_written(self):
        with self.assertRaises(ValueError):
            charge.write(self.new, charge.ACTING, 10 ** 9, "quince")
        self.assertFalse(os.path.exists(os.path.join(self.new, charge.FILE)))

    def test_a_command_that_hangs_ends_it_with_a_word(self):
        import subprocess
        self.sent()
        t = self.taker()
        real = t._cli
        t._cli = lambda net, what, *more: real(net, what, *more) if what != "hand" else (
            real(net, what, *more), (_ for _ in ()).throw(subprocess.TimeoutExpired("kiwi-server", 900)))
        t.start(PASSWORD, "10.8.6.2").join(120)
        self.assertIn("timed out", t.error)
        self.assertEqual((self.who()["quince"]["role"], self.starts), (charge.SPARE, []))
        self.assertTrue(os.path.exists(self.at("papaya", "runs")))      # it had stopped for the handover: it runs again
        self.assertFalse(os.path.exists(self.at("papaya", "back")))


class TestUnderDocker(Two):
    """The control node's stack under docker (`runtime: docker`): one compose project, no unit per container."""

    def setUp(self):
        super().setUp()
        write(self.at("papaya", "stack.env"), "STACK_DIR=/x\nSTACK_RUNTIME=docker\n")
        self.sent()

    def test_it_hands_over_as_under_podman(self):
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, util.read_text(path) + "# the last change\n")
        self.c.save_fleet()
        self.close_old()
        self.assertEqual(self.take().error, "")
        got, did = self.who(), self.did("papaya")
        self.assertEqual((got["quince"]["role"], got["quince"]["free"], got["papaya"]["role"]), (charge.ACTING, True, charge.SPARE))
        self.assertTrue(any(x.startswith("systemd-run") and x.endswith("docker start kn-control") for x in did), did)
        self.assertIn("docker stop kn-control", did)
        self.assertTrue(os.path.exists(self.at("papaya", "runs")))      # as the spare
        self.assertFalse(os.path.exists(self.at("papaya", "back")))
        c = self.control("quince")
        c._adopt_open()
        self.assertIn("# the last change", util.read_text(c.fleet_path))

    def test_a_running_job_is_seen(self):
        write(self.at("papaya", "ram", "working"), "apply gate\n")
        t = self.take()
        self.assertEqual((t.busy, self.who()["quince"]["role"]), ("busy", charge.SPARE))
        self.assertIn("apply gate", t.error)
        self.assertNotIn("docker stop kn-control", self.did("papaya"))

    def test_an_error_lets_it_go_on(self):
        self.close_old()
        with mock.patch.object(takeover, "lay_out", side_effect=OSError("no space left")):
            self.assertIn("no space left", self.take().error)
        self.assertIn("docker stop kn-control", self.did("papaya"))
        self.assertTrue(os.path.exists(self.at("papaya", "runs")))
        self.assertFalse(os.path.exists(self.at("papaya", "back")))


class TestAnotherRelease(Two):
    """While a network is updated the control node and its spare run different releases for some minutes. A spare never takes a
    folder that a newer one wrote in a form it cannot read (shape.py): it says so, and the control node goes on."""
    def newer(self):
        write(os.path.join(self.old, "control", shape.MARK), "%d 2.999.0\n" % (shape.SHAPE + 1))

    def nothing_happened(self):
        self.assertEqual({n: (r["role"], r["number"]) for n, r in self.who().items()}, {"papaya": (charge.ACTING, 0), "quince": (charge.SPARE, 0)})
        self.assertFalse(os.path.exists(os.path.join(self.new, takeover.TAKING)))
        self.assertFalse(os.path.exists(os.path.join(self.new, "secrets.age")))
        self.assertEqual((os.listdir(os.environ["KIWI_STORE_RAM"]), self.starts), ([], []))
        self.assertTrue(os.path.exists(self.at("papaya", "runs")))

    def test_the_copy_here_is_a_newer_ones(self):
        self.newer()
        os.environ["KIWI_CONTROL_HOST"] = "papaya"
        self.c.spare_tick()
        self.close_old()
        why = "kiwi-server 2.999.0 wrote it, and quince has %s, which cannot read it: update quince first" % VERSION
        got = spare.received(self.new)              # said without the password: that may not even open another form
        self.assertEqual((got["wrong"], got["newer"]), (why, True))
        about = os.path.join(self.new, "spare", "about.json")
        for word in (util.read_text(about), util.read_text(about).replace("2.999.0", "").replace('"%d ' % (shape.SHAPE + 1), '"')):
            write(about, word)                      # (the second: the word came from before, the folder's own mark counts)
            for anyway in (False, True):
                with self.assertRaisesRegex(util.KiwiError, why):
                    self.taker().start(PASSWORD, "10.8.6.2", anyway)
                self.nothing_happened()
        self.assertEqual(spare.received(self.new)["wrong"], "")
        self.assertEqual(self.did("papaya"), [])            # the control node was not even stopped

    def test_the_control_node_was_updated_after_it_sent_the_copy(self):
        self.sent()
        self.newer()
        self.close_old()
        for anyway in (False, True):
            t = self.take(anyway=anyway)
            self.assertIn("update quince first", t.error)
            self.assertNotIn("password", t.error)
            self.assertFalse(t.state()["taking"])
            self.nothing_happened()
            self.assertFalse(os.path.exists(self.at("papaya", "back")))         # started again right away, not by its timer
        self.assertIn("systemctl stop kn-control.service", self.did("papaya"))

    def test_a_newer_one_that_sealed_the_store_anew(self):
        """What it hands over does not open with the password here: the release is the reason, not the password."""
        self.sent()
        self.newer()
        self.close_old()
        write(os.path.join(self.old, "control", "salt"), "00" * 16 + "\n")
        self.assertIn("update quince first", self.take().error)
        self.nothing_happened()

    def test_the_network_file_it_hands_over_does_not_load_here(self):
        self.sent()
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, "hosts: [not, as, here]\n")
        self.c.save_fleet()
        self.close_old()
        self.assertNotEqual(self.take().error, "")
        self.nothing_happened()

    def test_the_same_form_from_another_release_is_taken(self):
        write(os.path.join(self.old, "control", shape.MARK), "%d 2.999.0\n" % shape.SHAPE)
        self.sent()
        self.close_old()
        self.assertEqual(self.take().error, "")
        self.assertEqual(self.who()["quince"]["role"], charge.ACTING)
        self.assertEqual(shape.read(os.path.join(self.new, "control")), shape.SHAPE)

    def test_the_spare_runs_the_control_nodes_release(self):
        """Its unit names one exact release, as the control node's does. By the major tag an apply pulls nothing where that
        tag is there already, and the spare stayed on the release it was set up with."""
        import re
        from kiwiserver import cli, config, roles as rolesmod
        got = {}
        for name in ("papaya", "quince"):
            for updating in (False, True):
                fleet = config.Fleet.load(os.path.join(self.tmp, "fleet.yaml"))
                r = cli.Renderer(fleet, rolesmod.discover(), self.at("out"), None, cli.modset(fleet))
                r.updating = updating
                r.control_release = lambda: "2.999.0"
                script = r.script(fleet.hosts[name])[0]
                script = script.decode() if isinstance(script, bytes) else script
                got[name, updating] = sorted(set(re.findall(r"kiwi-server-control:[0-9.]+", script)))
        ours = ["kiwi-server-control:" + VERSION]
        self.assertEqual(got, {("papaya", False): ours, ("papaya", True): ["kiwi-server-control:2.999.0"],
                               ("quince", False): ours, ("quince", True): ours})


class TestEveryFile(unittest.TestCase):
    """Everything in the control node's folder (control/) goes to the spare but what spare.STAYS names. Whoever adds a file
    decides, and writes it down: here, or there with the reason."""
    GOES = {"answers.age",        # what signs the answers to the desktops: they know no other
            "revisions", "audit.jsonl", "password.json", "scim.json", "controller-kinds.json", "controller-persons.json", "media-keys.json", "moved.json",
            "phone-codes.json", "joins.json", "rotation-steps.json", "agents-seen.json", "waiting.json", "acks.json", "join-group.json", "access-changed.json", "first-admin.json",
            "watch.json", "ca.pem", "kiwi-phones.json", "moves.json", "restored.json", "salt",
             "pieces", "offboard.json", "roles.json", "keys-change",
             "opened.json",        # who unlocked each machine at its last start: known after a takeover too
             "updates-skip.json",  # Not this time: without it a takeover would tell the machines that it is off again
             "reset-links.json",   # who was told of a reset link: the person still sees the line after a takeover
             "data-shape"}         # which release wrote the data: it says so of the data, wherever that lies

    @staticmethod
    def written():
        """{name: module} of what the code keeps there, as it is written in the source."""
        import re
        found = {}
        for name in sorted(os.listdir(os.path.join(ROOT, "lib", "kiwiserver"))):
            if not name.endswith(".py"):
                continue
            text = util.read_text(os.path.join(ROOT, "lib", "kiwiserver", name))
            here = re.findall(r"self\.dir, ([^)]+?)\)", text) if name == "control.py" else re.findall(r"self\.c\.dir, ([^)]+?)\)", text)
            here = [x for x in here if not re.fullmatch(r"[a-z_]+", x)]     # (a variable, as a job's id, is no file's name)
            here += re.findall(r"""["']control/([a-z0-9.-]+)["']""", text) if name != "control.py" else []
            here += re.findall(r"""os\.path\.join\((?:\w+, |\w+\.\w+, )?"control", "([a-z0-9.-]+)"\)""", text)
            if name in ("selfupdate.py", "shape.py"):       # (they get the folder as `d`)
                here += re.findall(r"os\.path\.join\(d, ([A-Z]+)\)", text)
            for x in here:
                m = re.fullmatch(r'"([\w.-]+)"(, .*)?', x) or re.fullmatch(r"([a-z0-9][a-z0-9.-]*)", x)
                if m:
                    found.setdefault(m.group(1), name)
                    continue
                m = re.fullmatch(r"(?:self\.)?([A-Z_]+)", x)       # a name of the class or the module
                value = re.search(r'(?m)^\s*%s = "([\w.-]+)"' % m.group(1), text) if m else None
                if value:
                    found.setdefault(value.group(1), name)
        return found

    def test_every_file_is_decided(self):
        found = self.written()
        for known in ("audit.jsonl", "restored.json", "kiwi-phones.json", "moves.json", "acks.json", "charge", "remote", "handed-over.json"):
            self.assertIn(known, found)             # (the search finds each way they are written)
        self.assertEqual({n: w for n, w in found.items() if n not in self.GOES and n not in spare.STAYS}, {},
                         "a new file in the control node's folder goes to the spare (add it to GOES here), or it stays there: spare.STAYS, "
                         "with the reason")
        self.assertEqual(self.GOES & set(spare.STAYS), set())
        self.assertTrue(all(spare.STAYS.values()))

    def test_only_plain_names_go(self):
        for name in ("control/audit.jsonl", "control/a-later-release.json", "control/pieces/papaya/sums", ".kiwi-state.json"):
            self.assertTrue(spare.travels(name), name)
        for name in ("control/auto.key", "control/charge", "control/../fleet.yaml", "control/a/../../fleet.yaml", "control//x", "control/jobs/1.log", "control/queue.json", "control/.pull.age", "control/x.json.12-3.tmp",
                     "control/", "control", "secrets/seed", "control/a b", "control/-x", "/control/audit.jsonl", "control/salt",
                     "control/open.json.classic", "control/open.json.pq-new", "control/auto.key.classic"):
            self.assertFalse(spare.travels(name), name)         # (the salt is part of the network data)


class TestItWaits(Two):
    """A control node that does not know whether another one took over: one round of its timers looks and tells, no more."""

    def test_no_timer_starts_anything_before_it_is_confirmed(self):
        self.assertEqual(sorted(set(self.round(self.c, "quince may be the control node"))), ["refresh_status", "tell"])
        did = self.round(self.c, "")        # the same round once it is sure: they all run
        self.assertTrue({"rotation_tick", "offboarding", "roles_tick", "copy_tick", "sweep_soon", "refresh_status", "media_tick"} <= set(did), did)


class TestAnOffboarding(Two):
    """Carla, an admin with a controller, is being offboarded on papaya when quince takes over: only the machine that is the
    control node now goes on with it (offboard.py)."""
    PEOPLE = [{"name": [n], "displayname": [n.title()], "memberof": ["admins@id.gate.example"], "uuid": [2 * i + "-1111-4111-8111-111111111111"]}
              for n, i in (("anna", "aaaa"), ("carla", "cccc"))]

    def accounts_of(self, c):
        """The accounts app and the jobs of `c` as stand-ins: what was asked of it, [(action, state)] of its jobs."""
        asked, jobs = [], {}

        def start(action, hosts=(), user="admin", **_kw):
            why = c.charge.holds() if user in c.AUTOMATIC or c.charge.over is not None else ""
            if why:
                raise util.NamedError("not-in-charge", why)
            jid = "%s-%d" % (c.charge.me, len(jobs) + 1)
            jobs[jid] = {"id": jid, "action": action, "state": "running", "user": user}
            return jid
        c.has_accounts, c.accounts_read = (lambda: True), (lambda *a: self.PEOPLE if a == ("list",) else [])
        c.accounts = lambda *a, user="admin": asked.append(a) or {"active": False, "id": "cccccccc-1111-4111-8111-111111111111"}
        c.start, c.job = start, jobs.get
        c.device_cut = lambda name: asked.append(("cut", name)) or {"gate": True}
        return asked, jobs

    def begun(self):
        """Begun on papaya: the access is over there, the first rotation's job runs."""
        from kiwiserver import offboard
        self.asked, self.jobs = self.accounts_of(self.c)
        for name, whose in (("carlas-pc", "carla"), ("annas-pc", "anna")):
            self.c.store.add(name, storemod.keygen(self.c.store.pq())[1])
            self.c.note_kind(name, "computer")
            self.c.set_person(name, whose)
        o = offboard.Offboarding(self.c)
        o.begin("carla", ["ssh", "seed"], "annas-pc")
        with mock.patch.object(self.c.charge, "holds", lambda: ""):     # (the spare confirms it: spare_loop)
            self.assertEqual(len(o.tick()), 1)
        states = self.states(self.c)
        self.assertEqual((states["account"], states["controller:carlas-pc"], states["ssh"], states["seed"]), ("ok", "ok", "running", "waiting"))

    @staticmethod
    def states(c):
        from kiwiserver import offboard
        return {s["key"]: s["state"] for s in offboard.Offboarding(c).under_way("carla")["steps"]}

    def test_the_spare_that_took_over_goes_on_with_it(self):
        self.begun()
        self.sent()
        self.close_old()
        self.assertEqual(self.take().error, "")
        c = self.control("quince")
        c._adopt_open()
        c.charge.ask = lambda urls, at, ca, timeout=8: dict(charge.read(self.old), unsent=[])
        c.charge.tick(None)                                 # (papaya handed over and says that it is the spare)
        self.assertEqual(c.charge.holds(), "")
        asked, jobs = self.accounts_of(c)
        self.assertEqual(self.states(c)["ssh"], "running")
        self.assertIn("carla", c.barred()[1])               # refused here too, from the first moment
        self.round(c, real=("offboarding", "start"))
        self.assertEqual([(j["action"], j["user"]) for j in jobs.values()], [("rotate", "annas-pc")])      # its job ended with papaya: once more
        self.assertEqual((self.states(c)["ssh"], self.states(c)["seed"], asked), ("running", "waiting", []))

    def two_admins(self):
        for name, whose in (("carlas-pc", "carla"), ("annas-pc", "anna")):
            self.c.store.add(name, storemod.keygen(self.c.store.pq())[1])
            self.c.note_kind(name, "computer")
            self.c.set_person(name, whose)
        self.sent()                                         # quince has everything of the time before
        self.c.charge.ask = lambda *a, **k: dict(charge.read(self.new, spare=True), unsent=[])
        self.c.charge.tick(None)
        self.assertEqual(self.c.charge.holds(), "")
        self.asked, self.jobs = self.accounts_of(self.c)

    def taken_over(self):
        """papaya is gone for good; quince as the control node."""
        self.close_old()
        write(self.at("papaya", "off"), "")
        self.assertEqual(self.take().error, "")
        c = self.control("quince")
        c._adopt_open()
        self.accounts_of(c)
        return c

    def test_the_control_node_is_lost_during_the_first_rotation(self):
        """The rotation's job holds the network's data from its start to its end, and nothing of it goes to the spare
        meanwhile: quince knew of no offboarding, and carla's controller was one again."""
        from kiwiserver import offboard
        self.two_admins()
        real, got, end = self.c.start, threading.Event(), threading.Event()
        self.addCleanup(end.set)

        def start(*a, **k):                                 # as Control._run
            jid = real(*a, **k)

            def job():
                with self.c.lock:
                    got.set()
                    end.wait(60)
            threading.Thread(target=job, daemon=True).start()
            self.assertTrue(got.wait(10))
            return jid
        self.c.start = start
        o = offboard.Offboarding(self.c)
        o.begin("carla", ["ssh", "seed"], "annas-pc")
        self.assertEqual(len(o.tick()), 1)
        end.set()
        c = self.taken_over()
        self.assertEqual([r["name"] for r in c.offboarding().under_way()], ["carla"])
        self.assertIn("carla", c.barred()[1])
        self.assertNotIn("carlas-pc", dict(c.controllers()))
        self.assertIn("annas-pc", dict(c.controllers()))

    def test_a_spare_that_does_not_answer_holds_no_offboarding_up(self):
        from kiwiserver import offboard
        self.two_admins()
        o = offboard.Offboarding(self.c)
        o.begin("carla", ["ssh"], "annas-pc")
        with mock.patch.object(self.c, "spare_tick", side_effect=OSError("no route")) as told:
            self.assertEqual(len(o.tick()), 1)
            self.assertEqual(o.tick(), [])                  # nothing was removed in this look: nothing to tell
        self.assertEqual(told.call_count, 1)
        hangs = threading.Event()                           # nor one that took the connection and says nothing
        self.addCleanup(hangs.set)
        with mock.patch.object(self.c, "spare_tick", hangs.wait), mock.patch.object(self.c, "SPARE_FIRST", 0.1):
            self.c.spare_first()

    def test_begun_while_a_long_job_runs(self):
        """A removal waits for the job that runs. The spare hears of the offboarding all the same: the network's data as it
        was when the job began, never a pair of two moments."""
        from kiwiserver import offboard
        self.two_admins()
        before = {n: util.read_bytes(os.path.join(self.old, n)) for n in ("fleet.yaml.age", "secrets.age")}
        with mock.patch.object(self.c, "EXPORT_WAIT", 0.1), self.c.lock, self.c._as_it_begins(True):
            write(os.path.join(self.old, "secrets", "new"), "of a machine the network file does not name yet")
            self.c.store.sync()
            self.assertNotEqual(util.read_bytes(os.path.join(self.old, "secrets.age")), before["secrets.age"])
            offboard.Offboarding(self.c).begin("carla", ["ssh"], "annas-pc")
            told = self.c._spare["sent"]
            self.c.clock = lambda: told + 900
            self.c.spare_tick()
            self.assertEqual(self.c._spare["why"], "")
            self.assertLess(self.c._spare["sent"], told + 900)      # (said as of the job's start: it is not the newest)
            got = spare.received(self.new)
            self.assertLess(got["at"], told + 900)
            self.assertEqual({n: util.read_bytes(os.path.join(got["dir"], n)) for n in before}, before)
        c = self.taken_over()
        self.assertIn("carla", c.barred()[1])
        self.assertIn("carlas-pc", c.barred()[0])           # its key is in the store still: refused, and removed by the next look

    def test_a_rotation_tells_the_spare_first(self):
        """Controllers, Remove…, then Rotate keys: the removal is with the spare before the new keys are made."""
        done = []
        meta = lambda action: {"id": "job-" + action, "action": action, "hosts": [], "user": "admin", "state": "waiting", "ask": {}}  # noqa: E731
        os.makedirs(self.c.jobs_dir, exist_ok=True)
        with mock.patch.object(self.c, "spare_tick", lambda: done.append(self.c._spare_jobs)):
            for action in ("rotate", "rotate-seed", "rotate-ring"):
                self.c._run(meta(action), ["true"])
            self.assertEqual(done, [1, 1, 1])
            self.c._run(meta("status"), ["true"])
        self.assertEqual((done, self.c._spare_jobs), ([1, 1, 1], 0))

    def test_the_spare_waits_until_it_is_the_one(self):
        """papaya did not answer: it may still run, so quince does nothing by itself yet; a person's click there counts."""
        self.begun()
        self.sent()
        self.close_old()
        write(self.at("papaya", "off"), "")
        self.assertEqual(self.take().error, "")
        c = self.control("quince")
        c._adopt_open()
        asked, jobs = self.accounts_of(c)
        self.assertNotEqual(c.charge.holds(), "")
        before = self.states(c)
        self.round(c, real=("offboarding", "start"))
        c.offboarding().cut()
        self.assertEqual((c.offboarding().tick(), self.states(c), jobs, asked), ([], before, {}, []))
        c.offboarding().mark("carla", "seed", "skip", "admin")
        c.offboarding().soon(60)
        self.assertEqual([j["action"] for j in jobs.values()], ["rotate"])

    def test_the_one_before_does_not(self):
        """quince took over while papaya was off. papaya, back on, does nothing: not while it asks, not once it knows."""
        self.begun()
        self.sent()
        self.c.offboarding()._step("carla", "ssh", state="waiting")     # (its next look would start it anew)
        states, had = self.states(self.c), dict(self.jobs)
        del self.asked[:]
        charge.note_holder(self.old, "quince", ["https://control-spare.kiwi"], ["10.8.0.40"])
        self.assertIn("does not answer", self.c.charge.holds())
        self.round(self.c, real=("offboarding", "start"))
        self.assertEqual((self.c.offboarding().tick(), self.states(self.c), self.jobs, self.asked), ([], states, had, []))
        self.c.charge.over = (1, "quince")                  # it was told: nobody's click counts here any more
        self.round(self.c, real=("offboarding", "start"))
        o = self.c.offboarding()
        o.soon(60)
        o.cut(asked=True)
        for call in (lambda: o.mark("carla", "seed", "skip", "admin"), lambda: o.begin("anna", [], "admin")):
            with self.assertRaisesRegex(util.KiwiError, "quince is the control node now"):
                call()
        self.assertEqual((o.tick(), self.states(self.c), self.jobs, self.asked), ([], states, had, []))
        self.assertEqual([r["name"] for r in o.under_way()], ["carla"])


class TestBackSooner(unittest.TestCase):
    """Backlog 465 (the spare lab, d10, 25 Dec 2026): the spare lost its power 2 s into the takeover, after the control node had
    handed over and stopped. For a quarter of an hour nobody acted, until its timer started it. Now it asks the spare while it
    waits (takeover.SOON), at the spare's own addresses."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        stand_ins = {
            "curl": '#!/bin/sh\necho "curl $*" >> "$HERE/did"\nwhile [ "$#" -gt 0 ]; do [ "$1" = --resolve ] && at=$2; shift; done\n'
                    'f="$HERE/said.${at##*:}"; [ -f "$f" ] || f="$HERE/said"\n[ -f "$f" ] || exit 7\ncat "$f"\n',
            "systemctl": '#!/bin/sh\necho "systemctl $*" >> "$HERE/did"\ncase "$1" in is-active) [ -e "$HERE/runs" ];; '
                         'restart) : > "$HERE/runs";; esac\n',
            "sleep": '#!/bin/sh\n[ ! -f "$HERE/later" ] || cp "$HERE/later" "$HERE/said"\n',
        }
        os.makedirs(os.path.join(self.dir, "bin"))
        for name, text in stand_ins.items():
            write(os.path.join(self.dir, "bin", name), text)
            os.chmod(os.path.join(self.dir, "bin", name), 0o755)

    def wait(self, *asked):
        """SOON with stand-ins: what it did."""
        env = dict(os.environ, PATH=os.path.join(self.dir, "bin") + ":" + os.environ["PATH"], HERE=self.dir)
        ca = os.path.join(self.dir, "ca.pem")
        if not os.path.exists(ca) and not getattr(self, "no_ca", False):
            write(ca, "-----BEGIN CERTIFICATE-----\n")
        subprocess.run(["sh", "-c", takeover.SOON, "sh", ca] + list(asked), env=env, timeout=60, check=True)
        return util.read_text(os.path.join(self.dir, "did")).splitlines() if os.path.exists(os.path.join(self.dir, "did")) else []

    def started(self, did):
        return "systemctl restart kn-control.service" in did

    def test_a_spare_that_takes_over_no_more_lets_it_start_now(self):
        at = takeover.asked_at(["https://control-spare.kiwi"], ["192.168.1.40", "fd00::40"])
        self.assertEqual(at, ["control-spare.kiwi:443:192.168.1.40", "control-spare.kiwi:443:[fd00::40]"])
        write(os.path.join(self.dir, "later"), '{"role":"spare","number":3,"name":"papaya","acts":false,"taking":false}')
        did = self.wait(*at)
        self.assertIn("curl -sf --max-time 5 --cacert %s/ca.pem --resolve control-spare.kiwi:443:192.168.1.40 https://control-spare.kiwi/api/charge" % self.dir, did)
        self.assertTrue(self.started(did))
        self.assertEqual(did[-1], "systemctl stop kiwi-control-back.timer")

    def test_one_that_is_the_control_node_already_lets_it_start_and_learn_that(self):
        write(os.path.join(self.dir, "later"), '{"role":"acting","number":4,"name":"quince","acts":true}')
        self.assertTrue(self.started(self.wait("control-spare.kiwi:443:192.168.1.40")))

    def test_nothing_starts_while_the_takeover_runs_or_nobody_answers(self):
        for said in ('{"role":"spare","number":3,"name":"papaya","taking":true}',
                     '{"role":"acting","number":4,"name":"quince","acts":false,"taking":true}', None):
            with self.subTest(said):
                for name in ("later", "did", "said"):
                    with contextlib.suppress(FileNotFoundError):
                        os.remove(os.path.join(self.dir, name))
                if said:
                    write(os.path.join(self.dir, "later"), said)
                did = self.wait("control-spare.kiwi:443:192.168.1.40")
                self.assertFalse(self.started(did))
                self.assertEqual(sum(x.startswith("curl") for x in did), 90)       # (a quarter of an hour: then its timer)
        os.remove(os.path.join(self.dir, "did"))
        self.assertEqual(set(self.wait()), {"systemctl is-active --quiet kn-control.service"})     # (no address: the timer alone)

    def test_the_first_answer_that_it_takes_over_ends_the_round(self):
        """Review of 25 Dec 2026: the spare said "taking" at its VPN address, and an answer "not taking" at another address
        (somebody else's machine on this LAN) started this one in the middle of the takeover."""
        write(os.path.join(self.dir, "said.10.196.0.3"), '{"role":"spare","number":3,"name":"quince","taking":true}')
        write(os.path.join(self.dir, "said.192.168.1.40"), '{"role":"spare","number":3,"name":"quince","taking":false}')
        did = self.wait("control-spare.kiwi:443:10.196.0.3", "control-spare.kiwi:443:192.168.1.40")
        self.assertFalse(self.started(did))
        self.assertFalse([x for x in did if "192.168.1.40" in x])

    def test_without_the_networks_ca_nothing_is_asked(self):
        self.no_ca = True
        write(os.path.join(self.dir, "said"), '{"role":"spare","number":3,"name":"quince","taking":false}')
        self.assertEqual(self.wait("control-spare.kiwi:443:10.196.0.3"), [])

    def test_only_where_it_reaches_the_spare(self):
        """The spare's LAN address on another site is somebody else's here; on the same LAN it counts."""
        from types import SimpleNamespace as Host
        machine = lambda lan, site, vpn: Host(cfg={"network": {"dhcp": False, "address": lan, "site": site}}, role_settings={"vpn_ip": vpn})  # noqa: E731
        h = {"papaya": machine("192.168.1.10/24", "home", "10.196.0.2"), "quince": machine("192.168.1.40/24", "office", "10.196.0.3"),
             "fig": machine("192.168.7.40/24", "office", "10.196.0.4")}
        self.assertEqual(agent.seen_from(h["papaya"], h["quince"]), ["192.168.1.40", "10.196.0.3"])     # (the same network)
        self.assertEqual(agent.seen_from(h["papaya"], h["fig"]), ["10.196.0.4"])                         # (another site)
        self.assertEqual(takeover.asked_at(["https://control-spare.kiwi", "https://control.kiwi"], ["10.196.0.4"]),
                         ["control-spare.kiwi:443:10.196.0.4", "control.kiwi:443:10.196.0.4"])        # (both names: on the way back)

    def test_it_ends_when_the_control_node_runs_again(self):
        write(os.path.join(self.dir, "runs"), "")
        self.assertEqual(self.wait("control-spare.kiwi:443:192.168.1.40"), ["systemctl is-active --quiet kn-control.service"])


class TestHowItEnds(Two):
    """Backlog 465: the control node before starts again once the spare says `taking` false (takeover.SOON). However a
    takeover ends on the spare, what it had to say to the one before (finish, undo) was said while `taking` was still true."""

    def ends(self, **more):
        """The takeover, with each step to the one before and what `taking` was then; and `taking` after its end."""
        t, said = self.taker(), []
        real = t._cli

        def cli(net, what, *rest):
            said.append((what, t.state()["taking"]))
            return real(net, what, *rest)
        t._cli = cli
        with contextlib.ExitStack() as on:
            for target, name, how in more.get("patch", ()):
                on.enter_context(mock.patch.object(target, name, how))
            try:
                th = t.start(PASSWORD, "10.8.6.2", **({"anyway": True} if more.get("anyway") else {}))
            except util.KiwiError:
                return said, t.state()["taking"]
            th.join(120)
        return said, t.state()["taking"]

    def test_done(self):
        self.sent()
        self.close_old()
        self.assertEqual(self.ends(), ([("hand", True), ("finish", True)], True))      # (true until this process is the control node)
        self.assertEqual(self.starts, [1])

    def test_the_one_before_was_started_again_meanwhile(self):
        """Review of 25 Dec 2026: it started again between hand-over and finish (its timer, a person) and took a change. Finish
        made it the spare and emptied its RAM: the change was gone. Now finish leaves it be; it learns the higher number
        itself and keeps what it changed (Control.stand_down)."""
        self.sent()
        self.close_old()
        t, real = self.taker(), None
        real = t._cli

        def cli(net, what, *rest):
            if what == "finish":
                write(self.at("papaya", "runs"), "")
                write(self.at("papaya", "ram", "changed"), "a change made meanwhile")
            return real(net, what, *rest)
        t._cli = cli
        t.start(PASSWORD, "10.8.6.2").join(120)
        self.assertTrue(os.path.exists(self.at("papaya", "ram", "changed")))
        self.assertEqual(charge.read(self.old)["role"], charge.ACTING)          # (as it was: it stands down itself)
        self.assertFalse(charge.read(self.new)["free"])                         # (it waits for its word, as after a cut)
        self.assertNotIn("systemctl restart kn-control.service", self.did("papaya")[-3:])

    def test_failed_before_the_step_that_decides(self):
        self.sent()
        self.close_old()
        said, taking = self.ends(patch=[(takeover, "lay_out", mock.Mock(side_effect=OSError("no space left")))])
        self.assertEqual((said, taking), ([("hand", True), ("undo", True)], False))
        self.assertTrue(os.path.exists(self.at("papaya", "runs")))

    def test_failed_right_after_it(self):
        """It is the control node: it starts anew as one, and the one before learns that once it runs (SOON sees role acting)."""
        self.sent()
        self.close_old()
        real = charge.write

        def write_(*a, **k):
            real(*a, **k)
            raise OSError("input/output error")
        self.assertEqual(self.ends(patch=[(charge, "write", write_)]), ([("hand", True)], True))
        self.assertEqual(self.starts, [1])

    def test_the_one_before_does_not_answer(self):
        self.sent()
        self.close_old()
        write(self.at("papaya", "off"), "")
        said, taking = self.ends()
        self.assertEqual((said[0], taking), (("hand", True), True))     # (it takes over without it: no step to it any more)
        self.assertEqual(said[1:], [])

    def test_a_wrong_password_reaches_nobody(self):
        self.sent()
        t = self.taker()
        with self.assertRaises(util.KiwiError):
            t.start("not the password", "10.8.6.2")
        self.assertFalse(t.state()["taking"])
        self.assertEqual(self.did("papaya"), [])

    def test_a_restart_of_its_process_in_the_middle(self):
        """The power cut of d10: what was begun is gone with the process. The next one says false at once, and its charge says
        what it is: the spare as before, or the control node."""
        self.sent()
        self.close_old()
        with mock.patch.object(takeover, "lay_out", side_effect=Cut()), mock.patch("threading.excepthook", lambda a: None):
            self.taker().start(PASSWORD, "10.8.6.2").join(120)
        self.assertFalse(self.taker().state()["taking"])
        self.assertEqual(charge.read(self.new, spare=True)["role"], charge.SPARE)


class TestSpareKnows(unittest.TestCase):
    def test_a_spare_that_stalls_is_waited_for_once(self):
        """Review of 25 Dec 2026 (and the lab's 316 run: 118 s): a spare that took the data and never said so was waited for
        twice, a minute each time, at every rotation step."""
        rounds = []
        me = mock.Mock(SPARE_FIRST=0.2, _spare_had=None, _spare={"machine": "papaya", "why": ""}, fleet_dir=tempfile.gettempdir())
        me.charge.asks.return_value, me.locked.return_value, me.spare_name.return_value = True, False, "papaya"
        me.spare_first.side_effect = lambda: rounds.append(time.sleep(0.25))
        self.assertEqual(controlmod.Control.spare_knows(me), {"machine": "papaya", "why": "it does not answer"})
        self.assertEqual(len(rounds), 1)


class TestBrokenHandOver(Two):
    def test_a_connection_that_breaks_while_it_hands_over(self):
        """Review of 25 Dec 2026: the machine before stopped and said so, and its data broke off on the way. That was taken for
        a machine that does not answer: the spare took over with its older copy without a word. Now nothing is taken over,
        and the one before starts again."""
        self.sent()
        self.close_old()
        write(self.at("papaya", "drops"), "")
        t = self.take()
        self.assertIn("the connection broke while it sent its network data", t.error)
        self.assertIn("take over again", t.error)
        self.assertEqual(charge.read(self.new, spare=True)["role"], charge.SPARE)
        os.remove(self.at("papaya", "drops"))
        self.assertTrue(os.path.exists(self.at("papaya", "runs")))     # (the undo started it again)
        self.assertEqual(self.take().error, "")                         # (the next try takes over, with its newest data)
        self.assertEqual(charge.read(self.new)["role"], charge.ACTING)

class TestCutOff(Two):
    """The spare's machine loses its power after each step; then it starts again."""

    def cut_at(self, module, name, after=False, nth=1):
        real, calls = getattr(module, name), []

        def cut(*a, **k):
            calls.append(1)
            if len(calls) == nth and not after:
                raise Cut()
            out = real(*a, **k)
            if len(calls) == nth:
                raise Cut()
            return out
        t = self.taker()
        # a power cut undoes nothing: no way back is sent
        with mock.patch.object(module, name, cut), mock.patch("threading.excepthook", lambda a: None):
            th = t.start(PASSWORD, "10.8.6.2")
            th.join(120)
        self.assertTrue(calls, name)
        self.assertEqual(self.starts, [])

    def start_quince(self):
        """What `serve` does first (cli.cmd_serve)."""
        takeover.settle(self.new)
        return charge.read(self.new, spare=True)["role"]

    def one_can(self):
        """Exactly one goes on as the control node: papaya starts by its own timer, and asks."""
        self.assertTrue(os.path.exists(self.at("papaya", "back")) or os.path.exists(self.at("papaya", "runs")))
        new = self.start_quince()
        old = charge.read(self.old, spare=False)
        if new == charge.ACTING:
            for name in ("fleet.yaml.age", "secrets.age", "secrets.recipients", "control/salt"):
                self.assertTrue(os.path.isfile(os.path.join(self.new, name)), name)
            self.assertGreater(charge.rank(charge.read(self.new)), charge.rank(old) if old["role"] == charge.ACTING else (0, ""))
            c = self.control("quince")
            self.assertIsNotNone(c.login(PASSWORD))
            self.assertIn("hosts", yaml.safe_load(util.read_text(c.fleet_path)))
        else:
            self.assertEqual(old["role"], charge.ACTING)
            self.assertEqual(spare.received(self.new)["wrong"], "")
        self.assertFalse(os.path.exists(os.path.join(self.new, takeover.TAKING)))
        return new

    def test_before_the_step_that_decides(self):
        self.sent()
        self.close_old()
        for at in ((takeover, "lay_out"), (takeover, "lay_out", True)):
            self.cut_at(*at)
            self.assertEqual(self.one_can(), charge.SPARE, at)
        self.cut_at(charge, "write")
        self.assertEqual(self.one_can(), charge.SPARE)

    def test_right_after_it(self):
        self.sent()
        self.close_old()
        self.cut_at(charge, "write", after=True)
        self.assertTrue(os.path.isdir(os.path.join(self.new, takeover.TAKING)))
        self.assertEqual(self.one_can(), charge.ACTING)

    def test_right_after_it_and_off_for_longer_than_the_way_back(self):
        """papaya's timer starts it, no master knows a higher number, and it works on. Then quince is back: it counts, with the
        data of the handover, and what papaya got in between is kept as changes that never came."""
        self.sent()
        self.close_old()
        self.cut_at(charge, "write", after=True)
        old = self.control("papaya")
        self.assertIsNotNone(old.login(PASSWORD))
        old.charge.ask = lambda urls, at, ca, timeout=8: None           # (quince is off)
        clock = [1000.0]
        old.charge.ticks = lambda: clock[0]
        for _ in range(4):
            old.charge.tick(None)
            clock[0] += 60
        self.assertEqual(old.charge.holds(), "")
        path = os.path.realpath(old.fleet_path)
        util.write_text(path, util.read_text(path) + "# changed in between\n")
        old.save_fleet()
        self.assertEqual(self.start_quince(), charge.ACTING)
        old.charge.ask = lambda urls, at, ca, timeout=8: dict(charge.read(self.new), unsent=[])
        os.environ["KIWI_CONTROL_HOST"] = "papaya"
        with mock.patch.object(old, "start_anew", lambda: None):
            old.charge.tick(None)
        self.assertEqual(charge.read(self.old, spare=False)["role"], charge.SPARE)
        self.assertNotEqual(old.charge.holds(), "")
        self.assertEqual(len(takeover.unsent(self.old)), 1)
        new = self.control("quince")
        self.assertIsNotNone(new.login(PASSWORD))
        self.assertNotIn("changed in between", util.read_text(new.fleet_path))

    def test_while_the_files_go_to_their_place(self):
        self.sent()
        self.close_old()
        real, moved = util.settle, []

        def settle(src, path):
            if (os.sep + takeover.TAKING + os.sep) in src and (os.sep + takeover.TAKING + os.sep) not in path:
                moved.append(path)
                if len(moved) == 3:
                    raise Cut()
            return real(src, path)
        with mock.patch.object(util, "settle", settle), mock.patch("threading.excepthook", lambda a: None):
            self.taker().start(PASSWORD, "10.8.6.2").join(120)
        self.assertEqual(len(moved), 3)
        self.assertEqual(self.one_can(), charge.ACTING)

    def test_before_the_one_before_is_told(self):
        self.sent()
        self.close_old()
        self.cut_at(takeover, "settle", after=True)
        self.assertEqual(self.one_can(), charge.ACTING)
        self.assertEqual(charge.read(self.old, spare=False)["role"], charge.ACTING)       # it asks when its timer starts it
        self.assertFalse(charge.read(self.new)["free"])

    def test_an_error_before_it_lets_the_control_node_go_on(self):
        self.sent()
        self.close_old()
        with mock.patch.object(takeover, "lay_out", side_effect=OSError("no space left")):
            t = self.take()
        self.assertIn("no space left", t.error)
        self.assertTrue(os.path.exists(self.at("papaya", "runs")))
        self.assertFalse(os.path.exists(self.at("papaya", "back")))
        self.assertEqual(self.start_quince(), charge.SPARE)

    def test_an_error_right_after_the_step_that_decides_is_no_way_back(self):
        """The file is in its place and the disk then says an error: this machine is the control node, whatever was said."""
        self.sent()
        self.close_old()
        real = charge.write

        def write_(*a, **k):
            real(*a, **k)
            raise OSError("input/output error")
        with mock.patch.object(charge, "write", write_):
            self.taker().start(PASSWORD, "10.8.6.2").join(120)
        self.assertEqual(self.starts, [1])
        self.assertEqual(self.one_can(), charge.ACTING)

    def test_the_control_nodes_own_restart_in_the_middle_of_standing_down(self):
        """Its charge says spare, and the open store is still in RAM: the start closes it."""
        self.sent()
        charge.write(self.old, charge.SPARE, 1, "quince")
        write(os.path.join(self.old, "control", "auto.key"), "x")
        takeover.settle(self.old)
        takeover.tidy(self.old)
        self.assertFalse(os.path.exists(os.path.join(self.old, "control", "auto.key")))
        self.assertTrue(self.c.locked())
        self.assertFalse(os.path.lexists(os.path.join(self.old, "fleet.yaml")))

    def test_an_old_takeover_folder_on_a_spare_goes(self):
        takeover.lay_out(self.new, {"fleet.yaml.age": b"x"})
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_SPARE": "1"}):
            self.assertFalse(takeover.settle(self.new))
        self.assertEqual([n for n in os.listdir(self.new) if n != "control"], [])


class TestAController(Net):
    """A desktop app or a command line whose network data still names papaya, after quince took over."""

    def setUp(self):
        super().setUp()
        self.net(quince={"role": "node", "network": {"dhcp": False, "address": "192.168.1.40/24"},
                         "node": self.node("10.8.0.40", "control-spare")})
        write(os.path.join(self.tmp, controlsync.REMOTE), json.dumps({"url": "https://control.kiwi", "name": "desk", "store": "s1"}))
        write(os.path.join(self.tmp, controlsync.CA), "-----BEGIN CERTIFICATE-----\n")         # (written at the join)
        self.enterContext(mock.patch.object(storemod, "keyring_key", return_value="KEY"))
        self.asked = []

    def there(self, answers):
        """{address: "acts", "spare" or "unknown"}; every other one is silent. None: where the name leads."""
        def login(api, name, key, scratch):
            self.asked.append(api.address)
            said = answers.get(api.address, "silent")
            if said != "acts":
                raise util.NamedError(*{"silent": ("control-node-silent", "it does not answer"), "spare": ("not-in-charge", "it is not the control node now"),
                                        "unknown": ("unknown-controller", "it does not know desk")}[said])

        def call(api, method, path, body=None, timeout=None):
            self.assertEqual((method, path), ("GET", "/api/charge"))
            self.assertLessEqual(timeout, 8)            # (a machine that is off costs seconds, not the minute of a login)
            if api.address not in answers:
                raise util.NamedError("control-node-silent", "it does not answer")
            return 200, {"role": charge.ACTING if answers[api.address] == "acts" else charge.SPARE, "number": 1, "name": "x"}
        return mock.patch.multiple(controlsync.Api, login=login, call=call)

    def test_it_finds_the_one_that_took_over(self):
        for before in ("silent", "spare"):          # papaya is off, or it is the spare now and its name still leads there
            self.asked.clear()
            said = {"10.8.0.40": "acts"} if before == "silent" else {None: before, "192.168.1.30": before, "10.8.0.40": "acts"}
            with self.there(said):
                api, _key = controlsync.api_for(self.tmp)
            self.assertEqual((api.address, api.u.hostname), ("10.8.0.40", "control.kiwi"))
            self.assertEqual(self.asked, [None, "10.8.0.40"])       # the name first, then only where the control node is

    def test_it_finds_it_from_the_vpn_once_its_own_data_names_it(self):
        """The network file came from quince, and the name still leads to papaya: until the masters are applied, which goes
        through the control node."""
        self.net(papaya=self.node("10.8.0.30", "control-spare"),
                 quince={"role": "node", "network": {"dhcp": False, "address": "192.168.1.40/24"}, "node": self.node("10.8.0.40", "control")})
        with self.there({None: "spare", "10.8.0.30": "spare", "10.8.0.40": "acts"}):        # (not at home: no LAN address answers)
            self.assertEqual(controlsync.api_for(self.tmp)[0].address, "10.8.0.40")

    def test_a_controller_with_an_address_of_its_own_finds_it_too(self):
        write(os.path.join(self.tmp, controlsync.REMOTE), json.dumps({"url": "https://control.kiwi", "name": "desk", "store": "s1", "address": "192.168.1.30"}))
        with self.there({"192.168.1.40": "acts"}):
            self.assertEqual(controlsync.api_for(self.tmp)[0].address, "192.168.1.40")

    def test_a_spare_that_did_not_take_over_is_no_control_node(self):
        with self.there({"10.8.0.40": "spare", "192.168.1.40": "spare"}), self.assertRaisesRegex(util.KiwiError, "does not answer"):
            controlsync.api_for(self.tmp)
        self.assertEqual(self.asked, [None])

    def test_an_unknown_controller_asks_nobody_else(self):
        with self.there({None: "unknown"}), self.assertRaisesRegex(util.KiwiError, "does not know"):
            controlsync.api_for(self.tmp)
        self.assertEqual(self.asked, [None])

    def test_a_machine_that_is_not_in_charge_says_so(self):
        api = controlsync.Api("https://control.example.net")
        answer = mock.Mock(status=409, read=lambda: b'{"error":"not-in-charge","charge":"quince","url":"https://control-spare.kiwi"}')
        with mock.patch.object(api, "_connection", return_value=mock.Mock(getresponse=lambda: answer)):
            for call in (lambda: api.login("desk", "KEY", self.tmp), lambda: api.call("POST", "/api/settings", {})):
                with self.assertRaisesRegex(util.KiwiError, "^quince is the control node now: https://control-spare.kiwi$") as e:
                    call()
                self.assertTrue(util.named(e.exception, "not-in-charge"))
        answer = mock.Mock(status=503, read=lambda: b'{"error":"starting"}')
        with mock.patch.object(api, "_connection", return_value=mock.Mock(getresponse=lambda: answer)), \
                self.assertRaisesRegex(util.KiwiError, "control.example.net is starting: try again"):
            api.call("GET", "/api/status")

    def test_the_word_that_the_other_one_is_gone_gets_through_to_a_replaced_one(self):
        sent = []

        def call(api, method, path, body=None, timeout=None):
            sent.append((path, body))
            return (200, {"again": True}) if path == "/api/charge/again" else (200, {"challenge": "QQ=="})
        with mock.patch.object(controlsync.Api, "call", call), mock.patch.object(storemod, "decrypt_file", return_value=b"T"):
            self.assertTrue(controlsync.gone_api(self.tmp))
            controlsync.api_for(self.tmp)
        self.assertEqual(sent, [("/api/controller/hello", {"name": "desk", "again": True, "can": ["store-open"]}),
                                ("/api/charge/again", {}), ("/api/controller/hello", {"name": "desk", "can": ["store-open"]})])

    def test_the_spare_speaks_for_a_silent_control_node(self):
        """What Kiwi Server's Controllers draws while the control node is off: Take over."""
        import contextlib
        import io
        from kiwiserver import cli
        args = mock.Mock(fleet=os.path.join(self.tmp, "fleet.yaml"), link=None, gone=False, porcelain=True)
        silent = util.NamedError("control-node-silent", "the control node does not answer")
        env = {"KIWI_SERVER_MODULES": modules_with_spare(self.tmp)} if spare.MODULE not in modmod.discover().modules else {}

        def asked(says, why=silent):
            out = io.StringIO()
            with mock.patch.dict(os.environ, env), mock.patch.object(cli, "to_control_node", return_value=True), \
                    mock.patch.object(controlsync, "spare_api", side_effect=why), mock.patch.object(controlsync, "spare_way"), \
                    mock.patch.object(controlsync, "spare_says", return_value=says), contextlib.redirect_stdout(out):
                cli.control_spare(args, self.tmp, None)
            return json.loads(out.getvalue())
        got = asked({"spare": True, "name": "quince", "copy_at": time.time() - 300})
        self.assertEqual((got["machine"], got["silent"], got["ready"], got["url"]), ("quince", True, True, "https://control-spare.kiwi"))
        self.assertIn("last heard from it 5 min ago", got["words"])
        got = asked({"spare": True, "name": "quince", "copy_at": None})
        self.assertFalse(got["ready"])
        self.assertIn("no usable copy", got["words"])
        # the control node was replaced, and the one that did it is silent: the button for a person who has looked stays
        from kiwiserver import ui
        got = asked({}, util.NamedError("not-in-charge", "quince is the control node now: https://control-spare.kiwi"))
        self.assertIn("spare-gone", json.dumps(ui.spare_parts(got)))
        self.assertIn("quince is the control node now", json.dumps(ui.spare_parts(got)))
        args.link = "off"                           # a change is the control node's to make
        with self.assertRaisesRegex(util.KiwiError, "does not answer"):
            asked({"spare": True, "copy_at": 5})

    def test_the_command_in_a_network_whose_admins_have_accounts(self):
        """This controller's key first, the recovery key where that cannot: typed, or a line of Kiwi Server's. No password there."""
        from kiwiserver import cli
        args, asked = mock.Mock(fleet=os.path.join(self.tmp, "fleet.yaml"), force=True), []
        write(os.path.join(self.tmp, "control", "remote"), json.dumps({"url": "https://control.kiwi", "name": "laptop", "store": "abc"}))
        env = {"KIWI_SERVER_MODULES": modules_with_spare(self.tmp)} if spare.MODULE not in modmod.discover().modules else {}
        api = mock.Mock(opening=lambda path, key, network: {"gen": key, "key": network}, call=lambda _m, _p, body, **_k: (asked.append(body), (202, {"ticket": "t"}))[1])

        def run(line, known, tty=False, accounts=True):
            asked.clear()
            api.login = mock.Mock(side_effect=None if known else util.NamedError("unknown-controller", "not known"))
            with mock.patch.dict(os.environ, env), mock.patch.object(cli.sys, "stdin", mock.Mock(isatty=lambda: tty, readline=lambda: line + "\n")), \
                    mock.patch.object(controlsync, "spare_way", return_value=api), mock.patch.object(cli.getpass, "getpass", lambda q: "typed at " + q), \
                    mock.patch.object(controlsync, "spare_says", side_effect=[{"spare": True, **({"accounts": True} if accounts else {})}, {}]), \
                    mock.patch.object(charge, "ask", lambda *a, **k: {"role": charge.ACTING, "name": "quince"}), contextlib.redirect_stderr(None), \
                    contextlib.redirect_stdout(None):
                cli.control_take_over(args, self.tmp, "its key")
            return asked
        self.assertEqual(run("", True), [{"gen": "its key", "key": "abc", "anyway": True}])
        self.assertEqual(api.login.call_args.kwargs, {"spare": True})
        self.assertEqual(run("", True, tty=True), [{"gen": "its key", "key": "abc", "anyway": True}])
        self.assertEqual(run("AGE-SECRET-KEY-1X", True), [{"recovery": "AGE-SECRET-KEY-1X", "anyway": True}])
        self.assertEqual(run("", False, tty=True), [{"recovery": "typed at recovery key: ", "anyway": True}])
        with self.assertRaisesRegex(util.KiwiError, "Enter the recovery key"):
            run("", False)
        self.assertEqual(run("", True, tty=True, accounts=False), [{"password": "typed at network password: ", "anyway": True}])
        self.assertEqual(run("pw", True, accounts=False), [{"password": "pw", "anyway": True}])
        # a shared controller is known there, and has no key of its own to the store: the recovery key, as for one that is not known
        given, api.opening = api.opening, mock.Mock(side_effect=util.NamedError("no-opening-key", "This device cannot open the store."))
        self.assertEqual(run("", True, tty=True), [{"recovery": "typed at recovery key: ", "anyway": True}])
        api.opening = given
        os.remove(os.path.join(self.tmp, "control", "remote"))          # (a copy that belongs to no control node here, with --identity)
        self.assertEqual(run("", True, tty=True), [{"recovery": "typed at recovery key: ", "anyway": True}])
        with mock.patch.dict(os.environ, env), mock.patch.object(cli.sys, "stdin", mock.Mock(isatty=lambda: False, readline=lambda: "AGE-SECRET-KEY-1X\n")), \
                mock.patch.object(controlsync, "spare_way", return_value=api), mock.patch.object(controlsync, "spare_says", return_value={}):
            asked.clear()
            with self.assertRaisesRegex(util.KiwiError, "did not answer"):
                cli.control_take_over(args, self.tmp, None)
            self.assertEqual(asked, [])                                 # (which key it takes is not known: nothing goes there)

    def test_take_over_believes_only_the_spares_own_word(self):
        """The connection that breaks while it takes over is no success."""
        import io
        from kiwiserver import cli
        args = mock.Mock(fleet=os.path.join(self.tmp, "fleet.yaml"), force=False)
        said = {"role": charge.SPARE, "number": 0, "name": "quince", "acts": False, "unsent": []}
        clock = iter(range(0, 100000, 50))
        env = {"KIWI_SERVER_MODULES": modules_with_spare(self.tmp)} if spare.MODULE not in modmod.discover().modules else {}
        with mock.patch.dict(os.environ, env), mock.patch.object(cli.sys, "stdin", mock.Mock(isatty=lambda: False, readline=lambda: "x\n")), \
                mock.patch.object(controlsync, "spare_way"), mock.patch.object(controlsync, "take_over"), \
                mock.patch.object(controlsync, "spare_says", side_effect=itertools.cycle([{"spare": True}, {}])), mock.patch.object(cli.time, "sleep"), \
                mock.patch.object(cli.time, "monotonic", lambda: next(clock)), mock.patch.object(charge, "ask", lambda *a, **k: said):
            with self.assertRaisesRegex(util.KiwiError, "quince does not say that it is the control node"):
                cli.control_take_over(args, self.tmp, None)
            said = {"role": charge.ACTING, "number": 1, "name": "quince", "acts": False, "unsent": [], "url": "https://control-spare.kiwi"}
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                cli.control_take_over(args, self.tmp, None)
            self.assertIn("quince is the control node now. Its page: https://control-spare.kiwi", out.getvalue())     # (where it answers now)
            # the control page's name still leads to the one before, which answers as the spare
            there = {"192.168.1.40": said, None: dict(said, role=charge.SPARE)}
            with mock.patch.object(charge, "ask", lambda urls, at, ca, timeout=8: next((there[a] for a in at if a in there), None)), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                cli.control_take_over(args, self.tmp, None)


class TestTheDrill(unittest.TestCase):
    """tests/drills/control-takeover.py against two made-up machines: it passes when one acts, and sees when both do."""

    def setUp(self):
        import importlib.util
        sys.path.insert(0, os.path.join(ROOT, "tests", "drills"))
        self.addCleanup(sys.path.remove, os.path.join(ROOT, "tests", "drills"))
        at = importlib.util.spec_from_file_location("control_takeover", os.path.join(ROOT, "tests", "drills", "control-takeover.py"))
        self.mod = importlib.util.module_from_spec(at)
        at.loader.exec_module(self.mod)
        self.says = {"papaya": self.word(charge.ACTING, 0, "papaya", True), "quince": self.word(charge.SPARE, 0, "papaya", False)}
        self.done, self.taken, self.opened, self.late = [], [], [], []

    def machine(self, name):
        """What the drill reads on a machine over SSH: its clock (papaya's is an hour ahead), its records of its jobs."""
        def run(script, timeout=300):
            if script.startswith("date"):
                return 0, "%d" % (time.time() + 3600 * (name == "papaya"))
            before = {"id": "a1", "action": "backup", "state": "ok", "started": time.time() + 3600 - 900}
            jobs = [before] + self.late if name == "papaya" else [{"id": "b1", "action": "apply", "state": "ok", "started": time.time()},
                                                                  {"id": "b2", "action": "status", "state": "waiting", "started": None}]
            return 0, "a note of ssh's\n" + "".join(json.dumps(j) + "\n\n" for j in jobs) + "end"
        return mock.Mock(run=run, out=lambda script, timeout=300: run(script)[1], host=mock.Mock(role_settings={"docker_dir": "/srv"}))

    @staticmethod
    def word(role, number, name, acts):
        return {"role": role, "number": number, "name": name, "acts": acts}

    def over(self, acts=True):
        self.says.update(quince=self.word(charge.ACTING, 1, "quince", acts), papaya=self.word(charge.SPARE, 1, "quince", False))

    def drill(self, take, lost=False, refuses=True, fed=True, **how):
        mod, test = self.mod, self

        def kiwi(*args, **_k):
            test.done.append(args)
            now = "papaya" if test.says["papaya"]["role"] == charge.SPARE else "quince"
            state = {"machine": now, "sent": time.time() - 20 if fed or now == "quince" else 0}         # (as Control.spare_state says it)
            state["level"], state["words"] = spare.said(state)
            note = ":: the control node answers at 10.8.0.40: its name does not lead there"
            return (0, [json.dumps(state), note]) if args[1] == "spare" else (1 if lost else 0, [])

        def takes(_self, force=False):
            test.taken.append(1)
            return take(len(test.taken))

        def opens(api, method, path, body=None, timeout=None):
            test.opened.append((method, path, body))
            test.over()                     # (it asks the others once its data is open)
            return 200, {"open": True}
        d = mod.Drill("/x/fleet.yaml", "papaya", "quince", ["gate"], "pw", {"urls": ["https://control.kiwi"], "papaya": [], "quince": []},
                      {n: self.machine(n) for n in ("papaya", "quince")})
        d.ask = lambda n: self.says.get(n)
        d.refuses = lambda n: refuses and self.says[n]["role"] == charge.SPARE
        # (what the network has and who logs in are read from a real network, in the lab: here the same before and after)
        d.data, d.logins = lambda: {("secrets", "x"): "1"}, lambda: None
        with mock.patch.object(mod, "kiwi", kiwi), mock.patch.object(mod, "say"), mock.patch.object(mod.Drill, "take", takes), \
                mock.patch.object(mod.controlsync, "api_for", lambda folder: (mock.Mock(call=lambda *a, **k: opens(None, *a, **k)), "KEY")), \
                mock.patch.object(mod.socket, "getaddrinfo"), mock.patch.object(mod.charge, "ask", lambda urls, at, ca, **k: self.says["quince"]), \
                mock.patch.object(mod, "wait", lambda check, limit, every=5: 1 if check() else None), mock.patch.object(mod.time, "sleep"):
            d.run(**how)
        return d.fails

    def ends(self, code=0):
        return mock.Mock(wait=lambda *a: code)

    def opens(self):
        """The drill's calls that open the store (beside them it looks whether a login works)."""
        return [x for x in self.opened if x[1] == "/api/store/open"]

    def test_it_passes_and_fails(self):
        self.assertEqual(self.drill(lambda n: self.over() or self.ends()), 0)
        self.assertIn(("control", "run", "/x/fleet.yaml", "apply", "quince", "papaya", "gate"), self.done)
        self.setUp()
        self.assertEqual(self.drill(lambda n: self.over() or self.ends(), lost=True), 1)      # (the pull is in data(), the lab's)
        self.setUp()
        self.assertEqual(self.drill(lambda n: self.over() or self.ends(), refuses=False), 1)
        self.setUp()
        self.assertEqual(self.drill(lambda n: self.over() or self.ends(), fed=False), 1)

    def test_a_job_that_the_old_one_started_afterwards_is_seen(self):
        for late, wrong in (({"id": "a2", "action": "backup", "state": "ok", "started": time.time() + 3600 + 60}, 1),
                            ({"id": "a2", "action": "backup", "state": "waiting", "started": None}, 0), ({"id": "b1", "started": 5}, 1)):
            self.setUp()
            self.late = [late]
            self.assertEqual(self.drill(lambda n: self.over() or self.ends()), wrong, late)
        self.setUp()
        gone = mock.Mock(run=lambda *a: (255, "no route to host"), out=lambda *a: "no route to host")
        with mock.patch.object(self, "machine", lambda name: gone):         # a machine that cannot be read proves nothing
            self.assertEqual(self.drill(lambda n: self.over() or self.ends()), 1)

    def test_a_replaced_one_that_still_answers_is_seen(self):
        d = self.mod.Drill("/x/fleet.yaml", "papaya", "quince", [], "pw", {"urls": ["https://control.kiwi"], "papaya": ["10.8.0.30"]})
        no = self.mod.util.NamedError("not-in-charge", "quince is the control node now")
        for say, right in (([no, no], True), ([no, (401, {})], False), ([(401, {})], False), ([self.mod.KiwiError("does not answer")] * 2, False)):
            with mock.patch.object(self.mod.controlsync.Api, "call", side_effect=say):
                self.assertEqual(d.refuses("papaya"), right, say)

    def test_it_sees_two_that_act(self):
        def both(_n):
            self.says["quince"] = self.word(charge.ACTING, 1, "quince", True)
            return self.ends()
        self.assertGreaterEqual(self.drill(both), 3)

    def test_a_job_cut_by_a_takeover_counts_by_its_end_in_the_audit_log(self):
        """The lab, 25 Dec 2026: the record of a job that a forced takeover cut was in the old one's memory; the new one writes
        its end into the audit log (Control.say_cut_before), and the drill takes that."""
        d = self.mod.Drill("/x/fleet.yaml", "papaya", "quince", ["gate"], "pw", {"urls": [], "papaya": [], "quince": []},
                           {n: self.machine(n) for n in ("papaya", "quince")})
        for entries, fails in (([{"job": "c9", "what": "apply"}, {"job": "c9", "what": "apply", "result": "restarted", "left": ["gate"]}], 0),
                               ([{"job": "c9", "what": "apply"}], 1)):
            d.fails = 0
            with mock.patch.object(self.mod, "say"), mock.patch.object(self.mod.controlsync, "activity_api", lambda folder: {"entries": entries}), \
                    mock.patch.object(self.mod, "wait", lambda check, limit, every=5: 1 if check() else None):
                d.named("c9")
            self.assertEqual(d.fails, fails, entries)
        d.fails = 0
        with mock.patch.object(self.mod, "say"), mock.patch.object(self.mod.controlsync, "activity_api", mock.Mock(side_effect=AssertionError)), \
                mock.patch.object(self.mod, "wait", lambda check, limit, every=5: 1 if check() else None):
            d.named("a1")               # (on record on the old one: ended there)
        self.assertEqual(d.fails, 0)

    def test_two_answers_of_different_moments_are_not_two_that_act(self):
        watch = self.mod.Watch(None, ("papaya", "quince"))
        turns = iter(["papaya", "quince", "", "quince"])      # (papaya answered, handed over, then quince answered; then both again)

        def ask(name):
            return self.word(charge.ACTING, 1, name, True) if next(turns) == name else self.word(charge.SPARE, 1, "quince", False)
        watch.ask = ask
        with mock.patch.object(self.mod, "say"):
            watch.look()
        self.assertEqual(watch.both, [])

    def test_a_power_cut_before_the_deciding_step_is_followed_by_a_second_takeover(self):
        def take(n):
            if n == 1:
                return self.ends(1)         # cut off: papaya goes on
            self.over()
            return self.ends()
        self.assertEqual(self.drill(take, cut=1, reset="true"), 0)
        self.assertEqual((len(self.taken), self.opens()), (2, []))

    def test_a_power_cut_after_it_takes_a_login_there(self):
        def take(_n):
            self.over(acts=False)           # it is the control node, and its store is closed: it starts nothing
            return self.ends(1)
        self.assertEqual(self.drill(take, cut=1, reset="true"), 0)
        self.assertEqual((len(self.taken), self.opens()), (1, [("POST", "/api/store/open", {"password": "pw"})]))

    def test_a_command_that_hangs_is_ended(self):
        p = mock.Mock(wait=mock.Mock(side_effect=subprocess.TimeoutExpired("x", 1)))
        d = self.mod.Drill("/x/fleet.yaml", "papaya", "quince", [], "pw", {"urls": []})
        self.assertIsNone(d.ended(p, 1))
        p.kill.assert_called_once_with()


@unittest.skipUnless(_have_web(), "fastapi or uvicorn not installed")
class TestTheSparesPage(unittest.TestCase):
    """Take over on the spare's own page and over its API (what the phone app calls)."""

    def setUp(self):
        import tempfile
        from kiwiserver import spareweb
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.taken, self.raises = [], None

        def start(password, address, anyway=False):
            if self.raises:
                raise self.raises
            self.taken.append((password, anyway))
        self.taker = mock.Mock(start=start, state=lambda: {"taking": bool(self.taken), "step": "Asking papaya", "error": "", "busy": ""})
        self.enterContext(mock.patch.dict(os.environ, {"KIWI_CONTROLLER_LANS": "", "KIWI_CONTROL_HOST": "quince"}))
        self.got = {"control": "papaya", "url": "https://control.kiwi", "page": "https://control-spare.kiwi", "at": 1766400000, "wrong": "", "dir": self.tmp}
        self.enterContext(mock.patch.object(spare, "received", lambda folder: self.got))
        self.enterContext(mock.patch.object(spare, "about", lambda folder: self.got or {}))
        self.make = lambda: serve_app(self, spareweb.make_app(os.path.join(self.tmp, "fleet.yaml"), taker=self.taker), log_level="error")[1]
        self.port = self.make()

    def ask(self, method, path, body=None, kind="application/json", head=None):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(c.close)
        c.request(method, path, body, dict({"Content-Type": kind}, **(head or {})))
        r = c.getresponse()
        return r.status, r.read().decode()

    def test_where_admins_have_accounts(self):
        """The recovery key on the page, and never a password."""
        write(os.path.join(self.tmp, "control", "open.json"), "{}")
        self.assertIs(json.loads(self.ask("GET", "/api/spare")[1])["accounts"], True)
        body = self.ask("GET", "/")[1]
        self.assertIn('name="recovery"', body)
        self.assertNotIn('name="password"', body)
        self.assertNotIn("Network password", body)
        csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
        self.taker.start = mock.Mock(side_effect=util.NamedError("wrong-password", "The key did not open the store."))
        form = {"csrf": csrf, "recovery": "AGE-SECRET-KEY-1X", "password": "ignored"}
        status, body = self.ask("POST", "/take", urllib.parse.urlencode(form), "application/x-www-form-urlencoded")
        self.assertEqual((status, "The key did not open the store." in body, "AGE-SECRET" in body), (403, True, False))
        self.taker.start = mock.Mock()
        self.assertEqual(self.ask("POST", "/take", urllib.parse.urlencode(dict(form, anyway="1")), "application/x-www-form-urlencoded")[0], 303)
        self.taker.start.assert_called_once_with(address="127.0.0.1", anyway=True, recovery="AGE-SECRET-KEY-1X")
        # a password typed there, or sent by a program: the sentence, and no 403 of a wrong one
        self.taker.start = mock.Mock(side_effect=util.NamedError("recovery-key-asked", "Admins log in with accounts here. Enter the recovery key."))
        status, body = self.ask("POST", "/take", urllib.parse.urlencode(dict(form, recovery="a password")), "application/x-www-form-urlencoded")
        self.assertEqual((status, "Admins log in with accounts here. Enter the recovery key." in body), (409, True))
        status, body = self.ask("POST", "/api/spare/take", json.dumps({"password": "a password"}))
        self.assertEqual((status, json.loads(body)), (409, {"error": "Admins log in with accounts here. Enter the recovery key."}))
        silent = {"machine": "quince", "silent": True, "ready": True}
        for accounts, field in ((True, ("Recovery key", None)), (False, ("Network password", True))):
            form = next(p for p in ui.spare_parts(dict(silent, accounts=accounts)) if p["kind"] == "form")
            self.assertEqual([(f["label"], f.get("required")) for f in form["fields"]], [field])

    def test_a_challenge_is_made_for_four_at_once(self):
        """Each one runs age for somebody who has proved nothing yet: the fifth waits its turn, and a take-over goes on."""
        self.enterContext(mock.patch.object(util, "proxies", lambda: {"127.0.0.1"}))
        go, inside = threading.Event(), threading.Semaphore(0)
        self.addCleanup(go.set)

        def challenge(_name):
            inside.release()
            go.wait(10)
            return b"sealed"
        self.taker.challenge = challenge
        got, body = [], json.dumps({"name": "laptop"})
        threads = [threading.Thread(target=lambda: got.append(self.ask("POST", "/api/spare/hello", body)[0]), daemon=True) for _ in range(4)]
        for t in threads:
            t.start()
        for _ in threads:
            self.assertTrue(inside.acquire(timeout=10))
        with mock.patch.object(web, "HELLO_WAIT", 0.3):
            self.assertEqual(self.ask("POST", "/api/spare/hello", body)[0], 429)
        other = threading.Thread(target=lambda: got.append(self.ask("POST", "/api/spare/hello", body, head={"X-Real-IP": "10.9.1.6"})[0]), daemon=True)
        other.start()                                                           # (four of one address keep nobody else waiting)
        self.assertTrue(inside.acquire(timeout=5))
        self.assertEqual(self.ask("POST", "/api/spare/take", json.dumps({"password": "x"}))[0], 202)
        go.set()
        for t in [*threads, other]:
            t.join(10)
        self.assertEqual(got, [200] * 5)
        self.assertEqual(self.ask("POST", "/api/spare/hello", body)[0], 200)

    def test_over_the_api(self):
        for body in ({"recovery": "x"}, {"gen": "y", "key": "z"}):
            code, text = self.ask("POST", "/api/spare/take", json.dumps(body))
            self.assertEqual((code, json.loads(text)), (400, {"error": "a JSON object: {password, anyway}"}))
        for wrong in ("x", "[]", "{}", json.dumps({"password": 5})):
            self.assertEqual(self.ask("POST", "/api/spare/take", wrong)[0], 400, wrong)
        for name, status in (("wrong-password", 403), ("too-many-tries", 429), ("taking-over", 409)):
            self.raises = util.NamedError(name, "no: " + name)
            code, text = self.ask("POST", "/api/spare/take", json.dumps({"password": "x"}))
            self.assertEqual((code, json.loads(text)["error"]), (status, "no: " + name))
        self.raises = util.KiwiError("no network data came here yet")
        self.assertEqual(self.ask("POST", "/api/v1/spare/take", json.dumps({"password": "x"}))[0], 409)
        self.assertEqual(self.taken, [])
        self.raises = None
        status, text = self.ask("POST", "/api/spare/take", json.dumps({"password": "pw", "anyway": "yes"}))
        self.assertEqual(status, 202)
        self.assertEqual(self.taken, [("pw", False)])                       # (only true is true)
        got = json.loads(text)
        ticket = got.pop("ticket")
        self.assertEqual(got, {"taking": True, "url": "https://control-spare.kiwi"})        # where to go on
        # how it goes: for who started it. It names machines
        small = {"spare": True, "name": "quince", "copy_at": 1766400000}
        said = lambda token: json.loads(self.ask("GET", "/api/spare", head={"Authorization": "Bearer " + token})[1])      # noqa: E731
        self.assertEqual(said(ticket), dict(small, taking=True, step="Asking papaya", error="", busy=""))
        for token in ("", "x", ticket + "x"):
            self.assertEqual(said(token), small)

    def test_without_a_login_it_says_three_things(self):
        for path in ("/api/spare", "/api/v1/spare"):
            self.assertEqual(json.loads(self.ask("GET", path)[1]), {"spare": True, "name": "quince", "copy_at": 1766400000})
        self.got["wrong"] = "secrets.age is damaged"        # nobody can take over with it: no copy
        self.assertEqual(json.loads(self.ask("GET", "/api/spare")[1]), {"spare": True, "name": "quince", "copy_at": None})
        self.got = None
        self.assertEqual(json.loads(self.ask("GET", "/api/spare")[1]), {"spare": True, "name": "quince", "copy_at": None})

    def test_whatever_reads_or_changes_the_network_is_refused_by_name(self):
        said = {"error": "not-in-charge", "charge": "papaya", "url": "https://control.kiwi"}
        for method, path in (("GET", "/?format=json"), ("GET", "/machines?format=json"), ("GET", "/api/status"), ("POST", "/api/settings"), ("POST", "/api/v1/jobs"), ("PUT", "/api/fleet"), ("POST", "/api/controller/hello"),
                             ("POST", "/api/client/invite"), ("GET", "/api/v1/events"), ("GET", "/scim/v2/Users"), ("PATCH", "/scim/v2/Users/x")):
            status, text = self.ask(method, path, "{}", head={"Host": "control-spare.kiwi"})
            self.assertEqual((status, json.loads(text)), (409, said), path)
        status, text = self.ask("GET", "/", head={"Host": "control-spare.kiwi", "Accept": "application/json"})       # (where Kiwi begins)
        self.assertEqual((status, json.loads(text)), (409, said))
        self.assertIn("Take over", self.ask("GET", "/", head={"Accept": "text/html"})[1])
        # just replaced, and the name still leads here: the one in charge answers at the other name
        charge.write(self.tmp, charge.SPARE, 1, "quince")
        self.assertEqual(json.loads(self.ask("GET", "/api/status", head={"Host": "control.kiwi"})[1]),
                         {"error": "not-in-charge", "charge": "quince", "url": "https://control-spare.kiwi"})
        got = json.loads(self.ask("GET", "/api/charge", head={"Host": "control.kiwi"})[1])
        self.assertEqual((got["role"], got["acts"], got["url"], got["taking"]), (charge.SPARE, False, "https://control-spare.kiwi", False))
        for method, path in (("POST", "/api/report"), ("GET", "/api/pieces/role"), ("POST", "/api/v1/client/report"), ("GET", "/api/client/ca")):
            self.assertEqual(self.ask(method, path)[0], 421, path)          # an agent goes on to its next address

    def test_an_address_that_nobody_told_it_is_left_out(self):
        """Replaced with a damaged note, before a first word of the one that took over."""
        self.got = None
        charge.write(self.tmp, charge.SPARE, 1, "quince")
        for path in ("/", "/api/status"):
            status, text = self.ask("GET", path, head={"Host": "control.kiwi", "Accept": "application/json"})
            self.assertEqual((status, json.loads(text)), (409, {"error": "not-in-charge", "charge": "quince"}))
        self.assertNotIn("url", json.loads(self.ask("GET", "/api/charge", head={"Host": "control.kiwi"})[1]))

    def test_on_the_page(self):
        form = "application/x-www-form-urlencoded"
        self.raises = util.NamedError("wrong-password", "wrong password")
        status, text = self.ask("POST", "/take", "password=x&csrf=" + self.token(), form)
        self.assertEqual(status, 403)
        self.assertIn("Wrong password", text)
        self.raises = None
        self.assertEqual(self.ask("POST", "/take", "password=pw&anyway=1&csrf=" + self.token(), form)[0], 303)
        self.assertEqual(self.taken, [("pw", True)])
        self.assertIn("Taking over: Asking papaya", self.ask("GET", "/")[1])

    def token(self):
        import re
        got = re.search(r'name="csrf" value="(\w{20,})"', self.ask("GET", "/")[1])
        self.assertIsNotNone(got, "the form has no token")
        return got.group(1)

    def test_a_takeover_is_asked_for_on_its_own_page(self):
        """As the control page: a form of its own with its token, and nothing that another page sends."""
        form, js, own = "application/x-www-form-urlencoded", json.dumps({"password": "pw", "anyway": True}), "127.0.0.1:%d" % self.port
        token = self.token()
        good = "password=pw&csrf=" + token
        for site, origin in (("cross-site", "https://news.example"), ("same-site", "https://paste.kiwi"), ("cross-site", "null"),
                             (None, "https://news.example")):
            head = {k: v for k, v in (("Sec-Fetch-Site", site), ("Origin", origin)) if v}
            self.assertEqual(self.ask("POST", "/take", good, form, head)[0], 403, head)
            self.assertEqual(self.ask("POST", "/api/spare/take", js, head=head)[0], 403, head)
        for body in ("password=pw", "password=pw&csrf=", "password=pw&csrf=" + "0" * len(token)):
            self.assertEqual(self.ask("POST", "/take", body, form, {"Origin": "null"})[0], 403, body)       # (a browser that names no site)
        for kind in ("text/plain", form, "application/json-x", ""):
            self.assertEqual(self.ask("POST", "/api/spare/take", js, kind)[0], 415, kind)
        self.assertEqual(self.taken, [])
        # its own page: the proxy's "no-referrer" makes the Origin of its own form "null"
        for head in ({"Sec-Fetch-Site": "same-origin", "Origin": "null"}, {"Origin": "http://" + own}, {"Origin": "null"}, {}):
            self.assertEqual(self.ask("POST", "/take", good, form, head)[0], 303, head)
        self.assertEqual(self.ask("POST", "/api/spare/take", js, "application/json; charset=utf-8")[0], 202)

    def test_no_password_from_the_lan(self):
        """As on the control page: the page and its password on the VPN only. How it is may be read (a controller asks)."""
        with mock.patch.dict(os.environ, {"KIWI_CONTROLLER_LANS": "127.0.0.0/8"}):
            self.port = self.make()
        self.assertEqual(self.ask("POST", "/api/spare/take", json.dumps({"password": "pw"}))[0], 403)
        self.assertEqual(self.ask("POST", "/take", "password=pw", "application/x-www-form-urlencoded")[0], 403)
        self.assertEqual(self.ask("GET", "/")[0], 403)
        self.assertEqual(self.ask("POST", "/api/report", "x")[0], 421)      # (an agent goes on to its next address)
        self.assertEqual([self.ask("GET", x)[0] for x in ("/api/charge", "/api/spare", "/healthz")], [200, 200, 200])
        self.assertEqual(self.taken, [])


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestAReplacedControlNode(Two):
    """The control page of papaya, from the moment it knows that quince took over."""

    def setUp(self):
        super().setUp()
        from kiwiserver import web
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: "phone" if t == "tok" else None))
        self.enterContext(mock.patch.object(self.c, "report", lambda *a: ""))
        self.enterContext(mock.patch.object(self.c, "client_report", lambda *a: ""))
        _server, self.port = serve_app(self, web.make_app(self.c), log_level="error")

    def ask(self, method, path, body="", token="tok", **head):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        self.addCleanup(c.close)
        c.request(method, path, body, dict({"Authorization": "Bearer " + token} if token else {}, **head))
        r = c.getresponse()
        return r.status, r.read().decode()

    REFUSED = {"error": "not-in-charge", "charge": "quince", "url": "https://control-spare.kiwi"}

    def replaced(self):
        charge.note_holder(self.old, "quince", ["https://control-spare.kiwi", "https://control.kiwi"], ["10.8.0.40"])
        self.c.charge.over, self.c._looked = (1, "quince"), True

    def test_a_read_a_write_and_a_job_are_refused_by_name(self):
        reads, writes = (("GET", "/api/status"), ("GET", "/api/machines"), ("GET", "/api/v1/events"), ("GET", "/api/fleet"), ("GET", "/api/spare"), ("GET", "/scim/v2/Users")), \
            (("POST", "/api/settings", {"machine": "gate", "settings": {}}), ("PUT", "/api/fleet", {}), ("POST", "/api/spare", {"machine": ""}),
             ("POST", "/api/client/invite", {}), ("POST", "/api/controller/hello", {"name": "phone"}), ("POST", "/api/jobs", {"action": "status", "hosts": []}))
        self.assertEqual(self.ask("GET", "/api/status")[0], 200)
        before = util.read_text(self.c.fleet_path)
        self.replaced()
        with mock.patch.object(self.c, "start") as start:
            for token in ("tok", ""):
                for method, path, *body in reads + writes:
                    status, text = self.ask(method, path, json.dumps(body[0]) if body else "", token, Host="control.kiwi")
                    self.assertEqual((status, json.loads(text)), (409, self.REFUSED), path)
        start.assert_not_called()
        self.assertEqual(util.read_text(self.c.fleet_path), before)
        # asked at the spare's name, which leads here once the names moved: the other one is in charge at the page's
        self.assertEqual(json.loads(self.ask("GET", "/api/status", Host="control-spare.kiwi")[1])["url"], "https://control.kiwi")
        self.assertEqual(json.loads(self.ask("GET", "/api/charge", token="", Host="control.kiwi")[1])["url"], self.REFUSED["url"])

    def test_the_pages_as_data_and_their_forms_too(self):
        from kiwiserver import web
        self.replaced()
        status, text = self.ask("GET", "/machines", Accept="application/json")          # (what the phone app draws)
        self.assertEqual((status, json.loads(text)["error"]), (409, "not-in-charge"))
        self.assertEqual(self.ask("GET", "/play/", Accept="application/json")[0], 409)
        # a program that only shows its token gets no old page, document or backup either; a browser may read and is told
        for path in ("/machines", "/settings/documents.zip", "/backups/network.tar"):
            status, text = self.ask("GET", path, Host="control.kiwi")
            self.assertEqual((status, json.loads(text)), (409, self.REFUSED), path)
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        for path in ("/run", "/hosts/gate/settings", "/controllers/spare", "/refresh"):
            self.assertEqual(self.ask("POST", path, "x=1", "", **form)[0], 303, path)       # to Controllers, which says why
        status, text = self.ask("GET", "/controllers", token="", Cookie="%s=%s" % (web.COOKIE, self.c.login(PASSWORD)))
        self.assertEqual(status, 200)
        self.assertIn("quince is the control node now", text)
        self.assertIn("Other is off", text)
        self.assertEqual(self.ask("POST", "/login", "password=x", "", **form)[0], 200)      # (the login page: a wrong password)

    def test_a_program_without_a_login_is_told_so(self):
        """A page's path with a token that ended led to the login page, 303; the API says 401."""
        for path in ("/", "/machines", "/controllers", "/hosts/gate", "/api/status"):
            for token, head in (("ended", {}), ("ended", {"Accept": "application/json"}), ("", {"Accept": "application/json"})):
                self.assertEqual(self.ask("GET", path, "", token, **head), (401, '{"error":"log in"}'), (path, token, head))
        self.assertEqual(self.ask("GET", "/machines", token="", Accept="text/html")[0], 303)             # a browser: to the login page
        self.assertEqual(self.ask("GET", "/machines", Accept="application/json")[0], 200)

    def test_while_its_last_jobs_end_it_says_who_is_in_charge_and_has_not_stood_down(self):
        """A program hears the spare's answer at once. quince, which took over, must not: it acts by itself as soon as papaya
        says that it is the spare, and papaya's last jobs still run."""
        mine = json.loads(self.ask("GET", "/api/charge", token="", Host="control.kiwi")[1])
        self.assertEqual((mine["role"], mine["name"], "ending" in mine), (charge.ACTING, "papaya", False))
        self.replaced()
        said = json.loads(self.ask("GET", "/api/charge", token="", Host="control.kiwi")[1])
        still = {k: mine[k] for k in ("role", "number", "name")}
        self.assertEqual(said, {"role": charge.SPARE, "number": 1, "name": "quince", "acts": False, "unsent": [], "version": VERSION, "ending": still,
                                "url": "https://control-spare.kiwi"})
        ca = os.path.join(self.tmp, "ca.pem")
        write(ca, "-----BEGIN CERTIFICATE-----\n")
        with mock.patch.object(controlsync.Api, "call", lambda *a, **k: (200, said)):
            heard = charge.ask(["https://control.kiwi"], [], ca)
        self.assertEqual({k: heard[k] for k in still}, still)
        with mock.patch.object(controlsync.Api, "call", lambda *a, **k: (200, dict(said, ending="x"))):
            self.assertIsNone(charge.ask(["https://control.kiwi"], [], ca))

    def test_a_person_can_still_say_that_the_other_one_is_gone(self):
        self.replaced()
        with mock.patch.object(self.c, "challenge", lambda name: b"C"), mock.patch.object(self.c, "join_state", lambda name: None):
            self.assertEqual(self.ask("POST", "/api/controller/hello", json.dumps({"name": "phone", "again": "yes"}))[0], 409)
            self.assertEqual(self.ask("POST", "/api/controller/hello", json.dumps({"name": "phone", "again": True}))[0], 200)
        self.assertEqual(json.loads(self.ask("POST", "/api/charge/again")[1]), {"again": True})
        self.assertIsNone(self.c.charge.over)
        self.assertEqual(self.ask("GET", "/api/status")[0], 200)

    def test_after_its_start_nothing_is_answered_before_it_looked(self):
        """It was off while the other one took over: its own files say that it is the control node."""
        from kiwiserver import web
        charge.note_holder(self.old, "quince", ["https://control-spare.kiwi", "https://control.kiwi"], ["10.8.0.40"])
        self.c._looked = False
        with mock.patch.object(web, "LOOK_WAIT", 0.2):
            for method, path in (("GET", "/api/status"), ("POST", "/api/settings"), ("POST", "/api/jobs")):
                self.assertEqual(self.ask(method, path, "{}"), (503, '{"error":"starting"}'), path)
        self.assertEqual(self.ask("GET", "/healthz")[0], 200)
        said = {"role": charge.ACTING, "number": 1, "name": "quince", "acts": True, "unsent": []}
        told, stop = [], mock.Mock(is_set=mock.Mock(side_effect=[False, True]))

        def replaced(theirs):
            told.append(theirs)
            self.c.charge.over = charge.rank(theirs)
        self.c.charge.ask, self.c.charge.replaced = lambda *a, **k: said, replaced
        import threading
        t = threading.Timer(0.5, self.c.spare_loop, (stop,))
        t.start()
        self.addCleanup(t.join)
        status, text = self.ask("GET", "/api/status", Host="control.kiwi")          # (it waits for the look)
        self.assertEqual((status, json.loads(text)), (409, self.REFUSED))
        self.assertEqual(len(told), 1)

    def test_without_a_spare_nothing_waits(self):
        self.c._looked = False
        self.assertEqual(self.ask("GET", "/api/status")[0], 200)
        charge.note_holder(self.old, "quince", ["https://control-spare.kiwi", "https://control.kiwi"], ["10.8.0.40"])
        self.c.store.lock()             # nothing is open, so nothing can be read: opening it must be possible
        self.assertNotEqual(self.ask("POST", "/api/store/open", json.dumps({"password": "x"}))[0], 503)

    def test_a_look_that_fails_is_no_way_to_lock_everybody_out(self):
        charge.note_holder(self.old, "quince", ["https://control-spare.kiwi"], ["10.8.0.40"])
        self.c._looked = False
        with mock.patch.object(self.c.charge, "tick", side_effect=OSError("x")), mock.patch.object(self.c, "spare_tick"):
            self.c.spare_loop(mock.Mock(is_set=mock.Mock(side_effect=[False, True])))
        self.assertTrue(self.c._looked)

    def test_it_tells_nobody_anything_and_starts_nothing(self):
        said = json.loads(self.ask("GET", "/api/charge", token="")[1])
        self.assertEqual((said["role"], said["acts"]), (charge.ACTING, True))
        self.c.charge.over = (1, "quince")
        self.assertFalse(json.loads(self.ask("GET", "/api/charge", token="")[1])["acts"])
        for path in ("/api/report", "/api/client-report", "/api/v1/desktops/report"):
            status, text = self.ask("POST", path)
            self.assertEqual(status, 421, path)
            self.assertIn("quince is the control node now", text)
        with self.assertRaisesRegex(util.KiwiError, "quince is the control node now"):
            self.c.start("apply", ["gate"], user="admin")

    def test_while_nobody_confirms_it_a_person_still_can(self):
        """The spare does not answer and a master neither: what starts by itself waits, what a person starts runs."""
        charge.note_holder(self.old, "quince", ["https://control-spare.kiwi"], ["10.8.0.40"])
        self.assertIn("quince, the other control node, does not answer", self.c.charge.holds())
        self.assertEqual(self.ask("POST", "/api/report", "kiwi-done a1 0 ok\n", **{"X-Kiwi-Orders": "1"})[0], 503)    # keep the result for the next report
        with self.assertRaisesRegex(util.KiwiError, "does not answer"):
            self.c.start("apply", ["gate"], user="certificate")
        with mock.patch.object(self.c, "_run", create=True), mock.patch("threading.Thread"):
            self.assertTrue(self.c.start("status", [], user="admin"))
        self.assertEqual(self.ask("POST", "/api/charge/again", token="")[0], 401)
        self.assertEqual(json.loads(self.ask("POST", "/api/charge/again")[1]), {"again": True})
        self.assertEqual(self.c.charge.holds(), "")
        self.assertEqual(json.loads(self.ask("POST", "/api/charge/again")[1]), {"again": False})


class TestUnpack(unittest.TestCase):
    def test_only_the_known_files_are_taken_from_the_other_machine(self):
        import tempfile
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out, True)
        takeover.unpack(controlsync.pack({"fleet.yaml.age": b"x", "../evil": b"x", "control/auto.key": b"x", "control/salt": b"s"}), out)
        self.assertEqual(sorted(os.path.relpath(os.path.join(b, f), out) for b, _d, fs in os.walk(out) for f in fs), ["control/salt", "fleet.yaml.age"])


if __name__ == "__main__":
    unittest.main()
