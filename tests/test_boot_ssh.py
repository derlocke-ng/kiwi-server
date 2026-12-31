"""When Boot SSH is needed, and when an apply may safely remove it."""
import base64
import copy
import json
import os
import subprocess
import tempfile
import time
from types import SimpleNamespace
from unittest import mock

import yaml

import test_kiwiserver as t
import test_tang_keys
import test_unlock_set
from kiwiserver import cli, config, controlsync, form, setup, tangkeys, targets, ui, unlock, util, windows
from kiwiserver.targets.debian import install as debian


LEND, UNLEND, WAYS_OF = tangkeys.lend, tangkeys.unlend, unlock._ways_of


def server(ring, *needs, **settings):
    return {"role": "node", "node": {"modules": ["tang"], "tang": {"rings": {ring: 7500}}},
            "unlock": dict(rings=list(needs), **settings)}


def on_one_lan(data):
    """The network with its machines on one LAN, and there each Tang server that none of them runs: the way that needs no Boot SSH. A
    machine with an address or a way of its own keeps it."""
    data = copy.deepcopy(data)
    served = {r for h in data["hosts"].values() for r in ((h.get("node") or {}).get("tang") or {}).get("rings") or {}}
    for n, h in enumerate(data["hosts"].values(), 5):
        h.setdefault("network", {"dhcp": False, "address": "10.1.1.%d/24" % n, "gateway": "10.1.1.1"})
        u = h.get("unlock") or {}
        for i, r in enumerate(u.get("rings", ((data.get("defaults") or {}).get("unlock") or {}).get("rings")) or [], 201):
            if r not in served and r not in (u.get("via") or {}):
                h.setdefault("unlock", {}).setdefault("via", {})[r] = "http://10.1.1.%d:7500" % i
    return data


class Near(t.Base):
    def near(self, data):
        return self.fleet(on_one_lan(data))


class TestBootSSH(Near):
    def check(self, h, on, why):
        self.assertIs(h.cfg["unlock"]["ssh"], on, h.name)
        self.assertEqual(h.boot_ssh_reason, why, h.name)

    def test_control_and_clients_inherit_separately(self):
        data = {"defaults": self.base_defaults(unlock={"rings": ["infra"]}), "hosts": {
            "control": {"role": "node", "node": {"modules": "control"}},
            "client": {}, "alone": {"unlock": {"rings": []}},
            "master": {"role": "master", "standby": {"spare": {}}},
            "pc": {"target": "pc"}, "ram": {"target": "coreos-ram"},
            "plain": {"encryption": False, "unlock": {"rings": []}}}}
        data = on_one_lan(data)
        f = config.Fleet("fleet.yaml", data)
        h = f.hosts
        self.check(h["client"], False, "")
        self.check(h["control"], True, "control-node")
        self.check(h["alone"], True, "no-tang")
        self.check(h["spare"], True, "tunnel")          # (nothing says that it is on the LAN of that Tang server)
        for name in ("pc", "plain", "ram"):
            self.check(h[name], False, "")
        self.assertIsNot(h["control"].cfg["unlock"], h["client"].cfg["unlock"])
        self.assertIsNone(f.defaults["unlock"]["ssh"])
        self.assertNotIn("ssh", data["defaults"]["unlock"])
        planned = windows.from_data(data, self.tmp)
        self.assertIs(planned["client"]["boot_ssh"], False)
        self.assertIs(planned["control"]["boot_ssh"], True)
        # Later invalid settings still get their usual error, even with an unreadable threshold earlier in the file.
        data["hosts"]["client"] = {"unlock": {"threshold": "bad"}}
        data["hosts"]["later"] = {"role": "node", "node": "cloud"}
        with self.assertRaisesRegex(util.KiwiError, "hosts.later.node"):
            self.fleet(data)
        del data["hosts"]["later"]
        self.assertIn("unlock.threshold", " ".join(self.fleet(data).hosts["client"].validate(self.roles)))

    def test_plain_and_ram_servers_can_answer_first_even_without_a_secrets_folder(self):
        data = {"hosts": {"plain": dict(server("one"), encryption=False),
                          "ram": dict(server("two", "three"), target="coreos-ram"),
                          "client": server("three", "one", "two", threshold=2)}}
        data = on_one_lan(data)
        for h in self.fleet(data).hosts.values():
            self.check(h, False, "")
        plan = windows.from_data(data)
        self.assertFalse(plan["plain"]["boot_ssh"])
        self.assertFalse(plan["client"]["boot_ssh"])

    def test_an_explicit_off_does_not_break_a_circle(self):
        h = self.near({"hosts": {"a": server("one", "two", ssh=False),
                                  "b": server("two", "one")}}).hosts
        self.check(h["a"], False, "set")
        self.check(h["b"], True, "circle")

    def test_a_tunnel_needs_ssh_also_as_the_spare_way(self):
        u = {"rings": ["home", "operator"], "via": {"operator": "http://127.0.0.1:7500"}}
        h = self.near({"hosts": {"either": {"unlock": u}, "both": {"unlock": dict(u, threshold=2)},
                                  "outside": {"unlock": {"rings": ["elsewhere"]}}}}).hosts
        self.check(h["either"], True, "tunnel")
        self.check(h["both"], True, "tunnel")
        self.check(h["outside"], False, "")

    def test_a_circle_and_a_machine_waiting_on_it(self):
        hosts = {"a": server("one", "two"), "b": server("two", "one"), "c": server("three", "two")}
        for h in self.near({"hosts": hosts}).hosts.values():
            self.check(h, True, "circle")
        hosts["a"]["unlock"]["ssh"] = True
        h = self.near({"hosts": hosts}).hosts
        self.check(h["a"], True, "set")
        for name in ("b", "c"):
            self.check(h[name], False, "")

    def test_only_its_own_lan_is_a_full_way(self):
        """A master lets in the addresses that its VPN server knows of its peers now, and forgets them with its container. A machine that was
        off meanwhile asked for its Tang server through it, at its boot, and nobody answered (a reader, 31 Dec 2026)."""
        lan = lambda n, **more: dict({"network": {"dhcp": False, "address": "10.1.1.%d/24" % n, "gateway": "10.1.1.1"}}, **more)  # noqa: E731
        away = {"dhcp": False, "address": "10.9.9.4/24", "gateway": "10.9.9.1"}
        gate = {"role": "master", "master": {"vpn-server": {"wg_host": "fig.example"}}, "unlock": {"rings": ["home"]}}
        hosts = {"fig": gate, "node": lan(5, **server("home")), "near": lan(6, unlock={"rings": ["home"]}),
                 "away": {"network": away, "unlock": {"rings": ["home"]}}, "moves": {"unlock": {"rings": ["home"]}}}
        h = self.fleet({"hosts": hosts}).hosts
        for name, why in (("fig", "tunnel"), ("node", "no-tang"), ("near", ""), ("away", "tunnel"), ("moves", "tunnel")):
            self.check(h[name], bool(why), why)
        # a way written down: an address on its own LAN, unless a master is there
        for at, why in (("10.1.1.9:7500", ""), ("203.0.113.7:7600", "tunnel"), ("fig.example:7600", "tunnel"), ("10.1.1.2:7600", "tunnel"),
                        ("127.0.0.1:7500", "tunnel")):
            hosts["near"]["unlock"]["via"] = {"home": "http://" + at}
            hosts["fig"]["network"] = lan(2)["network"]
            self.check(self.fleet({"hosts": hosts}).hosts["near"], bool(why), why)
        # a master's own Tang server is behind the same gate, on its own LAN too
        del hosts["near"]["unlock"]["via"]
        gate["master"].update(modules=["vpn-server", "tang"], tang={"rings": {"gate": 7500}})
        hosts["near"]["unlock"]["rings"] = ["gate"]
        self.check(self.fleet({"hosts": hosts}).hosts["near"], True, "tunnel")
        hosts["near"]["unlock"].update(rings=["gate", "home"], threshold=1)        # (one full way is enough)
        self.check(self.fleet({"hosts": hosts}).hosts["near"], False, "")
        hosts["near"]["unlock"].update(threshold=2)
        self.check(self.fleet({"hosts": hosts}).hosts["near"], True, "tunnel")

    def test_a_machine_that_needs_a_person_at_a_start_keeps_it(self):
        """At boot On demand or Planned restarts: Tang does not open it unasked. With a dead control node nobody can ask, and the LUKS password
        from a phone's kit goes over Boot SSH."""
        hosts = {"fig": server("home"), "plum": {"unlock": {"rings": ["home"]}}}
        for at, why in (("automatic", ""), ("planned", "person"), ("on-demand", "person")):
            hosts["plum"]["unlock"]["at_boot"] = at
            self.check(self.near({"hosts": hosts}).hosts["plum"], bool(why), why)
            f = self.near({"defaults": self.base_defaults(unlock={"at_boot": at}), "hosts": {"fig": server("home"), "plum": {"unlock": {"rings": ["home"]}}}})
            self.check(f.hosts["plum"], bool(why), why)
        hosts["plum"]["unlock"]["ssh"] = False
        self.check(self.near({"hosts": hosts}).hosts["plum"], False, "set")

    def test_two_that_run_the_control_app_both_keep_it(self):
        h = self.near({"hosts": {n: {"role": "node", "node": {"modules": ["control"]}, "unlock": {"rings": ["infra"]}} for n in ("a", "b")}}).hosts
        for m in h.values():
            self.check(m, True, "control-node")

    def test_two_or_three_in_a_circle_need_two_answers(self):
        for names in (["one", "two"], ["one", "two", "three"]):
            hosts = {name: server(name, other, "outside", threshold=2)
                     for name, other in zip(names, names[1:] + names[:1])}
            for h in self.near({"hosts": hosts}).hosts.values():
                self.check(h, True, "circle")
            hosts[names[-1]]["unlock"]["threshold"] = 1
            for h in self.near({"hosts": hosts}).hosts.values():
                self.check(h, False, "")

    def test_an_emergency_reply_cannot_count_as_two_regular_replies(self):
        f = self.near({"hosts": {"server": server("infra"), "second": server("two"),
                                  "client": {"unlock": {"rings": ["infra", "two"], "threshold": 2}}}})
        servers = {"infra": (f.hosts["server"], 7500)}
        box = test_tang_keys.Sandbox(self)
        box.t("keys", "client", "client.now", "2.now")
        box.t("open", "15", "2.now")

        def ask(server, ring, cmd, names, *minutes):
            return box.t(cmd, *map(str, minutes), *names).stdout

        with mock.patch.object(tangkeys, "ask", ask):
            self.assertFalse(tangkeys.lend(f, servers, ["client"], 2))
            box.t("open", "15", "client.now")
            for failed in (tangkeys.unlend(f, servers, ["client"]), tangkeys.lend(f, servers, ["client"], 2)):
                self.assertIn("emergency", failed["infra", "server"])
            self.assertTrue(box.answers("client.now"))

    def test_a_persons_switch_wins(self):
        for on in (True, False):
            defaults = self.base_defaults(unlock={"ssh": on})
            hosts = {"one": server("one", "two"), "two": server("two", "one", ssh=not on),
                     "three": server("three", "one"), "alone": {"unlock": {"ssh": False}}}
            f = self.near({"defaults": defaults, "hosts": hosts})
            for name, value in (("one", on), ("two", not on), ("three", on), ("alone", False)):
                self.check(f.hosts[name], value, "set")
            self.assertEqual(f.raw["hosts"], on_one_lan({"hosts": hosts})["hosts"])


class TestSafeApply(Near):
    def setUp(self):
        super().setUp()
        self.tree = {"t": 2, "pins": {"tang": [{"url": "http://one"}, {"url": "http://two"}]}}
        self.listing = "device /dev/vda3\n1: sss '%s'\n" % json.dumps(self.tree)
        self.enterContext(mock.patch.object(unlock, "tree", return_value=self.tree))
        self.enterContext(mock.patch.object(unlock, "_ways_of", side_effect=lambda *a: (self.tree,)))
        self.enterContext(mock.patch.object(unlock.luks, "current_key", return_value="password"))
        self.enterContext(mock.patch.object(unlock, "_coreos_key"))
        self.enterContext(mock.patch.object(unlock, "_listing", side_effect=lambda *a: self.listing))
        self.enterContext(mock.patch.object(unlock, "data_disks", return_value={}))
        self.enterContext(mock.patch.object(tangkeys, "lend", return_value={}))
        self.enterContext(mock.patch.object(tangkeys, "unlend", return_value={}))
        self.enterContext(mock.patch.object(unlock.bootrelay, "no_boot_ssh"))
        self.enterContext(mock.patch.object(unlock.bootrelay, "took"))
        self.enterContext(mock.patch.object(unlock, "_ssh_network"))
        boot = targets.get("ucore").boot
        self.remove = self.enterContext(mock.patch.object(boot, "remove", return_value=(b"", [])))
        self.install = self.enterContext(mock.patch.object(boot, "install_ssh", return_value=(b"ssh-ed25519 AAAAboot", [])))
        self.said = self.enterContext(mock.patch.object(util, "say"))
        self.enterContext(mock.patch.object(unlock.remote, "run", self.run_remote))
        self.opened, self.passes, self.proofs, self.up = True, True, [], 900        # (`up`: seconds since the machine started)

    def run_remote(self, tgt, script, data=None, **kw):
        if script == unlock.OPENED_BY_TANG:
            return b"tang %d\n" % self.up if self.opened else b""
        if script in (unlock.BIND_SCRIPT, unlock.VERIFY_SCRIPT):
            got, log = test_tang_keys.TestTheNewBindingFirst.run_bind(self, self.passes, data=data, script=script)
            self.proofs.append(log)
            if got.returncode:
                e = util.KiwiError(got.stderr.decode())
                e.status = got.returncode
                raise e
            return got.stdout
        return b""

    def host_as_it_is(self, target=None, **kw):
        return self.near({"hosts": {"client": dict({"unlock": dict(rings=["one", "two"], threshold=2, **kw)},
                                                    **({"target": target} if target else {}))}}).hosts["client"]

    def host(self, **kw):
        h = self.host_as_it_is(**kw)
        unlock._boot_ssh_is(h, "there")
        return h

    def record(self, h):
        return unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN).get("client")

    def stays(self, h, pending=False):
        """Boot SSH is there, brought up to date by this apply, and that is no unfinished apply."""
        self.remove.assert_not_called()
        self.install.assert_called()
        self.install.reset_mock()
        self.assertTrue(unlock.takes_password(h))
        self.assertIs(h.boot_ssh_failed, pending)

    def word(self, h):
        return unlock.boot_ssh_word(h.fleet, "client")[0]

    def gone(self, h):
        self.remove.assert_called_once()
        self.install.assert_not_called()
        self.assertEqual((self.word(h), self.record(h)), ("gone", []))
        self.assertFalse(unlock.takes_password(h))
        self.assertFalse(h.boot_ssh_failed)

    def test_staged_removal_keeps_unlock_and_prepares_tang(self):
        h = self.host()
        self.remove.return_value = (b"removed\nboot-pending\n", [])
        with mock.patch.object(targets.get(h.target).boot, "timeouts") as timeouts:
            unlock.bind(h, "t", {})
        self.assertIsNone(self.record(h))
        self.assertTrue(unlock.takes_password(h))
        unlock.bootrelay.no_boot_ssh.assert_not_called()
        timeouts.assert_called_once_with(h, "t")

    def test_a_start_that_tang_opened_takes_it_out(self):
        """The running system reaches Tang over the VPN, the boot system does not: only a start says that it works (30 Dec 2026)."""
        h = self.host()
        self.opened = False
        self.assertFalse(unlock.bind(h, "t", {}))
        self.stays(h)
        self.assertEqual(self.proofs, [])                   # (nothing is asked of the Tang servers for it)
        self.opened = True
        self.assertFalse(unlock.bind(h, "t", {}))
        self.gone(h)
        self.assertIn("clevis luks pass -d /dev/vda3 -s 1", self.proofs[0])
        self.assertIn("cryptsetup open --test-passphrase --key-slot 1", self.proofs[0])
        self.assertNotIn("luks bind", self.proofs[0])

    def test_it_does_not_go_while_a_person_has_to_open_the_disk(self):
        """Automatic unlock paused, or its Tang server switched off: for that time the LUKS password from a phone's kit is a way in."""
        hosts = {"fig": server("one"), "plum": server("two"), "client": {"unlock": {"rings": ["one", "two"], "threshold": 1}}}
        for paused, stopped, stays in ((True, [], True), (False, ["one"], False), (False, ["one", "two"], True), (False, [], False)):
            data = copy.deepcopy({"defaults": {"unlock": {"paused": paused}}, "hosts": hosts})
            for n, ring in (("fig", "one"), ("plum", "two")):
                data["hosts"][n]["node"]["tang"]["stopped"] = [r for r in stopped if r == ring]
            h = self.near(data).hosts["client"]
            self.assertTrue(unlock.tang_only(h))
            unlock._boot_ssh_is(h, "there")
            self.remove.reset_mock()
            unlock.bind(h, "t", {})
            with self.subTest(paused=paused, stopped=stopped):
                (self.stays if stays else self.gone)(h)

    def test_nothing_is_asked_or_put_back_once_it_is_out(self):
        h = self.host()
        unlock.bind(h, "t", {})
        self.gone(h)
        self.proofs, self.passes = [], None
        self.said.reset_mock()
        self.remove.reset_mock()
        unlock.bind(h, "t", {})             # (only looked at: a deployment of before, back after a rollback, has it again)
        with mock.patch.object(util, "warn"), mock.patch.object(cli, "data_disk_keys"):
            cli.tang_away(h, "t", {}, util.KiwiError("silent"))
        self.gone(h)
        self.assertEqual(self.proofs, [])
        self.assertNotIn("Boot SSH", str(self.said.call_args_list))

    def test_a_new_way_to_tang_brings_it_back_first(self):
        """Out, and its Tang servers move to other addresses, or more of them must answer: the running system reaches them, no start has
        shown that its boot system does. It was bound to them without Boot SSH, and waited at its screen. New keys at the same place are no
        new way."""
        jwe = lambda url, key: json.dumps({"clevis": {"pin": "tang", "tang": {"url": url, "adv": {"keys": [  # noqa: E731
            {"key_ops": ["deriveKey"], "crv": "P-521", "x": key, "y": key}]}}}})
        code = lambda text: base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")  # noqa: E731
        top = {"clevis": {"pin": "sss", "sss": {"t": 2, "jwe": [code(jwe(u, "old")) + ".x" for u in ("http://one", "http://two")]}}}
        token = "token %s\n" % json.dumps({"type": "clevis", "keyslots": ["1"], "jwe": {"protected": code(json.dumps(top))}})
        same = self.listing
        for listing, back in ((same.replace("http://one", "http://old"), True), (same.replace('"t": 2', '"t": 1'), True),
                              ("device /dev/vda3\n", True), (same + token, False)):
            h = self.host()
            unlock._boot_ssh_is(h, "gone")
            order = []
            self.install.side_effect = lambda *a: order.append("ssh") or (b"ssh-ed25519 AAAAboot", [])
            self.remove.reset_mock()
            with mock.patch.object(unlock, "_listing", side_effect=[listing, same.replace("1:", "2:")]), \
                    mock.patch.object(tangkeys, "lend", side_effect=lambda *a: order.append("bind") or {}):
                self.assertTrue(unlock.bind(h, "t", {}))
            if back:
                self.assertEqual(order[0], "ssh")
                self.stays(h)
            else:
                self.gone(h)
        h = self.host()
        unlock._boot_ssh_is(h, "gone")
        self.proofs = []
        self.install.side_effect = util.KiwiError("full")
        with mock.patch.object(unlock, "_listing", return_value=same.replace("http://one", "http://old")), \
                self.assertRaisesRegex(unlock.BootSSHFailed, "Tang binding stays"):
            unlock.bind(h, "t", {})
        self.assertEqual(self.proofs, [])
        self.assertTrue(h.boot_ssh_failed)

    PENDING = (b"ssh-ed25519 AAAAboot\nboot-pending\n", [])         # CoreOS: staged beside the deployment that runs

    def moved(self, word="gone"):
        """Out, or not known (""), and its Tang servers are at other addresses now."""
        h = self.host()
        unlock._boot_ssh_is(h, word)
        self.listing = self.listing.replace("http://one", "http://old")
        self.proofs = []
        for m in (self.install, self.remove, self.said):
            m.reset_mock()
        return h

    def test_its_new_tang_server_does_not_answer(self):
        """Out, and its Tang server moves to another machine, which does not answer in the same apply. Nothing was bound, "gone" stayed gone and
        the apply was done; the old Tang server went, and the machine waited at its screen (a reader, 31 Dec 2026). One that is only silent
        changes nothing."""
        def apply(h, bound=None):
            silent = util.KiwiError("dora: timed out")
            for m in (self.install, self.remove, self.said):
                m.reset_mock()
            unlock.forget_images(h)
            with mock.patch.object(unlock, "tree", side_effect=silent), self.assertRaises(util.KiwiError):
                unlock.bind(h, "t", {})
            with mock.patch.object(util, "warn") as warn, mock.patch.object(cli, "data_disk_keys"), \
                    mock.patch.object(unlock, "rings_bound", return_value=[("1", 2, ["http://old"])]):
                cli.tang_away(h, "t", {}, silent)
            return " ".join(str(c.args[0]) for c in warn.call_args_list + self.said.call_args_list)
        one = self.listing
        for listing in (one.replace("http://one", "http://old"), one.replace('"t": 2', '"t": 1'), "device /dev/vda3\n",
                        "device /dev/vda3\n1: tpm2 '{}'\n"):
            h = self.moved()
            self.listing = listing
            with self.subTest(listing=listing):
                self.assertIn("is a new one", apply(h))
                self.stays(h)
                self.assertEqual(self.word(h), "there")
                self.assertNotIn("is a new one", apply(h))          # (it is there: brought up to date, as before)
                self.stays(h)
                # its boot system could not be made: that apply is not done, and says so
                unlock._boot_ssh_is(h, "gone")
                self.install.side_effect = util.KiwiError("full")
                self.assertIn("could not be brought up to date", apply(h))
                self.assertTrue(unlock.not_as_set(h))
                self.assertNotEqual(self.word(h), "gone")
                h.boot_ssh_failed, self.install.side_effect = False, None
        # its disk cannot be looked at: by the record of its last binding
        for bound, back in ({"rings": ["old", "two"], "threshold": 2}, True), ({"rings": ["one", "two"], "threshold": 2}, False):
            h = self.moved()
            tangkeys.applied_now(h.fleet, "client", bound)
            with mock.patch.object(unlock, "_listing", side_effect=util.KiwiError("no answer")):
                self.assertEqual("is a new one" in apply(h), back)
        self.listing = one
        h = self.moved()
        self.listing = one
        apply(h)
        self.assertEqual((self.word(h), self.install.called, h.boot_ssh_failed), ("gone", False, False))

    def test_the_way_of_its_settings_is_known_while_no_tang_server_answers(self):
        """Its Tang servers' addresses and how many must answer, with the emergency key beside them, over one master or two."""
        hosts = {"fig": server("one"), "plum": server("two"), "client": {"unlock": {"rings": ["one", "two"], "threshold": 2}}}
        h = self.near({"hosts": hosts}).hosts["client"]
        servers = {"one": (h.fleet.hosts["fig"], 7500), "two": (h.fleet.hosts["plum"], 7501)}
        adv = {"keys": [{"kty": "EC"}]}

        def bound(n, *urls, emergency=True):
            group = [{"url": u, "adv": adv} for u in urls]
            return "device /dev/vda3\n1: sss '%s'\n" % json.dumps(unlock.tree_of(group, n, group if emergency else None))
        mine = ("http://10.1.1.5:7500", "http://10.1.1.6:7501")
        with mock.patch.object(unlock, "_ways_of", WAYS_OF):
            for listing, other in ((bound(2, *mine), False), (bound(2, *mine, emergency=False), True), (bound(1, *mine, emergency=False), True),
                                   (bound(2, mine[0], "http://10.1.1.9:7501"), True)):
                self.listing = listing
                self.assertIs(unlock.another_way(h, "t", servers), other, listing)
            h.relay_urls = {"two": ["http://203.0.113.7:7600"]}
            self.listing = bound(2, *mine)                      # (through the first master only: there was no room for both)
            self.assertFalse(unlock.another_way(h, "t", servers))
            # no machine runs one of them any more: the record of its binding says it
            self.assertEqual(unlock._ways_of(h, {"one": servers["one"]}), ())
            for rings, other in ((["one", "two"], False), (["one", "old"], True)):
                tangkeys.applied_now(h.fleet, "client", {"rings": rings, "threshold": 2})
                self.assertIs(unlock.another_way(h, "t", {"one": servers["one"]}), other)

    def test_a_staged_boot_ssh_replaces_no_binding(self):
        """CoreOS: the deployment with Boot SSH is staged, the one that runs has none, and a power cut loses the staged one. The old binding
        stays until a start had it, whether Boot SSH was taken out before (it was taken out again then) or never started."""
        for word in ("gone", ""):
            h = self.moved(word)
            self.install.return_value = self.PENDING
            for _again in range(2):                         # (and the next apply without a restart changes nothing either)
                with self.assertRaisesRegex(unlock.BootSSHWaits, "Reboot it") as waits:
                    unlock.bind(h, "t", {})
                self.assertEqual(self.proofs, [])           # (the old slot was not touched)
                self.remove.assert_not_called()
                with mock.patch.object(util, "warn"), mock.patch.object(cli, "data_disk_keys"):
                    cli.tang_away(h, "t", {}, waits.exception)
                self.remove.assert_not_called()
                self.assertEqual((h.boot_ssh_failed, h.boot_ssh_next), (False, "replace"))
                unlock.forget_images(h)
            self.install.return_value = (b"ssh-ed25519 AAAAboot", [])       # it started with it
            with mock.patch.object(unlock, "_listing", side_effect=[self.listing, self.listing.replace("http://old", "http://one").replace("1:", "2:")]):
                self.assertTrue(unlock.bind(h, "t", {}))
            self.stays(h)
            self.assertIn("unbind -f -d /dev/vda3 -s 1", self.proofs[-1])
            self.assertEqual(h.boot_ssh_next, "")
            self.listing = self.listing.replace("http://old", "http://one")

    def test_a_first_binding_does_not_wait_and_leaves_the_staged_boot_ssh(self):
        """Nothing goes with it: Tang is one way more, and what was staged for it is not taken out because it was out before."""
        h = self.moved()
        self.install.return_value = self.PENDING
        with mock.patch.object(unlock, "_listing", side_effect=["device /dev/vda3\n", self.listing.replace("http://old", "http://one")]):
            self.assertTrue(unlock.bind(h, "t", {}))
        self.remove.assert_not_called()
        self.assertTrue(unlock.takes_password(h))
        self.assertEqual((h.boot_ssh_failed, h.boot_ssh_next), (False, "install"))

    def test_its_page_says_what_waits_for_the_next_start(self):
        """The apply is done, and its page names what waits. After that start an apply has to finish it: it counts as changed, until then not.
        What its agent reports of the role in between does not take that away, and an apply that left a boot system behind goes on counting."""
        h = self.host()
        left = lambda: (cli.fleet_state(h.fleet).get("boot_left") or {}).get("client")       # noqa: E731
        self.assertEqual(cli.next_start_note(h.fleet, h, 900, time.time()), [])
        for what, title, after in (("replace", "Old Tang binding", "Apply finishes the change"), ("remove", "Old Tang binding", "Apply finishes the change"),
                                   ("tpm", "TPM binding", "Apply finishes the change"),
                                   ("out", "Boot SSH", "Apply finishes the change"), ("install", "Boot SSH", ""), ("keys", "Boot SSH", "")):
            cli.record_rendered(h.fleet, "client", "the role")
            unlock._boot_ssh_next(h, what)
            now = time.time() + 600
            for uptime in (0, 900):                     # (not known yet, and the same start still)
                note, = cli.next_start_note(h.fleet, h, uptime, now)
                self.assertEqual((note.title, note.line), (title, unlock.NEXT_START_WORDS[what][1]))
                self.assertIn("next reboot", note)
                self.assertIsNone(left())
            got = cli.next_start_note(h.fleet, h, 60, now)
            self.assertEqual([n.line for n in got], [after] if after else [])
            self.assertEqual(left(), "start" if after else None)
            unlock._boot_ssh_is(h, "there")             # (the control node finished it meanwhile)
            self.assertEqual(cli.next_start_note(h.fleet, h, 60, now), [])
            self.assertIsNone(left())
        cli.record_rendered(h.fleet, "client", "the role", whole=False)
        cli.next_start_note(h.fleet, h, 60, now)
        self.assertEqual(left(), "apply")
        cli.record_rendered(h.fleet, "client", "the role")
        self.assertIsNone(left())

    def test_new_ssh_keys_alone_leave_what_waits_as_it_is(self):
        """The job that writes the controllers' keys into a boot system: an old Tang binding that waits still does, and since when it did. The
        note was written anew with every job, so the start in between did not count, and nobody was told to apply (Codex, 30 Dec 2026)."""
        h = self.host(ssh=True)
        for word in ("replace", "remove", "tpm"):
            unlock._boot_ssh_is(h, word)
            before = unlock.next_start(h.fleet, "client")
            with mock.patch.object(unlock.time, "time", lambda at=before[1] + 900: at):
                for answer in (self.PENDING, (b"ssh-ed25519 AAAAboot", []), util.KiwiError("full")):
                    self.install.side_effect = [answer]
                    if isinstance(answer, Exception):
                        self.assertRaises(util.KiwiError, unlock._initramfs_ssh, h, "t", only_keys=True)
                    else:
                        unlock._initramfs_ssh(h, "t", only_keys=True)
                    self.assertEqual(unlock.next_start(h.fleet, "client"), before)
            self.assertFalse(unlock.agent_may_move(h))
            self.install.side_effect = [(b"ssh-ed25519 AAAAboot", [])]
            unlock._initramfs_ssh(h, "t")               # (an apply looks at the binding itself next)
            self.assertEqual(self.word(h), "there")
            self.assertTrue(unlock.agent_may_move(h))

    def test_media_made_for_a_machine_that_runs_change_nothing_there(self):
        """New install media: a machine installed from them takes the password. The one that runs keeps its Boot SSH out, and its word."""
        h = self.host()
        unlock._boot_ssh_is(h, "gone")
        self.assertFalse(unlock.takes_password(h))
        with mock.patch.object(unlock.luks, "on_media", return_value=("once", "")), mock.patch.object(cli, "not_installed", return_value=set()), \
                mock.patch.object(unlock, "_way", return_value="by itself"):
            self.assertTrue(unlock.takes_password(h))
            self.assertEqual(cli.boot_systems(h.fleet), [])             # (no job writes the SSH keys there: that put it in again)
            unlock._boot_ssh_is(h, "there")
            self.assertEqual(cli.boot_systems(h.fleet), [h])
        self.assertEqual(self.word(h), "there")

    def test_only_what_the_running_boot_system_confirmed_counts_as_there(self):
        """One safe reading: every step writes "not sure" before it begins, so one that fails or is cut off leaves that behind. The record of
        2.452.0 said nothing then, and nothing counted as "Boot SSH is there": the agent moved the disk and the old binding went (Codex)."""
        class Cut(BaseException):
            pass
        ok = (b"ssh-ed25519 AAAAboot", [])
        for before in ("there", "gone", "", "keys", "install"):
            for word, answer in (("there", ok), ("try", util.KiwiError("full")), ("try", Cut()), ("try", (b"", [])),
                                 ("keys" if before in ("there", "keys") else "install", self.PENDING)):
                h = self.host(ssh=True)
                unlock._boot_ssh_is(h, before)
                seen = []
                self.install.side_effect = lambda *a, answer=answer: seen.append(self.word(h)) or (    # noqa: B023
                    self.raises(answer) if isinstance(answer, BaseException) else answer)
                try:
                    unlock._initramfs_ssh(h, "t")
                except (util.KiwiError, Cut):
                    pass
                with self.subTest(before=before, answer=answer):
                    self.assertEqual((seen, self.word(h)), (["try"], word))
                    self.assertIs(unlock.agent_may_move(h), word == "there")
                    self.assertTrue(unlock.takes_password(h))
        self.install.side_effect = None
        for word, answer in (("gone", (b"removed\n", [])), ("off", util.KiwiError("full")), ("off", Cut()), ("off", (b"", ["6.1"])),
                             ("out", (b"removed\nboot-pending\n", []))):
            h = self.host()
            self.remove.side_effect = [answer]
            with mock.patch.object(util, "warn"):
                try:
                    unlock.boot_ssh_off(h, "t", proven=True)
                except Cut:
                    pass
            with self.subTest(removal=answer):
                self.assertEqual(self.word(h), word)
                self.assertFalse(unlock.agent_may_move(h))
                self.assertIs(unlock.takes_password(h), word != "gone")

    def test_a_record_that_cannot_be_read_says_nothing_and_is_not_written_over(self):
        """The state file or the list of the keys, cut short on a full disk: read as "nothing there", and written back with one machine in it.
        All others were unknown from then on, and a removed controller's key in them was named nowhere."""
        h = self.host()
        state, keys = h.fleet.resolve_path(".kiwi-state.json"), h.fleet.resolve_path(unlock.CONTROLLER_KEYS_IN)
        for bad in (state, keys):
            h = self.host()
            unlock._keep_json(h.fleet, unlock.CONTROLLER_KEYS_IN, {"other": ["a key"]})
            before = util.read_text(bad)
            util.write_text(bad, before[:-9])
            if bad == state:
                self.assertEqual(self.word(h), "")
                self.assertFalse(unlock.agent_may_move(self.host_as_it_is(ssh=True)))
                self.assertTrue(unlock.takes_password(h))
            self.remove.reset_mock()
            for step in (lambda: unlock._initramfs_ssh(h, "t"), lambda: unlock.boot_ssh_off(h, "t", proven=True)):     # noqa: B023
                with mock.patch.object(util, "warn"):
                    try:
                        step()
                    except util.KiwiError:
                        h.boot_ssh_failed = True
                self.assertTrue(h.boot_ssh_failed)
                h.boot_ssh_failed = False
                self.assertEqual(util.read_text(bad), before[:-9])
            util.write_text(bad, before)

    def test_a_network_backup_brings_no_word_of_boot_ssh_back(self):
        """Restored from last month's copy, where it was there: the agent may move no disk by that."""
        from kiwiserver import fleetstate
        h = self.host()
        util.write_bytes(h.fleet.resolve_path(fleetstate.FILE), fleetstate.restored(util.read_bytes(h.fleet.resolve_path(fleetstate.FILE))))
        self.assertEqual(self.word(h), "")
        self.assertFalse(unlock.agent_may_move(self.host_as_it_is(ssh=True)))

    def test_the_last_controllers_key_goes_out_of_a_boot_system_that_was_being_made(self):
        """Its only controller went while its new boot system waited for a start: nothing on record named that key, and no job wrote it out."""
        h = self.host(ssh=True)
        for word, due in (("there", False), ("gone", True), ("", False), ("install", True), ("keys", True), ("try", True)):
            unlock._boot_ssh_is(h, word)
            self.assertEqual("client" in unlock.boot_keys_left(h.fleet, ["client"]), due, word)

    def test_an_apply_whose_boot_ssh_is_not_known_puts_it_in_before_anything_goes(self):
        """The network's record names nothing for it (its last apply was cut off, or it is a network from 2.452.0): the new Tang servers were
        bound and the old binding removed, and its Boot SSH was taken out by the word of Tang alone."""
        for word in ("", "try"):
            h = self.moved(word)
            self.install.side_effect = util.KiwiError("full")
            with self.assertRaises(unlock.BootSSHFailed):
                unlock.bind(h, "t", {})
            self.assertEqual((self.proofs, self.word(h)), ([], "try"))          # (the old binding was not touched)
            self.install.side_effect = None
            self.listing = self.listing.replace("http://old", "http://one")
            h = self.host()
            unlock._boot_ssh_is(h, word)
            unlock.bind(h, "t", {})                     # Tang opened this start, and nothing else changes
            self.stays(h)
            self.assertEqual(self.word(h), "there")
            unlock.bind(h, "t", {})                     # seen there: this apply takes it out
            self.gone(h)

    def test_the_way_over_one_master_alone_is_no_new_way(self):
        """No room for the second one: every apply tries again, and Boot SSH must not come and go with each."""
        both = {"t": 1, "pins": {"tang": [{"url": "http://one"}, {"url": "http://two"}, {"url": "http://three"}]}}
        h, e = self.host(), util.KiwiError("no room")
        e.status = 4
        unlock._boot_ssh_is(h, "gone")
        with mock.patch.object(unlock, "_binding_trees", return_value=(both, [self.tree])), mock.patch.object(util, "warn"), \
                mock.patch.object(unlock.remote, "run", side_effect=lambda t, script, *a, **k: self.raises(e) if script == unlock.BIND_SCRIPT else b""):
            unlock.bind(h, "t", {})
        self.gone(h)

    def raises(self, e):
        raise e

    def test_a_deployment_of_before_that_is_back_is_cleaned(self):
        """CoreOS: rolled back, or its power was cut before the removal was written: the boot system of before is there, with the keys of a
        controller that may have gone since."""
        h = self.host()
        unlock.bind(h, "t", {})
        self.gone(h)
        self.remove.reset_mock()
        self.remove.return_value = (b"removed\n", [])
        self.said.reset_mock()
        unlock.bind(h, "t", {})
        self.gone(h)
        self.assertIn("Boot SSH is out of its boot system", str(self.said.call_args_list))

    def test_a_slot_that_does_not_open_now(self):
        for self.passes in (False, None):           # refused, and a Tang server that is silent
            h = self.host()
            unlock.bind(h, "t", {})
            self.stays(h)

    def test_a_new_binding_waits_for_its_first_start(self):
        for old in ("", "1: sss '{\"t\":1,\"pins\":{\"tang\":[{\"url\":\"http://old\"}]}}'\n"):
            with mock.patch.object(unlock, "_listing", side_effect=["device /dev/vda3\n" + old, self.listing.replace("1:", "2:")]):
                h = self.host()
                self.assertTrue(unlock.bind(h, "t", {}))
            self.stays(h)
            self.assertIn("cryptsetup open --test-passphrase --key-slot 2", self.proofs[-1])

    def test_a_failed_replacement_preserves_both_ways_in(self):
        h = self.host()
        self.passes, self.listing = False, self.listing.replace("http://one", "http://old")
        with self.assertRaisesRegex(util.KiwiError, "old binding stays") as failure:
            unlock.bind(h, "t", {})
        with mock.patch.object(util, "warn"):
            cli.tang_away(h, "t", {}, failure.exception)
        self.assertIn("unbind -f -d /dev/vda3 -s 2", self.proofs[0])
        self.assertNotIn("unbind -f -d /dev/vda3 -s 1", self.proofs[0])
        self.stays(h)

    def test_tang_servers_that_do_not_answer_leave_it_and_the_apply_is_done(self):
        for settings in ({}, {"ssh": False}):
            h = self.host(**settings)
            with mock.patch.object(util, "warn"), mock.patch.object(cli, "data_disk_keys"):
                cli.tang_away(h, "t", {}, util.KiwiError("silent"))
            if settings:
                self.remove.assert_called_once()
                self.install.assert_not_called()
            else:
                self.stays(h)

    def test_a_failure_while_its_tang_servers_are_silent_is_no_whole_apply(self):
        h = self.host(ssh=True)
        self.install.side_effect = util.KiwiError("full")
        with mock.patch.object(util, "warn"), mock.patch.object(cli, "data_disk_keys"):
            cli.tang_away(h, "t", {}, util.KiwiError("silent"))
        self.assertEqual(unlock.not_as_set(h), ["Boot SSH"])

    def test_its_tang_server_lost_its_keys(self):
        """Installed anew without them: the same way, and nothing opens it until it is bound anew. Boot SSH is back before that, and one that
        could not be made holds nothing up: what the disk is bound to opens nothing."""
        for failed in (None, util.KiwiError("full")):
            h = self.host()
            unlock._boot_ssh_is(h, "gone")
            tangkeys.applied_now(h.fleet, "client", tangkeys.named_on(h.fleet, h.cfg["unlock"]))
            with mock.patch.object(util, "warn"):
                tangkeys._lost(h.fleet, tangkeys.bound_to(h.fleet)["client"]["on"].get("one", "x"), "one", ["client"])
            self.assertTrue(unlock.another_way(h, "t", {}))
            order = []

            def install(*_a, failed=failed, order=order):
                order.append("Boot SSH")
                if failed:
                    raise failed
                return b"ssh-ed25519 AAAAboot", []

            def run(tgt, script, data=None, order=order, **kw):
                if script == unlock.BIND_SCRIPT:
                    order.append("bound")
                    return b""
                return self.run_remote(tgt, script, data, **kw)
            self.install.side_effect = install
            with mock.patch.object(unlock, "_right", side_effect=lambda listing, tree: "bound" in order), \
                    mock.patch.object(unlock.remote, "run", run), mock.patch.object(util, "warn") as warn:
                self.assertTrue(unlock.bind(h, "t", {}))
            self.assertEqual(order[:2], ["Boot SSH", "bound"])
            self.assertEqual(tangkeys.lost(h.fleet, "client"), 0)
            self.assertEqual(self.word(h), "try" if failed else "there")
            self.assertEqual(unlock.not_as_set(h), ["Boot SSH"] if failed else [], str(warn.call_args_list))
            self.install.side_effect = None

    def test_switch_off_does_not_need_proof(self):
        h = self.host(ssh=False)
        self.opened = False
        unlock.bind(h, "t", {})
        self.gone(h)
        self.assertEqual(self.proofs, [])
        self.assertEqual(h.boot_ssh_reason, "set")

    def test_the_one_way_that_is_kept_is_tried_too(self):
        """No room for the way over the second master: the binding over the first one stays, and it is what opened this start."""
        both = {"t": 1, "pins": {"tang": [{"url": "http://one"}, {"url": "http://two"}, {"url": "http://three"}]}}
        h, e = self.host(), util.KiwiError("no room")
        e.status = 4

        def run(tgt, script, data=None, **kw):
            if script == unlock.BIND_SCRIPT:
                raise e
            return self.run_remote(tgt, script, data, **kw)

        with mock.patch.object(unlock, "_binding_trees", return_value=(both, [self.tree])), mock.patch.object(unlock.remote, "run", run), \
                mock.patch.object(util, "warn"):
            unlock.bind(h, "t", {})
        self.gone(h)

    def test_last_server_stays_until_boot_ssh_is_in(self):
        h = self.near({"hosts": {"client": {"target": "debian", "debian": {"encrypt": True}}}}).hosts["client"]
        calls = []
        with mock.patch.object(unlock, "unbind_rings", side_effect=lambda *a: calls.append("unbind")), \
                mock.patch.object(unlock, "_initramfs_ssh") as install, mock.patch.object(util, "warn") as warn:
            install.side_effect = util.KiwiError("full")
            cli.without_tang(h, "t")
            self.assertEqual(calls, [])
            self.assertIn("Tang binding stays", str(warn.call_args))
            with mock.patch.object(unlock, "data_rows", return_value=[("/data", "file")]):
                cli.data_disk_keys(h, "t")
                unlock.data_disks.assert_called_once_with(h, "t", password_only=True)
            install.side_effect = lambda *a: unlock.images_said(h, b"image 6.12 failed 0 - full\nimage-boots 6.12")[0]
            cli.without_tang(h, "t", control=True)
            unlock.forget_images(h)
            self.assertEqual(calls, [])
            install.side_effect = lambda *a: calls.append("installed") or unlock._boot_ssh_is(h, "there") or []
            cli.without_tang(h, "t", control=True)
            self.assertEqual(calls, ["installed", "unbind"])

    def test_switched_on_by_hand_it_is_there_before_the_binding_goes(self):
        """Switched on and its Tang servers moved in one apply, and its boot system could not be made: the old binding was gone by then, and no
        start had shown the new one. A machine that has no binding yet gets it all the same: that is one way more."""
        key = "ssh-ed25519 AAAAboot\n"
        for target, bad in (("ucore", util.KiwiError("full")), ("debian", util.KiwiError("full")),
                            ("debian", (key + "image 6.12 failed 0 - full\nimage-boots 6.12").encode())):
            boot = targets.get(target).boot
            for old in (self.listing.replace("http://one", "http://old"), "device /dev/vda3\n"):
                h = self.near({"hosts": {"client": {"target": target, "unlock": {"rings": ["one", "two"], "threshold": 2, "ssh": True}}}}).hosts["client"]
                unlock._boot_ssh_is(h, "gone")
                self.assertEqual(h.boot_ssh_reason, "set")
                self.proofs, order = [], []

                def install(host, tgt, script, keys, images, bad=bad, order=order):
                    order.append(len(self.proofs))
                    if isinstance(bad, Exception):
                        raise bad
                    return bad, unlock.images_said(host, bad, images)[0]
                with mock.patch.object(boot, "install_ssh", side_effect=install), mock.patch.object(boot, "prepare", return_value=""), \
                        mock.patch.object(boot, "before_bind", create=True), mock.patch.object(util, "warn"), \
                        mock.patch.object(unlock, "_listing", side_effect=[old, self.listing.replace("1:", "2:")]), \
                        self.assertRaises(unlock.BootSSHFailed) as failure:
                    unlock.bind(h, "t", {})
                with self.subTest(target=target, bound="old" in old, bad=bad):
                    self.assertEqual(order[0], 0)
                    self.assertTrue(h.boot_ssh_failed)
                    self.assertEqual(len(self.proofs), 0 if "old" in old else 1)
                    self.assertEqual("binding stays" in str(failure.exception), "old" in old)

    def test_switched_on_by_hand_and_staged_the_binding_waits_too(self):
        h = self.host(ssh=True)
        unlock._boot_ssh_is(h, "gone")
        self.install.return_value = self.PENDING
        with mock.patch.object(unlock, "_listing", return_value=self.listing.replace("http://one", "http://old")), \
                self.assertRaises(unlock.BootSSHWaits):
            unlock.bind(h, "t", {})
        self.assertEqual((self.proofs, h.boot_ssh_next, h.boot_ssh_failed), ([], "replace", False))
        unlock.forget_images(h)
        self.assertFalse(unlock.bind(h, "t", {}))           # (the same servers as before: nothing to wait for but its start)
        self.assertEqual((self.proofs, h.boot_ssh_next, h.boot_ssh_failed), ([], "install", False))

    def test_the_last_server_of_a_coreos_machine_stays_until_boot_ssh_has_started(self):
        """Boot SSH was only staged, and the binding went: a power cut then, and nothing but its screen opened the disk."""
        h = self.near({"hosts": {"client": {}}}).hosts["client"]
        util.make_folder(os.path.dirname(unlock.luks.key_file(h)))
        util.write_text(unlock.luks.key_file(h), "password", 0o600)
        self.assertTrue(unlock.ssh_only(h))
        unlock._boot_ssh_is(h, "gone")
        tangkeys.applied_now(h.fleet, "client", {"rings": ["one"], "threshold": 1})
        ran, bound = [], [b"bound /dev/vda3\n"]

        def run(tgt, script, data=None, **kw):
            ran.append(script)
            return b"unbound /dev/vda3 1\n" if script == unlock.UNBIND_SCRIPT else bound[0] if script == unlock.BOUND_SCRIPT else b""

        def apply():
            ran.clear()
            unlock.forget_images(h)
            cli.without_tang(h, "t")
            with mock.patch.object(unlock, "data_rows", return_value=[("/data", "file")]):
                unlock.data_disks.reset_mock()
                cli.data_disk_keys(h, "t")
            return (unlock.UNBIND_SCRIPT in ran, "client" in tangkeys.applied(h.fleet), unlock.next_start(h.fleet, "client")[0],
                    unlock.data_disks.call_args.kwargs, h.boot_ssh_failed)

        with mock.patch.object(unlock.remote, "run", run):
            self.install.return_value = self.PENDING
            for _again in range(2):
                self.assertEqual(apply(), (False, True, "remove", {"password_only": True}, False))
                self.assertIn(unlock.REMOVE_LEASH, ran)         # (its Tang server may go now: no reboot because of that)
            self.install.return_value = (b"ssh-ed25519 AAAAboot", [])
            self.assertEqual(apply(), (True, False, "", {}, False))
            # one that was never bound waits for nothing but its Boot SSH
            unlock._boot_ssh_is(h, "")
            self.install.return_value, bound[0] = self.PENDING, b"free /dev/vda3\n"
            self.assertEqual(apply()[2:], ("install", {}, False))

    def test_every_old_way_waits_not_only_the_first(self):
        """The disk is bound twice (a new binding that was cut off, or one a person made), or has the slot of its TPM: only the first Tang
        binding was looked at, and each of the others was removed before Boot SSH had started once (Codex, 30 Dec 2026)."""
        other, tpm = self.listing.replace("http://one", "http://old").splitlines()[1].replace("1:", "2:"), "3: tpm2 '{\"hash\":\"sha256\"}'"
        first = self.listing
        for name, listing, word in (("a second Tang binding", first + other + "\n", "replace"), ("the TPM", first + tpm + "\n", "tpm"),
                                    ("the TPM alone", "device /dev/vda3\n" + tpm + "\n", "tpm"),
                                    ("both", first + other + "\n" + tpm + "\n", "replace")):
            for target in ("ucore", "debian"):
                h = self.host_as_it_is(ssh=True, target=target)
                boot = targets.get(target).boot
                with self.subTest(old=name, target=target), mock.patch.object(boot, "prepare", return_value=""), \
                        mock.patch.object(boot, "before_bind", create=True), \
                        mock.patch.object(boot, "install_ssh", return_value=self.PENDING) as install:
                    self.listing, self.proofs = listing, []
                    unlock._boot_ssh_is(h, "gone")
                    with self.assertRaises(unlock.BootSSHWaits) as waits:
                        unlock.bind(h, "t", {})
                    self.assertIn("TPM binding" if word == "tpm" else "old Tang binding", str(waits.exception))
                    self.assertEqual((self.proofs, self.word(h), h.boot_ssh_next), ([], word, word))
                    install.side_effect = util.KiwiError("full")
                    with self.assertRaises(unlock.BootSSHFailed):
                        unlock.bind(h, "t", {})
                    self.assertEqual(self.proofs, [])
                    install.side_effect, install.return_value = None, (b"ssh-ed25519 AAAAboot", [])
                    sent = []
                    with mock.patch.object(unlock, "_listing", side_effect=[listing, first]), mock.patch.object(
                            unlock.remote, "run", lambda t, script, data=None, **k: sent.append(data) or b"" if script == unlock.BIND_SCRIPT else b""):
                        unlock.bind(h, "t", {})             # it started with it: now all of them go
                    self.assertEqual([d.decode().splitlines()[3] for d in sent], [" ".join(ln[0] for ln in listing.splitlines()[1:])])
        self.listing = first

    def test_the_tpms_slot_of_a_coreos_machine_stays_until_boot_ssh_has_started(self):
        """No Tang server, or none that answers, and the TPM's slot from its install is the one way in: it went with the apply that only
        staged Boot SSH. After a power cut its boot system had neither (Codex, 30 Dec 2026)."""
        ran = []

        def run(tgt, script, data=None, **kw):
            ran.append(script)
            return b"dev /dev/vda3\n1: tpm2 '{}'\n" if "bindings \"$d\"" in script else b"free /dev/vda3\n" if script == unlock.BOUND_SCRIPT else b""
        with mock.patch.object(unlock.remote, "run", run):
            for settings, step in (({"rings": []}, lambda h: cli.without_tang(h, "t")),
                                   ({"rings": []}, lambda h: cli.without_tang(h, "t", control=True)),
                                   ({"rings": ["one"], "ssh": True}, lambda h: cli.tang_away(h, "t", {}, util.KiwiError("silent")))):
                h = self.near({"hosts": {"client": {"target": "ucore", "unlock": settings}}}).hosts["client"]
                util.make_folder(os.path.dirname(unlock.luks.key_file(h)))
                util.write_text(unlock.luks.key_file(h), "password", 0o600)
                self.listing = "device /dev/vda3\n1: tpm2 '{}'\n"
                with mock.patch.object(util, "warn"), mock.patch.object(cli, "data_disk_keys"):
                    unlock._boot_ssh_is(h, "")
                    for answer, gone, word in ((self.PENDING, False, "tpm"), (self.PENDING, False, "tpm"), (util.KiwiError("full"), False, "tpm"),
                                               ((b"ssh-ed25519 AAAAboot", []), True, "there")):
                        ran.clear()
                        unlock.forget_images(h)
                        self.install.side_effect = [answer]
                        step(h)
                        with self.subTest(settings=settings, answer=answer):
                            self.assertEqual((unlock.DROP_TPM_SCRIPT in ran, self.word(h)), (gone, word))
            # switched off by a person: it goes, as it did
            h = self.near({"hosts": {"client": {"target": "ucore", "unlock": {"rings": [], "ssh": False}}}}).hosts["client"]
            ran.clear()
            cli.without_tang(h, "t")
            self.assertIn(unlock.DROP_TPM_SCRIPT, ran)

    def test_a_listing_that_says_nothing_is_no_disk_without_a_binding(self):
        """Clevis failed, or named no binding though the disk's header has one: read as "not bound", the machine was bound anew without
        waiting for Boot SSH, its TPM's slot went, and its Tang servers forgot it (Codex, 30 Dec 2026)."""
        dump = "LUKS header information\nVersion:       \t2\nTokens:\n%sDigests:\n  0: pbkdf2\n"
        token = "  %d: clevis\n\tKeyslot:    1\n"
        with tempfile.TemporaryDirectory() as d:
            for name, text in (("clevis", 'cat "$D/list"; exit "$(cat "$D/rc")"'), ("cryptsetup", '[ -s "$D/dump" ] && cat "$D/dump"')):
                util.write_text(os.path.join(d, name), "#!/bin/bash\n" + text + "\n")
                os.chmod(os.path.join(d, name), 0o755)
            for listed, rc, header, says in (
                    ("1: sss '{}'\n", 0, dump % (token % 0), "bound"), ("1: tang '{}'\n", 0, "", "bound"), ("", 0, dump % "", "free"),
                    ("", 1, dump % "", "free"), ("1: tpm2 '{}'\n", 0, dump % (token % 0), "free"), ("", 0, dump % (token % 0), "unknown"),
                    ("", 1, dump % (token % 0), "unknown"), ("1: tpm2 '{}'\n", 0, dump % (token % 0 + token % 1), "unknown"),
                    ("", 0, "", "unknown"), ("", 1, "", "unknown"), ("", 1, "Version:       \t1\n", "free")):
                for name, text in (("list", listed), ("rc", str(rc)), ("dump", header)):
                    util.write_text(os.path.join(d, name), text)
                got = subprocess.run(["bash", "-c", "set -eu\n" + unlock.BINDS + "binds /dev/vda3"], capture_output=True, text=True, check=True,
                                     env={"PATH": d + ":" + os.environ["PATH"], "D": d}).stdout.strip()
                self.assertEqual(got, says, (listed, rc, header))
        h = self.host()
        for out, is_ in ((b"", None), (b"unknown /dev/vda3\n", None), (b"free /dev/vda3\nunknown /dev/vdb\n", None),
                         (b"free /dev/vda3\nbound /dev/vdb\n", True), (b"free /dev/vda3\n", False)):
            with mock.patch.object(unlock.remote, "run", return_value=out):
                self.assertIs(unlock.tang_bound(h, "t"), is_, out)
        # its Tang servers go on answering for it while one of its disks may have a binding
        h = self.near({"hosts": {"client": {}}}).hosts["client"]
        tangkeys.applied_now(h.fleet, "client", {"rings": ["one"], "threshold": 1})
        with mock.patch.object(unlock.remote, "run", return_value=b"left /dev/vda3\n"), self.assertRaisesRegex(util.KiwiError, "may still have"):
            unlock.unbind_rings(h, "t")
        self.assertIn("client", tangkeys.applied(h.fleet))
        # and nothing of the machine's own changes where the binding is not known
        ran = []
        with mock.patch.object(unlock, "rings_bound", side_effect=util.KiwiError("no answer")), mock.patch.object(util, "warn"), \
                mock.patch.object(cli, "data_disk_keys"), \
                mock.patch.object(unlock.remote, "run", lambda tgt, script, data=None, **kw: ran.append(script) or b""):
            cli.tang_away(h, "t", {}, util.KiwiError("silent"))
        self.assertNotIn(unlock.DROP_TPM_SCRIPT, ran)

    def test_the_listing_of_an_apply_that_lacks_what_the_header_names(self):
        self.doCleanups()
        super().setUp()
        h = self.host_as_it_is()
        code = lambda text: base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")  # noqa: E731
        inner = {"clevis": {"pin": "tang", "tang": {"url": "http://one", "adv": {"keys": [{"key_ops": ["deriveKey"], "crv": "P-521", "x": "x", "y": "y"}]}}}}
        top = {"clevis": {"pin": "sss", "sss": {"t": 1, "jwe": [code(json.dumps(inner)) + ".x"]}}}
        token = "token %s\n" % json.dumps({"type": "clevis", "keyslots": ["1"], "jwe": {"protected": code(json.dumps(top))}})
        for out, bad in (("device /dev/vda3\n" + token, "did not list"), ("", "no disk"),
                         ("device /dev/vda3\n1: tang '{\"url\":\"http://one\"}'\n" + token, None),        # (one a person made: left alone)
                         ("device /dev/vda3\n1: sss '{\"t\":1,\"pins\":{\"tang\":[{\"url\":\"http://one\"}]}}'\n" + token, None), ("device /dev/vda3\n", None)):
            with mock.patch.object(unlock.remote, "run", return_value=out.encode()), mock.patch.object(unlock.luks, "keep_opens"), \
                    mock.patch.object(unlock.luks, "known_opens", return_value=""):
                if bad:
                    self.assertRaisesRegex(util.KiwiError, bad, unlock._listing, h, "t", "k")
                else:
                    self.assertEqual(unlock._listing(h, "t", "k"), out)

    def test_a_new_control_node_gets_ssh_before_replacing_a_binding(self):
        h = self.near({"hosts": {"client": {"role": "node", "node": {"modules": ["control"]},
                                             "unlock": {"rings": ["one", "two"], "threshold": 2}}}}).hosts["client"]
        self.install.side_effect = util.KiwiError("full")
        with mock.patch.object(unlock, "_rebind") as rebind, self.assertRaises(unlock.BootSSHFailed):
            unlock.bind(h, "t", {})
        rebind.assert_not_called()
        self.assertTrue(h.boot_ssh_failed)

    def test_an_older_kernel_does_not_hold_the_binding_up(self):
        """A control node with a full /boot, or a kernel whose modules are gone: its first Tang binding, and new Tang keys, waited for ever.
        The kernel it starts by default has Boot SSH; the older one is started by a person at its screen."""
        h = self.near({"hosts": {"client": {"role": "node", "node": {"modules": ["control"]},
                                             "unlock": {"rings": ["one", "two"], "threshold": 2}}}}).hosts["client"]
        for boots, bound in (("6.12", True), ("6.1", False)):
            said = ("image 6.1 failed 0 - modules\nimage 6.12 ok\nimage-boots %s" % boots).encode()
            self.install.side_effect = lambda host, *a: (b"ssh-ed25519 AAAAboot", unlock.images_said(host, said, set())[0])  # noqa: B023
            with mock.patch.object(unlock, "_rebind", return_value=True) as rebind, mock.patch.object(util, "warn"):
                if bound:
                    unlock.bind(h, "t", {})
                else:
                    self.assertRaises(unlock.BootSSHFailed, unlock.bind, h, "t", {})
            self.assertEqual(rebind.called, bound)
            self.assertEqual(unlock.images_left(h)[0], ["6.1"])         # (said, and the next apply tries again)

    def test_install_media_take_the_password_whatever_was_there_before(self):
        """One given in the settings is no one-time password: its first boot has to be opened and its new key accepted all the same."""
        for settings in ({}, {"ssh": False}):
            h = self.near({"hosts": {"client": {"target": "debian", "debian": {"encrypt": True, "passphrase": "correct horse battery"},
                                                 "unlock": dict(rings=["one"], **settings)}}}).hosts["client"]
            self.assertFalse(h.cfg["unlock"]["ssh"])
            self.assertEqual(debian._ssh_at_boot(h), not settings)
            unlock._boot_ssh_is(h, "gone")        # (an earlier install of that name)
            self.assertFalse(unlock.takes_password(h))
            unlock.luks.install_key(h)
            self.assertEqual(unlock.takes_password(h), not settings)

    def test_the_first_apply_of_another_machine_under_that_name(self):
        h = self.host()
        unlock._boot_ssh_is(h, "gone")
        unlock._keep_json(h.fleet, unlock.CONTROLLER_KEYS_IN, {"client": [], "other": []})
        done = {"applied": {"client": 10}}
        self.assertFalse(cli.new_machine(h, SimpleNamespace(), done))
        for args, state in (({"as": "root@client"}, done), ({"new_host_key": True}, done), ({}, {})):
            self.assertTrue(cli.new_machine(h, SimpleNamespace(**args), state))
        unlock.boot_ssh_anew(h)
        self.assertEqual((self.word(h), unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN)), ("", {"other": []}))
        self.assertTrue(unlock.takes_password(h))

    def test_a_reinstall_with_an_older_key_on_record_can_still_use_its_media(self):
        h = test_unlock_set.network(self).hosts["lychee"]
        with mock.patch.object(unlock.luks, "on_media", return_value=("new once", "")), \
                mock.patch.object(unlock.remote, "_answers", return_value=True), \
                mock.patch.object(unlock, "_initramfs_ssh_argv", return_value=["StrictHostKeyChecking=yes"]), \
                mock.patch.object(unlock, "_send_password", return_value=mock.Mock(returncode=0)) as sent:
            self.assertFalse(unlock.luks.at_first_boot(h))
            unlock.type_key(h, ways=[("192.0.2.1", 2222, None)])
            sent.assert_called_once()

    def test_what_is_not_known_counts_as_there_and_as_not_ready(self):
        """A record that is missing (one kernel's image failed under an earlier release): its keys are looked after, the password goes there, and
        no phone is told that it can log in."""
        h = self.host()
        unlock._boot_ssh_is(h, "")
        mine = {"phone": "ssh-ed25519 " + "A" * 68}
        util.write_text(h.fleet.resolve_path(unlock.CONTROLLER_KEYS), json.dumps(mine))
        self.assertIsNone(self.record(h))
        self.assertEqual([x.name for x in cli.boot_systems(h.fleet)] if h.name not in cli.not_installed(h.fleet) else ["client"], ["client"])
        self.assertEqual(unlock.boot_keys_left(h.fleet, ["client"])["client"]["come"], ["phone"])
        self.opened = False
        self.install.side_effect = util.KiwiError("full")
        with mock.patch.object(util, "warn"):
            unlock.bind(h, "t", {})
        self.assertIsNone(self.record(h))
        self.stays(h, pending=True)
        self.assertFalse(unlock.kit(h.fleet, "phone")["machines"][0]["ready"])
        self.install.side_effect = None
        h.boot_ssh_failed = False
        unlock.bind(h, "t", {})
        self.stays(h)
        self.assertTrue(unlock.kit(h.fleet, "phone")["machines"][0]["ready"])

    def test_a_removal_that_failed_is_tried_again(self):
        for left in (False, True):
            h = self.host()
            self.remove.reset_mock()
            self.remove.side_effect = None if left else util.KiwiError("cannot rebuild")
            self.remove.return_value = (b"", ["6.1"] if left else [])
            with mock.patch.object(util, "warn"):
                unlock.bind(h, "t", {})
            self.remove.assert_called_once()
            self.assertTrue(h.boot_ssh_failed)
            self.assertTrue(unlock.takes_password(h))       # Unlock disk goes on using it

    def test_one_silent_server_of_several_does_not_hold_it_up(self):
        away, seen = {("two", "plum"): "away", ("old", "fig"): "away"}, {("one", "fig"): tangkeys.EMERGENCY_OPEN}
        for need, lent, ended, gone in ((1, away, {}, True), (1, seen, {}, True), (2, away, {}, False), (2, {("old", "fig"): "away"}, {}, True),
                                        (2, seen, {}, False), (2, {("one", "fig"): "away"}, seen, False)):
            h = self.host()
            h.cfg["unlock"]["threshold"] = need
            self.remove.reset_mock()
            self.install.reset_mock()
            with mock.patch.object(tangkeys, "lend", return_value=dict(lent)), mock.patch.object(tangkeys, "unlend", return_value=dict(ended)):
                unlock.bind(h, "t", {})
            (self.gone if gone else self.stays)(h)

    def test_an_emergency_answer_of_a_server_nobody_could_ask_before(self):
        """Two of three needed. The first call to the one with the open emergency key fails, the second one sees it: that key may have opened it."""
        h = self.near({"hosts": {"client": {"unlock": dict(rings=["one", "two", "three"], threshold=2)}}}).hosts["client"]
        with mock.patch.object(tangkeys, "lend", return_value={("one", "fig"): "away"}), \
                mock.patch.object(tangkeys, "unlend", return_value={("one", "fig"): tangkeys.EMERGENCY_OPEN}):
            unlock.bind(h, "t", {})
        self.stays(h)

    def test_a_start_the_emergency_key_opened_is_no_proof_once_its_minutes_are_over(self):
        """Two of two needed. At the start only one answered, and a person opened the emergency key there. An hour later its minutes are over
        and both answer: Clevis had opened the disk, so Boot SSH went, and no start had ever reached both. The Tang servers know how long
        their emergency keys have been out; one that cannot say it for the whole time since that start leaves Boot SSH where it is."""
        hosts = {"fig": server("one"), "plum": server("two"), "client": {"unlock": {"rings": ["one", "two"], "threshold": 2}}}
        servers, boxes, away = {}, {}, set()
        clock = os.path.join(self.tmp, "uptime")

        def at(seconds):
            util.write_text(clock, "%d.50 1.00\n" % seconds)

        def ask(server, ring, cmd, names, *minutes):
            if ring in away:
                raise util.KiwiError("away")
            return boxes[ring].t(cmd, *map(str, minutes), *names).stdout

        def apply(gone, up):
            h = self.near({"hosts": hosts}).hosts["client"]
            unlock._boot_ssh_is(h, "there")
            servers.update(one=(h.fleet.hosts["fig"], 7500), two=(h.fleet.hosts["plum"], 7500))
            self.up = up
            self.remove.reset_mock()
            self.install.reset_mock()
            unlock.bind(h, "t", servers)
            (self.gone if gone else self.stays)(h)

        at(100)
        for ring in ("one", "two"):
            boxes[ring] = test_tang_keys.Sandbox(self)
            boxes[ring].env["KT_UPTIME"] = clock
            boxes[ring].t("keys", "client", "client.now")
        with mock.patch.object(tangkeys, "lend", LEND), mock.patch.object(tangkeys, "unlend", UNLEND), mock.patch.object(tangkeys, "ask", ask):
            at(1000)                                    # it starts, and a person opens the emergency key of one of them
            boxes["one"].t("open", "15", "client", "client.now")
            at(1950)
            boxes["one"].t("fill")
            at(4600)
            self.assertFalse(boxes["one"].answers("client.now"))
            apply(False, 3600)
            apply(True, 1800)                           # another start since: nobody opened it for that
            away.add("two")
            apply(False, 1800)                          # one that cannot be asked cannot say it
            away.clear()
            # "": by a timer of an older release, which notes nothing: its end counts from the first look that finds it closed
            for minutes_end, proven in (("close", True), ("", False)):
                at(6000)
                boxes["two"].t("open", "15", "client.now")
                at(6060)
                if minutes_end:
                    boxes["two"].t("close", "client")
                else:
                    os.remove(os.path.join(boxes["two"].ram(), "client.now.jwk"))
                at(6500)
                apply(proven, 400)
            at(7000)
            apply(True, 450)                            # (it started after that look)
            # its five minutes are over, no timer ran, and it answers still: a start then, and only later it goes, unseen. The end of its
            # minutes was taken for the end of its answers (Codex, 30 Dec 2026)
            boxes["two"].t("open", "5", "client.now")
            at(8100)
            os.remove(os.path.join(boxes["two"].ram(), "client.now.jwk"))
            at(8400)
            apply(False, 400)                           # (this look is the first that finds it closed)
            at(8500)
            apply(False, 300)
            at(8900)
            apply(True, 300)
            at(20)                                      # the Tang servers' machine started since: what was before is not known
            for ring in boxes:
                for name in os.listdir(boxes[ring].ram()):
                    os.remove(os.path.join(boxes[ring].ram(), name))
                boxes[ring].t("fill")
            at(620)
            apply(False, 1800)
            apply(True, 300)

    def test_unlock_all_takes_a_machine_only_its_tang_servers_know_of(self):
        h = self.host()
        unlock._boot_ssh_is(h, "gone")
        folder = os.path.join(self.tmp, "reports")
        os.makedirs(folder)
        util.write_text(folder + "/fig.txt", "tang_asks=one client,gone\n")
        look = {"time": time.time(), "hosts": [{"host": "client", "locked": True}, {"host": "gone", "locked": True}]}
        with mock.patch.object(controlsync, "remote_of", return_value={"url": "x"}), \
                mock.patch.object(controlsync, "status_api", side_effect=lambda d: look):
            with mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=folder):
                self.assertIn("client", cli.waits_for_tang(h.fleet))
            os.environ.pop("KIWI_AGENT_REPORTS", None)
            self.assertEqual(cli.waits_for_tang(h.fleet), {"client"})
            look["time"] -= 3600
            self.assertEqual(cli.waits_for_tang(h.fleet), set())
            with mock.patch.object(cli, "waits_for_tang", return_value={"client"}), mock.patch.object(unlock, "waiting_place", return_value=None), \
                    mock.patch.object(unlock, "ring_servers", return_value={}), \
                    mock.patch.object(cli, "unlock_by_control", return_value=True) as sent:
                cli.main(["unlock", h.fleet.path, "--all"])
            self.assertEqual(sent.call_args.args[1], ["client"])

    def test_what_the_machine_says_of_its_start(self):
        with tempfile.TemporaryDirectory() as d:
            run, tools = os.path.join(d, "run"), os.path.join(d, "bin")
            os.makedirs(run + "/kiwi-server")
            os.makedirs(tools)
            with open(tools + "/journalctl", "w") as f:
                f.write('#!/bin/sh\ncat "$JOURNAL" 2>/dev/null\n')
            os.chmod(tools + "/journalctl", 0o755)
            script = unlock.OPENED_BY_TANG.replace("/run/", run + "/")

            def says(opened=None, journal="", **files):
                for name in os.listdir(run + "/kiwi-server"):
                    os.remove(run + "/kiwi-server/" + name)
                for name, text in dict(files, **({} if opened is None else {"opened": opened})).items():
                    at = run + ("/kiwi-opened" if name == "opened" else "/kiwi-server/" + {"anew": "bound-anew", "tpm": "self-unlock.start"}[name])
                    util.write_text(at, text)
                if opened is None and os.path.exists(run + "/kiwi-opened"):
                    os.remove(run + "/kiwi-opened")
                util.write_text(d + "/journal", journal)
                return subprocess.run(["bash", "-c", script], env={"PATH": tools + ":" + os.environ["PATH"], "JOURNAL": d + "/journal"},
                                      capture_output=True, check=True).stdout.decode()
            started = "tang %s" % util.read_text("/proc/uptime").split(".")[0]
            self.assertAlmostEqual(int(says("kept\n12.34\n").split()[1]), int(started.split()[1]), delta=5)      # (since when it runs)
            self.assertTrue(says("kept\n12.34\n"))
            self.assertFalse(says("kept\n"))                       # typed at its screen or sent over SSH
            self.assertFalse(says("kept\n", journal="Unlocked /dev/vda3 successfully\n"))
            self.assertFalse(says())                               # an older boot system says nothing
            self.assertTrue(says(journal="Unlocked /dev/vda3 successfully\n"))
            self.assertFalse(says(journal="Error communicating with the server!\n"))
            self.assertFalse(says("kept\n12.34\n", anew=""))       # bound anew since
            self.assertFalse(says("kept\n12.34\n", tpm="on\n"))     # Self-unlock: its TPM may have done it

    def test_the_disk_must_have_the_slot_that_passed(self):
        with mock.patch.object(unlock, "_listing", side_effect=["device /dev/vda3\n", self.listing]):
            h = self.host()
            unlock.bind(h, "t", {})
        self.stays(h)


class TestSwitch(test_unlock_set.Controls, Near):
    def test_row_settings_and_command_agree(self):
        f = test_unlock_set.network(self)
        self.assertIs(self.shown(f, "lychee", "ssh"), False)
        # Its current boot image can still take the password until Apply has proved Tang.
        util.write_text(f.resolve_path(unlock.CONTROLLER_KEYS_IN), '{"lychee": []}')
        rows = unlock.picture(f, self.roles, self.ms)
        m = next(r for r in rows if r["name"] == "lychee")
        self.assertFalse(m["ssh"])
        self.assertTrue(m["over_ssh"])
        self.assertEqual(m["ssh_reason"], "")
        ssh = next(r for r in ui.ways_to_unlock(rows, m) if r["title"] == "Boot SSH")
        self.assertEqual(ssh["sub"], "Off: Tang unlocks it")
        self.assertEqual(ssh["info"], form.BOOT_SSH_HELP)
        self.assertIn("Tang on its LAN unlocks every start", form.BOOT_SSH_HELP)
        self.assertEqual(ssh["switch"]["do"], "unlock-set:ssh:on:lychee")
        lines = []
        unlock.say_picture(rows, out=lines.append)
        self.assertIn("Boot SSH off", next(s for s in lines if s.startswith("lychee")))
        f = self.set_from_row(f, "lychee", "ssh", "on")
        self.assertTrue(f.raw["hosts"]["lychee"]["unlock"]["ssh"])
        self.assertTrue(self.shown(f, "lychee", "ssh"))
        lines = []
        unlock.say_picture(unlock.picture(f, self.roles, self.ms), out=lines.append)
        self.assertIn("Boot SSH on", next(s for s in lines if s.startswith("lychee")))
        f = self.set_from_row(f, "lychee", "ssh", "off")
        self.assertIs(f.raw["hosts"]["lychee"]["unlock"]["ssh"], False)
        # The same choice as under defaults still belongs to this machine if that network setting changes later.
        f.raw["defaults"]["unlock"] = {"ssh": True}
        f = self.set_from_row(self.fleet(f.raw), "lychee", "ssh", "on")
        self.assertIs(f.raw["hosts"]["lychee"]["unlock"]["ssh"], True)

    def test_last_server_question_predicts_the_setting_after_apply(self):
        for settings in ({}, {"ssh": False}, {"ssh": True}):
            f = test_unlock_set.network(self, lychee=settings)
            rows = unlock.picture(f, self.roles, self.ms)
            m = next(r for r in rows if r["name"] == "lychee")
            question = next(r for r in ui.tang_controls(rows, m) if r["title"] == "papaya")["switch"]["ask"][1]
            f = self.set_from_row(f, "lychee", "tang-off", "infra")
            self.assertEqual("Unlock disk" in question, settings.get("ssh", True))
            self.assertEqual(f.hosts["lychee"].cfg["unlock"]["ssh"], "Unlock disk" in question)

    def test_a_pc_has_no_boot_ssh_even_with_an_inherited_choice(self):
        f = self.near({"defaults": self.base_defaults(unlock={"ssh": True}),
                        "hosts": {"pc": {"target": "pc", "unlock": {"rings": ["infra"]}}}})
        rows = unlock.picture(f, self.roles, self.ms)
        self.assertTrue(f.hosts["pc"].cfg["unlock"]["ssh"])
        self.assertFalse(rows[0]["ssh"])
        self.assertNotIn("Boot SSH", [r["title"] for r in ui.ways_to_unlock(rows, rows[0])])
        self.assertNotIn("unlock.ssh", [x["name"] for g in self.groups(f, "pc") for x in g["fields"]])

    def test_new_encrypted_machines_with_tang_do_not_pin_the_switch(self):
        h = {"unlock": {"rings": ["home"]}}
        targets.get("debian").new_install(h)
        self.assertEqual(h["unlock"], {"rings": ["home"]})
        for name in ("debian", "armbian"):
            lines, _ = targets.get(name).setup_fields([], "home", board="odroidm1", builder="builder", accept_plain=False,
                                                      as_is=False, inherited_disk=False, arch="amd64")
            self.assertIn("    unlock: { rings: [home] }", lines)

    def test_a_machine_added_without_a_tang_server_gives_boot_ssh_up_when_one_comes(self):
        """Add wrote unlock.ssh: true into its file, as if a person had chosen it: Boot SSH stayed for good (backlog 770)."""
        def add(path, name, system, **more):
            return setup.add_home_machine(path, "minimal", "192.168.2.%d" % (30 + len(name)), name, system, "192.168.2.1", **more)
        path = os.path.join(self.tmp, "added.yaml")
        for system, more in (("debian", {}), ("ucore", {}), ("coreos", {}), ("armbian", {"board": "odroidm1", "builder": "fig"})):
            util.write_text(path, yaml.safe_dump({"defaults": self.base_defaults(), "hosts": {
                "gate": {"role": "master", "target": "debian", "debian": {"encrypt": True}, "unlock": {"ssh": True}, "master": {"vpn-server": {"wg_host": "203.0.113.7"}}},
                "fig": {"role": "node", "node": {"modules": ["mesh"]}, "network": {"dhcp": False, "address": "192.168.2.30/24", "gateway": "192.168.2.1"}}}}))
            add(path, "quince", system, **more)
            setup.add_host(path, "gate-two", "master", target="debian")
            data = yaml.safe_load(util.read_text(path))
            fleet = config.Fleet.load(path)
            with self.subTest(system=system):
                for name in ("quince", "gate-two"):
                    self.assertNotIn("ssh", data["hosts"][name].get("unlock") or {})
                    self.assertEqual((fleet.hosts[name].cfg["unlock"]["ssh"], fleet.hosts[name].boot_ssh_reason), (True, "no-tang"), name)
                data["hosts"]["fig"]["node"] = {"modules": ["mesh", "tang"], "tang": {"rings": {"home": 7500}}}
                data["hosts"]["quince"]["unlock"] = {"rings": ["home"]}         # (rings.plan writes it so)
                now = config.Fleet(path, data).hosts
                self.assertTrue(unlock.tang_only(now["quince"]))
                self.assertEqual((now["gate"].boot_ssh_reason, now["gate"].cfg["unlock"]["ssh"]), ("set", True))        # (a person's stays)

    def test_a_rented_master_is_added_with_boot_ssh_where_the_network_switched_it_off(self):
        """defaults: unlock.ssh false, and no Tang server at home, or one that comes through Boot SSH's own tunnel: the standby master was added
        without a word, inherited "off", and waited at a screen nobody sees. 2.452.0 wrote it on (Codex, 30 Dec 2026)."""
        path = os.path.join(self.tmp, "rented.yaml")
        for tang, off, on in ((False, True, True), (True, True, True), (False, False, False), (True, False, False)):
            node = {"role": "node", "node": {"modules": ["mesh", "tang"], "tang": {"rings": {"home": 7500}}} if tang else {"modules": ["mesh"]}}
            util.write_text(path, yaml.safe_dump({"defaults": self.base_defaults(**({"unlock": {"ssh": False}} if off else {})), "hosts": {
                "gate": {"role": "master", "target": "debian", "debian": {"encrypt": True}, "unlock": {"ssh": True},
                         "master": {"vpn-server": {"wg_host": "203.0.113.7"}}},
                "fig": dict(node, network={"dhcp": False, "address": "192.168.2.30/24", "gateway": "192.168.2.1"})}}))
            setup.add_standby(path, "203.0.113.8")
            setup.add_host(path, "plum", "master", target="debian", address="203.0.113.9")
            data, hosts = yaml.safe_load(util.read_text(path))["hosts"], config.Fleet.load(path).hosts
            for name, own in (("gate-b", data["gate"]["standby"]["gate-b"]), ("plum", data["plum"])):
                with self.subTest(name=name, tang=tang, off=off):
                    self.assertEqual((own.get("unlock") or {}).get("ssh"), True if on else None)
                    self.assertEqual((own.get("unlock") or {}).get("rings"), ["home"] if tang else None)
                    self.assertTrue(hosts[name].cfg["unlock"]["ssh"])

    def test_settings_in_the_app_and_on_the_page_show_the_same_choice(self):
        # Exercise the app's Settings rows without a display, as in TestForm.
        import ast
        from pathlib import Path
        tree = ast.parse((Path(test_unlock_set.ROOT) / "gui" / "kiwi-server-gui").read_text())
        editor = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Form")
        editor.body = [n for n in editor.body if isinstance(n, ast.FunctionDef) and n.name in ("bool_row", "model_row")]
        ns = {"Gtk": mock.Mock(), "Adw": mock.Mock()}
        exec(compile(ast.Module([editor], []), "kiwi-server-gui", "exec"), ns)
        app = ns["Form"]()
        app.inherited = app.current = lambda field: None
        app.role_name = lambda: "node"
        app.row_for = app.bool_row
        f = test_unlock_set.network(self)
        for host, label in ((None, "Automatic"), ("lychee", "Automatic (off)"), ("papaya", "Automatic (on)")):
            field = next(x for g in self.groups(f, host) for x in g["fields"] if x["name"] == "unlock.ssh")
            r = ui.setting(field, host)
            self.assertEqual(r["field"]["value"], "")
            self.assertEqual([o["label"] for o in r["field"]["options"]], [label, "On", "Off"])
            app.scope = host or "defaults"
            app.model_row(r)
            ns["Gtk"].StringList.new.assert_called_with([label, "On", "Off"])

    def test_a_spare_tunnel_keeps_working(self):
        """The control node's own Tang server as the spare way beside one that answers directly: written down by a person, it comes in
        through Boot SSH as before."""
        for need in (1, 2):
            f = test_unlock_set.network(self, lychee={"rings": ["infra", "home"], "threshold": need, "via": {"home": "http://127.0.0.1:7500"}})
            self.assertIs(f.hosts["lychee"].cfg["unlock"]["ssh"], True)
            with mock.patch.object(unlock, "open_disk") as forward, mock.patch.object(unlock, "waiting_place", return_value=None), \
                    mock.patch.object(tangkeys, "let", return_value={"lychee": ["papaya", "lime"]}), mock.patch.object(util, "say"):
                cli.unlock_disks(f, {}, ["lychee"])
            forward.assert_called_once()
