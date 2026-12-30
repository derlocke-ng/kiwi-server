"""kiwi-server apply --careful (lib/kiwiserver/careful.py): the order, and asking a machine's sites."""
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "lib"))

from kiwiserver import careful, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


def host(name, modules=(), role="node", standby_of=None, vip=None):
    raw = {"modules": list(modules)}
    if vip:
        raw["vip"] = {"address": vip}
    return types.SimpleNamespace(name=name, hostname=name + ".home", domain="home", role=role, modules=list(modules),
                                 standby_of=standby_of, role_settings_raw=raw)


class TestCareful(unittest.TestCase):
    roles = {"master": types.SimpleNamespace(node_type="master"), "node": types.SimpleNamespace(node_type="node")}

    def test_the_least_important_first_and_the_holder_of_a_moving_address_after_the_one_that_waits(self):
        hs = [host("sorbet", ["vpn-server", "dns"], role="master"), host("compote", ["vpn-server"], role="master", standby_of="sorbet"),
              host("lime", ["dns", "gateway", "vip"], vip="192.168.2.69/16"), host("rockpi", ["dns", "gateway", "vip"], vip="192.168.2.69/16"),
              host("lychee", ["tang", "backup-server"]), host("medlar", ["reverse-proxy", "git"]),
              host("papaya", ["control", "cloud", "dns"]), host("apple", ["reverse-proxy"])]
        pair = [(hs[2], "192.168.2.64"), (hs[3], "192.168.2.67")]
        renderer = types.SimpleNamespace(vip_pair=lambda h: pair if h.name in ("lime", "rockpi") else [])
        asked = []

        def holds(h, address):
            asked.append((h.name, address))
            return h.name == "lime"
        got = [h.name for h in careful.order(None, self.roles, hs, renderer, holds=holds, me="papaya")]
        self.assertEqual(got, ["apple", "medlar",               # nothing leans on them
                               "lychee", "rockpi", "lime",      # rings and names; rockpi waits, lime holds the address
                               "compote", "sorbet",             # the standby, then the master
                               "papaya"])                       # the machine this runs on, last
        self.assertEqual(sorted(asked), [("lime", "192.168.2.69"), ("rockpi", "192.168.2.69")])
        # a machine that does not say whether it holds the address counts as waiting: by name then
        got = [h.name for h in careful.order(None, self.roles, hs[2:4], renderer, holds=lambda h, a: None)]
        self.assertEqual(got, ["lime", "rockpi"])

    def test_a_machines_sites_are_asked_until_they_answer(self):
        h = host("medlar")
        outs = iter([b"bad git.medlar.home:502 paste.medlar.home:000\n", b"bad paste.medlar.home:502\n", b"bad\nbusy -\n"])
        now, slept, sent = [0.0], [], []

        def run(tgt, script):
            sent.append(script)
            return next(outs)
        bad = careful.answers(h, "core@medlar", ["git.medlar.home", "paste.medlar.home"], run=run, wait=120,
                              sleep=lambda s: (slept.append(s), now.__setitem__(0, now[0] + s)), clock=lambda: now[0])
        self.assertEqual((bad, slept), ([], [5, 5]))
        self.assertIn("NAMES='git.medlar.home paste.medlar.home'", sent[0])
        # one that keeps failing is named when the time is up; a machine that stops answering too
        bad = careful.answers(h, "core@medlar", ["git.medlar.home"], run=lambda t, s: b"bad git.medlar.home:502\n", wait=12,
                              sleep=lambda s: now.__setitem__(0, now[0] + s), clock=lambda: now[0])
        self.assertEqual(bad, ["git.medlar.home:502"])

        def gone(tgt, script):
            raise KiwiError("medlar: ssh: connect to host medlar.home port 22: Connection refused")
        bad = careful.answers(h, "core@medlar", ["git.medlar.home"], run=gone, wait=0, sleep=lambda s: None, clock=lambda: now[0])
        self.assertIn("Connection refused", bad[0])
        # no site: its parts are still asked, and one that reports unhealthy is named
        sick = careful.answers(h, "core@medlar", [], run=lambda t, s: b"bad kn-vault:unhealthy\n", wait=0, sleep=lambda s: None,
                               clock=lambda: now[0])
        self.assertEqual(sick, ["kn-vault:unhealthy"])
        self.assertEqual(careful.answers(h, "core@medlar", [], run=lambda t, s: b"bad\n", wait=0), ["?"])

    def test_after_a_master_the_networks_sites_are_asked_through_its_pihole(self):
        r = types.SimpleNamespace(dns_records=lambda: [("10.9.0.11", "lime.home"), ("10.9.0.11", "pihole.lime.home"),
                                                       ("10.9.0.12", "vault.quince.home"), ("10.9.0.12", "vault.quince.home")])
        self.assertEqual(careful.network_names(r), ["pihole.lime.home", "vault.quince.home"])
        outs = iter([b"bad vault.quince.home:000\n", b"bad\n"])
        sent, now = [], [0.0]
        bad = careful.answers(host("sorbet", role="master"), "core@sorbet", careful.network_names(r),
                              run=lambda t, s: sent.append(s) or next(outs), script=careful.MESH_SCRIPT,
                              sleep=lambda s: now.__setitem__(0, now[0] + s), clock=lambda: now[0])
        self.assertEqual(bad, [])                                           # the tunnel came back on the second look
        self.assertIn('"$rt" exec "$p" curl', sent[0])
        self.assertIn("NAMES='pihole.lime.home vault.quince.home'", sent[0])

    def test_a_site_silent_before_a_masters_apply_is_not_asked_after_it(self):
        """lemonaide was off (28 Nov 2026): its site did not answer before sorbet's apply either, and
        stopped the careful apply after it. Now it is asked once before, without waiting."""
        sent = []
        got = careful.silent(host("sorbet", role="master"), "core@sorbet", ["ai.lemonaide.home", "cloud.papaya.home"],
                             run=lambda t, s: sent.append(s) or b"bad ai.lemonaide.home:000\n")
        self.assertEqual(got, ["ai.lemonaide.home"])
        self.assertEqual(len(sent), 1)                                  # once: no waiting for it
        self.assertIn('"$rt" exec "$p" curl', sent[0])

    def on_a_master(self, script, runtime, pihole=True):
        """What a script says on a master whose stack runs under `runtime`, with the other program there too (uCore)."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        util.write_text(os.path.join(d, "stack.env"), "STACK_PREFIX=km\nSTACK_RUNTIME=%s\n" % runtime)
        for name in ("podman", "docker"):
            with open(os.path.join(d, name), "w") as f:
                f.write("#!/bin/sh\n" + ("exit 0\n" if name != runtime else
                                        'case "$*" in\n"ps --filter health=unhealthy "*) echo km-vault ;;\n'
                                        '"ps --filter "*) ;;\nps*) echo km-nginx; %s ;;\n'
                                        '*"https://vault.quince.home/") printf 502 ;;\n*"https://"*) printf 200 ;;\n'
                                        '*dig*quad9.net*) echo 192.0.2.9 ;;\nesac\n' % ("echo km-pihole" if pihole else ":")))
            os.chmod(os.path.join(d, name), 0o755)
        return subprocess.run(["sh", "-c", script], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              env=dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], KIWI_STACK_ENV=os.path.join(d, "stack.env"))).stdout.splitlines()

    def test_the_stacks_own_runtime_is_asked(self):
        """22 Dec 2026: on a master with `runtime: docker` the update said that the network's services answer, and had asked
        none of them; `check` said that all 0 checks pass."""
        from kiwiserver import cli
        for runtime in ("podman", "docker"):
            asked = "NAMES='pihole.lime.home vault.quince.home'\nLOOKUP='lime.home quad9.net'\n"
            self.assertEqual(self.on_a_master(asked + careful.MESH_SCRIPT, runtime), ["bad vault.quince.home:502"])
            self.assertEqual(self.on_a_master("NAMES=\n" + careful.VERIFY_SCRIPT, runtime)[0], "bad km-vault:unhealthy")
            self.assertEqual(self.on_a_master(asked + cli.CHECK_SCRIPT, runtime), [
                "https pihole.lime.home 200", "https vault.quince.home 502", "dns lime.home none", "dns quad9.net 192.0.2.9"])
            # its Pi-hole does not run: nothing was asked, and that is said
            self.assertEqual(self.on_a_master(asked + careful.MESH_SCRIPT, runtime, pihole=False), ["bad dns:down"])
            self.assertEqual(self.on_a_master(asked + cli.CHECK_SCRIPT, runtime, pihole=False), ["skip no Pi-hole runs"])

    def test_a_master_whose_pihole_does_not_run(self):
        """Before its apply: none of the network's sites answers through it. After a reboot: that is what is not well."""
        sites = ["pihole.lime.home", "vault.quince.home"]
        down = lambda t, s: b"bad dns:down\n"           # noqa: E731
        self.assertEqual(careful.silent(host("sorbet", role="master"), "t", sites, run=down), sites)
        sorbet = types.SimpleNamespace(name="sorbet", domain="home", modules=["dns"], role_settings_raw={})
        said = lambda t, s: b"bad dns:down\n" if careful.MESH_SCRIPT in s else b"bad\nbusy -\n"      # noqa: E731
        self.assertEqual(careful.unwell(sorbet, "t", [], sites, wait=0, run=said), ["its Pi-hole does not run"])
        sorbet.modules = ["reverse-proxy"]              # (a master without the dns app: there is none to ask through)
        self.assertEqual(careful.unwell(sorbet, "t", [], sites, wait=0, run=said), [])

    def test_only_the_machines_own_names_under_the_fleets_domain_are_asked(self):
        r = types.SimpleNamespace(scan=lambda: None, aliases={"cloud.home"},
                                  _names={"medlar.home": ["medlar.home", "git.medlar.home", "*.medlar.home", "paste.dlhost.eu",
                                                          "cloud.home", "paste.medlar.home"]})
        self.assertEqual(careful.names_of(r, host("medlar")), ["git.medlar.home", "paste.medlar.home"])

    def test_the_script_counts_a_login_or_a_redirect_as_an_answer(self):
        d = self.enterContext(tempfile.TemporaryDirectory())
        with open(os.path.join(d, "curl"), "w") as f:
            f.write('#!/bin/sh\nfor a in "$@"; do u=$a; done\ncase $u in *ok*) printf 200 ;; *login*) printf 401 ;; *moved*) printf 302 ;; '
                    '*down*) printf 502 ;; *) exit 7 ;; esac\n')
        os.chmod(os.path.join(d, "curl"), 0o755)
        r = subprocess.run(["sh", "-c", "NAMES='ok.m.home login.m.home moved.m.home down.m.home gone.m.home'\n" + careful.VERIFY_SCRIPT],
                           capture_output=True, text=True, env=dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"]))
        self.assertEqual(r.stdout.splitlines()[0], "bad down.m.home:502 gone.m.home:000")
        # a part that reports unhealthy counts too (one that is starting does not: podman's filter)
        with open(os.path.join(d, "podman"), "w") as f:
            f.write('#!/bin/sh\n[ "$*" = "ps --filter health=unhealthy --format {{.Names}}" ] && echo kn-vault\n')
        os.chmod(os.path.join(d, "podman"), 0o755)
        r = subprocess.run(["sh", "-c", "NAMES='ok.m.home'\n" + careful.VERIFY_SCRIPT],
                           capture_output=True, text=True, env=dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"]))
        self.assertEqual(r.stdout.splitlines()[0], "bad kn-vault:unhealthy")


class TestRestartInSteps(unittest.TestCase):
    """--reboot: a machine whose system waits for a restart gets it, and the next one waits until it is back with
    its disk open, its rings answering (the owner, 7 Dec 2026: "upgrades in steps, so that we wait until unlock
    nodes and needed services are up")."""

    first, second = "eb9b11cf-e322-4bbd-8171-d7f7391ff027", "721b3293-7abf-4dc7-b836-133ad2ac431d"

    def test_only_a_whole_boot_id_counts_on_either_side_of_a_reboot(self):
        h = host("lime")
        for bad in (self.first[:8], self.first[:-1], self.first.replace("-", ""), self.first.upper(), "g" + self.first[1:],
                    self.first.replace("-4bbd", "-1bbd"), self.first.replace("-8171", "-c171")):
            with self.subTest(before=bad), self.assertRaises(KiwiError):
                careful.needs_restart(h, "t", run=lambda t, s: ("fine\n%s\n" % bad).encode())
            with self.subTest(after=bad):
                self.assertFalse(careful._back(h, self.first, lambda t, s: bad.encode(), lambda h: "t"))
                self.assertFalse(careful._back(h, bad, lambda t, s: self.first.encode(), lambda h: "t"))
        sent = []
        with self.assertRaises(KiwiError):
            careful.restart_and_wait(h, lambda: "t", self.first[:8], run=lambda t, s: sent.append(s) or self.first.encode(), wait=0, sleep=lambda s: None)
        self.assertEqual(sent, [])

    def test_no_reboot_without_a_boot_id_to_compare(self):
        h, sent = host("lime"), []
        with self.assertRaises(KiwiError):
            careful.restart_and_wait(h, lambda: "t", "", run=lambda t, s: sent.append(s) or b"same-boot\n", wait=0, sleep=lambda s: None)
        self.assertEqual(sent, [])
        self.assertFalse(careful._back(h, "", lambda t, s: b"same-boot\n", lambda h: "t"))
        for reply in (b"", b"needs\n", b"fine\n", b"?\n%s\n" % self.first.encode(), b"needs\n%s\nextra\n" % self.first.encode()):
            with self.subTest(reply=reply), self.assertRaises(KiwiError):
                careful.needs_restart(h, "t", run=lambda t, s: reply)

    def test_a_lost_reply_to_reboot_waits_for_the_boot_before_closing_the_keys(self):
        def run(tgt, script):
            if "systemctl reboot" in script:
                error = KiwiError("Connection closed by remote host")
                error.status, error.unopened = 255, unopened
                raise error
            return self.second.encode()
        unopened = False
        careful.restart_and_wait(host("lime"), lambda: "t", self.first, run=run, sleep=lambda _: None, wait=0)
        unopened = True
        with self.assertRaisesRegex(KiwiError, "Connection closed"):
            careful.restart_and_wait(host("lime"), lambda: "t", self.first, run=run, sleep=lambda _: None, wait=0)

    def test_a_machine_is_restarted_and_waited_for(self):
        h = host("lime", modules=["tang"])
        h.role_settings_raw["tang"] = {"rings": {"infra": "7500", "home": "7501"}}
        self.assertEqual(careful.ring_ports(h), ["7500", "7501"])
        self.assertEqual(careful.ring_ports(host("fig")), [])
        self.assertEqual(careful.needs_restart(h, "t", run=lambda t, s: b"needs\n%s\n" % self.first.encode()), (True, self.first))
        self.assertEqual(careful.needs_restart(h, "t", run=lambda t, s: b"fine\n%s\n" % self.first.encode()), (False, self.first))
        sent, answers, now = [], iter([KiwiError("refused"), self.first.encode(), self.second.encode()]), [0.0]

        def run(tgt, script):
            sent.append(script)
            if "systemctl reboot" in script:
                return b""
            got = next(answers)
            if isinstance(got, Exception):
                raise got
            return got
        careful.restart_and_wait(h, lambda: "core@lime", self.first, run=run, sleep=lambda s: now.__setitem__(0, now[0] + s),
                                 clock=lambda: now[0])
        self.assertIn("systemctl reboot", sent[0])
        self.assertEqual(sent.count("cat /proc/sys/kernel/random/boot_id"), 3)     # away, the same boot, then back
        # not back in time (its disk waits for its LUKS password): said, and nothing after it goes
        with self.assertRaisesRegex(KiwiError, "waiting for unlock"):
            careful.restart_and_wait(h, lambda: "core@lime", self.second, run=lambda t, s: self.second.encode(), wait=60,
                                     sleep=lambda s: now.__setitem__(0, now[0] + s), clock=lambda: now[0])
        # its rings answer with their advertisements before the next machine goes
        self.assertIn('curl -sf -o /dev/null --max-time 5 "http://127.0.0.1:$p/adv"', careful.RINGS_SCRIPT)

    @unittest.skipUnless(os.path.exists("/bin/bash"), "no bash here")
    def test_a_masters_tang_server_is_asked_behind_its_gate(self):
        """kiwi2, 23 Dec 2026: the gate of a master's Tang port lets in enrolled machines only, so asked at the master's own
        address it never answered, and a master that was well was "not well: ring:7501" after each reboot."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)

        def tool(name, text):
            with open(os.path.join(d, name), "w") as f:
                f.write("#!/bin/bash\n" + text)
            os.chmod(os.path.join(d, name), 0o755)
        # (the container answers on 7501 only; from outside only 7500 does: a node's, without a gate)
        tool("podman", 'case "$1 $*" in ps*) echo km-vpn-server ;; exec*km-vpn-server*wget*:7501/adv) exit 0 ;; *) exit 1 ;; esac\n')
        tool("curl", 'case "$*" in *:7500/adv) exit 0 ;; *) exit 28 ;; esac\n')
        for ports, bad in (("7501", "bad"), ("7500 7501", "bad"), ("7502 7501", "bad ring:7502")):
            h = types.SimpleNamespace(name="quince", modules=["tang"],
                                      role_settings_raw={"tang": {"rings": {"r%d" % i: p for i, p in enumerate(ports.split())}}})

            def run(_tgt, script):
                if "NAMES=''" in script and "PORTS=" not in script:
                    return b"bad\nbusy -\n"
                return subprocess.run(["/bin/bash", "-c", script], capture_output=True, stdin=subprocess.DEVNULL,
                                      env={"PATH": d + ":" + os.environ.get("PATH", "/usr/bin:/bin")}).stdout
            # (through `unwell`: with two rings its script asked none of them: a review, 23 Dec 2026)
            self.assertEqual(careful.unwell(h, "core@quince", [], wait=0, run=run), bad.split()[1:])


class StandbyTest(unittest.TestCase):
    def test_a_standby_master_is_asked_for_its_containers_only(self):
        """kiwi2, 13 Dec 2026: Update network stopped at the standby master crumble-b, asked for crumble's pihole and wg
        sites, which only the active master answers; crumble and damson were never updated."""
        import types
        roles = {"master": types.SimpleNamespace(node_type="master"), "node": types.SimpleNamespace(node_type="node")}
        renderer = types.SimpleNamespace(scan=lambda: None, aliases=(), _names={"crumble.internal": [
            "pihole.crumble.internal", "control.crumble.internal"]})
        master = types.SimpleNamespace(name="crumble", hostname="crumble.internal", domain="internal", role="master", standby_of=None)
        standby = types.SimpleNamespace(name="crumble-b", hostname="crumble.internal", domain="internal", role="master",
                                        standby_of="crumble")
        # a master's own sites are asked with the network's, through its Pi-hole: on its own system they lead to
        # 127.0.0.1, where its reverse proxy is not, and every careful update stopped at crumble (13 Dec 2026)
        self.assertEqual(careful.to_ask(renderer, roles, master), ([], True))
        self.assertEqual(careful.to_ask(renderer, roles, standby), ([], False))


class RestartGuardTest(unittest.TestCase):
    def test_the_disk_check_must_finish(self):
        h = types.SimpleNamespace(name="lime", target="coreos", cfg={"unlock": {"rings": []}})
        for reply in (b"", b"ask", b"not-asked\n", b"asked\nmore\n", b"not asked\n"):
            with self.subTest(reply=reply):
                self.assertTrue(careful.kept_from_restart(h, "t", run=lambda t, s: reply))
        self.assertEqual(careful.kept_from_restart(h, "t", run=lambda t, s: b"asked\n"), "")

    def test_an_update_does_not_restart_a_machine_that_cannot_unlock_by_itself(self):
        """kiwi2, 13 Dec 2026: Update network rebooted crumble-b, whose disk opens only with its LUKS password over SSH; it
        waited at boot until morning. Its own maintenance window holds back for that; the update now does too. And only
        for that: 2.347.1 asked unlock.forwarded() of machines without any Tang server, which is true for all of them,
        so no such machine was rebooted, unencrypted ones too."""
        def host(target="debian", encrypt=False, **unlock_cfg):
            return types.SimpleNamespace(name="x", target=target, cfg={"unlock": dict({"rings": [], "threshold": 1}, **unlock_cfg),
                                                                       "debian": {"encrypt": encrypt}})

        def says(*words):
            return lambda tgt, script: (" ".join(words) + " asked\n").encode()

        def silent(tgt, script):
            raise KiwiError("exit status 255")
        person = "its disk opens only when someone unlocks it"
        self.assertEqual(careful.kept_from_restart(host(), "t", run=says()), "")                  # not encrypted: rebooted
        self.assertEqual(careful.kept_from_restart(host(encrypt=True, ssh=True), "t", run=says()), person)     # crumble-b
        self.assertEqual(careful.kept_from_restart(host(target="coreos"), "t", run=says("key-only")), person)  # the machine says
        ring = host(rings=["infra"])                                                               # opens by its Tang server
        self.assertEqual(careful.kept_from_restart(ring, "t", run=says()), "")
        self.assertIn("do not answer", careful.kept_from_restart(ring, "t", run=says("rings-silent")))
        self.assertIn("forwarded", careful.kept_from_restart(host(rings=["infra"], via={"infra": "http://127.0.0.1:7500"}), "t", run=says()))
        self.assertIn("someone unlocks", careful.kept_from_restart(host(rings=["infra"], at_boot="on-demand"), "t", run=says()))
        self.assertIn("someone unlocks", careful.kept_from_restart(host(rings=["infra"], at_boot="planned"), "t", run=says()))
        self.assertEqual(careful.kept_from_restart(host(rings=["infra"], at_boot="on-demand"), "t", run=says(), opened=True), "")
        # On demand and Self-unlock for updates (the owner, 25 Dec 2026: Self-unlock wins): an update's restart goes ahead once its
        # TPM opens the disk (cli.self_unlock_for_update turned it on first); without that it is kept back, and so is every
        # restart outside an update, where Self-unlock is off
        both = host(rings=["infra"], at_boot="on-demand", self="updates")
        self.assertEqual(careful.kept_from_restart(both, "t", run=lambda t, s: b"asked\n" if "echo asked" in s else b"self-unlock\n"), "")
        self.assertIn("someone unlocks", careful.kept_from_restart(both, "t", run=says()))
        self.assertIn("did not say", careful.kept_from_restart(host(), "t", run=silent))           # no answer: not rebooted
        self.assertEqual(careful.kept_from_restart(host()), "")                                    # (not asked: the fleet's word)
        self.assertIn("/usr/local/sbin/kiwi-key-only", careful.GUARDS_SCRIPT % {"key": "/usr/local/sbin/kiwi-key-only", "rings": "/r"})


if __name__ == "__main__":
    unittest.main()
