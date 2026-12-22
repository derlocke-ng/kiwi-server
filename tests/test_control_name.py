"""The control page's name without its machine, control.<domain> (backlog 16, docs/design/control-twice.md): it is still
right when the control node is another machine, and the name after the machine goes on answering. Who gets it, what
the certificate, the names and the access rules say, and how agents, controllers and the account login get along while
one side knows it and the other does not."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_kiwiserver import Base, WebBase, _have_web, have, write  # noqa: E402

from kiwiserver import cli, clientagent, config, controlsync, machineagent as agent, modules as modmod, names, schema, util, zone  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


def with_second(ms=None):
    """The modules with the control page's second name, whichever kiwi-modules this tree carries (it is there since 0.220)."""
    ms = ms or modmod.discover()
    m = ms.get("control")
    if not any(s.key == names.CONTROL_NAME for s in m.settings):
        m.settings.append(schema.Setting("control", {"key": names.CONTROL_NAME, "group": "Generated", "default": ""}))
    return ms


def without(ms):
    m = ms.get("control")
    m.settings[:] = [s for s in m.settings if s.key != names.CONTROL_NAME]
    return ms


class Net(Base):
    def net(self, papaya=None, **more):
        node = {"vpn_ip": "10.8.0.30", "vpn-client": {"wireguard_config": "secrets/wg.conf"}, "modules": ["vpn-client", "reverse-proxy", "control"]}
        node.update(papaya or {})
        hosts = {"gate": {"role": "master", "network": {"dhcp": True}, "master": self.master()},
                 "papaya": {"role": "node", "network": {"dhcp": False, "address": "192.168.1.30/24"}, "node": node},
                 "quince": {"role": "node", "network": {"dhcp": True},
                            "node": {"vpn_ip": "10.8.0.40", "vpn-client": {"wireguard_config": "secrets/wg.conf"}, "modules": ["vpn-client", "reverse-proxy"]}}}
        hosts.update(more)
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)
        d = self.base_defaults(network={"dhcp": False, "gateway": "192.168.1.1"}, master={"mesh_subnet": "10.8.0.0/16"})
        return self.fleet({"defaults": d, "hosts": hosts})


class TestName(Net):
    def test_the_control_page_has_a_name_without_its_machine(self):
        f, ms = self.net(), with_second()
        self.assertEqual(names.control_name(f, ms), "control.kiwi")
        self.assertEqual(agent.url(f, ms), "https://control.kiwi")
        self.assertEqual(agent.also(f, ms), ["https://control.papaya.kiwi"])
        kept = util.read_text(f.path)
        names.assign(f, ms)
        self.assertEqual(f.hosts["papaya"].role_settings_raw["control"][names.CONTROL_NAME], "control.kiwi")
        self.assertEqual(util.read_text(f.path), kept)                    # worked out each time, never written down

    def test_modules_without_the_setting_change_nothing(self):
        f, ms = self.net(), without(modmod.discover())
        self.assertEqual((names.control_name(f, ms), agent.url(f, ms), agent.also(f, ms)), ("", "https://control.papaya.kiwi", []))
        names.assign(f, ms)
        self.assertNotIn(names.CONTROL_NAME, f.hosts["papaya"].role_settings_raw.get("control") or {})
        self.assertEqual(agent.url(f, None), "https://control.papaya.kiwi")

    def test_a_name_something_else_answers_to_is_left_alone(self):
        ms = with_second()
        other = {"role": "node", "network": {"dhcp": True}, "node": {"vpn_ip": "10.8.0.50", "vpn-client": {"wireguard_config": "secrets/wg.conf"},
                                                                     "modules": ["vpn-client", "reverse-proxy", "vault"]}}
        for f in (self.net(control=other),                                                                    # a machine called so
                  self.net(quince=dict(other, node=dict(other["node"], vault={"vault_domain": "https://control.kiwi"}))),   # a part by hand
                  self.net(gate={"role": "master", "network": {"dhcp": True},
                                 "master": self.master(dns={"pihole_password": "p", "extra_records": {"Control.kiwi.": "10.8.0.9"}})})):
            self.assertEqual(names.control_name(f, ms), "")
            self.assertEqual((agent.url(f, ms), agent.also(f, ms)), ("https://control.papaya.kiwi", []))

    def test_a_name_set_by_hand_stays_the_only_one(self):
        f, ms = self.net({"control": {"control_hostname": "kiwi.example.org"}}), with_second()
        self.assertEqual((names.control_name(f, ms), agent.url(f, ms), agent.also(f, ms)), ("", "https://kiwi.example.org", []))

    def test_no_control_node_or_two(self):
        ms = with_second()
        f = self.net({"modules": ["vpn-client", "reverse-proxy"]})
        self.assertEqual((names.control_name(f, ms), agent.url(f, ms), agent.also(f, ms)), ("", None, []))
        two = {"vpn_ip": "10.8.0.40", "vpn-client": {"wireguard_config": "secrets/wg.conf"}, "modules": ["vpn-client", "reverse-proxy", "control"]}
        f = self.net(quince={"role": "node", "network": {"dhcp": True}, "node": two})
        self.assertEqual(names.control_name(f, ms), "")

    def test_the_agents_get_both_addresses(self):
        f, ms = self.net(), with_second()
        write(f.resolve_path("secrets/ca/kiwiCA.pem"), "CA\n")
        text = agent.install_text(f, f.hosts["quince"], ms)
        self.assertIn("URL=https://control.kiwi\nNAME=quince\n", text)
        self.assertIn('ALSO="https://control.papaya.kiwi"\n', text)
        self.assertIn("LAN_AT=control.kiwi:443:192.168.1.30\n", text)
        text = clientagent.install_script(f, "desk", agent.url(f, ms), "CA\n", agent.also(f, ms))
        self.assertIn('ALSO="https://control.papaya.kiwi"\n', text)
        old = agent.install_text(f, f.hosts["quince"], without(modmod.discover()))
        self.assertIn('URL=https://control.papaya.kiwi\nNAME=quince\nLAN_AT=control.papaya.kiwi:443:192.168.1.30\nALSO=""\n', old)

    def test_both_names_are_in_the_dns_and_in_the_certificate(self):
        ms = with_second()
        if "second_hostname" not in util.read_text(os.path.join(ms.get("control").dir, "module.yaml")):
            self.skipTest("this kiwi-modules has no second name for the control page yet")
        f = self.net(gate={"role": "master", "network": {"dhcp": True}, "master": self.master(**{"vpn-server": {
            "wg_host": "vpn.example.org", "wg_password": "w", "groups": {
                "family": {"subnet": "10.8.5.0/24", "reach": ["apps"]}, "phones": {"subnet": "10.8.6.0/24", "reach": ["control.papaya"]},
                "ops": {"subnet": "10.8.7.0/24", "admin": True}}}})})
        names.assign(f, ms)
        r = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, ms)
        rec = {x.split("\t")[1]: x.split("\t")[2:] for x in zone.make(f, self.roles, ms, r).splitlines()[1:] if x.startswith("A\t")}
        self.assertEqual(rec["control.kiwi"], rec["control.papaya.kiwi"])
        self.assertEqual(rec["control.kiwi"], ["192.168.1.30", "home", "-", "10.8.0.30"])
        # the web server: a block of its own, as closed as the first one's; a group that is given the page by its machine's name has both
        host = f.hosts["papaya"]
        r.prepare(host)
        text = "\n".join(v[0] for k, v in r.bundle(host, self.roles["node"]).files.items() if isinstance(v[0], str) and "server_name" in v[0])
        block = {n: text[text.index("server_name %s;" % n):].split("server_name", 2)[1] for n in ("control.kiwi", "control.papaya.kiwi")}
        for b in block.values():
            self.assertIn("10.8.5.0/24", b)
            self.assertNotIn("10.8.6.0/24", b)
            self.assertNotIn("10.8.7.0/24", b)


class Agent(unittest.TestCase):
    """The agents' shell for real, against a stand-in of curl: `served` holds which "NAME" or "NAME@LAN" answers with what."""
    CURL = r'''#!/bin/bash
u=; r=; o=
while [ $# -gt 0 ]; do case $1 in -o) o=$2; shift ;; --resolve) r=$2; shift ;; https://*) u=$1 ;; esac; shift; done
n=${u#https://}; n=${n%%/*}; n=${n%:*}
[ -n "$r" ] && { [ "${r%%:*}" = "$n" ] || n=wrong-name; n=$n@${r##*:}; }
echo "$n" >> T/asked
c=$(sed -n "s/^$n //p" T/served)
[ -n "$o" ] && echo "said $c" > "$o"
printf '%s' "${c:-000}"
[ -n "$c" ]
'''

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ["rm", "-rf", self.t])
        for d in ("agent", "state", "bin", "run"):
            os.makedirs(os.path.join(self.t, d))
        for name, text in (("agent/key", "k"), ("agent/ca.pem", ""), ("agent/facts.sh", "echo facts\n"),
                           ("bin/curl", self.CURL.replace("T/", self.t + "/")), ("bin/flock", "#!/bin/bash\nexit 0\n"),
                           ("bin/systemctl", '#!/bin/bash\n[ "$1" = is-system-running ] && echo stopping\nexit 0\n'),
                           ("bin/logger", '#!/bin/bash\necho "$*" >> %s/logged\n' % self.t), ("bin/kiwi-agent", agent.SCRIPT)):
            write(os.path.join(self.t, name), text)
            if name.startswith("bin/"):
                os.chmod(os.path.join(self.t, name), 0o755)
        self.conf()

    def conf(self, also="https://control.a.kiwi", lan=""):
        write(os.path.join(self.t, "agent/conf"), 'URL=https://control.kiwi\nNAME=quince\nLAN_AT=%s\n%s' % (
            lan, "" if also is None else 'ALSO="%s"\n' % also))

    def report(self, *args, **served):
        """One run; {"control_kiwi": 200, "control_a_kiwi__LAN": 200} -> what was asked, in order."""
        write(os.path.join(self.t, "served"), "".join("%s %s\n" % (k.replace("__LAN", "@192.168.1.30").replace("_", "."), v) for k, v in served.items()))
        write(os.path.join(self.t, "asked"), "")
        r = subprocess.run([os.path.join(self.t, "bin/kiwi-agent")] + list(args), capture_output=True, text=True, timeout=60, env=dict(
            os.environ, PATH=self.t + "/bin:" + os.environ["PATH"], KIWI_AGENT_DIR=self.t + "/agent", KIWI_AGENT_STATE=self.t + "/state",
            KIWI_AGENT_RUN=self.t + "/run", KIWI_ENGINE_DIR=self.t + "/engine", KIWI_STACK_BIN=self.t + "/none"))
        self.assertEqual(r.returncode, 0, r.stderr)
        return util.read_text(os.path.join(self.t, "asked")).split()

    def said(self):
        return util.read_text(os.path.join(self.t, "logged"))

    def kept(self, name):
        p = os.path.join(self.t, "state", name)
        return util.read_text(p).strip() if os.path.exists(p) else None

    def test_a_control_node_not_applied_yet_is_asked_at_its_old_name(self):
        self.assertEqual(self.report(control_a_kiwi=200), ["control.kiwi", "control.a.kiwi"])
        self.assertEqual(self.kept("also"), "https://control.a.kiwi")
        self.assertEqual(self.report(control_a_kiwi=200), ["control.a.kiwi"])               # kept: no wait at each report
        self.assertIn("report to https://control.a.kiwi: 200", self.said())
        # the machine it is named after is gone: back to the name that stays
        self.assertEqual(self.report(control_kiwi=200), ["control.a.kiwi", "control.kiwi"])
        self.assertIsNone(self.kept("also"))
        self.assertEqual(self.report(control_kiwi=200), ["control.kiwi"])

    def test_the_lan_address_is_tried_for_each_name(self):
        self.conf(lan="control.kiwi:443:192.168.1.30")                                       # its DNS knows neither
        self.assertEqual(self.report(control_a_kiwi__LAN=200), ["control.kiwi", "control.kiwi@192.168.1.30", "control.a.kiwi", "control.a.kiwi@192.168.1.30"])
        self.assertEqual(self.report(control_a_kiwi__LAN=200), ["control.a.kiwi@192.168.1.30"])
        self.assertEqual(self.report(control_kiwi__LAN=200)[-1], "control.kiwi@192.168.1.30")
        self.assertEqual(self.report(control_kiwi__LAN=200), ["control.kiwi@192.168.1.30"])
        self.assertIsNone(self.kept("also"))

    def test_an_answer_that_is_not_the_page_is_not_kept(self):
        for code in (404, 421, 502):
            self.report(control_a_kiwi=code)
            self.assertIsNone(self.kept("also"))
        self.report(control_a_kiwi=403)                    # the control node itself, and its reason: said, and asked anew next time
        self.assertIn("report to https://control.a.kiwi: 403", self.said())
        self.assertIsNone(self.kept("also"))
        # a web server that has the name and not the page is no answer; one that has the page and is starting is
        self.assertEqual(self.report(control_kiwi=404, control_a_kiwi=200), ["control.kiwi", "control.a.kiwi"])
        os.remove(os.path.join(self.t, "state", "also"))
        self.assertEqual(self.report(control_kiwi=502, control_a_kiwi=200), ["control.kiwi"])
        # a refusal at the first name is an answer too: no other name is asked
        self.assertEqual(self.report(control_kiwi=403, control_a_kiwi=200), ["control.kiwi"])

    def test_without_another_name_all_is_as_before(self):
        for also in (None, ""):
            self.conf(also=also, lan="control.kiwi:443:192.168.1.30")
            for f in ("via-lan", "also"):
                if self.kept(f) is not None:
                    os.remove(os.path.join(self.t, "state", f))
            self.assertEqual(self.report(), ["control.kiwi", "control.kiwi@192.168.1.30"])
            self.assertEqual(self.report(), ["control.kiwi@192.168.1.30", "control.kiwi"])
            self.assertEqual(self.report(control_kiwi=200), ["control.kiwi"])
        # a name kept from before that the network does not know any more is dropped
        write(os.path.join(self.t, "state/also"), "https://control.old.kiwi\n")
        self.assertEqual(self.report(control_kiwi=200), ["control.kiwi"])
        self.assertIsNone(self.kept("also"))

    def test_the_last_report_makes_no_round(self):
        self.assertEqual(self.report("last", control_a_kiwi=200), ["control.kiwi"])

    def test_a_desktop_does_the_same(self):
        script = clientagent.SCRIPT % {"dir": "/etc/kiwi-client", "version": clientagent.VERSION, "cil": clientagent.CIL}
        self.assertIn(agent.WAYS.strip("\n"), script)
        r = subprocess.run(["bash", "-n"], input=script, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        # the check that the LAN is the network's own takes any of the page's names
        body = script[script.index("gw_answers() {"):]
        body = body[:body.index("\n}\n") + 3]
        run = 'd=%s\nmain=https://control.kiwi\nALSO="https://control.a.kiwi"\n%s\ngw_answers eth0 192.168.1.30:443' % (self.t, body)
        env = dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"])
        for served, code in (("control.kiwi@192.168.1.30 200\n", 0), ("control.a.kiwi@192.168.1.30 200\n", 0), ("", 1)):
            write(os.path.join(self.t, "served"), served)
            self.assertEqual(subprocess.run(["bash", "-c", run], env=env, capture_output=True).returncode, code)


class TestDns(unittest.TestCase):
    def ask(self, answer):
        """zone.answers against a DNS server that sends answer(question)."""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        s.bind(("127.0.0.1", 0))

        def serve():
            q, peer = s.recvfrom(1500)
            a = answer(q)
            if a:
                s.sendto(a, peer)
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        got = zone.answers("127.0.0.1", "control.kiwi", 1, s.getsockname()[1])
        t.join(2)
        return got

    def test_a_name_is_there_or_not_or_nobody_says(self):
        one = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x02\x00\x04\x0a\x08\x00\x1e"
        self.assertIs(self.ask(lambda q: q[:2] + b"\x85\x80\x00\x01\x00\x01\x00\x00\x00\x00" + q[12:] + one), True)
        self.assertIs(self.ask(lambda q: q[:2] + b"\x85\x83\x00\x01\x00\x00\x00\x00\x00\x00" + q[12:]), False)      # NXDOMAIN
        self.assertIs(self.ask(lambda q: q[:2] + b"\x85\x80\x00\x01\x00\x00\x00\x00\x00\x00" + q[12:]), False)      # no address
        self.assertIsNone(self.ask(lambda q: b"xx" + q[2:]))                                                       # another question's
        self.assertIsNone(self.ask(lambda q: b""))


class TestControllers(Net):
    def setUp(self):
        super().setUp()
        self.f = self.net()
        self.kept = os.path.join(self.tmp, controlsync.REMOTE)
        self.answers, self.asked = set(), []
        me, ms = self, with_second()

        class Api:
            def __init__(self, url, ca=None, address=None):
                self.url, self.address, self.timeout = url, address, 60

            def login(self, name, key, folder):
                me.asked.append((self.url.split("//")[1], self.address))
                if me.asked[-1] not in me.answers:
                    raise controlsync.util.NamedError("control-node-silent", "%s does not answer" % self.url)
        for p in (mock.patch.object(controlsync, "Api", Api), mock.patch.object(modmod, "discover", lambda *a, **k: ms),
                  mock.patch.object(controlsync.util, "note", lambda *a, **k: None)):
            p.start()
            self.addCleanup(p.stop)

    def go(self, url, **more):
        write(self.kept, json.dumps(dict({"url": url, "name": "laptop"}, **more)))
        self.asked.clear()
        return controlsync.api_for(self.tmp, "key")[0]

    def test_the_other_name_is_tried_and_kept(self):
        self.answers = {("control.kiwi", None)}
        self.assertEqual(self.go("https://control.gone.kiwi").url, "https://control.kiwi")
        self.assertEqual(json.loads(util.read_text(self.kept)), {"url": "https://control.kiwi", "name": "laptop"})
        self.answers = {("control.papaya.kiwi", None)}                    # the control node has no second name yet
        self.assertEqual(self.go("https://control.kiwi").url, "https://control.papaya.kiwi")
        self.assertEqual(json.loads(util.read_text(self.kept))["url"], "https://control.papaya.kiwi")

    def test_its_lan_address_without_the_vpn_for_either_name(self):
        for url in ("https://control.kiwi", "https://control.papaya.kiwi"):
            self.answers = {(url.split("//")[1], "192.168.1.30")}
            self.assertEqual(self.go(url).address, "192.168.1.30")
            self.assertEqual(json.loads(util.read_text(self.kept))["url"], url)
            self.assertEqual(len(self.asked), 2)                           # as before: the name, then the LAN address

    def test_an_answer_that_refuses_is_the_answer(self):
        with mock.patch.object(controlsync.Api, "login", side_effect=KiwiError("this controller was removed")):
            with self.assertRaisesRegex(KiwiError, "was removed"):
                self.go("https://control.kiwi")
        with self.assertRaisesRegex(KiwiError, "does not answer"):
            self.go("https://control.kiwi")                                # nowhere: the first one's words
        self.assertEqual(json.loads(util.read_text(self.kept))["url"], "https://control.kiwi")


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestPage(WebBase):
    def raw(self, path, host):
        import http.client
        import urllib.parse
        c = http.client.HTTPConnection(urllib.parse.urlsplit(self.url).netloc, timeout=20)
        self.addCleanup(c.close)
        c.request("GET", path, headers={"Host": host})
        r = c.getresponse()
        r.read()
        return r.status, r.getheader("location") or "", r.getheader("set-cookie") or ""

    def test_an_account_login_ends_at_the_name_it_began_at(self):
        client = {"client": "control-page-a", "secret": "s", "issuer": "https://id.a.kiwi/oauth2/openid/control-page-a"}
        self.c.admin_client = lambda: client
        self.c.admin_back = lambda: "https://control.a.kiwi/login/back"
        self.c.play_conf = lambda issuer: {"authorization_endpoint": "https://id.a.kiwi/ui/oauth2"}
        # its client is of before: a login at the new name begins at the one it is registered for (cookie and way back fit)
        self.assertEqual(self.raw("/login/account", "control.kiwi")[:2], (303, "https://control.a.kiwi/login/account"))
        status, to, cookie = self.raw("/login/account", "control.a.kiwi")
        self.assertIn("redirect_uri=https%3A%2F%2Fcontrol.a.kiwi%2Flogin%2Fback", to)
        self.assertTrue(cookie)
        # registered for both
        client["backs"] = ["https://control.a.kiwi/login/back", "https://control.kiwi/login/back"]
        for name in ("control.a.kiwi", "control.kiwi"):
            self.assertIn("redirect_uri=https%%3A%%2F%%2F%s%%2Flogin%%2Fback" % name, self.raw("/login/account", name)[1])
        # a name it was never registered for is not made up from the request
        self.assertEqual(self.raw("/login/account", "control.evil.example")[1], "https://control.a.kiwi/login/account")
        self.assertIn("control.a.kiwi", self.raw("/login/account", "evil.example")[1])

    def test_the_account_login_is_registered_for_the_second_name_once(self):
        client, ran, now = {"client": "control-page-a"}, [], [1e6]
        self.c.admin_client, self.c.clock = (lambda: client), (lambda: now[0])
        self.c.accounts = lambda *a, **k: ran.append(a)
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "a"}), mock.patch.object(agent, "url", lambda f, ms: "https://control.kiwi"), \
                mock.patch.object(agent, "also", lambda f, ms: ["https://control.a.kiwi"]):
            self.c._answers_at = lambda url: False
            self.c.admin_names_tick()
            self.assertEqual(ran, [])                                      # not before the page answers there
            self.c._answers_at = lambda url: True
            for _ in range(3):
                self.c.admin_names_tick()
            self.assertEqual(ran, [("connect", "a", "control-page")])      # (it did not take: again after a day)
            now[0] += 86401
            client["backs"] = ["https://control.a.kiwi/login/back", "https://control.kiwi/login/back"]
            self.c.admin_names_tick()
            self.assertEqual(len(ran), 1)

    def test_the_page_names_itself_anew_once_it_answers_there(self):
        now = [1000.0]
        self.c.clock = lambda: now[0]
        with mock.patch.object(agent, "url", lambda f, ms: "https://control.kiwi"), \
                mock.patch.object(agent, "also", lambda f, ms: ["https://control.a.kiwi"]):
            with mock.patch.object(self.c, "_ask_at", return_value=False) as ask:
                self.assertEqual(self.c.page_url(), "https://control.a.kiwi")
                self.assertEqual(self.c.page_url(), "https://control.a.kiwi")
                self.assertEqual(ask.call_count, 1)                          # asked once a minute at most
                now[0] += 61
                self.c.page_url()
                self.assertEqual(ask.call_count, 2)
            now[0] += 61
            with mock.patch.object(self.c, "_ask_at", return_value=True) as ask:
                self.assertEqual(self.c.page_url(), "https://control.kiwi")
                now[0] += 1000
                self.assertEqual(self.c.page_url(), "https://control.kiwi")  # a yes is kept
                self.assertEqual(ask.call_count, 1)
        self.assertFalse(self.c._ask_at("https://control.kiwi"))             # no web server in front: not at that name
        with mock.patch.object(agent, "url", lambda f, ms: "https://control.a.kiwi"), mock.patch.object(agent, "also", lambda f, ms: []), \
                mock.patch.object(self.c, "_ask_at", side_effect=AssertionError):
            self.assertEqual(self.c.page_url(), "https://control.a.kiwi")    # one name: nothing is asked

    def test_it_answers_there_when_the_dns_servers_and_the_web_server_know_the_name(self):
        write(os.path.join(self.c.fleet_dir, "secrets", "ca", "kiwiCA.pem"), "x")
        rows = {"hosts": [{"name": "gate", "role": "master", "vpn_ip": "10.8.0.1", "modules": ["dns", "vpn-server"]},
                          {"name": "m1", "role": "node", "vpn_ip": "10.9.0.1", "modules": ["dns", "gateway"]},                # a site's
                          {"name": "gate-c", "role": "master", "vpn_ip": "10.8.0.99", "standby_of": "gate", "modules": ["dns"]},
                          {"name": "q", "role": "node", "vpn_ip": "10.8.0.4", "modules": ["vault"]}]}
        with mock.patch.dict(os.environ, {"KIWI_PROXY": "172.64.0.3"}), mock.patch.object(self.c, "fleet_info", lambda: rows):
            for status, dns, want in ((200, {"10.8.0.1": True, "10.9.0.1": True}, True), (403, {"10.8.0.1": True, "10.9.0.1": None}, True),
                                      (200, {"10.8.0.1": True, "10.9.0.1": False}, False), (200, {"10.8.0.1": None, "10.9.0.1": None}, False),
                                      (404, {"10.8.0.1": True, "10.9.0.1": True}, False)):
                with mock.patch.object(controlsync.Api, "call", lambda *a, **k: (status, {})), \
                        mock.patch.object(zone, "answers", lambda ip, name: dns[ip]):
                    self.assertIs(self.c._ask_at("https://control.kiwi"), want)


if __name__ == "__main__":
    unittest.main()
