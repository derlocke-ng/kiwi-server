"""The control page got another name: its former names are served until every managed desktop reported at another one
(names.former), and the desktop agent goes to the new one once it took a report."""
import json
import os
import shutil
import sys
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import desktop_keys  # noqa: E402
import test_auto_connect  # noqa: E402
from test_control_name import Net  # noqa: E402
from test_kiwiserver import ROOT, have, write  # noqa: E402
from test_takeover import Two  # noqa: E402

from kiwiserver import cli, clientagent, control as controlmod, fleetstate, modules as modmod, names, ui, util, zone  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

OLD, NEW = "control.papaya.kiwi", "control.kiwi"


def modules_with_former(tmp):
    """The modules folder; with the setting `former_hostnames` while the vendored modules have none (kiwi-modules after 0.221.0)."""
    if any(s.key == names.FORMER for s in modmod.discover().modules["control"].settings):
        return None
    folder = os.path.join(tmp, "modules-former")
    shutil.copytree(os.path.join(ROOT, "modules"), folder)
    for module in names.ALWAYS:
        path = os.path.join(folder, module, "module.yaml")
        data = yaml.safe_load(util.read_text(path))
        data["settings"].append({"key": names.FORMER, "label": names.FORMER, "help": "x", "default": ""})
        data["nginx"]["also"] = ("%s {{ %s }}" % (data["nginx"].get("also") or "", names.FORMER)).strip()
        util.write_text(path, yaml.safe_dump(data, sort_keys=False))
    return folder


class TestServed(Net):
    """What the network remembers, and what is rendered from it."""

    def setUp(self):
        super().setUp()
        folder = modules_with_former(self.tmp)
        if folder:
            self.enterContext(mock.patch.dict(os.environ, {"KIWI_SERVER_MODULES": folder}))

    def with_desks(self, page=NEW, **more):
        f = self.net(papaya={"control": {"control_hostname": page}}, **more)
        f.raw["clients"] = {"desk": {"kind": "managed"}, "desk2": {"kind": "managed"}}
        write(f.resolve_path("secrets/pins.json"), json.dumps({clientagent.SIGNING % n: "x" for n in ("desk", "desk2")}))
        return f

    def note(self, f, **state):
        fleetstate.change(f.dir, lambda st: st.update(state))

    def apply(self, f):
        """The control page's machine was applied."""
        page = names.host_in(cli.agentmod.url(f, self.ms))
        fleetstate.change(f.dir, lambda st: names.applied(st, f, page))

    def test_a_former_name_is_served_until_each_desktop_reported_elsewhere(self):
        f = self.with_desks(OLD)
        self.apply(f)
        self.assertEqual(names.former(f, OLD), [])
        self.note(f, desktop_at={"desk": OLD, "desk2": OLD})
        f = self.with_desks(NEW)
        before = names.former(f, NEW)
        self.assertEqual(before, [OLD])
        self.apply(f)                                                           # the same list after the apply: no second one
        self.assertEqual(names.former(f, NEW), before)
        self.assertEqual(fleetstate.read(f.dir)["control_names"], [OLD])
        self.note(f, desktop_at={"desk": NEW, "desk2": OLD})                    # one was off for months
        self.assertEqual(names.settle(f), [])
        self.assertEqual(names.needs(f, fleetstate.read(f.dir), OLD), ["desk2"])
        self.note(f, desktop_at={"desk": NEW, "desk2": NEW})
        self.assertEqual(names.former(f, NEW), [OLD])                           # no apply waits for that ...
        self.assertEqual(names.settle(f), [OLD])                                # ... the next whole one takes it out
        self.assertEqual(names.former(f, NEW), [])
        self.assertNotIn("control_names", fleetstate.read(f.dir))

    def test_a_second_change_and_the_way_back(self):
        f = self.with_desks(OLD)
        self.apply(f)
        self.note(f, desktop_at={"desk": OLD, "desk2": OLD})
        self.apply(self.with_desks(NEW))
        self.note(f, desktop_at={"desk": NEW, "desk2": OLD})
        self.apply(self.with_desks("page.kiwi"))
        self.assertEqual(names.former(f, "page.kiwi"), sorted([NEW, OLD]))
        self.apply(self.with_desks(OLD))                                        # back to the first: not former any more
        self.assertEqual(names.former(f, OLD), [NEW])

    def test_a_controller_that_logs_in_there_counts(self):
        """Backlog 312: a controller, a phone with Kiwi too, kept the address it joined at, and only desktops counted."""
        f = self.with_desks(OLD)
        self.apply(f)
        write(os.path.join(f.dir, "secrets.recipients"), "# lime (x)\nage1a\n# anna-phone (x)\nage1b\n")
        self.note(f, desktop_at={"desk": NEW, "desk2": NEW}, controller_at={"lime": OLD, "anna-phone": NEW, "gone": OLD})
        f = self.with_desks(NEW)
        self.assertEqual(names.logs_in_at(f, fleetstate.read(f.dir), OLD), ["lime"])        # (`gone` is no controller any more)
        self.assertEqual(names.former(f, NEW), [OLD])
        self.apply(f)
        self.assertEqual(names.settle(f), [])
        self.assertEqual(names.cut_off(f, NEW), ("", [], []))
        self.note(f, controller_at={"lime": NEW, "anna-phone": NEW})
        self.assertEqual(names.settle(f), [OLD])
        self.assertEqual(names.former(f, NEW), [])

    def test_a_phone_nobody_noted_counts(self):
        """The owner's phone, 30 December 2026: away since before the notes began, and the page's name had changed. The name it
        knew was dropped, and it was locked out on the VPN and at home alike."""
        f = self.with_desks(OLD)
        self.apply(f)
        write(os.path.join(f.dir, "secrets.recipients"),
              "# recovery (x)\nage1r\n# control (x)\nage1c\n# lime (x)\nage1a\n# pixel (x)\nage1b\n")
        self.note(f, desktop_at={"desk": NEW, "desk2": NEW}, controller_at={"lime": NEW, "control": NEW})
        f = self.with_desks(NEW)
        self.assertEqual(names.logs_in_at(f, fleetstate.read(f.dir), OLD), ["pixel"])       # (a key on paper is no device)
        self.apply(f)
        self.assertEqual(fleetstate.read(f.dir)["control_names"], [OLD])
        self.assertEqual(names.settle(f), [])                                   # however often the network is applied
        self.note(f, controller_at={"lime": NEW, "pixel": NEW})                 # it is back, and took the new one
        self.assertEqual(names.settle(f), [OLD])

    def test_an_enrolled_desktop_nobody_noted_counts(self):
        f = self.with_desks(OLD)
        self.apply(f)
        f = self.with_desks(NEW)
        self.assertEqual(names.needs(f, fleetstate.read(f.dir), OLD), ["desk", "desk2"])
        write(f.resolve_path("secrets/pins.json"), "{}")                        # none is enrolled: nobody knows the name
        self.assertEqual(names.former(f, NEW), [])

    def test_dns_certificate_web_server_and_rules_know_it(self):
        f = self.with_desks(OLD)
        self.apply(f)
        f = self.with_desks(NEW)
        names.assign(f, self.ms)
        r = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms)
        rec = {x.split("\t")[1]: x.split("\t")[2:] for x in zone.make(f, self.roles, self.ms, r).splitlines()[1:] if x.startswith("A\t")}
        self.assertEqual(rec.get(OLD), ["-", "-", "-", "10.8.0.30"])        # its one address
        self.assertEqual(rec.get(NEW), rec.get(OLD))
        host = f.hosts["papaya"]
        r.prepare(host)
        text = "\n".join(v[0] for v in r.bundle(host, self.roles["node"]).files.values() if isinstance(v[0], str) and "server_name" in v[0])
        site = {n: text.split("server_name %s;" % n, 1)[1].split("\n    server {", 1)[0].split("# Kiwi")[0].split("\n}")[0].rstrip() for n in (OLD, NEW)}
        self.assertEqual(site[OLD], site[NEW])                                  # the same rules, the reports' path with them
        self.assertIn("/api/client/", site[OLD])
        self.assertIn(OLD, r._names[host.hostname])                               # its certificate
        self.assertIn(OLD, r._admin[host.hostname])                                          # closed to who may not open the page
        self.assertIn(OLD, r.aliases)                                           # no service of its own in the lists
        self.assertEqual(names.words(f, self.ms)[OLD], "control")

    def test_the_spare_has_them_ready_and_no_record_leads_there(self):
        f = self.with_desks(OLD)
        self.apply(f)
        f = self.with_desks(NEW, quince={"role": "node", "network": {"dhcp": True}, "node": self.node("10.8.0.40", "control-spare")})
        names.assign(f, self.ms)
        r = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms)
        self.assertEqual([ip for ip, *found in r.dns_records() if OLD in found], ["10.8.0.30"])
        self.assertEqual(r._waits["quince.kiwi"], [NEW, OLD])
        self.assertLessEqual({NEW, OLD}, set(r._names["quince.kiwi"]))          # its certificate has both for the day it takes over

    def test_a_changed_list_is_an_input_of_a_render(self):
        f = self.with_desks(OLD)
        self.apply(f)
        f = self.with_desks(NEW)
        key = cli.inputs_key(f, self.ms)
        self.apply(f)
        self.assertEqual(cli.inputs_key(f, self.ms), key)
        self.note(f, desktop_at={"desk": NEW, "desk2": NEW})
        self.assertEqual(cli.inputs_key(f, self.ms), key)                       # a desktop that moved asks for no apply
        names.settle(f)
        self.assertNotEqual(cli.inputs_key(f, self.ms), key)

    def needed(self, f=None):
        """The page is control.kiwi, both desktops know it, and it becomes page.kiwi."""
        f = f or self.with_desks(NEW)
        self.apply(f)
        self.note(f, desktop_at={"desk": NEW, "desk2": NEW})

    def test_nothing_else_takes_a_name_a_desktop_still_needs(self):
        self.needed()
        machine = {"control": {"role": "node", "network": {"dhcp": True}, "node": self.node("10.8.0.50")}}
        app = {"quince": {"role": "node", "network": {"dhcp": True}, "node": self.node("10.8.0.40", "vault", vault={"vault_domain": "https://control.kiwi"})}}
        for more, who in ((machine, "the machine control"), (app, "vault on quince")):
            f = self.with_desks("page.kiwi", **more)
            with self.assertRaisesRegex(KiwiError, "control.kiwi is wanted twice: by %s and as the control page's former name, which desk, desk2 still use" % who):
                names.assign(f, self.ms)
        # beside the page on its own machine too
        f = self.with_desks("page.kiwi")
        f.hosts["papaya"].role_settings_raw["modules"].append("vault")
        f.hosts["papaya"].role_settings_raw["vault"] = {"vault_domain": "https://control.kiwi"}
        self.assertIn("by vault on papaya and as the control page's former name", "".join(names.errors(f, self.ms)))
        # no desktop uses it any more: it is free at once, also before a whole apply took it out
        self.apply(self.with_desks("page.kiwi"))
        self.note(f, desktop_at={"desk": "page.kiwi", "desk2": "page.kiwi"})
        self.assertEqual(names.former(self.with_desks("page.kiwi"), "page.kiwi"), [NEW])
        f = self.with_desks("page.kiwi", **app)
        names.assign(f, self.ms)
        self.assertEqual(f.hosts["papaya"].role_settings_raw["control"].get(names.FORMER, ""), "")
        self.assertEqual(names.words(f, self.ms)[NEW], "vault")

    def test_a_name_outside_the_networks_domain_is_not_kept(self):
        """No record, no certificate (its CA is limited to the domain): not listed as served, never handed on to the Internet."""
        for public in (False, True):
            write(os.path.join(self.tmp, ".kiwi-state.json"), "{}")
            self.needed()
            real = self.base_defaults
            with mock.patch.object(self, "base_defaults", lambda **o: dict(real(**o), domain="corp")):
                f = self.net(papaya={"reverse-proxy": {"public": public}})
            f.raw["clients"] = {"desk": {"kind": "managed"}, "desk2": {"kind": "managed"}}
            self.assertEqual(names.former(f, "control.corp"), [])
            said = cli.control_url_moves(f, self.ms, ["papaya"])
            self.assertIn("control.kiwi is outside the network's domain", said)
            self.assertIn("desk, desk2", said)
            names.assign(f, self.ms)
            r = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms)
            r.scan()
            self.assertNotIn(NEW, r._exposed["names"])
            self.assertNotIn(NEW, r._names["papaya.corp"])

    def test_the_internet_is_never_told_of_a_former_name(self):
        self.needed()
        f = self.with_desks("page.kiwi")
        f.hosts["papaya"].role_settings_raw["reverse-proxy"] = {"public": True}
        names.assign(f, self.ms)
        r = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms)
        r.scan()
        self.assertIn(NEW, r._names["papaya.kiwi"])
        self.assertNotIn(NEW, r._exposed["names"])

    def test_only_host_names_get_in(self):
        self.assertEqual(names.host_in("https://Control.kiwi:443/x"), NEW)
        self.assertEqual(names.host_in("control.kiwi:8443"), NEW)
        for bad in (None, "", "a b", "x;y", "https://", "[::1", "$(id)", "-x"):
            self.assertEqual(names.host_in(bad), "", bad)


@unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
class TestControlNode(Net):
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "papaya"}))
        self.f = self.net(papaya={"control": {"control_hostname": NEW}})
        data = yaml.safe_load(util.read_text(self.f.path))
        data["clients"] = {"desk": {"kind": "managed"}}
        write(self.f.path, yaml.safe_dump(data, sort_keys=False))
        write(self.f.resolve_path("secrets/pins.json"), '{"%s": "x"}' % (clientagent.SIGNING % "desk"))
        fleetstate.change(self.f.dir, lambda st: st.update(control_url="https://" + NEW, control_names=[OLD], desktop_at={"desk": OLD}))
        self.c = controlmod.Control(self.f.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "run"))
        self.enterContext(mock.patch.object(self.c, "locked", lambda: False))       # (while the store is closed nothing is noted)

    def at(self):
        return fleetstate.read(self.f.dir).get("desktop_at")

    def test_where_a_desktop_reported_is_noted(self):
        self.assertEqual(self.c.former_names(), [{"name": OLD, "desktops": ["desk"], "controllers": []}])
        self.c.client_at("desk", "evil.example.org")                            # the Host is not signed: no name of this page
        self.assertEqual(self.at(), {"desk": OLD})
        self.c.client_at("desk", NEW + ":443")
        self.assertEqual(self.at(), {"desk": NEW})
        self.assertEqual(self.c.former_names(), [{"name": OLD, "desktops": [], "controllers": []}])
        with mock.patch.object(fleetstate, "change", side_effect=AssertionError):       # each minute: nothing to write
            self.c.client_at("desk", NEW)
        self.c.client_at("desk", OLD)                                           # a name still served counts again
        self.assertEqual(self.at(), {"desk": OLD})
        # a controller beside it, also one with a desktop's name
        write(os.path.join(self.f.dir, "secrets.recipients"), "# desk (x)\nage1a\n")
        self.c.client_at("desk", OLD, who="controller_at")
        self.c.client_at("desk", NEW)
        self.assertEqual(self.c.former_names(), [{"name": OLD, "desktops": [], "controllers": ["desk"]}])
        self.assertEqual(ui.former_parts(self.c.former_names())[0]["rows"][0]["sub"], "Still used by desk")

    def test_a_person_ends_it(self):
        with self.assertRaisesRegex(KiwiError, "no former name"):
            self.c.end_former("other.kiwi")
        shown = ui.spare_parts(self.c.spare_state())[0]
        self.assertEqual((shown["title"], shown["rows"][0]["title"], shown["rows"][0]["buttons"][0]["do"]), ("Former address", OLD, "former-end:" + OLD))
        # the same with a second machine: one that can be the spare, one that is, one that takes over, jobs that are held
        state = self.c.spare_state()
        for more in ({"choices": ["quince"]}, {"machine": "quince"}, {"machine": "quince", "holds": "paused"},
                     {"machine": "quince", "silent": True, "ready": True}):
            parts = ui.spare_parts(dict(state, **more))
            self.assertEqual([p["title"] for p in parts].count("Former address"), 1, more)
            self.assertIn("Spare control node", [p["title"] for p in parts], more)
        self.c.end_former(OLD)
        self.assertEqual(self.c.former_names(), [])
        self.assertEqual([p for p in ui.spare_parts(self.c.spare_state()) if p.get("title") == "Former address"], [])
        self.assertEqual(names.former(self.f, NEW), [])
        fleetstate.change(self.f.dir, lambda st: st.update(control_url="https://" + OLD))       # (its machine is not applied yet)
        with self.assertRaisesRegex(KiwiError, "until its machine is applied"):
            self.c.end_former(OLD)


class TestCommand(unittest.TestCase):
    def end(self, name=OLD, yes=False, terminal=True, answer="", controllers=()):
        """`control former NETWORK --remove NAME` → ([what the control node was asked], the question, the error)."""
        did, asked, controllers = [], [], list(controllers)

        def api(folder, remove=None, key=None):
            did.append("end " + remove if remove else "read")
            return [{"name": OLD, "desktops": ["desk", "desk2"], "controllers": controllers},
                    {"name": "first.kiwi", "desktops": [], "controllers": []}] if not remove else []
        args = mock.Mock(remove=name, porcelain=False, yes=yes)
        with mock.patch.object(cli, "to_control_node", lambda d: True), mock.patch("kiwiserver.controlsync.former_api", api), \
                mock.patch.object(cli.util, "say"), mock.patch.object(cli.sys, "stdin", mock.Mock(isatty=lambda: terminal)), \
                mock.patch("builtins.input", lambda text: asked.append(text) or answer):
            try:
                cli.control_former(args, "/x", None)
            except KiwiError as e:
                return did, asked, str(e)
        return did, asked, ""

    def test_a_name_a_desktop_still_uses_ends_only_after_a_yes(self):
        """Backlog 329: the command named the desktops and ended the name in the same moment; the page asks first."""
        uses = "desk, desk2 still use %s: once it ends, each desktop needs a new enrolment code." % OLD
        self.assertEqual(self.end(), (["read"], [uses + " End it? [y/N] "], "not confirmed, nothing changed"))
        self.assertEqual(self.end(answer="y"), (["read", "end " + OLD], [uses + " End it? [y/N] "], ""))
        self.assertEqual(self.end(terminal=False), (["read"], [], uses + " End it anyway: --yes"))      # (a script: nobody to ask)
        self.assertEqual(self.end(terminal=False, yes=True), (["read", "end " + OLD], [], ""))          # (Kiwi Server asked in its window)
        self.assertEqual(self.end("first.kiwi", terminal=False), (["read", "end first.kiwi"], [], ""))  # nobody needs it
        self.assertIn("each desktop needs a new enrolment code and each controller joins again", self.end(controllers=["lime"])[1][0])


class TestAfterATakeover(Two):
    def test_the_new_control_node_knows_the_former_names(self):
        fleetstate.change(self.old, lambda st: st.update(control_url="https://" + OLD, control_names=["first.kiwi"], desktop_at={"desk": "first.kiwi"}))
        self.sent()
        self.close_old()
        self.assertEqual(self.take().error, "")
        state = fleetstate.read(self.new)
        self.assertEqual((state["control_url"], state["control_names"], state["desktop_at"]),
                         ("https://" + OLD, ["first.kiwi"], {"desk": "first.kiwi"}))


class TestAgent(test_auto_connect.Harness):
    """The desktop agent for real, its control page at the names in T/served."""

    def setUp(self):
        super().setUp()
        self.w("agent/conf", 'URL=https://%s\nNAME=desk\nAT="10.9.0.30"\n' % OLD)

    def page(self, name, at=("10.9.0.30",)):
        self.give(clientagent.profile(test_auto_connect.network_folder(self, two=self.two), "desk",
                                      page=("https://" + name, at)))
        self.w("answer", "profile %s\n" % test_auto_connect.hashlib.sha256(self.body).hexdigest())

    def minute(self, **served):
        """One report while {name: code} is served -> the names it reported to."""
        self.w("served", "".join("%s %s\n" % (n, c) for n, c in served.items()))
        for f in ("curl-asked", "curl-all"):
            self.w(f, "")
        self.run_agent()
        out = []
        for u in self.read("curl-asked").split():
            if u.endswith("/api/client/report") and u.split("/")[2] not in out[-1:]:
                out.append(u.split("/")[2])
        return out

    def test_off_during_the_change_then_on(self):
        self.page(NEW, ("10.9.0.40", "192.168.1.40"))
        self.assertEqual(self.minute(**{OLD: 200, NEW: 200}), [OLD])            # the first report after months: the old name still answers
        self.assertEqual(self.read("state/control.next"), "https://%s 10.9.0.40 192.168.1.40\n" % NEW)
        self.assertIn("URL=https://%s\n" % OLD, self.read("agent/conf"))        # it counts once it answered
        self.assertEqual(self.minute(**{NEW: 200}), [NEW])
        self.assertEqual(self.read("agent/conf"), 'URL=https://%s\nNAME=desk\nAT="10.9.0.40 192.168.1.40"\n' % NEW)
        self.assertEqual(os.stat(os.path.join(self.t, "agent/conf")).st_mode & 0o777, 0o600)
        self.assertFalse(self.there("state/control.next"))
        self.assertIn("the control page is at https://%s now (it was at https://%s)" % (NEW, OLD), self.read("logged"))
        self.assertEqual(self.minute(**{NEW: 200}), [NEW])

    def test_another_key_for_the_answers_and_another_address_in_one_profile(self):
        """A new seed and a new name for the page while the desktop was off: one profile brings both, signed with the pair it has."""
        self.page(NEW)
        other = desktop_keys.pair("another")[1]
        self.w("control.%s.pem" % clientagent.held_sum(other), desktop_keys.pair("another")[0], 0o600)
        self.give(self.body.replace(test_auto_connect.KEY.encode(), other.encode()))
        self.w("answer", "profile %s\n" % test_auto_connect.hashlib.sha256(self.body).hexdigest())
        self.minute(**{OLD: 200, NEW: 200})
        self.minute(**{OLD: 200, NEW: 200})
        self.assertEqual(self.read("agent/answers.pub"), other)
        self.assertIn("URL=https://%s\n" % NEW, self.read("agent/conf"))
        last = [x for x in self.read("curl-all").splitlines() if x.endswith("/api/client/report")][-1]
        self.assertIn("X-Kiwi-Answers: " + clientagent.held_sum(other), last)
        self.assertIn("https://%s/" % NEW, last)

    def test_the_old_one_stays_until_the_new_one_took_a_report(self):
        self.page(NEW)
        self.minute(**{OLD: 200})
        for code in ("60", "403", "404", "421", "503"):                         # 60: another certificate than the network's
            self.assertEqual(self.minute(**{OLD: 200, NEW: code}), [NEW, OLD], code)
            self.assertIn("URL=https://%s\n" % OLD, self.read("agent/conf"), code)
            self.assertTrue(self.there("state/control.next"), code)
        # both ways the same: the network's CA alone, the same key's signature
        calls = [x for x in self.read("curl-all").splitlines() if x.endswith("/api/client/report")]
        self.assertTrue(all("--cacert %s/agent/ca.pem" % self.t in x and "X-Kiwi-Sign: " in x for x in calls), calls)
        # a name taken back before it ever answered: not asked any more
        self.page(OLD)
        self.minute(**{OLD: 200})
        self.assertFalse(self.there("state/control.next"))
        self.assertEqual(self.minute(**{OLD: 200}), [OLD])

    def test_the_name_before_is_back(self):
        """The control node restored from a network backup made before the page's name changed: only the former one answers."""
        self.page(NEW)
        self.minute(**{OLD: 200})
        self.minute(**{NEW: 200})
        self.assertIn("URL=https://%s\n" % NEW, self.read("agent/conf"))
        for code in ("401", "403", "410"):                                      # the control node refused: it is there
            self.assertEqual(self.minute(**{NEW: code, OLD: 200}), [NEW], code)
        for other in ({}, {OLD: "404"}, {OLD: "60"}, {OLD: 200}):                # no page there, or another app that has the name now
            self.w("other-app", "")
            self.assertEqual(self.minute(**dict(other, **{NEW: "404"})), [NEW], other)      # it gets no report
            self.assertIn("https://%s/api/client/ca" % OLD, self.read("curl-asked"))
            self.assertIn("URL=https://%s\n" % NEW, self.read("agent/conf"))
            os.utime(os.path.join(self.t, "state/control.asked"), (1, 1))
        os.remove(os.path.join(self.t, "other-app"))
        self.assertEqual(self.minute(**{NEW: "503"}), [NEW])
        self.page(OLD)
        self.assertEqual(self.minute(**{OLD: 200}), [NEW])                      # at most every ten minutes
        os.utime(os.path.join(self.t, "state/control.asked"), (1, 1))
        self.assertEqual(self.minute(**{OLD: 200}), [NEW, OLD])
        self.assertEqual(self.minute(**{OLD: 200}), [OLD])                      # its signed profile said so
        self.assertEqual(self.read("agent/conf"), 'URL=https://%s\nNAME=desk\nAT="10.9.0.30"\n' % OLD)
        self.assertEqual(self.minute(**{OLD: 200}), [OLD])
        self.page(NEW)                                                          # and the new name once more
        self.minute(**{OLD: 200})
        self.assertEqual(self.minute(**{NEW: 200}), [NEW])

    def test_nothing_but_an_address_gets_into_the_settings(self):
        for name, at in (("x$(id)", ()), ("x y", ()), (NEW, ("1.2.3.4;id",)), (NEW, ("$(id)",)), ("", ())):
            self.page(name, at)
            self.minute(**{OLD: 200})
            self.assertFalse(self.there("state/control.next"), (name, at))
        self.w("state/control.next", "https://x`id` 10.9.0.40\n")
        self.assertEqual(self.minute(**{OLD: 200}), [OLD])

    def test_with_the_kill_switch_armed_both_go_the_same_way(self):
        """The control node's addresses in the VPN, by the same interface choice as every other request of the agent."""
        self.page(NEW)
        self.minute(**{OLD: 200})
        self.minute(**{OLD: 200, NEW: "503"})
        calls = [x for x in self.read("curl-all").splitlines() if x.endswith("/api/client/report")]
        ways = {n: [x.replace(n, "PAGE").split(" -o ")[0] for x in calls if n in x] for n in (OLD, NEW)}
        self.assertTrue(ways[OLD] and ways[NEW])
        self.assertEqual(ways[OLD][0], ways[NEW][0])

    def test_a_newer_agent_keeps_the_address_an_enrolment_brings_its_own(self):
        text = clientagent.INSTALL
        self.assertIn('if [ -n "$key" ] || ! grep -q', text)


if __name__ == "__main__":
    unittest.main()
