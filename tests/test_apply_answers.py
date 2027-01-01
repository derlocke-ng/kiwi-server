"""What an apply asks a person (backlog 724): kiwi-stack's sentences as they stand in roles/common/lib.sh, and the answer on
its way back, by SSH, by the machine agent's signed order, from the page, for one apply of one machine."""
import json
import os
import re
import shlex
import subprocess
import tempfile
import time
import types
import unittest
import urllib.error
import urllib.request
from unittest import mock

import test_kiwiserver as tk
import test_orders
from kiwiserver import applyask, auditwords, cli, config, connect, facts, machineagent, may, pieces, remote, ui, util
from kiwiserver.control import Control, not_taken
from kiwiserver.util import KiwiError

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with open(os.path.join(HOME, "roles", "common", "lib.sh")) as fh:
    LIB = fh.read()

STUBS = """ks_die() { printf 'error: %s\\n' "$*"; }
ks_warn() { printf 'warning: %s\\n' "$*"; }
ks_say() { printf ':: %s\\n' "$*"; }
"""


def statement(begins):
    """A ks_die or ks_warn of lib.sh, whole, by the words it begins with: with its lines that end in a backslash."""
    at = LIB.index(begins)
    line = LIB[at:]
    end = re.search(r"(?<!\\)\n", line).start()
    return line[:end].removesuffix("; fi")


def function(name):
    m = re.search(r"^%s\(\) \{.*?(?:\}(?: *#[^\n]*)?$|^\}$)" % re.escape(name), LIB, re.M | re.S)
    one = re.search(r"^%s\(\) \{[^\n]*\}(?: *#[^\n]*)?$" % re.escape(name), LIB, re.M)
    return (one or re.search(r"^%s\(\) \{.*?^\}$" % re.escape(name), LIB, re.M | re.S) or m).group(0)


def bash(script, stdin="", **env):
    r = subprocess.run(["bash", "-c", script], input=stdin, env=dict(os.environ, **env), capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout


BACKUP = 'ks_die "the backup before the new version of $app failed'
BOTH = 'ks_warn "$app has data in both runtimes.'
OTHER = 'ks_warn "$app has no volume $name in ${old^}, which it runs on now'
WHICH = 'ks_die "${ask// /, }: ${next^} has data too (above)'


def said_there(tmp, ask="paste", other=False, old="docker", new="podman"):
    """What lib.sh says when both runtimes have data, by its own lines and its own ks_volume_facts."""
    src, dst = os.path.join(tmp, "docker volumes", "db", "_data"), os.path.join(tmp, "podman", "db", "_data")
    for d, n, day in ((src, 1200000, 20), (dst, 3000, 3)):
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "f"), "w") as f:
            f.write("x" * n)
        when = time.mktime((2026, 12, day, 12, 0, 0, 0, 0, 0)) - time.timezone * 0
        for p in (os.path.join(d, "f"), d):
            os.utime(p, (when, when))
    out = STUBS + "\n".join(function(f) for f in ("ks_size", "ks_volume_size", "ks_volume_facts"))
    out += "\nks_volume_bytes() { stat -c %%s \"$1/f\"; }\nold=%s next=%s name=db src=%s dst=%s same='The stack was not touched: every service runs as before'\n" % (
        old, new, shlex.quote(src), shlex.quote(dst))
    for app in ask.split():
        out += "app=%s\n%s\n" % (app, statement(OTHER if other else BOTH))
    return bash(out + "ask=%s\n%s\n" % (shlex.quote(ask), statement(WHICH)), TZ="UTC")


class TestTheSentences(unittest.TestCase):
    """Each is made by lib.sh's own lines: another wording there fails here, not on a person's page."""

    def test_a_backup_that_stops_the_apply(self):
        said = bash(STUBS + "app=immich\n" + statement(BACKUP))
        self.assertIn("KIWI_NO_BACKUP_FOR=immich", said)
        asks = applyask.read(bash(applyask.SCAN + "asks_of", said).splitlines())
        self.assertEqual(asks, {"by": "", "had": "", "data": [], "backup": [{"app": "immich", "why": "", "stops": True}]})
        self.assertEqual(applyask.plain("applying them ended with 1: " + said[:160]), "the backup before the new version of immich failed")

    def test_the_question_stays_whole_after_a_line_for_every_app(self):
        """It names each app twice and comes last: cut short, a machine would ask nobody and try three times."""
        with tempfile.TemporaryDirectory() as tmp:
            said = said_there(tmp, " ".join("app%02d" % i for i in range(60)))
            warning = next(x for x in said.splitlines() if " has data in both runtimes. " in x)
            said = (warning + "\n") * 45 + said.splitlines()[-1] + "\n"
            self.assertGreater(len(said.splitlines()[-1]), 700)
            util.write_text(tmp + "/asks", bash(applyask.SCAN + "asks_of", said))
            self.assertEqual(util.read_text(tmp + "/asks").splitlines()[-1], said.splitlines()[-1])
            self.assertEqual(subprocess.run(["sh", "-c", applyask.SCAN + 'asks_person "$0"', tmp + "/asks"]).returncode, 0)

    def test_the_data_of_both_runtimes_with_sizes_and_dates(self):
        with tempfile.TemporaryDirectory() as tmp:
            said = said_there(tmp)
            asks = applyask.read(bash(applyask.SCAN + "asks_of", said).splitlines())
            self.assertEqual(asks["data"], [{"app": "paste", "now": "docker", "sides": {
                "docker": {"size": "1.2 MB", "last": "2026-12-20 12:00"}, "podman": {"size": "3.0 KB", "last": "2026-12-03 12:00"}}}], said)
            self.assertEqual(applyask.plain(said.splitlines()[-1][:90]), "Docker and Podman both have data of paste")
            two = applyask.read(said_there(tmp, "paste docs", old="podman", new="docker").splitlines())
            self.assertEqual([(d["app"], d["now"]) for d in two["data"]], [("paste", "podman"), ("docs", "podman")])
            none = applyask.read(said_there(tmp, other=True).splitlines())
            self.assertEqual(none["data"][0]["sides"], {"docker": None, "podman": {"size": "3.0 KB", "last": "2026-12-03 12:00"}})

    def test_an_app_that_waits_for_its_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            waits = os.path.join(tmp, "backup-waits")
            bash('ks_replace() { mv "$1" "$2"; }\nKS_WAITING=%s\nKS_WAITS=("immich|no server answers" "docs|the disk of docs is not mounted")\n%s\nks_waits_noted'
                 % (waits, function("ks_waits_noted")))
            said = bash(applyask.SAYS + "apply_asks", KIWI_ENGINE_DIR=tmp, KIWI_ROLE_LOG=tmp + "/none", KIWI_BACKUP_WAITS=waits)
            # (docs is down for its disk: no answer helps there, and kiwi-stack offers none)
            self.assertEqual(applyask.raw_read(said)["backup"], [{"app": "immich", "why": "no server answers", "stops": False}])
        self.assertIn(applyask.WAITS, LIB)
        self.assertIn("KS_LOG=" + applyask.LOG, LIB)

    def test_only_the_newest_apply_counts(self):
        for begins in ('ks_say "kiwi-stack $KS_VERSION — stack', 'ks_say "kiwi-server $KS_VERSION — role'):
            self.assertIn(begins, LIB)
        one = ":: kiwi-server 2.451.0 — role node on quince (debian, target debian)\n"
        question = bash(STUBS + "app=immich\n" + statement(BACKUP))

        def scan(text):
            return applyask.read(bash(applyask.SCAN + "asks_of", text).splitlines())
        self.assertIsNone(scan(one + question + one + ":: role node applied — log: x\n"))
        self.assertIsNone(scan(one + question + ":: kiwi-stack 0.12.0 — stack immich on quince from /x (debian)\n"))
        self.assertEqual(scan(one + "x\n" + one + question)["had"], "")
        had = applyask.MARK + "data-from:paste:docker\n"
        self.assertEqual(scan(had + one + question)["had"], "data-from:paste:docker")
        self.assertEqual(scan(had + "kiwi-agent: the whole role (…)\n" + one + question)["had"], "data-from:paste:docker")
        self.assertEqual(scan(had + one + ":: ok\n" + one + question)["had"], "")        # (an apply later: they were for that one)


    def test_the_newest_question_counts_whoever_applied(self):
        begin = ":: kiwi-stack 0.12.0 — stack immich on quince from /x (debian)\n"
        one, other = (bash(STUBS + "app=%s\n" % app + statement(BACKUP)) for app in ("immich", "docs"))
        with tempfile.TemporaryDirectory() as tmp:
            def says(log, kept, later=0):
                for name, text in (("log", log), ("asks", kept), ("failed", "a b 1 x\n")):
                    with open(os.path.join(tmp, name), "w") as f:
                        f.write(text)
                os.utime(tmp + "/log", (time.time() + later,) * 2)
                got = applyask.raw_read(subprocess.run(["sh", "-c", applyask.SAYS + "apply_asks"], check=True, capture_output=True, env=dict(
                    os.environ, KIWI_ENGINE_DIR=tmp, KIWI_ROLE_LOG=tmp + "/log", KIWI_BACKUP_WAITS="/none")).stdout)
                return got and (got["by"], got["backup"][0]["app"])
            self.assertEqual(says(begin + one + begin + ":: stack applied\n", one), ("agent", "immich"))       # (it went back)
            self.assertEqual(says(begin + one, one), ("agent", "immich"))                                   # (nothing to go back to)
            self.assertEqual(says(begin + one + begin + other, one), ("", "docs"))                          # an apply over SSH since
            self.assertEqual(says(begin + other, ""), ("", "docs"))
            self.assertIsNone(says(begin + ":: stack applied\n", ""))
            # the first pieces of a machine, with an answer: that line is in the agent's own log only
            self.assertEqual(says(begin + one, applyask.MARK + "data-from:paste:docker\n" + one), ("agent", "immich"))
            # an apply over SSH since then: gone through, or stopped with the same question
            self.assertIsNone(says(begin + one + begin + ":: stack applied\n", one, later=60))
            self.assertEqual(says(begin + one + begin + one, one, later=60), ("", "immich"))


class TestAnAnswer(unittest.TestCase):
    def test_what_is_one_and_nothing_else(self):
        got = applyask.parse("data-from:paste:docker,without-backup:immich")
        self.assertEqual(got, {"without_backup": ["immich"], "data_from": {"paste": "docker"}})
        self.assertEqual(applyask.spec(got), "without-backup:immich,data-from:paste:docker")
        self.assertEqual(applyask.options(got), ["--without-backup=immich", "--data-from=paste:docker"])
        for bad in ("immich", "without-backup:", "without-backup:$(id)", "without-backup:a b", "without-backup:a\n", "without-backup:a;id", "without-backup:-a",
                    "data-from:paste", "data-from:paste:rkt", "data-from:paste:docker:x", "without-backup:a,,without-backup:b", "without-backup:A",
                    "data-from:paste:docker,data-from:paste:podman", ",".join("without-backup:a%d" % i for i in range(41))):
            with self.assertRaises(KiwiError, msg=bad):
                applyask.parse(bad)
        for without, data in ((["a b"], []), (["$x"], []), ([], ["paste"]), ([], ["paste:rkt"]), ([], ["paste:docker,without-backup:x"])):
            with self.assertRaises(KiwiError):
                applyask.of_options(without, data)

    def test_it_reaches_the_script_and_ends_with_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            line = applyask.shell(applyask.parse("without-backup:immich,without-backup:docs,data-from:paste:docker")).replace(applyask.LOG, tmp + "/log")
            self.assertEqual(bash(line + """bash -c 'echo "$KIWI_NO_BACKUP_FOR|$KIWI_DATA_FROM"'"""), "docs immich|paste:docker\n")
            with open(tmp + "/log") as f:
                self.assertEqual(f.read(), applyask.MARK + "without-backup:docs,without-backup:immich,data-from:paste:docker\n")
            self.assertEqual(os.stat(tmp + "/log").st_mode & 0o777, 0o600)
        self.assertEqual(applyask.shell(applyask.none()), "")
        with self.assertRaises(KiwiError):
            applyask.shell({"without_backup": ["x'; id #"], "data_from": {}})

    def test_a_gateway_without_a_master_speaks_of_no_vpn(self):
        """What the role's log ends with (backlog 728)."""
        for have, words in (("KS_STACK_MODULES=(mesh dns gateway)", "; default gateway = this machine routes them through the VPN"),
                            ("KS_STACK_MODULES=(gateway) KS_STACK_VPN_CONTAINER=km-vpn-client", "; default gateway = this machine routes them through the VPN"),
                            ("KS_STACK_MODULES=(dns gateway)", "")):
            for role in ("node", "node-gw"):
                with open(os.path.join(tk.ROOT, "roles", role, "apply.sh"), encoding="utf-8") as f:
                    out = subprocess.run(["bash", "-euc", "%s\nks_stack_apply() { :; }; ks_say() { echo \"$*\"; }; KS_ROLE_PRESET=gateway\n%s\nks_role_apply" % (
                        have, f.read())], capture_output=True, text=True)
                self.assertEqual((out.stdout, out.returncode), ("LAN clients: DNS = this machine%s\n" % words, 0), out.stderr)

    def test_each_goes_to_its_machine_alone(self):
        hosts = {"quince": ["immich", "backup"], "papaya": ["paste"], "mango": ["paste"]}
        given = applyask.of_options(["immich"], [])
        self.assertEqual(applyask.shared_out(given, hosts), {"quince": {"without_backup": ["immich"], "data_from": {}}})
        with self.assertRaisesRegex(KiwiError, "paste is on mango and papaya"):
            applyask.shared_out(applyask.of_options([], ["paste:docker"]), hosts)
        with self.assertRaisesRegex(KiwiError, "quince has no app vault"):
            applyask.shared_out(applyask.of_options(["vault"], []), {"quince": ["immich"]})

    def test_the_answers_the_stopped_apply_had_go_with_the_next(self):
        """Data chosen, then the backup fails: without the first answer the next apply asks for the data again, for ever."""
        asks = {"by": "", "had": "data-from:paste:docker", "data": [], "backup": [{"app": "immich", "why": "", "stops": True}]}
        one = applyask.parse("without-backup:immich")
        self.assertEqual(applyask.spec(applyask.full(asks, one)), "without-backup:immich,data-from:paste:docker")
        p, = facts.asked_of(asks)
        self.assertEqual(p["target"], "without-backup:immich,data-from:paste:docker")
        self.assertIn("As in the last apply: paste with the data of Docker.", p["actions"][0]["ask"][1])
        self.assertTrue(applyask.fits(asks, one))
        self.assertFalse(applyask.fits(asks, applyask.parse("without-backup:docs")))
        self.assertFalse(applyask.fits(asks, applyask.parse("data-from:paste:podman")))      # (that is not what it asks now)
        self.assertFalse(applyask.fits(None, one))
        waits = dict(asks, backup=[{"app": "immich", "why": "x", "stops": False}])
        self.assertEqual(applyask.full(waits, one), one)                    # (that apply went through: nothing of it is missing)


ASKS = {"by": "", "had": "", "backup": [{"app": "immich", "why": "no server answers", "stops": False}],
        "data": [{"app": "paste", "now": "podman", "sides": {"docker": {"size": "1.2 GB", "last": "2026-12-20 12:00"}, "podman": {"size": "3.0 KB", "last": "2026-12-27 08:10"}}}]}


class TestWhatIsShown(unittest.TestCase):
    def report(self, asks=ASKS):
        return facts.assess({"applied": "x", "asks": asks})[1]

    def test_both_questions_are_problems_with_their_buttons(self):
        rows = ui.problem_rows([("quince", p) for p in self.report()], True)
        self.assertEqual([(r["sub"] if "sub" in r else r.get("line"), [b["label"] for b in r["buttons"]]) for r in rows], [
            ("immich not updated", ["Update without backup…"]), ("Apply stopped", ["Choose data…"])], rows)
        b = rows[0]["buttons"][0]
        self.assertEqual(b["do"], "answer:without-backup:immich:quince")
        self.assertEqual(b["ask"], ["Update immich without a backup?", "immich on quince gets its new version now. Its data has no copy from right before.", "Update"])
        self.assertEqual(rows[1]["buttons"][0]["do"], "choose-data:quince")
        self.assertNotIn("KIWI_", json.dumps(rows))
        self.assertEqual(self.report(None), [])

    def test_the_data_page_has_the_runtime_in_use_first(self):
        place = ui.which_data_place("quince", ASKS)
        group, = place["parts"]
        self.assertEqual([r["title"] for r in group["rows"]], ["Podman", "Docker"])
        with mock.patch.object(ui.time, "time", lambda: 1798531800.0), mock.patch.dict(os.environ, {"TZ": "UTC"}):      # 29 Dec 2026, 08:10 UTC
            group = ui.which_data_place("quince", ASKS)["parts"][0]
        self.assertRegex(group["rows"][0]["sub"], r"^3\.0 KB, last written 2 days ago \(27 Dec 2026, \d\d:10\)$")
        b = group["rows"][1]["buttons"][0]
        self.assertEqual((b["label"], b["do"]), ("Use this data", "answer:data-from:paste:docker:quince"))
        self.assertIn("The data of Podman is kept.", b["ask"][1])
        two = ui.which_data_place("quince", dict(ASKS, had="without-backup:immich", data=ASKS["data"] + [dict(ASKS["data"][0], app="docs", now="docker")]))
        form = two["parts"][-1]
        self.assertEqual([(f["name"], f["value"], [v for v, _l in f["options"]]) for f in form["fields"]],
                         [("data-from:paste", "podman", ["podman", "docker"]), ("data-from:docs", "docker", ["docker", "podman"])])
        self.assertIn("immich without a backup", form["desc"])
        self.assertEqual(ui.which_data_place("quince", None)["parts"][0]["title"], "Nothing to choose")

    def test_the_words_name_the_button_or_the_option(self):
        for control, has, not_ in ((True, "Update without backup…", "kiwi-server"), (False, "kiwi-server apply NETWORK quince --without-backup=immich", "…")):
            said = applyask.sentences(ASKS, "quince", control)
            self.assertIn(has, said[0])
            self.assertNotIn(not_, " ".join(said))
            self.assertNotIn("KIWI_", " ".join(said))
        self.assertIn("--data-from=paste:podman (or :docker)", said[1])


class TestTheControlNode(unittest.TestCase):
    INFO = {"hosts": [{"name": "quince", "modules": ["immich", "paste"]}, {"name": "papaya", "modules": ["paste"]}]}

    def me(self, **more):
        me = types.SimpleNamespace(kiwi=["kiwi-server"], fleet_path="f", fleet_info=lambda: self.INFO, **more)
        me._answers_of = lambda *a: Control._answers_of(me, *a)
        return me

    def test_an_apply_with_an_answer(self):
        argv = Control.argv(self.me(), "apply", ["quince", "papaya"], "", "without-backup:immich")
        self.assertEqual(argv, ["kiwi-server", "apply", "f", "quince", "papaya", "--without-backup=immich"])
        self.assertEqual(Control.argv(self.me(), "apply", ["quince"]), ["kiwi-server", "apply", "f", "quince"])
        for hosts, module in ((["quince", "papaya"], "data-from:paste:docker"), (["papaya"], "without-backup:immich"), (["melon"], "without-backup:immich")):
            with self.assertRaises(KiwiError):
                Control.argv(self.me(), "apply", hosts, "", module)
        self.assertEqual(not_taken("apply", ["quince"], "", "without-backup:immich"), "")
        self.assertIn("no \"module\"", not_taken("apply", ["quince"], "", "--ssh"))

    def test_retry_asks_again(self):
        job = {"action": "apply", "hosts": ["quince"], "state": "failed", "ask": {"module": "without-backup:immich"}}
        self.assertEqual(Control.asked_again(job), {})
        self.assertEqual(Control.asked_again({"action": "restore", "ask": {"module": "vault", "at": "x"}})["module"], "vault")

    def test_it_takes_an_admin(self):
        self.assertEqual((may.job_needs("apply"), may.job_needs("apply", "", "without-backup:immich"), may.order_needs("answer")), ("jobs", "settings", "settings"))
        self.assertEqual(may.takes("POST", "/run", fields={"action": "apply", "module": "without-backup:immich"}), "settings")
        for method, path in (("POST", "/hosts/{name}/answer"), ("POST", "/api/answer"), ("GET", "/hosts/{name}/data")):
            self.assertEqual(may.route_rule(method, path), "settings")

    def test_by_the_agent_where_its_apply_asked(self):
        done = []
        for by, want in (("agent", {"order": "o1"}), ("", {"job": "j1"})):
            me = self.me(asked_by=lambda host, by=by: dict(ASKS, by=by), order=lambda *a, **k: done.append((a, k)) or {"id": "o1"},
                         start=lambda *a, **k: done.append((a, k)) or "j1")
            self.assertEqual(Control.answer_apply(me, "quince", "data-from:paste:docker", user="plum"), want)
        self.assertEqual(done, [(("quince", "answer", "data-from:paste:docker"), {"user": "plum"}),
                                (("apply", ["quince"]), {"user": "plum", "module": "data-from:paste:docker"})])
        me.asked_by = lambda host: None
        with self.assertRaisesRegex(KiwiError, "does not ask this any more"):
            Control.answer_apply(me, "quince", "data-from:paste:docker")

    def test_activity_says_who_chose_what(self):
        said = auditwords.said({"what": "answered the apply of quince: immich without a backup, paste with the data of Docker"})
        self.assertEqual((said["title"], said["line"].rstrip(".")), ("Apply of quince answered", "Immich without a backup, paste with the data of Docker"))


class TestTheAgent(test_orders.TestAgentOrders):
    """The real agent script: only its fetch (pieces over the network) and kiwi-stack are stood in for."""
    A, B = "a" * 64, "b" * 64

    def setUp(self):
        super().setUp()
        self.w("no-kiwi-stack", """#!/bin/bash
[ "$1" = apply ] || exit 0
echo ":: kiwi-stack 0.12.0 — stack immich on quince from $2 (debian)"
echo "$(cat "$2/version") backup=$KIWI_NO_BACKUP_FOR data=$KIWI_DATA_FROM hold=${KS_HOLD_RESTARTS:-0}" >> %(t)s/applied
[ "$(cat "$2/version")" = new ] || exit 0
[ -f %(t)s/breaks ] && { echo "error: something else"; exit 1; }
[ "$KIWI_NO_BACKUP_FOR" = immich ] && exit 0
cat %(t)s/question; exit 1
""" % {"t": self.t}, 0o755)
        self.w("question", bash(STUBS + "app=immich\n" + statement(BACKUP)))
        os.makedirs(self.t + "/engine/%s-%s" % (self.A, self.A))
        self.w("engine/%s-%s/version" % (self.A, self.A), "old")
        self.w("engine/%s-%s/stack.sh" % (self.A, self.A), "")
        self.w("engine/current", "%s %s\n" % (self.A, self.A))
        os.makedirs(self.t + "/new")
        self.w("new/version", "new")
        self.w("new/stack.sh", "")
        subprocess.run(["tar", "-czf", self.t + "/new.tgz", "-C", self.t + "/new", "."], check=True)
        assert "\nin_window() {" in self.script
        self.script = self.script.replace("\nin_window() {", '\nfetch() { cp "%s/new.tgz" "$3"; }\nin_window() {' % self.t, 1)

    def want(self, plain=None, how="now"):
        at, plain = int(time.time()), plain or self.B
        return "want %s %s %d %s - %s\n" % (plain, self.B, at, how, pieces.want_signature(test_orders.KEY, "quince", plain, self.B, at, how, "-"))

    def tick(self, *lines):
        self.w("answer", "".join(lines))
        with mock.patch.dict(os.environ, {"KIWI_AGENT_AGAIN": "1"}):       # (one report: not the one that follows an apply at once)
            self.run_agent()
        try:
            with open(self.t + "/applied") as f:
                got = f.read().splitlines()
            os.remove(self.t + "/applied")
        except OSError:
            got = []
        return got

    def there(self, name):
        return os.path.exists(os.path.join(self.t, "engine", name))

    OLD, NONE, YES = "old backup= data= hold=0", "new backup= data= hold=0", "new backup=immich data= hold=0"

    def test_the_answer_goes_with_one_apply_of_these_pieces(self):
        self.assertEqual(self.tick(self.want()), [self.NONE, self.OLD])
        self.assertEqual(self.tick(self.want()), [])
        self.assertEqual(self.tries(), 1)
        with open(self.t + "/engine/asks") as f:
            self.assertEqual(applyask.read(f.read().splitlines())["backup"][0]["app"], "immich")
        said = bash(applyask.SAYS + "apply_asks", KIWI_ENGINE_DIR=self.t + "/engine", KIWI_ROLE_LOG="/none", KIWI_BACKUP_WAITS="/none")
        self.assertEqual(applyask.raw_read(said)["by"], "agent")
        got = self.tick(self.order("n-1", "answer", "without-backup:immich"), self.want(how="hold"))
        self.assertEqual(got, [self.YES])                   # (nothing of it held for the window: the backup would be wanted again there)
        self.assertEqual([self.there(x) for x in ("failed", "asks", "answer")], [False] * 3)
        with open(self.t + "/engine/current") as f:
            self.assertEqual(f.read().split(), [self.B, self.B])

    def test_a_data_choice_waits_after_one_try(self):
        self.w("question", said_there(self.t))
        self.assertEqual(self.tick(self.want()), [self.NONE, self.OLD])
        self.assertEqual(self.tick(self.want()), [])
        self.assertEqual(self.tries(), 1)
        self.assertEqual(self.tick(self.order("n-1", "answer", "data-from:paste:docker"), self.want()),
                         ["new backup= data=paste:docker hold=0", self.OLD])

    def test_a_warning_before_an_unrelated_error_does_not_stop_retries(self):
        self.w("question", said_there(self.t).splitlines()[0] + "\nerror: something else\n")
        for _ in range(3):
            self.assertEqual(self.tick(self.want()), [self.NONE, self.OLD])
        self.assertEqual(self.tick(self.want()), [])
        self.assertEqual(self.tries(), 3)

    def test_it_asks_again_when_that_apply_fails_too(self):
        self.tick(self.want())
        self.w("breaks", "")
        self.assertEqual(self.tick(self.order("n-1", "answer", "without-backup:immich"), self.want()), [self.YES, self.OLD])
        self.assertEqual((self.there("asks"), self.there("answer")), (False, False))        # (it asked nothing: it broke on something else)
        os.remove(self.t + "/breaks")
        self.assertEqual(self.tick(self.want()), [self.NONE, self.OLD])                     # the answer was for that one apply
        self.assertTrue(self.there("asks"))

    def test_a_question_that_reaches_the_log_a_moment_later_is_a_question(self):
        """The role's own tee writes its last lines after the role has ended."""
        self.script = self.script.replace("run_pieces \"$new.new\"", "late \"$new.new\"", 1).replace(
            "\nin_window() {", "\nlate() { run_pieces \"$@\" > \"$eng/later\"; late_rc=$?; (sleep 1; cat \"$eng/later\") & return $late_rc; }\nin_window() {", 1)
        self.assertIn("late \"$new.new\"", self.script)
        self.tick(self.want())
        self.assertTrue(self.there("asks"))
        self.assertEqual(self.tick(self.want()), [])

    def test_an_answer_whose_pieces_do_not_come_leaves_the_question(self):
        self.tick(self.want())
        whole = self.script
        self.script = whole.replace('fetch() { cp ', 'fetch() { return 1; cp ', 1)
        self.assertEqual(self.tick(self.order("n-1", "answer", "without-backup:immich"), self.want()), [])
        self.assertEqual(self.tries(), 1)
        self.script = whole
        os.remove(self.t + "/engine/answer")        # (too old meanwhile)
        self.assertEqual(self.tick(self.want()), [])

    def test_the_reason_is_its_error_not_what_it_puts_back_after_it(self):
        """The lab, 29 Dec 2026: a change to Docker stopped with the question, and the page said "docker is switched off again" as the reason."""
        with open(self.t + "/question") as f:
            asked = f.read()
        self.w("question", asked + ":: docker is switched off again, as it was: its firewall policy could hide the ports of the stack on Podman\n")
        self.tick(self.want())
        with open(self.t + "/engine/failed") as f:
            said = f.read().split(" ", 3)[3]
        self.assertTrue(said.startswith("applying them ended with 1: error: the backup before the new version of immich failed"), said)
        self.assertEqual(applyask.plain(said), "the backup before the new version of immich failed")
        self.w("question", "no word that begins with it\nthe last line\n")
        self.tick(self.order("n-1", "again", "-"), self.want())
        with open(self.t + "/engine/failed") as f:
            self.assertEqual(f.read().split(" ", 3)[3], "applying them ended with 1: the last line\n")

    def apply_over_ssh(self, rc, flags=""):
        over_ssh = cli.run_role(flags).replace("/var/lib/kiwi-server/role.sh", self.t + "/role.sh").replace(
            machineagent.APPLY_LOCK, self.t + "/lock").replace(machineagent.ENGINE, self.t + "/engine")
        self.w("role.sh", "exit %d\n" % rc)
        self.assertEqual(subprocess.run(["bash", "-c", over_ssh + "; exit $rc"]).returncode, rc)

    def test_an_apply_over_ssh_ends_its_question(self):
        """The lab, 29 Dec 2026: its pieces stopped with a question, a person answered over SSH, and later the network said again what the
        agent had run before. It said "current" and did nothing: the machine stayed on the other runtime."""
        os.rename(self.t + "/engine/%s-%s" % (self.A, self.A), self.t + "/engine/%s-%s" % (self.A, self.B))
        self.w("engine/current", "%s %s\n" % (self.A, self.B))
        for _ in range(3):
            self.tick(self.want())
        self.assertEqual(self.tick(self.want(self.A)), [])
        for rc, kept in ((1, True), (0, False)):
            self.apply_over_ssh(rc)
            self.assertEqual((self.there("failed"), self.there("asks")), (kept, kept))      # (one that failed too leaves the question)
            self.assertEqual(self.there("by-ssh"), not kept)
        self.w("no-kiwi-stack", "#!/bin/bash\n[ \"$1\" != apply ] || echo applied >> %s/applied\n" % self.t, 0o755)
        self.assertEqual(self.tick(self.want(self.A)), ["applied"])
        self.assertEqual(self.tick(self.want(self.A)), [])                      # now it does run them

    def test_ssh_while_nothing_failed_and_back_before_the_next_report(self):
        self.w("no-kiwi-stack", "#!/bin/bash\n[ \"$1\" != apply ] || echo applied >> %s/applied\n" % self.t, 0o755)
        self.assertEqual(self.tick(self.want()), ["applied"])
        self.apply_over_ssh(0)
        self.assertEqual(self.tick(self.want()), ["applied"])
        self.assertNotIn(b"kiwi-engine runs ", self.sent(1))
        self.assertEqual(self.tick(self.want()), [])
        self.assertIn(b"kiwi-engine runs ", self.sent(2))

    def test_a_change_back_after_an_apply_over_ssh_brings_the_whole_role(self):
        """`current` is what ran before that apply: the same role as there is another one than the machine has now."""
        for folder in ("engine/%s-%s" % (self.A, self.A), "new"):
            self.w(folder + "/role.sum", "the same")
        self.w("new/role.sh", "[ \"$1\" = --window ] || echo whole >> %s/applied\n" % self.t)
        subprocess.run(["tar", "-czf", self.t + "/new.tgz", "-C", self.t + "/new", "."], check=True)
        self.w("no-kiwi-stack", "#!/bin/bash\n[ \"$1\" != apply ] || echo stack >> %s/applied\n" % self.t, 0o755)
        self.assertEqual(self.tick(self.want()), ["stack"])
        self.apply_over_ssh(cli.NOT_UP, " --stack-only")
        self.assertEqual(self.tick(self.want("c" * 64)), ["whole"])
        self.assertFalse(self.there("by-ssh"))
        self.assertEqual(self.tick(self.want("d" * 64)), ["stack"])
        # one that fails then goes back with the whole role of the pieces before it, too
        self.w("engine/by-ssh", "")
        self.w("engine/%s-%s/role.sh" % ("d" * 64, self.B), "echo back >> %s/applied\n" % self.t)
        self.w("new/role.sh", "[ \"$1\" = --window ] || { echo whole >> %s/applied; exit 1; }\n" % self.t)
        subprocess.run(["tar", "-czf", self.t + "/new.tgz", "-C", self.t + "/new", "."], check=True)
        self.assertEqual(self.tick(self.want("e" * 64)), ["whole", "back"])
        self.assertTrue(self.there("by-ssh"))

    def test_never_for_other_pieces(self):
        self.tick(self.want())
        self.assertEqual(self.tick(self.order("n-1", "answer", "without-backup:immich"), self.want("c" * 64)), [self.NONE, self.OLD])
        self.assertFalse(self.there("answer"))

    def test_only_what_the_control_node_signed_and_only_an_answer(self):
        self.tick(self.want())
        good = self.order("n-1", "answer", "without-backup:immich")
        for bad in (good.replace("immich", "docs"), good.replace("answer", "again"), self.order("n-2", "answer", "without-backup:immich", key="f" * 64),
                    self.order("n-3", "answer", "without-backup:$(id)"), self.order("n-4", "answer", "immich"), self.order("n-5", "answer", "data-from:x:rkt")):
            self.assertEqual(self.tick(bad, self.want()), [], bad)
            self.assertEqual(self.tries(), 1)
            self.assertFalse(self.there("answer"), bad)

    def tries(self):
        with open(self.t + "/engine/failed") as f:
            return int(f.read().split()[2])

    def test_the_next_question_waits_with_the_answer_it_had(self):
        """The data chosen, then the backup fails: tried again without the choice it would ask for the data again, and so on."""
        self.tick(self.want())
        got = self.tick(self.order("n-1", "answer", "data-from:paste:docker"), self.want())
        self.assertEqual(got, ["new backup= data=paste:docker hold=0", self.OLD])
        self.assertEqual(self.tick(self.want()), [])
        with open(self.t + "/engine/asks") as f:
            asks = applyask.read(f.read().splitlines())
        self.assertEqual(asks["had"], "data-from:paste:docker")
        both = applyask.spec(applyask.full(asks, applyask.parse("without-backup:immich")))
        self.assertEqual(self.tick(self.order("n-2", "answer", both), self.want()), ["new backup=immich data=paste:docker hold=0"])
        self.assertFalse(self.there("failed"))

    def test_nothing_asked_no_answer_taken(self):
        self.assertEqual(self.tick(self.order("n-1", "answer", "without-backup:immich")), [])
        self.assertFalse(self.there("answer"))

    def test_an_agent_of_before_does_not_apply(self):
        """It knows no order `answer`: it says so, and tries nothing without it as if it had been told."""
        self.assertIn('*) echo "kiwi-done $id 2 not an order this agent takes: $what"', machineagent.SCRIPT)
        self.tick(self.want())
        for _ in range(2):
            self.tick(self.want())
        self.script = self.script.replace("            answer) ", "            answer-of-later) ")
        self.assertEqual(self.tick(self.order("n-1", "answer", "without-backup:immich"), self.want()), [])


# (the ones of that file run there)
for _name in [n for n in dir(test_orders.TestAgentOrders) if n.startswith("test_")]:
    setattr(TestTheAgent, _name, None)


class TestTheCommand(tk.Base):
    """`kiwi-server apply … --without-backup APP`: by SSH."""
    run_cli = tk.TestManage.run_cli

    def network(self):
        for n, name in enumerate(("sh3", "mango")):
            tk.write(os.path.join(self.tmp, "secrets", name + ".kiwi.conf"),
                     "[Interface]\nPrivateKey = k\nAddress = 10.8.0.%d/24\n\n[Peer]\nPublicKey = p\nAllowedIPs = 0.0.0.0/0\nEndpoint = v:51820\n" % (7 + n))
        return self.fleet({"defaults": self.base_defaults(), "hosts": {
            "gate": {"role": "master", "master": self.master()},
            "sh3": {"role": "node", "node": {"modules": ["reverse-proxy", "vault"], "vpn_ip": "10.8.0.7"}},
            "mango": {"role": "node", "node": {"modules": ["reverse-proxy", "paste"], "vpn_ip": "10.8.0.8"}}}})

    def apply(self, *args, rc=0, says=b""):
        sent = {}

        def role(tgt, script, prefix="", **k):
            sent[tgt.split("@")[1].split(".")[0]] = script
            return rc
        with mock.patch.object(remote, "run", lambda tgt, script, *a, **k: says if script.endswith("apply_asks") else b""), \
                mock.patch.object(remote, "run_apart", tk.apart(role)), mock.patch.object(remote, "answering", lambda h: remote.target(h)), \
                mock.patch.object(connect, "resolves", lambda name, s: True):
            return self.run_cli("apply", *args), sent

    def test_it_goes_with_its_machine_alone_and_only_this_time(self):
        f = self.network()
        (rc, _out, err), sent = self.apply(f.path, "sh3", "mango", "--without-backup", "vault", "--data-from", "paste:docker")
        self.assertEqual((rc, sorted(sent)), (0, ["mango", "sh3"]), err)
        self.assertIn("export KIWI_NO_BACKUP_FOR=vault KIWI_DATA_FROM='';", sent["sh3"])
        self.assertIn("export KIWI_NO_BACKUP_FOR='' KIWI_DATA_FROM=paste:docker;", sent["mango"])
        (rc, _out, err), sent = self.apply(f.path, "sh3", "mango", "--without-backup", "vault")
        self.assertEqual((rc, "KIWI_" in sent["mango"]), (0, False), err)
        with open(f.path) as fh:
            self.assertNotRegex(fh.read(), "without|KIWI_")
        (rc, _out, err), sent = self.apply(f.path, "sh3")
        self.assertEqual((rc, "KIWI_NO_BACKUP_FOR" in sent["sh3"]), (0, False), err)
        for bad in (["--without-backup", "paste"], ["--data-from", "vault:rkt"], ["--without-backup", "vault", "--no-run"], ["mango", "--data-from", "reverse-proxy:docker"]):
            (rc, _out, err), sent = self.apply(f.path, "sh3", *bad)
            self.assertEqual((rc, sent), (1, {}), bad)

    def test_the_question_is_the_reason_it_gives(self):
        f = self.network()
        says = b"apply_ask=" + bash(STUBS + "app=vault\n" + statement(BACKUP)).encode()
        (rc, _out, err), _sent = self.apply(f.path, "sh3", rc=1, says=says)
        self.assertEqual(rc, 1)
        self.assertIn("the backup before the new version of vault failed", err)
        self.assertIn("--without-backup=vault", err)
        self.assertNotIn("exited with", err)
        with mock.patch.dict(os.environ, {"KIWI_FROM_APP": "1"}):
            (rc, _out, err), _sent = self.apply(f.path, "sh3", rc=1, says=says)
        self.assertIn("choose Update without backup… on its page", err)
        self.assertNotRegex(err, "--without-backup|KIWI_")
        (rc, _out, err), _sent = self.apply(f.path, "sh3", rc=1)
        self.assertIn("exited with 1", err)                         # (it asked nothing)
        (rc, _out, err), _sent = self.apply(f.path, "sh3", rc=1, says=b"backup_waits=vault 2026-12-29T10:00:00Z no server answers\n")
        self.assertIn("exited with 1", err)                         # (an app waits, and that is not why it failed)
        self.assertIn("vault stays on the version it runs", err)
        (rc, _out, err), _sent = self.apply(f.path, "sh3", rc=cli.NOT_UP, says=b"backup_waits=vault 2026-12-29T10:00:00Z no server answers\n")
        self.assertEqual(rc, 0, err)
        self.assertIn("vault stays on the version it runs", err)

    def test_a_standby_master_that_comes_along_has_the_same_apps(self):
        """Its master is the one that was named: the answer is for that one, and refused for neither."""
        f, asked = self.network(), []
        real = applyask.shared_out
        with mock.patch.object(applyask, "shared_out", lambda given, hosts: asked.append(sorted(hosts)) or real(given, hosts)), \
                mock.patch.object(config.Fleet, "standbys", lambda self, name: [self.hosts["mango"]] if name == "sh3" else []):
            (rc, _out, err), sent = self.apply(f.path, "sh3", "--without-backup", "vault")
        self.assertEqual((rc, asked, sorted(sent), "KIWI_" in sent["mango"]), (0, [["sh3"]], ["mango", "sh3"], False), err)

    def test_the_control_nodes_own_machine_too(self):
        told = applyask.shell(applyask.parse("without-backup:immich"))
        with mock.patch.object(remote, "unit_text", lambda script: script):
            for follow in (False, True):
                self.assertIn("KIWI_NO_BACKUP_FOR=immich", cli.self_apply(role=told + cli.run_role(), follow=follow))


class TestThePage(tk.WebBase):
    """The buttons' forms, the page of the data and the API, against the real control page."""

    def api(self, body):
        req = urllib.request.Request(self.url + "/api/answer", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json", "Authorization": "Bearer tok"})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def test_a_click_answers_for_that_machine(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        name = sorted(self.f.hosts)[0]
        token = re.search(r'name="csrf" value="([^"]+)"', self.ask("/machines")[1]).group(1)
        info, done = {"hosts": [{"name": name, "modules": ["immich", "paste", "docs"]}]}, []
        two = dict(ASKS, data=ASKS["data"] + [dict(ASKS["data"][0], app="docs")])
        with mock.patch.object(self.c, "start", lambda action, hosts=(), **kw: done.append((action, list(hosts), kw["module"])) or "j1"), \
                mock.patch.object(self.c, "order", lambda host, what, target, user: done.append((host, what, target)) or {"id": "o1"}), \
                mock.patch.object(self.c, "fleet_info", lambda *a, **k: info), \
                mock.patch.object(self.c, "controller", lambda t: "pixel" if t == "tok" else None), \
                mock.patch.object(self.c, "asked_by", lambda host: two):
            where = "/hosts/%s/answer" % name
            self.assertEqual(self.ask(where, {"csrf": token, "answer": "without-backup:immich"}), (303, "/jobs/j1"))
            self.assertEqual(self.ask(where, {"csrf": token, "data-from:paste": "docker", "data-from:docs": "podman"}), (303, "/jobs/j1"))
            self.assertEqual(self.api({"host": name, "data_from": {"paste": "docker", "docs": "docker"}}), (200, {"job": "j1"}))
            self.assertEqual(done, [("apply", [name], "without-backup:immich"), ("apply", [name], "data-from:docs:podman,data-from:paste:docker"),
                                    ("apply", [name], "data-from:docs:docker,data-from:paste:docker")])
            del done[:]
            for body in ({"host": name}, {"host": name, "without_backup": ["vault"]}, {"host": name, "without_backup": "immich"}, {"host": name, "data_from": {"paste": "rkt"}},
                         {"host": name, "without_backup": ["$(id)"]}, {"host": name, "without_backup": ["immich"], "more": 1}, []):
                self.assertEqual(self.api(body)[0], 400, body)
            for answer in ("", "without-backup:vault", "without-backup:$(id)", "x"):
                code, back = self.ask(where, {"csrf": token, "answer": answer})
                self.assertEqual((code, "/jobs/" in back), (303, False), answer)
            self.assertNotEqual(self.ask(where, {"answer": "without-backup:immich"}), (303, "/jobs/j1"))     # (no token of the page's own)
            self.assertEqual(done, [])
        with mock.patch.object(self.c, "asked_by", lambda host: two):
            code, page = self.ask("/hosts/%s/data" % name)
            self.assertEqual(code, 200)
            self.assertIn('name="data-from:paste"', page)
            self.assertLess(page.index("3.0 KB, last written"), page.index("1.2 GB, last written"))
        with mock.patch.object(self.c, "order", lambda host, what, target, user: done.append((host, what, target)) or {"id": "o1"}), \
                mock.patch.object(self.c, "fleet_info", lambda *a, **k: info), \
                mock.patch.object(self.c, "asked_by", lambda host: dict(ASKS, by="agent")):
            code, back = self.ask(where, {"csrf": token, "answer": "data-from:paste:docker"})
            self.assertEqual((code, back.startswith("/hosts/%s?" % name), done), (303, True, [(name, "answer", "data-from:paste:docker")]))
        with mock.patch.object(self.c, "asked_by", lambda host: ASKS):
            code, page = self.ask("/hosts/%s/data" % name)
            self.assertIn('name="answer" value="data-from:paste:docker"', page)

    def test_what_it_asks_is_in_its_last_report(self):
        name = sorted(self.f.hosts)[0]
        path = os.path.join(self.c.reports_dir, name + ".txt")
        os.makedirs(self.c.reports_dir, exist_ok=True)
        looked = {"hosts": [{"host": name, "facts": {"asks": ASKS}}]}
        waits = "backup_waits=docs 2026-12-29T10:00:00Z no server answers\n"
        with mock.patch.object(self.c, "status", lambda *a, **k: looked):
            self.assertEqual(self.c.asked_by(name), ASKS)                       # no report at all: the last look
            for report, want in (("kiwi-engine agent 12\n", "immich"), (waits + "kiwi-engine agent 13\n", "docs"), ("kiwi-engine agent 13\n", None)):
                util.write_text(path, report)
                got = self.c.asked_by(name)
                self.assertEqual(got and got["backup"][0]["app"], want, report)

    def test_another_page_of_the_browser_cannot_answer(self):
        self.ask("/login", {"password": self.PW})
        req = urllib.request.Request(self.url + "/api/answer", data=b"{}", headers={
            "Content-Type": "application/json", "Origin": "null", "Cookie": self.cookie})
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req)
        with e.exception:
            self.assertEqual((e.exception.code, json.loads(e.exception.read())["error"]), (403, "from this page only"))

    def test_the_failed_jobs_page_has_the_answers(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        name = sorted(self.f.hosts)[0]
        job = {"id": "20261229-100000-abcdef", "action": "apply", "hosts": [name], "state": "failed", "user": "admin", "asked": 1, "started": 1, "ended": 2, "rc": 1, "ask": {}}
        for asks, there in ((ASKS, True), (None, False)):
            for state in ("failed", "running"):
                with mock.patch.object(self.c, "job", lambda jid: dict(job, state=state)), mock.patch.object(self.c, "asked_by", lambda host: asks):
                    code, page = self.ask("/jobs/" + job["id"])
                self.assertEqual(code, 200)
                self.assertEqual(("Update without backup…" in page, "/hosts/%s/data" % name in page), (there and state == "failed",) * 2, (asks, state))

    def test_the_order_is_signed_with_the_answer_in_it(self):
        self.ask("/login", {"password": self.PW})
        name = sorted(self.c._agent_keys())[0]
        with mock.patch.object(self.c, "fleet_info", lambda *a, **k: {"hosts": [{"name": name, "modules": ["immich", "paste", "docs"]}]}), \
                mock.patch.object(self.c, "asked_by", lambda host: ASKS):
            o = self.c.order(name, "answer", "without-backup:immich", user="plum")
            for bad in ("without-backup:vault", "without-backup:docs", "without-backup:immich;id", "", "-"):
                with self.assertRaises(KiwiError, msg=bad):
                    self.c.order(name, "answer", bad)
        self.assertEqual((o["what"], o["target"]), ("answer", "without-backup:immich"))
        line = [e for e in self.c.audit_tail(20) if "answered the apply" in str(e.get("what"))]
        self.assertEqual([(e["what"], e["user"]) for e in line], [("answered the apply of %s: immich without a backup" % name, "plum")])


if __name__ == "__main__":
    unittest.main()
