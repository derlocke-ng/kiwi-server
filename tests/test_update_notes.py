"""What an update of a machine's apps found (backlog 101): kiwi-stack 0.9.63 notes in /var/lib/kiwi-server/update-went-back,
"NAME REF NEW OLD WHEN KIND WHY" a line, a container that went back to its earlier image (back), one not well on its new
image whose earlier image it keeps (kept), and one that starts its earlier image at its next start (moved). The facts
probe carries them on one line, bounded and printable; went_back_of trusts none of it; assess() makes a problem of each,
with its buttons (Try the new one again…, Go back…, Keep the new one…, Restart), which run `kiwi-server container …
go-back|forget`, kiwi-stack update --go-back/--forget on the machine, from the control page as a job in its audit log.
Beside it: podman's default network is a range a LAN group keeps out of. Nothing here touches a machine."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))

import test_kiwiserver as tk  # noqa: E402
from kiwiserver import cli, control as controlmod, facts, remote, ui, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

NEW, OLD = "b" * 64, "a" * 64
BASE = "now=1000\napplied=x\nos=Debian GNU/Linux 13 (trixie)\nclock=yes\nuptime=99999\n"
NOTES = ["kn-nginx docker.io/library/nginx:1 %s %s 2026-12-14T03:00:00Z back unhealthy" % (NEW, OLD),
         "kn-vault ghcr.io/x/vault@sha256:%s %s %s 2026-12-14T03:01:00Z kept never started; kn-db uses the same image name "
         "and keeps data" % (OLD, NEW, OLD),
         "kn-db ghcr.io/x/db:2 %s %s 2026-12-14T03:02:00Z moved podman put the name back for kn-vault" % (NEW, OLD)]


def probe_lines():
    """The probe's lines that read the notes, as a script of their own."""
    lines = facts.PROBE.splitlines()
    at = lines.index(next(x for x in lines if x.startswith("if [ -s /var/lib/kiwi-server/update-went-back ]")))
    return "\n".join(lines[at:at + 3])


def assessed(*notes):
    f = facts.parse(BASE + "went_back=" + "|".join(notes) + "|\n", local_now=1000)
    return f, facts.assess(f)


class TestTheProbe(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-notes-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run_probe(self, text=None):
        path = os.path.join(self.tmp, "update-went-back")
        if text is not None:
            with open(path, "wb") as fh:
                fh.write(text)
        script = "kv() { printf '%s=%s\\n' \"$1\" \"$2\"; }\n" + probe_lines().replace(
            "/var/lib/kiwi-server/update-went-back", path)
        return subprocess.run(["sh", "-c", script], capture_output=True, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                              check=True).stdout.decode()

    def test_no_notes_no_line(self):
        self.assertEqual(self.run_probe(), "")
        self.assertEqual(self.run_probe(b""), "")
        self.assertEqual(facts.parse(BASE)["went_back"], [])

    def test_the_notes_on_one_line_and_read_back(self):
        out = self.run_probe(("\n".join(NOTES) + "\n").encode())
        self.assertEqual(out.count("\n"), 1)
        self.assertTrue(out.startswith("went_back=kn-nginx "))
        got = facts.parse(BASE + out)["went_back"]
        self.assertEqual([(n["name"], n["kind"], n["new"], n["old"]) for n in got],
                         [("kn-nginx", "back", NEW, OLD), ("kn-vault", "kept", NEW, OLD), ("kn-db", "moved", NEW, OLD)])
        self.assertEqual(got[0], {"name": "kn-nginx", "ref": "docker.io/library/nginx:1", "new": NEW, "old": OLD,
                                  "when": "2026-12-14T03:00:00Z", "kind": "back", "why": "unhealthy"})
        self.assertEqual(got[1]["why"], "never started; kn-db uses the same image name and keeps data")

    def test_hostile_notes_stay_on_their_line_and_bounded(self):
        """A note file another hand wrote: control characters, a key of the probe on a line of its own, the separator,
        lines without end, more than twenty."""
        bad = [b"kn-x img %s %s 2026-12-14T03:00:00Z back un\x1b[31mhealthy\tok\r" % (NEW.encode(), OLD.encode()),
               b"kn-y img %s %s 2026 kept a|b\nfailed=sshd.service" % (NEW.encode(), OLD.encode()),
               b"kn-z img %s %s 2026 back " % (NEW.encode(), OLD.encode()) + b"w" * 5000]
        bad += [b"kn-n%d img %s %s 2026 back unhealthy" % (i, NEW.encode(), OLD.encode()) for i in range(40)]
        out = self.run_probe(b"\n".join(bad) + b"\n")
        self.assertEqual(out.count("\n"), 1)                                   # one line, whatever came
        self.assertFalse(re.search(r"[\x00-\x08\x0b-\x1f\x7f]", out))
        self.assertEqual(out.count("|"), 20)                                   # at most twenty notes
        self.assertTrue(all(len(x) <= 400 for x in out.split("|")))
        f = facts.parse(BASE + out)
        self.assertNotIn("sshd.service", f["failed_units"])                    # a line of the file is no key of the probe
        names = [n["name"] for n in f["went_back"]]
        # the twenty lines read: three notes, "failed=sshd.service" (no note), sixteen of the forty more
        self.assertEqual(names, ["kn-x", "kn-y", "kn-z"] + ["kn-n%d" % i for i in range(16)])
        self.assertEqual(f["went_back"][0]["why"], "un31mhealthyok")         # (the escape sequence's words only)
        self.assertEqual(f["went_back"][1]["why"], "ab")
        self.assertTrue(f["went_back"][2]["why"].endswith("…"))


class TestWentBackOf(unittest.TestCase):
    def test_only_notes_of_plain_names_count(self):
        good = NOTES[0]
        self.assertEqual(len(facts.went_back_of(good)), 1)
        for line in ("kn-x;id img %s %s 2026 back x" % (NEW, OLD),            # a name a shell would read
                     "$(reboot) img %s %s 2026 back x" % (NEW, OLD),
                     "kn-x im<g> %s %s 2026 back x" % (NEW, OLD),
                     "kn-x img %s %s 2026 gone x" % (NEW, OLD),                # no kind of kiwi-stack's
                     "kn-x img %s 2026 back" % NEW,                             # a field short
                     "", "   ", "kn-x"):
            self.assertEqual(facts.went_back_of(line), [], line)
        self.assertEqual(facts.went_back_of(None), [])

    def test_its_reason_is_words_only_and_cut_short(self):
        n = facts.went_back_of(NOTES[0].replace("unhealthy", "<script>alert(1)</script> \"x\" `id` " + "y" * 300))[0]
        self.assertNotRegex(n["why"], r"[<>\"`]")
        self.assertLessEqual(len(n["why"]), 100)
        self.assertTrue(n["why"].endswith("…"))

    def test_at_most_twenty(self):
        many = "|".join(NOTES[0].replace("kn-nginx", "kn-n%d" % i) for i in range(50))
        self.assertEqual(len(facts.went_back_of(many)), facts.WENT_BACK_MOST)


def reported(services, *notes):
    """assess() of a machine whose containers say `services` ({name: (unit state, podman's status)}) and the notes."""
    lines = "".join("service=%s %s\ncontainer=%s|running|%s|img\n" % (n, st, n, status) for n, (st, status) in services.items())
    f = facts.parse(BASE + lines + "went_back=" + "|".join(notes) + "|\n", local_now=1000)
    return facts.assess(f)


UNHEALTHY = ("active", "Up 3 minutes (unhealthy)")
DOWN = ("failed", "")
RUNS = ("active", "Up 3 minutes")


def labels(p):
    """A problem's button, then what its row's ⋮ has."""
    return [a["label"] for a in p["actions"] if not a.get("more")], [a["label"] for a in p["actions"] if a.get("more")]


class TestAssess(unittest.TestCase):
    """Each note a problem in the words the places use: the part by its short name, a version, no image ID but in the
    hint; one button on the row, the others under its ⋮."""

    def test_back_is_a_warning_with_try_again(self):
        _f, (state, problems, _notes) = assessed(NOTES[0])
        p = next(p for p in problems if p["key"] == "went-back")
        self.assertEqual((state, p["level"], p["target"], p["who"]), ("warn", "warn", "kn-nginx", "nginx"))
        self.assertEqual(p["text"], "nginx rolled back: update failed (unhealthy)")
        self.assertIn("next update", p["hint"].lower())
        self.assertTrue(p["hint"].endswith("Its new image: bbbbbbbbbbbb."))             # (the ID in the hint only)
        self.assertEqual([(a["label"], a["do"]) for a in p["actions"]], [("Try again…", "container:forget:{target}:{host}")])

    def test_kept_is_a_problem_with_go_back_and_keep_only_while_it_runs(self):
        state, problems, _notes = reported({"kn-vault": RUNS}, NOTES[1])
        p = next(p for p in problems if p["key"] == "image-kept")
        self.assertEqual((state, p["level"], p["target"]), ("bad", "bad", "kn-vault"))
        self.assertTrue(p["text"].startswith("vault failing after update; previous version kept (never started"))
        self.assertNotIn("aaaaaaaaaaaa", p["text"])
        self.assertTrue(p["hint"].endswith("Its earlier image: aaaaaaaaaaaa."))
        self.assertEqual(labels(p), (["Go back…"], ["Keep new version…", "Restart", "Log"]))
        self.assertEqual([a["do"] for a in p["actions"]][:2], ["container:go-back:{target}:{host}", "container:forget:{target}:{host}"])
        # stopped, or not seen at all: Keep would let go of its one way back, so it is not offered
        for services in ({"kn-vault": DOWN}, {}):
            p = next(p for p in reported(services, NOTES[1])[1] if p["key"] == "image-kept")
            self.assertEqual(labels(p), (["Go back…"], ["Restart", "Log"]), services)

    def test_moved_is_a_warning_that_names_who_went_back(self):
        _f, (state, problems, _notes) = assessed(NOTES[2])
        p = next(p for p in problems if p["key"] == "image-moved")
        self.assertEqual((state, p["level"]), ("warn", "warn"))
        self.assertEqual(p["text"], "db: rollback on restart, as vault did (they run the same version)")
        self.assertEqual([a["do"] for a in p["actions"]], ["container:restart:{target}:{host}"])
        p = next(p for p in assessed(NOTES[2].split(" moved ")[0] + " moved")[1][1] if p["key"] == "image-moved")
        self.assertEqual(p["text"], "db: rollback on restart")

    def test_no_image_id_and_no_container_prefix_in_the_words(self):
        _st, problems, _notes = reported({"kn-vault": RUNS}, *NOTES)
        for p in problems:
            if p["key"] in ("went-back", "image-kept", "image-moved"):
                self.assertNotRegex(p["text"], r"[0-9a-f]{12}|\bkn-|\bimage\b", p["text"])

    def test_no_button_for_a_name_that_is_no_container_of_the_stack(self):
        _f, (_st, problems, _notes) = assessed(NOTES[1].replace("kn-vault ", "nextcloud-aio-apache ", 1))
        p = next(p for p in problems if p["key"] == "image-kept")
        self.assertEqual(p["actions"], [])
        self.assertNotIn("target", p)
        row = ui.problem_rows([("papaya", p)], True)[0]
        self.assertEqual((row["buttons"], row.get("menu")), ([], None))

    def test_the_row_has_one_button_and_the_others_under_its_menu_each_asked_first(self):
        _st, problems, _notes = reported({"kn-vault": RUNS}, *NOTES)
        rows = {r["title"].split(" ")[0].rstrip(":").lower(): r for r in
                ui.problem_rows([("papaya", p) for p in problems if p["key"] in ("went-back", "image-kept", "image-moved")], False)}
        vault = rows["vault"]
        self.assertEqual([(b["label"], b["do"]) for b in vault["buttons"]], [("Go back…", "container:go-back:kn-vault:papaya")])
        self.assertEqual(vault["buttons"][0]["ask"], ["Go back to the earlier version of vault?",
                                                     "papaya restarts vault on the version it had before its update.", "Go back"])
        self.assertEqual([(e["label"], e["do"]) for e in vault["menu"]],
                         [("Keep new version…", "container:forget:kn-vault:papaya"), ("Restart", "container:restart:kn-vault:papaya"),
                          ("Log", "container:logs:kn-vault:papaya")])
        self.assertEqual(vault["menu"][0]["ask"][0], "Keep the new version of vault?")
        self.assertEqual([(b["label"], b["do"]) for b in rows["nginx"]["buttons"]], [("Try again…", "container:forget:kn-nginx:papaya")])
        self.assertEqual(rows["nginx"]["buttons"][0]["ask"][0], "Try the new version of nginx again?")
        self.assertNotIn("menu", rows["nginx"])
        self.assertEqual([(b["label"], b["ask"]) for b in rows["db"]["buttons"]], [("Restart", None)])
        for r in rows.values():         # no command on the page: what helps is a button (the UX review of 8 Dec 2026)
            self.assertNotIn("kiwi-stack", "%s %s" % (r.get("sub"), r.get("info")))
        # Kiwi's Home has no ⋮: all of them as its buttons there (GET /api/home)
        kept = next(p for p in problems if p["key"] == "image-kept")
        self.assertEqual([b["label"] for b in ui.problem_actions("papaya", kept, every=True)],
                         ["Go back…", "Keep new version…", "Restart", "Log"])
        for key in ("went-back", "image-kept", "image-moved"):
            self.assertNotIn("kiwi-server ", facts.HINTS[key])
            self.assertTrue(all(len(a["label"]) <= ui.TEXT_LIMITS["label"] for a in facts.ACTIONS[key]))
        self.assertTrue(set(("went-back", "image-kept", "image-moved")) <= set(facts.CONTAINER_KEYS))

    def test_none_can_be_muted(self):
        """A container that is not well, or not on the version it should be, is never left out (QUIETABLE)."""
        self.assertFalse({"went-back", "image-kept", "image-moved"} & set(facts.QUIETABLE))


class TestOneRowPerContainer(unittest.TestCase):
    """Backlog 109: a container that reports unhealthy, or is down, and has a note of its update is one row, not two:
    the note's words first, with how it is now, the worse level, the buttons of both (the report's under the ⋮)."""

    def rows_of(self, problems, name):
        return [p for p in problems if p.get("target") == name or p["text"].startswith(facts.part_word(name) + " ")
                or p["text"].startswith(name + " ")]

    def test_kept_and_unhealthy_are_one_row_with_go_back_keep_restart_and_log(self):
        state, problems, _notes = reported({"kn-vault": UNHEALTHY}, NOTES[1])
        rows = self.rows_of(problems, "kn-vault")
        self.assertEqual([p["key"] for p in rows], ["image-kept"])               # the kept note's row wins
        p = rows[0]
        self.assertEqual((state, p["level"], p["target"]), ("bad", "bad", "kn-vault"))
        self.assertFalse(p["text"].endswith("now it reports unhealthy"))         # (its words say it already)
        self.assertEqual(labels(p), (["Go back…"], ["Keep new version…", "Restart", "Log"]))      # it runs
        state, problems, _notes = reported({"kn-vault": DOWN}, NOTES[1])
        p, = self.rows_of(problems, "kn-vault")
        self.assertEqual(p["key"], "image-kept")
        self.assertTrue(p["text"].endswith("; now it is stopped (failed)"), p["text"])
        self.assertEqual(labels(p), (["Go back…"], ["Restart", "Log"]))                               # down: no Keep

    def test_back_or_moved_and_down_or_unhealthy_are_one_row_too(self):
        _st, problems, _notes = reported({"kn-nginx": DOWN, "kn-db": UNHEALTHY}, NOTES[0], NOTES[2])
        back, = self.rows_of(problems, "kn-nginx")
        self.assertEqual((back["key"], back["level"]), ("went-back", "bad"))     # down is worse than its warning
        self.assertTrue(back["text"].endswith("update failed (unhealthy); now it is stopped (failed)"), back["text"])
        self.assertEqual(labels(back), (["Try again…"], ["Restart", "Log"]))
        moved, = self.rows_of(problems, "kn-db")
        self.assertEqual((moved["key"], moved["level"]), ("image-moved", "warn"))
        self.assertTrue(moved["text"].endswith("; now it reports unhealthy"))
        self.assertEqual(labels(moved), (["Restart"], ["Log"]))
        rows = ui.problem_rows([("papaya", p) for p in problems], False)
        self.assertNotIn("A container on it stopped", " ".join(r["title"] + r["sub"] for r in rows))     # its own words

    def test_others_keep_their_own_rows(self):
        _st, problems, _notes = reported({"kn-vault": UNHEALTHY, "kn-git": DOWN}, NOTES[1])
        self.assertEqual(sorted(p["key"] for p in problems if p.get("target")), ["image-kept", "service"])
        _st, problems, _notes = reported({"kn-git": UNHEALTHY})
        self.assertEqual([p["key"] for p in problems if p.get("target")], ["unhealthy"])     # no note: as before
        self.assertNotIn("menu", ui.problem_rows([("papaya", problems[-1])], False)[0])      # its buttons as before

    def test_kiwi_stacks_word_for_a_container_that_is_down_is_said_as_the_places_say_it(self):
        _st, problems, _notes = reported({}, NOTES[0].replace(" back unhealthy", " back not running"))
        p, = [p for p in problems if p["key"] == "went-back"]
        self.assertTrue(p["text"].endswith("update failed (stopped)"))
        self.assertNotIn("not running", p["text"])           # (ui.in_plain_words would say a stopped container instead)


class TestThePartsName(tk.Base):
    """cli.name_under_parts: the part is its module's name (a short part name), its container's only where the part
    has several."""

    def test_named_by_its_module(self):
        from kiwiserver import modules as modmod
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"a": {"role": "node-cloud", "node-cloud": self.node_cloud()}}})
        ms = self.ms

        class B:
            service_modules = {"kn-vault": "vault", "nextcloud-aio-apache": "cloud"}
        _st, problems, _notes = reported({"kn-vault": RUNS}, NOTES[1], NOTES[1].replace("kn-vault ", "nextcloud-aio-apache ", 1))
        with mock.patch.object(modmod.Renderer, "render", lambda self, spec: B()):
            cli.name_under_parts(f.hosts["a"], self.roles, ms, problems)
        vault, aio = [p for p in problems if p["key"] == "image-kept"]
        self.assertEqual((vault["part"], vault["text"].split(" ")[0]), ("vault", "vault"))      # as it was: its own name
        self.assertEqual(aio["part"], "cloud")
        self.assertTrue(aio["text"].startswith("cloud: nextcloud-aio-apache failing after update"), aio["text"])


class TestTheMadeUpNetwork(unittest.TestCase):
    def test_it_has_a_note_of_each_kind_for_the_pictures(self):
        sys.path.insert(0, os.path.join(HERE, "drills"))
        self.addCleanup(sys.path.pop, 0)
        import madeup
        _listed, status = madeup.answers()
        kinds = {(h["host"], n["kind"]) for h in status["hosts"] for n in (h.get("facts") or {}).get("went_back") or []}
        self.assertEqual(sorted(k for _h, k in kinds), ["back", "kept", "moved"])
        self.assertEqual(len({h for h, _k in kinds}), 3)                            # on three machines
        for h in status["hosts"]:
            f = h.get("facts") or {}
            if f.get("went_back"):
                _state, problems, _notes = facts.assess(f)
                mine = [p for p in problems if p.get("target") == f["went_back"][0]["name"]]
                self.assertEqual(len(mine), 1, h["host"])                                  # one row a container
                self.assertIn(mine[0], h["problems"])                                      # as the real look says it
                self.assertEqual(h["state"], {"ok": "ok", "warn": "warn", "bad": "bad"}[max(
                    (p["level"] for p in h["problems"]), key=["ok", "warn", "bad"].index, default="ok")], h["host"])


class TestTheCommand(tk.Base):
    def test_go_back_and_forget_run_kiwi_stack_on_the_machine(self):
        for action in ("go-back", "forget"):
            script = cli.service_script("kn-vault", action)
            self.assertIn("n=kn-vault\n", script)
            self.assertIn('"$ks" update --%s "$n"' % action, script)
            self.assertIn("ks=/usr/local/bin/kiwi-stack\n", script)
        for name in ("kiwi-stack-update", "kn-x;id", "sshd"):
            with self.assertRaises(KiwiError):
                cli.service_script(name, "go-back")
        with self.assertRaises(KiwiError):
            cli.service_script("kn-vault", "rollback")
        # on a stand-in machine: kiwi-stack's words and its exit; 75, an apply holds it: nothing changed
        stack = os.path.join(self.tmp, "kiwi-stack")
        tk.write(stack, '#!/bin/sh\n# usage: kiwi-stack update [--go-back NAME | --forget NAME]\necho "kiwi-stack $*"\nexit "${RC:-0}"\n')
        os.chmod(stack, 0o755)
        here = lambda action: cli.service_script("kn-vault", action).replace(cli.KIWI_STACK, stack)   # noqa: E731
        r = subprocess.run(["sh", "-c", here("go-back")], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, "kiwi-stack update --go-back kn-vault\n"))
        r = subprocess.run(["sh", "-c", here("forget")], capture_output=True, text=True, env=dict(os.environ, RC="75"))
        self.assertEqual(r.returncode, 75)
        self.assertIn("kn-vault: nothing changed; try again when the apply on this machine is done", r.stderr)
        r = subprocess.run(["sh", "-c", here("go-back").replace(stack, stack + "-gone")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 3)
        self.assertIn("no kiwi-stack", r.stderr)

    def test_an_older_kiwi_stack_is_never_run(self):
        """kiwi-stack 0.9.62 and before know no --go-back or --forget: `update --go-back NAME` was a whole update (a
        backup, pulls, restarts, outside the window). Its text is asked, it is never started, not even for --help."""
        old = os.path.join(self.tmp, "kiwi-stack-0.9.62")
        ran = os.path.join(self.tmp, "it-ran")
        tk.write(old, '#!/bin/sh\n# kiwi-stack start|stop|restart|update|status|verify|logs [service]\ntouch %s\n'
                      'echo "update: pulling every image"\n' % ran)
        os.chmod(old, 0o755)
        for action in ("go-back", "forget"):
            r = subprocess.run(["sh", "-c", cli.service_script("kn-vault", action).replace(cli.KIWI_STACK, old)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 3, action)
            self.assertIn("kiwi-stack on this machine is older than 0.9.63: Update network first", r.stderr)
            self.assertFalse(os.path.exists(ran), action)              # never started
        # the vendored kiwi-stack is the new one: it passes
        r = subprocess.run(["grep", "-q", "--", "--go-back", os.path.join(ROOT, "roles", "common", "kiwi-stack")])
        self.assertEqual(r.returncode, 0)

    def test_the_command_line(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"x": {"role": "bare"}}})
        sent = []
        with mock.patch.object(remote, "run", lambda tgt, script, *a, **kw: sent.append((tgt, script)) or b"went back: kn-vault\n"), \
                mock.patch.object(remote, "reach", lambda h, o=None: "core@x"):
            rc, out, err = tk.TestManage.run_cli(self, "container", f.path, "x", "kn-vault", "go-back")
            self.assertEqual(rc, 0, err)
            self.assertIn("went back: kn-vault", out)
            rc, _out, err = tk.TestManage.run_cli(self, "container", f.path, "x", "kn-vault", "forget")
            self.assertEqual(rc, 0, err)
            rc, _out, err = tk.TestManage.run_cli(self, "container", f.path, "x", "kiwi-stack-update", "go-back")
            self.assertNotEqual(rc, 0)
        self.assertEqual([s[0] for s in sent], ["core@x", "core@x"])
        self.assertIn('update --go-back "$n"', sent[0][1])
        self.assertIn('update --forget "$n"', sent[1][1])

    def test_the_control_nodes_job(self):
        c = controlmod.Control(self.fleet({"defaults": self.base_defaults(), "hosts": {"lychee": {}}}).path,
                               kiwi_cmd=[sys.executable, "-c", "pass"], run_dir=os.path.join(self.tmp, "ram"))
        for at in ("go-back", "forget"):
            self.assertEqual(c.argv("service", ["lychee"], at, "kn-vault")[-5:], ["service", c.fleet_path, "lychee", "kn-vault", at])
        for hosts, at, module in ((["lychee"], "go-back", "kiwi-stack-update"), (["lychee"], "go-back", "kn-x;id"),
                                  ([], "forget", "kn-vault"), (["lychee"], "--go-back", "kn-vault")):
            with self.assertRaises(KiwiError):
                c.argv("service", hosts, at, module)
        from kiwiserver import play
        self.assertNotIn("go-back", play.ACTIONS)        # the game page starts, stops and restarts, nothing more


class TestPodmansNetwork(tk.Base):
    def test_a_lan_group_keeps_out_of_podmans_default_network(self):
        from kiwiserver import access as accessmod
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"x": {"role": "bare"}}})
        ranges = f.ranges_in_use()
        self.assertIn(("podman's default network", "10.88.0.0/16"), [(w, str(n)) for w, n in ranges])
        self.assertEqual(accessmod.lan_problems({"cam": {"subnet": "10.88.4.0/24"}}, "10.8.0.0/16", [], ranges),
                         ["lan.groups.cam: 10.88.4.0/24 overlaps podman's default network (10.88.0.0/16)"])


@unittest.skipUnless(tk.have("age") and tk.have("age-keygen") and tk._have_web(), "age, fastapi or uvicorn not installed")
class TestThePage(tk.WebBase):
    """The machine's problem row on the control page (its default look): the buttons post a job of the control node,
    asked first, and the audit log says which container and what."""

    def setUp(self):
        self.enterContext(mock.patch.dict(os.environ, {"KIWI_UI": "shared"}))
        super().setUp()

    def test_go_back_and_keep_the_new_one_post_a_job(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        end = time.time() + 60
        while self.c.looking and time.time() < end:
            time.sleep(0.05)
        self.c.look = lambda: None              # (no look of its own beside what this test writes)
        lines = "service=kn-vault active\ncontainer=kn-vault|running|Up 3 minutes (unhealthy)|img\n"
        f = facts.parse(BASE + lines + "went_back=" + "|".join(NOTES) + "|\n", local_now=1000)
        state, problems, notes = facts.assess(f)
        util.write_text(os.path.join(self.c.run, "fleet.json"), json.dumps({"hosts": [
            {"name": "papaya", "hostname": "papaya.home", "role": "node", "modules": [], "sites": [], "next": ""}]}))
        util.write_text(os.path.join(self.c.run, "status.json"), json.dumps({"time": time.time(), "hosts": [
            {"host": "papaya", "state": state, "problems": problems, "notes": notes, "facts": f}]}))
        body = self.ask("/hosts/papaya")[1]
        forms = re.findall(r'<form class="(adw-f|mf)" method="post" action="/run"( data-ask="[^"]*")?>(.*?)</form>', body, re.S)
        found, every = {}, set()
        for cls, ask, inner in forms:
            fields = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)">', inner))
            label = re.sub(r"<[^>]+>", "", inner.split("<button", 1)[1].split(">", 1)[1]).strip()
            found[label] = (fields, ask, cls)
            every.add((label, cls, fields.get("module"), fields.get("at")))
        fields, ask, cls = found["Go back…"]
        self.assertEqual(cls, "adw-f")                                          # the row's own button
        self.assertEqual({k: fields[k] for k in ("action", "host", "module", "at")},
                         {"action": "service", "host": "papaya", "module": "kn-vault", "at": "go-back"})
        self.assertIn("Go back to the earlier version of vault?", ask)
        fields, ask, cls = found["Keep new version…"]
        self.assertEqual((cls, fields["module"], fields["at"]), ("mf", "kn-vault", "forget"))    # under the row's ⋮
        self.assertIn(("Try again…", "adw-f", "kn-nginx", "forget"), every)
        self.assertIn(("Restart", "adw-f", "kn-db", "restart"), every)
        self.assertIn(("Restart", "mf", "kn-vault", "restart"), every)
        self.assertIn(("Log", "mf", "kn-vault", "logs"), every)
        self.assertIn("vault update failed", body)
        shown = re.findall(r'<span class="(?:title|subtitle)">([^<]*)</span>', body)        # (the IDs: in the ⓘ only)
        self.assertFalse([x for x in shown if re.search(r"[0-9a-f]{12}", x)])
        self.assertIn("Its earlier image: aaaaaaaaaaaa.", body)
        csrf = fields["csrf"]
        for at in ("go-back", "forget"):
            status, where = self.ask("/run", {"csrf": csrf, "action": "service", "host": "papaya", "module": "kn-vault", "at": at})[:2]
            self.assertEqual(status, 303)
            jid = where.rsplit("/", 1)[1]
            for _ in range(200):
                if self.c.job(jid)["state"] in ("ok", "failed"):
                    break
                time.sleep(0.05)
            self.assertIn("service %s papaya kn-vault %s" % (self.c.fleet_path, at), self.c.log(jid)[0])
            self.assertIn("kn-vault: %s" % at, [e.get("part") for e in self.c.audit_tail(3)])     # its audit log says which
        status, where = self.ask("/run", {"csrf": csrf, "action": "service", "host": "papaya", "module": "kiwi-stack-update",
                                          "at": "go-back"})[:2]
        self.assertEqual(status, 303)
        self.assertIn('class="banner bad" role="alert">', self.ask(where)[1])       # refused, with the reason


if __name__ == "__main__":
    unittest.main()
