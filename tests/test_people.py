"""What a person may still do in the apps ends with their account (lib/kiwiserver/people.py)."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import time
import threading
import types
import unittest

from kiwi_test import own_network

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import people, play                 # noqa: E402
from kiwiserver.util import KiwiError               # noqa: E402

ANNA, BEN, CARLA, DORA = ("%s-1111-4111-8111-111111111111" % (x * 8) for x in "abcd")
NOW = time.time()


def person(pid, name, off=False, admin=False, groups=()):
    p = {"uuid": [pid], "name": [name], "memberof": ["%s@id.x.home" % g for g in ["idm_all_persons"] + ["admins"] * admin + list(groups)]}
    return dict(p, account_expire=["1970-01-01T00:00:00Z"]) if off else p


def answer(*entries, earlier=()):
    return json.dumps({"people": list(entries), "earlier": [{"name": n, "until": "2026-12-01", "id": i} for n, i in earlier]})


def host(name, *apps, **more):
    return types.SimpleNamespace(name=name, modules=list(apps) + list(more.get("plain", ())),
                                 module_settings={a: {"accounts_client": "x"} for a in apps})


def fleet_people(folder):
    from kiwiserver import fleetstate
    return fleetstate.read(folder)["people"]


class Network:
    """Machines whose apps answer for real: SCRIPT runs in bash, over scripts that keep who is on in a file."""
    HOOK = r'''#!/bin/bash
f=%s; [ ! -e $f.down ] || { echo "%s does not run" >&2; exit 75; }
op=$1; shift; echo "$op $*" >> $f.log
for id; do
    s=$(sed -n "s/^$id //p" $f); [ -n "$s" ] || continue
    case $op/$s in end/on|begin/off|noadmin/admin) echo "changed $id" ;; end/off) echo "already $id"; continue ;; *) continue ;; esac
    case $op in end) n=off ;; *) n=on ;; esac
    sed -i "s/^$id .*/$id $n/" $f
done
[ ! -e $f.open ] || [ $op != end ] || cat $f.open
echo "done"
'''

    def __init__(self, tmp, hosts):
        self.tmp, self.hosts, self.kept, self.accounts, self.off = tmp, hosts, {}, answer(person(ANNA, "anna")), set()
        for h in hosts:
            os.makedirs(self.dir(h.name))
            for a in h.module_settings:
                self.hook(h.name, a)

    def dir(self, name):
        return os.path.join(self.tmp, name, "home/u/docker/kiwi/people")

    def file(self, name, app):
        return os.path.join(self.tmp, name, app)

    def hook(self, name, app, **who):
        with open(os.path.join(self.dir(name), app + ".sh"), "w") as f:
            f.write(self.HOOK % (self.file(name, app), app))
        self.put(name, app, who)

    def put(self, name, app, who):
        with open(self.file(name, app), "w") as f:
            f.write("".join("%s %s\n" % x for x in who.items()))

    def users(self, name, app):
        with open(self.file(name, app)) as f:
            return dict(line.split() for line in f)

    def log(self, name, app):
        p = self.file(name, app) + ".log"
        if not os.path.exists(p):
            return []
        with open(p) as f:
            lines = f.read().splitlines()
        os.unlink(p)
        return lines

    def run(self, tgt, script, data=None, timeout=None):
        if tgt in self.off:
            raise KiwiError("%s did not answer" % tgt)
        if data is None:                            # accounts.sh people
            if isinstance(self.accounts, KiwiError):
                raise self.accounts
            return self.accounts.encode()
        assert script.startswith("sudo bash -c "), script[:60]
        r = subprocess.run(["bash", "-c", script[5:].replace("/home/*", os.path.join(self.tmp, tgt, "home/*")).replace("/var" + self.tmp, "/none")],
                           input=data, capture_output=True, timeout=60)
        assert r.returncode == 0, r.stderr
        return r.stdout

    def settle(self, now=None, **kw):
        def change(f):
            new = copy.deepcopy({"people": self.kept} if self.kept else {})
            f(new)
            self.kept = json.loads(json.dumps(new.get("people") or {}))
        return people.settle(change, lambda: {"people": copy.deepcopy(self.kept)}, self.hosts, self.hosts[0],
                             run=self.run, reach=lambda h, _s: h.name, now=now or NOW, **kw)


class TestPeople(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        own_network(self)
        self.net = Network(t.name, [host("mango", "git", plain=("accounts",)), host("fig", "cloud", "vault")])
        for name, app in (("mango", "git"), ("fig", "cloud"), ("fig", "vault")):
            self.net.put(name, app, {ANNA: "on", BEN: "on"})

    def everywhere(self, pid):
        return [self.net.users(*x)[pid] for x in (("mango", "git"), ("fig", "cloud"), ("fig", "vault"))]

    def test_three_changes_during_the_read_leave_the_requests_pending(self):
        n = self.net
        run, reads = n.run, []

        def during(*args, **kw):
            if kw.get("data") is None:
                reads.append("user%d" % len(reads))
                people.ask(n.kept, off=reads)
            return run(*args, **kw)

        n.run = during
        self.assertIn("changed during", n.settle()["unknown"])
        self.assertEqual(len(reads), 3)
        self.assertEqual(n.kept["asked"]["off"], reads)

    def test_a_disabled_account_ends_everywhere_and_enabled_begins_again(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben"))
        s = n.settle()
        self.assertEqual((self.everywhere(ANNA), self.everywhere(BEN), s["waiting"]), (["off"] * 3, ["on"] * 3, []))
        n.log("mango", "git")
        n.settle()                                          # nothing new: no app is asked
        self.assertEqual(n.log("mango", "git"), [])
        n.settle(now=NOW + people.AGAIN + 1)                # but once a day: its data may be a restored copy
        self.assertEqual(n.log("mango", "git"), ["end " + ANNA])
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben"))
        people.ask(n.kept, on=["anna"])
        n.settle()
        self.assertEqual(self.everywhere(ANNA), ["on"] * 3)
        self.assertEqual((n.kept["gone"], [x["name"] for x in n.kept["back"].values()]), ({}, ["anna"]))     # (kept for some days)

    def test_a_deleted_account_ends_by_its_id_and_not_who_has_the_name_now(self):
        n = self.net
        n.accounts = answer(person(BEN, "anna"), earlier=[("anna", ANNA)])
        n.settle()
        self.assertEqual((self.everywhere(ANNA), self.everywhere(BEN)), (["off"] * 3, ["on"] * 3))

    def test_no_answer_or_an_empty_one_ends_nobody(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna", admin=True), person(BEN, "ben"))
        n.settle()
        before = copy.deepcopy(n.kept)
        for broken in (KiwiError("mango did not answer"), "", "[]", "null", "{}", '{"people": []}', answer(), answer(earlier=[("anna", ANNA)]),
                       '{"people": [{"name": ["anna"]}], "earlier": []}', '{"people": "x", "earlier": []}', "accounts: usage"):
            n.accounts = broken
            s = n.settle()
            self.assertTrue(s["unknown"], broken)
            self.assertEqual(people.status(n.kept)["unread"]["why"], s["unknown"])      # said until they answer
            self.assertEqual((self.everywhere(ANNA), self.everywhere(BEN), {k: v for k, v in n.kept.items() if k != "unread"}),
                             (["on"] * 3, ["on"] * 3, before), broken)
            self.assertEqual(n.log("fig", "cloud"), [], broken)
        n.accounts = answer(person(ANNA, "anna", admin=True), person(BEN, "ben"))
        self.assertEqual(n.settle()["unread"], {})

    def test_an_older_copy_of_the_accounts_ends_nobody_and_opens_nothing(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben"), person(CARLA, "carla"))
        n.settle()
        # restored from before: ben and carla are not made yet, anna is not disabled yet
        n.accounts = answer(person(ANNA, "anna"), person(DORA, "dora"))
        s = n.settle(now=NOW + people.AGAIN + 1)
        self.assertEqual((self.everywhere(ANNA), self.everywhere(BEN)), (["off"] * 3, ["on"] * 3))
        self.assertEqual([a["name"] for a in s["again"]], ["anna"])
        self.assertIn("enable the account", " ".join(people.words(s)))
        people.ask(n.kept, on=["anna"])                     # a person's word opens them
        n.settle()
        self.assertEqual(self.everywhere(ANNA), ["on"] * 3)

    def test_the_accounts_on_another_machine_or_new_ones_end_nobody(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben"))
        n.settle()
        n.hosts.reverse()                                   # moved with its data: the same people
        n.settle()
        n.accounts = answer(person(DORA, "admin", admin=True))      # begun anew: other people
        n.settle()
        self.assertEqual((self.everywhere(ANNA), self.everywhere(BEN)), (["on"] * 3, ["on"] * 3))

    def test_an_app_that_does_not_answer_gets_it_later(self):
        n = self.net
        n.off.add("fig")
        down = n.file("mango", "git") + ".down"
        open(down, "w").close()
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben"))
        s = n.settle()
        self.assertEqual([(w["machine"], w["app"], w["why"]) for w in s["waiting"]],
                         [("fig", "cloud", "fig did not answer"), ("fig", "vault", "fig did not answer"), ("mango", "git", "git does not run")])
        os.unlink(down)
        n.off.clear()
        n.accounts = KiwiError("the accounts are away now")          # what is known already still goes there
        s = n.settle(now=NOW + 300)
        self.assertEqual((self.everywhere(ANNA), s["waiting"]), (["off"] * 3, []))

    def test_enabled_while_an_app_is_away_begins_there_later(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben"))
        n.settle()
        n.off.add("fig")
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben"))
        people.ask(n.kept, on=["anna"])
        n.settle()
        self.assertEqual(self.everywhere(ANNA), ["on", "off", "off"])
        n.off.clear()
        n.settle()
        self.assertEqual(self.everywhere(ANNA), ["on"] * 3)

    def test_a_read_started_before_enable_cannot_consume_it(self):
        from unittest import mock
        from kiwiserver import ui
        n = Network(self.net.tmp, [host("pear", "cloud", "paperless", plain=("accounts",))])
        for app in ("cloud", "paperless"):
            n.put("pear", app, {ANNA: "on"})
        n.accounts = answer(person(ANNA, "anna", off=True))
        n.settle()
        run = n.run

        def during_read(*args, **kw):
            old = run(*args, **kw)
            if kw.get("data") is None:
                n.accounts = answer(person(ANNA, "anna"))
                people.ask(n.kept, on=["anna"])
            return old

        down = n.file("pear", "paperless") + ".down"
        open(down, "w").close()
        with mock.patch.object(n, "run", during_read):
            n.settle()   # A previous change was already reading the accounts: they are read once more at once.
        self.assertEqual(n.users("pear", "cloud")[ANNA], "on")
        self.assertEqual(n.users("pear", "paperless")[ANNA], "off")
        rows = ui.access_rows(people.everybody({"people": n.kept}))
        self.assertEqual([r["title"] for r in rows], ["Paperless: pear"])
        os.unlink(down)
        self.assertEqual(n.settle(now=NOW + people.AGAIN_WAITING)["waiting"], [])
        self.assertEqual(n.users("pear", "paperless")[ANNA], "on")

    def test_a_retry_needs_the_active_id_even_when_other_access_must_end(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True))
        n.settle()
        n.off.add("fig")
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben", off=True))
        people.ask(n.kept, on=["anna"])
        n.settle()
        n.off.clear()
        n.log("fig", "cloud")
        n.accounts = KiwiError("Accounts did not answer.")
        s = n.settle(now=NOW + 300)
        self.assertEqual(n.log("fig", "cloud"), ["end " + BEN])
        self.assertEqual([w["app"] for w in s["waiting"]], ["cloud", "vault"])
        n.accounts = answer(person(CARLA, "anna"), person(BEN, "ben", off=True))
        n.settle(now=NOW + 600)
        self.assertEqual(n.users("fig", "cloud"), {ANNA: "off", BEN: "off"})
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben", off=True))
        self.assertFalse(n.settle(now=NOW + 900)["waiting"])
        self.assertEqual(n.users("fig", "cloud"), {ANNA: "on", BEN: "off"})

    def test_a_later_disable_cancels_enable_before_the_worker_reads_accounts(self):
        n, (kiwi, _, _) = self.net, self.command()
        n.accounts = answer(person(ANNA, "anna", off=True))
        kiwi("access", "--later")
        kiwi("enable", "anna", "--later")
        kiwi("disable", "anna", "--later")
        n.accounts = answer(person(ANNA, "anna"))  # An older copy still reports active.
        kiwi("access", "--later")
        self.assertEqual(n.users("mango", "git")[ANNA], "off")
        self.assertIn(ANNA, fleet_people(n.tmp)["gone"])

    def test_a_delete_cancels_a_begin_still_waiting_at_an_app(self):
        n, (kiwi, _, _) = self.net, self.command()
        n.accounts = answer(person(ANNA, "anna", off=True))
        kiwi("access", "--later")
        n.off.add("mango")
        n.accounts = answer(person(ANNA, "anna"))
        kiwi("enable", "anna")
        n.off.clear()
        kiwi("delete", "anna", "--later")
        n.accounts = answer(person(BEN, "ben"))
        kiwi("access", "--later")
        n.accounts = answer(person(ANNA, "anna"))
        kiwi("access", "--later")
        self.assertEqual(n.users("mango", "git")[ANNA], "off")

    def test_a_reused_name_does_not_cancel_another_ids_enable(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True))
        n.settle()
        n.off.add("fig")
        n.accounts = answer(person(ANNA, "anna"))
        people.ask(n.kept, on=["anna"])
        n.settle()
        n.off.clear()
        people.ask(n.kept, off=["anna"])
        n.accounts = answer(person(ANNA, "anna-k"), person(BEN, "anna", off=True))
        n.settle()
        self.assertEqual(self.everywhere(ANNA), ["on"] * 3)
        self.assertEqual(self.everywhere(BEN), ["off"] * 3)

    def test_a_partial_list_cannot_cancel_by_the_old_name(self):
        kept = {"back": {ANNA: {"name": "anna", "day": "2026-12-01"}}}
        people.ask(kept, off=["anna"])
        people.look(kept, answer(person(BEN, "anna", off=True)))
        self.assertIn(ANNA, kept["back"])
        people.look(kept, answer(person(ANNA, "anna-k"), person(BEN, "anna", off=True)))
        self.assertEqual(kept["back"][ANNA]["name"], "anna-k")
        people.ask(kept, off=["anna-k"])
        people.look(kept, answer(person(ANNA, "anna-k")))
        self.assertIn(ANNA, kept["gone"])
        self.assertNotIn(ANNA, kept["back"])

    def test_an_enable_waiting_for_its_id_cannot_follow_a_reused_name(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben", off=True))
        n.settle()
        people.ask(n.kept, on=["anna"])
        n.accounts = answer(person(CARLA, "carla"))
        n.settle()
        n.accounts = answer(person(ANNA, "anna-k"), person(BEN, "anna"))
        n.settle()
        self.assertEqual(self.everywhere(ANNA), ["on"] * 3)
        self.assertEqual(self.everywhere(BEN), ["off"] * 3)

    def test_a_queued_disable_by_id_survives_a_partial_list(self):
        kept = {"back": {ANNA: {"name": "anna", "day": "2026-12-01"}}}
        people.ask(kept, off=[ANNA])
        people.look(kept, answer(person(BEN, "anna")))
        people.look(kept, answer(person(ANNA, "anna-k"), person(BEN, "anna")))
        self.assertNotIn(ANNA, kept["back"])
        self.assertEqual(set(kept["gone"]), {ANNA})

    def test_delete_ends_only_the_deleted_id(self):
        n = self.net
        people.ask(n.kept, off=["anna"])
        n.accounts = answer(person(BEN, "anna"), earlier=[("anna", ANNA)])
        n.settle()
        self.assertEqual(self.everywhere(ANNA), ["off"] * 3)
        self.assertEqual(self.everywhere(BEN), ["on"] * 3)

    def test_a_deletion_stands_when_the_list_is_older(self):
        kept = {}
        people.request(kept, "delete", "anna", json.dumps(dict(id=ANNA, name="anna", deleted=True)))
        people.look(kept, answer(person(BEN, "ben")))
        people.ask(kept, on=["anna"])
        people.look(kept, answer(person(ANNA, "anna")))
        self.assertNotIn(ANNA, kept["back"])
        self.assertEqual(kept["gone"][ANNA]["why"], "deleted")

    def test_a_request_with_the_id_is_the_later_word_for_the_name(self):
        """An older script's answer had the name only. The next one's id ends that request, both ways."""
        def said(name):
            return json.dumps(dict(id=ANNA, name=name, active=True))
        for first, then, (on, off) in (("enable", "disable", ([], [ANNA])), ("disable", "enable", ([ANNA], []))):
            with self.subTest(first=first):
                kept = {}
                people.look(kept, answer(person(ANNA, "anna", off=True), person(BEN, "ben", off=True)))
                people.request(kept, first, "anna", "")
                people.request(kept, then, "anna", said("anna"))
                self.assertEqual((kept["asked"].get("on") or [], kept["asked"].get("off") or []), (on, off))
                people.look(kept, answer(person(ANNA, "anne", off=then == "disable"), person(BEN, "anna", off=True)))
                self.assertEqual(sorted(kept["back"]), [ANNA] if then == "enable" else [])     # (Ben has Anna's old name now)

    def test_a_handover_leaves_the_others_enable_standing(self):
        """An app that moved without its record: naming who leaves makes that record, with who still waits for an Enable."""
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben", off=True))
        n.settle()
        os.unlink(os.path.join(n.dir("fig"), "cloud.ended"))
        n.off.add("fig")
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben"))
        people.ask(n.kept, on=["ben"])
        n.settle()
        n.off.clear()
        self.assertIn(BEN, n.kept["back"])
        fig = next(h for h in n.hosts if h.name == "fig")
        self.assertTrue(people.ended(fig, "cloud", [ANNA], run=n.run, reach=lambda h, _s: h.name, back=n.kept["back"]))
        self.assertEqual(n.users("fig", "cloud")[BEN], "off")       # (that one is for the next look)
        self.assertFalse(n.settle(now=NOW + people.AGAIN_WAITING)["waiting"])
        self.assertEqual((n.users("fig", "cloud")[ANNA], n.users("fig", "cloud")[BEN]), ("off", "on"))

    def test_an_older_disable_cancels_the_matching_pending_id(self):
        kept = {}
        people.look(kept, answer(person(ANNA, "anna", off=True)))
        people.ask(kept, on=["anna"])
        people.look(kept, answer(person(BEN, "ben")))
        people.ask(kept, off=["anna"])
        people.look(kept, answer(person(BEN, "ben")))
        people.look(kept, answer(person(ANNA, "anna")))
        self.assertIn(ANNA, kept["gone"])
        self.assertFalse(kept["back"])

    def test_a_missing_script_that_ended_access_cannot_acknowledge_enable(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True))
        n.settle()
        path = os.path.join(n.dir("fig"), "cloud.sh")
        os.rename(path, path + ".away")
        n.accounts = answer(person(ANNA, "anna"))
        people.ask(n.kept, on=["anna"])
        n.settle()
        later = NOW + (people.BACK + 1) * 86400
        self.assertEqual([w["app"] for w in n.settle(now=later)["waiting"]], ["cloud"])
        os.rename(path + ".away", path)
        folder = n.dir("fig")
        os.rename(folder, folder + ".away")
        n.settle(now=later + 300)
        os.rename(folder + ".away", folder)
        self.assertFalse(n.settle(now=later + 600)["waiting"])
        self.assertEqual(n.users("fig", "cloud")[ANNA], "on")

    def test_a_partial_answer_after_a_move_preserves_the_other_enable(self):
        n = self.net
        n.hosts = [host("mango"), host("fig", "cloud")]
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben", off=True))
        n.settle()
        n.off.add("fig")
        people.ask(n.kept, on=["anna", "ben"])
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben"))
        n.settle()
        n.off.clear()
        os.unlink(os.path.join(n.dir("fig"), "cloud.ended"))
        n.accounts = answer(person(ANNA, "anna"), person(CARLA, "carla", off=True))
        self.assertTrue(n.settle()["waiting"])
        self.assertEqual(n.users("fig", "cloud"), {ANNA: "on", BEN: "off"})
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben"))
        self.assertFalse(n.settle()["waiting"])
        self.assertEqual(n.users("fig", "cloud"), {ANNA: "on", BEN: "on"})

    def test_no_script_or_record_cannot_acknowledge_enable(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True))
        n.settle()
        path = os.path.join(n.dir("fig"), "cloud")
        os.unlink(path + ".ended")
        os.rename(path + ".sh", path + ".away")
        n.accounts = answer(person(ANNA, "anna"))
        people.ask(n.kept, on=["anna"])
        n.settle()
        later = NOW + (people.BACK + 1) * 86400
        self.assertTrue(n.settle(now=later)["waiting"])
        os.rename(path + ".away", path + ".sh")
        self.assertFalse(n.settle(now=later + 300)["waiting"])
        self.assertEqual(n.users("fig", "cloud")[ANNA], "on")

    def test_a_failed_write_cannot_acknowledge_enable(self):
        from unittest import mock
        n = self.net
        n.hosts = [host("mango"), host("fig", "cloud")]
        n.accounts = answer(person(ANNA, "anna", off=True))
        n.settle()
        n.accounts = answer(person(ANNA, "anna"))
        people.ask(n.kept, on=["anna"])
        broken = 'sed() { case "$*" in *begin*) return 1 ;; *) command sed "$@" ;; esac; }\n'
        with mock.patch.object(people, "SCRIPT", broken + people.SCRIPT):
            self.assertTrue(n.settle()["waiting"])
        self.assertFalse(n.settle()["waiting"])
        self.assertEqual(n.users("fig", "cloud")[ANNA], "on")

    def test_the_record_disappears_while_a_new_app_waits(self):
        n = self.net
        n.accounts = answer(person(BEN, "ben"))
        state = {"people": {"back": {ANNA: {"name": "anna", "day": "2026-12-01"}}}}

        def change(f):
            if "read" in state["people"]:
                state.clear()
            f(state)

        def read():
            return {} if "apps" in state["people"] else copy.deepcopy(state)

        people.settle(change, read, n.hosts, n.hosts[0], run=n.run, reach=lambda h, _: h.name)
        self.assertIn("fig/cloud", state["people"]["apps"])
        self.assertEqual(n.log("fig", "cloud"), [])

    def test_a_new_app_waits_for_missing_ids(self):
        n = self.net
        pc, node, trade, look = self.two()
        n.hosts = [host("mango"), host("fig", "cloud")]
        n.accounts = answer(person(ANNA, "anna", off=True))
        look(pc)
        n.off.add("fig")
        n.accounts = answer(person(ANNA, "anna"))
        look(pc, on=["anna"])
        n.hosts = [host("mango", "git")]
        n.accounts = answer(person(BEN, "ben"))
        self.assertEqual([w["app"] for w in look(pc)["waiting"]], ["git"])
        trade()
        self.assertEqual([w["app"] for w in people.status(fleet_people(node))["waiting"]], ["git"])

    def test_disable_while_the_first_app_answers_stops_the_next_begin(self):
        from unittest import mock
        n = self.net
        n.hosts = n.hosts[1:]
        n.accounts = answer(person(ANNA, "anna", off=True))
        n.settle()
        n.off.add("fig")
        n.accounts = answer(person(ANNA, "anna"))
        people.ask(n.kept, on=["anna"])
        n.settle()
        n.off.clear()
        run = n.run

        def disable(tgt, script, data=None, timeout=None):
            if data and b"begin " in data:
                # The command to the first app has already left when Disable succeeds.
                n.accounts = answer(person(ANNA, "anna", off=True))
                people.look(n.kept, n.accounts)
            return run(tgt, script, data, timeout)

        with mock.patch.object(n, "run", disable):
            n.settle(now=NOW + 300)
        self.assertNotIn("begin " + ANNA, n.log("fig", "vault"))
        self.assertEqual(n.users("fig", "cloud")[ANNA], "off")
        self.assertNotIn(ANNA, n.kept["back"])

    def test_disable_later_during_enable_ends_the_first_app_now(self):
        from unittest import mock
        n, (kiwi, _, _) = self.net, self.command()
        n.accounts = answer(person(ANNA, "anna", off=True))
        kiwi("access", "--later")
        n.accounts = answer(person(ANNA, "anna"))
        run = n.run

        def disable(tgt, script, data=None, timeout=None):
            if data and b"begin " in data:
                n.accounts = answer(person(ANNA, "anna", off=True))
                kiwi("disable", "anna", "--later")
            return run(tgt, script, data, timeout)

        with mock.patch.object(n, "run", disable):
            kiwi("enable", "anna")
        self.assertEqual(n.users("mango", "git")[ANNA], "off")
        self.assertIn(ANNA, fleet_people(n.tmp)["gone"])

    def test_a_missing_read_after_refresh_cannot_cancel_disable(self):
        n = self.net
        state = {"people": {"back": {ANNA: {"name": "anna", "day": "2026-12-01"}}}}

        def read():
            return {} if state["people"].get("gone") else copy.deepcopy(state)

        def run(tgt, script, data=None, timeout=None):
            if data and b"begin " in data:
                people.ask(state["people"], off=[ANNA])
            return n.run(tgt, script, data, timeout)

        people.settle(lambda f: f(state), read, n.hosts[:1], n.hosts[0], run=run, reach=lambda h, _: h.name)
        self.assertEqual(n.users("mango", "git")[ANNA], "off")

    def test_disable_during_a_retry_with_accounts_now_away(self):
        self.disable_during_retry("anna")

    def test_disable_by_id_during_a_retry_with_accounts_now_away(self):
        self.disable_during_retry(ANNA)

    def disable_during_retry(self, account):
        from unittest import mock
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True))
        n.settle()
        n.off.add("fig")
        n.accounts = answer(person(ANNA, "anna"))
        people.ask(n.kept, on=["anna"])
        n.settle()
        self.assertEqual(self.everywhere(ANNA), ["on", "off", "off"])
        n.off.clear()
        run = n.run

        def disable(tgt, script, data=None, timeout=None):
            if data and b"begin " in data:
                people.ask(n.kept, off=[account])
                n.accounts = KiwiError("Accounts did not answer.")
            return run(tgt, script, data, timeout)

        with mock.patch.object(n, "run", disable):
            n.settle(now=NOW + 300)
        self.assertNotIn("begin " + ANNA, n.log("fig", "vault"))
        self.assertEqual(self.everywhere(ANNA), ["off"] * 3)

    def test_the_name_changes_hands_during_enable(self):
        from unittest import mock
        n = self.net
        n.hosts = [host("fig", "cloud")]
        n.accounts = answer(person(ANNA, "anna", off=True))
        n.settle()
        n.accounts = answer(person(ANNA, "anna"))
        people.ask(n.kept, on=["anna"])
        run = n.run

        def disable(tgt, script, data=None, timeout=None):
            if data and b"begin " in data:
                n.accounts = answer(person(ANNA, "anna-k"), person(BEN, "anna", off=True))
                people.ask(n.kept, off=["anna"])
            return run(tgt, script, data, timeout)

        with mock.patch.object(n, "run", disable):
            n.settle()
        self.assertEqual(n.users("fig", "cloud"), {ANNA: "on", BEN: "off"})

    def test_an_incomplete_list_does_not_consume_enable(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben"))
        n.settle()
        people.ask(n.kept, on=["anna"])
        n.accounts = answer(person(BEN, "ben"))
        self.assertEqual(len(n.settle()["waiting"]), 3)
        self.assertEqual(self.everywhere(ANNA), ["off"] * 3)
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben"))
        n.settle(now=NOW + 300)
        self.assertEqual(self.everywhere(ANNA), ["on"] * 3)

    def control(self):
        from kiwiserver import control
        c = control.Control.__new__(control.Control)
        c.now, c.clock, c.kiwi, c.fleet_path, c.fleet_dir = NOW, lambda: c.now, ["kiwi"], "fleet.yaml", self.net.tmp
        c.has_accounts, c.has_public_accounts, c.accounts_wait, c._env = lambda: True, lambda: False, lambda: "", dict
        c.lock, c.accounts_turn, c.people_work = control.Gate(), threading.RLock(), threading.Lock()
        c.locked, c._persons_gone, c.audit = lambda: False, lambda: None, lambda *a, **k: None
        return c

    def test_the_page_returns_before_the_app_and_the_tick_retries_it(self):
        from unittest import mock
        from kiwiserver import control, ui
        n, (kiwi, said, _) = self.net, self.command()
        n.accounts = answer(person(ANNA, "anna", off=True))
        kiwi("access", "--later")
        n.accounts = answer(person(ANNA, "anna"))
        c, started, release = self.control(), threading.Event(), threading.Event()
        page = threading.current_thread()
        n.off.add("mango")

        def run(cmd, **kw):
            self.assertEqual(cmd[-1], "--later")
            if cmd[3] == "access":
                self.assertIsNot(threading.current_thread(), page)
                started.set()
                release.wait(15)
            out, err = kiwi(*cmd[3:])
            return subprocess.CompletedProcess(cmd, 0, out if cmd[3] == "access" else '{"active":true}', err)

        with mock.patch.object(control, "subprocess", mock.Mock(run=run)):
            try:
                self.assertEqual(c.accounts("enable", "anna"), {"active": True})
                self.assertTrue(started.wait(15))
                self.assertEqual([r["title"] for r in ui.access_rows(c.people_access())], ["Forgejo: mango"])
            finally:
                release.set()
                control.threading.finish()
            self.assertEqual(c.people_access()["waiting"][0]["why"], "mango did not answer")
            n.off.clear()
            c.now += people.AGAIN_WAITING
            c.people_tick()
            control.threading.finish()
        self.assertEqual((said, c.people_access()["waiting"], n.users("mango", "git")[ANNA]), (["enable anna"], [], "on"))

    def test_enable_as_the_background_worker_finishes_gets_another_turn(self):
        from unittest import mock
        from kiwiserver import control
        c = self.control()
        lock = c.people_work
        c.people_work = mock.Mock(wraps=lock)
        calls = []

        def finish():
            if len(calls) == 1:
                self.assertIsNone(c.people_access(True))   # Enable's worker finds the old one still busy.
            lock.release()

        c.people_work.release.side_effect = finish
        with mock.patch.object(control.subprocess, "run", lambda cmd, **kw: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0)):
            c.people_access(True)
        self.assertEqual([cmd[-2:] for cmd in calls], [["access", "--later"]] * 2)

    def test_whom_the_app_itself_had_disabled_stays_so(self):
        n = self.net
        n.accounts = answer(person(BEN, "ben", off=True), person(ANNA, "anna"))
        n.settle()                                          # (from here on it is known what Kiwi ended)
        n.put("mango", "git", {ANNA: "off", BEN: "off"})
        n.accounts = answer(person(BEN, "ben", off=True), person(ANNA, "anna", off=True))
        n.settle()
        n.accounts = answer(person(BEN, "ben"), person(ANNA, "anna"))
        people.ask(n.kept, on=["anna", "ben"])
        n.settle()
        self.assertEqual(self.everywhere(ANNA), ["off", "on", "on"])
        self.assertEqual(self.everywhere(BEN), ["on"] * 3)

    def test_an_app_that_moved_does_not_open_again_whom_its_admin_disabled_since(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben"))
        n.settle()
        os.unlink(os.path.join(n.dir("mango"), "git.ended"))        # moved here with its data: what Kiwi ended is not known
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben"))
        people.ask(n.kept, on=["anna"])
        n.settle()
        self.assertEqual(self.everywhere(ANNA), ["on"] * 3)
        n.put("mango", "git", {ANNA: "off", BEN: "on"})
        n.settle(now=NOW + people.AGAIN + 60)                       # "enabled" is said again for days
        self.assertEqual(self.everywhere(ANNA), ["off", "on", "on"])

    def test_only_who_was_an_admin_is_no_admin_any_more(self):
        n = self.net
        for app in ("cloud", "vault"):
            n.put("fig", app, {ANNA: "admin", BEN: "admin"})
        n.accounts = answer(person(ANNA, "anna", admin=True), person(BEN, "ben"))
        n.settle()
        self.assertEqual(n.users("fig", "cloud"), {ANNA: "admin", BEN: "admin"})       # ben: the app's own admin
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben"))
        n.settle()                                          # nobody is an admin at all: not known
        self.assertEqual(n.users("fig", "cloud"), {ANNA: "admin", BEN: "admin"})
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben"), person(DORA, "dora", admin=True))
        n.settle()
        self.assertEqual(n.users("fig", "cloud"), {ANNA: "on", BEN: "admin"})
        self.assertIn("anna", n.kept["ended"])
        n.put("fig", "cloud", {DORA: "admin"})              # the last one, taken out here: a person's word
        n.accounts = answer(person(ANNA, "anna"), person(DORA, "dora"))
        people.ask(n.kept, noadmin=["dora"])
        n.settle()
        self.assertEqual(n.users("fig", "cloud"), {DORA: "on"})

    def test_who_left_the_game_pages_group_loses_the_login_there_only(self):
        """Backlog 335 a: the page asks for the group at the sign-in alone, and that lasts twelve hours."""
        n = self.net
        n.hosts.append(host("control", plain=("control",)))
        page = n.hosts[-1].module_settings["control"] = {"play_page": True, "play_group": "players"}
        n.accounts = answer(person(ANNA, "anna", groups=["players", "operators"]), person(BEN, "ben", groups=["players"]), person(CARLA, "carla", groups=["games"]))
        n.settle()
        self.assertEqual((n.kept["players"], n.kept["play_ended"]), ({ANNA: "anna", BEN: "ben"}, {}))
        n.accounts = answer(person(ANNA, "anne", groups=["operators"]), person(CARLA, "carla"))     # taken out in Kanidm itself, and renamed
        n.settle(now=NOW + 60)
        self.assertEqual(n.kept["play_ended"], {"anna": int(NOW + 60), "anne": int(NOW + 60)})     # (ben: only missing in the list)
        self.assertEqual(n.kept["ended"], {})                                            # the control page's login is another matter
        n.settle(now=NOW + 120)
        self.assertEqual(n.kept["play_ended"]["anna"], int(NOW + 60))                         # a login since then counts
        n.accounts = answer(person(ANNA, "anne", groups=["players"]))
        n.settle(now=NOW + 180)
        page["play_page"] = False                                                        # no game page: nothing to end
        n.accounts = answer(person(ANNA, "anne"))
        n.settle(now=NOW + 240)
        self.assertEqual((n.kept["players"], n.kept["play_ended"]["anna"]), ({}, int(NOW + 60)))

    def test_what_stays_open_is_named_with_what_to_do(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben"))
        with open(n.file("fig", "vault") + ".open", "w") as f:
            f.write("open %s byhand\n" % ANNA)
        with open(n.file("fig", "cloud") + ".open", "w") as f:
            f.write("open %s links 1\n" % ANNA)
        os.unlink(os.path.join(n.dir("mango"), "git.sh"))   # an app without such a script
        s = n.settle()
        self.assertEqual([(x["app"], x["name"], x["what"], x["n"]) for x in s["open"]],
                         [("cloud", "anna", "links", 1), ("vault", "anna", "byhand", 0), ("git", "anna", "none", 0)])
        self.assertEqual([(w["app"], w["why"]) for w in s["waiting"]], [("git", "Its script is not there. Apply mango")])
        said = " ".join(people.words(s))
        self.assertIn("1 public link still open in Nextcloud on fig", said)
        self.assertIn("master password still logs in", said)

    def test_signout_needs_the_right_id_and_the_latest_reply(self):
        n = self.net
        found = people.apps(n.hosts)
        all_apps = ["fig/cloud", "fig/vault", "mango/git"]
        def left():
            return people.pending_ends(n.kept, found, "anna", ANNA)
        n.accounts = answer(person(BEN, "anna", off=True))
        n.settle()
        self.assertEqual(left(), all_apps)
        n.accounts = answer(person(ANNA, "anna", off=True))
        people.look(n.kept, n.accounts)
        self.assertEqual(left(), all_apps)
        with open(n.file("fig", "vault") + ".open", "w") as f:
            f.write("open %s byhand\n" % ANNA)
        os.rename(os.path.join(n.dir("mango"), "git.sh"), os.path.join(n.dir("mango"), "git.away"))
        n.settle()
        self.assertEqual(left(), ["fig/vault", "mango/git"])
        os.unlink(n.file("fig", "vault") + ".open")
        n.settle(now=NOW + people.AGAIN_WAITING)
        self.assertEqual(left(), ["mango/git"])
        people.ask(n.kept, off=["anna"])
        self.assertEqual(left(), all_apps)
        # renamed since: the id decides, and a word for somebody who has the old name now is none for this account
        os.rename(os.path.join(n.dir("mango"), "git.away"), os.path.join(n.dir("mango"), "git.sh"))
        n.kept["asked"] = {}
        n.accounts = answer(person(ANNA, "anne", off=True))
        n.settle(now=NOW + 2 * people.AGAIN_WAITING)
        people.ask(n.kept, on=["anna"])
        self.assertEqual((left(), people.enabled_again(n.kept, "anna", ANNA)), ([], False))
        people.ask(n.kept, on=["anne"])
        self.assertEqual((left(), people.enabled_again(n.kept, "anna", ANNA)), (all_apps, True))

    def test_an_app_without_its_script_has_not_been_told(self):
        """Who left `admins` is named to the apps until each has said it: one whose script was not there counted as told, and its
        admin stayed one."""
        n = self.net
        for app in ("cloud", "vault"):
            n.put("fig", app, {ANNA: "admin"})
        n.accounts = answer(person(ANNA, "anna", admin=True), person(DORA, "dora", admin=True))
        n.settle()
        script = os.path.join(n.dir("fig"), "vault.sh")
        os.rename(script, script + ".away")
        n.accounts = answer(person(ANNA, "anna"), person(DORA, "dora", admin=True))
        first = n.settle()["waiting"]
        self.assertEqual((n.users("fig", "cloud"), n.users("fig", "vault")), ({ANNA: "on"}, {ANNA: "admin"}))
        self.assertEqual(([w["app"] for w in first], list(n.kept["lost"])), (["vault"], [ANNA]))
        self.assertEqual(n.settle(now=NOW + 60)["waiting"][0]["since"], first[0]["since"])       # since the first time
        os.rename(script + ".away", script)
        self.assertEqual(n.settle(now=NOW + 120)["waiting"], [])
        self.assertEqual((n.users("fig", "vault"), n.kept["lost"]), ({ANNA: "on"}, {}))
        # A missing script cannot confirm an Enable.
        os.unlink(script)
        n.accounts = answer(person(ANNA, "anna", off=True), person(DORA, "dora", admin=True))
        n.settle(now=NOW + 180)
        n.accounts = answer(person(ANNA, "anna"), person(DORA, "dora", admin=True))
        people.ask(n.kept, on=["anna"])
        n.settle(now=NOW + 240)
        self.assertIn(ANNA, n.kept["back"])
        n.settle(now=NOW + (people.BACK + 1) * 86400)
        self.assertIn(ANNA, n.kept["back"])
        n.hook("fig", "vault")
        n.settle(now=NOW + (people.BACK + 2) * 86400)
        self.assertEqual(n.kept["back"], {})

    def test_who_left_the_admins_and_is_disabled_later_is_logged_out_again(self):
        """While an app still waits for the first one, the second did not count as new: a login made in between went on."""
        n = self.net
        n.accounts = answer(person(ANNA, "anna", admin=True), person(BEN, "ben"), person(DORA, "dora", admin=True))
        n.settle()
        n.off.add("fig")
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben"), person(DORA, "dora", admin=True))
        n.settle(now=NOW + 60)
        self.assertEqual((n.kept["ended"], list(n.kept["lost"])), ({"anna": int(NOW + 60)}, [ANNA]))
        n.settle(now=NOW + 120)
        self.assertEqual(n.kept["ended"], {"anna": int(NOW + 60)})                       # nothing new: a login since then goes on
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben"), person(DORA, "dora", admin=True))
        n.settle(now=NOW + 180)
        self.assertEqual(n.kept["ended"], {"anna": int(NOW + 180)})
        n.settle(now=NOW + 240)
        self.assertEqual(n.kept["ended"], {"anna": int(NOW + 180)})

    def test_an_app_is_told_of_everybody_at_once(self):
        """An app that two accounts sign in to as one user ends it once both are named: in two calls neither counts."""
        n, many = self.net, ["%08x-1111-4111-8111-111111111111" % i for i in range(1200)]
        n.accounts = answer(person(BEN, "ben"), *[person(p, "p%d" % i, off=True) for i, p in enumerate(many)])
        n.put("mango", "git", {many[0]: "on", many[-1]: "on"})
        n.hosts = n.hosts[:1]
        n.settle()
        self.assertEqual([len(x.split()) for x in n.log("mango", "git")], [1201])
        self.assertEqual(n.users("mango", "git"), {many[0]: "off", many[-1]: "off"})

    def test_a_cut_after_the_note_is_made_up_for(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben"))
        real, people.ask_apps = people.ask_apps, lambda *a: (_ for _ in ()).throw(RuntimeError("cut"))
        try:
            with self.assertRaises(RuntimeError):
                n.settle()
        finally:
            people.ask_apps = real
        self.assertIn(ANNA, n.kept["gone"])
        n.accounts = KiwiError("away")
        n.settle()
        self.assertEqual(self.everywhere(ANNA), ["off"] * 3)

    def test_an_erased_person_is_named_no_more(self):
        n = self.net
        n.accounts = answer(person(BEN, "ben"), earlier=[("anna", ANNA)])
        n.settle()
        n.settle(erased="anna")                             # still noted there: data of that name is kept somewhere
        self.assertIn(ANNA, n.kept["gone"])
        self.assertEqual(self.everywhere(ANNA), ["off"] * 3)        # (and every app ended their logins, before the note goes)
        n.accounts = answer(person(BEN, "ben"))
        n.settle(erased="anna")
        self.assertNotIn(ANNA, json.dumps({k: v for k, v in n.kept.items() if k != "ended"}))

    def command(self, public=False, pid=None):
        """`kiwi-server accounts` of a network with Forgejo: (run it, what the accounts' script was told, the public accounts' answer)."""
        import contextlib
        import io
        from unittest import mock
        import yaml
        from kiwiserver import cli, remote
        n = self.net
        os.makedirs(os.path.join(n.tmp, "secrets", "accounts"))     # as `accounts connect` leaves it: not in the network file
        for kind in ("",) + (("-public",) if public else ()):
            with open(os.path.join(n.tmp, "secrets", "accounts", "mango-git%s.json" % kind), "w") as f:
                json.dump({"client": "git-mango", "issuer": "https://id.mango.home/x", "secret": "made-up"}, f)
        path = os.path.join(n.tmp, "fleet.yaml")
        with open(path, "w") as f:
            node = {"modules": ["reverse-proxy", "accounts", "git"], "vpn": False}
            if public:
                node["modules"].append("accounts-public")
                node.update({"reverse-proxy": {"public": True}, "accounts-public": {"accounts_hostname": "id.example.org"}})
            yaml.safe_dump({"defaults": {"admin": {"user": "core", "ssh_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ made@up"]}, "domain": "home"},
                            "hosts": {"mango": {"role": "node", "network": {"dhcp": False, "address": "192.168.1.30/24", "gateway": "192.168.1.1"},
                                                "node": node}}}, f)
        said, outside = [], ["", "done\n"]

        def run(tgt, script, data=None, timeout=None, **_kw):
            if data is None and script.endswith('" people'):
                return (outside[0] if "/accounts-public.sh" in script else n.accounts).encode()
            if data is None and script.endswith('" list'):
                return outside[1].encode()
            if data is None:
                said.append(("public " if "/accounts-public.sh" in script else "") + script.rsplit('"$S" ', 1)[-1])
                if pid:
                    return json.dumps(dict(id=pid, name="anna")).encode()
                return b"done\n"
            return n.run(tgt, script, data, timeout)

        def kiwi(*args):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(remote, "run", run), mock.patch.object(remote, "reach", lambda h, o=None: h.name), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(cli.main(["accounts", path] + list(args)), 0, err.getvalue())
            return out.getvalue(), err.getvalue()
        return kiwi, said, outside

    def test_enable_and_disable_follow_the_id_from_the_command(self):
        n, (kiwi, _, _) = self.net, self.command(pid=ANNA)
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben", off=True))
        kiwi("access", "--later")
        kiwi("enable", "anna", "--later")
        n.accounts = answer(person(ANNA, "anna-k"), person(BEN, "anna"))
        kiwi("access", "--later")
        self.assertEqual(n.users("mango", "git"), {ANNA: "on", BEN: "off"})
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben", off=True))
        kiwi("disable", "anna", "--later")
        n.accounts = ""
        kiwi("access", "--later")
        self.assertEqual(n.users("mango", "git"), {ANNA: "off", BEN: "off"})

    def test_the_command_says_when_no_admin_is_left(self):
        """A word on the terminal, never refused: the page asks before it, and a directory may not."""
        self.net.accounts = answer(person(ANNA, "anna"), person(BEN, "ben"))
        kiwi, _said, outside = self.command()
        words = "no account is an admin of the network now"
        for left, says in ((person(BEN, "ben", admin=True), False), (person(BEN, "ben", admin=True, off=True), True)):
            outside[1] = json.dumps([person(ANNA, "anna"), left])
            self.assertEqual(words in kiwi("member", "admins", "anna", "off")[1], says)
        self.assertNotIn(words, kiwi("member", "admins", "anna", "off", "--later")[1])

    def test_the_command_disables_and_every_app_hears_it(self):
        """`accounts NETWORK disable|enable|member admins NAME off`, through the command itself."""
        from unittest import mock
        from kiwiserver import cli, fleetstate
        n, (kiwi, said, _outside) = self.net, self.command()
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben", admin=True))
        kiwi("disable", "anna", "--later")                          # the control page answers first, and asks the apps by itself
        self.assertEqual((n.users("mango", "git")[ANNA], said), ("on", ["disable anna"]))
        self.assertIn("anna", fleetstate.read(n.tmp)["people"]["ended"])
        self.assertNotIn("no account is an admin", kiwi("disable", "anna")[1])
        self.assertEqual(n.users("mango", "git"), {ANNA: "off", BEN: "on"})
        n.off.add("mango")
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben", admin=True))
        self.assertIn("mango did not answer", kiwi("enable", "anna")[1])
        n.off.clear()
        self.assertEqual(json.loads(kiwi("access")[0])["waiting"], [])
        self.assertEqual(n.users("mango", "git"), {ANNA: "on", BEN: "on"})
        n.put("mango", "git", {BEN: "admin"})
        n.accounts = answer(person(BEN, "ben"))
        kiwi("member", "admins", "ben", "off")
        self.assertEqual(n.users("mango", "git"), {BEN: "on"})
        n.put("mango", "git", {BEN: "admin"})                       # another role than admin ends it in the apps as well
        was = [True]
        with mock.patch.object(cli, "accounts_role", lambda h, ssh, rest: {"name": rest[0], "role": rest[1], "groups": ["operators"], "was_admin": was[0]}):
            fleetstate.change(n.tmp, lambda s: s["people"].pop("ended"))
            half = {"name": "ben", "role": "operator", "groups": ["operators"], "was_admin": True, "error": "ben is in operators, viewers now"}
            with mock.patch.object(cli, "accounts_role", lambda h, ssh, rest: half), self.assertRaisesRegex(AssertionError, "viewers now"):
                kiwi("role", "ben", "operator", "--later")          # one group did not take it: said, and the apps hear of the rest
            self.assertEqual(sorted(fleetstate.read(n.tmp)["people"]["asked"]["noadmin"]), ["ben"])
            fleetstate.change(n.tmp, lambda s: s["people"].pop("asked"))
            kiwi("role", "ben", "operator", "--later")              # from the control page: the login there goes on as an operator's
            self.assertNotIn("ben", fleetstate.read(n.tmp)["people"].get("ended") or {})
            kiwi("access")                                          # (and the look that follows leaves it alone)
            self.assertNotIn("ben", fleetstate.read(n.tmp)["people"].get("ended") or {})
            self.assertEqual(n.users("mango", "git"), {BEN: "on"})
            kiwi("role", "ben", "none", "--later")
            self.assertIn("ben", fleetstate.read(n.tmp)["people"]["ended"])
            fleetstate.change(n.tmp, lambda s: s["people"].pop("ended"))
            self.assertEqual(json.loads(kiwi("role", "ben", "operator")[0])["role"], "operator")
            self.assertIn("ben", fleetstate.read(n.tmp)["people"]["ended"])     # from elsewhere: the page has not read the new role yet
        self.assertEqual(n.users("mango", "git"), {BEN: "on"})
        was[0] = False                                              # a viewer who is the app's own admin: that stays
        fleetstate.change(n.tmp, lambda s: s["people"].update(lost={}, admins=[]))
        n.put("mango", "git", {BEN: "admin"})
        with mock.patch.object(cli, "accounts_role", lambda h, ssh, rest: {"name": rest[0], "role": rest[1], "groups": ["operators"], "was_admin": was[0]}):
            kiwi("role", "ben", "operator")
        self.assertEqual(n.users("mango", "git"), {BEN: "admin"})
        n.accounts = ""
        self.assertIn("nobody's access is changed", kiwi("access")[1])

    def test_the_command_ends_the_game_pages_logins_at_once(self):
        """`member GROUP NAME off`, `group GROUP remove NAMES` and `group GROUP delete`: before any look at the accounts."""
        import yaml
        from kiwiserver import fleetstate
        n, (kiwi, _said, _outside) = self.net, self.command()
        path = os.path.join(n.tmp, "fleet.yaml")
        with open(path) as f:
            net = yaml.safe_load(f)
        node = net["hosts"]["mango"]["node"]
        node["modules"].append("control")
        node["control"] = {"play_page": True}

        def ended():
            got = fleetstate.read(n.tmp).get("people") or {}
            self.assertFalse(got.get("ended"))
            fleetstate.change(n.tmp, lambda s: s.setdefault("people", {}).pop("play_ended", None))
            return sorted(got.get("play_ended") or {})
        kiwi("member", "games", "anna", "off", "--later")           # no game page yet
        self.assertEqual(ended(), [])
        with open(path, "w") as f:
            yaml.safe_dump(net, f)
        for words, who in ((("member", "games", "anna", "on"), []), (("member", "games", "anna", "off"), ["anna"]), (("member", "jabber", "anna", "off"), []),
                           (("group", "games", "add", "anna"), []), (("group", "games", "remove", "anna", "ben"), ["anna", "ben"]), (("group", "games", "delete"), ["*"])):
            kiwi(*words, "--later")
            self.assertEqual(ended(), who, words)

    def test_the_sign_up_page_is_asked_in_the_machines_container_engine(self):
        """On docker it was asked with podman: no invite code, no request and no SCIM there (the lab, 25 Dec 2026)."""
        from unittest import mock
        import yaml
        from kiwiserver import cli, remote
        n, _kiwi = self.net, self.command()
        path = os.path.join(n.tmp, "fleet.yaml")
        for engine in ("podman", "docker"):
            with open(path) as f:
                net = yaml.safe_load(f)
            net["hosts"]["mango"]["node"]["runtime"] = engine
            if engine == "docker":
                net["hosts"]["mango"]["target"] = "debian"
            net["hosts"]["mango"]["node"]["modules"] = ["reverse-proxy", "accounts", "git", "xmpp"]
            net["hosts"]["mango"]["node"]["xmpp"] = {"invites": True}
            with open(path, "w") as f:
                yaml.safe_dump(net, f)
            asked = []
            with mock.patch.object(remote, "run", lambda tgt, script, *a, **k: asked.append(script) or b"[]"), \
                    mock.patch.object(remote, "reach", lambda h, o=None: h.name), mock.patch("builtins.print"):
                self.assertEqual([cli.main(["accounts", path, "invites"] + more) for more in ([], ["--jabber"])], [0, 0])
            self.assertEqual([x.split(" kiwi-server ")[0] for x in asked], ["sudo %s exec kn-signup" % engine, "sudo %s exec kn-xmpp-join" % engine])

    def test_without_a_control_node_status_and_apply_ask_a_waiting_app_again(self):
        """Backlog 335 c: until then only `accounts NETWORK access` did."""
        import argparse
        import contextlib
        import io
        from unittest import mock
        from kiwiserver import cli, fleetstate, remote
        n, (kiwi, _said, _outside) = self.net, self.command()
        n.accounts, git = answer(person(ANNA, "anna", off=True), person(BEN, "ben")), n.file("mango", "git")
        open(git + ".down", "w").close()
        self.assertIn("git does not run", kiwi("disable", "anna")[1])
        args = argparse.Namespace(fleet=os.path.join(n.tmp, "fleet.yaml"), ssh=None)
        fleet, roles, ms = cli.load(args)

        def again(*up, at=0.0, args=args):
            with mock.patch.object(remote, "run", lambda tgt, script, data=None, timeout=None, **_kw: n.run(tgt, script, data, timeout)), \
                    mock.patch.object(remote, "reach", lambda h, o=None: h.name), mock.patch.object(cli.time, "time", lambda: START + at), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                cli.accounts_again(args, fleet, roles, ms, set(up))
            return n.users("mango", "git")[ANNA], err.getvalue()
        START = time.time()
        self.assertIn("git does not run", again("mango")[1])
        os.unlink(git + ".down")
        n.log("mango", "git")
        self.assertEqual(again("mango", at=people.AGAIN_WAITING - 5)[0], "on")           # five minutes between two tries
        self.assertEqual(again("fig", at=people.AGAIN_WAITING + 5)[0], "on")             # its machine did not answer
        with mock.patch.object(cli, "control_hosts", lambda fleet: {"control"}):          # a control node asks by itself
            self.assertEqual(again("mango", at=people.AGAIN_WAITING + 5)[0], "on")
        with mock.patch.dict(os.environ, KIWI_CONTROL_HOST="mango"):
            self.assertEqual(again("mango", at=people.AGAIN_WAITING + 5)[0], "on")
        self.assertEqual(again("mango", at=people.AGAIN_WAITING + 5), ("off", ""))
        self.assertEqual(people.status(fleetstate.read(n.tmp)["people"])["waiting"], [])
        n.log("mango", "git")
        again("mango", at=3 * people.AGAIN_WAITING)                                       # nothing waits: nobody is asked
        self.assertEqual(n.log("mango", "git"), [])
        # a restored older copy of the app: asked after a day, and an app that was never asked
        n.put("mango", "git", {ANNA: "on", BEN: "on"})
        self.assertEqual(again("mango", at=people.AGAIN - 60)[0], "on")
        self.assertEqual(again("mango", at=people.AGAIN + 2 * people.AGAIN_WAITING)[0], "off")
        n.put("mango", "git", {ANNA: "on", BEN: "on"})
        fleetstate.change(n.tmp, lambda s: s["people"]["apps"].pop("mango/git"))
        self.assertEqual(again("mango", at=people.AGAIN + 2 * people.AGAIN_WAITING + 60)[0], "on")      # five minutes here too
        self.assertEqual(again("mango", at=people.AGAIN + 4 * people.AGAIN_WAITING)[0], "off")
        # cut off after it was noted who is ended, before the app was asked
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben", off=True))
        fleetstate.change(n.tmp, lambda s: people.look(s["people"], n.accounts))
        again("mango", at=people.AGAIN + 6 * people.AGAIN_WAITING)
        self.assertEqual(n.users("mango", "git"), {ANNA: "off", BEN: "off"})
        START += people.AGAIN + 6 * people.AGAIN_WAITING
        # an Enable that was cut off before the accounts were read
        n.accounts = answer(person(ANNA, "anna"), person(BEN, "ben", off=True))
        fleetstate.change(n.tmp, lambda s: people.ask(s["people"], on=["anna"]))
        self.assertEqual(again("mango", at=2 * people.AGAIN_WAITING)[0], "on")
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben", off=True))
        START += 2 * people.AGAIN_WAITING
        fleetstate.change(n.tmp, lambda s: s["people"].update(unread={"why": "no answer", "since": 1}))
        again("mango", at=5 * people.AGAIN_WAITING)                                       # the accounts app itself did not answer
        self.assertFalse(fleetstate.read(n.tmp)["people"].get("unread"))
        asked = []
        with mock.patch.object(cli, "accounts_again", lambda *a, **_kw: asked.append(a[-1])), mock.patch.object(remote, "run", lambda *a, **k: b""), \
                mock.patch.object(remote, "reach", lambda h, o=None: h.name), mock.patch.object(remote, "answering", lambda h: h.name), \
                mock.patch.object(remote, "run_apart", lambda tgt, *a, **k: (0, tgt)), mock.patch.object(cli.addressmod, "settle", lambda h, tgt, *a, **k: tgt), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            for words in (["status"], ["status", "--porcelain"], ["status", "--porcelain", "--as-they-answer"], ["apply", "mango"]):
                cli.main(words[:1] + [args.fleet] + words[1:])
        self.assertEqual(asked, [{"mango"}] * 4)

    def test_the_command_with_public_means_the_public_accounts(self):
        """The same name there is somebody else, and logs in to no page of ours."""
        from kiwiserver import fleetstate
        n, (kiwi, said, outside) = self.net, self.command(public=True)
        n.accounts = answer(person(BEN, "ben", admin=True))
        n.put("mango", "git", {BEN: "on", CARLA: "on"})
        kiwi("access")
        outside[0] = answer(person(CARLA, "ben", off=True), person(DORA, "dora"))
        kiwi("disable", "ben", "--public")
        self.assertEqual((n.users("mango", "git"), said), ({BEN: "on", CARLA: "off"}, ["public disable ben"]))
        self.assertFalse(fleetstate.read(n.tmp)["people"].get("ended"))
        outside[0] = answer(person(CARLA, "ben"), person(DORA, "dora"))
        kiwi("enable", "ben", "--public")
        self.assertEqual(n.users("mango", "git"), {BEN: "on", CARLA: "on"})
        outside[0] = ""
        self.assertIn("nobody's access is changed", kiwi("access", "--public")[1])
        self.assertEqual(n.users("mango", "git"), {BEN: "on", CARLA: "on"})

    def test_a_public_account_ends_where_public_accounts_sign_in(self):
        """People from outside (accounts-public) have a list of their own: neither list ends anybody of the other, and no
        login at the control page ends with one of the same name."""
        n = self.net
        for h in n.hosts:
            for app in ("git", "cloud"):
                if app in h.module_settings:
                    h.module_settings[app]["public_accounts_client"] = "y"
        for name, app in (("mango", "git"), ("fig", "cloud"), ("fig", "vault")):
            n.put(name, app, {ANNA: "on", CARLA: "on"})
        kept, own, n.kept = {}, answer(person(ANNA, "anna")), {}

        def change(f):
            new = {"people": kept.get("people") or {}, "people_public": kept.get("people_public") or {}}
            f(new)
            kept.update(json.loads(json.dumps(new)))

        def look(public):
            return people.settle(change, lambda: copy.deepcopy(kept), n.hosts, n.hosts[0], run=n.run, reach=lambda h, _s: h.name, now=NOW,
                                 public=public)
        n.accounts = own
        look(False)
        n.accounts = answer(person(CARLA, "anna", off=True), person(DORA, "dora"))      # the same name, somebody else
        look(True)
        self.assertEqual([n.users(*x) for x in (("mango", "git"), ("fig", "cloud"), ("fig", "vault"))],
                         [{ANNA: "on", CARLA: "off"}, {ANNA: "on", CARLA: "off"}, {ANNA: "on", CARLA: "on"}])
        self.assertNotIn("anna", (kept["people"].get("ended") or {}))
        n.accounts = answer()
        self.assertTrue(look(True)["unknown"])
        n.accounts = answer(person(CARLA, "anna"), person(DORA, "dora"))                 # a restored older copy
        look(True)
        self.assertEqual(people.everybody(kept)["again"][0]["public"], True)
        n.accounts = own
        look(False)
        self.assertEqual(n.users("fig", "cloud"), {ANNA: "on", CARLA: "off"})

    def two(self):
        """A computer that has a control node, and the node: (its folder, the node's, trade their notes, one look)."""
        from kiwiserver import fleetstate
        pc, node = os.path.join(self.net.tmp, "pc"), os.path.join(self.net.tmp, "node")
        for d in (pc, node):
            os.makedirs(os.path.join(d, "control"))
            os.makedirs(os.path.join(d, "output"))
        with open(os.path.join(pc, fleetstate.REMOTE), "w") as f:
            f.write("https://control.home\n")

        def trade():
            steps = fleetstate.outbox(pc)
            fleetstate.take(pc, fleetstate.receive(node, steps), len(steps))

        def look(where, now=NOW, **ask):
            if ask:
                fleetstate.change(where, lambda s: people.ask(s.setdefault("people", {}), **ask))
            return people.settle(lambda f: fleetstate.change(where, f), lambda: fleetstate.read(where), self.net.hosts, self.net.hosts[0],
                                 run=self.net.run, reach=lambda h, _s: h.name, now=now)
        trade()
        return pc, node, trade, look

    def test_disabled_then_deleted_from_a_computer_reads_the_same_on_the_control_node(self):
        from kiwiserver import fleetstate
        pc, node, trade, look = self.two()
        self.net.accounts = answer(person(ANNA, "zora", off=True), person(BEN, "ben"))
        look(pc)
        trade()
        self.net.accounts = answer(person(BEN, "ben"), earlier=[("zora", ANNA)])
        look(pc)
        trade()
        self.assertEqual(fleetstate.read(node)["people"]["gone"], fleetstate.read(pc)["people"]["gone"])
        self.assertEqual(fleetstate.read(node)["people"]["gone"][ANNA]["name"], "zora")

    def test_enabled_on_a_computer_while_the_control_node_is_away(self):
        """The node did not hear of it and its daily look ends the person again: the apps open as soon as it hears."""
        pc, node, trade, look = self.two()
        self.net.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben"))
        look(node)
        trade()
        self.net.accounts = answer(person(ANNA, "anna"), person(BEN, "ben"))
        look(pc, on=["anna"])
        self.assertEqual(self.everywhere(ANNA), ["on"] * 3)
        look(node, now=NOW + people.AGAIN + 5)
        self.assertEqual(self.everywhere(ANNA), ["off"] * 3)
        trade()
        said = look(node, now=NOW + people.AGAIN + 10)
        self.assertEqual((self.everywhere(ANNA), said["again"], said["waiting"]), (["on"] * 3, [], []))
        look(node, now=NOW + 10 * 86400)                    # and that note does not stay for ever
        self.assertEqual((fleet_people(node)["back"], self.everywhere(ANNA)), ({}, ["on"] * 3))

    def test_a_renamed_person_is_enabled_by_the_name_of_now(self):
        n = self.net
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben"))
        n.settle()
        n.accounts = answer(person(ANNA, "anna-k"), person(CARLA, "anna", off=True), person(BEN, "ben"))
        self.assertEqual([a["name"] for a in n.settle()["again"]], ["anna-k"])

    def test_an_app_that_is_no_more_waits_no_longer(self):
        n = self.net
        n.off.add("fig")
        n.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben"))
        self.assertEqual(len(n.settle()["waiting"]), 2)
        del n.hosts[1]
        n.settle(now=NOW + 300)
        self.assertEqual(people.status(n.kept)["waiting"], [])
        n.hosts[:] = [host("fig", "cloud")]                 # nor when the accounts app is gone with it
        self.assertEqual(people.everybody({"people": {"apps": {"fig/cloud": {"state": "waiting"}}}}, own=False)["waiting"], [])

    def test_retry_signouts_before_the_first_receipt(self):
        from unittest import mock
        c, runs = self.control(), []
        c.people_soon = lambda: runs.append(c.now)
        c.people_access = lambda: {}
        step = {"key": "account", "disabled": NOW, "waits": None}
        c.offboarding = mock.Mock()
        c.offboarding.return_value.under_way.return_value = [{"steps": [step]}]
        c._people_looked = NOW
        for state in ("begun", "failed"):
            step["state"] = state
            c.now += people.AGAIN_WAITING - 1
            c.people_tick()
            c.now += 1
            c.people_tick()
        step.update(disabled=None, waits=[])
        c.now += people.AGAIN_WAITING
        c.people_tick()
        self.assertEqual(runs, [NOW + 300, NOW + 600])

    def test_the_control_node_looks_again_soon_when_it_could_not_look(self):
        from unittest import mock
        from kiwiserver import control
        c, runs = control.Control.__new__(control.Control), []
        c.now, c.clock, c._people_looked = 0, lambda: c.now, 0
        c.people_soon, c.locked, c._persons_gone = lambda: runs.append(c.now), lambda: False, lambda: None
        c.has_accounts = c.has_public_accounts = lambda: True
        self.net.accounts = KiwiError("the admin could not log in")
        self.net.settle()
        with mock.patch.object(control.Control, "people_access", lambda _c: people.status(self.net.kept)):
            for c.now in range(60, 700, 60):
                c.people_tick()
        self.assertEqual(runs, [300, 600])

    def test_display_name_in_accounts(self):
        from kiwiserver import ui
        new = ui.account_new_place()["parts"][0]
        self.assertIn("account name", new["desc"])
        fields = new["fields"]
        self.assertEqual([(f["label"], bool(f.get("required"))) for f in fields], [("Name", True), ("Display name", False)])
        p = ui.account_people([dict(person(ANNA, "anna", admin=True), displayname=["Anna A"])])[0]
        parts = ui.accounts({"available": True, "people": [p]})["parts"]
        menu = next(g["rows"][0]["menu"] for g in parts if g.get("title") == "Accounts")
        self.assertIn(("Display name…", "account-display:anna"), [(m["label"], m["do"]) for m in menu])
        edit = ui.account_display_place("anna", "Anna A")["parts"][0]
        self.assertEqual((edit["do"], edit["fields"][0]["value"]), ("account-update:anna", "Anna A"))

    def test_the_page_says_what_waits_what_is_open_and_offers_enable(self):
        from kiwiserver import ui
        v = {"available": True, "people": ui.account_people([person(ANNA, "anna", off=True), person(BEN, "ben")]), "access": {
            "waiting": [{"machine": "fig", "app": "cloud", "title": "Nextcloud", "why": "", "since": 0}],
            "open": [{"machine": "fig", "app": "vault", "title": "Vaultwarden", "name": "anna", "id": ANNA, "day": "2026-12-23", "what": "byhand", "n": 0}],
            "again": [{"name": "carla", "day": "2026-12-01"}], "ended": 1}}
        parts = {p.get("title"): p for p in ui.accounts(v)["parts"]}
        self.assertEqual([r["title"] for r in parts["App access"]["rows"]], ["Nextcloud: fig", "anna", "carla"])
        self.assertIn("Master password still works", parts["App access"]["rows"][1]["sub"])
        self.assertEqual(parts["App access"]["rows"][2]["buttons"][0]["do"], "account-enable:carla")
        anna, ben = parts["Accounts"]["rows"]
        self.assertEqual((anna["buttons"][0]["do"], anna["pills"][0][0]), ("account-enable:anna", "disabled"))
        ask = next(m for m in ben["menu"] if m["do"] == "account-disable:ben")["ask"][1]
        self.assertIn("Their public links close, and what they shared in Nextcloud stops for colleagues", ask)
        self.assertNotIn("App access", {p.get("title") for p in ui.accounts(dict(v, access={"waiting": [], "open": [], "again": []}))["parts"]})

    def test_the_page_warns_of_the_last_admin_and_names_what_is_unclear(self):
        from kiwiserver import ui

        def asked(*people_, **more):
            """{what a click does: its question} of the page with these people."""
            v = dict({"available": True, "people": ui.account_people(people_), "invites": [], "waiting": []}, **more)
            found = {}

            def walk(x):
                if isinstance(x, dict):
                    if x.get("do") and x.get("ask"):
                        found[x["do"]] = " ".join(x["ask"])
                    x = list(x.values())
                for y in x if isinstance(x, (list, tuple)) else ():
                    walk(y)
            walk(ui.accounts(v))
            return found
        anna, ben = person(ANNA, "anna", admin=True), person(BEN, "ben", admin=True)
        does = ("account-disable:anna", "account-delete:anna", "account-group:admins:off:anna")
        said = asked(anna, person(CARLA, "carla"), person(BEN, "ben", admin=True, off=True), emergency_only=True)
        for do in does:
            self.assertIn(ui.OFFBOARD_LAST, said[do])
        self.assertNotIn(ui.OFFBOARD_LAST, said["account-disable:carla"])
        self.assertNotIn(ui.OFFBOARD_LAST, " ".join(asked(anna, ben, emergency_only=True).values()))        # somebody else is left
        self.assertNotIn(ui.LAST_ADMIN, " ".join(asked(anna, ben).values()))
        said = asked(anna, person(CARLA, "carla"))              # the network password is: asked all the same, in its own words
        self.assertNotIn(ui.OFFBOARD_LAST, " ".join(said.values()))
        for do in does + ("account-role:none:anna",):
            self.assertIn(ui.LAST_ADMIN, said[do])
        rows = str(ui.access_rows({"unread": {"why": "Kanidm does not answer", "since": 1}, "open": [
            {"name": "carla", "id": CARLA, "machine": "mango", "app": "git", "title": "Forgejo", "day": "2026-12-23", "what": "shared", "n": 0}]}))
        self.assertIn("Kanidm does not answer", rows)
        self.assertIn("another account signs in as the same user", rows)

    def test_a_login_at_the_control_page_ends_with_the_command_line(self):
        """`accounts disable` on a computer or in a terminal here writes the state file: the next request sees it."""
        from kiwiserver import control as controlmod, fleetstate
        c = controlmod.Control.__new__(controlmod.Control)
        c._last_unlock = {}
        now = int(time.time())
        c.fleet_dir, c._ended, c._people_kept, c.clock = self.net.tmp, {}, (None, {}), lambda: now
        c._session_key, c._logged_out, c._logout_lock, c._logins, c._page_locked = b"k", set(), threading.Lock(), {}, set()
        def signed_in(user):
            return c._parts(c._token(user, now))
        login = signed_in("account:anna")
        ben, admin = signed_in("account:ben"), signed_in("admin")
        self.assertFalse(c._has_ended(login))
        fleetstate.change(self.net.tmp, lambda s: people.over(s.setdefault("people", {}), ["anna"], now))
        self.assertTrue(c._has_ended(login))
        self.assertFalse(c._has_ended(ben))
        self.assertFalse(c._has_ended(admin))
        self.assertFalse(c._has_ended(signed_in("account:anna")))       # logged in again after Enable
        path = fleetstate.path(self.net.tmp)
        os.rename(path, path + ".away")
        try:
            while_away = signed_in("account:anna")
            self.assertTrue(c._has_ended(login))
        finally:
            os.rename(path + ".away", path)
        self.assertFalse(c._has_ended(while_away))      # the same file coming back is no new end

        # at the game page the same, and one that ended there alone (left its group; "*": the group is gone)
        fleetstate.change(self.net.tmp, lambda s: people.over(s["people"], ["ben"], now - 30, "play_ended"))
        self.assertGreaterEqual(c.play_ended_since("anna"), now - 1)
        self.assertEqual([c.play_ended_since(x) for x in ("ben", "carla")], [now - 30, 0])
        self.assertFalse(c._has_ended(ben))
        fleetstate.change(self.net.tmp, lambda s: people.over(s["people"], ["*"], now - 5, "play_ended"))
        self.assertEqual([c.play_ended_since(x) for x in ("ben", "carla")], [now - 5] * 2)

    def test_the_game_pages_login_ends(self):
        tok = play.token(b"k", "anna", now=NOW)
        self.assertEqual(play.who(b"k", tok, now=NOW + 5, ended=lambda n: 0), "anna")
        self.assertIsNone(play.who(b"k", tok, now=NOW + 5, ended=lambda n: NOW + 1))
        self.assertEqual(play.who(b"k", play.token(b"k", "anna", now=NOW + 9), now=NOW + 10, ended=lambda n: NOW + 1), "anna")


if __name__ == "__main__":
    unittest.main()
