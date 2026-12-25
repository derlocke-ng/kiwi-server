"""Which of two machines is the control node (charge.py): never do both act by themselves, and never can neither be made to
(backlog 16, docs/design/control-twice.md)."""
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import charge  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

LIMIT = charge.LEASE + charge.MARGIN


class World:
    """Two machines, the control node and its spare, and masters; links between them that come and go. Time in seconds."""

    def __init__(self, test, masters=("gate", "fig")):
        self.tmp = tempfile.mkdtemp()
        test.addCleanup(shutil.rmtree, self.tmp, True)
        self.now, self.cut, self.on = 1000.0, set(), {"papaya": True, "quince": True}
        self.register = {m: None for m in masters}
        self.gone = set()                       # masters that are off
        self.glances = False
        self.node = {}
        for n in self.on:
            os.makedirs(os.path.join(self.dir(n), "control"))
        charge.write(self.dir("quince"), charge.SPARE, 0, "papaya")
        charge.note_holder(self.dir("papaya"), "quince", ["https://quince"], ["quince"])
        for n in self.on:
            self.start(n)

    def dir(self, n):
        return os.path.join(self.tmp, n)

    def linked(self, a, b):
        return self.on.get(a, a not in self.gone) and self.on.get(b, b not in self.gone) and frozenset((a, b)) not in self.cut

    def start(self, n):
        """A process of that machine, new: it remembers its disk only."""
        def ask(urls, at, ca_file, timeout=8):
            other = at[0]
            if not self.linked(n, other):
                return None
            return dict(charge.read(self.dir(other)), unsent=[])

        def masters(number, name):
            said = {}
            for m, knows in self.register.items():
                if self.linked(n, m):
                    said[m] = knows
                    if knows is None or (number, name) > knows:
                        self.register[m] = (number, name)
            return {"all": list(self.register), "said": said}

        def replaced(theirs):
            charge.write(self.dir(n), charge.SPARE, *charge.rank(theirs))
            self.start(n)
        self.node[n] = charge.Charge(self.dir(n), n, masters, replaced, clock=lambda: self.now, ticks=lambda: self.now, ask=ask)

    def acts(self, n):
        return self.on[n] and charge.read(self.dir(n))["role"] == charge.ACTING and not self.node[n].holds()

    def take(self, n):
        """A person at the spare `n`: as takeover.Taker does it, the machine before not reachable for it."""
        here = charge.read(self.dir(n))
        if not self.on[n] or here["role"] != charge.SPARE:
            return False
        other = "papaya" if n == "quince" else "quince"
        known = [here["number"]] + [k[0] for m, k in self.register.items() if k and self.linked(n, m)]
        if self.linked(n, other):
            known.append(charge.read(self.dir(other))["number"])
        charge.write(self.dir(n), charge.ACTING, max(known) + 1, n, before=other, free=False)
        charge.note_holder(self.dir(n), other, ["https://" + other], [other])
        self.start(n)
        return True

    def pass_(self, seconds, step=10, each=None):
        for _ in range(0, seconds, step):
            self.now += step
            for n in self.node:
                if self.on[n] and self.now % 60 == (0 if n == "papaya" else 30):
                    self.node[n].tick(None)
                elif self.on[n] and self.glances:
                    self.node[n].glance(None)
            if each:
                each()


class TestTwoMachines(unittest.TestCase):
    def test_a_line_that_comes_back_is_seen_within_seconds(self):
        """papaya ran on, cut off, while quince took over."""
        w = World(self)
        w.glances = True
        w.pass_(60)
        w.cut = {frozenset(("papaya", x)) for x in ("quince", "gate", "fig")}
        w.pass_(10)
        self.assertTrue(w.take("quince"))
        w.cut.clear()
        w.pass_(10)
        self.assertEqual(charge.read(w.dir("papaya"))["role"], charge.SPARE)
        self.assertEqual(charge.read(w.dir("quince"))["role"], charge.ACTING)

    def test_a_glance_confirms_nothing(self):
        w = World(self)
        w.node["papaya"].glance(None)
        self.assertFalse(w.acts("papaya"))

    def test_the_one_in_charge_is_at_the_other_name(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.assertEqual(charge.pages(tmp), ("", ""))
        charge.note_holder(tmp, "quince", ["https://control-spare.kiwi", "https://control.kiwi"], ["10.8.0.40"])
        known = charge.pages(tmp)
        self.assertEqual(known, ("https://control.kiwi", "https://control-spare.kiwi"))
        for host, there in (("control.kiwi", known[1]), ("control.kiwi:443", known[1]), ("CONTROL.kiwi", known[1]), ("control-spare.kiwi", known[0]),
                            ("10.8.0.30", known[0]), ("", known[0]), (None, known[0])):
            self.assertEqual(charge.refusal("quince", known, host), {"error": "not-in-charge", "charge": "quince", "url": there}, host)
        charge.note_holder(tmp, "quince", ["https://control.kiwi"], [])
        # the spare's name is not known: nothing, and not the name that leads here
        self.assertEqual(charge.other(charge.pages(tmp), "control.kiwi"), "")
        self.assertEqual(charge.refusal("quince", charge.pages(tmp), "control.kiwi"), {"error": "not-in-charge", "charge": "quince"})
        self.assertEqual(charge.refusal("quince", ("", ""), "control.kiwi"), {"error": "not-in-charge", "charge": "quince"})

    def test_nothing_is_asked_without_a_spare(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)

        def never(*_a, **_k):
            raise AssertionError("asked")
        c = charge.Charge(tmp, "papaya", never, never, ask=never)
        self.assertEqual(c.holds(), "")
        self.assertFalse(c.tick(None))
        self.assertEqual(os.listdir(tmp), [])

    def test_it_acts_while_the_spare_says_that_it_is_one(self):
        w = World(self)
        self.assertFalse(w.acts("papaya"))          # a new process asks first
        w.pass_(60)
        self.assertTrue(w.acts("papaya"))
        self.assertEqual(w.register, {"gate": None, "fig": None})        # the masters are not asked meanwhile

    def test_it_never_waits_for_its_own_word(self):
        """Found in the lab, 25 Dec 2026: the machine that took over stood in its own list of who has the data, and its spare's
        word alone did not confirm it any more."""
        w = World(self)
        w.pass_(60)
        self.assertTrue(w.take("quince"))
        w.pass_(120)
        self.assertEqual(charge.read(w.dir("papaya"))["role"], charge.SPARE)
        charge.note_holder(w.dir("quince"), "quince", ["https://quince"], ["quince"])
        w.start("quince")
        w.gone.update(w.register)               # (the masters are away)
        w.pass_(120)
        self.assertTrue(w.acts("quince"))
        self.assertFalse(w.acts("papaya"))

    def test_with_the_spare_off_the_masters_confirm_it(self):
        w = World(self)
        w.pass_(60)
        w.on["quince"] = False
        w.pass_(3600, each=lambda: self.assertTrue(w.acts("papaya")))
        # ... all of them: with one silent as well it waits, for a person says it or the next word
        w.gone.add("fig")
        w.pass_(charge.LEASE + 60)
        self.assertIn("does not answer", w.node["papaya"].holds())
        w.gone.clear()
        w.pass_(240)
        self.assertTrue(w.acts("papaya"))

    def test_the_control_node_is_off_and_comes_back(self):
        w = World(self)
        w.pass_(60)
        w.on["papaya"] = False
        self.assertTrue(w.take("quince"))
        self.assertFalse(w.acts("quince"))
        w.pass_(LIMIT + 120)
        self.assertTrue(w.acts("quince"))
        self.assertEqual(w.register["gate"], (1, "quince"))
        w.on["papaya"] = True
        w.start("papaya")
        w.pass_(120, each=lambda: self.assertFalse(w.acts("papaya")))
        self.assertEqual(charge.read(w.dir("papaya"))["role"], charge.SPARE)
        self.assertTrue(w.acts("quince"))

    def test_the_two_do_not_reach_each_other_and_both_run(self):
        w = World(self)
        w.pass_(60)
        w.cut.add(frozenset(("papaya", "quince")))
        w.pass_(300)
        self.assertTrue(w.acts("papaya"))           # confirmed by the masters
        w.take("quince")

        def one():
            self.assertFalse(w.acts("papaya") and w.acts("quince"))
        w.pass_(1200, each=one)
        self.assertTrue(w.acts("quince"))
        self.assertEqual(w.node["papaya"].over, (1, "quince"))
        self.assertIn("quince is the control node now", w.node["papaya"].holds())
        w.cut.clear()
        w.pass_(60, each=one)
        self.assertEqual(charge.read(w.dir("papaya"))["role"], charge.SPARE)

    def test_no_master_hears_of_it(self):
        """The spare is cut off from everything: it does not act by itself, the control node goes on."""
        w = World(self)
        w.pass_(60)
        w.cut |= {frozenset(("quince", x)) for x in ("papaya", "gate", "fig")}
        w.take("quince")
        w.pass_(3600, each=lambda: self.assertFalse(w.acts("quince")))
        self.assertIn("no master knows", w.node["quince"].holds())
        self.assertTrue(w.acts("papaya"))

    def test_a_person_makes_the_one_before_act_again(self):
        w = World(self)
        w.pass_(60)
        w.on["papaya"] = False
        w.take("quince")
        w.pass_(60)
        w.on["quince"] = False                      # and never comes back
        w.on["papaya"] = True
        w.start("papaya")
        w.pass_(600)
        self.assertFalse(w.acts("papaya"))
        w.node["papaya"].gone()
        w.pass_(LIMIT + 120)
        self.assertTrue(w.acts("papaya"))
        self.assertEqual(charge.read(w.dir("papaya"))["number"], 2)
        w.on["quince"] = True                       # it does, after all
        w.start("quince")
        w.pass_(120, each=lambda: self.assertFalse(w.acts("quince")))
        self.assertEqual(charge.read(w.dir("quince"))["role"], charge.SPARE)

    def test_a_network_without_masters(self):
        w = World(self, masters=())
        w.pass_(60)
        w.cut.add(frozenset(("papaya", "quince")))
        w.take("quince")
        # nobody can tell either side that the other one is off: both wait for a person
        w.pass_(charge.LEASE, each=lambda: self.assertFalse(w.acts("quince")))
        w.pass_(1200, each=lambda: self.assertFalse(w.acts("papaya") or w.acts("quince")))
        self.assertIn("papaya, the other control node, does not answer", w.node["quince"].holds())
        w.on["papaya"] = False
        w.node["quince"].gone()
        w.pass_(3600, each=lambda: self.assertTrue(w.acts("quince")))
        w.on["papaya"] = True
        w.cut.clear()
        w.start("papaya")
        w.pass_(60, each=lambda: self.assertFalse(w.acts("papaya")))
        self.assertTrue(w.acts("quince"))
        self.assertEqual(charge.read(w.dir("papaya"))["role"], charge.SPARE)

    def test_a_person_who_is_wrong_is_stopped_by_a_master(self):
        """The other machine is said to be off and runs, on the far side of a cut."""
        w = World(self)
        w.pass_(60)
        w.cut.add(frozenset(("papaya", "quince")))
        w.pass_(60)
        w.node["papaya"].gone()
        w.take("quince")
        w.pass_(1200, each=lambda: self.assertFalse(w.acts("papaya") and w.acts("quince")))
        self.assertTrue(w.acts("quince"))

    def test_after_taking_over_a_person_need_not_wait(self):
        w = World(self)
        w.on["papaya"] = False
        w.take("quince")
        w.pass_(60)
        self.assertIn("papaya may still run: automatic jobs start in", w.node["quince"].holds())
        w.node["quince"].gone()
        self.assertTrue(w.acts("quince"))

    def test_the_spare_taken_away_is_waited_for_no_more_and_still_heard(self):
        w = World(self, masters=())
        w.pass_(60)
        w.on["quince"] = False
        w.pass_(600)
        self.assertFalse(w.acts("papaya"))
        charge.note_holder(w.dir("papaya"), "quince", ["https://quince"], ["quince"], dropped=True)
        w.pass_(60)
        self.assertTrue(w.acts("papaya"))
        w.on["quince"] = True
        w.take("quince")
        w.pass_(60)
        self.assertEqual(charge.read(w.dir("papaya"))["role"], charge.SPARE)

    def test_a_restored_network_counts(self):
        """Brought back by a person on a machine whose number is lower than what the masters and the spare know."""
        w = World(self)
        w.on["papaya"] = False
        w.take("quince")
        w.pass_(LIMIT + 120)
        w.on["papaya"] = True
        charge.write(w.dir("papaya"), charge.ACTING, 0, "papaya", free=False, restored=True)
        w.start("papaya")
        w.pass_(LIMIT + 240, each=lambda: self.assertFalse(w.acts("papaya") and w.acts("quince")))
        self.assertTrue(w.acts("papaya"))
        self.assertEqual(charge.read(w.dir("quince"))["role"], charge.SPARE)

    def test_a_master_that_lies_stops_nobody_for_good(self):
        w = World(self)
        w.pass_(60)
        w.on["quince"] = False
        w.register["gate"] = (999999999, "x")       # far above: not believed, and it does not confirm either
        w.pass_(600)
        self.assertIsNone(w.node["papaya"].over)
        w.register["gate"] = (5, "x")
        w.pass_(60)
        self.assertEqual(w.node["papaya"].over, (5, "x"))
        w.on["quince"] = True                       # the spare's own word counts more
        w.pass_(60)
        self.assertTrue(w.acts("papaya"))

    def test_a_higher_number_stays_when_the_masters_forget_it(self):
        """Review of 25 Dec 2026: the spare took over behind a cut, a master in RAM lost its file at a reboot and the other one
        is off. The machine before heard the higher number once: it does not act again by itself."""
        w = World(self, masters=("gate",))
        w.pass_(60)
        w.cut.add(frozenset(("papaya", "quince")))
        w.take("quince")
        w.pass_(120)
        self.assertEqual(w.node["papaya"].over[1], "quince")
        w.on["quince"] = False               # (it is off for a while: it does not tell the master again)
        w.register["gate"] = None           # (its reboot: the one master, in RAM)
        w.pass_(1200, each=lambda: self.assertFalse(w.acts("papaya")))
        self.assertEqual(w.node["papaya"].over[1], "quince")
        w.on["quince"] = True
        w.cut.clear()                        # the line back: quince says it acts, papaya stays the one replaced
        w.pass_(120)
        self.assertTrue(w.acts("quince"))
        self.assertFalse(w.acts("papaya"))

    def test_a_paused_machine_asks_before_it_goes_on(self):
        w = World(self)
        w.pass_(60)
        node, frozen = w.node["papaya"], w.now
        node.ticks = lambda: frozen                 # a virtual machine paused: its own clock stood still
        self.assertEqual(node.holds(), "")
        w.now += charge.LEASE + 1
        self.assertNotEqual(node.holds(), "")

    def test_any_order_of_faults(self):
        """Random outages of machines and links, restarts, and people who take over on either side: at no time do both act by
        themselves, and with everything reachable again exactly one does."""
        for seed in range(int(os.environ.get("KIWI_SEEDS") or 150)):
            rnd = random.Random(seed)
            w = World(self, masters=("gate", "fig")[:seed % 3])
            w.glances = seed % 2 == 1           # (with the look between two ticks, and without it: it may only end a charge)
            log, off = [], set()

            def both():
                if w.acts("papaya") and w.acts("quince"):
                    self.fail("seed %d, at %d both act: %s" % (seed, w.now, log[-12:]))
            for _ in range(60):
                what, n = rnd.choice("off on on cut heal heal restart take take gone master-off master-on wait wait".split()), rnd.choice(list(w.on))
                log.append((int(w.now), what, n))
                if what == "off":
                    w.on[n] = False
                elif what == "on" and not w.on[n] and n not in off:
                    w.on[n] = True
                    w.start(n)
                elif what == "cut":
                    w.cut.add(frozenset((n, rnd.choice([x for x in ["papaya", "quince", *w.register] if x != n]))))
                elif what == "heal" and w.cut:
                    w.cut.discard(rnd.choice(sorted(w.cut, key=sorted)))
                elif what == "restart" and w.on[n]:
                    w.start(n)
                elif what == "take":
                    w.take(n)
                elif what == "gone" and w.on[n] and charge.read(w.dir(n))["role"] == charge.ACTING and w.node[n].holds():
                    other = "papaya" if n == "quince" else "quince"
                    if not w.on[other]:             # (a person who looked: it is off, and stays so until everything is back)
                        off.add(other)
                        w.node[n].gone()
                elif what == "master-off" and w.register:
                    w.gone.add(rnd.choice(sorted(w.register)))
                elif what == "master-on":
                    w.gone.clear()
                both()
                w.pass_(rnd.choice([10, 30, 60, 120, 400, 900]), each=both)
            w.cut.clear()
            w.gone.clear()
            for n in w.on:
                if not w.on[n]:
                    w.on[n] = True
                    w.start(n)
            w.pass_(LIMIT + 300, each=both)
            acting = [n for n in w.on if w.acts(n)]
            self.assertEqual(len(acting), 1, "seed %d: %s act; %s; %s" % (seed, acting, [charge.read(w.dir(n)) for n in w.on], log[-12:]))


class TestFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_without_a_file_the_container_says_what_it_is(self):
        self.assertEqual(charge.read(self.tmp, "a", spare=False)["role"], charge.ACTING)
        self.assertEqual(charge.read(self.tmp, "a", spare=True)["role"], charge.SPARE)

    def test_a_damaged_file_leaves_the_control_node_the_control_node_and_makes_it_ask(self):
        os.makedirs(os.path.join(self.tmp, "control"))
        open(os.path.join(self.tmp, "control", "charge"), "w").close()
        self.assertEqual(charge.read(self.tmp, "a")["role"], charge.SPARE)
        open(os.path.join(self.tmp, "fleet.yaml.age"), "w").close()
        got = charge.read(self.tmp, "a")
        self.assertEqual((got["role"], got["free"]), (charge.ACTING, False))

    def run_there(self, script):
        script = script.replace("/var/lib/kiwi-server/control", os.path.join(self.tmp, "there"))
        r = subprocess.run(["sh", "-c", script], capture_output=True)
        if r.returncode:
            raise KiwiError(r.stderr.decode())
        return r.stdout

    def told(self, number, name):
        return charge.register(lambda tgt, script, data, timeout: self.run_there(script), {"gate": "x"}, number, name)["gate"]

    def test_a_master_keeps_the_highest_number_it_was_told(self):
        self.assertIsNone(self.told(charge.LOOK, "look"))           # looked at only: nothing is written
        self.assertIsNone(self.told(0, "papaya"))
        self.assertEqual(self.told(charge.LOOK, "look"), (0, "papaya"))
        self.assertEqual(self.told(1, "quince"), (0, "papaya"))
        self.assertEqual(self.told(0, "papaya"), (1, "quince"))
        self.assertEqual(self.told(1, "papaya"), (1, "quince"))     # two alike: the name later in the alphabet
        self.assertEqual(self.told(1, "zebra"), (1, "quince"))
        self.assertEqual(self.told(charge.LOOK, "look"), (1, "zebra"))
        # damaged there: as if it knew none, and it takes the next
        with open(os.path.join(self.tmp, "there", "charge"), "w") as fh:
            fh.write("\n")
        self.assertIsNone(self.told(2, "quince"))
        self.assertEqual(self.told(2, "quince"), (2, "quince"))

    def test_a_master_that_does_not_answer_says_nothing(self):
        def broken(tgt, script, data, timeout):
            raise KiwiError("no route")
        self.assertEqual(charge.register(broken, {"gate": "x"}, 1, "quince"), {})


if __name__ == "__main__":
    unittest.main()
