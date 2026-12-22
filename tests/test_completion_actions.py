"""Bash completion follows the commands' actions: it asks kiwi-server once per shell what each command and action
takes (kiwi-server completion), offers the action words, and after an action only that action's options. With a
kiwi-server that cannot say, it offers what it offered before."""
import contextlib
import io
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import actions, cli, front  # noqa: E402

SCRIPT = os.path.join(ROOT, "data", "bash-completion", "kiwi-server")
PARSER = cli.build_parser()
SUBS = front._subs(PARSER)


def table():
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli.main(["completion"]) == 0
    return out.getvalue()


@unittest.skipUnless(shutil.which("bash") and shutil.which("awk"), "bash or awk missing")
class TestCompletionOfActions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        cls.table = os.path.join(cls.tmp, "table")
        with open(cls.table, "w") as f:
            f.write(table())
        open(os.path.join(cls.tmp, "fleet.yaml"), "w").close()

    def complete(self, *words, table=True):
        """What TAB offers after `words`, in a folder that holds a fleet.yaml; `table`: kiwi-server said what it takes
        (False: an older one that has no `completion`)."""
        script = ('cd %s; source %s; _KIWI_SERVER_TABLE=%s; _kiwi_server_machines() { echo papaya fig; }; '
                  'COMP_WORDS=(%s); COMP_CWORD=%d; _kiwi_server; printf "%%s\\n" "${COMPREPLY[@]}"'
                  % (shlex.quote(self.tmp), shlex.quote(SCRIPT), '$(cat %s)' % shlex.quote(self.table) if table else '""',
                     " ".join(shlex.quote(w) for w in words), len(words) - 1))
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True).stdout.split()

    def test_the_table_has_every_command_and_every_action(self):
        lines = [ln.split("\t") for ln in table().splitlines()]
        self.assertTrue(all(len(ln) == 4 for ln in lines))
        have = {(ln[0], ln[1]) for ln in lines}
        for name, sub in SUBS.items():
            self.assertIn((name, "-"), have)
            cmd = sub.prog.split()[-1]
            for action, row in actions.ACTIONS.get(cmd, {}).items():
                if action:
                    self.assertIn((name, action), have)
        by = {(ln[0], ln[1]): ln for ln in lines}
        self.assertEqual(by["secrets", "unlock"][2], by["secrets", "open"][2])         # an old name: the same options
        self.assertEqual((by["secrets", "unlock"][3], by["secrets", "open"][3]), ("old", ""))
        self.assertEqual(by["client", "iso"], ["client"] + by["desktop", "iso"][1:])   # an old command name too
        for ln in lines:                                                                # nothing the parser does not take
            for o in ln[2].split():
                self.assertIn(o, SUBS[ln[0]]._option_string_actions, ln[:2])

    def test_the_action_words_of_a_command(self):
        listed = [a for a, row in actions.ACTIONS["secrets"].items() if row[1]]
        self.assertEqual(self.complete("kiwi-server", "secrets", ""), listed)
        self.assertEqual(self.complete("kiwi-server", "secrets", "re"), ["remove", "recovery", "rekey"])
        self.assertNotIn("unlock", self.complete("kiwi-server", "secrets", "u"))       # its old name is not offered
        self.assertEqual(self.complete("kiwi-server", "vps", "sn"), ["snapshot", "snapshots"])
        self.assertEqual(self.complete("kiwi-server", "client", "is"), ["iso"])
        self.assertEqual(self.complete("kiwi-server", "device", ""), list(actions.ACTIONS["device"]))
        # after the network: accounts, sources, rotate; with it left out too
        self.assertEqual(self.complete("kiwi-server", "accounts", "fleet.yaml", "inv"), ["invite", "invites"])
        self.assertIn("erase", self.complete("kiwi-server", "accounts", "er"))
        self.assertEqual(self.complete("kiwi-server", "sources", "fleet.yaml", "u"), ["update"])
        self.assertEqual(self.complete("kiwi-server", "rotate", "fleet.yaml", "l"), ["luks"])
        # at the end: after the machine, after the container
        self.assertEqual(self.complete("kiwi-server", "power", "fleet.yaml", "papaya", ""), ["off", "restart"])
        self.assertEqual(self.complete("kiwi-server", "power", "papaya", "re"), ["restart"])
        self.assertEqual(self.complete("kiwi-server", "ring", "fleet.yaml", "papaya", "w"), ["window"])
        self.assertEqual(self.complete("kiwi-server", "container", "fleet.yaml", "papaya", "kn-nginx", "g"), ["go-back"])
        self.assertEqual(self.complete("kiwi-server", "power", "fleet.yaml", "pa"), ["papaya"])     # the machine first

    def test_after_the_action_the_network_and_its_machines(self):
        self.assertEqual(self.complete("kiwi-server", "secrets", "show", "fleet.yaml", "pa"), ["papaya"])
        self.assertEqual(self.complete("kiwi-server", "ai", "models", "fi"), ["fig"])      # the network left out
        self.assertIn("fleet.yaml", self.complete("kiwi-server", "control", "push", "fl"))

    def test_the_options_are_the_actions_own(self):
        def options(cmd, action):
            sub = SUBS[cmd]
            named = tuple(actions.ACTIONS[sub.prog.split()[-1]][action][2].split()) + actions.EVERY + ("--help",)
            return sorted(o for n in named for o in sub._option_string_actions[n].option_strings if o.startswith("--"))
        self.assertEqual(sorted(self.complete("kiwi-server", "secrets", "open", "--")), options("secrets", "open"))
        self.assertEqual(sorted(self.complete("kiwi-server", "secrets", "unlock", "fleet.yaml", "--")), options("secrets", "open"))
        self.assertEqual(self.complete("kiwi-server", "secrets", "open", "--i"), ["--identity"])
        self.assertEqual(self.complete("kiwi-server", "secrets", "autolock", "--i"), ["--idle"])
        self.assertEqual(sorted(self.complete("kiwi-server", "power", "fleet.yaml", "papaya", "off", "--")), options("power", "off"))
        self.assertEqual(sorted(self.complete("kiwi-server", "machine", "restart", "papaya", "--")), options("power", "restart"))
        self.assertEqual(self.complete("kiwi-server", "accounts", "fleet.yaml", "invite", "--u"), ["--uses"])
        self.assertEqual(self.complete("kiwi-server", "accounts", "fleet.yaml", "list", "--u"), [])
        # a command without actions: its own options, none of another command
        self.assertEqual(self.complete("kiwi-server", "status", "--st"), ["--stream"])
        self.assertEqual(self.complete("kiwi-server", "status", "--idle"), [])
        self.assertEqual(self.complete("kiwi-server", "data", "restore", "papaya", "--ti"), ["--time"])
        # before the action is typed: what the command takes whatever the action
        self.assertEqual(sorted(self.complete("kiwi-server", "secrets", "--")), ["--help", "--quiet"])

    def test_without_the_table_it_offers_what_it_did(self):
        self.assertEqual(self.complete("kiwi-server", "device", "", table=False), ["add", "remove", "qr", "seen"])
        self.assertEqual(self.complete("kiwi-server", "rotate", "fleet.yaml", "", table=False), ["ssh", "seed", "ring", "ca", "wireguard"])
        self.assertIn("--porcelain", self.complete("kiwi-server", "secrets", "open", "--", table=False))
        self.assertIn("--idle", self.complete("kiwi-server", "status", "--", table=False) + ["--idle"])
        self.assertEqual(self.complete("kiwi-server", "secrets", "", table=False), [])

    def test_the_table_is_asked_once_a_shell(self):
        fake = os.path.join(self.tmp, "bin")
        os.makedirs(fake, exist_ok=True)
        with open(os.path.join(fake, "kiwi-server"), "w") as f:
            f.write("#!/bin/sh\necho x >> %s/asked\ncat %s\n" % (self.tmp, self.table))
        os.chmod(os.path.join(fake, "kiwi-server"), 0o755)
        script = ('PATH=%s:$PATH; source %s; for w in open close; do COMP_WORDS=(kiwi-server secrets $w --); COMP_CWORD=3; '
                  '_kiwi_server; done; printf "%%s\\n" "${COMPREPLY[@]}"' % (shlex.quote(fake), shlex.quote(SCRIPT)))
        out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True).stdout.split()
        self.assertEqual(sorted(out), ["--help", "--quiet"])
        with open(os.path.join(self.tmp, "asked")) as f:
            self.assertEqual(f.read(), "x\n")


if __name__ == "__main__":
    unittest.main()
