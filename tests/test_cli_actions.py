"""The commands that take an action word (actions.py): every action the parser takes has its own line and its own
options, `--help` of one shows those and not another action's, and every spelling that ran before runs as before."""
import argparse
import contextlib
import io
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import actions, cli, front, util  # noqa: E402

F = "/home/anna/kiwi/fleet.yaml"        # a network named on the command line: a path, not on this computer
PARSER = cli.build_parser()
SUBS = front._subs(PARSER)
COMMON = {"-o", "--output-dir", "--cache", "--toolchain", "--image", "--porcelain", "--quiet", "-v", "--verbose",
          "-h", "--help"}
# commands whose action word the parser takes as any word: the handler knows its actions
FREE = {"accounts": cli.ACCOUNT_PAGE_OPS + cli.ACCOUNT_OPS + ("where", "erase", "export", "import", "connect", "access", "handover", "users", "join"),
        "sources": ("list", "add", "update", "remove", "new")}


def main(*words):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(words))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def action_place(sub):
    return next(a for a in sub._actions if not a.option_strings and a.dest in ("action", "what", "state"))


def typed(usage):
    """A usage line as somebody types it: a sample for each <word>, the first of a|b, nothing for [what may be left out]."""
    words = []
    for w in usage.split()[1:]:
        if w.startswith("["):
            continue
        words.append(F if w == "<network>" else "papaya" if w.startswith("<") else w.split("|")[0])
    return words


class TestTheTable(unittest.TestCase):
    def test_every_command_with_an_action_word_has_its_table(self):
        with_word = set()
        for name, sub in SUBS.items():
            if sub.prog.split()[-1] != name:        # an old name of a command (client, service)
                continue
            place = next((a for a in sub._actions if not a.option_strings and a.dest in ("action", "what", "state")
                          and a.choices), None)
            if place is not None:
                with_word.add(name)
        self.assertEqual(with_word - set(front.NOUNS), set(actions.ACTIONS) - set(FREE))
        self.assertEqual(set(actions.ACTIONS), set(actions.COMMANDS))

    def test_every_action_the_parser_takes_is_in_it_and_no_other(self):
        for cmd, rows in actions.ACTIONS.items():
            with self.subTest(cmd):
                takes = set(action_place(SUBS[cmd]).choices or FREE[cmd])
                self.assertEqual(takes, set(rows) - {""} | set(actions.OLD_NAMES.get(cmd, {})))
                if "" in rows:              # the command alone runs: its action may be left out
                    self.assertEqual(action_place(SUBS[cmd]).nargs, "?")

    def test_the_handlers_of_free_action_words_refuse_any_other(self):
        """accounts and sources take any word in the parser: what their handlers refuse is what FREE leaves out."""
        import inspect
        self.assertIn('if what not in ("list", "add", "update", "remove", "new"):', inspect.getsource(cli.cmd_sources))
        src = inspect.getsource(cli.cmd_accounts)
        for word in ("where", "erase", "export", "import", "connect", "access"):
            self.assertIn('"%s"' % word, src)
        self.assertIn("elif what in ACCOUNT_OPS:", src)
        self.assertIn("if what in ACCOUNT_PAGE_OPS:", src)

    def test_the_old_names_are_the_ones_the_parser_renames(self):
        for cmd, old in actions.OLD_NAMES.items():
            self.assertEqual({new: was for was, new in old.items()}, cli.NEW_ACTIONS[cmd])
        self.assertEqual({c for c in cli.NEW_ACTIONS if c in actions.ACTIONS}, set(actions.OLD_NAMES))

    def test_every_option_of_a_command_is_some_actions_and_each_named_one_exists(self):
        for cmd, rows in actions.ACTIONS.items():
            sub = SUBS[cmd]
            named = set()
            for action, (_args, _what, opts) in rows.items():
                for o in opts.split():
                    with self.subTest(cmd=cmd, action=action, option=o):
                        self.assertIn(o, sub._option_string_actions)
                        self.assertIsNot(sub._option_string_actions[o].help, argparse.SUPPRESS)
                named.update(opts.split())
            shown = {a.option_strings[-1] for a in sub._actions
                     if a.option_strings and a.help is not argparse.SUPPRESS} - COMMON
            # an option may be named by any of its spellings (--hybrid-keys, --combined-keys)
            named = {sub._option_string_actions[o].option_strings[-1] for o in named}
            with self.subTest(cmd):
                self.assertEqual(shown - named, set(), "options of %s that no action names" % cmd)

    def test_each_usage_line_is_one_the_parser_takes_as_that_action(self):
        for cmd, rows in actions.ACTIONS.items():
            for action in rows:
                usage = actions.usage(cmd, action)
                with self.subTest(usage):
                    got = vars(PARSER.parse_args(typed(usage)))
                    if (cmd, action) in actions.USAGES:         # no network to it: its word stands in another place
                        self.assertIn(action, got.values())
                    else:
                        self.assertEqual(got[action_place(SUBS[cmd]).dest], action or None)
                    self.assertIs(got["fn"], SUBS[cmd].get_default("fn"))


class TestHelp(unittest.TestCase):
    def test_a_command_lists_its_actions_a_line_each(self):
        for cmd, rows in actions.ACTIONS.items():
            rc, out, err = main(cmd, "--help")
            with self.subTest(cmd):
                self.assertEqual((rc, err), (0, ""))
                lines = out.splitlines()
                self.assertEqual(lines[0], "kiwi-server %s: %s" % (cmd, actions.COMMANDS[cmd][0]))
                listed = [ln for ln in lines if ln.startswith("  kiwi-server %s " % cmd)]
                self.assertEqual([ln.split("  ")[1] for ln in listed], [actions.usage(cmd, a) for a, row in rows.items() if row[1]])
                self.assertTrue(all(len(ln) <= 140 for ln in lines), [ln for ln in lines if len(ln) > 140])
                self.assertEqual(main("help", cmd)[1], out)
                self.assertEqual(main(cmd, "-h")[1], out)

    def test_a_command_alone_lists_them_where_it_needs_an_action(self):
        self.assertEqual(main("secrets"), main("secrets", "--help"))
        self.assertEqual(main("vps"), main("vps", "--help"))
        self.assertEqual(main("power"), main("power", "--help"))
        self.assertEqual(main("accounts"), main("accounts", "--help"))
        for alone in (["toolchain"], ["sshca", F], ["rotate", F], ["sources", F]):  # (its action may be left out)
            self.assertEqual(front.rewrite(alone, PARSER), alone)

    def test_an_action_shows_its_own_options_and_no_other_actions(self):
        rc, out, err = main("secrets", "open", "--help")
        self.assertEqual((rc, err), (0, ""))
        self.assertIn("usage: kiwi-server secrets open <network> [options]", out)
        self.assertIn("(old name: unlock)", out)
        for o in ("--for", "--password-stdin", "--identity", "--quiet"):
            self.assertIn("  %s" % o, out)
        for o in ("--idle", "--screen", "--hybrid", "--delete-old", "--out", "--off"):
            self.assertNotIn("  %s" % o, out)
        self.assertIn("usage: kiwi-server device qr <file> [options]", main("device", "qr", "--help")[1])
        self.assertNotIn("<network>", main("toolchain", "--help")[1])

    def test_every_action_has_a_help_with_exactly_its_options(self):
        for cmd, rows in actions.ACTIONS.items():
            for action, (_args, _what, opts) in rows.items():
                if not action:
                    continue
                rc, out, _err = main(cmd, action, "--help")
                with self.subTest(cmd=cmd, action=action):
                    self.assertEqual(rc, 0)
                    self.assertTrue(out.startswith("usage: %s [options]\n" % actions.usage(cmd, action)), out)
                    shown = {ln.split()[0].rstrip(",") for ln in out.split("options:\n", 1)[1].splitlines()
                             if ln.startswith("  -")}
                    want = {SUBS[cmd]._option_string_actions[o].option_strings[0] for o in opts.split()} | {"--quiet"}
                    self.assertEqual(shown, want)

    def test_the_arguments_texts_are_in_the_help_of_the_actions_that_take_them(self):
        """Every text the parser has on an argument of such a command is in the help of at least one of its actions
        (before, `kiwi-server desktop -h` showed them all at once). Not the action word's own text: it is the list
        of the actions, which the command's help gives a line each."""
        for cmd, rows in actions.ACTIONS.items():
            sub = SUBS[cmd]
            helps = {a: main(cmd, a, "--help")[1] for a in rows if a}
            flat = {a: " ".join(text.split()) for a, text in helps.items()}
            for place in sub._actions:
                if place.option_strings or place.dest in actions.ACTION_WORD or not place.help:
                    continue
                takes = actions.ARGUMENTS.get(cmd, {}).get(place.dest, "").split()
                with self.subTest(cmd=cmd, argument=place.dest):
                    self.assertTrue(takes, "the text of %s %s is in no action's help" % (cmd, place.dest))
                    self.assertEqual([a for a in takes if a not in rows], [])
                    for a in rows:
                        if a:
                            self.assertEqual(" ".join(place.help.split()) in flat[a], a in takes, a)
            for dest in actions.ARGUMENTS.get(cmd, {}):                 # none named that the parser has no text for
                self.assertTrue(next(a for a in sub._actions if a.dest == dest and not a.option_strings).help)
        out = main("secrets", "show", "--help")[1]
        self.assertIn("arguments:\n  setting", out)
        self.assertIn("e.g. dns.pihole_password, or pihole_password", out)
        self.assertNotIn("arguments:", main("secrets", "open", "--help")[1])       # it takes none with a text
        self.assertNotIn("pihole_password", main("secrets", "add", "--help")[1])       # (its second word is a key)
        self.assertIn("arguments: machine|server a machine of the network, or a server's id, address, name or nickname",
                      " ".join(main("vps", "revert", "--help")[1].split()))        # under the word its usage has
        self.assertIn("A name is its id, id:QUANT, or a part of the id that only one model has",
                      " ".join(main("ai", "bench", "--help")[1].split()))
        self.assertIn("  file ", main("device", "qr", "--help")[1])                # (in the network's place: a file)
        self.assertIn("(old name: enroll)", main("device", "--help")[1])

    def test_the_action_is_found_wherever_the_help_is_asked(self):
        want = main("secrets", "open", "--help")[1]
        self.assertEqual(main("secrets", "unlock", "--help")[1], want)                 # its old name
        self.assertEqual(main("secrets", "open", F, "--help")[1], want)                # the network named
        self.assertEqual(main("secrets", "--help", "open")[1], want)
        self.assertEqual(main("secrets", "open", F, "--for", "1h", "-h")[1], want)
        self.assertEqual(main("client", "iso", "--help"), main("desktop", "iso", "--help"))    # (an old command name)
        self.assertEqual(main("control", "watch", F, "--help"), main("control", "events", "--help"))
        want = main("power", "restart", "--help")[1]
        self.assertIn("usage: kiwi-server power <network> <machine> restart [options]", want)
        self.assertEqual(main("power", F, "papaya", "restart", "--help")[1], want)     # in its place, after the machine
        self.assertEqual(main("power", "papaya", "restart", "-h")[1], want)
        self.assertEqual(main("machine", "restart", "--help")[1], want)                # its new name
        self.assertEqual(main("service", "logs", "--help"), main("container", F, "papaya", "kn-nginx", "logs", "--help"))
        self.assertEqual(main("accounts", F, "invite", "--help"), main("accounts", "invite", "--help"))
        self.assertIn("usage: kiwi-server sources new <folder> [options]", main("sources", "new", "--help")[1])
        self.assertIn("kiwi-server rotate <network>  ", main("rotate", "--help")[1])   # the command alone has its line
        rc, out, _err = main("secrets", "shwo", "--help")                              # no such action: the list
        self.assertEqual((rc, out), (0, main("secrets", "--help")[1]))

    def test_what_is_no_help_goes_to_the_parser_as_it_is(self):
        for words in (["secrets", "open", F], ["secrets", "unlock", F, "--for", "1h"], ["vps", "list", F, "--porcelain"],
                      ["secrets", "show", F, "papaya", "--idle", "5m"],     # another action's option: taken as before
                      ["control", "run", F, "apply", "papaya"], ["control", "watch", F], ["client", "list", F, "--porcelain"],
                      ["control", "join", F, "https://control.papaya.home/join#abc"],
                      ["accounts", F, "where", "anna"], ["sources", F], ["sources", "new", "/tmp/x/mods"], ["sshca", F],
                      ["service", F, "papaya", "kn-nginx", "logs"], ["rotate", F, "ca", "--finish", "--tell"], ["rotate", F],
                      ["power", F, "papaya", "restart", "--yes"], ["ring", F, "papaya", "off"],
                      ["ai", "models", F, "lemon"], ["device", "qr", "/tmp/x/phone.conf", "--png"], ["toolchain", "build"]):
            with self.subTest(words):
                self.assertEqual(front.rewrite(words, PARSER), words)
                PARSER.parse_args(words)



class OneAfterTheOther(unittest.TestCase):
    def test_a_command_whose_stdout_is_a_value_silences_itself_alone(self):
        """It sets util.QUIET. The next one in the same process (the tests; whoever calls main) said nothing at all."""
        for ends in (None, util.KiwiError("no")):
            def quiet(_args, ends=ends):
                util.QUIET = True
                if ends:
                    raise ends
            with self.subTest(ends=ends), mock.patch.object(cli, "cmd_secrets", quiet):
                main("secrets", "status", "-")
                self.assertFalse(util.QUIET)


if __name__ == "__main__":
    unittest.main()
