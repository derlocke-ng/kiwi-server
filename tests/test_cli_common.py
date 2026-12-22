"""The common options (-o --cache --toolchain --image --porcelain --quiet -v): every command takes all seven, as
before, and a command's --help shows the ones its handler reads. The rows of cli.COMMON are held to the code: what a
handler reaches in cli.py, itself or through the functions it calls."""
import argparse
import ast
import inspect
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import cli, front  # noqa: E402

DESTS = ("output_dir", "cache", "toolchain", "image", "porcelain", "quiet", "verbose")
# the helpers that read one for whoever calls them
VIA = {"out_dir_for": {"output_dir"}, "media_dir_for": {"output_dir"}, "cache_dir_for": {"cache"},
       "make_tc": {"toolchain", "image", "verbose"}}
# not followed: main and build_parser start any command over; load reads --porcelain for every command alike (a
# program's look does not keep the secret store open), which is no answer as JSON
STOP = {"main", "build_parser", "load"}
PARSER = cli.build_parser()
SUBS = {name: sub for name, sub in front._subs(PARSER).items() if sub.prog.split()[-1] == name}


def functions():
    tree = ast.parse(inspect.getsource(cli))
    return {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}


def direct(fn, known):
    """(the common options `fn` reads off an args, the functions of cli.py it calls or hands on)."""
    reads, calls = set(), set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in ("args", "a", "one") \
                and n.attr in DESTS:
            reads.add(n.attr)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "getattr" and len(n.args) >= 2 \
                and isinstance(n.args[1], ast.Constant) and n.args[1].value in DESTS:
            reads.add(n.args[1].value)
        if isinstance(n, ast.Name) and (n.id in known or n.id in VIA):
            calls.add(n.id)
    return reads, calls


def reached():
    """command -> the common options its handler reads, itself or through what it calls."""
    known = functions()
    info = {name: direct(fn, known) for name, fn in known.items()}

    def reach(name, seen):
        if name in seen or name in STOP or name not in info:
            return set()
        seen.add(name)
        reads, calls = info[name]
        reads = set(reads)
        for c in calls:
            reads |= VIA.get(c, set()) | reach(c, seen)
        return reads

    out = {}
    for name, sub in SUBS.items():
        fn = sub.get_default("fn")
        if fn.__module__ == cli.__name__ and fn.__name__ in info:
            out[name] = reach(fn.__name__, set())
        elif fn.__module__ == cli.__name__:                 # (help: a lambda)
            out[name] = set()
        else:                                               # a handler of its own module: what that module reads
            text = inspect.getsource(sys.modules[fn.__module__])
            out[name] = {d for d in DESTS if "args.%s" % d in text or 'args, "%s"' % d in text}
    return out


class TestCommonOptions(unittest.TestCase):
    def test_every_command_takes_all_seven_as_before(self):
        for name, sub in SUBS.items():
            with self.subTest(name):
                for o in ("-o", "--output-dir", "--cache", "--toolchain", "--image", "--porcelain", "--quiet", "-v",
                          "--verbose"):
                    self.assertIn(o, sub._option_string_actions)
        got = vars(PARSER.parse_args(["version", "-o", "/tmp/x", "--cache", "/tmp/c", "--toolchain", "native", "--image",
                                      "img", "--porcelain", "--quiet", "-v"]))
        self.assertEqual([got[d] for d in DESTS], ["/tmp/x", "/tmp/c", "native", "img", True, True, True])
        got = vars(PARSER.parse_args(["version"]))
        self.assertEqual([got[d] for d in DESTS], [None, None, "auto", None, False, False, False])

    def test_a_row_names_exactly_the_commands_that_read_the_option(self):
        got = reached()
        for dest in DESTS:
            if dest == "quiet":
                continue
            with self.subTest(dest):
                self.assertEqual(sorted(cli.COMMON[dest]), sorted(n for n, reads in got.items() if dest in reads))

    def test_the_help_shows_an_option_where_it_is_read_and_nowhere_else(self):
        for name, sub in SUBS.items():
            for dest in DESTS:
                act = next(a for a in sub._actions if a.dest == dest)
                want = name not in cli.SAY_NOTHING if dest == "quiet" else name in cli.COMMON[dest]
                with self.subTest(command=name, option=dest):
                    self.assertEqual(act.help is not argparse.SUPPRESS, want)
                    self.assertTrue(act.help)                   # (none without a text)
        text = SUBS["status"].format_help()
        self.assertIn("--porcelain", text)
        self.assertNotIn("--cache", text)
        self.assertNotIn("--toolchain", text)
        self.assertIn("--cache DIR", SUBS["build"].format_help())

    def test_the_commands_without_quiet_say_nothing_beside_their_answer(self):
        known = functions()
        for name in cli.SAY_NOTHING:
            fn = SUBS[name].get_default("fn")
            src = inspect.getsource(fn)
            with self.subTest(name):
                for word in ("util.say", "util.log", "util.warn"):
                    self.assertNotIn(word, src)
                if fn.__name__ in known:
                    self.assertEqual(direct(known[fn.__name__], known)[1], set())


if __name__ == "__main__":
    unittest.main()
