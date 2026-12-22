#!/usr/bin/env python3
"""The unit tests, several at the same time.

One after the other they take 27 minutes in CI (22 Dec 2026: 2212 tests); nearly all of that is work, not
waiting (scrypt for every login of a page, openssl and age for keys, YAML). This runs them in N processes,
each with its share of the tests, and says at the end what failed, with that shard's output, and where
the time went: the ten slowest files and tests.

    python3 tests/run-parallel.py            as many processes as this computer has cores
    KIWI_TEST_JOBS=4 python3 tests/run-parallel.py
    python3 tests/run-parallel.py -k look    only tests whose name contains "look" (as unittest -k)
    python3 tests/run-parallel.py --docs     only the tests that read the documentation (DOCS_TESTS)

Exit status 0 when every test passed.
"""
import fnmatch
import functools
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DOCS = os.path.join(ROOT, "docs")
# The tests that read the documentation (docs/, a top-level *.md), by the beginning of their ids: what a pull request
# runs that changes nothing else (--docs; ci.yml, tools/ci-docs-only.sh). A run of every test checks the list against
# what the tests did: one that read the documentation and is not named here fails the run, and is named.
DOCS_TESTS = ("test_docs_", "test_api_steps.TestSteps.test_the_docs_name_the_route", "test_short_texts.DocsWordsTest.",
              "test_cli_dry_run.TestNothingIsChanged.test_apply_says_what_its_dry_run_leaves_alone",
              "test_manifest_pictures.TestPictures.test_they_are_there_and_small_enough", "test_place_names.TheDocs.")


def tests(suite, out):
    """The id of every test discovery finds (module.Class.method); one that did not import as "!id"."""
    for t in suite:
        if isinstance(t, unittest.TestSuite):
            tests(t, out)
        elif t.__class__.__module__ == "unittest.loader":       # a module that did not import: unittest names it
            out.append("!" + t.id())
        else:
            out.append(t.id())
    return out


def chosen(args, found):
    """-k PATTERN taken out of the arguments and applied here, as unittest reads it (a part of the test's id, or a
    pattern with *; several: any of them): (the other arguments, the tests that match). unittest itself leaves -k
    aside for a test named in full, which is how a shard gets its tests: until 22 Dec 2026 -k ran every test."""
    rest, patterns, i = [], [], 0
    while i < len(args):
        if args[i] == "-k" and i + 1 < len(args):
            patterns.append(args[i + 1])
            i += 2
        elif args[i].startswith("-k") and len(args[i]) > 2:
            patterns.append(args[i][2:].lstrip("="))
            i += 1
        else:
            rest.append(args[i])
            i += 1
    patterns = [p if "*" in p else "*%s*" % p for p in patterns]
    return rest, [n for n in found if not patterns or any(fnmatch.fnmatchcase(n, p) for p in patterns)]


def keep_scrypt():
    """A password and a salt go through scrypt once per shard. Every login of a test's page asked for the same
    derivation again (64 MiB and 0.15 s each time): in a sample of 110 tests, 22 Dec 2026, scrypt was a quarter
    of the time and three calls in five were repeats. The same bytes come out; a command that a test starts as a
    process of its own derives as ever."""
    real = hashlib.scrypt

    @functools.lru_cache(maxsize=None)
    def kept(password, salt, n, r, p, maxmem, dklen):
        return real(password, salt=salt, n=n, r=r, p=p, maxmem=maxmem, dklen=dklen)

    def scrypt(password, *, salt, n, r, p, maxmem=0, dklen=64):
        return kept(bytes(password), bytes(salt), n, r, p, maxmem, dklen)
    hashlib.scrypt = scrypt


def shard(report, argv):
    """One shard, in a process of its own: `python3 -m unittest ARGV`, and into the file `report` how long each
    test took (its setUp and cleanups with it) and which tests read the documentation (docs/, a top-level *.md)."""
    took, read, now = {}, {}, [None, 0.0]

    def seen(event, args):          # (an audit hook must never raise: the error would be the test's)
        if (event != "open" and event != "os.scandir" and event != "os.listdir") or type(args[0]) is int:
            return
        try:
            path = os.path.abspath(os.fsdecode(args[0]))
            if path == DOCS or path.startswith(DOCS + os.sep) or (path.endswith(".md") and os.path.dirname(path) == ROOT):
                read.setdefault(now[0] or "(while loading)", set()).add(os.path.relpath(path, ROOT))
        except Exception:
            pass

    class Result(unittest.TextTestResult):
        def startTest(self, test):
            now[:] = [test.id(), time.perf_counter()]
            super().startTest(test)

        def stopTest(self, test):
            super().stopTest(test)
            took[test.id()] = round(time.perf_counter() - now[1], 3)
            now[0] = None

    class Runner(unittest.TextTestRunner):
        resultclass = Result

    keep_scrypt()
    sys.addaudithook(seen)
    sys.argv[:] = ["python3 -m unittest"] + argv
    try:
        unittest.main(module=None, argv=sys.argv, testRunner=Runner)      # (ends with unittest's own exit status)
    finally:
        with open(report, "w") as fh:
            json.dump({"took": took, "read": {k: sorted(v) for k, v in read.items()}}, fh)


def slowest(took, read):
    """Where the time went: the ten slowest files and tests, and who read the documentation."""
    whole = sum(took.values()) or 1
    files = {}
    for name, s in took.items():
        f = files.setdefault(name.split(".")[0], [0.0, 0])
        f[0] += s
        f[1] += 1
    print("the tests took %d s, one after the other; the slowest files:" % whole)
    for name, (s, n) in sorted(files.items(), key=lambda kv: -kv[1][0])[:10]:
        print("  %6.1f s  %3d %%  %s.py (%d tests, %.2f s each)" % (s, 100 * s / whole, name, n, s / n))
    print("the slowest tests:")
    for name, s in sorted(took.items(), key=lambda kv: -kv[1])[:10]:
        print("  %6.1f s  %s" % (s, name))
    if read:
        print("read docs/ or a top-level *.md (%d):" % len(read))
        for name in sorted(read):
            print("  %s: %s" % (name, " ".join(read[name][:4]) + (" and %d more" % (len(read[name]) - 4) if len(read[name]) > 4 else "")))


def main():
    args = sys.argv[1:]
    if args[:1] == ["--shard"]:
        return shard(args[1], args[2:])
    jobs = max(1, int(os.environ.get("KIWI_TEST_JOBS") or os.cpu_count() or 2))
    found = sorted(tests(unittest.defaultTestLoader.discover(HERE), []))
    broken = [n[1:] for n in found if n.startswith("!")]
    if broken:
        print("could not be loaded: %s" % ", ".join(broken))
        return 1
    all_of_them = len(found)
    if "--docs" in args:
        args, found = [a for a in args if a != "--docs"], [n for n in found if n.startswith(DOCS_TESTS)]
    args, found = chosen(args, found)
    if not found:
        print("no test's name matches")
        return 1
    # dealt out like cards, in the order of their names: every class's tests are spread over all the
    # shards, so a slow class slows all of them a little and none of them a lot
    n = min(jobs, len(found)) or 1
    shards = [(len(found[i::n]), found[i::n]) for i in range(n)]
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(filter(None, [HERE, os.environ.get("PYTHONPATH")])))
    began, running = time.time(), []
    for i, (_n, names) in enumerate(shards):
        log = tempfile.NamedTemporaryFile("w+", prefix="kiwi-tests-%d-" % i, suffix=".log", delete=False)
        report = log.name[:-4] + ".json"
        p = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--shard", report] + args + names, cwd=HERE, env=env,
                             stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        running.append((i, p, log, names, report))
    failed, took, read = 0, {}, {}
    for i, p, log, names, report in running:
        rc = p.wait()
        log.seek(0)
        text = log.read()
        log.close()
        os.unlink(log.name)
        try:
            with open(report) as fh:
                said = json.load(fh)
            took.update(said["took"])
            for name, files in said["read"].items():
                read[name] = sorted(set(read.get(name, [])) | set(files))
            os.unlink(report)
        except (OSError, ValueError, KeyError):
            pass            # (a shard that died before its end: its output below says so)
        tail = [line for line in text.splitlines() if line.startswith(("Ran ", "OK", "FAILED", "NO TESTS RAN"))]
        print("shard %d (%d tests): %s" % (i + 1, len(names), " ".join(tail) or "no result"))
        if rc != 0:
            failed += 1
            print("---- shard %d ----\n%s\n---- end of shard %d ----" % (i + 1, text, i + 1))
    if took:
        slowest(took, read)
    unnamed = sorted(n for n in read if not n.startswith(DOCS_TESTS)) if len(found) == all_of_them else []
    if unnamed:         # (a pull request that changes only documentation would not run them, and main would say so first)
        failed += 1
        print("read the documentation and are not in DOCS_TESTS (tests/run-parallel.py): %s" % ", ".join(unnamed))
    print("%s in %d s, %d at once" % ("FAILED" if failed else "OK", time.time() - began, len(shards)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
