#!/usr/bin/env python3
"""Machines added to and taken out of many layouts of a fleet file: 1,600 files made from machines in
block and flow style, with and without comments, with a section after `hosts:` (`clients:`, as
`kiwi-server client add` writes it) and without, with and without a last newline. Each gets a machine
by `setup.add_host` and by `setup.add_home_machine`, and then loses every machine again. Each time the
file must say what it said before plus or minus that machine, and keep every line of the others.

Each emptied file then takes a machine again. And a second part: files written in unusual ways (the
machines on one line, names indented by four or in quotes, an empty `hosts: {}`, line ends of another
system, document marks, anchors): each is written right or refused in words with the file untouched,
none ends up unreadable.

It found (2 Dec 2026) that a machine written on one line could not be taken out, after a first fix for
"a machine cannot be added once a person's computer exists" had been wrong for two of its callers; and
then that no machine could be added after the last one had left, and that three of the unusual ways
ended in a file that no longer read.

    podman run --rm --network none -v "$PWD":/src:ro,z -w /src --entrypoint python3 \\
        ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/fleet-file-layouts.py
"""
import itertools, os, random, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
import yaml
from kiwiserver import setup
from kiwiserver.util import KiwiError

HOSTS = [
    "  strudel:\n    role: master\n    master:\n      vpn-server: { wg_host: 203.0.113.10 }\n",
    "  # the one with the files\n  papaya:\n    role: node\n    network: { dhcp: false, address: 192.168.1.30/24, gateway: 192.168.1.1 }\n    node:\n      preset: cloud\n      # downloader: { on: true }\n",
    "  lime: { role: node, node: { preset: minimal } }\n",
    "  quince:\n    role: node\n    motd: |\n      two lines\n      of text\n    node: { preset: gateway }\n",
    "  # a board\n  fig:\n    role: node\n    node:\n      preset: minimal\n    # its last line is a comment\n",
]
HEADS = ["defaults:\n  domain: home\n", "# a fleet\ndefaults:\n  domain: home\n  timezone: UTC\n\n"]
TAILS = ["", "\n# the people's computers\nclients:\n  annas-laptop: {}\n", "clients:\n  annas-laptop: {}\n  office-pc: { kind: managed }\n",
         "\n\nclients:\n  a: {}\nmodule_sources:\n  - { name: x, url: https://example.org/x }\n", "# only a comment at the end\n"]
HOSTS_LINE = ["hosts:\n", "hosts:   # the machines\n"]
random.seed(7)
tried = wrote = refused = again = 0
problems = {}
d = tempfile.mkdtemp()
p = os.path.join(d, "f.yaml")
for head, hl, tail in itertools.product(HEADS, HOSTS_LINE, TAILS):
    for k in range(1, len(HOSTS) + 1):
        for _ in range(4):
            picked = random.sample(HOSTS, k)
            for ending in ("\n", ""):
                text = head + hl + "".join(picked) + tail
                if ending == "" and text.endswith("\n"):
                    text = text[:-1]
                before = yaml.safe_load(text)
                for how in ("add_host", "add_home_machine"):
                    open(p, "w").write(text)
                    tried += 1
                    try:
                        if how == "add_host":
                            setup.add_host(p, "newone", "node", "minimal")
                        else:
                            setup.add_home_machine(p, "minimal", "192.168.1.77", "newone", gateway="192.168.1.1")   # (asked for where no machine names one)
                    except KiwiError:
                        refused += 1
                        assert open(p).read() == text, "refused but changed"
                        continue
                    wrote += 1
                    after_text = open(p).read()
                    after = yaml.safe_load(after_text)
                    assert set(after) == set(before), (how, text, after_text)
                    assert {k_: v for k_, v in after.items() if k_ != "hosts"} == {k_: v for k_, v in before.items() if k_ != "hosts"}, (how, after_text)
                    assert {k_: v for k_, v in after["hosts"].items() if k_ != "newone"} == before["hosts"], (how, after_text)
                    assert after["hosts"]["newone"]["role"] == "node"
                    if how == "add_home_machine":
                        assert after["hosts"]["newone"]["network"]["address"] == "192.168.1.77/24", after["hosts"]["newone"]
                    it = iter(after_text.split("\n"))           # every old line still there, in its order
                    assert all(any(line == x for x in it) for line in text.split("\n") if line.strip()), (how, text, after_text)
                    # and out again, then every other machine
                    for name in ["newone"] + list(before["hosts"]):
                        was = open(p).read()
                        try:
                            setup.remove_host(p, name)
                        except KiwiError as e:
                            problems.setdefault("refused: " + str(e).split(" as text")[0][-40:], []).append(("taking out " + name, was))
                            break
                        except Exception as e:
                            problems.setdefault(type(e).__name__, []).append(("taking out " + name, was))
                            break
                        now = yaml.safe_load(open(p).read())
                        assert {k_: v for k_, v in now.items() if k_ != "hosts"} == {k_: v for k_, v in before.items() if k_ != "hosts"}, (name, open(p).read())
                    else:
                        assert yaml.safe_load(open(p).read())["hosts"] == {}
                        # and a machine in again, after the last one left (it was refused until 2 Dec 2026)
                        empty = open(p).read()
                        try:
                            setup.add_host(p, "newone", "node", "minimal")
                        except KiwiError as e:
                            problems.setdefault("into the empty file: " + str(e)[:40], []).append(("adding a machine again", empty))
                            continue
                        again += 1
                        now = yaml.safe_load(open(p).read())
                        assert list(now["hosts"]) == ["newone"] and now["hosts"]["newone"]["role"] == "node", open(p).read()
                        assert {k_: v for k_, v in now.items() if k_ != "hosts"} == {k_: v for k_, v in before.items() if k_ != "hosts"}, open(p).read()
print("tried %d, written %d, refused %d: every written file says what it said before plus the machine; taking machines out keeps the rest; "
      "%d emptied files took a machine again" % (tried, wrote, refused, again))
# the second part: unusual ways of writing the file
ONE = "  lime:\n    role: node\n    target: ucore\n    node:\n      preset: minimal\n"
BASE = "defaults:\n  domain: home\n"
ODD = {
    "an empty hosts, last": BASE + "hosts: {}\n",
    "an empty hosts, a section after": BASE + "hosts: {}\nclients:\n  anna: {}\n",
    "an empty hosts with a comment": BASE + "hosts: {}   # none yet\n",
    "hosts with nothing under it": BASE + "hosts:\n",
    "hosts with nothing under it, a section after": BASE + "hosts:\nclients:\n  anna: {}\n",
    "the machines on one line": BASE + "hosts: {lime: {role: node, target: ucore, node: {preset: minimal}}}\n",
    "a list under hosts": BASE + "hosts: [lime]\n",
    "names indented by four": "defaults:\n    domain: home\nhosts:\n    lime:\n        role: node\n        node:\n            preset: minimal\n",
    "a name in quotes": BASE + 'hosts:\n  "lime":\n    role: node\n    node:\n      preset: minimal\n',
    "line ends of another system": (BASE + "hosts:\n" + ONE).replace("\n", "\r\n"),
    "a document end mark": BASE + "hosts:\n" + ONE + "...\n",
    "a document start mark": "---\n" + BASE + "hosts:\n" + ONE,
    "a comment at the margin after": BASE + "hosts:\n" + ONE + "\n# the end\n",
    "a text block as the last value": BASE + "hosts:\n" + ONE + "    note: |\n      two\n      lines\n",
    "an anchor": "defaults: &d\n  domain: home\nhosts:\n" + ONE + "    extra: *d\n",
    "a comment that says hosts:": "# hosts: below\n" + BASE + "hosts:\n" + ONE,
    "a key that starts with hosts, after": BASE + "hosts:\n" + ONE + "hosts_note: x\n",
    "no hosts at all": BASE,
}
odd_written = odd_refused = 0
for label, text in ODD.items():
    before = yaml.safe_load(text) or {}
    for what in ("add", "remove"):
        with open(p, "w", newline="") as fh:
            fh.write(text)
        try:
            if what == "add":
                setup.add_host(p, "plum", "node", "minimal", "ucore")
            else:
                setup.remove_host(p, "lime")
        except KiwiError:
            odd_refused += 1
            if open(p, newline="").read() != text:
                problems.setdefault("refused, and the file changed", []).append((what + " in: " + label, text))
            continue
        except Exception as e:
            problems.setdefault("an error instead of words: " + type(e).__name__, []).append((what + " in: " + label, text))
            continue
        odd_written += 1
        now = open(p, newline="").read()
        try:
            after = yaml.safe_load(now) or {}
        except yaml.YAMLError:
            problems.setdefault("the file no longer reads", []).append((what + " in: " + label, text))
            continue
        hosts = dict(before.get("hosts") or {})
        if what == "add":
            right = {k_: v for k_, v in (after.get("hosts") or {}).items() if k_ != "plum"} == hosts and "plum" in (after.get("hosts") or {})
        else:
            hosts.pop("lime", None)
            right = (after.get("hosts") or {}) == hosts
        if not right or {k_: v for k_, v in after.items() if k_ != "hosts"} != {k_: v for k_, v in before.items() if k_ != "hosts"}:
            problems.setdefault("written, and it says something else", []).append((what + " in: " + label, text))
print("%d unusual files, a machine in and one out: %d written right, %d refused with the file untouched"
      % (len(ODD), odd_written, odd_refused))
for kind, cases in problems.items():
    what, was = cases[0]
    print("%s: %d cases; first: %s, in:\n%s" % (kind, len(cases), what, was))
sys.exit(1 if problems else 0)
