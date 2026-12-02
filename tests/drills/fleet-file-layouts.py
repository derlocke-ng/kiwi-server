#!/usr/bin/env python3
"""Machines added to and taken out of many layouts of a fleet file: 1,600 files made from machines in
block and flow style, with and without comments, with a section after `hosts:` (`clients:`, as
`kiwi-server client add` writes it) and without, with and without a last newline. Each gets a machine
by `setup.add_host` and by `setup.add_home_machine`, and then loses every machine again. Each time the
file must say what it said before plus or minus that machine, and keep every line of the others.

It found (2 Dec 2026) that a machine written on one line could not be taken out, after a first fix for
"a machine cannot be added once a person's computer exists" had been wrong for two of its callers.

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
tried = wrote = refused = 0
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
                            setup.add_home_machine(p, "minimal", "192.168.1.77", "newone")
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
                            problems.setdefault("refused: " + str(e).split(" as text")[0][-40:], []).append((name, was))
                            break
                        except Exception as e:
                            problems.setdefault(type(e).__name__, []).append((name, was))
                            break
                        now = yaml.safe_load(open(p).read())
                        assert {k_: v for k_, v in now.items() if k_ != "hosts"} == {k_: v for k_, v in before.items() if k_ != "hosts"}, (name, open(p).read())
                    else:
                        assert yaml.safe_load(open(p).read())["hosts"] == {}
print("tried %d, written %d, refused %d: every written file says what it said before plus the machine; taking machines out keeps the rest" % (tried, wrote, refused))
for kind, cases in problems.items():
    name, was = cases[0]
    print("%s: %d cases; first: taking out %s from:\n%s" % (kind, len(cases), name, was))
sys.exit(1 if problems else 0)
