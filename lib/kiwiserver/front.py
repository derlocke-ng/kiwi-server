"""The short front of the command line (review of 1 December 2026, notes cli.md; the owner's yes the same day):
the network may be left out, `kiwi-server` alone lists the eleven everyday commands, and the commands have
new names by what they act on (`machine restart`, `data backup`). The new names are rewritten to
the old ones before the parser sees them: one handler for both, and every old spelling goes through untouched.

The network a command takes when none is named (default_network): KIWI_FLEET, else the one set with
`kiwi-server network use`, else the one network this computer knows. Two known and none set: it asks."""

import argparse
import glob
import json
import os
import sys

from . import util
from .util import KiwiError, NamedError

TITLE = "kiwi-server — scripts, configs and install media for the machines of a Kiwi network"

# the short help: what a person runs every day, one line each (cli.md, "Who each command is for")
EVERYDAY = (
    ("init", "a new network: the first-run setup"),
    ("next [machine]", "the next step of building the network, done"),
    ("status [machine...]", "what the machines report"),
    ("update [machine...]", "Update network: one machine after the other"),
    ("preview [machine...]", "what an update would change and restart"),
    ("machine list|add|remove ...", "the machines of the network"),
    ("device add|remove <name>", "a phone, tablet, laptop or router on the VPN"),
    ("connect", "this computer on the network"),
    ("logins [machine...]", "address, user name and password of each service"),
    ("data backup|restore <machine>", "a machine's data: back up now, restore"),
    ("unlock <machine>", "unlock its disk at boot"),
)

# noun -> verb -> (its arguments, what it does, the old spelling it is). The old spelling is the rewrite:
# OLD[noun, verb]. A verb without an old spelling is the noun's own command (network use, network list).
NOUNS = {
    "machine": (
        ("list", "", "the machines and what comes next", "list"),
        ("show", "<machine>", "its effective configuration", "show"),
        ("add", "master|node|bare|standby [name]", "a new machine", "add"),
        ("adopt", "<machine> --as USER@ADDR", "a machine that runs Debian already", "adopt"),
        ("remove", "<machine>", "it leaves the network for good", "remove"),
        ("restart", "<machine>", "reboot it", "power … restart"),
        ("off", "<machine>", "power it off", "power … off"),
        ("wake", "<machine>", "Wake-on-LAN", "wake"),
        ("history", "<machine>", "what it remembers: applies, updates, backups", "history"),
    ),
    "data": (
        ("backup", "<machine> [app...]", "back up now", "backups --now"),
        ("snapshots", "<machine> [app...]", "its snapshots", "backups"),
        ("restore", "<machine> [app...]", "restore from its snapshots", "backups --restore"),
        ("prune", "[machine...]", "old snapshots off the backup servers", "prune"),
    ),
    "network": (
        ("backup", "[machine...]", "the network backup, to its nodes", "backup"),
        ("restore", "--ssh USER@NODE", "the network from its network backup", "restore"),
        ("recovery", "", "could the network come back, and what to do", "recovery"),
        ("renumber", "--vpn-subnet S --domain D", "what renumbering would change", "renumber"),
        ("use", "<fleet file>", "the default network, when this computer knows several", ""),
        ("list", "", "the networks this computer knows, and the default", ""),
    ),
    "app": (
        ("move", "<app> <from> <to>", "an app to another machine, with its data", "move"),
        ("switchover", "<app>", "switch an app over to its warm standby", "switchover"),
        ("warm-standby", "", "the apps another machine keeps a warm standby of", "warm-standby"),
        ("list", "[machine...]", "what happens to each app when its machine stops", "parts"),
    ),
    "disk": (
        ("list", "<machine>", "its disks", "disks"),
        ("unlock", "<machine>", "unlock it at boot", "unlock"),
    ),
}
NOUN_TITLES = {"machine": "the machines", "data": "a machine's data", "network": "the network as a whole", "app": "the apps",
               "disk": "a machine's disks"}
# the old spelling of each: (command, flags, (where among its positionals, word) or None)
OLD = {
    ("machine", "list"): ("list", (), None),
    ("machine", "show"): ("show", (), None),
    ("machine", "add"): ("add", (), None),
    ("machine", "adopt"): ("adopt", (), None),
    ("machine", "remove"): ("remove", (), None),
    ("machine", "restart"): ("power", (), (2, "restart")),
    ("machine", "off"): ("power", (), (2, "off")),
    ("machine", "wake"): ("wake", (), None),
    ("machine", "history"): ("history", (), None),
    ("data", "backup"): ("backups", ("--now",), None),
    ("data", "snapshots"): ("backups", (), None),
    ("data", "restore"): ("backups", ("--restore",), None),
    ("data", "prune"): ("prune", (), None),
    ("network", "backup"): ("backup", (), None),
    ("network", "restore"): ("restore", (), None),
    ("network", "recovery"): ("recovery", (), None),
    ("network", "renumber"): ("renumber", (), None),
    ("app", "move"): ("move", (), None),
    ("app", "switchover"): ("switchover", (), None),
    ("app", "warm-standby"): ("warm-standby", (), None),
    ("app", "list"): ("parts", (), None),
    ("disk", "list"): ("disks", (), None),
    ("disk", "unlock"): ("unlock", (), None),
}
THIS_COMPUTER = "--this-computer"       # device add|remove --this-computer: connect, connect --remove

# commands that never take the default network: the control node's own (it always names the network);
# `names` without one gives names for any network (Kiwi Server's first run asks so)
NO_DEFAULT = {"names", "notify", "bundle", "pieces"}


def short_help():
    width = max(len(u) for u, _ in EVERYDAY) + 2
    lines = [TITLE, ""] + ["  kiwi-server %s%s" % (u.ljust(width), what) for u, what in EVERYDAY]
    return "\n".join(lines + ["", "All of them, and how the network is chosen: kiwi-server help all"])


def noun_help(noun):
    rows = ["%s %s" % (verb, args) if args else verb for verb, args, _w, _o in NOUNS[noun]]
    width = max(len(r) for r in rows) + 2
    out = ["kiwi-server %s: %s; the old name of each, in brackets, keeps working" % (noun, NOUN_TITLES[noun]), ""]
    for row, (_v, _a, what, old) in zip(rows, NOUNS[noun]):
        out.append("  kiwi-server %s %s%s" % (noun, row.ljust(width), what + (" (%s)" % old if old else "")))
    if noun == "network":
        out += ["", NETWORK_RULE]
    return "\n".join(out)


NETWORK_RULE = ("<network> is a fleet file. Left out, it is KIWI_FLEET, else the one set with kiwi-server network use,\n"
                "else the one network this computer knows (~/kiwi*/fleet.yaml, and the ones Kiwi Server opened); it is\n"
                "said on stderr, and what changes things for good asks first and takes no --yes. A network named wins.")


class Answered(Exception):
    """The front answered by itself (a help): exit with this code."""

    def __init__(self, code=0):
        super().__init__(code)
        self.code = code


# ---- the default network

def _config_file():
    return os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), "kiwi-server", "cli.json")


def _setting():
    try:
        with open(_config_file(), encoding="utf-8") as f:
            got = json.load(f)
        return got.get("network") if isinstance(got, dict) and isinstance(got.get("network"), str) else None
    except (OSError, ValueError):
        return None


def known_networks():
    """The fleet files this computer knows: ~/kiwi/fleet.yaml and its siblings (~/kiwi-2, ~/kiwi2, as the first-run
    setup and Kiwi Server name them), and the ones Kiwi Server opened lately. Each once, by its real path."""
    found = sorted(glob.glob(os.path.join(glob.escape(os.path.expanduser("~")), "kiwi*", "fleet.yaml")))
    gui = os.path.join(os.path.dirname(_config_file()), "gui.json")
    try:
        with open(gui, encoding="utf-8") as f:
            recent = json.load(f).get("recent") or []
    except (OSError, ValueError, AttributeError):
        recent = []
    found += [p for p in recent if isinstance(p, str) and os.path.isfile(p)]
    out, seen = [], set()
    for p in found:
        real = os.path.realpath(p)
        if real not in seen:
            seen.add(real)
            out.append(os.path.abspath(p))
    return out


def where(path):
    """A network's fleet file as a person reads it wherever they stand: from ~, else in full."""
    p, home = os.path.abspath(path), os.path.expanduser("~")
    return "~" + p[len(home):] if p.startswith(home + os.sep) else p


def _fleet_file(path):
    """A fleet file, or the folder that holds one (fleet.yaml), as the fleet file's path."""
    p = os.path.abspath(os.path.expanduser(path))
    return os.path.join(p, "fleet.yaml") if os.path.isdir(p) and os.path.isfile(os.path.join(p, "fleet.yaml")) else p


def default_network():
    """(fleet file, why) of the network a command takes when none is named, or (None, why not)."""
    env = os.environ.get("KIWI_FLEET")
    if env:
        return _fleet_file(env), "KIWI_FLEET"
    set_ = _setting()
    if set_:
        return set_, "network use"
    known = known_networks()
    if len(known) == 1:
        return known[0], "the only one here"
    return None, known


def resolve(cmd):
    """(the default network for `cmd`, why it is that one), or an error that says how to name one. Never a guess
    between two, and never past the network of the working folder (its fleet.yaml) when that is another one."""
    path, why = default_network()
    here = os.path.abspath("fleet.yaml")
    if os.path.isfile(here) and not (path and os.path.isfile(path) and os.path.samefile(path, here)):
        raise NamedError("network-unknown", "this folder is the network %s; name it (kiwi-server %s fleet.yaml …), or "
                         "cd elsewhere" % (where(here), cmd))
    if path:
        if not os.path.isfile(path):
            raise NamedError("network-unknown", "which network? The default, %s (%s), is not there; name one, or "
                             "set another: kiwi-server network use <fleet file>" % (where(path), why))
        return path, why
    if not why:
        raise NamedError("network-unknown", "which network? Name its fleet file (kiwi-server %s <fleet file>), "
                         "or make one: kiwi-server init" % cmd)
    raise NamedError("network-unknown", "which network? This computer knows %d: %s. Name one, or set the default: "
                     "kiwi-server network use <fleet file>" % (len(why), ", ".join(util.typed_path(p) for p in why)))


def is_network(word):
    """A word in the network's place is the network when it is a path: it has a slash or a ~, it ends in .yaml/.yml,
    it is a file here or a folder that holds a fleet.yaml; or it is -. Anything else (a machine's name, an app's, a
    machine's folder in output/) means it was left out."""
    return (word == "-" or word.startswith("~") or "/" in word or word.endswith((".yaml", ".yml"))
            or os.path.isfile(word) or os.path.isfile(os.path.join(word, "fleet.yaml")))   # -: secrets autolock -


# what changes machines or data for good (the review of #746). With a default network put in, --yes is refused (a
# script names its network) and a person is asked, with the network's path; a network named changes nothing.
# "yes": it acts only with --yes (without, it says what it would do); "ask": it acts without --yes too.
def danger(cmd, given, dests):
    """How `cmd` acts for good with these positionals (the network left out) and options: "yes", "ask" or None."""
    first = given[0] if given else ""
    if cmd in ("remove", "update", "wake"):
        return "ask"
    if cmd in ("power", "move", "switchover", "switch", "firmware", "next"):
        return "yes"
    if cmd == "backups" and dests & {"restore", "from_offsite"}:
        return "ask"                    # data restore
    if cmd == "vps" and first in ("install", "revert", "rescue", "restart"):
        return "ask"
    if cmd == "rotate" and first:
        return "ask"
    if cmd == "secrets" and first in ("remove", "forget", "rekey", "move-pq"):
        return "ask"
    if cmd == "netboot":
        return "ask" if dests & {"restart", "cancel"} else "yes"
    if cmd == "accounts" and first in ("erase", "delete"):
        return "yes" if first == "erase" else "ask"
    if cmd == "prune" and not dests & {"dry_run", "every"}:
        return "ask"
    if cmd == "control" and first == "run":
        return "ask"                    # a job on the control node: any of the above, done there
    return None


def ask(question):
    """y from a person at a terminal, or False. The question on stderr: stdout stays the command's."""
    if not sys.stdin.isatty():
        return False
    sys.stderr.write(question)
    sys.stderr.flush()
    return sys.stdin.readline().strip().lower() in ("y", "yes")


def use(path):
    """`network use PATH`: the default network from now on (a fleet file, or the folder that holds one)."""
    if not path:
        raise KiwiError("which network? kiwi-server network use <fleet file>")
    p = _fleet_file(path)
    if not os.path.isfile(p):
        raise KiwiError("no fleet file at %s" % util.shown_path(p))
    conf = _config_file()
    os.makedirs(os.path.dirname(conf), exist_ok=True)
    try:
        with open(conf, encoding="utf-8") as f:
            data = json.load(f)
        data = data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        data = {}
    data["network"] = p
    with open(conf + ".tmp", "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    os.replace(conf + ".tmp", conf)
    return p


def listing():
    """`network list`: {default, why, networks}."""
    path, why = default_network()
    nets = known_networks()
    if path and os.path.realpath(path) not in {os.path.realpath(n) for n in nets}:
        nets.insert(0, path)
    return {"default": path, "why": why if path else None, "networks": nets}


# ---- reading an argv the way argparse will

def _subs(parser):
    return next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction)).choices


def _option(sub, word):
    """(the option's action, whether its value is in this word) or (None, False)."""
    key = word.split("=", 1)[0]
    acts = sub._option_string_actions
    if key in acts:
        return acts[key], "=" in word
    if not key.startswith("--") and key[:2] in acts:            # -oDIR
        return acts[key[:2]], True
    if key.startswith("--"):
        hits = {acts[o] for o in acts if o.startswith(key)}     # argparse takes a unique prefix
        if len(hits) == 1:
            return hits.pop(), "=" in word
    return None, False


def scan(words, sub):
    """The indices in `words` (words[0] is the command) of its positionals, and the dests of the options given."""
    pos, dests, i, n = [], set(), 1, len(words)
    while i < n:
        w = words[i]
        i += 1
        if w == "--":
            pos += list(range(i, n))
            break
        if not w.startswith("-") or w == "-":
            pos.append(i - 1)
            continue
        act, inline = _option(sub, w)
        if act is None:
            continue
        dests.add(act.dest)
        if inline or act.nargs == 0:
            continue
        if act.nargs is None:
            i += 1
        elif isinstance(act.nargs, int):
            i += act.nargs
        elif act.nargs == "?":
            i += 1 if i < n and not words[i].startswith("-") else 0
        else:                                                   # * + ...
            while i < n and not words[i].startswith("-"):
                i += 1
    return pos, dests


def network_slot(sub):
    """(where the network stands among a command's positionals, whether it may be left out), or (None, False):
    it takes none."""
    k = 0
    for a in sub._actions:
        if a.option_strings:
            continue
        if a.dest == "fleet":
            return k, a.nargs == "?"
        k += 1
    return None, False


def with_network(words, parser, said=None):
    """`words` with the default network put in where the network was left out; unchanged when one is named. `said`:
    the command as it was typed (machine restart), for what is said of it."""
    cmd = words[0]
    sub = _subs(parser).get(cmd)
    slot, optional = network_slot(sub) if sub is not None else (None, False)
    if slot is None or cmd in NO_DEFAULT:
        return words
    pos, dests = scan(words, sub)
    first = words[pos[0]] if pos else None
    if ("help" in dests or (cmd == "build" and "starter" in dests)
            or (cmd == "sources" and first == "new" and not os.path.exists("new"))
            or (cmd == "device" and first == "qr") or (cmd == "control" and first == "join")):
        return words
    if len(pos) < slot:                 # its action word is missing: the parser says so
        return words
    if len(pos) > slot and is_network(words[pos[slot]]):
        named = os.path.expanduser(words[pos[slot]])    # named: it wins (a folder that holds a fleet.yaml: that file)
        if os.path.isdir(named) and os.path.isfile(os.path.join(named, "fleet.yaml")):
            return words[:pos[slot]] + [os.path.join(named, "fleet.yaml")] + words[pos[slot] + 1:]
        return words
    if optional and default_network() == (None, []) and not os.path.isfile("fleet.yaml"):
        return words                    # build, sources: their own word on what they need
    path, why = resolve(cmd)
    print("network: %s (%s)" % (where(path), why), file=sys.stderr, flush=True)
    said = said or " ".join([cmd] + [words[i] for i in pos[:slot]])     # (secrets forget, vps install)
    kind = danger(cmd, [words[i] for i in pos], dests)
    if kind and "yes" in dests:
        raise KiwiError("name the network to use --yes: kiwi-server %s <fleet file> … --yes (the default would be %s)"
                        % (said, where(path)))
    if kind == "ask" and not ask("kiwi-server %s acts on the network %s (%s). Go on? [y/N] "
                                 % (said, where(path), why)):
        raise KiwiError("not done: kiwi-server %s on the default network %s wants a yes at a terminal, or the "
                        "network named" % (said, where(path)))
    at = pos[slot - 1] + 1 if slot else 1
    return words[:at] + [path] + words[at:]


# ---- the new spellings

def _verb_error(noun, verb):
    verbs = "|".join(v for v, _a, _w, _o in NOUNS[noun])
    if verb is None:
        return KiwiError("kiwi-server %s %s: which one? kiwi-server %s lists them" % (noun, verbs, noun))
    return KiwiError("kiwi-server %s has no %r: %s %s" % (noun, verb, noun, verbs))


def _flags_in(words, flags):
    """`words` with `flags` added at the end (before a `--`)."""
    at = words.index("--") if "--" in words else len(words)
    return words[:at] + list(flags) + words[at:]


def rewrite(words, parser):
    """The old spelling of `words`; old spellings come back as they are. Raises Answered when it answered
    itself (a help), KiwiError when the words cannot be taken."""
    if not words or words[0].startswith("-"):
        return list(words)
    head, rest = words[0], list(words[1:])
    if head == "help" and rest:
        what = rest[0]
        if what == "all":
            from .cli import USAGE
            print(USAGE)
        elif what in NOUNS:
            print(noun_help(what))
        elif what in _subs(parser):
            return rewrite([what, "--help"], parser)
        else:
            raise KiwiError("there is no command %r; kiwi-server help all lists them" % what)
        raise Answered(0)
    if head == "device" and any(w.startswith("--th") and THIS_COMPUTER.startswith(w) for w in rest):
        return _this_computer(rest, parser)
    helping = "-h" in rest or "--help" in rest
    if head in NOUNS:
        verb = rest[0] if rest and not rest[0].startswith("-") else None
        if verb is None and (helping or not rest):
            print(noun_help(head))
            raise Answered(0)
        if verb not in {v for v, _a, _w, _o in NOUNS[head]}:
            raise _verb_error(head, verb)
        if (head, verb) not in OLD:                         # the noun's own: network use, network list
            return [head] + rest
        cmd, flags, put = OLD[head, verb]
        old = [cmd] + rest[1:]
    else:
        return with_network(list(words), parser)
    if helping:
        return [cmd] + [w for w in old[1:] if w in ("-h", "--help")]
    old = with_network(_flags_in(old, flags), parser, said="%s %s" % (head, rest[0]))
    if put:
        index, word = put
        pos, _d = scan(old, _subs(parser)[cmd])
        if len(pos) < index:
            raise KiwiError("which machine? kiwi-server %s %s <machine>" % (head, words[1]))
        old = old[:pos[index - 1] + 1] + [word] + old[pos[index - 1] + 1:]
    return old


def _this_computer(rest, parser):
    """device add|remove [network] [name] --this-computer: connect [network] [--name name] [--remove]."""
    verb = rest[0] if rest and not rest[0].startswith("-") else None
    if verb not in ("add", "remove"):
        raise KiwiError("--this-computer goes with device add or device remove")
    words = [w for w in rest[1:] if not (w.startswith("--th") and THIS_COMPUTER.startswith(w))]
    old = ["connect"] + words
    if "-h" in words or "--help" in words:
        return ["connect", "--help"]
    old = with_network(old, parser, said="device %s --this-computer" % verb)
    pos, _d = scan(old, _subs(parser)["connect"])
    if len(pos) > 1:                    # its name, as device add takes it: connect's --name
        name = old[pos[1]]
        old = old[:pos[1]] + old[pos[1] + 1:] + ["--name", name]
    return _flags_in(old, ["--remove"]) if verb == "remove" else old
