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

from . import actions as actionsmod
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
        ("restart", "<machine>...", "reboot it, or several one after the other", "power … restart"),
        ("off", "<machine>", "power it off", "power … off"),
        ("wake", "<machine>...", "Wake-on-LAN", "wake"),
        ("history", "<machine>", "what it remembers: applies, updates, backups", "history"),
    ),
    "data": (
        ("backup", "<machine> [app...]", "back up now", "backups --now"),
        ("snapshots", "<machine> [app...]", "its backups", "backups"),
        ("restore", "<machine> [app...]", "restore from its backups", "backups --restore"),
        ("prune", "[machine...]", "old backups off the backup servers", "prune"),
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
        ("switchover", "<app>", "switch an app over to its warm standby (--gone: its machine does not answer)", "switchover"),
        ("warm-standby", "", "the apps another machine keeps a warm standby of", "warm-standby"),
        ("list", "[machine...]", "what happens to each app when its machine stops", "parts"),
    ),
    "disk": (
        ("list", "<machine>", "its disks", "disks"),
        ("use", "<machine> <disk>", "Use for data: a disk becomes a data disk", "disks --use"),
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
    ("disk", "use"): ("disks", ("--use",), None),
    ("disk", "unlock"): ("unlock", (), None),
}
THIS_COMPUTER = "--this-computer"       # device add|remove --this-computer: connect, connect --remove

# commands that never take the default network: the control node's own (it always names the network);
# `names` without one gives names for any network (Kiwi Server's first run asks so)
NO_DEFAULT = {"names", "notify", "bundle", "pieces", "delete-network"}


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
                "said on stderr, and a command that does more than read asks first and takes no --yes. A network\n"
                "named wins.")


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


def named(paths):
    """What a list of networks says of each: [{path, name, line}] by name. The name is the Network name, without one its domain, else its
    folder; the line says its domain and whether its secret store is open here, and the file where two have one name."""
    import yaml
    out = []
    for path in paths:
        folder = os.path.dirname(os.path.abspath(path))
        try:
            with open(path, encoding="utf-8") as f:
                defaults = (yaml.safe_load(f) or {}).get("defaults") or {}
            label, domain = (str(v).strip() if isinstance(v, (str, int)) and v else "" for v in map(defaults.get, ("network_label", "domain")))
        except (OSError, ValueError, AttributeError, yaml.YAMLError):
            label = domain = ""
        store = ("Store open" if os.path.isdir(os.path.join(folder, "secrets")) else "Store closed"
                 if os.path.isfile(os.path.join(folder, "secrets.age")) else "")
        name = label or domain or os.path.basename(folder)
        out.append({"path": path, "name": name, "line": " · ".join(x for x in (domain if name != domain else "", store) if x)})
    names = [r["name"] for r in out]
    for r in out:
        if names.count(r["name"]) > 1:
            r["line"] = " · ".join(x for x in (where(r["path"]), r["line"]) if x)
    return sorted(out, key=lambda r: (r["name"].lower(), r["path"]))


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


EVERYWHERE = {"output_dir", "cache", "toolchain", "image", "porcelain", "quiet", "verbose"}     # (cli.common: every command has them)
UNLOCK_READS = EVERYWHERE | {"addresses", "tunnel", "through", "address", "port", "timeout", "no_tunnel"}      # what to ask, and how

# With a default network, what runs without a question: the commands, or the forms of them, that only read (the
# reviews of #746). Everything else asks a person, with the network's path, and takes no --yes (a script names its
# network). Every command that takes a network is in READS or in ASKS (a test walks the parser): one added later is
# asked about until someone puts it here. When unsure, a form does not read. `g`: its positionals without the network,
# `d`: the dests of the options given.
READS = {
    "names": lambda g, d: True,                     # free names, as JSON (never given a default: NO_DEFAULT)
    "status": lambda g, d: True,                    # what the machines report
    "list": lambda g, d: True,                      # the machines and what comes next
    "show": lambda g, d: True,                      # a machine's effective settings
    "validate": lambda g, d: True,                  # checks the fleet file
    "logins": lambda g, d: True,                    # prints the services' logins
    "preview": lambda g, d: True,                   # what an apply would change, changing nothing
    "check": lambda g, d: True,                     # the name check: asks every name, changes nothing
    "history": lambda g, d: True,                   # what a machine remembers
    "disks": lambda g, d: "use" not in d or "dry_run" in d,         # a machine's disks; --use makes one a data disk
    "parts": lambda g, d: True,                     # what happens to each app when its machine stops
    "warm-standby": lambda g, d: True,              # the apps kept ready, and how old each replica is
    "masters": lambda g, d: "dry_run" in d or not {"in_use", "places", "standby", "remove_peer"} & set(d),       # these change the network
    "recovery": lambda g, d: True,                  # the readiness report
    "nbde": lambda g, d: True,                      # which Tang servers unlock which machine
    "renumber": lambda g, d: True,                  # a preview only
    "render": lambda g, d: True,                    # role scripts into the output folder here, no machine touched
    "script": lambda g, d: True,                    # prints a machine's script
    "next": lambda g, d: "dry_run" in d or not d & {"yes", "install_again"},    # a reinstall needs the right network too
    "ssh-config": lambda g, d: "write" not in d,    # prints; --write writes ~/.ssh/config.d
    "mtu": lambda g, d: "write" not in d,           # measures; --write changes the fleet file
    "backups": lambda g, d: not d & {"now", "new", "to", "restore", "start_anyway", "from_offsite"},   # the snapshots' list
    "prune": lambda g, d: "dry_run" in d,           # says what would go
    "card": lambda g, d: len(g) < 2,                # without a drive: the SD cards and USB drives there; with one it writes it
    "runbook": lambda g, d: "dry_run" in d,         # says what it would do
    # --dry-run only says, on every command that has it, also with --yes (cli.main)
    "power": lambda g, d: "dry_run" in d or "yes" not in d,         # without --yes it only says what it means
    "move": lambda g, d: "dry_run" in d or "yes" not in d,          # without --yes: the plan
    "switchover": lambda g, d: "dry_run" in d or "yes" not in d,    # without --yes: the preview
    "firmware": lambda g, d: "dry_run" in d or "yes" not in d,      # without --yes: which updates fwupd offers
    "netboot": lambda g, d: not d & {"yes", "restart", "cancel", "out", "queue", "book"}     # what it would do
                            or ("dry_run" in d and not d & {"restart", "cancel", "out", "queue", "book"}),
    "remove": lambda g, d: "dry_run" in d,          # says that it would leave
    "delete-network": lambda g, d: "dry_run" in d,
    "apply": lambda g, d: "dry_run" in d,           # the preview
    "update": lambda g, d: "dry_run" in d,          # the preview
    "rotate": lambda g, d: not g,                   # without a kind: what is due
    "sshca": lambda g, d: not g,                    # without an action: shows the SSH CA
    # = nbde; --addresses and --tunnel ask the masters. Any option that is not named here is asked about: a list of those that
    # change something lacked --pause, --at-boot and --all (backlog 578)
    "unlock": lambda g, d: d <= UNLOCK_READS and (bool(d & {"addresses", "tunnel"}) or not g),
    "compliance": lambda g, d: "checks" in d,       # the measures as JSON; else it writes documents
    "link": lambda g, d: "dry_run" in d or "ca" in d and not g,       # prints a linked network's CA certificate
    "onion": lambda g, d: not d & {"client", "remove", "new_address", "anyway"} and (not g or "show" in d),
    "access": lambda g, d: not g and not d & {"new", "add", "remove", "lan", "exit", "peers", "internet", "admin"},
    "sources": lambda g, d: (g or ["list"])[0] == "list",               # list (--check asks the repositories)
    "secrets": lambda g, d: g[:1] in (["show"], ["status"]),            # prints a password, the store's state
    "vps": lambda g, d: "dry_run" in d or g[:1] in (["list"], ["probe"]) or (g[:1] == ["snapshots"] and "delete" not in d),
    "desktop": lambda g, d: g[:1] == ["list"],
    "device": lambda g, d: g[:1] in (["seen"], ["list"]),           # its last handshake; the devices' list
    "container": lambda g, d: g[-1:] == ["logs"],   # a container's log
    "ai": lambda g, d: g[:1] in (["key"], ["models"]) or (g[:1] == ["connect"] and "apply" not in d),
    "accounts": lambda g, d: "dry_run" in d or g[:1] in (["list"], ["requests"], ["where"], ["users"]) or g[:1] == ["handover"] and len(g) == 2,
    "control": lambda g, d: (g[:1] in (["diff"], ["requests"], ["activity"], ["orders"], ["events"], ["watch"], ["persons"])
                             or (g[:1] == ["invites"] and "withdraw" not in d)
                             or (g[:1] == ["controllers"] and not d & {"remove", "person", "admin_here"})
                             or (g[:1] == ["offboard"] and "mark" not in d and ("dry_run" in d or "yes" not in d))),
}
# every form of these changes something: a machine, the network's data, a key, this computer, a file of it
ASKS = {"add", "build", "ca", "openwrt", "serve", "adopt", "take-in", "ram-watch", "connect",
        "enroll", "backup", "wake", "updates", "ring", "notify", "bundle", "ssh",
        "old-data", "remove-left"}


def reads(cmd, given, dests):
    """Whether this form of `cmd` (its canonical name) only reads: it runs on a default network without a question."""
    rule = READS.get(cmd)
    return bool(rule and rule(list(given), set(dests)))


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


def _action_slot(sub):
    """(where the action word stands among a command's positionals, whether it must be given)."""
    places = [a for a in sub._actions if not a.option_strings]
    return next(((k, a.nargs is None) for k, a in enumerate(places) if a.dest in ("action", "what", "state")), (None, False))


def action_word(words, sub):
    """The action word in `words` (words[0] is a command that takes one), by its place among the positionals, with
    the network named or left out; None when it is not there."""
    at, _needed = _action_slot(sub)
    slot, _optional = network_slot(sub)
    pos, _dests = scan(words, sub)
    given = [words[i] for i in pos]
    if slot is not None and slot < at and not (len(given) > slot and is_network(given[slot])):
        at -= 1                         # the network was left out: everything after its place stands one earlier
    return given[at] if len(given) > at else None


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
    at = pos[slot - 1] + 1 if slot else 1
    if cmd == "secrets" and first in ("autolock", "screen-watch"):
        # Both apply to every secret store on this computer, even before it knows a network.
        if not ask("kiwi-server secrets %s acts on this computer. Go on? [y/N] " % first):
            raise KiwiError("not done: kiwi-server secrets %s wants a yes at a terminal" % first)
        return words[:at] + ["-"] + words[at:]
    if optional and default_network() == (None, []):
        return words                    # build, sources: their own word on what they need (no guess either way)
    path, why = resolve(cmd)
    print("network: %s (%s)" % (where(path), why), file=sys.stderr, flush=True)
    said = said or " ".join([cmd] + [words[i] for i in pos[:slot]])     # (secrets forget, vps install)
    if not reads(sub.prog.split()[-1], [words[i] for i in pos], dests) and "yes" in dests:
        raise KiwiError("name the network to use --yes: kiwi-server %s <fleet file> … --yes (the default would be %s)"
                        % (said, where(path)))
    if not reads(sub.prog.split()[-1], [words[i] for i in pos], dests) and not ask("kiwi-server %s acts on the network %s (%s). Go on? [y/N] "
                                 % (said, where(path), why)):
        raise KiwiError("not done: kiwi-server %s on the default network %s wants a yes at a terminal, or the "
                        "network named" % (said, where(path)))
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
    sub = _subs(parser).get(head)
    cmd = sub.prog.split()[-1] if sub is not None else None     # (an old name is its command: client, desktop)
    if cmd in actionsmod.ACTIONS and (helping or (not rest and _action_slot(sub)[1])):
        given = [rest[i - 1] for i in scan([head] + rest, sub)[0]]
        # (in its place; else the first word that is one: `power off --help` without its machine)
        name = actionsmod.name_of(cmd, action_word([head] + rest, sub)) or next(filter(None, (
            actionsmod.name_of(cmd, w) for w in given)), None)
        print(actionsmod.action_help(sub, cmd, name) if name else actionsmod.command_help(cmd))
        raise Answered(0)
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
        return _machines_together(with_network(list(words), parser), parser)
    if helping:                         # (machine restart: the help of power's restart)
        return rewrite([cmd] + ([put[1]] if put else []) + [w for w in old[1:] if w in ("-h", "--help")], parser)
    old = with_network(_flags_in(old, flags), parser, said="%s %s" % (head, rest[0]))
    if put:
        index, word = put
        pos, _d = scan(old, _subs(parser)[cmd])
        if len(pos) < index:
            raise KiwiError("which machine? kiwi-server %s %s <machine>" % (head, words[1]))
        old = old[:pos[-1] + 1] + [word] + old[pos[-1] + 1:]         # (after its machines)
    return _machines_together(old, parser)


def _machines_together(words, parser):
    """`power`: its machines and what to do in one piece, the options after them. argparse ends the machines at the first
    option and takes the next one for what to do ("machine restart plum --yes fig": invalid choice)."""
    if words[:1] != ["power"] or "--" in words:
        return words
    pos, _d = scan(words, _subs(parser)["power"])
    return words[:1] + [words[i] for i in pos] + [w for i, w in enumerate(words) if i and i not in pos]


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
