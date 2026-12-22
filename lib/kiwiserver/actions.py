"""The actions of the commands that take an action word (`secrets show`, `vps install`): each with its own
arguments, its own line and its own options, so that `kiwi-server secrets show --help` says what `show` takes and
nothing of the other actions, and `kiwi-server secrets --help` lists them a line each (review of 1 December 2026,
notes cli.md, item 4).

One parser a command stays what parses: every spelling that ran before runs as before, and an option of another
action is taken and left unused, as it was. The table here is what a person reads; tests/test_cli_actions.py holds it
to the parser (every action and every option of a command is in it, and nothing that the parser does not take)."""

import argparse
import copy

# command -> (what it is about, its usage with {action} where the action word stands and {args} for the action's own)
COMMANDS = {
    "secrets": ("the secret store and the machines' passwords", "secrets {action} <network> {args}"),
    "vps": ("the servers rented at netcup", "vps {action} <network> {args}"),
    "ai": ("the local AI of a machine", "ai {action} <network> <machine> {args}"),
    "device": ("the devices on the VPN: phones, tablets, laptops, routers", "device {action} <network> {args}"),
    "toolchain": ("the build tools: butane, coreos-installer, xorriso", "toolchain {action}"),
}

# command -> action -> (its own arguments, what it does, the options that mean something for it)
ACTIONS = {
    "secrets": {
        "show": ("<machine> [setting]", "print a machine's password (no setting: their names)", ""),
        "init": ("", "secrets/ becomes the secret store, one encrypted file; its recovery key is shown once",
                 "--hybrid-keys --classic-keys"),
        "open": ("", "open the secret store into memory", "--for --password-stdin --identity"),
        "close": ("", "close the secret store", ""),
        "status": ("", "is there a secret store, is it open, which controllers open it", "--porcelain"),
        "join": ("[name]", "a controller key for this controller; prints the secrets add line that lets it in", ""),
        "add": ("<name> <key>", "a controller may open the secret store (its key: what secrets join printed there)", ""),
        "remove": ("<name>", "a controller can no longer open the secret store", ""),
        "recovery": ("", "a new recovery key, when the old one is lost", "--out --identity"),
        "password": ("", "this controller's key opens only with a password (--off: with the keyring alone)",
                     "--password-stdin --off"),
        "autolock": ("", "when this controller closes its secret stores: after --idle unused, with the screen lock",
                     "--idle --screen"),
        "admin-password": ("", "the console password into the secret store, its hash in the fleet file", ""),
        "keep": ("", "the passwords written in the fleet file into the secret store, and out of the file", ""),
        "forget": ("<machine> <setting>", "a password kept in the secret store taken out again", ""),
        "rekey": ("--hybrid", "a classic secret store rekeyed to hybrid keys",
                  "--hybrid --delete-old --password-stdin --identity --out --porcelain"),
        "copy-key": ("--identity FILE", "the key that signs network backups, for a secret store made before 2.170.0",
                     "--identity"),
        "screen-watch": ("", "", ""),
    },
    "vps": {
        "login": ("", "log in to netcup's API, in a browser", ""),
        "list": ("", "netcup's servers", "--porcelain"),
        "probe": ("<machine|server>", "what a server really is, its disk among them", "--server --porcelain"),
        "install": ("<machine>", "wipe a netcup server and install the machine's built ISO",
                    "--yes --server --output-dir"),
        "restart": ("<machine|server>", "power it off and on; nothing on the server is touched", "--server"),
        "snapshot": ("<machine|server>", "take a server snapshot while it runs", "--name --server"),
        "snapshots": ("<machine|server>", "its server snapshots (--delete NAME: remove one)",
                      "--delete --server --porcelain"),
        "revert": ("<machine|server> --name NAME", "its disk back to a server snapshot; what it wrote since is gone",
                   "--name --yes --server"),
        "rescue": ("<machine|server> --name on|off", "netcup's rescue system for a server that no longer starts",
                   "--name --yes --server"),
    },
    "ai": {
        "key": ("", "its API key into the secret store (typed, or on stdin)", ""),
        "models": ("", "the models it has, and the one that is loaded", "--porcelain"),
        "load": ("[model]", "load a model", "--model --quant --context --images --save --porcelain"),
        "connect": ("[model]", "OpenCode's settings for it (--apply: load a model and set OpenCode up here)",
                    "--apply --model --quant --context --images --local-only --top-k --no-test"),
        "bench": ("[model...]", "a benchmark of its models", "--context --top-k --porcelain"),
    },
    "device": {
        "add": ("<name>", "a device on the VPN: its WireGuard config goes to secrets/devices/",
                "--group --address --split --reuse-peer --mtu --public-key --master --ssh --qr --this-computer"),
        "remove": ("<name>", "a device off the VPN: its WireGuard key stops working", "--master --ssh --this-computer"),
        "seen": ("<name>", "when it last shook hands with each master's VPN server", "--porcelain"),
        "qr": ("<file>", "a WireGuard config as a QR code, for the Kiwi app or the WireGuard app", "--png --svg"),
    },
    "toolchain": {
        "status": ("", "which build tools are here, native or in the container image (the default)",
                   "--toolchain --image --porcelain"),
        "build": ("", "build the container image with the build tools", "--toolchain --image --verbose"),
    },
}

# the names actions had before the word list of 8 Dec 2026 (cli.NEW_ACTIONS, the other way round): both run
OLD_NAMES = {"secrets": {"unlock": "open", "lock": "close", "move-pq": "rekey"}}
# an action whose usage differs from its command's: no network to it
USAGES = {("device", "qr"): "device qr <file>", ("secrets", "autolock"): "secrets autolock -"}
# what every action takes; --quiet is every command's
EVERY = ("--quiet",)


def name_of(cmd, word):
    """An action's name in the table, for the word typed (an old name: its name now), or None."""
    word = OLD_NAMES.get(cmd, {}).get(word, word)
    return word if word in ACTIONS.get(cmd, {}) else None


def usage(cmd, action):
    args = ACTIONS[cmd][action][0]
    line = USAGES.get((cmd, action)) or COMMANDS[cmd][1].format(action=action, args=args)
    return "kiwi-server " + " ".join(line.split())


def command_help(cmd):
    """`kiwi-server secrets --help`: its actions, a line each."""
    rows = [(usage(cmd, a), what) for a, (_args, what, _opts) in ACTIONS[cmd].items() if what]
    width = max(len(u) for u, _w in rows) + 2
    out = ["kiwi-server %s: %s" % (cmd, COMMANDS[cmd][0]), ""]
    out += ["  %s%s" % (u.ljust(width), what + _old(cmd, u.split()[2])) for u, what in rows]
    out += ["", "The options of each: kiwi-server %s <action> --help" % cmd]
    if "<network>" in COMMANDS[cmd][1]:
        out[-1] += "; <network> may be left out (kiwi-server help network)"
    return "\n".join(out)


def _old(cmd, action):
    old = [o for o, new in OLD_NAMES.get(cmd, {}).items() if new == action]
    return " (old name: %s)" % ", ".join(old) if old else ""


def action_help(sub, cmd, action):
    """`kiwi-server secrets open --help`: its usage, its line, and its own options out of the command's parser `sub`."""
    _args, what, opts = ACTIONS[cmd][action]
    shown = argparse.ArgumentParser(prog="kiwi-server", add_help=False, usage=usage(cmd, action) + " [options]",
                                    description=(what + _old(cmd, action)) or None)
    for name in tuple(opts.split()) + EVERY:
        shown._add_action(copy.copy(sub._option_string_actions[name]))
    return shown.format_help().rstrip("\n")
