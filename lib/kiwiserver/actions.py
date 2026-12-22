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
    "control": ("the control node, and this controller's network data against its own", "control {action} <network> {args}"),
    "desktop": ("the desktops: people's computers with Kiwi Agent", "desktop {action} <network> {args}"),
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
        "add": ("<name>", "a device on the VPN: its WireGuard config goes to secrets/devices/ (old name: enroll)",
                "--group --address --split --reuse-peer --mtu --public-key --master --ssh --qr --this-computer"),
        "remove": ("<name>", "a device off the VPN: its WireGuard key stops working (old name: enroll --remove)",
                   "--master --ssh --this-computer"),
        "seen": ("<name>", "when it last shook hands with each master's VPN server", "--porcelain"),
        "qr": ("<file>", "a WireGuard config as a QR code, for the Kiwi app or the WireGuard app (old name: qr)",
               "--png --svg"),
    },
    "control": {
        "push": ("", "the network data to the control node (encrypted)",
                 "--force --keep --dir --to --ssh --by-ssh --identity"),
        "pull": ("", "the control node's network data to this controller",
                 "--force --keep --dir --to --ssh --by-ssh --identity"),
        "diff": ("", "the network data here against the control node's", "--to --ssh --identity --porcelain"),
        "join": ("[link]", "Join as controller, with a controller invite from the control page",
                 "--name --address --identity --dir --force"),
        "invite": ("", "a controller invite for one more controller: it works once, for fifteen minutes",
                   "--identity --porcelain"),
        "invites": ("", "the controller invites that are out (--withdraw ID: void one)",
                    "--withdraw --identity --porcelain"),
        "controllers": ("", "the controllers the control node knows (--remove NAME: remove one there)",
                        "--remove --person --identity --porcelain"),
        "admins": ("", "the control page's admins, and whether the network password is for emergencies only",
                   "--emergency --identity --porcelain"),
        "scim": ("[new|withdraw]", "the SCIM token for Entra ID and Okta: its state, a new one (shown once), none",
                 "--identity --porcelain"),
        "add": ("phone|vpn|desktop|managed <name>", "add a device or a desktop through the control node",
                "--group --manage --traffic --identity --porcelain"),
        "settings": ("", "changed settings (JSON on stdin) to the control node, as its Settings saves them",
                     "--identity --porcelain"),
        "run": ("<job> [machine...]", "a job on the control node, as the control page's buttons start it",
                "--part --action --identity"),
        "activity": ("", "the audit log: jobs, and who did what", "--identity --porcelain"),
        "events": ("", "the control node's events as they come, a line each", "--identity"),
        "ack": ("<incident>", "acknowledge an incident the control node told", "--identity"),
        "order": ("<machine> update|restart|start|stop [container]", "a job for a machine agent", "--identity"),
        "orders": ("<machine>", "the jobs a machine agent has", "--identity --porcelain"),
        "ring": ("", "the control node's own Tang servers: where each answers, as JSON", "--to"),
        "requests": ("", "who asks to join as controller through the synced folder", "--dir --porcelain"),
        "accept": ("<name>", "that controller may open the network data (a synced folder)", "--dir"),
        "deny": ("<name>", "that controller is denied (a synced folder)", "--dir"),
    },
    "desktop": {
        "add": ("<name>", "a desktop: a person's computer with Kiwi Agent, which reports to the control node",
                "--vpn --full --managed --group --porcelain"),
        "list": ("", "the desktops and what they report", "--porcelain"),
        "set": ("<name> KEY=VALUE...", "its settings, as its Settings on the control page", ""),
        "invite": ("<name>", "its one-time shell command for a computer without kiwi-server (or --link, --code)",
                   "--link --code"),
        "install": ("<name> --here|--ssh USER@ADDR", "Kiwi Agent onto this computer, or onto another over SSH",
                    "--here --ssh"),
        "iso": ("<name>", "its install media: the desktop joins at its first start",
                "--system --container --base --output --days --keymap --timezone --luks-password-file --admin-key "
                "--cache --toolchain --image --verbose"),
        "remove": ("<name>", "unenroll it: its reports are refused, its place on the VPN is gone", "--ssh"),
        "policy": ("<name>", "its Clevis policy, as JSON", ""),
        "joined": ("<name>", "", ""),
    },
    "toolchain": {
        "status": ("", "which build tools are here, native or in the container image (the default)",
                   "--toolchain --image --porcelain"),
        "build": ("", "build the container image with the build tools", "--toolchain --image --verbose"),
    },
}

# command -> an argument of its parser that has a text -> the actions that take it: their help shows the text (the
# parser's own, as the options'). The action word's own text is not shown: it is the list of the actions.
ARGUMENTS = {
    "secrets": {"setting": "show forget"},
    "vps": {"target": "probe install restart snapshot snapshots revert rescue"},
    "ai": {"models": "load connect bench"},
    "device": {"fleet": "qr", "name": "add remove"},
    "control": {"link": "join accept deny run ack order orders add scim", "more": "run order add"},
    "desktop": {"name": "add set invite install iso remove policy joined", "values": "set"},
    "sources": {"fleet": "list add update remove"},
    "container": {"name": "restart stop start logs go-back forget"},
    "sshca": {"key": "sign"},
    "rotate": {"hosts": "ssh seed ring wireguard vpn-key luks"},
    "ring": {"ring": "off on window"},
}
ACTION_WORD = ("action", "what", "state")       # the parser's names for the action word

# the names actions had before the word list of 8 Dec 2026 (cli.NEW_ACTIONS, the other way round): both run
OLD_NAMES = {"secrets": {"unlock": "open", "lock": "close", "move-pq": "rekey"}, "control": {"watch": "events"}}
# an action whose usage differs from its command's: no network to it
USAGES = {("device", "qr"): "device qr <file>", ("secrets", "autolock"): "secrets autolock -"}
# what every action takes; --quiet is every command's
EVERY = ("--quiet",)
WIDE = 46       # a usage up to this long has its line beside it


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
    rows = [(usage(cmd, a), what + _old(cmd, a)) for a, (_args, what, _opts) in ACTIONS[cmd].items() if what]
    width = min(max(len(u) for u, _w in rows), WIDE) + 2
    out = ["kiwi-server %s: %s" % (cmd, COMMANDS[cmd][0]), ""]
    for u, what in rows:            # a long usage: its line below it, as in kiwi-server help all
        out += ["  %s%s" % (u.ljust(width), what)] if len(u) + 2 <= width else ["  " + u, "  %s%s" % (" " * width, what)]
    out += ["", "The options of each: kiwi-server %s <action> --help" % cmd]
    if "<network>" in COMMANDS[cmd][1]:
        out[-1] += "; <network> may be left out (kiwi-server help network)"
    return "\n".join(out)


def _old(cmd, action):
    old = [o for o, new in OLD_NAMES.get(cmd, {}).items() if new == action]
    return " (old name: %s)" % ", ".join(old) if old else ""


def _arguments(sub, cmd, action):
    """The arguments of the command's parser whose text this action shows (ARGUMENTS), each under the word that the
    action's usage has in its place (control run: the parser's `link` is <job>)."""
    words, skip = [], False
    for w in usage(cmd, action).split()[2:]:
        if skip or w in ("<network>", "-"):
            skip = False
        elif w.startswith("-"):                 # an option in the usage, and its value when it takes one
            opt = sub._option_string_actions.get(w.split("|")[0])
            skip = opt is not None and opt.nargs != 0
        else:
            words.append("".join(c for c in w if c not in "<>[]"))
    if action in words:
        words.remove(action)
    takes = {dest: names.split() for dest, names in ARGUMENTS.get(cmd, {}).items()}
    out, at = [], 0
    for a in sub._actions:
        if a.option_strings or a.dest in ACTION_WORD:
            continue
        if a.dest == "fleet":                   # (where a file stands in the network's place: device qr <file>)
            word = words[0] if (cmd, action) in USAGES and words else "network"
        else:
            word = words[at] if at < len(words) else a.metavar or a.dest
            at += 1
        if a.help and action in takes.get(a.dest, ()):
            shown = copy.copy(a)
            shown.metavar = word
            out.append(shown)
    return out


def action_help(sub, cmd, action):
    """`kiwi-server secrets open --help`: its usage, its line, the arguments that have a text, and its own options, out
    of the command's parser `sub`."""
    _args, what, opts = ACTIONS[cmd][action]
    shown = argparse.ArgumentParser(prog="kiwi-server", add_help=False, usage=usage(cmd, action) + " [options]",
                                    description=(what + _old(cmd, action)) or None)
    shown._positionals.title = "arguments"
    for a in _arguments(sub, cmd, action):
        shown._add_action(a)
    for name in tuple(opts.split()) + EVERY:
        shown._add_action(copy.copy(sub._option_string_actions[name]))
    return shown.format_help().rstrip("\n")
