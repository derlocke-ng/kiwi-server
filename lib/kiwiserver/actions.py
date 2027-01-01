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
    "vps": ("the servers rented at a hosting provider", "vps {action} <network> {args}"),
    "ai": ("the local AI of a machine", "ai {action} <network> <machine> {args}"),
    "device": ("the devices on the VPN: phones, tablets, laptops, routers", "device {action} <network> {args}"),
    "toolchain": ("the build tools: butane, coreos-installer, xorriso", "toolchain {action}"),
    "control": ("the control node, and this controller's network data against its own", "control {action} <network> {args}"),
    "desktop": ("the desktops: people's computers with Kiwi Agent", "desktop {action} <network> {args}"),
    "accounts": ("the network's accounts, their invite codes and sign-up requests", "accounts <network> {action} {args}"),
    "sources": ("module sources: modules from other repositories, pinned to a commit", "sources <network> {action} {args}"),
    "container": ("one container of a machine by hand", "container <network> <machine> <container> {action}"),
    "sshca": ("the network's SSH CA: host certificates, short-lived SSH certificates", "sshca <network> {action} {args}"),
    "rotate": ("rotate keys: what is due, or one kind", "rotate <network> {action} {args}"),
    "power": ("power a machine off, or reboot it", "power <network> <machine> {action}"),
    "ring": ("a Tang server's own switch: off, it answers nobody", "ring <network> <name> {action}"),
}

# command -> action -> (its own arguments, what it does, the options that mean something for it). The action "":
# the command without an action word, where it runs so (it has no help of its own: its options are in its line)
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
        "login": ("", "log in to the provider's API: netcup in a browser, another with its API key", "--provider --dry-run"),
        "list": ("", "the servers of the account there", "--provider --porcelain"),
        "offers": ("", "what the provider rents, as its API names it", "--provider --porcelain"),
        "probe": ("<machine|server>", "what a server really is, its disk among them", "--provider --server --porcelain"),
        "install": ("<machine>", "at netcup: wipe the server and install the machine's built ISO",
                    "--yes --dry-run --server --output-dir"),
        "detach": ("<machine|server> --name NAME", "detach install media that stayed attached", "--name --dry-run --server"),
        "restart": ("<machine|server>", "power it off and on; nothing on the server is touched", "--dry-run --server"),
        "snapshot": ("<machine|server>", "take a server snapshot while it runs", "--name --dry-run --server"),
        "snapshots": ("<machine|server>", "its server snapshots (--delete NAME: remove one)",
                      "--delete --dry-run --server --porcelain"),
        "revert": ("<machine|server> --name NAME", "its disk back to a server snapshot; what it wrote since is gone",
                   "--name --yes --dry-run --server"),
        "rescue": ("<machine|server> --name on|off", "its provider's rescue system for a server that no longer starts",
                   "--name --yes --dry-run --server"),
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
                "--group --address --split --reuse-peer --mtu --public-key --master --ssh --qr --this-computer --porcelain"),
        "remove": ("<name>", "a device off the VPN: its WireGuard key stops working (old name: enroll --remove)",
                   "--master --ssh --this-computer"),
        "groups": ("<name> [group...]", "the VPN groups of a device, shown or changed; its VPN address stays", "--add --remove --porcelain"),
        "list": ("", "the devices on the VPN: VPN group, VPN address, split or full tunnel", "--porcelain --output-dir"),
        "seen": ("<name>", "when it last shook hands with each master's VPN server", "--porcelain"),
        "cut": ("<name>", "off the masters' VPN servers now, before remove takes it out of the network's data", "--undo --porcelain"),
        "qr": ("<file>", "a WireGuard config as a QR code, for the Kiwi app or the WireGuard app (old name: qr)",
               "--png --svg"),
    },
    "control": {
        "push": ("", "the network data to the control node (encrypted)",
                 "--force --keep --take-keys --dir --to --ssh --by-ssh --identity"),
        "pull": ("", "the control node's network data to this controller",
                 "--force --keep --dir --to --ssh --by-ssh --identity"),
        "diff": ("", "the network data here against the control node's", "--to --ssh --identity --porcelain --unsent"),
        "join": ("[link]", "Join as controller, with a controller invite from the control page",
                 "--name --login --address --identity --dir --force --porcelain"),
        "invite": ("", "a controller invite for one more controller: it works once, for fifteen minutes",
                   "--person --new-account --display --role --identity --porcelain"),
        "invites": ("", "the controller invites that are out (--withdraw ID: void one)",
                    "--withdraw --identity --porcelain"),
        "controllers": ("", "the controllers the control node knows (--remove NAME: remove one there)",
                        "--remove --person --admin-here --identity --porcelain"),
        "persons": ("", "who has which controllers and devices", "--identity --porcelain"),
        "me": ("", "whose this controller is, and whether it can open the control node's secret store", "--identity --porcelain"),
        "open-store": ("", "the control node's secret store, opened with this controller's key", "--identity"),
        "admins": ("", "the control page's admins, the emergency password, Controller roles",
                   "--emergency --roles --identity --porcelain"),
        "scim": ("[new|withdraw]", "the SCIM token for Entra ID and Okta: its state, a new one (shown once), none",
                 "--identity --porcelain"),
        "add": ("phone|vpn|desktop|managed <name>", "add a device or a desktop through the control node",
                "--group --manage --no-vpn --traffic --tunnel-choice --person --new-account --display --role --identity --porcelain"),
        "device": ("<name>", "a device's tunnel, full or split; may the person of a phone change it; whose it is",
                   "--traffic --tunnel-choice --person --identity --porcelain"),
        "settings": ("", "changed settings (JSON on stdin) to the control node, as its Settings saves them",
                     "--identity --porcelain"),
        "run": ("<job> [machine...]", "a job on the control node, as the control page's buttons start it",
                "--part --action --after --identity"),
        "activity": ("", "the audit log: jobs, and who did what", "--identity --porcelain"),
        "events": ("", "the control node's events as they come, a line each", "--identity"),
        "ack": ("<incident>", "acknowledge an incident the control node told", "--identity"),
        "order": ("<machine> update|held|again|restart|start|stop [container]", "a job for a machine agent", "--identity"),
        "orders": ("<machine>", "the jobs a machine agent has", "--identity --porcelain"),
        "ring": ("", "the control node's own Tang servers: where each answers, as JSON", "--to"),
        "requests": ("", "who asks to join as controller through the synced folder", "--dir --porcelain"),
        "accept": ("<name>", "that controller may open the network data: compare its key's fingerprint (a synced folder)",
                   "--dir --fingerprint"),
        "deny": ("<name>", "that controller is denied (a synced folder)", "--dir"),
        "spare": ("[machine|off]", "the spare control node: which machine it is and how old its data is; set or end it",
                  "--identity --porcelain --gone"),
        "offboard": ("[name]", "a person leaves: access ends, keys are rotated (without --yes: only listed)",
                     "--yes --dry-run --only --over --last --mark --identity --porcelain"),
        "former": ("[--remove name]", "the control page's names from before that desktops still use; --remove ends one",
                   "--remove --yes --identity --porcelain"),
        "publish": ("[--remove name,name]", "a network restored from a network backup reaches the machines (without --yes: only shown)",
                    "--remove --yes --identity --porcelain"),
        "take-over": ("", "the spare becomes the control node: network password, controller key or recovery key",
                      "--force --identity"),
        "new-password": ("", "a new network password for a forgotten one, with the recovery key (asked for, or on stdin)", "--identity"),
        "credential-reset": ("[ask|confirm|stop|finish]", "network password and recovery key both lost: new ones after 24 hours",
                             "--identity --porcelain"),
        "emergency-logins": ("[mine|not-mine|dismiss ID]", "emergency logins that nobody confirmed", "--identity --porcelain"),
        "joins": ("[allow|refuse|not-me DEVICE [FINGERPRINT] | again ACCOUNT]", "devices that ask to join by a login, and those that did lately", "--identity --porcelain"),
        "charge": ("register|look|hand|undo|finish|swap|forget", "the control node's own steps of a takeover",
                   "--name --force --dir --ssh"),
        "spare-send": ("", "the control node's own step: its data to the spare, every minute", ""),
    },
    "desktop": {
        "add": ("<name>", "a desktop: a person's computer with Kiwi Agent, which reports to the control node",
                "--vpn --tunnel --tunnel-choice --managed --group --porcelain"),
        "list": ("", "the desktops and what they report", "--porcelain"),
        "set": ("<name> KEY=VALUE...", "its settings, as its Settings on the control page", ""),
        "invite": ("<name>", "its one-time shell command for a computer without kiwi-server (or --link, --code)",
                   "--link --code"),
        "install": ("<name> --here|--ssh USER@ADDR", "Kiwi Agent onto this computer, or onto another over SSH",
                    "--here --ssh"),
        "iso": ("<name>", "its install media: the desktop joins at its first start",
                "--system --container --base --output --days --keymap --timezone --luks-password-file --admin-key "
                "--cache --toolchain --image --verbose"),
        "remove": ("<name>", "unenroll it: its reports are refused, its place on the VPN is gone", "--ssh --logins"),
        "policy": ("<name>", "its Clevis policy, as JSON", ""),
        "joined": ("<name>", "", ""),
    },
    "accounts": {
        "factors": ("[sums]", "is a second factor required, and which admins have one, as JSON", "--to --ssh"),
        "login": ("<name>", "did its login take the second factor the rule asks for, and which password it has, as JSON", "--to --ssh"),
        "list": ("", "List the accounts as JSON and report unused sign-in clients.", "--public --to --ssh"),
        "create": ("<name> [display name] [mail]", "a new account; prints the link that sets its password", "--public --dry-run --to --ssh"),
        "link": ("<name>", "a new link for an account (a lost password)", "--no-tell --public --dry-run --to --ssh"),
        "update": ("<name> <display name> [mail]", "its display name and email address", "--dry-run --to --ssh"),
        "disable": ("<name>", "it may no longer log in", "--public --dry-run --to --ssh"),
        "enable": ("<name>", "it may log in again", "--public --dry-run --to --ssh"),
        "delete": ("<name>", "delete an account", "--public --dry-run --to --ssh"),
        "groups": ("", "the groups with their members, as JSON", "--to --ssh"),
        "group": ("<group> make|delete|add|remove [name...]", "a group made or deleted; accounts into or out of it",
                  "--dry-run --to --ssh"),
        "member": ("<group> <name> on|off", "whether the account is in a group", "--dry-run --to --ssh"),
        "members": ("<group>", "who is in a group, as JSON", "--to --ssh"),
        "role": ("<name> admin|operator|viewer|none", "the account's role on the control page", "--dry-run --to --ssh"),
        "jabber": ("<name> on|off", "whether XMPP takes this account", "--dry-run --to --ssh"),
        "desktop": ("<name> on|off", "whether it may log in to the managed desktops", "--dry-run --to --ssh"),
        "invite": ("", "an invite code for the sign-up page", "--uses --days --note --jabber --public --dry-run --to --ssh"),
        "invites": ("", "the invite codes that are out", "--jabber --public --to --ssh"),
        "revoke": ("<code>", "void an invite code", "--jabber --public --dry-run --to --ssh"),
        "requests": ("", "the sign-up requests", "--jabber --public --to --ssh"),
        "accept": ("<request>", "accept a sign-up request", "--jabber --public --dry-run --to --ssh"),
        "deny": ("<request>", "deny a sign-up request", "--jabber --public --dry-run --to --ssh"),
        "connect": ("<machine> [app]", "an app signs people in with the network's accounts (single sign-on)",
                    "--public --dry-run --to --ssh"),
        "users": ("<app@machine>", "the users an app has of its own beside the accounts', as JSON", "--to --ssh"),
        "join": ("<app@machine> <user=account>", "the account takes over that user of the app's own", "--dry-run --to --ssh"),
        "import": ("<file.csv>", "accounts from a CSV file: name, display name, groups", "--dry-run --to --ssh"),
        "access": ("", "end what disabled accounts can still do in the apps; what is left, as JSON",
                   "--public --dry-run --to --ssh"),
        "where": ("<name>", "where a person has data, as JSON", "--to --ssh"),
        "handover": ("<name> [app@machine person]", "what they own in the apps, or: that app's things to somebody else", "--dry-run --ssh"),
        "erase": ("<name>", "their data erased and their account deleted, with --yes (without: where they have data)",
                  "--yes --only --dry-run --to --ssh"),
        "export": ("<name>", "what the apps keep of a person, as one AES-256 zip",
                   "--out --only --password-stdin --dry-run --to --ssh"),
    },
    "sources": {
        "list": ("", "the module sources (the default; --check: ask each repository for its newest version)",
                 "--check --porcelain"),
        "add": ("<link>", "a module source, pinned to its commit of now (--path FOLDER: a folder here instead)",
                "--ref --name --path"),
        "update": ("<name>", "pin it to its repository's newest commit", "--ref"),
        "remove": ("<name>", "take it out", ""),
        "new": ("<folder>", "a folder with an example module, to write your own", "--name"),
    },
    "container": {
        "restart": ("", "restart it", "--ssh"),
        "stop": ("", "stop it", "--ssh"),
        "start": ("", "start it", "--ssh"),
        "logs": ("", "its last lines of log", "--lines --raw --save --ssh"),
        "start-anyway": ("", "start an app that waits for its warm standby's word after a restart, without it", "--ssh"),
        "go-back": ("", "back to its previous image, where its update kept a failing new one", "--ssh"),
        "forget": ("", "drop that note: the next update takes the newest image", "--ssh"),
    },
    "sshca": {
        "": ("", "the SSH CA, its fingerprint and the names it is trusted for", ""),
        "sign": ("<key>", "sign an SSH public key: a short-lived SSH certificate", "--user --days"),
        "trust": ("", "trust the SSH CA on this computer (~/.ssh/known_hosts)", "--known-hosts"),
    },
    "rotate": {
        "": ("", "what can be rotated, and what is due (--porcelain: as JSON)", "--porcelain"),
        "ssh": ("[machine...]", "the admin SSH key and the SSH CA", "--skip --why"),
        "seed": ("[machine...]", "the service secrets that a restart can change", "--skip --why --again"),
        "machine-key": ("[machine...]", "the machines' own WireGuard keys: each new one is made on the machine", "--skip --why"),
        "ring": ("<name>|all [machine...]", "the Tang keys of a Tang server, and every disk bound to it bound again",
                 "--skip --why"),
        "ca": ("", "a new CA beside the old one; both are trusted until --finish",
               "--key-type --finish --undo --skip --why --tell"),
        "wireguard": ("<master>", "a master's WireGuard key: announced, then --switch, then --finish",
                      "--switch --anyway --named --finish --back --cancel --skip --why --tell"),
        "vpn-key": ("<master>", "the same as wireguard", "--switch --anyway --named --finish --back --cancel --skip --why --tell"),
        "luks": ("<machine...>", "a new LUKS password for its disk, the old one out", "--own --anew"),
        "tang": ("<machine...>", "a new Tang key for these machines, PCs or laptops alone, their disks bound to it", ""),
    },
    "power": {
        "off": ("", "power it off (without --yes: only say what that means)", "--yes --dry-run --ssh --porcelain"),
        "restart": ("", "reboot it, or several in turn (without --yes: only say what that means)", "--yes --dry-run --self-unlock --no-unlock --ssh --porcelain"),
    },
    "ring": {
        "off": ("", "the Tang server answers nobody: its machines wait for Unlock disk", ""),
        "on": ("", "the Tang server answers as its machines' At boot says", ""),
        "public": ("", "Publicly available: laptops away from home reach it through a master", ""),
        "private": ("", "...no longer", ""),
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
    "device": {"fleet": "qr", "name": "add remove", "more": "groups"},
    "control": {"link": "join accept deny run ack order orders add scim spare credential-reset emergency-logins joins",
                "more": "run order add credential-reset emergency-logins joins"},
    "desktop": {"name": "add set invite install iso remove policy joined", "values": "set"},
    "sources": {"fleet": "list add update remove"},
    "container": {"name": "restart stop start logs go-back forget"},
    "sshca": {"key": "sign"},
    "rotate": {"hosts": "ssh seed machine-key ring wireguard vpn-key luks tang"},
    "ring": {"ring": "off on public private"},
}
ACTION_WORD = ("action", "what", "state")       # the parser's names for the action word

# the names actions had before the word list of 8 Dec 2026 (cli.NEW_ACTIONS, the other way round): both run
OLD_NAMES = {"secrets": {"unlock": "open", "lock": "close", "move-pq": "rekey"}, "control": {"watch": "events"}}
# an action whose usage differs from its command's: no network to it
USAGES = {("device", "qr"): "device qr <file>", ("secrets", "autolock"): "secrets autolock -",
          ("sources", "new"): "sources new <folder>"}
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
