"""The sign-ins an app left behind. Only completed applies, moves and removals put a name
on this list. The proof that a client is ours stays in the secret store until Kanidm answers."""
import json
import os
import re

from . import config, fleetstate, people, recovery, remote, roles, store, util

LEFT = "oauth_left"     # machine/app[/public] -> new, waiting, list of machines still using it, kept, or back/provider (reconnect)
KEY = re.compile(r"[a-z0-9][a-z0-9-]*/[a-z][a-z0-9_-]*(/public)?")
LATER = "Kiwi will try again to remove the app's old sign-in."
AWAY = "The accounts did not answer. Sign-in for %s on %s is set up at its next Apply."
KEPT = "The saved sign-in for %s on %s does not match the client Kiwi made. Kiwi left it alone."


def script(public):
    module = people.KINDS[public][1]
    return "S=$(ls /home/*/docker/kiwi/%s.sh /var/home/*/docker/kiwi/%s.sh 2>/dev/null | head -1); " % (module, module)


def key(name, app, public):
    return name + "/" + app + ("/public" if public else "")


def connections(ms):
    from . import cli
    apps = set(cli.CONNECTABLE) | {m.name for m in ms.modules.values() if getattr(m, "accounts", None)}
    for app in sorted(apps):
        yield app, False
        if app in cli.PUBLIC_CALLBACKS:
            yield app, True


def _control(name, app):
    # The running control node reads both clients directly, even during a change of its settings.
    return app in ("control", "control-page") and name == os.environ.get("KIWI_CONTROL_HOST")


def left(fleet, ms, name, modules=(), part=None):
    """Files for one machine, excluding apps in its completed apply. A move ends only its own part."""
    from . import cli
    if not os.path.isdir(fleet.resolve_path("secrets/accounts")):
        return []
    return [key(name, app, public) for app, public in connections(ms)
            if not _control(name, app) and cli.SSO_MODULE.get(app, app) not in modules and part in (None, cli.SSO_MODULE.get(app, app))
            and os.path.isfile(cli.accounts_file(fleet, name, app, public))]


def fingerprints(fleet, name, keys):
    """The agent may report an old apply after a new client has taken the same name.
    Only a checksum goes with the other checksums of the pieces. No secret goes in the record."""
    from . import cli
    out = {}
    for k in keys:
        if KEY.fullmatch(k) and k.startswith(name + "/"):
            _, app, *extra = k.split("/")
            path = cli.accounts_file(fleet, name, app, bool(extra))
            if os.path.isfile(path) and not os.path.islink(path):
                out[k] = util.sha256_file(path)
    return out


def _back(status):
    return isinstance(status, str) and status.startswith("back/")


def watches(state, name):
    return any(isinstance(users, list) and name in users for users in (state.get(LEFT) or {}).values())


def applied(state, name, keys):
    """Only a successful Apply or removing the machine releases its previous sign-ins.
    In particular, changing the client on a move does not mean the new one works yet."""
    for k, users in (state.get(LEFT) or {}).items():
        if isinstance(users, list) and name in users:
            # An empty list means check again. A move back may have returned this very client to its owner.
            state[LEFT][k] = [n for n in users if n != name]

    for k in keys:
        status = state.setdefault(LEFT, {}).get(k)
        if not status or _back(status):
            state[LEFT][k] = "new"


def forget_machine(state, name, keys):
    # A machine added later under this name does not inherit the removed one's choice of sign-ins.
    for k, status in list((state.get(LEFT) or {}).items()):
        if k.startswith(name + "/") and _back(status):
            del state[LEFT][k]
    applied(state, name, keys)


def _mark(fleet, k, status):
    def change(state):
        if status:
            state.setdefault(LEFT, {})[k] = status
        else:
            (state.get(LEFT) or {}).pop(k, None)
            if not state.get(LEFT):
                state.pop(LEFT, None)
    fleetstate.change(fleet.dir, change)


def _read(path):
    if not os.path.isfile(path):
        return {}
    try:
        data = json.loads(util.read_text(path))
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def used(fleet, hosts, ms, public, skip=None):
    """Count both the files Apply uses and clients set by hand. A move can keep the old name."""
    from . import cli
    field = people.KINDS[public][2]
    clients = {}
    ended = (fleetstate.read(fleet.dir).get(LEFT) or {}) if skip else {}
    for h in hosts.values():
        for app in h.modules:
            value = (h.module_settings.get(app) or {}).get(field)
            if isinstance(value, str) and value:
                clients.setdefault(value, set()).add(h.name)
        for app, outside in connections(ms):
            if outside != public:
                continue
            if not _control(h.name, app) and cli.SSO_MODULE.get(app, app) not in h.modules:
                # The settings can be ahead of the machine. Keep its file in the count until it confirms. (A file beside `back` came
                # after that one was removed: a move brought it, and the machine may run with it.)
                was = ended.get(key(h.name, app, public))
                if not skip or was is not None and not _back(was):
                    continue
            path = cli.accounts_file(fleet, h.name, app, public)
            if path != skip:
                value = _read(path).get("client")
                if isinstance(value, str):
                    clients.setdefault(value, set()).add(h.name)
    return clients


def _issuer(h, public):
    module = people.KINDS[public][1]
    return "https://%s/oauth2/openid/" % (h.module_settings[module].get("accounts_hostname") or "id." + h.hostname)


def confirmed(answer, provider, public, client):
    """Only these known identifiers may return to a caller, even if the script gave an unexpected reply."""
    return (isinstance(answer, dict) and answer.get("client") == client
            and answer.get("issuer") == _issuer(provider, public) + client
            and isinstance(answer.get("secret"), str) and bool(answer["secret"].strip()) and "\n" not in answer["secret"])


def _provider(hosts, public, issuer, previous=""):
    module = people.KINDS[public][1]
    found = [h for h in hosts.values() if module in h.modules and not h.standby_of]
    if not found:
        return None
    if len(found) > 1:
        found = [h for h in found if previous == h.name or issuer.startswith(_issuer(h, public))]
        if len(found) != 1:
            raise util.KiwiError("Kiwi could not tell which machine holds the accounts.")
    return found[0]


def _remove(fleet, hosts, ms, name, app, public, sync=None):
    from . import cli
    path = cli.accounts_file(fleet, name, app, public)
    provider = None
    if os.path.isfile(path):
        saved = _read(path)
        client = app + "-" + name
        secret, issuer = saved.get("secret"), saved.get("issuer", "")
        if (os.path.islink(path) or not re.fullmatch("[a-z][a-z0-9_-]{1,31}", client) or saved.get("client") != client
                or not isinstance(issuer, str) or issuer and not issuer.endswith("/oauth2/openid/" + client)
                or not isinstance(secret, str) or not secret.strip() or "\n" in secret):
            return "kept"
        users = used(fleet, hosts, ms, public, skip=path).get(client)
        if users:
            return sorted(users)
        provider = _provider(hosts, public, issuer)
        if provider is not None:
            if issuer and not confirmed(saved, provider, public, client):
                return "kept"
            cmd = script(public) + 'KIWI_CHECK_CLIENT=1 sh "$S" oauth-delete ' + client
            result = json.loads(remote.run(remote.reach(provider, None), cmd, (secret + "\n").encode(), timeout=45))
            if result == dict(client=client, deleted=False, kept=True):
                return "kept"
            if (not isinstance(result, dict) or set(result) != {"client", "deleted"}
                    or result["client"] != client or type(result["deleted"]) is not bool):
                return "waiting"
        if os.path.islink(path) or _read(path) != saved:
            return "kept"       # a move or a restore has since put a different sign-in there
        os.remove(path)
    # A restart must not bring the file back after the note is cleared.
    (sync or store.Store.for_fleet(fleet.path).sync)()
    return "back/" + (provider.name if provider else "") if name in hosts else None


def pending(state, retry=True):
    return any(s == "new" or s == [] or retry and s == "waiting" for s in (state.get(LEFT) or {}).values())


def settle(fleet, tell=util.warn, sync=None):
    """Retry only recorded departures. No error or reply from a remote command reaches the log. `sync`: how the control node writes
    its store. Never while a push is kept out: this asks another machine."""
    from . import cli
    if not pending(fleetstate.read(fleet.dir)):
        return
    with util.dir_lock(fleet.resolve_path("secrets/accounts"), None):
        todo = fleetstate.read(fleet.dir).get(LEFT) or {}
        fleet = config.Fleet.load(fleet.path)
        cli.ssh_configure(fleet)
        ms = cli.modset(fleet)
        hosts = recovery._resolved(fleet, roles.discover(), ms)
        told, away = False, set()       # (accounts that did not answer are not asked once more for each client)
        for k, was in todo.items():
            if was not in ("new", "waiting", []) or not KEY.fullmatch(k):
                continue
            name, app, *extra = k.split("/")
            if _control(name, app) or name in hosts and cli.SSO_MODULE.get(app, app) in hosts[name].modules:
                if was == []:
                    _mark(fleet, k, None)   # back with the original client, which was never revoked
                continue        # added again: reconnect before rendering it
            try:
                ask = len(hosts) == len(fleet.hosts) and bool(extra) not in away
                status = _remove(fleet, hosts, ms, name, app, bool(extra), sync) if ask else "waiting"
            except (util.KiwiError, OSError, ValueError):
                status = "waiting"
                away.add(bool(extra))
            if status != was:
                _mark(fleet, k, status)
                if status == "kept":
                    util.warn(KEPT % (app, name))
                elif status == "waiting" and not told:
                    tell(LATER)
                    told = True


def connected(fleet, name, app, public):
    k = key(name, app, public)
    if k in (fleetstate.read(fleet.dir).get(LEFT) or {}):
        store.Store.for_fleet(fleet.path).sync()
        _mark(fleet, k, None)


def before_connect(fleet, ms, target, app, public):
    """An app that comes back while its old sign-in still waits for removal: that one goes first, so that its secret ends with it."""
    k = key(target.name, app, public)
    status = (fleetstate.read(fleet.dir).get(LEFT) or {}).get(k)
    if not status or isinstance(status, list) or status == "kept" or _back(status):
        return
    now = config.Fleet.load(fleet.path)
    hosts = recovery._resolved(now, roles.discover(), ms)
    try:
        status = _remove(now, hosts, ms, target.name, app, public) if len(hosts) == len(now.hosts) else "waiting"
    except (util.KiwiError, OSError, ValueError):
        status = "waiting"
    if not _back(status):
        raise util.KiwiError("Kiwi could not remove the old sign-in for %s on %s." % (app, target.name))
    _mark(fleet, k, status)


def _returned(fleet, ms, target):
    """(app, public, how its last one ended, what is saved) of each app that is back on `target` and has no sign-in of its own yet."""
    from . import cli
    todo = fleetstate.read(fleet.dir).get(LEFT) or {}
    for app, public in connections(ms) if todo else ():
        real = cli.SSO_MODULE.get(app, app)
        status = todo.get(key(target.name, app, public))
        if not status or isinstance(status, list) or status == "kept" or real not in target.modules:
            continue
        if (target.module_settings.get(real) or {}).get(people.KINDS[public][2]):
            continue
        saved = _read(cli.accounts_file(fleet, target.name, app, public))
        if saved and (_back(status) or saved.get("client") != app + "-" + target.name):
            continue    # a sign-in arrived with a move
        yield app, public, status, saved


def returned(fleet):
    """Is there an app that got its bundle without a sign-in, since the accounts were away then?"""
    if not any(_back(s) or s in ("new", "waiting", []) for s in (fleetstate.read(fleet.dir).get(LEFT) or {}).values()):
        return False
    from . import cli
    ms = cli.modset(fleet)
    return any(True for h in recovery._resolved(fleet, roles.discover(), ms).values() for _ in _returned(fleet, ms, h))


def reconnect(fleet, ms, target):
    """An app removed and added again needs a working login in the very first stack it gets."""
    from . import cli
    for app, public, status, saved in list(_returned(fleet, ms, target)):
        hosts = recovery._resolved(config.Fleet.load(fleet.path), roles.discover(), ms)
        try:
            provider = _provider(hosts, public, saved.get("issuer") or "", status.partition("/")[2])
            if provider:
                cli.connect_account(fleet, ms, provider, target, app, public)
        except (util.KiwiError, OSError, ValueError):   # the accounts are away: the app itself starts all the same
            util.warn(AWAY % (app, target.name))


def restored(fleet, host, parts, tgt):
    """These apps keep the client secret in the database that just came back from backup.
    Run the same service that sets it after Apply, with the current machine's own files."""
    from . import cli
    for app in sorted({"cloud", "immich"}.intersection(parts)):
        if any(os.path.isfile(cli.accounts_file(fleet, host.name, app, public)) for public in (False, True)):
            try:        # (its data is back: a sign-in that takes longer, or accounts that are away, make no restore or move fail)
                remote.run(tgt, "timeout 120 systemctl restart kn-%s-accounts.service" % app)
            except util.KiwiError:
                util.warn("Kiwi restored %s on %s. Apply its settings again to set up sign-in." % (app, host.name))


def report(fleet, ms, provider, public, ssh):
    """Keep 'accounts list' JSON compatible. A matching name is a hint, never permission to delete."""
    try:
        cmd = script(public) + 'sudo sh "$S" oauth-list'
        names = json.loads(remote.run(remote.reach(provider, ssh), cmd, timeout=45))
        if not isinstance(names, list):
            return
        prefixes = tuple(app + "-" for app, outside in connections(ms) if outside == public)
        clients = used(fleet, fleet.hosts, ms, public)
        for name in sorted(set(names) - clients.keys()):
            if (isinstance(name, str) and len(name) <= 32 and any(
                    name.startswith(p) and re.fullmatch("[a-z0-9][a-z0-9-]*", name[len(p):]) for p in prefixes)):
                util.warn("No app uses the sign-in client %s." % name)
    except (util.KiwiError, OSError, ValueError, TypeError):
        util.warn("Kiwi could not check which sign-in clients are unused.")
