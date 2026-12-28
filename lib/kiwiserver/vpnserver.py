"""The hands on a master's VPN server over SSH, for plain WireGuard and wg-easy alike: its files put there whole, the server
started again, and the question which WireGuard key it runs with and which one it starts with again (ask).

Its files hold the master's private key and every peer. A part of one (a connection that ended, a full disk) starts no VPN server, and
the machines that reach the network through it cannot be told: so a file arrives beside its place, is counted, brought onto the disk
and only then renamed."""
import base64
import json
import re
import shlex
import subprocess

from . import remote, wgeasy
from .util import KiwiError

# the container runtime and the VPN server's container on this machine, as kiwi-stack has them: $rt and $c
ENV_SH = """e=${KIWI_STACK_ENV:-/etc/kiwi-server/stack.env}
[ -f "$e" ] && . "$e"
rt=${STACK_RUNTIME:-podman} c=${STACK_PREFIX:-km}-vpn-server
"""
# started again (after ENV_SH). systemd leaves one alone that does not run: a standby master's stands still until it takes over
RESTART_SH = """systemctl try-restart "$c.service" 2>/dev/null || "$rt" restart "$c" >/dev/null 2>&1 || true
"""


def take_sh(*files):
    """sh: stdin is these files ([(path, its size)], in one folder, one behind the other); each goes into a file of its own beside its
    place ($n1, $n2), on the disk. One that is not whole ends the script with nothing changed. From here on nobody else puts files into
    that folder, until LET_GO_SH or the script's end."""
    folder = shlex.quote(files[0][0].rsplit("/", 1)[0])
    out = ["n1= n2= d=%s" % folder, 'mkdir -p "$d" || exit 1', "umask 077",       # (the folder as everyone's: only the files are secret)
           "trap 'rm -f \"$n1\" \"$n2\"' EXIT", "trap 'exit 1' HUP INT TERM"]
    for i, (path, size) in enumerate(files, 1):
        out += ["n%d=$(mktemp %s) || exit 1" % (i, shlex.quote(path + ".XXXXXX")),
                '%s > "$n%d" || exit 1' % ("cat" if i == len(files) else "head -c %d" % size, i),
                '[ "$(wc -c < "$n%d")" -eq %d ] || { echo "only a part of the VPN server\'s files arrived: they stay as they were" >&2; exit 1; }'
                % (i, size),
                'sync "$n%d" || exit 1' % i]
    out += ['exec 9< "$d"', 'flock -w 30 9 || { echo "something else is writing the VPN server\'s files" >&2; exit 1; }']
    return "\n".join(out) + "\n"


def same_sh(path, n=1):
    """sh: whether the file there has what take_sh brought ($n1, or $n2) already (no cmp: not on every machine)."""
    q = shlex.quote(path)
    return '{ s=$(sha256sum < "$n%d") && [ -f %s ] && [ "$s" = "$(sha256sum < %s)" ]; }' % (n, q, q)


def put_sh(path, n=1, as_it_was=False):
    """sh: the file take_sh brought ($n1, or $n2) into its place. `as_it_was`: with the mode of the one there."""
    q = shlex.quote(path)
    mode = '{ chmod --reference=%s "$n%d" 2>/dev/null || chmod 600 "$n%d"; } && ' % (q, n, n) if as_it_was else ""
    return mode + 'mv "$n%d" %s || exit 1\n' % (n, q)


# the renames on the disk too, and the folder free again: before anything is started, which would keep it
LET_GO_SH = """sync "$d" 2>/dev/null || sync
exec 9<&-
"""


# every answer on a line of its own that begins with vpn-server; one that does not come is not known. The files as they are, for a real
# parser: the first privateKey in a wg0.json may be a client's
_ASK_SH = ENV_SH + """on=unknown key=
if names=$(timeout -k 2 20 "$rt" ps --format '{{.Names}}' </dev/null 2>/dev/null); then
  if printf '%s\\n' "$names" | grep -qxF "$c"; then on=yes; else on=no; fi
fi
[ "$on" = no ] || key=$(timeout -k 2 20 "$rt" exec "$c" wg show wg0 public-key </dev/null 2>/dev/null) || key=
echo "vpn-server on $on"
echo "vpn-server key $(printf '%s' "$key" | tr '\\n' ' ')"
file() {
  if [ ! -e "$2" ]; then echo "vpn-server $1 none"
  elif b=$(base64 < "$2" 2>/dev/null); then echo "vpn-server $1 is $(printf '%s' "$b" | tr -d '\\n')"
  else echo "vpn-server $1 unread"; fi
}
file conf @CONF@
file json @JSON@
"""
_KEY = re.compile(r"[A-Za-z0-9+/]{43}=")


class Said:
    """What a master says of its VPN server. None in each of them: not known, and `why` says it.
    `on`: it runs. `running`: the public key its WireGuard interface has now, "" for none. `saved`: the public key of the private key in
    the file it starts from, "" when there is no such file. `split`: plain WireGuard only, wg0.json beside its wg0.conf (which wg-easy
    would start from) is missing or has another key: a write that was cut off between the two."""

    def __init__(self, on=None, running=None, saved=None, split=False, why=()):
        self.on, self.running, self.saved, self.split, self.why = on, running, saved, split, list(why)


def _own(which, private, public):
    """The public key of a private key, when the file `which` names the same one; a KiwiError with why not."""
    try:
        own = wgeasy.public_key(private)
    except (KiwiError, TypeError):
        own = None
    if own is None or not public:
        raise KiwiError("%s is not whole" % which)
    if own != public:
        raise KiwiError("%s names another WireGuard key than the one in it" % which)
    return own


def _conf_key(text):
    """The public key a master with this wg0.conf of ours (wgplain.server_conf) answers with."""
    named = re.search(r"(?m)^# PublicKey = (\S+)$", text)
    return _own("wg0.conf", wgeasy.private_key(text) if text.endswith("\n") else "", named and named.group(1))


def _json_key(text):
    """The same for wg-easy's wg0.json."""
    try:
        state = json.loads(text)
        server, clients = state["server"], state["clients"]
        pair = (server["privateKey"], server["publicKey"]) if isinstance(clients, dict) else ("", "")
    except (ValueError, KeyError, TypeError):
        pair = ("", "")                     # (nothing of the file in an error: it holds the private keys)
    return _own("wg0.json", *pair)


def ask(host, tgt, runner=subprocess.run, timeout=90):
    """What the VPN server of this master (or standby master) says of itself, a Said: nothing changes there. A KiwiError when the
    machine does not answer at all."""
    from . import backup, wgplain
    script = _ASK_SH.replace("@CONF@", shlex.quote(wgplain._conf_on(host))).replace("@JSON@", shlex.quote(backup._wireguard_file(host)))
    out = remote.run(tgt, script, runner=runner, timeout=timeout).decode(errors="replace")
    said = dict(re.findall(r"(?m)^vpn-server (on|key|conf|json) ?(.*)$", out))
    got = Said(on={"yes": True, "no": False}.get(said.get("on")))
    key = said.get("key", "").strip()
    if _KEY.fullmatch(key):
        got.on, got.running = True, key             # (it answers: it runs, whatever the list of containers said)
    elif got.on is False or key == "(none)":
        got.running = ""
    else:
        got.why.append("its VPN server does not say which WireGuard key it runs with" if got.on else "it does not say whether its VPN server runs")

    def saved(which, read):
        """(the key, why not): the key None when it is not known, "" when there is no such file."""
        kind, _s, text = said.get(which, "").partition(" ")
        if kind == "none":
            return "", ""
        if kind != "is":
            return None, "wg0.%s cannot be read" % which
        try:
            return read(base64.b64decode(text, validate=True).decode(errors="replace")), ""
        except ValueError:
            return None, "wg0.%s cannot be read" % which
        except KiwiError as e:
            return None, str(e)
    plain = wgplain.plain(host)
    got.saved, why = saved("conf", _conf_key) if plain else saved("json", _json_key)
    if why:
        got.why.append(why)
    if plain and got.saved:
        got.split = saved("json", _json_key)[0] != got.saved
    return got
