"""The master's WireGuard peers live in the network data. The master and its standbys get the same
wg0.conf through vpn-server's server_config. A running master loads changes with wg syncconf so the
other peers stay connected (docs/design/wireguard-plain.md).
"""
import base64
import functools
import hashlib
import ipaddress
import json
import os
import re
import shlex
import subprocess
import time
import uuid

from . import config, remote, util, wgconf
from .util import KiwiError

KEEPALIVE = 25
ALLOWED = "0.0.0.0/0, ::/0"


def owner(host):
    """The master whose peers this machine carries: itself, or the master it stands by for."""
    return getattr(host, "standby_of", None) or host.name


# Existing networks keep both files in secrets/wg-easy. A new folder would give the master a new key and no peers.
def state_path(fleet, name):
    return fleet.resolve_path("secrets/wg-easy/%s.json" % name)


def conf_path(fleet, name):
    return fleet.resolve_path("secrets/wg-easy/%s.conf" % name)


def new_key():
    private = base64.b64encode(os.urandom(32)).decode()
    return private, wgconf.public_key(private)


def vpn_lock(fleet):
    """config.vpn_lock of this network: one writer of its peers and its masters' keys at a time."""
    return config.vpn_lock(getattr(fleet, "path", None) or os.path.join(fleet.dir, "fleet.yaml"))


def _change(what):
    """A change goes onto the network's data as they are now: since the Peers read them, another command can have given a device
    its key, or a switch the master its new one. Written from the older ones, that key would be lost."""
    @functools.wraps(what)
    def changed(self, *args, **kw):
        with vpn_lock(self.fleet):
            if util.there(self.path):
                self.state, self.new = self._read(), False
            return what(self, *args, **kw)
    return changed


class Peers:
    """A master's WireGuard peers in the network's data."""

    def __init__(self, fleet, master, new=False):
        self.fleet, self.master = fleet, master
        self.name = owner(master)
        self.vs = (master.module_settings or {}).get("vpn-server") or {}
        self.path = state_path(fleet, self.name)
        self.new = not util.there(self.path)
        if not self.new:
            self.state = self._read()
        else:
            from . import cli
            if not new:
                there(fleet, self.name)
            private, public = new_key()
            self.state = {"server": {"privateKey": private, "publicKey": public, "number": first_number(),
                                     "address": str(self.vs.get("server_ip") or cli.master_address(fleet, master) or "10.8.0.1")},
                          "clients": {}}

    def _read(self):
        try:
            state = json.loads(util.read_text(self.path))
        except ValueError as e:
            raise KiwiError("%s: %s is not a WireGuard state (%s)" % (self.name, self.path, e))
        if not isinstance(state, dict) or not isinstance(state.get("clients"), dict):
            raise KiwiError("%s: %s is not a WireGuard state (missing peers)" % (self.name, self.path))
        return state

    def clients(self):
        return [dict({k: v for k, v in c.items() if k not in ("privateKey", "preSharedKey", "next")}, id=cid)
                for cid, c in self.state["clients"].items()]

    def client(self, name):
        return next((c for c in self.clients() if c.get("name") == name), None)

    @_change
    def create(self, name):
        if self.client(name):
            raise KiwiError("%s: %s is on its VPN already" % (self.name, name))
        private, public = new_key()
        now = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
        cid = str(uuid.uuid4())
        self.state["clients"][cid] = {"name": name, "address": self.free_address(), "privateKey": private,
                                      "publicKey": public, "preSharedKey": new_key()[0], "createdAt": now,
                                      "updatedAt": now, "enabled": True}
        self.save()
        return self.client(name)

    @_change
    def delete(self, cid):
        if self.state["clients"].pop(cid, None) is None:
            raise KiwiError("%s: no VPN peer %s" % (self.name, cid))
        self.save()

    @_change
    def set_address(self, cid, address):
        c = self.state["clients"].get(cid)
        if c is None:
            raise KiwiError("%s: no VPN peer %s" % (self.name, cid))
        from . import bootrelay, cli
        try:
            ip = ipaddress.IPv4Address(str(address))
        except ValueError:
            raise KiwiError("%s: %s is not an IPv4 address" % (self.name, address))
        address = str(ip)
        boot = bootrelay.boot_range(self.fleet)       # the address for names is in it too
        reserved = {self.state["server"].get("address"), self.vs.get("server_ip")}
        reserved.update(cli.master_address(self.fleet, m) for m in self.fleet.masters())
        if address in reserved or (boot and ip in boot):
            raise KiwiError("%s: %s is reserved for the masters or the boot names" % (self.name, address))
        if any(x.get("address") == address for k, x in self.state["clients"].items() if k != cid):
            raise KiwiError("%s: %s has another VPN peer already" % (self.name, address))
        c["address"] = address
        c["updatedAt"] = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
        self.save()

    def configuration(self, cid):
        c = self.state["clients"].get(cid)
        if c is None:
            raise KiwiError("%s: no VPN peer %s" % (self.name, cid))
        dns = str(self.vs.get("server_ip") or self.state["server"].get("address") or "10.8.0.1")
        if self.vs.get("phones_subnet"):    # a second master: asked in its range for phones, it answers in that range
            try:
                to = ipaddress.ip_network(str(self.vs["phones_subnet"]), strict=False)
                frm = ipaddress.ip_network(self.fleet.mesh_default(), strict=False)
                dns = str(to.network_address + (int(ipaddress.ip_address(dns)) - int(frm.network_address)))
            except ValueError:
                pass
        mtu = self.vs.get("wg_mtu")
        return ("[Interface]\nPrivateKey = %s\nAddress = %s/24\nDNS = %s\n%s\n[Peer]\nPublicKey = %s\nPresharedKey = %s\n"
                "AllowedIPs = %s\nPersistentKeepalive = %d\nEndpoint = %s:%s\n") % (
                    c.get("privateKey") or "", c["address"], dns, "MTU = %s\n" % mtu if mtu else "",
                    self.state["server"]["publicKey"], c.get("preSharedKey") or "", ALLOWED, KEEPALIVE,
                    util.bracketed(self.vs.get("wg_host") or ""), self.vs.get("wg_port") or 51820)

    @_change
    def give_key(self, name, private, public):
        """A peer's key made elsewhere (a phone's own key, the same key as on the first master): its public half here,
        its private half only where it is given (empty for a phone's)."""
        if any(c.get("name") != name and public in (c.get("publicKey"), (c.get("next") or {}).get("publicKey"))
               for c in self.state["clients"].values()):
            raise KiwiError("%s: something else on its VPN server has the WireGuard key of %s" % (self.name, name))
        cid = next((k for k, c in self.state["clients"].items() if c.get("name") == name), None)
        if cid is None:
            raise KiwiError("%s: no VPN peer %s" % (self.name, name))
        c = self.state["clients"][cid]
        if (c.get("privateKey"), c.get("publicKey")) == (private, public):
            return None
        c["privateKey"], c["publicKey"] = private, public
        self.save()
        return "given"

    @_change
    def next_key(self, name, public):
        """A machine's next key beside the one it has (machinekey.py), with a preshared key of its own; None: forgotten.
        True when that changed something."""
        c = next((c for c in self.state["clients"].values() if c.get("name") == name), None)
        if c is None:
            raise KiwiError("%s: no VPN peer %s" % (self.name, name))
        if public is None:
            if not c.pop("next", None):
                return False
        else:
            if any(public in (x.get("publicKey"), (x.get("next") or {}).get("publicKey")) for x in self.state["clients"].values()):
                raise KiwiError("%s: %s's next WireGuard key is on its VPN already" % (self.name, name))
            c["next"] = {"publicKey": public, "preSharedKey": new_key()[0]}
        self.save()
        return True

    @_change
    def take_next(self, name):
        """The next key is the machine's key from here on; the one before is no peer any more."""
        c = next(c for c in self.state["clients"].values() if c.get("name") == name)
        new = c.pop("next")
        c.update(publicKey=new["publicKey"], preSharedKey=new["preSharedKey"], privateKey="",
                 updatedAt=time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()))
        self.save()

    @_change
    def set_server_key(self, private, number=0):
        """A new key of the master itself (rotate): the peers keep theirs, each config gets the new public key. `number`: the one the
        master has it with (0: the next one)."""
        server = self.state["server"]
        if key_sum(server["privateKey"]) and server["privateKey"] != private:         # (a standby that was away still runs with it: push)
            server["had"] = ([key_sum(server["privateKey"])] + list(server.get("had") or []))[:20]
        server.update(server_key(private, number or int(server.get("number") or 0) + 1))
        self.save()

    def free_address(self):
        """The first free address of the default pattern, starting at 2."""
        pattern = str(self.vs.get("wg_default_address") or "10.8.0.x")
        from . import cli
        taken = {c.get("address") for c in self.state["clients"].values()} | {self.state["server"].get("address")}
        taken |= {cli.master_address(self.fleet, m) for m in self.fleet.masters()}       # a master's own is no peer's
        for n in range(2, 255):
            a = pattern.replace("x", str(n))
            if a not in taken:
                return a
        raise KiwiError("%s: no free VPN address left in %s" % (self.name, pattern))

    def save(self):
        with vpn_lock(self.fleet):
            if self.new and util.there(self.path):      # (another command made them meanwhile: one key, not two)
                self.state = self._read()
            self.new = False
            util.make_folder(os.path.dirname(self.path))
            util.write_text(self.path, json.dumps(self.state, indent=2) + "\n", 0o600)
            write_confs(self.fleet, self.master, self.state)


def first_number():
    """The number of a new master's key: the time, so that a master set up anew counts on from any key it had before."""
    return int(time.time())


def server_key(private, number):
    """The server's part of the network's data that a new key of the master changes."""
    return {"privateKey": private, "publicKey": wgconf.public_key(private), "number": int(number)}


# A master's key has a number that only grows, in the network's data and in its wg0.conf: "# Key = NUMBER OWNER" (a standby master has
# its master's). A master keeps its wg0.conf when one of the same owner with a lower number arrives (PUT_SH): an answer that comes late
# puts no older key back
_NUMBER = re.compile(rb"(?m)^# Key = (\d{1,15}) (\S+)$")


def number_of(conf):
    """(the number, whose key it is) of a wg0.conf; (0, "") for one without."""
    got = _NUMBER.search(conf)
    return (int(got.group(1)), got.group(2).decode()) if got else (0, "")


def server_conf(state, name):
    """The master's wg0.conf: its key, its address, start.sh as PostUp, one [Peer] per enabled
    client with a key. Inside the container the port is 51820; vpn-server publishes wg_port onto it."""
    s = state["server"]
    out = ["# The VPN server of %s: plain WireGuard from the network's data (kiwi-server, secrets/wg-easy/%s.json)." % (name, name),
           "# Not to edit here: every change of the network writes it anew.",
           "# PublicKey = %s" % s["publicKey"]] + (["# Key = %d %s" % (s["number"], name)] if s.get("number") else []) + [
           "[Interface]", "PrivateKey = %s" % s["privateKey"], "Address = %s/24" % s["address"], "ListenPort = 51820",
           "PostUp = bash /etc/wireguard/start.sh", "PostDown = true"]
    def order(kv):                          # (as they were added; within a second by address: the same file every time)
        try:
            ip = int(ipaddress.ip_address(kv[1].get("address") or "0.0.0.0"))
        except ValueError:
            ip = 0
        return kv[1].get("createdAt") or "", ip, kv[0]
    for cid, c in sorted(state.get("clients", {}).items(), key=order):
        if c.get("enabled", True) is False or not c.get("publicKey") or not c.get("address"):
            continue
        out += ["", "# %s (%s)" % (c.get("name") or "?", cid), "[Peer]", "PublicKey = %s" % c["publicKey"]]
        if c.get("preSharedKey"):
            out.append("PresharedKey = %s" % c["preSharedKey"])
        out.append("AllowedIPs = %s/32" % c["address"])
        new = c.get("next")
        if new:         # its next key (machinekey.py): run.sh gives it the address when the machine sends with it
            out += ["", "# Next = %s %s %s/32" % (c["publicKey"], new["publicKey"], c["address"]), "[Peer]",
                    "PublicKey = %s" % new["publicKey"], "PresharedKey = %s" % new["preSharedKey"]]
    return "\n".join(out) + "\n"


def write_confs(fleet, master, state=None):
    """The wg0.conf of the master and of each standby that carries its peers, into the network's data (their
    vpn-server's server_config). Returns the names whose conf changed."""
    name = owner(master)
    if state is None:
        path = state_path(fleet, name)
        if not os.path.isfile(path):
            return []
        there = [util.read_text(p) if os.path.isfile(p) else None for p in [conf_path(fleet, n) for n in [name] + [
            s.name for s in fleet.standbys(name)]]]
        if set(there) == {server_conf(json.loads(util.read_text(path)), name)}:
            return []                   # (most looks end here, without the lock)
        with vpn_lock(fleet):           # (as they are once no other writer is at it)
            return write_confs(fleet, master, json.loads(util.read_text(path)))
    text = server_conf(state, name)
    changed = []
    for n in [name] + [s.name for s in fleet.standbys(name)]:
        dest = conf_path(fleet, n)
        if os.path.isfile(dest) and util.read_text(dest) == text:
            continue
        util.write_text(dest, text, 0o600)
        changed.append(n)
    return changed


# A peer that is cut off stands in the VPN server's wg0.conf until the network's data is without it, and the server loads that file
# again when it changes or starts anew. cut-keys beside it names the peers it never loads (kiwi-modules' vpn-server, run.sh), a
# line "ID KEY" with the ID of the comment above the [Peer]: the same key added again has another ID and works. In both: $f the
# wg0.conf, $k the public key; $bad is set when the list was not written. Appended behind a line end of its own: a line that a power
# cut left half written spoils no other
_PEER_ID_SH = """id=$(awk -v k="$k" '/^# .* \\([0-9A-Za-z-]+\\)$/ {id = substr($NF, 2, length($NF) - 2)} $1 == "PublicKey" && $3 == k {print id; exit}' "$f" 2>/dev/null)
l=${f%/*}/cut-keys
"""
NEVER_LOAD_SH = _PEER_ID_SH + """[ -z "$id" ] || grep -qxF "$id $k" "$l" 2>/dev/null || (umask 077; printf '\\n%s %s\\n' "$id" "$k" >> "$l") || bad=1
sync "$l" 2>/dev/null
"""
LOAD_AGAIN_SH = _PEER_ID_SH + """[ -z "$id" ] || ! grep -qxF "$id $k" "$l" 2>/dev/null || {
    (umask 077; sed "\\\\#^$id $k\\$#d" "$l" > "$l.new") && mv "$l.new" "$l" || bad=1
}
"""


def _conf_on(host):
    # (a standby's settings are often not worked out here: then what a person wrote, else its peers went into another folder)
    said = getattr(host, "role_settings", None) or getattr(host, "role_settings_raw", None) or {}
    return "%s/km-vpn-server/wg0.conf" % (str(said.get("docker_dir") or "").rstrip("/") or "/home/user/docker")


def without_peer(conf, state, key):
    """Only this public key out of a master's conf and the network's list of its peers. Do not render the master's files from our copy:
    it may have peers added by hand, or two with the same name. Keep the comments above the following section."""
    promoted = address = None
    if state:
        saved = json.loads(state)
        clients = saved["clients"]
        for cid, c in list(clients.items()):
            if c["publicKey"] == key:
                if c.get("next"):
                    promoted, address = c["next"]["publicKey"], c["address"] + "/32"
                    new = c.pop("next")
                    c.update(publicKey=promoted, preSharedKey=new["preSharedKey"], privateKey="")
                else:
                    del clients[cid]
            elif (c.get("next") or {}).get("publicKey") == key:
                del c["next"]
            else:
                continue
            state = (json.dumps(saved, indent=2) + "\n").encode()
    # A plain master runs with just wg0.conf. Its rotation instruction has the same address as the saved pair.
    for line in conf.splitlines():
        if line.startswith(b"# Next = "):
            old, new, route = line[9:].decode().split()
            if old == key:
                if promoted and (promoted, address) != (new, route):
                    raise KiwiError("The WireGuard keys or their addresses disagree. Check them first.")
                promoted, address = new, route
    parts = re.split(rb"(?im)(?=^[ \t]*\[[a-z]+\])", conf)
    keys = set()
    for i, part in enumerate(parts):
        if not part.lstrip().lower().startswith(b"[peer]"):
            continue
        public, = re.findall(rb"(?im)^[ \t]*PublicKey[ \t]*=[ \t]*([A-Za-z0-9+/]{43}=)[ \t]*(?:#.*)?\r?$", part)
        keys.add(public.decode())
        if public.decode() == promoted:
            # run.sh hands the address over only while both keys stand in the file. The next one now stands alone.
            routes = re.findall(rb"(?im)^[ \t]*AllowedIPs[ \t]*=[ \t]*([^#\r\n]*)", part)
            if routes and [x.strip() for x in routes] != [address.encode()]:
                raise KiwiError("The VPN addresses of the two WireGuard keys disagree. Check them first.")
            if not routes:
                if ipaddress.ip_interface(address).network.prefixlen != 32:
                    raise ValueError
                parts[i] = re.sub(rb"(?im)^([ \t]*PublicKey[^\r\n]*)", lambda m: m[1] + b"\nAllowedIPs = " + address.encode(), part)
        if public == key.encode() and i:
            # The split is at the header. Its label and the other comments just above it are still in the
            # preceding part. Left there, run.sh would give the next unnamed peer this one's id.
            parts[i - 1] = re.sub(rb"(?m)(?:^[ \t]*#[^\n]*\n)+\Z", b"", parts[i - 1])
            lines = part.splitlines(keepends=True)
            end = len(lines)
            while end and (not lines[end - 1].strip() or lines[end - 1].lstrip().startswith(b"#")):
                end -= 1
            parts[i] = b"".join(lines[end:])
    if key in keys and promoted and promoted not in keys:
        raise KiwiError("The next WireGuard key is missing from the VPN server's config. Check it first.")
    conf = b"".join(parts)
    if key in keys:       # run.sh follows this pair only as long as both keys are there
        conf = re.sub(rb"(?m)^# Next = (?:\S+ )?" + re.escape(key.encode()) + rb" .*(?:\n|\Z)", b"", conf)
    return conf, state, keys


# A stopped standby loads its own files at failover. A failed look at a running interface is no proof it is stopped.
_STOPPED = r"""
stopped() {
    names=$("$rt" ps --format '{{.Names}}') || return 1
    ! printf '%s\n' "$names" | grep -qxF "$c"
}
"""


# The remote files may hold secrets: in memory only, never on a command line or in the job's log. Put each changed
# file beside its original, check that it came whole and the original did not change, then rename it.
def read_peers(tgt, setup):
    reply = remote.run(tgt, setup + _STOPPED + r"""
set -e
if public=$("$rt" exec "$c" wg show wg0 public-key); then
    [ -n "$public" ] || exit 1
else
    stopped || exit 1
    public=
fi
echo "$public"
[ ! -L "$f" ] || exit 1
if [ -e "$f" ]; then
    [ -s "$f" ] && [ -f "$f" ] || exit 1
    base64 -w0 < "$f"
fi
echo
[ -z "$public" ] || "$rt" exec "$c" wg show wg0 peers
""", timeout=30, strict=True)
    public, conf, peers = reply.split(b"\n", 2)
    conf = base64.b64decode(conf, validate=True)
    live = set(peers.decode().splitlines())
    if not all(wgconf.is_public_key(k) for k in live) or public and not wgconf.is_public_key(public.decode()):
        raise ValueError
    return public.decode(), conf, live


class Unsure(KiwiError):
    """The change may be there or not: nothing of it is put back here, and nobody is told that it is done."""


def conf_key(conf):
    """The public key of the server whose wg0.conf this is; "" when it says none that can be read."""
    try:
        return wgconf.public_key(wgconf.private_key(conf.decode()))
    except (KiwiError, ValueError, TypeError, AttributeError):
        return ""


# One writer of a master's wg0.conf ($f) at a time: its folder is locked for as long as the script has it open
LOCK_SH = """exec 9< "${f%/*}" || exit 1
flock -w 20 9 || { echo "something else writes its WireGuard config" >&2; exit 1; }
"""


def remove_on(tgt, setup, public, live, key, old, new):
    # Keep the original beside the new file until wg0 has let go of the key. After that, putting
    # it back would let run.sh put the peer back too.
    script = setup + _STOPPED + r"""
set -e
umask 077
d=
done_wg=
finish() {
    set +e                          # (whatever fails here, no copy of the server's key stays beside it)
    [ -n "$d" ] || return
    if [ -z "$done_wg" ]; then
        if [ -e "$d/wg0.conf.old" ] && [ "$f" -ef "$d/wg0.conf.new" ]; then
            mv "$d/wg0.conf.old" "$f"
        fi
    fi
    rm -f -- "$d"/wg0.conf*
    rmdir "$d"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM
[ ! -d "${f%/*}" ] || {
""" + LOCK_SH + r"""}
check() { [ "$(sha256sum < "$1" | cut -c1-64)" = "$2" ] || exit 1; }
"""
    data, put = b"", ""
    script += '[ ! -L "$f" ] || exit 1\n' + ('check "$f" %s\n' % hashlib.sha256(old).hexdigest() if old else '[ ! -e "$f" ] || exit 1\n')
    if old != new:
        data = new
        script += 'd=$(mktemp -d "$f.XXXXXXXX")\nhead -c %d > "$d/wg0.conf"\ncheck "$d/wg0.conf" %s\n' % (len(new), hashlib.sha256(new).hexdigest())
        # (on the disk before it takes the place: a power cut leaves the one or the other, never a cut one)
        put = 'sync "$d/wg0.conf"\nln "$f" "$d/wg0.conf.old"\nln "$d/wg0.conf" "$d/wg0.conf.new"\nmv "$d/wg0.conf" "$f"\nsync "${f%/*}"\n'

    def peer_sum(keys):
        return hashlib.sha256("".join(k + "\n" for k in sorted(keys)).encode()).hexdigest()

    if not public:
        script += "stopped\n" + put + "stopped\ndone_wg=yes\n"
    else:
        script += r"""
[ "$("$rt" exec "$c" wg show wg0 public-key)" = @PUBLIC@ ] || exit 1
same() {
    peers=$("$rt" exec "$c" wg show wg0 peers) || return 1
    [ "$(printf '%s\n' "$peers" | sed '/^$/d' | LC_ALL=C sort | sha256sum | cut -c1-64)" = "$1" ]
}
same @BEFORE@
@PUT@
if "$rt" exec "$c" wg set wg0 peer "$k" remove; then done_wg=yes; fi
if same @AFTER@ || same @AFTER@; then
    done_wg=yes
elif printf '%s\n' "$peers" | grep -qxF "$k"; then
    done_wg=
    exit 1
elif [ -n "$done_wg" ]; then
    echo recheck
else
    exit 1
fi
""".replace("@PUBLIC@", shlex.quote(public)).replace("@BEFORE@", peer_sum(live)).replace("@AFTER@", peer_sum(live - {key})).replace("@PUT@", put)
    for attempt in range(2):
        try:
            sure = b"recheck" not in remote.run(tgt, script, data, timeout=30, strict=True).splitlines()
        except KiwiError:
            # A reply can be lost. What the master has now says whether it is done; another master may already be.
            try:
                seen = read_peers(tgt, setup)
                now = without_peer(seen[1], b"", key)[0] != seen[1], key in seen[2]
            except (KiwiError, ValueError):
                now = None
            if now == (False, False):
                return
            if now != (old != new, key in live):
                raise Unsure("%s did not say whether the VPN peer is gone. Check its VPN peers again." % tgt) from None
            if attempt or seen != (public, old, live):      # (as before the change: nothing of it is left there)
                raise
        else:
            if not sure:
                raise Unsure("%s: WireGuard removed the VPN peer, and its peers could not be read after that. Check them again." % tgt)
            return


# after a push: the master's run.sh is told to load the conf now (USR1) and says what it has loaded (/run/kiwi-wg0.loaded, the
# conf's SHA-256), waited for up to five seconds. A VPN server that says nothing (it does not run: a standby) is not waited for.
# The signal goes to its first process from the host, never through the engine: Docker takes `kill`, with any signal, for a stop by hand,
# and its restart policy then no longer brings the container back when it ends (under Podman systemd does that, whatever the engine thinks)
LOADED_SH = """[ -f /etc/kiwi-server/stack.env ] && . /etc/kiwi-server/stack.env
rt=${STACK_RUNTIME:-podman} c=${STACK_PREFIX:-km}-vpn-server
want=$(sha256sum < @CONF@ | cut -c1-64)
got=$("$rt" exec "$c" cat /run/kiwi-wg0.loaded 2>/dev/null)
if [ -n "$got" ] && [ "$got" != "$want" ]; then
  pid=$("$rt" inspect -f '{{.State.Pid}}' "$c" 2>/dev/null)
  case $pid in ''|0|1|*[!0-9]*) ;; *) kill -USR1 "$pid" 2>/dev/null ;; esac
  for _ in $(seq 25); do
    sleep 0.2
    got=$("$rt" exec "$c" cat /run/kiwi-wg0.loaded 2>/dev/null)
    [ "$got" != "$want" ] || break
  done
fi
[ "$got" = "$want" ] && echo loaded || echo waits
"""


# the conf from stdin takes the place of $f: whole (@SUM@), never one with a higher number of the same owner, on the disk first
# (no folder of its VPN server: it had no apply yet, which looks at its disk before any secret goes there (atrest.py))
PUT_SH = """[ -d "${f%/*}" ] || { echo none; exit 0; }
umask 077
""" + LOCK_SH + """trap 'rm -f "$f.new"' EXIT
trap 'exit 1' HUP INT TERM
sum() { sha256sum < "$1" | cut -c1-64; }
cat > "$f.new" && [ "$(sum "$f.new")" = @SUM@ ] || { echo "the WireGuard config did not arrive whole" >&2; exit 1; }
has=$(sed -n 's/^# Key = \\([0-9]\\{1,15\\}\\) @OWNER@$/\\1/p' "$f" 2>/dev/null | head -n 1)
if [ "${has:-0}" -gt @NUMBER@ ]; then echo "newer $has"; exit 0; fi
there=$(sed -n 's/^PrivateKey *= *//p' "$f" 2>/dev/null | head -n 1 | tr -d ' \\r\\n')
if [ @ANEW@ = no ] && [ -n "$there" ]; then
    case " @KNOWN@ " in *" $(printf %s "$there" | sha256sum | cut -c1-64) "*) ;; *) echo other; exit 0 ;; esac
fi
if [ -f "$f" ] && [ "$(sum "$f")" = @SUM@ ]; then echo same
else sync "$f.new" && mv "$f.new" "$f" && sync "${f%/*}" || exit 1; echo put; fi
rm -f "$f.new"; trap - EXIT        # (before the lock goes: the next one writes a file of the same name)
exec 9>&-
"""


def key_sum(private):
    """What a machine compares a server's key by; "" for one that is damaged."""
    return hashlib.sha256(private.strip().encode()).hexdigest() if isinstance(private, str) and private.strip() else ""


def own_keys(host, text):
    """The sums of the keys this network's master has (in the conf `text`) and had (set_server_key): a standby may still run with the
    one before."""
    mine = re.search(rb"(?m)^PrivateKey[ \t]*=[ \t]*(\S+)", text)
    had = Peers(host.fleet, host).state["server"].get("had")
    return [k for k in [key_sum(mine.group(1).decode(errors="replace")) if mine else ""] + (had if isinstance(had, list) else [])
            if isinstance(k, str) and re.fullmatch("[0-9a-f]{64}", k)]


def push(host, tgt, runner=subprocess.run, loaded=None, state=None):
    """The conf onto a running master now, loaded at once by its run.sh, so that a device added gets in at once; the pieces
    carry the same file at the master's next update. Whether the file changed there. `loaded` gets
    {host's name: whether its running VPN server has this conf now} (else it does within ten seconds). `state`: these peers and this
    key, not the network's data (rotate: a master runs with its new key before the data name it). A server whose key this
    network never had is another network's: a made-up network's data went over a live master of the same name (24 Dec 2026)."""
    text = server_conf(state, owner(host)).encode() if state else util.read_bytes(conf_path(host.fleet, host.name))
    number, _whose = number_of(text)
    f = shlex.quote(_conf_on(host))
    script = "f=%s\n" % f + PUT_SH.replace("@SUM@", hashlib.sha256(text).hexdigest()).replace("@NUMBER@", str(number)).replace(
        "@OWNER@", owner(host)).replace("@ANEW@", "yes" if state else "no").replace(
        "@KNOWN@", "" if state else " ".join(own_keys(host, text))) + LOADED_SH.replace("@CONF@", f)
    if loaded is not None:
        runner = remote.checked(runner)
    out = remote.run(tgt, script, text, runner=runner)
    if re.search(rb"(?m)^newer \d+$", out):
        raise KiwiError("%s has a newer WireGuard key than the network's data: end its key switch, or apply it" % host.name)
    if b"other" in out.splitlines():
        raise KiwiError("%s: the VPN server there has a key this network does not know. Nothing was changed: is it another network's machine?" % host.name)
    if b"none" in out.splitlines():
        raise KiwiError("%s has no VPN server yet: its peers come with its apply" % host.name)
    if not {b"same", b"put"}.intersection(out.splitlines()):
        raise KiwiError("%s did not confirm the WireGuard config" % host.name)
    if loaded is not None:
        loaded[host.name] = b"loaded" in out
    return b"put" in out


def ask(host, tgt):
    """What a master says of its WireGuard key: (the key its VPN server runs with, "" when it is known not to run; the key its wg0.conf
    has, "" when that is missing or has none; that file's number). A KiwiError when it does not say it: not known is not none."""
    setup = ("[ -f /etc/kiwi-server/stack.env ] && . /etc/kiwi-server/stack.env\nrt=${STACK_RUNTIME:-podman} c=${STACK_PREFIX:-km}-vpn-server\n"
             "f=%s\n" % shlex.quote(_conf_on(host)))
    try:
        public, conf, _live = read_peers(tgt, setup)
    except ValueError:
        raise KiwiError("%s did not say which WireGuard key it has" % host.name)
    return public, conf_key(conf), number_of(conf)[0]


def applied(fleet, name):
    """Did the machine `name` have an apply? Before its first one no VPN server of it runs."""
    from . import cli
    return bool((cli.fleet_state(fleet).get("applied") or {}).get(name))


GONE = "%s: its WireGuard key and its peers are gone from the network's data (secrets/wg-easy/%s.json)"


def gone(fleet, name):
    """Did the master `name` have an apply, and is its key not in the network's data any more?"""
    return not util.there(state_path(fleet, name)) and applied(fleet, name)


def there(fleet, name):
    """Refuses while the key of the master `name` is gone: a new key and no peers would put every device off its VPN, this one too.
    Asked where something is made of it, not where the network is only looked at: the list, the page and every other machine go on."""
    if gone(fleet, name):
        raise KiwiError("%s. Nothing was changed. Restore the network backup that has them" % (GONE % (name, name)))


def own_conf(host):
    """The config a person gave this master's VPN server in place of the network's (vpn-server.server_config), or "". The network's
    is its file's name alone (fallback_file)."""
    own = ((getattr(host, "module_settings", None) or {}).get("vpn-server") or {}).get("server_config")
    mine = conf_path(host.fleet, host.name) if own else ""
    return own if own and own != os.path.basename(mine) and os.path.realpath(host.fleet.resolve_path(own)) != os.path.realpath(mine) else ""


def push_all(fleet, master, ssh=None, off="", loaded=None, warn=None, say=None):
    """push() to the master and its standbys: [the ones that are not reached]. Those get it with their next update. `off`: the machine that
    leaves the VPN with it. `loaded`, for a join that waits for the masters: a dict that gets {the master's name: whether its running VPN
    server has the peers now}; then one that does not answer now is not logged in to (that takes ssh's 15 s, and the join's answer with it)."""
    warn = warn or util.warn
    say = say or util.say
    silent = []
    for h in [master] + list(fleet.standbys(owner(master))):
        try:
            if loaded is None or (ssh and h is master):
                tgt = remote.reach(h, ssh if h is master else None)
            else:
                tgt = remote.answering(h)
            if tgt is None:
                raise KiwiError("no address of it answers")
            # A join waits for the standby's SSH connection too, but only the master serves peers.
            report = loaded if h is master or loaded is None else {}
            if push(h, tgt, loaded=report):
                say("%s: its VPN server has the network's peers now" % h.name)
            if own_conf(h):
                warn("%s: its VPN server's config is a file of your own (%s): change it there too, its next update brings that file back"
                     % (h.name, own_conf(h)))
        except KiwiError as e:
            if off and not applied(fleet, h.name):
                continue        # it never ran: no VPN server of it accepts that key
            silent.append(h.name)
            warn("%s does not answer: it accepts the WireGuard key of %s until its next update, which takes it out" % (h.name, off) if off else
                 "%s: its VPN server gets the new peers with its next update (not reached now: %s)" % (h.name, e))
    return silent
