"""This computer on the network: a WireGuard connection of its own in NetworkManager, with
only the network's addresses through the tunnel and only the network's names asked of its
DNS. Everything else on the computer stays as it was: its Internet, its other names.

The ordinary way, a config imported by hand, gets one thing wrong on a desktop: the config's
DNS line becomes the computer's DNS for everything, or for nothing. NetworkManager and
systemd-resolved can route one name ending to one connection (`~home`), which is what a
second network next to the first needs.
"""
import glob
import os
import shutil
import subprocess
import tempfile
import time

from . import util
from .util import KiwiError


def _ram():
    d = util.ram_dir()
    return d if os.path.isdir(d) else tempfile.gettempdir()


def connection_name(domain):
    """The connection's and the interface's name: 15 characters at most for an interface."""
    return ("kiwi-" + "".join(c for c in domain.split(".")[0].lower() if c.isalnum()))[:15]


def _nm(*argv, check=True, runner=subprocess.run):
    r = runner(util.on_host(["nmcli"] + list(argv)), capture_output=True, text=True)      # (the Flatpak: the computer's nmcli)
    if check and r.returncode != 0:
        said = ((r.stderr or r.stdout).strip().splitlines() or ["nmcli failed"])[-1]
        if "nsufficient privileges" in said:        # a login over SSH, or a session that is not at the screen
            said += (". NetworkManager lets the person at the computer add a connection: run this in a terminal on "
                     "the computer itself, not over SSH")
        raise KiwiError("NetworkManager: %s" % said)
    return r


def have_networkmanager():
    return bool(util.host_which("nmcli")) and subprocess.run(util.on_host(["nmcli", "-t", "-f", "RUNNING", "general"]),
                                                             capture_output=True, text=True).stdout.strip() == "running"


def exists(domain, runner=subprocess.run):
    """Does this computer have the network's connection already?"""
    r = _nm("-t", "-f", "NAME", "connection", "show", check=False, runner=runner)
    return connection_name(domain) in (r.stdout or "").splitlines()


def up(conf_path, domain, runner=subprocess.run, names=()):
    """The config as a NetworkManager connection that is up and comes up by itself. Returns its name.
    `names`: the network's public names its DNS answers with addresses on the VPN (a hub, a relay at
    the master): asked there too, or this computer reaches them at the public address and counts as
    the Internet (the relay refused the hub's posts, 18 Nov 2026)."""
    name = connection_name(domain)
    # nmcli names the connection after the file; in memory, where the computer's nmcli reads it too (util.ram_dir)
    tmp = tempfile.mkdtemp(prefix="kiwi-connect-", dir=_ram())
    try:
        path = os.path.join(tmp, name + ".conf")
        util.write_bytes(path, util.read_bytes(conf_path), 0o600)
        _nm("connection", "delete", name, check=False, runner=runner)       # an older one of this network
        _nm("connection", "import", "type", "wireguard", "file", path, runner=runner)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    # only this network's names go to its DNS, and it is never the way to the Internet
    search = ",".join(["~" + domain] + ["~" + n for n in sorted(set(names)) if n and not n.endswith("." + domain)])
    _nm("connection", "modify", name, "ipv4.dns-search", search, "ipv4.never-default", "yes",
        "ipv6.method", "disabled", "connection.autoconnect", "yes", runner=runner)
    _nm("connection", "up", name, runner=runner)
    return name


def down(domain, runner=subprocess.run):
    return _nm("connection", "delete", connection_name(domain), check=False, runner=runner).returncode == 0


BROWSER_APPS = ("com.brave.Browser", "org.chromium.Chromium", "com.google.Chrome", "com.microsoft.Edge",
                "com.vivaldi.Vivaldi", "io.github.ungoogled_software.ungoogled_chromium", "com.opera.Opera")


def browser_stores(home=None):
    """The certificate stores of this user's browsers (NSS): Chromium and its kin share one,
    each Firefox profile has its own; Flatpak browsers keep theirs under ~/.var/app."""
    home = home or os.path.expanduser("~")
    patterns = [".pki/nssdb", ".mozilla/firefox/*", ".var/app/org.mozilla.firefox/.mozilla/firefox/*",
                "snap/firefox/common/.mozilla/firefox/*", ".librewolf/*",
                ".var/app/io.gitlab.librewolf-community/.librewolf/*"]
    # Flatpak browsers of the Chromium kind keep their own store. Only browsers: other apps
    # carry one too (Steam does), and they are not this network's business
    patterns += [".var/app/%s/.pki/nssdb" % app for app in BROWSER_APPS]
    if util.in_flatpak():
        # the Flatpak does not see other apps' ~/.var/app (Flatpak hides them even with the whole home): asked of the
        # computer, whose certutil takes them
        r = subprocess.run(util.on_host(["sh", "-c", 'h=$1; shift; cd "$h" || exit 0; for p in "$@"; do for d in $p; do '
                                         '[ -f "$d/cert9.db" ] && printf "%s\\n" "$h/$d"; done; done', "sh", home]
                                        + patterns), capture_output=True, text=True)
        return [line for line in r.stdout.splitlines() if line]
    found = []
    for pattern in patterns:
        found += sorted(glob.glob(os.path.join(home, pattern)))
    return [d for d in found if os.path.isfile(os.path.join(d, "cert9.db"))]


def trust(ca_pem, domain, tc, home=None):
    """The network's certificate authority into this user's browsers, no administrator
    needed. `tc` runs certutil, from the toolchain image where the computer has none (an
    ostree desktop). Returns (the stores that took it, why none could when there is no
    certutil at all)."""
    stores = browser_stores(home)
    if not stores:
        return [], ""
    how, why = tc.how("certutil")
    if how is None:
        return [], why
    tmp = tempfile.mkdtemp(prefix="kiwi-ca-", dir=_ram())     # the certificate alone: its key lies beside the original
    took = []
    try:
        pem = os.path.join(tmp, "ca.pem")
        util.write_bytes(pem, util.read_bytes(ca_pem), 0o644)
        for store in stores:
            r = tc.run(["certutil", "-d", "sql:" + store, "-A", "-t", "C,,", "-n", "Kiwi network (%s)" % domain, "-i", pem],
                       mounts=[store, tmp], capture=True, check=False, relabel=False)
            if r.returncode == 0:
                took.append(store)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return took, ""


def system_trust_command(ca_pem, domain):
    """The one command an administrator runs so every program on this computer trusts the network."""
    # (the Flatpak: the computer's own trust store, not the runtime's /etc)
    if util.host_which("update-ca-trust") if util.in_flatpak() else os.path.isdir("/etc/pki/ca-trust"):
        return "sudo trust anchor --store %s" % ca_pem
    return ("sudo cp %s /usr/local/share/ca-certificates/kiwi-%s.crt && sudo update-ca-certificates"
            % (ca_pem, domain.split(".")[0]))


def resolves(name, seconds, lookup=None):
    """Does the name resolve within so many seconds? The system's resolver waits minutes for a
    DNS server that is not there (a master that is off), and nothing can end that wait: the
    question is asked beside this one, and left behind when it takes too long."""
    import socket
    import threading
    lookup = lookup or (lambda: socket.getaddrinfo(name, 443))
    found = []

    def ask():
        try:
            lookup()
            found.append(True)
        except OSError:
            pass
    end = time.time() + seconds
    while time.time() < end:
        t = threading.Thread(target=ask, daemon=True)
        t.start()
        t.join(max(0.1, end - time.time()))
        if found:
            return True
        if t.is_alive():
            return False            # still waiting on the resolver: no use asking again
        time.sleep(1)
    return False
