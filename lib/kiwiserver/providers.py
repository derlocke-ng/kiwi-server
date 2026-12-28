"""Hosters whose servers kiwi-server can look up and install by itself.

netcup is the first. Another one is a class here with the same few things: how to sign in,
how to list the account's servers, and where its token rests in a fleet. The wizard, the
fleet file (`vps: { provider, server }`) and the commands only know these.
"""
import os

from .util import KiwiError


class Provider:
    id = ""             # the word in the fleet file and on the command line
    name = ""           # how people call it

    def token_file(self):
        """Where a fleet keeps this provider's login, below the fleet's directory."""
        return os.path.join("secrets", "%s.token" % self.id)

    def login(self, token_path, show, base=None, code=None):
        """Sign in (`show` gets the page to open in a browser; `code`, if given, the code that page asks
        for, when the provider has one); the token goes into token_path. Nothing at the provider is changed by this."""
        raise NotImplementedError

    def servers(self, token_path, base=None):
        """[{id, name, address, label}] of the servers the signed-in account has."""
        raise NotImplementedError


class Netcup(Provider):
    id, name = "netcup", "netcup"

    def _client(self, token_path, base):
        from . import netcup
        return netcup.Netcup(token_path, base or os.environ.get("KIWI_NETCUP_API") or netcup.BASE)   # (another API: tests)

    def login(self, token_path, show, base=None, code=None):
        self._client(token_path, base).login(show, code=code)

    def servers(self, token_path, base=None):
        client = self._client(token_path, base)
        rows = []
        for s in client.servers():
            d = client.server(s["id"])
            ips = [a["ip"] for a in d.get("ipv4Addresses") or []]
            if ips:
                rows.append({"id": d["id"], "name": str(d.get("nickname") or d.get("name") or d["id"]), "address": ips[0],
                             "label": " · ".join(str(x) for x in (d.get("nickname"), d.get("name"), ips[0]) if x)})
        return rows


PROVIDERS = {p.id: p for p in (Netcup(),)}


def installs(name):
    """The provider's id where kiwi-server can install its servers, else "": a machine at any other gets its install media made
    and is started from them by hand, so nothing offers Install at … for it."""
    return name if name in PROVIDERS else ""


def ram_boot(scratch):
    """A RAM master starts from its image. A scratch disk (targets/ram.py) is the one disk it does erase."""
    if scratch:
        return "It starts from its OS image in RAM. The scratch disk %s is erased at every boot." % scratch
    return "It starts from its OS image in RAM and its disk stays as it is."


def install_ask(name, provider, ram):
    if ram:
        return "Restart %s at %s now? %s" % (name, provider, ram)
    return "Install %s at %s now? EVERYTHING ON THAT SERVER IS ERASED." % (name, provider)


def get(name):
    if name not in PROVIDERS:
        raise KiwiError("%r is no hosting provider kiwi-server knows (it knows: %s)" % (name, ", ".join(PROVIDERS)))
    return PROVIDERS[name]
