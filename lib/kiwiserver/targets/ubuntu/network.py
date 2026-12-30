"""Confirm a Netplan change through a fresh login at the requested address."""
import json
import secrets
import shlex
import time

from ... import address, remote, util
from . import install
from .netplan import PROGRAM


def settle(host, tgt, say, warn, wait, sleep):
    old, port = remote.address_of(tgt), remote.port_of(tgt)
    ip = host.static_network()["address"].split("/")[0]
    new = remote.with_port(host.admin["user"] + "@" + ip, port)
    alias = remote.recorded_as(old, port)
    if not alias:
        warn("Kiwi needs the current SSH host key before changing the address of %s." % host.name)
        return tgt
    token = secrets.token_hex(16)
    cmd = shlex.join([PROGRAM, "start", token, json.dumps(install.network(host))])
    try:
        if remote.run(tgt, cmd, timeout=15).strip() == b"unchanged":
            return tgt
    except util.KiwiError as e:
        # The independent timer restores an unconfirmed trial even if this connection disappears.
        warn("%s could not confirm the start of the address change. %s" % (host.name, e))
        return tgt
    end = time.monotonic() + min(wait, 65)
    while time.monotonic() < end:
        sleep(2)
        try:
            answer = remote.run(new, PROGRAM + " confirm " + token, strict=True,
                                options=["-o", "HostKeyAlias=" + alias], timeout=6)
        except util.KiwiError:
            continue
        if answer.strip() == b"confirmed":
            if old != ip:
                address._known_as(old, ip, port)
            say("%s answers at %s." % (host.name, ip))
            return new
    warn("Kiwi could not confirm %s at %s. The trial expires after 75 seconds." % (host.name, ip))
    return tgt
