"""SSH logins by person (backlog 184, step 3; the owner, 17 Dec 2026: "admin accounts for logins and logging"). Every
controller holds the network's SSH key, so a machine's own log said only that this key logged in. Each machine's agent
now reports who logged in by SSH and what they ran with sudo at a terminal (machineagent.py, `logins`), and the control
node writes it into its audit log, with the person:

    kiwi-login in TIME USER ADDRESS METHOD FINGERPRINT|- [ID]
    kiwi-login sudo TIME PROGRAM USER ADDRESS METHOD FINGERPRINT|- [ID]

Who it was, the first that fits: the controller named in the login's certificate (sshca.own_certificate: `kiwi:NAME`, or
`kiwi:NAME/ACCOUNT` with the account logged in there, which counts where the controller is shared), and its person; the
name of an SSH key somebody put into the settings (admin.ssh_keys); for the network's own key, the device with that
address on the VPN; the network's SSH key; a password. The address comes last: on a machine with a VPN client
container of its own, SSH to its VPN address is forwarded and masqueraded there, and sshd sees that container's address
for everybody. The certificate is signed with the network's SSH CA, which every controller holds: it tells people apart
who use Kiwi Server as it is, and is no proof against one who does not want to be named. And an entry is the machine's
word: nobody else saw the login, and a machine somebody is root on says what they make it say. So a machine writes
MOST_AN_HOUR entries an hour at most.

Left out: the control node's own logins (its jobs and looks: `kiwi:control`, and the network's key from one of its
addresses, for a machine that does not trust the SSH CA yet), and logins of other users than the machine's admin and
root (the accounts of an app, such as SFTP).
"""
import base64
import binascii
import hashlib
import re

from . import sshca

LINE = "kiwi-login"
CONTROL = "control"             # sshca.me on the control node
NETWORK_KEY = "network SSH key"
SSH_KEY = "SSH key"
PASSWORD = "password"
EVERY = 3600                    # seconds: the same login is one entry in that time
MOST = 200                      # lines of one report that are looked at
MOST_AN_HOUR = 60               # entries one machine's reports write in an hour; then one that says more came
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,27}")
ACCOUNT = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
ADDRESS = re.compile(r"[0-9A-Fa-f.:]{2,45}")
UNIX_USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")
METHOD = re.compile(r"[a-z0-9/-]{1,40}")        # (keyboard-interactive/pam)
PRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{20,60}")
ODD = re.compile(r"[^A-Za-z0-9_.+@-]")           # in a program's name: replaced, the line is never dropped for it


def parse(body):
    """A report's logins: [{kind: "in" or "sudo", at, program, user, address, method, key, id}], in its order. A line
    that is not one of the two forms is left out: a machine's report is what that machine says."""
    out = []
    text = body.decode(errors="replace") if isinstance(body, bytes) else str(body or "")
    for line in text.splitlines():
        w = line.split()
        if w[:1] != [LINE] or len(w) < 7 or w[1] not in ("in", "sudo") or not w[2].isdigit():
            continue
        program = ""
        rest = w[3:]
        if w[1] == "sudo":
            program, rest = ODD.sub("?", rest[0])[:40], rest[1:]
        if len(rest) < 4 or not UNIX_USER.fullmatch(rest[0]) or not ADDRESS.fullmatch(rest[1]) \
                or not METHOD.fullmatch(rest[2]) or not (rest[3] == "-" or PRINT.fullmatch(rest[3])):
            continue
        # (a certificate's identity is its signer's text: `sshca sign` writes "core (id_ed25519.pub)")
        ident = "".join(c for c in " ".join(rest[4:]) if c.isprintable())[:80]
        out.append({"kind": w[1], "at": int(w[2]), "program": program, "user": rest[0], "address": rest[1], "method": rest[2],
                    "key": "" if rest[3] == "-" else rest[3], "id": ident})
        if len(out) >= MOST:
            break
    return out


def fingerprint(line):
    """SHA256:… of an OpenSSH public key line, as sshd logs it; "" for what is no key."""
    parts = str(line or "").split()
    blob = next((p for i, p in enumerate(parts) if i and parts[i - 1].startswith(("ssh-", "ecdsa-", "sk-"))), "")
    try:
        raw = base64.b64decode(blob, validate=True)
    except (binascii.Error, ValueError):
        return ""
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=") if raw else ""


def named(identity, reserved=()):
    """(controller, account) a certificate's identity names (sshca.WHO): ("", "") for another one. `reserved`: what the
    audit log calls its own users (admin, scim …): no controller's name, whatever a certificate says."""
    if not identity.startswith(sshca.WHO):
        return "", ""
    name, _slash, account = identity[len(sshca.WHO):].partition("/")
    if not NAME.fullmatch(name) or name in reserved:
        return "", ""
    return name, account if ACCOUNT.fullmatch(account) else ""


def who(login, controllers, persons, devices, keys, shared="*", nobody="-", reserved=()):
    """(user, person, how) of one login, for the audit log: `user` as it names who did something (a controller, a device,
    a key's name), `person` the account behind it or "", `how` in words. `controllers`: their names; `persons`:
    {controller: account, `shared` or `nobody`}; `devices`: {VPN address: device}; `keys`: {fingerprint: a key's name,
    "" for the network's own}. A controller that is not one (any more) is named as its certificate says, with no person."""
    name, account = named(login["id"], [r for r in reserved if r != CONTROL])
    how = "certificate" if login["id"] else "password" if login["method"] != "publickey" else "SSH key"
    if name:
        whose = persons.get(name) or ""
        person = account if whose == shared else "" if whose in ("", nobody) else whose
        return name, person if name in controllers else "", how
    if keys.get(login["key"]):          # somebody's own key: its name, wherever it comes from
        return keys[login["key"]], "", how
    device = devices.get(login["address"])
    if device:                          # (the network's own key names nobody: the address is all there is)
        whose = persons.get(device) or ""
        return device, whose if device in controllers and whose not in ("", shared, nobody) else "", how
    if login["key"] in keys:
        return NETWORK_KEY, "", how
    return (PASSWORD if how == "password" else SSH_KEY), "", how


def own(login, addresses, keys):
    """The control node's own: its certificate, or the network's SSH key without one from one of its addresses (a
    machine that does not trust the SSH CA yet, a rotation of it). Whoever holds the SSH CA can sign that name: this
    keeps the log short, and proves nothing against one who wants to hide."""
    name, _account = named(login["id"])
    return name == CONTROL or (not login["id"] and login["address"] in addresses and keys.get(login["key"]) == "")


def local_addresses():
    """This computer's own IPv4 addresses: where the control node's logins at its own machine come from."""
    import fcntl
    import socket
    import struct
    out = set()
    try:
        cards = [n for _i, n in socket.if_nameindex()]
    except OSError:
        return out
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for n in cards:
            try:
                out.add(socket.inet_ntoa(fcntl.ioctl(sock.fileno(), 0x8915, struct.pack("256s", n[:15].encode()))[20:24]))    # SIOCGIFADDR
            except OSError:
                continue            # (a card without an address)
    return out - {"127.0.0.1"}
