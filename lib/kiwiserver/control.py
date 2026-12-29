"""The control node's core, without a web framework: who may log in, the jobs it runs, the
looks it takes by itself, and the audit log. `serve` (web.py) puts pages and an API in front.

Everything it does is the CLI: a job is `kiwi-server <command> <fleet> ...` in a subprocess,
its output kept as the job's log, so the web page, the GTK app and the terminal do the same
thing the same way.

Secrets: the control node holds the fleet's secrets only as the encrypted store (secrets.age).
Its password and the salt in control/salt make an age key (store.password_identity), of the
store's kind (post-quantum or classic), that is one of the store's recipients; logging in with
it opens the store into RAM, and until then the node can do nothing with the fleet. No hash
of the password and no key is on its disk.
The fleet file rests encrypted the same way (fleet.yaml.age, for the store's recipients):
it names every machine and may hold passwords. While the store is open, fleet.yaml is a link
into RAM, as secrets/ is. What a job prints and what the machines said last stay in RAM too.
"""
import base64
import contextlib
import contextvars
import datetime
import hashlib
import hmac
import json
import os
import re
import secrets as pysecrets
import shutil
import signal
import subprocess
import tarfile
import tempfile
import sys
import ipaddress
import threading
import time
import urllib.parse
import yaml

from . import targets as systems
from . import VERSION, charge as chargemod, credreset, emergencylogin, iso as isomod, joinlogin, leaving, pagelock, partmove, selfupdate, spare, store as storemod, storeopen, thin, util
from . import applyask, shape as shapemod, updateskip
from .util import KiwiError

HOST = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
FLEET_FILES = ("fleet.yaml", "federation.yaml")     # at rest on the node: <name>.age
SESSION_HOURS = 12             # a login lasts this long at most
SESSION_IDLE_MINUTES = 30      # where the page never locks, it ends this long after its last use (the page's own looks do not count)
ACCOUNT_FRESH = 600         # seconds a sign-in at the accounts counts for a step that asks for it anew
MIN_PASSWORD = 12
FIRST_RUN = "first-run.json"     # which files a first run is writing, while it does (Control._first_run_cut_off)
# what a page may start: the command and whether it takes hosts
ACTIONS = {
    "status": ("status", True), "plan": ("plan", True), "apply": ("apply", True),
    "check": ("check", False), "watch": ("watch", True), "backup": ("backup", False),
    "save": ("backups", True), "update": ("apply", False), "rotate": ("rotate", False),
    "rotate-seed": ("rotate", False), "setup": ("next", True), "build": ("build", True),
    "rotate-machine-key": ("rotate", False),   # the machines' own WireGuard keys (machinekey.py); at: skip leaves the named ones out
    "rotate-ring": ("rotate", False),   # new keys for an unlock ring (module: its name), every disk bound again
    "rotate-luks": ("rotate", True),    # a new LUKS password for a machine's disk, the old one out (luks.renew)
    "rotate-ca": ("rotate", False),     # the network's CA (docs/design/rotate-ca-vpn.md); at: "" begin, finish, undo
    "rotate-wireguard": ("rotate", False),  # a master's WireGuard key (module: the master); at: "" announce, switch, finish, back, cancel
    "restore": ("backups", True), "unlock": ("unlock", True), "remove": ("remove", True),
    "remove-erase": ("remove", True),   # ...erased first (wipe.py): at: its name as the person typed it; module: the data that
                                        # is only on it and that they gave up, a,b
    "nbde-bind": ("unlock", True),      # its disk bound to its Tang servers now, nothing else applied (bind_tick)
    "at-boot": ("unlock", False),       # At boot (at: automatic, planned, on-demand) for these machines, or the network's without one;
                                        # module: a VPN group's, for its PCs and laptops
    "unlock-pause": ("unlock", False),  # Pause automatic unlock (at: on, off), for the whole network
    "self-unlock-on": ("unlock", True),     # Self-unlock: its TPM unlocks its disk at its next restart, once (at: hours, or update)
    "self-unlock-off": ("unlock", True),    # ...taken back
    "nbde-tang": ("unlock", False),     # the Tang servers at home for the machines that have none (rings.plan)
    "ring-off": ("unlock", False),      # a Tang server (module: its name) switched off: it answers nobody, its machines wait at boot
    "ring-on": ("unlock", False),       # ...on again
    "wake": ("wake", True),             # a machine on site that is off: another of its LAN sends the magic packet
    "tell-test": ("notify", False), "mtu": ("mtu", True),
    "mtu-write": ("mtu", True),         # ...measured again, and the MTU found written for the node and its master
    "start-new": ("backups", True),     # a rebuilt machine whose backups wait: a new history instead
    "start-anyway": ("backups", True),  # an app kept down after its restore broke off, started on what is there (module: the app)
    "backup-to": ("backups", True),     # a machine backs up to another one too, from now on (hosts: it, the other)
    "prune": ("prune", True),           # old snapshots off a backup machine, by its keep_* settings
    "self-update": ("apply", True),     # this node alone to the newest release, before the network's update (selfupdate.py)
    "boot-keys": ("unlock", False),     # the boot systems' SSH keys, after a controller phone's key came or went (unlock kit)
    "peer-remove": ("masters", True),   # one unknown VPN peer on every master (at: the full public key)
    "address-allow": ("unlock", True),  # a new address of a machine that waits at boot, for its unlock tunnel, once (at: the address)
    "boot-key-accept": ("unlock", True),    # a boot system's new key on record, as the person saw it (at: its fingerprint)
    "vps-restart": ("vps", True),       # a rented server off and on at its hosting provider (its API token in the store)
    "vps-revert": ("vps", True),        # ...its disk back to one of its server snapshots (at: the snapshot's name)
    "vps-rescue": ("vps", True),        # ...into its provider's rescue system and out again (at: on or off)
    "vps-snapshot": ("vps", True),      # a server snapshot at its hosting provider, while it runs
    "doctor": ("doctor", False),        # are this node's own tools here (install media, checks)
    "adopt": ("adopt", True),           # a waiting starter, taken in (take_in)
    "adopt-debian": ("adopt", True),    # a machine that runs Debian already, with its login's password once (adopt_debian)
    "router": ("openwrt", True),        # an OpenWrt router: its script run on it, its password once (router_apply)
    "service": ("service", True),       # one container of a machine's stack: restart, stop, start, logs; go-back, forget
    "reboot": ("power", True),          # a machine restarted, or switched off (power.py)
    "poweroff": ("power", True),
    "firmware": ("firmware", True),     # the firmware updates fwupd offers, installed; its update window restarts it
    "firmware-now": ("firmware", True), # ...and it restarts at once (firmware.py)
    "move": ("move", True),             # a part to another machine (partmove.py): hosts [from, to], module: the part
    "move-gone": ("move", True),        # the same from a machine that is dead: the part from its newest backup
    "switch": ("switch", True),         # a part to the machine that keeps it ready: hosts [where it runs], module: the part
    "switch-gone": ("switch", True),    # the same while the machine it runs on does not answer: a person starts it there
    "old-data": ("old-data", True),     # what a move left on the machine it left, removed: hosts [it], module: the part;
                                        # the record on stdin (old_data_tick, partmove.py)
    "desk-joined": ("client", True),    # a desktop installed over the VPN is in: its one-time VPN key goes: hosts [it]
    "desk-build": ("client", True),     # a person's computer's install media (desk_media): hosts [it], module: its system
    "erase": ("accounts", False),       # a person in every part that knows them (erase.py): at: the account's name, module: the parts chosen
    "export": ("accounts", False),      # a person's data as an AES-256 zip in control/exports/ (export.py): at, module as erase's;
                                        # its password on stdin (export)
    "netboot": ("netboot", True),       # a machine reinstalls itself over the network: hosts [it]; at: hours; module: restart|cancel|""
    "ai-load": ("ai", True),            # its local AI loads a model now and keeps it as ai.model: hosts [it]; at: the model
                                        # as it lists it (ai load --save; backlog 41, 18 Dec 2026)
    "card": ("card", True),             # a board's disk image onto the SD card in a reader of a machine (card.py, backlog 542):
                                        # hosts [the board, the machine]; at: the drive's by-id name; module: seen-MARK of what
                                        # was shown, and typed-NAME for a drive that is not empty or no SD card
}
# actions whose machines are in an order that means something (from, to): never rearranged (the lab, 9 Dec 2026: a
# move off the control node's own machine went the other way round)
ORDERED = {"card", "move", "move-gone", "switch", "switch-gone"}
MANY = ("apply", "update", "status", "plan", "reboot", "wake")      # what several machines may be asked for in one job
HOSTS_MOST = 1000                                   # ...so many at most: more is refused, never cut
# What an action may be asked with (POST /run, POST /api/jobs) besides its machines: `at`, `module`; and those that are the whole
# network's, with no machine named. What an action does not take is refused (not_taken), never left out without a word: something
# else ran then than what was asked for (a reinstall where its Cancel was meant, an apply to a name where an address was given)
WITH_AT = {"reboot", "poweroff", "wake", "self-unlock-on", "unlock", "at-boot", "unlock-pause", "setup", "restore", "service", "firmware", "firmware-now", "apply", "adopt", "netboot", "rotate-seed", "rotate-machine-key", "rotate-ca",
           "rotate-wireguard", "vps-revert", "vps-rescue", "boot-key-accept", "address-allow", "peer-remove", "ai-load", "remove-erase", "card", "erase", "export"}
WITH_MODULE = {"apply", "at-boot", "remove-erase", "card", "restore", "start-anyway", "service", "backup-to", "rotate-ring", "rotate-ca", "rotate-wireguard", "move", "move-gone", "switch",
               "switch-gone", "ring-on", "ring-off", "netboot", "erase", "export"}
WHOLE = {"backup", "check", "nbde-tang", "doctor", "tell-test", "rotate-ca", "rotate-wireguard", "ring-on", "ring-off", "unlock-pause",
         "erase", "export"}     # (at-boot: the network's without a machine, a machine's own with one, as /unlock/at-boot sets it)
# Unlock disk's ways that only the control node takes, around a planned restart (_tang_ask_seen, _tang_planned_over, recover):
# never a person's job through /run or /api/jobs, where "over" ended an Unlock disk somebody had pressed
INTERNAL_UNLOCK = ("planned", "over", "no-emergency")
# What a job's Retry may run again, as it was asked (Control.retry). Not: what needs a password once more (adopt-debian, router,
# export), a step of something longer (a move, a switchover, a rotation), and what is gone after it ran once
AGAIN = {"apply", "update", "self-update", "setup", "remove", "status", "plan", "check", "backup", "save", "restore", "unlock", "wake", "reboot",
         "mtu", "mtu-write", "prune", "doctor", "firmware", "firmware-now", "service", "build", "tell-test", "vps-snapshot"}
AGAIN_BARE = {"apply", "update", "status", "plan", "check", "backup", "save", "unlock", "wake", "reboot", "mtu", "prune", "doctor",
              "tell-test"}        # ...of these also a job from before it was kept what else was asked: there is nothing else
CHANGES = {"apply", "backup", "update", "self-update", "vps-restart", "vps-snapshot", "vps-revert", "vps-rescue", "save", "rotate", "rotate-seed", "rotate-machine-key", "rotate-ring", "rotate-luks", "rotate-ca", "rotate-wireguard", "setup", "build", "desk-build", "desk-joined", "restore", "unlock",
           "ring-off", "ring-on", "at-boot", "unlock-pause", "nbde-bind", "nbde-tang", "self-unlock-on", "self-unlock-off", "remove", "remove-erase",
           "start-new", "start-anyway", "prune", "backup-to", "service", "reboot", "poweroff", "firmware", "firmware-now", "move", "move-gone", "switch", "switch-gone", "erase",
           "old-data",
           "netboot", "mtu-write", "ai-load", "address-allow", "boot-key-accept", "peer-remove", "router", "card",
           "export"}       # (changes nothing, but who took whose data is the audit log's)
MODULE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
VPN_GROUP = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
WHEN = re.compile(r"^\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)?$")      # a snapshot's time, as `backups --porcelain` gives it     # these change machines or the fleet: the audit log says who



def not_taken(action, hosts, at="", module="", only=False, again=False):
    """Why a job is not started as it was asked for, or "": more machines, or more besides them, than its action takes.
    `again`: setup's install again (Install at … of a rented server installed before), of one machine, never with `only` or an
    address. It erases a server, so it is the value as it came, and True alone means it: "false", "0" and 1 are refused, not guessed."""
    if again is not True and again is not False:
        return "\"again\" is true or false: true installs a server again, which erases it"
    if only is not True and only is not False:
        return "\"only\" is true or false. With true, Set up installs nothing."
    if len(hosts) > HOSTS_MOST:
        return "more than %d machines in one job" % HOSTS_MOST
    if hosts and action in WHOLE:
        return "%s is not for single machines: name none" % action
    if action == "unlock" and at in INTERNAL_UNLOCK:
        return "unlock: %s is the control node's own (its planned restarts)" % at
    for what, given in (("at", at and action not in WITH_AT), ("module", module and action not in WITH_MODULE), ("only", only and action != "setup"),
                        ("again", again and action != "setup")):
        if given:
            return "%s takes no \"%s\"" % (action, what)
    if action == "apply" and module:        # what a person answered to the apply before (applyask.py), nothing else
        try:
            applyask.parse(module)
        except KiwiError:
            return "apply takes no \"module\" but an answer to what the last apply asked: without-backup:APP, data-from:APP:docker or data-from:APP:podman"
    if again and only:
        return "setup: \"only\" installs nothing and \"again\" installs it again: one of them"
    if again and at:
        return "setup with \"again\" installs the server at its hosting provider and takes no \"at\": an address is where Set up finds it"
    if again and len(hosts) != 1:
        return "setup with \"again\" installs one machine: name it"
    return ""


def starter_handshake(fleet_path, fleet_dir, address, code, preset, name, domain, ask=None):
    """The first half of taking a waiting starter in, the same from the control node and from a
    computer (`kiwi-server take-in`): the address and the name checked, the starter told the
    network's key with the code from its screen, its host keys kept for its address. (address, name)."""
    import ipaddress
    import yaml
    from . import setup as setupmod
    address = (address or "").strip()
    try:
        ipaddress.ip_address(address)
    except ValueError:
        raise KiwiError("An address looks like 192.168.1.30: the waiting machine shows its own on its screen.")
    if preset not in setupmod.PRESETS:
        raise KiwiError("which preset?")
    name = (name or "").strip().lower()
    hosts = (yaml.safe_load(util.read_text(fleet_path)) or {}).get("hosts") or {}
    if name and name in hosts:
        raise KiwiError("there is already a machine called %s" % name)
    if any(str((h or {}).get("network", {}).get("address", "")).split("/")[0] == address for h in hosts.values()):
        raise KiwiError("a machine of the network has that address already")
    pub = os.path.join(fleet_dir, "secrets", "admin_ed25519.pub")
    if not os.path.isfile(pub):
        raise KiwiError("the network's admin SSH key is missing (secrets/admin_ed25519.pub)")
    key = util.read_text(pub).strip()
    nonce = pysecrets.token_hex(16)
    answer = (ask or _ask_starter)(address, {"nonce": nonce, "key": key, "network": domain,
                                             "mac": join_mac(code, "kiwi-join-1", nonce, domain, key)})
    keys, hostname = list(answer.get("host_keys") or []), str(answer.get("hostname") or "")
    # the answer counts only from the machine that knows the code, and only as keys, nothing else
    if not util.same_mark(answer.get("mac"), join_mac(code, "kiwi-join-2", nonce, "\n".join(keys), hostname)):
        raise KiwiError("the answer at %s is not from the machine whose setup code you typed: nothing was kept" % address)
    if not keys or len(keys) > 4 or not all(isinstance(k, str) and HOST_KEY.match(k) for k in keys):
        raise KiwiError("the machine at %s sent something that is not its SSH host keys: nothing was kept" % address)
    known = os.path.join(fleet_dir, "secrets", "known_hosts")
    subprocess.run(["ssh-keygen", "-R", address, "-f", known], capture_output=True)
    if os.path.isfile(known + ".old"):
        os.remove(known + ".old")
    with open(known, "a") as fh:
        for k in keys:
            fh.write("%s %s\n" % (address, k))
    return address, name


HOST_KEY = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/]{40,1000}={0,2}$")
HOSTNAME = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,62})$")


def join_mac(code, *parts):
    """The proof of the code on a starter's screen, without sending the code: HMAC over the parts.
    Both sides know the code (the person typed it on one, the other shows it); a device that only
    answers at the address does not, so it can neither take the network's key nor send keys of its own."""
    msg = "\x1f".join(str(p) for p in parts).encode()
    return hmac.new((code or "").strip().lower().encode(), msg, hashlib.sha256).hexdigest()


FIRST_RESERVED = storemod.OWN_WAYS + ("desktop",)      # the store's own ways: no controller is called so
OWN_USERS = ("admin", "control", "recovery", storemod.EMERGENCY, "scim", "starter", "?",     # who the audit log names that is no controller
             "riseup", "certificate", "runbook")                         # (and who starts a job without a person: AUTOMATIC)


# the account that is logged in at a shared controller, as it says with a request (web.py, bearer): for that request only
SAID_PERSON = contextvars.ContextVar("said_person", default="")
# a request of the page's (web.py sets it): it waits for the lock in one of the page's threads, and so does not wait in line
# behind Gate.WAITERS others (backlog 547). A job's own thread never has it: a job always waits for its turn
ASKS = contextvars.ContextVar("asks", default=False)
# (user, person): what `user` does in this block is done for `person`, whoever that controller is now (an offboarding's
# removals and jobs: they come from the control node's loop, hours after the person who began it asked)
DONE_FOR = contextvars.ContextVar("done_for", default=None)
PERSON = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")


def first_controller_problems(controller, combined):
    """What is wrong with the first controller a first run is asked to make, as {field: why} (`kind`: a
    controller key of the other kind than the secret store gets); {} when it is right. `controller`:
    (name, controller key); `combined`: the store gets hybrid keys (store_keys: combined), else classic."""
    name, key = (str(x or "").strip() for x in controller)
    wrong = {}
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,27}", name):
        wrong["name"] = "A name for the controller: lowercase letters, digits and hyphens, like phone."
    elif name in FIRST_RESERVED:
        wrong["name"] = "%s is the name of one of the secret store's own keys: take another, like phone." % name
    if not storemod.is_public(key):
        wrong["key"] = "That is not an age public key (age1… or age1pq1…)."
    elif storemod.is_pq(key) != bool(combined):
        wrong["kind"] = ("That controller key is hybrid (age1pq1…), and the secret store gets classic keys (age encrypts for "
                         "one kind only): send a classic key (age1…), or choose hybrid keys (store_keys: combined)."
                         if storemod.is_pq(key) else
                         "That controller key is classic, and the secret store gets hybrid keys (store_keys: combined; "
                         "age encrypts for one kind only): send a hybrid key (age1pq1…), or choose classic keys.")
    return wrong


def _first_ca(fleet_dir, data):
    """The network's CA, made with the first run as the first apply would make it (the same folder, days and
    name constraints): its certificate goes to the controller with the answer, over the connection it trusts.
    When openssl cannot make it here, the first apply makes it, as before."""
    from . import certs
    defaults = data.get("defaults") or {}
    tls = defaults.get("tls") or {}
    if not tls.get("auto", True):
        return
    try:
        certs.ensure_ca(os.path.join(fleet_dir, str(tls.get("ca_dir") or "secrets/ca")), int(tls.get("days") or certs.DAYS),
                        tls.get("name_constraints") or [], tls.get("ca_key"))
    except (KiwiError, OSError) as e:
        util.note("no CA yet (%s): the first apply makes it" % e)


def _ask_starter(address, body, timeout=30):
    """The waiting starter's answer to being taken in (join_as_starter, through its page's API),
    or KiwiError with what it said. HTTPS with the starter's own certificate, which nobody vouches
    for: what proves the answer is its HMAC with the code (join_mac), not the certificate."""
    import ssl
    import urllib.error
    import urllib.request
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    req = urllib.request.Request("https://%s:8743/api/join-me" % address, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            out = json.loads(r.read(100000) or b"{}")
    except urllib.error.HTTPError as e:
        with e:
            try:
                why = json.loads(e.read(10000) or b"{}").get("error")
            except ValueError:
                why = None
        raise KiwiError(why or "the machine at %s said no (%d)" % (address, e.code))
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise KiwiError("no starter stick answers at %s: is it powered on, and does its screen show that address? (%s)"
                        % (address, getattr(e, "reason", e)))
    if not out.get("host_keys"):
        raise KiwiError("the machine at %s gave no host keys" % address)
    return out


EVERY = "every machine"         # Control._busy while a job works on all of them


def update_hosts(listed, hosts=(), last=()):
    """The machines Update network takes, in its order (the page's button, Kiwi Server's, `kiwi-server update`): the
    ones named (Update for the ticked ones, a failed update's Retry and Skip: they ran the whole network, 13 Dec 2026),
    else every one that is set up (one not installed yet stopped every update before it began); the ones in `last`
    (the control node's own machine: its apply may restart its page) at the end. `listed`: `list --porcelain`'s hosts."""
    if not listed:
        raise KiwiError("there are no machines yet")
    if hosts:
        names = [h["name"] for h in listed if h["name"] in set(hosts)]
    else:
        names = [h["name"] for h in listed if h.get("phase") == "applied"]
    if not names:
        raise KiwiError("no machine is set up yet: there is nothing to update")
    return [n for n in names if n not in last] + [n for n in names if n in last]


def update_command(path, names, network, check_masters=False):
    """Only one machine may be set up. The names to apply then say nothing about which ones the person named."""
    flags = ["--network-update"] if network else ["--check-masters"] if check_masters and len(names) == 1 else []
    return ["apply", path] + flags + ["--update", "--careful", "--reboot"] + names


class Gate:
    """The control node's lock (the owner, 20 Nov 2026: one lock for everything is not how a network
    of many machines works). `with gate:` is alone, as a plain lock was: what changes the fleet's
    files or the store waits for every job and holds new ones off. `with gate.machines(names):` is
    a job on these machines: it runs beside jobs on other machines, and after one on the same.

    `with gate:` is also the one place that decides whether a change may begin and whether it is done (24 Dec 2026: a device
    added while a controller's push waited to be opened stood in the audit log, and was gone after the next login). `begins`
    puts what lies on the disk under it, or raises: then nothing is changed. `ends` has it on the disk, or raises: then
    it is not said as done. `with gate.anyway():` is for what changes nothing that has to be saved, and for what opens the store.

    The page's requests that wait for it wait in the page's threads, which /healthz, the agents' reports and every read need
    too: at most WAITERS of them wait at once (backlog 547, 26 Dec 2026: a request that waited on the event loop held every
    other one for the two minutes of a job). One more is refused at once with Busy (web.py answers it 503), or gets False
    where it gave a `timeout`. A job's own thread is never refused."""

    WAITERS = 16                # of the page's 40 threads (anyio's default): the other 24 are always there for the rest

    def __init__(self, begins=lambda: None, ends=lambda: None):
        self._begins, self._ends = begins, ends
        self._c = threading.Condition()
        self._alone = False         # held alone
        self._asking = 0            # waiting to hold it alone: no new job starts, so they get their turn
        self._at_work = {}          # a job's token -> its machines
        self._asks = 0              # the page's requests that wait now (ASKS): for it, or in turn() behind one that does

    def _in_line(self):
        """Under self._c, before a wait: one more request of the page's waits now, or Busy when WAITERS already do."""
        if not ASKS.get():
            return False
        if self._asks >= self.WAITERS:
            raise util.Busy()
        self._asks += 1
        return True

    def acquire(self, blocking=True, timeout=None):
        """Alone; False when not `blocking` and taken, or still taken after `timeout` seconds."""
        with self._c:
            if not blocking and (self._alone or self._at_work):
                return False
            if not (self._alone or self._at_work):
                self._alone = True
                return True
            end = None if timeout is None else time.monotonic() + timeout
            try:
                lined = self._in_line()
            except util.Busy:
                if timeout is not None:
                    return False
                raise
            self._asking += 1
            try:
                while self._alone or self._at_work:
                    left = None if end is None else end - time.monotonic()
                    if left is not None and left <= 0:
                        return False
                    self._c.wait(left)
            finally:
                self._asking -= 1
                self._asks -= lined
                self._c.notify_all()        # (a job that waited for this one to stop asking)
            self._alone = True
            return True

    @contextlib.contextmanager
    def turn(self, lock, timeout=None):
        """`lock` (a threading.Lock), waited for in the same line as the gate: a request behind one that waits for a job
        (Control.join's lock) counts as waiting too. It gives False when it is still taken after `timeout` seconds."""
        mine = lock.acquire(blocking=False)
        if not mine:
            with self._c:
                lined = self._in_line()
            try:
                mine = lock.acquire(timeout=-1 if timeout is None else timeout)
            finally:
                with self._c:
                    self._asks -= lined
        try:
            yield mine
        finally:
            if mine:
                lock.release()

    def release(self):
        with self._c:
            self._alone = False
            self._c.notify_all()

    def __enter__(self):
        self.acquire()
        try:
            self._begins()
        except BaseException:
            self.release()
            raise
        return self

    def __exit__(self, kind, _e, _tb):
        try:
            if kind is None:
                self._ends()
        finally:
            self.release()

    @contextlib.contextmanager
    def anyway(self):
        self.acquire()
        try:
            yield self
        finally:
            self.release()

    def locked(self):
        with self._c:
            return self._alone or bool(self._at_work)

    @contextlib.contextmanager
    def machines(self, names):
        names, token = set(names), object()
        with self._c:
            if self._alone or self._asking or any(names & w for w in self._at_work.values()):
                lined = self._in_line()
                try:
                    while self._alone or self._asking or any(names & w for w in self._at_work.values()):
                        self._c.wait()
                finally:
                    self._asks -= lined
            self._at_work[token] = names
        try:
            yield
        finally:
            with self._c:
                del self._at_work[token]
                self._c.notify_all()


def _policy_shape(policy):
    """A clevis policy without what changes each time a ring is asked: an advertisement's signatures (its
    payload, the ring's keys, stays)."""
    if isinstance(policy, dict):
        return {k: (v.get("payload") if k == "adv" and isinstance(v, dict) else _policy_shape(v)) for k, v in policy.items()}
    if isinstance(policy, list):
        return [_policy_shape(x) for x in policy]
    return policy


def _hours(seconds):
    """"24 hours", "2 minutes": a span as a person reads it."""
    return "%d hours" % (seconds // 3600) if seconds >= 7200 else "%d minutes" % max(1, seconds // 60)


# a line said for a command line: a command to type, or a file or folder to open (/fleet/federation.yaml, ~/kiwi2)
CLI_ONLY = re.compile(r"kiwi-server |(?<![\w.])(?:~|\.{1,2})?/[A-Za-z_.~]")


def link_said(lines, card, partners, info, places=()):
    """What taking another network's link file did, in the words of the page and of Kiwi (the owner: people get words,
    codes or buttons, never a file to edit or a command to type; the one who acts is named). ([lines], [the machines
    whose Apply brings the link to them]). `lines`: what `federate --accept` said for a command line; a line of it that
    names a command, a file or a folder (`places`, or any path) is the command line's alone, and its sentence about the
    link itself is said here instead. `card`: the link file as read; `partners`: federation.yaml now; `info`: the
    listing (the master, and `changed`: whose Apply waits). The master takes the link with its next apply; its Apply is
    offered when it waits for one (a master not applied yet takes it with its first)."""
    from . import federation as fedmod
    name = str((card or {}).get("name") or "") if (card or {}).get("federation-signed") != 1 else ""
    network = (fedmod.linked_as(partners, name, card) or name) if name else ""
    kept = [x for x in lines if not CLI_ONLY.search(x) and not any(p and p in x for p in places)
            and not (network and x.startswith("%s is a linked network of " % network))]
    if not network:                     # the certificates a linked network sent back: said as they are
        return kept, []
    first = ("%s linked; shares kept." % network if (partners.get(network) or {}).get("share")
             else "%s linked: nothing shared. Set access." % network)
    apply = linked_apply(info, {})
    last = ["%s: at next apply." % " and ".join(apply)] if apply else []
    return [first] + kept + last, apply


def linked_apply(info, partners):
    """The machines whose Apply brings a change of Linked networks to them, as link_said offers the master's: the master,
    then the machines something is shared of with a linked network (`partners`' share: a machine, machine:port or
    service.machine), only those whose Apply waits (`info`'s changed; a machine not applied yet takes it with its
    first). `info`: the listing (`list --porcelain`)."""
    hosts = [h for h in info.get("hosts") or [] if not h.get("standby_of")]
    shared = {str(e).split(":")[0].split(".")[-1] for p in (partners or {}).values() for e in (p or {}).get("share") or []}
    waits = set(info.get("changed") or [])
    return [h["name"] for h in hosts if h.get("role") == "master" and h["name"] in waits] + \
        [h["name"] for h in hosts if h.get("role") != "master" and h["name"] in shared and h["name"] in waits]



def unlock_lists(fleet_dir):
    """The Tang servers' lists as this control node numbered them (tangkeys.LISTS)."""
    from . import tangkeys
    try:
        got = json.loads(util.read_text(os.path.join(fleet_dir, tangkeys.LISTS)))
        return got if isinstance(got, dict) else {}
    except (OSError, ValueError):
        return {}


def heard_of(lists, machine, serve, facts):
    """{"heard": bool} for one Tang server of Disk unlock's picture: its machine's last report names a list number at least
    as high as the newest this control node gave it; {} where either is not known."""
    want = (lists.get("%s/%s" % (machine, serve.get("ring"))) or [None])[0]
    got = ((facts or {}).get("tang_said") or {}).get(serve.get("ring"))
    if want is None or not isinstance(got, dict):
        return {}
    return {"heard": int(got.get("n") or 0) >= int(want)}


def runtime_dir(fleet_path, base=None):
    base = base or os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm"      # in RAM: job logs, the last look
    return os.path.join(base, "kiwi-control-%s" % hashlib.sha256(os.path.abspath(fleet_path).encode()).hexdigest()[:12])


_TRIES = threading.Lock()         # Control.failures


class Control:
    def __init__(self, fleet_path, kiwi_cmd=None, status_minutes=10, watch_seconds=60, clock=time.time, run_dir=None):
        self.fleet_path = os.path.abspath(fleet_path)
        self.fleet_dir = os.path.dirname(self.fleet_path)
        util.network_zone(self.fleet_path)      # every time it shows (util.at)
        self.dir = os.path.join(self.fleet_dir, "control")          # on disk: the salt, the audit log, the sync stamp
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        # the shape of what this folder keeps (shape.py): this release's from now on. A later one: a newer release wrote
        # it, and this one may not read all of it (the own update's guard never starts an older release on it)
        had, _has = shapemod.keep(self.dir)
        if had > shapemod.SHAPE:
            util.warn("control: this folder was written by a newer kiwi-server (shape %d, this release reads %d): "
                      "update this control node" % (had, shapemod.SHAPE))
        self.run = run_dir or runtime_dir(self.fleet_path)
        self.jobs_dir = os.path.join(self.run, "jobs")
        os.makedirs(self.jobs_dir, mode=0o700, exist_ok=True)
        # a job's log: written here, whole (this container's own memory, with its limit). What is kept of it, LOG_KEPT
        # bytes at most, also lies in the machine's own memory where the container has it bound (KIWI_STORE_RAM, as the
        # open store), so that it outlives a restart of the control service, which ends every update of the network (22
        # Dec 2026). Never on a disk: it can hold what a machine printed
        keep = os.environ.get("KIWI_STORE_RAM")
        self.logs_dir = os.path.join(runtime_dir(self.fleet_path, keep), "logs") if keep else self.jobs_dir
        self._kept_logs = {}                  # a job that runs: its id -> what is kept of its log so far (_mirror)
        self._restarted_jobs()
        self.store = storemod.Store(self.fleet_dir)
        try:
            self.store.finish_swap()          # (a credential reset a power cut stopped in its last step: before anything reads)
        except (KiwiError, OSError) as e:     # (the page has to come up all the same. Opening the store tries it again)
            util.warn("control: a change of the keys is still to be finished: %s" % e)
        self.kiwi = kiwi_cmd or [sys.executable, "-m", "kiwiserver"]
        self._downloads, self._download_lock = {}, threading.Lock()
        self._stopping_downloads = False
        # the newest kiwi-server release of this one's major: Update network brings it here first. And the newest there
        # is: a later major is said on Home, and taken by nobody but a person
        self.newest_release = lambda: selfupdate.newest(major=selfupdate.version(VERSION)[0])
        self.newest_major = selfupdate.newest
        self.status_minutes = status_minutes
        self.watch_seconds = watch_seconds
        self._dns_lock = threading.Lock()
        self._dns_again = 0
        self._riseup_at = 0         # when Riseup certificates were last looked at (loop)
        self.clock = clock
        self._no_ones, self._over_ids, self._ids = set(), set(), {}     # (_nobodys, persons_over, _persons_ids)
        self._allowing = threading.Lock()     # one run at a time tells the masters who may allow an address (allow_follow)
        self._boot_keys_at = 0                # not before: the boot systems' SSH keys (boot_keys_tick)
        self._watch_lock = threading.Lock()   # watch.json (watch_token): no job reads it, so nothing waits for one
        self.lock = Gate(self._change_begins, self._change_ends)       # alone for what changes the fleet; jobs on different machines side by side
        self._ending = threading.Lock()       # what a job does when it ends, one job at a time
        self._working = {}                    # a running job's id -> its machines, or EVERY
        self._procs = {}                      # a running job's id -> its process (Stop: control.stop)
        self._stopped = {}                    # a job's id -> who stopped it
        self._unwritten = {}                  # a job's id -> its state, when its file could not be written (RAM full)
        self._queue = []                      # the jobs that wait for their turn, in their order (docs/design/jobs.md)
        self._going = {}                      # a job past the queue, until its end: its id -> its machines, or EVERY
        self._installs = {}                   # job id -> job and its server number, where known
        self._turns = threading.Condition()   # for both: the queue moves when a job ends, is stopped or is asked for
        self.look_lock = threading.Lock()     # one look at a time; it does not wait for a job (refresh_status)
        self._busy = None                     # the machines the running job works on; EVERY: all of them
        self._retrying = set()                # machines whose waiting apply this node started and that has not ended
        self._book = threading.Lock()         # for _retrying
        self._password_lock = threading.Lock()        # password.json: a login writes it, and the switch on Controllers
        self._mode_lock = threading.Lock()            # a switch excludes password checks that need not wait for a job
        self._erase_lock, self._erase_asks = threading.Lock(), {}       # {machine: what erase_asked was told, and when}
        self.accounts_turn = threading.RLock()  # accounts_alone
        self._boots_path = os.path.join(self.dir, "boots.json")
        self._boots, self._boot_seen, self._sent = {}, {}, {}  # boot id, receipt time and signed report time
        self._sent_body = {}                     # the sums of the reports of its last second: the same one again is a repeat
        self._planned, self._goodbye, self._report_locks = {}, {}, {}
        self._boots_saved = 0                    # when boots.json was written last
        try:
            kept = json.loads(util.read_text(self._boots_path))
            if kept.get("control") == os.environ.get("KIWI_CONTROL_HOST", ""):
                self._sent = {n: t for n, t in kept.get("sent", {}).items() if type(t) is int}
                for n, boot in kept["boots"].items():
                    at = kept["reported"].get(n)
                    if not (HOST.fullmatch(n) and isinstance(boot, str) and boot and type(at) in (int, float) and 0 <= at <= self.clock()):
                        continue
                    self._boots[n], self._boot_seen[n] = boot, at
                    reason = kept.get("goodbye", {}).get(n)
                    if isinstance(reason, str) and reason:
                        self._goodbye[n] = reason
                    plan = kept.get("planned", {}).get(n)
                    if isinstance(plan, dict) and isinstance(plan.get("job"), str) and plan["job"] and \
                            all(type(plan.get(k)) in (int, float) for k in ("start", "until")) and 0 <= plan["start"] < plan["until"] < float("inf"):
                        self._planned[n] = plan
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as e:
            util.warn("control: could not read the last boots: %s" % e)
        self._restart_news = {}               # machine -> {boot, at, since}: back from a restart nobody planned, not told yet
        self._restart_told = {}               # machine -> {host, at, how, told}: the last such restart told (restarted())
        self._opened = None                   # who opened each machine's disk at its last start (opened)
        self._self_asked = {}                 # machine -> its maintenance window's last question for Self-unlock, when, which window
        self._self_on = {}                    # machine -> the last job that turns Self-unlock on there: one at a time
        self._self_lock = threading.Lock()
        self._opened_ask = {}                 # machine -> until when a Tang server's report may still tell it
        self._opened_lock = threading.Lock()
        self._several = {}                    # the last restarts of several machines, by their job's id: its meta (_told_down)
        self._unlock_told = {}                # machine -> (when, who): the last unlock run or told of here
        self._reported_at = {}                # machine -> when its last report was taken
        self._asks_from = clock()             # since when this node takes reports (asking)
        self._reported_to = {}                # machine -> (the name of this page it reported to, since when) (reported_to)
        self._login_book, self._login_write = threading.Lock(), threading.Lock()
        self._logins_dirty = False
        self._login_file = os.path.join(self.dir, "controller-logins.json")
        try:
            logins = json.loads(util.read_text(self._login_file))
            self._controller_logins = logins if isinstance(logins, dict) else {}
        except (OSError, ValueError):
            self._controller_logins = {}
        self._seen_at = {}                    # (desktop_at or controller_at, its name) -> the name of this page it asked at last (client_at)
        self._down = {}                       # machine -> {why, by, at, boot, job}: it goes down on purpose (down())
        self._ends_here = {}                  # job -> what it says of this node's own restart, which it ends with (ending())
        self._down_person = {}                # (machine, at) -> whether its disk then waits for a person
        self._links_new, self._links_refused = set(), {}      # linked networks heard since links_tick; what was not taken of each
        self._links_said, self._links_other = {}, False       # what each one, and each machine's alias_cert, said last; something else since
        self._page_name = ("", 0)             # (the page's name as the network's file has it, since when) (old_address)
        self._host_keys_asked = {}            # machine -> the SSH host key its pieces were last made again for
        self._names_held = {}                 # machine -> whether its last report said it holds a zone (_names_seen)
        self._held_lock = threading.Lock()    # for the list of them on the disk (_keep_held)
        self._held_before()
        self._noted = {}                      # machine -> the pieces it runs that the fleet's memory knows of (_note_runs)
        self._role_failed = {}                # machine -> whether its last report said its role failed (_note_role_failed)
        self._opened_beside = {}              # machine -> the restart (its last report's time) Unlock disk was started for
        self._pieces_making = threading.Lock()    # the machines' pieces: one making at a time (publish)
        self._pieces_stamp = None             # the network as it was when they were made last
        self._pieces_missing = set()          # the machines whose bundles could not be made at the last run
        self._pieces_failed = -1e9            # when a making of them failed last (time.monotonic)
        self.skips = updateskip.Skips(self.dir)
        self._skip_reported = {}
        self._orders_lock = threading.Lock()  # orders.json
        self._kept_seen = {}                  # machine -> what it said it keeps of an app's data from before (_note_kept)
        self._down_lock = threading.Lock()    # _down and boots.json
        self._down_from_jobs()
        self._coming = set()                  # machines a look after their report is under way for
        self._reads = {}                      # what a `--porcelain` read worked out, until the fleet changes (_read_once)
        self._gen = 0                         # counted up with every job that ends: nothing kept outlives one
        self.failures = {}                    # address -> [times] of failed logins
        self._login_why = contextvars.ContextVar("login_why", default="")   # a refusal belongs to this request alone
        self._moves_lock = threading.RLock()  # a computer's move begun, asked about, given up: one at a time
        self._session_key = pysecrets.token_bytes(32)   # sessions end with the process, as the open store does
        self.emergency_logins = emergencylogin.EmergencyLogins(self)
        self.join_logins = joinlogin.JoinLogins(self)      # who joins by a login of their person, and what "Not me" puts out
        self._logins = {}           # login id -> its token's parts as last used (_token): one login, whichever of its cookies asks
        self._last_unlock = {}      # login id -> earliest last use of a cookie that still counts
        self._signed_in = {}        # login id -> when its person last signed in at the accounts
        self._page_locked = set()   # login ids that are locked until somebody unlocks them (pagelock.py)
        self._lock_after_kept = (None, pagelock.DEFAULT)
        self._why_kept, self._why_lock = (0, ""), threading.Lock()     # why the network password is taken, as asked last (password_now)
        self._logged_out = set()              # as long as this process can check the cookie, even after a clock correction
        self._logout_lock = threading.Lock()
        self._ident = None                    # the key the password made, while the store is open (_identity)
        self._key_lock = threading.RLock()    # it is set, or the store closes: one of them (after answers.steady, never before)
        self._unsaved = ""                    # why the last save failed: the loop saves again, Overview says so until then
        self._replaced = None                 # when a controller's network data replaced changes that were never saved
        self._held_closed = False             # a person pressed Lock: it stays closed until a login or a restart
        self._saved = {}                      # name -> sha256 of the fleet file as it was last saved or opened
        self._age = {}                        # name -> sha256 of its encrypted file on disk, as this process left it
        self._arming = threading.Lock()       # see arm_auto
        self._arm_due = self._renew_due = self._rotate_due = False     # keys_follow retries while the store stays open
        self._arm_again, self._arm_said = 0, ""       # when it tries the next time, and what was said about it last
        self._owed = []             # lines of the audit log that a full disk did not take (audit_later)
        self._half = None           # a change of the keys that the disk stopped in its last step: (its key, do the admin logins end?)
        self._joins = {}                      # the invites that are out: sha256 of the code -> {id, expires, made, by, meta}
        self._joins_used = {}                 # ...and the used ones, for their time: sha256 of the code -> {name, key, expires}
        # a new controller waits for a yes from a device that is in (docs/design/controllers.md): off until a Kiwi that
        # understands `waits` is out; then on for every join
        self.join_approval = os.environ.get("KIWI_JOIN_APPROVAL") == "1"
        self._waiting = {}                    # name -> its join request: {key, fingerprint, invite, since, from, again, code, expires, meta, client, by, person}
        # one join or answer at a time: two at once used one invite twice (two requests of one code allowed in the same moment).
        # Taken before self.lock, never under it
        self._join_lock = threading.Lock()
        self._refused = {}                    # name -> until when a refused one is told so
        self._phone_lock = threading.Lock()   # phone-codes.json (a phone's one-time place on the VPN)
        self._own_lock = threading.Lock()       # one phone's own place at a time (add_own_device)
        self._ready = {}                      # device -> the masters that had its key and what to say on a second ask
        self._phones_lock = threading.RLock()   # kiwi-phones.json, and who asked how often (device_near)
        self._phone_asks = {}                   # address -> times of the phones' questions from it in the last minute
        self._moved_lock = threading.Lock()   # moved.json (what moves left behind, partmove.py)
        self._sweeping = threading.Lock()     # one sweep of the one-time places at a time (sweep_soon)
        self._netboot_lock = threading.Lock()     # the installers that wait: a report's word or the sweep, one at a time
        self._media_lock = threading.Lock()       # install media's keys: a first contact or a report's word, one at a time
        self._media_open = {v.get("host") for v in self._media_now()[0].values() if not v.get("waiting") and not v.get("done") and not v.get("refused")}
        self._media_tries = {}                     # address -> times of its first contacts in the last minute
        self._netboot_since = clock()             # an installer queued before this lost its RAM with a restart
        self._join_tries = {}                 # address -> {n: wrong codes, until: refused until}: the invites' back-off
        self._setup_code = None               # the first run's code, while there is no network here yet
        self._joined = ""                     # a starter: the network whose control node took it in
        self._joining = ""                    # ... and the one taking it in right now (its slow SSH step)
        self._hoster = {}                     # the first run: a sign-in at a hoster, by its handle (hoster_start)
        self._vps_looks = {}                  # a Server page waiting for its snapshots, by machine
        self._vps_lock = threading.Lock()
        self._spare = {}                      # the spare control node as it answered last (spare_tick)
        self._spare_net = None, 0             # the network data as it was last read for it, encrypted, and when that was the newest
        self._spare_had = None                # the network data the spare said last that it has (_spare_files)
        self._spare_jobs = 0                  # the jobs that hold the lock now (_as_it_begins)
        self._spare_book = threading.Lock()   # for the number
        self._spare_turn = threading.Lock()   # one word to the spare at a time: its loop's, an offboarding's, a job's
        self._forgot = {}                     # a machine that was the spare -> when it was last told to forget
        # which of the two is the control node, and whether this one may act by itself (charge.py)
        self.charge = chargemod.Charge(self.fleet_dir, os.environ.get("KIWI_CONTROL_HOST") or "control", self._masters_told,
                                       self.stand_down, clock)
        self._looked = False                  # did it ask since its start whether another one took over (looks_first)
        self._named = False                   # the masters' DNS servers lead the control page's name here (names_tick)
        self._sums = {}                       # install media's SHA-256 by path, with the size and time they were taken at
        self._cred_reset = credreset.CredentialReset(self)      # one for this process: it counts the time (cred_reset)
        self._ended = {}                      # account:<name> -> since when none of its logins counts (sessions_end)
        self._live = {}                       # account:<name> -> its login's last use (roles_tick looks at these)
        self._roles_lock = threading.RLock()   # roles.json and the note of what has not reached it yet
        self._people_kept = (None, {})        # the state file's mark, and what it has of people's rights (ended_since)
        self._people_looked = 0               # people_tick: the last look at who may do what in the apps
        self._people_again = False
        self.people_work = threading.Lock()
        from . import adminlogin
        self.admin_login = adminlogin.Switch(self)
        self._accounts_kept = {}              # the Accounts page's reads: argv -> (until, answer); "down" -> (until, error)
        self._play_last = {}                  # the game page: (machine, container) -> when it was last clicked
        self._play_conf = (0, None)           # the accounts' OpenID configuration, as last asked: (until, conf)
        self._shown = set()                  # secrets shown since this node started (shown): one entry each
        self.offboard_lock = threading.RLock()  # an offboarding's record, read and written in one piece (offboard.py)
        self.offboard_work = threading.Lock()   # its removals and jobs, one at a time: a machine's job may hold them up
        self.offboard_cuts = threading.Lock()   # its VPN devices off the masters' VPN servers and on again, one after the other
        self._barred = None                   # (controllers, accounts) of who is being offboarded: refused (barred)
        self._ssh_seen = {}                   # machine -> the SSH logins its reports wrote in the last hour (ssh_logins)
        self._ssh_said = {}                   # (machine, what) -> when "ssh logins left out" was written for it
        self._ssh_here = None                 # this node's own addresses (sshlogins.local_addresses), looked up once
        self._audit_lock = threading.Lock()   # a line written, or the old ones dropped: one at a time
        self._audit_looked = -1e9             # when the audit log was last looked through for old lines
        self._held_out = {}                   # address -> until when it may not send the setup code (lock_out)
        try:
            if self._staging_left():          # a restore a power cut stopped half way: undone, the node is fresh again
                self.audit("admin", "a restore that stopped half way (a power cut?) was undone: this machine waits for a "
                                    "network again")
        except Exception as e:      # noqa: BLE001 - said; the page starts anyway
            util.warn("a restore that stopped half way could not be undone: %s" % e)
        try:
            due = json.loads(util.read_text(self._opening_note) or "{}")     # a push alone leaves an empty note
            self._rotate_due, self._roles_pending = bool(due.get("rotate")), due.get("roles")
            self._no_ones.update(due.get("nobody") or [])
            self._over_ids.update(due.get("over") or [])
        except FileNotFoundError:
            pass
        except (OSError, ValueError, AttributeError, TypeError) as e:
            util.warn("The control node could not read the pending changes to the store opening keys (%s)." % e)
            self._rotate_due = True
        try:
            self._adopt_open()
        except Exception as e:      # noqa: BLE001 - said; the page starts anyway
            util.warn("the open network data was not taken over from the process before: %s" % e)
        self.admin_login.retry(deliver=False)

    # ---- the password and the store ----------------------------------------------------
    @property
    def answers(self):
        """The key pair that signs this node's answers to the desktops (answers.py)."""
        from . import answers
        return answers.Answers(self.store)

    @property
    def salt_file(self):
        return os.path.join(self.dir, "salt")

    def _fleet_file(self, name):
        return os.path.join(self.fleet_dir, os.path.basename(self.fleet_path) if name == "fleet.yaml" else name)

    def ready(self):
        fleet = self._fleet_file("fleet.yaml")
        plain = os.path.isfile(fleet) and not os.path.islink(fleet)
        if not self.store.exists() or not (plain or os.path.isfile(fleet + ".age")):
            return False
        return self.network_mode() == "accounts" or os.path.isfile(self.salt_file)

    def damaged(self):
        names = [n + ".age" for n in FLEET_FILES] + ["secrets.age", "secrets.recipients"]
        bad = []
        try:
            accounts = self.network_mode() == "accounts"
        except KiwiError:
            return ["secrets/controllers.json" if self.store.is_open() else storeopen.COPY]
        if accounts:
            try:
                storeopen.read(self.fleet_dir)
            except KiwiError:
                bad.append(storeopen.FILE)
        else:
            names.append("control/salt")
        return bad + [n for n in names if os.path.isfile(os.path.join(self.fleet_dir, n))
                      and os.path.getsize(os.path.join(self.fleet_dir, n)) == 0]

    # ---- the first run, from this machine's page -------------------------------------
    # A machine with nothing on it yet (no store, no fleet file) offers the questionnaire of
    # `kiwi-server init` on its page. Whoever opens the page first would own the new network,
    # so the page asks for a code that only the person who started it can read: `serve`
    # prints it (the container's log, the machine's console). The new fleet is made in RAM
    # and reaches the disk encrypted only, as everything on a control node.
    def fresh(self):
        fleet = self._fleet_file("fleet.yaml")
        return not (self.store.exists() or os.path.lexists(fleet) or os.path.isfile(fleet + ".age")) or self._first_run_cut_off()

    def _first_run_cut_off(self):
        """Are the network's files here only those of a first run that a full disk or a power cut stopped while it wrote them? Nobody was
        shown its recovery key and no password opens it: it is made anew. Its record has the sum of each, so that no other network's
        files pass for them."""
        try:
            sums = json.loads(util.read_text(self._fleet_file(FIRST_RUN)))
            return not os.path.lexists(self._fleet_file("fleet.yaml")) and all(
                not os.path.lexists(self._fleet_file(n)) or util.sha256_file(self._fleet_file(n)) == sums.get(n)
                for n in (storemod.FILE, "fleet.yaml.age"))
        except (OSError, ValueError, AttributeError):
            return False

    def setup_code(self):
        if not self._setup_code:
            raw = pysecrets.token_hex(4)
            self._setup_code = "%s-%s" % (raw[:4], raw[4:])
        return self._setup_code

    def _tries(self, address, now):
        """The wrong tries of the last ten minutes from this address. Always the same list, and one thread at a time: each login made one
        anew, and of the tries sent at the same moment all but one were not counted (28 Dec 2026)."""
        with _TRIES:
            tries = self.failures.setdefault(address, [])
            tries[:] = [t for t in tries if 0 <= now - t < 600]
            return tries

    def _failed(self, address):
        with _TRIES:
            self.failures.setdefault(address, []).append(self.clock())

    def setup_code_locked(self, address="?"):
        """When the setup code is taken again from `address`, or None while it is: after five wrong tries
        from an address (the login's count, the same list) ten minutes of nothing, and after fifty from all
        addresses together too. The time is seconds since 1970."""
        now = self.clock()
        for a in list(self.failures):           # only the last ten minutes count, of every address
            self._tries(a, now)
        with _TRIES:
            recent, every = sorted(self.failures.get(address, [])), sorted(t for v in self.failures.values() for t in v)
        until = [t[-n] + 600 for t, n in ((recent, 5), (every, 50)) if len(t) >= n]
        for a, t in list(self._held_out.items()):
            if t <= now:
                del self._held_out[a]
        if address in self._held_out:
            until.append(self._held_out[address])
        return max(until) if until else None

    def setup_code_ok(self, code, address="?", mac=None):
        """Five wrong tries from an address: ten minutes of nothing, as at the login. `mac`: instead
        of the code, (parts, proof) made with it (join_mac), so that the code itself never travels."""
        now = self.clock()
        if self.setup_code_locked(address) is not None:     # (and a cap over all addresses)
            return False
        if mac is not None:
            parts, proof = mac
            if util.same_mark(proof, join_mac(self.setup_code(), *parts)):
                return True
        elif hmac.compare_digest((code or "").strip().lower().encode(), self.setup_code().encode()):
            return True
        self._failed(address)
        return False

    def wrong_try(self, address="?"):
        """A try from `address` that counts as a wrong setup code (setup_code_locked): an upload to the first page that
        broke off at once."""
        self._failed(address)

    def lock_out(self, address="?"):
        """`address` waits ten minutes, as after five wrong tries (setup_code_locked): its upload held the first page's
        one place for uploads until it timed out, or a while before it broke off. Not added to the count of guesses over
        all addresses: that one is for guessing."""
        self._held_out[address] = self.clock() + 600

    # ---- a starter that joins a network that exists ---------------------------------------
    # A second machine started from the starter stick shows the same first-run page and setup
    # code. The network's control node takes it in: the person types the code from this machine's
    # screen into the control page, which sends it here with the key it will log in with. The
    # code is the proof that the person is at this machine; the key goes to the admin user's
    # authorized keys, through the starter key, and this machine's own host keys go back, so that
    # the control node knows it is talking to this machine and no other.
    def joined(self):
        """The network whose control node took this starter in, or is taking it in right now: no first
        run here then (first_run, restore_run, the API's first_run_closed)."""
        return self._joined or self._joining

    def join_as_starter(self, nonce, mac, key, network, address="?"):
        """This starter is taken into a network: (its SSH host keys, its hostname, and the proof that
        this machine, which shows the code, sent them). Once. The code never travels: `mac` proves it.
        Checked and marked under the lock, as first_run is: a first run that starts during the slow SSH
        step is refused, and one that runs already finishes first (then this machine is no starter)."""
        nonce, key, network_raw = str(nonce or ""), (key or "").strip(), str(network or "")
        with self.lock.anyway():
            if os.environ.get("KIWI_STARTER") != "1" or not self.fresh():
                raise KiwiError("this machine is no starter stick waiting to be adopted")
            if self.joined():
                raise KiwiError("this machine is being adopted into %s already" % self.joined())
            if not re.match(r"^[0-9a-f]{32}$", nonce) or not self.setup_code_ok(
                    None, address, mac=(("kiwi-join-1", nonce, network_raw, key), mac)):
                raise KiwiError("that is not the code on this machine's screen")
            if "\n" in key or not re.match(r"^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/]+={0,2}( [^\s]{0,80})?$", key):
                raise KiwiError("that is not a public SSH key")
            network = re.sub(r"[^A-Za-z0-9 ._-]", "", network_raw)[:60] or "a network"
            self._joining = network
        try:
            host_keys, hostname = self._starter_key_in(key)
            proof = join_mac(self.setup_code(), "kiwi-join-2", nonce, "\n".join(host_keys), hostname)
            self._joined, self._setup_code = network, None        # the code worked once: no first run here any more
        finally:
            self._joining = ""                                    # adopted, or free for a first run again
        self.audit("starter", "adopted by %s" % network, address=address)
        return {"host_keys": host_keys, "hostname": hostname, "mac": proof}

    def _starter_key_in(self, key):
        """The slow step of join_as_starter: `key` into the admin user's authorized keys, through the
        starter key. ([this machine's SSH host keys], its hostname)."""
        from .cli import STARTER_KEY
        script = ('read -r k; h=/home/core/.ssh; grep -qxF "$k" "$h/authorized_keys" 2>/dev/null '
                  '|| printf "%s\\n" "$k" >> "$h/authorized_keys"; cat /etc/ssh/ssh_host_*_key.pub; hostname')
        try:
            r = subprocess.run(["ssh", "-i", STARTER_KEY, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                                "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                                "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10", "core@127.0.0.1", script],
                               input=key + "\n", capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise KiwiError("this machine could not reach itself: %s" % e)
        lines = [x.strip() for x in r.stdout.splitlines() if x.strip()]
        keys = [x for x in lines if re.match(r"^(ssh-ed25519|ecdsa-sha2-nistp\d+|ssh-rsa) ", x)]
        if r.returncode != 0 or not keys:
            raise KiwiError("this machine could not add the SSH key: %s" % (r.stderr.strip()[-200:] or "no answer"))
        return [" ".join(k.split()[:2]) for k in keys], (lines[-1] if lines[-1] not in keys else "")

    def take_in(self, address, code, preset, name="", user="admin", ask=None, gateway="", modules=None, at_boot=""):
        """A machine that runs the starter stick and waits on the local network: told the network's
        key, with the code from its screen as the proof that the person is at it; added to the fleet
        with the address it has; then taken over and set up by a job (`kiwi-server adopt`). The job's id."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        info = self.fleet_info() or {}
        # what adding it would refuse (its name, its address, what it should do), said before the stick
        # is told anything: a stick that was taken in and then refused waits until it is restarted
        from . import setup as setupmod
        name = setupmod.add_home_machine(os.path.realpath(self.fleet_path), preset, (address or "").strip(), name, "coreos",
                                         gateway, dry=True, modules=modules)
        address, name = starter_handshake(os.path.realpath(self.fleet_path), self.fleet_dir, address, code, preset, name,
                                          str(info.get("domain") or ""), ask=ask)
        made = self.add_machine(preset, address, name, target="coreos", user=user, gateway=gateway, modules=modules, at_boot=at_boot)
        self.audit(user, "a waiting starter stick adopted", hosts=[made], address=address)
        return self.start("adopt", [made], user=user, at=address)

    # ---- the first run: a hoster's servers, after signing in there ------------------------
    # The page's "Sign in and pick it": the device login runs here (the person confirms it at
    # the hoster, in their browser), then the account's servers are listed. The login lands in
    # RAM; first_run puts it into the new network's sealed secrets, as `init` does on a computer.
    def hoster_start(self, provider, code, address="?", user="", keys=None):
        """A sign-in at the hoster, started: its handle, for hoster_state. The setup code guards it on
        a machine with nothing on it; `user`: someone logged in, adding a master to a network without one.
        `keys`: what the person typed, for a provider that asks for keys instead of opening a page."""
        from . import providers
        if user:
            if self.locked():
                raise KiwiError("the secret store is closed: log in")
        elif not self.fresh():
            raise KiwiError("this machine has a network already")
        elif not self.setup_code_ok(code, address):
            raise KiwiError("that is not the setup code. After five wrong tries, wait ten minutes")
        who = providers.require(provider, "list")
        if who.fields:
            keys = providers.typed(who, keys)       # (nothing typed: said at once, and an earlier login stays)
        handle = pysecrets.token_urlsafe(18)
        shutil.rmtree(os.path.join(self.run, "hoster"), ignore_errors=True)    # one sign-in at a time: an older one is dropped
        # a folder of its own: an older sign-in still finishing writes its login nowhere this one reads
        d = os.path.join(self.run, "hoster", handle)
        os.makedirs(d, mode=0o700)
        state = {"provider": who.id, "name": who.name, "state": "starting", "url": "", "user_code": "", "rows": [],
                 "error": "", "token": os.path.join(d, "%s.token" % who.id)}
        self._hoster = {handle: state}

        def work():
            try:
                p = providers.session(who, state["token"])
                providers.login(p, lambda url: state.update(state="signing-in", url=url), code=lambda c: state.update(user_code=c), keys=keys)
                rows = providers.choices(p)
                state.update(rows=rows, state="listed" if rows else "failed",
                             error="" if rows else "%s lists no server for this account" % who.name)
            except Exception as e:      # noqa: BLE001 - said on the page, whatever it was
                state.update(state="failed", error=util.in_words(e).replace("error: ", "")[:200])
        threading.Thread(target=work, daemon=True).start()
        if user:
            self.audit(user, "signing in at the hosting provider %s" % who.id, address=address)
        return handle

    def hoster_state(self, handle):
        """{provider, name, state (starting, signing-in, listed, failed), url, user_code, rows, error}, or None."""
        s = self._hoster.get(handle or "")
        return None if s is None else {k: s[k] for k in ("provider", "name", "state", "url", "user_code", "rows", "error")}

    def _hoster_pick(self, handle, answers):
        """The picked server, checked against the list the sign-in gave: (token path, its row)."""
        s = self._hoster.get(handle or "")
        if not s or s["state"] != "listed" or s["provider"] != answers.get("master_where"):
            raise KiwiError("the login at the hosting provider is gone (this machine rebooted?): log in there again, "
                            "or type the address")
        row = next((r for r in s["rows"] if str(r["id"]) == str(answers["provider_server"])), None)
        if row is None or not os.path.isfile(s["token"]):
            raise KiwiError("that server is not in the hosting provider's list: log in there again")
        return s["token"], row

    def first_run(self, code, password, answers, address="?", hoster="", controller=None):
        """The new network from the questionnaire's answers. Returns (recovery key, session token).
        `hoster`: the handle of a sign-in at the hoster whose server was picked (hoster_start).
        `controller`: (name, its controller key), the store's first controller besides this node (the Kiwi
        app that started the network: it manages it at once, with no invite)."""
        from . import providers, setup as setupmod
        with self.lock.anyway():
            if not self.fresh():
                raise KiwiError("this machine has a network already")
            if self.joined():                   # (marked before its slow step: join_as_starter)
                raise KiwiError("this machine is being adopted into %s" % self.joined())
            if not self.setup_code_ok(code, address):
                raise KiwiError("that is not the setup code")
            password = (password or "").strip()
            if len(password) < MIN_PASSWORD:
                raise KiwiError("the password needs %d characters at least: it guards every secret of the network" % MIN_PASSWORD)
            bad = setupmod.check(answers)
            if bad:
                raise KiwiError("; ".join(bad.values()))
            if controller is not None:          # refused before anything is made
                wrong = first_controller_problems(controller, answers.get("store_keys", setupmod.store_keys_default()) == "combined")
                if wrong:
                    why = next(iter(wrong.values()))
                    raise storemod.KindError(why) if "kind" in wrong else KiwiError(why)
            login = None
            if answers.get("provider_server"):
                login, row = self._hoster_pick(hoster, answers)
                answers = dict(answers, provider_server=row["id"])
            tmp = os.path.join(self.run, "first-run")       # in RAM
            shutil.rmtree(tmp, ignore_errors=True)
            os.makedirs(tmp, mode=0o700)
            try:
                data, _made = setupmod.make(answers, tmp)
                # the answers' passwords and keys go into the secret store, not into the fleet data that every
                # controller of the network gets (as kiwi-server init keeps them)
                from . import modules as modmod
                held = setupmod.take_secrets(data, modmod.discover())
                setupmod.write(os.path.join(tmp, "fleet.yaml"), data)
                setupmod.trust(os.path.join(tmp, "fleet.yaml"))
                _first_ca(tmp, data)
                if login:                       # the hoster's login is the network's now, sealed with its secrets
                    keep = os.path.join(tmp, providers.get(answers["master_where"]).token_file())
                    os.makedirs(os.path.dirname(keep), mode=0o700, exist_ok=True)
                    util.write_bytes(keep, util.read_bytes(login), 0o600)
                st = storemod.Store(tmp)
                recovery, _saved = st.init(combined=answers.get("store_keys", setupmod.store_keys_default()) == "combined",
                                           more=setupmod.first_pins(os.path.join(tmp, "fleet.yaml"), held))
                made = Control(os.path.join(tmp, "fleet.yaml"), run_dir=os.path.join(tmp, "run"))
                made.set_password(password)
                st.remove("desktop")            # a keyring's way: there is no keyring on a node
                if controller is not None:      # before the fleet file is encrypted: it opens that too
                    st.add(controller[0], controller[1])
                st.lock()
                blob = storemod.encrypt_bytes(st.recipients, util.read_bytes(os.path.join(tmp, "fleet.yaml")))
                new = {n: util.read_bytes(os.path.join(tmp, n)) for n in (storemod.RECIPIENTS, storemod.FILE)}
                new["fleet.yaml.age"], salt = blob, util.read_bytes(made.salt_file)
                record = self._fleet_file(FIRST_RUN)
                util.write_text(record, json.dumps({n: hashlib.sha256(b).hexdigest() for n, b in new.items()}))
                util.write_bytes(self.salt_file, salt, 0o600)
                for name, data in new.items():
                    util.write_bytes(self._fleet_file(name), data, 0o644 if name == storemod.RECIPIENTS else 0o600)
                os.unlink(record)               # from here on it is this machine's network
                util._sync_parent(record)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            self.store = storemod.Store(self.fleet_dir)
            self._setup_code = None
            self._hoster = {}
            shutil.rmtree(os.path.join(self.run, "hoster"), ignore_errors=True)
        # the network is made: whatever fails now, the recovery key goes back (it is shown only this once)
        session = None
        try:
            self.audit("admin", "first-run setup: the network was made on this machine's page%s"
                       % (", with %s as its controller" % controller[0] if controller is not None else ""), address=address)
            session = self.login(password, address)
        except Exception as e:      # noqa: BLE001 - a full disk, say: logging in on the page works later
            util.warn("first-run setup: the network is made, but %s" % e)
        return recovery, session

    def first_network(self):
        """What a controller needs of the network the first run made: {domain, control_url, ca}. `control_url`:
        where its control page answers once the machine is set up (on the VPN, or at home without a master);
        `ca`: its CA certificate (PEM), or None when openssl could not make one yet (the first apply does)."""
        from . import config, machineagent
        fleet = config.Fleet.load(self.fleet_path)
        domain = str(fleet.defaults.get("domain") or "home")
        return {"domain": domain, "control_url": machineagent.url(fleet, self._modules()), "ca": self.ca_pem() or None}

    def controller_token(self, name):
        """A token for a controller the store has, as the answer to its challenge gives one (challenge):
        for the controller the first run made, which holds its key already and proved nothing else yet."""
        if name not in dict(self.controllers()):
            return None
        return self._controller_token(name)

    # ---- a network that was lost, back from its copy ---------------------------------
    # The other thing a machine with nothing on it can do: take a copy of a network (backup.py)
    # and what opens it: the recovery key, or for the older kind its backup passphrase. The same
    # guard as the first run, and the same rule: it is opened in RAM and reaches the disk encrypted only.
    # What a network backup of the older kind may unpack to here, in RAM: a real one is a few hundred KB, and
    # Store.init holds its secrets/ four or five times over in memory (the tree, its tar, the encrypted file, two
    # decrypts to check it) while this holds the node's lock. A fleet file is tens of KB.
    UNPACKED_MAX = 32 << 20
    FLEET_FILE_MAX = 1 << 20

    def restore_run(self, code, password, archive, key, address="?", unsigned=False, controller=None):
        """A network from its copy, with a new password if it uses one. Returns (recovery key, session token).
        `key` opens the copy: the recovery key, or for the older kind (backup.kind "passphrase") its backup
        passphrase. That kind has no secret store: this node makes one from its secrets/, as a first run does,
        and the recovery key returned is the new store's, shown once; None for a copy that has its store.
        `unsigned`: a copy without a signature is opened too (an older copy of one's own, on purpose); a wrong
        signature never is. `controller`: (name, its controller key[, one of the other kind]) of the phone that restores: a controller of the
        network from then on (_restoring_controller)."""
        from . import backup as backupmod
        with self.lock.anyway():
            self._staging_left()                # (a restore before this one that a power cut stopped)
            if not self.fresh():
                raise KiwiError("this machine has a network already")
            if self.joined():
                raise KiwiError("this machine is being adopted into %s" % self.joined())
            if not self.setup_code_ok(code, address):
                raise KiwiError("that is not the setup code")
            password = (password or "").strip()
            kind = backupmod.kind(archive or b"")
            if kind is None:
                raise util.NamedError("copy", "that file is not a network backup")
            if kind != "store":
                self._restore_password(password)
            identity = recovery = None
            try:
                if kind == "passphrase":
                    recovery, left = self._restore_older(archive, key or "", password, address, controller)
                else:
                    left, identity = self._restore_copy(archive, key, password, address, unsigned, controller)
            except (OSError, ValueError) as e:      # a full RAM folder or disk, say: said on the page, not a wrong try
                raise KiwiError("the network backup was not restored: %s" % (getattr(e, "strerror", None) or e))
            self.store = storemod.Store(self.fleet_dir)
            if identity:
                self._roles = self._roles_pending = None       # read the restored roles, even if the setup page looked before
            self._setup_code = None
        session = None
        try:            # the network is back: whatever fails now, the new recovery key goes back (it is shown only this once)
            how = (" of the older kind (its backup passphrase opened it; this node made its secret store, with a new recovery key)"
                   if recovery else " without a signature" if unsigned and "signature" not in backupmod.read_copy(archive)[0] else "")
            phone = next((n for n, k in self.controllers() if controller and k and k in [str(x or "").strip() for x in controller[1:]]), "")
            self.audit("admin", "the network was restored from a network backup%s on this machine's page%s%s%s" % (
                how, "; %d of its files have no place on a control node and were left out" % len(left) if left else "",
                "; %s asked for it and is a controller" % phone if phone else "",
                ". This network uses accounts. No network password was needed or set" if identity else ""), address=address)
            if identity:
                with self.lock.anyway():
                    self._open(identity)
                self._arm_after_open()
            else:
                session = self.login(password, address)
            if str(session or "").startswith(emergencylogin.PENDING):       # (Emergency only came with the backup: the login page asks who)
                session = None
        except Exception as e:      # noqa: BLE001 - a full disk, say: logging in on the page works later
            util.warn("restore: the network is back, but %s" % e)
        return recovery, session

    def restore_from(self, code, password, machine, key, address="?", controller=None, new_password=None):
        """Fetch with the recovery key. Only an older machine needs `password`, which the page then keeps.
        Otherwise `new_password` sets up this page as in a restore from a file."""
        from . import copylogin
        if not self.fresh():
            raise KiwiError("this machine has a network already")
        if not self.setup_code_ok(code, address):
            raise util.NamedError("code", "that is not the setup code")
        try:
            archive = copylogin.fetch(machine, key, password or None)
        except KiwiError as e:
            if util.named(e, "copy-login-refused", "does not let this recovery key"):      # guesses wait as a password's do
                self._failed(address)
                self.audit("admin", "a network backup was not fetched from %s: refused there" % machine, address=address)
            raise
        return self.restore_run(code, password or new_password, archive, key, address, controller=controller)

    def offsite_host_keys(self, code, url, address="?"):
        """The fingerprints of an SFTP offsite host's host key, as it shows them now, for a person to compare with its provider's
        before its password goes there (restore_offsite). The setup code first: this page asks nobody's server for whoever comes."""
        from . import offsite
        if not self.fresh():
            raise KiwiError("this machine has a network already")
        if not self.setup_code_ok(code, address):
            raise util.NamedError("code", "that is not the setup code")
        return [fp for _line, fp in offsite.host_keys(url)]

    def restore_offsite(self, code, password, url, user, offsite_password, key, address="?", fingerprint="", controller=None):
        """restore_run with the newest network backup at a backup server's offsite host (offsite.py): its address, its login and
        the recovery key, nothing else of the network (backlog 473). `password`: the new one of this page. `fingerprint`: an
        SFTP host's key as the person confirmed it (offsite_host_keys); the restored network keeps that key. `controller`: the
        phone that restores, as in restore_run."""
        from . import offsite
        if not self.fresh():
            raise KiwiError("this machine has a network already")
        if not self.setup_code_ok(code, address):
            raise util.NamedError("code", "that is not the setup code")
        line = None
        if offsite.where(url)[0] == "sftp":
            line = next((ln for ln, fp in offsite.host_keys(url) if fingerprint and fp.split()[0] == fingerprint.split()[0]), None)
            if not line:
                raise util.NamedError("offsite-host-key", "the SFTP server's host key is not the one confirmed: nothing was sent there")
        recovery = "".join((key or "").split()).upper()
        if not recovery.startswith("AGE-SECRET-KEY-"):
            raise util.NamedError("not-a-recovery-key", "this network backup opens with the recovery key: it starts with AGE-SECRET-KEY-")
        try:
            _name, archive = offsite.network_backup(url, user, offsite_password, recovery, host_key=line)
        except KiwiError as e:
            if util.named(e, "copy-key-wrong", "does not open"):       # guessed keys wait as guessed passwords do
                self._failed(address)
                self.audit("admin", "a network backup was not restored from the offsite host: the recovery key does not open it", address=address)
            raise
        recovery_new, session = self.restore_run(code, password, archive, recovery, address, controller=controller)
        try:            # (the network is back, whatever fails now)
            if line:
                with self.lock:
                    path = os.path.realpath(self.fleet_path)
                    text, names = offsite.keep_host_key(util.read_text(path), url, line)
                    if text and names:
                        util.write_text(path, text, 0o600)
                        self.save_fleet()
            self.audit("admin", "the network backup came from the offsite host", address=address)
        except Exception as e:      # noqa: BLE001
            util.warn("restore: the network is back, but the offsite host's key or the audit log's line was not written: %s" % e)
        return recovery_new, session

    def _restore_copy(self, archive, recovery, password, address, unsigned, controller=None):
        """restore_run for a copy with its secret store, opened with the recovery key. The names left out and the new accounts control key, if any."""
        from . import backup as backupmod
        recovery = "".join((recovery or "").split()).upper()
        if not recovery.startswith("AGE-SECRET-KEY-"):
            raise util.NamedError("not-a-recovery-key", "this network backup opens with the recovery key: it starts with AGE-SECRET-KEY-")
        try:
            fleet_name, plain, kept = backupmod.open_copy(archive, recovery, unsigned_ok=bool(unsigned))
        except KiwiError as e:
            if util.named(e, "unsigned-copy", "no signature"):     # a choice, made on purpose: the form has a tick for it
                raise util.NamedError("unsigned-copy", "this network backup has no signature, so nobody can tell whether it was changed. Network "
                                "backups carry one since 2.170.0. If it is an older network backup of yours, tick \"Open it without a "
                                "signature\" and send it again")
            if util.named(e, "copy-key-wrong", "does not open"):       # guessed keys wait as guessed passwords do
                self._failed(address)
                self.audit("admin", "a network backup was not restored: the recovery key does not open it", address=address)
                raise util.NamedError("copy-key-wrong", "that recovery key does not open this network backup")
            raise
        names = {fleet_name: "fleet.yaml", "federation.yaml": "federation.yaml"}     # what a node keeps
        state_name = os.path.join(os.path.dirname(fleet_name), ".kiwi-state.json").lstrip("/")
        left = sorted(n for n in plain if n not in names and n != state_name)
        roles = "control/roles.json"
        self._not_too_large({n: len(plain[n]) for n in list(names) + [state_name, roles] if n in plain})
        tmp = os.path.join(self.run, "restore-run")     # in RAM
        shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(tmp, mode=0o700)
        st = storemod.Store(tmp, ram=tmp)
        try:
            util.write_bytes(st.file, kept[storemod.FILE], 0o600)
            util.write_bytes(st.recipients, kept[storemod.RECIPIENTS], 0o644)
            util.write_bytes(os.path.join(tmp, "fleet.yaml"), plain[fleet_name], 0o600)
            st.unlock(recovery)
            twice = st.one_key_each(recovery=storemod.public_of(recovery))
            try:
                accounts = storeopen.mode(st) == "accounts"
            except storeopen.Damaged:       # its backup login tells the kind too (_copy_access). With a password the owners are given again, as ever
                from . import copylogin
                if not copylogin.read(st.link).get("key"):
                    raise
                accounts = os.remove(os.path.join(st.dir, "secrets/controllers.json"))
                self.audit("admin", "whose the controllers are could not be read in the network backup: assign them again")
            if accounts and roles in left:
                left.remove(roles)
            identity = self._keep_restored(tmp, st, password, {names[n]: plain[n] for n in names if n in plain}, plain.get(state_name),
                                           backupmod.made_at(archive), controller, plain.get(roles))
            for n in twice:
                self.audit("admin", "the network backup had two keys for %s: one is left" % n)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return left, identity

    def _restore_older(self, archive, passphrase, password, address, controller=None):
        """restore_run for a network backup of the older kind: a gzipped tar of the fleet file and secrets/ in the clear,
        encrypted with a backup passphrase (backup.create). Unpacked in RAM; its secrets/ becomes a new secret store
        (Store.init, as in first_run), the rest goes as from a copy. (The new recovery key, the names left out.)"""
        from . import backup as backupmod, setup as setupmod
        if storemod.is_identity("".join(passphrase.split()).upper()):    # a mix-up, not a guess: not counted
            raise util.NamedError("copy-needs-passphrase", "this network backup is of the older kind: its backup passphrase "
                                                           "opens it, not the recovery key")
        if not passphrase.strip():
            raise KiwiError("this network backup is of the older kind: type its backup passphrase")
        tmp = os.path.join(self.run, "restore-run")     # in RAM
        shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(tmp, mode=0o700)
        unpacked = os.path.join(tmp, "copy")
        st = storemod.Store(tmp, ram=tmp)
        try:
            names = None
            for pw in dict.fromkeys((passphrase, passphrase.strip())):     # as typed; then without the spaces a file loses
                try:
                    names = backupmod.restore(archive, pw, unpacked, most=self.UNPACKED_MAX)
                    break
                except KiwiError as e:
                    shutil.rmtree(unpacked, ignore_errors=True)
                    if not util.named(e, "passphrase-wrong"):
                        raise
            if names is None:                   # guessed passphrases wait as guessed passwords do
                self._failed(address)
                self.audit("admin", "a network backup was not restored: the backup passphrase does not open it", address=address)
                raise util.NamedError("passphrase-wrong", "that backup passphrase does not open this network backup")
            fleet_name = self._older_fleet_file(unpacked, names)
            keep = {fleet_name: "fleet.yaml", "federation.yaml": "federation.yaml"}     # what a node keeps
            # (and no .kiwi-state.json: this kind never carried one, so one in it is left out with backup.extra's files)
            left = sorted(n for n in names if n not in keep and n.split("/")[0] != "secrets")
            plain = {keep[n]: util.read_bytes(os.path.join(unpacked, n)) for n in keep if n in names}
            secrets = os.path.join(unpacked, "secrets")
            if os.path.lexists(secrets) and not os.path.isdir(secrets):
                raise KiwiError("this network backup's secrets/ is no folder")
            os.makedirs(secrets, mode=0o700, exist_ok=True)
            os.rename(secrets, st.link)
            shutil.rmtree(unpacked)
            util.write_bytes(os.path.join(tmp, "fleet.yaml"), plain["fleet.yaml"], 0o600)
            recovery, _saved = st.init(combined=setupmod.store_keys_default() == "combined")
            self._keep_restored(tmp, st, password, plain, controller=controller)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return recovery, left

    def _older_fleet_file(self, unpacked, names):
        """The fleet file of an unpacked network backup of the older kind: fleet.yaml, or the one YAML file
        beside secrets/ that is a fleet file (an older kind of backup has no list that names it). Told by a
        top-level `hosts:` or `defaults:` line, not parsed: a large YAML file costs many times its size in RAM."""
        tops = [n for n in names if "/" not in n and n.endswith((".yaml", ".yml")) and n != "federation.yaml"]
        self._not_too_large({n: os.path.getsize(os.path.join(unpacked, n))
                             for n in tops + (["federation.yaml"] if "federation.yaml" in names else [])})

        def fleetlike(name):
            try:
                text = util.read_text(os.path.join(unpacked, name))
            except (OSError, ValueError):
                return False
            return re.search(r"^(hosts|defaults)[ \t]*:", text, re.M) is not None
        found = [n for n in tops if fleetlike(n)]
        if "fleet.yaml" in found:
            return "fleet.yaml"
        if len(found) != 1:
            raise KiwiError("this network backup holds %s: Kiwi Server opens it on a computer (Restore network)"
                            % ("no fleet file" if not found else "%d fleet files (%s)" % (len(found), ", ".join(found))))
        return found[0]

    def _not_too_large(self, sizes):
        """A fleet file, federation.yaml or .kiwi-state.json larger than FLEET_FILE_MAX ({name: bytes}): refused. Each is
        read whole on every load, and a YAML or JSON file costs many times its size in memory."""
        large = [n for n, size in sizes.items() if size > self.FLEET_FILE_MAX]
        if large:
            raise KiwiError("this network backup's %s is larger than such a file can be (%d MB)"
                            % (large[0], max(1, self.FLEET_FILE_MAX >> 20)))

    STAGING = ".restore-staging"    # in the fleet folder: what a restore writes, before it is moved into place
    MOVING = "moving.json"          # in it, before the first move: where each file goes, and its sha256

    def _staging_left(self):
        """A restore stopped while it wrote or moved its files (a power cut, or a failure _keep_restored undoes with
        this): the files its list says it moved into place go again, each only while it is that same file (its sha256),
        then the staging folder, then the restored marker when nothing of the network is left. True when there was one.
        Without a list it stopped before the first move, or after the last (the list goes first): the files stay."""
        staging = os.path.join(self.fleet_dir, self.STAGING)
        if not os.path.lexists(staging):
            return False
        try:
            moves = json.loads(util.read_text(os.path.join(staging, self.MOVING)))["moves"]
        except (OSError, ValueError, KeyError, TypeError):
            moves = []
        root = os.path.realpath(self.fleet_dir)
        for m in moves if isinstance(moves, list) else []:
            try:
                path = os.path.join(root, str(m["place"]))
                if os.path.commonpath([root, os.path.realpath(path)]) != root or os.path.islink(path):
                    continue                    # (never outside the fleet folder)
                if hashlib.sha256(util.read_bytes(path)).hexdigest() == m["sha256"]:
                    os.remove(path)
            except (OSError, ValueError, KeyError, TypeError):
                pass                            # not there, or not that file: it stays
        if os.path.islink(staging):
            os.remove(staging)
        shutil.rmtree(staging, ignore_errors=True)
        if self.fresh():                        # nothing of the network is left on the disk: a first run is not paused
            with contextlib.suppress(OSError):
                os.remove(os.path.join(self.dir, self.RESTORED))
        return True

    def _restoring_controller(self, restored, st, controller):
        """The phone that restores a network, into its open store `st`. One that is a controller of it already (its key is
        there) stays as it is. A name that the network has for another one is refused: it would take over whose that one is.
        `controller`: (name, key) or (name, key, its key of the other kind): only the network backup says which kind is needed."""
        name, *keys = (str(x or "").strip() for x in controller)
        keys = [k for k in keys if k] or [""]
        known = restored.controllers()
        if any(k in keys and n in FIRST_RESERVED for n, k in known):
            raise util.NamedError("controller-refused", "that is one of the network's own keys, not a controller's")
        if any(k in keys for _n, k in known):
            return
        key = next((k for k in keys if storemod.is_public(k) and storemod.is_pq(k) == st.pq()), keys[0])
        for why in first_controller_problems((name, key), st.pq()).values():
            raise util.NamedError("controller-key" if storemod.is_public(key) and storemod.is_pq(key) != st.pq() else "controller-refused", why)
        if name in {n for n, _k in known} | set(((restored._whose() or {}).get("controllers") or {})):
            raise util.NamedError("controller-name", "the network has a controller named %s already: take another name" % name)
        st.add(name, key)

    @staticmethod
    def _restore_password(password):
        if len(password) < MIN_PASSWORD:
            raise util.NamedError("password", "the password needs %d characters at least: it guards every secret of the network" % MIN_PASSWORD)

    def _restore_roles(self, data):
        """In the staging store, before adding the phone that brought it. A copy without roles vouches only for the
        particular keys listed there, even when another device set aside names the same person."""
        limited = {}
        if data is not None:
            try:
                record = json.loads(data)
                groups, limited = record["groups"], record.get("limited", {})
                if not all(isinstance(gs, list) and all(isinstance(g, str) for g in gs) for gs in (*groups.values(), *limited.values())):
                    raise ValueError
            except (ValueError, KeyError, TypeError, AttributeError):
                raise KiwiError("The controller roles in the network backup cannot be read.") from None
        else:
            people = self.controller_persons()
            for name, key in self.store.ways():
                person = people.get(name, "")
                if name not in storemod.OWN_WAYS and PERSON.fullmatch(person):
                    limited.setdefault(person, []).append(self._key_sum(key))
            groups = {p: ["admins"] for p in limited}
        util.write_bytes(self._roles_file(), storeopen.encode({"at": int(self.clock()), "groups": groups, "limited": limited}), 0o600)

    def _keep_restored(self, tmp, st, password, plain, state=None, made=None, controller=None, role_data=None):
        """What a restore opened in RAM (`tmp`: the store, open, and its fleet.yaml) onto this node's disk, encrypted:
        the page's new password as a way into the store, the keyring's way gone. `plain`: {"fleet.yaml": bytes, and
        "federation.yaml" when there is one}; `state`: the fleet's .kiwi-state.json; `made`: when the network backup was made. Nothing reaches the machines until
        a person publishes it (restored)."""
        from . import backup as backupmod, fleetstate
        accounts = storeopen.mode(st) == "accounts"
        if not accounts:
            self._restore_password(password)
        marker = os.path.join(self.dir, self.RESTORED)
        staging = os.path.join(self.fleet_dir, self.STAGING)
        # first: should even the undoing below fail, what is left is paused (fails closed)
        util.write_text(marker, json.dumps(dict({"at": int(self.clock())}, **({"made": made} if made else {}))) + "\n", 0o600)
        try:
            shutil.rmtree(staging, ignore_errors=True)      # (one a power cut left: encrypted files only)
            os.makedirs(staging, mode=0o700)
            made = Control(os.path.join(tmp, "fleet.yaml"), run_dir=os.path.join(tmp, "run"))
            if not accounts:
                made.set_password(password)     # in place of an older network password
            roles = backupmod.roles_restored(os.path.join(tmp, "fleet.yaml"), st)
            if any(name == "desktop" for name, _key in st.ways()):
                st.remove("desktop")        # a keyring's way: there is no keyring on a node
            if accounts:
                made._restore_roles(role_data)
            if controller is not None:      # (before the files are encrypted: it opens them too)
                self._restoring_controller(made, st, controller)
            identity = None
            if accounts:
                made._account_keys(made._whose(), rotate=True)
                identity = made._identity
            st.lock()
            # everything into the staging folder, on the disk it goes to; then each moved into its place (a rename on
            # one filesystem: whole or not at all), the store last
            places = []
            if state is not None and os.environ.get("KIWI_STARTER") == "1":
                state = self._lost(os.path.join(tmp, "fleet.yaml"), state)
            if state is not None:           # what was set up and applied (names and times): moves and Rebuild need it
                state = fleetstate.restored(state)
                util.write_bytes(os.path.join(staging, ".kiwi-state.json"), state, 0o600)
                places.append((".kiwi-state.json", os.path.join(self.fleet_dir, ".kiwi-state.json")))
            paths = ((made.open_file, self.open_file), (made._persons_file(), self._persons_file()), (made._roles_file(), self._roles_file())) if accounts else (
                (made.salt_file, self.salt_file),)
            for path, dest in paths:
                name = os.path.basename(path)
                shutil.copyfile(path, os.path.join(staging, name))
                places.append((name, dest))
            for name, blob in plain.items():
                util.write_bytes(os.path.join(staging, name + ".age"), storemod.encrypt_bytes(st.recipients, blob), 0o600)
                places.append((name + ".age", self._fleet_file(name) + ".age"))
            for name in (storemod.RECIPIENTS, storemod.FILE):
                shutil.copyfile(os.path.join(tmp, name), os.path.join(staging, name))
                places.append((name, os.path.join(self.fleet_dir, name)))
            for name, _place in places:
                os.chmod(os.path.join(staging, name), 0o644 if name == storemod.RECIPIENTS else 0o600)
            # the list first: a power cut between two moves is undone at the next start by it (_staging_left)
            util.write_text(os.path.join(staging, self.MOVING), json.dumps({"moves": [
                {"place": os.path.relpath(place, self.fleet_dir),
                 "sha256": hashlib.sha256(util.read_bytes(os.path.join(staging, name))).hexdigest()}
                for name, place in places]}) + "\n", 0o600)
            for name, place in places:
                util.settle(os.path.join(staging, name), place)
            os.remove(os.path.join(staging, self.MOVING))       # all in place: from here on the restore is whole
        except BaseException:
            self._staging_left()            # what was moved in goes again: the node is as fresh as before
            raise
        with contextlib.suppress(OSError):  # (the list's going on the disk first; an empty folder left goes at the next start)
            fd = os.open(staging, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            os.rmdir(staging)
        if roles == "again":
            self.audit("admin", "the restored network knows no controller's person: set them again")
        return identity

    @staticmethod
    def _lost(fleet_path, state):
        """What the network remembers (`state`: the .kiwi-state.json of a network backup), for a machine the starter stick
        just installed: it comes in place of the one with the control node, which is lost. That one was set up, this
        one is not: without this its page said "It sets itself up now" for good, and nothing ran (the lab, 16 Dec 2026).
        Its name goes under "lost", for its card's words."""
        from . import config, modules as modmod, roles as rolesmod
        try:
            said = json.loads(state)
            fleet, roles, ms = config.Fleet.load(fleet_path), rolesmod.discover(), modmod.discover()
            for h in fleet.hosts.values():
                if h.role in roles and not h.standby_of:
                    with contextlib.suppress(KiwiError):    # (a module of the network's own sources: not its machine's fault)
                        rolesmod.resolve_settings(roles[h.role], h, ms)
                if "control" in (h.modules or []) or "control" in ((h.role_settings_raw or {}).get("modules") or []):
                    was = (said.get("applied") or {}).pop(h.name, None)
                    for key in ("installed_media", "renewed", "rendered", "rendered_system", "rendered_data", "role_failed"):
                        (said.get(key) or {}).pop(h.name, None)
                    said.setdefault("lost", {})[h.name] = was or 1
                    if "backup" in (h.modules or []):       # it waits for its backups, and never starts an empty history
                        said.setdefault("backed_up", {}).setdefault(h.name, was or 1)
                    return (json.dumps(said, indent=1, sort_keys=True) + "\n").encode()
        except (KiwiError, ValueError, AttributeError, OSError) as e:
            util.warn("restore: which machine this one replaces could not be told: %s" % e)
        return state

    def network_copy(self, user="admin"):
        """(file name, bytes) of a copy of the network as it is now: the store and the fleet
        file, for the store's keys (backup.create_copy). Made in memory; nothing is kept here."""
        from . import backup as backupmod, config
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        with self.lock:                       # after the running job: it may be changing the store
            fleet = config.Fleet.load(self.fleet_path)
            data, name = backupmod.create_copy(fleet), backupmod.archive_name(fleet)
        self.audit(user, "downloaded a network backup")
        return name, data

    def network_copy_sent(self, data=None):
        """The one just made went out to the browser to its end (web.network_copy): Recovery counts it from now, with the
        recovery key that one opens with (`data`: it was made before a new key that may have come while it went out)."""
        from . import config, recovery
        recovery.record_copy(config.Fleet.load(self.fleet_path), fetched=True, data=data)

    def incident_report(self, since, until, lang="de", user="admin"):
        """(file name, Markdown) of an incident report for [since, until] from the audit log (incident.py)."""
        from . import incident
        path = os.path.join(self.dir, "audit.jsonl")
        try:
            with open(path, errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            lines = []
        net = str((self.fleet_info() or {}).get("domain") or "")
        text = incident.report(lines, since, until, lang, network=net)
        self.audit(user, "wrote an incident report", lang=lang)
        return "incident-%s.md" % util.at(until, "%Y%m%d-%H%M"), text

    def compliance_checks(self):
        """{checks, score}: each measure the rules ask for, checked against this node's copy of the fleet
        (`kiwi-server compliance --checks`, conformity.py); kept five minutes."""
        import json as jsonmod
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        look = self._last_look()
        at = os.path.getmtime(look[1]) if look else 0
        kept = getattr(self, "_conformity", None)
        if kept and time.time() - kept[0] < 300 and kept[2] == at:          # (a new look at the machines counts at once)
            return kept[1]
        argv = list(self.kiwi) + ["compliance", self.fleet_path, "--checks"] + look
        try:
            with self.lock.anyway():
                r = subprocess.run(argv, capture_output=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir,
                                   env=self._env(), timeout=120)
        except subprocess.TimeoutExpired:
            raise KiwiError("the checks took too long")
        try:
            got = jsonmod.loads(r.stdout.decode(errors="replace").strip().splitlines()[-1])
        except (ValueError, IndexError):
            raise util.failed(r.stderr.decode(errors="replace"), "no answer", 200)
        self._conformity = (time.time(), got, at)
        return got

    def _last_look(self):
        """["--status", FILE] with what the machines said last, or [] before the first look."""
        looked = os.path.join(self.run, "status.json")
        return ["--status", looked] if os.path.isfile(looked) else []

    def audit_documents(self, lang, user="admin"):
        """(file name, bytes) of the documents for audits as a zip (`kiwi-server compliance`,
        compliance.py), in that language, written from this node's copy of the fleet. Drafts with
        no secret in them; made in memory, nothing is kept here."""
        from . import compliance
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if lang not in compliance.LANGS:
            raise KiwiError("the documents are written in %s, not %r" % (" or ".join(compliance.LANGS), lang))
        argv = list(self.kiwi) + ["compliance", self.fleet_path, "--lang", lang, "--zip", "-"] + self._last_look()
        try:
            with self.lock.anyway():                   # after the running job, as a copy: it may be changing the fleet
                r = subprocess.run(argv, capture_output=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir,
                                   env=self._env(), timeout=120)
        except subprocess.TimeoutExpired:
            raise KiwiError("writing them took too long")
        if r.returncode != 0 or not r.stdout.startswith(b"PK"):
            raise util.failed(r.stderr.decode(errors="replace"), "no answer")
        self.audit(user, "wrote the documents for audits", lang=lang)
        return compliance.archive_name(lang), r.stdout

    def _stray_aside(self, identity):
        """A plain folder in the place of the closed store's link never keeps anybody out here (store.put_aside). Only for a key
        that opens the store."""
        link = self.store.link
        if not (os.path.isdir(link) and not os.path.islink(link) or any(storemod.LEFT.fullmatch(n) for n in os.listdir(self.fleet_dir))):
            return
        self.store.recover_move()               # (its keys, after a change of them that was cut off: the copy is for those)
        try:
            storemod.decrypt_file(identity, self.store.file)
        except OSError as e:
            raise KiwiError("the secret store could not be read: %s" % e)
        try:
            with self.store.alone():
                got = storemod.put_aside(self.store)
            for path, encrypted, again in got:
                # (one that still cannot be encrypted is named once, also when the power went before that)
                if encrypted or not again or not any(path in str(e.get("what")) for e in self.audit_tail(1000)):
                    self.audit("control", ("files stood where the closed secret store belongs: they are kept encrypted in %s" if encrypted else
                                           "files stood where the closed secret store belongs: they are kept, not encrypted, in %s") % path)
        except (KiwiError, OSError) as e:       # (unlock says it then, or opens)
            util.warn("the folder in the secret store's place: %s" % e)

    def _open(self, identity, kept=None, device=None):
        """The store into RAM, then the fleet files beside it; fleet.yaml becomes a link there. Both or none: a change of the
        password cut off between the two leaves files that this key does not open, and the recovery key opens both."""
        if not identity:                     # a push replaced the control key
            self.store._decrypt(None)        # a damaged archive must still rescue what is open
        was_locked = self.locked()
        # A tool failure reading the pushed settings must leave the previous RAM tree and its links intact.
        incoming = {}
        if not was_locked:
            for name in FLEET_FILES:
                path = self._fleet_file(name) + ".age"
                if os.path.isfile(path):
                    # (its sum first: a file that is replaced meanwhile is taken in once more, never saved over)
                    incoming[name] = util.sha256_file(path), storemod.decrypt_file(identity, path)

        def check(tree):
            try:
                sent = self._whose_read(os.path.join(tree, self.WHOSE))
            except FileNotFoundError:
                sent = None
            if not sent or sent.get("mode") != "accounts" or device not in self._open_devices(sent) or self._lost_device([device], sent):
                raise KiwiError("This device cannot open the store.")

        if was_locked:
            self._stray_aside(identity)
        try:
            self.store.unlock(identity, kept=kept, check=check if device else None)
            if os.path.isfile(self.disk_key_file) and not self.answers.held():
                self.answers.opened(util.read_text(self.disk_key_file).strip())     # (a controller changed the password: the one before)
            accounts = self.network_mode() == "accounts"
            ram = os.path.join(self.store.runtime(), "fleet")
            os.makedirs(ram, mode=0o700, exist_ok=True)
            for name in FLEET_FILES:
                path = self._fleet_file(name)
                if not os.path.isfile(path + ".age"):
                    # the last linked network was removed on a controller, whose push took the file away. Kept in mind, it looked
                    # like a push not taken yet for good: no job ran and nothing changed here was saved
                    self._saved.pop(name, None)
                    self._age.pop(name, None)
                    if os.path.islink(path):
                        os.remove(path)
                    continue
                sha, data = incoming[name] if name in incoming else (util.sha256_file(path + ".age"), storemod.decrypt_file(identity, path + ".age"))
                util.write_bytes(os.path.join(ram, name), data, 0o600)
                if os.path.islink(path) or os.path.exists(path):
                    os.remove(path)
                os.symlink(os.path.join(ram, name), path)
                self._saved[name] = hashlib.sha256(data).hexdigest()
                self._age[name] = sha
            self._finish_open(identity, accounts)
        except (KiwiError, OSError):            # (OSError: a full RAM; the store does not stay open behind a failed login)
            if was_locked and not self.locked():       # (open already: reload_if_pushed closes it)
                self._undo_open()
            raise

    def _undo_open(self):
        # Nothing was edited here. Even a push that stalled during the login must not hold the plaintext open.
        with self._key_lock:
            self._ident = None
            self.store.close_kept(storemod.snapshot(self.store.link))
        for name in self._saved:
            if os.path.islink(self._fleet_file(name)):
                os.remove(self._fleet_file(name))
        self._saved, self._age = {}, {}

    def _finish_open(self, identity, accounts):
        self._note_files()
        # (the folder in memory is a new one: the key into it again. Another key that opened it, the recovery key or a
        # controller's own in a credential reset, is not the control node's)
        self._identity = self._current(identity) or self._identity
        if os.path.exists(self._keys_note):
            try:
                self._for_the_keys_now()
            except (KiwiError, OSError) as e:       # (a full disk: open all the same, and the note stays)
                util.warn("control: the network's files are not encrypted for the store's new keys yet: %s" % e)
        # With roles off a password node takes encrypted pushes even while closed. Only now can it
        # check their record. Such a push cannot turn the password into an accounts login.
        try:
            if accounts and os.path.isfile(self.salt_file) and not os.path.lexists(self.open_file) and storeopen.mode(self.store, copy=True) == "password":
                self._whose_put(lambda record: record.update(mode="password"))
                accounts = False
            elif os.path.lexists(self.open_file) and (not accounts or not self.roles_on()) and storeopen.mode(self.store, copy=True) == "accounts":
                # SSH could not inspect the record. A push cannot take this node back to a password either.
                self._whose_put(lambda record: record.update(mode="accounts", roles=True))
                accounts = True
        except (KiwiError, OSError):
            self._undo_open()       # this also applies to an SSH reload of an already open store
            raise
        if accounts and os.path.lexists(self.salt_file):
            try:
                os.remove(self.salt_file)
                util.warn("control: removed the unused control/salt from the accounts network")
            except OSError as e:
                util.warn("control: could not remove the unused control/salt: %s" % e)
        if accounts:
            self._renew_due = True
            self._renew_if_due()
        else:
            self._whose_copy()

    # what _saved and _age say lies beside the open files, in RAM as they are: the open store outlives a restart of the
    # container (KIWI_STORE_RAM, 12 Dec 2026), and a process that did not know these two saved no change of the network's
    # settings any more and noticed no controller's push. A machine's restart then brought back the settings from before
    # the last update (the lab, 16 Dec 2026: a Tang server added since was taken away, and a disk stayed locked)
    NOTE = ".files.json"

    def _note_files(self):
        ram = os.path.join(self.store.runtime(), "fleet")
        if os.path.isdir(ram):
            note = {"saved": self._saved, "age": self._age}
            if self._renew_due or self._arm_due:
                note.update(renew=self._renew_due, arm=self._arm_due, roles=self._roles_pending)
            util.write_text(os.path.join(ram, self.NOTE), json.dumps(note) + "\n", 0o600)

    def _adopt_open(self):
        """A new process, and the store is open already: its files as the process before left them. A change it did not
        save is saved now."""
        if self.store is None or self.locked() or not os.path.islink(self._fleet_file("fleet.yaml")):
            return                              # (closed; or the files are plain: serve on one's own computer)
        ram = os.path.join(self.store.runtime(), "fleet")
        try:
            got = json.loads(util.read_text(os.path.join(ram, self.NOTE)))
            self._saved = {str(k): str(v) for k, v in got["saved"].items()}
            self._age = {str(k): str(v) for k, v in got["age"].items()}
            self._renew_due, self._arm_due = bool(got.get("renew")), bool(got.get("arm"))
            self._roles_pending = got.get("roles") or self._roles_pending
            if not os.path.lexists(self.open_file):
                self._whose_copy()
        except (OSError, ValueError, KeyError, AttributeError, TypeError):
            # a process from before 2.369.0 left no note: what is open is what the network runs on. The file on the disk
            # may hold a controller's push nobody took in: it is kept beside, not lost
            for name in FLEET_FILES:
                path = self._fleet_file(name)
                if os.path.islink(path) and os.path.isfile(path):
                    self._saved[name] = ""
                    if os.path.isfile(path + ".age"):
                        self._age[name] = util.sha256_file(path + ".age")
                        os.makedirs(self.dir, mode=0o700, exist_ok=True)
                        shutil.copyfile(path + ".age", os.path.join(self.dir, name + ".age.before-2.369"))
            if self._pushed():
                # a controller pushed since, and its version is taken in: what was changed here and never saved is kept too
                # (kiwi2, 16 Dec 2026: one setting was only in memory)
                for name in self._saved:
                    util.write_bytes(os.path.join(self.dir, name + ".age.unsaved-2.369"),
                                     storemod.encrypt_bytes(self.store.recipients, util.read_bytes(self._fleet_file(name))), 0o600)
                self.audit("control", "a controller's network data is taken in; what was changed on this page before and never saved is kept "
                                      "beside it (control/fleet.yaml.age.unsaved-2.369): look whether a setting is missing")
            else:
                self.audit("control", "the network data in memory is saved to the disk again (a fix of 2.369.0); the file from before is kept")
        with self.store.alone():
            # A store can stay open through an update. Only take the list beside the file we opened.
            if not os.path.lexists(self.store._file_digest_path()) and not self._fleet_pushed():
                self.store._keep_unrecorded(self._key())
            if not self._pushed() and not os.path.exists(os.path.join(self.store.runtime(), storemod.RECIPIENTS)):
                self.store._remember_file(self.store.written())
        if self._pushed():
            self.reload_if_pushed()
        else:
            self._save()
            if self._opening_changed():
                self._renew_due = True
            if os.path.lexists(self.open_file):
                self._renew_if_due()
            self._note_copy_login()

    # the key lies beside the open store too, in the same folder in RAM, so that a process that starts anew (an update) can
    # still open what a controller pushes; it goes with the open store. Not on a machine whose memory can land on a disk
    # that is not encrypted: there the next login brings it
    KEY = ".key"

    def _ram_key(self):
        return os.path.join(self.store.runtime(), "fleet", self.KEY)

    def _current(self, identity):
        if identity:
            with contextlib.suppress(KiwiError):
                if storemod.public_of(identity) == self._control_key():
                    return identity
        return None

    @property
    def _identity(self):
        return self._current(self._ident)

    @_identity.setter
    def _identity(self, identity):
        with self._key_lock:
            if self.store is None or not self.store.is_open():
                self._ident = None      # (a login that comes in while Lock closes the store brings no key back)
                return
            self._ident = identity
            path = self._ram_key()
            try:
                if identity and os.path.isdir(os.path.dirname(path)) and not util.swaps_in_clear():
                    util.write_text(path, identity + "\n", 0o600)
                elif os.path.exists(path):
                    os.remove(path)
            except OSError as e:            # (the RAM is full: as before, the next login has it)
                util.warn("control: the store's key was not kept in memory: %s" % e)

    def _key(self):
        """The key that opens what a controller pushed: the login's, or after a restart of the container the one beside the
        open store, or on this machine's own encrypted disk. None: the next login."""
        identity = self._identity
        if identity:
            return identity
        for path in ([self._ram_key()] if self.store.is_open() else []) + [self.disk_key_file]:
            if not os.path.isfile(path):
                continue
            identity = self._current(util.read_text(path).strip())
            if identity:
                self._identity = identity
                return self._identity
        return None

    LOGIN_FIRST = "log in on the control page with the network password first: a controller's network data waits to be opened. " \
                  "Nothing was changed"
    NOT_SAVED = "not saved on the control node's disk: %s"
    IN_BETWEEN = "a controller's network data came in between. Do it again"
    REPLACED_SAID = 86400       # seconds Overview says that changes never saved were replaced

    def _waits(self):
        """Why nothing may change here now, "" when it may: a controller's push lies on the disk that this node cannot open.
        What is changed on the older data in memory would be gone once it is."""
        return self._first(self.LOGIN_FIRST) if self.store.is_open() and self._pushed() and not self._key() else ""

    OPEN_ANEW = "close the secret store, then open it with an admin's own device or the recovery key: a controller's network data waits to be " \
                "opened. Nothing was changed"

    def _first(self, login):
        """What helps before anything else: `login`, with the network password, or where admins have accounts OPEN_ANEW."""
        return self.OPEN_ANEW if os.path.lexists(self.open_file) else login

    def _change_begins(self):
        """Gate: a change is made on what lies on the disk, or not at all."""
        if self.store is not None and self.store.swap_begun() and not self._finish_change():
            raise util.Unsaved("not-saved", self.NOT_SAVED % "a change of the keys still waits for the disk")
        if self.store is None or not self.store.is_open() or not self._pushed():
            if leaving.waits(self.fleet_dir):       # (first, or what is added now under that name got the old keys)
                self.save_fleet()
            return
        if self._waits():
            raise util.Unsaved("login-first", self._first(self.LOGIN_FIRST))
        try:
            took = self._reload()
        except util.LockBusy:
            raise util.Unsaved("sync-running", self.SYNC_RUNS + ": nothing was changed. Try again in a moment")
        if took == "locked":
            raise util.Unsaved("login-first", "the secret store is closed: log in")

    def _change_ends(self):
        """Gate: a change is on the disk before anybody says that it is done."""
        if self.store is None or not self.store.is_open():
            return
        try:
            self._save()
        except OSError as e:
            raise util.Unsaved("not-saved", self.NOT_SAVED % (e.strerror or "the disk did not take it"))
        except KiwiError:
            if not self._pushed():
                raise
            raise util.Unsaved("not-saved", self.NOT_SAVED % self.IN_BETWEEN)

    PUSH_WAIT = 20      # seconds a change here waits for a push over SSH that is under way, at most (it may have stalled)
    SYNC_RUNS = "a controller's sync is not finished"
    CAME_IN = "a controller's network data came in between"

    def _push_lock(self, timeout=None):
        """The lock a controller's push over SSH holds while it puts the encrypted files in (controlsync.push, flock on
        .push.lock in the same folder): what this node writes or reads as one revision of them waits for it, `timeout`
        seconds (PUSH_WAIT) at most, then util.LockBusy: nothing is written or read without it."""
        return util.dir_lock(self.fleet_dir, ".push.lock", timeout=self.PUSH_WAIT if timeout is None else timeout,
                             busy=self.NOT_SAVED % self.SYNC_RUNS + ". Try again in a moment")

    @contextlib.contextmanager
    def _saving(self):
        """_push_lock for a write. Not free in time: what changed stays in memory, Overview says so, and the loop saves it
        (save_again)."""
        try:
            with self._push_lock():
                yield
        except util.LockBusy:           # (one sync came in while this waited, and the next one stalls: it is not saved any more)
            self._unsaved = self.CAME_IN if self._pushed() else self.SYNC_RUNS
            raise

    def _sync_store(self):
        """store.sync, with a push over SSH kept out meanwhile (_push_lock)."""
        with self._saving():
            return self.store.sync()

    def _changed_files(self):
        for name in FLEET_FILES:
            path = self._fleet_file(name)
            if os.path.isfile(path):
                if util.sha256_file(path) != self._saved.get(name):
                    yield name, path
            elif name in self._saved:
                yield name, None

    def _changed_here(self):
        """Is something open here that the encrypted files do not have?"""
        return any(self._changed_files()) or self.store.changed()

    def _write_both(self):
        """The fleet files and the store as one revision, _push_lock held: both, or none beside a push that came in (it may have
        replaced only one of them, and the other one was written over it)."""
        if self._pushed() and self._changed_here():
            raise util.Unsaved("not-saved", self.NOT_SAVED % self.IN_BETWEEN)
        self.save_fleet()
        self._sync_store()

    def _save(self):
        """What is open, onto the disk. When that fails the loop does it again (save_again)."""
        try:
            # a controller's push over SSH holds the same lock while it puts its files in (controlsync.push): never half of each
            with self._saving():
                self._write_both()
        except util.LockBusy:       # (_saving noted it)
            raise
        except OSError as e:
            self._unsaved = e.strerror or "the disk did not take them"
            raise
        except KiwiError:
            self._unsaved = self.CAME_IN if self._pushed() else "they could not be encrypted"
            raise
        if self._unsaved:
            self._unsaved = ""
            self.audit("control", "the changes that were not saved are saved now")

    def save_again(self):
        """Each round of the loop, after a save that failed (a full disk) or a removal that was cut off (leaving.py): once more, when no
        job holds the network's data."""
        if not (self._unsaved or leaving.waits(self.fleet_dir)) or self.locked() or self._pushed() or not self.lock.acquire(blocking=False):
            return
        try:
            with self._push_lock(0):        # (a push is under way: the next round)
                self._save()
        except (KiwiError, OSError) as e:
            util.warn("control: the last changes are still not saved: %s" % e)
        finally:
            self.lock.release()

    def unsaved(self):
        """{title, text} for Overview while something waits to be saved or to be opened, else None."""
        if self.store is not None and self._opening_due():
            return {"title": "Store keys waiting", "text": self.OPENING_DUE}
        if self.store is None or self.locked():
            return None
        if self._waits():
            return {"title": "Network data waits", "text": "A controller sent it. " + (
                "Close the store, then open it with an admin's own device." if os.path.lexists(self.open_file) else "Log in with the network password to open it.")}
        if self._unsaved:
            return {"title": "Changes not saved", "text": "In memory only: %s. Saving is tried again every minute." % self._unsaved}
        if self._replaced is not None and self.clock() - self._replaced < self.REPLACED_SAID:
            return {"title": "Changes not saved", "text": "A controller's network data replaced them. See Activity for the files kept on the control node."}
        return None

    CANNOT_OPEN = "log in on the control page with the network password first: after its restart it cannot open what is synced " \
                  "to it. Nothing was taken"

    def _can_change(self):
        """For a change that takes no lock (a desktop's enrolment): as _change_begins, before anything of it counts."""
        if self.reload_if_pushed(timeout=self.EXPORT_WAIT) == "busy":
            raise util.Unsaved("sync-running", self.SYNC_RUNS + ": nothing was changed. Try again in a moment")
        if self.locked():           # (what was pushed has another network password: it closed)
            raise util.Unsaved("login-first", "the secret store is closed: log in")
        if self._pushed():
            raise util.Unsaved("login-first", self._waits() or "a job runs, and a controller's network data waits: try again in a moment")

    def _pushed(self):
        """Did someone else replace an encrypted file on disk (`control push`)? The store
        knows its own file; the fleet files' are remembered here."""
        try:
            if self.store.is_open():        # (a closed one, or none at all, holds nothing older than the disk)
                self.store._unchanged_on_disk()
                if os.path.exists(self._opening_note):      # a push of the list alone need not have changed secrets.age
                    listed = os.path.join(self.store.runtime(), storemod.RECIPIENTS)
                    if os.path.isfile(listed) and util.read_bytes(listed) != util.read_bytes(self.store.recipients):
                        return True
        except KiwiError:
            return True
        return self._fleet_pushed()

    def _fleet_pushed(self):
        return any(not os.path.isfile(self._fleet_file(n) + ".age") or
                   util.sha256_file(self._fleet_file(n) + ".age") != sha for n, sha in self._age.items())

    def save_fleet(self):
        """A fleet file a job changed, encrypted back to disk (needs the public keys only). KiwiError: a controller's push lies
        there that this node did not open yet, and nothing is saved over it."""
        with self._saving():
            self._save_fleet()

    def _save_fleet(self):
        def beside(name, path):         # (a push over SSH waits for the lock above: looked at right before the rename too)
            if name in self._age and (not os.path.isfile(path + ".age") or util.sha256_file(path + ".age") != self._age[name]):
                raise util.Unsaved("not-saved", self.NOT_SAVED % self.IN_BETWEEN)
        if leaving.waits(self.fleet_dir):       # (a link whose end was cut off: out of both files before they are written)
            leaving.links(self.fleet_path)
        for name, was in list(self._saved.items()):
            path = self._fleet_file(name)
            if not os.path.isfile(path):
                continue
            with open(path, "rb") as fh:
                data = fh.read()
            if hashlib.sha256(data).hexdigest() == was:
                continue
            beside(name, path)
            blob = storemod.encrypt_bytes(self.store.recipients, data)
            tmp = util.tmp_name(path + ".age")
            with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
                fh.write(blob)
            try:
                beside(name, path)
            except KiwiError:
                os.remove(tmp)
                raise
            util.settle(tmp, path + ".age")
            self._saved[name] = hashlib.sha256(data).hexdigest()
            self._age[name] = hashlib.sha256(blob).hexdigest()      # (what was written, whatever lies there by now)
            self._note_files()
        if leaving.waits(self.fleet_dir):       # (only now is a removed machine out of the file on the disk: what its name has goes)
            try:
                leaving.finish(self.fleet_path)
            except util.LockBusy:
                pass                            # (that removal is about to write the file)
            except (KiwiError, OSError) as e:   # (tried again at the next save and each round of the loop: save_again)
                util.warn("control: what a removed machine had by its name is still there: %s" % e)

    # ---- unlocking by itself: a ring on another machine ------------------------------
    # Opt-in (`unlock: { control: <ring> }` on the control node). After a login the key the
    # password made is encrypted for that Tang ring (clevis) and kept in control/auto.jwe. After
    # a restart the node asks the ring; when it answers, the store opens with nobody there.
    # A stolen disk alone opens nothing: the thief would also have to reach the ring, the same
    # trade the encrypted disks of the fleet make.
    @property
    def auto_file(self):
        return os.path.join(self.dir, "auto.jwe")

    @property
    def disk_key_file(self):
        """Its key on its own disk, for a disk that is encrypted (the owner, 12 Dec 2026: "if it is encrypted, it unlocks
        itself, since it is already encrypted"): the store opens by itself after a restart."""
        return os.path.join(self.dir, "auto.key")

    def _disk_encrypted(self):
        return util.on_encrypted_disk(self.dir)

    def auto_state(self):
        """{"ring", "server"} when a Tang server opens it, {"disk": true} (with those when there is one) when it opens
        with its key on its own encrypted disk, else None."""
        if os.path.isfile(self.disk_key_file) and self._disk_encrypted():
            ring = self._ring_state() or {}
            return dict(ring, disk=True)
        return self._ring_state()

    def _ring_state(self):
        path = self.auto_file + ".json"
        if os.path.isfile(self.auto_file) and os.path.isfile(path):
            try:
                return json.loads(util.read_text(path))
            except ValueError:
                return None
        return None

    def arm_auto(self):
        """After a login: make (or remove) what lets the ring open the store. Says what it did.
        One at a time: two logins in a row would write the same file."""
        with self._arming:
            return self._arm_auto()

    def _arm_disk(self, identity):
        """Its key on its own disk while that disk is encrypted, and never on one that is not."""
        if self._disk_encrypted():
            util.write_text(self.disk_key_file, identity + "\n", 0o600)
            return True
        if os.path.exists(self.disk_key_file):
            os.remove(self.disk_key_file)
            self.audit("control", "its disk is not encrypted: the secret store no longer opens by itself from it")
        return False

    def _not_armed(self, why):
        """Why nothing opens the store after a restart. Not said when it was closed meanwhile: the next login tries again. The same
        reason is said once while keys_follow tries again."""
        if not self.locked() and not (self._arm_due and self._arm_said == str(why)):
            self.audit("control", "the secret store's Clevis binding was not set up: %s" % why)
        self._arm_said = str(why)

    def _arm_auto(self):
        identity = self._identity
        if self.locked() or not identity:
            return None
        self._arm_disk(identity)
        return self._bind_auto(identity)

    def _bind_auto(self, identity, writes=None):
        r = subprocess.run(list(self.kiwi) + ["control", "ring", self.fleet_path], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._app_env(), timeout=60 if writes is not None else None)
        try:
            pin = json.loads(r.stdout) if r.returncode == 0 else None
        except ValueError:
            pin = None
        if pin is None and writes is not None:
            raise KiwiError("The Tang server could not protect the new key.")
        if pin is None and r.returncode == 0:
            return None
        if pin is None:
            return self._not_armed(util.failed(r.stderr or r.stdout, "?", 200))
        if not pin:                              # not wanted (any more)
            for f in (self.auto_file, self.auto_file + ".json"):
                if writes is not None:
                    writes[f] = None
                elif os.path.exists(f):
                    os.remove(f)
            self._arm_due = False
            return None
        rings = pin.get("rings") or [pin]
        t = max(1, min(int(pin.get("threshold") or 1), len(rings)))
        if len(rings) == 1:
            how = ["tang", json.dumps({"url": rings[0]["url"], "adv": rings[0]["adv"]})]
        else:                                    # t of them together (1: any one, no single machine it hangs on)
            how = ["sss", json.dumps({"t": t, "pins": {"tang": [{"url": r["url"], "adv": r["adv"]} for r in rings]}})]
        try:
            c = subprocess.run(["clevis", "encrypt"] + how, input=identity.encode(), capture_output=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as e:
            if writes is not None:
                raise KiwiError("The Tang server could not protect the new key.") from e
            return self._not_armed(e)
        if c.returncode != 0 or not c.stdout.strip():
            if writes is not None:
                raise KiwiError("The Tang server could not protect the new key.")
            return self._not_armed("clevis refused")
        names = ", ".join(r["ring"] for r in rings) + (" (%d of %d together)" % (t, len(rings)) if t > 1 else "")
        note = json.dumps({"ring": names, "server": ", ".join(r["server"] for r in rings)})
        if writes is not None:
            writes[self.auto_file], writes[self.auto_file + ".json"] = c.stdout, note.encode()
        else:
            util.write_bytes(self.auto_file, c.stdout, 0o600)
            util.write_text(self.auto_file + ".json", note, 0o600)
            self._arm_due = False
        return names

    def try_auto(self):
        """Locked, and its own encrypted disk or a ring may open it: its key from the disk, else ask the ring. True when
        it opened. Not after a person pressed Lock (until a login or a restart of the control node)."""
        with self.lock.anyway():
            self.store.recover_move()
            done = self._by_its_disk()
        if done is not None:
            return done
        try:            # (without the lock: a Tang server that is off takes 45 s, and a person's login does not wait for it)
            c = subprocess.run(["clevis", "decrypt"], input=util.read_bytes(self.auto_file), capture_output=True, timeout=45)
        except (OSError, subprocess.TimeoutExpired):
            return False
        identity = c.stdout.decode(errors="replace").strip()
        if c.returncode != 0 or not identity.startswith("AGE-SECRET-KEY-"):
            return False
        with self.lock.anyway():
            try:
                if not self.locked() or self._held_closed or self.network_mode() == "accounts" and not self._current(identity):
                    return False
                self._open(identity)
                self._note_copy_login()
            except KiwiError:
                return False                     # an older password's key: the next login makes a new one
        self.audit("control", "secret store opened by the Tang server %s" % ((self.auto_state() or {}).get("ring") or "?"))
        return True

    def _by_its_disk(self):
        """try_auto's first way, its key on its own encrypted disk: opened or not. None: a Tang server is to be asked."""
        if not self.locked() or not self.ready() or self._held_closed:
            return False
        if os.path.isfile(self.disk_key_file):
            if not self._disk_encrypted():      # (moved onto a plain disk: the key goes, the ring or a person opens it)
                os.remove(self.disk_key_file)
                self.audit("control", "its disk is not encrypted: the secret store no longer opens by itself from it")
            else:
                identity = util.read_text(self.disk_key_file).strip()
                try:
                    if self.network_mode() == "accounts" and not self._current(identity):
                        raise KiwiError("The key on disk is out of date.")
                    self._open(identity)
                    self._note_copy_login()
                    self.audit("control", "secret store opened by itself: its key is on its own encrypted disk")
                    return True
                except KiwiError:
                    pass                        # an older password's key: the ring, or the next login
        return None if os.path.isfile(self.auto_file) else False

    def _for_the_keys_now(self):
        """The store's keys changed: the fleet files are encrypted again, for those keys (the
        store did its own file). Otherwise a new controller could not open them, and a removed
        one still could."""
        for name in self._saved:
            self._saved[name] = ""
        self.save_fleet()
        with contextlib.suppress(FileNotFoundError):
            os.remove(self._keys_note)

    @property
    def _keys_note(self):
        """There while the store's keys are changed and the fleet files are not encrypted for them yet: a power cut in
        between, and the next opening does it (_open)."""
        return os.path.join(self.dir, "keys-change")

    def _close(self, rescued=False):
        with self.store.closing() as free:
            pushed = not free or self._pushed()
            lost = pushed and not rescued and self._changed_here()
            kept = self._keep_unsaved() if lost else None
            if not pushed:
                self.save_fleet()
            elif not free and kept is None and self.store.is_open():
                # A stalled push skips Store.lock, but the file may already have been replaced.
                kept = self.store.keep_if_replaced(self._identity)
            # Leave the links in place until the save or the encrypted copy has succeeded.
            with self.answers.steady(), self._key_lock:
                if kept is not None or not free or rescued:
                    self.store.close_kept(kept)
                else:
                    self.store.lock()
                self._ident = None
            for name in list(self._saved):
                if os.path.islink(self._fleet_file(name)):
                    os.remove(self._fleet_file(name))
            self._saved, self._age = {}, {}
            self._unsaved = ""
            self._say_replaced(lost and free)

    def locked(self):
        return not self.store.is_open()

    def network_mode(self):
        return storeopen.mode(self.store)

    def _open_devices(self, whose=None, groups=None, limited=None):
        """Own devices, even on networks where a shared computer can act as an admin."""
        from . import may
        whose = whose or self._whose()
        if whose is None:
            raise KiwiError("The controller records cannot be read.")
        groups = self.role_groups() if groups is None else groups
        limited = self._roles_limited if limited is None else limited
        barred, gone = self.barred()
        keys = dict(self._with_aside(whose))
        return {n: keys[n] for n, p in self.controller_persons(whose).items()
                if n not in storemod.OWN_WAYS and n not in barred and p not in gone and PERSON.fullmatch(p)
                and (p not in limited or self._key_sum(keys[n]) in limited[p])
                and may.role_of_groups(groups.get(p) or []) == "admin"}

    def _account_recipients(self, devices, whose=None):
        return set(storemod.OWN_WAYS) | set(devices) | (self.admin_here(whose) - self.barred()[0])

    def _lost_device(self, names, whose):
        """The closed-store copy goes in with the seals. Until then it still says who held the previous key."""
        try:
            prior = self._whose_read(self._persons_file())
        except FileNotFoundError:
            prior = None
        if not prior:
            return True
        sums = self._key_sums(whose)
        for name in names:
            was, now = prior["controllers"].get(name, {}), whose["controllers"].get(name, {})
            if sums.get(name) not in (was.get("keys") or []) or was.get("person") != now.get("person") or was.get("id") and was["id"] != now.get("id"):
                return True
        return False

    def _lost_opening(self, whose, devices):
        try:
            sealed = storeopen.read(self.fleet_dir)["for"]
        except KiwiError:
            return True                     # cannot tell who held the key
        return bool(set(sealed) - set(devices)) or self._lost_device(sealed, whose)

    def _finish_change(self):
        """With the gate held: a full disk stopped a change of the keys in its last step (Store.swap), and there may be room now. The open tree is
        from before that change: it closes, and opens again with the key made for it. False: it still waits for the disk."""
        if not self.store.swap_begun() or self.cred_reset().wait.request:       # (a credential reset finishes its own: look)
            return True
        half, was = self._half, not self.locked()
        try:
            mine = {n: util.read_bytes(self._fleet_file(n)) for n in self._saved if os.path.isfile(self._fleet_file(n))} if was else {}
            if not self.store.finish_swap():
                return not self.store.swap_begun()
        except (KiwiError, OSError) as e:
            util.warn("control: a change of the keys still waits for the disk: %s" % e)
            return False
        self._half = None
        if half and half[1]:
            self._end_logins("admin")
        if was and half and self.locked():
            try:
                self._open(half[0])
                for name, data in mine.items():     # (what a job changed in memory meanwhile)
                    path = self._fleet_file(name)
                    if os.path.islink(path) and util.read_bytes(path) != data:
                        util.write_bytes(os.path.realpath(path), data, 0o600)
                self.save_fleet()
            except (KiwiError, OSError) as e:
                util.warn("control: the secret store did not open again after a change of its keys: %s" % e)
        self.audit("control", "finished a change of the keys that a full disk had stopped%s" % ("; the secret store is closed" if self.locked() else ""))
        return True

    def finish_change(self):
        """_finish_change at each round of the loop, when no job holds the network's data."""
        if self.store.swap_begun() and self.lock.acquire(blocking=False):
            try:
                self._finish_change()
            finally:
                self.lock.release()

    def _new_keys(self, ways, identity, whose, writes, inside, copy_key=None):
        """All the files that must agree on the control key and the recovery key, including both copies of the desktop signing keys. `copy_key`:
        a new recovery key's. `whose`: the controllers' record, None for the one there is."""
        st = self.store
        if not ways.get("recovery") or self.locked() or self._pushed():
            raise KiwiError("Open the current store and check its recovery key first.")
        ways["control"] = storemod.public_of(identity)
        if whose:
            inside[self.WHOSE] = writes[self._persons_file()] = storeopen.encode(whose)
        also = {self._fleet_file(n) + ".age": util.read_bytes(self._fleet_file(n)) for n in self._saved}
        with self.answers.steady(), self._arming:
            rearm, held, changed = False, None, ways["control"] != self._control_key()
            if changed:
                if self._disk_encrypted() and os.stat(st.dir).st_dev == os.stat(self.dir).st_dev:
                    writes[self.disk_key_file] = (identity + "\n").encode()
                elif os.path.exists(self.disk_key_file):
                    writes[self.disk_key_file] = None
                    rearm = self._disk_encrypted()          # (control/ is a mount of its own: written once the change is in place)
                if os.path.exists(self.auto_file):
                    try:
                        self._bind_auto(identity, writes)
                    except Exception as e:       # noqa: BLE001 -- no binding for the old key may survive the swap
                        writes[self.auto_file] = writes[self.auto_file + ".json"] = None
                        rearm = True
                        util.warn("control: Tang could not protect the new key, will try again: %s" % e)
            if changed or copy_key:
                blob, held = self.answers.sealed([ways["control"], ways["recovery"]])
                if blob:
                    writes[self.answers.own] = inside[os.path.basename(self.answers.file)] = blob
                elif changed and (os.path.isfile(self.answers.own) or os.path.isfile(self.answers.file)):
                    raise KiwiError("The desktop signing keys could not be opened.")
            if self.salt_file in writes:
                writes[self.salt_file] = writes.pop(self.salt_file)

            def installed():
                self._identity = identity
                self._arm_due |= rearm
                self._arm_again = 0 if rearm else self._arm_again
                if held:
                    self.answers.hold(held)
                for n in self._saved:
                    path = self._fleet_file(n)
                    self._saved[n] = util.sha256_file(path)
                    self._age[n] = util.sha256_file(path + ".age")
                self._note_files()

            mode, before = whose["mode"] if whose else self.network_mode(), self.network_mode()
            try:
                with self._push_lock():         # (a controller's push since the look above would be written over, and it was told that it came in)
                    if self._pushed():
                        raise KiwiError("the network data was just pushed: try again")
                    st.new_ways(list(ways.items()), copy_key, identity, also, writes, inside, installed=installed, accounts=mode == "accounts")
            except KiwiError as e:
                if util.named(e, "swap-begun"):
                    self._half = identity, mode != before or bool(copy_key) and mode == "accounts"
                raise

    def _account_keys(self, whose, groups=None, writes=None, inside=None, remove="", rotate=False, limited=None):
        """The record, its recipients and the devices' ways in move together. A lost way also costs the control key."""
        writes = {} if writes is None else writes
        sums = self._key_sums(whose)
        whose["controllers"] = {n: e for n, e in whose["controllers"].items() if n in sums and sums[n] in (e.get("keys") or [])}
        devices = self._open_devices(whose, groups, limited)
        keys = dict(self._with_aside(whose))
        before = dict(self.store.ways())
        keep = self._account_recipients(devices, whose)
        if remove:
            keys.pop(remove, None)
        ways = {n: k for n, k in keys.items() if n in keep}
        if set(before) - set(ways) or self._lost_opening(whose, devices):
            rotate = True
        for n, key in keys.items():
            if n in storemod.OWN_WAYS:
                continue
            if n in ways:
                whose["controllers"][n].pop("key", None)
            else:
                e = whose["controllers"].setdefault(n, {})
                e.update(key=key, keys=[self._key_sum(key)])
        whose.pop("reseal", None)
        identity = None if rotate else self._key()
        if not identity:
            identity = storemod.keygen(self.store.pq())[0]
        writes[self.open_file] = storeopen.make(self.store.store_id(), identity, devices)
        self._new_keys(ways, identity, whose, writes, inside or {})

    @property
    def open_file(self):
        return os.path.join(self.fleet_dir, storeopen.FILE)

    @property
    def _opening_note(self):
        return os.path.join(self.fleet_dir, storeopen.DUE)

    OPENING_DUE = "The store opening keys still need updating. The control node retries while the store is open."

    def _opening_due(self):
        return self._renew_due or os.path.exists(self._opening_note)

    def _opening_changed(self):
        """A command working on the open store can have saved both the list and the record already."""
        if not os.path.lexists(self.open_file):
            return False
        try:
            whose = self._whose()
            return (whose is None or whose != self._whose_read(self._persons_file())
                    or set(storeopen.read(self.fleet_dir)["for"]) != set(self._open_devices(whose)))
        except (FileNotFoundError, KiwiError):
            return True

    def _renew_open(self):
        if self.network_mode() != "accounts":
            return
        whose = self._whose()
        devices = self._open_devices(whose)
        identity = self._identity
        gone = [c for c, (p, e) in self._persons_kept(whose).items() if p == self.NOBODY != e["person"]]
        if gone or self._rotate_due or not identity or self._opening_changed() or any(self._follow_due()) or self._twice():
            if gone:
                self._forget_persons(whose, gone, self._over_ids)
            self._account_keys(whose, rotate=self._rotate_due or not identity)
            for name in gone:
                self._person_said("control", name, self.NOBODY, "")
            return
        data = storeopen.make(self.store.store_id(), identity, devices)
        with self.store.alone():
            self.store.swap({self.open_file: (data, 0o600)})

    def _renew_later(self, error):
        if self.store.swap_begun():
            raise                 # only finishing this swap can decide which files to use
        self._mark_opening_due()
        util.warn("control: the store opening keys could not be renewed, will try again: %s" % error)

    def _mark_opening_due(self, rotate=False):
        # A demotion still costs the key if the same name becomes an admin again before the next opening.
        with self._roles_lock:
            self._renew_due = True
            self._rotate_due |= rotate
            due = dict(rotate=self._rotate_due, roles=self._roles_pending, nobody=sorted(self._no_ones), over=sorted(self._over_ids))
            try:
                util.write_text(self._opening_note, json.dumps(due) + "\n", 0o600)
            except OSError as e:
                util.warn("The pending changes to the store opening keys are in memory only (%s)." % e)

    def _renew_if_due(self):
        """Under the store lock. A role learned during the renewal can make another one due."""
        if not self._opening_due():
            return
        try:
            # A reload already holds .push.lock. Never wait here for a sync that needs it to finish.
            with self._roles_lock, util.dir_lock(self.dir, timeout=0), self._push_lock():
                if self._roles_pending:
                    util.write_bytes(self._roles_file(), self._roles_pending.encode(), 0o600)
                    self._roles_pending = None
                if self._pushed():
                    self._renew_due = True
                    return
                self._renew_open()
                with contextlib.suppress(FileNotFoundError):
                    os.remove(self._opening_note)
                self._rotate_due = self._renew_due = False
        except Exception as e:       # noqa: BLE001 -- an already open store stays open
            self._renew_later(e)
        with contextlib.suppress(OSError):
            self._note_files()

    def renew_open(self):
        with self.lock:
            if self.locked():
                raise KiwiError("Open the secret store first.")
            self._renew_due = True
            self._renew_if_due()

    def _switch_ready(self, mode):
        if self.locked():
            raise KiwiError("Open the secret store first.")
        self._renew_if_due()
        whose = self._whose()
        if self._renew_due or whose is None:
            raise KiwiError("The controller records and store keys must be up to date first.")
        if self.network_mode() == mode:
            raise KiwiError("The network already uses this way to log in.")
        if self.cred_reset().waits():
            raise KiwiError("Finish the credential reset first.")
        if not self._control_key() or not dict(self.store.ways()).get("recovery") or self._twice():
            raise KiwiError("Check the control and recovery keys first.")
        return dict(whose, mode=mode)

    def _copy_access(self, password, key=None):
        """What fetches a network backup after the switch, or with a new copy `key`: the recovery key alone, or with `password` where there
        is one."""
        from . import copylogin
        if key:
            return {copylogin.FILE: storeopen.encode(dict({"key": copylogin.pair(key, password)[1]} if password else
                                                          {"recovery": copylogin.pair(key)[1]}, at=int(self.clock())))}
        try:
            key = util.read_text(os.path.join(self.store.link, storemod.COPY_KEY)).strip()
        except OSError:
            key = ""
        marked = os.path.join(self.store.link, storemod.COPY_KEY_FOR)
        if not storeopen.KEY.fullmatch(key) or (os.path.isfile(marked) and
                                               storemod.copy_key_names_another(util.read_bytes(marked), util.read_text(self.store.recipients))):
            raise KiwiError("The backup signing key is missing.")
        lines = {"key": copylogin.pair(key, password)[1]} if password else {"recovery": copylogin.pair(key)[1]}
        return {copylogin.FILE: storeopen.encode(dict(lines, at=int(self.clock())))}

    @contextlib.contextmanager
    def _password_check(self):
        """A switch takes both locks in this order. A running job only holds the gate."""
        if self.lock.acquire(blocking=False):
            try:
                yield
            finally:
                self.lock.release()
        else:
            with self._mode_lock:
                yield

    def switch_to_accounts(self, *, job=None):
        from . import fleetstate
        with self.lock, self._mode_lock:
            whose = self._switch_ready("accounts")
            writes = {self.salt_file + ".next": None, self.salt_file: None}
            with self.admin_login.verified(job, writes):
                if not job and not self.accounts_answer():
                    raise KiwiError("Connect the control page to Accounts and check that it answers.")
                if not (set(self.admin_accounts()) & self.accounts_been()) - self.barred()[1]:
                    raise KiwiError("An admin must log in with their account first.")
                tried = fleetstate.read(self.fleet_dir).get("recovery_tried") or {}
                if not tried.get("at") or tried.get("key") != dict(self.store.ways())["recovery"]:
                    raise KiwiError("Try the current recovery key first.")
                if not self._open_devices(whose):
                    raise KiwiError("Add an admin's own device first.")
                whose["roles"] = True
                self._account_keys(whose, writes=writes, inside=self._copy_access(None), rotate=True)
                self._end_logins("admin")
            self._copy_tried = -1e12

    def switch_to_password(self, password, *, job=None):
        with self.lock, self._mode_lock, self._password_lock:
            whose = self._switch_ready("password")
            password = (password or "").strip()
            if len(password) < MIN_PASSWORD:
                raise KiwiError("Use at least %d characters for the password." % MIN_PASSWORD)
            salt = pysecrets.token_hex(16)
            identity = storemod.password_identity(password, salt, self.store.pq())
            writes = {self.open_file: None, self.salt_file + ".next": None, self.salt_file: (salt + "\n").encode()}
            if self.password_emergency():
                writes[os.path.join(self.dir, "password.json")] = storeopen.encode(dict(self._password_kept(), emergency_only=False))
            with self.admin_login.verified(job, writes):
                self._new_keys(dict(self.store.ways()), identity, whose, writes, self._copy_access(password))
                self._end_logins("admin")
            self._copy_tried = -1e12

    def set_password(self, password):
        """On the operator's computer, the store open: the password becomes one more way to
        open it. `control push` takes the result to the node."""
        with self.lock.anyway():
            self._set_password(password)

    def _set_password(self, password):
        password = password.strip()         # a phone's keyboard likes to add a space
        if len(password) < MIN_PASSWORD:
            raise KiwiError("the network password needs %d characters at least: it guards every secret of the network" % MIN_PASSWORD)
        if not self.store.exists():
            raise util.Worded("the control node takes the network's secrets only as the secret store: "
                              "kiwi-server secrets init %s first" % self.fleet_path,
                              "the control node takes the network's secrets only as the secret store, and this network has none yet")
        if not self.store.is_open():
            raise util.NamedError("store-locked", "the secret store is closed: log in")
        if self.network_mode() != "password":
            raise KiwiError("This network has no password.")
        salt = pysecrets.token_hex(16)
        public = storemod.public_of(self._password_key(password, salt))
        nxt = self.salt_file + ".next"          # first: a cut after the store took the new key finds its salt (_salt_for)
        util.write_text(nxt, salt + "\n", 0o600)
        with self.answers.steady():
            self.answers.write_for(public)
            # (in one step: a store without a key for the control node is written to the disk in no moment)
            if any(name == "control" for name, _key in self.store.ways()):
                self.store.replace("control", public)
            else:
                self.store.add("control", public)
            self.answers.write_for()
        util.settle(nxt, self.salt_file)
        self._note_copy_login(password)

    def _password_key(self, password, salt=None):
        """The age key a password makes with the salt: of the store's kind, so that age takes it."""
        if self.network_mode() != "password":
            raise KiwiError("This network has no password.")
        salt = salt or self._salt_for(password)
        return storemod.password_identity(password.strip(), salt, pq=self.store.pq())

    def _salt_for(self, password):
        """The salt of the password whose key opens the store. A change of the password cut off after the store took its key
        left that salt in salt.next (set_password): it is the one from then on. Nothing is changed here: a password that is
        just being changed has a salt.next too, and without it the new password opens nothing."""
        new, salt = self._salts()
        return new if new and self._makes(password, new) == self._control_key() else salt

    def _salts(self):
        """(salt.next or "", the salt). In this order: a change that ends in between has put the newer one in place."""
        try:
            new = util.read_text(self.salt_file + ".next").strip()
        except FileNotFoundError:
            new = ""
        return new, util.read_text(self.salt_file).strip()

    def _makes(self, password, salt):
        return storemod.public_of(storemod.password_identity(password.strip(), salt, pq=self.store.pq()))

    def _tidy_salt(self, password):
        """A salt.next that a cut left behind: put in place, or away. Under the gate, as every change of the password is."""
        new, salt = self._salts()
        control = self._control_key()
        if not new or not control:
            return
        if self._makes(password, new) == control:
            util.settle(self.salt_file + ".next", self.salt_file)
        elif self._makes(password, salt) == control:
            os.remove(self.salt_file + ".next")     # (cut before the store took it: the old one counts)

    def _note_copy_login(self, password=None):
        """The next network backup puts this public line on the machines: the recovery key's alone where admins have accounts, else the
        one of the recovery key and the password together, which only a login or a change of the password can supply."""
        from . import copylogin
        try:
            key = util.read_text(os.path.join(self.store.link, storemod.COPY_KEY)).strip()
        except OSError:
            return              # (a store from before 2.170.0: its network backups have no signature either)
        try:
            if not re.fullmatch(r"[0-9a-f]{64}", key):
                return
            public = copylogin.pair(key, password)[1] if password else None
            alone = self.network_mode() == "accounts"
            if copylogin.note(self.store.link, public, recovery=copylogin.pair(key)[1] if alone else None, alone=alone):
                self._sync_store()
                self._copy_tried = -1e12
        except (KiwiError, OSError, ValueError) as e:
            util.warn("the key for fetching the network backup was not made: %s" % e)

    def change_password(self, old, new, user="admin", page=False):
        """A new network password. The old one's key leaves the store: it opens nothing
        any more, not even an older copy of the disk's files made after this. The logins made with the old one
        end, all of them: who changed it on the `page` gets a new one (again_token)."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        with self.lock.anyway():
            identity = self._password_key(old)
            # The password may have changed while we waited. The right key can open a waiting push, so give it
            # to the gate before it reads that push.
            if self.locked() or storemod.public_of(identity) != self._control_key():
                raise KiwiError("the current password is not right")
            self._identity = identity
            self._change_begins()
            self._tidy_salt(old)
            util.write_text(self._keys_note, "", 0o600)
            self._set_password(new)
            key = self._password_key(new)
            with self._key_lock:                # (a login checked before the change puts no old key here after it)
                self._identity = key
            self._for_the_keys_now()
            self._change_ends()
            self._end_logins("admin")             # whoever is logged in with the old one: no longer
            token = self.again_token(user) if page else None
        self.audit(user, "changed the control password")
        self.cred_reset().proved(user)
        self.arm_auto()                     # the ring held the old password's key
        return token

    def again_token(self, user="admin"):
        """A login by the network password for who just changed it, after the old logins ended: an emergency login stays that person's."""
        return self._token(user if emergencylogin.is_one(user) else "admin", int(self.clock()))

    def tell_all(self, title, text, only=None, progress=None):
        """One attempt. Return the channels still owed this message, optionally saving after each delivery."""
        from . import notify
        cfg, network = self.cred_reset()._channels()
        subject = "Kiwi %s: %s" % (network, title)
        if progress:
            left = list(only or (["team " + n for n in notify.team(cfg)] + notify.channels(cfg)))
            got = []
            for name in left.copy():
                sent = notify.send(cfg, subject, text, "emergency", network, only=[name])
                got.extend(sent)
                if sent and sent[0][1]:
                    left.remove(name)
                    progress(left.copy())
        else:
            got = notify.send(cfg, subject, text, "emergency", network, only=only)
        for way, ok, why in got:
            if ok or not only:
                try:
                    self.audit("control", "told by %s: %s" % (way, title) if ok else "could not tell by %s: %s" % (way, why))
                except Exception as e:      # noqa: BLE001 -- a failed audit receipt does not undo delivery
                    util.warn("control: could not log delivery by %s: %s" % (way, e))
        return sorted(set(only or [way for way, _, _ in got]) - {way for way, ok, _ in got if ok})

    def reset_password(self, recovery, new, address="?", user=None):
        """The recovery key in place of a forgotten password: it opens the store, and the page
        gets a new password. A session token for the page, True for a controller, None when the key is not the store's.
        Whatever else is in the way is said as what it is: whoever reads "not the recovery key" looks for another paper."""
        page = user is None                  # a controller itself may be called admin
        if page:
            user = "admin"
        recovery = "".join((recovery or "").split()).upper()

        def checked():
            if len(self._tries(address, self.clock())) >= 5:
                raise KiwiError("Five wrong tries from here. The key was not looked at. Wait ten minutes.")
            if not self.ready():
                raise KiwiError("The network data on this control node is not complete.")
            if self.network_mode() != "password":
                return False
            if not self.store.is_recovery(recovery):
                self._failed(address)
                self.audit(user, "recovery failed", address=address)
                return False
            if len((new or "").strip()) < MIN_PASSWORD:
                raise KiwiError("the password needs %d characters at least" % MIN_PASSWORD)
            return True

        # Refuse bad input beside a job. A valid key must still be the recovery key when the job ends.
        if self.lock.locked() and not self.store.swap_begun() and not os.path.isfile(os.path.join(self.fleet_dir, storemod.JOURNAL)):
            with self._password_check():
                if not checked():
                    return None
        with self.lock.anyway():
            self.store.recover_move()
            if not checked():
                return None
            opening = self.locked()
            if opening or self._pushed():
                self._open(recovery)
            try:
                util.write_text(self._keys_note, "", 0o600)
                self._set_password(new)
                key = self._password_key(new)
                with self._key_lock:
                    self._identity = key
                self._for_the_keys_now()
                self._held_closed = False
                self._end_logins("admin")
                # The recovery key proved this login already. The new password may be for emergencies only.
                token = self.again_token(user) if page else None
            except (KiwiError, OSError):
                if opening:
                    self._undo_open()
                raise
        self.audit(user, "the recovery key set a new control password", address=address)
        self.cred_reset().proved(user)
        self.arm_auto()
        return token if page else True

    def try_recovery(self, typed, user="admin", address="?"):
        """The recovery key typed in to see that the one kept is this network's (docs/design/ways-in.md): True and the day
        is kept, else False. The store stays open or closed as it is. Counted with a forgotten password's five tries."""
        from . import recovery
        now = self.clock()
        if len(self._tries(address, now)) >= 5:
            raise KiwiError("Five wrong tries from here. The key was not looked at. Wait ten minutes.")
        if not self.ready():
            raise KiwiError("The network data on this control node is not complete.")
        good = recovery.try_key(self.fleet_dir, self.store, typed)
        if not good:
            self._failed(address)
        self._reads.pop("recovery", None)       # (the plan says the day)
        self.audit(user, "the recovery key was tried" if good else "a wrong recovery key was tried", address=address)
        return good

    # ---- the store moved to combined keys (store.move_pq; docs/control-reference.md) -------------------
    # A choice per network, never asked for. The page shows a new recovery key first and takes it
    # only once its last 8 characters are typed back with the password; a computer asks through the
    # API with its own new key and the recovery key's public half (the node never sees that secret).
    # A computer's request carries an id: whatever happens to the answer (a timeout, an error), the
    # computer asks by the id how it ended (keys_move_state) before it decides which key it keeps.
    MOVE_KEY_MINUTES = 15
    MOVE_WAIT = 15              # seconds a move waits for a running task; then it is refused, nothing changed
    MOVE_ID = re.compile(r"^[0-9a-f]{32}$")

    def keys_move_plan(self):
        """What a move to combined keys would do here: {keys, can, why, join_again, old}."""
        ways = [n for n, _k in self.controllers()]
        pq = self.store.exists() and self.store.pq()
        plan = {"keys": "combined" if pq else "classic", "can": not pq, "why": "", "old": self.store.old_files(),
                "join_again": [n for n in ways if n not in storemod.OWN_WAYS]}
        if pq:
            plan["why"] = "this network's secret store has hybrid keys already"
        elif not storemod.pq_possible():
            plan.update(can=False, why="hybrid keys need age 1.3 or later, and this machine's age (%s) knows only classic "
                                       "ones: bring its kiwi-server up to date first" % storemod.age_version())
        return plan

    def keys_move_key(self):
        """A new combined recovery key for the move: shown on the page, kept here in RAM for a quarter
        of an hour, used only once it is typed back; dropped when the time is up."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        plan = self.keys_move_plan()
        if not plan["can"]:
            raise KiwiError(plan["why"])
        secret = storemod.keygen(True)[0]
        pending = {"secret": secret, "expires": self.clock() + self.MOVE_KEY_MINUTES * 60}
        self._move_key = pending
        t = threading.Timer(self.MOVE_KEY_MINUTES * 60 + 1, self._drop_move_key, args=(pending,))
        t.daemon = True
        t.start()
        return secret

    def _drop_move_key(self, pending=None):
        if pending is None or getattr(self, "_move_key", None) is pending:
            self._move_key = None

    def keys_pending_key(self):
        p = getattr(self, "_move_key", None)
        if p and p["expires"] < self.clock():
            self._drop_move_key(p)
            return None
        return p["secret"] if p else None

    def recovery_shown(self, secret, session):
        """The recovery key of a network that was just made: shown on the page and kept here in RAM for a quarter of an
        hour, until its last characters are typed back (recovery_kept). `session`: its login's csrf, for no other one."""
        pending = {"secret": secret, "session": session, "expires": self.clock() + self.MOVE_KEY_MINUTES * 60}
        self._recovery_shown = pending
        t = threading.Timer(self.MOVE_KEY_MINUTES * 60 + 1, self._drop_recovery_shown, args=(pending,))
        t.daemon = True
        t.start()

    def _drop_recovery_shown(self, pending=None):
        if pending is None or getattr(self, "_recovery_shown", None) is pending:
            self._recovery_shown = None

    def recovery_again(self, session):
        """The recovery key recovery_shown keeps for this login, or None: it was typed back, or its time is up."""
        p = getattr(self, "_recovery_shown", None)
        if p and p["expires"] < self.clock():
            self._drop_recovery_shown(p)
            return None
        return p["secret"] if p and session and p["session"] == session else None

    def recovery_kept(self, typed, session, user="admin", address="?"):
        """Are these the last 8 characters of the recovery key just shown? Asked once, before the way on (backlog 224):
        nobody finds out on the day it is needed that it was never kept."""
        secret = self.recovery_again(session)
        if not secret or "".join(str(typed).split()).upper() != secret[-8:].upper():
            return False
        self._drop_recovery_shown()
        self.audit(user, "the recovery key is kept: its last characters were typed back", address=address)
        return True

    def recovery_key(self):
        """A new recovery key, of the store's kind: shown on the page, kept here in RAM for a quarter of an hour, put in
        place only once it is typed back (recovery_set). The research of 13 Dec 2026 (D2): only Kiwi Server had this."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        pending = {"secret": storemod.keygen(self.store.pq())[0], "expires": self.clock() + self.MOVE_KEY_MINUTES * 60}
        self._recovery_key = pending
        return pending["secret"]

    def recovery_pending(self):
        p = getattr(self, "_recovery_key", None)
        if p and p["expires"] < self.clock():
            self._recovery_key = None
            return None
        return p["secret"] if p else None

    def _second_look(self, what, password, user, fresh, key, identity):
        """Under the store lock. A controller's token alone never authorizes either change. `identity`: the password's, from _password_look."""
        if self.network_mode() == "accounts":
            if password is not None or not fresh or not key:
                raise KiwiError("Log in with your admin account first.")
            fresh.check(self, what, user, key)
        elif not identity or storemod.public_of(identity) != self._control_key():
            raise KiwiError("The login changed. Start again.")

    def _password_look(self, what, password, user, address, fresh):
        """The key of a network's one password, before the wait for a job: a wrong one is said at once. None where admins have accounts."""
        with self._password_check():
            return None if self.network_mode() == "accounts" else self._password_looked(what, password, user, address, fresh)

    def _password_looked(self, what, password, user, address, fresh):
        if fresh is not None or password is None:
            raise KiwiError("The login changed. Start again.")
        if len(self._tries(address, self.clock())) >= 5:
            raise KiwiError("five wrong passwords in ten minutes: wait a while")
        identity = self._password_key(password)
        if storemod.public_of(identity) != self._control_key():
            self._failed(address)
            if what == "recovery":
                self.audit(user, "a new recovery key refused: the password is not right", address=address)
            else:
                self.audit(user, "rekeying to hybrid keys refused: the password is not right", address=address)
            raise KiwiError("the password is not right: nothing changed")
        return identity

    def recovery_set(self, password, user="admin", address="?", typed="", *, fresh=None):
        """The recovery key shown by recovery_key in place of the old one, once its last 8 characters are typed back and
        the second check passes. The old one opens only the network backups made before."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        secret = self.recovery_pending()
        if not secret:
            raise KiwiError("the new recovery key was shown more than %d minutes ago, or not at all: start again"
                            % self.MOVE_KEY_MINUTES)
        if "".join(str(typed).split()).upper() != secret[-8:].upper():
            raise KiwiError("those are not the last 8 characters of the new recovery key: nothing changed")
        public = storemod.public_of(secret)
        try:
            self.recovery_take(password, public, storemod.copy_key_from(secret), user, address, fresh=fresh)
        finally:
            if ("recovery", public) in self.store.ways():       # (in place, also when what comes after it failed)
                self._recovery_key = None
        return True

    def recovery_take(self, password, public, copy_key, user="admin", address="?", *, fresh=None):
        """Replace the recovery key after a second check. For keys made on another controller this node
        gets only the public half and copy key. A push alone can never replace the key."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        identity = self._password_look("recovery", password, user, address, fresh)
        with self.lock:
            key = self.recovery_pending() if fresh else None
            if key and storemod.public_of(key) != public:
                raise KiwiError("The recovery key changed. Start again.")
            self._second_look("recovery", password, user, fresh, key, identity)
            if self._pushed():
                raise KiwiError("the network data was just pushed: try again")
            self.store.fits_recovery(public, copy_key)
            accounts = self.network_mode() == "accounts"
            identity = self._key() if accounts else identity
            if not identity:                # (opened with the recovery key, and the store's new keys are not made yet)
                raise KiwiError(self.OPENING_DUE)
            # (the store, the network's settings and the line that fetches a network backup in one step: a power cut in between left a new
            # key that opened the store and not the settings, and an old one that opened neither: outside review, 29 Dec 2026)
            try:
                self._new_keys(dict(self.store.ways(), recovery=public), identity, None, {}, self._copy_access(password, copy_key), copy_key)
            except KiwiError as e:
                if util.error_name(e) == "swap-begun":
                    raise util.NamedError("recovery-not-sent", "keep both recovery keys: %s" % e)
                raise
            self._copy_tried = -1e12
            if accounts:                # whoever is logged in with the old one, or gives a name now: no longer
                self._end_logins("admin")
            try:
                self.audit(user, "a new recovery key", address=address)
                self.cred_reset().proved(user)
            except (KiwiError, OSError) as e:
                raise util.NamedError("recovery-not-sent", "keep both recovery keys until the next sync: the new one is in place, but not all of it was "
                                                           "noted here (%s)" % e)

    MOVES_KEPT = "moves.json"   # in control/: the ids given up for good (no secret), across restarts

    def _move_state(self, move_id, **state):
        if not move_id:
            return
        with self._moves_lock:
            moves = self.__dict__.setdefault("_moves", {})
            moves[move_id] = dict(moves.get(move_id) or {}, at=self.clock(), **state)
            ended = sorted((m for m in moves if moves[m].get("state") != "running"), key=lambda m: moves[m]["at"])
            for old in ended[:-50]:             # a move under way is never pushed out
                del moves[old]

    def _given_up(self):
        try:
            got = json.loads(util.read_text(os.path.join(self.dir, self.MOVES_KEPT)))
        except (OSError, ValueError):
            return []
        return [m for m in (got.get("cancelled") or []) if isinstance(m, str)] if isinstance(got, dict) else []

    def _give_up(self, move_id):
        ids = [m for m in self._given_up() if m != move_id][-499:] + [move_id]
        util.write_text(os.path.join(self.dir, self.MOVES_KEPT), json.dumps(
            {"what": "rekeys to hybrid keys that a controller gave up: a request with one of these ids changes nothing",
             "cancelled": ids}) + "\n", 0o600)

    def keys_move_begin(self, move_id, who=None):
        """A computer's request, noted at once by its id: asked about later, it says how it went. Under the
        same lock as giving an id up: a request and its cancel never both go through."""
        if not self.MOVE_ID.match(move_id or ""):
            raise KiwiError("a rekey is asked with an id of 32 hex digits")
        with self._moves_lock:
            if move_id in self.__dict__.setdefault("_moves", {}) or move_id in self._given_up():
                raise util.NamedError("move-asked", "this rekey was asked before (%s): nothing changed"
                                      % (self._moves.get(move_id) or {"state": "cancelled"})["state"])
            self._move_state(move_id, state="running", who=who)

    def keys_move_state(self, move_id, key=None, who=None):
        """How a computer's move went: {state: running, done, failed or cancelled, error?, dropped?}.
        An id this node does not know (it restarted, or the request never came) is answered from
        the store itself when `key` (the computer's new public key) is given: it is one of the
        store's keys after that move, and never otherwise; else the id is given up for good (kept on
        disk), so that a request that comes late does nothing. None: unknown, and nothing asked.
        `who`: the computer asking; another one's move is not told."""
        with self._moves_lock:
            return self._keys_move_state(move_id, key, who)

    def _keys_move_state(self, move_id, key, who):
        moves = self.__dict__.setdefault("_moves", {})
        if move_id in moves:
            if who and moves[move_id].get("who") not in (None, who):
                return None
            return {k: v for k, v in moves[move_id].items() if k not in ("at", "who")}
        if move_id in self._given_up():
            return {"state": "cancelled", "error": "the control node did not rekey the secret store: nothing changed"}
        if not key or not self.MOVE_ID.match(move_id or ""):
            return None
        self.store.recover_move()
        if self._moved_with({who or "?": key}):
            self._move_state(move_id, state="done", dropped=[], who=who)
        else:
            self._give_up(move_id)
            self._move_state(move_id, state="cancelled", error="the control node did not rekey the secret store: nothing changed",
                             who=who)
        return {k: v for k, v in moves[move_id].items() if k not in ("at", "who")}

    def _moved_with(self, stay):
        """Whether the store has combined keys and every key in `stay` among them: a move happened, and
        with those keys. Read under the store's own lock, which a move holds from its start to its end."""
        with util.dir_lock(os.path.join(self.store.dir, "control")), self.store.alone(read=True):
            self.store.recover_move()
            # No answer must never count as a cancellation. Read the list just once, including its kind.
            try:
                listed = {k for _n, k in self.store.ways_checked(util.read_text(self.store.recipients), one_name=False)}
            except (OSError, UnicodeError):
                raise KiwiError("Cannot read the list of controller keys. Try again")
            if not self.store.exists():
                raise KiwiError("The secret store is missing. Check the network data and try again")
            if not any(storemod.is_pq(k) for k in listed):
                return False
        return all(storemod.is_public(k) and k in listed for k in (stay or {}).values())

    def keys_move(self, password, user="admin", address="?", typed=None, recovery=None, copy_key=None, stay=None,
                  move_id=None, *, fresh=None):
        """The store and fleet files encrypted anew for combined keys: the control node's (generated for accounts,
        else the same password and a new salt), the new recovery key's, and `stay` ({controller: its new
        combined public key}: the computer that asked). Every other computer joins again.
        `typed`: the page's last 8 characters of the key keys_move_key showed. `move_id`: the
        computer's id for it (keys_move_begin), which then says how it ended. Whatever goes wrong,
        the store says how it ended: a move that happened is done, also when something after it
        failed (the audit's line on a full disk). {"dropped", "old"}."""
        was = self.store.exists() and self.store.pq()
        before = [n for n, _k in self.controllers()]
        try:                                # this move's recovery key, as the store lists it once moved
            mine = self.keys_pending_key() if typed is not None else recovery
            mine = mine if storemod.is_public(mine) else storemod.public_of(mine) if storemod.is_identity(mine) else None
        except KiwiError:
            mine = None
        try:
            got = self._keys_move(password, user, address, typed, recovery, copy_key, stay, fresh)
        except Exception as e:
            pub = {n: (storemod.public_of(k) if storemod.is_identity(k) else k) for n, k in (stay or {}).items()} if stay else {}
            # done when the store has this move's keys: its recovery key's too, so that another move made
            # meanwhile (a computer's, say) is never taken for this one
            try:
                moved = not was and mine and self._moved_with(dict(pub, recovery=mine))
            except (KiwiError, OSError):        # not known now: neither done nor cancelled. Its next question looks at the store again
                with self._moves_lock:
                    self.__dict__.setdefault("_moves", {}).pop(move_id, None)
                raise e
            if moved:
                now = {n for n, _k in self.store.ways()}
                got = {"dropped": [n for n in before if n not in now and n not in ("recovery", storemod.EMERGENCY)], "old": self.store.old_files()}
                self._move_state(move_id, state="done", dropped=got["dropped"])
                util.warn("the secret store was rekeyed to hybrid keys; after that: %s" % e)
                return got
            self._move_state(move_id, state="failed", error=str(e) if isinstance(e, KiwiError) else
                             "the control node failed on the way: nothing changed")
            raise
        except BaseException:
            self._move_state(move_id, state="failed", error="the control node failed on the way: nothing changed")
            raise
        self._move_state(move_id, state="done", dropped=got["dropped"])
        return got

    def _keys_move(self, password, user, address, typed, recovery, copy_key, stay, fresh=None):
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if typed is not None:
            recovery = self.keys_pending_key()
            if not recovery:
                raise KiwiError("the new recovery key was shown more than %d minutes ago, or not at all: start again"
                                % self.MOVE_KEY_MINUTES)
            if "".join(str(typed).split()).upper() != recovery[-8:].upper():
                raise KiwiError("those are not the last 8 characters of the new recovery key: nothing changed")
        elif not recovery:                  # one made here would be known to nobody
            raise KiwiError("the new recovery key is missing: nothing changed")
        stay = dict(stay or {})
        if set(stay) & set(storemod.OWN_WAYS):
            raise KiwiError("only a controller's own controller key moves with it")
        identity = self._password_look("move", password, user, address, fresh)
        # after the running task, but not for long: an answer that does not come leaves the computer
        # that asked not knowing which key it holds
        if not self.lock.acquire(timeout=self.MOVE_WAIT):
            raise util.NamedError("move-busy", "a job is running on the control node: try again when it has ended. Nothing changed")
        try:
            self._second_look("move", password, user, fresh, recovery if typed is not None and not stay else None, identity)
            if fresh:
                # The old devices have classic keys. They rejoin, just as on a password network.
                key = storemod.keygen(True)[0]
                writes = {self.open_file: storeopen.make(self.store.store_id(), key, {})}
            else:
                salt = pysecrets.token_hex(16)
                key = storemod.password_identity(password.strip(), salt, pq=True)
                writes = {self.salt_file: (salt + "\n").encode()}
            from . import controlsync
            with controlsync.one_sync(self.fleet_dir), self.store.alone():
                if self._pushed():
                    raise KiwiError("a controller sent its network data just now: try again in a moment")
                self.save_fleet()
                if stay:                            # whose they are goes with them to their new keys
                    new = {n: hashlib.sha256((storemod.public_of(k) if storemod.is_identity(k) else str(k).strip()).encode()).hexdigest()
                           for n, k in stay.items()}
                    self._whose_put(lambda got: [e.update(keys=sorted(set(e.get("keys") or []) | {new[n]}))
                                                 for n, e in got["controllers"].items() if n in new])
                listed = {n for n, _k in self.store.ways()}
                aside = [n for n, _k in self.controllers() if n not in listed and n not in stay]
                also = {self._fleet_file(n) + ".age": util.read_bytes(self._fleet_file(n))
                        for n in self._saved if os.path.isfile(self._fleet_file(n))}
                # (one file for one kind of key only: the pairs go into the store for the new ones, and back when it does not move)
                with self.answers.steady():
                    try:
                        self.answers.write_for(*[k if storemod.is_public(k) else storemod.public_of(k) for k in (key, recovery)], only=True)
                        got = self.store.move_pq(dict(stay, control=key), recovery=recovery, copy_key=copy_key, also=also, writes=writes)
                    finally:
                        self.answers.write_for()
                self._identity = key
                for n in self._saved:
                    if os.path.isfile(self._fleet_file(n) + ".age"):
                        self._age[n] = util.sha256_file(self._fleet_file(n) + ".age")
                if fresh:                   # (no password opens it after a restart: what does so by itself follows at once, and is tried again)
                    self._arm_due = True
                    with contextlib.suppress(OSError):
                        self._arm_disk(key)
                self._note_files()
                self._drop_move_key()
                self._note_copy_login(password)
                got = dict(got, dropped=list(got["dropped"]) + aside)       # (a key that only proves a controller is of the old kind too)
        finally:
            self.lock.release()
        if fresh:                       # (as recovery_take: the recovery key is another one)
            self._end_logins("admin")
        threading.Thread(target=self.arm_auto, daemon=True).start()     # the ring held the old password's key
        self.audit(user, "rekeyed the secret store to hybrid keys (classical and post-quantum combined)%s" % (
            "; to join as controller again: %s" % ", ".join(got["dropped"]) if got["dropped"] else ""), address=address)
        return {"dropped": got["dropped"], "old": got["old"]}

    def keys_delete_old(self, user="admin"):
        """The files as they were before the move to combined keys, deleted (the page's button, or a
        computer's through the API)."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        with self.lock:
            gone = self.store.delete_old()
        if gone:
            self.audit(user, "deleted the secret store as it was before the rekey to hybrid keys")
        return gone

    def rotation_state(self):
        """What the rotations keep (rotate.py, secrets/rotation.json): what is under way and since when, when each was
        last finished and when that one had begun. {} without one."""
        try:
            state = json.loads(util.read_text(os.path.join(self.fleet_dir, "secrets", "rotation.json")))
        except (OSError, ValueError):
            return {}
        return state if isinstance(state, dict) and (state.get("ca") is None or isinstance(state["ca"], dict)) else {}

    def rotation(self):
        """Machines still on the old SSH keys (pending) or the old seed (seed_pending), and when
        each was last replaced."""
        state = self.rotation_state()
        names = [h["name"] for h in (self.fleet_info() or {}).get("hosts") or []]

        def waits(what):
            done = (state.get(what) or {}).get("done")
            return [] if done is None else [n for n in names if n not in done]
        last = state.get("last") or {}
        # the unlock rings: those the machines name, with what waits and when they were last replaced
        data = {}
        try:
            import yaml
            data = yaml.safe_load(util.read_text(os.path.realpath(self.fleet_path))) or {}
            named = sorted({str(r) for h in (data.get("hosts") or {}).values() if isinstance(h, dict)
                            for r in ((h.get("unlock") or {}).get("rings") or [])} - {"operator"})
        except (OSError, ValueError):
            named = []
        rings = [{"name": r, "pending": list(((state.get("rings") or {}).get(r) or {}).get("pending") or []),
                  "under_way": bool((state.get("rings") or {}).get(r)), "last": last.get("ring:" + r)} for r in named]
        # the CA and the masters' WireGuard keys (docs/design/rotate-ca-vpn.md)
        ca_dir = os.path.join(self.fleet_dir, "secrets", "ca")
        ca = None                       # (a network without a CA yet: nothing to rotate)
        # (and who each step waits for, and when the control node takes it by itself: rotation_steps)
        steps = self.rotation_steps(state) if (state.get("ca") or os.path.isfile(os.path.join(ca_dir, "kiwiCA.cross.pem"))
                                               or any((state.get("wireguard") or {}).values())) else {}
        if os.path.isfile(os.path.join(ca_dir, "kiwiCA.pem")):
            ca = {"under_way": os.path.isfile(os.path.join(ca_dir, "kiwiCA.cross.pem")), "begun": (state.get("ca") or {}).get("begun"),
                  "kind": (state.get("ca") or {}).get("kind"), "last": last.get("ca")}
            ca.update(steps.get("ca") or {})
        # the masters whose VPN server the network data keeps (secrets/wg-easy/MASTER.json): the ones it can rotate
        wg_dir = os.path.join(self.fleet_dir, "secrets", "wg-easy")
        masters = []
        phones = self.kiwi_phones() if any((state.get("wireguard") or {}).values()) else {}
        for f in sorted(os.listdir(wg_dir)) if os.path.isdir(wg_dir) else []:
            if f.endswith(".json") and not f.startswith("."):
                m = f[:-len(".json")]
                e = (state.get("wireguard") or {}).get(m) or {}
                # (a Kiwi phone told the new key follows by itself: not a device to update)
                masters.append(dict({"name": m, "begun": e.get("begun"), "switched": e.get("switched"), "last": last.get("wireguard:" + m),
                                     "cut_off": bool(e.get("put")),
                                     "devices": [d for d in self._plain_devices(e.get("new") if e.get("switched") else e.get("old"), data)
                                                 if not e.get("new") or e["new"] not in phones.get(d, [])]},
                                    **((steps.get("wireguard") or {}).get(m) or {})))
        return {"pending": waits("ssh"), "last": last.get("ssh"), "seed_pending": waits("seed"), "seed_last": last.get("seed"),
                "machine_pending": [n for n in names if n in ((state.get("machine_key") or {}).get("pending") or {})],
                "machine_last": last.get("machine-key"),
                "seed_desktops": self._seed_desktops(), "seed_left": self._seed_left_or_none(), "seed_off": self._seed_off(),
                "rings": rings, "ca": ca, "wireguard": masters}

    def with_apps(self):
        """(the network's data with each machine's apps worked out, the modules, the machines whose settings do not resolve)."""
        from . import cli, config, roles as rolesmod, rotate as rotatemod
        fleet = config.Fleet.load(self.fleet_path)
        ms = cli.modset(fleet)
        return fleet, ms, rotatemod.resolve(fleet, rolesmod.discover(), ms)

    def seed_left(self):
        """What has not followed the last new seed, by name (rotate.lacking): "fig immich", "fig (not applied)"."""
        from . import rotate as rotatemod
        return rotatemod.lacking_words(rotatemod.lacking(*self.with_apps()))

    def _seed_left_or_none(self):
        """The same for a page's row, read once; [] while the network's data cannot be read."""
        if self.locked():
            return []
        try:
            return self._read_once("seed-left", self.seed_left)
        except (KiwiError, OSError, ValueError, KeyError):
            return []

    def _seed_off(self):
        """What no rotation reaches now (rotate.left_behind), for a page's row, read once; [] while the data cannot be read."""
        from . import rotate as rotatemod
        if self.locked():
            return []
        try:
            return self._read_once("seed-off", lambda: rotatemod.left_behind(*self.with_apps()))
        except (KiwiError, OSError, ValueError, KeyError):
            return []

    def seed_waits(self):
        """The machines that have not reported with the report key of the last new seed: the files of now are not there (one
        that was skipped), or its next report says that they are. Only the ones whose agent has to have them."""
        from . import config, rotate as rotatemod
        fleet = config.Fleet.load(self.fleet_path)
        old = {k.split("/")[2] for k in fleet.pins() if k.startswith(".old-key/machine/")}
        return [n for n in rotatemod.agent_reports(fleet, self.reports_dir, self.agents_seen())[0] if fleet.hosts[n].hostname in old]

    def _seed_desktops(self):
        """The desktops that still have a LUKS password or the key for their answers from before a new seed (rotate.seed_desktops); not one
        that reports no LUKS password of the network's: it has none to change."""
        from . import clientagent, config, rotate as rotatemod
        if self.locked():
            return []

        def read():
            fleet = config.Fleet.load(self.fleet_path)
            return rotatemod.seed_desktops(fleet.pins(), clientagent.names(fleet))

        def none(name):
            facts = self._desk_facts(name)
            return bool(facts) and not facts.get("disk") and ".old-key/desktop/" + name not in self._from_before()
        try:
            return [n for n in self._read_once("seed-desktops", read) if not none(n)]
        except (KiwiError, OSError, ValueError):
            return []

    # ---- who a rotation of the CA or a master's WireGuard key waits for, and its steps the control node takes by
    # itself (docs/design/rotate-ca-vpn.md): a master's new key switched in its maintenance window once every machine
    # and desktop with a tunnel to it has it; a rotation finished a day after nothing waits for it any more
    @property
    def finish_after(self):
        """Seconds after which a rotation that waits for nobody is finished: a day (KIWI_ROTATE_FINISH_AFTER: a test's)."""
        from . import rotate as rotatemod
        try:
            return max(0, int(os.environ.get("KIWI_ROTATE_FINISH_AFTER") or rotatemod.FINISH_AFTER))
        except ValueError:
            return rotatemod.FINISH_AFTER

    def _seen_path(self):
        return os.path.join(self.dir, "agents-seen.json")

    def agents_seen(self):
        """The machines and desktops whose agents have reported here once (names only, on the disk: the reports
        themselves are in memory, and one that is off when this node starts again is still waited for)."""
        from . import rotate as rotatemod
        return rotatemod.reported(self._seen_path())

    def _note_seen(self, names, now=None):
        from . import config, rotate as rotatemod
        had = rotatemod._said(self._seen_path())
        if had is None or any(had.get(n, 0) is not None for n in names) or not all(t is None or rotatemod._time(t) for t in had.values()):
            kept = rotatemod.seen_agents(self._seen_path(), config.Fleet.load(self.fleet_path), self.clock() if now is None else now)
            util.write_text(self._seen_path(), json.dumps(dict(kept, **dict.fromkeys(names))) + "\n", 0o600)

    def _keep_lists(self, now):
        """The two lists of who has to hear of a master's new key (rotate.seen_agents, phones_kept), at every round and not only while
        one is announced: who reports now, and a list that was lost written anew, so that its guesses end."""
        from . import clientagent
        names = set()
        for d in (self.reports_dir, os.path.dirname(clientagent.report_path(self.reports_dir, "x"))):
            with contextlib.suppress(OSError):
                names |= {f[:-len(".txt")] for f in os.listdir(d) if f.endswith(".txt") and HOST.match(f[:-len(".txt")])}
        try:
            self._note_seen(names, now)
            self._phone_put(None, now=now)
        except (KiwiError, OSError, ValueError) as e:
            util.warn("control: who has to hear of a new WireGuard key was not noted: %s" % e)

    def _rotation_memory(self):
        """{"ca": {begun, ready, tried}, "wireguard:M": {switched, ready, tried}}: since when a rotation waits for
        nobody, and when the control node last started a step of it (on the disk, no secret)."""
        try:
            got = json.loads(util.read_text(os.path.join(self.dir, "rotation-steps.json")))
        except (OSError, ValueError):
            return {}
        return got if isinstance(got, dict) else {}

    def rotation_steps(self, state=None, now=None, note=False):
        """{"ca": {waits, finishes}, "wireguard": {master: {switch_waits, waits, window, switches, finishes}}}:
        who a step waits for ([{name, why}]) and when the control node takes it by itself (finishes, switches: a
        time; window: the master's maintenance window as a person reads it). `note`: the times are kept (the loop)."""
        from . import config, linkinfo, pieces, rotate as rotatemod
        if self.locked():
            return {}
        now = self.clock() if now is None else now
        if state is None:
            state = self.rotation_state()
        if not state:
            return {}
        out = {}
        try:
            fleet = config.Fleet.load(self.fleet_path)
            if rotatemod.ca_finishing(fleet, state):
                out["ca"] = {"waits": [], "finishing": True}
                if not any((state.get("wireguard") or {}).values()):
                    return out
            machines, desktops = rotatemod.agent_reports(fleet, self.reports_dir, rotatemod.agents_seen(self._seen_path(), fleet, now), sure=True)
        except (KiwiError, OSError, ValueError):
            return out
        mem = self._rotation_memory()

        def when(t):
            return "" if t is None else util.at(t, "%Y-%m-%d %H:%M")

        def ready(key, mark, waits):
            m = mem.get(key) if isinstance(mem.get(key), dict) and mem[key].get("mark") == mark else {"mark": mark}
            m["ready"] = None if waits else (m.get("ready") or now)
            mem[key] = m
            return m["ready"] + self.finish_after if m["ready"] else None
        if "ca" not in out and rotatemod.certs.under_way(rotatemod.ca_dir(fleet)):       # (one whose Finish was cut off waits for nobody)
            parts = {n: (pieces.read_sums(self.pieces_dir, n) or {}).get("parts") or {} for n in machines}
            linked = linkinfo.waits(fleet, self.links_dir)
            waits = rotatemod.ca_waits(fleet, machines, desktops, parts=parts) + linked
            out["ca"] = {"waits": [{"name": n, "why": w} for n, w in waits], "linked": [n for n, _w in linked],
                         "finishes": None if rotatemod.ca_undoes(fleet, state) is not None else
                         ready("ca", (state.get("ca") or {}).get("begun") or "?", waits)}
            out["ca"]["finishes_words"] = when(out["ca"]["finishes"])
        out["wireguard"] = {}
        for master, e in sorted((state.get("wireguard") or {}).items()):
            if not e or master not in fleet.hosts:
                continue
            h = fleet.hosts[master]
            window = pieces.window_of(h.updates())
            row = {"window": pieces.window_words(window), "switches": None, "finishes": None, "switch_waits": [], "waits": []}
            if not e.get("switched") or e.get("put"):      # (a way back that did not end has both)
                row["runs_new"] = rotatemod.says_new(e, machines.get(master))       # (nobody more is cut off by ending the switch)
                sw = [] if row["runs_new"] else rotatemod.switch_waits(
                    fleet, master, self.reports_dir, self._seen_path(), self._phones_path(), now)
                row["switch_waits"] = [{"name": n, "why": w} for n, w in sw]
                # (one by hand that was cut off ends by itself too, once its own job is over and a person had the time to choose Use old key;
                # not what Cancel found on the master)
                ends = row["runs_new"] and not e["put"].get("found")
                if (e.get("switch") == "window" or ends) and not sw:
                    # (one that did not end goes on at once: the master may have the new key already)
                    earliest = now if e.get("put") else self.skips.current(now).get(master, {}).get("until", now)
                    if e.get("switch") != "window":
                        earliest = rotatemod.put_at(e) + rotatemod.HAND_WAITS
                    row["switches"] = earliest if window == "-" or e.get("put") else pieces.window_next(
                        window, earliest, h.cfg.get("timezone") or "UTC")
            else:
                fw = rotatemod.wireguard_waits(fleet, master, machines, desktops, step="finish")
                row["waits"] = [{"name": n, "why": w} for n, w in fw]
                row["finishes"] = ready("wireguard:" + master, e["switched"], fw)
            row["switches_words"], row["finishes_words"] = when(row["switches"]), when(row["finishes"])
            out["wireguard"][master] = row
        for key in [k for k in mem if k != "ca" and k[len("wireguard:"):] not in out["wireguard"]] + (
                ["ca"] if "ca" not in out and "ca" in mem else []):
            del mem[key]                # a rotation that ended: its times go
        if note:
            util.write_text(os.path.join(self.dir, "rotation-steps.json"), json.dumps(mem) + "\n", 0o600)
        return out

    COPY_EVERY = 86400              # a network backup at least this often, made by the control node itself
    COPY_RETRY = 6 * 3600           # one that could not be made is tried again after this long

    def copy_tick(self, now=None):
        """A network backup once a day, to where the network keeps them (the "backup" job, as the page's button): a
        Save that reaches the machines through their pieces makes none, and the newest copy is what a lost control
        node comes back from (recovery audit, 9 Dec 2026). None when one is not due; else the job."""
        from . import copylogin, fleetstate
        if self.locked() or os.environ.get("KIWI_NO_DAILY_COPY"):
            return None
        if self.restored() is not None:     # a restored network nobody has looked at yet: an old one would become the newest
            return None
        now = self.clock() if now is None else now
        state = fleetstate.read(self.fleet_dir) or {}
        made = (state.get("copy") or {}).get("hosts") or {}
        newest = max([int(t) for t in made.values() if isinstance(t, (int, float))] or [0])
        mine = copylogin.read(self.store.link)
        if bool(mine.get("recovery")) != (self.network_mode() == "accounts"):
            self._note_copy_login()
            mine = copylogin.read(self.store.link)
        if (now - newest < self.COPY_EVERY and not copylogin.waits(mine, state)) or now - getattr(self, "_copy_tried", -1e12) < self.COPY_RETRY:
            return None
        self._copy_tried = now
        try:
            jid = self.start("backup", [], user="control")
        except KiwiError as e:          # nowhere to keep it yet, or a job runs: said, tried again later
            util.warn("control: the daily network backup: %s" % e)
            return None
        self.audit("control", "the daily network backup")
        return jid

    PRUNE_EVERY = {"week": 7 * 86400, "day": 86400}     # backup-server.prune_every
    PRUNE_RETRY = 6 * 3600          # a prune that could not start is tried again after this long

    def prune_tick(self, now=None):
        """Old snapshots off the backup servers, by their keep_* rules, as often as each one's prune_every says (a week
        unless said): the research of 13 Dec 2026 found only a timer on a PC (`prune --every`), so the control node
        never pruned and its own note told people to type a command. One job for the servers that are due, or None."""
        from . import backup as backupmod, config
        if self.locked() or self.restored() is not None:
            return None
        now = self.clock() if now is None else now
        if now - getattr(self, "_prune_tried", -1e12) < self.PRUNE_RETRY:
            return None
        info = self.fleet_info() or {}
        servers = [h["name"] for h in info.get("hosts") or [] if "backup-server" in (h.get("modules") or [])
                   and h.get("phase") not in ("enroll", "build", "install")]       # (one not set up yet has no backups: a
        if not servers:                                                            # new network's first job had failed)
            return None
        fleet = config.Fleet.load(self.fleet_path)
        rec = backupmod.read_prune(fleet)
        due = []
        for name in servers:
            h = fleet.hosts.get(name)
            every = backupmod.prune_every(h) if h else "week"
            if every not in self.PRUNE_EVERY:
                continue
            when, failed = backupmod.last_prune(rec, name)
            if failed or now - (when or 0) >= self.PRUNE_EVERY[every]:
                due.append(name)
        if not due:
            return None
        self._prune_tried = now
        try:
            jid = self.start("prune", due, user="control")
        except KiwiError as e:          # a job holds the node: tried again later
            util.warn("control: the prune of %s: %s" % (", ".join(due), e))
            return None
        self.audit("control", "the backup servers' prune", hosts=due)
        return jid

    # ---- what a move left behind (partmove.py): kept recovery.old_data_days, said, then removed ------------------
    OLD_DATA_LOOK = 600         # seconds between two looks at the records
    OLD_DATA_RETRY = 3600       # a removal that could not be done: tried again an hour later, doubled, a day at most

    def _moved_path(self):
        return os.path.join(self.dir, "moved.json")

    def moved(self):
        """What moves left on the machines they left, by PART@MACHINE: {part, from, to, at, paths, volumes,
        containers, outside, told, job, tries, next, said}. Names and paths only, no secret."""
        try:
            got = json.loads(util.read_text(self._moved_path()))
        except (OSError, ValueError):
            return {}
        return got if isinstance(got, dict) else {}

    def _moved_change(self, key, rec=None, **changes):
        """A record put (`rec`), changed (`changes`; one that is gone stays gone) or dropped (neither)."""
        with self._moved_lock:
            held = self.moved()
            if rec is not None:
                held[key] = rec
            elif changes:
                if key not in held:
                    return None
                held[key] = dict(held[key], **changes)
            elif held.pop(key, None) is None:
                return None
            os.makedirs(self.dir, mode=0o700, exist_ok=True)
            util.write_text(self._moved_path(), json.dumps(held, sort_keys=True, indent=1) + "\n", 0o600)
            return held.get(key)

    def _job_line(self, meta, start):
        """The last line of a job's log that begins with `start`, as its JSON; None. (A move's log holds its applies
        after the line: read whole, a line at a time.)"""
        found = ""
        try:
            with open(self._log_path(meta["id"]), errors="replace") as fh:
                for line in fh:
                    if line.startswith(start):
                        found = line
        except OSError:
            return None
        return partmove.last_line(found, start)

    @staticmethod
    def _old_what(part):
        return "%s's old %s" % (part, "store" if part == partmove.STORE else "data")

    def _note_moved(self, meta):
        """A move ended (also one whose applies after it failed: the part runs on its new machine): what it left on
        the machine it left, as its line says (partmove.MOVED), kept with the time. A record of the part on the
        machine it went to ends: the part is there again, and the data there is its own. The record, or None."""
        got = self._job_line(meta, partmove.MOVED)
        if not got:
            return None
        part, src, dst = (str(got.get(k) or "") for k in ("moved", "from", "to"))
        if not (MODULE.match(part) and HOST.match(src) and HOST.match(dst)) or [src, dst] != list(meta.get("hosts") or []):
            return None
        back = self.moved().get("%s@%s" % (part, dst))
        if back is not None:
            self._moved_change("%s@%s" % (part, dst))
            if back.get("told"):
                self.audit("control", "%s is on %s again: its data there stays" % (part, dst), hosts=[dst])
        rec = {"part": part, "from": src, "to": dst, "at": self.clock(), "job": "",
               "paths": [str(x) for x in got.get("paths") or []], "volumes": [str(x) for x in got.get("volumes") or []],
               "containers": [str(x) for x in got.get("containers") or []],
               "outside": [[str(x[0]), str(x[1])] for x in got.get("outside") or [] if isinstance(x, list) and len(x) == 2]}
        return self._moved_change("%s@%s" % (part, src), rec)

    # ---- an app that changed to its warm standby (partstandby.py, "Never twice") ---------------------------------
    STANDBY_AGAIN = 300     # seconds before a start on the standby that was cut off goes on by itself

    def _standby_ended(self, meta, ok):
        """A switchover's job ended, and the fleet file it changed is on the disk (save_fleet, before this): what was
        remembered against a restart in its middle has done its work. The machine the app left has its apply waiting: it
        becomes the standby when it answers."""
        from . import fleetstate, partstandby
        machine, part = (meta.get("hosts") or [""])[0], meta.get("module") or (meta.get("ask") or {}).get("module") or ""
        left = fleetstate.read(self.fleet_dir).get(partstandby.LEFT) or {}
        if left:        # (a start that was undone, and its standby went away in the middle of it: its apply lets go of the app)
            fleetstate.change(self.fleet_dir, lambda state: state.pop(partstandby.LEFT, None))
            data = self.waiting()
            for name in left:
                data.setdefault(name, {"since": int(self.clock()), "tries": 0, "user": "control"})
            self._write_waiting(data)
        # (an app that went elsewhere while its standby was away: that one still says that it may run where it was)
        stale = [n for n in fleetstate.read(self.fleet_dir).get(partstandby.STALE) or {} if n not in self.waiting()]
        if stale:
            self._write_waiting(dict(self.waiting(), **{n: {"since": int(self.clock()), "tries": 0, "user": "control"} for n in stale}))
        rec = partstandby.taken(fleetstate.read(self.fleet_dir), machine, part)
        if rec is None:
            return
        raw = yaml.safe_load(util.read_text(self.fleet_path)) or {}
        there = partstandby.may_run(raw, {}, str(rec.get("to")), part)
        if ok and there:
            fleetstate.change(self.fleet_dir, lambda state: partstandby.mark(state, machine, part, "done"))
        if there and not rec.get("settled"):
            data = self.waiting()
            data.setdefault(machine, {"since": int(self.clock()), "tries": 0, "user": "control"})
            self._write_waiting(data)

    def standby_start_tick(self):
        """A start on the standby that a restart of this node or a failure cut off goes on: the person's yes stands, and
        nothing else may run the app meanwhile. partstandby.TRIES times, then it is a person's again (its page offers it).
        An ordinary switchover goes on only while the machine it leaves reports: it has to stop the app there first.
        The job, or None."""
        from . import fleetstate, machineagent as agent, partstandby
        if self.locked() or self.restored() is not None:
            return None
        for machine, part, rec in partstandby.takes(fleetstate.read(self.fleet_dir)):
            if rec.get("done") or int(rec.get("tries") or 0) >= partstandby.TRIES \
                    or self.clock() - float(rec.get("tried") or 0) < self.STANDBY_AGAIN:
                continue
            if any(j.get("action") in ("switch", "switch-gone") and j.get("hosts") == [machine] and j.get("state") in ("waiting", "running")
                   for j in self.jobs(20)):
                continue
            if not rec.get("gone") and agent.fresh_report_at(self.reports_dir, machine) is None:
                continue
            return self.start("switch-gone" if rec.get("gone") else "switch", [machine], user="control", module=part)
        return None

    def standby_answer(self, name, body):
        """For a machine whose report says that an app of its own waits after a boot, or runs here (gate=APP closed, open):
        whether the app is still this machine's: may, or no. Nothing where this node cannot know. Its own machine: the app
        may have been started on its standby from elsewhere while this node was away with it, so only a node whose spare or
        masters confirmed it (charge) says so; else its standby does."""
        from . import fleetstate, machineagent as agent, partstandby
        got, state = partstandby.gates(body.decode(errors="replace")), fleetstate.read(self.fleet_dir)
        stale = (state.get(partstandby.STALE) or {}).get(name) or {}
        if not (got or stale) or self.locked() or self.restored() is not None or self.charge.holds():
            return []
        raw = yaml.safe_load(util.read_text(self.fleet_path)) or {}
        own = name == os.environ.get("KIWI_CONTROL_HOST") and not self.charge.asks()
        key, now, out = self._agent_keys().get(name), int(self.clock()), []
        # the warm standby of an app that went to another machine while this one was away: before it says once more that it may run where it
        # was. (Not when it is that machine's warm standby again: its apply is under way)
        rows = [h for h in (self.fleet_info() or {}).get("hosts") or [] if (h.get("keep_ready") or {}) and name in h["keep_ready"].values()]
        for part, was in sorted(stale.items()):
            if not any(h.get("hostname") == was and h["keep_ready"].get(part) == name for h in rows):
                out.append("standby %s leave:%s %d %s" % (part, was, now, agent.standby_signature(key, name, part, "leave:" + was, now)))
        for part, (how, standby) in sorted(got.items()):
            rec = partstandby.taken(state, name, part) or {}
            if rec and not partstandby.there(rec):
                continue                    # (a start that was cut off before its standby said that it took the app: that one knows,
                #                              and says it. With both saying it, one yes and one no, the app started and stopped in turn)
            if how == "closed" and rec.get("ran_on") and not rec.get("stopped"):
                # (closed: nothing of it runs there any more, as that machine says itself: kiwi-standby lines)
                fleetstate.change(self.fleet_dir, lambda s, part=part: partstandby.mark(s, name, part, "stopped"))
                self.audit("control", "%s stopped %s: it had run there and on %s" % (name, part, rec.get("to")), host=name)
            may = partstandby.may_run(raw, state, name, part) and not self._standby_has(name, part)
            if may and (how == "open" or own):
                continue
            # (since when, and where it runs now: its standby's word ends that only when it went to the standby)
            where = partstandby.runs_on(raw, state, name, part, standby)
            if not may and how == "closed" and where in ("", standby):
                continue                    # (it waits, and goes on waiting: its apply comes. One that went elsewhere hears it all the same:
                #                              its standby was away then, perhaps, and says that it may run)
            what = "may" if may else "no:%s:%s" % (rec.get("when") or (state.get(partstandby.KNOWN) or {}).get(part) or "", where)
            if not may and rec.get("gone") and not rec.get("ran_on"):
                # (a machine that only lost its connection: nothing could tell it. Said, since both sides wrote)
                fleetstate.change(self.fleet_dir, lambda s, part=part: partstandby.mark(s, name, part, "ran_on"))
                self.audit("control", "%s still runs %s, which runs on %s now: told to stop it" % (name, part, rec.get("to")), host=name)
            out.append("standby %s %s %d %s" % (part, what, now, agent.standby_signature(key, name, part, what, now)))
        return out

    def _standby_has(self, machine, part):
        """Does the standby say in its last report that it took the app over from this machine? More recent than any network
        backup this node may have been restored from."""
        row = next((h for h in (self.fleet_info() or {}).get("hosts") or [] if h.get("name") == machine), {})
        standby = (row.get("keep_ready") or {}).get(part)
        said = next((h for h in (self.status() or {}).get("hosts") or [] if h.get("host") == standby), {}) if standby else {}
        return any(x.get("part") == part and x.get("from") == row.get("hostname") for x in (said.get("facts") or {}).get("standby_has") or [])

    KEPT_LINE = re.compile(rb"^standby_kept=([a-z0-9-]+) (\d+) (/[^\r\n]{1,300})$", re.M)

    def _note_kept(self, name, body):
        """A machine that became the standby kept what it held of the app beside the copy (partstandby.PULL): where, once, in
        the audit log. It is there for 14 days, and nowhere else."""
        from . import facts, fleetstate
        found = sorted({(p.decode(), path.decode(errors="replace").strip()) for p, _at, path in self.KEPT_LINE.findall(facts.directives(body))})
        if self._kept_seen.get(name) == found or (not found and name not in self._kept_seen):
            return
        had = (fleetstate.read(self.fleet_dir).get("standby_kept") or {}).get(name) or []
        paths = [path for _p, path in found]
        if sorted(had) != sorted(paths):
            def note(state):
                book = state.setdefault("standby_kept", {})
                if paths:
                    book[name] = sorted(paths)
                else:
                    book.pop(name, None)
                if not book:
                    state.pop("standby_kept")
            fleetstate.change(self.fleet_dir, note)
        for part, path in found:
            if path not in had:
                self.audit("control", "%s keeps its own data of %s from before in %s" % (name, part, path), host=name)
        self._kept_seen[name] = found

    def old_data_tick(self, now=None):
        """What moves left behind, when its days are up (recovery.old_data_days; 0 keeps it): said on the timeline
        partmove.LEAD before (partmove.old_data_step), then removed by an old-data job on that machine, which checks
        again there. A record whose machine left the network, or that runs the part again, ends, said. A removal that
        could not be done is tried again later (_old_data_ended). The jobs started."""
        from . import config
        if self.locked() or self.restored() is not None:
            return []
        now = self.clock() if now is None else now
        if now - getattr(self, "_old_data_looked", -1e12) < self.OLD_DATA_LOOK:
            return []
        self._old_data_looked = now
        held = self.moved()
        if not held:
            return []
        fleet = config.Fleet.load(self.fleet_path)
        days = partmove.old_data_days(fleet)
        started = []
        for key, rec in sorted(held.items()):
            part, machine = str(rec.get("part") or ""), str(rec.get("from") or "")
            what = self._old_what(part)
            host = fleet.hosts.get(machine)
            if host is None:
                self._moved_change(key)
                self.audit("control", "%s on %s is not removed: %s is no longer in the network" % (what, machine, machine))
                continue
            if part in partmove._listed(host):
                self._moved_change(key)
                if rec.get("told"):
                    self.audit("control", "%s is on %s again: its data there stays" % (part, machine), hosts=[machine])
                continue
            step, goes = partmove.old_data_step(rec, days, now)
            if step == "tell":
                self._moved_change(key, told=now)
                self.audit("control", "%s on %s goes in %s" % (what, machine, util.count(max(1, round((goes - now) / 86400.0)), "day")),
                           hosts=[machine])
                continue
            if step != "remove" or now < float(rec.get("next") or 0):
                continue
            if rec.get("job") and (self.job(rec["job"]) or {}).get("state") in ("waiting", "running"):
                continue
            jid = self.job_id()
            self._moved_change(key, job=jid, next=now + self.OLD_DATA_RETRY)      # (before it can end)
            try:
                self.start("old-data", [machine], user="control", module=part, job=jid,
                           secret=json.dumps({k: rec.get(k) or [] for k in ("paths", "volumes", "containers")}))
            except KiwiError as e:
                util.warn("control: %s on %s: %s" % (what, machine, e))
                continue
            started.append(jid)
        return started

    def _old_data_ended(self, meta):
        """An old-data job ended, as its last line says (partmove.SAID). Done: the record ends (the job's line on the
        timeline says it), what stayed is said. The part there again: the record ends. The machine did not answer, or
        the part's containers are still there: tried again later, an hour, doubled, a day at most; said once a reason,
        never dropped by itself."""
        machine, part = (meta.get("hosts") or [""])[0], meta.get("module") or ""
        key = "%s@%s" % (part, machine)
        rec = self.moved().get(key)
        if rec is None or rec.get("job") not in ("", None, meta["id"]):
            return None
        got = self._job_line(meta, partmove.SAID) or {}
        if got.get("old-data") != part or got.get("machine") != machine:
            got = {}
        what = self._old_what(part)
        if got.get("back"):
            self._moved_change(key)
            return "back"
        if got and not (got.get("down") or got.get("stop") or got.get("runs")):
            self._moved_change(key)
            stays = [x for x in (got.get("kept") or []) + (rec.get("outside") or []) if isinstance(x, list) and len(x) == 2]
            if stays:
                self.audit("control", "%s on %s: %s stay%s (%s): delete by hand" % (
                    what, machine, ", ".join(str(x[0]) for x in stays), "s" if len(stays) == 1 else "",
                    "; ".join(dict.fromkeys(str(x[1]) for x in stays))), hosts=[machine])
            return "gone"
        why = ("%s does not answer" % machine if got.get("down") else
               "%s still has its containers there" % part if got.get("runs") else
               str(got.get("stop") or "") or "its job ended without saying why")
        tries = int(rec.get("tries") or 0) + 1
        self._moved_change(key, tries=tries, said=why, job="",
                           next=self.clock() + min(86400, self.OLD_DATA_RETRY * 2 ** min(tries - 1, 5)))
        if rec.get("said") != why:
            self.audit("control", "%s on %s is not removed yet: %s; tried again later" % (what, machine, why), hosts=[machine])
        return "later"

    RELEASE_EVERY = 6 * 3600        # how often the control node asks for the newest kiwi-server release

    def release_state(self):
        """{running, newest, newer, major, asked, answered, silent}: the release this node runs and the newest one of
        its major (asked by release_tick); `major`: a release of a later major that is out, else ""; `silent`: nobody
        answered for two questions in a row, `answered` says since when (0: never since this page started)."""
        got = getattr(self, "_release", None) or {}
        newest, major = got.get("newest") or "", got.get("major") or ""
        asked, answered = got.get("asked", 0), got.get("answered", 0)
        return {"running": VERSION, "newest": newest, "asked": asked, "answered": answered,
                "newer": selfupdate.takes(VERSION, newest),
                "major": major if selfupdate.newer(VERSION, major) and not selfupdate.takes(VERSION, major) else "",
                "silent": got.get("misses", 0) >= 2}

    def release_tick(self, now=None):
        """Is a newer kiwi-server release out (asked every RELEASE_EVERY)? Overview says so with Update network. With
        updates.release on, the control node starts the network's update itself in its own maintenance window, once
        per release (the owner, 13 Dec 2026: "a system that checks for updates", "more automated"). The job, or None."""
        from . import config, pieces
        now = self.clock() if now is None else now
        got = getattr(self, "_release", None) or {}
        if now - got.get("asked", -1e12) >= self.RELEASE_EVERY:
            newest = self.newest_release()
            major = self.newest_major() if newest else ""
            # (no answer: what it knew stays, and the questions in a row nobody answered are counted: Home says so after the second)
            self._release = got = {"newest": newest or got.get("newest") or "", "major": major or got.get("major") or "",
                                   "asked": now, "answered": now if newest else got.get("answered", 0),
                                   "misses": 0 if newest else got.get("misses", 0) + 1}
        state = self.release_state()
        if not state["newer"] or self.locked() or getattr(self, "_release_started", "") == state["newest"]:
            return None
        fleet = config.Fleet.load(self.fleet_path)
        me = fleet.hosts.get(os.environ.get("KIWI_CONTROL_HOST") or "")
        updates = me.updates() if me is not None else dict(fleet.defaults.get("updates") or {})
        if not (updates or {}).get("release"):
            return None
        tz = (me.cfg.get("timezone") if me is not None else None) or fleet.defaults.get("timezone") or "UTC"
        if me is not None and me.name in self.skips.current(now):
            return None
        if not pieces.window_open(pieces.window_of(updates), now, tz):
            return None
        self._release_started = state["newest"]
        try:
            jid = self.start("update", [], user="control", why="kiwi-server %s is out" % state["newest"])
        except KiwiError as e:          # a job holds the node: the next window
            self._release_started = ""
            util.warn("control: kiwi-server %s: %s" % (state["newest"], e))
            return None
        self.audit("control", "kiwi-server %s is out: the network's update, by itself" % state["newest"])
        return jid

    IMAGE_AGAIN = 1800      # an update of a master in RAM that did not work is tried again after this, then after twice as long

    def image_tick(self, now=None):
        """A newer OS image for a master in RAM, in its maintenance window: nothing on such a machine installs one (osimage.py),
        so the control node starts what Update on its page does (renew.py). One master at a time, only while the other one is
        well; a release that did not work there is left alone for eight days (renew.held). Not while the secret store would
        stay closed after a restart of this node, in the same window maybe: nobody would go on with a master that is off
        then, and the login is behind its VPN. The job, or None."""
        from . import cli, config, pieces, renew
        if self.locked() or self.restored() is not None or self._busy or self._queue:       # (it can wait for a job)
            return None
        now = self.clock() if now is None else now
        if not self.auto_state() and storemod.Store.for_fleet(self.fleet_path).exists():
            return None
        rows = {h.get("host"): h for h in (self.status() or {}).get("hosts") or []}
        waits = {n: ((r.get("facts") or {}).get("image") or {}).get("newer") for n, r in rows.items()}
        waits = {n: v for n, v in waits.items() if v and rows[n].get("state") in ("ok", "warn", "bad")}
        if not waits:
            return None
        fleet = config.Fleet.load(self.fleet_path)
        state, masters, tried = cli.fleet_state(fleet), self._masters(), self.__dict__.setdefault("_image_tried", {})
        skipped = self.skips.current(now)
        for name, version in sorted(waits.items()):
            if name in skipped:
                continue
            h = fleet.hosts.get(name)
            if h is None or not renew.can(fleet, h) or not h.provider() or renew.record(state, name) or renew.held(state, name, version, now):
                continue
            if name in masters and any((rows.get(m) or {}).get("state") not in ("ok", "warn") for m in masters if m != name):
                continue                    # it carries everyone now
            ends = pieces.window_ends(pieces.window_of(h.updates()), now, h.cfg.get("timezone") or "UTC")
            of, at, times = tried.get(name) or ("", 0, 0)
            times = times if of == version else 0
            if ends is None or times and now - at < min(86400, self.IMAGE_AGAIN * 2 ** (times - 1)):
                continue
            tried[name] = (version, now, times + 1)
            try:
                return self.start("update", [name], user="control", self_first=False, until=ends)
            except KiwiError as e:          # (a later look tries it again)
                util.warn("control: the OS image of %s: %s" % (name, e))
                return None
        return None

    def handed_tick(self, now=None):
        """The network's update its self-update handed over (selfupdate.py): started once this node runs the newer
        release, or FALLBACK seconds after a self-update that brought no restart. The job's id, or None."""
        # A second tick must not take the same request, or put this job's name on a later one.
        with self._ending:
            got = selfupdate.due(self.dir, VERSION, now if now is not None else time.time())
            if not got:
                return None
            if got.get("expired"):
                selfupdate.done(self.dir)
            else:
                jid = self.job_id()
                if (selfupdate.read(self.dir) or {}).get("self_job") != got.get("self_job"):
                    return None
                selfupdate.started(self.dir, jid, VERSION)
        who = got.get("user") or "admin"
        if got.get("expired"):          # said, never dropped silently (a store that stayed closed after the restart)
            self.audit(who, "update", hosts=[], result="failed",
                       error="not started: the control node was not ready within %d minutes of its own update. "
                             "Update network starts it again" % (selfupdate.VALID // 60))
            return None
        if not got["moved"]:
            util.warn("control: the update to %s brought this node no restart: the network's update runs on %s"
                      % (got.get("to") or "?", VERSION))
        try:
            with self.done_for(who, got.get("person") or ""):       # (a shared controller: the person it named then)
                self.start("update", user=who, self_first=False, job=jid, self_job=got.get("self_job"))
        except Exception as e:
            if util.named(e, "every-machine-skips", "Every machine skips this window."):
                selfupdate.done(self.dir)           # (nothing to try again: each takes its next window)
                return None
            with self._ending:
                if (selfupdate.read(self.dir) or {}).get("job") == jid:
                    selfupdate.started(self.dir, None, VERSION)     # not started: the next tick tries again
            raise
        return jid

    def _master_key(self, master, asks):
        """rotate.switch_unsure or rotate.keeps_its_key (`asks`) of this master's key, by its last report."""
        from . import clientagent, rotate as rotatemod
        entry = (self.rotation_state().get("wireguard") or {}).get(master) or {}
        if not entry.get("put"):
            return False
        if asks == "keeps_its_key" and self._key_change_runs():     # (the key is being sent now: no report knows of it yet)
            return True
        path, text, came = os.path.join(self.reports_dir, master + ".txt"), "", 0
        with contextlib.suppress(OSError):
            text, came = clientagent.read_report(path), os.path.getmtime(path)
        return getattr(rotatemod, asks)(entry, text, came)

    def _key_change_runs(self):
        """Does a job that changes a master's WireGuard key run or wait?"""
        return any(j.get("action") == "rotate-wireguard" and j.get("state") in ("waiting", "running") for j in self.jobs(200))

    def rotation_tick(self, now=None):
        """The steps of a rotation the control node takes by itself (rotation_steps), as jobs of the user "control": a
        master's new WireGuard key switched in its maintenance window, a rotation finished when its time came. Each at
        most every half hour (a step that failed is tried again). Returns the jobs started."""
        if self.locked() or self.restored() is not None:       # (a restored network: not before it is published)
            return []
        state = self.rotation_state()
        self._keep_lists(self.clock() if now is None else now)
        started = self._machine_keys_tick(state, self.clock() if now is None else now)
        ca_on = os.path.isfile(os.path.join(self.fleet_dir, "secrets", "ca", "kiwiCA.cross.pem")) or state.get("ca")
        if not ca_on and not any((state.get("wireguard") or {}).values()):
            if os.path.isfile(os.path.join(self.dir, "rotation-steps.json")):
                os.remove(os.path.join(self.dir, "rotation-steps.json"))
            return started
        now = self.clock() if now is None else now
        steps = self.rotation_steps(state, now, note=True)
        mem, first = self._rotation_memory(), list(started)

        def due(key):
            m = mem.setdefault(key, {})
            if now - (m.get("tried") or 0) < 1800:
                return False
            m["tried"] = now
            return True
        ca, undoes = steps.get("ca") or {}, None
        if ca_on:
            from . import config, rotate as rotatemod
            with contextlib.suppress(KiwiError, OSError, ValueError):
                undoes = rotatemod.ca_undoes(config.Fleet.load(self.fleet_path), state)
        if undoes is not None and now >= undoes + 900 and due("ca"):        # (a person's own may still run)
            self.audit("control", "undoing the CA rotation was cut off: it goes on")
            started.append(self.start("rotate-ca", [], user="control", at="undo", why="undoing it was cut off: the control node goes on"))
        elif ca.get("finishing") and due("ca"):
            started.append(self.start("rotate-ca", [], user="control", at="finish"))
        elif ca.get("finishes") and now >= ca["finishes"] and due("ca"):
            self.audit("control", "the rotation of the CA finishes by itself: every machine and desktop has trusted the new CA "
                                  "for %s" % _hours(self.finish_after))
            started.append(self.start("rotate-ca", [], user="control", at="finish",
                                      why="finished by the control node: every machine and desktop had the new CA for %s"
                                      % _hours(self.finish_after)))
        # (a person's change that runs now is not one that was cut off: a step beside it counted as the try of this half hour)
        wireguard = steps.get("wireguard") or {}
        for master, row in sorted(wireguard.items() if wireguard and not self._key_change_runs() else ()):
            key = "wireguard:" + master
            if row.get("switches") is not None and now >= row["switches"] and due(key):
                if row.get("runs_new"):
                    self.audit("control", "%s has its new WireGuard key already: the switch that was cut off is finished" % master)
                    why = "finished by the control node: the switch was cut off, and the master has its new key"
                elif ((state.get("wireguard") or {}).get(master) or {}).get("put"):      # (at once, not in the window; which key it has nobody knows)
                    self.audit("control", "%s goes on with the switch to its new WireGuard key that was cut off" % master)
                    why = "the switch was cut off: the control node goes on with it"
                else:
                    self.audit("control", "%s switches to its new WireGuard key by itself%s: every machine and desktop with a "
                                          "tunnel to it has the key" % (master, " in its maintenance window (%s)" % row["window"]
                                                                        if row.get("window") else ""))
                    why = "switched by the control node%s" % (" in its maintenance window" if row.get("window") else "")
                started.append(self.start("rotate-wireguard", [], user="control", at="switch", module=master, why=why))
            elif row.get("finishes") and now >= row["finishes"] and due(key):
                self.audit("control", "the rotation of %s's WireGuard key finishes by itself: every machine and desktop has "
                                      "answered through the new key for %s" % (master, _hours(self.finish_after)))
                started.append(self.start("rotate-wireguard", [], user="control", at="finish", module=master,
                                          why="finished by the control node: every machine and desktop had answered through "
                                              "the new key for %s" % _hours(self.finish_after)))
        if started != first:
            util.write_text(os.path.join(self.dir, "rotation-steps.json"), json.dumps(mem) + "\n", 0o600)
        return started

    def _machine_keys_tick(self, state, now):
        """The machines whose agents say that their next WireGuard key works (a restart that waited for the maintenance
        window came): their rotation goes on, one job for all of them, at most every half hour."""
        if not (state.get("machine_key") or {}).get("pending") or now - getattr(self, "_machine_keys_tried", -1e12) < 1800:
            return []
        from . import config, machinekey, rotate as rotatemod
        try:
            fleet = config.Fleet.load(self.fleet_path)
        except (KiwiError, OSError, ValueError):
            return []
        machines, _desktops = rotatemod.agent_reports(fleet, self.reports_dir)
        names = machinekey.answered(fleet, state, machines)
        if not names:
            return []
        self._machine_keys_tried = now
        self.audit("control", "the rotation of the WireGuard keys of %s goes on by itself: their masters heard the next ones"
                   % ", ".join(names))
        return [self.start("rotate-machine-key", names, user="control", why="continued by the control node")]

    def _plain_devices(self, key, data):
        """The devices whose WireGuard config names this master's key and that no agent looks after (no desktop):
        each needs its new WireGuard config after a switch (docs/design/rotate-ca-vpn.md)."""
        if not key:
            return []
        desktops = set(((data or {}).get("clients") or {}) if isinstance((data or {}).get("clients"), dict) else ())
        d = os.path.join(self.fleet_dir, "secrets", "devices")
        out = []
        for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            name = f[:-len(".conf")].split("@")[0] if f.endswith(".conf") else ""
            if not name or name in desktops or name in out:
                continue
            try:
                text = util.read_text(os.path.join(d, f))
            except OSError:
                continue
            if re.search(r"(?m)^[ \t]*PublicKey[ \t]*=[ \t]*%s[ \t]*$" % re.escape(key), text):
                out.append(name)
        return out

    def _control_key(self):
        return next((key for name, key in self.store.ways() if name == "control"), None)

    @property
    def login_why(self):
        return self._login_why.get()

    def login(self, password, address="?", who="admin", look=False):
        """A session token, or None; in an emergency what the page then asks the name with (emergencylogin.PENDING).
        The password is right when the key it makes opens the store (locked) or is the store's control key (open). Five wrong ones from one address
        in ten minutes: it waits until the oldest is ten minutes old. `who`: whom the audit log
        names (a controller that opens the store with the network password: open_store)."""
        result = self._login(password, address, who, look)
        return result[0] if result else None

    def _login(self, password, address, who, look, controller=False):
        """(token, opened in this call, emergency mode) on success. Only the check under the store lock decides who opened it."""
        self._login_why.set("")
        now = self.clock()
        recent = self._tries(address, now)
        if len(recent) >= 5:
            return None
        # A login to an open store need not wait for a job. Only the locked path may open or repair it.
        opening = self.locked() or self.store.swap_begun() or os.path.isfile(os.path.join(self.fleet_dir, storemod.JOURNAL))
        opened = False
        try:
            with self.lock.anyway() if opening else contextlib.nullcontext():
                if opening:
                    self.store.recover_move()
                if not self.ready() or self.network_mode() != "password":
                    return None
                identity = self._password_key(password)
                if opening and self.locked():       # another login may have opened it while this one waited
                    self._open(identity)
                    opened = True
                    try:
                        if not self._current(identity):
                            # A password change stopped after listing its new key. Keep the one that actually opened the store.
                            self.store.replace("control", storemod.public_of(identity))
                            self._for_the_keys_now()
                        self.audit(who, "opened the secret store", address=address)
                    except (KiwiError, OSError):
                        self._undo_open()
                        raise
            if not opened and storemod.public_of(identity) != self._control_key():
                raise KiwiError("wrong password")
        except storeopen.Damaged:
            raise
        except OSError as e:
            util.warn("The control node could not open the network data during login (%s)." % e)
            self._login_why.set("The network data could not be opened. Check the disk and try again.")
            return None
        except KiwiError as e:
            if isinstance(e, storemod.BrokenArchive):
                self._login_why.set("The encrypted network data is damaged. Check the copy that was sent.")
                return None
            if isinstance(e, util.LockBusy) or util.named(e, "store-in-use"):       # (says nothing about the password: no wrong try)
                util.warn("login: %s" % e)
                self._login_why.set("The secret store is busy. Try again in a minute.")
                return None
            if util.named(e, "age-failed"):         # (nor does this)
                self._login_why.set(str(e))
                return None
            self._failed(address)
            self.audit(who, "login failed", address=address)
            return None
        # (its key is what a waiting push needs, and no account's login brings it: taken also when it gives no session below)
        brought = not self._key()
        with self._key_lock:
            current = storemod.public_of(identity) == self._control_key()
            if current:
                self._identity = identity
        if not current:                     # (the password was changed while this login was looked at, or went)
            self._login_why.set(storeopen.NO_PASSWORD if self.network_mode() != "password" else
                                "The network password was just changed. Log in with the new one.")
            self.audit(who, "login failed", address=address)
            return None
        if os.path.isfile(self.salt_file + ".next") and self.lock.acquire(blocking=False):
            try:
                if self._current(identity):
                    self._tidy_salt(password)
            except OSError as e:
                util.warn("The control node will try to finish saving the password salt at the next login (%s)." % e)
            finally:
                self.lock.release()
        self.reload_if_pushed(wait=False)
        why = "store-closed" if opened else self.password_why() if who == "admin" else ""
        if who == "admin" and not why:
            # (backlog 184: admins log in with their account; the password while the store is closed, the accounts are
            # down, or no account is an admin: the last admin is never locked out. An admin who never logged in with the
            # account may not have a password for it yet)
            self.audit(who, "login refused: network password is for emergencies", address=address)
            self._login_why.set("Key taken. Log in with your account." if brought else "Emergency only: log in with your account.")
            return None
        with self._key_lock:
            closed = self.locked()              # (Lock in this moment, or a push with another network password)
            if not closed:
                self._held_closed = False
        if closed:
            self._login_why.set("The secret store was closed meanwhile. Log in again.")
            return None
        # (with Emergency only on it belongs to a person: the page asks who, and only then it is a login. emergencylogin.py)
        mode = self.password_emergency() if opened else why not in ("daily", "")
        emergency = not controller and who == "admin" and mode
        token = self.emergency_logins.begin(why, address) if emergency else self._token("admin", int(now))
        if storemod.public_of(identity) != self._control_key():     # (looked at after the token: a change ends the tokens before it)
            self._login_why.set("The network password was just changed. Log in with the new one.")
            return None
        self._login_copy(password, identity)
        if not emergency:
            try:
                self.audit(who, "login", address=address)
            except OSError as e:
                util.warn("The control node could not record the login in Activity (%s)." % e)
        if look and opened:
            self._look_after_login()            # (a thread of its own, but "looking" counts before the page that follows is drawn)
        threading.Thread(target=self.arm_auto, daemon=True).start()     # the ring, if one is named
        return token, opened, mode

    def password_why(self):
        """Why the network password logs in at this moment, with the store open: daily, accounts-down, no-admin; "" when it does not:
        with Emergency only, while the accounts answer and an admin who logged in here before can do so again (login)."""
        if self.network_mode() != "password":
            return ""
        if not self.password_emergency():
            return "daily"
        if not self.accounts_answer():
            return "accounts-down" if self.admin_client() else "no-admin"
        return "" if self._admin_now() and (set(self.admin_accounts()) & self.accounts_been()) - self.barred()[1] else "no-admin"

    def password_taken(self):
        return bool(self.password_why())

    def password_now(self):
        """password_why for the login page and the apps, `store-closed` too. It asks the accounts, and that page is anybody's: an answer
        counts for half a minute, one asks at a time, and accounts that take longer than five seconds count as down."""
        if self.network_mode() != "password":
            return ""
        if self.locked():
            return "store-closed"
        if not self.password_emergency():
            return "daily"
        if 0 < self._why_kept[0] - self.clock() <= 30:      # (a clock that was set back keeps no answer for longer)
            return self._why_kept[1]
        if not self._why_lock.acquire(blocking=False):      # (somebody asks right now: nobody waits in line for it, and nothing is hidden)
            return self._why_kept[1] or "accounts-down"
        done, got = threading.Event(), []

        def ask():
            try:
                got.append(self.password_why())
                self._why_kept = (self.clock() + 30, got[0])
            finally:
                self._why_lock.release()
                done.set()
        threading.Thread(target=ask, daemon=True).start()
        done.wait(5)
        return got[0] if got else "accounts-down"

    def password_shown(self):
        """Does the login page show the network password? Nothing is hidden that would let somebody in."""
        return bool(self.password_now())

    def _look_after_login(self):
        try:
            self.look()
        except (KiwiError, OSError, RuntimeError) as e:
            util.warn("control: the status check after opening the secret store could not start: %s" % e)

    def _admin_now(self):
        """Is an account an admin as the accounts say it this moment? The kept roles can be an hour old. An answer without any
        account is an accounts app that was set up anew: nobody can log in with one. No answer: as it was kept."""
        try:
            if not self.roles_read():
                return False
        except KiwiError:
            pass
        return bool(self.admin_accounts())

    def _may_open(self, who):
        if self.network_mode() != "accounts":
            return False
        self._change_begins()        # an SSH push may have arrived just before the request
        return who in dict(self.store.ways()) and who in self._open_devices() and not self._lost_device([who], self._whose())

    def opens_it(self, who):
        """Does this controller's own key open the closed store? Only said: nothing is handed out and nothing counted."""
        try:
            return self._may_open(who) and who in storeopen.read(self.fleet_dir)["for"]
        except (KiwiError, OSError):
            return False

    def open_blob(self, who, address="?"):
        with self.lock.anyway():
            if len(self._tries(address, self.clock())) >= 5:
                return None
            self.store.recover_move()
            try:
                if self._may_open(who):
                    return storeopen.blob(storeopen.read(self.fleet_dir), who)
            except storeopen.Damaged:
                raise
            except KiwiError:
                pass
            self._failed(address)
            return None

    _last_open = None

    def open_with_key(self, who, gen, key, address="?"):
        asked = time.monotonic()
        with self.lock.anyway():
            if len(self._tries(address, self.clock())) >= 5:
                return False
            try:
                self.store.recover_move()
                if not self._may_open(who):
                    raise KiwiError("This device cannot open the store.")
                got = storeopen.read(self.fleet_dir)
                storeopen.blob(got, who)
                if not isinstance(key, str) or not storeopen.KEY.fullmatch(key):
                    raise KiwiError("The opening key is invalid.")
                proof = gen, hashlib.sha256(key.encode()).digest()
                if not self.locked() and self._last_open:
                    opened, current, previous = self._last_open
                    if asked <= opened and current == got["gen"] and proof == previous:
                        return True             # another device answered while this one waited
                identity = storeopen.unseal(got, gen, key, self._control_key())
                if not self.locked():
                    return True
                self._open(identity, device=who)
            except storeopen.Damaged:
                raise
            except KiwiError:
                self._failed(address)
                self.audit(who, "login failed", address=address)
                return False
            self._last_open = None if self._renew_due else (time.monotonic(), storeopen.read(self.fleet_dir)["gen"], proof)
            self._note_open(who, address)
        self._arm_after_open()
        return True

    _stood_lock = threading.Lock()
    _stood_in = {}              # {controller: _stand_mark}: an admin's own devices that count as admin while the accounts are silent
    ACCOUNTS_ASKED = 15         # seconds they get to answer before that

    def _stand_mark(self, who, whose=None):
        """(its key, when the accounts last answered) for an admin's own controller that opens the secret store, as this node knew its person
        last; None for any other: a shared one, a person who is offboarded, disabled or stopped, a key that was replaced."""
        try:
            key = self._open_devices(whose).get(who) if self.network_mode() == "accounts" else None
            if not key or key != dict(self.store.ways()).get(who) or self.join_logins.stops(self.controller_persons(whose).get(who)):
                return None
        except (KiwiError, OSError):
            return None
        return self._key_sum(key), self._roles_read

    def stands_in(self, who, whose=None):
        got = self._stood_in.get(who)
        return got is not None and got == self._stand_mark(who, whose)

    def may_stand_in(self, who):
        return not self.locked() and self._stand_mark(who) is not None and not self.role_of(who, controller=True) \
            and not self.emergency_logins.refused(who)

    def may_try_open(self, who):
        """A controller without a role may go on to open the store with its own key: an admin's own device, as this node knew it last, whose
        person nobody stopped and who did not say Not me to it."""
        try:
            return self.opens_it(who) and not self.emergency_logins.refused(who) and not self.join_logins.stops(self.controller_persons().get(who))
        except (KiwiError, OSError):
            return False

    def stand_in(self, who, address="?"):
        """After `who` opened the secret store with its own key (open_with_key): its role is over where the accounts have not answered for
        ADMIN_KEPT_HOURS, and who can read every secret is needed to mend them. It is an admin's until they answer again, and an emergency
        login: in the audit log, and the others are told. The login's row; None where nothing of that was needed or may be."""
        if not self.may_stand_in(who):
            return None
        done, got = threading.Event(), []       # (asked first: the store may have been closed for days while they answered)

        def ask():
            try:
                got.append(self.roles_read())
            except (KiwiError, OSError, ValueError):
                pass
            finally:
                done.set()
        threading.Thread(target=ask, daemon=True).start()
        done.wait(self.ACCOUNTS_ASKED)
        mark = None if any(got) or not self.may_stand_in(who) else self._stand_mark(who)
        with self._stood_lock:
            if not mark or self._stood_in.get(who) == mark:
                return None
            self._stood_in = dict(self._stood_in, **{who: mark})
        return self.controller_emergency("own-device", who, address)

    def stand_in_ends(self, who):
        with self._stood_lock:
            self._stood_in = {n: m for n, m in self._stood_in.items() if n != who}

    def _note_open(self, who, address):
        self._held_closed = False
        try:
            self.audit(who, "opened the secret store", address=address)
        except OSError as e:
            util.warn("control: could not log the opening of the secret store: %s" % e)

    ARM_AGAIN = 300             # seconds between two tries of keys_follow to set up the automatic opening

    def _arm_after_open(self):
        try:
            if self._identity and not self._arm_due:
                self.arm_auto()
                return
        except (KiwiError, OSError, subprocess.SubprocessError) as e:
            util.warn("control: automatic opening was not set up: %s" % e)
        self._arm_due, self._arm_again = True, 0
        with contextlib.suppress(OSError):
            self._note_files()              # (a spare that takes over starts anew right after this)

    def open_with_recovery(self, key, address="?", *, login=False):
        """For the page, begin one emergency login under the same lock as the mode and key checks."""
        key = "".join(str(key or "").split()).upper()
        with self.lock.anyway():
            if len(self._tries(address, self.clock())) >= 5:
                return False
            try:
                self.store.recover_move()
                if not self.ready() or not os.path.isfile(self.store.recipients):
                    raise util.NamedError("not-complete", "The network data on this control node is not complete.")
                if login and self.network_mode() != "accounts":
                    return False
                if not self.store.is_recovery(key):
                    raise KiwiError("not the recovery key")
                if self.locked():
                    self._open(key)
                    self._note_open("recovery", address)
            except storeopen.Damaged:
                raise
            except KiwiError as e:
                if util.error_name(e) == "not-complete":        # (says nothing about the key)
                    raise
                self._failed(address)
                self.audit("recovery", "recovery failed", address=address)
                return False
            accounts = self.network_mode() == "accounts"
            pending = self.emergency_logins.begin("recovery-key", address, key_only=True) if login and accounts else None
        if accounts:
            self._arm_after_open()
        return pending if login else True

    def open_store(self, password, who, address="?"):
        """The secret store opened with the network password by a controller (Kiwi: POST /api/store/open), with the
        login's checks and its waiting after five wrong ones. True when it is open (already, or now)."""
        return self._open_store(password, who, address)[0]

    def _login_copy(self, password, identity):
        # A switch while the login was being checked must not put a password back in the copy.
        if self.lock.acquire(blocking=False):
            try:
                if self._current(identity):
                    self._note_copy_login(password)
            finally:
                self.lock.release()

    def _open_store(self, password, who, address):
        if not self.locked():
            if self.network_mode() != "password":
                return False, False
            if password:           # already open, but the right password is worth a note (copylogin.py)
                with contextlib.suppress(KiwiError, OSError):
                    self._login_copy(password, self._password_key(password))
            return True, False
        result = self._login(password, address, who, look=True, controller=True)
        if not result:
            return False, False
        _token, opened, mode = result
        return True, opened and mode

    def open_store_as(self, password, who, address="?", person=""):
        """(open?, its emergency login or None): open_store, and with Emergency only on whose use of the network password that was: the
        controller's person; `person`, as somebody typed it, for a controller without one or a shared one. Without either it opens too."""
        ok, emergency = self._open_store(password, who, address)
        if not emergency:
            return ok, None
        return True, self.controller_emergency("store-closed", who, address, person)

    def controller_emergency(self, why, who, address, person=""):
        own = self.controller_persons().get(who) or ""
        return self.emergency_logins.add(why, person if own in ("", self.SHARED, self.NOBODY) else own, address, controller=who)

    def _end_logins(self, who):
        """Two changes in one second must end the login made in between as well."""
        with self._logout_lock:
            self._ended[who] = max(int(self.clock()), self._ended.get(who, 0) + 1)

    def _login_ends(self, user):
        """The ends this login came after. The other computer that wrote the account's end may have a fast clock:
        remember the time it wrote, without moving this login or its twelve hours into the future."""
        user = "admin" if emergencylogin.is_one(user) else user         # (they end with the password they were made with)
        return (self._ended.get(user, 0), self._ended.get("*", 0), self.ended_since(user[8:], raw=True) if user.startswith("account:") else 0)

    def _token(self, user, issued, login=None, *ends):
        """A new login has its own id, also in the same second as another. Refresh moves only the time of its last use."""
        used = max(int(self.clock()), self._last_unlock.get(login, 0))
        got = (user, issued, used, login or pysecrets.token_hex(16), *(ends or self._login_ends(user)))
        if not login:
            old = self.clock() - SESSION_HOURS * 3600
            for k in [k for k, g in list(self._logins.items()) if g[1] < old]:
                self._logins.pop(k, None)
                self._page_locked.discard(k)
                self._last_unlock.pop(k, None)
                self._signed_in.pop(k, None)
        self._logins[got[3]] = got
        body = "|".join(map(str, (urllib.parse.quote(user, safe=":"), *got[1:])))       # (an emergency login's name is what somebody typed)
        return "%s|%s" % (body, hmac.new(self._session_key, body.encode(), hashlib.sha256).hexdigest())

    def _parts(self, token):
        """(user, issued, last use, login id, three ends) of a token whose mark is ours, else None."""
        parts = (token or "").split("|")
        if len(parts) != 8:
            return None
        body = "|".join(parts[:-1])
        good = hmac.new(self._session_key, body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(good.encode(), parts[-1].encode()):
            return None
        try:
            return (urllib.parse.unquote(parts[0]), int(parts[1]), int(parts[2]), parts[3], *map(int, parts[4:7]))
        except ValueError:
            return None

    # ---- the control page locks itself (pagelock.py; docs/design/page-lock.md). A login is open, locked or ended: a locked one is
    # nobody's (session) until its password or its account's login was given again, and then goes on as it was. ----
    def lock_after(self):
        """Minutes without use after which the page locks: the network's setting security.lock_after. 0: never."""
        try:
            st = os.stat(self.fleet_path)
            mark = (st.st_mtime_ns, st.st_size, st.st_ino)
            if self._lock_after_kept[0] != mark:
                data = yaml.safe_load(util.read_text(self.fleet_path))
                if isinstance(data, dict):
                    self._lock_after_kept = (mark, pagelock.minutes(data.get("defaults", {})))
        except (OSError, ValueError, yaml.YAMLError):
            pass                    # (as it was read last)
        return self._lock_after_kept[1]

    def _state(self, got):
        """(open, locked or "" for ended; seconds until it locks or ends) of a login by its token's parts. The time of its last
        use is the login's, not the cookie's: a stream that was opened with an older cookie stays while the page is used."""
        now = self.clock()
        if not got or now > got[1] + SESSION_HOURS * 3600 or self.locked() or self._has_ended(got):
            return "", 0
        current = self._logins.get(got[3])
        if not current or got[2] < self._last_unlock.get(got[3], 0):
            return "", 0
        used, after = max(got[2], current[2]), self.lock_after() * 60
        left = used + (after or SESSION_IDLE_MINUTES * 60) - now
        if not after and left < 0:
            return "", 0
        # (a clock that was put back must not keep a page open for as long)
        if got[3] in self._page_locked or used > now + 60 or (after and left <= 0):
            self._page_locked.add(got[3])
            return "locked", 0
        return "open", left

    def page_state(self, token):
        return self._state(self._parts(token))

    def page_mark(self, token):
        """Which login this is, for the page's script: says nothing that lets anybody in."""
        got = self._parts(token)
        return hmac.new(self._session_key, ("page|%s" % got[3]).encode(), hashlib.sha256).hexdigest()[:32] if got else ""

    def lock_page(self, token):
        """Lock now. True: this login is locked."""
        got = self._parts(token)
        if self._state(got)[0] == "open":
            self._page_locked.add(got[3])
        return self._state(got)[0] == "locked"

    def page_login(self, token):
        """(who, login id) of a login that is open or locked, or (None, None)."""
        got = self._parts(token)
        return (got[0], got[3]) if self._state(got)[0] else (None, None)

    def _login_goes_on(self, login, address):
        """The token of a login that goes on, or None when it ended meanwhile."""
        got = self._logins.get(login)
        if not self._state(got)[0]:
            return None
        self.audit(got[0], "unlocked the control page", address=address)
        # A manual lock and unlock can fall in the same second as the last click.
        now = int(self.clock())
        self._last_unlock[login] = now if got[2] > now + 60 else max(now, got[2] + 1)
        token = self._token(got[0], got[1], *got[3:])
        self._page_locked.discard(login)
        return token

    def unlock_page(self, token, password, address="?"):
        """The same login goes on, opened with the network password: its new token, or None (login_why). Wrong ones count as
        wrong logins do. An account's login is not opened by it (unlock_person)."""
        self._login_why.set("")
        user, login = self.page_login(token)
        if not login or user.startswith("account:") or self.network_mode() != "password":
            return None
        if len(self._tries(address, self.clock())) >= 5:
            return None
        try:
            right = storemod.public_of(self._password_key(password)) == self._control_key()
        except storeopen.Damaged:
            raise
        except KiwiError:
            right = False
        if not right:
            self._failed(address)
            self.audit(user, "login failed", address=address)
            return None
        return self._login_goes_on(login, address)

    def unlock_person(self, login, person, address="?", groups=()):
        """The locked login of an account goes on, once its person logged in anew at the accounts: its new token. None when it
        is somebody else's, ended, or the account may not log in any more."""
        got = self._logins.get(login or "")
        if not got or got[0] != "account:" + (person or "") or not self._state(got)[0] or not self._person_may(person, address, groups):
            return None
        token = self._login_goes_on(login, address)
        if token:
            self._signed_in[login] = self.clock()
        return token

    def account_fresh(self, token):
        """The account whose person signed in with it within the last ten minutes, for a step that asks for them anew. Or ""."""
        who, login = self.session(token) or "", self.page_login(token)[1]
        return who if who.startswith("account:") and 0 <= self.clock() - self._signed_in.get(login, -1e9) < ACCOUNT_FRESH else ""

    def end_login(self, login):
        """A clock put ahead and then back must not bring a login back with it."""
        with self._logout_lock:
            self._logged_out.add(login)

    def logout(self, token):
        got = self._parts(token)
        if got:
            self.end_login(got[3])

    def session(self, token):
        """The user a token belongs to, or None. A closed store has no sessions: the password opens it. A locked page has none."""
        got = self._parts(token)
        if self._state(got)[0] != "open":
            return None
        if got[0].startswith("account:"):
            self._live[got[0]] = self.clock()
        return got[0]

    def refresh(self, token):
        """The token of a session that was just used, the time of its last use moved on; None when it has none, or is locked."""
        got = self._parts(token)
        if self._state(got)[0] != "open":
            return None
        return self._token(got[0], got[1], *got[3:])

    def _has_ended(self, got):
        ends = self._login_ends(got[0])
        # A local end counts even if the clock went back. An old end from another computer can age out of the file.
        if ends[2] and ends[2] != got[6]:
            self.end_login(got[3])         # it stays ended if that line ages out or the file goes away
        return got[3] in self._logged_out or got[4:6] != ends[:2]

    def ended_since(self, name, key="ended", raw=False):
        """When the rights of this account ended last, as the network's state has it (people.over): a computer's command
        line writes it there too. 0: never. Read again only when the file is another one."""
        path = os.path.join(self.fleet_dir, ".kiwi-state.json")
        try:
            st = os.stat(path)
            mark = (st.st_mtime_ns, st.st_size, st.st_ino)
            if self._people_kept[0] != mark:
                state = json.loads(util.read_text(path))
                if isinstance(state, dict):
                    self._people_kept = (mark, state.get("people") or {})
        except (OSError, ValueError):
            pass                # keep the last answer and try again: the same file coming back ends no new login
        at = (self._people_kept[1].get(key) or {}).get(name)
        at = int(at) if isinstance(at, (int, float)) else 0
        return at if raw else min(at, int(self.clock()))

    def play_ended_since(self, name):
        """The same for a login at the game page: it ends with the account's rights, and with its place in the group there."""
        return max(self.ended_since(name), self.ended_since(name, "play_ended"), self.ended_since("*", "play_ended"))

    def people_access(self, now=False):
        """What disabled and deleted accounts may still do in the apps (people.py), as the page shows it. `now`: worked out
        and told to the apps that need it first."""
        from . import fleetstate, people
        if now:
            if not self.people_work.acquire(blocking=False):
                self._people_again = True               # (the one at work began before this change: once more after it)
                return None
            try:
                while True:
                    self._people_again, self._people_looked = False, self.clock()
                    for kind in ([[]] if self.has_accounts() and not self.accounts_wait() else []) + (
                            [["--public"]] if self.has_public_accounts() and not self.accounts_wait("accounts-public") else []):
                        r = subprocess.run(list(self.kiwi) + ["accounts", self.fleet_path, "access", "--later"] + kind, capture_output=True,
                                           text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=1800)
                        if r.returncode:
                            util.warn("control: what people may do in the apps: %s" % util.failed(r.stderr, "not done"))
                    if not self._people_again:
                        break
            finally:
                self.people_work.release()
        return people.everybody(fleetstate.read(self.fleet_dir), self.has_accounts(), self.has_public_accounts())

    def people_soon(self):
        def work():
            try:
                self.people_access(True)
                self._persons_gone()
            except (KiwiError, OSError, subprocess.SubprocessError) as e:       # (the next tick tries again)
                self._people_looked = 0
                util.warn("control: what people may do in the apps: %s" % e)
        threading.Thread(target=work, daemon=True).start()

    def people_tick(self):
        """An app that did not have it is asked again every five minutes; the accounts are read once an hour (what a
        directory's own tool changed there, an account whose last day has come)."""
        if self.locked() or not (self.has_accounts() or self.has_public_accounts()):
            return
        self._persons_gone()
        s = self.people_access() or {}
        wait = 300 if s.get("waiting") or s.get("unread") else 3600
        if self.clock() - self._people_looked >= wait:
            self._people_looked = self.clock()
            self.people_soon()

    def sessions_end(self, name, why="", invites=True):
        """An account that may not manage the network any more: its logins here end now (they were good for up to
        SESSION_HOURS: the security scan of 20 Dec 2026). Every login ends with the process, so this needs no file. `invites`: False
        for a caller that must not wait for a job (withdraw_invites_of) and withdraws them itself."""
        who = "account:" + name
        self._end_logins(who)
        if invites:
            self.withdraw_invites_of(who, name)     # nor may an invite it made let anyone in
        if self._live.pop(who, None) is not None:
            self.audit_later("control", "ended the logins of %s%s" % (who, ": " + why if why else ""))

    def roles_tick(self, now=False):
        """The roles read anew from the accounts: every ten minutes while a person is at work here (an account's login, a
        controller with a person), every hour else where a network uses roles, so that who comes back does not have a role
        that ended meanwhile. The logins of an account that has none any more end. What this node itself changes counts at
        once (accounts); this finds what was changed at the accounts, by the command line or by a directory. Accounts that
        do not answer end nobody's login (KiwiError); how long a role counts then: account_role."""
        idle = self.clock() - SESSION_IDLE_MINUTES * 60
        live = [u for u, t in self._live.items() if t > idle]
        if self.locked():
            return
        self.role_groups()
        busy = bool(live) or self._at_work > idle
        used = busy or bool(self.admin_client()) or self.roles_on()
        if not used or (not now and self._roles_looked > self.clock() - (600 if busy or not self._roles_read else 3600)):
            return
        self._roles_looked = self.clock()
        for who in live if self.roles_read() else []:
            if not self.account_role(who[8:]):
                self.sessions_end(who[8:], "no role any more, or disabled")

    def csrf(self, token):
        """What a form of this session carries, so that only a page of ours can post for it: of the
        login, so a form stays good while the token's idle end moves on."""
        got = self._parts(token)
        stable = got[3] if got else (token or "")
        return hmac.new(self._session_key, ("csrf|%s" % stable).encode(), hashlib.sha256).hexdigest()

    def lock_store(self, user="admin"):
        with self.lock.anyway():              # after the running job
            self._close()
        self._held_closed = True              # it does not open itself again until a login or a restart
        self.audit(user, "closed the secret store")

    def reload_if_pushed(self, wait=True, timeout=None, job=False):
        """`control push` replaced the encrypted files under the open store: open the new ones.
        (The push refuses when this node changed its own since the last sync.) When the
        password changed with it, the old key opens nothing: locked until the new one logs in.
        `wait=False`: only when nothing else holds the lock now (a job about to start);
        `timeout`: seconds to wait for it at most. "busy": a push over SSH did not end in what was left of them, or in PUSH_WAIT
        (every change here waits meanwhile), and nothing was opened."""
        end = None if timeout is None else time.monotonic() + timeout
        if self.locked() or not self._key() and not self._ident:  # an obsolete key still needs the close in _reload_held
            return None
        if not self._pushed():
            return None
        if not self.lock.acquire(blocking=wait, timeout=timeout):
            return None
        try:
            if not self._pushed():
                return None
            return self._reload(0 if not wait else None if end is None else min(self.PUSH_WAIT, max(0, end - time.monotonic())))
        except util.LockBusy as e:
            if job and not e.short:
                raise
            return "busy"
        finally:
            self.lock.release()

    def _reload(self, timeout=None):
        """reload_if_pushed, the lock held; a push that is putting its files in is waited for (_push_lock)."""
        with self._push_lock(timeout):
            return self._reload_held()

    def _reload_held(self):
        # A push takes the place of the open files. As in _adopt_open, keep what never reached disk beside them,
        # encrypted. A full disk here must leave the open files alone, so this is before even the close on a failed login.
        with self.store.alone():
            lost = self._changed_here()
            if lost and self._opening_due() and self._identity and not self.store.changed():
                # A folder merge on this node wrote both the link into RAM and its encrypted file. The page still
                # remembers the sums from before it. Keep the usual rescue and warning unless the two copies agree.
                with contextlib.suppress(KiwiError, OSError):
                    lost = any(path is None or storemod.decrypt_file(self._identity, path + ".age") != util.read_bytes(path)
                               for _name, path in self._changed_files())
            if self.store.is_open() and not self.store.written():
                util.warn("this controller cannot tell whether the secret store changed on disk. Nothing is saved over it. Check the network data after it opens again")
            kept = self._keep_unsaved() if lost else None
            try:
                self._open(self._identity, kept=kept)
                self._note_copy_login()
                self._unsaved = ""
                self.audit("control", "took the pushed network data")
                self._say_replaced(lost)
                self._answers_own()
                return "reloaded"
            except storemod.WrongKey:
                self.answers.keep_own()
                if kept is not None and self.store.changed():     # the store may have opened and only the fleet file failed
                    self.store.close_kept(kept)
                self._close(rescued=True)
                self.audit("control", "closed: the pushed secret store does not open with the old password")
                self._say_replaced(lost)
                return "locked"
            except (KiwiError, OSError) as e:
                # A broken archive leaves the old store open. Even without edits it may be the last good copy.
                broken = isinstance(e, storemod.BrokenArchive)
                if broken or any(os.path.islink(p) and not os.path.exists(p) for p in map(self._fleet_file, FLEET_FILES)):
                    self.answers.keep_own()
                    if broken:
                        if kept is None:
                            kept = storemod.snapshot(self.store.link)
                            path = self.store.keep("secrets", kept, identity=self._identity)
                            self.audit("control", "The previous secret store is kept in %s" % path)
                        self.store.close_kept(kept)
                    self._close(rescued=True)
                    self.audit("control", "closed: the network data that came in does not open: %s" % (str(e).splitlines() or ["?"])[0][:160])
                    self._say_replaced(lost)
                raise

    def _keep_unsaved(self):
        def keep(name, data):
            path = self.store.keep(name, data, identity=self._identity)
            self.audit("control", "A controller sent network data. Your changes are kept in %s" % path)
        for name, path in self._changed_files():
            if path:
                keep(name, util.read_bytes(path))
            else:
                self.audit("control", "%s was removed here before the controller sent its network data" % name)
        if self.store.changed():
            data = storemod.snapshot(self.store.link)
            keep("secrets", data)
            return data
        return None

    def _say_replaced(self, lost):
        if lost:
            self._replaced = self.clock()
            self.audit("control", "a controller's network data replaced changes here. See Activity for the files kept on the control node")

    # ---- controllers: the computers that can open the store ------------------------------
    # (design/controllers.md, step 1: every controller is fully trusted.) A controller is one
    # of the store's keys. A computer becomes one with an invite link from the page;
    # an invite made on the page lets one computer in; a controller proves who it is by opening
    # a challenge encrypted to its key, and may then fetch and replace the encrypted fleet.
    def controllers(self):
        """[(name, public key)]: every key that proves a controller. Those that open the secret store (its recipients), and
        those that only prove whose they are, kept in the record of whose the controllers are (keys_follow)."""
        return self._with_aside(self._whose()) if self.store.exists() else []

    def _with_aside(self, whose):
        ways = self.store.ways()
        names, keys, pq = {n for n, _k in ways}, {k for _n, k in ways}, any(storemod.is_pq(k) for _n, k in ways)
        # (one of the other kind is from before a rekey: it joins again, as the recipients that did not come along)
        return ways + [(n, str(e["key"])) for n, e in sorted(((whose or {}).get("controllers") or {}).items())
                       if e.get("key") and n not in names and n not in storemod.OWN_WAYS and e["key"] not in keys and storemod.is_public(str(e["key"]))
                       and storemod.is_pq(str(e["key"])) == pq]

    # ---- a controller's watch (backlog 74): which machines wait for their unlock, read with a token of its own --------
    # Kiwi keeps its controller key behind its lock; the watch token, which reads this one list only, it keeps where no
    # lock guards it, so that it can notify while it is locked or not running. One per controller, bound to the
    # controller's key: gone when the controller is removed or its key changes, or when the controller withdraws it.
    def _watch_file(self):
        return os.path.join(self.dir, "watch.json")

    def _watch_load(self):
        try:
            got = json.loads(util.read_text(self._watch_file()))
            return got if isinstance(got, dict) else {}
        except (OSError, ValueError):
            return {}

    def watch_token(self, controller):
        """A new watch token for this controller (the one before it is replaced): only its sum is kept here."""
        tok = pysecrets.token_urlsafe(32)
        with self._watch_lock:          # (never the network's lock: a phone asks right after its key, while that job runs)
            # its key read under this lock: a removal drops the token after the key is gone (remove), so one made in
            # between is dropped with it, and one asked after it finds no controller
            key = dict(self.controllers()).get(controller)
            if key is None or controller in self.barred()[0]:
                raise util.NamedError("no-such-controller", "no such controller: %s" % controller)
            got = self._watch_load()
            got[controller] = {"sum": hashlib.sha256(tok.encode()).hexdigest(),
                               "key": hashlib.sha256(str(key).encode()).hexdigest(), "made": int(time.time())}
            util.write_text(self._watch_file(), json.dumps(got, sort_keys=True), 0o600)
        self.audit(controller, "watch token made")
        return tok

    def watch_drop(self, controller):
        with self._watch_lock:
            got = self._watch_load()
            if got.pop(controller, None) is None:
                return False
            util.write_text(self._watch_file(), json.dumps(got, sort_keys=True), 0o600)
        self.audit(controller, "watch token withdrawn")
        return True

    def watch_of(self, tok):
        """The controller whose watch token this is, while it is a controller with the same key; else None."""
        if not tok:
            return None
        want = hashlib.sha256(str(tok).encode()).hexdigest()
        keys = dict(self.controllers())
        for name, w in self._watch_load().items():
            if isinstance(w, dict) and util.same_mark(w.get("sum"), want):
                k = keys.get(name)
                if k is not None and name not in self.barred()[0] and \
                        util.same_mark(hashlib.sha256(str(k).encode()).hexdigest(), w.get("key")):
                    return name
                return None
        return None

    # ---- SCIM (scim.py, /scim/v2): Entra ID, Okta and HR tools change the accounts with a token of their own ----------
    # One at a time, made by a controller or an admin at the page and shown once; only its sum is kept here. It is no
    # controller's token and opens nothing but /scim/v2; a new one replaces it, Withdraw ends it.
    def _scim_file(self):
        return os.path.join(self.dir, "scim.json")

    def _scim_load(self):
        try:
            got = json.loads(util.read_text(self._scim_file()))
        except (OSError, ValueError):
            return {}
        return got if isinstance(got, dict) and got.get("sum") else {}

    def scim_state(self):
        """{made, by} of the SCIM token there is, or None."""
        got = self._scim_load()
        return {"made": int(got.get("made") or 0), "by": str(got.get("by") or "")} if got else None

    def scim_token(self, who):
        """A new SCIM token (the one before it ends): only its sum is kept here."""
        tok = pysecrets.token_urlsafe(32)
        with self.lock.anyway():
            util.write_text(self._scim_file(), json.dumps({"sum": hashlib.sha256(tok.encode()).hexdigest(), "by": str(who),
                                                           "made": int(time.time())}, sort_keys=True), 0o600)
        self.audit(who, "SCIM token made")
        return tok

    def scim_drop(self, who):
        with self.lock.anyway():
            if not self._scim_load():
                return False
            os.remove(self._scim_file())
        self.audit(who, "SCIM token withdrawn")
        return True

    def scim_of(self, tok):
        """"scim" when this is the SCIM token; else None."""
        got = self._scim_load()
        if not tok or not got:
            return None
        return "scim" if util.same_mark(got["sum"], hashlib.sha256(str(tok).encode()).hexdigest()) else None

    def waiting_since(self, names, now=None):
        """{name: since} of the machines that wait for their unlock now: since when this node has seen each wait
        (kept while the wait lasts; a machine that stops waiting is forgotten, its next wait is a new one)."""
        now = int(now or time.time())
        seen = getattr(self, "_wait_seen", None)
        if seen is None:
            seen = self._wait_seen = {}
        for n in list(seen):
            if n not in names:
                del seen[n]
        for n in names:
            seen.setdefault(n, now)
        return {n: seen[n] for n in names}

    def ca_pem(self):
        """The fleet CA's certificate (public): from the open store, remembered on disk so a
        joining computer can be given it while the store is locked."""
        cached = os.path.join(self.dir, "ca.pem")
        live = os.path.join(self.fleet_dir, "secrets", "ca", "kiwiCA.pem")
        if not self.locked() and os.path.isfile(live):
            if not os.path.isfile(cached) or util.read_text(cached) != util.read_text(live):
                util.write_text(cached, util.read_text(live), 0o644)
        return util.read_text(cached) if os.path.isfile(cached) else ""

    def new_invite(self, base_url, user="admin", meta=None):
        """A link for one computer, good for fifteen minutes: the control node's address and a
        code after the #, which a browser never sends anywhere. The code's last part names the
        CA (32 hex digits, util.CA_MARK_DIGITS), so the computer knows it talks to this fleet before it
        sends anything. Several can be out at once (a phone's and a laptop's); `meta`: what the invite
        was made for (a phone's name, its group, its one-time place on the VPN: phone_code)."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if str(user).startswith("account:"):        # a controller stays when its maker's login ends: looked at now
            try:
                self._live[user] = self.clock()
                self.roles_tick(now=True)
            except KiwiError:
                pass                                # (the accounts do not answer: the login is what there is)
        self.join_logins.may_bring(user)
        fp = hashlib.sha256(self.ca_pem().encode()).hexdigest()[:util.CA_MARK_DIGITS]
        raw = "".join(pysecrets.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(20))
        code = "%s.%s" % (raw, fp)
        with self.lock.turn(self._join_lock):
            # The controller may have been removed or lost its role since the page let the request through.
            if str(user).startswith("account:"):
                if self.account_role(user[8:]) != "admin" or (user in self._ended and user not in self._live):
                    raise KiwiError("%s may not manage the network any more" % user[8:])
            elif ASKS.get() and user not in OWN_USERS and not emergencylogin.is_one(user):
                if user not in dict(self.controllers()) or user in self.barred()[0] or self.role_of(user, controller=True) != "admin":
                    raise KiwiError("%s may not manage the network any more" % user)
            self.join_logins.may_bring(user, ask=False)     # (Not me since then)
            now = self.clock()
            self._joins = {h: j for h, j in self._joins.items() if j["expires"] >= now}
            self._joins[hashlib.sha256(code.encode()).hexdigest()] = {
                "id": pysecrets.token_hex(6), "expires": now + 900, "made": now, "by": user, "meta": dict(meta or {}),
                # whose it is, also when it was made at a shared controller (withdraw_invites_of)
                "person": user[8:] if str(user).startswith("account:") else self.person_of(user)}
        self.audit(user, "made a controller invite" + (" for %s" % meta["as"] if (meta or {}).get("as") else ""))
        return "%s/#join=%s" % (base_url.rstrip("/"), code)

    def invites_out(self):
        """The invites that are out, newest first: [{id, for, by, made, expires}]. Never a code: only its sum is kept."""
        now = self.clock()
        return sorted(({"id": j["id"], "for": (j.get("meta") or {}).get("as") or "", "by": j.get("by") or "",
                        "made": int(j.get("made") or 0), "expires": int(j["expires"]),
                        "phone": bool((j.get("meta") or {}).get("bootstrap"))}
                       for j in self._joins.values() if j["expires"] >= now), key=lambda x: -x["made"])

    def invite_id(self, link):
        """The id of the invite in a link or QR code (`#join=CODE…`), as `invites_out` and `joining` give it; "" when it is
        not out: with it the device that made a code finds the request that came with it."""
        code = str(link or "").partition("#join=")[2].split("&")[0]
        return (self._joins.get(hashlib.sha256(code.encode()).hexdigest()) or {}).get("id") or ""

    def withdraw_invite(self, invite_id, user="admin"):
        """An invite that is out, void now. A phone's one-time place on the VPN goes with it (sweep_phone_codes).
        KiwiError when there is no such invite."""
        hit = next((h for h, j in self._joins.items() if util.same_mark(j.get("id"), invite_id)), None)
        if hit is None:
            raise util.NamedError("no-such-invite", "there is no controller invite %s out (it was used, ran out or was withdrawn)" % invite_id)
        j = self._joins.pop(hit)
        place = (j.get("meta") or {}).get("bootstrap")
        if place:
            self._phone_code_put(place, until=self.clock())
        self.audit(user, "withdrew the controller invite%s" % (" for %s" % j["meta"]["as"] if (j.get("meta") or {}).get("as") else ""))
        return {"id": j["id"], "for": (j.get("meta") or {}).get("as") or ""}

    def withdraw_invites_of(self, who, person=""):
        """The invites this user or controller made that are still out, and the ones `person` made wherever: void. So are the
        requests that wait with one of them (join_approval): no yes lets them in, and their code makes no request beside them.
        Under the join lock: an Allow or a join in the same moment comes before or after it, never in between. (So never
        called under self.lock, which comes after it.)"""
        with self._join_lock:
            self._withdraw_invites_of(who, person)

    def _withdraw_invites_of(self, who, person):
        for j in [j for j in list(self._joins.values()) if j.get("by") == who or (person and j.get("person") == person)]:
            with contextlib.suppress(util.NamedError):      # (used or withdrawn in this moment)
                self.withdraw_invite(j["id"], "control")
        for w in [w for w in list(self._waiting.values()) if w.get("by") == who or (person and w.get("person") == person)]:
            if self._waiting.pop(w["name"], None) is None:  # (answered in this moment)
                continue
            self._refused[w["name"]] = self.clock() + 900
            self.audit("control", "refused %s, who asked to manage the network" % w["name"], host=w["name"], fingerprint=w["fingerprint"])
            if w["meta"].get("bootstrap") and not any(o["code"] == w["code"] for o in self._waiting.values()):
                self._phone_code_put(w["meta"]["bootstrap"], until=self.clock())        # its one-time VPN key ends

    @contextlib.contextmanager
    def _changing_controllers(self):
        """A join or an Allow comes before the change or after the withdrawal. Take the join lock first, as join does.
        The first person can change every controller's role. At a shared one it is Admin here that counts, not the
        account named by the request making this change. Only one that was an admin and is none now loses its invites: a
        shared one without Admin here has no role of its own, before or after, and an invite there is its person's."""
        def admin(n, shared):
            return n in shared or self.role_of(n, controller=True, kept=True) == "admin"
        # A job may run for half an hour. Waited for here, without the join lock: an invite or an end of rights needs that one
        with self.lock.anyway():
            pass
        with self.lock.turn(self._join_lock):
            makers = {j["by"] for j in (*self._joins.values(), *self._waiting.values())}
            shared = self.admin_here() if makers else ()
            before = {n: (k, admin(n, shared)) for n, k in self.controllers() if n in makers} if makers else {}
            try:
                yield
            finally:
                if before:
                    now, shared = dict(self.controllers()), self.admin_here()
                    for n, (key, was) in before.items():
                        if now.get(n) != key or (was and not admin(n, shared)):
                            self._withdraw_invites_of(n, "")

    def barred(self):
        """(controllers, accounts) of the people who are being offboarded (offboard.py): refused from the moment it began.
        A controller's key leaves the store only after the job that runs, and the accounts may not answer: neither may
        keep them in meanwhile. Kept in memory (every request of a controller asks); offboard.py sets it with each write."""
        if getattr(self, "_barred", None) is None:          # (getattr: a Control made without its files, as some tests do)
            with getattr(self, "offboard_lock", None) or threading.RLock():
                if getattr(self, "_barred", None) is None:
                    self._barred = self.offboarding().barred()
        reset = getattr(self, "_cred_reset", None)          # (removed while the store was closed: CredentialReset.remove)
        out = frozenset(reset.wait.out if reset else ()) | getattr(getattr(self, "join_logins", None), "out", frozenset())     # ("Not me", its key goes next)
        return (self._barred[0] | out, self._barred[1]) if out else self._barred

    JOIN_BACKOFF = 900      # the longest a source of wrong codes waits before its next try is looked at

    def _kinds_file(self):
        return os.path.join(self.dir, "controller-kinds.json")

    def controller_kinds(self):
        """{name: "computer" or "phone"}: what each controller joined as (names and kinds only), for the list of
        controllers. A controller that joined before this was noted is not in it."""
        try:
            kinds = json.loads(util.read_text(self._kinds_file()))
        except (OSError, ValueError):
            return {}
        return kinds if isinstance(kinds, dict) else {}

    def note_kind(self, name, kind=""):
        """What a controller is ("computer", "phone"), noted for the list of controllers; "" forgets it."""
        kinds = {n: k for n, k in self.controller_kinds().items() if n != name}
        if kind:
            kinds[name] = kind
        os.makedirs(self.dir, exist_ok=True)
        util.write_text(self._kinds_file(), json.dumps(kinds, sort_keys=True) + "\n", 0o600)

    # ---- whose a controller is (backlog 184, step 4; the owner, 19 Dec 2026: "it just says pixel 10a did it, not who";
    # "better for compliance") -------------------------------------------------------------------------------------------
    # A phone or a laptop usually has one person, a company's computer several: an account, "*" (shared: the account that
    # is logged in there, which it says with each request) or "-" (nobody: its own name, as before; asked no more).
    SHARED, NOBODY = "*", "-"

    # Kept in the secret store beside the controllers' keys (secrets/controllers.json), so it goes where they go: into the
    # network backup, to a restored control node, to the other controllers. A copy lies in the control node's own folder
    # for while the store is closed. {"roles": true once they count, false when an admin turned them off, "controllers":
    # {name: {"person": account, "*" or "-", "keys": [sums of the keys it is about], "admin": Admin here, "key": its public
    # key while it does not open the store, "device": its phone's own place on the VPN (_own_new)}}, "reseal": true while the files are being encrypted for other keys}. An entry
    # counts only for a controller with that key: another one that gets the name later never has its person.
    WHOSE = "controllers.json"

    def _persons_file(self):
        return os.path.join(self.fleet_dir, storeopen.COPY)

    def _whose_file(self):
        return os.path.join(self.fleet_dir, "secrets", self.WHOSE)

    _whose_read = staticmethod(storeopen.record)

    def _whose(self):
        """The record of whose the controllers are; None when it cannot be known now. That is never read as "nobody has a
        person": who is asked then has no role (role_of)."""
        whole = self.store is not None and self.store.is_open() and os.path.isfile(self.store._digest_file())
        if whole:                               # (its files are all there: not one that is just being opened)
            try:
                return self._whose_read(self._whose_file())
            except FileNotFoundError:
                pass
        try:
            return self._whose_read(self._persons_file())
        except FileNotFoundError:
            # an open store without it, and no copy: a network where nobody was asked yet
            return {"controllers": {}} if whole and self.store.is_open() and not os.path.lexists(self.open_file) else None

    def _whose_copy(self):
        """The copy for a closed store, as the store has it now (each time it opens, and after a change)."""
        now = self._whose()
        if now is None:
            util.warn("control: whose the controllers are cannot be read: none has a role until an admin sets it again")
            return
        try:
            self._whose_copied(now)
        except (KiwiError, OSError) as e:
            util.warn("control: whose the controllers are was not copied for a closed store: %s" % e)

    def _whose_copied(self, now):
        if (now["controllers"] or now.get("roles") is not None) and not self.locked() and not os.path.isfile(self._whose_file()):
            util.write_text(self._whose_file(), json.dumps(now, sort_keys=True) + "\n", 0o600)     # (a store that came without it)
            self._sync_store()
        try:
            same = self._whose_read(self._persons_file()) == now
        except FileNotFoundError:
            same = False
        if not same:
            os.makedirs(self.dir, exist_ok=True)
            util.write_text(self._persons_file(), json.dumps(now, sort_keys=True) + "\n", 0o600)

    def _whose_put(self, change):
        """The record changed by `change(record)`, into the store and then into the copy; under self.lock. Entries of keys
        that are no controller's any more go with it. One that cannot be read starts anew, with the roles on."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        self._renew_if_due()
        path = self._whose_file()
        before = util.read_bytes(path) if os.path.isfile(path) else None
        got = self._whose()
        if got is None:
            # Repair of an old password network's record.
            if storeopen.mode(self.store, copy=True) != "password" or os.path.lexists(self.open_file):
                raise KiwiError("The controller records cannot be read.")
            got = {"roles": True, "controllers": {}}
        else:
            got = json.loads(json.dumps(got))
        change(got)
        if got.get("mode") == "accounts":
            self._account_keys(got)
            return
        sums = self._key_sums(got)
        got["controllers"] = {n: e for n, e in got["controllers"].items() if n in sums and sums[n] in (e.get("keys") or [])}
        try:
            util.write_text(path, json.dumps(got, sort_keys=True) + "\n", 0o600)
            self._sync_store()
        except (KiwiError, OSError):            # (not saved: as it was, so the store and what counts stay one)
            if before is None:
                os.remove(path)
            else:
                util.write_bytes(path, before, 0o600)
            raise
        self._whose_copy()

    def _key_sums(self, whose=None):
        """{controller: the sum of its key}."""
        return {n: self._key_sum(k) for n, k in (self._with_aside(whose) if whose is not None else self.controllers())}

    @staticmethod
    def _key_sum(key):
        return hashlib.sha256(str(key).encode()).hexdigest()

    # ---- only an admin's controller opens the secret store --------------------------------------------------------------
    # The network's data is encrypted for its recipients. A controller whose person is no admin is none of them: its key
    # is kept beside the record of whose it is, and proves it at each login (challenge), which needs no more.
    def _should_open(self, name, whose):
        """Is this controller a recipient of the network's data? None: not known now, it stays what it is."""
        from . import may
        if name in storemod.OWN_WAYS:
            return True
        if whose is None:
            return None
        if not self._role_counts(name, whose):
            return True
        person = self.controller_persons(whose).get(name) or ""
        if person == self.SHARED:
            return name in self.admin_here(whose)
        if person in ("", self.NOBODY):
            return False
        role = may.role_of_groups(self.role_groups().get(person) or [])
        if role == "admin" and not self.account_role(person):       # (an admin's, too old to count: the accounts do not answer)
            return None
        return role == "admin" if self._roles_read or person in self._roles_said else None

    def _follow_due(self):
        """([controllers that become recipients], [those that end being one], an interrupted change to finish?)."""
        whose = self._whose()
        ways = {n for n, _k in self.store.ways()}
        if whose and whose.get("mode") == "accounts":
            want = self._account_recipients(self._open_devices(whose), whose)
            return sorted(want - ways - set(storemod.OWN_WAYS)), sorted(ways - want), bool(whose.get("reseal"))
        add, drop = [], []
        for n, _k in self.controllers():
            want = self._should_open(n, whose)
            if want is True and n not in ways:
                add.append(n)
            elif want is False and n in ways:
                drop.append(n)
        return add, drop, bool((whose or {}).get("reseal"))

    def _twice(self):
        """Has a name two keys in the list of who opens the store? (A copy put there over SSH: replace takes none.)"""
        names = [n for n, _k in self.store.ways()]
        return len(set(names)) != len(names)

    def _keys_follow(self):
        """The recipients as the roles have it, under self.lock and with the store open: (added, dropped). The record says
        first what is under way, so a power cut in the middle is finished by the next tick."""
        add, drop, reseal = self._follow_due()
        if not (add or drop or reseal or self._twice()) or self._pushed():
            return [], []
        ways = self.store.ways()
        if "control" not in dict(ways):         # (a store this node could not open again)
            return [], []
        if self.network_mode() == "accounts":
            self._account_keys(self._whose(), rotate=bool(drop))
            return add, drop
        keys = dict(self.controllers())

        def under_way(got):
            got["reseal"] = True
            for n in drop:
                e = got["controllers"].setdefault(n, {})
                e.update(key=keys[n], keys=sorted(set(e.get("keys") or []) | {self._key_sum(keys[n])}))
        self._whose_put(under_way)
        if self._twice():
            for n in self.store.one_key_each(**({"control": storemod.public_of(self._key())} if self._key() else {})):
                self.audit("control", "the secret store had two keys for %s: one is left" % n)
            ways = self.store.ways()
        if add or drop:
            self.store.set_ways([(n, k) for n, k in ways if n not in drop] + [(n, keys[n]) for n in add])
        self._for_the_keys_now()

        def done(got):
            got.pop("reseal", None)
            now = {n for n, _k in self.store.ways()}
            for n, e in got["controllers"].items():
                if n in now:
                    e.pop("key", None)
        self._whose_put(done)
        return add, drop

    def keys_follow(self, wait=5):
        """After a change of a role, a person or a switch, and at every tick: the recipients follow. What cannot be done now
        (a job runs, the store is closed) the next tick does; until then the role refuses what the key would open."""
        if self.locked() or not self.store.exists():
            return
        if os.path.exists(self._opening_note):      # a folder or SSH wrote the files without going through the page
            self.reload_if_pushed(wait=False)
            if self.locked():
                return
        if self._opening_due() or self._opening_changed() or any(self._follow_due()) or self._twice():
            if not self.lock.acquire(timeout=wait):
                if os.path.lexists(self.open_file) and not self._opening_due():
                    self._mark_opening_due()
                return
            try:
                if self.locked() or self._pushed():
                    return
                if self._opening_changed():
                    self._renew_due = True
                self._renew_if_due()
                if self._renew_due:
                    return
                add, drop = self._keys_follow()
            finally:
                self.lock.release()
            for n in add:
                self.audit("control", "%s opens the secret store: an admin's controller" % n, host=n)
            for n in drop:
                self.audit("control", "%s does not open the secret store any more: not an admin's controller. What it saw before "
                                      "it knows" % n, host=n)
        if self._arm_due and self._key() and not 0 < self._arm_again - self.clock() <= self.ARM_AGAIN:
            self._arm_again = self.clock() + self.ARM_AGAIN
            try:
                self.arm_auto()
            except (KiwiError, OSError, subprocess.SubprocessError) as e:       # (what follows here does not wait for a Tang server)
                util.warn("control: automatic opening was not set up: %s" % e)
        self._boot_keys_follow()

    def _boot_keys_follow(self):
        """A controller that does not open the store has no key in the boot systems either (the unlock kit is an admin's)."""
        from . import config, unlock
        aside = {n for n, _k in self.controllers()} - {n for n, _k in self.store.ways()}
        if aside:
            for n in sorted(aside & set(unlock.controller_keys(config.Fleet.load(self.fleet_path)))):
                self.set_unlock_key(n, None, user="control")

    def _follow_now(self):
        """keys_follow right after a change here; what goes wrong is said, and tried again by the tick."""
        try:
            self.keys_follow()
        except (KiwiError, OSError, ValueError) as e:
            util.warn("control: who opens the secret store was not changed yet: %s" % e)
        self._allow_soon()

    _no_ones, _over_ids, _ids = frozenset(), frozenset(), {}      # (a Control made without its files, as some tests do)

    def controller_persons(self, whose=None):
        """{controller: account, "*" or "-"}; one that nobody was asked about yet is not in it."""
        return {n: p for n, (p, _e) in self._persons_kept(whose).items()}

    def _persons_kept(self, whose=None):
        """{controller: (whose it is, its entry)}. One of an account that is gone is nobody's at once, also before that is
        written (_nobodys)."""
        whose = whose or self._whose() or {"controllers": {}}
        sums = self._key_sums(whose) if whose["controllers"] else {}
        return {n: (self.NOBODY if sums[n] in self._no_ones else str(e["person"]), e) for n, e in whose["controllers"].items()
                if e.get("person") and n in sums and sums[n] in (e.get("keys") or [])}

    def roles_on(self, whose=None):
        """Do roles count for the controllers? From the first person on (set_person), until an admin turns them off
        (set_roles): also when no controller with a person is left. True while that cannot be read."""
        whose = whose or self._whose()
        return whose is None or whose.get("roles") is True

    def _role_counts(self, controller, whose):
        """Does its person's role count for this controller? For one that a login let in always (_let_in), else once roles do."""
        return self.roles_on(whose) or whose["controllers"].get(controller, {}).get("login") is True

    def whose_unknown(self):
        """Can it not be said now whose the controllers are (_whose: the store is closed and has no copy of it)?"""
        return self._whose() is None

    def persons_gone(self):
        """Do roles count while not one controller has a person? After a restore from a network backup without them
        (backup.roles_restored), or with a record that cannot be read: an admin sets them again on the page."""
        if self.locked():
            return False
        whose = self._whose()
        return self.roles_on(whose) and any(n not in storemod.OWN_WAYS for n, _k in self.controllers()) \
            and not (whose and self.controller_persons(whose))

    def set_roles(self, on, user="admin", by_controller=False):
        """The controllers' roles on or off. Off: every controller is an admin, whoever's it is; the persons stay, for the
        audit log. `by_controller`: `user` is a controller, which must stay an admin by it."""
        if on and not self.has_accounts():
            raise KiwiError("roles need the Accounts app: an account's groups give them")
        if on:
            self._roles_known()
        with self._changing_controllers(), self.lock:
            if not on and self.network_mode() == "accounts":
                raise KiwiError("Keep controller roles on when admins use accounts.")
            whose = self._whose()
            if whose is not None and whose.get("roles") is bool(on):
                return
            if on and by_controller and user not in storemod.OWN_WAYS:
                self._stays_admin(user, self.controller_persons(whose).get(user))
            self._whose_put(lambda got: got.update(roles=bool(on)))
        self._roles_said_on(user, on)
        self._follow_now()

    def _roles_known(self):
        """The accounts' roles read once, for a network that never did: roles are about to count for the controllers."""
        self.role_groups()
        if not self._roles_read:
            try:
                self.roles_read()
            except KiwiError as e:
                util.warn("control: the accounts' roles were not read: %s" % e)

    def _stays_admin(self, controller, person):
        """KiwiError when this controller would be no admin once roles count: nobody locks themselves out."""
        if person in (None, "", self.NOBODY, self.SHARED) or self.account_role(person) != "admin":
            raise util.NamedError("first-person", "%s would have no admin role after this: set its person to an account in admins "
                                                  "first, or do this on the control page" % controller)

    def person_of(self, controller):
        """The account behind what a controller does now, or "". Never for the page's own users (the network password's
        login is "admin": a controller of that name would lend it its person)."""
        said = DONE_FOR.get()
        if said and said[0] == controller:
            return said[1]
        if controller in OWN_USERS or str(controller).startswith("account:") or emergencylogin.is_one(controller):
            return ""
        person = self.controller_persons().get(controller) or ""
        return SAID_PERSON.get() if person == self.SHARED else "" if person == self.NOBODY else person

    @contextlib.contextmanager
    def done_for(self, user, person):
        """What `user` does in this block is done for `person` ("": nobody), in the audit log and in the jobs it starts."""
        token = DONE_FOR.set((user, person or ""))
        try:
            yield
        finally:
            DONE_FOR.reset(token)

    def cred_reset(self):
        """The network password and the recovery key both lost (credreset.py)."""
        return self._cred_reset

    def offboarding(self):
        """A person who managed the network leaves (offboard.py)."""
        from . import offboard
        return offboard.Offboarding(self)

    def set_person(self, controller, person, user="admin", by_controller=False):
        """Whose a controller is, from now on: what the audit log has of it before stays as it was. `by_controller`:
        `user` is a controller (whatever it is called), not the page's login."""
        person = str(person or "").strip().lower()
        if controller not in dict(self.controllers()) or controller in OWN_USERS:
            raise util.NamedError("no-such-controller", "no such controller: %s" % controller)
        if person not in ("", self.SHARED, self.NOBODY) and not PERSON.fullmatch(person):
            raise KiwiError("a person is an account's name")
        who = self.person_of(user)          # (before the write: whose the asking controller is now)
        if person not in ("", self.NOBODY):
            self.join_logins.may_bring(user)
        gives = person not in ("", self.NOBODY) and self.has_accounts()
        if gives and not self.roles_on():
            self._roles_known()
        with self._changing_controllers(), self.lock:
            if person not in ("", self.NOBODY):
                self.join_logins.may_bring(user, ask=False)
            whose = self._whose()
            # the first person turns the roles on; not without the accounts app, whose groups give them: the audit log
            # names the person then, and every controller stays an admin
            first = gives and whose is not None and whose.get("roles") is None
            # nobody says whose their own controller is: one that made itself somebody else's was no longer its
            # person's when that person was offboarded, and the audit log named the other one (22 Dec 2026)
            mine = "" if whose is None else self.controller_persons(whose).get(controller) or ""
            if user == controller or (mine not in ("", self.SHARED, self.NOBODY) and mine in (who, str(user)[8:] if str(user).startswith("account:") else "")):
                raise KiwiError("This is your own controller: another admin sets whose it is.")
            if first and by_controller and user not in storemod.OWN_WAYS:
                self._stays_admin(user, None)
            if whose is not None and mine == person and not first:
                return

            sums = self._key_sums()

            def change(got):
                was = got["controllers"].pop(controller, None) or {}
                stays = {k: was[k] for k in ("key", "device", "login") if k in was}      # (its key and its phone's place are not the person's)
                if person or stays:
                    got["controllers"][controller] = dict(stays, keys=[sums[controller]], **({"person": person} if person else {}))
                if self._ids.get(person):       # (the account itself: the next one of this name is somebody else)
                    got["controllers"][controller]["id"] = self._ids[person]
                if first:
                    got["roles"] = True
            self._whose_put(change)
            self._no_ones.discard(sums[controller])
        if person not in ("", self.SHARED, self.NOBODY) and person not in self._ids:
            self._roles_looked = 0              # (its id with the next look at the accounts: _persons_ids)
        self._person_said(user, controller, person, who)
        if first:
            self.audit(user, "controllers' roles on", person=who)
        self._follow_now()

    # ---- a shared controller where admins work (docs/design/controllers.md, Roles) --------------------------------
    # What a shared controller names is its own word, so an account named there is an operator at most. A computer that
    # admins share keeps their role where an admin said so: a switch per shared controller, off until then.
    def admin_here(self, whose=None):
        """The shared controllers an admin switched "Admin here" on for: {names}. In the record of whose they are, so
        another person or another key ends it."""
        whose = whose or self._whose() or {"controllers": {}}
        return {n for n, p in self.controller_persons(whose).items() if p == self.SHARED and whose["controllers"][n].get("admin") is True}

    def set_admin_here(self, controller, on, user="admin", asked_by=None):
        """"Admin here" of a shared controller. On: the account it names has its own role in full; off: operator at
        most (may.SHARED_MOST). `asked_by`: the controller whose token the request came with (None: the page's login
        alone); never the one it is for, which would say so of itself."""
        if controller not in dict(self.controllers()) or controller in storemod.OWN_WAYS:
            raise util.NamedError("no-such-controller", "no such controller: %s" % controller)
        if self.controller_persons().get(controller) != self.SHARED:
            raise KiwiError("%s is not a shared controller: its person's role counts there" % controller)
        if asked_by == controller:
            raise util.NamedError("not-itself", "Admin here is set from another controller or on the control page, not on %s "
                                                "itself" % controller)
        with self._changing_controllers(), self.lock:
            if self.controller_persons().get(controller) != self.SHARED or (controller in self.admin_here()) == bool(on):
                return
            self._whose_put(lambda got: got["controllers"][controller].update(admin=bool(on)))
        self.audit(user, "%s: admin here %s" % (controller, "on" if on else "off"))
        self._follow_now()

    def _let_in(self, name, key, meta=None, person="", asked=""):
        """A new controller's key, under self.lock. Once roles count it has no person yet, so its key proves it and opens
        nothing until an admin sets one; before that it is an admin's, a recipient of the network's data. `meta`: its
        invite's; a phone's code names the phone's own place on the VPN, kept from here on (_own_new). `person`: whose login let
        it in (joinlogin.py). It has that person's role from here on, also where roles do not count for the others. `asked`: the
        name it asked with, kept where it got another one."""
        from . import may
        entry = {"keys": [self._key_sum(key)]}
        if person:
            entry.update(person=person, login=True, **({"id": self._ids[person]} if self._ids.get(person) else {}),
                         **({"asked": asked} if asked and asked != name else {}))
            if not self._ids.get(person):
                self._roles_looked = 0          # (its id with the next look at the accounts: _persons_ids)
        if self.roles_on() or (person and may.role_of_groups(self.role_groups().get(person) or []) != "admin"):
            entry["key"] = key
        else:
            if dict(self.store.ways()).get(name) != key:        # (its second try, after a save that failed)
                self.store.add(name, key)
            self._for_the_keys_now()
        if (meta or {}).get("tunnel"):
            entry["device"] = self._own_new(meta)
        if len(entry) > 1:
            self._whose_put(lambda got: got["controllers"].update({name: entry}))

    # ---- a phone's own place on the VPN (docs/design/phone-vpn.md) -----------------------------------------------------
    # The phone's code is an admin's yes to one place on the VPN: the name, the group, the tunnel and whether the person may
    # change the tunnel. It stays with the controller, so that a phone whose person is no admin makes that place itself, reads
    # its configuration and nothing else of the devices.
    OWN_FOR = 3600          # seconds from the join's yes in which the phone makes its place

    def _own_new(self, meta):
        """{name, group, tunnel: "full" or "split", tunnel_choice, until}; and once the phone made it `key`, its public key."""
        return {"name": str(meta["as"]), "group": str(meta.get("group") or ""), "tunnel": meta["tunnel"],
                "tunnel_choice": bool(meta.get("tunnel_choice")), "until": int(self.clock()) + self.OWN_FOR}

    def own_device(self, controller, whose=None):
        """The record of this controller's own phone, or None."""
        whose = whose or self._whose()
        e = ((whose or {}).get("controllers") or {}).get(controller) or {}
        sums = self._key_sums() if e.get("device") else {}
        return dict(e["device"]) if e.get("device") and sums.get(controller) in (e.get("keys") or []) else None

    @staticmethod
    def device_removed(fleet, name):
        """enroll --remove can run without this page. End the phone's invitation too, just as remove_device
        does. Keep the controller, its person and the choices an admin made for it."""
        for path in ("secrets/" + Control.WHOSE, "control/controller-persons.json"):
            path = fleet.resolve_path(path)
            if not util.there(path):
                continue
            got = Control._whose_read(path)
            if got is None:
                raise KiwiError("Could not read the controllers in %s." % os.path.basename(path))
            changed = False
            for entry in got["controllers"].values():
                device = entry.get("device") or {}
                if device.get("name") == name and ("key" in device or device.get("until")):
                    device.pop("key", None)
                    device["until"] = 0
                    changed = True
            if changed:
                util.write_text(path, json.dumps(got, sort_keys=True) + "\n", 0o600)

    def _own_put(self, name, **changes):
        """The records of the device `name`, changed (None: that key goes), under self.lock."""
        def change(got):
            for e in got["controllers"].values():
                if (e.get("device") or {}).get("name") == name:
                    e["device"].update(changes)
                    e["device"] = {k: v for k, v in e["device"].items() if v is not None}
        if any((e.get("device") or {}).get("name") == name for e in (self._whose() or {"controllers": {}})["controllers"].values()):
            self._whose_put(change)

    def waits_for_person(self, controller):
        """Has nobody said yet whose this controller is? (Then it has no role; "nobody's" is an answer.)"""
        whose = self._whose()
        return whose is not None and not self.controller_persons(whose).get(controller)

    def may_own(self, controller, method, path, name=""):
        """What a controller without the role for it may do with its own phone all the same (may.OWN); the group, the key and the
        tunnel of a new one: add_own_device."""
        if path in ("/api/controllers", "/api/controllers/{name}"):
            mine = self.controller_persons().get(controller) or ""
            return mine not in ("", self.SHARED, self.NOBODY) and bool(self.role_of(controller, controller=True)) and (
                method == "GET" or self.theirs(controller, name))
        own = self.own_device(controller)
        if own is None:
            return False
        role, waits = self.role_of(controller, controller=True), self.waits_for_person(controller)
        if path == "/api/watch":
            return waits and bool(own.get("key")) and own["name"] in self.devices()
        if method == "POST":
            return bool(role or waits) and self.clock() <= own.get("until", 0)
        if method == "DELETE":
            from . import addone
            return bool(role or waits) and name == addone.bootstrap_name(own["name"])
        if name != own["name"] or not own.get("key") or not (role or waits):
            return False
        return method == "GET" or (method == "PUT" and own.get("tunnel_choice") is True)

    def theirs(self, controller, name, kept=None):
        """Is `name` a device that a login let in, of the very person `controller` belongs to? By the record of whose they are: at a shared
        one the account that is named there owns nothing. `kept`: that record (_persons_kept), read once for a list."""
        kept = self._persons_kept() if kept is None else kept
        (mine, a), (its, b) = (kept.get(n, ("", {})) for n in (controller, name))
        return mine == its and mine not in ("", self.SHARED, self.NOBODY) and b.get("login") is True and \
            not (a.get("id") and b.get("id") and a["id"] != b["id"])

    def may_split(self, controller, name):
        """May this controller change the tunnel of the device? An admin's any; else its own, where its record allows it."""
        from . import may
        return may.allows(self.role_of(controller, controller=True), "settings") or self.may_own(controller, "PUT", "/api/devices/{name}", name)

    def add_own_device(self, controller, name, group, split, public_key, admin):
        """The phone's own place, made with the key the phone made: {config, split}, or None when this is not the place of its
        record. Asked again with the same key (an answer that got lost), the same answer. `admin`: its role lets it add any
        device; it chooses the tunnel. For who is none the record does: the group, and the tunnel unless the person may
        change it."""
        with self._own_lock:
            own = self.own_device(controller)
            if own is None or name != own["name"] or not public_key or (group and group != own["group"] and not admin):
                return None
            there = name in self.devices()
            if there:
                if own.get("key") != public_key or not self._own_made(name):
                    raise util.NamedError("device-exists", "a device called %s exists already" % name)
                got = self.device_info(name)
                return {"config": got["config"], "split": got["split"]}
            if not admin and not own.get("tunnel_choice"):
                split = own["tunnel"] == "split"
            from . import config as configmod
            # The enrolment process takes the same lock. Leave the key on record before handing over to it.
            with self.lock, configmod.vpn_lock(self.fleet_path):
                self._own_put(name, key=public_key)
            try:
                config = self.add_device(name, group or own["group"], controller, split=split, public_key=public_key)
            except Exception:
                if name not in self.devices() or not self._own_made(name):
                    with self.lock:
                        self._own_put(name, key=None)
                raise
            if config:
                with self.lock:
                    self._own_put(name, tunnel="split" if split else "full")
            return {"config": config, "split": split}

    def _own_made(self, name):
        """Does the device carry a key made on the phone? (Not one that somebody else added under this name meanwhile.)"""
        from . import wgconf
        return wgconf.own_key(self.device_config(name) or "")

    def drop_own_join(self, controller, name):
        """The phone's one-time place on the VPN, taken off by the phone; gone already is as good."""
        if self.place_anywhere(name):
            self.remove_device(name, controller)
        self._phone_code_drop(name)

    def set_tunnel_choice(self, name, on, user="admin"):
        """May the person of this phone change its tunnel? An admin's choice; an admin's own phone always may."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        with self.lock:
            has = [e["device"] for e in (self._whose() or {"controllers": {}})["controllers"].values() if (e.get("device") or {}).get("name") == name]
            if not has:
                raise util.NamedError("no-such-device", "there is no controller's own device called %s" % name)
            if all(bool(d.get("tunnel_choice")) == bool(on) for d in has):
                return
            self._own_put(name, tunnel_choice=bool(on))
        self.audit(user, "%s: the person may %s" % (name, "change its tunnel" if on else "not change its tunnel"))

    def persons_over(self, names, ids=()):
        """These accounts are deleted, or new: the controllers of who had the name are nobody's from now on, so that the next
        person of that name does not lend them a role. `ids`: the deleted accounts this is for, each only once (a later
        person of the name keeps theirs)."""
        self._nobodys(c for c, (p, _e) in self._persons_kept().items() if p in set(names))
        self._over_ids.update(ids)
        for n in names:
            self._ids.pop(n, None)
        if self.accounts_been() & set(names):           # (the next person of that name has not logged in)
            self._password_put(lambda kept, been: kept.update(been=been - set(names)))
        return self._nobodys_put()

    def _nobodys(self, controllers):
        """These controllers are nobody's, at once: a job that runs holds the lock, and the record is written after it
        (_nobodys_put, tried at every tick)."""
        controllers = set(controllers)
        if controllers:
            self._no_ones.update(s for c, s in self._key_sums().items() if c in controllers)

    def _nobodys_put(self, wait=5):
        """What _nobodys said, into the record: the controllers it was written for."""
        whose = self._whose()
        if whose is None or self.locked():
            if self._no_ones and os.path.lexists(self.open_file):
                self._mark_opening_due()
            return []
        # (said by one look while another one wrote it: nothing is due any more, and nothing is left to keep)
        written = {c for c, e in whose["controllers"].items() if e.get("person") == self.NOBODY} if self._no_ones else ()
        if written:
            self._no_ones.difference_update(s for c, s in self._key_sums().items() if c in written)

        def due():
            now = self._whose() or {"controllers": {}}
            return sorted(c for c, (p, e) in self._persons_kept(now).items() if p == self.NOBODY != e["person"]), \
                self._over_ids - set(now.get("over") or [])
        if not any(due()):
            return []
        if not self.lock.acquire(timeout=wait):
            if os.path.lexists(self.open_file):
                self._mark_opening_due()
            return []
        try:
            self._renew_if_due()
            hers, new = due()
            if hers or new:
                self._whose_put(lambda got: self._forget_persons(got, hers, new))
                self._no_ones.difference_update(s for c, s in self._key_sums().items() if c in hers)
        except (KiwiError, OSError):
            if os.path.lexists(self.open_file):
                self._mark_opening_due()
            raise
        finally:
            self.lock.release()
        for c in hers:
            self._person_said("control", c, self.NOBODY, "")
        return hers

    def _forget_persons(self, got, names, ids):
        for c in names:
            got["controllers"][c]["person"] = self.NOBODY
            got["controllers"][c].pop("id", None)
        got["over"] = sorted(set(got.get("over") or []) | ids)

    def _persons_gone(self):
        """The accounts that were deleted elsewhere (the command line, a directory, the accounts app itself), as the last
        look at them says (people.look); and what waited for the lock."""
        from . import fleetstate
        gone = (fleetstate.read(self.fleet_dir).get("people") or {}).get("gone") or {}
        done = set((self._whose() or {}).get("over") or []) | self._over_ids
        new = {i: e.get("name") for i, e in gone.items() if isinstance(e, dict) and e.get("why") == "deleted" and i not in done}
        self.persons_over(set(new.values()), new)

    def _persons_ids(self, ids):
        """`ids` {account: its id}, as just read with the roles. A controller whose person's name is another account's by
        now is nobody's, however the first one went (erased, deleted with Kanidm's own tool, renamed); one whose person's
        id is not kept yet gets it, when no job holds the lock."""
        self._ids = ids
        kept = {c: (p, e.get("id")) for c, (p, e) in self._persons_kept().items() if p in ids}
        self._nobodys(c for c, (p, i) in kept.items() if i and i != ids[p])
        self._nobodys_put(wait=0)
        if any(not i for _p, i in kept.values()) and not self.locked() and self.lock.acquire(timeout=0):
            try:
                def change(got):
                    for c, (p, i) in kept.items():
                        e = got["controllers"].get(c) or {}
                        if not i and e.get("person") == p and not e.get("id"):
                            e["id"] = ids[p]
                self._whose_put(change)
            finally:
                self.lock.release()

    def _person_said(self, user, controller, person, who=None):
        self.audit(user, "%s: %s" % (controller, {"": "person not set", self.SHARED: "shared, by the account logged in",
                                                  self.NOBODY: "nobody's"}.get(person, "%s's" % person)), person=who)

    def _roles_said_on(self, user, on):
        self.audit(user, "controllers' roles %s" % ("on" if on else "off: every controller is an admin"))

    def join(self, code, name, key, address="?", client=""):
        """A computer joins with an invite. The invite is the owner's yes: it was made on the
        page by someone logged in, works once and for fifteen minutes. Returns the name it got
        (a taken one gets a number), or None. A wrong code costs its source a wait before its next try is looked
        at (2, 4, 8 … seconds, up to fifteen minutes); the invites stay, whoever sends wrong codes."""
        with self.lock.turn(self._join_lock):     # (in line: it may wait behind one that waits for a job)
            return self._join(code, name, key, address, client)

    def _join(self, code, name, key, address, client):
        now = self.clock()
        self._joins = {h: j for h, j in self._joins.items() if j["expires"] >= now}
        self._joins_used = {h: j for h, j in self._joins_used.items() if j["expires"] >= now}
        self._join_tries = {a: t for a, t in self._join_tries.items() if t["until"] > now - self.JOIN_BACKOFF}
        if not (self._joins or self._joins_used or (self.join_approval and self._waiting)) or self.locked():
            return None
        tried = self._join_tries.get(address)
        if tried and tried["until"] > now:          # too soon after a wrong code from there: not even looked at
            self.audit("?", "join refused: too soon after a wrong controller invite", address=address)
            return None
        h = hashlib.sha256((code or "").strip().encode()).hexdigest()
        hit = next((k for k in list(self._joins) if hmac.compare_digest(k, h)), None)
        again = None if hit else self._join_again(h, key)
        if again:
            # a used code with the key it was used with: the answer that did not reach the device (it gave up waiting behind
            # a job, or its connection broke), and nothing else: never a second controller (backlog 547)
            self._join_tries.pop(address, None)
            self.audit(again, "asked again with its used controller invite", address=address)
            return again
        if not (self._joins or (self.join_approval and self._waiting)):
            return None                             # (a used code with another key, and no invite out: as before)
        if hit is None and self.join_approval:
            # the same code a second time while its first join waits: a second request beside it, both marked (the
            # one clear sign of a code somebody else has)
            self._waiting_sweep()
            same = [w for w in self._waiting.values() if hmac.compare_digest(w["code"], h)]
            if same:
                if not storemod.is_public(key) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,27}", name or same[0]["meta"].get("as") or ""):
                    return None
                return self._join_wait(same[0], h, name or same[0]["meta"].get("as") or "", key, address, client, same)
        if hit is None:
            n = (tried or {}).get("n", 0) + 1
            self._join_tries[address] = {"n": n, "until": now + min(self.JOIN_BACKOFF, 2 ** n)}
            self.audit("?", "join refused: wrong controller invite", address=address)
            return None
        if self.join_logins.stops(self._joins[hit].get("person")):       # (Not me: withdrawn once this lock is free, void already)
            return None
        meta = self._joins[hit]["meta"]
        name = name or meta.get("as") or ""
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,27}", name or "") or not storemod.is_public(key):
            return None
        other = storemod.kind_error(key, self.store.pq())
        if other:                               # the invite stays: an updated computer uses it
            self.audit("?", "join refused: a controller key of the other kind", address=address)
            raise storemod.KindError(other)
        taken = dict(self.controllers())
        inside = self._joins[hit].get("in")     # (name, key): let in with it a moment ago, and that was not saved
        if inside and inside[1] != key:
            return None
        if key in taken.values() and not inside:
            return None
        if self.join_approval:
            invite = self._joins.pop(hit, None)     # used: a second try with it waits beside this one
            if invite is None:                      # (withdrawn this moment)
                return None
            self._join_tries.pop(address, None)
            asked = self._join_wait({"invite": invite.get("id"), "expires": invite["expires"], "meta": meta,
                                     "by": invite.get("by"), "person": invite.get("person")}, h, name, key, address, client)
            if asked:
                self._joins_used[hit] = {"name": asked, "key": key, "expires": invite["expires"]}
            return asked
        name = inside[0] if inside else name
        base, n = name, 2
        asking = self.join_logins.names()
        while not inside and (name in taken or name in OWN_USERS or name in asking):      # (admin: the page's login in the audit log; it gets a number too)
            name, n = "%s-%d" % (base, n), n + 1
        invite = self._joins.pop(hit, None)     # used
        if invite is None:                      # (withdrawn this moment)
            return None
        self._join_tries.pop(address, None)
        try:
            with self.lock:
                self._let_in(name, key, meta)
                # what it is, where that is known: a phone's QR code or the Kiwi app says so, Kiwi Server says so
                self.note_kind(name, "phone" if meta.get("bootstrap") or client == "kiwi-app" else
                               "computer" if client == "kiwi-server" else "")
        except (KiwiError, OSError):
            # not let in, or not saved: its code counts on, and for this key alone once that is in
            self._joins[hit] = dict(invite, **({"in": (name, key)} if key in dict(self.controllers()).values() else {}))
            raise
        self._joins_used[hit] = {"name": name, "key": key, "expires": invite["expires"]}
        self.audit(name, "joined as controller with a controller invite", address=address)
        if meta.get("bootstrap"):               # a phone: its one-time VPN key goes an hour from now
            self._phone_code_put(meta["bootstrap"], until=self.clock() + 3600, joined=name)
        return name

    def _join_again(self, code, key):
        """The name a used invite gave this key, while that still holds: a controller with this key, or its request that waits
        for a yes with it (then the answer is that it waits, as the first one was). None for anything else: another key, a
        controller that was removed or is being offboarded, a name another key has now, a request refused or gone."""
        used = next((j for h, j in self._joins_used.items() if hmac.compare_digest(h, code)), None)
        if used is None or not hmac.compare_digest(used["key"].encode(), (key or "").encode()):
            return None
        name = used["name"]
        if name in self.barred()[0]:
            return None
        if dict(self.controllers()).get(name) == key:
            return name
        w = self._waiting.get(name)
        return name if w is not None and w["key"] == key else None

    # ---- a new controller waits for a yes (docs/design/controllers.md, "A device that is in says yes") -------------
    def _join_wait(self, first, code, name, key, address, client, same=()):
        """A join request on hold: its name (numbered where taken or waiting). `first`: the invite's {invite, expires,
        meta}, or the waiting request whose code this is again (`same`: all of those)."""
        if key in dict(self.controllers()).values() or any(w["key"] == key for w in self._waiting.values()):
            return None
        taken = set(dict(self.controllers())) | set(self._waiting) | set(OWN_USERS) | self.join_logins.names()
        base, n = name, 2
        while name in taken:
            name, n = "%s-%d" % (base, n), n + 1
        now = self.clock()
        fp = storemod.fingerprint(key)
        self._refused.pop(name, None)           # (an earlier no to this name was another request's)
        self._waiting[name] = {"name": name, "key": key, "fingerprint": fp, "invite": first.get("invite"), "since": int(now),
                               "from": address, "again": bool(same), "code": code, "expires": first["expires"],
                               "meta": dict(first.get("meta") or {}), "client": client,
                               # whose invite it came with: it ends with that person's invites (withdraw_invites_of)
                               "by": first.get("by"), "person": first.get("person")}
        for w in same:
            w["again"] = True
        self.audit("?", "asks to manage the network%s" % (", with a controller invite that was used already" if same else ""),
                   host=name, hosts=[name] + [w["name"] for w in same], address=address, fingerprint=fp)
        return name

    def _waiting_sweep(self):
        """Requests nobody answered within their invite's time: gone, and said ("odd")."""
        now = self.clock()
        for name, w in list(self._waiting.items()):
            if w["expires"] < now:
                self._waiting.pop(name, None)       # (then unknown to its device: nobody said no)
                self.audit("control", "join request not answered", host=name, hosts=[name], fingerprint=w["fingerprint"])
        self._refused = {n: t for n, t in self._refused.items() if t >= now}

    def join_state(self, name):
        """For the joining device's poll (hello): ("waits", fingerprint), ("refused", None), or None (allowed, or unknown)."""
        self._waiting_sweep()
        w = self._waiting.get(name or "")
        if w is not None:
            return "waits", w["fingerprint"]
        if (name or "") in self._refused and name not in dict(self.controllers()):
            return "refused", None
        said = self.join_logins.standing(name or "")
        return said if said and name not in dict(self.controllers()) else None

    def waiting_fingerprint(self, name):
        w = self._waiting.get(name or "")
        return w["fingerprint"] if w else (self.join_logins.standing(name or "") or ("", None))[1]

    def joining(self):
        """[{name, fingerprint, invite, since, from, again}]: the requests that wait for a yes, oldest first."""
        self._waiting_sweep()
        return [{k: w[k] for k in ("name", "fingerprint", "invite", "since", "from", "again")}
                for w in sorted(self._waiting.values(), key=lambda w: w["since"])]

    def answer_join(self, name, allow, user="admin", fingerprint=None):
        """A controller says yes or no to a request. Yes: the key joins the secret store, as a join did before; the other
        requests with the same code are refused. `fingerprint`: of the key that was shown there; for another one nothing is done.
        Returns the name."""
        with self.lock.turn(self._join_lock):     # (in line: it may wait behind one that waits for a job)
            return self._answer_join(name, allow, user, fingerprint)

    def _answer_join(self, name, allow, user, fingerprint):
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        self._waiting_sweep()
        w = self._waiting.get(name or "")
        if w is None:
            raise KiwiError("nobody asks as %s now" % name)
        if allow and fingerprint and fingerprint != w["fingerprint"]:
            raise KiwiError("%s asks with another key now, with the fingerprint %s: compare it again" % (name, w["fingerprint"]))
        if allow and self.join_logins.stops(w.get("person")):       # (its invite's maker: Not me. Withdrawn in a moment)
            raise KiwiError("nobody asks as %s now" % name)
        self._waiting.pop(name)
        if not allow:
            self._refused[name] = self.clock() + 900
            self.audit(user, "refused %s, who asked to manage the network" % name, host=name, fingerprint=w["fingerprint"])
            if w["meta"].get("bootstrap") and not any(o["code"] == w["code"] for o in self._waiting.values()):
                self._phone_code_put(w["meta"]["bootstrap"], until=self.clock())        # its one-time VPN key ends
            return name
        other = storemod.kind_error(w["key"], self.store.pq())
        if other:
            raise storemod.KindError(other)
        try:
            with self.lock:
                self._let_in(name, w["key"], w["meta"])
                self.note_kind(name, "phone" if w["meta"].get("bootstrap") or w["client"] == "kiwi-app" else
                               "computer" if w["client"] == "kiwi-server" else "")
        except (KiwiError, OSError):
            self._waiting[name] = w             # (it goes on waiting for its yes)
            raise
        self.audit(user, "allowed %s to manage the network" % name, host=name, fingerprint=w["fingerprint"])
        self.audit(name, "joined as controller with a controller invite", address=w["from"])
        if w["meta"].get("bootstrap"):          # a phone: its one-time VPN key goes an hour from now
            self._phone_code_put(w["meta"]["bootstrap"], until=self.clock() + 3600, joined=name)
        for o in [o for o in self._waiting.values() if o["code"] == w["code"]]:
            self._waiting.pop(o["name"], None)
            self._refused[o["name"]] = self.clock() + 900
            self.audit(user, "refused %s: another request with the same controller invite was allowed" % o["name"],
                       host=o["name"], fingerprint=o["fingerprint"])
        return name

    def audit_later(self, user, what, **more):
        """audit for a line that others hear of (odd): when the disk takes none now, the loop writes it as soon as it does (_say_owed)."""
        try:
            self.audit(user, what, **more)
        except OSError as e:
            util.warn("control: Activity takes the line later (%s): %s" % (e, what))
            self._owed.append((user, what, more))

    def _say_owed(self):
        while self._owed:
            user, what, more = self._owed[0]
            self.audit(user, what, **more)
            self._owed.pop(0)

    def told_of_removal(self, name, user):
        """Whose device `name` was, and the others of that person by their keys' sums, for the line in the audit log: they hear of it (odd).
        A device that joins later was not there."""
        persons, sums = self.controller_persons(), self._key_sums()
        whose = persons.get(name) or ""
        if whose in ("", self.SHARED, self.NOBODY):
            return {}
        return {"whose": whose, "others": sorted(sums[n][:16] for n, p in persons.items() if p == whose and n not in (name, user) and n in sums)}

    def hears_removal(self, who, e):
        """Does the controller `who` hear of the removal in the line `e`? The person's other devices of then that are still in and have a role;
        where there is none, the admins' controllers. A device alone could otherwise take out every other one unheard."""
        persons, sums, out = self.controller_persons(), self._key_sums(), self.barred()[0]
        there = [n for n, p in persons.items() if p == e.get("whose") and (sums.get(n) or "")[:16] in (e.get("others") or ()) and n not in out
                 and self.role_of(n, controller=True, kept=True)]
        return who in there if there else self.role_of(who, controller=True, kept=True) == "admin"

    @staticmethod
    def removal_words(name, e):
        user, person = str(e.get("user") or ""), str(e.get("person") or "")
        by = "" if user in ("", "control") else " by %s" % user[8:] if user.startswith("account:") else " with the network password" if user == "admin" \
            else " by an emergency login" if emergencylogin.is_one(user) else " by %s, on %s" % (person, user) if person else ", on %s" % user
        return "%s was removed from this network%s." % (name, by)

    def remove(self, name, user="admin", own=False, told=False):
        """Its key leaves the store: it reads nothing newer. What it read before, it knows
        (design/controllers.md, Rotation). `own`: `user` may only because it is their own (theirs), which counts until it is done. `told`: it was
        refused before, while the store was closed, and that was told. What is said beside "removed": the machines that are away and whose
        boot system still has its SSH key, or ""."""
        from . import unlock
        if name == user and user not in OWN_USERS:      # (the page's own login is called admin, and so may a controller be: web.py asks which)
            raise KiwiError("that is the computer asking: remove it from another one")
        if name == "control":
            raise KiwiError("that is the control node's own key in the secret store: a new password replaces it (Controllers)")
        if name == "recovery":          # (the page hides it and /api refused it; the form's address took it: scan of 20 Dec 2026)
            raise KiwiError("the recovery key cannot be removed: make a new one, which replaces it")
        if name == storemod.EMERGENCY:
            raise KiwiError("the emergency key is not removed here: new parts replace it (Recovery plan, Emergency recovery)")
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        with self._changing_controllers(), self.lock:
            if own and not self.may_own(user, "DELETE", "/api/controllers/{name}", name):       # (another one has the name by now, or a role ended)
                raise util.NamedError("not-yours", "%s is not yours any more." % name)
            hear = {} if told else self.told_of_removal(name, user)
            device = (self.own_device(name) or {}).get("name") or ""        # (before its records go)
            accounts = self.network_mode() == "accounts"
            if accounts:
                self._renew_if_due()
                if name not in dict(self.controllers()):
                    raise util.NamedError("no-such-controller", "no such controller: %s" % name)
                whose = self._whose()
                if whose is None:
                    raise KiwiError("The controller records cannot be read.")
                whose["controllers"].pop(name, None)
                self._account_keys(whose, remove=name)
            elif name in dict(self.store.ways()):
                util.write_text(self._keys_note, "", 0o600)     # (a cut before the fleet files follow: the next opening does it)
                self.store.remove(name)
                self._for_the_keys_now()
            elif name not in dict(self.controllers()):
                raise util.NamedError("no-such-controller", "no such controller: %s" % name)
            full = None
            try:
                if name in self.controller_kinds():
                    self.note_kind(name)
                if not accounts:
                    self._whose_put(lambda got: got["controllers"].pop(name, None))      # (another of this name is asked about anew)
            except OSError as e:        # (a full disk. Its key is out: the rest goes on, and whoever hears of that by the line below hears of it)
                full = e
        still = ""
        try:                            # its SSH key leaves every boot system too (the unlock kit)
            still = unlock.still_in(self.set_unlock_key(name, None, user=user, device=device))
        except (KiwiError, OSError, ValueError) as e:
            util.warn("control: the unlock key of %s was not removed: %s" % (name, e))
        self.audit_later(user, "removed controller %s: %sit gets nothing new; what it saw before it knows (Recovery plan: "
                               "Controller lost)" % (name, still[:1].lower() + still[1:] + "; " if still else ""), **hear, **({"told": True} if told else {}))
        self._joins_used = {h: j for h, j in self._joins_used.items() if j["name"] != name}     # (its invite answers no more)
        if full:
            raise full
        with self._watch_lock:          # its watch token: gone from watch.json, not only refused (watch_of)
            got = self._watch_load()
            if got.pop(name, None) is not None:
                util.write_text(self._watch_file(), json.dumps(got, sort_keys=True), 0o600)
        return still

    @staticmethod
    def capabilities(can):
        words = []
        if isinstance(can, list):
            for word in can:
                if isinstance(word, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,31}", word) and word not in words:
                    words.append(word)
                    if len(words) == 8:
                        break
        return words

    def controller_logins(self):
        """A reissued name with a different key has never logged in."""
        keys = self._key_sums()
        return {n: dict(at=r["at"], can=self.capabilities(r.get("can"))) for n, r in self._controller_logins.items()
                if n in keys and isinstance(r, dict) and r.get("key") == keys[n] and type(r.get("at")) in (float, int)}

    def _note_controller_login(self, name, key, at, can):
        with self._login_book:
            previous = self._controller_logins.get(name)
            if isinstance(previous, dict) and previous.get("key") == self._key_sum(key) and type(previous.get("at")) in (float, int) \
                    and at <= previous["at"] <= self.clock():
                return
            self._controller_logins = {**self._controller_logins, name: dict(at=at, key=self._key_sum(key), can=can)}
            self._logins_dirty = True

    def save_controller_logins(self):
        """Called in a worker after the request, never wait on the disk on the event loop."""
        if not self._logins_dirty:
            return
        with self._login_write:
            with self._login_book:
                if not self._logins_dirty:
                    return
                current = self._controller_logins
                self._logins_dirty = False
            try:
                util.write_text(self._login_file, json.dumps(current), 0o600)
            except OSError as e:
                self._logins_dirty = True
                util.warn("control: could not keep the last controller logins: %s" % e)

    def challenge(self, name, can=None):
        """Anyone can ask. Carry capabilities inside the authenticated challenge until its first use."""
        key = dict(self.controllers()).get(name)
        if not key or name in self.barred()[0] or name == storemod.EMERGENCY:
            return None
        now = self.clock()
        body = "%s|%d|%s:%d:%s" % (name, int(now) + 600, pysecrets.token_hex(16), int(now * 1000000), ",".join(self.capabilities(can)))
        return storemod.encrypt_to(key, self._controller_token(name, body, key).encode())

    def _controller_token(self, name, body=None, key=None):
        """Ten minutes as this controller. Nothing is kept for a challenge nobody answers."""
        body = body or "%s|%d|%s" % (name, int(self.clock()) + 600, pysecrets.token_hex(16))
        key = key or dict(self.controllers()).get(name)
        mark = hmac.new(self._session_key, ("controller|%s|%s" % (body, key)).encode(), hashlib.sha256)
        return base64.urlsafe_b64encode(("%s|%s" % (body, mark.hexdigest())).encode()).decode().rstrip("=")

    def controller(self, token):
        try:
            body = base64.urlsafe_b64decode((token or "") + "=" * (-len(token or "") % 4)).decode().rsplit("|", 1)[0]
            name, expires, nonce = body.split("|")
            key = dict(self.controllers()).get(name) if int(expires) >= self.clock() else None
        except ValueError:
            return None
        if not key or name in self.barred()[0] or name == storemod.EMERGENCY or not hmac.compare_digest(self._controller_token(name, body, key), token):
            return None
        if ":" in nonce:
            _, issued, words = nonce.split(":")
            self._note_controller_login(name, key, int(issued) / 1000000, words.split(",") if words else [])
        return name

    def revision(self):
        from . import controlsync
        return controlsync.node_digest(self.fleet_dir)

    EXPORT_WAIT = 5     # seconds a fetch waits for running jobs; then it gets the copy as it rests

    def export(self):
        """(revision, {name: bytes}) of the encrypted fleet as it rests here. While a job runs (a
        switch, an apply of many machines: minutes) a computer's fetch does not wait for it: it
        gets the copy as it rests, read in one piece, and what the job changes comes with the next. A push over SSH that does
        not end is waited for as long, and then said (BEING_WRITTEN): never half of it."""
        from . import controlsync

        def read():
            return {name: util.read_bytes(os.path.join(self.fleet_dir, name)) for name in controlsync.ON_NODE
                    if os.path.isfile(os.path.join(self.fleet_dir, name))}
        try:
            alone = self.lock.acquire(timeout=self.EXPORT_WAIT)
            try:
                until = time.monotonic() + self.EXPORT_WAIT
                for _ in range(10):
                    with self._push_lock(max(0, until - time.monotonic())), contextlib.suppress(FileNotFoundError):
                        if alone and not self.locked() and not self._pushed():
                            self.save_fleet()
                        files = read()
                        revision = controlsync.node_digest(self.fleet_dir)
                        if read() == files:     # (a command, a job's too, does not take this lock: no file was replaced meanwhile)
                            return revision, files
                    time.sleep(0.3)
            finally:
                if alone:
                    self.lock.release()
        except util.LockBusy:
            pass
        raise util.NamedError("being-written", self.BEING_WRITTEN)

    BEING_WRITTEN = "the network data is being written just now: ask again in a moment"

    def replace(self, base, files, name, since=""):
        """A controller's push: taken when it builds on what is here. Returns the new revision,
        or None when this node's copy is another than `base` (pull first). `since`: its last sync before this one,
        whose state is in what it sends (controlsync.KNOWN)."""
        with self._changing_controllers():
            return self._replace(base, files, name, since)

    def _replace(self, base, files, name, since):
        from . import controlsync
        if set(files) - set(controlsync.ON_NODE) or not {"secrets.age", "secrets.recipients", "fleet.yaml.age"} <= set(files):
            raise KiwiError("not network data: %s" % ", ".join(sorted(files)))
        with self.lock.anyway(), self._push_lock():
            self._change_begins()
            if not self.locked():
                if not self._key():             # (it would be shelved, and what is changed here meanwhile lost)
                    raise util.Unsaved("login-first", self._first(self.CANNOT_OPEN))
                self.save_fleet()
            if base != controlsync.node_digest(self.fleet_dir):
                return None
            persons, roles, here = self.controller_persons(), self.roles_on(), self.admin_here()
            joined, gone = self._push_checked(files["secrets.recipients"])
            if self.network_mode() == "accounts":
                if "control/salt" in files:
                    raise KiwiError("Change the store keys on the control node.")
            elif os.path.isfile(self.salt_file) and files.get("control/salt") != util.read_bytes(self.salt_file):
                raise KiwiError("Change the store keys on the control node.")
            self._push_persons(files, name, persons, joined, gone)
            with self.store.alone():        # (no other command here saves the open store over it)
                notes = []
                if self.network_mode() == "accounts" and not os.path.exists(self._opening_note) and (joined or gone or files[storemod.FILE] != util.read_bytes(self.store.file)):
                    util.write_text(self._opening_note, "", 0o600)
                if files["secrets.recipients"] != util.read_bytes(self.store.recipients):
                    # other keys: a power cut before the last file, and the next opening encrypts what is here for the ones listed
                    notes = [self.store.changing, self._keys_note]
                    for note in notes:
                        util.write_text(note, "", 0o600)
                for n in controlsync.ON_NODE:
                    path = os.path.join(self.fleet_dir, n)
                    if n in files:
                        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
                        util.write_bytes(path, files[n], 0o644 if n == "secrets.recipients" else 0o600)
                    elif os.path.isfile(path):
                        os.remove(path)
                for note in notes:
                    with contextlib.suppress(FileNotFoundError):        # (another command that ended here had finished it)
                        os.remove(note)
            new = controlsync.node_digest(self.fleet_dir)
        controlsync.note_known(self.fleet_dir, since if re.fullmatch(r"[0-9a-f]{64}", since) else "", new)
        self.audit(name, "pushed the network data")
        for n in joined:
            self.audit(name, "the pushed network data has a new controller key: %s" % n, host=n)
        for n in gone:
            self.audit(name, "the pushed network data no longer has the controller %s" % n, host=n)
        if self.reload_if_pushed() == "reloaded":
            now = self.controller_persons()
            for n in sorted(set(now) | set(persons)):
                if now.get(n, "") != persons.get(n, "") and n not in gone:
                    self._person_said(name, n, now.get(n, ""))
            if self.roles_on() != roles:
                self._roles_said_on(name, not roles)
            for n in sorted(self.admin_here() ^ here):
                self.audit(name, "%s: admin here %s" % (n, "off" if n in here else "on"))
        return new

    def _push_persons(self, files, name, persons, joined, gone):
        """Check before replacing even the first file. A sync may bring another controller and its person, but the
        sender cannot speak for itself or its person's other controllers (set_person), or switch the roles here."""
        who = self.person_of(name)
        mine = {name} | {n for n, p in persons.items() if who and p == who}
        blob = files["secrets.age"]
        rekey = mine.intersection(joined)
        same = blob == util.read_bytes(self.store.file)
        if name in gone:
            raise KiwiError("That is the computer asking: remove it from another one. Nothing was taken.")
        if rekey and same:
            raise KiwiError("Another admin changes your controller's key. Nothing was taken.")
        if same:
            return
        if self.locked():
            if self.roles_on() or self.network_mode() == "accounts":
                raise util.NamedError("push-closed", "Open the secret store on the control node, then send the changes again.")
            return
        before = self._whose()
        try:
            with tempfile.TemporaryDirectory(dir=self.store.runtime()) as tree:
                storemod.extract(storemod._decrypt_blob(self._key(), blob), tree)
                path = os.path.join(tree, self.WHOSE)
                if os.path.islink(path):
                    raise KiwiError("The record of whose the controllers are must be a file. Nothing was taken.")
                after = self._whose_read(path) if os.path.lexists(path) else {"controllers": {}}
        except (tarfile.TarError, OSError) as e:
            raise KiwiError("The control node could not read the secret store. Nothing was taken.") from e
        if before is None or after is None or before.get("roles") != after.get("roles"):
            raise KiwiError("Set Controller roles on the control page. Nothing was taken.")
        if before.get("mode", "password") != after.get("mode", "password") or "mode" in before and "mode" not in after:
            raise KiwiError("Change the controllers and their roles on the control node.")
        ways = dict(storemod.list_ways(files["secrets.recipients"].decode())) if rekey else {}
        for n in mine.difference(gone):     # (a lost one of the same person may be taken out: Control.remove allows it too)
            old, new = before["controllers"].get(n, {}), after["controllers"].get(n, {})
            keys = old.get("keys") == new.get("keys")
            if n in rekey and old.get("keys"):
                # The new key must still name the same person. A rekey can keep the old sum while both keys work.
                was, now = self._key_sums()[n], self._key_sum(ways[n])
                prior, sent = old["keys"], new.get("keys")
                keys = isinstance(sent, list) and all(isinstance(k, str) for k in sent) and was in prior and \
                    set(sent) in (set(prior) | {now}, (set(prior) - {was}) | {now})
            if not keys or any(old.get(k) != new.get(k) for k in ("person", "id", "key", "admin", "login")):
                raise KiwiError("Another admin sets your controller's person and Admin here. Nothing was taken.")

    def _push_checked(self, recipients):
        """([names with a new key], [names that are gone]) of a push's list of who opens the store. KiwiError, and nothing is
        taken: a name twice, or another key for the control node, the recovery key or the emergency key. Those open the store,
        the first two log in as an admin whatever anybody's role is, so each changes on its own way only, with the network
        password."""
        try:
            text = recipients.decode()
        except UnicodeDecodeError:
            text = ""
        new, here = dict(self.store.ways_checked(text)), dict(self.store.ways()) if self.store.exists() else {}
        if new.get("control") != here.get("control"):
            raise util.NamedError("push-control-key", "the pushed network data has another key for the control node: nothing was taken. That key "
                                                      "is changed on the control page only (Controllers)")
        if new.get("recovery") != here.get("recovery"):
            raise util.NamedError("push-recovery-key", "the pushed network data has another recovery key: nothing was taken. A new recovery key goes "
                                                       "through the control node: %s" % util.do("Controllers, New recovery key", "kiwi-server secrets recovery"))
        if new.get(storemod.EMERGENCY) != here.get(storemod.EMERGENCY):     # (it opens the store too, and the vaults' key: on paper only)
            raise util.NamedError("push-emergency-key", "the pushed network data has another emergency key, or none: nothing was taken. "
                                                        "New parts go through the control node")
        return sorted(n for n, k in new.items() if here.get(n) != k), sorted(set(here) - set(new))

    # ---- roles (may.py; docs/design/controllers.md, Roles) ----------------------------------------------------------
    _roles = None           # {account: its groups that give a role}, as last read from the accounts (roles.json)
    _roles_read = 0         # ...and when; 0: never
    _roles_said = {}        # {account: when its groups were learned beside that (its login, a change made here)}
    _roles_limited = {}     # until Accounts answers, a role inferred from a backup covers only these controller keys
    # hours the roles as last read count while the accounts do not answer: an operator can stop the machine the accounts
    # run on, or the way to it, so a role that was taken away there must not last as long as they do not answer. An
    # admin's lasts longer: somebody has to mend the accounts. After it: the network password, the recovery key.
    ROLES_KEPT_HOURS = 12
    ADMIN_KEPT_HOURS = 7 * 24
    _roles_looked = 0       # when the accounts were last asked for them (roles_tick)
    _at_work = 0            # when a controller with a person last asked
    _cred_reset = None      # (credreset.py; made with the rest, for a Control with its files)
    _roles_lock = threading.Lock()
    _roles_pending = None       # even roles.json did not fit, retry with the opening keys

    def _roles_file(self):
        return os.path.join(self.dir, "roles.json")

    def role_groups(self):
        """{account: its groups that give a role (may.GROUPS)}, as the accounts last said. Kept in roles.json (names
        only), so it counts while the accounts do not answer and after a restart."""
        if self._roles is None:
            try:
                got = json.loads(self._roles_pending or util.read_text(self._roles_file()))
                self._roles = {str(n): sorted(str(g) for g in gs) for n, gs in got["groups"].items() if gs}
                self._roles_read = float(got.get("at") or 0)
                self._roles_said = {str(n): float(t) for n, t in (got.get("said") or {}).items()}
                self._roles_limited = dict(got.get("limited") or {})
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                self._roles, self._roles_read, self._roles_said, self._roles_limited = {}, 0, {}, {}
        return self._roles

    def _roles_put(self, groups, said=None):
        """The roles kept: all of them just read, or (`said`) only this account's groups learned. The controller invites of
        who was an admin and is none now are void: what joined with one would be a controller with everything."""
        from . import may
        groups = {n: sorted(set(gs)) for n, gs in groups.items() if gs}
        stored = getattr(self, "store", None) is not None and self.store.exists()
        # Always take the gate before the roles lock. A running job can delay the keys, never a demotion.
        with contextlib.ExitStack() as locks:
            free = stored and self.lock.acquire(blocking=False)
            if free:
                locks.callback(self.lock.release)
            elif stored:
                locks.enter_context(self._mode_lock)
            accounts = stored and self.network_mode() == "accounts"
            if free and accounts and not self.locked() and not self._pushed():
                self._renew_if_due()
            locks.enter_context(self._roles_lock)
            admins, had = {n for n, gs in self.role_groups().items() if may.role_of_groups(gs) == "admin"}, set(self.role_groups())
            now = self.clock()
            read = now if said is None else self._roles_read
            learned = {} if said is None else dict({n: t for n, t in self._roles_said.items() if n in groups}, **{said: now})
            limited = {p: keys for p, keys in self._roles_limited.items() if said and p != said}
            data = storeopen.encode(dict({"at": int(read), "groups": groups, "said": learned}, **({"limited": limited} if limited else {})))
            changed = accounts and (groups != self._roles or limited != self._roles_limited)
            lost = admins - {n for n, gs in groups.items() if may.role_of_groups(gs) == "admin"}
            saved = False
            if changed and free and not self.locked() and not self._pushed():
                try:
                    self._account_keys(self._whose(), groups, {self._roles_file(): data}, rotate=bool(lost), limited=limited)
                    saved = True
                except Exception as e:       # noqa: BLE001 -- keep the roles even if only their file fits
                    self._renew_later(e)
            self._roles_pending = None
            if not saved:
                if changed:
                    self._mark_opening_due(rotate=bool(lost))
                try:
                    os.makedirs(self.dir, exist_ok=True)
                    util.write_bytes(self._roles_file(), data, 0o600)
                except OSError as e:
                    if not accounts:
                        raise
                    self._roles_pending = data.decode()
                    self._renew_later(e)
            self._roles, self._roles_read, self._roles_said, self._roles_limited = groups, read, learned, limited
            if accounts and self._renew_due and not self.locked():
                with contextlib.suppress(OSError):
                    self._note_files()
        for n in sorted(n for n in admins if may.role_of_groups(groups.get(n) or []) != "admin"):
            self.withdraw_invites_of("account:" + n, n)
        for n in sorted(had - set(groups) - {said}):        # (every login of theirs, also one a shared computer has not fetched yet)
            self.sessions_end(n, "no role any more, or disabled")

    def roles_read(self):
        """The roles asked of the accounts and kept. KiwiError when they do not answer; an empty list is no answer
        either (the accounts' script gives one when Kanidm says nothing): what was read last stays. True: read."""
        from . import may, scim
        self.accounts_anew("list")
        people = self.accounts_read("list") or []
        if not people:
            return False
        groups = {}
        for p in people:        # (a disabled account stays in its groups: its dates say that it may not log in)
            name = (p.get("name") or [""])[0]
            mine = {str(g).split("@")[0] for g in p.get("memberof") or []} & set(may.GROUPS)
            if name and mine and scim.active(p, self.clock()):
                groups[name] = mine
        # (before the roles: a new person of a name does not lend theirs to the old one's controllers)
        self._persons_ids({p["name"][0]: p["uuid"][0] for p in people if p.get("name") and p.get("uuid")})
        self._roles_put(groups)
        return True

    def role_note(self, name, group=None, on=False):
        """What this node itself just learned of an account's groups, at once: in or out of `group`; no group: gone
        (deleted, disabled). Its logins end when no role is left."""
        from . import may
        groups = {n: set(gs) for n, gs in self.role_groups().items()}
        mine = groups.pop(name, set()) if group is not None else set()
        groups.pop(name, None)
        if group is not None:
            mine = ((mine | {group}) if on else (mine - {group})) & set(may.GROUPS)
            if mine:
                groups[name] = mine
        if {n: sorted(gs) for n, gs in groups.items()} != self.role_groups():
            self._roles_put(groups, said=name)
        if not mine:
            self.sessions_end(name, "no role any more" if group is not None else "deleted or disabled")

    def account_role(self, name, kept=False):
        """An account's role, by its groups as last read: admin, operator, viewer or "" (none). One that was learned more
        than ROLES_KEPT_HOURS ago (an admin's: ADMIN_KEPT_HOURS) does not count any more (the accounts do not answer).
        An admin's does not run out while the store is closed, since then nothing is read, nor while a credential reset
        is under way, nor for the reset itself (`kept`): what helps after it are the two that are lost."""
        from . import may
        name = str(name or "")
        role = may.role_of_groups(self.role_groups().get(name) or [])
        learned = max(self._roles_read, self._roles_said.get(name, 0))
        if role == "admin" and (kept or self.locked() or (self._cred_reset and self._cred_reset.waits())):
            return role
        hours = self.ADMIN_KEPT_HOURS if role == "admin" else self.ROLES_KEPT_HOURS
        return role if abs(self.clock() - learned) <= hours * 3600 else ""

    def admin_accounts(self):
        return sorted(n for n in self.role_groups() if self.account_role(n) == "admin")

    def role_of(self, who, controller=False, watch=False, kept=False):
        """The role of who asks ("": none). The page's login: the network password's ("admin") is an admin's, an
        account's ("account:NAME") its groups'. `controller`: a controller by its name, never taken for a login of the
        page whatever it is called. It has its person's role; a shared one the role of the account it names,
        may.SHARED_MOST at most (what it names is its own word) unless an admin switched "Admin here" on for it
        (set_admin_here); one without a person has none. While roles do not count for controllers (roles_on: no person
        was ever set, or an admin turned them off) every one is an admin. `watch`: asked with its watch token, which
        names nobody: a shared controller's reads (who made the token could). `kept`: account_role's."""
        from . import may
        who = str(who or "")
        if not controller:
            return "admin" if emergencylogin.by_password(who) else self.account_role(who[8:], kept) if who.startswith("account:") else ""
        if who in ("control", "recovery"):      # the control node's own key (the network password's), the recovery key
            return "admin"
        whose = self._whose()
        if not self._role_counts(who, whose):
            return "admin"
        person = self.controller_persons(whose).get(who) or "" if whose is not None else ""
        if person in ("", self.NOBODY):
            return ""
        if not kept:                        # (the reset asks for every controller, all the time: nobody is at work by that)
            self._at_work = self.clock()
        if person == self.SHARED:
            said = self.account_role(SAID_PERSON.get(), kept)
            if who not in self.admin_here(whose):
                said = may.least_of([said, may.SHARED_MOST])
            return said or ("viewer" if watch else "")
        role = self.account_role(person, kept)
        if person in self._roles_limited and self._key_sums(whose).get(who) not in self._roles_limited[person]:
            return ""
        return role or ("admin" if self.stands_in(who, whose) else "")

    # ---- audit ----------------------------------------------------------------------
    AUDIT_LOOK_EVERY = 3600     # seconds: how often a written line also looks for lines older than privacy.audit_days

    def audit(self, user, what, **more):
        """A line into the audit log, chained to the one before and signed while the store is open (auditchain.py).
        `person`: the account behind the controller `user`; not given: whose it is now."""
        from . import auditchain
        if more.get("person") is None:
            more["person"] = self.person_of(user)
        if not more["person"]:
            del more["person"]
        line = dict({"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "user": user, "what": what}, **more)
        path = os.path.join(self.dir, "audit.jsonl")
        with self._audit_lock:
            auditchain.append(path, line, None if self.locked() else auditchain.key_from_seed(self.fleet_dir))
            try:
                self._audit_drop_old(path)
            except (OSError, UnicodeDecodeError):
                # a full disk, say: the line is written and what was done stands; the old lines
                # go at the next look, and no half-written copy is left beside the log
                with contextlib.suppress(OSError):
                    os.remove(util.tmp_name(path))

    def shown(self, user, mark, what, **more):
        """An entry in the audit log for a secret a controller asks for again and again (Kiwi reads its phone's VPN
        configuration every half hour): one for each person and each secret, `mark` its sum, until this node starts anew."""
        key = (user, self.person_of(user), what, str(mark))
        with self._audit_lock:
            if key in self._shown:
                return
            if len(self._shown) >= 10000:
                self._shown.clear()
            self._shown.add(key)
        self.audit(user, what, **more)

    def _kept_restarts(self, machine, at):
        """The newest kept job that restarted this machine before `at`, within two hours: [it] or []."""
        d = os.path.join(self.dir, "jobs")
        for f in sorted((x for x in (os.listdir(d) if os.path.isdir(d) else []) if x.endswith(".json")), reverse=True)[:20]:
            with contextlib.suppress(OSError, ValueError):
                j = json.loads(util.read_text(os.path.join(d, f)))
                if j.get("action") in ("reboot", "firmware-now") and j.get("hosts") == [machine] and 0 <= at - float(j.get("ended") or 0) < 7200:
                    return [j]
        return []

    def _sent_down(self, machine, at):
        """The job of several machines whose restart this one started from at `at`, within two hours (`went`, `came`: _told_down):
        its id. None: it was back before `at` (a power cut since), or a job of its own restarted it later."""
        d = os.path.join(self.dir, "jobs")
        kept = sorted((f[:-5] for f in (os.listdir(d) if os.path.isdir(d) else []) if f.endswith(".json")), reverse=True)[:20]
        for jid in sorted({*self._several, *kept}, reverse=True):
            with contextlib.suppress(OSError, ValueError):
                j = self._several.get(jid) or json.loads(util.read_text(os.path.join(d, jid + ".json")))
                if j.get("action") in ("reboot", "firmware-now") and j.get("hosts") == [machine] and j.get("ended") and j["ended"] <= at:
                    return None
                went = (j.get("went") or {}).get(machine)
                if went and 0 <= at - went < 7200:
                    return jid if j["came"].get(machine, at) >= at else None
        return None

    UNLOCKS = {"opened": "disk unlocked", "refused": "disk password refused", "other-key": "boot key differs"}
    UNLOCKS_MOST = 50

    def unlocks_told(self, name, items, now=None):
        """What a controller did at the boot systems while this node could not hear it (POST /api/unlock/done; the owner, 20 Dec
        2026: "maybe we get a log entry too"), into the audit log with the time it happened. `items`: [{machine, at, how, way}].
        The same one told twice is one entry. (taken, ignored): ignored is what no second call makes right: a machine that is
        not here, a time to come or of more than 30 days ago, another `how`."""
        from . import timeline
        now = now if now is not None else time.time()
        machines = {h.get("name") for h in (self.fleet_info() or {}).get("hosts") or []}
        log = [e for e in self.audit_tail(2000, ssh=False) if e.get("when")]
        have = {(e.get("user"), tuple(e.get("hosts") or []), e.get("what"), e.get("when")) for e in log}
        kept = [((e.get("hosts") or [""])[0], timeline._ts(e["when"])) for e in log if e.get("how") and e.get("user") == name]
        taken = ignored = 0
        for x in items[:self.UNLOCKS_MOST]:
            x = x if isinstance(x, dict) else {}
            what, at, machine = self.UNLOCKS.get(str(x.get("how"))), x.get("at"), x.get("machine")
            if not what or machine not in machines or isinstance(at, bool) or not isinstance(at, (int, float)) \
                    or not now - 30 * 86400 <= at <= now + 300:
                ignored += 1
                continue
            when = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(int(at)))
            taken += 1
            # (its key's login, which the machine kept, may stand there already: a few seconds from the phone's own time)
            if (name, (machine,), what, when) in have or (what == "disk unlocked" and any(m == machine and abs(t - at) < 180 for m, t in kept)):
                continue
            have.add((name, (machine,), what, when))
            way = str(x.get("way") or "")
            self.audit(name, what, hosts=[machine], when=when, **({"way": way} if way == "lan" or way in machines else {}),
                       **({"result": "failed"} if what != "disk unlocked" else {}))
            if what == "disk unlocked":
                self._unlocked(machine, int(at), self.person_of(name) or name)
                if machine == os.environ.get("KIWI_CONTROL_HOST"):      # (this node was down itself: its restart's job is kept on disk)
                    for j in self._kept_restarts(machine, int(at)):
                        self._job_note(j["id"], "unlocked", {"at": int(at), "by": self.person_of(name) or name}, "", at)
        return taken, ignored + max(0, len(items) - self.UNLOCKS_MOST)

    def _audit_days(self):
        """(whether the fleet could be read, privacy.audit_days of its defaults or None). Not set:
        the audit log is kept for good, as before. While the fleet is locked it cannot be read, and
        nothing is dropped."""
        from . import privacy as privacymod
        if self.locked():
            return False, None
        try:
            data = yaml.safe_load(util.read_text(os.path.realpath(self.fleet_path))) or {}
        except (OSError, ValueError, yaml.YAMLError):
            return False, None
        return True, privacymod.days((data.get("defaults") if isinstance(data, dict) else None) or {}, "audit_days")

    def _audit_drop_old(self, path):
        """The lines older than privacy.audit_days out of the audit log: they name people and the
        addresses they came from. The fleet is read at most once an hour, whether the days are set
        or not; while it is locked, again at the next line. A line that is no entry (cut off by a
        power cut) goes with the old ones; an entry whose time cannot be read stays."""
        now = self.clock()
        if now - self._audit_looked < self.AUDIT_LOOK_EVERY:
            return
        read, days = self._audit_days()
        if not read:
            return
        self._audit_looked = now
        if not days:
            return
        cutoff, kept, dropped = now - days * 86400, [], 0
        with open(path, encoding="utf-8", newline="") as fh:
            for x in fh:
                when = self._audit_time(x)
                if when is not None and when < cutoff:
                    dropped += 1
                else:
                    kept.append(x)
                    # Once a link stays, the whole chain after it must stay, even if the clock went back.
                    if "prev" in json.loads(x):
                        kept.extend(fh)
                        break
        if dropped:
            util.write_text(path, "".join(kept), 0o600)     # whole or not at all: a page reads one or the other

    @staticmethod
    def _audit_time(line):
        """When an audit line was written (seconds since 1970); None when its time cannot be read,
        minus infinity for a line that is no entry at all."""
        try:
            d = json.loads(line)
        except ValueError:
            return float("-inf")
        if not isinstance(d, dict):
            return float("-inf")
        try:
            return datetime.datetime.strptime(str(d.get("time")), "%Y-%m-%dT%H:%M:%S%z").timestamp()
        except ValueError:
            return None

    def own_history(self, name, days=30):
        """What a machine itself remembers (kiwi-server history): [{time, what, kind}], None when it
        does not answer or the store is locked."""
        if self.locked():
            return None
        try:
            r = subprocess.run(list(self.kiwi) + ["history", self.fleet_path, name, "--days", str(days), "--porcelain"],
                               capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, timeout=60, env=self._app_env())
            return json.loads(r.stdout.strip().splitlines()[-1])["entries"] if r.returncode == 0 and r.stdout.strip() else None
        except (subprocess.TimeoutExpired, ValueError, IndexError, KeyError):
            return None

    def audit_tail(self, n=50, ssh=True, addresses=False):
        """The audit log's newest `n` lines, the newest first. `ssh`: what the machines told of who logged in there
        (timeline.SSH_SAID), up to sshlogins.MOST_AN_HOUR lines an hour from each. True: lines as any other. "beside",
        for a list people read: they are not counted, and those between the `n` lines come along (timeline.merge folds
        them), so they push nothing else out: the newest of each machine up to a quarter of `n` or one hour's worth,
        of all machines four times that. One line says where a machine's older ones are left out; timeline.ROUTINE is left
        out too. False, for a look for something else: without them. `addresses`: with the address a machine was allowed to
        dial from (its home's), for who may allow one; nobody else reads it."""
        from . import sshlogins, timeline
        share = max(n // 4, sshlogins.MOST_AN_HOUR)
        beside, short = {}, set()           # {machine: how many of its SSH lines are in}, the machines with some left out
        path = os.path.join(self.dir, "audit.jsonl")
        if not os.path.isfile(path):
            return []
        out, counted = [], 0
        with open(path, errors="replace") as fh:
            lines = fh.readlines()
        for x in reversed(lines[-n:] if ssh is True else lines):
            try:            # a line cut off by a power cut is left out, not the whole history
                d = json.loads(x)
            except ValueError:
                continue
            if not isinstance(d, dict):
                continue
            if not addresses:
                d.pop("allowed_address", None)
            if ssh == "beside" and d.get("what") in timeline.ROUTINE:
                continue
            if ssh is not True and d.get("what") in timeline.SSH_SAID:
                m = str((d.get("hosts") or [""])[0])
                if ssh and beside.get(m, 0) < share and sum(beside.values()) < 4 * share:
                    beside[m] = beside.get(m, 0) + 1
                    out.append(d)
                elif ssh and m not in short:
                    short.add(m)
                    out.append(dict({k: d[k] for k in ("time", "when", "hosts") if k in d}, user="control",
                                    what="ssh logins left out", part="older ones are only in the audit log's file"))
                continue
            if counted >= n:
                break
            counted += 1
            out.append(d)
        return out

    # ---- jobs -----------------------------------------------------------------------
    def argv(self, action, hosts=(), at="", module="", only=False, why="", job="", again=False, network_update=False, check_masters=False, confirmed=None):
        if action not in ACTIONS:
            raise KiwiError("unknown action %r" % action)
        if again is not False:              # (it erases a server: never dropped, and never taken for something else)
            why_not = not_taken(action, hosts, at, module, only, again)
            if why_not:
                raise KiwiError(why_not)
        if action == "update":              # every machine, one after the other: the maintenance button
            names = update_hosts((self.fleet_info() or {}).get("hosts") or [], hosts,
                                 {os.environ.get("KIWI_CONTROL_HOST")})    # this node last: its own apply may restart this page
            # in steps (the owner, 7 Dec 2026): the least important first, each one's sites and services asked,
            # restarted where its system waits for it and back with its disk open and its rings answering before
            # the next; the first that is not well stops it (careful.py)
            return list(self.kiwi) + update_command(self.fleet_path, names, network_update or not hosts, check_masters or len(hosts) != 1)
        if action.startswith("vps-"):
            from . import config, providers
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            if action == "vps-rescue" and at not in ("on", "off"):
                raise KiwiError("rescue system: on or off")
            if action == "vps-revert" and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", at or ""):
                raise KiwiError("which server snapshot?")
            h = config.Fleet.load(self.fleet_path).hosts.get(hosts[0])
            argv = list(self.kiwi) + ["vps", action[4:], self.fleet_path, hosts[0]]
            if h:
                providers.require(h.provider() or providers.DEFAULT, action[4:])
                key = providers.server_key(*providers.identity(h, providers.for_host(h), providers.reference(h)))
                if confirmed is not None and not providers.agrees(confirmed, key):
                    raise KiwiError("The server changed. Check %s again." % hosts[0])
                argv.append("--confirmed=" + key)
            elif job or confirmed is not None:
                raise KiwiError("No such machine: %s" % hosts[0])
            if action in ("vps-revert", "vps-rescue"):
                argv += ["--name", at, "--yes"]
            return argv
        if action == "peer-remove":
            from . import wgconf
            if len(hosts) != 1 or not wgconf.is_public_key(at):
                raise KiwiError("Choose one master and one WireGuard public key.")
            return list(self.kiwi) + ["masters", self.fleet_path, hosts[0], "--remove-peer", at, "--yes"]
        if action == "boot-key-accept":
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", at or ""):
                raise KiwiError("which key? (its SHA256 fingerprint)")
            return list(self.kiwi) + ["unlock", self.fleet_path, hosts[0], "--accept-boot-key", at]
        if action == "address-allow":
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            try:
                at = str(ipaddress.ip_address(at or ""))
            except ValueError:
                raise KiwiError("which address?")
            return list(self.kiwi) + ["unlock", self.fleet_path, hosts[0], "--allow-address", at]
        if action == "boot-keys":
            return list(self.kiwi) + ["unlock", self.fleet_path] + list(hosts) + ["--boot-keys"]
        if action == "self-update":         # this node's machine alone, to the newest release: the network's update follows
            if len(hosts) != 1:             # (none would be every machine)
                raise KiwiError("which machine?")
            return list(self.kiwi) + ["apply", self.fleet_path, "--update"] + list(hosts)
        if action == "backup":              # the network's own copy: where the fleet file says, else every machine that is set up
            argv = list(self.kiwi) + ["backup", self.fleet_path]
            if self._backup_hosts():
                return argv
            names = [h["name"] for h in (self.fleet_info() or {}).get("hosts") or [] if h.get("phase") == "applied"]
            if not names:
                raise KiwiError("no machine is set up yet, so there is nowhere to store the network backup. \"Backup to file\" gives you the file")
            return argv + names
        if action == "erase":               # at: the account's name; module: the parts chosen, part@machine,…
            from . import erase as erasemod
            keys = [k for k in (module or "").split(",") if k]
            if not erasemod.NAME.match(at or "") or not all(erasemod.KEY.match(k) for k in keys):
                raise KiwiError("which account, and which apps?")
            return list(self.kiwi) + ["accounts", self.fleet_path, "erase", at, "--yes", "--only", ",".join(keys)]
        if action == "export":              # at: the account's name; module: the parts chosen, none: all; the file: <job>.zip
            from . import erase as erasemod
            keys = [k for k in (module or "").split(",") if k]
            if not erasemod.NAME.match(at or "") or not all(erasemod.KEY.match(k) for k in keys):
                raise KiwiError("which account, and which apps?")
            out = os.path.join(self.dir, "exports", "%s.zip" % (job or self.job_id()))
            return list(self.kiwi) + ["accounts", self.fleet_path, "export", at, "--password-stdin", "--out", out] + (
                ["--only", ",".join(keys)] if keys else [])
        if action == "service":             # module: the container's name, at: what to do with it
            from .cli import SERVICE_ACTIONS, SERVICE_NAME, UPDATE_NOTE_ACTIONS
            from .facts import CONTAINER
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            if not SERVICE_NAME.match(module or "") or at not in SERVICE_ACTIONS:
                raise KiwiError("which container, and restart, stop, start, its log, go back or keep its new image?")
            if at in UPDATE_NOTE_ACTIONS and not CONTAINER.match(module):     # (what its update found: containers only)
                raise KiwiError("only a container goes back to an earlier image")
            return list(self.kiwi) + ["service", self.fleet_path, hosts[0], module, at]
        if action == "doctor":              # about this node, not the fleet
            return list(self.kiwi) + ["doctor"]
        if action == "tell-test":           # one test message on every channel that is set
            return list(self.kiwi) + ["notify", self.fleet_path, "--test"]
        if action == "save":                # one machine's data, to its backup machines, now
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            return list(self.kiwi) + ["backups", self.fleet_path, hosts[0], "--now"]
        if action == "backup-to":           # hosts: the machine, where its backups go (the page's form: as the module)
            pair = list(hosts) + ([module] if module else [])
            if len(pair) != 2 or pair[0] == pair[1] or not all(HOST.match(x or "") for x in pair):
                raise KiwiError("which machine backs up, and to which?")
            return list(self.kiwi) + ["backups", self.fleet_path, pair[0], "--to", pair[1]]
        if action == "prune":               # (two backup servers due at once: the control node's own prune asks for both)
            if not hosts:
                raise KiwiError("which machine?")
            return list(self.kiwi) + ["prune", self.fleet_path] + list(hosts)
        if action == "start-new":
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            return list(self.kiwi) + ["backups", self.fleet_path, hosts[0], "--new"]
        # new SSH keys, or a new seed, on every machine that still has the old ones
        if action in ("move", "move-gone"):     # module: the part; hosts: the machine it is on, the machine it goes to
            if len(hosts) != 2 or not MODULE.match(module or ""):
                raise KiwiError("which app, from which machine, to which?")
            return list(self.kiwi) + ["move", self.fleet_path, module, hosts[0], hosts[1], "--yes"] + (
                ["--gone"] if action == "move-gone" else [])
        if action in ("switch", "switch-gone"):     # module: the part; hosts: the machine it runs on
            if len(hosts) != 1 or not MODULE.match(module or ""):
                raise KiwiError("which app, on which machine?")
            return list(self.kiwi) + ["switch", self.fleet_path, module, hosts[0], "--yes"] + (
                ["--gone"] if action == "switch-gone" else [])
        if action == "old-data":            # module: the part; hosts: the machine it left
            if len(hosts) != 1 or not MODULE.match(module or ""):
                raise KiwiError("which app, on which machine?")
            return list(self.kiwi) + ["old-data", self.fleet_path, hosts[0], module]
        if action == "rotate-ring":         # module: the ring; hosts: left out (gone for good)
            if not MODULE.match(module or ""):
                raise KiwiError("which Tang server?")
            argv = list(self.kiwi) + ["rotate", self.fleet_path, "ring", module]
            for h in hosts:
                argv += ["--waive", h]
            return argv
        # (`why`: a step the control node takes by itself; it tells the network's notification channels)
        auto = ["--why", why, "--tell"] if why else []
        if action == "rotate-ca":           # at: "" (begin), finish, undo; module: the new CA's kind of key, at the begin
            if at.startswith("skip:"):      # a linked network its finish does not wait for
                return list(self.kiwi) + ["rotate", self.fleet_path, "ca", "--skip=" + at[len("skip:"):]]
            if at not in ("", "finish", "undo") or (module and module not in ("rsa4096", "ecdsa-p384", "ecdsa-p256", "ed25519")):
                raise KiwiError("begin, finish or undo, and which kind of key?")
            if at == "finish":              # refused while a machine or desktop does not trust the new CA yet: it would be cut off
                from . import rotate as rotatemod
                waits = rotatemod.finish_waits(self.rotation_steps().get("ca"))
                if waits:
                    raise KiwiError("Finish waits for %s" % rotatemod.waits_words(waits))
            return list(self.kiwi) + ["rotate", self.fleet_path, "ca"] + (["--" + at] if at else []) + (
                ["--key-type", module] if module and not at else []) + auto
        if action == "rotate-wireguard":    # module: the master; at: "" (announce), switch, switch-anyway, finish, back, cancel
            # (switch-anyway:NAME,NAME: whom a person was asked about; alone: whoever has not fetched the key at this moment)
            at, _c, asked = at.partition(":") if re.fullmatch(r"switch-anyway:[A-Za-z0-9._,-]+", at) else (at, "", "")
            if not MODULE.match(module or "") or at not in ("", "switch", "switch-anyway", "finish", "back", "cancel"):
                raise KiwiError("which master, and which step?")
            if at in ("switch", "switch-anyway"):       # (the job asks again: it can start later)
                from . import rotate as rotatemod
                row = (self.rotation_steps().get("wireguard") or {}).get(module) or {}
                if not isinstance(row.get("switch_waits"), list):
                    raise KiwiError("Cannot switch. Check the rotation and the list of devices.")
                waits = [(w["name"], w["why"]) for w in row["switch_waits"]]
                named = asked.split(",") if asked else [n for n, _why in waits] if at == "switch-anyway" else []
                if any(n not in named for n, _why in waits) and not (at == "switch" and self._master_key(module, "switch_unsure")):
                    raise rotatemod.not_fetched(module, waits)
                return list(self.kiwi) + ["rotate", self.fleet_path, "wireguard", module, "--switch"] + (
                    ["--named=" + ",".join(named)] if named else []) + auto
            if at == "finish":              # refused while a machine, desktop or standby master is on the old key
                from . import rotate as rotatemod
                waits = rotatemod.finish_waits((self.rotation_steps().get("wireguard") or {}).get(module))
                if waits:
                    raise KiwiError("Finish waits for %s" % rotatemod.waits_words(waits))
            return list(self.kiwi) + ["rotate", self.fleet_path, "wireguard", module] + (["--" + at] if at else []) + auto
        if action == "rotate-machine-key":  # hosts: these (none: all that wait, else all); at "skip": they stay as they are
            if at not in ("", "skip") or at and not hosts:
                raise KiwiError("which machine?")
            return list(self.kiwi) + ["rotate", self.fleet_path, "machine-key"] + (
                [x for h in hosts for x in ("--waive", h)] if at else list(hosts)) + (["--why", why] if why else [])
        if action in ("rotate", "rotate-seed"):
            argv = list(self.kiwi) + ["rotate", self.fleet_path, "ssh" if action == "rotate" else "seed"]
            if action == "rotate-seed" and at == "again":       # (the secrets that kept their value, tried again: no new seed)
                return argv + ["--again"]
            if action == "rotate-seed":     # (pressed twice, or Skip as it ends: no second new seed after this one)
                from . import config, rotate as rotatemod
                asked = rotatemod.seed_asked(config.Fleet.load(self.fleet_path))
                argv += ["--asked", asked] if asked else []
            for h in hosts:                 # left out: gone for good, or about to be installed anew
                argv += ["--waive", h]
            return argv
        if action == "adopt":               # a waiting starter: its key is in, its host keys are known
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            try:
                ipaddress.ip_address(at)
            except ValueError:
                raise KiwiError("An address looks like 192.168.1.30.")
            return list(self.kiwi) + ["adopt", self.fleet_path, hosts[0], "--as", "core@%s" % at,
                                      "--key", os.path.join(self.fleet_dir, "secrets", "admin_ed25519")]
        if action == "router":              # hosts: [its name]; at: its login; module: "full" or ""
            if len(hosts) != 1 or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}@[0-9.]+", at):
                raise KiwiError("its login looks like root@192.168.1.1")
            return list(self.kiwi) + ["openwrt", self.fleet_path, "--wireguard", "secrets/devices/%s.conf" % hosts[0],
                                      "--apply", at, "--password-stdin"] + (["--full"] if module == "full" else [])
        if action == "adopt-debian":        # its own login: user@address; the password comes on stdin
            if len(hosts) != 1 or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}@[0-9.]+", at):
                raise KiwiError("its login looks like root@192.168.1.30")
            return list(self.kiwi) + ["adopt", self.fleet_path, hosts[0], "--as", at, "--password-stdin", "--new-host-key"]
        if action == "apply" and at:        # over its IP address, where its name does not resolve: `apply --ssh`, as Kiwi Server
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            try:
                ipaddress.ip_address(at)
            except ValueError:
                raise KiwiError("An IP address looks like 192.168.1.30.")
            h = next((x for x in (self.fleet_info() or {}).get("hosts") or [] if x.get("name") == hosts[0]), None)
            if h is None:
                raise KiwiError("no such machine: %s" % hosts[0])
            return list(self.kiwi) + ["apply", self.fleet_path, hosts[0], "--ssh", "%s@%s" % (h.get("admin_user") or "core", at)] + (
                applyask.options(self._answers_of(hosts, module)) if module else [])
        if action == "setup":               # a machine's next step, as `kiwi-server next` takes it
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            # `only` (the page's "Set up"): the machine's key and its set-up, nothing made and nothing
            # installed (next --set-up). Without it next --yes installs a rented server that was never installed
            # and does not answer at that moment: wrong behind "Set up".
            if at:      # it got its address from the router: the person at the page says which
                try:
                    ipaddress.ip_address(at)
                except ValueError:
                    raise KiwiError("An address looks like 192.168.1.30.")
                if not any(h["name"] == hosts[0] for h in (self.fleet_info() or {}).get("hosts") or []):
                    raise KiwiError("no such machine: %s" % hosts[0])
                # (next, not apply: a machine that waits at its first start gets its disk's key at that address first)
                return list(self.kiwi) + ["next", self.fleet_path, hosts[0], "--yes", "--set-up", "--at", at]
            # `again` (Install at … of a rented server): installed again although it was before; a plain next never does
            return list(self.kiwi) + ["next", self.fleet_path, hosts[0], "--yes"] + (["--set-up"] if only else []) + (
                ["--install-again"] if again else [])
        if action == "restore":             # a part of a machine back to a snapshot, or all of it to the newest
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            if module and not MODULE.match(module):
                raise KiwiError("not an app's name: %r" % module)
            before = at.startswith("before:")   # Retry: the newest there was when it was asked first (Control.asked_again)
            at = at[len("before:"):] if before else at
            if (at or before) and not WHEN.match(at):
                raise KiwiError("not a backup's time: %r" % at)
            return (list(self.kiwi) + ["backups", self.fleet_path, hosts[0]] + ([module] if module else [])
                    + ["--restore"] + (["--before" if before else "--at", at] if at else []))
        if action == "start-anyway":
            if len(hosts) != 1 or not MODULE.match(module or ""):
                raise KiwiError("which app, on which machine?")
            return list(self.kiwi) + ["backups", self.fleet_path, hosts[0], module, "--start-anyway"]
        if action == "remove":              # a machine leaves the network for good
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            if hosts[0] == os.environ.get("KIWI_CONTROL_HOST"):
                raise KiwiError("this is the machine the control page runs on: it cannot remove itself")
            return list(self.kiwi) + ["remove", self.fleet_path, hosts[0], "--yes"]
        if action == "remove-erase":        # its name typed, here as on the page; the command looks at the rest again
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            if hosts[0] == os.environ.get("KIWI_CONTROL_HOST"):
                raise KiwiError("this is the machine the control page runs on: it is not erased this way")
            if at != hosts[0]:
                raise KiwiError("Type the machine's name, %s, to erase it. Nothing was done" % hosts[0])
            lose = [x for x in (module or "").split(",") if x]
            seen = [x for x in lose if re.fullmatch(r"seen-[0-9a-f]{16}", x)]      # (what was shown when it was typed: wipe.shown_as)
            lose = [x for x in lose if not x.startswith("seen-")]
            if not all(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,100}", x) for x in lose):
                raise KiwiError("which data is only there?")
            if len(seen) != 1:
                raise KiwiError("Look at what is erased on %s first, then type its name. Nothing was done" % hosts[0])
            return list(self.kiwi) + ["remove", self.fleet_path, hosts[0], "--erase", at, "--seen", seen[0][len("seen-"):]] + (
                ["--lose", ",".join(lose)] if lose else [])
        if action in ("reboot", "poweroff"):    # the page asked first, with what it means
            if len(hosts) != 1 and (action == "poweroff" or not hosts):
                raise KiwiError("which machine?")
            if at and at != "no-unlock" and (at != "self" or action != "reboot" or len(hosts) != 1):
                raise KiwiError("Reboot with self-unlock: one machine at a time")
            # (several restarted: one after the other, careful.reboot). at: no-unlock, "Unlock it too" not ticked
            return (list(self.kiwi) + ["power", self.fleet_path] + list(hosts) + ["off" if action == "poweroff" else "restart", "--yes"]
                    + (["--self-unlock"] if at == "self" else []) + (["--no-unlock"] if at == "no-unlock" else []))
        if action in ("self-unlock-on", "self-unlock-off"):
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            if action == "self-unlock-off":
                return list(self.kiwi) + ["unlock", self.fleet_path, hosts[0], "--self", "off"]
            if at.startswith("update:"):        # its maintenance window's question: for as long as that waits
                from . import selfunlock
                if not re.fullmatch(selfunlock.QUESTION, at[7:]):
                    raise KiwiError("no question of a maintenance window: %r" % at[7:])
                return list(self.kiwi) + ["unlock", self.fleet_path, hosts[0], "--self", "update", "--question", at[7:]]
            if at and not re.fullmatch(r"[0-9]{1,3}", at):
                raise KiwiError("how many hours?")
            return list(self.kiwi) + ["unlock", self.fleet_path, hosts[0], "--self", "on"] + (["--hours", at] if at else [])
        if action in ("firmware", "firmware-now"):  # the page listed the updates and asked first
            from . import firmware as firmwaremod
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            if not firmwaremod.TOKENS.match(at or ""):     # at: the updates it showed; only those are installed
                raise KiwiError("which firmware updates? Look at the machine's page again")
            return (list(self.kiwi) + ["firmware", self.fleet_path, hosts[0], "--yes", "--only", at]
                    + (["--now"] if action == "firmware-now" else []))
        if action == "netboot":             # its installer made here, kept in RAM for its netboot node to fetch
            from . import netboot as netbootmod
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            hours = netbootmod.hours_of(at or netbootmod.HOURS)
            argv = list(self.kiwi) + ["netboot", self.fleet_path, hosts[0], "--queue", self.netboot_dir,
                                      "--book", self.netboot_book, "--hours", "%g" % hours]
            if module == "cancel":
                return argv + ["--cancel"]
            if module not in ("", "restart"):
                raise KiwiError("netboot: restart, cancel or nothing")
            return argv + ["--yes"] + (["--restart"] if module == "restart" else [])
        if action == "card":                # a board's image onto the SD card in a machine's reader, as it was shown (card.py)
            from . import card as cardmod
            if len(hosts) != 2 or hosts[0] == hosts[1]:
                raise KiwiError("which board, and which machine has its SD card?")
            if not cardmod.BY_ID.fullmatch(at or ""):
                raise KiwiError("which drive? Look at Write card… again")
            marks = dict(x.partition("-")[::2] for x in (module or "").split(",") if x)
            if not cardmod.SEEN.fullmatch(marks.get("seen") or "") or set(marks) - {"seen", "typed"} or not re.fullmatch(
                    r"[a-z0-9]{0,32}", marks.get("typed") or ""):
                raise KiwiError("Look at the drive first, then write it. Nothing was written")
            m = self.media(hosts[0])
            if not m or not m[0].endswith((".img", ".img.xz")):
                raise KiwiError("%s has no disk image ready: build it first" % hosts[0])
            sha = cardmod.build_sum(m[0])
            if self.media_state(hosts[0], sha=True).get("sha256") != sha:
                raise KiwiError("The image does not match its build's SHA-256. Build it again")
            return (list(self.kiwi) + ["card", self.fleet_path, hosts[0], at, "--on", hosts[1], "--seen", marks["seen"], "--erase",
                                       "--file", m[0], "--sha256", sha, "--known-stdin"] + (["--typed", marks["typed"]] if marks.get("typed") else []))
        if action == "ai-load":             # the model the page chose, loaded now and kept as ai.model (backlog 41)
            from .ai import MODEL
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            if not MODEL.match(at or ""):
                raise KiwiError("which model? As the machine lists it: user/model or user/model:QUANT")
            return list(self.kiwi) + ["ai", "load", self.fleet_path, hosts[0], at, "--save"]
        if action == "wake":                # Wake-on-LAN, from a machine of its LAN. at: no-unlock, "Unlock it too" not ticked
            if not hosts:
                raise KiwiError("which machine?")
            if at not in (None, "", "no-unlock"):
                raise KiwiError("wake: at is no-unlock or nothing")
            return list(self.kiwi) + ["wake", self.fleet_path] + list(hosts) + (["--no-unlock"] if at == "no-unlock" else [])
        if action == "unlock":              # Unlock disk: machines that wait at boot now, or that restart within the minutes
            if not hosts:
                raise KiwiError("which machine?")
            if at not in (None, "", "planned", "over", "no-emergency"):
                raise KiwiError("unlock: at is planned (this node's own, before a planned restart), over (after it) or nothing")
            return list(self.kiwi) + ["unlock", self.fleet_path] + list(hosts) + (
                ["--planned"] if at == "planned" else ["--over"] if at == "over" else ["--no-emergency"] if at == "no-emergency" else [])
        if action == "nbde-bind":
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            return list(self.kiwi) + ["unlock", self.fleet_path, hosts[0], "--bind"]
        if action == "at-boot":             # no machine: the network's default
            if at not in ("automatic", "planned", "on-demand"):
                raise KiwiError("at-boot: at is automatic, planned or on-demand")
            if module and (hosts or not VPN_GROUP.fullmatch(module)):
                raise KiwiError("at-boot: machines, or a VPN group (module), not both")
            return list(self.kiwi) + ["unlock", self.fleet_path] + list(hosts) + (["--group=" + module] if module else []) + ["--at-boot", at]
        if action == "unlock-pause":
            if at not in ("on", "off") or hosts:
                raise KiwiError("unlock-pause: at is on or off, and no machine: it is the whole network's")
            return list(self.kiwi) + ["unlock", self.fleet_path, "--pause", at]
        if action in ("ring-off", "ring-on"):    # a Tang server's own switch: its name is the module
            if not module or not MODULE.match(module):
                raise KiwiError("which Tang server?")
            return list(self.kiwi) + ["ring", self.fleet_path, module, action[len("ring-"):]]
        if action == "mtu-write":           # the MTU found, written for the node and its master (mtu --write)
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            return list(self.kiwi) + ["mtu", self.fleet_path, hosts[0], "--write"]
        if action == "rotate-luks":         # at: the machines (a,b) whose waiting new one is from before (luks.renew, anew)
            if not hosts:
                raise KiwiError("which machine?")
            if at and not all(HOST.match(n) for n in at.split(",")):
                raise KiwiError("rotate-luks: at is the machines whose waiting new LUKS password is replaced, a,b")
            return list(self.kiwi) + ["rotate", self.fleet_path, "luks"] + list(hosts) + (["--anew", at] if at else [])
        if action == "nbde-tang":
            return list(self.kiwi) + ["unlock", self.fleet_path, "--tang"]
        if action == "desk-joined":
            if len(hosts) != 1:
                raise KiwiError("which desktop?")
            return list(self.kiwi) + ["client", "joined", self.fleet_path, hosts[0]]
        if action == "desk-build":  # a person's computer: Fedora's installer with its system and a join code
            if len(hosts) != 1:
                raise KiwiError("which desktop?")
            os.makedirs(self.media_dir(), mode=0o700, exist_ok=True)
            isomod.room_for(self.media_dir(), hosts[0], isomod.DESK_ROOM)
            out = os.path.join(self.media_dir(), hosts[0], hosts[0] + ".iso")
            # how it is installed comes from its settings (its page, Settings); its join command on the input
            # (desk_media): made here, on no command line
            return list(self.kiwi) + ["client", "iso", self.fleet_path, hosts[0], "--output", out, "--join-stdin"]
        if action == "build":       # about 1 GB of memory each: one at a time, asked for by name
            if len(hosts) != 1:
                raise KiwiError("which machine?")
            os.makedirs(self.media_dir(), mode=0o700, exist_ok=True)
            row = next((h for h in (self.fleet_info() or {}).get("hosts") or [] if h.get("name") == hosts[0]), {})
            small = systems.get(row.get("target")).MEDIA in ("ignition", "live")          # (thin.py)
            isomod.room_for(self.media_dir(), hosts[0], isomod.THIN_ROOM if small else isomod.MEDIA_ROOM)
        cmd, takes_hosts = ACTIONS[action]
        argv = list(self.kiwi) + [cmd, self.fleet_path]
        if takes_hosts:
            argv += list(hosts)
        if action == "apply" and module:    # what a person answered to the apply before (applyask.py)
            argv += applyask.options(self._answers_of(hosts, module))
        if action == "watch":
            argv.append("--once")
        return argv

    @staticmethod
    def job_id():
        """A new job's id: when it was made, and six hex digits."""
        return time.strftime("%Y%m%d-%H%M%S-") + pysecrets.token_hex(3)

    AUTOMATIC = ("control", "riseup", "certificate", "runbook")     # who starts a job without a person

    def start(self, action, hosts=(), user="admin", wait=False, at="", module="", only=False, secret=None, why="",
              self_first=True, job=None, step=False, until=0, again=False, save_try=None, self_job=None, network_update=False,
              check_masters=False, confirmed=None):
        """A job in a thread; its id. The jobs wait for each other. `secret`: given to the command on
        its stdin and kept nowhere (a machine's login password for adopt). `why`: a step of a rotation
        the control node takes by itself (rotation_tick). Update network with a newer release out: this node
        updates itself first and the network's update follows after its restart (selfupdate.py; `self_first`
        False: the update itself, as handed over). `job`: its id, made beforehand (job_id) by who names it
        somewhere before it can end. `step`: of an offboarding, which goes on also without who began it (_may_no_more).
        `until`: when the maintenance window it was started in ends (image_tick). `again`: setup installs a rented
        server again although it was installed before (next --install-again: Install at … asks for it by name)."""
        # a copy pushed over SSH a moment ago is the one this job works with, not the one still open
        # here (lab, 8 Dec 2026: an apply right after a push rendered the machine without its new part)
        self.reload_if_pushed(wait=False)
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if again is not False:              # (before anything is made for the job: media_join_group makes a group)
            why_not = not_taken(action, hosts, at.strip(), module.strip(), only, again)
            if why_not:
                raise KiwiError(why_not)
        why_not = self.charge.holds() if user in self.AUTOMATIC or self.charge.over is not None else ""
        if why_not:
            raise util.NamedError("not-in-charge", why_not)
        for h in hosts:
            if not HOST.match(h):
                raise KiwiError("not a machine's name: %r" % h)
        me = os.environ.get("KIWI_CONTROL_HOST")    # this node last: its own apply may restart this page
        automatic = action in ("update", "self-update") and user == "control"
        if automatic and (action == "self-update" or not hosts and self_first) and me in self.skips.current(self.clock()):
            raise KiwiError("The control node skips this window.")
        if action == "update" and not hosts and self_first and me:
            to = self.newest_release()
            if to and selfupdate.takes(VERSION, to):
                # The controller follows this job across our restart. Even the same person can start another update meanwhile.
                first = self.job_id()
                with self._ending:      # another job can be checking whose hand-over it is as it ends
                    # One that is under way goes on by itself after the restart. A second request took its place, person and all.
                    # (one whose first step failed can be asked for again at once)
                    before = selfupdate.read(self.dir) or {}
                    if not before.get("job") and ((before.get("self_job") and self.job(before["self_job"])) or {}).get("state") in ("waiting", "running", "ok"):
                        raise KiwiError("Update network is under way already. It goes on by itself.")
                    selfupdate.hand_over(self.dir, user, VERSION, to, time.time(), person=self.person_of(user), self_job=first)
                try:
                    return self.start("self-update", [me], user=user, wait=wait, at=to, job=first)
                except Exception:
                    with self._ending:
                        if (selfupdate.read(self.dir) or {}).get("self_job") == first:
                            selfupdate.done(self.dir)
                    raise
        # Also after a self-update handed the network job to the new control node. Never
        # pass an empty selection to apply: that would mean every machine again.
        if automatic and action == "update" and not hosts:
            skipped = self.skips.current(self.clock())
            if skipped:
                network_update = True
                hosts = [n for n in update_hosts((self.fleet_info() or {}).get("hosts")) if n not in skipped]
                if not hosts:
                    raise util.NamedError("every-machine-skips", "Every machine skips this window.")
        if action not in ORDERED:       # (not where the order says something: a move's machine it leaves, then where it goes)
            hosts = [h for h in hosts if h != me] + [h for h in hosts if h == me]
        jid = job or self.job_id()
        # Skip can leave one master, and a person can retry the control node's own job. Neither asked for that master by itself.
        named_one = len(hosts) == 1 and user not in self.AUTOMATIC and not network_update and not check_masters
        argv = self.argv(action, hosts, at.strip(), module.strip(), only, why=why, job=jid, again=again, network_update=network_update,
                         check_masters=not named_one, confirmed=confirmed)
        if action == "update":                  # its machines, in its order: each one's History says so, and how it went
            network_update = network_update or not hosts     # Retry names the ones left even when nobody named one
            hosts = [a for a in argv[argv.index("--update") + 1:] if not a.startswith("-")]    # (not its options)
        meta = {"id": jid, "action": action, "hosts": list(hosts), "user": user, "person": self.person_of(user),
                "state": "waiting", "started": None, "ended": None, "rc": None,
                "asked": self.clock(), "priority": "control" if user in self.OWN else "person",
                # all else it was asked for (an app, a snapshot's time, set up but never install): Retry asks for the same
                "ask": {k: v for k, v in (("at", at.strip()), ("module", module.strip()), ("only", bool(only)),
                                                  ("again", again)) if v}}      # (`again`: for Retry's question, never run by it)
        if action == "vps-snapshot":
            meta["ask"]["confirmed"] = argv[-1].removeprefix("--confirmed=")
        if action == "update":
            meta["network_update"] = network_update
            meta["named_one"] = named_one
            # its own update of a machine that was off (_apply_who_is_back): one skipped meanwhile keeps its skip
            waits = self.waiting() if automatic and not network_update else {}
            if any((waits.get(h) or {}).get("user") == "control" or (waits.get(h) or {}).get("own_update") for h in hosts):
                meta["keep_skips"] = True
        if self_job:
            meta["self_job"] = self_job
        if step:
            meta["step"] = True
        if any(n == user for n, _k in self.controllers()):
            meta["controller"] = True           # (gone from the list when the job's turn comes: _may_no_more)
        if until:
            meta["until"] = int(until)
        if action in ("netboot", "old-data"):   # reinstall (restart: now) or cancel; the part: what its state and History say
            meta["module"] = module.strip()
        plan = None
        if action == "setup" and not only and not at.strip():
            from . import config, install, providers
            h = config.Fleet.load(self.fleet_path).hosts.get(hosts[0])
            if h and providers.installs(h.provider()):
                plan = install.plan(h, self.media_dir(), resolve=True)
                # A plain next can install too. Only an internal caller may start with the facts as they are now.
                if confirmed is not None:
                    install.check(plan, confirmed)
                argv.append("--confirmed=" + install.confirmed(plan))
            elif confirmed or (again and h and h.provider()):
                raise KiwiError("The server changed. Check the install again.")
        if action == "self-unlock-on":
            with self._self_lock:
                for h in hosts:
                    if (self.job(self._self_on.get(h) or "") or {}).get("state") in ("waiting", "running"):
                        raise KiwiError("%s: Self-unlock is being turned on already" % h)
                self._write(meta)
                self._self_on.update({h: jid for h in hosts})
        elif action == "setup" and not only and not at.strip():
            # A plain next can install too. A second click must not wait for the first install to let go of
            # the server. Keep each job until its own end: stopping a waiter must not hide a running job.
            with self._turns:
                sid = (plan["provider"], plan["sid"]) if plan and plan["sid"] is not None else None
                for first, server in self._installs.values():
                    same = first["hosts"] == meta["hosts"] or sid is not None and server == sid
                    if (again or plan) and same and first["state"] in ("waiting", "running"):
                        raise KiwiError("The install of %s is already in job %s." % (first["hosts"][0], first["id"]))
                self._installs[jid] = meta, sid
        try:
            join_wait = self.media_join_group(action, hosts, user, only, again, plan)
            if join_wait:
                meta["join_wait"] = join_wait
            if action != "self-unlock-on":
                self._write(meta)
            t = self._start_job(meta, argv, secret, at, module, save_try)
        except BaseException:
            self._release_job(meta)
            raise
        if wait:
            t.join()
        return jid

    def _release_job(self, meta):
        # Even a failed audit write or a worker that never reached its turn must leave no place in the queue.
        with self._turns:
            self._installs.pop(meta["id"], None)
            self._queue[:] = [q for q in self._queue if q["id"] != meta["id"]]
            self._held_ids().discard(meta["id"])
            self._turns.notify_all()
        if meta["state"] in ("waiting", "running"):
            meta.update(state="failed", ended=self.clock(), rc=1)
            self._write(meta)

    def _start_job(self, meta, argv, secret, at, module, save_try=None):
        action, hosts, user, jid = meta["action"], meta["hosts"], meta["user"], meta["id"]
        if action in CHANGES:
            more = {k: v for k, v in (("part", module.strip()), ("from", at.strip())) if v and action == "restore"}
            if action == "apply" and module.strip():        # what a person answered to the apply before
                more = {"part": applyask.said(applyask.parse(module.strip()))}
            if action == "ai-load":         # which model (a name, no secret)
                more = {"part": "ai: %s" % at.strip()}
            if action == "address-allow":   # which address got past the masters' gate
                more = {"allowed_address": at.strip()}
            if action == "peer-remove":
                more = {"key": at.strip(), "part": at.strip()[:8]}
            if action == "boot-key-accept":     # which key counts as this machine's boot system from now on (public)
                more = {"key": at.strip()}
            if action == "netboot" and module.strip():
                more = {"netboot": module.strip()}
            if action == "self-unlock-on" and at.strip():
                more = {"part": "for an update" if at.strip().startswith("update:") else "%s h" % at.strip()}
            if action == "reboot" and at.strip() == "self":
                more = {"part": "with self-unlock"}
            # how disks open at boot: what was set, not only that it was (the review of 26 Dec 2026). Kept in the signed
            # line, and a row of the audit log shows it (timeline.SET)
            if action in ("at-boot", "unlock-pause", "unlock", "reboot", "wake") and at.strip() and at.strip() != "self":
                more = dict({"at": at.strip()}, **({"group": module.strip()} if module.strip() else {}))
            if action in ("ring-off", "ring-on", "rotate-ring") and module.strip():
                more = {"tang": module.strip()}
            if action == "service":
                more = {"part": "%s: %s" % (module.strip(), at.strip())}
            if action in ("move", "move-gone", "switch", "switch-gone", "old-data"):
                more = {"part": module.strip()}
            if action == "self-update":     # from which release to which
                more = {"part": "%s to %s" % (VERSION, at.strip())}
            if action in ("erase", "export"):   # the account's name and the parts chosen: nothing more of the person
                more = {"name": at.strip(), "chosen": [k for k in module.strip().split(",") if k]}
            self.audit(user, action, hosts=list(hosts), job=jid, **more)
        if self._summed(meta) and action != "wake" and os.environ.get("KIWI_CONTROL_HOST") in meta["hosts"]:
            # it applies this node's own machine: the job ends with this node's restart. Kept on disk now, so that
            # afterwards it says "restarted" (with why), not "no such job" (kiwi2, 13 Dec 2026)
            meta["restarts_control"] = True
            with contextlib.suppress(OSError, ValueError):
                self._keep(meta)
        if action == "card":
            secret = self._card_disks()

        def worker():
            try:
                self._run(meta, argv, secret, **({"save_try": save_try} if save_try else {}))
            finally:
                self._release_job(meta)
        t = threading.Thread(target=worker, daemon=True)
        self._enqueue(meta, t)             # (before its thread runs: its place is the one it was asked at)
        t.start()
        return t

    # ---- the queue (docs/design/jobs.md): which waiting job is next -------------------------------------------------
    OWN = ("control", "riseup", "certificate", "runbook")       # who the control node's own jobs are asked by: after a person's
    QUEUE_TICK = 5          # seconds between two looks of a waiting job at what it waits for

    def _enqueue(self, meta, thread=None):
        """A job into the queue, at its place: after the jobs of its priority that were asked before it; a person's before
        the control node's own. One that waits for nothing (FREE) is never in it."""
        if meta["action"] in self.FREE and meta.get("hosts"):
            return None
        me = {"id": meta["id"], "machines": self._machines_of(meta), "thread": thread,
              "at": (meta.get("priority") == "control", meta.get("asked") or 0)}
        with self._turns:
            self._queue.insert(len([q for q in self._queue if q["at"] <= me["at"]]), me)
        return me

    @staticmethod
    def _clash(a, b):
        return a is EVERY or b is EVERY or bool(a & b)

    def _before(self, me):
        """How many jobs a waiting one waits for: the ones past the queue that work on its machines, and the ones before
        it in the queue that do (it passes jobs on other machines, never one it would hold up). Called with _turns held."""
        ahead = [q for q in self._queue[:self._queue.index(me)] if not q.get("rules_hold")]     # (_join_rules: it holds up nobody)
        return len([1 for m in self._going.values() if self._clash(m, me["machines"])]) \
            + len([1 for q in ahead if self._clash(q["machines"], me["machines"])])

    def _held_ids(self):
        """The jobs that wait for the masters to take a group's rules (_join_rules): they hold up no other job."""
        return self.__dict__.setdefault("_held", set())

    @contextlib.contextmanager
    def _turn(self, meta):
        """A job waits here for its turn and has it until it ends. While it waits, its entry says how many are before it
        (`position`, `waits`). Stopped while it waits, it leaves the queue at once and never had a turn."""
        with self._turns:
            me = next((q for q in self._queue if q["id"] == meta["id"]), None)
        if me is None:                          # (FREE: beside everything)
            yield
            return
        said = None
        masters = []
        if meta["action"] in self.GOING:        # the masters in use, when there are two (asked before the queue is held)
            from . import machtable
            masters = [m["name"] for m in machtable.masters_in_use(self.fleet_info() or {})]
        with self._turns:
            while meta["id"] not in self._stopped:
                # (a job whose thread died before its turn holds nobody up)
                self._queue[:] = [q for q in self._queue if q is me or q["thread"] is None or q["thread"].ident is None or q["thread"].is_alive()]
                n = self._before(me)
                hold, refused = ("", "") if n else self._other_master(meta, me, masters)
                me["rules_hold"] = False
                if not n and not hold and not refused:
                    hold, refused = self._join_rules(meta)
                    # waiting for the masters, it holds up no other job: not the apply it may need, nor the one that
                    # brings this node's own machine its pieces (want), nor other media (an outside review, 26 Dec 2026)
                    me["rules_hold"] = bool(hold)
                (self._held_ids().add if me["rules_hold"] else self._held_ids().discard)(meta["id"])
                if refused:                     # the hold ended without what it waited for: nothing is done (_run says why)
                    meta["refused"] = refused
                    break
                if not n and not hold:
                    refused = self._may_no_more(meta)
                    if refused:
                        meta["refused"] = refused
                        break
                    self._going[meta["id"]] = me["machines"]
                    # from now: the other master's restart waits for this one (a job of several machines takes each
                    # down at its own turn, and says so then)
                    if meta["action"] in self.GOING and len(meta["hosts"]) == 1:
                        self._goes_down(meta["hosts"][0], self.GOING[meta["action"]], by=meta.get("person") or meta["user"], job=meta["id"])
                    if me.get("came"):          # its command asks the master it waited for before it goes (careful.master_back)
                        meta["waited_for"] = sorted(me["came"])
                    break
                now = "%d job%s before it" % (n, "" if n == 1 else "s") if n else hold
                if now != said:
                    said = now
                    meta.update(position=n, waits=now)
                    self._write(meta)
                self._turns.wait(self.QUEUE_TICK)
            self._queue.remove(me)
            self._held_ids().discard(meta["id"])
            self._turns.notify_all()
        for k in ("position", "waits"):
            meta.pop(k, None)
        try:
            yield
        finally:
            with self._turns:
                self._going.pop(meta["id"], None)
                self._turns.notify_all()

    def _may_no_more(self, meta):
        """Why a job that waited is not begun: who asked for it may not start it any more (another role, a deleted or
        disabled account). "" when it goes on. What this node does by itself asks nobody."""
        from . import may
        who, needs = str(meta.get("user") or ""), may.job_needs(
            meta["action"], (meta.get("ask") or {}).get("at") or "", (meta.get("ask") or {}).get("module") or "")
        # (a click on the game page: play_start asked for its group; a step of an offboarding goes on without who began it)
        if who in self.OWN or who in self.AUTOMATIC or who.startswith("play:") or meta.get("step"):
            return ""
        account, page = who[8:] if who.startswith("account:") else "", emergencylogin.by_password(who) or who.startswith("account:")
        names, (controllers, accounts) = dict(self.controllers()), self.barred()
        gone = names and who not in names and (meta.get("controller") or self.roles_on())
        if (not page and (who in controllers or gone)) or {account, meta.get("person") or ""} & set(accounts):
            return "%s may not do this any more: nothing was done" % (meta.get("person") or account or who)
        if not needs:
            return ""
        said = SAID_PERSON.set(meta.get("person") or "")        # (a shared controller: the person it named then)
        try:
            role = self.role_of(who, controller=not page)
        finally:
            SAID_PERSON.reset(said)
        return "" if may.allows(role, needs) else "%s may not do this any more: nothing was done" % (meta.get("person") or who.split(":")[-1])

    def _other_master(self, meta, me, masters):
        """The hold of a job that takes a master in use down (a restart, a power-off) while the other one is down on
        purpose and coming back: (words, "") while it waits, until that one has reported from another boot; never both
        away at once (docs/design/two-masters.md). ("", why) when that one is not back after the time a planned restart
        may take: this job fails with `why` and nothing is done. Asked again then, it goes: the other one's restart is
        a fault by now, and a person decides. A restart that did not happen after all (its job failed or was stopped)
        ends the hold. ("", "") for any other job. Called with _turns held."""
        if meta["action"] not in self.GOING or not set(meta["hosts"]) & set(masters):
            return "", ""
        from . import watchdog
        now, waits, late = self.clock(), [], []
        with self._down_lock:
            down = {n: dict(e) for n, e in self._down.items()}
        held = me.setdefault("held", {})        # the other master -> (since when it is down, the boot it went down from)
        for m in masters:
            if m in meta["hosts"]:
                continue
            e = down.get(m)
            if e and e["why"] != "poweroff" and now - e["at"] <= watchdog.PLANNED_WAIT:
                held[m] = (e["at"], e["boot"])
                waits.append(m)
            elif m in held:                     # no longer down on purpose
                at, boot = held[m]
                if (self._boots.get(m) != boot) if boot else self._reported_at.get(m, 0) > at + 60:
                    del held[m]                 # it reported from another boot: back, as far as this node hears
                    me.setdefault("came", set()).add(m)
                elif now - at <= watchdog.PLANNED_WAIT:
                    del held[m]                 # its restart did not happen (its job failed or was stopped): it is up
                else:
                    late.append(m)              # its time ran out
        if waits:
            return "until %s is back" % " and ".join(waits), ""
        if late:
            mine = ", ".join(h for h in meta["hosts"] if h in masters)
            return "", ("%s is not %s: %s is not back from its restart after %d minutes, and %s carries the network alone. "
                        "Asked again, it is done" % (mine, "restarted" if meta["action"] == "reboot" else "switched off",
                                                     " and ".join(late), watchdog.PLANNED_WAIT // 60, mine))
        return "", ""

    def _down_from_jobs(self):
        """At start: the machines a kept job restarted that have not reported since are down on purpose still (down()):
        this node's restart forgot them, and the other master's restart went ahead (docs/design/jobs.md)."""
        from . import watchdog
        d = os.path.join(self.dir, "jobs")
        for f in sorted(os.listdir(d))[-20:] if os.path.isdir(d) else []:
            with contextlib.suppress(OSError, ValueError, TypeError, KeyError):
                j = json.loads(util.read_text(os.path.join(d, f)))
                if j.get("state") in ("failed", "stopped"):
                    continue
                if "went" in j:         # (of several: those it did not wait for, or was at when this node went)
                    for h, at in j["went"].items():
                        if h not in j["came"] and h != os.environ.get("KIWI_CONTROL_HOST") and 0 <= time.time() - at < watchdog.PLANNED_WAIT:
                            self._down[h] = {"why": "reboot", "by": j.get("person") or j.get("user") or "", "job": None, "at": at, "boot": None}
                elif j.get("action") == "reboot" and j.get("state") == "ok" and not j.get("back") \
                        and 0 <= time.time() - float(j["ended"]) < watchdog.PLANNED_WAIT:
                    for h in j.get("hosts") or []:
                        if h != os.environ.get("KIWI_CONTROL_HOST"):        # (its own restart: it is back, _restarted_jobs)
                            self._down[h] = {"why": "reboot", "by": j.get("person") or j.get("user") or "", "job": j["id"],
                                             "at": int(self.clock() - (time.time() - float(j["ended"]))), "boot": None}

    def queue(self):
        """The waiting jobs in their order: [{id, action, hosts, user, person, priority, asked, position, waits}]."""
        with self._turns:
            ids = [q["id"] for q in self._queue]
        out = []
        for jid in ids:
            j = self.job(jid) or {}
            if j.get("state") == "waiting":
                out.append({k: j.get(k) for k in ("id", "action", "hosts", "user", "person", "priority", "asked", "position", "waits")})
        return out

    @contextlib.contextmanager
    def _working_on(self, meta):
        """While a job runs: the machines the look leaves alone. One in the middle of an apply
        would look broken."""
        def union():
            mine = list(self._working.values())
            return None if not mine else EVERY if any(m is EVERY for m in mine) else set().union(*mine)
        self._working[meta["id"]] = self._machines_of(meta)
        if meta["action"] == "self-update" or meta.get("restarts_control") and meta["action"] not in self.GOING:
            self._ends_here[meta["id"]] = {"name": os.environ.get("KIWI_CONTROL_HOST") or "", "by": meta.get("person") or meta["user"],
                                           "why": "update" if "update" in meta["action"] else "apply", "at": int(self.clock()), "control": True}
            # The service can go away before the job has written its end.
            me = self._ends_here[meta["id"]]["name"]
            with self._down_lock:
                if self._boots.get(me):
                    self._plan_restart(me, meta["id"])
        self._busy = union()
        self._note_working(meta)
        try:
            yield
        finally:
            self._working.pop(meta["id"], None)
            self._ends_here.pop(meta["id"], None)
            self._busy = union()
            self._note_working()

    def forget_working(self):
        """At the start of the page: no job of it runs yet, whatever the process before left."""
        self._note_working()

    def _note_working(self, meta=None):
        """Into the machine's memory, for the spare that wants to take over: a job runs here (takeover.HAND)."""
        base = os.environ.get("KIWI_STORE_RAM")
        if not base or not os.path.isdir(base):
            return
        path = os.path.join(base, "working")
        with contextlib.suppress(OSError):
            if meta is not None:
                util.write_text(path, "%s %s" % (meta["action"], " ".join(meta.get("hosts") or [])) + "\n", 0o600)
            elif not self._working and os.path.exists(path):
                os.remove(path)

    # the jobs that work on the machines they name and on nothing the others share: they run side by side
    SIDE_BY_SIDE = ("apply", "boot-keys", "status", "plan", "reboot", "self-unlock-on", "self-unlock-off", "poweroff", "firmware", "firmware-now", "service", "desk-build",
                    "vps-snapshot", "prune",     # prune: its backup servers only (restic locks the repository itself)
                    "old-data")                  # old-data: folders of its one machine that nothing there uses any more

    def _machines_of(self, meta):
        """The machines a job works on, or EVERY: a job without names, or one that changes more
        than its machines (a removal, a rotation, a restore), has the node to itself."""
        me = os.environ.get("KIWI_CONTROL_HOST")    # its own apply restarts this page, and every job with it
        if meta.get("hosts") and meta["action"] in self.SIDE_BY_SIDE and not (me in meta["hosts"] and meta["action"] == "apply"):
            mine = set(meta["hosts"])
            if meta["action"] == "reboot" and len(mine) > 1:    # a master among several has its turn later: until then the
                from . import machtable                         # other one is not taken down by another job either
                masters = {m["name"] for m in machtable.masters_in_use(self.fleet_info() or {})}
                mine |= masters if mine & masters else set()
            return mine
        return EVERY

    # the jobs that only talk to one machine that waits or is off, and change nothing the others read: beside everything,
    # also beside an update that waits for that very machine to come back (the research of 13 Dec 2026: Unlock disk
    # waited behind the update that waited for the disk)
    FREE = ("unlock", "address-allow", "wake", "vps-restart")

    PUSHED_WAIT = 300       # seconds a job waits for the node's lock to take a copy pushed over SSH (for a push that is not
    #                         finished: PUSH_WAIT, as every change; it holds the node's lock meanwhile)

    def _cancel_restart(self, job):
        with self._down_lock:
            for name, plan in list(self._planned.items()):
                if plan["job"] == job:
                    del self._planned[name]
                    if name in self._goodbye and name in self._down:
                        self._down[name]["job"] = None
                    else:
                        self._down.pop(name, None)
                    self._keep_boots()

    def _run(self, meta, argv, secret=None, save_try=None):
        ASKS.set(False)                 # (a job waits for its turn, never refused as a request is: Gate.WAITERS)
        try:
            self._run_job(meta, argv, secret, save_try)
        except (KiwiError, OSError) as e:
            self._cancel_restart(meta["id"])
            # A process lock can time out even before _turn has taken this job out of the queue.
            with self._turns:
                self._queue[:] = [q for q in self._queue if q["id"] != meta["id"]]
                self._held_ids().discard(meta["id"])
                self._going.pop(meta["id"], None)
                self._turns.notify_all()
            meta.update(state="failed", ended=self.clock(), rc=1, error=str(e))
            self._write(meta)
            with contextlib.suppress(OSError):
                with open(os.open(os.path.join(self.jobs_dir, meta["id"] + ".log"), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600), "a") as out:
                    out.write(str(e) + "\n")
            with contextlib.suppress(OSError, ValueError):
                self._keep(meta)

    def _run_job(self, meta, argv, secret, save_try=None):
        # a copy pushed over SSH since this node opened its own is the one the job works with: the job
        # waits for what holds the node (the look after a login, lab 8 Dec 2026), and never runs on the old one
        refuse, free = None, meta["action"] in self.FREE and bool(meta.get("hosts"))
        if self._pushed():
            took = self.reload_if_pushed(wait=not free, timeout=None if free else self.PUSHED_WAIT, job=True)
            if took == "busy" and not free:
                refuse = self.SYNC_RUNS + ": try again in a moment"
            elif self.locked():
                refuse = "the secret store is closed: open it with an admin's own device or the recovery key" if os.path.lexists(self.open_file) else \
                    "the network data pushed to this control node opens only with its new password: log in again"
            elif free:          # (Unlock disk after a power cut waits for nobody's login: it changes nothing here, and takes what is open)
                pass
            elif self._waits():
                refuse = self._first(self.LOGIN_FIRST)
            elif self._pushed():
                refuse = ("network data was pushed to this control node and it could not take it yet (busy for %d minutes): "
                          "nothing was done; start it again" % (self.PUSHED_WAIT // 60))
        mine = self._machines_of(meta)
        if meta["id"] in self._stopped:         # stopped while it waited for another job: not begun at all
            refuse = "stopped by %s before it began" % self._stopped[meta["id"]]
        left_out = False        # the control node's own update, its window skipped while the job waited
        erased = ""             # an account the job erased: its logins and invites end after the lock
        # its turn in the queue, then the lock (which what changes the network's data holds too); one stopped while it
        # waited takes neither and ends at once
        with self._turn(meta), \
                (contextlib.nullcontext() if free or meta["id"] in self._stopped or meta.get("refused")
                 else self.lock.anyway() if mine is EVERY else self.lock.machines(mine)), \
                self._as_it_begins(not free and meta["id"] not in self._stopped and not meta.get("refused")), \
                self._working_on(meta):
            # (a hold that ended without what it waited for: _turn; and who may do it is asked again: a controller is
            # removed under the lock this job waited for)
            refuse = refuse or meta.pop("refused", None) or self._may_no_more(meta) or ("" if free else self._waits()) or None
            # A skip may have come while the job was in the queue. A network
            # update checks again at each machine (cmd_apply).
            if not refuse and meta["user"] == "control":
                ask = meta.get("ask") or {}
                if meta["action"] == "self-update" and set(meta["hosts"]) & self.skips.current(self.clock()).keys():
                    refuse = "The control node skips this window."
                    self._release_started, left_out = "", True      # its next window starts it anew
                    meta["left_out"] = True
                if (meta["action"] == "rotate-wireguard" and ask.get("at") == "switch"
                        and ask.get("module") in self.skips.current(self.clock())
                        # (cut off after the new key was sent: the master may have it, so it goes on)
                        and not ((self.rotation_state().get("wireguard") or {}).get(ask.get("module")) or {}).get("put")):
                    refuse = "The master skips this window."
            meta.update(state="running", started=self.clock())
            self._write(meta)
            if meta["action"].startswith("rotate") and not refuse:      # what somebody knew is made new: the spare knows first
                self.spare_first()                                      # that they are out (a controller removed a moment ago)
            going = meta["action"] in self.GOING and len(meta["hosts"]) == 1      # (of several each at its turn: _told_down)
            log = os.path.join(self.jobs_dir, meta["id"] + ".log")
            from . import jobsummary
            self._kept_logs[meta["id"]] = {"at": 0, "kept": jobsummary.Kept(self.LOG_KEPT), "lock": threading.Lock()}
            env = self._env()
            # a log that cannot be written (the RAM disk full, the research of 13 Dec 2026): the job ends as failed and
            # says so, never "running" for ever with its thread gone
            try:
                with open(os.open(log, os.O_WRONLY | os.O_CREAT, 0o600), "w") as fh, self._spare_asked(meta, env):
                    try:
                        if refuse or meta["id"] in self._stopped:      # (also stopped in the moment it got its turn)
                            fh.write((refuse or "stopped by %s before it began" % self._stopped[meta["id"]]) + "\n")
                            rc = 1
                        else:
                            if going and os.environ.get("KIWI_CONTROL_HOST") in meta["hosts"]:
                                time.sleep(self.TOLD_BEFORE)    # (the streams look every second: each open app is told first)
                            if meta["user"] == "control":   # nobody asked for it: no master is "asked for by itself"
                                env["KIWI_CONTROL_OWN"] = "1"   # in it (careful.py: the other master is looked at)
                            if meta.get("waited_for"):      # the master its restart waited for: asked before it goes (cmd_power)
                                env["KIWI_WAITED_FOR"] = " ".join(meta["waited_for"])
                            if meta.get("until"):           # no restart of a master in RAM after it (renew.in_time)
                                env["KIWI_UNTIL"] = str(meta["until"])
                            if meta.get("keep_skips"):
                                env["KIWI_KEEP_SKIPS"] = "1"
                            if meta["action"] == "card":       # a disk may have been reported while the job waited
                                secret.update(self._card_disks())
                                secret = json.dumps(secret)
                            # its own process group: Stop ends it and whatever it started (ssh, age), not this node
                            proc = subprocess.Popen(argv, stdout=fh, stderr=subprocess.STDOUT, env=env, cwd=self.fleet_dir,
                                                    stdin=subprocess.PIPE if secret is not None else subprocess.DEVNULL,
                                                    start_new_session=True)
                            self._procs[meta["id"]] = proc
                            if save_try:        # a restart loses the queue: only a backup that began uses a try
                                if save_try["tries"] == 1:
                                    save_try["first"] = int(self.clock())
                                self._keep_saves(meta["hosts"][0], save_try)
                            if self.logs_dir != self.jobs_dir:      # what is kept of its log, while it runs
                                threading.Thread(target=self._mirroring, args=(meta["id"], proc), daemon=True).start()
                            if meta["id"] in self._stopped:     # stopped while it was being started
                                import signal
                                with contextlib.suppress(ProcessLookupError, PermissionError):
                                    os.killpg(proc.pid, signal.SIGTERM)
                            try:
                                if secret is not None:
                                    with contextlib.suppress(OSError):      # (BrokenPipe: it ended before it read it)
                                        proc.stdin.write((secret + "\n").encode())
                                        proc.stdin.close()
                                rc = self._wait(proc, meta, log)
                                if save_try and rc:
                                    self._keep_saves(meta["hosts"][0], dict(save_try, failed=True))
                            finally:
                                self._procs.pop(meta["id"], None)
                            if meta["id"] in self._stopped:
                                fh.write("\nstopped by %s\n" % self._stopped[meta["id"]])
                    except OSError as e:
                        fh.write("could not start: %s\n" % e)
                        rc = 127
            except OSError as e:
                util.warn("control: job %s: its log could not be written: %s" % (meta["id"], e))
                meta["error"] = "its log could not be written here: %s" % e.strerror if e.strerror else str(e)
                rc = 125
            self._mirror(meta["id"], last=True)     # (now: an apply of this node's own machine restarts it in a moment)
            if rc:
                self._cancel_restart(meta["id"])
            with self._ending:      # one job's ending at a time: the fleet's files, the book of waiting applies
                try:
                    if self.store.is_open():
                        self._save()            # (a push over SSH while it ran wins: the next look takes it)
                except (KiwiError, OSError) as e:
                    util.warn("control: what the job %s changed was not saved: %s" % (meta["id"], e))
                    if isinstance(e, util.LockBusy) and not e.short:
                        rc, meta["error"] = rc or 1, str(e)
                    elif not free:              # (that one changed nothing here: an unlocked machine is unlocked)
                        rc, meta["error"] = rc or 1, "what it changed is not saved: %s" % (str(e).splitlines() or ["?"])[0][:300]
                if meta["action"] == "unlock" and rc == 0:
                    with contextlib.suppress(OSError, ValueError):
                        for h in meta["hosts"]:
                            self._unlocked(h, self.clock(), meta.get("person") or meta["user"])
                if meta["action"] in ("remove", "remove-erase") and rc == 0:      # gone from the last look before the job says done:
                    try:                                        # a page that reads "ok" never sees it half there
                        self._forget_in_status(meta["hosts"])
                        self._forget_reports(meta["hosts"])
                        self.forget_waiting(*meta["hosts"])
                    except (OSError, ValueError) as e:
                        util.warn("control: the last status check still names %s: %s" % (", ".join(meta["hosts"]), e))
                if meta["action"] == "remove-erase" and rc == 0 and meta["hosts"]:    # (a data disk it did not take: no "done", wipe.KEPT)
                    from . import fleetstate, wipe
                    with contextlib.suppress(OSError, ValueError):
                        got = (fleetstate.read(self.fleet_dir).get(wipe.KEPT) or {}).get(meta["hosts"][0])
                        if isinstance(got, dict) and got.get("disks"):
                            meta["kept"] = list(got["disks"])
                        if isinstance(got, dict):       # (its network backup on /boot, and its ISOs that its provider still has: wipe.besides)
                            meta["left"] = {k: got[k] for k in ("copy", "isos") if got.get(k)}
                if meta["action"] in ("apply", "update") or meta["action"] == "self-update" and rc == 75:
                    try:
                        if self._note_applied(meta) and rc == 0:
                            rc = 75
                    except (OSError, ValueError) as e:
                        util.warn("control: what waits for its apply was not written: %s" % e)
                if meta["action"] in ("switch", "switch-gone", "move", "move-gone"):
                    try:
                        self._standby_ended(meta, rc == 0)
                    except (OSError, ValueError) as e:
                        util.warn("control: what the switchover left to do was not written: %s" % e)
                if meta["action"] == "erase":
                    self.accounts_anew()            # (the Accounts page too)
                    with contextlib.suppress(OSError, ValueError, KiwiError):
                        said = self._erase_said(meta)
                        if any(re.split("[:@]", k)[0] == "accounts" for k in said.get("erased") or []):     # (deleted with it)
                            self._nobodys(c for c, (p, _e) in self._persons_kept().items() if p == said["name"])
                            erased = said["name"]
                            self._ids.pop(erased, None)
                self._gen += 1          # whatever a job did: nothing that was read before it is kept
                meta.update(state="ok" if rc == 0 else "stopped" if meta["id"] in self._stopped else "failed",
                            ended=self.clock(), rc=rc)
                if rc == 75 and meta["action"] in ("apply", "update", "self-update") and not meta.get("error"):
                    meta.update(state="stopped", said="Update unfinished. Choose Retry to try again now.")
                if meta["action"] in ("setup", "adopt", "adopt-debian") and rc == 0:
                    # next and adopt run enroll themselves. Its stderr is in the log already, beside what else they did.
                    said = self._enroll_said(meta["hosts"][0], self._log_lines(meta), job=True)
                    if said:
                        meta["said"] = said
                elif meta["action"] in ("apply", "update") and rc == 0:
                    from . import facts
                    off = [m.group(1) for m in (re.search(r"(\S+) is switched off: skipped, nothing changed there", x) for x in self._log_lines(meta)) if m]
                    if off:         # (an update of one machine that is off said Done, 28 Dec 2026)
                        meta["said"] = "Skipped, because switched off: %s. The next check that finds it on applies it." % facts.listed(sorted(set(off)))
                if rc == 0 and meta["action"] in ("apply", "setup", "adopt", "adopt-debian") and not meta.get("said"):
                    for line in self._log_lines(meta):
                        m = jobsummary.ROLE_WAIT.match(line.removeprefix(":: "))
                        if m:
                            meta["said"] = m.group()[:140]
                            break
                if meta["state"] == "failed" and not meta.get("error"):
                    meta["error"] = self._why(meta) or refuse or ""
                if meta["action"] in ("move", "old-data"):     # what a move left behind: its record, kept or ended
                    try:
                        (self._note_moved if meta["action"] == "move" else self._old_data_ended)(meta)
                    except (OSError, ValueError) as e:
                        util.warn("control: the record of a moved app's old data was not written: %s" % e)
                # the hand-over before its end is written too: who sees the job ended sees the hand-over as it follows
                if meta["action"] == "self-update":     # the network's update follows: after the restart, or later
                    with contextlib.suppress(OSError, ValueError):
                        # (stopped by a person: they stopped Update network, of which this was the first step. It came
                        # all the same, twenty minutes later: a review, 20 Dec 2026)
                        # (one this node stopped itself, because it said nothing any more, failed: as any other)
                        person = meta["id"] in self._stopped and not self._stopped[meta["id"]].startswith("control (")
                        if (selfupdate.read(self.dir) or {}).get("self_job") == meta["id"]:
                            selfupdate.done(self.dir) if person or left_out else selfupdate.ended(self.dir, time.time())
                if meta["action"] == "update":          # the update a self-update handed over has ended: taken
                    with contextlib.suppress(OSError, ValueError):
                        if (selfupdate.read(self.dir) or {}).get("job") == meta["id"]:
                            selfupdate.done(self.dir)
                self._sweep_jobs()      # before its end is written: who sees the job ended sees the old files gone
                # A restart of this node as soon as the job says done must still hold the other master (_down_from_jobs).
                kept = {}
                with contextlib.suppress(OSError, ValueError):
                    kept = self._keep(meta)
                self._write(meta)
        if meta["action"] == "erase":
            with contextlib.suppress(OSError, ValueError, KiwiError):
                self._nobodys_put()
            if erased:      # (outside the job's lock: the invites it made end under the join lock, which comes before it)
                with contextlib.suppress(OSError, ValueError, KiwiError):
                    self.role_note(erased)
        said = kept.get("summary") or {}
        why = {k: v for k, v in (("error", said.get("stopped")), ("left", said.get("left"))) if v}
        if meta["action"] in CHANGES:           # how it ended, in the log that outlives a restart (a machine's History)
            failed = self._failed_hosts(meta) if len(meta["hosts"]) > 1 and meta["state"] == "failed" else None
            if meta["action"] == "update" and meta["state"] in ("failed", "stopped") and said.get("steps"):
                # History is per machine. One can be done, another still waiting and a third have failed.
                for s in said["steps"]:
                    result = "stopped" if s["state"] in ("waiting", "left", "skipped") else s["state"]
                    self.audit(meta["user"], "update", hosts=[s["name"]], job=meta["id"], result=result,
                               person=meta.get("person"), error=s.get("error") or "")
            elif failed:                          # several at once: each machine's own result
                for res, names in (("ok", [h for h in meta["hosts"] if h not in failed]),
                                   ("failed", [h for h in meta["hosts"] if h in failed])):
                    if names:
                        self.audit(meta["user"], meta["action"], hosts=names, job=meta["id"], result=res, person=meta.get("person"))
            else:
                self.audit(meta["user"], meta["action"], hosts=meta["hosts"], job=meta["id"], result=meta["state"], person=meta.get("person"),
                           **(why if meta["state"] == "failed" else {}),
                           **(self._erase_said(meta) if meta["action"] == "erase" else {}),
                           **(self._export_said(meta) if meta["action"] == "export" else {}),
                           **({"kept": meta["kept"]} if meta.get("kept") else {}),
                           **({"left": meta["left"]} if meta.get("left") else {}),
                           **({"netboot": meta["module"]} if meta["action"] == "netboot" and meta.get("module") else {}),
                           **({"part": meta["module"]} if meta["action"] == "old-data" and meta.get("module") else {}))
        try:
            self.fleet_info(fresh=True)         # an apply changes what the next step is
        except (OSError, ValueError):
            pass
        if meta["action"] == "setup" and rc == 0:       # set up: its install media have done their work
            row = next((h for h in (self.fleet_info() or {}).get("hosts") or [] if h["name"] in meta["hosts"]), None)
            if row and row.get("phase") == "applied" and self.media(row["name"]):
                self._drop_media(row["name"])
        if meta["action"] in ("build", "desk-build") and rc == 0:       # made: its SHA-256 now, so no download waits for it
            made = self.media(meta["hosts"][0]) if meta["hosts"] else None
            if made:
                try:
                    self.media_sum(made[0])
                except OSError as e:
                    util.warn("control: the install media of %s could not be read: %s" % (meta["hosts"][0], e))
        if meta["action"] in ("status", "apply", "save", "update", "setup", "restore", "unlock", "address-allow", "peer-remove", "firmware"):
            self.look()                         # what the pages show is what is true now

    def _erase_said(self, meta):
        """What an erase did, from its last words (`accounts erase` prints them as JSON): the account's
        name and the parts by name, erased, kept, failed, left to their admin page, and where a login is not ended yet
        (`waits`). {} without."""
        try:
            with open(self._log_path(meta["id"])) as fh:
                lines = fh.read()[-20000:].splitlines()
        except OSError:
            return {}
        for line in reversed(lines):
            if line.startswith('{"erase"'):
                try:
                    said = json.loads(line)
                except ValueError:
                    return {}
                return {"name": str(said.get("erase") or ""), **{k: [str(x) for x in said.get(k) or []][:50]
                                                                  for k in ("erased", "kept", "failed", "by_hand", "waits")}}
        return {}

    def _export_said(self, meta):
        """What an export took, from its last words (`accounts export` prints them as JSON): the account's name and
        the parts by name, taken, empty, failed and left out. Never the file's name, never the password. {} without."""
        try:
            with open(self._log_path(meta["id"])) as fh:
                lines = fh.read()[-20000:].splitlines()
        except OSError:
            return {}
        for line in reversed(lines):
            if line.startswith('{"export"'):
                try:
                    said = json.loads(line)
                except ValueError:
                    return {}
                return {"name": str(said.get("export") or ""), **{k: [str(x) for x in said.get(k) or []][:50]
                                                                   for k in ("exported", "empty", "failed", "left")}}
        return {}

    def export_person(self, name, parts=(), user="admin"):
        """A person's data as one AES-256 zip, a job (export.py): {job, password}. The password is made here, goes to
        the job on its input and to the caller in this answer, once; it is kept nowhere. The file waits in
        control/exports/<job>.zip."""
        from . import export as exportmod
        pw = exportmod.password()
        return {"job": self.start("export", user=user, at=name, module=",".join(parts), secret=pw), "password": pw}

    def _failed_hosts(self, meta):
        """The machines a job of several names as failed (`failed: a, b`, its last words), or None. Of a restart: those that
        did not restart, or are not back."""
        if meta["action"] == "reboot":
            return {s["name"] for s in self.summary(meta)["steps"] if s["state"] != "ok"} or None
        try:
            with open(self._log_path(meta["id"])) as fh:
                tail = fh.read()[-2000:]
        except OSError:
            return None
        m = re.search(r"failed: ([a-z0-9, -]+)\s*$", tail)
        if not m:
            return None
        names = {x.strip() for x in m.group(1).split(",")}
        return names & set(meta["hosts"]) or None

    # ---- linked networks (federation.yaml): what each may reach, and the way out -------
    def federation(self):
        """The partners as federation.yaml has them: {name: entry}. What is wrong in it is said of the linked networks,
        never with the file's path (_of_links)."""
        from . import federation as fedmod
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        try:
            return fedmod.partners(self.fleet_dir, expand=False)
        except KiwiError as e:
            raise self._of_links(e) from None

    def linked_apply(self, partners=None):
        """The machines whose Apply brings a change of Linked networks to them, those whose Apply waits (linked_apply)."""
        return linked_apply(self.fleet_info() or {}, self.federation() if partners is None else partners)

    def _of_links(self, e):
        """A message about federation.yaml as the page and Kiwi say it: of the linked networks, not of the file they
        are kept in (the owner: people get words, never a file to open)."""
        from . import federation as fedmod
        text = getattr(e, "page", None) or str(e)
        for path in sorted({self._fleet_file(fedmod.FILE), os.path.realpath(self._fleet_file(fedmod.FILE))}, key=len, reverse=True):
            text = text.replace(path + ": ", "")
        return KiwiError(text)

    def partner_cas(self):
        """{partner: {offered, why, mark, pem, missing}}: whether this network's devices may import each
        linked network's CA (federation.ca_offer, in the page's words); pem only when they may; missing: its link file
        brought none (taking their link file again brings it: Linked networks offers it)."""
        from . import certs, linkinfo
        from . import federation as fedmod
        info = self.fleet_info() or {}
        own = [info.get("domain") or ""] + [str(h.get("hostname") or "").partition(".")[2] for h in info.get("hosts") or []]
        out = {}
        for name, p in self.federation().items():
            try:
                ok, why = fedmod.ca_offer(p, own, certs.ca_permitted(p["ca"]) if p.get("ca") else [], side="page")
            except KiwiError as e:
                ok, why = False, "its CA could not be read: %s" % e
            pem = str(p.get("ca") or "") if ok else ""
            # its fingerprint as an invite of that network ends with (32 hex digits, 8 from older releases): for people
            # to compare. Not what the CA is trusted by (it came over the link itself), so a reader that compares it
            # may take an older node's 8; only an invite's mark must be long (util.CA_MARK_DIGITS)
            # other: it said over the link that it has another CA, and nothing proves that one (linkinfo.next_ca)
            other = linkinfo.OTHER % name in (self._links_refused.get(name) or [])
            out[name] = {"offered": ok, "why": why, "pem": pem, "mark": util.ca_mark(pem), "missing": not p.get("ca"),
                         "other": other, "since": str(p.get("ca_since") or "")}
        return out

    def federation_card(self):
        """This network's card for a network someone else runs (`federate --invite`): its master's
        address, its link key (the public one), its mesh and its names. Nothing changes."""
        import shutil
        import tempfile
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        tmp = tempfile.mkdtemp(dir=self.run)
        try:
            path = os.path.join(tmp, "card.yaml")
            r = subprocess.run(list(self.kiwi) + ["federate", self.fleet_path, "--invite", path], capture_output=True, text=True,
                               stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
            if r.returncode or not os.path.isfile(path):        # (in words: a command it names is the command line's)
                raise util.failed(r.stderr, "the link file could not be made")
            return util.read_text(path)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def take_card(self, text, user="admin"):
        """Another network's card, taken (`federate --accept`): it is a partner from now on, and
        nothing is shared with it yet. Returns (what was said, line by line, in the page's words (link_said); the file
        to send back or None; the machines whose Apply brings the link to them). The file
        to send back: where it sees this network's domain as its own (translated at the link), this network's CA signed
        the names its devices give the partner's machines, {file, for, text}; certificates only, nothing secret, made
        from the requests in the card and kept nowhere here."""
        import shutil
        import tempfile
        from . import federation as fedmod
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        text = str(text or "")
        if not text.strip() or len(text) > 65536:
            raise KiwiError("paste the other network's link file: its whole text")
        with self.lock:
            tmp = tempfile.mkdtemp(dir=self.run)
            try:
                path = os.path.join(tmp, "partner.card.yaml")
                util.write_text(path, text if text.endswith("\n") else text + "\n", 0o600)
                r = subprocess.run(list(self.kiwi) + ["federate", self.fleet_path, "--accept", path], capture_output=True, text=True,
                                   stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
                if r.returncode:        # (said of the pasted text, not of the file it was put in for the command; in words)
                    raise self._of_links(util.failed(r.stderr.replace(path + ": ", ""), "the link file was not taken"))
                # a line about a file the command wrote beside the pasted one names a folder that goes now: left out
                # (this network's own link file is Download link file's)
                said = [x.lstrip(": ").strip() for x in r.stdout.splitlines() if x.strip() and tmp not in x]
                signed = None
                for f in sorted(os.listdir(tmp)):       # (`<this>.signed-for-<partner>.yaml`, written beside the card)
                    if ".signed-for-" in f and f.endswith(".yaml"):
                        signed = {"file": f, "for": f.split(".signed-for-", 1)[1][:-len(".yaml")],
                                  "text": util.read_text(os.path.join(tmp, f))}
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            self._keep_in_ram(fedmod.FILE)      # a first link made the file: it belongs with the fleet's files, encrypted on disk
            self.save_fleet()
        self.audit(user, "linked with another network (its link file taken)")
        self._gen += 1
        info = self.fleet_info(fresh=True) or {}
        try:
            raw = yaml.safe_load(text)
            found = fedmod.partners(self.fleet_dir)
        except (yaml.YAMLError, KiwiError):
            raw, found = None, {}
        said, apply = link_said(said, raw if isinstance(raw, dict) else {}, found, info,
                                (tmp, self.run, self.fleet_dir, os.path.realpath(self.fleet_dir)))
        return said, signed, apply

    def _keep_in_ram(self, name):
        """A fleet file a command just made beside the others (the first federation.yaml): on a
        control node it goes into RAM like them, a link in its place, and is saved encrypted."""
        path = self._fleet_file(name)
        if name in self._saved or os.path.islink(path) or not os.path.isfile(path):
            return
        fleet = self._fleet_file("fleet.yaml")
        if not os.path.islink(fleet):           # the fleet's files are plain here (serve on one's own computer): as they are
            return
        ram = os.path.dirname(os.path.realpath(fleet))
        data = util.read_bytes(path)
        util.write_bytes(os.path.join(ram, name), data, 0o600)
        os.remove(path)
        os.symlink(os.path.join(ram, name), path)
        self._saved[name] = ""                  # never saved yet: save_fleet encrypts it now
        self._note_files()

    def save_federation(self, changes, user="admin"):
        """{partner: {share: [...], from: [...], exit: bool, internet: bool}} into federation.yaml.
        The file says no when the change makes no sense (two exits, out through each other)."""
        import yaml
        from . import federation as fedmod
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        path = os.path.realpath(self._fleet_file(fedmod.FILE))
        with self.lock:
            if not os.path.isfile(path):
                raise KiwiError("this network is linked to no other")
            data = yaml.safe_load(util.read_text(path)) or {}
            for name, c in changes.items():
                if name not in data:
                    raise KiwiError("no linked network called %s" % name)
                share = [x for x in c.get("share") or [] if x]
                frm = [x for x in c.get("from") or [] if x]
                for x in share:
                    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,120}(:[0-9]{1,5})?", x):
                        raise KiwiError("%r is not a machine, machine:port or service.machine" % x)
                entry = dict(data[name] or {}, share=share, **{"from": frm})
                for k in ("exit", "internet"):
                    if c.get(k):        # exit: true, or the groups that leave that way
                        entry[k] = [str(x) for x in c[k]] if k == "exit" and isinstance(c[k], list) else True
                    else:
                        entry.pop(k, None)
                data[name] = entry
            try:
                fedmod.checked(path, data)      # also checks each group's range and each address against the linked VPN
            except KiwiError as e:
                raise self._of_links(e) from None
            util.write_text(path, fedmod.dump(data), 0o644)
            self.save_fleet()
        self.audit(user, "linked networks changed", partners=sorted(changes))
        self.fleet_info(fresh=True)

    def link_opened(self, name):
        """What a linked network shares with this one, as its DNS last told this one's master ([]: nothing); None: it did not say."""
        said = [((x.get("facts") or {}).get("opened") or {}).get(name) for x in (self.status() or {}).get("hosts") or []]
        return next((x for x in said if x is not None), None)

    def link_groups(self, name):
        """The VPN groups whose rules name a linked network."""
        from . import federation as fedmod
        return list(dict.fromkeys(at[-2] for at, _v in fedmod.named_in(util.read_text(self.fleet_path), name)))

    def end_link(self, name, user="admin"):
        """The link with a linked network ends on this side (leaving.end_link), also one the other network never joined. The machines
        whose Apply takes it off them, the master first: with it that network's peer goes, and it is told so (linkinfo.GOODBYE)."""
        from . import config
        with self.lock:
            if name not in self.federation():
                raise KiwiError("no linked network called %s" % name)
            leaving.end_link(config.Fleet.load(self.fleet_path), name, self._sync_store)
            self._save()
            with contextlib.suppress(OSError):
                os.remove(os.path.join(self.links_dir, name + ".json"))
            self._links_new.discard(name)
            self._links_refused.pop(name, None)
            self._links_said.pop(("network", name), None)
        self.audit(user, "ended the link with another network", partners=[name])
        self._gen += 1
        info = self.fleet_info(fresh=True) or {}
        waits = [h for h in info.get("hosts") or [] if h.get("name") in (info.get("changed") or []) and not h.get("standby_of")]
        return [h["name"] for h in sorted(waits, key=lambda h: h.get("role") != "master")]

    # ---- reads that are kept until the fleet changes (docs/design/ui.md: fast) ---------------
    def _rev(self):
        """What the reads below depend on, as it is now: the fleet's files by time and size. A page
        view costs a few stats instead of a start of kiwi-server (0.3 to 0.6 s each)."""
        out = []
        for rel in ("fleet.yaml", "federation.yaml", ".kiwi-server.json", "secrets", "secrets/devices", "secrets/onion"):
            try:
                st = os.stat(os.path.join(self.fleet_dir, rel))
                out.append((rel, st.st_mtime_ns, st.st_size))
            except OSError:
                out.append((rel, 0, 0))
        try:
            st = os.stat(self.fleet_path)
            out.append(("fleet", st.st_mtime_ns, st.st_size))
        except OSError:
            pass
        return tuple(out)

    def _read_once(self, name, make, also=()):
        """`make()`'s answer, kept while the fleet's files and `also` stay as they are and no job
        ended (five minutes at most). A failure is never kept."""
        import copy
        key = (self._gen, self._rev(), tuple(also), tuple(self.kiwi))
        hit = self._reads.get(name)
        if hit and hit[0] == key and time.monotonic() - hit[1] < 300:
            return copy.deepcopy(hit[2])
        value = make()
        self._reads[name] = (key, time.monotonic(), value)
        return copy.deepcopy(value)

    # ---- who may reach what ------------------------------------------------------------
    def access(self):
        """The VPN's groups and the linked networks with what each may reach, and the
        machines a rule can name (`access --porcelain`): {master, who, machines}."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")

        def read():
            r = subprocess.run(list(self.kiwi) + ["access", self.fleet_path, "--porcelain"], capture_output=True, text=True,
                               stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
            try:
                return json.loads(r.stdout)
            except ValueError:
                raise util.failed(r.stderr, "the access rules could not be read")
        return self._read_once("access", read)

    def save_access(self, changes, new="", new_as="nothing", user="admin", new_lan="", devices=None):
        """{who: {reach: [...], peers, internet, admin, exit}} into the fleet file (a group) or
        federation.yaml (a linked network), through `kiwi-server access`, which says no to
        a name that is none. Only what differs from now is written. `new`: a group to make.
        `exit` (two masters in use): the master a group's Internet goes through.
        Returns the names that changed."""
        from . import access as accessmod
        moved = {}
        with self.lock:
            rules = self.access()
            todo = accessmod.change_argv(rules, changes, new, new_lan, new_as)
            undo = util.Made()
            try:
                with contextlib.ExitStack() as stack:
                    # All commands share this lock and the same open store. A later refusal undoes the earlier edits.
                    folder = os.path.join(self.fleet_dir, "secrets", "devices")
                    paths = [self.fleet_path, os.path.join(self.fleet_dir, "federation.yaml"), os.path.join(folder, "groups-wait.json")]
                    if len(rules.get("masters") or []) > 1:
                        for name in self.devices():
                            paths.append(os.path.join(folder, name + ".conf"))
                            paths.extend(os.path.join(folder, "%s@%s.exit" % (name, m)) for m in rules["masters"][1:])
                    for path in paths:
                        stack.enter_context(undo.file(path))
                    for name, argv in todo:
                        r = subprocess.run(list(self.kiwi) + ["access", self.fleet_path] + argv, capture_output=True, text=True,
                                           stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
                        if r.returncode:
                            raise KiwiError("%s: %s" % (name, util.failed(r.stderr, "The access rules could not be saved.")))
                    for name, groups in (devices or {}).items():
                        got = self._device_groups(name, groups, new if not new_lan else "")
                        if got.get("changed"):
                            moved[name] = got
            except (KiwiError, OSError):
                if undo.undo():
                    raise KiwiError("Some changes could not be undone. Check Access rules and Devices.")
                raise
            if todo or moved:
                self.save_fleet()
        names = list(dict.fromkeys(n for n, _a in todo))
        if todo:
            self.audit(user, "access rules changed", who=names)
            self._rules_changed(names)
        for name, got in moved.items():
            self._audit_groups(user, name, got)
        self._groups_moved(moved)
        if todo or moved:
            self.fleet_info(fresh=True)
        return names + list(moved)

    # ---- the spare control node (spare.py, docs/design/control-twice.md) ---------------
    SPARE_EVERY = 60        # seconds between two words to the spare; a change of the network data goes within SPARE_LOOK
    SPARE_LOOK = 5
    GLANCE = 10             # seconds between two looks whether the other one took over (charge.Charge.glance), and at the names

    def spare_name(self):
        """The spare control node's machine, or "". Never this one: right after it took over the network's settings still name it."""
        if self.locked():
            return ""
        return next((h["name"] for h in (self.fleet_info() or {}).get("hosts") or [] if spare.MODULE in (h.get("modules") or [])
                     and h["name"] != os.environ.get("KIWI_CONTROL_HOST")), "")

    def spare_state(self):
        """{machine, url, sent, none, why, behind, words, level, choices}: the spare as the page, the API and Kiwi Server say it."""
        info = self.fleet_info() or {}
        name, got = self.spare_name(), dict(self._spare)
        if got.get("machine") != name:
            got = {}
        heard = self.charge.said(name) or {}
        out = {"spare": False, "machine": name, "url": info.get("spare_url") or "", "sent": got.get("sent") or 0,
               "none": got.get("did") == "none", "acting": got.get("did") == "acting", "behind": spare.behind(heard.get("version"), VERSION),
               "unsent": heard.get("unsent") or [], "why": got.get("why") or "", "choices": info.get("spare_choices") or []}
        out["level"], out["words"] = spare.said(out, self.clock()) if name else ("", "")
        out["holds"] = self.charge.holds()
        out["former"] = self.former_names()
        return out

    def former_names(self):
        """[{name, desktops, controllers}]: the names this page had before and is still served at, with the desktops and the
        controllers that know no other."""
        from . import config, fleetstate, machineagent, names
        state = fleetstate.read(self.fleet_dir)
        if not state.get("control_names") and not state.get("control_url"):
            return []
        try:
            fleet = config.Fleet.load(self.fleet_path)
            page = names.host_in(machineagent.url(fleet, self._modules()))
            return [{"name": n, "desktops": names.needs(fleet, state, n), "controllers": names.logs_in_at(fleet, state, n)}
                    for n in names.former_in(state, fleet, page)]
        except (KiwiError, OSError, ValueError):
            return []

    def end_former(self, name, user="admin"):
        """A person ends a former name: it goes with the next apply. A desktop that knows no other needs a new enrolment code, a
        controller joins again."""
        from . import fleetstate, names
        if name not in [x["name"] for x in self.former_names()]:
            raise KiwiError("the control page has no former name %s" % (name or "")[:100])
        if name not in (fleetstate.read(self.fleet_dir).get("control_names") or []):
            raise KiwiError("%s is the control page's name until its machine is applied" % name)
        fleetstate.change(self.fleet_dir, lambda state: names.end(state, [name]))
        self.audit(user, "the control page's former name %s ends" % name)
        self.fleet_info(fresh=True)

    def client_at(self, name, address, enrolled=True, who="desktop_at"):
        """A desktop reported at this name of the page (the request's Host), or its enrolment code names it (`enrolled`: False:
        it has no key yet, so it reports nowhere else); `who` "controller_at": a controller is logged in there. Only a name the
        page has or had: the Host is not in what the desktop signs."""
        from . import config, fleetstate, machineagent, names
        at = names.host_in(address)
        if not at or self._seen_at.get((who, name)) == at or self.locked():     # (closed: noted once it is open, no line at each request)
            return
        try:
            state = fleetstate.read(self.fleet_dir)
            fleet, ms = config.Fleet.load(self.fleet_path), self._modules()
            page = names.host_in(machineagent.url(fleet, ms))
            if at not in [page, names.host_in(state.get("control_url"))] + list(state.get("control_names") or []):
                return
            if at != page and names.taken(fleet, ms, at):       # (given to a machine or an app since: no report takes it back)
                return
            before = (state.get(who) or {}).get(name)
            if before != at:
                def note(st):
                    st.setdefault(who, {})[name] = at
                    if at == page:          # (a page applied by a release that did not note its name)
                        st.setdefault("control_url", "https://" + page)
                fleetstate.change(self.fleet_dir, note)
            if enrolled:
                self._seen_at[who, name] = at
        except (KiwiError, OSError, ValueError) as e:       # (its next report notes it)
            util.warn("control: where %s reports: %s" % (name, e))

    def set_spare(self, name, user="admin"):
        """Which machine is the spare ("": none), into the fleet file; the machines it concerns are applied. The job's id,
        None when nothing changed."""
        was = self.spare_name()
        if name == was:
            return None
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if self.charge.over is not None:
            raise util.NamedError("not-in-charge", self.charge.holds())
        may = (self.fleet_info(fresh=True) or {}).get("spare_choices") or []
        if name and name not in may:        # (before it is anybody's argument, and before the audit log names it)
            raise KiwiError("%s cannot be the spare control node: %s" % (name, "it can be %s" % ", ".join(may) if may else
                                                                         "that takes a second node with containers"))
        with self.lock:
            r = subprocess.run(list(self.kiwi) + ["control", "spare", self.fleet_path, name or "off", "--porcelain"], capture_output=True,
                               text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
            if r.returncode:
                raise KiwiError(util.failed(r.stderr, "not saved"))
            self.save_fleet()
        if was:             # a person says that it is none any more: nobody waits for its word (it is still asked)
            had = chargemod.holders(self.fleet_dir).get(was)
            if had:
                chargemod.note_holder(self.fleet_dir, was, had.get("urls") or [], had.get("at") or [], dropped=True)
        self.audit(user, "the spare control node is %s" % (name or "none"), hosts=[n for n in (name, was) if n])
        info = self.fleet_info(fresh=True) or {}
        if name:            # (its address from now on, not from the first word to it: spare_tick)
            chargemod.note_holder(self.fleet_dir, name, self._page_urls(info), info.get("spare_at") or [])
        return self.start("apply", [n for n in (name, was) if n], user=user)

    def _spare_read(self):
        """The network data as it rests here, all of one moment, and the time. Called with the lock held."""
        if not self.locked() and not self._pushed():
            self.save_fleet()
        self._spare_net = spare.net_files(self.fleet_dir), int(self.clock())
        return self._spare_net

    @contextlib.contextmanager
    def _as_it_begins(self, holds):
        """While jobs hold the lock (`holds`): the network data as it was before the first of them that run now. What ends
        somebody's access takes the lock alone, so all of it that was done is in there."""
        if holds:
            with self._spare_book:
                if not self._spare_jobs:
                    self._spare_net = None, 0
                    try:
                        if self.charge.asks():          # (without a spare: nothing to read)
                            self._spare_read()
                    except (KiwiError, OSError) as e:
                        util.warn("control: the network data for the spare control node: %s" % e)
                        if isinstance(e, util.LockBusy):
                            raise
                self._spare_jobs += 1
        try:
            yield
        finally:
            if holds:
                with self._spare_book:
                    self._spare_jobs -= 1

    def _spare_files(self):
        """(the network data for the spare, all of one moment; when that was the newest): read with the lock, as export() does.
        While a job holds it: as it was when the job began. A job writes the secret store and the network file one after the
        other, and the spare would keep the pair if this node died between the two; what the control node knows beside them (who
        is being offboarded since) goes along as it is now. While something else holds it for long: the files of the last time
        if they are the same, else (None, 0)."""
        if not self._spare_jobs and self.lock.acquire(timeout=self.EXPORT_WAIT):
            try:
                return self._spare_read()
            finally:
                self.lock.release()
        files, at = self._spare_net
        if spare.net_files(self.fleet_dir) == files:
            return files, int(self.clock())
        return (files, at) if self._spare_jobs else (None, 0)

    # the jobs that ask for it themselves, before a machine has only what they made new (cli.spread, machinekey.spare_knows)
    SPARE_ASKS = ("rotate", "rotate-seed", "rotate-machine-key", "rotate-ring", "rotate-luks", "rotate-ca", "rotate-wireguard")

    @contextlib.contextmanager
    def _spare_asked(self, meta, env):
        """While such a job runs: when it asks, the spare gets what is on the disk by then, not what was there when the job
        began. The job has the node to itself and waits for the answer, so all of it is of one moment."""
        if meta["action"] not in self.SPARE_ASKS or not self.charge.asks():
            yield
            return
        from . import machinekey
        folder, done = tempfile.mkdtemp(prefix="spare-ask-", dir=self.run), threading.Event()

        def answer():
            last = ""
            while not done.wait(0.2):
                try:
                    ask = util.read_text(os.path.join(folder, "ask"))
                    if ask == last:
                        continue
                    last, files = ask, spare.net_files(self.fleet_dir)
                    self._spare_net = files, int(self.clock())
                    self.spare_first()
                    why = "" if self._spare_had is files or not self.spare_name() else self._spare.get("why") or "it does not answer"
                    util.write_text(os.path.join(folder, "said"), "%s\n%s" % (ask, why), 0o600)
                except FileNotFoundError:
                    pass
                except Exception as e:      # noqa: BLE001 -- said; the job goes on without an answer
                    util.warn("control: the spare control node: %s" % e)
        env[machinekey.SPARE_ASK] = folder
        t = threading.Thread(target=answer, daemon=True)
        t.start()
        try:
            yield
        finally:
            done.set()
            shutil.rmtree(folder, ignore_errors=True)

    SPARE_FIRST = 60        # seconds something waits at most until the spare knows of it

    def spare_first(self):
        """The spare is told what is so now, before something that a takeover in its middle has to know of. One that does not
        answer holds nothing up: it is waited for SPARE_FIRST seconds, and its loop goes on asking it."""
        if self.locked() or self.charge.over is not None:
            return

        def tell():
            try:
                self.spare_tick()
            except Exception as e:      # noqa: BLE001 -- said, never what waits for it
                util.warn("control: the spare control node: %s" % e)
        t = threading.Thread(target=tell, daemon=True)
        t.start()
        t.join(self.SPARE_FIRST)

    def spare_knows(self):
        """{machine, why}: does the spare have the network data as it lies here now? It is told, and waited for as spare_first does;
        `why` it has it not, "" when it does. {} without a spare."""
        if not self.charge.asks():
            return {}
        if self.locked():
            return {"machine": "", "why": "the control node's secret store is closed"}
        name = self.spare_name()
        end = time.monotonic() + self.SPARE_FIRST
        for _ in range(2 if name else 0):       # (saved again in that moment: that is sent too, within the same wait)
            self.spare_first()
            if self._spare_had is not None and self._spare_had == spare.net_files(self.fleet_dir):
                return {"machine": name, "why": ""}
            if self._spare.get("why") or time.monotonic() >= end:
                break
        return {"machine": name, "why": self._spare.get("why") or "it does not answer"} if name else {}

    def spare_tick(self):
        """The network data to the spare, and its word that it has it (spare.send). What the page's own key does not open is
        not sent: nobody could take over with it."""
        with self._spare_turn:
            self._spare_tell()

    def _spare_tell(self):
        name = self.spare_name()
        self._forget_others(name)
        if not name:
            self._spare = {}
            return
        work = os.path.join(self.run, "spare")
        os.makedirs(work, mode=0o700, exist_ok=True)
        files, at = self._spare_files()
        if files is None:                   # it is being written: the spare keeps what it has until the next look
            return
        got = {}
        try:
            info = self.fleet_info() or {}
            chargemod.note_holder(self.fleet_dir, name, self._page_urls(info), info.get("spare_at") or [])
            spare.stage(self.fleet_dir, work, self._key(), self.clock(), files)
            r = subprocess.run(list(self.kiwi) + ["control", "spare-send", self.fleet_path, "--dir", work, "--at", str(at),
                                                  "--number", str(self.charge.now()["number"])], capture_output=True,
                               text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=600)
            got = json.loads(r.stdout) if r.returncode == 0 else {"why": util.failed(r.stderr, "it was not asked", 200)}
        except (KiwiError, OSError, ValueError, subprocess.SubprocessError) as e:
            got = {"why": (str(e).splitlines() or ["?"])[-1][:200]}
        before = self._spare if self._spare.get("machine") == name else {}
        now = {"machine": name, "did": got.get("did") or "", "why": str(got.get("why") or ""), "sent": before.get("sent") or 0}
        if got.get("did") in ("kept", "sent"):
            now["sent"], self._spare_had = at, files
            has, path = spare.net_digest(os.path.join(work, "out")), os.path.join(self.dir, "spare-has")
            if not os.path.isfile(path) or util.read_text(path).strip() != has:
                util.write_text(path, has + "\n", 0o600)
        if now["why"] and not before.get("why"):
            util.warn("control: the spare control node %s: %s" % (name, now["why"]))
        self._spare = now

    def spare_loop(self, stop):
        """The spare's own timer: the look at the machines may take minutes, and a change should not wait for it."""
        seen, at, asked, glanced = None, 0, None, time.monotonic()
        from . import offboard
        while not stop.is_set():
            try:
                shut = self.locked()        # (the masters are asked with the store open only: then it asks again at once)
                if (asked is None or time.monotonic() - asked >= self.SPARE_EVERY or not (self._looked or shut)) and self.restored() is None:
                    asked = glanced = time.monotonic()      # (also while the store is closed: the spare is asked without a key)
                    self.ca_pem()
                    try:
                        self.charge.tick(os.path.join(self.dir, "ca.pem"))
                    finally:
                        self._looked = self._looked or not shut or not self.charge.holds()
                elif time.monotonic() - glanced >= self.GLANCE and self.charge.over is None and self.restored() is None:
                    glanced = time.monotonic()
                    self.charge.glance(os.path.join(self.dir, "ca.pem"))
                    self.names_tick()
                if self.locked() or self.charge.over is not None:
                    stop.wait(self.SPARE_LOOK)
                    continue
                if self.name_me():
                    self.publish()          # (the new names are made now, and offered once this node acts)
                mark = self._rev_disk([os.path.join("control", offboard.FILE)])       # (who is refused: at once too)
                if mark != seen or time.monotonic() - at >= self.SPARE_EVERY:
                    seen, at = mark, time.monotonic()
                    self.spare_tick()
            except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                util.warn("control: the spare control node: %s" % e)
            stop.wait(self.SPARE_LOOK)

    def looks_first(self):
        """Must it still ask, after its start, whether another machine took over meanwhile (its own files do not know)? Not
        without a spare, not right after it took over itself, and not while nothing is open here: then nothing can be read or
        changed either."""
        if self._looked or not self.charge.asks() or 0 <= self.clock() - (self.charge.now().get("since") or 0) < chargemod.LEASE:
            return False
        return not self.locked() and self.restored() is None

    def pages(self):
        """(the control page's address, the spare's page's), "" for one that is not known; no command runs for it."""
        page, other = chargemod.pages(self.fleet_dir)
        if not (page and other) and not self.locked() and os.path.isfile(os.path.join(self.run, "fleet.json")):
            info = self.fleet_info() or {}
            page = page or next((h["control_url"] for h in info.get("hosts") or [] if h.get("control_url")), "")
            other = other or info.get("spare_url") or ""
        return page, other

    def page_named(self):
        """The control page's address by the network's settings, for a controller that asks at another one: it goes there once
        the page answers there (controlsync.follow_page). "" while the settings are closed."""
        if self.locked():
            return ""
        return next((h["control_url"] for h in (self.fleet_info() or {}).get("hosts") or [] if h.get("control_url")), "")

    def page_url(self):
        """Where this control node's page answers now: after a takeover at the spare's name, where it still runs in the
        spare's container (its web server has both names) and the masters lead the control page's name elsewhere."""
        page, spare_page = self.pages()
        return spare_page if spare_page and os.environ.get("KIWI_CONTROL_SPARE") and not self._named else page

    def names_tick(self):
        """After a takeover: do the masters' DNS servers lead the control page's name here by now? They take the names with
        their agent's next report once this node acts (zone.py), or with an apply. One that is off does not count."""
        from . import names
        if self._named or self.locked() or not os.environ.get("KIWI_CONTROL_SPARE"):
            return
        info, me = self.fleet_info() or {}, os.environ.get("KIWI_CONTROL_HOST") or ""
        page, row = self.pages()[0], next((h for h in info.get("hosts") or [] if h["name"] == me), {})
        mine = {row.get("vpn_ip")} | {p.get("address") for p in row.get("places") or []} - {"", None}
        at = [m["address"] for m in info.get("masters") or [] if m.get("address")] or [info["master_ip"]] * bool(info.get("master_ip"))
        said = [names.asked(a, urllib.parse.urlsplit(page).hostname or "") for a in at] if page else []
        said = [x for x in said if x is not None]
        self._named = bool(said) and all(mine & set(x) for x in said)

    @staticmethod
    def _page_urls(info):
        """The names the spare's certificate has: its own page's, and the control page's."""
        return [info.get("spare_url") or ""] + [h["control_url"] for h in info.get("hosts") or [] if h.get("control_url")]

    def _forget_others(self, name):
        """A machine that is the spare no more loses the data it had: until it says so, it is asked whether it took over.
        Nothing while the network's settings are not read (the list failed: nobody would be known), or still name this machine
        the spare: right after a takeover, until name_me swapped them, the machine before is the spare and looks like none."""
        hosts = (self.fleet_info() or {}).get("hosts") or []
        here = os.environ.get("KIWI_CONTROL_HOST")
        if not hosts or any(h["name"] == here and spare.MODULE in (h.get("modules") or []) for h in hosts):
            return
        known = {h["name"] for h in hosts}
        for other, entry in chargemod.holders(self.fleet_dir).items():
            if other == name or other == "?":
                continue
            if other in known:
                if self.clock() - self._forgot.get(other, 0) < 600:
                    continue
                self._forgot[other] = self.clock()
                try:
                    if self._charge_cli("forget", "--name", other).get("state") != "gone":
                        continue
                except (KiwiError, OSError, ValueError, subprocess.SubprocessError):
                    continue
            chargemod.forget_holder(self.fleet_dir, other)

    def _charge_cli(self, what, *more):
        r = subprocess.run(list(self.kiwi) + ["control", "charge", self.fleet_path, what] + list(more) + ["--porcelain"], capture_output=True,
                           text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=600)
        if r.returncode:
            raise KiwiError(util.failed(r.stderr, "no answer", 200))
        return json.loads(r.stdout)

    def _masters_told(self, number, name):
        """Charge's masters: {all, said}; None while they cannot be asked."""
        if self.locked():
            return None
        try:
            got = self._charge_cli("register", "--number", str(number), "--name", name)
            return {"all": list(got["all"]), "said": {m: tuple(k) if k else None for m, k in got["said"].items()}}
        except (KiwiError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
            util.warn("control: the masters were not asked who the control node is: %s" % e)
            return None

    def name_me(self):
        """After this machine took over: the network's settings name it as the control node, and the one before as its spare.
        Its pieces, the DNS record and every machine's follow from there, as after any change."""
        charge, me = self.charge.now(), os.environ.get("KIWI_CONTROL_HOST") or ""
        if not me or not charge["number"] or charge["role"] != chargemod.ACTING:
            return False
        hosts = (self.fleet_info() or {}).get("hosts") or []
        if not hosts or me not in [h["name"] for h in hosts] or any(h["name"] == me and "control" in (h.get("modules") or []) for h in hosts):
            return False
        with self.lock:
            got = self._charge_cli("swap", "--name", me)
            self.save_fleet()
        self._remember_number(charge["number"])
        if got.get("changed"):
            self.audit("control", "%s is the control node now%s" % (me, ", %s its spare" % got["before"] if got.get("before") else ""),
                       hosts=[n for n in (me, got.get("before")) if n])
        threading.Thread(target=self.arm_auto, daemon=True).start()     # (its own Tang server or its own encrypted disk opens it from now on)
        self._pieces_stamp = None
        self.fleet_info(fresh=True)
        return True

    def _remember_number(self, number):
        """Into what the network backup keeps too (.kiwi-state.json)."""
        from . import fleetstate
        fleetstate.change(self.fleet_dir, lambda st: st.update(control_number=int(number)))

    def _restored_counts(self):
        """A restored network's control node is the one, whatever its spare or the one before knew: with a number above theirs
        (charge._raise). Nothing for a network that never had a spare."""
        from . import fleetstate
        number = fleetstate.read(self.fleet_dir).get("control_number")
        number, info = number if isinstance(number, int) else 0, self.fleet_info() or {}
        name = self.spare_name()
        if name:
            chargemod.note_holder(self.fleet_dir, name, self._page_urls(info), info.get("spare_at") or [])
        if name or number:
            chargemod.write(self.fleet_dir, chargemod.ACTING, number + 1, self.charge.me, before="", free=not name, since=int(self.clock()),
                            restored=True)

    def stand_down(self, theirs):
        """The machine `theirs` took over: this one ends what it does and becomes the spare. What the other never got is kept
        beside (takeover.keep_unsent). The charge is written before the store closes: cut off here, the start goes on."""
        from . import takeover
        self.charge.over = chargemod.rank(theirs)       # from now on no job begins
        util.warn("control: %s is the control node now: this one becomes its spare" % theirs["name"])
        for jid in list(self._procs):
            self.stop(jid, "control", why="%s is the control node now" % theirs["name"])
        until = time.monotonic() + self.STOP_WAIT + 5
        while self._procs and time.monotonic() < until:
            time.sleep(0.2)
        alone = self.lock.acquire(timeout=self.STOP_WAIT + 5)       # (a person's change under way ends first; never for ever)
        try:
            try:
                if not self.locked():
                    with self._push_lock():     # (one revision, as _save; never for ever either)
                        self._write_both()
            except (KiwiError, OSError) as e:       # (it goes on: the other one is the control node already)
                util.warn("control: the network data here was not saved before that: %s" % e)
                self.audit("control", "the network data here was not saved before %s took over" % theirs["name"])
            self.audit("control", "%s took over: this machine is the spare control node now" % theirs["name"])
            has = os.path.join(self.dir, "spare-has")
            work = os.path.join(self.run, "spare")
            os.makedirs(work, mode=0o700, exist_ok=True)

            def keep():
                with contextlib.suppress(OSError):
                    takeover.keep_unsent(self.fleet_dir, work, util.read_text(has).strip() if os.path.isfile(has) else "", self.clock())
            try:
                with self._push_lock(self.EXPORT_WAIT):
                    keep()
            except util.LockBusy:       # (a push replaces the files at its very end: one that stalled has not yet)
                keep()
            known, noted = self.pages(), chargemod.holders(self.fleet_dir).get(theirs["name"]) or {}
            if known != chargemod.pages(self.fleet_dir):        # (a damaged note, a restored copy: its spare's page says where to go on)
                chargemod.note_holder(self.fleet_dir, theirs["name"], [known[1], known[0]], noted.get("at") or [])
            chargemod.write(self.fleet_dir, chargemod.SPARE, *chargemod.rank(theirs))
            with contextlib.suppress(KiwiError, OSError):
                takeover.tidy(self.fleet_dir)
        finally:
            if alone:
                self.lock.release()
        self.start_anew()

    @staticmethod
    def start_anew():
        os.execv(sys.executable, [sys.executable, "-m", "kiwiserver"] + sys.argv[1:])

    def act_again(self, user="admin"):
        """A person: this control node goes on although another one took over or nobody confirms it (that one is gone)."""
        if not self.charge.holds():
            return False
        self.audit(user, "said that this is the control node: %s" % self.charge.holds())
        self.charge.gone()
        return True

    def _rev_disk(self, also=()):
        """The encrypted network data on this disk, and the files `also`, by time and size."""
        out = []
        for name in spare.NETWORK + tuple(also):
            try:
                st = os.stat(os.path.join(self.fleet_dir, name))
                out.append((st.st_mtime_ns, st.st_size))
            except OSError:
                out.append(None)
        return out

    # ---- hidden services ---------------------------------------------------------------
    # ---- a part to another machine, and its standby (partmove.py, partstandby.py) ------
    def move_plan(self, part, src, dst, gone=False):
        """What a move would do, and what stands in its way: {part, from, to, name, steps, stops,
        notes} (`move --porcelain` without --yes: nothing changes). `gone`: the machine it leaves is
        dead; the part comes from its newest backup."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if not (MODULE.match(part or "") and HOST.match(src or "") and HOST.match(dst or "")):
            raise KiwiError("which app, from which machine, to which?")
        r = subprocess.run(list(self.kiwi) + ["move", self.fleet_path, part, src, dst, "--porcelain"] + (["--gone"] if gone else []), capture_output=True,
                           text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
        try:
            plan = json.loads(r.stdout)
        except ValueError:
            raise util.failed(r.stderr, "the preview could not be made")
        if not isinstance(plan, dict) or "stops" not in plan:
            raise KiwiError("the preview could not be made")
        return plan

    def standby(self):
        """The parts another machine keeps ready, with how old each copy is: [{part, on, ready_on,
        age}] (`standby --porcelain`). Empty when no part has a standby."""
        if self.locked():
            return []
        if not any(h.get("keep_ready") for h in (self.fleet_info() or {}).get("hosts") or []):
            return []
        r = subprocess.run(list(self.kiwi) + ["standby", self.fleet_path, "--porcelain"], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
        try:
            return list(json.loads(r.stdout).get("standby") or [])
        except (ValueError, AttributeError):
            return []

    # ---- two masters in use (docs/design/two-masters.md) ------------------------------------------------------------
    def master_preview(self, name):
        """What master_in_use would change for the standby master `name`, and what comes after it (`--in-use --dry-run`).
        Nothing is changed. KiwiError: why it cannot be."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if not HOST.match(name or ""):
            raise KiwiError("which standby master?")
        r = subprocess.run(list(self.kiwi) + ["masters", self.fleet_path, name, "--in-use", "--dry-run", "--porcelain"], capture_output=True,
                           text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=120)
        if r.returncode:
            raise util.failed(r.stderr or r.stdout, "no answer")
        try:
            return json.loads(r.stdout)
        except ValueError:
            raise KiwiError("no answer")

    def master_in_use(self, name, vpn_subnet="", user="admin"):
        """The standby master `name` made a second master in use (`kiwi-server masters NAME --in-use`, masters.in_use,
        backlog 60): its own range for phones (`vpn_subnet`, else the next free /16), its own VPN server keys at its next apply.
        What the command says: {name, first, subnet, address, wg_host, places, mesh, warnings, ...}."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if not HOST.match(name or ""):
            raise KiwiError("which standby master?")
        argv = ["masters", self.fleet_path, name, "--in-use", "--porcelain"] + (["--vpn-subnet=" + vpn_subnet] if vpn_subnet else [])
        with self.lock:
            r = subprocess.run(list(self.kiwi) + argv, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                               cwd=self.fleet_dir, env=self._env())
            if r.returncode:
                raise util.failed(r.stderr or r.stdout, "not done")
            self.save_fleet()
        try:
            out = json.loads(r.stdout)
        except ValueError:
            out = {"name": name}
        self.audit(user, "a standby master made a second master in use", hosts=[name], subnet=str(out.get("subnet") or ""))
        self.fleet_info(fresh=True)
        return out

    def standby_preview(self, name):
        """What master_standby would do now to the second master in use `name`, and what that waits for (`--standby --dry-run`; both
        masters are asked). Nothing is changed. KiwiError: why it cannot be."""
        return self._master_standby(name, "--dry-run")

    def master_standby(self, name, user="admin", wait=True):
        """The second master in use `name` a standby master again, as far as it can go now (`kiwi-server masters NAME --standby`,
        masters.stand_by, backlog 204): what the command says, {name, first, stage, devices, places, ...}. It asks both masters, up
        to minutes: its writes alone hold up what else changes the network. `wait` False: None while a job runs."""
        if self.locked():                   # (before anything is saved)
            raise KiwiError("the secret store is closed: log in")
        for again in (True, True, False):
            asked = self.standby_preview(name)
            if not self.lock.acquire(blocking=wait):
                return None
            try:                            # (nothing changed since the masters were asked, or they are asked again)
                self._change_begins()
                try:
                    out = self._master_standby(name, "--asked", said=asked)
                    break
                except util.NamedError as e:
                    if e.name != "masters-changed" or not again:
                        raise
                finally:
                    self._change_ends()     # (cut off half way too: what is done is kept, and the next one goes on from there)
            finally:
                self.lock.release()
        self.__dict__.get("_standby_waits", {}).clear()         # (what the last look found is over)
        self.audit(user, self.STANDBY_STEPS[out.get("stage") or "standby"], hosts=[name])
        self.fleet_info(fresh=True)
        return out

    STANDBY_STEPS = {"devices": "a second master in use gives up its devices",
                     "first": "a second master in use becomes a standby master: the first one carries the network without it",
                     "standby": "a second master in use made a standby master again",
                     "rest": "the keys of a former second master in use are gone"}

    def _master_standby(self, name, *more, said=None):
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if not HOST.match(name or ""):
            raise KiwiError("which master?")
        r = subprocess.run(list(self.kiwi) + ["masters", self.fleet_path, name, "--standby", "--porcelain"] + list(more), capture_output=True,
                           text=True, cwd=self.fleet_dir, env=dict(self._env(), **{util.NAMES_ASKED: "1"}), timeout=300,
                           **({"stdin": subprocess.DEVNULL} if said is None else {"input": json.dumps(said)}))
        if r.returncode:
            raise util.failed(r.stderr or r.stdout, "not done")
        try:
            return json.loads(r.stdout)
        except ValueError:
            raise KiwiError("no answer")

    STANDBY_TICK = 120      # seconds between two looks at a second master in use on its way back

    def standby_tick(self, now=None):
        """A second master in use that a person makes a standby master again (master_standby): its next step once nothing waits for it
        any more. The first run marked it; its devices' configs are changed by a person's word only. What it waits for is kept for its
        page (standby_waits). The step that was done, or None."""
        if self.locked() or self.restored() is not None:
            return None
        rows = (self.fleet_info() or {}).get("hosts") or []
        name = next((h["name"] for h in rows if h.get("going_back") or h.get("changing")), None)
        now = self.clock() if now is None else now
        kept = self.__dict__.setdefault("_standby_waits", {})
        if name is None or (kept.get("name") == name and now - kept["at"] < self.STANDBY_TICK):
            if name is None:
                kept.clear()
            return None
        try:
            rep = self.standby_preview(name)
        except (KiwiError, OSError, subprocess.TimeoutExpired) as e:
            rep = {"stage": "", "blocked": [{"machine": name, "text": str(e).splitlines()[-1][:200], "must": True}]}
        kept.clear()
        kept.update(name=name, at=now, stage=rep["stage"], blocked=rep["blocked"], devices=rep.get("devices") or [])
        if rep["stage"] in ("", "devices") or (rep["blocked"] and not rep.get("proven")):
            return None
        try:
            done = self.master_standby(name, "control", wait=False)
        except util.NamedError as e:            # (a device showed its new config, others not yet)
            if e.name not in ("master-carries", "masters-changed"):
                raise
            return None
        return (done or {}).get("stage")

    def standby_waits(self, name):
        """What the second master in use `name` waits for on its way back, as the last look found it: {stage, blocked, devices}, None
        for any other machine and before the first look."""
        kept = self.__dict__.get("_standby_waits") or {}
        return {k: kept[k] for k in ("stage", "blocked", "devices")} if kept.get("name") == name else None
    def master_places(self, name, user="admin"):
        """Every machine, desktop and device without a place on the master in use `name` gets one, with the key it has
        (`kiwi-server masters NAME --places`, backlog 60): {done, failed: [{name, error}]}. The masters' VPN servers
        get the new peers at once."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if not HOST.match(name or ""):
            raise KiwiError("which master?")
        with self.lock:
            r = subprocess.run(list(self.kiwi) + ["masters", self.fleet_path, name, "--places", "--porcelain"],
                               capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(),
                               timeout=1800)
            self.save_fleet()
        try:
            out = json.loads(r.stdout[r.stdout.index("{"):])
        except ValueError:
            if r.returncode:
                raise util.failed(r.stderr or r.stdout, "not done")
            out = {"done": [], "failed": []}
        self.audit(user, "places on a second master in use", hosts=[name], done=len(out.get("done") or []),
                   failed=len(out.get("failed") or []))
        self.fleet_info(fresh=True)
        return out

    def _onion(self, *argv):
        r = subprocess.run(list(self.kiwi) + ["onion", self.fleet_path] + list(argv), capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
        if r.returncode:
            raise util.failed(r.stderr, "not done")
        return r.stdout

    def accounts(self, *argv, user="admin"):
        """The network's accounts (`kiwi-server accounts`): JSON as it answers. What changes
        something (a code made, a request answered, an account made, a link, one deleted) is in
        the activity list."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        words = [str(a) for a in argv if not str(a).startswith("--")]
        told = words[:1] and words[0] in ("disable", "enable", "delete", "member", "group", "role", "update")
        if told:                    # (its answer first; then the apps are told, people_soon)
            argv = tuple(argv) + ("--later",)
        with self.accounts_alone() if told else contextlib.nullcontext():
            return self._accounts(argv, words, told, user)

    ACCOUNTS_WAIT = 30          # seconds a request waits for another change of the accounts

    @contextlib.contextmanager
    def accounts_alone(self):
        """One change of who is an admin at a time, until what is kept here of it is set right; a directory's from its look on (scim.py).
        The page's requests wait in the same line as for the lock (Gate.WAITERS), and not for ever: the accounts may not answer."""
        with self.lock.turn(self.accounts_turn, self.ACCOUNTS_WAIT if ASKS.get() else None) as mine:
            if not mine:
                raise KiwiError("Another change of the accounts is still under way. Nothing was changed: try again in a moment.")
            yield

    def _accounts(self, argv, words, told, user):
        try:        # where a person has data: every part on every machine is asked
            r = subprocess.run(list(self.kiwi) + ["accounts", self.fleet_path] + [str(a) for a in argv], capture_output=True,
                               text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(),
                               timeout=900 if words[:1] == ["import"] else 300 if words[:1] == ["where"] else 180)
        except subprocess.TimeoutExpired:
            if told:                            # (it may be done all the same)
                self.accounts_anew()
            if words[:1] == ["role"]:           # (nobody knows how far it came: the next tick looks)
                self._roles_looked = 0
                self.people_soon()
            raise KiwiError("the machines did not answer in time")
        if r.returncode:
            if told:
                self.accounts_anew()
            if words[:1] == ["role"]:           # (three groups one after the other: some of it may be done)
                self._roles_looked = 0
                self.people_soon()
                with contextlib.suppress(KiwiError, OSError):       # (out of admins, and not into the next group: no admin from now on)
                    self.roles_read()
            raise util.failed(r.stderr, "not done")
        if words and words[0] not in ("factors", "login", "list", "invites", "requests", "where", "groups", "members"):
            self.accounts_anew()              # something changed: the page asks anew
        if told:
            self.people_soon()
        from . import may
        try:
            said = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
        except (ValueError, IndexError):
            said = {}
        said = said if isinstance(said, dict) else {}

        def note(name, group, on):
            # Into a group: as the accounts list says it. A disabled account stays in its groups and has no role by them
            # (roles_read), and what is noted here opens the secret store to its controllers. No answer: a role that is no higher
            # than the one it has counts at once (its login does not end in between), any other comes with the next tick's look.
            if on and not looked:
                try:
                    looked.append(self.roles_read())
                except (KiwiError, OSError):
                    looked.append(False)
            has = self.account_role(name)
            if not on or not looked[0] and has and may.ROLES.index(may.GROUPS[group]) <= may.ROLES.index(has):
                self.role_note(name, group, on)
        looked = []
        if "--public" in argv:                  # (a public account's: it gives no way in here, whatever its name)
            pass
        elif words[:1] in (["delete"], ["disable"]) and len(words) > 1:
            self.role_note(words[1])
            if words[0] == "delete":
                self.persons_over([words[1]])
        elif words[:1] == ["create"] and len(words) > 1:        # (who had the name before is somebody else)
            self.persons_over([words[1]])
        elif words[:1] == ["member"] and len(words) > 2 and words[1] in may.GROUPS:
            # (as the accounts say it is now; an answer without that: as it was asked)
            note(words[2], words[1], (said.get("member") or (words[3] if len(words) > 3 else "on")) == "on")
        elif words[:1] == ["role"] and len(words) > 1:
            now = said.get("groups") or []          # (the one it has first: its login does not end in between)
            for g in sorted(may.GROUPS, key=lambda g: g not in now):
                note(words[1], g, g in now)
        elif words[:1] == ["group"] and len(words) > 3 and words[1] in may.GROUPS and words[2] in ("add", "remove"):
            for name in words[3:]:
                note(name, words[1], words[2] == "add" if "members" not in said else name in said["members"])
        if "--public" not in argv and words[:1] in (["group"], ["update"], ["enable"], ["import"], ["member"], ["role"], ["delete"], ["disable"]):
            self._roles_looked = 0      # (the next tick looks: what a read under way just then kept is set right)
        if words and words[0] in ("invite", "revoke", "accept", "deny", "create", "link", "delete", "jabber", "desktop", "connect", "member", "role",
                                  "update", "disable", "enable", "group"):
            self.audit(user, "accounts: %s%s" % ("XMPP " if "--jabber" in argv else "public " if "--public" in argv else "", words[0]),
                       name=" ".join(words[1:4] if words[0] in ("member", "role") else words[1:][:102] if words[0] == "group" else words[1:2]))
        try:
            got = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else None
        except (ValueError, IndexError):
            raise KiwiError("the accounts' answer could not be read")
        if words[:1] == ["create"] and isinstance(got, dict) and got.get("used"):       # (a directory's too: nobody sees its answer)
            self.audit(user, "accounts: a name in use before", name="%s until %s" % (got.get("name"), got["used"]))
        return got

    def accounts_import(self, text, user="admin"):
        """People from a CSV file (Accounts' Import): made, put in their groups; their links shown once."""
        if len(text) > 200000:
            raise KiwiError("the file is too big (200 KB at most)")
        d = tempfile.mkdtemp(prefix="kiwi-import-")
        try:
            path = os.path.join(d, "people.csv")
            util.write_text(path, text, 0o600)
            people = (self.accounts("import", path, user=user) or {}).get("people") or []
        finally:
            shutil.rmtree(d, ignore_errors=True)
        self.persons_over([p["name"] for p in people if not p.get("exists") and p.get("error") != "not made"])      # (as after `create`)
        self.people_soon()
        made = [p["name"] for p in people if p.get("link") or str(p.get("error") or "").startswith("made ")]     # (also one without a link)
        self.audit(user, "accounts: import", name="%d made, %d there already" % (len(made), sum(1 for p in people if p.get("exists"))))
        return people

    def accounts_anew(self, *key):
        """The next accounts_read (of `key`: of that one alone) asks the accounts themselves: they may have changed in the last half
        minute. Another dict, never the same one emptied: a read that began before keeps its old answer in the one before."""
        kept = dict(self._accounts_kept) if key else {}
        for k in (key, "down", "down --public"):        # (that it did not answer a moment ago says nothing any more)
            kept.pop(k, None)
        self._accounts_kept = kept

    def accounts_read(self, *argv):
        """What the Accounts page shows (list, invites, requests), kept 30 s. An accounts machine
        that is off answers after its time-out: once a look then, not once a list (the public accounts may run on another)."""
        now, key = self.clock(), tuple(str(a) for a in argv)
        away = "down" + (" --public" if "--public" in key else "")
        all_kept = self._accounts_kept          # (the one of now: accounts_anew)
        down = all_kept.get(away)
        if down and down[0] > now:
            raise down[1]
        kept = all_kept.get(key)
        if kept and kept[0] > now:
            return kept[1]
        try:
            answer = self.accounts(*argv)
        except KiwiError as e:
            all_kept[away] = (now + 30, e)
            raise
        all_kept[key] = (now + 30, answer)
        return answer

    # ---- the fleet's SSH CA: keys let in for a while (kiwi-server sshca) --------------------
    def sshca(self):
        """The network's SSH CA, as `sshca` shows it: {made, fingerprint}. `made` is false while the store is closed."""
        pub = os.path.join(self.fleet_dir, "secrets", "ssh_ca.pub")
        if self.locked() or not os.path.isfile(pub):
            return {"made": False, "fingerprint": ""}
        r = subprocess.run(["ssh-keygen", "-l", "-f", pub], capture_output=True, text=True)
        return {"made": True, "fingerprint": (r.stdout.split() or ["", ""])[1] if r.returncode == 0 else ""}

    def sshca_do(self, *argv, user="admin"):
        """`kiwi-server sshca FLEET …`, its last words."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        r = subprocess.run(list(self.kiwi) + ["sshca", self.fleet_path] + [str(a) for a in argv], capture_output=True,
                           text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=120)
        if r.returncode:
            raise util.failed(r.stderr, "not done")
        return (r.stdout + r.stderr).strip()

    def sshca_sign(self, pubkey, days=30, user="admin"):
        """A certificate (text) that lets this public key in on every machine for `days` days, as the
        fleet's admin user. The key goes through RAM only."""
        import re
        import tempfile
        pubkey = (pubkey or "").strip()
        if "\n" in pubkey or not re.match(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/=]+( .*)?$", pubkey):
            raise KiwiError("that is not a public SSH key: one line like ssh-ed25519 AAAA… name (the .pub file's contents)")
        days = max(1, min(int(days or 30), 365))
        with tempfile.TemporaryDirectory(dir=self.run if os.path.isdir(self.run) else None) as d:
            key = os.path.join(d, "key.pub")
            util.write_text(key, pubkey + "\n", 0o600)
            self.sshca_do("sign", key, "--days", str(days), user=user)
            cert = util.read_text(os.path.join(d, "key-cert.pub")).strip()
        self.audit(user, "an SSH key signed for %d days" % days, name=(pubkey.split(" ", 2) + [""])[2][:60])
        return cert

    def has_accounts(self):
        return any("accounts" in (h.get("modules") or []) for h in (self.fleet_info() or {}).get("hosts") or [])

    def has_public_accounts(self):
        """The accounts for people from outside (the module accounts-public, docs/design/two-accounts.md)."""
        return any("accounts-public" in (h.get("modules") or []) for h in (self.fleet_info() or {}).get("hosts") or [])

    def accounts_wait(self, module="accounts"):
        """The machine of the accounts while it is not installed yet, else "": nothing is asked of it then."""
        from . import machtable
        return next((h["name"] for h in (self.fleet_info() or {}).get("hosts") or []
                     if module in (h.get("modules") or []) and h.get("phase") in machtable.FRESH), "")

    def has_jabber_join(self):
        """Jabber's sign-up page runs somewhere (xmpp: invites or requests). The list does not say
        the settings, so this asks once and remembers the answer until the next look."""
        if not any("xmpp" in (h.get("modules") or []) for h in (self.fleet_info() or {}).get("hosts") or []):
            return False
        try:
            self.accounts("invites", "--jabber")
            return True
        except KiwiError:
            return False

    def onion(self):
        """The hidden services (`onion --porcelain`): {"<service>.<machine>": {address, clients, site}}."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        def read():
            try:
                rows = json.loads(self._onion("--porcelain"))["services"]
            except (ValueError, KeyError):
                raise KiwiError("the onion services could not be read")
            return {"%s.%s" % (x["service"], x["host"]): x for x in rows}
        return self._read_once("onion", read)

    def save_onion(self, wanted, user="admin", anyway=()):
        """{"<service>.<machine>": [names] or None (no hidden service)} against what is there:
        made, limited to names, opened to anyone, taken away. `anyway`: made although the site was not
        seen to work through Tor. Returns what changed."""
        from . import onion as onionmod
        now = self.onion()
        done = []
        with self.lock:
            try:
                for what, names in sorted(wanted.items()):
                    service, _, machine = what.partition(".")
                    if not (onionmod.NAME.match(service) and HOST.match(machine)) or any(
                            not onionmod.NAME.match(n) for n in names or []):
                        raise KiwiError("%s: a service, a machine and people are named in lowercase letters, digits and hyphens" % what)
                    has = now.get(what)
                    if names is None:
                        if has:
                            self._onion(what, "--remove")
                            done.append(what)
                        continue
                    if not has:
                        self._onion(what, *(["--anyway"] if what in anyway else []))
                    for n in names:
                        if not has or n not in has["clients"]:
                            self._onion(what, "--client", n)
                    for n in (has["clients"] if has else []):
                        if n not in names:
                            self._onion(what, "--remove", "--client", n)
                    if not has or sorted(names) != sorted(has["clients"]):
                        done.append(what)
            finally:
                self.save_fleet()
        if done:
            self.audit(user, "onion services changed", services=done)
            self.fleet_info(fresh=True)
        return done

    def onion_new(self, what, user="admin"):
        """A hidden service's next address (`kiwi-server onion … --new-address`): the old one
        stops answering with the machine's next apply."""
        from . import onion as onionmod
        service, _, machine = what.partition(".")
        if not (onionmod.NAME.match(service) and HOST.match(machine)):
            raise KiwiError("no such name")
        with self.lock:
            try:
                self._onion(what, "--new-address")
            finally:
                self.save_fleet()
        self.audit(user, "gave %s a new onion address" % what, host=machine)
        self.fleet_info(fresh=True)
        return (self.onion().get(what) or {}).get("address", "")

    def onion_key(self, what, client, user="admin"):
        """What a named person types into Tor Browser for one hidden service."""
        from . import onion as onionmod
        service, _, machine = what.partition(".")
        if not (onionmod.NAME.match(service) and HOST.match(machine) and onionmod.NAME.match(client or "")):
            raise KiwiError("no such name")
        out = self._onion(what, "--show", client)
        self.audit(user, "showed the client authorization key of %s for %s" % (client, what))
        return out.strip().splitlines()[-1].strip()

    # ---- what a machine's backups hold ------------------------------------------------
    def snapshots(self, host):
        """The snapshots of a machine, by part: {part: [(time, [servers])]}, newest first, and the
        backup machines that did not answer. Asks the backup machines, so it takes a moment."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if not HOST.match(host or ""):
            raise util.NamedError("no-such-machine", "not a machine's name: %r" % host)
        r = subprocess.run(list(self.kiwi) + ["backups", self.fleet_path, host, "--porcelain"], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=180)
        try:
            data = json.loads(r.stdout)
        except ValueError:
            raise util.failed(r.stderr or r.stdout, "no answer")
        times = {}
        for sv in data.get("servers") or []:
            for sn in sv.get("snapshots") or []:
                at, servers = times.setdefault(sn["module"], {}).get(sn["time"][:16], ("", set()))
                servers.add(sv["server"].removeprefix("backup.").split(".")[0])
                times[sn["module"]][sn["time"][:16]] = (max(at, sn["time"]), servers)
        parts = {m: [(at, sorted(servers)) for _k, (at, servers) in sorted(t.items(), reverse=True)[:30]] for m, t in sorted(times.items())}
        return {"parts": parts, "missed": [sv["server"] for sv in data.get("servers") or [] if not sv.get("ok")]}

    OPEN_MOST = 285         # seconds of one look into a backup (the proxy waits five minutes)
    LOOKS = threading.BoundedSemaphore(4)       # at a time: each holds one of the page's 40 threads while it waits

    def _open_command(self, host, ask, stop, slot=None):
        """`kiwi-server backups … --open` with its question, in a process group of its own (its ssh too). The question lies in a file in
        memory, never on a disk: read whole however late the command begins to read, which a pipe is not."""
        from . import openbackup
        if self.locked():
            raise openbackup.Refused(423, "The secret store is closed: log in.")
        if stop is not None and stop.is_set():
            raise openbackup.Refused(504, "Stopped.")
        if not HOST.match(host or "") or host not in {h.get("name") for h in (self.fleet_info() or {}).get("hosts") or []}:
            raise openbackup.Refused(404, "No such machine.")
        with os.fdopen(os.memfd_create("question"), "w+b") as asked:
            asked.write(json.dumps(ask).encode())
            asked.seek(0)
            with self._download_lock if slot is not None else contextlib.nullcontext():
                if (stop is not None and stop.is_set()) or (slot is not None and self._stopping_downloads):
                    raise openbackup.Refused(504, "Stopped.")
                p = subprocess.Popen(list(self.kiwi) + ["backups", self.fleet_path, host, "--open", "--porcelain"], stdin=asked,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), start_new_session=True)
                if slot is not None:
                    self._downloads[slot] = p
                return p

    def _one_of_few(self):
        from . import openbackup
        if not self.LOOKS.acquire(blocking=False):
            raise openbackup.Refused(429, "Other backups are being opened. Try again in a moment.")

    def download_backup(self, host, ask, stop=None):
        """Files out of a backup: an openbackup.Download, whose bytes are read as they come. `ask` and `stop` as open_backup's. It counts
        as a look until its first byte, and a download until the process group has ended."""
        from . import openbackup
        slot = object()
        with self._download_lock:
            if self._stopping_downloads:
                raise openbackup.Refused(503, "The control node is stopping.")
            if len(self._downloads) >= 4:
                raise openbackup.Refused(429, "Four downloads are running. Try again when one has finished.")
            self._downloads[slot] = None

        def finished():
            with self._download_lock:
                self._downloads.pop(slot, None)

        try:
            self._one_of_few()
            try:
                return openbackup.Download(self._open_command(host, ask, stop, slot), host, self.OPEN_MOST, stop, finished)
            finally:
                self.LOOKS.release()
        except BaseException:
            finished()
            raise

    def stop_downloads(self):
        """Service shutdown: include commands waiting for a header and groups still in end()'s grace period."""
        with self._download_lock:
            if self._stopping_downloads:
                return
            self._stopping_downloads = True
            processes = [p for p in self._downloads.values() if p is not None]
            for p in processes:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(p.pid, signal.SIGKILL)
        for p in processes:
            p.wait()

    def open_backup(self, host, ask, stop=None):
        """What a machine's backups hold, read on its backup servers (openbackup.py): the answer to `ask` ({what: open|ls, source,
        app, id, root, path, sort, cursor}); openbackup.Refused with its words and status. `stop`: an Event; set, the look ends
        (who asked is gone), and with it the command, its SSH connection and restic there."""
        from . import openbackup
        self._one_of_few()
        try:
            p, until = self._open_command(host, ask, stop), time.monotonic() + self.OPEN_MOST
            try:
                while True:
                    try:
                        out, _none = p.communicate(timeout=0.5)
                        break
                    except subprocess.TimeoutExpired:
                        if time.monotonic() > until or (stop is not None and stop.is_set()):
                            raise openbackup.Refused(504, "The backup server did not answer in time.") from None
            finally:
                openbackup.end(p)
        finally:
            self.LOOKS.release()
        try:
            said = json.loads(out)
            if "answer" in said:
                return said["answer"]
            raise openbackup.Refused(int(said["status"]), str(said["error"]))
        except (ValueError, KeyError, TypeError):
            raise openbackup.Refused(502, "The backups of %s could not be read." % host) from None

    # ---- if something breaks: the report of `kiwi-server recovery` --------------------
    def recovery(self):
        """{checks, cases} (recovery.py), kept until the fleet or the last look changes."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        try:
            st = os.stat(os.path.join(self.run, "status.json"))
            looked = (st.st_mtime_ns, st.st_size)
        except OSError:
            looked = ()
        return self._read_once("recovery", self._recovery, also=looked)

    def _recovery(self):
        """{checks, cases} (recovery.py), with how old each machine's backup was at the last
        look when there was one. Reads only what is here; asks no machine."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        argv = list(self.kiwi) + ["recovery", self.fleet_path, "--porcelain"] + self._last_look()
        try:
            r = subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir,
                               env=self._env(), timeout=120)
        except subprocess.TimeoutExpired:
            raise KiwiError("the report took too long to work out")
        try:
            data = json.loads(r.stdout)
            if not isinstance(data, dict) or not isinstance(data.get("checks"), list):
                raise ValueError
            return data
        except ValueError:
            raise util.failed(r.stderr, "no answer")

    def erase_question(self, name):
        """What Remove and erase asks first for a machine (wipe.question): the machines are asked now, which can take a minute.
        Changes nothing."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if not HOST.match(name or ""):
            raise KiwiError("no such machine: %s" % name)
        try:
            r = subprocess.run(list(self.kiwi) + ["remove", self.fleet_path, name, "--erase", "--dry-run", "--porcelain"],
                               capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=280)
        except subprocess.TimeoutExpired:
            raise KiwiError("asking %s and the other machines took too long" % name)
        try:
            return dict(json.loads(r.stdout))
        except ValueError:
            raise util.failed(r.stderr, "no answer")

    ERASE_KEPT = 120        # seconds the answers count for the page that shows them; the erase asks again

    def erase_asked(self, name):
        """erase_question for a page that does not wait for it: None while the machines are asked (in a thread), then what they said."""
        with self._erase_lock:
            got = self._erase_asks.get(name)
            if got is None or got.get("at") and time.time() - got["at"] > self.ERASE_KEPT:
                got = self._erase_asks[name] = {}

                def ask():
                    try:
                        got["said"] = self.erase_question(name)
                    except (KiwiError, OSError) as e:
                        got["error"] = e if isinstance(e, KiwiError) else KiwiError(str(e))
                    got["at"] = time.time()
                threading.Thread(target=ask, daemon=True, name="erase-question").start()
        if not got.get("at"):
            return None
        if got.get("error"):
            with self._erase_lock:
                self._erase_asks.pop(name, None)        # (the next look asks again)
            raise got["error"]
        return got["said"]

    # ---- the unlock kit (docs/design/unlock-kit.md): what a controller's phone needs to open a waiting machine itself ----
    def _kit(self, name):
        from . import config, unlock
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if name not in dict(self.controllers()) or name == storemod.EMERGENCY:
            raise KiwiError("no such controller: %s" % name)
        return unlock.kit(config.Fleet.load(self.fleet_path), name)

    def unlock_kit(self, name, address=""):
        """The kit for this controller as an age file only its key opens (store.encrypt_to, as its login challenge),
        and the kit's sum. Each fetch is in the audit log, with the machines it holds and not what it holds of them."""
        kit = self._kit(name)
        blob = storemod.encrypt_to(dict(self.controllers())[name], json.dumps(kit).encode())
        self.audit(name, "unlock kit fetched", hosts=[m["name"] for m in kit["machines"]], **({"address": address} if address else {}))
        return blob, kit["sum"]

    def unlock_kit_state(self, name):
        """{sum, key, ready, waits}: whether the kit changed, whether this controller has given its SSH key, and the
        machines whose boot system has it / still waits for it. Nothing secret."""
        from . import config, unlock
        kit = self._kit(name)
        return {"sum": kit["sum"], "key": name in unlock.controller_keys(config.Fleet.load(self.fleet_path)),
                "ready": [m["name"] for m in kit["machines"] if m["ready"]],
                "waits": [m["name"] for m in kit["machines"] if not m["ready"]],
                # boot systems whose dropbear offers no hybrid post-quantum key exchange (Kiwi does not connect then)
                "no_pq": [m["name"] for m in kit["machines"] if m.get("pq") is False],
                # boot systems reached from outside their LAN too, at their boot name through a master (backlog 209, 240)
                "away": [m["name"] for m in kit["machines"] if m.get("boot")]}

    def secrets_keep(self, user="admin"):
        """`secrets keep` here: the module passwords written in the fleet data into the secret store, out of the data
        (POST /api/secrets/keep; a computer's `secrets keep` with a control node). What moved."""
        from . import cli
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        with self.lock:
            moved = cli.secrets_keep(self.fleet_path, self.store, here=True)
            self.save_fleet()
        if moved:
            self.audit(user, "secrets kept in the store", name=", ".join(moved)[:300])
        return moved

    def _allow_soon(self):
        """After a change here: the masters are told now, not with the next tick, and nothing waits for them."""
        def work():
            with contextlib.suppress(KiwiError, OSError, ValueError):
                self.allow_follow()
        threading.Thread(target=work, daemon=True).start()

    def set_unlock_key(self, name, public, user=None, device=""):
        """A controller's SSH key for the boot systems (None: it goes), kept in the secret store. The boot systems get
        it by jobs of this node behind this (boot_keys_tick; no apply, nothing restarts). For a key that went: the machines that
        are away and still have it. `device`: its own device, where the controller is out of the records already."""
        from . import config, unlock
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if public is not None and (name not in dict(self.controllers()) or name == storemod.EMERGENCY):
            raise KiwiError("no such controller: %s" % name)
        still, device = [], device or ((self.own_device(name) or {}).get("name") if public is None else "")
        with self.lock:
            fleet = config.Fleet.load(self.fleet_path)
            changed = unlock.set_controller_key(fleet, name, public, **({"device": device} if device else {}))
            if changed:
                self._boot_keys_at = self.clock() + self.BOOT_KEYS_AFTER
                if public is None:
                    still = self._boot_key_still(fleet, name)
                    unlock.boot_keys_named(fleet, still, name)
                self._sync_store()
        if changed:
            self.audit(user or name, "unlock key of the controller %s %s" % (name, "removed" if public is None else "set"))
            self._allow_soon()
        return still

    # ---- the boot systems' SSH keys (docs/design/unlock-kit.md) --------------------------------------------------------
    BOOT_KEYS_AFTER = 30    # seconds after a change: removing a phone is several requests, and each waits for a job that runs
    BOOT_KEYS_AGAIN = 1800  # one that did not work is tried again after this, then twice as long, up to an hour (a key that
    #                         has to go) or a day (one that comes)

    def _answering(self):
        """The machines that answered at the last look. Off, asleep and waiting at boot are none of these."""
        return {h.get("host") for h in (self.status() or {}).get("hosts") or [] if h.get("state") in ("ok", "warn", "bad")}

    def _boot_keys_left(self, fleet):
        from . import cli, unlock
        return unlock.boot_keys_left(fleet, [h.name for h in cli.boot_systems(fleet)])

    def _boot_key_still(self, fleet, who):
        """The machines that are away and whose boot system still has the SSH key of this removed controller or device."""
        here = self._answering()
        return [m for m, left in sorted(self._boot_keys_left(fleet).items()) if who in left["go"] and m not in here]

    def boot_keys_tick(self, now=None):
        """Every boot system has the controllers' SSH keys of now, as soon as its machine answers: a job for one machine at a time,
        first those that still have a key that went. Which are due says the record of what each has, so a restart forgets none. One
        that is off, asleep or waits at boot is left alone: no job, no failure. One that still has a key that went, and is away or had its
        job already, is named in the audit log once, and again when the key is out. The job, or None."""
        from . import config, unlock
        if self.locked() or self.restored() is not None:
            return None
        now = self.clock() if now is None else now
        stamp = []
        for rel in (unlock.CONTROLLER_KEYS, unlock.CONTROLLER_KEYS_IN, unlock.CONTROLLER_KEYS_GONE, ".kiwi-state.json", os.path.basename(self.fleet_path)):
            try:
                stamp.append(os.stat(os.path.join(self.fleet_dir, rel)).st_mtime_ns)
            except OSError:
                stamp.append(None)
        if stamp == self.__dict__.get("_boot_keys_done"):       # (nothing was due, and nothing changed since: every minute)
            return None
        # (before the record is read: a job that ends right after it leaves nobody named wrongly)
        runs = (self.job(self.__dict__.get("_boot_keys_job") or "-") or {}).get("state") in ("waiting", "running")
        fleet = config.Fleet.load(self.fleet_path)
        tried, left, here = self.__dict__.setdefault("_boot_keys_tried", {}), self._boot_keys_left(fleet), self._answering()
        if stamp[2] and self.lock.acquire(blocking=False):
            try:
                out = unlock.boot_keys_out(fleet)
                still = unlock.boot_keys_named(fleet, [n for n, what in left.items() if n not in here or not runs and n in tried and tried[n][2] == what]
                                               ) if self.status() else []           # (no look yet: nobody knows who is away)
                if out or still:
                    self._sync_store()
            finally:
                self.lock.release()
            for who, machine in out:
                self.audit("control", "the unlock key of %s is out of %s's boot system" % (who, machine), hosts=[machine])
            for who, machine in still:
                self.audit("control", "the unlock key of %s is still in %s's boot system" % (who, machine), hosts=[machine])
        for name in [n for n in tried if n not in left or n not in here]:       # (one that is back gets it at once)
            del tried[name]
        if not left and not unlock._json_at(fleet, unlock.CONTROLLER_KEYS_GONE):
            self._boot_keys_done = stamp
        if now < self._boot_keys_at or runs:
            return None
        for name, what in sorted(left.items(), key=lambda x: (not x[1]["go"], x[0])):
            at, times, was = tried.get(name, (-1e12, 0, what))
            if was != what:
                at, times = -1e12, 0
            if name not in here or now - at < min(3600 if what["go"] else 86400, self.BOOT_KEYS_AGAIN * 2 ** max(0, times - 1)):
                continue
            tried[name] = (now, times + 1, what)
            try:
                self._boot_keys_job = self.start("boot-keys", [name], user="control")
            except KiwiError as e:          # (the next look tries it again)
                del tried[name]
                util.warn("control: the SSH keys of %s's boot system: %s" % (name, e))
                return None
            return self._boot_keys_job
        return None

    ALLOW_AGAIN = 60        # a master that did not answer is asked again after so many seconds

    def allow_follow(self, wait=False):
        """The masters' login for Allow once (bootallow.py) follows who is an admin: at every tick, and at once after a change
        here. Who may use it is written down for the computers too, then each master that has it another way gets it as it is
        now. One that does not answer is named in the audit log, once, and asked again until it has it. An account's role is
        the one last read (roles_tick), also while the accounts do not answer: they may be what waits at boot."""
        from . import bootallow, bootrelay, config, unlock
        if self.locked() or not self.store.exists():
            return
        fleet = config.Fleet.load(self.fleet_path)
        if not bootrelay.carriers(fleet):
            return
        here, changed = dict(self.controllers()), False
        admins = [n for n in unlock.controller_keys(fleet) if n in here and self.role_of(n, controller=True, kept=True) == "admin"]
        # (a removed controller has no key any more, so it is out without this)
        if bootallow.told(fleet) != bootallow.want_may(fleet, admins):
            if not self.lock.acquire(timeout=5):        # (a job runs: the next tick)
                return
            try:
                if self._pushed():      # (a controller's network data waits to be taken: written into the old one it would be lost)
                    return
                changed = bootallow.set_may(fleet, admins)
                self._save()
            finally:
                self.lock.release()
        if not bootallow.behind(fleet):
            self._allow_left = []
            return
        if changed:             # (also when a run is under way: the next tick does not wait a minute then)
            self._allow_tried, self._allow_news = 0, True
        if self._allowing.locked() or self.clock() - self._allow_tried < self.ALLOW_AGAIN:
            return
        t = threading.Thread(target=self._allow_follow, daemon=True)
        t.start()
        if wait:
            t.join()

    _allow_tried, _allow_left, _allow_news = 0, [], False       # (news: who may use it changed, and not every master has it yet)
    ALLOW_LOG_EVERY, _allow_logged = 3600, 0

    def allow_log_tick(self, wait=False):
        """Who allowed an address at a master itself, while this node waited or was off: into the audit log, as this node's
        first look after a start and every hour then (ten minutes later when a master did not answer)."""
        from . import bootrelay, config
        if self.locked() or not self.store.exists() or self._allowing.locked() or self.clock() < self._allow_logged:
            return
        fleet = config.Fleet.load(self.fleet_path)
        if not any("allow" in r for r in bootrelay._record(fleet)["masters"].values()):
            return
        t = threading.Thread(target=self._allow_log, daemon=True)
        t.start()
        if wait:
            t.join()

    def _allow_log(self):
        def ask(*more):
            r = subprocess.run(list(self.kiwi) + ["unlock", self.fleet_path, "--porcelain", "--allow-log"] + list(more), capture_output=True, text=True,
                               stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=600)
            if r.returncode != 0:
                raise ValueError(str(util.failed(r.stderr, "no output", 300)))
            return json.loads(r.stdout)
        with self._allowing:
            self._allow_logged = self.clock() + 600
            try:
                got, taken = ask(), {}
                for e in got["entries"]:
                    if e.get("time"):
                        self.audit(e["controller"], "address-allow", hosts=[e["machine"]], allowed_address=e["address"], way=e["master"], result="done",
                                   when=time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(e["time"])))
                    taken[e["master"]] = max(taken.get(e["master"], 0), int(e["line"]))
                if taken:
                    ask(",".join("%s=%d" % x for x in sorted(taken.items())))
                if not got["left"]:
                    self._allow_logged = self.clock() + self.ALLOW_LOG_EVERY
            except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired) as e:
                util.warn("control: who allowed an address at the masters: %s" % e)

    def _allow_follow(self):
        with self._allowing:
            self._allow_tried = self.clock()
            try:
                r = subprocess.run(list(self.kiwi) + ["unlock", self.fleet_path, "--allow-logins", "--porcelain"], capture_output=True, text=True,
                                   stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=600)
                got = json.loads(r.stdout) if r.returncode == 0 else {}
                done, left = [str(m) for m in got.get("done") or []], sorted(got.get("left") or {})
            except (OSError, ValueError, AttributeError, subprocess.TimeoutExpired) as e:
                util.warn("control: the masters' login for Allow once: %s" % e)
                return
            if done and self._allow_news:       # (what the masters judge by changes too: nobody's news)
                self.audit("control", "who may allow a new address at the masters: up to date", hosts=done)
            if left and left != self._allow_left and self._allow_news:
                self.audit("control", "who may allow a new address at the masters: these did not answer and have it as before", hosts=left)
            self._allow_left, self._allow_news = left, self._allow_news and bool(left)

    def unlock_picture(self):
        """Who opens whom (unlock.picture), as `kiwi-server unlock FLEET --porcelain` gives it."""
        from . import selfunlock
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        said = {h.get("host"): h.get("facts") for h in (self.status() or {}).get("hosts") or []}
        lists = unlock_lists(self.fleet_dir)
        out = []
        for r in self._read_once("unlock", self._unlock_picture):
            r = dict(r, self_unlock=selfunlock.shown(r, said.get(r.get("name"))))
            if r.get("serves"):         # a Tang server that has not heard the newest list (its report's number is lower): said
                r["serves"] = [dict(x, **heard_of(lists, r.get("name"), x, said.get(r.get("name")))) for x in r["serves"]]
            out.append(r)
        return out

    def _unlock_picture(self):
        try:
            r = subprocess.run(list(self.kiwi) + ["unlock", self.fleet_path, "--porcelain"], capture_output=True, text=True,
                               stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=120)
        except subprocess.TimeoutExpired:
            raise KiwiError("the Clevis bindings took too long to work out")
        try:
            rows = json.loads(r.stdout)["machines"]
            if not isinstance(rows, list):
                raise ValueError
            return rows
        except (ValueError, KeyError, TypeError):
            raise util.failed(r.stderr, "no answer")

    # ---- machines: a new one, its install media ---------------------------------------
    def media_dir(self):
        """Where install media are made. They carry the machine's secrets: on a control node
        (the fleet file is a link into memory) they stay in memory and go with a restart."""
        if os.path.islink(self._fleet_file("fleet.yaml")):
            return os.path.join(self.run, "media")
        return os.path.join(self.fleet_dir, "output")

    def _app_env(self, names=False):
        """The environment of a command whose answer the page and Kiwi show, as an app's (util.from_an_app: words and
        buttons, never a command to type), its error's name asked for where the page decides by it (`names`)."""
        env = dict(os.environ, KIWI_FROM_APP="1", **{util.PARENT_SAVES: "1"})
        env.pop(util.NAMES_ASKED, None)
        if names:
            env[util.NAMES_ASKED] = "1"
        return env

    def _env(self):
        self._site_dns()
        env = dict(os.environ, PYTHONUNBUFFERED="1", KIWI_MEDIA_DIR=self.media_dir(),
                   # the agents' reports and the names that reported once: who a rotation's finish waits for
                   KIWI_AGENT_REPORTS=self.reports_dir, KIWI_AGENTS_SEEN=self._seen_path(), KIWI_PHONES=self._phones_path(),
                   # what its commands say is read on the page and in Kiwi: words and buttons, never a command to type
                   # (util.from_an_app, NamedError's page; on the node KIWI_CONTROL_HOST says it too, not on a page served
                   # elsewhere)
                   KIWI_FROM_APP="1",
                   # a move keeps the record of what it leaves behind here (partmove.py), and says so
                   KIWI_CONTROL_JOB="1", **{util.PARENT_SAVES: "1"})
        env.pop(util.NAMES_ASKED, None)     # its jobs' output is read as it was said (a command asks for names itself)
        return env

    # ---- the game page (play.py) --------------------------------------------------------
    def play_client(self):
        """The game page's client at the network's accounts ({client, secret, issuer}), once
        `kiwi-server accounts <fleet> connect <this node> control` made it; None before, or locked."""
        me = os.environ.get("KIWI_CONTROL_HOST") or ""
        if self.locked() or not HOST.match(me):
            return None
        try:
            with open(os.path.join(self.fleet_dir, "secrets", "accounts", "%s-control.json" % me)) as f:
                got = json.load(f)
        except (OSError, ValueError):
            return None
        return got if all(isinstance(got.get(k), str) and got.get(k) for k in ("client", "secret", "issuer")) else None

    def admin_client(self):
        """The control page's own client at the network's accounts ({client, secret, issuer}), for the admins by their
        account (`kiwi-server accounts <fleet> connect <this node> control-page`); None before, or while locked (the
        store opens with the network password, never with an account)."""
        me = os.environ.get("KIWI_CONTROL_HOST") or ""
        if self.locked() or not HOST.match(me):
            return None
        try:
            with open(os.path.join(self.fleet_dir, "secrets", "accounts", "%s-control-page.json" % me)) as f:
                got = json.load(f)
        except (OSError, ValueError):
            return None
        return got if got.get("client") and got.get("secret") and got.get("issuer") else None

    def account_login(self):
        return bool(self.admin_client() and self.admin_back() and self.back_here())

    def admin_back(self):
        """Where the accounts send an admin back to: the control page's own address."""
        at = next((h.get("control_url") for h in (self.fleet_info() or {}).get("hosts") or [] if h.get("control_url")), "")
        return at + "/login/back" if at else ""

    def lone_admin_device(self):
        """{"KIWI_ADMIN_DEVICE": its name, "" where none is left}, for the look at this node's own machine, where admins have accounts,
        one alone is an admin, and no second device opens the closed store; else {}. Said on the pages, muted as any warning."""
        from . import may
        with contextlib.suppress(KiwiError, OSError, ValueError):
            whose = self._whose()
            if self.locked() or self.network_mode() != "accounts" or whose is None:
                return {}
            barred, leaving = self.barred()
            admins = {n for n, groups in self.role_groups().items() if may.role_of_groups(groups or []) == "admin"} - leaving
            devices = set(self._open_devices(whose)) | (self.admin_here(whose) - barred)
            if len(admins) == 1 and len(devices) < 2:
                return {"KIWI_ADMIN_DEVICE": min(devices, default="")}
        return {}

    def recovery_warnings(self, people):
        """What removing an admin or a controller leaves the other admins to recover with."""
        from . import adminlogin, config, fleetstate, recovery, ui
        accounts = self.network_mode() == "accounts"
        if not people or not (accounts or self.account_login()):
            return {}
        barred, leaving = self.barred()
        admins = {p["name"] for p in people if p["admin"] and not p.get("off")} - leaving
        own = {n: person for n, person in self.controller_persons().items()
               if person in admins and n not in barred and n not in storemod.OWN_WAYS}
        tried = False
        with contextlib.suppress(KiwiError, OSError, ValueError):
            tried = recovery.key_tried(config.Fleet.load(self.fleet_path), fleetstate.read(self.fleet_dir))
        enrolled = None
        if accounts:
            enrolled = set()
            with contextlib.suppress(KiwiError, OSError, ValueError, TypeError, KeyError):
                _, _, enrolled = adminlogin.factors(self.accounts_read("factors"))
            devices = self._open_devices()
            own = {n: person for n, person in own.items() if n in devices}
        return ui.recovery_warnings(admins, own, tried, enrolled)

    def admins(self):
        """Controllers' Admins (ui.admins_group): the accounts in the control page's admin group with their last login here,
        whether account login is on, and whether the network password is for emergencies only."""
        mode = self.network_mode()
        if self.locked():
            return {"state": "locked", "mode": mode} if mode == "accounts" else {"state": "locked"}
        more = {"mode": mode, "emergency_only": self.password_emergency(), "roles": self.roles_on()}
        if not self.has_accounts():
            return dict(more, state="none")
        if self.accounts_wait():
            return dict(more, state="waits", host=self.accounts_wait())
        from . import ui as uimod
        try:
            people = uimod.account_people(self.accounts_read("list"))
        except KiwiError as e:
            known = [{"name": n, "admin": True} for n in self.admin_accounts()]
            return dict(more, state="down", why=str(e).splitlines()[-1], **self.recovery_warnings(known))
        last = self.last_logins()
        admins = [dict(p, last=last.get(p["name"])) for p in people if p["admin"]]
        first = self.first_admin()
        for p in admins:            # (first-run's admin: its password link until its first login)
            if first and p["name"] == first["name"]:
                p["link"] = first["link"]
        more.update(self.recovery_warnings(people))
        return {"state": "on" if self.admin_client() and self.admin_back() else "off", "people": admins, "all": people,
                "control_host": os.environ.get("KIWI_CONTROL_HOST") or "", **more}

    def first_admin(self):
        """First-run's admin account and its password link ({name, link}), kept until its first login or a day."""
        try:
            got = json.loads(util.read_text(os.path.join(self.dir, "first-admin.json")))
        except (OSError, ValueError):
            return None
        return got if got.get("link") and float(got.get("until") or 0) > self.clock() else None

    def first_admin_tick(self):
        """First-run's admin account (backlog 187): once the Accounts app is set up, the account is made, put in admins,
        the control page's account login connected, and its password link kept for Controllers → Admins."""
        pending = os.path.join(self.fleet_dir, "secrets", "accounts", "first-admin")
        if self.locked() or not os.path.isfile(pending):
            return
        hosts = (self.fleet_info() or {}).get("hosts") or []
        if not any("accounts" in (h.get("modules") or []) and h.get("phase") == "applied" for h in hosts):
            return
        name = util.read_text(pending).strip().lower()
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name):
            os.remove(pending)
            return
        try:
            made = self.accounts("create", name, user="control") or {}
        except KiwiError as e:
            if "exist" not in str(e).lower():
                raise
            made = self.accounts("link", name, user="control") or {}
        self.accounts("member", "admins", name, "on", user="control")
        me = os.environ.get("KIWI_CONTROL_HOST") or ""
        if me and not self.admin_client():
            self.accounts("connect", me, "control-page", user="control")
        if made.get("link"):
            util.write_text(os.path.join(self.dir, "first-admin.json"),
                            json.dumps({"name": name, "link": made["link"], "until": self.clock() + 86400}) + "\n", 0o600)
        os.remove(pending)
        self.audit("control", "first admin account", name=name)

    def last_logins(self, lines=5000):
        """{account name: "17 Dec 14:02"}: each admin's last login by account, from the audit log."""
        from . import timeline
        out = {}
        for e in self.audit_tail(lines, ssh=False)[::-1]:
            who = str(e.get("user") or "")
            if re.match(r"login($| on )", str(e.get("what"))) and who.startswith("account:"):
                out[who[8:]] = timeline.said_at(e.get("time"), "%d %b %H:%M")
        return out

    def back_here(self):
        """Whether the accounts send an admin back to this control node. Not right after a takeover: the control page's name
        leads to the one before until the network's settings name this one and the masters follow (review of 25 Dec 2026:
        with the password for emergencies only, nobody got in). Asked at that name, with the network's CA; for a minute."""
        charge = self.charge.now()
        if not charge["before"]:
            return True
        at, said = getattr(self, "_back_heard", None) or (None, None)
        if at is not None and 0 <= self.clock() - at < 60:
            return said
        back = self.admin_back()
        heard = chargemod.ask([back[:-len("/login/back")]], [None], os.path.join(self.dir, "ca.pem"), timeout=5) if back else None
        said = bool(heard) and (heard["role"], heard["number"], heard["name"]) == (chargemod.ACTING, charge["number"], charge["name"])
        self._back_heard = (self.clock(), said)
        return said

    def accounts_answer(self):
        """Whether an admin could log in with their account now: account login on, the accounts answering, and their way back
        leads here."""
        c = self.admin_client()
        if not c or not self.admin_back() or not self.back_here():
            return False
        from . import play as playmod
        try:
            playmod.discover(c["issuer"], self.play_ca())
            return True
        except Exception:           # noqa: BLE001 -- down, unreachable, refusing: the password is the way in
            return False

    def set_password_emergency(self, on, user="admin"):
        with self._password_check():
            if self.locked():
                raise KiwiError("the secret store is closed: log in")
            if self.network_mode() != "password":
                raise KiwiError("This network has no password.")
            self._password_put(lambda kept, been: kept.update(emergency_only=bool(on)))
        self._why_kept = (0, "")
        self.audit(user, "network password: %s" % ("emergency only" if on else "daily login"))

    def _password_kept(self):
        try:
            got = json.loads(util.read_text(os.path.join(self.dir, "password.json")))
        except (OSError, ValueError):
            return {}
        return got if isinstance(got, dict) else {}

    def _password_put(self, change):
        """`change(what is kept, who logged in here once)`: one change at a time."""
        with self._password_lock:
            kept = dict(self._password_kept())
            kept["been"] = self.accounts_been()
            change(kept, kept["been"])
            util.write_text(os.path.join(self.dir, "password.json"), json.dumps(dict(kept, been=sorted(kept["been"]))) + "\n", 0o600)

    def password_emergency(self):
        """Whether the network password logs in only while the store is closed or the accounts are down."""
        return bool(self._password_kept().get("emergency_only"))

    def accounts_been(self):
        """The accounts that logged in here once: kept, since the audit log's old lines go (privacy.audit_days) and a deleted
        account's name can be given again. As the audit log says it until something is kept."""
        been = self._password_kept().get("been")
        return {str(n) for n in been} if isinstance(been, list) else set(self.last_logins(sys.maxsize))

    def _person_may(self, person, address, groups):
        """May this person, who just logged in at the accounts, log in here? Its role is its groups' (may.GROUPS)."""
        from . import may
        if self.locked() or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", person or ""):
            return False
        if person in self.barred()[1]:          # being offboarded: not while the accounts have not disabled it either
            self.audit("account:" + person, "login refused: being offboarded", address=address)
            return False
        mine = {str(g).split("@")[0] for g in groups or ()} & set(may.GROUPS)
        if not mine:
            self.audit("account:" + person, "login refused: no role", address=address)
            self._roles_looked = 0              # (it had one: the accounts say it for everybody at the next tick)
            return False
        if sorted(mine) != self.role_groups().get(person) or not self.account_role(person):    # (or read too long ago)
            self._roles_put(dict(self.role_groups(), **{person: mine}), said=person)
        return True

    def login_person(self, person, address="?", groups=()):
        """A session for a person who signed in with their account: the audit log names them, account:<name>. `groups`:
        the account's groups as the sign-in just said them; its role is theirs (may.GROUPS), and without one there is
        no login. Only while the store is open."""
        if not self._person_may(person, address, groups):
            return None
        return self.person_session(person, address)

    def person_session(self, person, address="?", on=""):
        """The session of a person who may log in here (_person_may looked just now). `on`: the shared computer it is for."""
        who = "account:" + person
        self.audit(who, "login on %s" % on if on else "login", address=address)
        if person not in (self._password_kept().get("been") or []):
            self._password_put(lambda kept, been: been.add(person))
        first = self.first_admin()
        if first and first["name"] == person:           # its password is set: the link goes
            os.remove(os.path.join(self.dir, "first-admin.json"))
        token = self._token(who, int(self.clock()))
        self._signed_in[self._parts(token)[3]] = self.clock()
        return token

    def play_ca(self):
        return os.path.join(self.fleet_dir, "secrets", "ca", "kiwiCA.pem")

    def play_conf(self, issuer, opener=None):
        """The accounts' OpenID configuration, asked again after an hour."""
        from . import play as playmod
        until, conf = self._play_conf
        if conf is None or until < self.clock() or conf.get("_issuer") != issuer:
            conf = dict(playmod.discover(issuer, self.play_ca(), opener=opener), _issuer=issuer)
            self._play_conf = (self.clock() + 3600, conf)
        return conf

    def play_start(self, person, machine, container, action, extra=()):
        """A click on the game page: a job of `kiwi-server service`, as play:<person>. Only for what
        the page lists, and one change per server every few seconds."""
        from . import play as playmod
        if action not in playmod.ACTIONS:
            raise KiwiError("start, stop, restart or its log")
        if not playmod.allowed(self.fleet_info(), extra, machine, container):
            raise KiwiError("%s on %s is not on the game page" % (container, machine))
        now = self.clock()
        if action != "logs":
            if now - self._play_last.get((machine, container), 0) < playmod.PAUSE:
                raise KiwiError("one moment: %s was just told something" % container)
            self._play_last[(machine, container)] = now
        return self.start("service", [machine], user="play:" + person, at=action, module=container)

    def media(self, name):
        """The install media of a machine, when they are made: (path, size); an ISO, or a board's image. The path may be
        a thin one (thin.py): read it through thin.open_media, name it thin.name_of."""
        if not HOST.match(name or ""):
            return None
        for ext in (".iso", ".img", ".img.xz"):
            path = thin.find(os.path.join(self.media_dir(), name, name + ext))
            if path:
                return path, thin.size(path)
        return None

    def _drop_media(self, name):
        """Its install media away, if there are any, however they lie here."""
        for ext in (".iso", ".img", ".img.xz"):
            path = os.path.join(self.media_dir(), name, name + ext)
            thin.drop(path)
            for end in (".id", ".install", ".bare", ".renewal") if ext == ".iso" else (".sha256",):
                if os.path.isfile(path + end):
                    os.unlink(path + end)

    # what each kind of install media is, by the file's ending: an ISO, or a board's disk image
    MEDIA_KINDS = ((".iso", "iso"), (".img.xz", "img.xz"), (".img", "img"))

    def building(self):
        """The machines and desktops whose install media a job makes right now: a build or desk-build that waits or runs."""
        out = set()
        try:
            jobs = self.jobs(40)
        except (OSError, ValueError):
            return out
        for j in jobs:
            if j.get("action") in ("build", "desk-build") and j.get("state") in ("waiting", "running"):
                out.update(j.get("hosts") or [])
        return out

    def media_sum(self, path):
        """The file's SHA-256 (hex): taken once and kept in memory for as long as its size and time stay the same
        (install media are made anew, never changed in place)."""
        kept = thin.sha256(path)
        if kept:
            return kept
        st = os.stat(path)
        have = self._sums.get(path)
        if have and have[:2] == (st.st_size, st.st_mtime_ns):
            return have[2]
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        self._sums = {k: v for k, v in self._sums.items() if os.path.exists(k)}     # media dropped meanwhile: forgotten
        self._sums[path] = (st.st_size, st.st_mtime_ns, h.hexdigest())
        return h.hexdigest()

    def media_record(self, name, sha=False):
        from . import install
        return install.saved_media(self.fleet_path, name, os.path.join(self.media_dir(), name, name + ".iso"), sha)

    def media_state(self, name, sha=False, building=None, desktop=False):
        """A machine's or desktop's install media as the API gives them: {state, size, kind, file, sha256, outdated}. `state`:
        none, building (a job makes them; a file there may be half written) or ready. `sha256`: with `sha`, else
        only when it was taken already (None then). `outdated`: made before keys they carry were rotated. `building`:
        building(), when asked for many at once."""
        busy = name in (self.building() if building is None else building)
        m = self.media(name)
        if m is None or busy:
            return {"state": "building" if busy else "none", "size": 0, "kind": None, "file": None, "sha256": None, "outdated": False}
        path, size = m
        file = thin.name_of(path)
        kind = next(k for end, k in self.MEDIA_KINDS if file.endswith(end))
        if kind == "iso" and not desktop:
            rec = self.media_record(name, sha)
            if not rec:
                return {"state": "none", "size": 0, "kind": None, "file": None, "sha256": None, "outdated": True}
            state = {"state": "ready", "size": size, "kind": kind, "file": file, "sha256": rec["sha256"], "install": rec,
                     "outdated": self.media_outdated(name)}
            if sha:
                state["media_id"] = rec["id"]
            return state
        have = self._sums.get(path)
        try:
            if sha or thin.sha256(path):
                digest = self.media_sum(path)
            elif have:
                st = os.stat(path)
                digest = have[2] if have[:2] == (st.st_size, st.st_mtime_ns) else None
            else:
                digest = None
        except OSError:                 # dropped this moment
            return {"state": "none", "size": 0, "kind": None, "file": None, "sha256": None, "outdated": False}
        state = {"state": "ready", "size": size, "kind": kind, "file": file, "sha256": digest,
                 "outdated": self.media_outdated(name)}
        if sha and file.endswith((".img", ".img.xz")):
            from . import card
            with contextlib.suppress(KiwiError):       # Download stays available. A writer needs the build's sum as well.
                state["build_sha256"] = card.build_sum(path)
        return state

    def media_outdated(self, name):
        """Has it install media that were made before a key they carry was rotated (rotate.media_outdated)?"""
        from . import rotate as rotatemod
        m = self.media(name)
        try:
            state = json.loads(util.read_text(os.path.join(self.fleet_dir, "secrets", "rotation.json"))) if m else {}
            return bool(m) and rotatemod.media_outdated(state or {}, name, os.path.getmtime(m[0]))
        except (OSError, ValueError):       # (never rotated, the secret store closed, or dropped this moment)
            return False

    def desk_media(self, name, user="admin"):
        """Install media for a person's computer, made here: a job; its id. Fedora's installer (fetched once,
        into this node's cache) with what its settings say (its system, disk, network, keys) and a join
        code that works once within 14 days."""
        if name not in self._client_keys():
            raise KiwiError("no desktop called %s" % name)
        self._drop_media(name)
        command = self.client_invite(name, user, hours=14 * 24, media=True)
        return self.start("desk-build", [name], user=user, secret=command)

    def set_desk_install(self, name, user="admin", **changes):
        """How a desktop is installed (machtable.desk_install), checked, into the network's file: what its
        next install media are made with."""
        from . import fleettext, machtable
        import yaml
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        with self.lock:
            path = os.path.realpath(self.fleet_path)
            before = util.read_text(path)
            raw = (yaml.safe_load(before) or {}).get("clients") or {}
            if not isinstance(raw, dict) or name not in raw:
                raise KiwiError("no desktop called %s" % name)
            block = machtable.desk_install(raw[name] if isinstance(raw[name], dict) else {}, **changes)
            text = fleettext.put(before, ["clients", name], block)
            if text is None:
                raise KiwiError("the fleet file could not be changed in place: change clients: %s by hand" % name)
            util.write_text(path, text, 0o600)
            self.save_fleet()
        self.audit(user, "changed how the desktop %s is installed" % name)

    def desk_install_now(self, name):
        """How a desktop is installed, every setting filled in (machtable.install_of)."""
        from . import clientagent, config, machtable
        fleet = config.Fleet.load(self.fleet_path)
        return machtable.install_of(clientagent.names(fleet).get(name) or {}, str(fleet.defaults.get("timezone") or ""))

    def where(self):
        """{name, lan}: the control page's name on the network and this node's static LAN addresses (its machine's
        network.address), for a controller's second way when the VPN is away."""
        from . import config, machineagent as agent
        fleet = config.Fleet.load(self.fleet_path)
        url = agent.url(fleet, self._modules()) or ""
        name = url.split("://", 1)[-1].split("/", 1)[0]
        me = fleet.hosts.get(os.environ.get("KIWI_CONTROL_HOST") or "") or agent.control_host(fleet)
        net = (me.cfg.get("network") or {}) if me is not None else {}
        lan = []
        if not net.get("dhcp", True) and net.get("address"):
            lan.append(str(net["address"]).split("/")[0])
        return {"name": name, "lan": lan}

    def boot_key(self, name):
        """The key a machine's boot system shows when it is not on record: {address, port, key, fingerprint}, {} when
        there is none, or {error}. Asked live (ssh-keyscan; nothing is logged into)."""
        if self.locked():
            return {"error": "the secret store is closed: log in"}
        r = subprocess.run(list(self.kiwi) + ["unlock", self.fleet_path, name, "--boot-key", "--porcelain"], capture_output=True,
                           text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=60)
        if r.returncode != 0:
            return {"error": str(util.failed(r.stderr or r.stdout, "it did not answer"))}
        from . import ui
        return ui.unlock_reply(r.stdout)

    def new_addresses(self, name):
        """The addresses a machine that waits at boot dials its masters from and they do not know, asked live (`unlock NAME
        --addresses`): {asks, allowed, silent}, or {error}."""
        if self.locked():
            return {"error": "the secret store is closed: log in"}
        try:
            r = subprocess.run(list(self.kiwi) + ["unlock", self.fleet_path, name, "--addresses", "--porcelain"], capture_output=True,
                               text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=90)
        except subprocess.TimeoutExpired:
            return {"error": "The masters took too long to answer."}
        if r.returncode != 0:
            return {"error": str(util.failed(r.stderr or r.stdout, "no master answered"))}
        from . import ui
        return ui.unlock_reply(r.stdout, addresses=True)

    def tunnel_doubt(self, name, master=""):
        """May this machine's LUKS password go to it through a master now (`unlock NAME --tunnel`): {safe, why}, asked live
        for a controller that sends it itself; `master`: the one its VPN goes through."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        try:
            r = subprocess.run(list(self.kiwi) + ["unlock", self.fleet_path, name, "--tunnel", "--porcelain"]
                               + (["--through", master] if master else []), capture_output=True, text=True, stdin=subprocess.DEVNULL,
                               cwd=self.fleet_dir, env=self._env(), timeout=90)
        except subprocess.TimeoutExpired:
            raise KiwiError("the masters took too long to answer")
        if r.returncode != 0:
            raise KiwiError(str(util.failed(r.stderr or r.stdout, "no master answered")))
        got = json.loads(r.stdout or "{}")
        return {"safe": got.get("safe") is True, "why": str(got.get("why") or "")}

    def dials_seen(self):
        """The same of the machines that wait so as the last look had it, out of the masters' reports: {addresses, allowed,
        silent} (bootrelay.dials; GET /api/unlock, for who may allow one)."""
        from . import bootrelay, config, machineagent as agent
        # (locked: one that this node reaches through one master may be unknown to the one a phone comes over)
        names = {h.get("host") for h in (self.status() or {}).get("hosts") or []
                 if any(p.get("key") in ("new-address", "new-addresses", "elsewhere", "locked") for p in h.get("problems") or [])}
        if not names:
            return {"addresses": [], "allowed": [], "silent": []}
        fleet = config.Fleet.load(self.fleet_path)
        said = {m.name: agent.fresh_report_at(self.reports_dir, m.name) for m in bootrelay.carriers(fleet)}
        got = bootrelay.dials(fleet, {m: x for m, x in said.items() if x})
        return {"addresses": [x for x in got["asks"] if x["machine"] in names], "allowed": [x for x in got["allowed"] if x["machine"] in names],
                "silent": got["silent"]}

    def full_status(self, name):
        """A machine's last answer as this node knows it (its agent's report, or the last look), for Inspect, Full
        status: the row of `status --porcelain` ({host, target, ok, output, problems, notes, facts, seen}), its words and
        facts (as lines) masked with this machine's secrets (`script --masked --stdin`, masking.py); None when nothing
        was heard of it yet, {locked} while the secret store is closed, {error} when it cannot be masked."""
        o = next((h for h in (self.status() or {}).get("hosts") or [] if h.get("host") == name), None)
        if o is None:
            return None
        if self.locked():
            return {"locked": True}
        facts = o.get("facts") if isinstance(o.get("facts"), dict) else {}
        said = {"output": str(o.get("output") or ""), "story": str(o.get("story") or ""),
                "problems": [str(p.get("text") or "") for p in o.get("problems") or [] if isinstance(p, dict)],
                "notes": [str(n) for n in o.get("notes") or []],
                "facts": "\n".join("%s: %s" % (k, json.dumps(v, ensure_ascii=False, sort_keys=True) if isinstance(v, (dict, list))
                                                else v) for k, v in sorted(facts.items()))}
        got = self._masked(name, ["--stdin"], json.dumps(said))
        if "error" in got or "locked" in got:
            return got
        try:
            said = json.loads(got["text"])
        except ValueError:
            return {"error": "it could not be masked"}
        return dict(o, output=said["output"], story=said["story"], notes=said["notes"], facts=said["facts"],
                    problems=[{"text": t} for t in said["problems"]])

    def inspect(self, name, compose=False):
        """A machine's role script, or its Compose file, as its ⋮ Inspect shows them: rendered now from its settings in a
        copy of the secrets that is thrown away (nothing is made or changed), every secret as •••• and its setting's
        name (`script --masked`, masking.py). {text}, {locked} while the secret store is closed, or {error}."""
        return self._masked(name, ["--compose"] if compose else [])

    def _masked(self, name, more, given=None):
        from . import masking
        if self.locked():
            return {"locked": True}
        if not HOST.match(name or ""):
            return {"error": "which machine?"}
        try:
            r = subprocess.run(list(self.kiwi) + ["script", self.fleet_path, name, "--masked"] + more, capture_output=True,
                               text=True, input=given if given is not None else "", cwd=self.fleet_dir, env=self._env(),
                               timeout=180)
        except subprocess.TimeoutExpired:
            return {"error": "Rendering it took too long."}
        if r.returncode != 0:
            said = [x for x in (r.stderr or r.stdout).strip().splitlines() if x.strip() and not x.startswith(":: ")]
            if said and "store-locked" in said[-1] or "secret store is closed" in (said or [""])[-1]:
                return {"locked": True}
            # (said as it was, through the nets: an error never shows a value the page would mask)
            return {"error": masking.nets(str(util.failed("\n".join(said), "it could not be rendered")))[:300]}
        return {"text": r.stdout}

    def vps_server(self, name):
        """Its permanent id and its snapshots, from its provider. The page comes back for them, also when the first look failed."""
        from . import config, providers
        if self.locked():
            return {"error": "the secret store is closed: log in"}
        fleet = config.Fleet.load(self.fleet_path)
        kept = fleet.resolve_path("secrets/rescue/%s.password" % re.sub(r"[^A-Za-z0-9_.-]", "-", name))
        mark = os.stat(self.fleet_path).st_mtime_ns
        with self._vps_lock:
            # A person can leave the page before it comes back for the answer.
            now = self.clock()
            self._vps_looks = {n: look for n, look in self._vps_looks.items() if look["mark"] == mark and now <= look["until"]}
            if name not in fleet.hosts:
                return {"error": "No such machine."}
            at = fleet.hosts[name].provider() or providers.DEFAULT
            rescue = providers.allows(at, "rescue") and os.path.isfile(kept)
            if not (providers.allows(at, "snapshots") or providers.allows(at, "restart")):
                return {"provider": at, "rescue_password": rescue}
            look = self._vps_looks.get(name)
            if not look:
                look = self._vps_looks[name] = {"mark": mark, "until": now + 90}

                def work():
                    try:
                        key = providers.confirmed(self.fleet_path, name)
                        result = dict(self._vps_snapshots(name, key) if providers.allows(at, "snapshots") else {}, confirmed=key)
                    except subprocess.TimeoutExpired:
                        result = {"error": "Its provider took too long to answer."}
                    except Exception as e:      # even a bad reply must end the page's wait
                        result = {"error": util.in_words(e) or "The hosting provider did not answer."}
                    with self._vps_lock:
                        look["answer"] = result
                threading.Thread(target=work, daemon=True).start()
            answer = look.get("answer")
            if answer is not None:
                del self._vps_looks[name]
        return dict(answer or {"waiting": True}, provider=at, rescue_password=rescue)

    def _vps_snapshots(self, name, key=None):
        argv = list(self.kiwi) + ["vps", "snapshots", self.fleet_path, name, "--porcelain"]
        if key:
            argv.append("--confirmed=" + key)
        r = subprocess.run(argv, capture_output=True,
                           text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=60)
        if r.returncode != 0:
            return {"error": str(util.failed(r.stderr or r.stdout, "its provider did not answer"))}
        try:
            rows = json.loads(r.stdout or "[]")
        except ValueError:
            rows = []
        return {"snapshots": [x for x in rows if isinstance(x, dict)][::-1]}

    def rescue_password(self, name):
        """The root password of a rented machine's rescue system while it is on (kept by `vps rescue … on`), or None."""
        from . import config, providers
        fleet = config.Fleet.load(self.fleet_path)
        h = fleet.hosts.get(name)
        if h and not providers.allows(h.provider() or providers.DEFAULT, "rescue"):
            return None
        kept = fleet.resolve_path("secrets/rescue/%s.password" % re.sub(r"[^A-Za-z0-9_.-]", "-", name))
        return util.read_text(kept).strip() if os.path.isfile(kept) else None

    def machine_password(self, name, pending=False):
        """A machine's LUKS password, when the network keeps one and its disk is encrypted; None else. `pending`: the new one of a
        change that was cut off (luks.pending_key): the disk opens with one of the two."""
        from . import config, luks, unlock
        fleet = config.Fleet.load(self.fleet_path)
        h = fleet.hosts.get(name)
        if h is None or unlock._way(h) in ("not encrypted", "in RAM"):
            return None
        return (luks.pending_key(h) if pending else luks.shown_key(h)) or None

    def machine_passwords(self, name):
        """Both, the one before first: what a person is shown."""
        first = self.machine_password(name)
        return [k for k in (first, first and Control.machine_password(self, name, pending=True)) if k]

    def luks_new(self, name, password, user="admin", address="?"):
        """New LUKS password for a machine's disk: a person's own (`password`), or "" for a generated one. The own one goes into
        the secret store first (luks.choose); the job gives it to the disk. The job's id, or None for a machine that is not
        set up yet: its first apply gives it."""
        from . import config, luks, unlock
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        with self.lock:
            h = config.Fleet.load(self.fleet_path).hosts.get(name)
            if h is None:
                raise util.NamedError("no-such-machine", "no such machine: %s" % name)
            if unlock._way(h) in ("not encrypted", "in RAM"):
                raise KiwiError("%s has no encrypted disk" % name)
            had = bool(luks.chosen(h))
            luks.choose(h, password)
            if had or luks.chosen(h):
                self._sync_store()
            luks.refuse_same(h, password)
            chosen, fresh = bool(luks.chosen(h)), not luks.current_key(h) or luks.at_first_boot(h) or bool(password) and luks.unasked(h)
        if chosen:
            self.audit(user, "own LUKS password set", hosts=[name], address=address)
        if fresh:
            return None
        return self.start("rotate-luks", [name], user=user)

    def desk_password(self, name):
        """A desktop's LUKS password, when the network keeps it: the one that opens its disk as far as the network knows
        (desk_luks); None when its person keeps it."""
        got = self.desk_luks(name)
        return got[0] if got else None

    def desk_luks(self, name):
        """(the LUKS password that opens a desktop's disk as far as the network knows, whether its disk has the network's
        one: False while a new one waits for its agent), or None when its person keeps it."""
        from . import clientagent, config
        fleet = config.Fleet.load(self.fleet_path)
        block = clientagent.names(fleet).get(name)
        if block is None or not clientagent.disk_by_network(block):
            return None
        try:        # (refused since a network restore: the disk it has now, and no agent takes the network's one to it)
            disk = util.read_text(clientagent.enrol_path(self.reports_dir, name)).strip()
        except OSError:
            return clientagent.disk_password_now(fleet, name, self._desk_facts(name))
        return clientagent.disk_password_now(fleet, name, dict(self._desk_facts(name), disk=disk or "unknown"))

    def desks_behind(self, names):
        """The desktops among `names` whose disk has not taken the LUKS password the network wants on it: a new one waits
        for its agent, which gives it to the disk with its next report and says which one the disk takes
        (clientagent.disk_renew). Not the ones whose person keeps it. One that never reported is behind."""
        from . import clientagent, config
        fleet = config.Fleet.load(self.fleet_path)
        desks = clientagent.names(fleet)
        return [n for n in names if n in desks and clientagent.disk_by_network(desks[n])
                and self._desk_facts(n).get("disk") != clientagent.disk_sum(clientagent.disk_password(fleet, n))]

    def _desk_facts(self, name):
        """The facts of a desktop's last report ({} without one)."""
        from . import clientagent
        try:
            return clientagent.parse(clientagent.read_report(clientagent.report_path(self.reports_dir, name)))
        except OSError:
            return {}

    def drop_media(self, name, user="admin"):
        if self.media(name):
            self._drop_media(name)
            self.audit(user, "install media removed", hosts=[name])
            self.fleet_info(fresh=True)

    def _kiwi_or_say(self, argv, what):
        """One kiwi-server command for a form of Add a machine: its output, or KiwiError with its last word."""
        r = subprocess.run(list(self.kiwi) + argv, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                           cwd=self.fleet_dir, env=self._env())
        if r.returncode != 0:
            raise util.failed(r.stderr or r.stdout, what)
        return r.stdout

    def router_apply(self, name, address, password, full=False, user="admin"):
        """An OpenWrt router onto the VPN, done from here: its place on the VPN (router_script), then a job
        runs its script on it, over SSH with its root password given once and kept nowhere. The job's id."""
        import ipaddress
        try:
            ip = str(ipaddress.ip_address((address or "").strip()))
        except ValueError:
            raise KiwiError("The router's address looks like 192.168.1.1.")
        if not password:
            raise KiwiError("The router's root password: used once to run its script there, kept nowhere.")
        name, _script = self.router_script(name, full, user=user)
        return name, self.start("router", [name], user=user, at="root@%s" % ip, module="full" if full else "", secret=password)

    def router_script(self, name, full=False, user="admin"):
        """An OpenWrt router onto the VPN (docs/routers.md): its place on the VPN, in the group routers when
        the network has it (once), then the script that sets the router up, run there. The script."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        name = (name or "").strip().lower() or "router"
        if not HOST.match(name):
            raise KiwiError("a name for the router: lowercase letters, digits and dashes, like router")
        groups = (self.fleet_info() or {}).get("groups") or {}
        with self.lock:
            if not os.path.isfile(os.path.join(self.fleet_dir, "secrets", "devices", name + ".conf")):
                self._kiwi_or_say(["enroll", self.fleet_path, name] + (["--group", "routers"] if "routers" in groups else []),
                                  "the master did not take the router")
            script = self._kiwi_or_say(["openwrt", self.fleet_path, "--wireguard", "secrets/devices/%s.conf" % name]
                                       + (["--full"] if full else []), "the router's script was not made")
            self.save_fleet()
        self.audit(user, "a router's script made", hosts=[name])
        return name, script

    def add_standby(self, address, name="", user="admin"):
        """A second rented server that stands by for the master (setup.add_standby). Its page then shows
        its next step."""
        from . import setup as setupmod
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        with self.lock:
            name = setupmod.add_standby(os.path.realpath(self.fleet_path), address, name)
            self.save_fleet()
        self.audit(user, "a standby master added", hosts=[name])
        self.fleet_info(fresh=True)
        return name

    def add_bare(self, name="", target="ucore", user="admin"):
        """A bare machine: its system and nothing else yet; a role later in its settings."""
        from . import addflow, setup as setupmod
        import yaml
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if target not in dict(addflow.OS_CHOICES):
            raise KiwiError("the operating system is ucore or debian")
        with self.lock:
            path = os.path.realpath(self.fleet_path)
            data = yaml.safe_load(util.read_text(path)) or {}
            name = (name or "").strip().lower() or setupmod.free_name("node", set(data.get("hosts") or {}))
            setupmod.add_host(path, name, "bare", target=target)
            self.save_fleet()
        self.audit(user, "a bare machine added", hosts=[name])
        self.fleet_info(fresh=True)
        return name

    def adopt_debian(self, address, login, password, preset, name="", user="admin", gateway="", modules=None, arch="",
                     accept_plain=False, at_boot=""):
        """A machine that runs Debian already, taken over as it is: added with the address it has (fixed
        from now on), then a job logs in with a key or its login's password, given here once and kept
        nowhere, puts the network's key on it and sets it up (`adopt --password-stdin`). The job's id.
        `accept_plain`: the person ticked that its disk is not encrypted and that this is accepted; without,
        such a machine is not taken over (atrest.py)."""
        import ipaddress
        try:
            ip = str(ipaddress.ip_address((address or "").strip()))
        except ValueError:
            raise KiwiError("Its address looks like 192.168.1.30.")
        login = (login or "").strip() or "root"
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", login):
            raise KiwiError("Its login is a user name like root or odroid.")
        again = self._not_adopted_yet(ip, name)
        made = again or self.add_machine(preset, ip, name, "debian", user=user, gateway=gateway, modules=modules, as_is=True, arch=arch,
                                         accept_plain=accept_plain, at_boot=at_boot)
        if again and at_boot:               # (tried again after a wrong password: At boot as asked this time)
            self.write_at_boot(again, at_boot)
        self.audit(user, "a running Debian machine adopted", hosts=[made], address=ip)
        return made, self.start("adopt-debian", [made], user=user, at="%s@%s" % (login, ip), secret=password)

    def _not_adopted_yet(self, ip, name=""):
        """The machine at this address that was added to be adopted and is not set up (a wrong password, say): its adoption
        is tried again as it is. It was refused as "already a machine called …", and the only way on that its card
        showed was install media, which erase it (the first-use walk, 15 Dec 2026)."""
        from . import machtable
        for h in (self.fleet_info(fresh=True) or {}).get("hosts") or []:
            if machtable.as_it_runs(h) and h.get("phase") in machtable.FRESH and str(h.get("address") or "").split("/")[0] == ip and (name or "").strip().lower() in ("", h["name"]):
                return h["name"]
        return ""

    def board_context(self):
        """What Add machine's Board form says and fills in (addflow.board_context): the machines that can build its encrypted
        image, as they last reported, who unlocks it, its default gateway and DNS server."""
        import yaml
        from . import addflow
        info = self.fleet_info() or {}
        said = {h.get("host"): h.get("facts") or {} for h in (self.status() or {}).get("hosts") or []}
        try:
            data = yaml.safe_load(util.read_text(os.path.realpath(self.fleet_path))) or {}
        except (OSError, ValueError, yaml.YAMLError):
            data = {}
        control = next((h["name"] for h in info.get("hosts") or [] if "control" in (h.get("modules") or [])), "")
        return addflow.board_context(info.get("hosts") or [], said, data, control)

    def _card_disks(self):
        from . import card
        return card.known_names({}, {h["host"]: h.get("facts") for h in (self.status() or {}).get("hosts") or []})

    def card_drives(self, board):
        """Write card… on the page (backlog 542): ({file, total}, {machine: its SD cards and USB drives}) of a board whose image is
        ready, its drives as each machine last reported them (facts' cards), with the network's own disks and the ones too
        small refused (card.judged). Every machine of the network but the board itself; a write looks at the drive again."""
        import yaml
        from . import card as cardmod
        m = self.media(board)
        if not m or not m[0].endswith((".img", ".img.xz")):
            return None, {}
        try:
            total = cardmod.unpacked_size(m[0])
        except (OSError, KiwiError):
            return None, {}
        said = {h.get("host"): h.get("facts") or {} for h in (self.status() or {}).get("hosts") or []}
        try:
            data = yaml.safe_load(util.read_text(os.path.realpath(self.fleet_path))) or {}
        except (OSError, ValueError, yaml.YAMLError):
            data = {}
        known = cardmod.known_names(data, said)
        names = {h["name"] for h in (self.fleet_info() or {}).get("hosts") or []}
        out = {n: [cardmod.judged(d, known, total) for d in f.get("cards") or []] for n, f in said.items() if n in names and n != board}
        return {"file": thin.name_of(m[0]), "total": total}, out

    def add_machine(self, preset, address="", name="", target="", user="admin", gateway="", modules=None, as_is=False, arch="",
                    board="", accept_plain=False, at_boot="", builder="", dns=""):
        """A machine on site, added to the fleet file as the first run's questions add one. `gateway`: the
        router's address, when the person was asked for it (no machine of the network names one yet). `at_boot`: its At boot
        when the form gave one (docs/design/unlock.md: settable wherever a machine is added), written with it as `add
        --at-boot` does: no Tang server answers for it before its disk is bound. A board (`target` armbian): `builder`, the
        machine that builds its encrypted image, one of board_context's; `dns`, its DNS server."""
        from . import addflow, cli, config, setup as setupmod
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if at_boot not in ("", "automatic", "planned", "on-demand"):
            raise KiwiError("At boot is Automatic, Planned restarts or On demand")
        if systems.get(target).MEDIA == "board" and not accept_plain:
            can = [b["value"] for b in self.board_context()["builders"]]
            if not builder:
                raise KiwiError("Which machine builds its encrypted image? None of this network has %d GB RAM and %d GB "
                                "free yet: accept an unencrypted SD card, or add such a machine first." % (
                                    addflow.BUILD_MEMORY_GB, addflow.BUILD_DISK_GB) if not can else
                                "Which machine builds its encrypted image? %s can." % " or ".join(can))
            if builder not in can:
                raise KiwiError("%s cannot build its encrypted image: it needs %d GB RAM and %d GB free, as it last "
                                "reported.%s" % (builder, addflow.BUILD_MEMORY_GB, addflow.BUILD_DISK_GB,
                                                 " %s can." % " or ".join(can) if can else ""))
        with self.lock:
            name = setupmod.add_home_machine(os.path.realpath(self.fleet_path), preset, address, name, target, gateway,
                                             modules=modules, as_is=as_is, arch=arch, board=board, accept_plain=accept_plain,
                                             builder=builder if systems.get(target).MEDIA == "board" else "", dns=dns)
            if at_boot:
                cli.set_at_boot(config.Fleet.load(os.path.realpath(self.fleet_path)), {}, [name], at_boot)
            self.save_fleet()
        self.audit(user, "machine added", hosts=[name])
        self.fleet_info(fresh=True)
        return name

    def write_at_boot(self, name, at_boot):
        """At boot of a machine that is being added, into its block as `add --at-boot` writes it (no Tang server told)."""
        from . import cli, config
        if at_boot not in ("automatic", "planned", "on-demand"):
            raise KiwiError("At boot is Automatic, Planned restarts or On demand")
        with self.lock:
            cli.set_at_boot(config.Fleet.load(os.path.realpath(self.fleet_path)), {}, [name], at_boot)
            self.save_fleet()

    def add_master(self, address, name="", user="admin", hoster="", server="", way=""):
        """A network without a master gets one (docs/design/no-master.md): its block in the fleet
        file, and every machine on site back onto the VPN. Returns (its name, the machines moved, what became
        of their VPN providers: setup.onto_the_vpn's sentences).
        `hoster`, `server`: a server picked after signing in at the hoster (hoster_start): its address,
        and the login, which goes into the network's secrets as the first run's does."""
        from . import providers, setup as setupmod, fleettext
        import yaml
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        picked = None
        if server:
            login, row = self._hoster_pick(hoster, {"master_where": way, "provider_server": server})
            picked = (way, row, login)
            address = address or row["address"]
        problem = setupmod.master_problem(address)
        if problem:
            raise KiwiError(problem)
        with self.lock:
            path = os.path.realpath(self.fleet_path)
            data = yaml.safe_load(util.read_text(path)) or {}
            if not setupmod.alone(data):
                raise KiwiError("this network has a master already")
            name = (name or "").strip().lower() or setupmod.free_name("master", set(data.get("hosts") or {}))
            setupmod.add_host(path, name, "master", address=str(address).strip(), provider=picked[0] if picked else "",
                             more=["    disk: auto"])       # (its one disk, as the first run writes it: without, no install media)
            if picked:              # the install knows where and which, and has the login
                provider, row, login = picked
                value = {"provider": provider, "server": row["id"]}
                text = fleettext.put(util.read_text(path), ["hosts", name, "vps"], value)
                if text is None:
                    data = yaml.safe_load(util.read_text(path))
                    data["hosts"][name]["vps"] = value
                    text = yaml.safe_dump(data, sort_keys=False, default_flow_style=False)
                util.write_text(path, text, 0o600)
                keep = os.path.join(self.fleet_dir, providers.get(provider).token_file())
                util.make_folder(os.path.dirname(keep))
                util.write_bytes(keep, util.read_bytes(login), 0o600)
                self._sync_store()           # sealed with the network's other secrets
                self._hoster = {}
                shutil.rmtree(os.path.join(self.run, "hoster"), ignore_errors=True)
            said = []
            moved = setupmod.onto_the_vpn(path, said)
            self.save_fleet()
        self.audit(user, "master added", hosts=[name] + moved)
        self.fleet_info(fresh=True)
        return name, moved, said

    # ---- settings: what the app's form edits, from the page ---------------------------
    def schema(self):
        """The settings every role and module has, the base fields and the targets, as the CLI
        publishes them (`roles --porcelain`, `targets --porcelain`). They change with the
        program only: asked once per version, kept in RAM."""
        # the fleet's module sources add modules (and their settings): they are part of the key
        try:
            raw = (yaml.safe_load(util.read_text(self.fleet_path)) or {}).get("module_sources") if not self.locked() else None
        except (OSError, yaml.YAMLError):
            raw = None
        key = hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest()[:10] if raw else "built-in"
        path = os.path.join(self.run, "schema-%s-%s.json" % (VERSION, key))
        if not os.path.isfile(path):
            out = {}
            for what in ("roles", "targets"):
                more = ["--fleet", self.fleet_path] if raw and what == "roles" else []
                r = subprocess.run(list(self.kiwi) + [what, "--porcelain"] + more, capture_output=True, text=True,
                                   stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
                try:
                    out.update(json.loads(r.stdout))
                except (ValueError, TypeError):
                    raise KiwiError("the settings could not be read here: %s" % util.failed(r.stderr or r.stdout, "no answer", 200))
            util.write_text(path, json.dumps(out), 0o600)
        return json.loads(util.read_text(path))

    def settings(self, host=None):
        """What the settings form shows for one machine, or for the defaults every machine
        inherits (host None): {"host", "groups"} (form.groups)."""
        from . import form
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if host is not None and not HOST.match(host):
            raise util.NamedError("no-such-machine", "not a machine's name: %r" % host)
        schema = self.schema()
        doc = form.Doc.parse(util.read_text(os.path.realpath(self.fleet_path)))
        doc.block(host)             # says so when there is no such machine
        groups = form.groups(schema, schema.get("targets") or {}, doc, host, self.fleet_dir)
        kept = self._kept(host)
        for g in groups:            # a password kept in the secret store (`secrets keep`) is set too
            for f in g["fields"]:
                if f.get("secret") and self._pin_key(host, f["path"], kept) in kept["pins"]:
                    f["set"] = True
        return {"host": host, "groups": groups}

    def _kept(self, host):
        """The secret store's pins and this machine's host name: {"pins", "hostname"}."""
        pins = {}
        path = os.path.join(self.fleet_dir, "secrets", "pins.json")
        if os.path.isfile(path):
            try:
                pins = json.loads(util.read_text(path))
            except ValueError:
                pins = {}
        hostname = ""
        if host is not None:
            hostname = next((h.get("hostname") for h in (self.fleet_info() or {}).get("hosts") or [] if h.get("name") == host), "") or ""
        return {"pins": pins, "hostname": hostname}

    @staticmethod
    def _pin_key(host, path, kept):
        """hostname/module/key of a module's setting (role, module, key), notify/channel/key of the
        messages' password or token (the defaults), or None."""
        path = tuple(path.split(".")) if isinstance(path, str) else tuple(path)
        if host is None and len(path) == 3 and path[0] == "notify":
            return "notify/%s/%s" % (path[1], path[2])
        if host is None or len(path) != 3 or not kept["hostname"]:
            return None
        return "%s/%s/%s" % (kept["hostname"], path[1], path[2])

    def _problems(self):
        """What `validate` finds wrong in the fleet file as it is now. A machine that is not on
        the VPN yet is a step still to take ("steps"), not a mistake. KiwiError when it cannot say."""
        r = subprocess.run(list(self.kiwi) + ["validate", self.fleet_path, "--porcelain"], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
        try:
            return [str(e) for e in json.loads(r.stdout).get("errors") or []]
        except (ValueError, AttributeError):
            # no answer is not "nothing wrong": the file could not even be read, or the check broke
            lines = (r.stderr or r.stdout).strip().splitlines()
            raise util.failed(([x for x in lines if x.startswith("error: ")] or lines[-1:] or [""])[0], "the fleet file could not be checked")

    def sources_run(self, args, user="admin"):
        """`kiwi-server sources FLEET …` (add, update, remove) on this copy: the same checks as in a
        terminal, then the fleet saved. (it worked, what it said)."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if not args or args[0] not in ("add", "update", "remove"):
            raise KiwiError("module sources: add, update or remove")
        with self.lock:
            r = subprocess.run(list(self.kiwi) + ["sources", self.fleet_path] + [str(a) for a in args], capture_output=True,
                               text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=dict(self._env(), **{util.NAMES_ASKED: "1"}),
                               timeout=600)
            err = util.said(r.stderr)       # its names apart (the page decides by them), the rest as it was said, in words
            lines = [line[3:] if line.startswith(":: ") else line for line in (r.stdout + err).strip().splitlines()]
            # (a line that was a command alone goes; an empty one stays)
            said = util.said("\n".join(util.without_command(x) for x in lines if util.without_command(x) or not x.strip()),
                             err.names)
            if r.returncode:
                return False, said.replace("error: ", "", 1)
            self.save_fleet()
        self.audit(user, "module source %s" % {"add": "added", "update": "updated", "remove": "removed"}[args[0]],
                   keys=[a for a in args[1:2]])
        self.fleet_info(fresh=True)
        return True, said

    def disks(self, name):
        """A machine's disks as it sees them (`disks --porcelain`): {host, disks: [{NAME, SIZE, TYPE, FSTYPE,
        LABEL, UUID, MOUNTPOINT, mounts}], mounts: [[disk, where]]}. `mounts`, on a filesystem that is not
        mounted: the line of Data disks that makes it one."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if not HOST.match(name or ""):
            raise KiwiError("which machine?")
        r = subprocess.run(list(self.kiwi) + ["disks", self.fleet_path, name, "--porcelain"], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=180)
        try:
            got = json.loads(r.stdout)
        except ValueError:
            raise util.failed(r.stderr, "its disks could not be read")
        if not isinstance(got, dict):
            raise KiwiError("its disks could not be read")
        return got

    def add_data_disk(self, name, line, user="admin"):
        """A disk the machine has, as a data disk: its line (as `disks` gave it, nothing else) added to the
        machine's Data disks. Apply mounts it."""
        got = self.disks(name)
        offered = [r["mounts"] for r in got.get("disks") or [] if r.get("mounts")]
        if line not in offered:
            raise KiwiError("%s has no such disk free" % name)
        if line.split()[0] in [str(m[0]) for m in got.get("mounts") or []]:
            return []
        return self._add_mount(name, line, user)

    def _add_mount(self, name, line, user):
        """One more line in a machine's Data disks, as they are when it is written: a change waits for the jobs that run, and another
        one can go before it."""
        return self.save_settings(name, lambda doc: {("mounts",): list(doc.get(name, ("mounts",)) or []) + [line]}, user=user)

    def use_disk(self, name, disk, how, typed="", fmt="xfs", user="admin", mark=""):
        """Use for data… (datadisk.py, docs/design/disks.md): a disk the machine has becomes a data disk. `disk`: its
        name that stays, as `disks` gives it; `how`: use (an empty disk), keep (one with data, as it is) or erase (one
        with data: with `typed`, the disk's name as the person typed it, and `mark`, the mark of what they were shown
        on it). The machine is asked now: an erase is refused when it holds something else than that mark, and done at
        once, on the machine, when it holds the same (`disks … --only-erase`). Returns the line written into its Data
        disks; Apply does the rest."""
        from . import datadisk
        # one at a time for a machine, from the look at its disks to its new line: a second click while the first one
        # runs would find the same free disk and the same free place, and write a second line for it
        with self._book:
            lock = self.__dict__.setdefault("_disk_locks", {}).setdefault(name, threading.Lock())
        if not lock.acquire(blocking=False):
            raise KiwiError("%s: a disk of it is being made a data disk right now: look at its disks again when that is done" % name)
        try:
            got = self.disks(name)
            drive = next((d for d in got.get("drives") or [] if disk and d.get("id") and disk in (d["id"], datadisk.name_of(d))), None)
            if drive is None:
                raise KiwiError("%s reported no disk %s" % (name, disk or "(none named)"))
            mounts = [tuple(m) for m in got.get("mounts") or []]
            line = datadisk.line(drive, mounts, how, fmt)
            if how == "erase":
                datadisk.confirm(drive, typed, mark)
                self._can_change()              # (an erase whose line could not be saved after it: refused before it, "Nothing was changed")
                try:
                    with self.lock.machines({name}):        # (as a job on it: it takes the disk's LUKS password out of the secret store)
                        if self._pushed():                  # (came in while this waited for a job)
                            raise util.Unsaved("sync-running", self.SYNC_RUNS + ": nothing was changed. Try again in a moment")
                        r = subprocess.run(list(self.kiwi) + ["disks", self.fleet_path, name, datadisk.name_of(drive), "--use", "--erase", typed,
                                                              "--mark", mark, "--only-erase", "--format", fmt, "--quiet"],
                                           capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=180)
                        with self._ending, contextlib.suppress(KiwiError, OSError):     # (noted, and saved again by the loop)
                            if self.store.is_open():
                                self._save()
                except subprocess.TimeoutExpired:       # (the machine may go on with it: what is on the disk then is shown)
                    self.audit(user, "disk erased for data: %s" % datadisk.name_of(drive), hosts=[name])
                    raise KiwiError("%s was told to erase %s and has not said that it is done. Look at its disks again" % (name, datadisk.title(drive)))
                if r.returncode != 0:
                    raise util.failed(r.stderr, "%s was not erased" % datadisk.title(drive))
                self.audit(user, "disk erased for data: %s" % datadisk.name_of(drive), hosts=[name])
            self._add_mount(name, line, user)
            return line
        finally:
            lock.release()

    def save_settings(self, host, changes, user="admin"):
        """Changed settings of a machine, or of the defaults (host None), into the fleet file:
        {path: value}, None takes an override away; or what gives them for the file as it is then
        (a function of its Doc). `validate` has the last word: when the
        change brings a mistake, the file stays as it was and KiwiError says the first one.
        What was wrong before is not held against the change, or two machines with a mistake
        each could never be put right. Returns the paths that changed."""
        from . import config, form
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        with self.lock:
            path = os.path.realpath(self.fleet_path)        # in RAM on a control node: nothing beside the link
            before = util.read_text(path)
            doc = form.Doc.parse(before)
            changes = changes(doc) if callable(changes) else changes
            # a password taken away that lives in the secret store, not in the file (`secrets keep`)
            kept = self._kept(host)
            forget = {self._pin_key(host, p, kept): (p if isinstance(p, str) else ".".join(p))
                      for p, v in changes.items() if v is None and self._pin_key(host, p, kept) in kept["pins"]}
            keys = doc.apply(host, changes)
            keys += [n for n in forget.values() if n not in keys]
            if not keys:
                return []
            text = doc.dump()
            # the fleet file and the pins go together, or neither: a refused save forgot a kept password before
            # (the outside review of 20 Dec 2026, C3), and a password that did not reach the secret store stayed in the file
            # (only this change's own pins go back: a rotation, a desktop's report or an enrolment write others meanwhile)
            pins_path = os.path.join(self.fleet_dir, "secrets", "pins.json")
            took, put, had = {}, {}, {}         # pins it took out; the ones `secrets keep` puts in, and what they were

            def undo(pins):
                for k, v in put.items():
                    if str(pins.get(k)) == str(v):
                        del pins[k]
                        pins.update({k: had[k]} if k in had else {})
                for k, v in took.items():
                    pins.setdefault(k, v)
            secret = any("password" in k or "secret" in k or "token" in k or k.endswith("_key") for k in keys)
            if any(k == "unlock" or k.startswith("unlock.") for k in keys):
                # its disk stays bound to the Tang servers it names now until it is bound anew: noted before the file
                # changes (tangkeys.allowed keeps them answering for it meanwhile)
                from . import tangkeys
                try:
                    was = config.Fleet.load(self.fleet_path)
                except KiwiError:           # (a file that does not load: nothing named that a disk could be bound to)
                    was = None
                if was is not None:
                    tangkeys.keep_applied(was)
            done = False
            try:
                util.write_text(path, text, 0o600)
                wrong = self._problems()
                if wrong:
                    util.write_text(path, before, 0o600)
                    was = self._problems()
                    wrong = [e for e in wrong if e not in was]
                    if wrong:
                        schema = self.schema()
                        found = form.groups(schema, schema.get("targets") or {}, form.Doc.parse(before), host, self.fleet_dir)
                        refused = KiwiError(form.plain(wrong[0], found, host) + (
                            "" if len(wrong) == 1 else " (and %d more)" % (len(wrong) - 1)))
                        refused.field = form.named(wrong[0], found, host)      # (a controller shows it on that field)
                        raise refused
                    util.write_text(path, text, 0o600)
                if forget:
                    config.change_pins(pins_path, lambda pins: took.update({k: pins.pop(k) for k in forget if k in pins}))
                if secret:
                    # a password typed into the form goes into the secret store, not the fleet file, which
                    # computers that join keep on their disks (`secrets keep`; the same value)
                    put.update({self._pin_key(host, p, kept): v for p, v in changes.items() if v is not None and self._pin_key(host, p, kept)})
                    config.change_pins(pins_path, lambda pins: had.update({k: pins[k] for k in put if k in pins}))
                    r = subprocess.run(list(self.kiwi) + ["secrets", "keep", self.fleet_path, "--quiet"], capture_output=True,
                                       text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=120)
                    if r.returncode != 0:
                        raise KiwiError("not saved: the secret store did not take the password: %s"
                                        % util.failed(r.stderr or r.stdout, "it gave no reason"))
                done = True
            finally:
                if not done:        # whatever went wrong: both files as they were
                    util.write_text(path, before, 0o600)
                    if took or put:
                        config.change_pins(pins_path, undo)
            self.save_fleet()
        # which settings, never what they are now: a value may be a secret
        self.audit(user, "settings changed", hosts=[host] if host else [], keys=keys)
        self.fleet_info(fresh=True)
        # (a Tang server's own settings are its machine's role's: ROLE.tang.stopped, its switch typed on the Settings tab)
        if any(k.split(".")[0] in ("unlock", "tang") or k.split(".")[1:2] == ["tang"] for k in keys):
            self._settle_tang()
        return keys

    def _settle_tang(self):
        """At boot, the pause or a Tang server changed: every Tang server is told whom it may answer for now, in the background
        (one that is away hears it with its next report, tang_lines)."""
        def run():
            r = subprocess.run(list(self.kiwi) + ["unlock", self.fleet_path, "--settle"], capture_output=True, text=True,
                               stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._app_env())
            for line in (r.stderr or "").splitlines()[-3:]:
                util.warn("control: the Tang servers: %s" % line[:200])
        threading.Thread(target=run, daemon=True, name="tang-settle").start()

    # ---- who opened a disk at its machine's start (bootopen.py, backlog 255) ----
    def opened(self):
        """{machine: {boot, at, how, by, and with an SSH login key, from}}: who opened its disk at its last start."""
        if self._opened is None:
            try:
                got = json.loads(util.read_text(os.path.join(self.dir, "opened.json")))
            except (OSError, ValueError):
                got = {}
            self._opened = {k: v for k, v in got.items() if isinstance(v, dict)} if isinstance(got, dict) else {}
        return self._opened

    def _opening(self, name):
        """Who opened this machine's disk at the start its last report came from: kept, into the audit log, and into the job
        that restarted it. Asked at a report with another boot, and until the report of the Tang server that did it is here."""
        from . import bootopen, config, facts, remote, timeline, unlock as unlockmod
        path, boot_id = os.path.join(self.reports_dir, name + ".txt"), self._boots.get(name)
        said = facts.parse(util.read_text(path), local_now=os.path.getmtime(path))
        boot, was = said.get("boot"), self.opened().get(name) or {}
        if not boot or not boot_id or was.get("boot") == boot_id:
            self._opened_ask.pop(name, None)
            return
        fleet = config.Fleet.load(self.fleet_path)
        host = fleet.hosts.get(name)
        if host is None:
            self._opened_ask.pop(name, None)
            return
        itself = bool(said.get("self_started"))      # (Self-unlock was on at that start)
        until = self._opened_ask.setdefault(name, self.clock() + (bootopen.SELF_WAIT if itself else bootopen.WAIT))
        cfg, bound = host.cfg.get("unlock") or {}, said.get("encryption") == "bound"
        answers = []
        for n in fleet.hosts:
            with contextlib.suppress(OSError, ValueError):
                p = os.path.join(self.reports_dir, n + ".txt")
                text = util.read_text(p)
                if "\ntang_opened=" in text:
                    answers += [(n, x["ring"], x["at"]) for x in facts.parse(text, local_now=os.path.getmtime(p)).get("tang_opened") or []]
        got = bootopen.resolve(boot, bootopen.keys(fleet), bound=[str(r) for r in cfg.get("rings") or []] if bound else (),
                               # (with an emergency key one Tang server's answer opens it, after a person's Unlock disk: the
                               # outside review, 7.3, took that for its TPM)
                               threshold=1 if cfg.get("rings") and unlockmod.emergency(host) else int(cfg.get("threshold") or 1),
                               tpm=itself or bound and not said.get("tang_urls"), answers=answers,
                               machines={str(a): h.name for h in fleet.hosts.values() for a in remote.addresses(h)},
                               told=self._unlock_told.get(name), waited=self.clock() >= until)
        if got is None:
            return
        self._opened_ask.pop(name, None)
        if got["how"] == "password":        # (a person's name where the account is known; the network password is nobody's)
            own = {"admin": "the control page", "control": os.environ.get("KIWI_CONTROL_HOST") or "the control node"}
            got["by"] = [own.get(x) or self.person_of(x) or timeline.person(x) for x in got["by"]]
        self.opened()[name] = dict(got, boot=boot_id)
        util.write_text(os.path.join(self.dir, "opened.json"), json.dumps(self._opened, sort_keys=True) + "\n", 0o600)
        self._opening_logged(name, got, boot)

    def _opening_logged(self, name, got, boot):
        """The opening in the audit log and the restart's job. An unlock run here, or one its controller told (unlocks_told), is
        in the log already: once more only with a key nobody knows, or an SSH log that was full."""
        from . import bootopen, unlock
        told, by = self._unlock_told.get(name), unlock._either(got["by"], "and") if got["by"] else ""
        if got["how"] in ("", "unknown") or self.clock() - got["at"] > 86400:     # (a start of days ago: before this node kept them)
            return
        for j in self._kept_restarts(name, got["at"]) if by else []:
            if not j.get("back") or j["back"] >= boot["at"]:        # (not of a restart before this one)
                self._job_note(j["id"], "unlocked", {"at": got["at"], "by": by, "how": got["how"]}, "%s: unlocked by %s" % (name, by), got["at"])
        if by:
            self._several_note(name, {"at": got["at"], "by": by, "how": got["how"]})
        if told and bootopen.here(boot, told[0]) and not (got.get("stranger") or got.get("full")):
            return
        self.audit(got.get("controller") or "control", "disk unlocked", hosts=[name], when=time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(got["at"])),
                   how=got["how"], **({"by": by} if by and not got.get("controller") else {}),
                   **({"address": got["from"]} if got.get("from") else {}), **({"key": got["key"]} if got.get("key") else {}),
                   **{k: True for k in ("stranger", "full") if got.get(k)})

    def _unlocked(self, name, at, by):
        """A machine's disk was opened at its boot: it starts now, and waits for nobody. Every page went on asking for its
        unlock until it reported or the next look (the owner, 20 Dec 2026: "it's unlocked, but it still wants to get
        unlocked"). When the next look finds its boot system again, it waits again."""
        self._unlock_told[name] = (at, by)
        if (self.opened().get(name) or {}).get("how") in ("", "unknown", "full"):      # (this may be who: asked again at the next report)
            with self._opened_lock:
                del self._opened[name]
                self._opened_ask[name] = self.clock()
        with self._down_lock:
            e = self._down.get(name)
            job = (e or {}).get("job")
        st = self.status() or {}
        for h in st.get("hosts") or []:
            if h.get("host") == name and h.get("locked") and float(st.get("time") or 0) <= at:
                h.update(locked=False, state="down", problems=[])
                self._put(os.path.join(self.run, "status.json"), json.dumps(st))
                if e is None:
                    self._goes_down(name, "reboot", by=by)      # (shown as starting until it reports)
        if job:
            self._job_note(job, "unlocked", {"at": at, "by": by}, "%s: unlocked by %s" % (name, by), at)
        else:
            self._several_note(name, {"at": at, "by": by})

    def _forget_in_status(self, names):
        """A removed machine out of the last look (status.json): the pages showed it until the next
        look, and its Remove then said "no such machine" (the owner, 19 Nov: "still half there")."""
        st = self.status() or {}
        left = [h for h in st.get("hosts") or [] if h.get("host") not in set(names)]
        if len(left) != len(st.get("hosts") or []):
            st["hosts"] = left
            self._put(os.path.join(self.run, "status.json"), json.dumps(st))
        gone = self.gone()                  # and "has not answered for 50 minutes" of the recovery watch
        kept = [e for e in gone if e.get("host") not in set(names)]
        if len(kept) != len(gone):
            self._put(os.path.join(self.run, "recover.json"), json.dumps(kept))

    def _forget_reports(self, names, desktops=False):
        """What removed machines (or desktops) last said: the next one of that name has said nothing yet."""
        from . import clientagent
        for n in names:
            for cache in ("_near_told", "_near_desk_told"):
                self.__dict__.get(cache, {}).pop(n, None)
            paths = [at(self.reports_dir, n) for at in (clientagent.report_path, clientagent.clock_path, clientagent.enrol_path)] if desktops \
                else [os.path.join(self.reports_dir, n + end) for end in (".txt", ".last")]
            for path in paths:
                if os.path.exists(path):
                    os.remove(path)
            if not desktops:
                with self._down_lock:
                    for kept in (self._restart_news, self._planned, self._boot_seen, self._sent, self._sent_body, self._goodbye, self._boots):
                        kept.pop(n, None)
                    self._keep_boots()
                for kept in (self._reported_at, self._reported_to, self._host_keys_asked, self._noted,
                             self._names_held):
                    kept.pop(n, None)
                with self._opened_lock:
                    if self.opened().pop(n, None) is not None:
                        util.write_text(os.path.join(self.dir, "opened.json"), json.dumps(self._opened, sort_keys=True) + "\n", 0o600)
                self._keep_held(n, False)
                self.skips.forget(n)
                self._skip_reported.pop(n, None)

    def _write(self, meta):
        """A job's state into its file; kept in memory when the RAM disk refuses it, so that its thread goes on to its
        end and the page reads how it went (the review of 13 Dec 2026: a full RAM disk left it "running" for ever)."""
        try:
            os.makedirs(self.jobs_dir, mode=0o700, exist_ok=True)
            util.write_text(os.path.join(self.jobs_dir, meta["id"] + ".json"), json.dumps(meta), 0o600)
            self._unwritten.pop(meta["id"], None)
        except OSError as e:
            self._unwritten[meta["id"]] = json.loads(json.dumps(meta))
            util.warn("control: job %s: its state could not be written (%s): kept in memory" % (meta["id"], e.strerror or e))

    SUMMED = ("apply", "update", "self-update", "setup", "remove", "remove-erase", "wake")      # the jobs whose log says how each machine went

    def _summed(self, meta):
        """Does this job's log say how each of its machines went? Also a restart of several."""
        return meta.get("action") in self.SUMMED or (meta.get("action") == "reboot" and len(meta.get("hosts") or []) > 1)

    def job(self, jid):
        """A job, with `summary` (jobsummary.py) for an apply or an update: from its log while it is in RAM, else the
        one kept on disk when it ended (the control node restarted in between: its own apply, an update)."""
        if not jid.replace("-", "").isalnum():
            return None
        if jid in self._unwritten:
            return dict(self._unwritten[jid])
        path = os.path.join(self.jobs_dir, jid + ".json")
        if os.path.isfile(path):
            meta = json.loads(util.read_text(path))
            if self._summed(meta) and not (meta.get("ended") and meta.get("summary")):      # (kept: its log was cut)
                meta["summary"] = self.summary(meta)
        else:
            kept = os.path.join(self.dir, "jobs", jid + ".json")
            meta = json.loads(util.read_text(kept)) if os.path.isfile(kept) else None
        if meta and meta.get("unlocks") and meta.get("summary"):        # (one noted after its end)
            self._unlocks_in(meta, meta["summary"])
        return meta

    def _restarted_jobs(self):
        """At start: a job kept as running ended with this node's restart (its own apply, an update): it says so."""
        d = os.path.join(self.dir, "jobs")
        cut = self._cut = []        # (said in the audit log once the node can write it: _say_cut)
        for f in (sorted(os.listdir(d))[-20:] if os.path.isdir(d) else []):
            p = os.path.join(d, f)
            with contextlib.suppress(OSError, ValueError):
                meta = json.loads(util.read_text(p))
                # the restart of this very machine, asked for here: it is back now
                if meta.get("action") in ("reboot", "firmware-now") and meta.get("state") == "ok" and not meta.get("back") \
                        and meta.get("hosts") == [os.environ.get("KIWI_CONTROL_HOST")] and time.time() - float(meta.get("ended") or 0) < 7200:
                    util.write_text(p, json.dumps(dict(meta, back=time.time())), 0o600)
                if meta.get("state") in ("waiting", "running"):
                    meta.update(state="restarted", ended=time.time())
                    # how far it came, while its log is still in RAM (a restart of the container, not of the machine):
                    # the summary kept before was the one from its start (research, 13 Dec 2026)
                    with contextlib.suppress(OSError, ValueError, KeyError):
                        if self._summed(meta) and os.path.isfile(self._log_path(meta["id"])):
                            meta["summary"] = self.summary(meta)
                    util.write_text(p, json.dumps(meta), 0o600)
                    if meta.get("action") == "admin-login":
                        util.write_text(os.path.join(self.jobs_dir, f), json.dumps(meta), 0o600)
                    cut.append(meta)

    def _say_guard(self):
        """What the guard of this node's own update did while no page answered (kiwi-own-guard on its machine: the image
        before started again, or why it was not), in the audit log."""
        result, text = shapemod.said(self.dir)
        if result:
            with contextlib.suppress(OSError, ValueError):
                self.audit("control", "update", hosts=[os.environ.get("KIWI_CONTROL_HOST") or ""], result=result, error=text)

    def _say_cut(self):
        """The jobs this node's restart cut, in the audit log (the log that outlives it): "restarted", with the machines
        it had not reached. Without it a cut update read as done (research, 13 Dec 2026)."""
        cut, self._cut = getattr(self, "_cut", []), []
        for meta in cut:
            if meta.get("action") not in CHANGES:
                continue
            left = [s["name"] for s in (meta.get("summary") or {}).get("steps") or [] if s.get("state") in ("waiting", "left", "running")]
            with contextlib.suppress(OSError, ValueError):
                self.audit(meta.get("user") or "admin", meta["action"], hosts=list(meta.get("hosts") or []), job=meta["id"],
                           result="restarted", **({"left": left} if left else {}))

    def say_cut_before(self):
        """After a takeover: the jobs that the control node before had begun and whose end its audit log does not have, said as
        after a restart (_say_cut). Their own record was in that machine's memory. How far each came nobody knows: all its
        machines count as not reached."""
        begun = {}
        for e in reversed(self.audit_tail(400, ssh=False)):
            if e.get("job") and e.get("what") in CHANGES:
                if e.get("result"):
                    begun.pop(e["job"], None)
                else:
                    begun[e["job"]] = e
        for jid, e in begun.items():
            hosts = list(e.get("hosts") or [])
            self.audit(e.get("user") or "admin", e["what"], hosts=hosts, job=jid, result="restarted", person=e.get("person"),
                       left=hosts or ["every machine"])

    STOP_WAIT = 10          # seconds a stopped job gets to end by itself before it is killed
    QUIET_LIMIT = 3600      # seconds a job may say nothing before it counts as hung and is stopped
    QUIET_TICK = 30         # seconds between two looks at a job's log
    # jobs that copy data or wait on a copy: quiet for hours by right (restic says nothing until it is done); Stop is theirs
    QUIET_FREE = ("backup", "restore", "save", "move", "switch", "switch-gone", "prune")

    def _wait(self, proc, meta, log):
        """The job's exit code. One that said nothing for QUIET_LIMIT seconds hangs (the research of 13 Dec 2026: a hung
        job held every other one, the look and the RAM masters' watch, and only a console ended it): it is stopped as
        Stop stops it, by the control node, and the next job goes on."""
        several = meta["action"] == "reboot" and len(meta["hosts"]) > 1
        if several:
            meta.update(went={}, came={}, unlocks={})
            self._several[meta["id"]] = meta
            for old in sorted(self._several)[:-20]:
                del self._several[old]
        while True:
            try:
                rc = proc.wait(timeout=self.TOLD_TICK if several else self.QUIET_TICK)
            except subprocess.TimeoutExpired:
                rc = None
            if several:
                self._told_down(meta)
            if rc is not None:
                return rc
            if meta["action"] in self.QUIET_FREE:
                continue
            try:
                quiet = time.time() - os.stat(log).st_mtime
            except OSError:
                quiet = 0
            if quiet >= self.QUIET_LIMIT and meta["id"] not in self._stopped:
                m = max(1, round(self.QUIET_LIMIT / 60))
                self.stop(meta["id"], user="control", why="it said nothing for %d minute%s" % (m, "" if m == 1 else "s"))

    @staticmethod
    def asked_again(job):
        """What else a job was asked for, for its Retry: {at, module, only}. A restore to the newest backup means the newest
        there was then: a backup made since holds what the person wanted replaced."""
        ask, asked = dict(job.get("ask") or {}), job.get("asked") or job.get("started")
        if job.get("action") == "apply":    # (an answer was for that one apply: the machine asks again where it has to)
            ask.pop("module", None)
        if job.get("action") == "restore" and not ask.get("at") and asked:
            ask["at"] = "before:" + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(asked))
        return ask

    @staticmethod
    def retry(job):
        """What Retry runs again of a job that did not end well: {hosts, skip, ask}, or None. `hosts`: the machines that failed or
        were not reached (of one that was cut off, those it was at too); `skip`: those not reached only, where one failed
        before them; `ask`: the question before it, where what it does cannot be taken back."""
        action, state = job.get("action"), job.get("state")
        if state not in ("failed", "restarted", "stopped") or action not in AGAIN or ("ask" not in job and action not in AGAIN_BARE):
            return None
        hosts, skip = list(job.get("hosts") or []), []
        steps = (job.get("summary") or {}).get("steps") or []
        if steps:
            open_ = ("failed", "left") if state == "failed" and action != "update" else ("failed", "left", "waiting", "running")
            hosts = [s["name"] for s in steps if s.get("state") in open_]
            if action in MANY and any(s.get("state") == "failed" for s in steps):
                skip = [s["name"] for s in steps if s.get("state") == "left"]
            if not hosts:
                return None
        if len(hosts) > 1 and action not in MANY or action == "reboot" and (job.get("ask") or {}).get("at"):
            return None                     # (Reboot with self-unlock: chosen again, with what it means in front of it)
        ask, said = Control.asked_again(job), ""
        if action == "vps-snapshot":
            if not ask.get("confirmed"):
                return None
            said = "Take a snapshot of %s?" % ask["confirmed"]
        elif action == "restore":
            from . import timeline
            if not ask.get("at"):           # (when it was asked is not known: nor which backup was the newest then)
                return None
            before, at = ask["at"].startswith("before:"), timeline.said_at(ask["at"].replace("before:", "", 1))
            said = "Restore %s on %s to %s? What it has now is replaced." % (
                ask.get("module") or "everything", hosts[0] if hosts else "?", "its newest backup from before %s" % at if before else at)
        elif action == "remove":
            said = "Remove %s from the network for good?" % (hosts[0] if hosts else "?")
        elif action == "setup" and ask.get("again"):        # (Install at …: again runs it without the installation)
            said = "Set up %s now? Retry does not install it. Install at … on its page does, and erases it." % (hosts[0] if hosts else "?")
        elif action == "setup" and not ask.get("only"):     # (asked for as `next` alone, which may install: again never does)
            said = "Set up %s now? Retry installs nothing." % (hosts[0] if hosts else "?")
        elif action == "reboot" and len(hosts) == 1 and steps:      # (one alone is restarted without a look at the others)
            why = next((s.get("error") for s in steps if s["name"] == hosts[0]), "")
            said = "Reboot %s now?%s" % (hosts[0], " Last time: %s." % why.rstrip(".") if why else "")
        return {"hosts": hosts, "skip": skip, "ask": said}

    def again(self, jid, user="admin", skip=False):
        """A job that did not end well, run again as it was asked: the same app, snapshot and limits, on the machines that are
        left (retry). `skip`: without the one that failed. The new job's id. A retry never erases a server: of a setup it is the
        set-up alone (next --set-up), also of Install at …, whose question says so beforehand."""
        job = self.job(jid)
        if not job:
            raise KiwiError("no such job")
        what = self.retry(job)
        if not what:
            raise KiwiError("this job cannot be run again from here" if job.get("state") not in ("waiting", "running", "ok")
                            else "it went through" if job["state"] == "ok" else "it still runs")
        if skip and not what["skip"]:
            raise KiwiError("no machine is left to go on with")
        ask = self.asked_again(job)
        return self.start(job["action"], what["skip"] if skip else what["hosts"], user=user, at=ask.get("at") or "",
                          module=ask.get("module") or "", only=bool(ask.get("only")) or job["action"] == "setup",
                          **({"confirmed": ask["confirmed"]} if job["action"] == "vps-snapshot" else {}),
                          **({"network_update": bool(job.get("network_update")), "check_masters": job.get("named_one") is not True}
                             if job["action"] == "update" else {}))

    def stop(self, jid, user="admin", why=""):
        """Stop a running job (the research of 13 Dec 2026: a hung job held every other one, the look and the RAM masters'
        watch, and only a console ended it): its whole process group, gently, then for good after STOP_WAIT seconds.
        What it changed until then stays; its machines say it at their next look. True when it was running."""
        proc = self._procs.get(jid)
        meta = self.job(jid) or {}
        if proc is None and meta.get("state") in ("waiting", "running"):
            # not begun: it never will (Kiwi offers Stop while a job waits too); _run sees it before it starts anything,
            # and right after (a Stop in the instant between "running" and its process: CI, 13 Dec 2026)
            self._stopped[jid] = user
            with self._turns:                   # (out of the queue at once: docs/design/jobs.md)
                self._turns.notify_all()
            late = self._procs.get(jid)         # registered meanwhile, past _run's own look: signalled here
            if late is not None and late.poll() is None:
                import signal
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(late.pid, signal.SIGTERM)
            self.audit(user, "stopped a job", job=jid, hosts=list(meta.get("hosts") or []), part=meta.get("action") or "")
            return True
        if proc is None or proc.poll() is not None:
            return False
        self._stopped[jid] = user + (" (%s)" % why if why else "")
        meta = self.job(jid) or {}
        extra = {"why": why} if why else {}
        self.audit(user, "stopped a job", job=jid, hosts=list(meta.get("hosts") or []), part=meta.get("action") or "", **extra)
        import signal
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            return True

        def hard():
            try:
                proc.wait(self.STOP_WAIT)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(proc.pid, signal.SIGKILL)
        threading.Thread(target=hard, daemon=True).start()
        return True

    def _log_lines(self, meta):
        try:
            with open(self._log_path(meta["id"]), errors="replace") as fh:
                return fh.read().splitlines()
        except OSError:
            return []

    def _why(self, meta):
        """Why a job failed, in one line (jobsummary.reason); "" where its log does not say it."""
        from . import jobsummary
        hosts = meta.get("hosts") or []
        return jobsummary.reason(self._log_lines(meta), hosts[0] if len(hosts) == 1 else "")

    def summary(self, meta):
        from . import jobsummary
        state = meta.get("state")
        if state == "stopped" and meta.get("rc") != 75:
            state = "failed"
        got = jobsummary.summarize(meta.get("hosts") or [], self._log_lines(meta), state if state in ("ok", "failed", "stopped") else "running",
                                   update=meta.get("action") in ("update", "self-update"))
        return self._unlocks_in(meta, got)

    @staticmethod
    def _unlocks_in(meta, summary):
        """A restart of several: who unlocked each machine (_several_note), in its step of the summary."""
        for s in summary["steps"]:
            if s["name"] in (meta.get("unlocks") or {}):
                s["unlocked"] = meta["unlocks"][s["name"]]
        return summary

    def _keep(self, meta):
        """An ended job's meta and summary on disk (no log: it can hold what a machine printed), the last 200."""
        d = os.path.join(self.dir, "jobs")
        os.makedirs(d, mode=0o700, exist_ok=True)
        kept = dict(meta, summary=self.summary(meta)) if self._summed(meta) else dict(meta)
        util.write_text(os.path.join(d, meta["id"] + ".json"), json.dumps(kept), 0o600)
        for old in sorted(f for f in os.listdir(d) if f.endswith(".json"))[:-200]:
            with contextlib.suppress(OSError):
                os.remove(os.path.join(d, old))
        return kept

    def _log_path(self, jid):
        """Where a job's log is read: as its job wrote it, whole, while this node's own memory has it; else what is kept
        of it in the machine's (after a restart of the control service). One file where the two are one place."""
        live = os.path.join(self.jobs_dir, jid + ".log")
        return live if self.logs_dir == self.jobs_dir or os.path.isfile(live) else os.path.join(self.logs_dir, jid + ".log")

    LOG_KEPT = 2 << 20      # bytes of a job's log kept in the machine's memory: an update of 60 machines fits whole
    MIRROR_TICK = 2         # seconds between two looks at a running job's log for what is kept of it
    MIRROR_READ = 4 << 20   # bytes read at one look: of a job that wrote more since the last one, only the end

    def _mirroring(self, jid, proc):
        while proc.poll() is None:
            self._mirror(jid)
            time.sleep(self.MIRROR_TICK)

    def _mirror(self, jid, last=False):
        """What is kept of a job's log in the machine's own memory, brought up to its log: LOG_KEPT bytes at most, ever
        (jobsummary.Kept: its start, its end, and how each machine went). The log itself stays in this container's
        memory and has that one's limit, so one that runs away never takes the memory the open store lies in. `last`:
        its job ended. Never a job's failure: what cannot be written is said once."""
        st = self._kept_logs.pop(jid, None) if last else self._kept_logs.get(jid)
        if st is None or self.logs_dir == self.jobs_dir:
            return
        with st["lock"]:
            data = b""
            try:
                with open(os.path.join(self.jobs_dir, jid + ".log"), "rb") as fh:
                    size = os.fstat(fh.fileno()).st_size
                    if size - st["at"] > self.MIRROR_READ:
                        st["kept"].skip(size - self.MIRROR_READ - st["at"])
                        st["at"] = size - self.MIRROR_READ
                    fh.seek(st["at"])
                    data = fh.read(size - st["at"])
            except OSError:
                pass
            if not data and not (last and not st.get("written")):
                return
            st["kept"].add(data)
            st["at"] += len(data)
            path = os.path.join(self.logs_dir, jid + ".log")
            try:
                for d in (os.path.dirname(self.logs_dir), self.logs_dir):
                    os.makedirs(d, mode=0o700, exist_ok=True)
                with open(os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
                    fh.write(st["kept"].text())
                os.replace(path + ".new", path)
                st["written"] = True
            except OSError as e:
                if not st.get("said"):
                    st["said"] = True
                    util.warn("control: job %s: its log is not kept beyond a restart of this service: %s" % (jid, e.strerror or e))

    def log(self, jid, offset=0):
        path = self._log_path(jid)
        job = self.job(jid)
        if not job or not os.path.isfile(path):
            # a job's log is in memory only (it can hold what a machine printed) and goes with a restart of this node's
            # machine, or of its service where the machine's memory is not bound in: the page showed nothing then (the owner,
            # 20 Dec 2026), now what is kept of it
            text = self._log_gone(job) if job and not offset and job.get("ended") else ""
            return text, offset + len(text.encode())
        with open(path, "rb") as fh:
            if offset > os.fstat(fh.fileno()).st_size:      # (a reader from before a restart: what is kept is shorter)
                return "", offset
            fh.seek(offset)
            data = fh.read()
        return data.decode(errors="replace"), offset + len(data)

    def _clock(self, t):
        return util.at(t, "%H:%M:%S")

    def _log_gone(self, job):
        clock = self._clock
        lines = ["The log was kept in memory only and is gone."]
        def story(name, went, by, back):
            return "%s: restarted %s%s%s." % (name, clock(went), ", unlocked %s by %s" % (clock(by["at"]), by["by"]) if by else "",
                                              ", back %s" % clock(back) if back else "")
        if job.get("back") and job.get("action") in ("reboot", "firmware-now"):
            lines.append(story(", ".join(job.get("hosts") or []), job["ended"], job.get("unlocked"), job["back"]))
        elif job.get("went"):               # (several, one after the other: _told_down)
            lines += [story(n, job["went"][n], (job.get("unlocks") or {}).get(n), (job.get("came") or {}).get(n))
                      for n in job["hosts"] if n in job["went"]]
        else:
            lines.append("Began %s, ended %s: %s." % (clock(job.get("started") or job["ended"]), clock(job["ended"]), job.get("state") or "?"))
        return "\n".join(lines) + "\n"

    KEEP_JOBS = 300         # the newest jobs whose files stay in RAM; older ones go (their end is in the audit log)

    def _sweep_exports(self):
        """A person's data nobody fetched does not stay: a day, then it is made again (Download their data)."""
        folder = os.path.join(self.dir, "exports")
        for f in os.listdir(folder) if os.path.isdir(folder) else ():
            with contextlib.suppress(OSError):          # (taken meanwhile: the others all the same)
                path = os.path.join(folder, f)
                if f.split(".")[0] not in self._procs and self.clock() - os.path.getmtime(path) > 86400:
                    os.remove(path)

    def _sweep_jobs(self):
        """Files of ended jobs beyond the newest KEEP_JOBS out of RAM (the research of 13 Dec 2026: none was ever
        removed, and they share the RAM disk with the install media and the open store)."""
        try:
            names = sorted((f[:-5] for f in os.listdir(self.jobs_dir) if f.endswith(".json")), reverse=True)
        except OSError:
            return
        self._sweep_exports()
        for jid in names[self.KEEP_JOBS:]:
            if jid in self._procs or (self.job(jid) or {}).get("state") in ("waiting", "running"):
                continue
            for path in (os.path.join(self.jobs_dir, jid + ".json"), os.path.join(self.jobs_dir, jid + ".log"),
                         os.path.join(self.logs_dir, jid + ".log")):
                with contextlib.suppress(OSError):
                    os.remove(path)
        if self.logs_dir == self.jobs_dir:
            return
        # the logs in the machine's own memory outlive this folder (a restart of the control service): one goes with its
        # job's entry, here or among the ended ones kept on the disk (_keep)
        try:
            # (first: a job has its entry before its log. With what a cut-off write left behind: NAME.log.new)
            logs = [f for f in os.listdir(self.logs_dir) if f.endswith((".log", ".log.new"))]
            kept = os.path.join(self.dir, "jobs")
            known = set(self._unwritten) | set(self._procs) | {
                f[:-5] for d in (self.jobs_dir, kept) if os.path.isdir(d) for f in os.listdir(d) if f.endswith(".json")}
        except OSError:
            return
        for f in logs:
            if f.split(".log")[0] not in known:
                with contextlib.suppress(OSError):
                    os.remove(os.path.join(self.logs_dir, f))

    def not_taken_in(self):
        """The machines whose last task was to take them in from the starter stick, and it failed: they wait for that again, not
        for install media (the lab, 16 Dec 2026: an update was being installed on one, and its card said to make a USB stick)."""
        last = {}
        for j in self.jobs(60):         # (the newest first)
            if j.get("action") in ("adopt", "build", "setup", "apply", "netboot") and len(j.get("hosts") or []) == 1:
                last.setdefault(j["hosts"][0], j)
        return {n for n, j in last.items() if j["action"] == "adopt" and j.get("state") == "failed"}

    def jobs(self, n=20):
        """The `n` newest jobs, the newest first: this service's own, and the ended ones kept on the disk (_keep), which are
        all there is after a restart of it. One whose file could not be written: as it is in memory (_write)."""
        at = {f[:-5]: os.path.join(d, f) for d in (os.path.join(self.dir, "jobs"), self.jobs_dir) if os.path.isdir(d)
              for f in os.listdir(d) if f.endswith(".json")}
        out = []
        for jid in sorted(set(at) | set(self._unwritten), reverse=True)[:n]:
            meta = self._unwritten.get(jid)
            with contextlib.suppress(FileNotFoundError):        # (an old one swept away in this moment)
                out.append(dict(meta) if meta else json.loads(util.read_text(at[jid])))
        return out

    # ---- the looks it takes by itself ------------------------------------------------
    @staticmethod
    def _put(path, text):
        """What a look found, in one piece: a page asked in the same moment reads the old
        file or the new one, never half of one (write_text's own next file, renamed)."""
        util.write_text(path, text, 0o600)

    def take_state(self, steps):
        """A computer's changes to what the network remembers; the state after them."""
        from . import fleetstate
        return fleetstate.receive(self.fleet_dir, steps)

    def changes(self):
        """A mark that moves whenever something a page shows has changed: the last look, the
        fleet as the pages know it, a job, the audit log, the applies that wait for their machine, who has not reported yet.
        File times only, so it is cheap: the pages' event stream asks for it every second."""
        mark = []
        for path in (os.path.join(self.run, "status.json"), os.path.join(self.run, "fleet.json"),
                     os.path.join(self.dir, "audit.jsonl"), self._waiting_path(),
                     os.path.join(self.fleet_dir, ".kiwi-state.json")):
            try:
                st = os.stat(path)
                mark.append("%d.%d" % (st.st_mtime_ns, st.st_size))
            except OSError:
                mark.append("-")
        try:
            for name in sorted(f for f in os.listdir(self.jobs_dir) if f.endswith(".json"))[-3:]:
                mark.append("%s.%d" % (name, os.stat(os.path.join(self.jobs_dir, name)).st_mtime_ns))
        except OSError:
            pass
        now = self.clock()
        mark.extend("%s:%d" % (n, t) for n, t in sorted(self._skip_reported.copy().items()) if updateskip.active(t, now))
        return hashlib.sha256("|".join(mark + self.asking()).encode()).hexdigest()[:16]

    def status(self):
        """The last `status --porcelain`, or None."""
        path = os.path.join(self.run, "status.json")
        try:
            st = json.loads(util.read_text(path)) if os.path.isfile(path) else None
        except (OSError, ValueError):
            return None
        for h in (st.get("hosts") or [] if isinstance(st, dict) else []):     # who opened its disk at its last start
            measured = h.get("facts") if isinstance(h, dict) else None
            if isinstance(measured, dict) and "unknown_peers" in measured:
                from . import facts
                if measured.get("vpn_error") or not facts.valid_peers(measured["unknown_peers"]):
                    del measured["unknown_peers"]
                    why = measured.get("vpn_error") or facts.VPN_FAILED
                    measured["vpn_error"] = why
                    problems = h["problems"] = h.get("problems") or []
                    same = [i for i, p in enumerate(problems) if p.get("key") == "vpn-peers" and p.get("text") == why]
                    for i in reversed(same[1:]):
                        del problems[i]
                    if not same:
                        problems.append(facts.problem("warn", why, "vpn-peers", why.partition(". ")[2]))
                    if h.get("state") == "ok":
                        h["state"] = "warn"
            o = self.opened().get(h.get("host")) if isinstance(h, dict) else None
            if o and o.get("how"):
                h["opened"] = {k: v for k, v in o.items() if k != "boot"}
        return st

    # ---- applies that wait for their machine ------------------------------------------
    # The owner, 20 Nov 2026: a machine that is off must not end as "failed" and stay so. A machine
    # that an apply did not reach keeps it: the look that sees it answer again applies it, without
    # anyone asking. One that answers and still fails is tried RETRIES times, then left to a person.
    RETRIES = 3

    def _waiting_path(self):
        return os.path.join(self.dir, "waiting.json")

    def waiting(self):
        """{machine: {since, tries, user, action}}: the applies and updates that wait for their machine."""
        try:
            data = json.loads(util.read_text(self._waiting_path()))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write_waiting(self, data):
        util.write_text(self._waiting_path(), json.dumps(data, sort_keys=True), 0o600)

    def forget_waiting(self, *names):
        """Take machines out of the book (a person said so, or the machine left the network)."""
        data = self.waiting()
        if [n for n in names if data.pop(n, None) is not None]:     # (any() stopped at the first: the others waited on)
            self._write_waiting(data)

    def _note_applied(self, meta):
        try:
            return self._read_applied(meta)
        finally:
            # A missing log leaves the job's result unknown. The next look must still be able to try its machines.
            if meta.get("user") == "control":
                with self._book:
                    self._retrying.difference_update(meta["hosts"])

    def _read_applied(self, meta):
        """After an apply: the machines its log says were applied leave the book; the others of
        the job are in it. A try this node made by itself counts; the last one gives up. The control
        node's own machine applies itself detached (cli.cmd_apply): it has its role then, and says
        so instead of "applied" (8 Dec 2026: each Apply of it from the page started three more)."""
        with open(self._log_path(meta["id"]), errors="replace") as fh:
            said = fh.read()
        detached = set(re.findall(r"^:: (\S+): (?:applying itself, detached\b|it is applying itself already\b)", said, re.M))
        waiting = set(re.findall(r"^:: (\S+): update waits: ", said, re.M))
        if meta["action"] in ("update", "self-update"):
            done = set(re.findall(r"^:: (\S+): update complete\s*$", said, re.M))
            waiting = (waiting | detached) - done
        else:
            done = set(re.findall(r"^:: (\S+): applied\s*$", said, re.M)) | detached
        # A machine still off or left alone to carry the network had no try of its own.
        off = set(re.findall(r"^:: (\S+) is switched off: skipped", said, re.M))
        left = set(re.findall(r"^(?:warning: |:: )(\S+) is the only master left: skipped", said, re.M))
        # (nor one that sleeps by its window or runs on demand: nobody wakes it, its update comes when it is back)
        asleep = set(re.findall(r"^(?:warning: |:: )(\S+) is asleep: skipped", said, re.M))
        kept = off | left | asleep | waiting
        # ... nor had one the job stopped before
        stopped = {n for names in re.findall(r"Not touched: ([a-z0-9, -]+?)\.?\s*$", said, re.M) for n in re.split(r",\s*", names)}
        skips = set(re.findall(r"^:: (\S+) skips this maintenance window\.", said, re.M))
        kept |= stopped | skips
        away = off | left | asleep | set(re.findall(r"^(?:warning: |:: )(\S+) is unreachable: skipped", said, re.M))
        names = [h["name"] for h in (self.fleet_info() or {}).get("hosts") or []]
        wanted = [h for h in (meta.get("hosts") or names) if h in names]
        data = self.waiting()
        before = json.dumps(data, sort_keys=True)
        own = meta.get("user") == "control"
        if meta["action"] == "self-update":
            wanted = [h for h in wanted if h in waiting]
        elif meta["action"] == "update" and not own:
            # an update in steps that stopped stays stopped: the machines after the stop are "not touched", and no
            # apply comes for them a minute later (kiwi2, 13 Dec 2026: damson was applied after every stop at
            # crumble). Only who was away or asleep waits, for its update
            wanted = [h for h in wanted if h in away or h in waiting]
        for h in list(data):
            # An update brings the settings too. A plain apply, even one that went through, leaves the images to update.
            if h not in names or h in done and (meta["action"] == "update" or data[h].get("action") != "update"):
                del data[h]
            elif h in done and data[h].pop("own_update", None):     # a person's settings are on it: what is left is this node's own
                data[h]["user"] = "control"
        for h in wanted:
            if h in done:
                continue
            # An automatic network update can find a machine off or asleep for the first time. A retry cancelled meanwhile stays cancelled.
            if own and h not in data and (h not in off | left | asleep | waiting or h in self._retrying):
                continue
            e = data.get(h) or {"since": int(self.clock()), "tries": 0, "user": meta.get("user") or "", "action": "apply"}
            persons = own and e.get("action") != "update" and e.get("user") != "control"
            if not own:             # a person asked: with all its tries, and none of the six hours an earlier one waits
                e["tries"] = 0
                e.pop("after", None)
                if e.get("user") == "control":              # what waited was this node's own
                    persons = e.get("action") == "update" and meta["action"] not in ("update", "self-update")
                    e["user"] = meta.get("user") or ""
            if not own and meta["action"] in ("update", "self-update"):
                e.pop("own_update", None)
            if h in waiting:
                e["action"] = "update"
                # Let the machine's own timer have its turn. A person's Retry still works at once.
                from . import jobsummary
                if ":: %s: update waits: %s" % (h, jobsummary.AGAIN) in said:
                    e["after"] = int(self.clock()) + 6 * 3600
            if meta["action"] == "update" and h not in stopped | skips:     # even where an apply waited already
                e["action"] = "update"
            if persons and e["action"] == "update":     # a person asked for the settings alone: Not this time holds the update back
                e["own_update"] = True
            if own and h not in kept:
                e["tries"] = int(e.get("tries") or 0) + 1
            if e["tries"] >= self.RETRIES:
                data.pop(h, None)
                self.audit("control", "gave up applying %s by itself: %d tries while it answered" % (h, e["tries"]), host=h)
                continue
            data[h] = e
        if json.dumps(data, sort_keys=True) != before:
            self._write_waiting(data)
        return waiting

    def _apply_who_is_back(self, rows):
        """After a look: the machines whose apply waits and that answer now get it, as one job."""
        data = self.waiting()
        if not data or self.locked():
            return None
        busy = self._busy
        skipped = self.skips.current(self.clock())

        def due(h):     # (action, is it this node's own?)
            e = data[h]
            if e.get("own_update") and h in skipped:
                return "apply", None
            action = e.get("action") or "apply"
            return action, None if action == "apply" else bool(e.get("own_update")) or e.get("user") == "control"
        with self._book:                    # two looks at once must not both start a try for one machine
            back = [h for h in sorted(data) if (rows.get(h) or {}).get("state") in ("ok", "warn", "bad")
                    and not (h in skipped and due(h) == ("update", True))
                    and data[h].get("after", 0) <= self.clock() and h not in self._retrying and busy is not EVERY and h not in (busy or ())]
            # two masters in use: one waits while the other does not answer (it carries everyone: never both away at once);
            # when that one is back both go in one job, one after the other (careful.py)
            # (the other one answering is not enough: with something wrong on it, it may carry nobody)
            masters = self._masters()
            back = [h for h in back if h not in masters
                    or all((rows.get(m) or {}).get("state") in ("ok", "warn") for m in masters if m != h)]
            if not back:
                return None
            self._retrying |= set(back)
        jid = None
        # what waited: its apply, or its part of an update (in steps, as that was); a person's update apart from the control
        # node's own, which leaves out a machine that skips its window
        for action, own in (("apply", None), ("update", False), ("update", True)):
            mine = [h for h in back if due(h) == (action, own)]
            if not mine:
                continue
            try:
                jid = self.start(action, mine, user="control", self_first=False)
            except KiwiError as e:
                with self._book:
                    self._retrying -= set(mine)
                util.warn("control: the waiting %s was not started: %s" % ("applies" if action == "apply" else "update", e))
        return jid

    def _masters(self):
        """The names of the masters in use when the network has two (docs/design/two-masters.md); [] with one."""
        from . import machtable
        return [m["name"] for m in machtable.masters_in_use(self.fleet_info() or {})]

    # ---- the machines' own reports (machineagent.py) -----------------------------------------
    @property
    def reports_dir(self):
        return os.path.join(self.run, "reports")

    # ---- what each machine should run, fetched by itself (pieces.py, docs/design/engine.md) ----
    @property
    def pieces_dir(self):
        return os.path.join(self.run, "pieces")

    RESTORED = "restored.json"      # a network restored from a network backup: nothing reaches the machines until published

    def restored(self):
        """{at, made}: the network was restored here (`at`) from a network backup of `made`, and nothing of it has reached the machines yet
        (their pieces are not made, the control node takes no rotation step), or None. A network backup can be older
        than what the machines run: an app moved since would start again on its old machine, on the data left there
        (recovery audit, 9 Dec 2026). A person looks, then publishes."""
        path = os.path.join(self.dir, self.RESTORED)
        if not os.path.lexists(path):
            return None
        try:                            # (there but unreadable: still restored; the pause never fails open)
            got = json.loads(util.read_text(path))
        except (OSError, ValueError):
            got = None
        return got if isinstance(got, dict) and got else {"at": None}

    def restored_who(self):
        """Whose key opens the secret store again: the controllers in the network backup. One that was removed since is among
        them, and nothing here can tell: a person says who (publish_restored)."""
        from . import areas
        return [] if self.restored() is None else [n for n, _k in self.controllers() if n not in areas.NOT_REMOVED]

    def publish_restored(self, user="admin", without=()):
        """The restored network reaches the machines: their pieces are made from it, as after any change. `without`: controllers
        of the network backup that were removed since; they go first."""
        if self.restored() is None:
            return False
        who = self.restored_who()
        for n in without:
            if n not in who:
                raise KiwiError("there is no controller called %s" % n)
        for n in without:
            self.remove(n, user)
        self._restored_counts()
        os.remove(os.path.join(self.dir, self.RESTORED))
        self.audit(user, "the restored network reaches the machines now (published)")
        self._pieces_stamp = None
        self.publish()
        return True

    def publish(self, wait=False):
        """The pieces of every machine, made anew when the network changed since they were made: in the
        background, one run at a time (`kiwi-server pieces`). `wait`: until they are made (tests). Not while
        a restored network waits to be published (restored)."""
        if self.locked() or self.restored() is not None:
            return

        def run(block, more=True):
            if not self._pieces_making.acquire(blocking=block):
                return          # a run is under way; the next report asks again
            noted = False
            try:
                stamp = (self._gen, self._rev(), tuple(self.kiwi))
                if self._pieces_stamp == stamp or self.locked():
                    return
                if not block and time.monotonic() - self._pieces_failed < 60:
                    return      # the last run failed: once a minute, not with every machine's report
                self._pieces_stamp = making = object()      # (asked for again while it runs, it is None at the end)
                began = self._pieces_began = self.clock()
                os.makedirs(self.pieces_dir, mode=0o700, exist_ok=True)
                r = subprocess.run(list(self.kiwi) + ["pieces", self.fleet_path, "--out", self.pieces_dir,
                                                      "--record", os.path.join(self.fleet_dir, "control", "pieces")], capture_output=True,
                                   text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
                if r.returncode != 0:
                    self._pieces_failed = time.monotonic()
                    util.warn("control: the machines' bundles: %s" % (r.stderr.strip().splitlines() or ["?"])[-1][:300])
                    # the last good bundles stay; their sums cannot say that a machine has a change that was not made: it
                    # shows as failed, and the run is tried again (a review, 27 Dec 2026)
                    # (the line names every one that failed in this run, which goes through all machines: cli.cmd_pieces. One
                    # it does not name was made, or gets no bundle any more; a run that broke off has no such line)
                    missing = re.search(r"no bundle for: ([a-z0-9, -]+)$", r.stderr.strip(), re.M)
                    if missing:
                        self._pieces_missing = set(missing.group(1).split(", "))
                    if not r.stdout.strip():        # nothing was made at all: tried again; else the rest holds
                        return
                if self._pieces_stamp is making:
                    if not r.returncode:
                        self._pieces_stamp = stamp
                        self._pieces_missing = set()
                    noted = self._rev() != stamp[1]
                # each machine whose pieces this run made (`NAME PLAIN SECRET`), also when another one's failed: what changed before
                # the run began is in them (_join_rules)
                made = self.__dict__.setdefault("_made_at", {})
                for line in r.stdout.splitlines():
                    if len(line.split()) == 3 and HOST.match(line.split()[0]):
                        made[line.split()[0]] = began
                        self._pieces_missing.discard(line.split()[0])      # (made now: no longer failed)
                self._know_names()
            finally:
                self._pieces_making.release()
            if noted and more:      # it noted what the machines get (rotate.note_given): on the disk, and settled before one comes for it
                try:
                    self._sync_store()
                except (KiwiError, OSError) as e:
                    util.warn("control: what the machines were given is not on the disk yet: %s" % e)
                run(block, more=False)
        if wait:
            run(True)
        else:
            threading.Thread(target=run, args=(False,), daemon=True).start()

    # the container's own hosts file; None where this is no control node's container (a computer's file is its owner's)
    hosts_file = "/etc/hosts" if os.environ.get("KIWI_CONTROL_HOST") and os.environ.get("KIWI_PROXY") else None
    resolver_file = "/etc/resolv.conf" if hosts_file else None

    def _site_dns(self):
        """One look for jobs that start together. A silent gateway gets a minute before it is asked again."""
        from . import zone
        servers = os.environ.get("KIWI_SITE_DNS", "").split()
        if not self.resolver_file or len(servers) < 3:
            return
        with self._dns_lock:
            now = self.clock()
            if 0 < self._dns_again - now <= 60:
                return
            self._dns_again = now + 1
            try:
                if zone.site_dns(self.resolver_file, servers):
                    self._dns_again = now + 60
            except (OSError, ValueError) as e:
                util.warn("control: could not put a master first for DNS: %s" % e)

    def _know_names(self):
        """This container learns the names of machines added since it started (zone.for_hosts). Not once its machine
        asks the network's DNS servers for them (zone.asks: its agent holds the zone): it asks them too, and the names
        it learnt here go, or they would keep it on one master's range (backlog 4, 18 Dec 2026)."""
        from . import pieces, zone
        data = pieces.read_zone(self.pieces_dir) if self.hosts_file else None
        if not data:
            return
        try:
            was = util.read_text(self.hosts_file)
            asks = zone.holds(os.environ.get("KIWI_CONTROL_HOST") or "", self.reports_dir)
            text = zone.without_copy(was) if asks else zone.for_hosts(data.decode(), was, util.proxies())
            if text != was:
                with open(self.hosts_file, "w") as fh:       # in place: the file is mounted into the container
                    fh.write(text)
        except (OSError, ValueError, IndexError) as e:
            util.warn("control: this container's hosts file was not brought up to date: %s" % e)

    def engine(self):
        """{machine: how it stands to its pieces} for the machines that keep themselves current
        (pieces.state): what the page says of each instead of "changes not applied yet"."""
        from . import fleetstate, pieces
        out = {}
        if self.locked():
            return out
        try:
            names = list(self._agent_keys())
        except (KiwiError, OSError, ValueError):
            return out
        applied = fleetstate.read(self.fleet_dir).get("applied") or {}
        for name in names:
            path = os.path.join(self.reports_dir, name + ".txt")
            try:
                told = pieces.said(util.read_text(path))
                came = os.path.getmtime(path)
            except OSError:
                continue
            # restarts held for its window, said before its last apply: an apply restarts what changed at once, so
            # they wait no more (9 Dec 2026, the lab: ctl's page named two for a minute after it applied itself)
            last = applied.get(name) if isinstance(applied, dict) else None
            if told["held"] and isinstance(last, (int, float)) and came < last:
                told = dict(told, held=[])
            st = pieces.state(pieces.read_sums(self.pieces_dir, name), told)
            if st:
                st["said"] = applyask.plain(st["said"])
                if name in self._pieces_missing:
                    st.update(state="failed", said="its bundle could not be made")
                # one that has not reported for a while follows only once it is back (the research of 13 Dec 2026:
                # "it follows within a minute" stood for ever under a machine that was off, asleep or refused)
                if st["state"] == "follows" and self.clock() - came > self.ENGINE_AWAY:
                    st["away"] = util.at(came, "%H:%M" if self.clock() - came < 86400 else "%d %b %H:%M")
                out[name] = st
        return out

    ASKING = 300            # seconds after its start (or the opening of its store) in which this node waits for each machine's report

    def asking(self):
        """The machines that reported here before this node started and have not since, or whose pieces are not made yet: what
        each runs is not known, so nothing of it is said to be open (the owner, 19 Dec 2026, after a planned restart: three
        machines stood under Not applied and dropped away one by one: "why already show something is wrong if we don't know
        that something is wrong?"). After ASKING one that stays silent is said as it is."""
        from . import pieces
        if self.locked() or self.clock() - self._asks_from > self.ASKING:
            return []
        try:
            names = set(self._agent_keys())
        except (KiwiError, OSError, ValueError):
            return []
        return [n for n in self.agents_seen() if n in names
                and (n not in self._reported_at or not pieces.read_sums(self.pieces_dir, n))]

    ENGINE_AWAY = 150       # seconds without a report after which a machine that follows is said to be away

    def want(self, name):
        """The line that tells a machine which pieces to run, signed with its key; None when there are none
        (a bare machine, or none made yet). Asking also has them made anew when the network changed."""
        from . import pieces
        self.publish()
        held = self._held_ids()
        if name == os.environ.get("KIWI_CONTROL_HOST") and any(j.get("state") in ("waiting", "running") and j.get("id") not in held
                                                               for j in self.jobs()):
            # this node's own machine: what is new may restart this very container, and a job in it with it. It hears of
            # it when the job is done (the first-use walk, 15 Dec 2026: a setting saved, then a machine added at once:
            # its adoption was cut off halfway, and the job list was empty). Not for media that wait for the masters to take a
            # group's rules (_join_rules): they began nothing, and this machine may be one of the masters they wait for
            return None
        if self._master_key(name, "keeps_its_key"):        # (a change of its WireGuard key that did not end: its pieces have the other one)
            return None
        sums = pieces.read_sums(self.pieces_dir, name)
        key = self._agent_keys().get(name)
        if not sums or not key:
            return None
        at = int(self.clock())
        how = "hold" if sums.get("how") == "hold" else "now"
        window = sums.get("window") if re.fullmatch(r"[A-Za-z,]+@\d\d:\d\d\+\d+", str(sums.get("window") or "")) else "-"
        return "want %s %s %d %s %s %s" % (sums["plain"], sums["secret"], at, how, window,
                                           pieces.want_signature(key, name, sums["plain"], sums["secret"], at, how, window))

    def names_line(self, name):
        """The line that tells a machine with a stack which zone to take (zone.fetches), `names SUM AT SIGNATURE`,
        signed with its key as the want line is (zone.py, docs/design/names.md). None for every other machine and while
        there is no zone. Its agent takes it (machineagent.SCRIPT's zone_take); an
        older one skips a line it does not know."""
        from . import pieces
        zone = pieces.read_names(self.pieces_dir)
        if not zone or name not in zone["takers"]:
            return None
        key = self._agent_keys().get(name)
        if not key:
            return None
        at = int(self.clock())
        return "names %s %d %s" % (zone["sum"], at, pieces.names_signature(key, name, zone["sum"], at))

    def _near_data(self):
        """What the neighbours are worked out from besides the reports, kept while the fleet's files stay: the fleet, the VPN
        groups as each master is set up with them (near.vpn_groups: a network whose file names none has the module's own) and
        the groups of the local network. The VPN groups are None when a master's settings cannot be read: no direct
        connection then, for nobody (not kept: asked again with the next report)."""
        from . import cli, config, near, roles as rolesmod
        key = (self._gen, self._rev())
        hit = self.__dict__.get("_near_kept")
        if hit and hit[0] == key:
            return hit[1]
        fleet, groups = config.Fleet.load(self.fleet_path), None
        try:
            roles, ms, servers = rolesmod.discover(), cli.modset(fleet), []
            for m in fleet.masters():
                rolesmod.resolve_settings(roles[m.role], m, ms)
                vs = dict(m.module_settings["vpn-server"])
                fleet.fill_members(vs)
                servers.append(vs)
            groups = near.vpn_groups(servers)
        except (KiwiError, OSError, ValueError, TypeError, AttributeError, KeyError) as e:
            util.warn("control: no direct connections, a master's VPN groups cannot be read: %s" % e)
        value = (fleet, groups, dict((fleet.defaults.get("lan") or {}).get("groups") or {}))
        if groups is not None:
            self._near_kept = (key, value)
        return value

    def _near_rules(self):
        """What the PCs' groups may reach, for the gateway nodes (near.carried_rules): from the first master's own groups.rules, rendered
        as an apply renders it. Kept while the fleet's files stay. () when it cannot be read: no gateway node carries a PC then."""
        from . import cli, config, near, roles as rolesmod
        key = (self._gen, self._rev())
        hit = self.__dict__.get("_near_rules_kept")
        if hit and hit[0] == key:
            return hit[1]
        fleet, rules = config.Fleet.load(self.fleet_path), ()
        try:
            if near.carriers(fleet):
                r = cli.Renderer(fleet, rolesmod.discover(), None, None, cli.modset(fleet))
                first, seen = fleet.masters()[0], cli.masters_seen(fleet)
                r.scan()
                files = r.bundle(first, r.prepare(first)).files
                text = next(t for p, (t, _m) in files.items() if p.endswith("/groups.rules"))
                phones = next((m["mesh"] for m in seen[1:] if m["mesh"] != seen[0]["mesh"]), "")
                rules = tuple(near.carried_rules(text.decode() if isinstance(text, bytes) else text, [m["address"] for m in seen if m["address"]], phones))
        except (KiwiError, OSError, ValueError, TypeError, AttributeError, KeyError, IndexError, StopIteration) as e:
            util.warn("control: no PC at home goes by a gateway node, the first master's rules for the VPN groups cannot be read: %s" % (e or type(e).__name__))
            return ()
        self._near_rules_kept = (key, rules)
        return rules

    def _near_desks(self, fleet):
        """{desktop: (the gateway node that carries it now or "", whether its Internet may go through one, whether its last report came
        within near.DESK_FRESH)} of the desktops that go by the nodes at a site (near.py): with Auto-connect on, as their last report
        said. None whose removal waits with the person it belongs to (offboard.py): the masters cut its key then, and it has no other
        way in (device_cut)."""
        from . import clientagent, near
        leaves, out = self._leaving(), {}
        for name, block in clientagent.names(fleet).items():
            # (its person's own choice, where they have one: its report says what counts there)
            if name in leaves or not (clientagent.auto_connect(block) or clientagent.auto_connect_own(block)):
                continue
            try:
                age = self.clock() - os.path.getmtime(clientagent.report_path(self.reports_dir, name))
            except OSError:
                continue
            home, tunnel = near.desk_told(self._desk_facts(name)), clientagent.tunnel_shown(block)
            if home is None or tunnel and tunnel[0] == "off" or near.desk_identity(fleet, name) is None:
                continue
            # (where its person may change it, the node is told full: what the PC sends to the Internet is the PC's own choice)
            out[name] = (home, tunnel is None or tunnel[0] == "full" or tunnel[1], age <= near.DESK_FRESH)
        return out

    def _leaving(self):
        """The devices and desktops whose removal waits with the person they belong to (offboard.py)."""
        return {s["key"].partition(":")[2] for rec in self.offboarding().under_way() for s in rec.get("steps") or []
                if str(s.get("key")).startswith("device:") and s.get("state") != "skipped"}

    def _phones_by_key(self, fleet):
        """{WireGuard public key: name} of the devices that are no desktop, without the phones' one-time places. Kept while they stay."""
        from . import clientagent, near
        desks = clientagent.names(fleet)
        names = [n for n in self.devices() if n not in desks and n not in fleet.hosts and not n.endswith("-join")]

        def read():
            out = {}
            for n in names:
                try:
                    out[near.device_public(fleet, n, self.device_config(n) or "")] = n
                except (KiwiError, OSError, ValueError) as e:       # (one that cannot be read is no reason to know none)
                    util.warn("control: the WireGuard key of the device %s: %s" % (n, e))
            return out
        try:
            changed = os.stat(os.path.join(self.fleet_dir, "secrets", "devices")).st_mtime_ns
        except OSError:
            changed = 0
        return self._read_once("phones-by-key", read, also=(tuple(names), changed))

    def _phone_place(self, fleet, name, config, masters):
        """near.phone of the config kept here, with the pre-shared keys of the one a phone may still use besides: while a second master
        becomes a standby master again, the config here names the first one alone, and the phone signs with the key of its first peer
        until it scanned that (masters.issued_before)."""
        from . import masters as mastersmod, near
        place = near.phone(config, masters, fleet.mesh_default())
        for text in mastersmod.issued_before(fleet, name):
            place["keys"] += [k for k in near.phone(text, masters, fleet.mesh_default())["keys"] if k[0] not in dict(place["keys"])]
        return place

    def _near_phones(self, fleet):
        """{phone: (whether its Internet may go through a gateway node, the pre-shared key it asked with last)} of the phones that asked
        for the nodes within near.DESK_FRESH (device_near), have one address and are not being removed."""
        from . import cli, clientagent, near
        out, now, leaves, desks, masters = {}, self.clock(), self._leaving(), clientagent.names(fleet), cli.masters_seen(fleet)
        own = {(e.get("device") or {}).get("name") for e in (self._whose() or {"controllers": {}})["controllers"].values()
               if (e.get("device") or {}).get("tunnel_choice") is True}
        for name, e in sorted(self._phones_kept().items()):
            if not isinstance(e, dict) or now - (e.get("near") or 0) > near.DESK_FRESH or name in leaves or name in desks:
                continue
            try:
                config = self.device_config(name)
                if config is None or near.device_public(fleet, name, config) != e.get("key"):      # (removed; another one of its name)
                    continue
                place = self._phone_place(fleet, name, config, masters)
            except (KiwiError, OSError, ValueError) as err:         # (the PCs and the other phones stay)
                util.warn("control: the phone %s stays with the masters: %s" % (name, err))
                continue
            shared = dict(place["keys"]).get(e.get("by")) if e.get("by") else None
            if place["one"] and shared:         # (full where its person may change it, as for a desktop)
                out[name] = (place["full"] or name in own, shared)
        return out

    def near_text(self, name):
        """The piece of `name`'s neighbours now (near.py): the masters in use that stand at its site, at their LAN addresses;
        the machines that report from the same site, each with its WireGuard public key, the pair's pre-shared key, its VPN
        address and where it listens in the LAN; and the desktops there. "" without one."""
        from . import cli, near
        fleet, groups, lan_groups = self._near_data()
        if groups is None:
            return ""
        told = near.fresh(self.reports_dir, self.clock(), list(fleet.hosts))
        lines = near.masters_here(fleet, told, name, cli.masters_seen(fleet)) + near.neighbours(fleet, told, name, groups, lan_groups)
        try:
            lines = near.with_desks(fleet, told, name, lines, self._near_desks(fleet), groups, lan_groups, self._near_rules(),
                                    self._near_phones(fleet))
        except (KiwiError, OSError, ValueError, TypeError, AttributeError) as e:     # (a rule that cannot be read: no desktop)
            util.warn("control: the desktops at the site of %s: %s" % (name, e))
        return near.text(lines)

    def _client_near(self, name):
        """What a desktop is told of the nodes (near.desk_lines), "" for none."""
        from . import near
        fleet, groups, lan_groups = self._near_data()
        try:
            desks = self._near_desks(fleet)
            if name not in desks or groups is None:
                return ""
            told = near.with_gateways(fleet, near.fresh(self.reports_dir, self.clock(), list(fleet.hosts)), self.__dict__.setdefault("_near_gateways", {}))
            masters = fleet.masters()
            phones = next((fleet.mesh_of(m) for m in masters[1:] if fleet.mesh_of(m) != fleet.mesh_default()), "")
            return near.text(near.desk_lines(fleet, told, name, desks[name][0], groups, lan_groups, phones))
        except (KiwiError, OSError, ValueError, TypeError, AttributeError) as e:
            util.warn("control: the nodes at the site of %s: %s" % (name, e))
            return ""

    def _client_tickets(self, name):
        """The tickets for a desktop that may be at a gateway node (near.tickets): with each report, good for an hour. None without the
        groups' rules: no gateway node carries it then."""
        from . import cli, near
        fleet, groups, _lan = self._near_data()
        if groups is None or name not in self._near_desks(fleet) or not self._near_rules():
            return []
        told = near.with_gateways(fleet, near.fresh(self.reports_dir, self.clock(), list(fleet.hosts)), self.__dict__.setdefault("_near_gateways", {}))
        return near.tickets(fleet, told, name, self.clock(), cli.masters_seen(fleet))

    def client_near(self, name, when, held, sign):
        """(what the answer to its report named with `near SUM`, its signature) for a desktop that asks with its own key; else
        (None, why not). It holds pre-shared keys: given to this desktop alone."""
        key, why = self._client_asks("near", name, when, held, sign)
        if key is None:
            return None, why
        leaves = self._leaving()
        if name in leaves:
            return None, "this desktop is being removed"
        stamp, text = self.__dict__.get("_near_desk_told", {}).get(name, (None, ""))
        if stamp != (self._gen, self._rev(), leaves) and text != self._client_near(name):
            return None, "the list changed. Ask again with the next report."
        if not text:
            return None, "no node at its site"
        return self._signed_for(key, "near", name, text.encode())

    PHONE_ASKS = 30         # questions of a phone a minute from one address, at most

    def device_near(self, public, when, nonce, sign, address=""):
        """What a phone is told that asks for the gateway nodes and its tickets (GET /api/device/near; docs/design/pc-at-home.md): (the
        answer, its signature), else (None, "closed", "many" or "refused"): why it was refused is not said. A question that counts marks
        the phone as one that goes by the nodes, and the pre-shared key it signed with as the one its pairs' keys come from."""
        from . import cli, near
        if self.locked() or self.charge.holds():        # (another machine may be the control node)
            return None, "closed"
        now = self.clock()
        with self._phones_lock:
            asked = [t for t in self._phone_asks.get(address, []) if now - t < 60]
            if len(asked) >= self.PHONE_ASKS:
                return None, "many"
            self._phone_asks[address] = asked + [now]
            if len(self._phone_asks) > 1000:
                self._phone_asks = {a: ts for a, ts in self._phone_asks.items() if ts and now - ts[-1] < 60}
        if not near.asked_well(public, when, nonce, sign, now):
            return None, "refused"
        try:
            fleet, groups, lan_groups = self._near_data()
            name = self._phones_by_key(fleet).get(public)
            config = self.device_config(name) if name and name not in self._leaving() else None
            masters = cli.masters_seen(fleet)
            place = self._phone_place(fleet, name, config, masters) if config else None
        except (KiwiError, OSError, ValueError) as e:
            util.warn("control: a phone's question was not answered: %s" % e)
            return None, "closed"
        # (nobody's key where there is none: one round of work there too. What is left, well under a millisecond, could tell
        # only somebody who has the public key already that this network knows it)
        found = near.asked_with(place["keys"] if place else [("", pysecrets.token_bytes(32))], public, when, nonce, sign)
        if found is None:
            return None, "refused"
        self._phone_put(name, near=now, key=public, by=found[0])
        body = ""
        try:
            if place["one"] and groups is not None and self._near_rules():
                told = near.with_gateways(fleet, near.fresh(self.reports_dir, now, list(fleet.hosts)), self.__dict__.setdefault("_near_gateways", {}))
                tickets = near.tickets(fleet, told, name, now, masters)
                if tickets:
                    second = next((m["mesh"] for m in masters[1:] if m["mesh"] != masters[0]["mesh"]), "")
                    body = near.text(near.desk_lines(fleet, told, name, "", groups, lan_groups, second, phone=True) + tickets)
        except (KiwiError, OSError, ValueError, TypeError, AttributeError) as e:
            util.warn("control: the gateway nodes for the phone %s: %s" % (name, e))
        return body.encode(), near.answer_signature(near.phone_key(found[1]), nonce, body.encode())

    def near_line(self, name):
        """The line that names a machine its neighbours, `near SUM AT SIGNATURE`, signed with its key as the names line is
        (near.py; docs/design/one-address.md). SUM `-`: none, and the machine drops the ones it had. A machine whose mesh
        app listens for nobody (its report names no port) has no neighbours, but is told a master that stands at its site
        (near.masters_here; it is dialled in the LAN with direct connections off too), and `-` once there is none: it moved,
        or the master did. What the line names is kept until the machine fetched it: another machine's report in between
        must not change it under its checksum."""
        from . import near
        if self.locked():
            return None
        fleet, _groups, _lan = self._near_data()
        got = self._fresh_said(name)
        if name not in fleet.hosts or not got:
            return None
        key = self._agent_keys().get(name)
        if not key:
            return None
        # Another report must not change the answer under its checksum. A change of rights must.
        stamp = self._gen, self._rev(), self._leaving()
        text = self.near_text(name)
        total = near.total(text)
        self.__dict__.setdefault("_near_told", {})[name] = (stamp, text)
        at = int(self.clock())
        return "near %s %d %s" % (total, at, near.signature(key, name, total, at))

    def _fresh_said(self, name):
        from . import machineagent as agent, near
        got = agent.fresh_report_at(self.reports_dir, name, self.clock())
        return near.said(got[0]) if got else None

    TANG_ASK = 60       # a Tang server's answer counts this many seconds (opens_line; every machine reports once a minute)

    def opens_line(self, name):
        """The line that tells a machine that this node would open its disk if it restarted now, `opens AT SIGNATURE`: for one
        whose Tang server is forwarded to it at boot, while enough of those Tang servers answer here; and for one that this
        node sends its LUKS password to. Its maintenance window restarts it only with that (unlock.OPENER). None for every
        other machine, and while those Tang servers do not answer."""
        from . import machineagent as agent
        need, places = self._opens().get(name) or (None, [])
        if need is None or sum(1 for p in places if self._tang_there(p)) < need:
            return None
        key = self._agent_keys().get(name)
        if not key:
            return None
        at = int(self.clock())
        return "opens %d %s" % (at, agent.opens_signature(key, name, at))

    def tang_lines(self, name):
        """The lists of whom this machine's Tang servers may always answer for, numbered and signed with its key (tangkeys.line),
        with every answer to its report: one that was off while a setting changed has the newest a minute after its start. With
        them those of the other Tang hosts of its site, signed with their keys: it keeps them and serves them to those hosts, read
        only, for a start while this node is away (docs/design/unlock.md). [] for a machine that runs none."""
        try:
            tangs = self._tangs()
        except KiwiError as e:          # (no list is sent, so the ones they have stay: said once, not with every report)
            if self.__dict__.get("_tangs_why") != str(e):
                self._tangs_why = str(e)
                util.warn("control: the Tang servers keep the lists they have: %s" % e)
            return []
        self._tangs_why = None
        if name not in tangs:
            return []
        out = self._tang_lines_of(name)
        for peer in self._tang_peers().get(name) or []:
            out += self._tang_lines_of(peer)
        return out

    def _tang_lines_of(self, name):
        import types
        from . import facts, machineagent as agent, tangkeys
        mine = self._tangs().get(name)
        key = self._agent_keys().get(name) if mine else None
        if not key:
            return []
        got = agent.fresh_report_at(self.reports_dir, name, self.clock())
        said = (facts.parse(got[0]).get("tang_said") or {}) if got else {}
        here = types.SimpleNamespace(resolve_path=lambda rel: os.path.join(self.fleet_dir, rel))
        return [x for ring, container, names in mine
                for x in tangkeys.lines(key, name, container, tangkeys.numbered(here, types.SimpleNamespace(name=name), ring, names,
                                                                                 int((said.get(ring) or {}).get("n") or 0)), names, self.clock())]

    def _tangs(self):
        """{machine: [(Tang server, its container, [whom it may always answer for])]}; kept while the fleet's files stay."""
        def read():
            from . import cli, config, rings as ringsmod, roles as rolesmod, tangkeys, unlock
            fleet, roles = config.Fleet.load(self.fleet_path), rolesmod.discover()
            ms = cli.modset(fleet)
            servers = unlock.ring_servers(fleet, lambda h: rolesmod.resolve_settings(roles[h.role], h, ms) if h.role in roles else None)
            out = {}
            for ring, s in tangkeys.servers_of(servers):
                out.setdefault(s.name, []).append((ring, ringsmod.container(s, ring), tangkeys.allowed(fleet, ring, ring in ringsmod.stopped(s),
                                                                                                             self.clock())))
            return out
        return self._read_once("tangs", read, also=(json.dumps(self.group_times(), sort_keys=True),))

    # ---- a VPN group's computers unlock by themselves for some hours (backlog 460; docs/design/unlock.md) ----------------------
    def group_times(self):
        """{VPN group: {until, hours, by}} of those that are Automatic for a time now (tangkeys.group_times)."""
        import types
        from . import tangkeys
        return tangkeys.group_times(types.SimpleNamespace(dir=self.fleet_dir), self.clock())

    def unlock_groups(self):
        """The VPN groups that have PCs or laptops, as Disk unlock shows them (unlock.groups_now); [] for a network without."""
        from . import cli, config, roles as rolesmod, unlock
        if self.locked():
            raise KiwiError("the secret store is closed: log in")

        def read():
            fleet, roles = config.Fleet.load(self.fleet_path), rolesmod.discover()
            if not (fleet.raw or {}).get("clients"):
                return []
            ms = cli.modset(fleet)
            return unlock.group_rows(fleet, unlock.ring_servers(
                fleet, lambda h: rolesmod.resolve_settings(roles[h.role], h, ms) if h.role in roles else None))
        rows = self._read_once("unlock_groups", read)
        return unlock.groups_now(rows, self.group_times(), {c["name"]: c["facts"] for c in self.clients()} if rows else {})

    def unlock_groups_shown(self):
        """unlock_groups for a page or an app that shows the machines too: those show all the same when the groups cannot be read."""
        try:
            return self.unlock_groups()
        except (KiwiError, OSError) as e:
            util.warn("control: Disk unlock's VPN groups: %s" % e)
            return []

    def unlock_group(self, group, hours=8, user="admin", stop=False):
        """The PCs and laptops of a VPN group are Automatic for `hours` from now (0: until switched off), whatever their own At boot says;
        `stop`: no longer. No job: one waits for those before it, and a Stop must not wait. What it changes is what the network remembers
        (.kiwi-state.json), which no job holds; then every Tang server hears it at once. The group as it is then."""
        import types
        from . import tangkeys, unlock
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if self.charge.over is not None and self.charge.holds():        # (another one is the control node now: start() refuses so too)
            raise util.NamedError("not-in-charge", self.charge.holds())
        if self.restored() is not None:
            raise KiwiError("Publish the restored network first")
        here = types.SimpleNamespace(dir=self.fleet_dir)
        if stop:        # (also of a group whose computers left it meanwhile)
            if not tangkeys.stop_group_time(here, group):
                raise KiwiError("%s: no time is running" % group)
            self.audit(user, "unlock-group-stop", group=group)
        else:
            rows = {g["name"]: g for g in self.unlock_groups()}         # (a Stop does not need them: a file that cannot be read never holds it back)
            if group not in rows:
                raise KiwiError("There is no VPN group %s with a PC or laptop" % group)
            if not rows[group]["can"]:
                raise KiwiError("%s: %s" % (group, unlock.group_cannot(rows[group])))
            entry = tangkeys.set_group_time(here, group, hours, self.person_of(user) or str(user).split(":")[-1], self.clock())
            self.audit(user, "unlock-group", group=group, hours=entry["hours"], until=entry["until"])
        self._settle_tang()
        return next((g for g in self.unlock_groups_shown() if g["name"] == group), {"name": group, "members": [], "until": None})

    def _tang_peers(self):
        """{machine with Tang servers: [the other ones of its site, in its LAN]} (tangkeys.peers)."""
        def read():
            from . import cli, config, roles as rolesmod, tangkeys, unlock
            fleet, roles = config.Fleet.load(self.fleet_path), rolesmod.discover()
            ms = cli.modset(fleet)
            servers = unlock.ring_servers(fleet, lambda h: rolesmod.resolve_settings(roles[h.role], h, ms) if h.role in roles else None)
            return {s.name: [n for _a, n in tangkeys.peers(s, servers)] for _r, s in tangkeys.servers_of(servers)}
        return self._read_once("tang_peers", read)

    PLANNED_MINUTES = 15    # a planned restart: its Tang servers answer for it so long at least (a big server takes minutes to start)

    def _tang_ask_seen(self, name, body, boot=""):
        """Its maintenance window asks before a planned restart (targets.TANG_ASK): where its At boot lets it (planned, or
        automatic while paused), its Tang servers answer for it for some minutes, as this node's own job. Not on demand: that
        machine's update waits for a person (docs/design/unlock.md). One question once."""
        from . import config, pieces, selfunlock, tangkeys
        question = selfunlock.asked(body, "tang_ask")
        if not question or self.__dict__.setdefault("_tang_asked", {}).get(name) == question:
            return
        self._tang_asked[name] = question
        try:
            fleet = config.Fleet.load(self.fleet_path)
            host = fleet.hosts.get(name)
            if host is None or tangkeys.acts(fleet, host.cfg.get("unlock") or {}) != "planned":
                return
            # only within its own maintenance window, and once in it: an ask at another time, or again, opens nothing (the
            # outside review of 25 Dec 2026, 4.2: whoever has its agent's key kept its Tang servers open for it)
            now, tz = self.clock(), host.cfg.get("timezone") or fleet.defaults.get("timezone") or "UTC"
            ends = pieces.window_ends(pieces.window_of(host.updates()), now, tz)
            if name in self.skips.current(now):
                return
            if ends is None or self.__dict__.setdefault("_tang_window", {}).get(name) == ends:
                util.warn("control: %s asked for its planned restart %s: nothing opened" % (
                    name, "again in its maintenance window" if ends is not None else "outside its maintenance window"))
                return
            self._tang_window[name] = ends
            self.start("unlock", [name], user="control", at="planned")
            self.__dict__.setdefault("_tang_planned", {})[name] = boot or self._boots.get(name)     # (its minutes end once it is back)
        except (KiwiError, OSError, ValueError) as e:       # (its window goes on without it: it stays up)
            util.warn("control: the planned restart of %s: %s" % (name, e))

    def _tang_planned_over(self, name, boot):
        """It came back from the restart its maintenance window asked for: what was opened for it is taken back now, not at
        the end of its minutes (the outside review, 4.1)."""
        planned = self.__dict__.setdefault("_tang_planned", {})
        if name not in planned or not boot or planned[name] == boot:
            return
        del planned[name]
        try:
            self.start("unlock", [name], user="control", at="over")
        except KiwiError as e:          # (its timer on the Tang server's machine ends them)
            util.warn("control: the planned minutes of %s end by their timer: %s" % (name, e))

    BIND_AGAIN = 1800       # a disk whose binding did not work (its machine restarted just then) is tried again after this
    #                         long, then after twice as long each time, up to a day

    def bind_tick(self, now=None):
        """A machine whose disk is not bound to all its Tang servers yet: the master of a new network, set up before the first
        machine on site ran one, and both when a second machine on site gets one. As soon as they answer, unlock --bind
        binds the disk without an apply. Where the machine agent can replace a binding itself (cli.ring_tree_files),
        this leaves it alone. The job, or None."""
        if self.locked() or self.restored() is not None:
            return None
        now = self.clock() if now is None else now
        tried = self.__dict__.setdefault("_bind_tried", {})
        rows = {h.get("host"): h for h in (self.status() or {}).get("hosts") or []}
        for name, (urls, places, by_itself) in sorted(self._binds().items()):
            row = rows.get(name) or {}
            seen = row.get("facts") or {}
            disk, have = seen.get("encryption"), seen.get("tang_urls")
            unbound = disk == "key" or (disk == "bound" and not by_itself and have is not None and set(have) != set(urls))
            # a data disk of it that a key file still opens: bound to the same Tang servers, with the machine's LUKS
            # password (unlock.data_disks; the binding of the system disk does both)
            unbound = unbound or (disk == "bound" and any(d.get("way") == "tang-file" and d.get("state") == "ok"
                                                           for d in seen.get("data_disks") or []))
            if not unbound:
                tried.pop(name, None)
                continue
            at, times = tried.get(name, (-1e12, 0))
            if row.get("state") not in ("ok", "warn", "bad") or now - at < min(86400, self.BIND_AGAIN * 2 ** max(0, times - 1)) \
                    or not all(self._tang_there(p) for p in places):
                continue
            tried[name] = (now, times + 1)
            try:
                jid = self.start("nbde-bind", [name], user="control")
            except KiwiError as e:          # (a later look tries it again)
                tried[name] = (at, times)
                util.warn("control: binding %s to its Tang servers: %s" % (name, e))
                return None
            return jid
        return None

    def applied_tick(self):
        """A machine whose own agent bound its disk to the Tang servers its settings name (its report: the Tang URLs its disk
        is bound to, and "bound" or "ok"): that is its binding on record now, and the Tang servers it was bound to before no longer
        answer for it (tangkeys.allowed). An apply's bind notes it itself (unlock.bind). The machines whose record changed."""
        import types
        from . import tangkeys
        if self.locked():
            return []
        here = types.SimpleNamespace(resolve_path=lambda rel: os.path.join(self.fleet_dir, rel))
        kept = tangkeys.applied(here)
        if not kept:
            return []
        rows = {h.get("host"): h.get("facts") or {} for h in (self.status() or {}).get("hosts") or []}
        changed = []
        for name, (want, urls) in sorted(self._wants().items()):
            seen = rows.get(name) or {}
            if name not in kept or kept[name] == want or seen.get("tang_urls") is None:
                continue
            if set(seen["tang_urls"]) == set(urls) and str(seen.get("rings_bind") or "").startswith(("bound ", "ok")):
                tangkeys.applied_now(here, name, want)
                changed.append(name)
        if changed:
            self._settle_tang()
        return changed

    def _wants(self):
        """{machine: (the binding its settings name, [its Tang URLs])} for those with a binding on record; kept while the
        fleet's files stay. Not one whose Tang URL cannot be said (a forwarded one, its own): an apply's bind notes those."""
        from . import cli, config, roles as rolesmod, tangkeys, unlock

        def read():
            fleet, roles = config.Fleet.load(self.fleet_path), rolesmod.discover()
            kept = tangkeys.applied(fleet)
            if not kept:
                return {}
            ms = cli.modset(fleet)
            servers = unlock.ring_servers(fleet, lambda h: rolesmod.resolve_settings(roles[h.role], h, ms) if h.role in roles else None)
            out = {}
            for h in fleet.hosts.values():
                if h.name not in kept:
                    continue
                want = tangkeys.binding(h.cfg.get("unlock"))
                try:
                    urls = [unlock.url(h, r, *servers[r]) for r in want["rings"] if not isinstance(servers[r][0], unlock.OperatorRing)
                            and servers[r][0] is not h]
                except (KeyError, KiwiError):
                    continue
                if len(urls) == len(want["rings"]):
                    out[h.name] = (want, urls)
            return out
        return self._read_once("wants", read)

    def _binds(self):
        """{machine: ([the Tang URLs its disk is to be bound to], [where each answers: [(address, port)]], does its own agent
        bind it again)} for the machines that open with Tang servers; kept while the fleet's files stay."""
        from . import cli, config, luks, remote, roles as rolesmod, unlock

        def read():
            fleet, roles = config.Fleet.load(self.fleet_path), rolesmod.discover()
            ms = cli.modset(fleet)
            servers = unlock.ring_servers(fleet, lambda h: rolesmod.resolve_settings(roles[h.role], h, ms) if h.role in roles else None)
            out = {}
            for h in fleet.hosts.values():
                cfg = h.cfg.get("unlock") or {}
                if not luks.current_key(h):     # (binding needs its LUKS password on record)
                    continue
                rings = [str(r) for r in cfg.get("rings") or []]
                if not unlock.wanted(h) or any(r not in servers or servers[r][0] is h or isinstance(servers[r][0], unlock.OperatorRing)
                                               for r in rings):
                    continue
                try:
                    urls = [unlock.url(h, r, *servers[r]) for r in rings]
                except KiwiError:           # (no way to one at boot: its settings say so)
                    continue
                out[h.name] = (urls, [[(a, servers[r][1]) for a in remote.addresses(servers[r][0])] for r in rings],
                               not unlock._forwarded_rings(h))
            return out
        return self._read_once("binds", read)

    def _opens(self):
        """{machine: (how many forwarded Tang servers its disk needs, [where each answers: [(address, port)]])} for the machines
        this node opens unasked; kept while the fleet's files stay. The controller's own Tang server: [] (it is here). One
        that gets its LUKS password over SSH: (0, []), when the password and its boot system's SSH key are on record."""
        from . import cli, config, remote, roles as rolesmod, unlock

        def read():
            fleet, roles = config.Fleet.load(self.fleet_path), rolesmod.discover()
            ms = cli.modset(fleet)
            servers = unlock.ring_servers(fleet, lambda h: rolesmod.resolve_settings(roles[h.role], h, ms) if h.role in roles else None)
            out = {}
            for h in fleet.hosts.values():
                if not unlock.opened_unasked(h):
                    continue
                if unlock.ssh_only(h):
                    if unlock.takes_password(h) and unlock._password_on_record(h) and unlock._boot_key_of(h):
                        out[h.name] = (0, [])
                    continue
                if not unlock.wanted(h) or not unlock.forwarded(h):
                    continue
                rings = unlock._forwarded_rings(h)
                places = [[] if isinstance(servers[r][0], unlock.OperatorRing) else [(a, servers[r][1]) for a in remote.addresses(servers[r][0])]
                          for r in rings if r in servers]
                out[h.name] = (int(h.cfg["unlock"]["threshold"]) - (len(h.cfg["unlock"]["rings"]) - len(rings)), places)
            return out
        return self._read_once("opens", read)

    def _tang_there(self, addresses):
        """Does a Tang server answer at one of these addresses from here? Asked once a minute at most."""
        import urllib.request
        if not addresses:
            return True
        seen = self.__dict__.setdefault("_tang_seen", {})
        at, fine = seen.get(addresses[0], (-1e12, False))
        if self.clock() - at >= self.TANG_ASK or self.clock() < at:
            fine = False
            for address, port in addresses:
                try:
                    with urllib.request.urlopen("http://%s:%d/adv" % (address, port), timeout=3) as r:
                        fine = r.status == 200
                except (OSError, ValueError):
                    continue
                if fine:
                    break
            seen[addresses[0]] = (self.clock(), fine)
        return fine

    def piece(self, name, when, sign, kind):
        """(the piece as it travels, its signature) for the machine that asks, or (None, why not). The
        secrets bundle goes only to a machine whose disk is encrypted, or accepted as it is (atrest.py):
        its own last report says which."""
        from . import atrest, config, facts, pieces
        if self.locked():
            return None, "the control node's secret store is closed"
        if not HOST.match(name or ""):
            return None, "no such machine"
        key = self._agent_keys().get(name)
        if not key:
            return None, "no such machine"
        why = pieces.check_request(key, name, when, sign, kind, self.clock())
        if why:
            return None, why
        if kind == pieces.NAMES:            # the network's zone: to the machines with a stack only
            zone = pieces.read_names(self.pieces_dir)
            if not zone or name not in zone["takers"]:
                return None, "this machine takes no names"
            blob = pieces.read_zone(self.pieces_dir)
            if blob is None:
                return None, "no zone yet"
            return (blob, pieces.signature(key, blob)), None
        if kind in ("secret", pieces.NEAR):     # (its neighbours hold pre-shared keys: where its secrets go, and nowhere else)
            try:
                host = config.Fleet.load(self.fleet_path).hosts.get(name)
                said = facts.parse(util.read_text(os.path.join(self.reports_dir, name + ".txt"))).get("encryption")
            except (KiwiError, OSError, ValueError):
                host, said = None, None
            state = {"none": "none", "ram": "ram", "key": "luks", "bound": "luks"}.get(said or "", "")
            if host is None or not state:
                return None, "its disk is not known yet: it says with its next report"
            why = atrest.refusal(host, state)
            if why:
                return None, why
        if kind == pieces.NEAR:             # sealed with its key, as its secrets bundle is; the ones its last line named
            stamp, text = self.__dict__.get("_near_told", {}).get(name, (None, ""))
            if stamp and stamp != (self._gen, self._rev(), self._leaving()):
                text = self.near_text(name)
            if not text:
                return None, "no neighbours for this machine now"
            blob = pieces.seal(key, text.encode())
            return (blob, pieces.signature(key, blob)), None
        blob = pieces.read(self.pieces_dir, name, kind)
        if blob is None:
            return None, "no bundle for this machine yet"
        return (blob, pieces.signature(key, blob)), None

    def _agent_keys(self):
        """{machine: its key for reports}, from the seed; kept while the fleet's files stay."""
        from . import machineagent as agent, config

        def read():
            fleet = config.Fleet.load(self.fleet_path)
            return {h.name: agent.key(fleet, h) for h in fleet.hosts.values()}
        return self._read_once("agent-keys", read)

    def _agent_was(self, name):
        """(a machine's host name, the report keys it may still have from before a new seed)."""
        from . import config

        def read():
            fleet = config.Fleet.load(self.fleet_path)
            return {h.name: (h.hostname, fleet.old_keys("machine", h.hostname)) for h in fleet.hosts.values()}
        return self._read_once("agent-was", read).get(name) or ("", [])

    # ---- people's computers (docs/design/clients.md): their agents' reports -------------------
    def _answers_ready(self, fleet):
        """answers.ready, and a line in the audit log when the network's data named another pair than this node's."""
        answers = self.answers
        got = answers.ready(fleet)
        if answers.foreign:
            self.audit("control", "another key for the answers to desktops: not taken")
        return got

    def _answers_own(self):
        """After a controller's push, before anything else goes out: the pair of now is this node's, whatever the push says."""
        from . import clientagent, config
        try:
            fleet = config.Fleet.load(self.fleet_path)
            if clientagent.names(fleet) or self.answers.held():
                self._answers_ready(fleet)
                self._sync_store()
        except (KiwiError, OSError, ValueError) as e:       # (a desktop's next report does it, and nothing is signed before)
            util.warn("control: the key for the answers to desktops: %s" % e)

    def _client_keys(self):
        """{client: {"public": its signing key's public half ("" before its first contact), "answers": [the pair its answers are
        signed with (answers.ready), then the ones from before a new seed that it may still check them with]}} for the
        clients the fleet file lists."""
        from . import clientagent, config

        def read():
            fleet = config.Fleet.load(self.fleet_path)
            listed = clientagent.names(fleet)
            answers = self._answers_ready(fleet) if listed else []
            pins = fleet.pins()
            return {n: {"public": pins.get(clientagent.SIGNING % n) or "",
                        "answers": answers[:1] + [k for k in fleet.old_keys("desktop", n) if k in answers[1:]]} for n in listed}
        return self._read_once("client-keys", read)

    def _client_asks(self, what, name, when, held, sign, body=None):
        """A request of a desktop, signed with its own key: (the pair its answer is signed with, None), or (None, why not)."""
        from . import clientagent
        if self.locked():
            return None, "the control node is locked"
        try:
            keys = self._client_keys().get(name) if clientagent.NAME.match(name or "") else None
        except (KiwiError, OSError, ValueError) as e:
            return None, "the fleet file could not be read: %s" % e
        if not keys:
            return None, "no such desktop"
        if not keys["public"]:
            return None, "not enrolled here: an enrolment code (the desktop's page) enrols it"
        why = clientagent.check(keys["public"], what, name, when, held, sign, body, now=self.clock())
        if why:
            return None, why
        if held not in keys["answers"]:     # (a network backup from before was restored, say: it would refuse every answer)
            if what == "report":            # (signed by it: what its disk takes is true, and its row says what it needs)
                path = clientagent.enrol_path(self.reports_dir, name)
                os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
                self._put(path, "%s\n" % (clientagent.parse(body.decode("utf-8", "replace")).get("disk") or ""))
            return None, "it checks the answers with a key this control node does not have: enrol it again (the desktop's page, Enrolment code)"
        return held, None

    def _from_before(self):
        """What the secret store keeps from before a new seed until a machine or desktop has the new one (rotate.seed_begin):
        {".old-key/machine/HOSTNAME" or ".old-key/desktop/NAME": True, "NAME/client-disk": True}."""
        from . import config

        def read():
            out = {}
            for k in config.Fleet.load(self.fleet_path).pins():
                if k.startswith(".old-key/"):
                    out[k.rpartition("/")[0]] = True
                elif k.split("/")[1:2] == ["client-disk"]:
                    out["/".join(k.split("/")[:2])] = True
            return out
        return self._read_once("from-before", read)

    def _has_new(self, kind, name, key, disk=""):
        """A machine ("machine", its host name) reported with `key`, or a desktop ("desktop", its name) that checks its answers
        with it: the older ones the secret store kept for it go. A desktop whose disk has a LUKS password that is newer than the
        oldest one kept (`disk`: its sum, in its signed report): the ones from before that one are set aside, so the oldest one
        kept always opens its disk. An old key goes from the disk with the store's next change: until then a power cut brings
        it back, and the next report drops it again."""
        from . import clientagent, config
        kept = self._from_before()
        old = ".old-key/%s/%s" % (kind, name)
        if old not in kept and not (disk and name + "/client-disk" in kept):
            return
        try:
            fleet = config.Fleet.load(self.fleet_path)
            before = clientagent.disk_older(fleet, name, disk) if kind == "desktop" and disk else []
            aside = []

            def drop(pins):
                # (never the one it just used: in the moment between the pins and the new seed that is the old one)
                for k in [k for k, v in pins.items() if k.startswith(old + "/") and v != key]:
                    del pins[k]
                aside.extend(k for k in before if k in pins)
                clientagent.disk_aside(pins, aside)
            fleet.change_pins(drop)
            if aside:           # on the disk before the agent hears that its report was taken: it takes the old one off then
                self._sync_store()
        except (KiwiError, OSError, ValueError) as e:       # (its next report drops them)
            util.warn("control: the old keys of %s: %s" % (name, e))

    def _had_disk(self, name):
        """This desktop reported that its disk takes a LUKS password of the network's: noted once (clientagent.note_disk)."""
        from . import clientagent, config
        pin = clientagent.HAD_DISK % name
        try:
            if pin in self._read_once("had-disk", lambda: [k for k in config.Fleet.load(self.fleet_path).pins()
                                                           if k.startswith(clientagent.HAD_DISK % "")]):
                return
            clientagent.note_disk(config.Fleet.load(self.fleet_path), name)
            self._sync_store()
        except (KiwiError, OSError, ValueError) as e:       # (its next report notes it)
            util.warn("control: the note about the disk of %s: %s" % (name, e))

    def client_enrol(self, name, public, sign):
        """A desktop's first contact after an enrolment code: the public half of the signing key it made (clientagent.enrol).
        None when it counts now, else why not. It is on the disk before the desktop hears of it: a key that a power cut took
        back would lock it out."""
        from . import clientagent, config
        if self.locked():
            return "the control node is locked"
        try:
            self._can_change()
            fleet = config.Fleet.load(self.fleet_path)
            if not clientagent.NAME.match(name or "") or name not in clientagent.names(fleet):
                return clientagent.CODE_USED
            before = fleet.pins().get(clientagent.SIGNING % name)
            why = clientagent.enrol(fleet, name, public, sign, self.clock())
            if why:
                return why
            self._sync_store()
        except (KiwiError, OSError, ValueError) as e:
            util.warn("control: the enrolment of %s: %s" % (name, e))
            return "it could not be enrolled now"
        if before != fleet.pins().get(clientagent.SIGNING % name):
            self.audit("control", "the desktop %s is enrolled: its new signing key counts from now on" % name)
        return None

    def client_report(self, name, when, held, sign, body):
        """A client's agent says how its computer is. None when taken; else why not."""
        from . import clientagent
        key, why = self._client_asks("report", name, when, held, sign, body)
        if key is None and self.locked():
            return why
        off = clientagent.clock_path(self.reports_dir, name) if clientagent.NAME.match(name or "") else ""
        if key is None:
            public = (self._client_keys().get(name) or {}).get("public") if off else ""
            ahead = clientagent.clock_off(public, name, when, held, sign, body, now=self.clock()) if public else 0
            if ahead:                   # it is this client, and only its clock is wrong: its row says so
                os.makedirs(os.path.dirname(off), mode=0o700, exist_ok=True)
                self._put(off, "%d\n" % ahead)
                os.utime(off, (self.clock(), self.clock()))
            return why
        for path in (off, clientagent.enrol_path(self.reports_dir, name)):
            if os.path.exists(path):
                os.remove(path)
        says = clientagent.parse(body.decode("utf-8", "replace"))
        disk = says.get("disk") or ""
        self._has_new("desktop", name, key, disk)
        if disk and disk != "unknown":
            self._had_disk(name)
        # (not one that names another LUKS password than the last: its agent takes the one from before off the disk now; nor one from
        # another LAN: it is named the nodes there with the answer)
        if self.clock() - self._reported_at.get("client:" + name, 0) < 10:
            from . import machineagent
            try:
                last = clientagent.read_report(clientagent.report_path(self.reports_dir, name))
            except OSError:
                last = ""
            had = clientagent.parse(last)
            keys = ("disk", "place", "near", "home", "profile", "killswitch", "network_mode", "agent")
            if all((says.get(k) or "") == (had.get(k) or "") for k in keys) and machineagent.done_lines(body) == machineagent.done_lines(last.encode()):
                return None
        self._reported_at["client:" + name] = self.clock()
        clientagent.keep(self.reports_dir, name, body)
        self._desk_joined(name, body)
        return None

    def join_tick(self):
        """A desktop's install media that nobody has used: their one-time VPN key ends with the enrolment code, by the same job."""
        from . import join as joinmod
        folder, tail = os.path.join(self.fleet_dir, "secrets", "join"), ".desktop.conf"
        if self.locked() or not os.path.isdir(folder):
            return None
        for f in sorted(x for x in os.listdir(folder) if x.endswith(tail)):
            name, made = f[:-len(tail)], joinmod.desk_made(util.read_text(os.path.join(folder, f)))
            if self.clock() - made < joinmod.DESK_DAYS * 86400 or self.clock() - self._reported_at.get("joined:" + name, 0) < 3600:
                continue
            self._reported_at["joined:" + name] = self.clock()
            return self.start("desk-joined", [name], user="control")
        return None

    def _desk_joined(self, name, body):
        """A desktop installed over the VPN that came in with its one-time key needs it no more: a job takes it off the master.
        It says the address it came in with, once its own connection works. That it reports over its own connection is no sign:
        a desktop that is to be installed anew does so until the last minute, and the key on its new media was gone before they
        were used (the home-office trial, 17 Dec 2026). Asked again every ten minutes while it is there."""
        from . import clientagent, join as joinmod
        conf = os.path.join(self.fleet_dir, "secrets", "join", joinmod.desk(name).hostname + ".conf")
        if not os.path.isfile(conf) or self.clock() - self._reported_at.get("joined:" + name, 0) < 600:
            return
        if clientagent.parse(body.decode("utf-8", "replace")).get("joined") != (joinmod.address(util.read_text(conf)) or None):
            return
        self._reported_at["joined:" + name] = self.clock()
        try:
            self.start("desk-joined", [name], user="control")
        except KiwiError as e:
            util.warn("control: the one-time VPN key of %s: %s" % (name, e))

    def _client_profile(self, name):
        """(the client's profile, its sha256), kept while the fleet's files stay."""
        from . import clientagent, config, federation as fedmod, machineagent

        def make():
            fleet = config.Fleet.load(self.fleet_path)
            domain = str(fleet.defaults.get("domain") or "home")
            linked = [fedmod.seen(x)[1] for x in fedmod.partners(fleet.dir).values() if fedmod.seen(x)[1] and fedmod.seen(x)[1] != domain]
            block = clientagent.names(fleet).get(name) or {}
            managed = clientagent.managed_of(block, self._accounts_url(fleet)) if block.get("kind") == "managed" else None
            body = clientagent.profile(fleet, name, linked, self._client_unlock(fleet, name), managed, agent,
                                       page=(machineagent.url(fleet, self._modules()), machineagent.addresses(fleet)))
            return {"body": body.decode(), "sum": hashlib.sha256(body).hexdigest()}
        # (the agent its last report names: one before 27 keeps the LUKS password its disk has, clientagent.disk_password_for)
        agent = str(self._desk_facts(name).get("agent") or "")
        agent = int(agent) if agent.isdigit() else None
        got = self._read_once("client-profile:" + name, make, also=(agent,))
        return got["body"].encode(), got["sum"]

    def _client_unlock(self, fleet, name):
        """The clevis policy of a client's disk, or None: from `kiwi-server client policy` (it asks the
        rings' machines over SSH). Its last good answer is kept: a switch ring that is stopped
        (auto-unlock off) answers nothing, and the policy stays what it was."""
        from . import clientagent
        if not ((clientagent.names(fleet).get(name) or {}).get("unlock") or {}).get("rings"):
            return None
        keep = os.path.join(self.run, "client-unlock", name + ".json")
        r = subprocess.run(list(self.kiwi) + ["client", "policy", self.fleet_path, name], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, cwd=self.fleet_dir, timeout=120, env=self._app_env())
        try:
            got = json.loads(r.stdout) if r.returncode == 0 else None
        except ValueError:
            got = None
        try:
            kept = json.loads(util.read_text(keep))
        except (OSError, ValueError):
            kept = None
        if got:
            # a ring signs its advertisement anew each time it is asked (ECDSA): the same keys, other bytes. The
            # policy it is part of stays the one kept while its rings and their keys are the same, else every
            # profile was another and the computer bound its disk anew every five minutes (lab, 7 Dec 2026)
            if kept and _policy_shape(kept) == _policy_shape(got):
                return kept
            os.makedirs(os.path.dirname(keep), mode=0o700, exist_ok=True)
            util.write_text(keep, json.dumps(got) + "\n", 0o600)
            return got
        try:
            if kept is None:
                raise ValueError("none kept")
            return kept
        except (OSError, ValueError):
            util.warn("control: the Clevis policy of %s: %s" % (name, ((r.stderr or "").strip().splitlines() or ["no answer"])[-1][:200]))
            return None

    def client_profile(self, name, when, held, sign):
        """(profile, its signature) for a client that asks with its own key; else (None, why not). What is in it (a new LUKS
        password, another key for its answers) is on this machine's disk first: a power cut here would take it back otherwise,
        and the desktop would have what the network does not know."""
        from . import clientagent
        key, why = self._client_asks("profile", name, when, held, sign)
        if key is None:
            return None, why
        body, _sum = self._client_profile(name)
        try:
            self._sync_store()
        except (KiwiError, OSError) as e:       # (it asks again in a minute)
            util.warn("control: the profile of %s waits: %s" % (name, e))
            return None, "its profile cannot be given out now"
        return self._signed_for(key, "profile", name, body)

    def client_agent(self, name, when, held, sign):
        """(the newest agent's installer, its signature) for a client that asks with its own key
        (its profile names a newer version); else (None, why not). No key is in it: the computer keeps the ones it has."""
        from . import clientagent, config, machineagent
        key, why = self._client_asks("agent", name, when, held, sign)
        if key is None:
            return None, why
        fleet = config.Fleet.load(self.fleet_path)
        body = clientagent.install_script(fleet, name, machineagent.url(fleet, self._modules()),
                                          util.read_text(fleet.resolve_path("secrets/ca/kiwiCA.pem"))).encode()
        return self._signed_for(key, "agent", name, body)

    def _signed_for(self, key, what, name, body, nonce=""):
        """(body, its signature with this pair), or (None, why not). A profile that names another pair than this node's as the
        one of now is not signed: the desktop would take its answers from who has that one."""
        from . import clientagent
        names = [x.split()[1:] for x in body.decode(errors="replace").splitlines() if x.startswith("answers_key ")] if what == "profile" else []
        if any(x != [self.answers.half()] for x in names):
            return None, "its profile cannot be given out now"
        try:
            return body, self.answers.sign(key, clientagent.answer_text(what, name, body, nonce))
        except KiwiError as e:
            return None, str(e)

    def client_answer(self, name, held, body):
        """What a client's agent is told after its report was taken: which profile is its own, and
        the lines of its orders, signed with the key it checks them with (`held`: clientagent.held_sum)."""
        from . import clientagent
        try:
            lines = ["profile %s" % self._client_profile(name)[1]]
        except (KiwiError, OSError, ValueError) as e:
            util.warn("control: the profile of %s: %s" % (name, e))
            lines = []
        try:
            known = held in ((self._client_keys().get(name) or {}).get("answers") or [])
            if known:
                lines += self._orders_out(name, body, client=True, key=held)
            elif b"kiwi-done " in body:
                return None
        except (KiwiError, OSError, ValueError) as e:
            util.warn("control: the jobs for %s: %s" % (name, e))
            return None             # the desktop drops its results when we answer
        if not self.locked():
            from . import near
            try:                        # (kept until it fetched it, as a machine's: near_line)
                stamp = self._gen, self._rev(), self._leaving()
                text = self._client_near(name)
                self.__dict__.setdefault("_near_desk_told", {})[name] = (stamp, text)
                lines.append("near %s" % near.total(text))
                lines += self._client_tickets(name)
            except (KiwiError, OSError, ValueError) as e:
                util.warn("control: the nodes at the site of %s: %s" % (name, e))
        return lines

    # ---- a person's computer joins by a one-time command (docs/design/clients.md) -------------
    INVITE_HOURS = 24

    def add_computer(self, name, vpn=False, group="", full=False, user="admin", managed=False, tunnel_choice=False):
        """A person's computer as a client (`kiwi-server client add`), with a place on the VPN when
        asked, and the command that puts its agent on it. Returns that command. `managed`: a managed
        desktop (a company's computer: its people log in with the network's accounts), `full` its tunnel,
        `tunnel_choice` whether its person may change it."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if not HOST.match(name or ""):
            raise KiwiError("a name for the desktop: lowercase letters, digits and dashes, like annas-laptop")
        if name.endswith("-join"):
            raise KiwiError("a name ending in -join is a phone's one-time VPN key: give the desktop another name")
        argv = list(self.kiwi) + ["client", "add", self.fleet_path, name] + (["--vpn"] if vpn else []) + \
            (["--group", group] if vpn and group else []) + (["--tunnel", "full" if full else "split"] if vpn or managed else []) + \
            (["--managed"] if managed else []) + (["--tunnel-choice", "on"] if managed and tunnel_choice else [])
        with self.lock:
            r = subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._app_env())
            self.save_fleet()
        if r.returncode != 0:
            raise util.failed(r.stderr or r.stdout, "the desktop was not added")
        self.audit(user, "added the %s %s%s" % ("managed desktop" if managed else "desktop", name,
                                                   " with its VPN" if vpn else ""))
        return self.client_invite(name, user, both=True)

    def remove_computer(self, name, user="admin"):
        """A person's computer out of the network (`kiwi-server client remove`): its reports are refused
        from now on, and its place on the VPN goes. Returns where that one stays, in a sentence, or "": a master did not
        answer, and Remove again (remove_device) takes it off there."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if name not in self._client_keys():
            raise KiwiError("no desktop called %s" % name)
        with self.lock:
            self._codes_gone(name)      # (a stick in a drawer would enrol the next desktop of its name)
            r = subprocess.run(list(self.kiwi) + ["client", "remove", self.fleet_path, name], capture_output=True, text=True,
                               stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._app_env(names=True))
            self.save_fleet()
        if r.returncode != 0:
            raise util.failed(r.stderr or r.stdout, "the desktop was not removed")
        self._forget_reports([name], desktops=True)
        try:                        # its install media: a code that is dead, and the LUKS password of a desktop that is gone
            self._drop_media(name)
        except OSError as e:
            util.warn("control: the install media of the removed desktop %s stay until the control node restarts: %s" % (name, e))
        self.audit(user, "removed the desktop %s" % name)
        if "vpn-place-kept" not in util.said(r.stderr).names:
            return ""
        on = self.left_on(name)
        return "Removed, but %s is still on the VPN%s. Remove again takes it off there" % (name, " of " + " and ".join(on) if on else "")

    def set_computer_kind(self, name, managed, user="admin"):
        """A person's computer as a managed desktop (a company's: its people log in with the network's
        accounts and are no admins on it), or as its person's own. Its next profile brings it."""
        self.set_computer(name, user=user, managed=managed)

    def set_computer(self, name, user="admin", **changes):
        """A desktop's settings (machtable.desk_settings: managed, tunnel, choice, rings, apps, auto), checked, into the
        network's file. Its next profile brings them."""
        from . import fleettext, machtable
        import yaml
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        with self.lock:
            path = os.path.realpath(self.fleet_path)
            before = util.read_text(path)
            data = yaml.safe_load(before) or {}
            raw = data.get("clients") or {}
            if not isinstance(raw, dict) or name not in raw:
                raise KiwiError("no desktop called %s" % name)
            block = machtable.desk_settings(raw[name] if isinstance(raw[name], dict) else {},
                                            network_rings=machtable.rings_of(data), **changes)
            text = fleettext.put(before, ["clients", name], block)
            if text is None:
                raise KiwiError("the fleet file could not be changed in place: change clients: %s by hand" % name)
            util.write_text(path, text, 0o600)
            self.save_fleet()
        if "rings" in changes:
            self._settle_tang()
        self.audit(user, "changed the settings of the desktop %s" % name)

    def desk_settings_now(self, name):
        """A desktop's settings as its Settings show them: {managed, tunnel, tunnel_choice, rings, apps, auto_connect}
        (`tunnel` "" on a desktop that is not managed: its person picks it), and the network's Tang servers it can be bound to."""
        from . import clientagent, machtable
        import yaml
        data = yaml.safe_load(util.read_text(os.path.realpath(self.fleet_path))) or {}
        raw = data.get("clients") or {}
        if not isinstance(raw, dict) or name not in raw:
            raise KiwiError("no desktop called %s" % name)
        block = raw[name] if isinstance(raw[name], dict) else {}
        managed = block.get("kind") == "managed"
        un = block.get("unlock") if isinstance(block.get("unlock"), dict) else {}
        tunnel, choice = clientagent.tunnel_shown(block) or ("", False)
        return {"settings": {"managed": managed, "tunnel": tunnel, "tunnel_choice": choice,
                             "rings": [str(r) for r in un.get("rings") or []], "apps": clientagent.app_ids(block.get("apps")) if managed else [],
                             "auto_connect": clientagent.auto_connect(block)},
                "rings": machtable.rings_of(data)}

    def _invites_path(self):
        return os.path.join(self.run, "client-invites.json")

    def _codes_gone(self, name):
        """The enrolment codes of a desktop that is removed: spent, by hand and on its install media alike."""
        with self._orders_lock:
            try:
                held = json.loads(util.read_text(self._invites_path()))
            except (OSError, ValueError):
                return
            left = {k: v for k, v in held.items() if not isinstance(v, dict) or v.get("name") != name}
            if left != held:
                util.write_text(self._invites_path(), json.dumps(left) + "\n", 0o600)

    @staticmethod
    def _seed_of_codes(fleet):
        """What an enrolment code is made with: the seed of now. A code from before a rotation of the service secrets is good
        for nothing (a stick in a drawer enrols no desktop after it), however it ends; "" for a network without a seed."""
        return fleet.seed_id() if fleet.has_seed() else ""

    def client_invite(self, name, user="admin", hours=None, both=False, media=False):
        """The command a person runs on the computer, once, within a day (`hours`: up to two weeks,
        for install media that lies around a while): it fetches the agent with a one-time key from this
        page, checked against the network's CA, which the command carries. `media`: the code goes onto install media. A
        desktop has one code of each kind: one made by hand leaves the one on its stick good, until either is used."""
        import base64
        from . import clientagent, config, machineagent
        if name not in self._client_keys():
            raise KiwiError("no desktop called %s" % name)
        fleet = config.Fleet.load(self.fleet_path)
        url = machineagent.url(fleet, self._modules())
        ca = fleet.resolve_path("secrets/ca/kiwiCA.pem")
        if not url or not os.path.isfile(ca):
            raise KiwiError("the network has no control page address or no CA yet")
        # the join code (clientagent.new_code): kept here as sums only. Its own sum finds it again when
        # it is used; `id` and `mac` are what proves this page's CA to the computer that holds the code
        code = clientagent.new_code()
        with self._orders_lock:
            try:
                held = json.loads(util.read_text(self._invites_path()))
            except (OSError, ValueError):
                held = {}
            now, seed = int(self.clock()), self._seed_of_codes(fleet)
            held = {k: v for k, v in held.items() if v.get("until", 0) > now and v.get("seed") == seed
                    and (v.get("name"), bool(v.get("media"))) != (name, media)}
            hours = max(1, min(int(hours or self.INVITE_HOURS), 14 * 24))
            held[hashlib.sha256(clientagent.plain_code(code).encode()).hexdigest()] = {
                "name": name, "until": now + hours * 3600, **({"media": True} if media else {}), "id": clientagent.code_id(code),
                "mac": clientagent.code_mac(code, util.read_bytes(ca)), "seed": seed}
            util.write_text(self._invites_path(), json.dumps(held) + "\n", 0o600)
        self.audit(user, "made the enrolment code of the desktop %s (one use, %d hours)" % (name, hours))
        if not (self._client_keys().get(name) or {}).get("public"):
            self.client_at(name, url, enrolled=False)
        command = clientagent.join_command(url, code, base64.b64encode(util.read_bytes(ca)).decode())
        # `both`: (the command for a terminal, the link, the join code as the page shows it), all for the
        # same one-time code. The page and the app show the code; the command is the CLI's
        return (command, clientagent.join_link(url, code, util.read_bytes(ca)), clientagent.join_code(url, code)) if both else command

    def client_code_ca(self, code_id):
        """(the network's CA, its sum made with the join code) for the computer that holds that code:
        the start of a join by code. The computer checks the sum with its code and trusts the CA then;
        nobody else can make that sum. None for a code this page does not know, or one that is too old."""
        if self.locked() or not re.fullmatch(r"[0-9a-f]{32}", code_id or ""):
            return None
        with self._orders_lock:
            try:
                held = json.loads(util.read_text(self._invites_path()))
            except (OSError, ValueError):
                return None
        got = next((v for v in held.values() if util.same_mark(v.get("id"), code_id)), None)
        ca = self.client_ca(got) if got else None
        if not got or got.get("until", 0) < self.clock() or not ca or not got.get("mac"):
            return None
        return ca, got["mac"]

    def client_ca(self, code=None):
        """The network's CA certificate (public): the start of a join by link, checked against its sum. With `code` (its
        entry in client-invites.json) None when that code is from before a rotation of the service secrets."""
        from . import config
        fleet = config.Fleet.load(self.fleet_path)
        if code is not None and code.get("seed") != self._seed_of_codes(fleet):
            return None
        path = fleet.resolve_path("secrets/ca/kiwiCA.pem")
        return util.read_bytes(path) if os.path.isfile(path) else None

    def client_join(self, code):
        """The install script for the computer whose one-time code this is; the code is spent. None when it is unknown, spent
        or too old. The script brings a one-time key, good for a day, with which the computer registers the signing key it
        makes (client_enrol): until then the one it had before counts."""
        from . import clientagent, config, machineagent
        if self.locked() or not code:
            return None
        self._can_change()          # (before the code is spent)
        code = clientagent.plain_code(code) or code     # however it was typed
        digest = hashlib.sha256(code.encode()).hexdigest()
        fleet = config.Fleet.load(self.fleet_path)
        seed = self._seed_of_codes(fleet)
        with self._orders_lock:
            try:
                held = json.loads(util.read_text(self._invites_path()))
            except (OSError, ValueError):
                return None
            got = held.pop(digest, None)
            if got and (got.get("until", 0) < self.clock() or got.get("seed") != seed):
                got = None
            if got:
                # it is in now: a second code of it, on a stick say, would only let somebody else in. (Only a code that
                # is still good spends the others: an old one spent the good code on the stick with it, the outside
                # review of 20 Dec 2026, L3)
                held = {k: v for k, v in held.items() if v.get("name") != got.get("name")}
            util.write_text(self._invites_path(), json.dumps(held) + "\n", 0o600)
        if not got:
            return None
        name = got["name"]
        if name not in clientagent.names(fleet):
            return None
        self.audit("control", "the desktop %s fetched Kiwi Agent" % name)
        # whatever install media it has here carry a code that is used up with this: nobody can use them again, and they fill the
        # control node's memory (1.2 GB of a machine's 2, 17 Dec 2026)
        if self.media(name):
            try:
                self._drop_media(name)
                self.audit("control", "the install media of the desktop %s removed: their code is used up" % name)
            except OSError:
                pass
        url, ca = machineagent.url(fleet, self._modules()), util.read_text(fleet.resolve_path("secrets/ca/kiwiCA.pem"))
        self._answers_ready(fleet)
        script = clientagent.join_script(fleet, name, url, ca, clientagent.enrol_begin(fleet, name, int(self.clock()) + self.INVITE_HOURS * 3600))
        self._sync_store()       # (a control node that starts again in between still knows it)
        return script

    def _accounts_url(self, fleet):
        """Where the network's accounts are (the machine with the accounts module), or None."""
        from . import names as namesmod
        for h in fleet.hosts.values():
            if "accounts" in ((h.cfg.get(h.role) or {}).get("modules") or []) or "accounts" in (h.modules or []):
                try:
                    got = namesmod.name_of(fleet, h, "accounts", self._modules())
                except Exception:           # names not known here: the module's own default
                    got = None
                return "https://%s" % (got or "id." + h.hostname)
        return None

    def _modules(self):
        from . import modules as modmod
        return modmod.discover()

    def clients(self):
        """The fleet's clients with their last report, and the machine whose box each one runs on."""
        from . import clientagent, config
        fleet = config.Fleet.load(self.fleet_path)
        return clientagent.rows(self.reports_dir, clientagent.names(fleet), boxes=self._boxes(fleet), now=self.clock())

    def _boxes(self, fleet):
        """{the sum of a box: the machine of the fleet that runs on it}, from each machine's last report,
        however old: a pentest SSD booted on the workstation is on lemonaide's box while lemonaide is off."""
        out = {}
        for name in fleet.hosts:
            try:
                text = util.read_text(os.path.join(self.reports_dir, name + ".txt"))
            except OSError:
                continue
            for line in text.splitlines():
                if line.startswith("box="):
                    out[line[4:].strip()] = name
        return out

    # ---- netboot (docs/design/local-first.md, 2): installers wait here, in RAM, for their netboot node -------
    @property
    def netboot_dir(self):
        return os.path.join(self.run, "netboot")

    @property
    def netboot_book(self):
        """On disk: what waits where (no secret), so that a restart of this control node loses nothing in silence."""
        return os.path.join(self.dir, "netboot")

    def _netboot_nodes(self):
        return {h["name"] for h in (self.fleet_info() or {}).get("hosts") or [] if "netboot" in (h.get("modules") or [])}

    def _netboot_said(self, node, rec, what):
        host, mac = rec.get("name") or "?", rec.get("mac") or "?"
        if what in ("again", "refused"):
            # somebody asked for a machine's own install file: after it went, or with another MAC (the scan of 20 Dec
            # 2026). In the audit log by a fixed name (odd: a closed Kiwi says it), with the address that asked
            self.audit("control", "install file asked for again" if what == "again" else "install file refused to another device",
                       host=host, hosts=[h for h in (host, node) if h and h != "?"][:1 if host == node else 2],
                       address=rec.get("peer") or "", mac=mac)
            util.warn("control: %s's install file (%s) was asked for %s from %s" % (
                host, mac, "again after it went" if what == "again" else "by another device", rec.get("peer") or "?"))
            return
        text = {
            "held": "%s holds %s's installer (%s): %s installs itself at its next network boot" % (node, host, mac, host),
            "fetched": "%s fetched its installer from %s (%s): it installs itself" % (host, node, mac),
            "gone": "%s no longer holds %s's installer (%s): its netboot app restarted, or its time ran out. %s waits for "
                    "no reinstall: start it again" % (node, host, mac, host),
            "failed": "%s could not take %s's installer (%s): %s. %s waits for no reinstall: start it again once that is "
                      "fixed" % (node, host, mac, rec.get("why") or "?", host),
            "expired": "%s's installer (%s) is gone: its time ran out before it started from the network" % (host, mac),
            "lost": "this control node restarted before %s fetched %s's installer (%s): it is lost and %s waits for no "
                    "reinstall: start it again" % (rec.get("via") or "its netboot node", host, mac, host),
        }[what]
        # on the machine's page (its history) and on its netboot node's
        self.audit("control", text, host=host, hosts=sorted({h for h in (rec.get("name"), node) if h and h != "?"}))
        if what in ("lost", "gone", "failed"):
            util.warn("control: " + text)
        if host != "?":
            self._netboot_note(host, what, rec, node)

    @property
    def _netboot_said_path(self):
        """On disk: the control node's last word of each machine's reinstall (netboot.said_entry), no secret."""
        return os.path.join(self.dir, "netboot-said.json")

    def _netboot_said_now(self):
        try:
            data = json.loads(util.read_text(self._netboot_said_path))
        except (OSError, ValueError):
            return {}
        return {k: v for k, v in data.items() if isinstance(v, dict)} if isinstance(data, dict) else {}

    def _netboot_note(self, host, what, rec, node):
        from . import netboot as netbootmod
        with self._netboot_lock:
            said = self._netboot_said_now()
            said[host] = netbootmod.said_entry(what, rec, node, self.clock)
            old = self.clock() - 2 * netbootmod.HOURS * 3600
            said = {k: v for k, v in said.items() if float(v.get("t") or 0) >= old}     # a day after its time: gone
            util.write_text(self._netboot_said_path, json.dumps(said, sort_keys=True) + "\n", 0o600)

    def netboot_states(self, jobs=None):
        """{machine: {state, until, node, mac, why, at, job}}: the machines whose reinstall over the network is under
        way or just ended (netboot.states); the others: none. Cheap: no fleet file is read, nothing asked."""
        from . import netboot as netbootmod

        def job_said(jid):          # the job's reason: its log's last line (the CLI's error), in words
            return str(util.failed(self.log(jid)[0], ""))
        try:
            jobs = self.jobs(40) if jobs is None else jobs
        except (OSError, ValueError):
            jobs = []
        return netbootmod.states(netbootmod.booked(self.netboot_book, self.clock), self._netboot_said_now(), jobs,
                                 self.clock, job_said)

    def netboot_state(self, name):
        """A machine's reinstall over the network, for its page and Kiwi (GET /api/machines/NAME/netboot): what
        netboot_states says (state none when nothing) and whether a reinstall can be asked for as things are: `can`,
        `cant_line` (its few words, for its ⋮) and `cant_why` (the CLI's reason: no netboot node at its site, a netboot node whose disk is not encrypted and bound
        to Tang servers, no MAC address known, the machine is the netboot node itself ...). `node` and `mac`: the
        ones a reinstall would use, while nothing is under way. NamedError no-such-machine; KiwiError: the store is
        closed."""
        from . import config, facts, netboot as netbootmod
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if not HOST.match(name or ""):
            raise util.NamedError("no-such-machine", "not a machine's name: %r" % name)
        info = self.fleet_info() or {}
        mods = {h.get("name"): list(h.get("modules") or []) for h in info.get("hosts") or []}
        try:
            fleet = config.Fleet.load(self.fleet_path)
        except (KiwiError, OSError, ValueError) as e:
            raise KiwiError("the fleet file could not be read: %s" % e)
        host = fleet.hosts.get(name)
        if host is None or name not in mods:
            raise util.NamedError("no-such-machine", "there is no machine called %s" % name)
        row = dict(self.netboot_states().get(name) or {"state": "none", "until": None, "node": None, "mac": None,
                                                         "why": None, "at": None, "job": None})

        def said(node):             # what the netboot node said of its disk and swap in its last report
            try:
                seen = facts.parse(util.read_text(os.path.join(self.reports_dir, node.name + ".txt")))
            except (OSError, ValueError):
                seen = {}
            return seen.get("encryption") or "", seen.get("swap") or ""
        cant = line = None
        if name == os.environ.get("KIWI_CONTROL_HOST"):
            cant = ("%s runs this control node: reinstalling it would wipe the network data it keeps while the job runs "
                    "on it" % name)
            line = "It runs the control node"
        else:
            try:
                node, mac = netbootmod.check(fleet, host, lambda h: mods.get(h.name) or [], said=said)
                row.update(node=row["node"] or node.name, mac=row["mac"] or mac)
            except KiwiError as e:
                cant, line = getattr(e, "cli", None) or str(e), getattr(e, "page", None)
        return dict(row, can=cant is None, cant_why=cant, cant_line=line)

    def netboot_request(self, name, user, restart=False, hours=None):
        """Reinstall it over the network, as the CLI does with a control node: a netboot job (its installer made here,
        fetched by its netboot node). The job's id. KiwiError with the reason it cannot (NamedError
        cannot-netboot: as things are)."""
        from . import netboot as netbootmod
        hours = netbootmod.hours_of(netbootmod.HOURS if hours is None else hours)
        st = self.netboot_state(name)
        if not st["can"]:
            raise util.NamedError("cannot-netboot", st["cant_why"])
        busy = next((j for j in self.jobs(40) if j.get("action") == "netboot" and j.get("hosts") == [name]
                     and j.get("state") in ("waiting", "running") and netbootmod.job_what(j) == "reinstall"), None)
        if busy:
            raise util.NamedError("cannot-netboot", "%s: its installer is being made already (job %s)" % (name, busy["id"]))
        return self.start("netboot", [name], user=user, at="%g" % hours, module="restart" if restart else "")

    def netboot_cancel(self, name, user):
        """It waits for no reinstall: a netboot job with cancel (the netboot node drops its installer with its next
        report, a BootNext is taken back). The job's id; NamedError nothing-waits when nothing waits."""
        st = self.netboot_state(name)
        if st["state"] not in ("waiting", "held", "failed"):
            raise util.NamedError("nothing-waits", "%s waits for no reinstall" % name)
        return self.start("netboot", [name], user=user, module="cancel")

    def netboot_sweep(self):
        """Past their time, or lost by a restart of this control node: said in the audit log, gone from here."""
        from . import netboot as netbootmod
        with self._netboot_lock:
            over = netbootmod.sweep(self.netboot_dir, self.netboot_book, self.clock, since=self._netboot_since)
        for _mac, rec, what in over:
            self._netboot_said(rec.get("via") or "?", rec, what)

    def netboot_answer(self, name, body):
        """For a netboot node whose report was just taken: what it said of the installers it holds (held: gone from
        here; fetched by its machine: over), and the line that names what it is to hold now."""
        from . import netboot as netbootmod
        if name not in self._netboot_nodes():
            return []
        self.netboot_sweep()
        with self._netboot_lock:
            events, drops = netbootmod.told(self.netboot_dir, self.netboot_book, name, body, self.clock)
        for _mac, rec, what in events:
            self._netboot_said(name, rec, what)
        key = self._agent_keys().get(name)
        return [netbootmod.answer_line(key, name, self.netboot_book, drops, self.clock)] if key else []

    def netboot_fetch(self, name, when, sign, mac):
        """(the installer sealed for the netboot node that asks, its signature), or (None, why not). Only to a
        machine that runs the netboot app and whose disk is encrypted and bound to Tang servers, by the network
        and by its own last report (netboot.holder_refusal)."""
        from . import config, facts, machineagent as agent, netboot as netbootmod, pieces
        if self.locked():
            return None, "the control node's secret store is closed"
        if not HOST.match(name or "") or not netbootmod.MAC.match(mac or ""):
            return None, "no such machine"
        key = self._agent_keys().get(name)
        if not key:
            return None, "no such machine"
        why = agent.check_netboot_fetch(key, name, when, sign, mac, self.clock())
        if why:
            return None, why
        if name not in self._netboot_nodes():
            return None, "%s does not run the netboot app" % name
        try:
            host = config.Fleet.load(self.fleet_path).hosts.get(name)
            seen = facts.parse(util.read_text(os.path.join(self.reports_dir, name + ".txt")))
        except (KiwiError, OSError, ValueError):
            host, seen = None, {}
        if host is None:
            return None, "no such machine"
        why = netbootmod.holder_refusal(host, seen.get("encryption") or "", seen.get("swap") or "")
        if why:
            return None, why
        data = netbootmod.fetch(self.netboot_dir, self.netboot_book, name, mac, self.clock)
        if data is None:
            return None, "no installer for %s here" % mac
        blob = pieces.seal(key, data)
        return (blob, pieces.signature(key, blob)), None

    # ---- orders for the machines' agents (docs/design/scale.md, "Takes orders") ----------------
    # A person asks (POST /api/orders); the machine's agent gets the order with the answer to its
    # next report, signed with its own key, runs it, and says what came of it in the report after.
    @property
    def orders_path(self):
        return os.path.join(self.run, "orders.json")

    def _orders(self, strict=False):
        try:
            got = json.loads(util.read_text(self.orders_path))
            if not isinstance(got, list):
                raise ValueError("the list of jobs is unreadable")
            return got
        except FileNotFoundError:
            return []
        except (OSError, ValueError):
            if strict:
                raise KiwiError("The list of jobs could not be read. No jobs were changed.")
            return []

    def _keep_orders(self, orders):
        """What still waits stays, however many there are; of what is over, the last 500."""
        os.makedirs(self.run, mode=0o700, exist_ok=True)
        over = [o for o in orders if not self._still(o)]
        drop = {id(o) for o in over[:-500]}
        util.write_text(self.orders_path, json.dumps([o for o in orders if id(o) not in drop], indent=1) + "\n", 0o600)

    def _still(self, o):
        from . import machineagent as agent
        return "done" not in o and o.get("state") in ("waiting", "sent") and self.clock() - int(o.get("at") or 0) <= agent.ORDER_AGE

    def order(self, host, what, target="", user="control"):
        """An order for a machine's agent: restart, start or stop one of its services, or update.
        Returns the order. Its agent takes it within a minute; one not taken in ORDER_AGE is gone."""
        from . import clientagent, machineagent as agent
        if self.locked():
            raise KiwiError("the control node's secret store is closed")
        client = bool(HOST.match(host or "")) and host not in self._agent_keys() and host in self._client_keys()
        if not client and (not HOST.match(host or "") or host not in self._agent_keys()):
            raise KiwiError("no such machine: %s" % host)
        kinds = clientagent.ORDERS if client else agent.ORDERS
        if what not in kinds:
            raise KiwiError("%s takes %s, not %r" % ("Kiwi Agent" if client else "a machine agent", ", ".join(kinds), what))
        if client and what == "restart" and not self.desk_settings_now(host)["settings"]["managed"]:
            raise KiwiError("%s is no managed desktop: its person restarts it" % host)
        if client and what == "enforce" and not self.desk_settings_now(host)["settings"]["managed"]:
            raise KiwiError("%s is no managed desktop: its kill switch is its person's" % host)
        target = "-" if client or what in ("update", "held", "again") else str(target or "")
        if what == "answer":            # to what its pieces stopped with (applyask.py): one form, and its own apps alone
            target = applyask.spec(self._answers_of([host], target))
            if not target:
                raise KiwiError("which answer? without-backup:APP, data-from:APP:docker or data-from:APP:podman")
            if not applyask.fits(self.asked_by(host), applyask.parse(target)):
                raise KiwiError("%s does not ask this any more." % host)
        elif target != "-" and not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,80}$", target):
            raise KiwiError("which container? (one of the machine's, like kn-vault)")
        if not client and what in ("start", "restart"):         # (as `kiwi-server service` refuses it)
            from . import fleetstate, partstandby
            for machine, part, rec in partstandby.takes(fleetstate.read(self.fleet_dir)):
                if machine == host and target in (rec.get("units") or []):
                    raise KiwiError("%s went to %s: it does not start on %s" % (part, rec.get("to"), host))
        o = {"id": "%x-%s" % (int(self.clock()), pysecrets.token_hex(4)), "host": host, "what": what, "target": target,
             "at": int(self.clock()), "by": str(user)[:64], "state": "waiting"}
        if client:
            o["client"] = True
        with self._orders_lock:
            self._keep_orders(self._orders(strict=True) + [o])
        if what == "answer":
            self.audit(user, "answered the apply of %s: %s" % (host, applyask.said(applyask.parse(target))), host=host)
            return o
        self.audit(user, "asked %s on %s to %s%s" % ("Kiwi Agent" if client else "the machine agent", host, what, "" if target == "-" else " " + target), host=host)
        return o

    def _answers_of(self, hosts, spec):
        """The answers in `spec` (applyask.py), each of an app that one of these machines has, and one alone."""
        given = applyask.parse(spec)
        if applyask.apps(given):
            modules = {h["name"]: h.get("modules") for h in (self.fleet_info() or {}).get("hosts") or [] if h.get("name") in hosts}
            for name in hosts:
                if name not in modules:
                    raise KiwiError("no such machine: %s" % name)
            applyask.shared_out(given, modules)
        return given

    def asked_by(self, host):
        """What the last apply of a machine asked (applyask.read), as its last report says it; None for nothing. The last look counts
        where no agent reports, or one from before 13, which does not say it: an apply that stopped did not bring the new one."""
        asks = None
        with contextlib.suppress(OSError, ValueError):
            text = util.read_text(os.path.join(self.reports_dir, host + ".txt"))
            asks = applyask.raw_read(text)
            if any(int(n) >= 13 for n in re.findall(r"^kiwi-engine agent (\d{1,4})$", text, re.M)):
                return asks
        row = next((h for h in (self.status() or {}).get("hosts") or [] if h.get("host") == host), None) or {}
        return asks or (row.get("facts") or {}).get("asks")

    def answer_apply(self, host, spec, user="admin"):
        """A person's answer to what the last apply of `host` asked: one more apply with it, for this machine alone. {order} where
        its machine agent's own apply asked, else {job}."""
        if not HOST.match(host or ""):
            raise KiwiError("no such machine: %s" % host)
        given, asks = applyask.parse(spec), self.asked_by(host)
        if not applyask.fits(asks, given):
            raise KiwiError("%s does not ask this any more." % host)
        spec = applyask.spec(applyask.full(asks, given))
        if asks["by"] == "agent":
            return {"order": self.order(host, "answer", spec, user=user)["id"]}
        return {"job": self.start("apply", [host], user=user, module=spec)}

    def orders(self, host=None):
        """The orders of the last hours, newest last; of one machine when `host` is given. One that
        waits longer than an agent takes it counts as gone (an agent too old for orders never asks)."""
        from . import machineagent as agent
        now, out = int(self.clock()), []
        for o in self._orders():
            if host is not None and o.get("host") != host:
                continue
            if "done" not in o and o.get("state") in ("waiting", "sent") and now - int(o.get("at") or 0) > agent.ORDER_AGE:
                o = dict(o, state="gone", said="%s did not take it within %d minutes" % (
                    "Kiwi Agent" if o.get("client") else "its machine agent", agent.ORDER_AGE // 60))
            out.append(o)
        return out

    def skip_updates(self, name, on, user):
        """One more maintenance window, or Undo. A machine that is off gets it on its next report."""
        from . import config
        if self.locked():
            raise KiwiError("The secret store is closed.")
        if self.charge.over is not None:
            raise util.NamedError("not-in-charge", self.charge.holds())
        host = config.Fleet.load(self.fleet_path).hosts.get(name)
        if host is None:
            raise KiwiError("There is no machine of that name.")
        with self.skips.press:                  # one press after the other: each puts back only what it found itself
            if on:
                before = self.skips.current(self.clock()).get(name)
                until = self.skips.skip(host, self.clock())
                if self._updates_now(name):     # (a restart may be a moment away: too late for this window)
                    self.skips.put(name, before)
                    raise KiwiError("%s is updating now." % name)
            else:
                self.skips.forget(name)
                until = 0
        if on:
            self.audit(user, "skipped a maintenance window", hosts=[name], until=until)
        else:
            self.audit(user, "undid the update skip", hosts=[name])
        return {"machine": name, "until": until}

    def _updates_now(self, name):
        """Is an update that nobody asked for at this machine at the moment? (A self-update from the moment it has its turn:
        _run_job writes that down first, then looks at the skips. A person's update that waited runs as `control` too.)"""
        for jid in list(self._working):
            job = self.job(jid) or {}
            ask = job.get("ask") or {}
            if job.get("user") == "control" and job.get("action") == "rotate-wireguard" and ask.get("at") == "switch" and ask.get("module") == name:
                return True                     # (a master's new WireGuard key: it waits for a window too)
            if job.get("user") != "control" or name not in (job.get("hosts") or []):
                continue
            if job["action"] == "self-update" or job["action"] == "update" and (
                    job.get("network_update") or job.get("until") or job.get("keep_skips")) and any(
                    s["name"] == name and s["state"] == "running" for s in self.summary(job)["steps"]):
                return True
        return False

    def update_windows(self, info):
        """For the page, the phone and Kiwi Server. The report alone says what the machine has taken."""
        now = self.clock()
        wanted = self.skips.current(now)
        out = {}
        for h in (info or {}).get("hosts") or []:
            name = h["name"]
            record = wanted.get(name, {})
            opening, more = updateskip.openings(h.get("updates"), h.get("timezone"), now, record)
            if opening is None:
                continue
            held = self._skip_reported.get(name, 0)
            if not updateskip.active(held, now):
                held = 0
            until = record.get("until", 0)
            out[name] = {"updates_next": opening, "updates_skipped": bool(held), "updates_skip_full": more is None,
                         "updates_until": until, "updates_reported": held, "updates_pending": until != held}
        return out

    def _skip_line(self, name, body):
        from . import machineagent, pieces
        now = int(self.clock())
        until = self.skips.current(now).get(name, {}).get("until", 0)
        if not until and not pieces.said(body).get("updates_skip"):
            return None
        key = None if self.charge.holds() or self.restored() is not None else self._agent_keys().get(name)
        if not key:             # (another control node may know better: one that is back, or a restored one)
            return None
        sign = machineagent.skip_signature(key, name, until, now)
        return "updates-skip %d %d %s" % (until, now, sign)

    def answer(self, name, body):
        """What a machine's agent is told after its report was taken (report() gave None): the
        lines of its orders. Nothing for a last report: the machine goes down."""
        if body.startswith(b"kiwi-last "):
            return []
        try:
            out = self._orders_out(name, body)
            skip = self._skip_line(name, body)
            if skip:
                out.append(skip)
        except (KiwiError, OSError, ValueError) as e:
            util.warn("control: the jobs for %s: %s" % (name, e))
            return None             # the machine drops its results when we answer
        try:
            out += self.standby_answer(name, body)
        except (KiwiError, OSError, ValueError) as e:
            util.warn("control: the apps of %s that wait: %s" % (name, e))
        try:
            out += self.netboot_answer(name, body)
        except (KiwiError, OSError, ValueError) as e:
            util.warn("control: the installers for %s: %s" % (name, e))
        return out

    def _orders_out(self, name, body, client=False, key=None):
        """For a machine (or a person's computer) whose report was just taken: what came of its
        orders (the report's kiwi-done lines) is kept, and the lines of what waits for it are
        returned, signed."""
        from . import clientagent, machineagent as agent
        done = {oid: (rc, said) for oid, rc, said in agent.done_lines(body)}
        now = int(self.clock())
        lines, told = [], []
        with self._orders_lock:
            orders = self._orders(strict=bool(done))
            for o in orders:
                if o.get("host") != name or bool(o.get("client")) != client:
                    continue
                if "done" in o:
                    continue
                update = not client and o["what"] == "update"
                if o["id"] in done and o.get("state") in ("waiting", "sent", "gone"):
                    rc, said = done[o["id"]]
                    state = "ok" if rc == 0 else "failed"
                    if update:
                        from . import jobsummary
                        if said.startswith("images: "):
                            said = ". ".join(jobsummary.image_waits(said))
                            if rc == 0 and said:
                                state = "waiting"
                        if rc == 75:
                            state = "waiting"
                            said = jobsummary.AGAIN + (" " + said if said else "")
                    o.update(state=state, rc=rc, said=said[:140] if update else said[:200], done=now)
                    told.append(o)
                elif o.get("state") in ("waiting", "sent") and now - o["at"] > agent.ORDER_AGE:
                    o.update(state="gone", said="%s did not take it within %d minutes" % (
                        "Kiwi Agent" if client else "its machine agent", agent.ORDER_AGE // 60))
                    told.append(o)
                elif o.get("state") == "waiting":
                    o["state"] = "sent"
                    lines.append(o)
                elif o.get("state") == "sent" and now - o.get("sent", now) > 120:
                    lines.append(o)         # its answer got lost: sent again (the agent runs an id once)
                if o in lines:
                    o["sent"] = now
            # A restart can lose the order in RAM. Record its result before the agent discards it.
            missing = done.keys() - {o["id"] for o in orders if o.get("host") == name and bool(o.get("client")) == client}
            for oid in missing:
                rc, said = done[oid]
                orders.append(dict(id=oid, host=name, client=client, what="job", target="-", at=now, done=now,
                                   state="failed" if rc else "ok", rc=rc, said=said[:200]))
            if lines or told or missing:
                self._keep_orders(orders)
        for o in told:
            self.audit("control", "%s's %s: %s%s %s%s" % (
                name, "Kiwi Agent" if client else "machine agent", o["what"], "" if o["target"] == "-" else " " + o["target"],
                {"ok": "done", "failed": "failed", "gone": "not taken", "waiting": "unfinished"}[o["state"]], (": " + o["said"]) if o.get("said") else ""),
                host=name)
        if not lines:
            return []
        def sign(*order):
            if client:
                return self.answers.sign(key, clientagent.order_text(name, *order))
            return agent.order_signature(self._agent_keys().get(name), name, *order)
        return ["order %s %s %s %s %s" % (o["id"], o["what"], o["target"], o["at"], sign(o["id"], o["what"], o["target"], o["at"]))
                for o in lines]

    # ---- install media's own key: taken once, for the first contact (machineagent.first_key) --------------------
    MEDIA_KEPT = 400 * 86400        # seconds install media count from when they were made (their id says it); then refused
    MEDIA_TRIES = 12                # first contacts a minute from one address, at most
    MEDIA_RUNNING = 600             # seconds: media used while the machine reported with its own key that recently: said

    @property
    def _media_path(self):
        """On disk: {"ids": {media id: {host, made, boot, at, address, waiting, done, refused, said}}, "settled": {machine: when
        the newest media it took its key with were made}}. No secret."""
        return os.path.join(self.dir, "media-keys.json")

    def _media_now(self):
        try:
            data = json.loads(util.read_text(self._media_path))
        except (OSError, ValueError):
            data = {}
        ids, settled = (data.get("ids"), data.get("settled")) if isinstance(data, dict) else ({}, {})
        ids = {k: v for k, v in ids.items() if isinstance(v, dict)} if isinstance(ids, dict) else {}
        settled = {k: v for k, v in settled.items() if isinstance(v, (int, float))} if isinstance(settled, dict) else {}
        return ids, settled

    def _media_keep(self, ids, settled):
        old = self.clock() - self.MEDIA_KEPT
        ids = {k: v for k, v in ids.items() if float(v.get("made") or 0) >= old}      # older ones are refused by their age
        util.write_text(self._media_path, json.dumps({"ids": ids, "settled": settled}, sort_keys=True) + "\n", 0o600)
        self._media_open = {v.get("host") for v in ids.values() if not v.get("waiting") and not v.get("done") and not v.get("refused")}

    def _media_settled(self, name):
        """A report signed with the machine's own key: it has its key, its media's first contact is over, and media made
        before the newest ones it took its key with count no more for it."""
        with self._media_lock:
            ids, settled = self._media_now()
            for v in ids.values():
                if v.get("host") == name and not v.get("waiting") and not v.get("refused") and not v.get("done"):
                    v["done"] = True
                    settled[name] = max(int(settled.get(name) or 0), int(v.get("made") or 0))
            self._media_keep(ids, settled)

    def _media_refused(self, ids, media, rec, what, address):
        """A use of install media that is not let through: said once for these media (the audit log, odd), never again
        at the agent's next minute."""
        if not rec.get("said"):
            rec["said"] = True
            name = rec.get("host") or "?"
            self.audit("control", what, host=name, hosts=[name], address=address or "", media=rec.get("media") or "")
            util.warn("control: %s's install media: %s%s" % (name, what, " (from %s)" % address if address else ""))
        ids[rec.get("media")] = rec

    def first_try(self, address, desktop=False):
        """First contacts per address, counted apart so an enrolment never holds up install media."""
        now = self.clock()
        who = ("desktop", address) if desktop else address
        with self._media_lock:
            tries = [t for t in self._media_tries.get(who, []) if now - t < 60]
            if len(tries) >= self.MEDIA_TRIES:
                return False
            self._media_tries[who] = tries + [now]
            if len(self._media_tries) > 1000:
                self._media_tries = {a: ts for a, ts in self._media_tries.items() if ts and now - ts[-1] < 60}
            return True

    def first_key(self, name, when, boot, media, sign, address=""):
        """A machine from bare install media asks for its own key with the media's (machineagent.first_key): (the
        line that answers it, None) or (None, why not). Each media's key is taken once: again for the same start of
        the same machine while it has not reported with its own key yet (its answer went missing), never after that
        or for another start. Media made before the newest ones the machine took its key with, or more than MEDIA_KEPT
        ago (their id begins with the time they were made), are refused too. Each refused media are said once (odd); so
        are media used while the machine reported with its own key a moment ago."""
        from . import config, machineagent as agent
        if self.locked():
            return None, "the control node is locked"
        if not HOST.match(name or "") or not agent.MEDIA_ID.match(media or "") or not re.match(r"^[0-9a-f-]{8,64}$", boot or ""):
            return None, "no such machine"
        now = self.clock()
        if not self.first_try(address):
            return None, "too many tries from here: again in a minute"
        try:
            if name not in self._agent_keys():
                return None, "not signed with its install media's key"
            fleet = config.Fleet.load(self.fleet_path)
        except (KiwiError, OSError, ValueError) as e:
            return None, "the fleet file could not be read: %s" % e
        host = fleet.hosts.get(name)
        if host is None:
            return None, "not signed with its install media's key"
        mkey = agent.media_key(fleet, host, media)
        why = agent.check_first_key(mkey, name, when, boot, media, sign, now=now)
        if why:
            return None, why
        made = agent.media_made(media)
        with self._media_lock:
            ids, settled = self._media_now()
            had = ids.get(media)
            if had and had.get("waiting") and had.get("host") == name:
                had = None
            if had is None and (now - made > self.MEDIA_KEPT or made > now + 3600 or made <= int(settled.get(name) or 0)):
                self._media_refused(ids, media, {"media": media, "host": name, "made": made, "at": int(now), "boot": boot,
                                                 "address": address or "", "refused": True}, "old install media used", address)
                self._media_keep(ids, settled)
                return None, "these install media are older than the ones %s was installed with: make new ones" % name
            if had is not None and (had.get("refused") or had.get("host") != name or had.get("boot") != boot or had.get("done")):
                if not had.get("said"):
                    self._media_refused(ids, media, dict(had, media=media), "install media used again", address)
                    self._media_keep(ids, settled)
                return None, "these install media were used already: make new ones"
            if had is None:
                # A shutdown may have gone unheard. Wait for silence without spending the media or tying them to a boot.
                if self._reported_lately(name):
                    if media not in ids:
                        self._media_refused(ids, media, {"media": media, "host": name, "made": made, "waiting": True},
                                            "install media used while it ran", address)
                        self._media_keep(ids, settled)
                    return None, "%s reported recently. Its install media will try again in a minute." % name
                ids[media] = {"media": media, "host": name, "made": made, "boot": boot, "at": int(now), "address": address or ""}
                self.audit("control", "%s took its own report key: its install media's key is used up" % name, host=name)
                self._media_keep(ids, settled)
        own = self._agent_keys().get(name)
        if not own:
            return None, "not signed with its install media's key"
        return agent.key_line(mkey, name, int(now), own, boot, sign), None

    def _reported_lately(self, name):
        """Did the machine report with its own key in the last MEDIA_RUNNING seconds, and not say it goes down since?"""
        try:
            got = os.path.getmtime(os.path.join(self.reports_dir, name + ".txt"))
        except OSError:
            return False
        try:
            down = os.path.getmtime(os.path.join(self.reports_dir, name + ".last"))
        except OSError:
            down = 0
        return self.clock() - got < self.MEDIA_RUNNING and down < got

    def _keep_boots(self):
        """With _down_lock held. A full disk must not stop the reports. The next one tries again."""
        try:
            kept = {"control": os.environ.get("KIWI_CONTROL_HOST", ""), "boots": self._boots, "reported": self._boot_seen,
                    "planned": self._planned, "goodbye": self._goodbye, "sent": self._sent}
            self._put(self._boots_path, json.dumps(kept, sort_keys=True) + "\n")
            self._boots_saved = self.clock()
        except OSError as e:
            self._boots_saved = 0
            util.warn("control: could not save the last boots: %s" % e)

    TOGETHER = 300
    OFF = 7 * 86400

    def _reported_boot(self, name, sent, now, boot, body, reason=""):
        """A goodbye belongs to the current boot. A job covers only starts inside its interval."""
        with self._down_lock:
            before = self._boots.get(name)
            self._sent[name] = sent
            if not boot:
                return before
            seen = self._boot_seen.get(name)
            self._boots[name], self._boot_seen[name] = boot, now
            goodbye = self._goodbye.pop(name, None)
            if reason:
                self._goodbye[name] = reason
            elif goodbye and before == boot:
                self._down.pop(name, None)
            plan = self._planned.get(name)
            over = before != boot or plan and now > plan["until"]
            if over:
                self._planned.pop(name, None)
            if over or reason or goodbye or not 0 <= now - self._boots_saved < 600:     # (every machine reports every minute)
                self._keep_boots()
            if not before or before == boot:
                return before
            echo = re.search(rb"^kiwi-goodbye (\S+) \S+(?: (.*))?$", body, re.M)
            if echo and echo[1] == before.encode():
                goodbye = "leash" if (echo[2] or b"").startswith(b"the leash") else "reboot"
            up = re.search(rb"^uptime=([0-9]{1,12})$", body, re.M)
            at = now - (int(up[1]) if up else 0)
            if goodbye != "leash" and (goodbye or plan and plan["start"] <= at <= plan["until"]):
                return before
            restart = {"boot": boot, "since": now, "at": at}
            if goodbye == "leash":
                restart["why"] = "Reboot on Tang loss"
            if seen is not None and now - seen >= 86400:
                restart["after"] = util.at(seen, "%Y-%m-%d")
            self._restart_news[name] = restart
            try:
                self.audit("control", "Reboot on Tang loss" if goodbye == "leash" else "restarted unasked",
                           hosts=[name], at=at, found=now, after=restart.get("after"))
            except OSError as e:
                util.warn("control: could not write the restart of %s in the audit log: %s" % (name, e))
            return before

    def report(self, name, when, boot, sign, body, stale=None):
        """Return None for a new report, stale for a repeat or an older one, and an error for a refusal."""
        from . import machineagent as agent
        now = self.clock()
        if self.locked():
            self._asks_from = self.clock()
            return "the control node is locked"
        if not HOST.match(name or ""):
            return "no such machine"
        try:
            key = self._agent_keys().get(name)
        except (KiwiError, OSError, ValueError) as e:
            return "the fleet file could not be read: %s" % e
        if not key:
            return "no such machine"
        why = agent.check(key, name, when, boot, sign, body, now=now)
        hostname, was = self._agent_was(name)
        if why:
            # with a key from before a new seed: nothing of it is taken. Whoever knew the old seed can sign with it, and a
            # report can name an SSH host key; an apply over SSH brings the machine the new one
            if any(agent.check(k, name, when, boot, sign, body, now=self.clock()) is None for k in was):
                return "it still has its report key from before the service secrets were rotated: its next apply brings the new one"
            return why
        sent = int(when)
        with self._report_locks.setdefault(name, threading.Lock()):
            last, digest = self._sent.get(name, -1), hashlib.sha256(body).digest()
            taken = self._sent_body.get(name, ()) if sent == last else ()       # (what came in that second already)
            if digest in taken:
                return stale
            # A second one of the same second is news: an order that ran at once brings its result with it.
            if sent < last or sent == last and not taken:
                # Never as if it were taken: the agent drops its goodbye, its logins and the results of its jobs then. A board
                # without a clock of its own starts with an earlier time until NTP answered. Its next report comes with a later one.
                return "a report with a later time is here already: its clock was set back, or two were on the way at once"
            self._sent_body[name] = (*taken, digest)
            if was:
                self._has_new("machine", hostname, key)
            return self._take_report(name, sent, int(now), boot, body)

    def _take_report(self, name, sent, now, boot, body):
        if name in self._media_open:
            self._media_settled(name)
        if body.startswith(b"kiwi-last "):
            # its last report: it goes down, and says why (a reboot, switched off, an update). Kept
            # beside its reports; the look at machines that are gone reads it (watchdog.step)
            reason, _, said = body[len(b"kiwi-last "):].decode(errors="replace").strip().partition(" ")
            if said.startswith("the leash"):
                reason = "leash"      # neither a planned restart nor one for the control node to unlock
            os.makedirs(self.reports_dir, mode=0o700, exist_ok=True)
            util.write_text(os.path.join(self.reports_dir, name + ".last"),
                            json.dumps({"at": now, "reason": reason[:20], "why": said[:200], "boot": boot[:64]}) + "\n", 0o600)
            self._reported_boot(name, sent, now, boot, body, reason)
            if reason in ("reboot", "poweroff", "halt"):
                self._goes_down(name, "reboot" if reason == "reboot" else "poweroff", boot=boot)
            self.audit("control", "%s goes down: %s%s" % (name, {"reboot": "it restarts", "poweroff": "it switches off",
                                                                 "halt": "it stops"}.get(reason, "it stops"),
                                                          " (%s)" % said[:120] if said else ""), host=name)
            return None
        last = self._reported_at.get(name, 0)
        from . import pieces
        engine = pieces.said(body)
        if b"kiwi-login " in body:
            try:
                self.ssh_logins(name, body)
            except (KiwiError, OSError, ValueError) as e:
                util.warn("control: the SSH logins %s told: %s" % (name, e))
        self._reported_at[name] = now
        if updateskip.active(engine.get("updates_skip"), now):
            self._skip_reported[name] = engine["updates_skip"]
        else:
            self._skip_reported.pop(name, None)
        self._note_runs(name, engine, boot)
        self._note_role_failed(name, body)
        os.makedirs(self.reports_dir, mode=0o700, exist_ok=True)
        path = os.path.join(self.reports_dir, name + ".txt")
        self._self_unlock_seen(name, body, path)
        self._tang_ask_seen(name, body, boot)
        tmp = "%s.%d.tmp" % (path, threading.get_ident())
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as fh:
            fh.write(body)
        os.replace(tmp, path)
        self._host_key_seen(name, body)
        self._names_seen(name, engine)
        self._links_heard(name, body)
        with contextlib.suppress(OSError, ValueError):
            self._note_kept(name, body)
        before = self._reported_boot(name, sent, now, boot, body)
        if boot and (not last or before != boot):
            self._erase_outlived(name, boot)
        self._tang_planned_over(name, boot)
        for n in sorted(({name} if not last or before != boot else set()) | set(self._opened_ask)):
            try:                    # (before the restart's job says that it is back)
                with self._opened_lock:
                    self._opening(n)
            except (KiwiError, OSError, ValueError, KeyError, TypeError) as e:
                self._opened_ask.pop(n, None)
                util.warn("control: who opened %s's disk was not worked out: %s" % (n, e))
        if boot:
            self._came_up(name, boot)
        row = next((h for h in (self.status() or {}).get("hosts") or [] if h.get("host") == name), None)
        away = row is None or row.get("state") not in ("ok", "warn", "bad")
        if away or name in self.waiting() or (before is not None and before != boot):
            # it is back (or started anew): look at it now, from its report, and give it what waited
            threading.Thread(target=self._back, args=(name,), daemon=True).start()
        return None

    # ---- what linked networks say over the link (linkinfo.py, docs/design/federation.md) -------
    @property
    def links_dir(self):
        return os.path.join(self.run, "links")

    def _links_heard(self, name, body):
        """What each linked network said to this one's master, of its report: kept, and taken by the loop (links_tick)."""
        from . import facts, linkinfo
        body = facts.directives(body)
        shows = linkinfo.SERVES.search(body.decode("utf-8", "replace")) if b"alias_cert=" in body else None
        self._links_hears(("machine", name), shows and shows.group(1))     # (what this network tells its linked ones has it)
        got = linkinfo.said(body)
        if not got or not any(h.get("name") == name and h.get("role") == "master" for h in (self.fleet_info() or {}).get("hosts") or []):
            return                          # (a master alone has the link: no other machine speaks for a linked network)
        try:
            linked = self.federation()
        except KiwiError:
            return
        for partner, what in got:
            if partner in linked:
                linkinfo.keep(self.links_dir, partner, what, self.clock())
                self._links_new.add(partner)
                self._links_hears(("network", partner), hashlib.sha256(json.dumps(what, sort_keys=True).encode()).hexdigest())

    def _links_hears(self, who, what):
        """Something else than before is told to the linked networks after it: what they have is not said again, and the next is."""
        if self._links_said.get(who) != what:
            self._links_said[who], self._links_other = what, True

    def links_tick(self):
        """What linked networks said since, taken; and what they are told, made anew after it (the master's pieces)."""
        changed = self._links_take()
        if self._links_other and not self._links_new and not self.locked() and self.restored() is None:
            self._links_other = False
            self._pieces_stamp = None
            self.publish()
        return changed

    def _links_take(self):
        """What linked networks said since, taken: a rotated CA, the certificates it signed for this network's machines,
        its machines' requests (linkinfo.take). The networks something changed for."""
        from . import config, linkinfo
        if not self._links_new or self.locked() or self.restored() is not None:
            return []
        if not self.lock.acquire(blocking=False):       # a job has the network: the next round
            return []
        changed, refused = {}, {}
        try:
            if self._pushed():                          # (what waits is taken first: the next round)
                return []
            new, self._links_new = sorted(self._links_new), set()
            fleet = config.Fleet.load(self.fleet_path)
            linkinfo.forget(fleet)
            broke = False
            for partner in new:
                try:
                    done, bad = linkinfo.take(fleet, partner, linkinfo.heard(self.links_dir, partner), self.clock())
                except (KiwiError, OSError, ValueError) as e:       # (what it had taken of it by then is kept too)
                    util.warn("control: what the linked network %s said: %s" % (partner, e))
                    broke = True
                    continue
                if done:
                    changed[partner] = done
                if bad:
                    refused[partner] = bad
            if changed or broke:
                self._save()
        finally:
            self.lock.release()
        for partner, done in changed.items():
            self.audit("control", "linked network: %s" % "; ".join(done), partners=[partner])
        for partner, bad in refused.items():
            if self._links_refused.get(partner) != bad:         # once, not with everything it says
                self.audit("control", "linked network, not taken: %s" % "; ".join(bad)[:600], partners=[partner])
        self._links_refused.update(refused)
        for partner in set(new) - set(refused):
            self._links_refused.pop(partner, None)
        if changed or broke:
            self._gen += 1
            self.fleet_info(fresh=True)
        return sorted(changed)

    OLD_ADDRESS = 900           # seconds a machine reports to the address before until that is said: longer than a run takes

    def reported_to(self, name, address):
        """A machine's report was taken at this name of the control page (the request's Host)."""
        address = (urllib.parse.urlsplit("//" + (address or "")).hostname or "")[:253]
        if (self._reported_to.get(name) or ("",))[0] != address:
            self._reported_to[name] = (address, self.clock())

    def old_address(self, name):
        """The control page's address before, where this machine still reports to it (machineagent.py): the new name
        (control_hostname) does not take its reports. "" for none, and for the minutes until this node is applied too: counted
        from when the page got its present name, or the machine began to report there, whichever came later."""
        page = next((h["control_url"] for h in (self.fleet_info() or {}).get("hosts") or [] if h.get("control_url")), "")
        now = urllib.parse.urlsplit(page).hostname
        if not now:
            return ""
        if self._page_name[0] != now:
            self._page_name = (now, self.clock())
        got, since = self._reported_to.get(name) or ("", 0)
        return got if got and got != now and self.clock() - max(since, self._page_name[1]) >= self.OLD_ADDRESS else ""

    # ---- SSH logins by person (sshlogins.py; backlog 184, step 3) ---------------------------------------------------
    def _ssh_keys(self):
        """{fingerprint: its name} of the SSH keys the machines let in (admin.ssh_keys): "" for the network's own (and
        the one before, while a rotation runs), else what its line calls it. Kept while the fleet's files stay."""
        from . import config, rotate, sshlogins

        def read():
            fleet = config.Fleet.load(self.fleet_path)
            keys = {}
            for k in rotate.fleet_keys(fleet):
                for pub in (k + ".pub", k + rotate.OLD + ".pub"):
                    with contextlib.suppress(OSError):
                        keys[sshlogins.fingerprint(util.read_text(fleet.resolve_path(pub)))] = ""
            for k in rotate.other_keys(fleet):
                with contextlib.suppress(OSError):
                    line = k if config.is_ssh_key(k) else util.read_text(fleet.resolve_path(k))
                    keys[sshlogins.fingerprint(line)] = " ".join(line.split()[2:])[:60] or os.path.basename(k)[:60]
            keys.pop("", None)
            return keys
        return self._read_once("ssh-keys", read)

    def ssh_logins(self, name, body):
        """The SSH logins and the sudo runs a machine's report tells (sshlogins.py), into the audit log with who it was:
        `ssh login` and `ssh sudo`, the machine in `hosts`, the program in `part`. Not the control node's own, not the
        accounts of an app (another user than the machine's admin and root). The same one once in an hour, by when the
        logins were (the machine's clock): one that could not report for days brings them all at once. A machine is the
        only witness of its logins: its reports write sshlogins.MOST_AN_HOUR entries an hour, then one that says more
        came. How many entries were written."""
        from . import sshlogins
        found = sshlogins.parse(body)
        if not found:
            return 0
        hosts = {h.get("name"): h for h in (self.fleet_info() or {}).get("hosts") or []}
        admin = str((hosts.get(name) or {}).get("admin_user") or "")
        me = hosts.get(os.environ.get("KIWI_CONTROL_HOST") or "") or {}
        if self._ssh_here is None:
            self._ssh_here = sshlogins.local_addresses()
        mine = {str(a) for a in [me.get("vpn_ip"), me.get("address")] + [p.get("address") for p in me.get("places") or []]
                if a and a != "dhcp"} | self._ssh_here
        try:
            keys = self._ssh_keys()
        except (KiwiError, OSError, ValueError):
            keys = {}               # (the fleet file cannot be read just now: named by certificate and address alone)
        controllers = {n for n, _k in self.controllers()} - set(storemod.OWN_WAYS)
        persons, devices = self.controller_persons(), {}
        for d in self.device_rows():
            for a in [d.get("address")] + [p.get("address") for p in d.get("places") or []]:
                if a:
                    devices[str(a)] = d["name"]
        now, written = self.clock(), 0
        # what this machine's reports wrote in the last hour: [(the login as the audit log has it, when it was, when written)]
        wrote = [w for w in self._ssh_seen.get(name) or [] if now - w[2] < sshlogins.EVERY]
        self._ssh_seen[name] = wrote
        self._ssh_said = {k: t for k, t in self._ssh_said.items() if now - t < sshlogins.EVERY}

        def left_out(what, why):        # once an hour for a machine
            if (name, what) not in self._ssh_said:
                self._ssh_said[(name, what)] = now
                self.audit("control", "ssh logins left out", hosts=[name], part=why)
        for x in found:
            if x["kind"] == "lost":
                left_out("lost", sshlogins.LOST)
                continue
            if (admin and x["user"] not in (admin, "root")) or sshlogins.own(x, mine, keys):
                continue
            user, person, how = sshlogins.who(x, controllers, persons, devices, keys, self.SHARED, self.NOBODY, OWN_USERS)
            same = (x["kind"], x["program"], x["user"], user, person, x["address"], how, x["key"])
            real = now - 30 * 86400 <= x["at"] <= now + 300     # (when it happened, by the machine's clock, if that can be)
            at = x["at"] if real else now
            if any(w[0] == same and abs(at - w[1]) < sshlogins.EVERY for w in wrote):
                continue
            if len(wrote) >= sshlogins.MOST_AN_HOUR:
                left_out("more", "more than %d in an hour: the rest is in its journal" % sshlogins.MOST_AN_HOUR)
                break
            wrote.append((same, at, now))
            more = {"hosts": [name], "address": x["address"], "person": person, "how": how, "as": x["user"]}
            if real:
                more["when"] = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(x["at"]))
            if x["key"]:
                more["key"] = x["key"]
            if x["id"]:
                more["id"] = x["id"]
            if x["kind"] == "sudo":
                more["part"] = x["program"]
            elif x["user"] == "root":
                more["part"] = "as root"
            self.audit(user, "ssh sudo" if x["kind"] == "sudo" else "ssh login", **more)
            written += 1
        return written

    def _host_key_seen(self, name, body):
        """A report whose SSH host key is not the one its pieces' host certificate is for (a machine installed anew,
        or the first report since the network got an SSH CA): its pieces are made again, with a certificate for it."""
        from . import config, sshca
        key = sshca.reported_key(body)
        if not key or key == sshca.cert_key(os.path.join(self.pieces_dir, "ssh-certs.json"), name):
            return
        if self._host_keys_asked.get(name) == key:
            return              # (asked once for this key: a run that could not sign it is not asked for every minute)
        try:
            if not sshca.exists(config.Fleet.load(self.fleet_path)):
                return
        except (KiwiError, OSError, ValueError):
            return
        self._host_keys_asked[name] = key
        self._pieces_stamp = None
        self.publish()

    def _held_before(self):
        """Who held a zone before this node started, for the renders until each machine reports again (zone.holds): from
        the disk beside the reports, which are in memory."""
        from . import zone
        names = zone.held(self.dir)
        if names:
            os.makedirs(self.reports_dir, mode=0o700, exist_ok=True)
            util.write_text(os.path.join(self.reports_dir, zone.HELD), json.dumps(names) + "\n", 0o600)
            self._names_held.update({n: True for n in names})

    def _keep_held(self, name, held):
        """`name` in or out of the list _held_before reads, on the disk and beside the reports."""
        from . import zone
        with self._held_lock:
            for folder in (self.dir, self.reports_dir):
                had = zone.held(folder)
                if (name in had) != held:
                    os.makedirs(folder, mode=0o700, exist_ok=True)
                    util.write_text(os.path.join(folder, zone.HELD),
                                    json.dumps(sorted(set(had) | {name} if held else set(had) - {name})) + "\n", 0o600)

    def _names_seen(self, name, engine):
        """A machine says it holds a zone now, or no longer (its first one taken; one installed anew): its pieces are made
        again, moved or as before (zone.view, zone.asks; backlog 4, 18 Dec 2026). Not at its first report since this node
        started: the pieces made then read the reports as they are."""
        from . import pieces
        held = bool((engine or {}).get("names"))
        was = self._names_held.get(name)
        self._names_held[name] = held
        self._keep_held(name, held)
        if was is None or was == held:
            return
        zone = pieces.read_names(self.pieces_dir)
        if not zone or name not in zone["takers"]:
            return
        self._pieces_stamp = None
        self.publish()

    SELF_ASKED_AGAIN = 20 * 3600        # seconds: windows are a day apart at least

    def _self_unlock_seen(self, name, body, path):
        """What a machine's report says of Self-unlock (selfunlock.py): its maintenance window asks for it before the restart of
        an update, turned on as this node's own job while its settings say so; ended without a restart: into the audit log."""
        from . import config, pieces, selfunlock, windows
        question = selfunlock.asked(body)
        had = self._self_asked.get(name) or ("", 0, None)
        if question and had[0] != question:
            try:
                fleet = config.Fleet.load(self.fleet_path)
                host = fleet.hosts.get(name)
                window = windows.parse(host.updates()) if host is not None and selfunlock.updates(host) else None
                # only while its maintenance window is open, as its window's restart asks it: at another time whoever had its
                # agent's key had its TPM open the disk at the next start (_tang_ask_seen holds its Tang servers so too)
                tz = (host.cfg.get("timezone") or fleet.defaults.get("timezone") or "UTC") if window else "UTC"
                if window and name in self.skips.current(self.clock()):
                    window = None
                if window and pieces.window_ends(pieces.window_of(host.updates()), self.clock(), tz) is None:
                    util.warn("control: %s asked for Self-unlock outside its maintenance window: not turned on" % name)
                    window = None
                # (one new question for each window: a machine cannot fill this node with jobs. Another time set is another window)
                if window and (had[2] != window or not 0 <= self.clock() - had[1] < self.SELF_ASKED_AGAIN):
                    self._self_asked[name] = (question, self.clock(), window)
                    self.start("self-unlock-on", [name], user="control", at="update:" + question)
            except (KiwiError, OSError, ValueError) as e:       # (its window goes on without it)
                util.warn("control: Self-unlock for the update of %s: %s" % (name, e))
        try:
            with open(path, "rb") as fh:
                had = fh.read()
        except OSError:
            return
        if selfunlock.ended(had, body):
            self.audit("control", "self-unlock over", hosts=[name])

    def _note_role_failed(self, name, body):
        """A machine says its last apply failed: it does not have what it was sent. This node's own machine counts as
        applied when its apply starts, for that goes on without the page (cli.cmd_apply); failed later, it stayed
        "applied" and the next change was measured against what it never got (the outside review of 20 Dec 2026, U6).
        Its fingerprint is put aside while the role is failed, so it counts as changed, and comes back when the role
        is in after all (a retry on the machine itself, which nobody else notes)."""
        from . import facts, fleetstate
        failed = re.search(rb"^role_failed=\S", facts.directives(body), re.M) is not None
        if not failed and self._role_failed.get(name) is False:
            return                  # (while it says failed it is looked at each time: a retry notes its fingerprint at its start)
        try:
            had = fleetstate.read(self.fleet_dir)
            told, aside = (had.get("rendered") or {}).get(name), (had.get("role_failed") or {}).get(name)

            def note(state):
                if failed:
                    state.setdefault("role_failed", {})[name] = told
                    state.setdefault("rendered", {})[name] = "failed"
                else:
                    state["role_failed"].pop(name, None)
                    if told == "failed":
                        state["rendered"][name] = aside
            if (failed and told not in (None, "failed")) or (not failed and aside is not None):
                fleetstate.change(self.fleet_dir, note)
                with contextlib.suppress(OSError):
                    os.remove(os.path.join(self.run, "fleet.json"))         # (the page's list of machines is read anew)
            self._role_failed[name] = failed
        except (OSError, ValueError, KeyError):
            pass                    # tried again with its next report

    def _erase_outlived(self, name, boot):
        """It reports from another start than the one whose disks were erased: an erased machine does not start, so it was installed
        anew, and its record goes (wipe.record). One that was told and did not confirm it keeps its record: its data disks may be
        gone while its system started again."""
        from . import fleetstate

        def drop(state):
            r = (state.get("erase") or {}).get(name)
            if isinstance(r, dict) and r.get("step") == "erased" and r.get("boot") and r["boot"] != boot:
                state["erase"].pop(name)
                if not state["erase"]:
                    state.pop("erase")
        try:
            if isinstance(((fleetstate.read(self.fleet_dir).get("erase") or {}).get(name)), dict):
                fleetstate.change(self.fleet_dir, drop)
        except (KiwiError, OSError, ValueError) as e:
            util.warn("control: whether %s was installed anew since its erase could not be noted: %s" % (name, e))

    def _note_runs(self, name, engine, boot=None):
        """A machine says it runs the pieces made for it, its whole role among them: it has what an apply of
        that role script would have given it, and the network remembers so (when, and the script's
        fingerprints: `list` no longer counts it as changed, and a later apply knows what it has). Not from the start of it that
        is being erased (`boot`, wipe.record): those pieces go with its disks."""
        from . import config, fleetstate, machineagent, names, pieces
        runs = (engine or {}).get("runs")
        if not runs or (engine.get("agent") or 0) < pieces.WHOLE_AGENT or self._noted.get(name) == tuple(runs):
            return
        sums = pieces.read_sums(self.pieces_dir, name) or {}
        if (sums.get("plain"), sums.get("secret")) != tuple(runs) or not sums.get("print"):
            return

        # the control node's own machine: the page answers at its present address from now on (cli.control_url_moves)
        url = ""
        try:
            fleet = config.Fleet.load(self.fleet_path)
            own = machineagent.control_host(fleet)
            if own is not None and own.name == name:
                url = machineagent.url(fleet, self._modules()) or ""
        except (KiwiError, OSError, ValueError):
            pass                    # (it cannot be read just now: the next apply notes it)

        def note(state):
            erasing = (state.get("erase") or {}).get(name)
            if boot and isinstance(erasing, dict) and erasing.get("boot") == boot:
                return "erasing"
            if url:             # with the name before among the former ones, or the next pieces leave it out and its desktops stay behind
                names.applied(state, fleet, names.host_in(url))
            if (state.get("rendered") or {}).get(name) == sums["print"] and name in (state.get("applied") or {}) \
                    and (state.get("rendered_data") or {}).get(name) == (sums.get("data") or None):
                return
            state.setdefault("rendered", {})[name] = sums["print"]
            state.setdefault("rendered_system", {})[name] = sums.get("system") or ""
            if sums.get("data"):            # what the network says in it (cli._data_note): pieces of an older release have none
                state.setdefault("rendered_data", {})[name] = sums["data"]
            else:
                (state.get("rendered_data") or {}).pop(name, None)
            state.setdefault("applied", {})[name] = int(self.clock())
        try:
            if fleetstate.change(self.fleet_dir, note) == "erasing":
                return                      # (not noted as said: the same pieces from its next start count)
            self._noted[name] = tuple(runs)
            try:                    # what the fleet remembers is another: the page's list of machines is read anew
                os.remove(os.path.join(self.run, "fleet.json"))
            except OSError:
                pass
        except (KiwiError, OSError, ValueError) as e:
            util.warn("control: %s runs its bundle, and that could not be noted: %s" % (name, e))

    def _back(self, name):
        with self._book:
            if name in self._coming:
                return
            self._coming.add(name)
        try:
            self.refresh_status(only=[name])
        except Exception as e:              # a look that fails must not end with a traceback in a thread
            util.warn("control: the status check of %s after its report failed: %s" % (name, e))
        finally:
            with self._book:
                self._coming.discard(name)

    SILENT = 150        # seconds without a report from a machine whose agent reports every minute

    def went_silent(self):
        """Machines the last look calls up whose agent has not reported for SILENT seconds (within
        the hour: an agent that never came back is the full look's to find)."""
        rows = {h.get("host"): h for h in (self.status() or {}).get("hosts") or []}
        return sorted(n for n, age in self.reported().items()
                      if self.SILENT < age < 3600 and (rows.get(n) or {}).get("state") in ("ok", "warn", "bad"))

    GOING = {"reboot": "reboot", "poweroff": "poweroff"}    # the jobs that take their machines down on purpose
    TOLD_BEFORE = 5         # seconds between telling the open apps and pages that this node itself goes, and its going
    TOLD_TICK = 2           # seconds between two looks for the machine whose turn it is, when several restart (careful.TOLD waits for it)

    def _told_down(self, meta):
        """Several machines restart one after the other: each goes down on purpose from the moment its job says so. Kept with
        the job, on the disk too when it ends with this node's own restart: `went` and `came` (back): when, by machine."""
        was = len(meta["went"]) + len(meta["came"])
        with contextlib.suppress(OSError), open(self._log_path(meta["id"]), errors="replace") as fh:
            for line in fh:
                name, _, said = line.strip()[3:].partition(": ") if line.startswith(":: ") else ("", "", "")
                if name in meta["hosts"] and said == "rebooting" and name not in meta["went"]:
                    meta["went"][name] = int(self.clock())
                    self._goes_down(name, self.GOING[meta["action"]], by=meta.get("person") or meta["user"], several=meta["id"])
                elif name in meta["went"] and said.startswith("back from its reboot") and name not in meta["came"]:
                    meta["came"][name] = int(self.clock())
        if len(meta["went"]) + len(meta["came"]) != was:
            self._several_keep(meta)

    def _several_keep(self, meta):
        """A running restart of several as it is now; on the disk too when it ends with this node's own restart."""
        self._write(meta)
        if meta.get("restarts_control"):
            with contextlib.suppress(OSError, ValueError):
                self._keep(meta)

    def _several_note(self, machine, value):
        """Who unlocked a machine that a job of several restarted, into the job (`unlocks`, by machine): the first word stays."""
        jid = self._sent_down(machine, value["at"])
        meta = self._several.get(jid)
        if meta is not None and not meta.get("ended"):
            meta["unlocks"].setdefault(machine, value)
            return self._several_keep(meta)
        new = False
        for p in (os.path.join(self.jobs_dir, jid + ".json"), os.path.join(self.dir, "jobs", jid + ".json")) if jid else ():
            with contextlib.suppress(OSError, ValueError):
                kept = json.loads(util.read_text(p))
                if machine not in kept["unlocks"]:
                    kept["unlocks"][machine], new = value, True
                    util.write_text(p, json.dumps(kept), 0o600)
        if new:
            self._log_line(jid, "%s: unlocked by %s" % (machine, value["by"]), value["at"])

    def _plan_restart(self, name, job, poweroff=False):
        from . import watchdog
        start = int(self.clock())
        self._planned[name] = {"start": start, "until": start + (self.OFF if poweroff else watchdog.PLANNED_WAIT), "job": job}
        self._keep_boots()

    def _goes_down(self, name, why, by="", boot=None, job=None, several=None):
        """A machine goes down on purpose, from now on: `by` who started it, when that is known. What a job said first stays
        when the machine's own last word follows."""
        with self._down_lock:
            was = self._down.get(name) or {}
            fresh = was and self.clock() - was["at"] < 900
            self._down[name] = {"why": was["why"] if fresh else why, "by": (was.get("by") if fresh else "") or by, "job": job or was.get("job"),
                                "at": was["at"] if fresh else int(self.clock()), "boot": boot or (was.get("boot") if fresh else None) or self._boots.get(name)}
            if job or several:
                self._plan_restart(name, job or several, why == "poweroff")

    def _came_up(self, name, boot):
        """A report of a machine: with another boot it is back. One whose boot before is not known counts a minute after."""
        with self._down_lock:
            e = self._down.get(name)
            back = e if e and (boot != e["boot"] if e["boot"] else self.clock() - e["at"] > 60) else None
            if back:
                del self._down[name]
        if back:
            with self._turns:               # (a job that waits for this machine: the other master's restart)
                self._turns.notify_all()
        if back and back.get("job"):
            self._job_back(back["job"])

    def _job_back(self, jid, at=None):
        """The job that restarted a machine: when it reported again (`back`), in what is kept of the job."""
        at = at or time.time()
        hosts = (self.job(jid) or {}).get("hosts") or []
        self._job_note(jid, "back", at, "%s is back" % ", ".join(hosts), at)

    def _job_note(self, jid, key, value, line, at):
        """Something that happened after a job ended and belongs to it (the machine it restarted was unlocked, was back): into
        what is kept of the job, and as a line into its log. One story, as the owner looked for it (20 Dec 2026)."""
        new = False
        for p in (os.path.join(self.jobs_dir, jid + ".json"), os.path.join(self.dir, "jobs", jid + ".json")):
            with contextlib.suppress(OSError, ValueError):
                meta = json.loads(util.read_text(p))
                if meta.get("ended") and not meta.get(key):
                    util.write_text(p, json.dumps(dict(meta, **{key: value})), 0o600)
                    new = True
        if new:
            self._log_line(jid, line, at)

    def _log_line(self, jid, line, at):
        for log in {os.path.join(d, jid + ".log") for d in (self.jobs_dir, self.logs_dir)}:
            if os.path.isfile(log):
                with contextlib.suppress(OSError), open(log, "a") as fh:
                    fh.write("%s  %s\n" % (self._clock(at), line))

    def down(self):
        """[{name, why, by, at, control, unlock}]: the machines that are down, or about to go, on purpose (the owner, 19 Dec
        2026: the app asked whether the VPN is on while the control node restarted as planned: "I want that properly").
        why: reboot, poweroff or update; by: who started it, "" when not known; at: since when; control: this node itself;
        unlock: its disk will wait for a person. From the job or the machine's last report until it reports with another
        boot. A restart that takes longer than one may (watchdog.PLANNED_WAIT) is a fault and leaves the list."""
        from . import watchdog
        me, now, out = os.environ.get("KIWI_CONTROL_HOST"), self.clock(), []
        with self._down_lock:
            for name, e in sorted(self._down.items()):
                if now - e["at"] >= (self.OFF if e["why"] == "poweroff" else watchdog.PLANNED_WAIT):
                    del self._down[name]
                    continue
                out.append({"name": name, "why": e["why"], "by": e["by"], "at": e["at"], "control": name == me})
        for x in out:
            x["unlock"] = self._waits_for_person(x["name"], x["at"])
        return out

    def ending(self):
        """The job that ends with a restart of this node's own service (its apply, an update), as down() has a machine, or
        None. The node answers until then, so an open page shows it only once it does not (ui.going: quiet)."""
        return next(iter(list(self._ends_here.values())), None)

    def _waits_for_person(self, name, at):
        """Does this machine's disk wait for a person after a restart? From the fleet, asked once per going down."""
        if (name, at) not in self._down_person:
            from . import config, unlock
            try:
                h = config.Fleet.load(self.fleet_path).hosts.get(name)
                self._down_person = {k: v for k, v in self._down_person.items() if k[0] != name}
                self._down_person[(name, at)] = h is not None and unlock._way(h).startswith("by a person")
            except (KiwiError, OSError, KeyError, TypeError, AttributeError):
                return False                # (the store is closed: asked again)
        return self._down_person[(name, at)]

    def coming_back(self):
        """Machines that said they restart (their agent's last report) and have not reported since, for as long as a
        planned restart may take. Asked every tick: one whose disk waits for its key is opened within the minute. It
        waited until it counted as silent (3 minutes), or for the next look (10) when no report of it was there yet:
        the VPN was away that long after every restart of a master (the first-use walk, 15 Dec 2026)."""
        from . import watchdog
        out, now = [], time.time()
        try:
            for f in sorted(os.listdir(self.reports_dir)):
                if not f.endswith(".last") or not HOST.match(f[:-5]):
                    continue
                path = os.path.join(self.reports_dir, f)
                said = os.path.getmtime(path)
                since = path[:-5] + ".txt"
                if now - said < watchdog.PLANNED_WAIT and json.loads(util.read_text(path)).get("reason") == "reboot" \
                        and not (os.path.exists(since) and os.path.getmtime(since) > said):
                    out.append(f[:-5])
        except (OSError, ValueError):
            pass
        return out

    def reported(self):
        """{machine: seconds since its last report} for the machines that have one."""
        out, now = {}, time.time()
        try:
            for f in os.listdir(self.reports_dir):
                if f.endswith(".txt"):
                    out[f[:-4]] = int(now - os.path.getmtime(os.path.join(self.reports_dir, f)))
        except OSError:
            pass
        return out

    looking = False                         # a look at every machine is under way

    def look(self):
        """A look at every machine, in the background; one at a time."""
        if not self.looking and not self.locked():
            self.looking = True             # from now, so that the page that follows says so
            threading.Thread(target=self.refresh_status, daemon=True).start()

    def refresh_status(self, only=None):
        """A look at every machine. Each machine's answer is written as it comes (`status --stream`):
        one that is off costs its own timeout, and the others are on the page meanwhile.
        `only`: a look at these machines alone (the ones an apply waits for, every minute); what
        is known of the others stays, and so does the time of the last full look."""
        if self.locked():
            return None
        only = [n for n in (only or []) if HOST.match(n)]
        self.looking = not only
        path = os.path.join(self.run, "status.json")
        try:
            # A look does not wait for a job (docs/design/ui.md, step 3): it asks the machines the
            # job leaves alone, and keeps what it knew of the others. Only a job on every machine
            # makes it wait, as before. The store is safe with two commands at once (Store.sync).
            wait = self.look_lock
            wait.acquire()
            asked, kept = [], set()
            if self._busy is EVERY and only:
                wait.release()              # a job has every machine: the next tick asks again
                return None
            if self._busy is EVERY:
                wait.release()
                wait = self.lock
                wait.acquire()
            elif self._busy or only:
                names = [h["name"] for h in (self.fleet_info() or {}).get("hosts") or []]
                kept = set(self._busy or ()) | ({n for n in names if n not in only} if only else set())
                asked = [n for n in names if n not in kept]
                if not asked and only:      # a job has the machines this look is for
                    wait.release()
                    return None
                if not asked:               # the job has every machine there is
                    wait.release()
                    wait = self.lock
                    wait.acquire()
                    kept = set()
            try:
                # what was known, and what this look found, read and written within its turn: a look before it that was
                # slow to write never puts its older answer over this one (test_a_look_that_ends_late_leaves_the_newer_one)
                before = self.status() or {}
                rows = {h.get("host"): h for h in before.get("hosts") or [] if h.get("host")}
                order, seen, tail = list(rows), [], []
                p = subprocess.Popen(list(self.kiwi) + ["status", self.fleet_path, "--porcelain", "--stream",
                                                         "--reports", self.reports_dir] + asked,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL,
                                     cwd=self.fleet_dir, env=dict(os.environ, **self.lone_admin_device()))
                for line in p.stdout:
                    tail.append(line)
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(row, dict) or not row.get("host"):
                        continue
                    busy = self._busy       # a job that began meanwhile: its machines keep what was known
                    if busy is not None and wait is not self.lock and (busy is EVERY or row["host"] in busy):
                        kept.add(row["host"])
                        continue
                    row["seen"] = self.clock()                      # (looked at; `answered`: when it last said something)
                    row["answered"] = row["seen"] if row.get("ok") else (rows.get(row["host"]) or {}).get("answered") or 0
                    old = self.old_address(row["host"])
                    if old:
                        said = "reports to %s, the control page's address before" % old
                        row["notes"] = list(row.get("notes") or []) + [said]
                        if said not in ((rows.get(row["host"]) or {}).get("notes") or []):
                            self.audit("control", "still " + said, host=row["host"], hosts=[row["host"]])
                    rows[row["host"]] = row
                    seen.append(row["host"])
                    if row["host"] not in order:
                        order.append(row["host"])
                    self._put(path, json.dumps(dict(before, hosts=[rows[n] for n in order], time=before.get("time") or self.clock())))
                err = p.stderr.read()
                p.wait()
                p.stdout.close()
                p.stderr.close()
                if seen:                    # the machines of this look, in the fleet's order; one that left is gone
                    data = {"hosts": [rows[n] for n in order if n in seen or n in kept]}
                elif kept and before.get("hosts"):
                    return before           # nothing could be asked beside the job: what was known stays
                else:
                    try:                    # all at once (a kiwi-server before --stream), or nothing that can be read
                        data = json.loads("".join(tail))
                        if not isinstance(data, dict) or not isinstance(data.get("hosts"), list):
                            raise ValueError
                    except ValueError:
                        data = {"hosts": [], "error": str(util.failed(err or "".join(tail), "no output", 500))}
                data["time"] = (before.get("time") or self.clock()) if only else self.clock()
                self._put(path, json.dumps(data))
            finally:
                wait.release()
            try:
                if not only:
                    self.fleet_info(fresh=True)
            except (OSError, ValueError):
                pass
            try:                            # where each reports from: kept, and in the listing when it changed
                if self.note_sites(data):
                    self.fleet_info(fresh=True)
                    # the machines' pieces follow it (their Tang server's address, their resolver): made again now, not with the
                    # next job, which the network's stamp waited for (backlog 195)
                    self._pieces_stamp = None
                    self.publish()
            except (KiwiError, OSError, ValueError) as e:
                util.warn("control: where the machines report from was not kept: %s" % e)
            self._sweep_exports()
            try:                            # a machine that is back gets the apply that waited for it
                self._apply_who_is_back({h.get("host"): h for h in data.get("hosts") or []})
            except (OSError, ValueError) as e:
                util.warn("control: the waiting applies were not checked: %s" % e)
            return data
        finally:
            # over only once what it found is written: a page that says "checking" until then never
            # shows the look before as the new one
            self.looking = False

    def note_sites(self, data=None):
        """After a look: where each machine reports from (machtable.reported, from where() and each machine's facts),
        kept in the fleet's state (`reported`: {machine: {site, since}}), the one place cli.site_of reads it from: for
        Wake-on-LAN, LAN unlock, the runbook's site lines and the backup checks. On disk, as the fleet's state is: the
        last look is in RAM, and "since" counts across a restart. True when it changed."""
        from . import fleetstate, machtable
        try:                                # the listing as the last full look left it: no `list` run for this
            info = json.loads(util.read_text(os.path.join(self.run, "fleet.json")))
        except (OSError, ValueError):
            return False
        if not isinstance(info, dict):
            return False
        said = {h.get("host"): h for h in (data if data is not None else self.status() or {}).get("hosts") or []}
        ms = [{"name": h["name"], "role": h.get("role") or "", "standby_of": h.get("standby_of") or "",
               "site": h.get("site") or "home", "facts": (said.get(h["name"]) or {}).get("facts") or {}}
              for h in info.get("hosts") or [] if h.get("name")]
        if not ms:
            return False

        def note(state):
            stand = machtable.stands(ms, state.get("stands"), self.clock())      # (which machines share a router: bootrelay)
            if stand:
                state["stands"] = stand
            else:
                state.pop("stands", None)
            was = state.get("reported") if isinstance(state.get("reported"), dict) else {}
            now = machtable.reported(ms, was, self.clock())
            if now == was:
                return False
            if now:
                state["reported"] = now
            else:
                state.pop("reported", None)
            return True
        return bool(fleetstate.change(self.fleet_dir, note))

    def recover(self):
        """After a look: what the fleet's `recovery:` allows done about a machine that is gone
        (`kiwi-server gone`): told on the page, or restarted at its provider."""
        seen = os.path.join(self.run, "status.json")
        if self.locked() or not os.path.isfile(seen):
            return self.gone()
        if not self.lock.acquire(blocking=False):
            # a job holds machines: this waited for it, and kept the watch waiting with it. An update that restarted a
            # machine waits for its disk, which this would open: kiwi2, 17 Dec 2026, crumble-b at its LUKS prompt for 11
            # minutes. Those machines get Unlock disk, which runs beside jobs; the rest waits for the next round
            self._open_beside_jobs()
            return self.gone()
        try:
            r = subprocess.run(list(self.kiwi) + ["gone", self.fleet_path, "--porcelain", "--status", seen,
                                                   "--reports", self.reports_dir],
                               capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
        finally:
            self.lock.release()
        try:
            events = json.loads((r.stdout.strip().splitlines() or [""])[-1])["events"]
        except (ValueError, KeyError, TypeError):
            return self.gone()
        self._put(os.path.join(self.run, "recover.json"), json.dumps(events))
        for e in events:
            if e.get("kind") == "restarted":
                self.audit("control", "rebooted %s at its hosting provider: it was unreachable" % e["host"], host=e["host"])
            elif e.get("kind") == "closed":
                self.audit("control", e["text"], host=e["host"])
            elif e.get("kind") == "unlocked" and e["text"].endswith("it starts now"):
                self.audit("control", "forwarded a Tang server to %s: its disk was waiting for unlock at boot" % e["host"], host=e["host"])
                self._unlock_told[e["host"]] = (self.clock(), "control")
        return events

    def _open_beside_jobs(self):
        """Unlock disk for each machine that said it restarts (coming_back) and whose disk this node opens unasked (its
        LUKS password over SSH, or the Tang server forwarded to it: unlock.opened_unasked, as careful.kept_from_restart
        lets an update restart it): once per restart. The job waits up to five minutes for its boot system."""
        from . import config, unlock
        coming = self.coming_back()
        if not coming:
            return []
        try:
            fleet = config.Fleet.load(self.fleet_path)
        except (KiwiError, OSError, ValueError):
            return []
        started = []
        for name in coming:
            h = fleet.hosts.get(name)
            try:
                opens = h is not None and unlock.opened_unasked(h) and (
                    unlock.ssh_only(h) or (unlock.wanted(h) and bool(unlock.forwarded(h))))
                said = os.path.getmtime(os.path.join(self.reports_dir, name + ".last"))
            except (KiwiError, OSError, KeyError, TypeError, AttributeError):
                continue
            if not opens or self._opened_beside.get(name) == said:
                continue
            self._opened_beside[name] = said
            # (no person's tap: without the emergency key, and no LUKS password where Tang servers open it)
            started.append(self.start("unlock", [name], user="control", at="no-emergency"))
        return started

    def tell(self):
        """After a look: every service asked for a page, what is wrong kept with its time, and a
        message about what changed (`kiwi-server notify`). The file it keeps is on the disk, with
        no secret in it: the status page reads it, also while the keys are locked."""
        seen = os.path.join(self.run, "status.json")
        if self.locked() or not os.path.isfile(seen):
            return None
        argv = list(self.kiwi) + ["notify", self.fleet_path, "--porcelain", "--status", seen, "--state", self.health_file]
        if os.path.isfile(os.path.join(self.run, "recover.json")):
            argv += ["--events", os.path.join(self.run, "recover.json")]
        news = self._restarts_due()
        if news:
            self._put(os.path.join(self.run, "restarts.json"), json.dumps(news))
            argv += ["--restarts", os.path.join(self.run, "restarts.json")]
        with self.lock.anyway():
            r = subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
        try:
            said = json.loads((r.stdout.strip().splitlines() or [""])[-1])
        except ValueError:
            return None
        for x in news:          # (told once: never again for that restart, also not when this node restarts: it is not kept)
            if (self._restart_news.get(x["host"]) or {}).get("boot") == x["boot"]:
                del self._restart_news[x["host"]]
            self._restart_told[x["host"]] = dict(x, told=self.clock())
        for way in said.get("sent") or []:
            self.audit("control", ("told by %s: %s" % (way["channel"], "; ".join(e["text"] for e in said.get("events") or [])[:300]))
                       if way["ok"] else "could not tell by %s: %s" % (way["channel"], way["why"]))
        self.write_public()
        return said

    def _restarts_due(self):
        """Wait briefly for the unlocking method and for other restarts beside this node's."""
        from . import bootopen
        out, own = [], self._restart_news.get(os.environ.get("KIWI_CONTROL_HOST"))
        for name, r in sorted(self._restart_news.items()):
            o = self.opened().get(name) or {}
            how = o.get("how") if o.get("boot") == r["boot"] else None
            if own and abs(own["at"] - r["at"]) < self.TOGETHER:
                if self.clock() - own["since"] < self.TOGETHER:
                    continue
            elif not how and self.clock() - r["since"] < bootopen.WAIT:
                continue
            if how == "password" and not r.get("why"):      # opened through Kiwi: its wait was told already
                del self._restart_news[name]
                continue
            out.append(dict(r, host=name, how=how or ""))
        return out

    RESTART_TOLD_KEEP = 86400   # seconds a restart nobody planned stays in restarted() after it was told

    def restarted(self):
        """[{host, at, how}] of the machines back from a restart nobody planned and unlocked without a person, as the
        message after a look told them (tell, _restarts_due), for a day after: a closed Kiwi asks /api/watch and says each
        once by host and `at` (527). `at`: when it started; `how`: who opened its disk (bootopen: tang, tpm, ...; "" not
        known). Not kept beyond a restart of this node, as the message's news is not."""
        now = self.clock()
        return [{k: x[k] for k in ("host", "at", "how", "why", "after") if k in x} for _n, x in sorted(self._restart_told.items())
                if now - x["told"] < self.RESTART_TOLD_KEEP]

    def write_public(self):
        """What the public pages' own container may show (KIWI_PUBLIC_DIR, mounted there read-only):
        the services open to the Internet and whether they work, the network's domain, its CA's
        certificate. No fleet, no key, nothing about the machines: a page for strangers never runs
        where the network is kept (the owner, 18 Nov 2026: "this whole thing is about security")."""
        folder = os.environ.get("KIWI_PUBLIC_DIR", "")
        if not folder or not os.path.isdir(folder):
            return False
        from . import health as healthmod
        try:
            self._put(os.path.join(folder, "health.json"), json.dumps(healthmod.for_strangers(self.health())))
            info, path = self.fleet_info(), os.path.join(folder, "info.json")
            if info or not os.path.isfile(path):        # (the store is closed: what it said last stays, web.public_join asks for it)
                self._put(path, json.dumps({"domain": (info or {}).get("domain") or ""}))
            pem = self.ca_pem() or ""
            if pem.startswith("-----BEGIN CERTIFICATE-----") and "PRIVATE" not in pem:
                self._put(os.path.join(folder, "ca.pem"), pem)
        except (OSError, KiwiError) as e:
            util.warn("control: the public pages' data was not written: %s" % e)
            return False
        return True

    @property
    def health_file(self):
        return os.path.join(self.dir, "health.json")

    def health(self):
        """What the looks have kept (health.py): {} before the first one."""
        try:
            return json.loads(util.read_text(self.health_file)) if os.path.isfile(self.health_file) else {}
        except (OSError, ValueError):
            return {}

    # What should not have happened and needs an eye, for a phone that is closed (GET /api/watch; the owner, 20 Dec 2026: "I
    # don't want to be bombarded if something happens that should happen", but "emergency stuff or something weird"). Few, and
    # certain: each is a line of the audit log. The text is for a lock screen: machines, no addresses, no names of people
    ODD = {"joined as controller with a controller invite": "A new controller joined the network",
           "joined as controller by a login": "New device, by a login: %s",
           "Reboot on Tang loss": "Reboot on Tang loss restarted %s",
           "changed the control password": "The network password was changed",
           "the recovery key set a new control password": "The network password was changed with the recovery key",
           "stopped the credential reset": "The credential reset was stopped",
           "a credential reset set a new network password and recovery key": "The network password and the recovery key were replaced",
           "disk password refused": "%s refused a LUKS password at boot", "boot key differs": "The boot system of %s shows another SSH key",
           "install file asked for again": "Somebody else may have %s's install file: it was asked for again after it went",
           "install file refused to another device": "Another device asked for %s's install file and was refused",
           "install media used again": "Somebody used %s's install media again after it was set up",
           "old install media used": "Somebody used old install media of %s",
           "install media used while it ran": "Install media of %s were used while it was running",
           "join request not answered": "Nobody answered %s's request to manage the network",
           "asks to manage the network, with a controller invite that was used already": "A controller invite was used a second time (%s)"}
    ODD_HOURS = 24
    WRONG_IN_A_ROW = 5

    def odd(self, who="", now=None):
        """[{key, text, at}], newest first: the last day's, 20 at most. Not what `who` did (the phone that asks knows). Before
        them a credential reset, for as long as it is under way: no line of the log, which others could fill up."""
        from . import timeline
        now = now if now is not None else self.clock()
        # A machine can report a start hours after another that started with it. Sort by start, keeping
        # entries at the same second in audit order (login successes and failures).
        seen = [(e["at"] if e.get("what") in ("restarted unasked", "Reboot on Tang loss") and isinstance(e.get("at"), int)
                 else timeline._ts(e.get("when") or e.get("time")), e) for e in reversed(self.audit_tail(1000, ssh=False))]
        seen = sorted(((t, e) for t, e in seen if t and now - self.ODD_HOURS * 3600 <= e.get("found", t) <= now + 300), key=lambda x: x[0])
        out, wrong, restarts = [], [], []
        for t, e in seen:
            what, host = e.get("what"), (e.get("hosts") or ["A machine"])[0]
            if what == "restarted unasked":
                # a power cut takes many at once: one entry
                if restarts and t - restarts[-1]["at"] < self.TOGETHER and host not in restarts[-1]["hosts"]:
                    restarts[-1]["hosts"].append(host)
                    restarts[-1]["found"] = min(restarts[-1]["found"], e.get("found", t))
                    restarts[-1]["after"] = restarts[-1]["after"] or e.get("after")
                else:
                    restarts.append({"at": int(t), "hosts": [host], "found": e.get("found", t), "after": e.get("after")})
            elif what == "login failed":
                wrong = [x for x in wrong if t - x < 600] + [t]
                if len(wrong) == self.WRONG_IN_A_ROW:
                    out.append({"key": "logins:%d" % t, "text": "%d wrong passwords in a row at the control page" % len(wrong), "at": int(t)})
            elif re.match(r"login($| on )", str(what)):
                wrong = []
            elif str(what).startswith((emergencylogin.SAID, emergencylogin.DENIED)):
                wrong, denied = [], str(what).startswith("denied")
                if not str(what).endswith(", on " + who):       # (the phone it was done on knows)
                    out.append({"key": "emergency-%s:%s" % ("denied" if denied else "login", e.get("emergency_id") or int(t)), "at": int(t),
                                "text": "The person it names denied an emergency login" if denied else
                                emergencylogin.TOLD_KEY if e.get("by_key") else emergencylogin.TOLD})
            elif str(what).startswith("removed controller "):
                name = str(what)[19:].partition(":")[0]
                if not e.get("told") and e.get("user") != who and (not who or self.hears_removal(who, e)):
                    out.append({"key": "removed-%s:%d" % (name, t), "text": self.removal_words(name, e), "at": int(t)})
            elif what in self.ODD and e.get("user") != who:
                text = self.ODD[what]
                out.append({"key": "%s:%s:%d" % (re.sub(r"[^a-z]+", "-", what)[:24], host if "%s" in text else "network", t),
                            "text": text % host if "%s" in text else text, "at": int(t)})
        for r in restarts:
            n = len(r["hosts"])
            if r["hosts"] == [os.environ.get("KIWI_CONTROL_HOST")] and now - r["found"] < self.TOGETHER:
                continue
            text = "%s restarted, not planned" % r["hosts"][0] if n == 1 else "%d machines restarted, not planned." % n
            if r["after"]:
                text = text.rstrip(".") + ". It happened some time since %s." % r["after"]
            out.append({"key": "restart:%d" % r["found"], "at": r["at"], "text": text})
        return self.cred_reset().odd(who) + sorted(out, key=lambda x: -x["at"])[:20]

    def emergencies(self):
        """The emergencies told and not taken yet (health.update): [{key, text, since, by}]: a machine
        that runs a part the network needs, gone. `by` is set once someone said "I have it"."""
        try:
            acks = json.loads(util.read_text(os.path.join(self.dir, "acks.json")))
        except (OSError, ValueError):
            acks = {}
        out = []
        why = self.charge.holds()
        if why:
            out.append({"key": "control:charge", "text": "%s: no automatic jobs here" % why, "since": self.charge.now().get("since") or 0, "by": ""})
        for key, item in sorted((self.health().get("items") or {}).items()):
            if item.get("emergency") and item.get("told"):
                ack = acks.get(key) or {}
                out.append({"key": key, "text": item.get("text") or key, "since": item.get("since") or 0,
                            "by": ack.get("by") if ack.get("at", 0) >= (item.get("since") or 0) else ""})
        return out

    def ack(self, key, who):
        """Someone has it: the emergency `key` is told no more (a file of its own beside the look's
        state, which the look never writes). Activity says who."""
        if not re.match(r"^[a-z]+:[A-Za-z0-9._:-]{1,200}$", key or ""):
            raise KiwiError("which incident?")
        path = os.path.join(self.dir, "acks.json")
        with self.lock.anyway():
            try:
                acks = json.loads(util.read_text(path))
            except (OSError, ValueError):
                acks = {}
            acks = {k: v for k, v in acks.items() if self.clock() - (v.get("at") or 0) < 7 * 86400}
            acks[key] = {"by": who, "at": int(self.clock())}
            util.write_text(path, json.dumps(acks, sort_keys=True) + "\n", 0o600)
        self.audit(who, "has it: %s" % key.split(":", 1)[-1], part=key)

    def gone(self):
        """What the last look said about machines that do not answer: [{host, kind, text}]."""
        path = os.path.join(self.run, "recover.json")
        try:
            return json.loads(util.read_text(path)) if os.path.isfile(path) else []
        except ValueError:
            return []

    def fleet_info(self, fresh=False):
        """What the fleet file says: every machine with its role, web addresses and next step
        (`list --porcelain`). Kept in RAM; asked again after a job and with every look."""
        path = os.path.join(self.run, "fleet.json")
        if self.locked():
            return None
        if fresh or not os.path.isfile(path):
            r = subprocess.run(list(self.kiwi) + ["list", self.fleet_path, "--porcelain"], capture_output=True,
                               text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
            try:
                data = json.loads(r.stdout)
                from . import health as healthmod
                healthmod.register(data.get("pages"))      # what each site is called, from its module
            except ValueError:
                return None
            self._put(path, r.stdout)
            return data
        try:
            data = json.loads(util.read_text(path))
        except (OSError, ValueError):
            return None
        from . import health as healthmod
        healthmod.register(data.get("pages"))
        return data

    # ---- logins: what a person types to get into a service ------------------------------
    def logins(self, host):
        """The logins of one machine's services with their passwords (`logins --porcelain`):
        [{module, label, address, user, has_password, password, note}]. Asked anew every time
        and handed on: nothing of it is kept here, in memory or on a disk. KiwiError says why not;
        only what the command wrote as its error is in it, never what it printed."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if not HOST.match(host or ""):
            raise util.NamedError("no-such-machine", "not a machine's name: %r" % host)
        try:
            r = subprocess.run(list(self.kiwi) + ["logins", self.fleet_path, host, "--porcelain"], capture_output=True,
                               text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=120)
        except subprocess.TimeoutExpired:
            raise KiwiError("the logins of %s took too long to work out" % host)
        try:
            return next(h["logins"] for h in json.loads(r.stdout)["hosts"] if h["name"] == host)
        except (ValueError, KeyError, TypeError, StopIteration):
            raise util.failed(r.stderr, "no answer")

    # ---- devices: phones and laptops on the VPN ---------------------------------------
    def devices(self):
        d = os.path.join(self.fleet_dir, "secrets", "devices")
        if self.locked() or not os.path.isdir(d):
            return []
        from . import machtable
        return machtable.device_names(d)

    def left_on(self, name):
        """The masters a removed device is still on (secrets/devices/NAME@MASTER.conf without its own file): one did not answer
        when it was removed. It is no device any more, and Remove again takes it off there."""
        d = os.path.join(self.fleet_dir, "secrets", "devices")
        if self.locked() or not HOST.match(name or "") or not os.path.isdir(d) or os.path.isfile(os.path.join(d, name + ".conf")):
            return []
        return sorted(f[len(name) + 1:-5] for f in os.listdir(d) if f.startswith(name + "@") and f.endswith(".conf"))

    def device_rows(self):
        """Every device with what its file says: [{name, address, group, split, places, internet}]. Its address and
        what goes through the tunnel are read; its key stays where it is. With two masters in use (two-masters.md):
        its address on each (`places`), and the master that carries its Internet (`internet`, its first peer)."""
        from . import machtable
        names = self.devices()
        if not names:
            return []
        d = os.path.join(self.fleet_dir, "secrets", "devices")
        info = self.fleet_info() or {}
        groups = info.get("groups") or {}
        two = machtable.masters_in_use(info)
        masters = {str(h.get("wg_host")): (h["name"], h.get("site") or "home") for h in info.get("hosts") or [] if h.get("wg_host")}

        def read():
            return machtable.device_rows(d, names, info)
        try:
            changed = os.stat(d).st_mtime_ns
        except OSError:
            changed = 0
        try:
            said = os.stat(self._whose_file()).st_mtime_ns
        except OSError:
            said = 0
        return self._read_once("devices", read, also=(tuple(names), changed, said, tuple(sorted(groups.items())),
                                                      tuple(sorted(masters.items())), json.dumps(two, sort_keys=True),
                                                      json.dumps([info.get(k) for k in ("exits", "group_exits", "member_of", "no_group", "groups_wait", "admin_groups",
                                                                                        "admin_blocked")], sort_keys=True)))

    def device_config(self, name):
        """A device's WireGuard config (from the open store), or None."""
        if self.locked() or not HOST.match(name or ""):
            return None
        path = os.path.join(self.fleet_dir, "secrets", "devices", name + ".conf")
        return util.read_text(path) if os.path.isfile(path) else None

    @staticmethod
    def _enroll_said(name, lines, job=False):
        """What to say beside the config or above the job's log. Only the push that failed goes into the answer;
        the rest of enroll's stderr stays in the log."""
        from . import jobsummary
        other = []                              # a device is added here and now, without a job to write its log
        untold = jobsummary.not_told(lines, other=None if job else other)
        for master, why in untold.items():
            util.warn("control: adding %s to the VPN: %s was not told: %s" % (name, master, why))
        for line in other:
            util.warn("control: adding %s to the VPN: %s" % (name, line.removeprefix("warning: ")))
        return "%s was added to the VPN. %s" % (name, jobsummary.untold_words(untold)) if untold else ""

    def add_device(self, name, group="", user="admin", split=False, public_key=""):
        """A new phone or laptop on the VPN: the master makes its key and address
        (`enroll`). `split`: only the network (and the linked networks) through the tunnel, not
        everything. `public_key`: the WireGuard key the phone made itself (docs/design/phone-vpn.md):
        every master in use takes it, none keeps a private key, and the config's PrivateKey line is
        empty for the phone to fill in. Returns its config; KiwiError says why not."""
        from . import wgconf
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if not HOST.match(name or ""):
            raise KiwiError("a name for the device: lowercase letters, digits and dashes, like annas-phone")
        if name.endswith("-join"):
            raise KiwiError("a name ending in -join is a phone's one-time VPN key: give the device another name")
        if public_key and not wgconf.is_public_key(public_key):
            raise util.NamedError("not-a-key", "public_key is not a WireGuard public key (44 letters and digits ending in =)")
        if name in self.devices():
            raise util.NamedError("device-exists", "a device called %s exists already" % name)
        if public_key and not group:
            group = self.own_group()
        argv = list(self.kiwi) + ["enroll", self.fleet_path, name] + (["--group", group] if group else []) + (["--split"] if split else []) \
            + (["--public-key", public_key] if public_key else []) + ["--porcelain"]
        with self.lock:
            r = subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._app_env())
            self.save_fleet()
        if r.returncode != 0:
            masters = [h for h in (self.fleet_info() or {}).get("hosts") or [] if h.get("role") == "master" and not h.get("standby_of")]
            if masters and not any(h.get("phase") == "applied" for h in masters):      # (it said "Permission denied (publickey)")
                raise util.NamedError("master-not-set-up", "%s is not set up yet. Devices join the VPN once it runs."
                                      % " or ".join(h["name"] for h in masters))
            raise util.failed(r.stderr or r.stdout, "the master did not take the new device")
        try:
            got = json.loads(r.stdout.strip().splitlines()[-1]).get("ready")
        except (ValueError, IndexError, AttributeError):
            got = None
        said = self._enroll_said(name, (r.stderr or "").splitlines())
        self._ready[name] = {"ready": got if isinstance(got, dict) else {}, "said": said}
        self.audit(user, "added the device %s%s" % (name, " with the WireGuard key made on it" if public_key else ""))
        return self.device_config(name)

    def device_said(self, name):
        """A warning when added, kept with ready so a phone asking again gets the same answer."""
        return self._ready.get(name, {}).get("said", "")

    def device_ready(self, name):
        """[{name, ready}] for each master in the device's config, in its order: whether that master's running VPN server had
        the device's key when it was added here (true), or gets it later (false: within ten seconds, or, not reached then, with
        its next update). ready is null when that is not known (asked again after this control node started anew)."""
        kept = self._ready.get(name, {}).get("ready")
        masters = (self.device_info(name) or {}).get("masters") or []
        return [{"name": m["name"], "ready": kept.get(m["name"], False) if kept is not None else None} for m in masters if m.get("name")]

    def own_group(self):
        """The group of a controller's own phone when it names none: one that opens the control page (`devices`), which
        it manages the network on. The usual one for a new device (`family`) has the apps only."""
        info = self.fleet_info() or {}
        got = [g for g in info.get("admin_groups") or [] if g not in (info.get("admin_blocked") or [])]
        return "devices" if "devices" in got else got[0] if got else ""

    def page_reach(self):
        """Could a device open this page once it is on the VPN only (the first machine's "Set up" moves it there)?
        {ok, waiting: [names]}: ok when one that may open the admin pages has connected; `waiting`: those that may and
        have not yet. Without one, a person locks themselves out of a network that has no other door (the first-use
        walk, 15 Dec 2026)."""
        info = self.fleet_info() or {}
        admin = info.get("admin_groups")
        hosts = info.get("hosts") or []
        if admin is None or hosts and not any(h.get("role") == "master" for h in hosts):    # (no master: no VPN, it opens in the local network)
            return {"ok": True, "waiting": []}
        may = [r["name"] for r in self.device_rows() if not r["name"].endswith("-join") and r["admin"]]
        for n in may[:8]:
            if (self.device_seen(n) or {}).get("seen"):
                return {"ok": True, "waiting": []}
        return {"ok": False, "waiting": may}

    SEEN_FOR = 10       # seconds an answer of `device seen` is kept: a page that waits for a phone asks every 5 s

    def device_seen(self, name):
        """{name, seen, masters}: when a device last shook hands with each master's VPN server (kiwi-server device
        seen), for the live row on the last step of Add smartphone (backlog 83). None: no such device, or no answer."""
        if self.locked() or not HOST.match(name or "") or name not in self.devices():
            return None
        kept = getattr(self, "_seen", {}).get(name)
        if kept and self.clock() - kept[0] < self.SEEN_FOR:
            return kept[1]
        try:
            r = subprocess.run(list(self.kiwi) + ["device", "seen", self.fleet_path, name, "--porcelain"], capture_output=True,
                               text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=60)
            got = json.loads(r.stdout.strip().splitlines()[-1]) if r.returncode == 0 and r.stdout.strip() else None
        except (subprocess.TimeoutExpired, ValueError, IndexError):
            got = None
        if got is not None:
            self._seen = dict(getattr(self, "_seen", {}), **{name: (self.clock(), got)})
        return got

    def device_cut(self, name, undo=False):
        """A device off every master's VPN server now (`kiwi-server device cut`): {master: done}, None when the masters
        could not be asked. No file of the network changes, so no job is waited for: remove_device follows. `undo`: it stays."""
        if self.locked() or not HOST.match(name or "") or name not in self.devices():
            return None
        try:
            r = subprocess.run(list(self.kiwi) + ["device", "cut", self.fleet_path, name, "--porcelain"] + (["--undo"] if undo else []),
                               capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env(), timeout=90)
            return json.loads(r.stdout.strip().splitlines()[-1])["masters"] if r.stdout.strip() else None
        except (subprocess.TimeoutExpired, ValueError, IndexError, KeyError, TypeError):
            return None

    def device_info(self, name):
        """{name, config, split, sum, address, vpn_subnet, masters, vpn_dns} of a device, or None: what the Kiwi app carries
        as the phone's VPN and looks at again to follow a change (`sum`). `address`, `vpn_subnet`, `masters`: what the
        config is, in plain fields (wgconf.described): one address, a peer per master in use. `vpn_dns`: where every
        master answers names (bootrelay.names_address), None where they do not."""
        from . import wgconf
        config = self.device_config(name)
        if config is None:
            return None
        allowed = re.search(r"^\s*AllowedIPs\s*=\s*(.*)$", config, re.M)
        try:
            info = self.fleet_info() or {}
        except (KiwiError, OSError, ValueError):
            info = {}
        masters = [x for x in info.get("masters") or [] if isinstance(x, dict) and x.get("name")]
        plain = wgconf.described(config, masters, (masters[0].get("mesh") if masters else "") or info.get("mesh") or "")
        return dict({"name": name, "config": config, "split": bool(allowed) and "0.0.0.0/0" not in allowed.group(1),
                     "sum": hashlib.sha256(config.encode()).hexdigest()[:16], "vpn_next": self.device_vpn_next(config),
                     "vpn_dns": info.get("vpn_dns") or None}, **plain)

    PHONES = "kiwi-phones.json"     # the devices Kiwi carries: when each last fetched its config, the new keys it was told

    def _phones_path(self):
        return os.path.join(self.dir, self.PHONES)

    def note_phone(self, name, vpn_next):
        """A device fetched its config through the API (only Kiwi does): when, and the new WireGuard keys of the masters
        it has been told (vpn_next). Names and public keys only."""
        with self._phones_lock:
            e = self._phones_kept().get(name)
            told = [k for k in (e.get("told") if isinstance(e, dict) else None) or [] if isinstance(k, str)]
            told += [x["new"] for x in vpn_next or [] if x.get("new") and x["new"] not in told]
            self._phone_put(name, seen=self.clock(), told=told[-8:])

    def _phones_kept(self, now=None):
        """What PHONES says: {name: {seen, told}} (note_phone), and of one that asked for the gateway nodes (device_near) `near`, when,
        `key`, its own public key, and `by`, the master whose pre-shared key signed that question. A list that was lost says {unsure:
        since when} of every device it may have named (rotate.phones_kept)."""
        from . import config, rotate as rotatemod
        try:
            return rotatemod.phones_kept(self._phones_path(), lambda: config.Fleet.load(self.fleet_path), self.clock() if now is None else now)
        except (KiwiError, OSError, ValueError):
            return {}

    def _phone_put(self, name, now=None, **what):
        """This of a phone, beside what is kept of it. Without a name, only put back a lost list."""
        from . import config, rotate as rotatemod
        path = self._phones_path()
        lost = False

        def fleet():
            nonlocal lost
            lost = True         # only a lost list needs the network's devices
            return config.Fleet.load(self.fleet_path)

        with self._phones_lock:
            try:
                got = rotatemod.phones_kept(path, fleet, self.clock() if now is None else now)
                if lost:
                    try:
                        data = util.read_bytes(path)
                    except FileNotFoundError:
                        pass
                    else:
                        # With no devices to put back, the next round sees the same file.
                        saved = path + ".unreadable-" + hashlib.sha256(data).hexdigest()[:16]
                        if not os.path.lexists(saved):
                            util.write_bytes(saved, data, 0o600)
                            util.warn("Cannot read %s. Kept a copy in %s." % (path, saved))
                        elif util.read_bytes(saved) != data:
                            raise KiwiError("Cannot keep a copy of %s. Check %s." % (path, saved))
                if name is None and (not lost or not got):
                    return
            except (KiwiError, OSError, ValueError) as e:       # (a list with this phone alone would say that there is no other)
                if name is None:
                    raise
                util.warn("control: %s asked, which is not noted: %s" % (name, e))
                return
            if name is not None:
                got[name] = dict({k: v for k, v in (got.get(name) or {}).items() if k != "unsure"}, **what)
            util.write_text(path, json.dumps(got) + "\n", 0o600)

    def kiwi_phones(self, now=None):
        """{name: [the new keys it was told]}: the devices Kiwi carries or may carry, that count now and are still on the VPN."""
        from . import rotate as rotatemod
        known = set(self.devices())
        return {n: told for n, told in rotatemod.kiwi_phones(self._phones_kept(), self.clock() if now is None else now).items() if n in known}

    def device_vpn_next(self, config):
        """[{address, old, new}]: a master whose WireGuard key is being rotated (docs/design/rotate-ca-vpn.md) and
        that this config's peer names, by either key: the Kiwi app follows as the agents do, taking the other key
        when that master stays silent through its tunnel for 150 s. Public keys only; [] when none."""
        from . import cli, config as configmod, rotate
        try:
            fleet = configmod.Fleet.load(self.fleet_path)
            under_way = rotate.wireguard_under_way(fleet)
        except (KiwiError, OSError, ValueError):
            return []
        keys = set(re.findall(r"(?m)^\s*PublicKey\s*=\s*(\S+)\s*$", config))

        def at(master, e):      # where the device's config reaches that master: a second master in its own range
            try:
                return cli.master_asked(fleet, fleet.hosts[master]) or e["address"]
            except (KiwiError, KeyError, AttributeError, TypeError, ValueError):
                return e["address"]
        return [{"address": at(m, e), "old": e["old"], "new": e["new"]}
                for m, e in sorted(under_way.items(), key=lambda me: me[1]["address"])
                if e.get("old") in keys or e.get("new") in keys]

    def set_device_split(self, name, split, user="admin"):
        """What goes through a device's VPN, changed: only the network (and the linked networks) or
        everything. The masters give its config again (`enroll --existing`): the device needs the new one.
        Returns it; KiwiError says why not."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if name not in self.devices():
            raise util.NamedError("no-such-device", "there is no device called %s" % name)
        argv = list(self.kiwi) + ["enroll", self.fleet_path, name, "--existing"] + (["--split"] if split else [])
        with self.lock:
            r = subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._app_env())
            self.save_fleet()
        if r.returncode != 0:
            raise util.failed(r.stderr or r.stdout, "the master did not give the WireGuard config again")
        with self.lock:
            self._own_put(name, tunnel="split" if split else "full")
        self.audit(user, "%s: traffic through the VPN: %s" % (name, "split tunnel" if split else "full tunnel"))
        return self.device_config(name)

    def set_device_groups(self, name, groups, user="admin"):
        """The VPN groups of a device or a desktop with a place on the VPN (Access rules decide what each group reaches; the owner,
        18 and 29 Dec 2026): what they give is added up, what one blocks is blocked, and in none ([]) it reaches nothing. Its VPN
        address and its WireGuard config stay; the rules come to the masters and nodes with their next apply (`device groups`).
        {groups, reaches, address, exit, exit_from, changed, machines: those that need the apply}; KiwiError says why not."""
        with self.lock:
            got = self._device_groups(name, groups)
            self.save_fleet()
        if got.get("changed"):
            self._audit_groups(user, name, got)
            self._groups_moved([name])
            self.fleet_info(fresh=True)
        return got

    def _groups_moved(self, names):
        """These devices came into a VPN group or left one: where that decides whether a computer unlocks by itself (the group's At boot, or
        its time that runs), the Tang servers are told now."""
        import yaml
        try:
            data = yaml.safe_load(util.read_text(self.fleet_path)) or {}
            bound = {str(n) for n, b in (data.get("clients") or {}).items() if isinstance(b, dict) and b.get("unlock")}
            if bound & set(names) and (self.group_times() or ((data.get("defaults") or {}).get("unlock") or {}).get("groups")):
                self._settle_tang()
        except (OSError, yaml.YAMLError, AttributeError) as e:      # (they hear it with their next report)
            util.warn("control: %s" % e)

    def _audit_groups(self, user, name, got):
        self.audit(user, "%s: VPN groups %s" % (name, ", ".join(got.get("groups") or []) or "none"))

    def _device_groups(self, name, groups, new=""):
        from . import access as accessmod
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if name not in self.devices():
            raise util.NamedError("no-such-device", "there is no device called %s" % name)
        groups = list(dict.fromkeys(str(g).strip() for g in groups))
        have = sorted(g for g in (self.fleet_info() or {}).get("groups") or {} if g != accessmod.JOIN_GROUP)
        gone = [g for g in groups if g not in have and not (new and g == new)]
        if gone:
            raise KiwiError("there is no VPN group called %s (there are: %s)" % (", ".join(gone) or '""', ", ".join(have) or "none"))
        if name.endswith("-join"):          # a phone's one-time place reaches this page only, until it ends
            raise KiwiError("%s is a phone's one-time VPN key: it stays in its group until it ends" % name)
        if name in dict(self.controllers()):    # a controller's own phone: never into groups that cut it off (as Add)
            from . import addone
            why = addone.manage_refused(self.group_choices(), groups)
            if why:
                raise util.NamedError("group-no-admin", why)
        argv = list(self.kiwi) + ["device", "groups", self.fleet_path, name] + (groups or [accessmod.NONE]) + ["--porcelain"]
        r = subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._app_env())
        try:
            got = json.loads(r.stdout.strip().splitlines()[-1]) if r.returncode == 0 else None
        except (ValueError, IndexError):
            got = None
        if not isinstance(got, dict):
            raise util.failed(r.stderr or r.stdout, "the VPN groups of %s were not changed" % name)
        return got

    def remove_device(self, name, user="admin"):
        """A device off the VPN (a lost phone): the master forgets its key. What the command warned of comes back, a machine that takes the
        device until its next update say: "off the VPN" alone was not the whole truth."""
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        if name not in self.devices() and not self.left_on(name):
            raise util.NamedError("no-such-device", "there is no device called %s" % name)
        with self.lock:
            r = subprocess.run(list(self.kiwi) + ["enroll", self.fleet_path, name, "--remove"], capture_output=True,
                               text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._app_env(names=True))
            self.save_fleet()
        if r.returncode != 0:
            raise util.failed(r.stderr or r.stdout, "the master did not remove the device")
        from . import config, unlock
        still = ""
        with self.lock:
            self._own_put(name, key=None, until=0)      # (a controller's own phone: its place is gone, what an admin said of it stays)
            with contextlib.suppress(KiwiError, OSError, ValueError):       # (the phone was a controller too; the device is gone already)
                fleet = config.Fleet.load(self.fleet_path)
                has = self._boot_key_still(fleet, name)
                still = unlock.still_in(has)
                if has and unlock.boot_keys_named(fleet, has, name):
                    self._sync_store()
        self.audit(user, "removed the device %s%s" % (name, ": " + still[:1].lower() + still[1:] if still else ""))
        return " ".join([ln[len("warning: "):].rstrip(".") + "." for ln in util.said(r.stderr).splitlines() if ln.startswith("warning: ")] +
                        ([still + "."] if still else []))

    # ---- one "Add a phone or computer" (addone.py) ------------------------------------------
    def group_choices(self):
        """The VPN's groups a new device may go into, each with what it may reach in the Access rules
        page's words: [{name, says, admin, default}]; [] for a network without groups. The group of the
        phones' one-time places (access.JOIN_GROUP) is never one of them."""
        from . import access as accessmod, addone
        info = self.fleet_info() or {}
        names = sorted(n for n in info.get("groups") or {} if n != accessmod.JOIN_GROUP)
        if not names:
            return []
        try:
            rows = (self.access() or {}).get("who") or []
        except (KiwiError, OSError, ValueError):
            rows = []           # the names alone: whether one opens the admin pages is not known then (no controller)
        return addone.groups(rows, names, info.get("default_group") or "")

    def has_vpn(self):
        """Does the network have a VPN (a master)? Without one (docs/design/no-master.md) a phone joins at home."""
        return any(h.get("role") == "master" for h in (self.fleet_info() or {}).get("hosts") or [])

    def control_machine(self):
        """The machine this control page runs on (its control part), or ""."""
        return next((h["name"] for h in (self.fleet_info() or {}).get("hosts") or []
                     if "control" in (h.get("modules") or [])), "")

    def join_group(self, user="admin", media=""):
        """The group of the phones' one-time places on the VPN (access.JOIN_GROUP): it reaches this control
        page and nothing else (no other device, no Internet, no other admin page). Made the first time a phone's
        code needs it, never offered as a choice. A code is made only once every master and this machine are known
        to have its rules: the apply that brought them ended well for each, or each was applied since the group was
        made. Until then NamedError join-group-pending says what to do; the first time, when those machines had
        nothing else waiting, their apply is started here. (Without its rules a master would give the one-time
        address what the plain mesh gets.) `media`: a machine whose install media's one-time VPN key needs it, the same way
        (media_join_group)."""
        from . import access as accessmod
        need, again = ("the one-time VPN key of %s's install media" % media, "make the install media again") if media \
            else ("the first phone code", "make the code again")
        info = self.fleet_info() or {}
        me = self.control_machine()
        if not me:
            raise KiwiError("no machine of the network runs the control app")
        hosts = [me] + [h["name"] for h in info.get("hosts") or [] if h.get("role") == "master" and h["name"] != me]
        markfile = os.path.join(self.dir, "join-group.json")
        try:
            mark = json.loads(util.read_text(markfile))
        except (OSError, ValueError):
            mark = {}
        group = accessmod.JOIN_GROUP
        if group not in (info.get("groups") or {}) and media:        # the media wait for the rules (_join_rules): nothing to apply
            with self.lock:
                if group in ((self.fleet_info(fresh=True) or {}).get("groups") or {}):
                    return int(self.clock())    # (other media made it meanwhile)
                r = subprocess.run(list(self.kiwi) + ["access", self.fleet_path, group, "--new", "control.%s" % me,
                                                      "--peers", "no", "--internet", "no", "--admin", "no"],
                                   capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
                if r.returncode:
                    raise KiwiError("the group of the one-time VPN keys was not made: %s" % util.failed(r.stderr, "?"))
                self.save_fleet()
            self.audit(user, "made the group %s: a machine's one-time VPN key reaches only this control page" % group)
            self.fleet_info(fresh=True)
            mark = {"made": int(self.clock())}
            os.makedirs(self.dir, exist_ok=True)
            util.write_text(markfile, json.dumps(mark) + "\n", 0o600)
            return mark["made"]
        if group not in (info.get("groups") or {}):
            waiting = [h for h in hosts if h in (info.get("changed") or [])]
            with self.lock:
                r = subprocess.run(list(self.kiwi) + ["access", self.fleet_path, group, "--new", "control.%s" % me,
                                                      "--peers", "no", "--internet", "no", "--admin", "no"],
                                   capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._env())
                if r.returncode:
                    raise KiwiError("the group of the one-time VPN keys was not made: %s" % util.failed(r.stderr, "?"))
                self.save_fleet()
            self.audit(user, "made the group %s: a %s one-time VPN key reaches only this control page"
                       % (group, "machine's" if media else "phone's"))
            self.fleet_info(fresh=True)
            mark = {"made": int(self.clock())}
            if not waiting:             # their other changes are never applied unasked
                mark["job"] = self.start("apply", hosts, user=user)
            os.makedirs(self.dir, exist_ok=True)
            util.write_text(markfile, json.dumps(mark) + "\n", 0o600)
            if waiting:
                raise util.NamedError("join-group-pending", "%s needs the group %s on %s: apply %s first "
                                      "(Overview, Not applied yet), then %s"
                                      % (need, group, ", ".join(hosts), ", ".join(waiting), again))
            raise util.NamedError("join-group-pending", "%s needs the group %s on %s: they take it now "
                                  "(Activity, job %s). %s when that is done, in a few minutes"
                                  % (need, group, ", ".join(hosts), mark["job"], again[0].upper() + again[1:]))
        if "made" not in mark:          # made elsewhere, or before this was noted: an apply from now on proves it
            mark = {"made": int(self.clock())}
            os.makedirs(self.dir, exist_ok=True)
            util.write_text(markfile, json.dumps(mark) + "\n", 0o600)
        if media:
            return int(mark["made"])
        job = self.job(mark["job"]) if mark.get("job") else None
        if job and job.get("state") in ("waiting", "running"):
            raise util.NamedError("join-group-pending", "%s still take the group %s (Activity, job %s): %s when that "
                                  "is done" % (", ".join(hosts), group, mark["job"], again))
        applied = {h["name"]: int(h.get("applied") or 0) for h in info.get("hosts") or []}
        done = set(job.get("hosts") or []) if job and job.get("state") == "ok" else set()
        missing = [h for h in hosts if h not in done and applied.get(h, 0) < mark["made"]]
        if missing:
            if job and job.get("state") not in ("ok", None):
                raise util.NamedError("join-group-pending", "the apply that brings the group %s did not end well (Activity, "
                                      "job %s): apply %s again, then %s"
                                      % (group, mark["job"], ", ".join(missing), again))
            raise util.NamedError("join-group-pending", "%s %s not taken the group %s yet: apply %s (Machines), then %s"
                                  % (", ".join(missing), "has" if len(missing) == 1 else "have", group, ", ".join(missing),
                                     again))

    JOIN_WAIT = 900         # seconds media with a one-time VPN key wait for the masters to take its group's rules, at most

    def media_join_group(self, action, hosts, user="admin", only=False, again=False, plan=None):
        """Install media that carry a one-time VPN key (install.over_vpn): the group the key goes into (join.its_group: one that
        reaches nothing, else access.JOIN_GROUP, made here where the network has neither, as for the first phone code) has to be
        on every master first. In no group the key reaches everything; with the group's rules not taken yet
        it reaches what they said before. The machines take them within minutes without an apply, so the media wait for that
        (_join_rules) and say so; they asked for applies nobody needed (lab, 26 Dec 2026). Returns what they wait for,
        {group, since, hosts}, or None. Set up alone (`only`) makes no media; a network without a master has no VPN, nor one
        whose control page runs on no machine of it a control node (join.groupless: as ever)."""
        from . import access as accessmod
        if action not in ("build", "setup") or (action == "setup" and only):
            return None
        info = self.fleet_info() or {}
        me = self.control_machine()
        if not me or not self.has_vpn():
            return None
        rows = {h["name"]: h for h in info.get("hosts") or []}
        for name in hosts:
            h = rows.get(name) or {}
            if plan is not None:
                # The command checks this same choice when its turn comes. If the media or the join key
                # went away, the next question takes the build path, with the group's rules first.
                if not plan["build"] or not plan["join"]:
                    continue
            else:
                if not h.get("over_vpn") or (action == "setup" and h.get("phase") != "build" and not again):
                    continue
                if os.path.isfile(os.path.join(self.fleet_dir, "secrets", "join", "%s.conf" % h.get("hostname"))):
                    continue
                if action == "setup" and again:
                    from . import install
                    if not install.saved(self.fleet_path, name, self.media_dir())["build"]:
                        continue
            group = self._join_group_of(info)
            if group == accessmod.JOIN_GROUP:
                self.join_group(user, media=name)
            # the masters in use alone (a standby takes the peers with its next update): they keep the key to what its group reaches. Not this machine (a phone's key comes to
            # its page, a machine's does not). From now: whatever changed before is in pieces made after it (_join_rules)
            return {"group": group, "since": self.clock(), "asked": int(self.clock()),
                    "hosts": [x["name"] for x in info.get("hosts") or [] if x.get("role") == "master" and not x.get("standby_of")]}
        return None

    @staticmethod
    def _join_group_of(info):
        """The group a machine's one-time VPN key goes into now (join.its_group): one that reaches nothing, else access.JOIN_GROUP."""
        from . import access as accessmod
        closed = info.get("closed_group") or ""
        return next((g for g, net in (info.get("groups") or {}).items() if closed and net == closed), "") or accessmod.JOIN_GROUP

    def _rules_file(self):
        return os.path.join(self.dir, "access-changed.json")

    def _rules_at(self, group):
        """When the rules of a VPN group were last changed here (save_access), or 0."""
        try:
            return float((json.loads(util.read_text(self._rules_file())) or {}).get(group) or 0)
        except (OSError, ValueError, TypeError, AttributeError):
            return 0

    def _rules_changed(self, names):
        try:
            got = json.loads(util.read_text(self._rules_file()))
        except (OSError, ValueError):
            got = {}
        got = dict(got if isinstance(got, dict) else {}, **{n: self.clock() for n in names})
        os.makedirs(self.dir, exist_ok=True)
        util.write_text(self._rules_file(), json.dumps(got, sort_keys=True) + "\n", 0o600)

    def _join_rules(self, meta):
        """The hold of install media whose one-time VPN key needs its group's rules on the masters (media_join_group): (words, "")
        until each runs pieces made by a run that began after the job was asked for and after the group's last change, ("", why)
        when one has not JOIN_WAIT after this hold began: nothing is made then. A run that made no master's pieces, a master's
        apply time, or pieces that look the same do not count (an outside review, 26 Dec 2026: a run that read the network
        before the change, a group made by a push). The group is looked at again each time: changed, or another one picked
        meanwhile, it waits for that. ("", "") for any other job. Called with _turns held."""
        w = meta.get("join_wait")
        if not w:
            return "", ""
        now = self.clock()
        w.setdefault("first", now)
        group = self._join_group_of(self.fleet_info() or {})
        if group != w["group"]:
            w.update(group=group, since=now)
        w["since"] = max(float(w["since"]), self._rules_at(w["group"]))
        made = self.__dict__.get("_made_at") or {}
        eng = self.engine()
        missing = [h for h in w["hosts"] if not (made.get(h, 0) > w["since"] and (eng.get(h) or {}).get("state") in ("current", "held"))]
        if not missing:
            return "", ""
        if self.__dict__.get("_pieces_began", 0) <= w["since"]:
            self._pieces_stamp = None           # (none made since: a run now, also when nothing looks changed)
            self.publish()
        who = " and ".join(", ".join(missing).rsplit(", ", 1))
        if now - float(w["first"]) > self.JOIN_WAIT:
            return "", ("%s %s not taken the rules of the group %s in %d minutes, so no install media were made. Apply %s "
                        "(Machines), then make the install media again" % (who, "has" if len(missing) == 1 else "have", w["group"],
                                                                            self.JOIN_WAIT // 60, who))
        return "until %s %s the rules of the group %s (taken within minutes, no apply needed)" % (
            who, "has" if len(missing) == 1 else "have", w["group"]), ""

    def _phone_codes_file(self):
        return os.path.join(self.dir, "phone-codes.json")

    def _phone_codes(self):
        try:
            got = json.loads(util.read_text(self._phone_codes_file()))
        except (OSError, ValueError):
            return {}
        return got if isinstance(got, dict) else {}

    def _phone_code_put(self, place, **changes):
        """A phone's one-time place on the VPN, noted (names and times only): when it goes (`until`), the name the
        phone joined as, and the tries to take it off. A place not noted yet is noted only with `for`."""
        with self._phone_lock:
            held = self._phone_codes()
            if place in held or "for" in changes:
                held[place] = dict(held.get(place) or {}, **changes)
                os.makedirs(self.dir, exist_ok=True)
                util.write_text(self._phone_codes_file(), json.dumps(held, sort_keys=True) + "\n", 0o600)

    def _phone_code_drop(self, place, due=None):
        """A one-time place's note, forgotten: with `due`, only if it is still the one that was due then and no master
        has the place (looked at under the lock: a new code for the same name may have noted it again meanwhile)."""
        with self._phone_lock:
            held = self._phone_codes()
            v = held.get(place)
            if v is None or (due is not None and (v.get("until", 0) > due or self.place_anywhere(place))):
                return False
            held.pop(place)
            util.write_text(self._phone_codes_file(), json.dumps(held, sort_keys=True) + "\n", 0o600)
            return True

    def place_anywhere(self, place):
        """Is a device's place on any master still in the fleet (its config, or a second master's NAME@MASTER)?"""
        d = os.path.join(self.fleet_dir, "secrets", "devices")
        return os.path.isdir(d) and any(f == place + ".conf" or (f.startswith(place + "@") and f.endswith(".conf"))
                                        for f in os.listdir(d))

    PLACE_LIFE = 3600       # a joined phone's one-time place, at most: the master ends it too, at the code's end + this

    def phone_code(self, base_url, name, group="", user="admin", split=False, tunnel_choice=False):
        """The one QR code of a phone that may be a controller (addone.phone_link): an invite for the name, and
        where the network has a VPN a one-time place on it (NAME-join, only the network through it, in the group
        access.JOIN_GROUP that reaches only this control page) whose config rides in the code, so the Kiwi app
        reaches this page from anywhere before the phone has its own place. It is noted before it is made (a place
        made in part is found and taken off, or used again by the next try). It goes when the invite runs out
        unused, two minutes after the phone made its own place, an hour after the join at the latest
        (sweep_phone_codes), and each master ends it by itself as well (backup.end_key_at), also while this
        page is locked. `split`: the tunnel of the phone's own place; `tunnel_choice`: its person may change that (_own_new).
        Returns {name, link, until, vpn, tunnel, tunnel_choice}."""
        from . import access as accessmod, addone
        if self.locked():
            raise KiwiError("the secret store is closed: log in")
        name = (name or "").strip().lower()
        if not addone.PHONE_NAME.match(name) or name.endswith("-join"):
            raise KiwiError("a name for the phone: lowercase letters, digits and dashes, up to 28, like annas-phone; "
                            "not ending in -join")
        self.join_logins.may_bring(user)        # (before its place on the VPN is made)
        if name in dict(self.controllers()):
            raise util.NamedError("computer-exists", "a controller called %s manages the network already: give the phone "
                                                     "another name" % name)
        place = addone.bootstrap_name(name)
        have = self.devices()
        if name in have:
            raise util.NamedError("device-exists", "a device called %s exists already" % name)
        rec = self._phone_codes().get(place)
        again = self.place_anywhere(place)
        if again and not (rec and rec.get("for") == name and not rec.get("joined")):
            raise util.NamedError("device-exists", "a device called %s exists already" % place)
        config = ""
        if self.has_vpn():
            self.join_group(user)
            # noted first: whatever comes of the making, the sweep finds it
            self._phone_code_put(place, **{"for": name, "until": self.clock() + 900 + self.PLACE_LIFE, "joined": "",
                                           "group": group})
            ends = int(self.clock()) + 900 + self.PLACE_LIFE + 300
            argv = list(self.kiwi) + ["enroll", self.fleet_path, place, "--group", accessmod.JOIN_GROUP, "--split",
                                      "--ends", str(ends)] + (["--existing"] if again else [])
            with self.lock:
                r = subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir, env=self._app_env())
                self.save_fleet()
            config = self.device_config(place) or ""
            if r.returncode != 0 or not config:
                raise util.failed(r.stderr or r.stdout, "the master made no VPN config for %s" % place)
            self.audit(user, "made the one-time VPN key %s, for the phone %s" % (place, name))
        link = self.new_invite(base_url, user, meta={"as": name, "group": group, "bootstrap": place if config else "",
                                                     "tunnel": "split" if split else "full", "tunnel_choice": bool(tunnel_choice)})
        until = self._joins_until(link)
        if config:          # the place's time is the invite's, set now that both are made
            self._phone_code_put(place, until=until)
        return {"name": name, "link": addone.phone_link(base_url, link.partition("#join=")[2], name, group, config),
                "until": until, "vpn": bool(config), "tunnel": "split" if split else "full", "tunnel_choice": bool(tunnel_choice)}

    def _joins_until(self, link):
        h = hashlib.sha256(link.partition("#join=")[2].encode()).hexdigest()
        return (self._joins.get(h) or {}).get("expires") or self.clock() + 900

    def phone_has_its_place(self, who):
        """The phone `who` made its own place on the VPN (POST /api/devices): its one-time place goes two minutes
        from now, time enough for the answer to reach it over that place and for the phone to change over."""
        now = self.clock()
        for place, v in self._phone_codes().items():
            if (v or {}).get("joined") == who and v.get("until", 0) > now + 120:
                self._phone_code_put(place, until=now + 120)

    def one_time_due(self, now=None):
        """The one-time places whose time is up and whose next try has come."""
        now = self.clock() if now is None else now
        return [p for p, v in self._phone_codes().items() if (v or {}).get("until", 0) <= now and v.get("next", 0) <= now]

    def leftover_places(self):
        """One-time places whose time is up and that could not be taken off yet: [{name, for, said, tries}],
        for the Devices page and Overview (a problem until it is done)."""
        now = self.clock()
        return [{"name": p, "for": v.get("for", ""), "said": v.get("said", ""), "tries": v.get("tries", 0)}
                for p, v in sorted(self._phone_codes().items()) if v.get("tries") and v.get("until", 0) <= now]

    def _remove_place(self, place):
        """A one-time place off every master (`enroll --remove`, which goes on past a master that has it no longer).
        The remote work runs without the lock; only the store's save takes it. Nothing of it begins while a change is refused."""
        self._can_change()
        r = subprocess.run(list(self.kiwi) + ["enroll", self.fleet_path, place, "--remove"], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, cwd=self.fleet_dir, timeout=600, env=self._app_env())
        with self.lock:
            self.save_fleet()
        if r.returncode != 0:
            said = util.failed(r.stderr or r.stdout, "not taken off")
            if "there is no device called" not in str(said):
                raise said

    def sweep_phone_codes(self, now=None):
        """The phones' one-time places whose time is up, taken off every master. The note stays until no master has
        it any more; a try that failed is tried again later and later (a minute, doubled, an hour at most), and the
        place is a problem meanwhile (leftover_places). Returns the names taken off."""
        if self.locked():
            return []
        now = self.clock() if now is None else now
        gone = []
        for place in self.one_time_due(now):
            with self._phone_lock:          # looked at again: a join or the phone's own place may have moved it
                v = self._phone_codes().get(place)
            if not v or v.get("until", 0) > now or v.get("next", 0) > now:
                continue
            try:
                if self.place_anywhere(place):
                    self._remove_place(place)
                if self.place_anywhere(place):
                    raise KiwiError("a master still has it")
            except (KiwiError, OSError, subprocess.TimeoutExpired) as e:
                tries = int(v.get("tries", 0)) + 1
                self._phone_code_put(place, tries=tries, next=now + min(3600, 60 * 2 ** min(tries, 6)), said=str(e)[:300])
                util.warn("control: the one-time VPN key %s still works (try %d): %s" % (place, tries, e))
                continue
            if self._phone_code_drop(place, due=now):
                self.audit("control", "the one-time VPN key %s is off the VPN" % place)
                gone.append(place)
        return gone

    def sweep_soon(self):
        """sweep_phone_codes beside the timer, one at a time: a master that does not answer holds up neither the
        look at the machines nor anything else."""
        if self.locked() or not self.one_time_due() or not self._sweeping.acquire(blocking=False):
            return

        def run():
            try:
                self.sweep_phone_codes()
            except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                util.warn("control: the one-time VPN keys were not checked: %s" % e)
            finally:
                self._sweeping.release()
        threading.Thread(target=run, daemon=True).start()

    def add_one(self, kind, name, group="", manage=False, traffic=None, user="admin", base_url="", vpn=True, tunnel_choice=False):
        """Add a phone or computer (addone.py), the page's, the app's and the API's one way:
        phone   with `manage` (a controller): phone_code; without: its VPN config.
        vpn     a PC or laptop with only its VPN config; with `manage` also an invite link for Kiwi Server.
        desktop a person's computer with the network's agent (its join code; `vpn`: a place on the VPN),
                with `manage` also an invite link.
        managed the same as a managed desktop (a company's computer): `traffic` is its tunnel, which the network sets;
                `tunnel_choice`: its person may change it.
        `traffic`: everything or network; not given, each kind's own (addone.traffic_default): a managed desktop, a phone
        and only its VPN everything, a desktop only the network, as before. A controller needs a group that opens the admin
        pages, and whether it does must be known (fail closed). `tunnel_choice` with a phone that is a controller: its
        person may change its tunnel (an admin always may).
        Returns {kind, name, ...}: link and until (a controller phone), config (phone, vpn), join_code
        (desktop, managed), invite (manage on vpn and desktop). KiwiError says why not."""
        from . import addone
        name = (name or "").strip().lower()
        if kind not in ("phone", "vpn", "desktop", "managed"):
            raise KiwiError("which kind: phone, vpn, desktop or managed")
        manage = bool(manage) and kind != "managed"
        if manage:
            why = addone.manage_refused(self.group_choices(), group)
            if why:
                raise util.NamedError("group-no-admin", why)
            if not addone.PHONE_NAME.match(name):
                raise KiwiError("a name for a controller: lowercase letters, digits and dashes, up to 28")
            if name in dict(self.controllers()):
                raise util.NamedError("computer-exists", "a controller called %s manages the network already: another name"
                                      % name)
        if kind == "phone" and manage:
            return dict(self.phone_code(base_url, name, group, user, split=addone.traffic_split(traffic or addone.traffic_default(kind)),
                                        tunnel_choice=tunnel_choice), kind=kind)
        split = addone.traffic_split(traffic or addone.traffic_default(kind))
        if kind in ("phone", "vpn"):
            out = {"kind": kind, "name": name, "config": self.add_device(name, group, user, split=split), "split": split}
            said = self.device_said(name)
            if said:
                out["said"] = said
        else:
            _command, _link, code = self.add_computer(name, vpn=vpn, group=group, full=not split, user=user,
                                                      managed=kind == "managed", tunnel_choice=tunnel_choice)
            out = {"kind": kind, "name": name, "join_code": code}
        if manage:
            out["invite"] = self.new_invite(base_url, user, meta={"as": name})
        return out

    @staticmethod
    def qr_svg(text):
        """The text as a QR code (a config for Kiwi's VPN or the WireGuard app, a phone's join link), or ''."""
        from . import qr
        try:
            return qr.svg(text)
        except KiwiError:
            return ""

    def loop(self, stop):
        """The timers: the fleet's status every status_minutes, `watch --once` (RAM masters)
        every watch_seconds. Runs until `stop` (a threading.Event) is set."""
        last_status = 0
        while not stop.is_set():
            now = self.clock()
            try:
                self._site_dns()            # status and the masters' watch also run outside jobs
                self.netboot_sweep()        # an installer past its time goes, also while the store is closed
            except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                util.warn("control: the installers that wait: %s" % e)
            try:                            # (first: until it is done nothing else can be changed)
                self.finish_change()
                self._say_owed()
            except Exception as e:      # noqa: BLE001 -- the next tick tries again
                util.warn("control: a change of the keys: %s" % e)
            try:
                self.emergency_logins.retry()      # including unfinished work after a restart
            except Exception as e:      # noqa: BLE001 -- the next tick tries again
                util.warn("control: emergency logins: %s" % e)
            try:                            # a credential reset's waiting time: it counts with the store closed, too
                self.cred_reset().look()
            except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                util.warn("control: the credential reset: %s" % e)
            try:
                if self.locked():           # nothing to do it with until someone logs in, or the ring answers
                    if self.try_auto():
                        self.look()
                    else:
                        stop.wait(30)
                    continue
                self.reload_if_pushed()
                self.save_again()
                if self.charge.holds():         # another machine may be the control node: it looks and tells, and does nothing
                    if now - last_status >= self.status_minutes * 60:
                        last_status = now
                        self.refresh_status()
                        self.tell()
                    stop.wait(5)
                    continue
                self.sweep_soon()               # a phone's one-time place on the VPN, when its time is up: beside this
                try:                            # a rotation's steps the control node takes by itself (rotate-ca-vpn.md)
                    self.rotation_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the rotations under way: %s" % e)
                try:                            # what linked networks said over the link: a rotated CA, certificates
                    self.links_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: what the linked networks said: %s" % e)
                self.admin_login.retry()
                self._say_cut()                 # what this node's restart cut, said once
                self._say_guard()               # what its own update's guard did on the machine, said once
                try:                            # the network's update a self-update handed over
                    self.handed_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the network's update after this node's own: %s" % e)
                try:                            # the network backup it makes itself, once a day
                    self.copy_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the daily network backup: %s" % e)
                try:                            # a newer kiwi-server release: said on Overview; by itself where set so
                    self.release_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the newest release: %s" % e)
                try:                            # a newer OS image for a master in RAM, in its maintenance window
                    self.image_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the OS image of a master in RAM: %s" % e)
                try:                            # a new master's disk, once the Tang server at home runs
                    self.bind_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the master's Tang server: %s" % e)
                try:                            # a controller's SSH key that came or went: the boot systems whose machines answer
                    self.boot_keys_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the boot systems' SSH keys: %s" % e)
                try:                            # a disk its agent bound anew: the Tang servers before let it go
                    self.applied_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the Tang servers a disk was bound to: %s" % e)
                try:                            # a second master in use on its way back to a standby master: its next step
                    self.standby_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the way back to a standby master: %s" % e)
                try:                            # old snapshots off the backup servers, once a week
                    self.prune_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the backup servers' prune: %s" % e)
                try:                            # who may no longer use the apps: told to those that do not have it
                    self.people_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: what people may do in the apps: %s" % e)
                try:                            # who is at work with an account: the role it has now
                    try:
                        self.roles_tick()
                    except Exception:
                        if self._opening_due() or self._arm_due:
                            self.keys_follow()
                        raise
                    self.keys_follow()
                    self.join_logins.tick()
                    self.allow_follow()
                    self.allow_log_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: who may still manage the network: %s" % e)
                # who is being offboarded: their VPN devices off again, the next rotation (behind charge.holds() above: only
                # the machine that is the control node now goes on with it)
                try:
                    self.offboarding().cut()                # (a VPN server that loaded its file anew has the key back)
                    self.offboarding().tick(wait=False)     # (busy with a removal: its next look)
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the offboarding under way: %s" % e)
                try:                            # first-run's admin account, once the Accounts app is set up
                    self.first_admin_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the first admin account: %s" % e)
                try:                            # the one-time VPN key of install media that nobody used
                    self.join_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the install media's one-time VPN keys: %s" % e)
                try:                            # a start on a warm standby that was cut off goes on
                    self.standby_start_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the start on a warm standby: %s" % e)
                try:                            # what a move left on the machine it left, when its days are up
                    self.old_data_tick()
                except Exception as e:      # noqa: BLE001 -- said, never the timer's end
                    util.warn("control: the old data of moved apps: %s" % e)
                if now - last_status < self.status_minutes * 60 and self.went_silent():
                    # a machine's agent stopped reporting: the look, and what the fleet allows done
                    # about a machine that is gone, come now and not at the next ten minutes (the
                    # master-gone drill, 20 Nov 2026: sorbet off at 16:21, restarted at 16:37)
                    last_status = 0
                if now - last_status >= self.status_minutes * 60:
                    last_status = now
                    self.refresh_status()
                    events = self.recover()
                    said = self.tell()
                    if said and said.get("down"):      # a service does not answer: look again soon, for its message and its return
                        last_status = now - self.status_minutes * 60 + 180
                    if any(e.get("kind") in ("restarted", "unlocked") for e in events):
                        last_status = now - self.status_minutes * 60 + 180      # look again when it had time to start
                    elif any(e.get("kind") == "waiting" for e in events):
                        last_status = now - self.status_minutes * 60 + 120      # something is gone: look again soon
                else:
                    # every tick: the machines an apply waits for (asked alone), and the ones whose agent
                    # reported since (read from their report, no login): the page is a minute behind, not ten
                    coming = self.coming_back()
                    some = set(self.waiting()) | {n for n, age in self.reported().items() if age < 90} | set(coming)
                    if some:
                        self.refresh_status(only=sorted(some))
                    if coming and any(e.get("kind") == "unlocked" for e in self.recover()):     # its disk waited: opened now
                        last_status = now - self.status_minutes * 60 + 180      # look again when it had time to start
                self.six_hourly(now)
                # the masters' watch when the network is free; a long job (a prune, a restore) skips a round and
                # never holds the looks, the runbook and the notifications (the review of 13 Dec 2026)
                if self.watch_seconds and self.has_ram_masters() and self.lock.acquire(blocking=False):
                    try:
                        # (with its agents' reports: a RAM master whose Pi-hole answers from the zone gets it with its role)
                        subprocess.run(self.argv("watch"), capture_output=True, stdin=subprocess.DEVNULL, cwd=self.fleet_dir,
                                       env=dict(os.environ, KIWI_AGENT_REPORTS=self.reports_dir))
                    finally:
                        self.lock.release()
            except Exception as e:              # a look that fails must not end the timers
                util.warn("control: %s" % e)
            stop.wait(self.watch_seconds or 60)

    def six_hourly(self, now):
        """What the control node starts by itself, checked at startup, every six hours and when its clock was ahead at the last
        look and was put back since. Each look on its own: one that fails must not keep the next from its turn."""
        if 0 <= now - self._riseup_at < 6 * 3600:
            return
        self._riseup_at = now

        def applies(due, user):
            for name in due():
                self.start("apply", [name], user=user)
        for what, look in (("Riseup certificates", lambda: applies(self.riseup_due, "riseup")),     # running out: renewed by an apply
                           # a certificate of the network's own CA too: an apply issues a new one when 30 days are left
                           # (an apply can be undone, so it runs by itself; before, only a person's apply renewed it)
                           ("the network's certificates", lambda: applies(self.certificates_due, "certificate")),
                           # a backup overdue on a machine whose runbook says so: one now (docs/design/runbook.md)
                           ("overdue backups", self.save_overdue)):
            try:
                look()
            except Exception as e:
                util.warn("control: the look at %s failed: %s" % (what, e))

    def _backup_hosts(self):
        """Does the fleet file say where its own copy goes (backup.hosts)?"""
        import yaml
        try:
            with open(self.fleet_path) as fh:
                data = yaml.safe_load(fh) or {}
            return bool(((data.get("defaults") or {}).get("backup") or {}).get("hosts"))
        except (OSError, ValueError, AttributeError, yaml.YAMLError):
            return False

    def runbook_line(self, row, case):
        """The line of a machine's runbook for `case` (from the listing), or None."""
        return next((l for l in row.get("runbook") or [] if l.get("case") == case), None)

    def _backups_going(self):
        """The machines whose backup waits for its turn or runs, from the jobs themselves (not the history: it is cut)."""
        with self._turns:
            ids = [q["id"] for q in self._queue] + list(self._going)
        return {h for j in map(self.job, ids) if j and j.get("action") == "save" for h in j.get("hosts") or []}

    def _saves(self):
        """What is kept of the overdue backups: {machine: {last, seen, first, tries, failed?}}, in the network's state (`saves`), and in
        memory what could not be written there. `last`: when its last backup worked, as the machine says it (0: none did);
        `seen`: when this node first saw that; `first`: when it started the first of the `tries` since. One that is no such
        thing is none."""
        from . import fleetstate
        got = fleetstate.read(self.fleet_dir).get("saves")
        got = dict(got if isinstance(got, dict) else {}, **self.__dict__.setdefault("_saves_here", {}))
        return {n: e for n, e in got.items() if isinstance(e, dict) and all(type(e.get(k)) is int for k in ("last", "seen", "first", "tries"))}

    def _keep_saves(self, name, entry):
        """`entry` of _saves for a machine, or None: none any more."""
        from . import fleetstate

        def put(state):
            saves = state["saves"] = dict(state["saves"]) if isinstance(state.get("saves"), dict) else {}
            if entry:
                saves[name] = entry
            else:
                saves.pop(name, None)
        here = self.__dict__.setdefault("_saves_here", {})
        try:
            fleetstate.change(self.fleet_dir, put)
            here.pop(name, None)
        except OSError as e:
            here[name] = entry
            util.warn("control: the tries of the backup of %s could not be written (%s): kept in memory" % (name, e.strerror or e))

    def backups_due(self):
        """{machine: what to keep once its backup is started (_saves), or None where nothing is counted} of the machines with
        the backup part whose runbook says backup-now, that answered their last look, whose backups are not held and not under
        way, and whose last backup is older than the line's minutes (runbook.overdue_after). One that never had a backup that
        worked, or says it was in the future (its clock was ahead), counts from when this node first saw that; one that does
        not say when is left alone. With `tries`, at most that many in a week (runbook.BACKUP_AGAIN) for one and the same last
        backup, then none until the week is over or the machine names another last one."""
        from . import runbook
        rows = {h["name"]: h for h in (self.fleet_info() or {}).get("hosts") or []}
        going, saves, now, due = self._backups_going(), self._saves(), int(self.clock()), {}
        for s in (self.status() or {}).get("hosts") or []:
            row = rows.get(s.get("host")) or {}
            line = self.runbook_line(row, "backup-overdue")
            b = ((s.get("facts") or {}).get("backup")) or {}
            if not line or line.get("do") != "backup-now" or "backup" not in (row.get("modules") or []):
                continue
            name, last, age = row["name"], b.get("last"), b.get("age")
            if not s.get("ok") or b.get("held") or name in going or type(last) is not int or (last and age is None):
                continue
            kept = saves.get(name)
            if kept and (kept["last"] != last or kept["seen"] > now):       # another last backup, or this node's clock was ahead
                kept = None
                self._keep_saves(name, None)
            undated = last <= 0 or age < 0
            if undated and not kept:
                kept = {"last": last, "seen": now, "first": 0, "tries": 0}
                self._keep_saves(name, kept)
            if (now - kept["seen"] if undated else age) <= 60 * runbook.overdue_after(line):
                continue
            if line.get("tries") is None:
                due[name] = None
                continue
            tries = kept["tries"] if kept and 0 <= now - kept["first"] < 60 * runbook.BACKUP_AGAIN else 0
            if tries < line["tries"]:
                due[name] = {"last": last, "seen": kept["seen"] if kept else now, "first": kept["first"] if tries else now, "tries": tries + 1}
        return due

    def save_overdue(self):
        """A backup of each machine whose own is overdue (docs/design/runbook.md). A refused job does not keep the other machines
        from their turn. Its try counts only when the command starts (_run)."""
        for name, entry in self.backups_due().items():
            try:
                self.start("save", [name], user="runbook", save_try=entry)
            except Exception as e:      # noqa: BLE001 -- said, never the end of the others'
                util.warn("control: the overdue backup of %s was not started: %s" % (name, e))

    def certificates_due(self):
        """The machines whose certificate from the network's own CA is to be renewed (certs.kept: 30 days
        left, or the last third of a shorter life; the next apply renews it), or that a render renewed after
        the machine's last apply (fleetstate.note_renewed: every look renders, and this check comes every six
        hours). A machine whose certificate is not there yet is not one, nor one whose runbook says only to
        tell (certificate-due: tell)."""
        from . import certs, fleetstate
        due, state = [], fleetstate.read(self.fleet_dir)
        for h in (self.fleet_info() or {}).get("hosts") or []:
            if h.get("phase") != "applied" or not h.get("hostname"):
                continue
            if (self.runbook_line(h, "certificate-due") or {}).get("do") == "tell":
                continue
            ca = os.path.join(self.fleet_dir, os.path.expanduser(h.get("ca_dir") or "secrets/ca"))
            for suffix, active in (("", h.get("host_tls", True)), (".onion-services", h.get("onion_tls", True)), (".netboot", h.get("netboot_tls", True))):
                if not active:
                    continue
                folder = os.path.join(ca, "hosts", h["hostname"] + suffix)
                crt = os.path.join(folder, "cert.pem")
                if suffix == ".onion-services" and not os.path.isfile(crt):
                    crt = os.path.join(folder, "fullchain.pem")     # signed by itself when the CA may not sign .onion
                if os.path.isfile(crt) and (not certs.kept(crt) or fleetstate.renewed_since_apply(state, h["name"])):
                    due.append(h["name"])
                    break
        return due

    def riseup_due(self):
        """The machines whose VPN client is Riseup's and whose certificate is to be renewed (riseup.due),
        is not there yet, or was renewed after the machine's last apply (fleetstate.note_renewed): any look
        at the network renders, and a render renews; the machine had it only from an apply, which nobody
        started, and its old one ran out while it was listed as having changes not applied yet. Not by the
        certificate's own date: Riseup dates it from a day (its older API: a week) before it hands it out."""
        from . import fleetstate, riseup
        try:
            import yaml
            with open(self.fleet_path) as fh:
                data = yaml.safe_load(fh) or {}
        except (OSError, ValueError):
            return []
        defaults, due = data.get("defaults") or {}, []
        state = fleetstate.read(self.fleet_dir)
        for name, h in (data.get("hosts") or {}).items():
            role = str((h or {}).get("role") or "")
            vc = ((h or {}).get(role) or {}).get("vpn-client") or (defaults.get(role) or {}).get("vpn-client") or {}
            if not (isinstance(vc, dict) and vc.get("vpn_provider") == "riseup"):
                continue
            full = os.path.join(self.fleet_dir, "secrets", "riseup", "%s.ovpn" % name)
            try:
                text = util.read_text(full)
            except OSError:
                text = ""
            if riseup.due(text) or fleetstate.renewed_since_apply(state, name):
                due.append(name)
        return due

    def has_ram_masters(self):
        try:
            import yaml
            with open(self.fleet_path) as fh:
                data = yaml.safe_load(fh) or {}
        except (OSError, ValueError):
            return False
        default = (data.get("defaults") or {}).get("target")
        return any(systems.get((h or {}).get("target") or default).IN_RAM for h in (data.get("hosts") or {}).values())
