"""The settings a person can edit, as data: which fields there are, what a machine inherits
when it says nothing, and how the text of a form becomes YAML. The control page builds its
settings form from here (control.py, web.py).

Kiwi Server imports BASE_GROUPS and SECTION_TARGETS from here. It has its own to_text and from_text.
"""
import copy
import re
import yaml

from . import targets as systems
from . import access, machtable, pagelock, util
from .util import KiwiError

# an option's word for people (`labels`); the value in the fleet file stays
TARGETS = {s.NAME: s.LABEL for s in sorted(systems.every(), key=lambda s: s.NAME != "ucore")}      # the default first
GONE_DO = {"tell": "Alert only", "restart": "Restart", "reinstall": "Restart (reinstall is not built yet)"}

# ---------------------------------------------------------------------------
# base fields: (path, type, label, help, scope)   scope: all | defaults | host
# `default` is the built-in value kiwi-server uses when neither the fleet's
# defaults nor the host say anything — shown as the inherited value.
# ---------------------------------------------------------------------------
BASE_GROUPS = [
    ("Machine", [
        dict(path=("hostname",), type="string", label="Host name", scope="host",
             help="Empty: <name>.<domain>, the domain from Network settings", default=""),
        dict(path=("target",), type="enum", label="Operating system", options=[], labels=TARGETS, default="ucore",
             help="What gets installed"),
        dict(path=("role",), type="enum", label="Role", options=[], labels=machtable.KIND, default="bare",
             help="What the machine becomes on first boot"),
        dict(path=("disk",), type="string", label="Install disk", default="",
             help="WIPED by the install media without asking — /dev/sda, /dev/nvme0n1, /dev/vda"),
        dict(path=("encryption",), type="bool", label="Disk encryption", scope="host", default=True,
             help="uCore, CoreOS: LUKS2 at the next install. Off: only for a machine without a TPM 2.0. Whoever has the disk reads it.",
             doc="docs/security.md"),
        dict(path=("mounts",), type="lines", label="Data disks", scope="host", default=[],
             help="Data disks, one per line: LABEL=data /mnt/data (or UUID=, /dev/disk/by-id/). Mounted before services, never wiped."),
        dict(path=("quiet",), type="list", label="Muted warnings", scope="host", default=[],
             help="Muted warnings: disk-plain, data-disk-plain, swap-plain, clock, memory, failed-units, unhealthy, not-applied."),
        dict(path=("install", "on_done"), type="enum", label="After install", options=["poweroff", "reboot"],
             labels={"poweroff": "Power off", "reboot": "Reboot"}, default="poweroff",
             help="Power off: remove the media, power on. Reboot: boots the installed system (VMs, or disk first in boot order)."),
        dict(path=("asleep", "from"), type="string", label="Suspend from", scope="host", default="",
             help="HH:MM: suspend until the wake time below (RTC). Not during setup or backups. Empty: never."),
        dict(path=("asleep", "until"), type="string", label="Suspend until", scope="host", default="",
             help="HH:MM: when it wakes again. Power on (Wake-on-LAN) wakes it earlier"),
        dict(path=("install", "over_vpn"), type="bool", label="Install over VPN", scope="host", default=False,
             help="No inbound access: media carry a one-time WireGuard config; setup over VPN, then removed."),
        dict(path=("domain",), type="string", label="Domain", scope="defaults", default="home",
             help="Machines are <name>.<domain>, services <service>.<name>.<domain>. .home, .internal, .corp, .mail stay private; not .local, not a public TLD"),
        dict(path=("names",), type="enum", label="App naming", options=["machine", "service"], default="machine",
             labels={"machine": "Per machine", "service": "Per service"},
             help="Per machine: paste.<name>.<domain>. Per service: single-instance apps get paste.<domain>, kept when moved. Apply after a change"),
        dict(path=("timezone",), type="string", label="Time zone", default="UTC", help="An IANA name, e.g. Europe/Berlin: the clock of logs, backups and the reboot time"),
        dict(path=("locale",), type="string", label="Locale", default="en_US.UTF-8", help="Language and formats of the system, e.g. de_DE.UTF-8"),
        dict(path=("keyboard",), type="string", label="Keyboard layout", default="us",
             help="Debian installer keymap, e.g. de, us, fr"),
        dict(path=("motd",), type="text", label="MOTD", default="", help="Shown at every SSH login, e.g. what the machine is for"),
    ]),
    ("Local admin user", [
        dict(path=("admin", "user"), type="string", label="User name", default="core",
             help="Passwordless sudo on every target; must not be root"),
        dict(path=("admin", "password"), type="secret", label="Console password", default="",
             help="For its console; SSH takes SSH keys. Kept only as a hash: write it down"),
        dict(path=("admin", "password_hash"), type="string", label="Crypt hash", default="",
             help="$6$… — instead of a password"),
        dict(path=("admin", "ssh_keys"), type="lines", label="SSH public keys", default=[],
             help="One per line: the text of a .pub file, like ssh-ed25519 AAAA… name. Kiwi Server and commands also take the file's path"),
        dict(path=("admin", "groups"), type="list", label="Extra groups", default=[],
             help="Space separated, e.g. docker"),
        dict(path=("admin", "ssh_port"), type="int", label="SSH port", default=22,
             help="Where sshd listens. Another port than 22 sees far fewer bots; moved without a lockout at the next apply"),
        dict(path=("admin", "ssh_password_auth"), type="bool", label="SSH passwords", default=False, help="Off: SSH takes SSH keys only, the console password is for the console. On only while a machine has no SSH key yet"),
    ]),
    ("LAN", [
        dict(path=("network", "dhcp"), type="bool", label="DHCP", default=True, help="On: the router gives the address. Off: the static IP address below, or the next free one from the static address pool in Network settings"),
        dict(path=("network", "address"), type="string", label="Static IP (CIDR)", default="",
             help="192.168.1.20/24 — or leave empty and set a static address pool in Network settings"),
        dict(path=("network", "gateway"), type="string", label="Default gateway", default="", help="The router's address, e.g. 192.168.1.1. Only without DHCP"),
        dict(path=("network", "dns"), type="list", label="DNS servers", default=[], help="Space separated"),
        dict(path=("network", "site"), type="string", label="Site", default="home",
             help="Site name, e.g. office. Same-site machines with static IPs use the LAN; others the VPN."),
        dict(path=("network", "interface"), type="string", label="Network interface", default="",
             help="Empty: the first wired one"),
        dict(path=("network", "wol"), type="bool", label="Wake-on-LAN", default=False,
             help="Power on from another machine on its LAN. PCs may need it in their firmware too; many boards cannot."),
        dict(path=("network", "mac"), type="string", label="MAC address", scope="host", default="",
             help="Empty: learned at each apply. Only for a machine that has not been applied yet, like aa:bb:cc:dd:ee:ff"),
        dict(path=("keep_ready",), type="object", label="Warm standby", scope="host", default={},
             help="app: machine, e.g. vault: medlar. Replica every minute, manual switchover. Same machine type. Apply both."),
        dict(path=("network", "vlans"), type="object", label="Tagged VLANs", scope="host", default=[],
             help="Tagged VLANs (managed switch), e.g. - {id: 20, address: 192.168.20.5/24, name: iot}. No default route.",
             doc="docs/design/lans.md"),
        dict(path=("network", "iprange"), type="string", label="Static address pool", scope="defaults", default="",
             help="192.168.1.20-192.168.1.99 — machines without a static IP address of their own get the next free one"),
        dict(path=("network", "mask"), type="string", label="Pool prefix length", scope="defaults",
             default="", help="Empty: the smallest network covering the pool"),
    ]),
    ("OS updates", [
        dict(path=("updates", "enabled"), type="bool", label="Automatic OS updates", default=True, help="On: the system updates itself and reboots in the maintenance window below when it must"),
        dict(path=("updates", "days"), type="list", label="Maintenance window days", default=["Sun"],
             help="Mon Tue … Sun, space separated; empty = any day. Updates install continuously, this is when a reboot may happen"),
        dict(path=("updates", "time"), type="string", label="Maintenance window start", default="03:30", help="HH:MM local time"),
        dict(path=("updates", "length_minutes"), type="int", label="Window length (min)", default=90, help="How long after its start a reboot may still begin"),
        dict(path=("updates", "release"), type="bool", label="Auto-update kiwi-server", default=False, scope="defaults",
             help="On: auto-update the network in the maintenance window. Off: Update network by hand."),
        dict(path=("watchdog",), type="bool", label="Hardware watchdog", default=True,
             help="Hardware watchdog: reset after a 1 min hang, 10 min in reboot."),
    ]),
    ("Runbook", [
        dict(path=("recovery", "master", "do"), type="enum", label="Master down", options=["tell", "restart"],
             labels=GONE_DO, scope="defaults", default="tell",
             help="A reboot needs a login at the hosting provider. Devices can go to a standby master with either choice."),
        dict(path=("recovery", "master", "after"), type="int", label="Master delay (min)", scope="defaults", default=15,
             help="Minutes before the runbook checks the cause. Notifications have their own delay."),
        dict(path=("recovery", "node", "do"), type="enum", label="Node down", options=["tell", "restart"],
             labels=GONE_DO, scope="defaults", default="tell", help="Restart: for a node at a provider only"),
        dict(path=("recovery", "node", "after"), type="int", label="Node delay (min)", scope="defaults", default=60,
             help="Minutes before the runbook checks the cause, also for a standby master. Notifications have their own delay."),
        dict(path=("recovery", "old_data_days"), type="int", label="Moved app data (d)", scope="defaults", default=30,
             help="Days a moved app's old data stays on the machine it left before the control node removes it; 0 keeps it."),
    ]),
    # Disk unlock is the place; Network unlock (NBDE, Network-bound disk encryption: Clevis and Tang) is the automatic
    # method (the outside review of 20 Dec 2026). The fleet keys keep their words (unlock.rings, .at_boot, .leash …):
    # docs/words.md lists them. `labels`: an option's word for people; the value in the fleet file stays. `group`: a
    # heading of its own inside the section.
    ("Disk unlock", [
        dict(path=("unlock", "at_boot"), type="enum", label="At boot", options=["automatic", "planned", "on-demand"],
             labels={"automatic": "Automatic", "planned": "Planned restarts", "on-demand": "On demand"}, default="automatic",
             help="When it unlocks without a person: after every restart, after restarts Kiwi made, or only after Unlock disk.",
             doc="docs/design/unlock.md"),
        dict(path=("unlock", "rings"), type="list", label="Tang servers", default=[],
             help="Its Clevis binding: the Tang servers that unlock its disk at boot, by name, space separated. "
                  "None: its LUKS password or Unlock disk",
             doc="docs/security.md"),
        dict(path=("unlock", "threshold"), type="int", label="Required responses", default=1,
             help="How many of its Tang servers must answer (Clevis's threshold): 1, any one; 2, two of them"),
        dict(path=("unlock", "via"), type="map", label="Tang URLs", default={},
             help="One line per Tang server that is not on its LAN, like away=http://10.8.0.1:7501 (a machine at another site)"),
        dict(path=("unlock", "minutes"), type="int", label="Unlock disk (min)", default=5,
             help="How long its Tang servers answer for it after Unlock disk, also when pressed before a restart."),
        dict(path=("unlock", "ssh"), type="bool", label="Boot SSH", default=True,
             help="SSH in the initramfs, for its LUKS password from Unlock disk and the control node. On for encrypted disks."),
        dict(path=("unlock", "ssh_from"), type="list", label="Allowed networks", default=[],
             help="Boot SSH only from these addresses or networks, space separated. CoreOS only: Debian's has no such limit"),
        dict(path=("unlock", "leash"), type="int", label="Reboot on Tang loss (min)", default=0,
             help="Reboots into the locked state when its site's Tang servers are silent this long. 0: off; at least 5."),
        dict(path=("unlock", "self"), type="enum", label="Self-unlock for updates", options=["off", "updates"],
             labels={"off": "Off", "updates": "On"}, default="off",
             help="For the reboot of an update. Whoever steals the machine during it gets an open disk, also if switched off meanwhile.",
             doc="docs/security.md"),
        dict(path=("unlock", "self_hours"), type="int", label="Self-unlock limit (h)", default=8,
             help="How long Self-unlock once waits for the reboot, 1 to 168 hours"),
        dict(path=("unlock", "control"), type="list", label="Tang servers", group="Secret store", default=[],
             help="Tang servers that open the control node's secret store at boot. Login still needs the password. None: opened at first login."),
        dict(path=("unlock", "control_threshold"), type="int", label="Required responses", group="Secret store", default=1,
             help="How many of them must answer together: 1, any one of them"),
    ]),
    ("Notifications", [
        dict(path=("notify", "mail", "to"), type="list", label="Mail to", scope="defaults", default=[],
             help="Who gets a mail when something has been wrong for a while, and when it is fine again. Several: with spaces"),
        dict(path=("notify", "mail", "host"), type="string", label="SMTP server", scope="defaults", default="",
             help="The server that sends your mail (SMTP), like smtp.example.org: your mail provider names it"),
        dict(path=("notify", "mail", "user"), type="string", label="SMTP user", scope="defaults", default="",
             help="What you log in to that server with, often your mail address. Empty: it takes mail without a login"),
        dict(path=("notify", "mail", "password"), type="secret", label="SMTP password", scope="defaults", default="",
             help="Many providers want a password made for one app, not your own"),
        dict(path=("notify", "mail", "from"), type="string", label="Sender", scope="defaults", default="",
             help="The sender's address. Empty: the user name"),
        dict(path=("notify", "mail", "tls"), type="enum", label="SMTP encryption", options=["starttls", "tls", "none"],
             labels={"starttls": "STARTTLS", "tls": "TLS", "none": "None"},
             scope="defaults", default="starttls", help="STARTTLS (port 587) is what most servers want; TLS is port 465"),
        dict(path=("notify", "mail", "port"), type="int", label="SMTP port", scope="defaults", default=0,
             help="0: the usual one for the encryption"),
        dict(path=("notify", "ntfy", "url"), type="string", label="ntfy topic", scope="defaults", default="",
             help="A topic of ntfy, like https://ntfy.sh/a-name-only-you-know: the ntfy app on your phone shows what is sent there"),
        dict(path=("notify", "ntfy", "token"), type="secret", label="ntfy token", scope="defaults", default="",
             help="Only when the topic is protected"),
        dict(path=("notify", "webhook", "url"), type="string", label="Webhook", scope="defaults", default="",
             help="An address that takes the message as JSON (title, text, level, network): an SMS gateway, a chat room"),
        dict(path=("notify", "heartbeat"), type="string", label="Heartbeat", scope="defaults", default="",
             help="Heartbeat URL called after each status check (e.g. healthchecks.io)."),
        dict(path=("notify", "after"), type="int", label="Alert after (min)", scope="defaults", default=10,
             help="How long something must be wrong before a notification goes out. A restart for an update is shorter"),
        dict(path=("notify", "team", "mail"), type="list", label="Alert mail", scope="defaults", default=[],
             help="Extra incident recipients, space separated. Via the SMTP server above."),
        dict(path=("notify", "team", "ntfy"), type="string", label="Alert ntfy", scope="defaults", default="",
             help="A topic of ntfy for that team"),
    ]),
    ("Privacy", [
        dict(path=("privacy", "logs_days"), type="int", label="Log retention (d)", default=None,
             help="Days of journald, nginx and fail2ban logs (contain IPs). 7 is common. Empty: unlimited.",
             doc="docs/security.md"),
        dict(path=("privacy", "dns_days"), type="int", label="DNS retention (d)", default=None,
             help="How many days Pi-hole keeps which device asked for which name (its query log), and its list of "
                  "devices. Empty: Pi-hole's own 91 days",
             doc="docs/security.md"),
        dict(path=("privacy", "audit_days"), type="int", label="Audit retention (d)", scope="defaults", default=None,
             help="Days of audit log on the control node. Empty: unlimited.",
             doc="docs/security.md"),
    ]),
    ("Security", [
        dict(path=("security", "lock_after"), type="enum", label="Lock after", scope="defaults", options=list(pagelock.AFTER),
             labels=pagelock.LABELS, default=str(pagelock.DEFAULT),
             help="The control page locks after this time without a click or a key", doc="docs/security.md"),
    ]),
    ("Firewall", [
        dict(path=("firewall",), type="bool", label="Firewall", default=True, on=("debian", "armbian", "coreos", "coreos-ram"),
             help="On: only SSH, the ports of its apps and what listened there when it came on are open to its networks. Off: no firewall from the network",
             doc="docs/machines-reference.md"),
        dict(path=("open_ports",), type="list", label="Open ports", default=[],
             help="Extra ports, space separated: 8123/tcp, 5000-5010/udp. App ports are open anyway.",
             doc="docs/machines-reference.md"),
    ]),
    ("uCore", [
        dict(path=("ucore", "image"), type="string", label="OS image", default="ghcr.io/ublue-os/ucore:stable",
             help="ucore-minimal, ucore, ucore-hci — with -nvidia / -zfs variants; :stable or :testing"),
    ]),
    ("RAM", [
        dict(path=("ram", "copy_to_ram"), type="bool", label="OS in RAM", default=False,
             help="On: image copied to RAM (+900 MB, min 3 GiB), medium removable. Off: medium stays attached.",
             doc="docs/design/ram-master.md"),
        dict(path=("ram", "scratch_disk"), type="string", label="Scratch disk", default="",
             help="e.g. /dev/vda: wiped and re-encrypted every boot; holds container images. Empty: RAM only.",
             doc="docs/design/ram-master.md"),
    ]),
    ("Debian", [
        dict(path=("debian", "release"), type="string", label="Release", default="trixie", help="The Debian release the installer installs, e.g. trixie"),
        dict(path=("debian", "mirror"), type="string", label="Mirror", default="deb.debian.org", help="Where packages come from; deb.debian.org picks a near one"),
        dict(path=("debian", "partitioning"), type="enum", label="Partitioning", options=["regular", "lvm", "crypto"],
             labels={"regular": "Regular", "lvm": "LVM", "crypto": "LVM in LUKS"},
             default="lvm", help="LVM: volumes that can grow later. Regular: plain partitions. LVM in LUKS: as LUKS encryption does"),
        dict(path=("debian", "encrypt"), type="bool", label="LUKS encryption", default=False, help="LUKS with a one-time password, replaced at first apply; unlocked by its Tang servers (NBDE) or its LUKS password."),
        dict(path=("debian", "passphrase"), type="secret", label="LUKS password", default="", help="Empty: a one-time LUKS password from the network, replaced at the first apply. Set: this LUKS password stays"),
        dict(path=("debian", "packages"), type="list", label="Extra packages", default=[], help="Space separated"),
        dict(path=("debian", "proxy"), type="string", label="APT proxy", default="", help="An HTTP proxy for the installer's downloads, e.g. http://192.168.1.5:3142. Empty: none"),
    ]),
    ("Armbian", [         # a board (backlog 539): the same keys as Add machine's Board form writes, and how its build goes
        dict(path=("armbian", "board"), type="string", label="Board", default="", help="Its name at Armbian, like orangepi4-lts"),
        dict(path=("armbian", "encrypt"), type="bool", label="LUKS encryption", default=False,
             help="Its image built encrypted on the machine below; unlocked by its Tang servers (NBDE) or its LUKS password."),
        dict(path=("armbian", "builder"), type="string", label="Built on", default="",
             help="The machine of the network that builds its encrypted image: 4 GB RAM, 30 GB free. Needs LUKS encryption."),
        dict(path=("armbian", "build_ref"), type="string", label="Build version", default="release",
             help="release is Armbian's newest release, main its development version. A branch, a tag or a full commit ID works too."),
        dict(path=("armbian", "kernel_build"), type="bool", label="Build kernel", default=False,
             help="If Armbian has no kernel ready, the job stops. Turn this on to build the kernel on the builder instead. This takes hours."),
    ]),
    ("CoreOS (advanced)", [
        dict(path=("coreos", "stream"), type="string", label="Stream", default="stable", help="Fedora CoreOS' update stream: stable, testing or next"),
        dict(path=("coreos", "kernel_arguments"), type="list", label="Kernel arguments", default=[], help="Added to the kernel command line, space separated, e.g. mitigations=auto"),
        dict(path=("coreos", "services"), type="list", label="Units to enable", default=[],
             help="docker podman cockpit tailscale nfs samba libvirtd, or any systemd unit"),
        dict(path=("coreos", "console"), type="string", label="Console", default="", help="e.g. ttyS0,115200n8"),
    ]),
    ("After the role", [
        dict(path=("post_script",), type="text", label="Post script", default="",
             help="Shell lines run as root at the end of the role script"),
    ]),
]


# the target groups a host shows only for its own target
SECTION_TARGETS = {"uCore": ("ucore",), "RAM": ("coreos-ram",), "Debian": ("debian",), "Armbian": ("armbian",), "Firewall": ("debian", "armbian", "coreos", "coreos-ram", "ucore"),
                   "CoreOS (advanced)": ("coreos", "ucore", "coreos-ram")}
# the groups a settings page shows open; the others are for the rare case
MAIN_GROUPS = ("Machine", "LAN", "OS updates")
# a module's or role's settings under these headings are tucked away as "more"
MORE_GROUPS = ("Advanced", "Generated")
TEXT_TYPES = ("list", "lines", "map", "text", "object")


def to_text(ftype, value):
    if value is None:
        return ""
    if ftype in ("list",):
        return " ".join(str(v) for v in value) if isinstance(value, list) else str(value)
    if ftype == "lines":
        return "\n".join(str(v) for v in value) if isinstance(value, list) else str(value)
    if ftype == "map":
        return "\n".join("%s=%s" % (k, v) for k, v in value.items()) if isinstance(value, dict) else str(value)
    if ftype == "object":
        return yaml.safe_dump(value, sort_keys=False, default_flow_style=False).rstrip("\n") if value else ""
    return str(value)


def from_text(ftype, text):
    text = text.strip() if ftype != "text" else text.rstrip()
    if text == "":
        return None
    if ftype == "list":
        return text.split()
    if ftype == "lines":
        return [ln.strip() for ln in text.splitlines() if ln.strip()]
    if ftype == "map":
        out = {}
        for ln in text.splitlines():
            if "=" in ln:
                k, v = ln.split("=", 1)
                out[k.strip()] = v.strip()
        return out or None
    if ftype == "int":
        try:
            return int(text)
        except ValueError:
            return None
    if ftype == "object":
        try:
            v = yaml.safe_load(text)
        except yaml.YAMLError:
            return None   # the app keeps it as typed until it parses; changes() says so instead
        return v if isinstance(v, (dict, list)) and v else None
    return text


# ---------------------------------------------------------------------------
# the document
# ---------------------------------------------------------------------------
class Kept(str):
    """A value kept on a machine where it equals the inherited one (Doc.set): its updates.time typed as Network settings have
    it on a machine whose maintenance window would else move after its Tang servers' machines' (windows.py; backlog
    99). Every other value equal to the inherited one still means "inherit"."""


class Doc:
    """The fleet file as a dict, read and written by path. A machine is named by its host
    name; None is the defaults, which every machine inherits."""
    HEAD = ("# fleet.yaml — written by kiwi-server's control page. Comments are not kept here;\n"
            "# `kiwi-server init` writes a commented example to read along.\n")

    def __init__(self, data=None):
        data = {} if data is None else data
        if not isinstance(data, dict):
            raise KiwiError("the fleet file is not a mapping")
        if data.get("defaults") is None:
            data = dict({"defaults": {}}, **{k: v for k, v in data.items() if k != "defaults"})
        if data.get("hosts") is None:       # stays the last section: `add_host` appends to it as text
            data = dict({k: v for k, v in data.items() if k != "hosts"}, hosts={})
        self.data = data

    @classmethod
    def parse(cls, text):
        try:
            return cls(yaml.safe_load(text))
        except yaml.YAMLError as e:
            raise KiwiError("the fleet file is not valid YAML: %s" % str(e).splitlines()[0])

    def hosts(self):
        return list(self.data["hosts"])

    def block(self, host):
        if host is None:
            return self.data["defaults"]
        if host not in self.data["hosts"]:
            raise util.NamedError("no-such-machine", "no such machine: %s" % host)
        if not isinstance(self.data["hosts"][host], dict):
            self.data["hosts"][host] = {}
        return self.data["hosts"][host]

    def get(self, host, path):
        """What this machine (or the defaults) sets itself, or None."""
        d = self.block(host)
        for p in path:
            if not isinstance(d, dict) or p not in d:
                return None
            d = d[p]
        return d

    def inherited(self, host, path, default=None):
        """What the value is when the machine does not set it: the defaults', else the built-in one."""
        if host is not None:
            v = self.get(None, path)
            if v is not None:
                return v
        return default

    def value(self, host, path, default=None):
        v = self.get(host, path)
        return self.inherited(host, path, default) if v is None else v

    def set(self, host, path, value, default=None):
        """An override, where the value is another than the inherited one. None, or the
        inherited value itself, takes the override away: the machine follows the defaults again.
        A Kept value stays even so (a machine's updates.time kept on purpose)."""
        if isinstance(value, Kept):
            value = str(value)
        elif value is not None and value == self.inherited(host, path, default):
            value = None
        d = self.block(host)
        for p in path[:-1]:
            if not isinstance(d.get(p), dict):
                if value is None:
                    return
                d[p] = {}
            d = d[p]
        if value is None:
            d.pop(path[-1], None)
            self._prune(host, path[:-1])
        else:
            d[path[-1]] = value

    def _prune(self, host, parents):
        """The blocks an override that went leaves empty, from the inside out, and nothing else:
        an empty {} elsewhere can mean something (a hidden service with its defaults,
        `onion: services: {git: {}}`, was dropped by any other change of its machine until 2.179.1)."""
        for i in range(len(parents), 0, -1):
            parent = self.get(host, parents[:i - 1]) if i > 1 else self.block(host)
            if isinstance(parent, dict) and parent.get(parents[i - 1]) == {}:
                del parent[parents[i - 1]]
            else:
                break

    def apply(self, host, changes):
        """{path: value or None} into the document; the dotted paths that are different now."""
        keys = []
        for path, value in changes.items():
            path = tuple(path.split(".")) if isinstance(path, str) else tuple(path)
            was = self.get(host, path)
            self.set(host, path, value)
            if self.get(host, path) != was:
                keys.append(".".join(path))
        return keys

    def dump(self):
        return self.HEAD + yaml.safe_dump(self.data, sort_keys=False, allow_unicode=True, default_flow_style=False)


# ---------------------------------------------------------------------------
# what a form shows
# ---------------------------------------------------------------------------
def _options(names, labels=None):
    return [{"value": str(n), "label": str((labels or {}).get(n) or n)} for n in names]


def _field(doc, host, path, spec, default):
    """One field of a form. A secret's value never leaves the document: only whether there is one."""
    ftype = spec["type"]
    secret = ftype == "secret"
    cur, inh = doc.get(host, path), doc.inherited(host, path, default)
    return {"path": list(path), "name": ".".join(path), "type": ftype, "label": spec["label"], "help": spec.get("help", ""),
            "options": _options(spec.get("options") or [], spec.get("labels")), "placeholder": spec.get("placeholder", ""),
            "group": spec.get("group", ""), "labels": spec.get("labels") or {},
            "value": None if secret else cur, "inherited": None if secret else inh, "secret": secret,
            "set": cur is not None, "inherited_set": bool(inh), "more": False,
            "default": None if secret else default, "doc": spec.get("doc", "")}


def _from_schema(doc, host, path, s, default):
    """A role's or module's setting (`roles --porcelain`) as a field."""
    f = _field(doc, host, path, {"type": s["type"], "label": s["label"] + (" *" if s.get("required") else ""),
                                 "help": s.get("help", ""), "options": s.get("options") or [],
                                 "placeholder": s.get("placeholder", "")}, default)
    if s.get("targets"):
        f["help"] = (f["help"] + " (%s only)" % "/".join(s["targets"])).strip()
    f["more"] = (s.get("group") or "") in MORE_GROUPS
    f["group"] = s.get("group") or ""
    return f


def _resolve(wanted, needs):
    """The modules with what they need, the needed ones first."""
    out = []

    def visit(m, seen):
        if m in out or m in seen:
            return
        seen.add(m)
        for d in needs.get(m) or []:
            visit(d, seen)
        out.append(m)
    for m in wanted:
        visit(m, set())
    return out


def client_says(block, conf, mods):
    """What a machine's VPN client settings (`block`) say about its way onto the VPN, for runs(). `conf`: its own WireGuard
    config's file name, <hostname>.conf; another one is another VPN's."""
    raw = lambda m: block(m) if isinstance(block(m), dict) else {}      # noqa: E731
    client = raw("vpn-client")
    named = str(client.get("wireguard_config") or "")
    return {"set": bool(client),        # (as kiwimodules.resolver.another_vpn)
            "other": str(client.get("vpn_provider") or "custom") != "custom" or str(client.get("vpn_type") or "wireguard") != "wireguard"
            or bool(client.get("wireguard_private_key")) or bool(named and named.split("/")[-1] != conf),
            "apps": [m for m, s in mods.items() if s.get("in_vpn_client") and not raw(m).get("without_vpn") or raw(m).get("through_vpn")]}


def runs(wanted, needs, client, listed):
    """What a node with the list `wanted` runs, with what that needs: the mesh app or the VPN client, as kiwi-modules decides
    it. The client takes the mesh app's place when it is the network's own and somebody named it or an app runs in it, and
    when it has settings and the list is the preset's (`listed`: it is the machine's own)."""
    on = _resolve(wanted, needs)
    if "mesh" not in on or not client:
        return on
    apps, named = set(client["apps"]) & set(on), "vpn-client" in wanted
    if (client["set"] and not listed) or (not client["other"] and (named or apps)):
        return ["vpn-client" if x == "mesh" else x for x in on if x != "vpn-client"]
    if apps and "vpn-client" not in on:         # another VPN's client beside the mesh app, for those apps
        return ["vpn-client"] + on
    return on if named or apps else [x for x in on if x != "vpn-client"]        # (the mesh app is what the others need)


def _as_list(v):
    if isinstance(v, list):
        return [str(x) for x in v]
    if isinstance(v, str) and v.strip():
        return v.split()
    return None


def _open_fields(doc, host, role_name, module, schema):
    """Open to: for each web site of a module on a node, a switch for Tor (a hidden service of the
    machine's onion part) and a public name (its DNS record at the master, the node's proxy
    open through it). The VPN always. An admin page is offered neither."""
    domain = str(doc.value(host, ("domain",), "") or doc.value(None, ("domain",), "") or "home")
    services = doc.value(host, (role_name, "onion", "services"), None) or {}
    out = []
    for site in schema.get("sites") or []:
        if site.get("admin"):
            continue
        key, label = site["key"], "%s.%s" % (site["key"], host)
        if site.get("tor"):
            out.append({"path": [role_name, "onion", "services", key], "name": "open.%s.%s.tor" % (module, key),
                        "type": "bool", "open": "tor", "label": "%s over Tor" % label,
                        "help": "A hidden service: anyone with its address opens it in Tor Browser, without the VPN. "
                                "The address: on the machine's page once it is applied.",
                        "options": [], "placeholder": "", "value": key in services, "inherited": False, "secret": False,
                        "set": key in services, "inherited_set": False, "more": False})
        if site.get("setting"):
            now = doc.value(host, (role_name, module, site["setting"]), None)
            name = str(now or "").split("://")[-1].strip("/")
            public = name if name and not (name + ".").endswith("." + domain + ".") else ""
            out.append({"path": [role_name, module, site["setting"]], "name": "open.%s.%s.public" % (module, key),
                        "type": "string", "open": "public", "url": bool(site.get("url")),
                        "label": "%s from the Internet" % label,
                        "help": "Public FQDN pointing at the master, e.g. %s.example.org; TLS on this machine. Empty: VPN only." % key,
                        "options": [], "placeholder": "%s.example.org" % key, "value": public or None, "inherited": None,
                        "secret": False, "set": bool(public), "inherited_set": False, "more": False})
    return out


def _role_groups(doc, host, role, mods):
    """The role's part of a form: what the machine runs (preset, module list), one group per
    module it runs, then the role's own settings."""
    name = role["name"]
    presets = role.get("presets") or {}
    main, out = [], []
    preset = None
    if presets:
        preset = doc.value(host, (name, "preset"))
        preset = preset if preset in presets else next(iter(presets))
    for st in role["settings"]:
        if st["key"] == "preset" and presets:
            f = _from_schema(doc, host, (name, "preset"), st, st.get("default"))
            f["options"] = _options(presets, {p: "%s (%s)" % (presets[p].get("title") or p, p) for p in presets})
            f["label"], f["more"] = "Preset", False
            f["help"] = "The apps to start from. Choosing another one sets the list below anew."
            main.append(f)
    if role.get("stack"):
        needs = {m: list(s.get("requires") or []) for m, s in mods.items()}
        usual = list(presets[preset].get("modules") or []) if preset else list(role.get("modules") or [])
        inherited = (_as_list(doc.get(None, (name, "modules"))) if host is not None else None) or usual
        own = _as_list(doc.get(host, (name, "modules")))
        wanted = own or inherited
        blocks = lambda m: doc.value(host, (name, m)) if host is not None else doc.get(None, (name, m))        # noqa: E731
        client = client_says(blocks, "%s.%s.conf" % (host, doc.value(host, ("domain",), "") or "home"), mods) if name == "node" else None
        every = _as_list(doc.get(None, (name, "modules"))) is not None
        on = runs(wanted, needs, client, own is not None or every)
        kind = role.get("node_type") or "node"
        offered = [m for m in mods if kind in (mods[m].get("node_types") or [kind]) or m in on]
        main.append({"path": [name, "modules"], "name": "%s.modules" % name, "type": "modules", "label": "Apps",
                     "help": "What runs on it. An app that another one needs comes along by itself.",
                     "options": [{"value": m, "label": mods[m]["title"], "help": mods[m].get("description", ""),
                                  "on": m in on, "needs": needs.get(m) or [],
                                  "category": mods[m].get("category") or "", "source": mods[m].get("source") or ""} for m in offered],
                     "placeholder": "", "value": own, "inherited": inherited, "wanted": wanted,
                     "client": dict(client, listed=every) if client else None, "secret": False,
                     "set": own is not None, "inherited_set": True, "more": False})
        defaults = dict(role.get("module_defaults") or {})
        if preset:      # the preset's own defaults win over the role's
            for m, d in (presets[preset].get("module_defaults") or {}).items():
                defaults[m] = dict(defaults.get(m) or {}, **d)
        # every part on offer has its group, the ones not running hidden: switched on, a page shows
        # its settings at once, as the app does; untouched, a hidden group changes nothing
        for m in list(on) + [m for m in offered if m not in on]:
            if m not in mods:
                continue
            fields = [_from_schema(doc, host, (name, m, st["key"]), st, (defaults.get(m) or {}).get(st["key"], st.get("default")))
                      for st in mods[m]["settings"]]
            if host is not None and kind == "node":
                fields = _open_fields(doc, host, name, m, mods[m]) + fields
            out.append({"id": "mod:" + m, "title": mods[m]["title"], "help": mods[m].get("description", ""),
                        "line": mods[m].get("summary") or "", "kind": "module",
                        "advanced": True, "fields": fields, "off": m not in on, "module": m})
    by_group = {}
    for st in role["settings"]:
        if not (st["key"] == "preset" and presets):
            by_group.setdefault(st.get("group") or "Settings", []).append(st)
    for gname, items in by_group.items():
        fields = [_from_schema(doc, host, (name, st["key"]), st, st.get("default")) for st in items]
        for f in fields:
            f["more"] = False       # the whole group is tucked away already
        out.append({"id": "role:" + gname, "title": role["title"] if gname == "Settings" else gname,
                    "help": role.get("description", "") if gname == "Settings" else "", "kind": "role", "advanced": True,
                    "fields": fields})
    if main:
        out.insert(0, {"id": "role", "title": "What it does", "help": "", "kind": "role", "advanced": False, "fields": main})
    return out


def groups(schema, targets, data, host=None, fleet_dir=None):
    """What a settings form needs for one machine (its host name) or for the defaults (None):
    the groups in the order a page shows them, the everyday ones first. Each group: id, title,
    help (a module's `line`: the same in a few words), kind (base, role or module), advanced, fields. Each field: path, name (the path with
    dots), type, label, help, options, value (what is set here, or None), inherited (what
    counts when nothing is set here), secret."""
    doc = data if isinstance(data, Doc) else Doc(data)
    roles = {r["name"]: r for r in schema.get("roles") or []}
    mods = {m["name"]: m for m in schema.get("modules") or []}
    target = doc.value(host, ("target",), "ucore")
    out = []
    for title, fields in BASE_GROUPS:
        if host is not None and target not in SECTION_TARGETS.get(title, (target,)):
            continue
        rows = []
        for f in fields:
            scope = f.get("scope", "all")
            if scope != "all" and (scope == "defaults") != (host is None):
                continue
            if host is not None and target not in f.get("on", (target,)):        # (uCore has firewalld: nothing to switch)
                continue
            row = _field(doc, host, f["path"], f, f.get("default"))
            if f["path"] == ("target",):
                row["options"] = _options(targets, f["labels"])
            elif f["path"] == ("role",):
                row["options"] = _options(roles, f["labels"])
            rows.append(row)
        if rows:
            out.append({"id": "base:" + title, "title": title, "help": "", "kind": "base",
                        "advanced": title not in MAIN_GROUPS, "fields": rows})
    role = roles.get(doc.value(host, ("role",), "bare"))
    if role:
        out[1:1] = _role_groups(doc, host, role, mods)          # right after Machine, as in the app
    rings = machtable.ring_holders(doc.data if isinstance(doc.data, dict) else {})
    for g in out:
        for f in g["fields"]:       # the network's Tang servers, each to switch on in sight (a Clevis binding)
            if tuple(f["path"]) in (("unlock", "rings"), ("unlock", "control")):
                f["picks"] = [{"value": r, "label": r, "on": m} for r, m in rings.items()]
    if host is not None:            # its maintenance window: after its Tang servers' machines' (windows.py), or why not
        from . import windows
        e = windows.from_data(doc.data, fleet_dir).get(host)
        for g in out:
            for f in g["fields"]:
                if e and tuple(f["path"]) == ("updates", "time"):
                    # would its window move without a time of its own? Then the time Network settings have, typed here, is kept
                    # (changes(): Kept), and one kept so says it
                    free = windows.without_own_time(doc.data, host, fleet_dir) if f["set"] else e
                    f["moves"] = bool(free and free["after"])
                    if e["after"] and not f["set"]:
                        f["help"] = "%s. Its window now: %s. %s" % (f["help"], windows.words(e["updates"]), windows.why(e))
                    elif f["moves"] and f["value"] == f["inherited"]:
                        f["help"] = "%s. Kept at %s on purpose%s" % (f["help"], f["value"], ". It " + e["warnings"][0]
                                                                     if e["warnings"] else "")
                    elif e["warnings"]:
                        f["help"] = "%s. It %s" % (f["help"], e["warnings"][0])
    for g in out:
        for f in g["fields"]:       # what is set stays in the list: a form sent back untouched must not drop it
            if f["type"] == "enum" and f["value"] is not None and str(f["value"]) not in [o["value"] for o in f["options"]]:
                f["options"].append({"value": str(f["value"]), "label": str(f["labels"].get(str(f["value"]), f["value"]))})
    return [g for g in out if not g["advanced"]] + [g for g in out if g["advanced"]]


# ---------------------------------------------------------------------------
# what a posted form changes
# ---------------------------------------------------------------------------
def _typed(f, text):
    """The value a text stands for; KiwiError says what is wrong with it in plain words."""
    ftype = f["type"]
    text = text.replace("\r\n", "\n")
    if text.strip() == "":
        return None
    if ftype == "bool":
        if text not in ("yes", "no"):
            raise KiwiError("yes or no")
        return text == "yes"
    if ftype == "enum":
        if text not in [o["value"] for o in f["options"]]:
            raise KiwiError("choose one from the list")
        return text
    if ftype == "int":
        try:
            return int(text.strip())
        except ValueError:
            raise KiwiError("a whole number is needed, like 22")
    if ftype == "map":
        if any("=" not in ln for ln in text.splitlines() if ln.strip()):
            raise KiwiError("one NAME=value per line")
    if ftype == "object":
        try:
            v = yaml.safe_load(text)
        except yaml.YAMLError as e:
            raise KiwiError("this is not valid YAML: %s" % str(e).splitlines()[0])
        if not isinstance(v, (dict, list)):
            raise KiwiError("a YAML list or mapping is needed")
    return from_text(ftype, text)


def changes(found, posted):
    """What a posted form changes: ({path: value, None takes the override away}, {field name:
    what is wrong with it}). `found` is what groups() gave for the form; `posted` maps a
    field's name to the text typed, the module list's to the names ticked, a secret's to None
    when it is to be removed. Only what differs from what the form showed is a change: a
    field left alone is not written, and neither is one that is not in `posted`."""
    out, errors = {}, {}
    fields = [(g, f) for g in found for f in g["fields"]]
    mods = next((f for _g, f in fields if f["type"] == "modules"), None)
    picked = set(posted.get(mods["name"]) or ()) if mods and mods["name"] in posted else \
        {o["value"] for o in (mods or {}).get("options", ()) if o["on"]}
    for g, f in fields:
        name, path = f["name"], tuple(f["path"])
        if name not in posted or (mods and g.get("module") and g["module"] not in picked):
            continue            # a module not ticked: the page sends its hidden settings, they wait
        got = posted[name]
        if f.get("open") == "tor":
            want = str(got).strip().lower() in ("yes", "true", "1", "on")
            if want != bool(f["value"]):
                out[path] = {} if want else None
                if want:        # the machine's onion part comes along
                    mf = next((x for gg, x in fields if x["type"] == "modules"), None)
                    if mf and "onion" not in [o["value"] for o in mf["options"] if o["on"]]:
                        out[tuple(mf["path"])] = list(mf["wanted"]) + ["onion"]
            continue
        if f.get("open") == "public":
            text = str(got or "").strip().lower().split("://")[-1].strip("/")
            if text == (f["value"] or ""):
                continue
            if text and not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", text):
                errors[name] = "%s: a name like %s" % (f["label"], f["placeholder"])
                continue
            out[path] = ("https://" + text if f.get("url") else text) if text else None
            if text:            # the node's proxy takes it in through the master
                out[(path[0], "reverse-proxy", "public")] = True
            continue
        if f["type"] == "modules":
            needs = {o["value"]: o["needs"] for o in f["options"]}
            picked = [m for m in got if m in needs]
            if set(picked) == {o["value"] for o in f["options"] if o["on"]}:
                continue
            wanted, client = list(f["wanted"]), f.get("client")
            shown = [o["value"] for o in f["options"] if o["on"]]
            if "vpn-client" in shown and "mesh" in picked and "mesh" not in shown and not (client and set(client["apps"]) & set(picked)):
                picked = [m for m in picked if m != "vpn-client"]       # ticked in its place
            if "mesh" in wanted and "mesh" not in picked and "vpn-client" in picked:
                # the VPN client in the mesh app's place: for an app only (then the list keeps the mesh app), or somebody's choice
                if "vpn-client" in shown and "vpn-client" not in wanted and not (client and client["set"]):
                    picked = ["mesh" if m == "vpn-client" else m for m in picked]
                else:
                    wanted = ["vpn-client" if m == "mesh" else m for m in wanted if m != "vpn-client"]
            new = [m for m in wanted if m in picked] + [m for m in picked if m not in wanted]
            if set(runs(new, needs, client, True)) == set(runs(f["inherited"], needs, client, bool(client and client["listed"]))):
                new = None          # the usual list again
            if new != f["value"]:
                out[path] = new
            continue
        if f["secret"] and path[-2:] == ("admin", "password") and got is not None and got.strip():
            # the console password: only its hash goes into the fleet file (no secret in the clear on a disk)
            import secrets as pysecrets
            out[path[:-1] + ("password_hash",)] = util.sha512_crypt(got.strip(), pysecrets.token_hex(8))
            out[path] = None
            continue
        if f["secret"]:
            if got is None:
                if f["set"]:
                    out[path] = None
            elif got.strip():
                out[path] = got.strip()
            continue
        try:
            new = _typed(f, got or "")
            if path[-2:] == ("vpn-server", "groups") and isinstance(new, dict):
                # The field carries all groups, even when only one changed. Names already in use stay editable.
                for group in new:
                    if any(isinstance(old, dict) and group in old for old in (f["value"], f["inherited"])):
                        continue
                    problem = access.name_problem(group)
                    if problem:
                        raise KiwiError(problem)
        except KiwiError as e:
            errors[name] = "%s: %s" % (f["label"], e)
            continue
        if f["type"] == "bool":     # as the form showed it: anything set counts as yes or no
            same = new == (None if f["value"] is None else bool(f["value"]))
        else:
            same = to_text(f["type"], new) == to_text(f["type"], f["value"])
        if same:                    # left alone, also where the file says what it would inherit anyway
            continue
        if new is not None and new == f["inherited"] and f.get("moves"):
            new = Kept(new)         # the network's time on a machine whose window would else move: kept (a choice of its own)
        elif new is not None and new == f["inherited"]:
            new = None              # the inherited value itself: no override
        if new is not None or f["value"] is not None:
            out[path] = new
    by_path = {tuple(f["path"]): (g, f) for g, f in fields}
    for path in list(out):
        if path not in by_path:     # a value "Open to" brings along (the proxy open, the onion part)
            continue
        g, f = by_path[path]
        if ("role",) in out and g["kind"] != "base":       # another role: these were the old one's settings
            del out[path]
        elif f["name"].endswith(".preset") and g["id"] == "role":     # another preset: its list of parts counts
            modules = path[:-1] + ("modules",)
            out.pop(modules, None)
            if modules in by_path and by_path[modules][1]["set"]:
                out[modules] = None
    return out, errors


def _named(error, found, host=None):
    """(the error without the machine's own name in front, the field it names, its label, the words it is named by)."""
    if host and error.startswith(host + ": "):
        error = error[len(host) + 2:]
    names = sorted(((f["name"], f["label"]) for g in found for f in g["fields"]), key=lambda x: -len(x[0]))
    for name, label in names:
        # a role's or module's setting is named without the role in front (immich.library_dir)
        for key in (name, name.split(".", 1)[-1]):
            if "." in key and key in error:
                return error, name, label, key
    return error, "", "", ""


def plain(error, found, host=None):
    """One of `validate`'s errors for a person at the page: without the machine's own name in
    front, and with the field's label where the message names a path of the fleet file."""
    error, _name, label, key = _named(error, found, host)
    return error.replace(key, "“%s”" % label.rstrip(" *"), 1) if key else error


def named(error, found, host=None):
    """The field one of `validate`'s errors is about (the one plain() names by its label), or "": a controller shows the
    refusal on it."""
    return _named(error, found, host)[1]


def posted(found, values, clear=()):
    """What a controller sends (POST /api/settings: {field: value}, and the secret fields to `clear`) as the text a
    posted form holds, for changes(): (typed, secrets, error, wrong). A module list is a list of names, a list setting
    may be a JSON list, a map a JSON object, a bool yes or no; another kind is wrong, and so is a field the form has not.
    `wrong` says the first of them: {field: why}."""
    fields = {f["name"]: f for g in found for f in g["fields"]}
    unknown = [k for k in list(values) + list(clear or ()) if k not in fields]
    if unknown:
        return {}, {}, "no such setting: %s" % unknown[0], {k: "no such setting" for k in unknown}
    typed, secrets = {}, {}
    for k, v in values.items():
        f = fields[k]
        if f["type"] == "modules":
            if not isinstance(v, list):
                return {}, {}, "%s: a list of module names" % k, {k: "a list"}
            typed[k] = [str(x) for x in v]
        elif f["secret"]:
            if str(v or "").strip():
                secrets[k] = str(v)
        elif isinstance(v, bool):
            typed[k] = "yes" if v else "no"
        elif isinstance(v, list) and f["type"] in ("list", "lines"):
            # a JSON list for a list: its items, as the form's text would hold them (a list was kept as one item,
            # "['away']": kiwi2, 13 Dec 2026)
            typed[k] = ("\n" if f["type"] == "lines" else " ").join(str(x) for x in v)
        elif isinstance(v, dict) and f["type"] == "map":
            typed[k] = "\n".join("%s=%s" % (a, b) for a, b in v.items())
        elif isinstance(v, (list, dict)):
            return {}, {}, "%s: %s, not a %s" % (k, f["type"], type(v).__name__), {k: "of another kind"}
        else:
            typed[k] = "" if v is None else str(v)
    for k in clear or ():
        if fields[k]["secret"]:
            secrets[k] = None
    return typed, secrets, "", {}


# ---------------------------------------------------------------------------
# what a person changed in a copy of the document, as a controller sends it
# ---------------------------------------------------------------------------
# the settings that decide which fields a machine's form has: sent first, on their own, when something comes with them
# that the form has only after them (another role drops the old one's settings in the same change)
FORM_KEYS = (("target",), ("role",))


def _fields_by_path(schema, targets, data, host):
    """{path: field} of one form (groups()), with the module each field belongs to. A public name ("Open to") is a
    module's own setting already, which is what is sent for it."""
    try:
        found = groups(schema, targets, data, host)
    except (KiwiError, AttributeError, KeyError, TypeError, ValueError):
        return {}           # (a document the form cannot read: nothing of it is a field)
    out, public = {}, {}
    for g in found:
        for f in g["fields"]:
            into = public if f.get("open") == "public" else out
            into.setdefault(tuple(f["path"]), dict(f, module=g.get("module") or "", kind=g["kind"]))
    for path, f in public.items():
        out.setdefault(path, f)
    return out


def _carries(f, was, now):
    """Does this field say all of a change at its path? An onion service's switch says only that it is there or not."""
    if f.get("open") == "tor":
        return (was is None) != (now is None) and now in (None, {})
    return True


def _walk(was, now, path, fields, under, out, rest):
    """The changes between two blocks, each at the finest field that says it ({path: new value or None}); `rest`: the
    paths no field says."""
    if was == now:
        return
    f = fields.get(path) if path else None
    a, b = ({} if was is None else was), ({} if now is None else now)
    if (not path or path in under) and isinstance(a, dict) and isinstance(b, dict):
        found, left = {}, []
        for k in list(a) + [k for k in b if k not in a]:
            _walk(a.get(k), b.get(k), path + (k,), fields, under, found, left)
        if not left or f is None:
            out.update(found)
            rest.extend(left)
            return
        # (finer fields cannot say all of it, an onion service's clients: the field here says it whole)
    if f is not None and _carries(f, was, now):
        out[path] = now
    else:
        rest.append(path)


def _sent(f, now):
    """A field's new value as the settings API takes it (posted() reads it back)."""
    t = f["type"]
    if f.get("open") == "tor":
        return now is not None
    if t == "modules":                  # back to the usual list: that list (changes() then takes the override away)
        return _as_list(now) if now is not None else list(f.get("inherited") or [])
    if now is None or now in ([], {}, ""):
        return ""                       # what every machine has (empty: nothing inherited, or it would be rest)
    if t == "object":
        return to_text(t, now)
    if isinstance(now, bool):
        return now
    if t in ("list", "lines") and isinstance(now, list):
        return [str(x) for x in now]
    if t == "map" and isinstance(now, dict):
        return {str(k): str(v) for k, v in now.items()}
    if isinstance(now, (list, dict)):
        return to_text(t, now)
    return str(now)


def _says_empty(f, now):
    """Can the settings API say this value? An empty list, map or text where the machine would otherwise take a value
    (the defaults' Tang servers, say) means "none" in the file; sent, it would read as "what every machine has"."""
    return not (now is not None and now in ([], {}, "") and f["type"] != "modules" and not f.get("open")
                and not f.get("secret") and f.get("inherited") not in (None, [], {}, ""))


def _bodies(host, found, fields, before, gone=()):
    """One scope's changes as API bodies, in the order the form needs them: what decides the form first, when more
    comes with it (another role, or a field only the new operating system has); a changed preset on its own (it sets
    the list of apps anew there, and the apps it brings have their settings only after it); after a changed list, the
    settings of an app that is on only because another needs it (in the same change only the apps in the list count)
    and the onion services' switches. Each body says which `paths` it carries and which it `resets` there as a side
    effect (a preset: the list of apps), for advance(); `gone`, the changes the new role or operating system has no field
    for, go with the first as `dropped`, and in words as `not_kept` ("paste title (another role)") for the person."""
    def body(paths, more=()):
        values, clear = {}, []
        for p in paths:
            f = fields[p]
            if f.get("secret") and found[p] is None:
                clear.append(f["name"])
            elif f.get("secret"):
                values[f["name"]] = str(found[p])
            else:
                values[f["name"]] = _sent(f, found[p])
        resets = [[p[0], "modules"] for p in paths if len(p) == 2 and p[1] == "preset" and fields[p]["kind"] == "role"]
        why = "another role" if ("role",) in found else "another operating system"
        return dict({"host": host or "", "values": values, "paths": [list(p) for p in paths]},
                    **({"clear": clear} if clear else {}), **({"resets": resets} if resets else {}),
                    **({"dropped": [list(p) for p in more],
                        "not_kept": ["%s (%s)" % (_words(fields[p]), why) for p in more]} if more else {}))
    paths = list(found)
    first = [p for p in paths if p in FORM_KEYS]
    others = [p for p in paths if p not in FORM_KEYS]
    stages = []
    if first and others and ((("role",) in first and any(fields[p]["kind"] != "base" for p in others))
                             or any(p not in before for p in others)):
        stages.append(first)
        paths = others
    preset = [p for p in paths if len(p) == 2 and p[1] == "preset" and fields[p]["kind"] == "role"]
    if preset and len(paths) > len(preset):
        stages.append(preset)
        paths = [p for p in paths if p not in preset]
    mods = next((p for p in paths if fields[p]["type"] == "modules"), None)
    later = []
    if mods:            # (an onion service's switch, too: in the same change it would set the list itself)
        listed = set(_sent(fields[mods], found[mods]) or ())
        later = [p for p in paths if fields[p]["module"] and (fields[p]["module"] not in listed or fields[p].get("open") == "tor")]
    stages += [[p for p in paths if p not in later], later]
    stages = [st for st in stages if st]
    return [body(st, gone if i == 0 else ()) for i, st in enumerate(stages)] or ([body([], gone)] if gone else [])


def _words(f):
    """A field as a person reads it in a sentence: its app and its label (paste title, Swap (GB))."""
    label = f["label"].rstrip(" *")
    return ("%s %s" % (f["module"], label[:1].lower() + label[1:])) if f.get("module") else label


def _at(block, path):
    for k in path:
        if not isinstance(block, dict) or k not in block:
            return None
        block = block[k]
    return block


# a desktop's install settings as PUT /api/desktops/NAME/install takes them (machtable.desk_install)
DESK_INSTALL = ("system", "keymap", "timezone", "lang", "disk", "disk_key", "network", "wifi", "admin_key", "over_vpn")


def _desktop_bodies(name, a, b):
    """One desktop's changes (its block under `clients:` as read, `a`, and as now, `b`) as its Settings on the control
    page save them: ([{desktop, settings, paths}, {desktop, install, paths}], the keys they cannot say). `settings` as
    PUT /api/desktops/NAME/settings takes them (managed, tunnel, tunnel_choice, rings, apps, auto_connect: machtable.desk_settings), `install` as
    PUT /api/desktops/NAME/install ("" back to its default, a Wi-Fi taken away null). A settings body may be empty: the
    node drops what no longer counts (the tunnel with managed off) with any of them."""
    a = a if isinstance(a, dict) else {}
    b = b if isinstance(b, dict) else {}
    settings, paths, inst, rest = {}, [], {}, []
    managed = b.get("kind") == "managed"
    for k in sorted(set(a) | set(b)):
        if a.get(k) == b.get(k):
            continue
        if k == "kind" and b.get(k) in (None, "managed"):
            settings["managed"] = managed
        elif k == "tunnel" and managed:
            settings["tunnel"] = "off" if b.get(k) is False else str(b.get(k) or "full")
        elif k == "tunnel_choice" and managed:
            settings["tunnel_choice"] = b.get(k) is True
        elif k == "auto_connect":
            settings["auto_connect"] = b.get(k) is not False
        elif k == "apps" and managed:
            settings["apps"] = [str(x) for x in ([b[k]] if isinstance(b.get(k), str) else b.get(k) or [])]
        elif k in ("tunnel", "tunnel_choice") and k not in b:
            pass                # (gone: the node drops it too)
        elif k == "unlock" and isinstance(b.get(k, {}), dict) and isinstance(a.get(k, {}), dict) \
                and isinstance((b.get(k) or {}).get("rings") or [], list) \
                and {x: y for x, y in (a.get(k) or {}).items() if x != "rings"} == {x: y for x, y in (b.get(k) or {}).items() if x != "rings"}:
            settings["rings"] = [str(r) for r in (b.get(k) or {}).get("rings") or []]
        elif k == "install" and isinstance(a.get(k, {}), dict) and isinstance(b.get(k, {}), dict):
            ia, ib = a.get(k) or {}, b.get(k) or {}
            for key in sorted(set(ia) | set(ib)):
                if ia.get(key) == ib.get(key):
                    continue
                if key not in DESK_INSTALL:
                    rest.append("install.%s" % key)
                else:
                    inst[key] = copy.deepcopy(ib[key]) if ib.get(key) is not None else (None if key == "wifi" else "")
            continue
        else:
            rest.append(k)
            continue
        paths.append([k])
    bodies = []
    if paths:
        bodies.append({"desktop": name, "settings": settings, "paths": paths})
    if inst:
        bodies.append({"desktop": name, "install": inst, "paths": [["install"]]})
    return bodies, rest


def doc_changes(schema, targets, old, new):
    """What a person changed in a copy of the fleet document (`old`: as it was read, `new`: as it is now) as the
    settings API takes it (POST /api/settings, the control page's Settings; authority.md §1b, step 2): ([{host, values,
    clear, paths}], rest), the defaults first, then the desktops' settings ({desktop, settings or install, paths}: their
    own API, _desktop_bodies). Only what differs, field by field as the form names it: a value taken away is "" (what
    every machine has), a secret taken away is in `clear`. `rest`: what the API cannot say ("papaya: vps", "lime:
    added", "desktop desk: apps", a list emptied where the machine would otherwise inherit one); a copy with any of it
    is written as a whole, as before."""
    old, new = copy.deepcopy(old or {}), copy.deepcopy(new or {})
    rest = sorted(k for k in set(old) | set(new) if k not in ("defaults", "hosts", "clients") and old.get(k) != new.get(k))
    was, now = old.get("hosts") or {}, new.get("hosts") or {}
    # (a machine the app was only asked about has an empty block: nothing was added)
    rest += ["%s: added" % h for h in now if h not in was and now[h] not in (None, {})]
    rest += ["%s: removed" % h for h in was if h not in now]
    bodies = []
    for host in [None] + [h for h in now if h in was]:
        a = old.get("defaults") if host is None else was[host]
        b = new.get("defaults") if host is None else now[host]
        if (a or {}) == (b or {}):
            continue
        before = _fields_by_path(schema, targets, old, host)
        after = _fields_by_path(schema, targets, new, host)
        fields = dict(before)
        fields.update(after)
        under = {p[:i] for p in fields for i in range(1, len(p))}
        found, left = {}, []
        _walk(a or {}, b or {}, (), fields, under, found, left)
        if not after:           # (its form as it is now cannot be read: nothing of it can be said field by field)
            left += list(found)
            found = {}
        gone = []
        if any(p in found for p in FORM_KEYS):
            # another role or operating system: what its form has no field for is dropped, as the page's changes() drops
            # it (the old role's settings), or the node would refuse the rest as "no such setting"
            gone = [p for p in found if p not in after]
            for p in gone:
                del found[p]
        for p in [p for p in found if len(p) == 2 and p[1] == "preset" and fields[p]["kind"] == "role"]:
            mods = (p[0], "modules")    # (a preset sets the list anew there: the list this copy keeps goes again)
            if mods in after and _at(b, mods) is not None:
                found[mods] = _at(b, mods)
        left += [p for p in found if not _says_empty(fields[p], found[p])]
        found = {p: v for p, v in found.items() if p not in left}
        rest += ["%s: %s" % (host or "defaults", ".".join(str(x) for x in p)) for p in left]
        bodies += _bodies(host, found, fields, before, gone)
    ca, cb = old.get("clients"), new.get("clients")
    if ca != cb:
        if not isinstance(ca or {}, dict) or not isinstance(cb or {}, dict):
            rest.append("clients")
        else:
            ca, cb = ca or {}, cb or {}
            # (a desktop is added and removed by its own commands, which go to the control node themselves)
            rest += ["desktop %s: added" % n for n in cb if n not in ca]
            rest += ["desktop %s: removed" % n for n in ca if n not in cb]
            for n in [n for n in cb if n in ca]:
                got, left = _desktop_bodies(n, ca[n], cb[n])
                bodies += got
                rest += ["desktop %s: %s" % (n, k) for k in left]
    return bodies, rest


def advance(base, new, bodies, dropped=True):
    """`base` with what these bodies carried (their `paths`, and what they `dropped`) as `new` has it, and what they
    `reset` on the control node gone (a preset takes the list of apps away there): after a save that stopped part of the
    way, the next one sends only the rest, and what the node changed by itself again. dropped=False: only what the
    control node saved."""
    base = copy.deepcopy(base or {})
    for b in bodies:
        if b.get("desktop"):            # (a desktop's block under clients:)
            if not isinstance(base.get("clients"), dict):
                base["clients"] = {}
            if not isinstance(base["clients"].get(b["desktop"]), dict):
                base["clients"][b["desktop"]] = {}
            scope, there = base["clients"][b["desktop"]], (new.get("clients") or {}).get(b["desktop"])
        else:
            scope = (base.setdefault("defaults", {}) if not b.get("host") else
                     base.setdefault("hosts", {}).setdefault(b["host"], {}))
            there = new.get("defaults") if not b.get("host") else (new.get("hosts") or {}).get(b["host"])
        for p in list(b.get("paths") or []) + list(b.get("dropped") or [] if dropped else []):
            value, d = _at(there, p), scope
            for k in p[:-1]:
                if not isinstance(d.get(k), dict):
                    d[k] = {}
                d = d[k]
            if value is None:
                d.pop(p[-1], None)
            else:
                d[p[-1]] = copy.deepcopy(value)
        for p in b.get("resets") or []:
            parent = _at(scope, p[:-1])
            if isinstance(parent, dict):
                parent.pop(p[-1], None)
    return base
