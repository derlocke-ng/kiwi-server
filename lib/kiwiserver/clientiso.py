"""Install media for a person's computer (docs/design/clients.md, "Install media"): Fedora's
installer with a kickstart that installs an image-based desktop straight from its registry
(anaconda's `ostreecontainer`), on an encrypted disk, and lets the computer join its network at its
first start with a one-time code on the stick. The disk's passphrase is typed at the install; it is
on the stick only when asked for (test machines).
"""
import os
import re
import shlex

from . import atrest, luks, util
from .util import KiwiError

# the images a computer is installed from: Fedora's Silverblue, Universal Blue's Bluefin Classic (called Bluefin until
# December 2026) and Bluefin Classic DX (with the developer's tools), each from its own registry
SYSTEMS = {
    "silverblue": "quay.io/fedora/fedora-silverblue:45",
    "bluefin": "ghcr.io/ublue-os/bluefin:stable",
    "bluefin-dx": "ghcr.io/ublue-os/bluefin-dx:stable",
    # Bluefin with clevis in its boot system (github.com/derlocke-ng/phoenix-desktop): the disk can
    # open by the network's rings without a local boot system; it switches itself to its signed origin
    "phoenix": "ghcr.io/derlocke-ng/phoenix-desktop:stable",
    "phoenix-dx": "ghcr.io/derlocke-ng/phoenix-desktop-dx:stable",
    # the same for NVIDIA graphics, and for the ThinkPads T14 and P14s (AMD) with their TrackPoint's kernel modules
    "phoenix-nvidia": "ghcr.io/derlocke-ng/phoenix-desktop-nvidia-open:stable",
    "phoenix-dx-nvidia": "ghcr.io/derlocke-ng/phoenix-desktop-dx-nvidia-open:stable",
    "phoenix-t14amd": "ghcr.io/derlocke-ng/phoenix-desktop-t14amd:stable",
    "phoenix-dx-t14amd": "ghcr.io/derlocke-ng/phoenix-desktop-dx-t14amd:stable",
}

# as the page and the app name them, in the order they offer them
LABELS = (("bluefin", "Bluefin Classic"), ("bluefin-dx", "Bluefin Classic DX"), ("silverblue", "Fedora Silverblue"),
          ("phoenix", "Phoenix Desktop"), ("phoenix-dx", "Phoenix Desktop DX"),
          ("phoenix-nvidia", "Phoenix Desktop, NVIDIA"), ("phoenix-dx-nvidia", "Phoenix Desktop DX, NVIDIA"),
          ("phoenix-t14amd", "Phoenix Desktop, T14 AMD"), ("phoenix-dx-t14amd", "Phoenix Desktop DX, T14 AMD"))

JOIN_SCRIPT = """#!/bin/sh
# kiwi-server: this computer joins its network, once: the agent with its key, checked against the
# network's CA; the code is spent with it. A code that is used up or too old says so in the journal;
# then the computer joins with a new command from the control page (Kiwi Agent, kiwi-agent join).
# Where the site's DNS does not know the network's names, the control node is asked at the addresses in `at`: its LAN
# address, if it has a static one, and its VPN address for a desktop installed over the VPN. Its certificate is checked either way.
url=$(cat /etc/kiwi-client-join/url); n=0
ask() { curl -fsS --connect-timeout 10 --max-time 60 --cacert /etc/kiwi-client-join/ca.pem "$@" "$url"; }
at() { for a in $(cat /etc/kiwi-client-join/at 2>/dev/null); do ask --resolve "$a" && return 0; done; return 1; }
until s=$(ask) || s=$(at); do
    n=$((n + 1)); [ "$n" -lt 60 ] || exit 1; sleep 10
done
printf '%s\\n' "$s" | sh || exit 1
rm -rf /etc/kiwi-client-join
systemctl disable kiwi-join-once.service
"""
JOIN_UNIT = """[Unit]
Description=kiwi-server: this computer enrols in its network, once
Wants=network-online.target
After=network-online.target
ConditionPathExists=/etc/kiwi-client-join/url

[Service]
Type=oneshot
ExecStart=/bin/sh /etc/kiwi-client-join/join.sh

[Install]
WantedBy=multi-user.target
"""


def signed(img):
    """Universal Blue's images are signed, and their own policy knows the key: after the install the
    computer is switched to the signed origin (what ublue's isogenerator did), so that every update
    is checked against it; phoenix-desktop carries its own key and policy the same way (its own
    switch at boot fails on a running system: /sysroot is read-only there, 28 Nov 2026). Fedora's
    own image is not switched."""
    return img.startswith(("ghcr.io/ublue-os/", "ghcr.io/derlocke-ng/phoenix-desktop"))


def image(system, override=None):
    if override:
        return override
    if system not in SYSTEMS:
        raise KiwiError("--system is one of %s" % ", ".join(SYSTEMS))
    return SYSTEMS[system]


def _network_lines(name, network, wifi):
    """The installer's network line (it needs the Internet: the image comes from its registry), and the
    Wi-Fi the installed system joins at its first start (its join needs the network too)."""
    import ipaddress
    net = network if isinstance(network, dict) else None
    if net:
        iface = ipaddress.ip_interface(net["address"])
        how = "--bootproto=static --ip=%s --netmask=%s --gateway=%s%s" % (
            iface.ip, iface.network.netmask, net["gateway"],
            " --nameserver=%s" % ",".join(net["dns"]) if net.get("dns") else " --nameserver=%s" % net["gateway"])
    else:
        how = "--bootproto=dhcp"
    if wifi:
        key = " --wpakey=%s" % shlex.quote(wifi["password"]) if wifi.get("password") else ""
        return "network %s --essid=%s%s --activate --hostname=%s" % (how, shlex.quote(wifi["ssid"]), key, name)
    return "network %s --device=link --activate --hostname=%s" % (how, name)


def _wifi_post(wifi):
    """%post: the Wi-Fi as a NetworkManager connection of the installed system, read by root only."""
    if not wifi:
        return ""
    sec = ("[wifi-security]\nkey-mgmt=wpa-psk\npsk=%s\n\n" % wifi["password"]) if wifi.get("password") else ""
    conf = ("[connection]\nid=%s\ntype=wifi\nautoconnect=true\n\n[wifi]\nmode=infrastructure\nssid=%s\n\n%s"
            "[ipv4]\nmethod=auto\n\n[ipv6]\nmethod=auto\n" % (wifi["ssid"], wifi["ssid"], sec))
    return ("install -d -m 0700 /etc/NetworkManager/system-connections\n"
            "cat > /etc/NetworkManager/system-connections/kiwi-wifi.nmconnection <<'KIWI_EOF'\n%sKIWI_EOF\n"
            "chmod 0600 /etc/NetworkManager/system-connections/kiwi-wifi.nmconnection\n" % conf)


def _disk_post(password, policy):
    """%post for a disk whose LUKS password the network keeps: where the installed system has clevis in its
    boot system (phoenix), the disk is bound to the rings here already, offline with their advertisements,
    and opens by itself from its first start."""
    if password is None or not policy:
        return ""
    import json
    # (the disk just installed to, by what / is on; not seen from in here: the only LUKS disk there is, never one of several)
    return (atrest.OWN_DISKS + luks.TANG_ROOM +       # (the % below is for the last text alone)
            "dev=$(own_disks); [ -n \"$dev\" ] || dev=$(blkid -t TYPE=crypto_LUKS -o device)\n"
            "if [ \"$(printf '%%s\\n' \"$dev\" | grep -c .)\" = 1 ] && command -v clevis >/dev/null 2>&1; then\n"
            "    install -d -m 0700 /var/lib/kiwi-client\n"
            "    printf '%%s' %s > /var/lib/kiwi-client/unlock.json\n"
            "    before=$(clevis luks list -d \"$dev\" 2>/dev/null | cut -d: -f1 | sort)\n"
            "    if tang_fits \"$dev\" \"$(cat /var/lib/kiwi-client/unlock.json)\"; then\n"
            "      if printf '%%s' %s | clevis luks bind -y -k - -d \"$dev\" sss \"$(cat /var/lib/kiwi-client/unlock.json)\"; then\n"
            "        clevis luks list -d \"$dev\" | cut -d: -f1 | sort | comm -13 <(printf '%%s\\n' \"$before\") - | head -n 1 > /var/lib/kiwi-client/unlock.slot\n"
            "        sha256sum < /var/lib/kiwi-client/unlock.json | cut -d' ' -f1 > /var/lib/kiwi-client/unlock.sum\n"
            "      fi\n"
            "    elif [ \"$?\" = 4 ]; then echo \"$no_room\" >&2; else echo \"$unknown_room\" >&2; fi\n"
            "fi\n" % (shlex.quote(json.dumps(policy, sort_keys=True, separators=(",", ":"))), shlex.quote(password)))


def kickstart(name, img, join_url, ca_pem, keymap="us", timezone="UTC", lang="en_US.UTF-8", passphrase=None,
              managed=False, admin_key=None, disk="all", network="dhcp", wifi=None, luks=None, policy=None, at="", tunnel=""):
    """The kickstart, for the text installer. It powers off at the end: a stick left in would install
    again at the next start (a VM's did, 28 Nov 2026), so the person takes it out and switches on.
    The kickstart is (Fedora 45's web installer stops at its review page
    instead of running a kickstart through, 28 Nov 2026; the text one asks for the passphrase on
    the screen when it is not given): the image onto an encrypted btrfs disk (every disk of the computer is wiped),
    the network by DHCP, no user (GNOME's first start asks for one: its person is its admin; a
    managed computer has none, its people log in with the network's accounts), and the join at the
    first start."""
    if not re.fullmatch(r"https://[^\s'\"]+/api/client/join/[A-Za-z0-9_-]{16,64}", join_url or ""):
        raise KiwiError("the enrolment address is not one of the control page's")
    if "BEGIN CERTIFICATE" not in (ca_pem or ""):
        raise KiwiError("the network's CA is missing")
    at = at.split()
    if not all(re.fullmatch(r"[A-Za-z0-9.-]+:443:[0-9.]+", x) for x in at):
        raise KiwiError("the control node's LAN or VPN address is not one")
    if tunnel and "KIWI_EOF" in tunnel:
        raise KiwiError("the one-time VPN connection is not one")
    # (they go into a kickstart line and a here-document of %post, as root: a line break in them ends either)
    if wifi and any(re.search(r"[\x00-\x1f\x7f\x85\u2028\u2029]", str(wifi.get(k) or "")) for k in ("ssid", "password")):
        raise KiwiError("the Wi-Fi's name or password has a line break or another control character")
    for what, value in (("keymap", keymap), ("timezone", timezone), ("lang", lang)):
        if not re.fullmatch(r"[A-Za-z0-9_./+-]+", str(value)):
            raise KiwiError("%s %r is not a plain word" % (what, value))
    admin = ""
    if admin_key:       # the IT department's own way in: a local admin who logs in by this key only
        key = admin_key.strip()
        if "\n" in key or not re.match(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9@.-]+) [A-Za-z0-9+/=]+( [^\"]*)?$", key):
            raise KiwiError("--admin-key holds no SSH public key")
        # (no colon in the comment: it is /etc/passwd's field separator, useradd stops with status 3)
        admin = ('user --name=kiwi --groups=wheel --lock --gecos="Network admin access (kiwi-server)"\n'
                 'sshkey --username=kiwi "%s"\n' % key)
    secret = ""
    if passphrase is None and luks is not None:     # the network keeps its LUKS password
        passphrase = luks
    if passphrase is not None:
        if not passphrase or "'" in passphrase or "\n" in passphrase:
            raise KiwiError("the LUKS password (--luks-password-file) is empty or has a quote or a line break")
        secret = " --passphrase=%s" % shlex.quote(passphrase)
    if disk != "all" and not re.fullmatch(r"/dev/(disk/by-id/)?[A-Za-z0-9._:-]{2,80}", str(disk)):
        raise KiwiError("its disk is all, or one device like /dev/nvme0n1")
    drive = "" if disk == "all" else disk[len("/dev/"):]
    disks = ("ignoredisk --only-use=%s\nclearpart --all --initlabel --drives=%s --disklabel=gpt\n" % (drive, drive) if drive
             else "clearpart --all --initlabel --disklabel=gpt\n")
    # a system with clevis in its boot system whose disk the rings open: the network at boot
    kargs = 'bootloader --append="rd.neednet=1 ip=dhcp"\n' if (luks is not None and policy and img.startswith("ghcr.io/derlocke-ng/phoenix-desktop")) else ""
    return """# kiwi-server: install media for %(name)s%(kind)s
text
lang %(lang)s
keyboard --vckeymap=%(keymap)s
timezone %(timezone)s --utc
%(network)s
rootpw --lock
%(admin)szerombr
%(disks)s%(kargs)sautopart --type=btrfs --encrypted --luks-version=luks2%(secret)s
ostreecontainer --url=%(img)s --transport=registry --no-signature-verification
firstboot --%(firstboot)s
poweroff

%%post --erroronfail
install -d -m 0700 /etc/kiwi-client-join
cat > /etc/kiwi-client-join/ca.pem <<'KIWI_EOF'
%(ca)sKIWI_EOF
printf '%%s\\n' '%(url)s' > /etc/kiwi-client-join/url
chmod 0600 /etc/kiwi-client-join/url
%(at)scat > /etc/kiwi-client-join/join.sh <<'KIWI_EOF'
%(script)sKIWI_EOF
cat > /etc/systemd/system/kiwi-join-once.service <<'KIWI_EOF'
%(unit)sKIWI_EOF
systemctl enable kiwi-join-once.service
# (the text installer switches a system to text starts, also one with a desktop: a managed desktop showed a console,
# 16 December 2026)
systemctl set-default graphical.target
%(wifi)s%(tunnel)s%(disk)s%(sshd)s%(sign)s%%end
""" % {"name": name, "lang": lang, "keymap": keymap, "timezone": timezone, "secret": secret, "img": img,
       "network": _network_lines(name, network, wifi), "disks": disks, "kargs": kargs,
       "wifi": _wifi_post(wifi), "disk": _disk_post(luks, policy),
       "ca": ca_pem if ca_pem.endswith("\n") else ca_pem + "\n", "url": join_url, "unit": JOIN_UNIT,
       "at": "printf '%%s\\n' %s > /etc/kiwi-client-join/at\n" % " ".join("'%s'" % x for x in at) if at else "",
       "tunnel": ("# a one-time way onto the VPN, to the control node only: the agent takes it away once the desktop's own connection works\n"
                  "install -d -m 0700 /etc/NetworkManager/system-connections\n"
                  "cat > /etc/NetworkManager/system-connections/kiwi-join.nmconnection <<'KIWI_EOF'\n%sKIWI_EOF\n"
                  "chmod 0600 /etc/NetworkManager/system-connections/kiwi-join.nmconnection\n" % tunnel) if tunnel else "",
       "script": JOIN_SCRIPT, "firstboot": "disable" if managed else "enable", "admin": admin,
       "sshd": ("# its admin's way in: the key only, no password to type, so sudo without one\nsystemctl enable sshd.service\n"
                "printf 'kiwi ALL=(ALL) NOPASSWD: ALL\\n' > /etc/sudoers.d/kiwi-it && chmod 0440 /etc/sudoers.d/kiwi-it\n")
       if admin else "",
       "kind": " (managed: no local user, its people log in with the network's accounts)" if managed else "",
       "sign": ("# updates checked against the image's signature from now on\n"
                "bootc switch --mutate-in-place --enforce-container-sigpolicy --transport registry %s\n" % img)
       if signed(img) else ""}


def grub_with_kickstart(text, label):
    """A Fedora installer's grub.cfg whose entries read the kickstart on the stick, as mkksiso does:
    no media check (a remastered ISO has no checksum of its own: the check failed and the
    installer stopped, 28 Nov 2026), and the plain install as the default entry."""
    ks = "inst.ks=hd:LABEL=%s:/ks.cfg" % label.replace(" ", "\\x20")
    out = []
    for line in text.splitlines():
        if re.match(r"\s*(linux|linuxefi)\s", line):
            line = re.sub(r"\s+rd\.live\.check\b", "", line)
            if "inst.stage2=" in line and "inst.ks=" not in line:
                line = line.rstrip() + " " + ks
        if re.match(r"\s*set\s+default=", line):
            line = re.sub(r"default=\S+", 'default="0"', line)
        out.append(line)
    return "\n".join(out) + "\n"


# ---- Fedora's installer, fetched here --------------------------------------------------
# The media are made from Fedora's network installer (about 1.3 GB), which installs the image
# straight from its registry. Until 2.336 a person had to fetch that file and name it (--base); now
# kiwi-server fetches it, once, into its cache (the owner, 7 Dec 2026: "we want iso for everything").
# Its checksum comes from Fedora's own server over HTTPS, the file from a mirror or the LAN's cache.
FEDORA = "45"
FEDORA_OWN = "https://dl.fedoraproject.org/pub/fedora/linux/releases/%s/Everything/x86_64/iso/"
FEDORA_MIRRORS = "https://download.fedoraproject.org/pub/fedora/linux/releases/%s/Everything/x86_64/iso/"


def resolve_installer(listing, checksums=None):
    """From the folder's listing: the name of its CHECKSUM file. With that file's text: (the network
    installer's name, its SHA-256)."""
    if checksums is None:
        m = re.search(r'"(Fedora-Everything-[0-9][0-9.-]*-x86_64-CHECKSUM)"', listing or "")
        if not m:
            raise KiwiError("Fedora's server lists no checksum file for its installer")
        return m.group(1)
    m = re.search(r"^SHA256 \((Fedora-Everything-netinst-x86_64-[0-9][0-9.-]*\.iso)\) = ([0-9a-f]{64})\s*$", checksums, re.M)
    if not m:
        raise KiwiError("Fedora's checksum file names no network installer")
    return m.group(1), m.group(2)


def fedora_base_iso(tc, cache_dir, release=None):
    """Fedora's network installer in the cache, checked against the checksum of Fedora's own server:
    its path. Fetched once; a copy that is there and whole is used again, also without the Internet."""
    from . import iso as isomod
    os.makedirs(cache_dir, exist_ok=True)
    release = str(release or FEDORA)
    have = sorted(f for f in os.listdir(cache_dir) if re.fullmatch(r"Fedora-Everything-netinst-x86_64-%s-[0-9.]+\.iso" % re.escape(release), f))
    base = FEDORA_OWN % release
    r = tc.run(["curl", "-fsSL", "--retry", "5", base], mounts=[cache_dir], capture=True, check=False)
    if r.returncode != 0:
        # no way to Fedora's server now: a copy that was checked when it was fetched (its .sha256 beside it)
        for f in reversed(have):
            path = os.path.join(cache_dir, f)
            try:
                if util.read_text(path + ".sha256").split()[0] == util.sha256_file(path):
                    util.say("using cached %s (Fedora's server does not answer)" % f)
                    return path
            except (OSError, IndexError):
                pass
        raise KiwiError("Fedora's installer could not be fetched: %s does not answer (%s)"
                        % (base, (r.stderr or "").strip().splitlines()[-1:] or "no word"))
    sums = tc.run(["curl", "-fsSL", "--retry", "5", base + resolve_installer(r.stdout)], mounts=[cache_dir], capture=True)
    name, sha = resolve_installer(None, sums.stdout)
    path = os.path.join(cache_dir, name)
    if os.path.isfile(path) and util.sha256_file(path) == sha:
        util.say("using cached %s" % name)
    elif not (isomod.through_cache(tc, base + name, path, cache_dir) and util.sha256_file(path) == sha):
        url = (FEDORA_MIRRORS % release) + name
        util.say("downloading %s (about 1.3 GB, once)" % url)
        tc.run(["curl", "-fL", "--retry", "5", "-o", path + ".part", url], mounts=[cache_dir])
        if util.sha256_file(path + ".part") != sha:
            os.unlink(path + ".part")
            raise KiwiError("checksum mismatch for %s — download corrupted?" % name)
        os.replace(path + ".part", path)
    util.write_text(path + ".sha256", sha + "\n", 0o644)
    for f in have:              # an installer of this release from before: one copy is kept
        if f != name:
            for x in (f, f + ".sha256"):
                try:
                    os.unlink(os.path.join(cache_dir, x))
                except OSError:
                    pass
    return path


def build(tc, base_iso, out_iso, ks_text, workdir):
    """The base installer ISO with the kickstart at its root and its boot entries pointing at it."""
    if not os.path.isfile(base_iso):
        raise KiwiError("no such file: %s (a Fedora installer ISO, Silverblue or Everything)" % base_iso)
    info = tc.run(["xorriso", "-indev", base_iso, "-pvd_info"], mounts=[util.parent(base_iso)], capture=True, check=False)
    label = next((line.split(":", 1)[1].strip() for line in (info.stdout or "").splitlines()
                  if line.startswith("Volume Id")), "")
    if not label:
        raise KiwiError("%s has no volume label: is it a Fedora installer ISO?" % base_iso)
    maps = {"/ks.cfg": os.path.join(workdir, "ks.cfg")}
    util.write_text(maps["/ks.cfg"], ks_text, 0o600)
    found = 0
    for inside in ("/EFI/BOOT/grub.cfg", "/boot/grub2/grub.cfg"):
        local = os.path.join(workdir, inside.strip("/").replace("/", "_"))
        r = tc.run(["xorriso", "-osirrox", "on", "-indev", base_iso, "-extract", inside, local],
                   mounts=[util.parent(base_iso), workdir], capture=True, check=False)
        if r.returncode == 0 and os.path.isfile(local):
            util.write_text(local, grub_with_kickstart(util.read_text(local), label))
            maps[inside] = local
            found += 1
    if not found:
        raise KiwiError("%s has no grub.cfg: is it a Fedora installer ISO?" % base_iso)
    argv = ["xorriso", "-indev", base_iso, "-outdev", out_iso, "-boot_image", "any", "replay"]
    for inside, local in maps.items():
        argv += ["-map", local, inside]
    argv += ["-end"]
    if os.path.exists(out_iso):
        os.unlink(out_iso)
    tc.run(argv, mounts=[util.parent(base_iso), util.parent(out_iso), workdir])
    return label
