#!/usr/bin/env python3
"""A managed desktop from its install media to a person's Nextcloud, its update and the way back, on a VM.

    tests/drills/managed-desktop.py FLEET up|login|offline|restart|apps|ring|update|back|luks|roles|down|all [--name office-1] [--group guests]
        [--system phoenix] [--install-tag stable-20261209] [--person mira] [--ring RING] [--vmhost sh3]

Needs a test network (never one that people use) with the apps Accounts and Nextcloud, single sign-on connected, a control
node this computer is joined to, and VMHOST: an ssh name with libvirt and room for a VM of 4 GB. The VM stands behind
VMHOST's NAT (libvirt's `default` network): another site, whose router knows nothing of the network's names.

    up      added as a managed desktop, its media made by the control node and fetched from it, installed with nobody at the
            keyboard, joined by itself. --install-tag: an older tag of the same image, so that there is an update to make
    login   the person (made here, no admin) logs in at the login screen: typed on the VM's keyboard. Then what they may:
            the services without a warning, no sudo, no software, and the sign-in to Nextcloud that leads to the accounts
    offline started with the cable out: the person logs in all the same, with the password the desktop has seen before
    restart Restart from the control node while the person is logged in: they are told, and it waits five minutes
    apps    an app ticked in its settings is installed, and gone again when it is taken off
    ring    with --ring: the disk is bound to that Tang server, and a restart opens it with nobody at the keyboard
    roles   the person as people (no terminal, no program or script of their own), then with Tech (a terminal and their
            scripts), never sudo (machine agent 29, fapolicyd; 2.391.0)
    luks    New LUKS password from the control node: its machine agent gives it to the disk, the old one opens it no
            longer, the new one does, and a restart opens it with nobody at the keyboard (machine agent 28, 2.389.1)
    update  Update OS from the control node, a restart, and the same person with the same files
    back    bootc rollback, a restart, and the same again
    down    the desktop, the person and the VM are gone

--over-vpn: `up` as for a person who works from home. The media are made with Install over VPN, and the control node's LAN address is
taken out of them, so the one-time VPN key is the only way in; it must be gone afterwards, from the desktop and from the master.

One PASS or FAIL line per check. Secrets stay in XDG_RUNTIME_DIR (a tmpfs); the disk's password goes from the control node
to the VM's keyboard and is shown nowhere. Pictures of the screen are left in --shots (~/kiwi-vm/desktop/NAME).
First run by hand on 16 December 2026: it found a login screen that SELinux kept from the accounts, text starts, a Firefox
without the network's CA, and a Nextcloud that did not ask the accounts."""
import argparse
import io
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
from kiwiserver import controlsync, util  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("fleet")
ap.add_argument("step", choices=["up", "login", "offline", "restart", "apps", "ring", "update", "back", "luks", "roles", "down", "all"])
for o, d in (("--name", "office-1"), ("--group", "guests"), ("--system", "phoenix"), ("--install-tag", ""), ("--person", "mira"),
             ("--ring", ""), ("--vmhost", "sh3"), ("--vmdir", "/mnt/nvme_2tb/share/virt/kiwi-managed"), ("--shots", "")):
    ap.add_argument(o, default=d)
ap.add_argument("--over-vpn", action="store_true")
ap.add_argument("--new-password", action="store_true", help="login: a reset link and a new password for the person known already")
a = ap.parse_args()
fleet_dir = os.path.dirname(os.path.abspath(os.path.expanduser(a.fleet)))
if not os.path.isfile(os.path.join(fleet_dir, "drills.yaml")):
    sys.exit("%s has no drills.yaml: not a network for drills (tests/drills/README.md)" % fleet_dir)
vm = "kiwi-" + a.name
box = os.path.join(os.environ.get("XDG_RUNTIME_DIR") or "/run/user/%d" % os.getuid(), "kiwi-managed", a.name)
os.makedirs(box, mode=0o700, exist_ok=True)
shots = os.path.expanduser(a.shots or "~/kiwi-vm/desktop/" + a.name)
os.makedirs(shots, exist_ok=True)
key = os.path.join(box, "key")
if not os.path.exists(key):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "managed-desktop-drill", "-f", key], check=True)
fails = 0


def check(ok, what):
    global fails
    print("%s %s %s" % (time.strftime("%H:%M:%S"), "PASS" if ok else "FAIL", what), flush=True)
    fails += not ok
    return ok


def api(method, path, body=None, timeout=300):
    """(status, answer) of the control node, as this controller."""
    got, _key = controlsync.api_for(fleet_dir, None)
    return got.call(method, path, body, timeout=timeout) if body is not None else got.call(method, path, timeout=timeout)


def host(cmd, data=None, timeout=120):
    """A command on VMHOST."""
    return subprocess.run(["ssh", "-o", "BatchMode=yes", a.vmhost, cmd], input=data, capture_output=True, text=data is None or isinstance(data, str),
                          timeout=timeout).stdout


def virsh(args, **kw):
    return host("virsh -c qemu:///system " + args, **kw)


def desk(cmd, timeout=90):
    """A command on the desktop, as the network's admin (the key on its media)."""
    ip = re.search(r"(\d+\.\d+\.\d+\.\d+)/", virsh("domifaddr %s" % vm) or "")
    if not ip:
        return ""
    try:        # (bootc status waits while an update is being written: no answer is "not yet", not an end)
        r = subprocess.run(["ssh", "-n", "-i", key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=8",
                            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ProxyCommand=ssh -o BatchMode=yes -W %%h:%%p %s" % a.vmhost,
                            "kiwi@" + ip.group(1), cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return ""
    return r.stdout


def desk_in(cmd, data, timeout=90):
    """A command on the desktop with DATA on its stdin (a password: never on a command line)."""
    ip = re.search(r"(\d+\.\d+\.\d+\.\d+)/", virsh("domifaddr %s" % vm) or "")
    if not ip:
        return ""
    try:
        r = subprocess.run(["ssh", "-i", key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=8",
                            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ProxyCommand=ssh -o BatchMode=yes -W %%h:%%p %s" % a.vmhost,
                            "kiwi@" + ip.group(1), cmd], input=data, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return ""
    return r.stdout


def person(cmd, timeout=90):
    """A command in the person's own session."""
    return desk("sudo systemd-run --user --machine=%s@.host --quiet --wait --pipe bash -c %s" % (a.person, shlex.quote(cmd)), timeout)


KEYS = {"-": ["KEY_MINUS"], ".": ["KEY_DOT"], " ": ["KEY_SPACE"]}


def press(*names):
    virsh("send-key %s %s" % (vm, " ".join(names)))


def typed(text):
    """Typed on the VM's keyboard (US layout), then Enter. The text goes to VMHOST on stdin, never on a command line."""
    prog = ("import subprocess,sys,time\nK=%r\n"
            "def s(*k): subprocess.run(['virsh','-c','qemu:///system','send-key',%r,*k],stdout=subprocess.DEVNULL); time.sleep(.07)\n"
            "for c in sys.stdin.read(): s(*(K.get(c) or (['KEY_LEFTSHIFT'] if c.isupper() else [])+['KEY_'+c.upper()]))\n"
            "s('KEY_ENTER')" % (KEYS, vm))
    host("python3 -c %s" % shlex.quote(prog), data=text)


def shot(name):
    raw = subprocess.run(["ssh", "-o", "BatchMode=yes", a.vmhost, "f=$(mktemp); virsh -c qemu:///system screenshot %s $f >/dev/null 2>&1; cat $f; rm -f $f" % vm],
                         capture_output=True).stdout
    with open(os.path.join(shots, name + (".png" if raw[:4] == b"\x89PNG" else ".ppm")), "wb") as f:
        f.write(raw)


def password_step():
    """GDM waits for a password: the user's name under the picture, where the user name step shows nothing. Read off the
    screen, because GDM logs the user only after the password (backlog 188: a password once went into the user name
    field and so into the journal)."""
    raw = subprocess.run(["ssh", "-o", "BatchMode=yes", a.vmhost, "f=$(mktemp); virsh -c qemu:///system screenshot %s $f >/dev/null 2>&1; cat $f; rm -f $f" % vm],
                         capture_output=True).stdout
    try:
        from PIL import Image          # (virsh gives PNG or PPM; without PIL nothing is typed)
        im = Image.open(io.BytesIO(raw)).convert("L")
    except Exception as e:             # noqa: BLE001
        print("         the screen is not readable (%s)" % e)
        return False
    w, h = im.size
    y = int(h * 0.469)                  # the name's line, below the picture (1280x800: 363-387)
    return max(im.getpixel((x, r)) for r in range(y - 12, y + 12, 2) for x in range(int(w * 0.42), int(w * 0.58), 2)) > 180


def until(what, seconds, every=10):
    end = time.time() + seconds
    while time.time() < end:
        got = what()
        if got:
            return got
        time.sleep(every)
    return None


def listed():
    _s, got = api("GET", "/api/desktops")
    return next((c for c in got.get("clients") or [] if c["name"] == a.name), None)


def digest(which="booted"):
    try:
        st = json.loads(desk("sudo bootc status --json"))["status"]
        return ((st.get(which) or {}).get("image") or {}).get("imageDigest") or ""
    except (ValueError, KeyError):
        return ""


def opened():
    """The disk of a desktop that waits at its password prompt, opened; where a Tang server opens it, nothing is typed."""
    if until(lambda: desk("true; echo up") == "up\n", 75):
        return check(True, "its disk opened by itself")
    _s, got = api("GET", "/api/hosts/%s/luks-password" % a.name)
    pw = ((got.get("shown_once") or [{}])[0]).get("code") or ""
    if not pw:
        return check(False, "the control node gives its LUKS password")
    typed(pw)
    return check(bool(until(lambda: desk("echo up") == "up\n", 240)), "its disk opened with the password the network keeps")


def restarted():
    was = desk("cat /proc/sys/kernel/random/boot_id")
    desk("sudo systemctl reboot")
    time.sleep(20)
    opened()
    check(bool(until(lambda: desk("cat /proc/sys/kernel/random/boot_id") not in ("", was), 120)), "it restarted")


def up():
    s, got = api("POST", "/api/add", {"kind": "managed", "name": a.name, "group": a.group, "traffic": "network", "vpn": True})
    check(s == 200 or listed() is not None, "added as a managed desktop")
    with open(key + ".pub") as f:
        s, _got = api("PUT", "/api/desktops/%s/install" % a.name, {"system": a.system, "keymap": "us", "disk": "all", "disk_key": "network",
                                                                  "admin_key": f.read().strip(), **({"over_vpn": True} if a.over_vpn else {})})
    check(s == 200, "how it is installed: %s, its LUKS password kept by the network" % a.system)
    if a.ring:
        check(api("PUT", "/api/desktops/%s/settings" % a.name, {"rings": [a.ring]})[0] == 200, "its disk is for the Tang server " + a.ring)
    path = "/api/desktops/%s/media" % a.name
    _s, got = api("POST", path, {"what": "make"})
    job = until(lambda: (lambda j: j if j.get("state") not in ("running", "waiting", "queued") else None)(api("GET", "/api/jobs/%s" % got.get("job"))[1]), 1500, 15) or {}
    if not check(job.get("state") == "ok" and api("GET", path + "?info=1")[1].get("state") == "ready", "the control node made its install media"):
        print("         " + "\n         ".join(str(api("GET", "/api/jobs/%s/log" % got.get("job"))[1].get("text")).splitlines()[-4:]))
        return
    iso = os.path.join(box, "media.iso")
    got, _k = controlsync.api_for(fleet_dir, None)
    got.fetch(path, iso)
    if a.install_tag or a.over_vpn:     # an older image of the same name: then its first update is a real one
        ks = os.path.join(box, "ks.cfg")
        subprocess.run(["xorriso", "-osirrox", "on", "-indev", iso, "-extract", "/ks.cfg", ks], capture_output=True)
        os.chmod(ks, 0o600)
        text = util.read_text(ks)
        if a.install_tag:
            text = re.sub(r"(ostreecontainer --url=\S+):\S+", r"\1:" + a.install_tag, text)
        if a.over_vpn:          # at a person's home the control node's LAN address is nobody, or somebody else
            ways = re.findall(r"'([A-Za-z0-9.-]+:443:[0-9.]+)'", text)
            check(len(ways) == 2 and "kiwi-join.nmconnection" in text, "its media carry a one-time way onto the VPN")
            text = text.replace("'%s' " % ways[0], "", 1)
        util.write_text(ks, text, 0o600)
    d = a.vmdir
    host("mkdir -p %s" % d)
    put = ["ssh", "-o", "BatchMode=yes", a.vmhost, "umask 077; cat > %s/%s.iso" % (d, a.name)]
    if a.install_tag or a.over_vpn:     # (written straight to VMHOST: twice 1.3 GB is more than a tmpfs holds)
        out = subprocess.Popen(["xorriso", "-indev", iso, "-outdev", "stdio:/dev/fd/1", "-boot_image", "any", "replay", "-map", ks, "/ks.cfg", "-end"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        subprocess.run(put, stdin=out.stdout, check=True)
        check(out.wait() == 0, "its media are changed for this trial%s" % (": they install " + a.install_tag if a.install_tag else ""))
        os.unlink(ks)
    else:
        with open(iso, "rb") as f:
            subprocess.run(put, stdin=f, check=True)
    os.unlink(iso)
    virsh("destroy %s" % vm), virsh("undefine %s --nvram --tpm" % vm)
    host("cd {d} && rm -f {n}.qcow2 && qemu-img create -q -f qcow2 {n}.qcow2 64G && chmod 666 {n}.qcow2 && chmod 644 {n}.iso && "
         "virt-install --connect qemu:///system --name {vm} --memory 4096 --vcpus 4 --cpu host-passthrough --osinfo detect=off,require=off "
         "--machine q35 --boot hd,cdrom,firmware=efi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=yes,"
         "firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=yes --features smm.state=on "
         "--disk path={d}/{n}.qcow2,bus=virtio --disk path={d}/{n}.iso,device=cdrom,bus=sata,readonly=on --network network=default,model=virtio "
         "--graphics vnc,listen=127.0.0.1 --video virtio --input tablet,bus=usb --tpm backend.type=emulator,backend.version=2.0,model=tpm-crb "
         "--rng /dev/urandom --noautoconsole --import".format(d=d, n=a.name, vm=vm))
    t0 = time.time()
    time.sleep(60)
    done = until(lambda: "shut off" in (virsh("domstate %s" % vm) or ""), 3600, 20)
    virsh("change-media %s sda --eject --config" % vm)
    host("rm -f %s/%s.iso" % (d, a.name))            # it carries the enrolment code and the disk's password
    if not check(bool(done), "installed with nobody at the keyboard, and switched off by itself (%d minutes)" % ((time.time() - t0) / 60)):
        shot("install-stalled")
        return
    virsh("start %s" % vm)
    opened()
    row = until(lambda: (lambda c: c if c and c["state"] == "on" and c["facts"].get("profile") else None)(listed()), 420)
    check(bool(row), "it joined by itself: the control node lists it, with its profile" + (": " + row["facts"].get("os", "") if row else ""))
    if a.over_vpn:
        check(bool(until(lambda: "kiwi-join" not in desk("nmcli -t -f NAME connection show; echo asked") and "asked" in desk("echo asked"), 240)),
              "the one-time way is gone from it: its own connection works")
        job = until(lambda: next((j for j in api("GET", "/api/jobs")[1].get("jobs") or [] if j["action"] == "desk-joined" and j["state"] != "running"
                                 and (j.get("started") or 0) > t0), None), 900)
        check(bool(job) and job["state"] == "ok", "the control node took the one-time key off the master")
    check("graphical.target" in desk("systemctl get-default") and desk("systemctl is-active gdm").strip() == "active", "it starts with its login screen")
    shot("1-login-screen")


def login():
    pwfile = os.path.join(box, "pw")
    _s, got = api("GET", "/api/accounts")
    new = a.person not in [p["name"] for p in got.get("people") or []]
    if new or a.new_password:
        if new:
            s, got = api("POST", "/api/accounts", {"op": "create", "name": a.person})
            check(s == 200, "the person %s is made" % a.person)
            api("POST", "/api/accounts", {"op": "computers", "name": a.person, "note": "on"})
        else:
            s, got = api("POST", "/api/accounts", {"op": "link", "name": a.person})
            check(s == 200, "a reset link for %s" % a.person)
        for f in ("password-set",):
            if os.path.exists(os.path.join(box, f)):
                os.remove(os.path.join(box, f))
        letters = "abcdefghjkmnpqrstuvwx23456789"           # (the same keys on a US and a German keyboard)
        util.write_text(pwfile, "-".join("".join(secrets.choice(letters) for _ in range(5)) for _ in range(4)), 0o600)
        util.write_text(os.path.join(box, "link"), got["shown"]["value"], 0o600)
        print("         %s's password: open the link in %s in a browser on the VPN and set the one in %s" % (a.person, os.path.join(box, "link"), pwfile))
        until(lambda: os.path.exists(os.path.join(box, "password-set")), 1800, 5)
    known = until(lambda: "uid=" in desk("id %s" % a.person), 300)
    if not check(bool(known), "the desktop knows %s" % a.person):
        return
    # always by name: GDM's list varies (who logged in before, its order); for the drill the user name field instead
    gdm = "/etc/dconf/db/gdm.d/90-kiwi-drill"
    desk("printf '[org/gnome/login-screen]\\ndisable-user-list=true\\n' | sudo tee %s >/dev/null && sudo dconf update" % gdm)
    try:
        desk("sudo systemctl restart gdm")
        time.sleep(15)
        typed(a.person)
        asks = until(password_step, 30, 3)
        shot("2-password")
        if not check(bool(asks), "the login screen asks for %s's password" % a.person):
            press("KEY_ESC")
            return                      # (nothing typed: never a password into another field)
        typed(util.read_text(pwfile))
        on = until(lambda: re.search(r"\b%s\b.*seat0" % a.person, desk("loginctl list-sessions --no-legend")), 90, 5)
    finally:
        desk("sudo rm -f %s && sudo dconf update" % gdm)
    shot("3-desktop")
    if not check(bool(on), "%s is logged in at the login screen" % a.person):
        print("         " + "\n         ".join(desk("sudo journalctl -b -p warning --since -3min --no-pager -o cat | grep -iE 'gdm|kanidm|avc' | tail -6").splitlines()))
        return
    what_they_may()


def what_they_may():
    check("not allowed" in desk("sudo -l -U %s" % a.person), "%s is no admin there" % a.person)
    check("not allowed" in person("flatpak install -y --noninteractive flathub org.gnome.clocks 2>&1 | tail -3", 120), "%s installs no software" % a.person)
    _s, got = api("GET", "/api/machines")
    cloud = next((s for h in got.get("hosts") or [] for s in h.get("sites") or [] if s.startswith("cloud.")), "")
    ident = next((s for h in got.get("hosts") or [] for s in h.get("sites") or [] if s.startswith("id.")), "")
    if not cloud or not ident:
        check(False, "the network has Nextcloud and Accounts")
        return
    check(person("curl -sS -o /dev/null -w '%%{http_code}' https://%s/login" % cloud).strip() == "200", "Nextcloud opens without a warning about its certificate")
    end = person("curl -sSL -c /tmp/j -b /tmp/j -o /dev/null -w '%%{http_code} %%{url_effective}' https://%s/apps/user_oidc/login/1; rm -f /tmp/j" % cloud)
    check(end.startswith("200 https://" + ident), "its Login with accounts leads to the network's accounts" + ("" if ident in end else ": " + end[:120]))
    ff = desk("cat /var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/*/stable/policies/policies.json")
    check("Certificates" in ff, "Firefox is told the network's CA")


def offline():
    """A laptop that starts away from every network: nobody can look in meanwhile, so what happened is read afterwards."""
    nic = next((x.split()[0] for x in (virsh("domiflist %s" % vm) or "").splitlines() if x.split() and x.split()[0].startswith("vnet")), "")
    desk("sudo systemd-run --quiet --on-active=8 systemctl reboot")
    virsh("domif-setlink %s %s down" % (vm, nic))
    time.sleep(75)
    _s, got = api("GET", "/api/hosts/%s/luks-password" % a.name)
    typed(((got.get("shown_once") or [{}])[0]).get("code") or "")        # (no Tang server answers without a network)
    time.sleep(100)
    press("KEY_ENTER")                  # the person, offered by name
    time.sleep(7)
    typed(util.read_text(os.path.join(box, "pw")))
    time.sleep(40)
    shot("5-offline")
    virsh("domif-setlink %s %s up" % (vm, nic))
    until(lambda: desk("echo up") == "up\n", 120)
    said = desk("sudo journalctl -b -o short-monotonic --no-pager | grep -E 'session opened for user %s|carrier: link connected'" % a.person)
    at = [float(x) for x in re.findall(r"^\[\s*([0-9.]+)\][^\n]*session opened for user", said, re.M)[:1]]
    link = [float(x) for x in re.findall(r"^\[\s*([0-9.]+)\][^\n]*link connected", said, re.M)[:1]]
    check(bool(at and link) and at[0] < link[0], "%s logged in on a desktop started with the cable out" % a.person)


def restart():
    was = desk("cat /proc/sys/kernel/random/boot_id")
    s, _got = api("POST", "/api/orders", {"host": a.name, "what": "restart"})
    check(s == 200, "Restart is ordered at the control node")
    told = until(lambda: "restarts" in desk("sudo journalctl --since -3min -o cat --no-pager | grep -i 'restarts this computer\\|scheduled for' | tail -n 1")
                 or desk("cat /run/systemd/shutdown/scheduled 2>/dev/null"), 150, 5)
    shot("6-restart-notice")
    check(bool(told), "%s is told, and it waits" % a.person)
    t0 = time.time()
    until(lambda: desk("true; echo up") != "up\n", 400, 5)
    check(time.time() - t0 > 150, "it did not restart at once (%d s)" % (time.time() - t0))
    opened()
    check(bool(until(lambda: desk("cat /proc/sys/kernel/random/boot_id") not in ("", was), 120)), "it restarted")


def apps():
    app = "org.gnome.SimpleScan"
    have = api("GET", "/api/desktops/%s/settings" % a.name)[1]["settings"]["apps"]
    for wanted, words in ((sorted(set(have) | {app}), "a ticked app is installed for everyone"), (have, "an app taken off is gone again")):
        check(api("PUT", "/api/desktops/%s/settings" % a.name, {"apps": wanted})[0] == 200, "its apps are saved: %s" % (", ".join(wanted) or "none"))
        api("POST", "/api/orders", {"host": a.name, "what": "profile"})
        check(bool(until(lambda: (app in desk("flatpak list --system --app --columns=application")) == (app in wanted), 600, 15)), words)


def ring():
    if not a.ring:
        return check(False, "--ring names the Tang server")
    check(api("PUT", "/api/desktops/%s/settings" % a.name, {"rings": [a.ring]})[0] == 200, "its disk is for the Tang server " + a.ring)
    api("POST", "/api/orders", {"host": a.name, "what": "profile"})
    if not check(bool(until(lambda: "tang" in desk("sudo clevis luks list -d $(sudo blkid -t TYPE=crypto_LUKS -o device | head -n 1)"), 240)), "the disk is bound to it"):
        return
    was = desk("cat /proc/sys/kernel/random/boot_id")
    desk("sudo systemd-run --quiet --on-active=3 systemctl reboot")
    time.sleep(40)
    check(bool(until(lambda: desk("cat /proc/sys/kernel/random/boot_id") not in ("", was), 180, 5)), "it starts again with nobody at the keyboard")


def same(when):
    check(a.person in desk("getent passwd %s" % a.person), "%s: the desktop knows %s" % (when, a.person))
    check("written before the update" in desk("sudo cat /home/%s/Documents/note.txt" % a.person), "%s: their files are there" % when)
    check((listed() or {}).get("state") == "on" or bool(until(lambda: (listed() or {}).get("state") == "on", 180)), "%s: it reports to the control node" % when)


def update():
    person("mkdir -p ~/Documents; echo 'written before the update' > ~/Documents/note.txt")
    was = digest()
    s, _got = api("POST", "/api/orders", {"host": a.name, "what": "update"})
    check(s == 200, "Update OS is ordered at the control node")
    new = until(lambda: digest("staged"), 2400, 20)
    if not check(bool(new), "the new system is on the disk beside the old one"):
        return
    check(bool(until(lambda: (listed() or {}).get("facts", {}).get("updates") == "staged", 200)), "the control node says that it waits for a restart")
    restarted()
    check(digest() == new != was, "the new system runs: %s" % desk(". /usr/lib/os-release; echo $PRETTY_NAME").strip())
    same("after the update")


def back():
    new = digest()
    desk("sudo bootc rollback")
    restarted()
    check(digest() not in ("", new), "the system from before runs again: %s" % desk(". /usr/lib/os-release; echo $PRETTY_NAME").strip())
    same("after going back")


def luks():
    """New LUKS password from the control node (17 Dec 2026): its machine agent gives it to the disk with the one it has; the
    old one opens it no longer, the new one does, and a restart opens it by its Tang servers. The passwords go from the
    control node to the disk's check on stdin and are shown nowhere (each Show is in the network's audit log)."""
    from kiwiserver import clientagent
    dev = "$(sudo blkid -t TYPE=crypto_LUKS -o device | head -n 1)"

    def shown():
        s, got = api("GET", "/api/hosts/%s/luks-password" % a.name)
        return ((got.get("shown_once") or [{}])[0].get("code") or "") if s == 200 else ""

    def opens(pw):
        return desk_in("sudo cryptsetup open --test-passphrase --key-file - %s && echo opens" % dev, pw).strip() == "opens"

    def disk_sum():
        return desk("sudo cat /var/lib/kiwi-client/disk.sum").strip()

    def reported():             # what the control node has of it: its last report (agent 28 says it in its first one)
        return str(((listed() or {}).get("facts") or {}).get("disk") or "")
    def agent_now():
        v = str(((listed() or {}).get("facts") or {}).get("agent") or "")
        return v.isdigit() and int(v) >= clientagent.VERSION
    agent = until(agent_now, 360)
    if not check(bool(agent), "its machine agent is %d, the newest" % clientagent.VERSION):
        return
    old = shown()
    if not check(bool(until(reported, 240)) and reported() == clientagent.disk_sum(old) == disk_sum(),
                 "its report says which LUKS password its disk takes: the one its page shows"):
        return
    check(opens(old), "that one opens its disk")
    s, got = api("POST", "/api/jobs", {"action": "rotate-luks", "hosts": [a.name]})
    done = s == 200 and until(lambda: api("GET", "/api/jobs/%s" % got.get("job"))[1].get("state") in ("ok", "failed") and
                              api("GET", "/api/jobs/%s" % got.get("job"))[1].get("state"), 120, 4)
    if not check(done == "ok", "New LUKS password at the control node"):
        return
    check(shown() == old or reported() != clientagent.disk_sum(old), "until its disk has the new one, its page shows the one that opens it")
    check(bool(until(lambda: disk_sum() not in ("", clientagent.disk_sum(old)), 360)), "its machine agent gave its disk a new one")
    new = until(lambda: (lambda p: p if p and p != old else "")(shown()), 240)
    check(bool(new) and clientagent.disk_sum(new) == disk_sum() == reported(), "its page shows the new one, the one its disk reports")
    check(opens(new or "x") and not opens(old), "the new one opens its disk, the old one no longer")
    check("its disk has its new LUKS password" in desk("sudo journalctl -t kiwi-client-agent --no-pager -n 200"), "its agent says so")
    was = desk("cat /proc/sys/kernel/random/boot_id")
    desk("sudo systemd-run --quiet --on-active=3 systemctl reboot")
    time.sleep(40)
    check(bool(until(lambda: desk("cat /proc/sys/kernel/random/boot_id") not in ("", was), 240, 5)),
          "it starts again with nobody at the keyboard: its Tang servers open it as before")


def roles():
    """Desktop roles (backlog 186, 2.391.0): the person as people (no terminal, no program or script of their own, no sudo),
    then with Tech (a terminal and their scripts, still no program of their own, no sudo), then back. As the person, by
    systemd (their supplementary groups as a login has them), so nothing is typed at the login screen."""
    on = until(lambda: desk("systemctl is-active fapolicyd").strip() == "active", 300)
    if not check(bool(on), "fapolicyd holds the roles (machine agent 29, lock software on)"):
        return
    if "(tech)" in desk("id %s" % a.person):           # left in tech by a run before: people first (the desktop caches groups)
        api("POST", "/api/accounts", {"op": "tech", "name": a.person, "note": "off"})
        if not check(bool(until(lambda: "(tech)" not in desk("id %s" % a.person), 900, 20)), "%s is out of tech on the desktop" % a.person):
            return
    who = desk("id %s" % a.person)
    groups = ",".join(g for g in re.findall(r"\d+\(([^)]+)\)", who.split("groups=")[-1]) if g != a.person)
    home = desk("getent passwd %s | cut -d: -f6" % a.person).strip()

    def run(cmd):
        return "allowed" if "ran" in desk("sudo systemd-run --quiet --wait --pipe --uid=%s --gid=%s -p SupplementaryGroups=%s %s >/dev/null 2>&1 "
                                          "&& echo ran" % (a.person, a.person, shlex.quote(groups.replace(",", " ")), cmd), 60) else "denied"
    desk("sudo cp /usr/bin/true %s/kiwi-drill-bin && printf '#!/bin/sh\\necho hi\\n' | sudo tee %s/kiwi-drill.sh >/dev/null && "
         "sudo chown %s %s/kiwi-drill-bin %s/kiwi-drill.sh && sudo chmod 755 %s/kiwi-drill.sh" % ((home,) * 2 + (a.person,) + (home,) * 3))
    terminal = "/usr/bin/ptyxis --version"
    for role, want in (("people", {"terminal": "denied", "program": "denied", "script": "denied", "flatpak": "allowed"}),
                       ("tech", {"terminal": "allowed", "program": "denied", "script": "allowed", "flatpak": "allowed"})):
        if role == "tech":
            api("POST", "/api/accounts", {"op": "tech", "name": a.person, "note": "on"})
            if not check(bool(until(lambda: "(tech)" in desk("id %s" % a.person), 600, 20)), "%s is in tech on the desktop" % a.person):
                break
            who = desk("id %s" % a.person)
            groups = ",".join(g for g in re.findall(r"\d+\(([^)]+)\)", who.split("groups=")[-1]) if g != a.person)
            until(lambda: "gid=%s " % desk("getent group tech | cut -d: -f3").strip() in desk("sudo cat /etc/fapolicyd/rules.d/05-kiwi-roles.rules"), 300)
        got = {"terminal": run(terminal), "program": run("%s/kiwi-drill-bin" % home), "script": run("/usr/bin/bash %s/kiwi-drill.sh" % home),
               "flatpak": run("/usr/bin/flatpak --version")}
        check(got == want, "%s: %s" % (role, ", ".join("%s %s" % (k, v) for k, v in got.items())))
        check("not allowed" in desk("sudo -l -U %s" % a.person), "%s: no sudo" % role)
    api("POST", "/api/accounts", {"op": "tech", "name": a.person, "note": "off"})
    desk("sudo rm -f %s/kiwi-drill-bin %s/kiwi-drill.sh" % (home, home))


def down():
    virsh("destroy %s" % vm), virsh("undefine %s --nvram --tpm" % vm)
    host("rm -f {d}/{n}.qcow2 {d}/{n}.iso".format(d=a.vmdir, n=a.name))
    check(api("DELETE", "/api/desktops/%s" % a.name)[0] in (200, 404), "the desktop is out of the network")
    api("POST", "/api/accounts", {"op": "delete", "name": a.person})
    for f in os.listdir(box):
        os.unlink(os.path.join(box, f))


for step in (["up", "login", "offline", "apps", "update", "back", "restart"] if a.step == "all" else [a.step]):
    print("== %s" % step, flush=True)
    globals()[step]()
print("%s" % ("all passed" if not fails else "%d wrong" % fails))
sys.exit(fails > 0)
