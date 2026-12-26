#!/usr/bin/env python3
"""A machine at a site where nothing can reach it: installed over the VPN, on a VM behind VMHOST's NAT.

    tests/drills/machine-over-vpn.py FLEET up|down [--name nashi] [--vmhost sh3] [--vmdir DIR] [--mb 2048] [--target debian|coreos|ucore]

Needs a test network with a control node this computer is joined to.

    up      added with Install over VPN, its media made by the control node. Its one-time VPN key has an address in a group that
            reaches nothing, not the Internet either, or in kiwi-join (made with the media where there is neither, a new network's
            pentest has the Internet), and the control node gets through to it all the same: the machine is set up over it, answers
            at its own VPN address afterwards, and the key is gone from the master
    down    the machine and its VM are gone

One PASS or FAIL line per check. The media hold secrets: they are in XDG_RUNTIME_DIR here and deleted on VMHOST after the install."""
import argparse
import ipaddress
import os
import re
import shlex
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
from kiwiserver import controlsync  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("fleet")
ap.add_argument("step", choices=["up", "down"])
for o, d in (("--name", "nashi"), ("--vmhost", "sh3"), ("--vmdir", "/mnt/nvme_2tb/share/virt/kiwi-managed"), ("--mb", "2048"), ("--target", "debian"),
             # another kind of machine on another network of VMHOST: e.g. a gateway on the isolated kiwi-lab LAN behind its
             # OpenWrt router, at a static address (18 Dec 2026, the kill switch's gateway test)
             ("--preset", "minimal"), ("--modules", "reverse-proxy,paste"), ("--net", "default"), ("--address", ""),
             ("--gw", ""), ("--dns", ""), ("--site", "")):
    ap.add_argument(o, default=d)
a = ap.parse_args()
fleet_dir = os.path.dirname(os.path.abspath(os.path.expanduser(a.fleet)))
if not os.path.isfile(os.path.join(fleet_dir, "drills.yaml")):
    sys.exit("%s has no drills.yaml: not a network for drills (tests/drills/README.md)" % fleet_dir)
vm = "kiwi-" + a.name
fails = 0


def check(ok, what):
    global fails
    print("%s %s %s" % (time.strftime("%H:%M:%S"), "PASS" if ok else "FAIL", what), flush=True)
    fails += not ok
    return ok


def api(method, path, body=None):
    got, _key = controlsync.api_for(fleet_dir, None)
    return got.call(method, path, body, timeout=300) if body is not None else got.call(method, path, timeout=300)


def host(cmd, data=None, timeout=300):
    return subprocess.run(["ssh", "-o", "BatchMode=yes", a.vmhost, cmd], input=data, capture_output=True, text=True, timeout=timeout).stdout


def virsh(args):
    return host("virsh -c qemu:///system " + args)


def typed(text):
    """Typed on the VM's keyboard (US layout), then Enter; the text goes to VMHOST on stdin."""
    prog = ("import subprocess,sys,time\nK={'-':['KEY_MINUS'],'.':['KEY_DOT'],' ':['KEY_SPACE']}\n"
            "def s(*k): subprocess.run(['virsh','-c','qemu:///system','send-key',%r,*k],stdout=subprocess.DEVNULL); time.sleep(.07)\n"
            "for c in sys.stdin.read(): s(*(K.get(c) or (['KEY_LEFTSHIFT'] if c.isupper() else [])+['KEY_'+c.upper()]))\n"
            "s('KEY_ENTER')" % vm)
    host("python3 -c %s" % shlex.quote(prog), data=text)


def job(body, minutes=40):
    """A job on the control node, to its end: (state, its log)."""
    s, got = api("POST", "/api/jobs", body)
    if s != 200:
        return "refused", str(got.get("error"))
    jid, end = got.get("id") or got.get("job"), time.time() + minutes * 60
    while time.time() < end:
        time.sleep(10)
        try:
            state = api("GET", "/api/jobs/%s" % jid)[1].get("state")
        except Exception:           # noqa: BLE001 -- the control node answers again in a moment
            continue
        if state not in ("running", "waiting"):
            return state, str(api("GET", "/api/jobs/%s/log" % jid)[1].get("text"))
    return "still running", ""


def last(text):
    return "\n".join(text.splitlines()[-8:])


def machine():
    return next((h for h in api("GET", "/api/machines")[1].get("hosts") or [] if h["name"] == a.name), {})


def up():
    s, got = api("POST", "/api/machines/add", {"kind": "home", "way": "media", "preset": a.preset,
                                               "modules": [m for m in a.modules.split(",") if m],
                                               "name": a.name, "target": "debian" if a.target == "debian" else "ucore", "address": ""})
    if not check(s == 200 or bool(machine()), "added as a machine: %s" % (got.get("error") or a.name)):
        return
    net = {"network.dhcp": False, "network.address": a.address, "network.gateway": a.gw, "network.dns": [x for x in a.dns.split(",") if x]} \
        if a.address else {}
    if a.site:
        net["network.site"] = a.site
    s, got = api("POST", "/api/settings", {"host": a.name, "apply": False, "values": dict({
        "install.over_vpn": "yes", "install.on_done": "reboot", "disk": "/dev/vda", "target": a.target}, **net)})
    check(s == 200, "installed over the VPN: its settings")
    path = "/api/machines/%s/media" % a.name
    for _ in range(40):                 # (a step each: its place on the VPN, then its media)
        state, said = job({"action": "setup", "hosts": [a.name]})
        if state == "refused" and "the group kiwi-join" in said:     # the masters and the control node take kiwi-join first
            print("         (%s)" % said)
            time.sleep(30)
            continue
        if state != "ok" or api("GET", path + "?info=1")[1].get("state") == "ready":
            break
    if not check(api("GET", path + "?info=1")[1].get("state") == "ready", "the control node made its install media (%s)" % state):
        return print(last(said))
    m = re.search(r"join-%s at ([0-9.]+)" % a.name, said)
    groups = {g["name"]: g for g in api("GET", "/api/access")[1].get("who") or [] if g.get("kind") == "group"}
    closed = [g for g in groups.values() if (not g.get("reach") and g.get("peers") is False and g.get("internet") is False)
              or g["name"] == "kiwi-join"]
    nets = [x.get("subnet") or x.get("range") for x in closed if x.get("subnet") or x.get("range")]
    if m and nets:
        check(any(ipaddress.ip_address(m.group(1)) in ipaddress.ip_network(n) for n in nets),
              "its one-time key is in a group that reaches nothing, or kiwi-join (%s)" % m.group(1))
    else:
        print("         (its one-time address: %s; closed groups: %s)" % (m and m.group(1), nets))
    box = os.path.join(os.environ.get("XDG_RUNTIME_DIR") or "/run/user/%d" % os.getuid(), "kiwi-managed")
    os.makedirs(box, mode=0o700, exist_ok=True)
    iso = os.path.join(box, a.name + ".iso")
    controlsync.api_for(fleet_dir, None)[0].fetch(path, iso)
    d = a.vmdir
    host("mkdir -p %s" % d)
    with open(iso, "rb") as f:
        subprocess.run(["ssh", "-o", "BatchMode=yes", a.vmhost, "umask 077; cat > %s/%s.iso" % (d, a.name)], stdin=f, check=True)
    os.unlink(iso)
    virsh("destroy %s" % vm), virsh("undefine %s --nvram" % vm)
    host("cd {d} && rm -f {n}.qcow2 && qemu-img create -q -f qcow2 {n}.qcow2 24G && chmod 666 {n}.qcow2 && chmod 644 {n}.iso && "
         "virt-install --connect qemu:///system --name {vm} --memory {mb} --vcpus 2 --cpu host-passthrough --osinfo detect=off,require=off "
         "--boot uefi,hd,cdrom --disk path={d}/{n}.qcow2,bus=virtio --disk path={d}/{n}.iso,device=cdrom,bus=sata,readonly=on "
         "--network network={net},model=virtio --graphics vnc,listen=127.0.0.1 --video virtio --rng /dev/urandom --noautoconsole --import"
         .format(d=d, n=a.name, vm=vm, mb=a.mb, net=a.net))
    t0, state, said = time.time(), "", ""
    time.sleep(240)
    # it installs itself, restarts, and waits for its LUKS password; then it stands on the VPN with its one-time key
    while time.time() - t0 < 2400 and state != "ok":
        pw = ((api("GET", "/api/hosts/%s/luks-password" % a.name)[1].get("shown_once") or [{}])[0]).get("code") or ""
        if pw:
            typed(pw)
        time.sleep(60)
        state, said = job({"action": "setup", "hosts": [a.name], "only": True})
    if not check(state == "ok", "the control node set it up over its one-time way (%d minutes)" % ((time.time() - t0) / 60)):
        return print(last(said))
    check("one-time VPN key is off the VPN" in said, "the one-time key is gone from the master")
    virsh("change-media %s sda --eject --config" % vm)
    host("rm -f %s/%s.iso" % (d, a.name))
    job({"action": "status", "hosts": [a.name]})
    m = next((h for h in api("GET", "/api/status")[1].get("hosts") or [] if h.get("host") == a.name), {})
    check(m.get("state") in ("ok", "warn"), "it is reached at its own VPN address: %s" % m.get("state"))


def down():
    virsh("destroy %s" % vm), virsh("undefine %s --nvram" % vm)
    host("rm -f {d}/{n}.qcow2 {d}/{n}.iso".format(d=a.vmdir, n=a.name))
    state, said = job({"action": "remove", "hosts": [a.name]})
    if not check(state == "ok", "it is out of the network"):
        print(last(said))


globals()[a.step]()
print("%s" % ("all passed" if not fails else "%d wrong" % fails))
sys.exit(fails > 0)
