#!/usr/bin/env python3
"""Boot SSH of a PC on whole starts (docs/design/unlock.md, "PCs"; lib/kiwiserver/pcboot.py): a PC as its own installer makes it, with an
encrypted disk, UEFI and one wired card, joined to a network of its own. Everything between them is the product's: Kiwi Agent from the
control page, the profile and report, `kiwi-server unlock`.

    pc-boot-ssh-vm.py up                          the network, the control node with its Tang server
    pc-boot-ssh-vm.py install debian|fedora       a PC from Debian 13's or Fedora's own installer, and it joins (20 minutes)
    pc-boot-ssh-vm.py run debian|fedora [STEP ...]    one PASS or FAIL line per check; every start with its time to the password prompt
    pc-boot-ssh-vm.py table                       what the runs so far say, by step and system
    pc-boot-ssh-vm.py down                        both VMs, the network and the folder gone

Steps, in this order (each leaves the PC running):
  plain    without Boot SSH: the start with a cable and without one, port 2222 closed
  on       the switch on: images built, installed; the next start answers on port 2222 with the key of its report, the LUKS password sent once
           opens it, and its report says on; the same with a power cut before, without a cable, and away (the control page does not answer)
  cable    the cable pulled right after the LUKS password was sent: the PC starts, and Unlock disk says that no report came
  refused  another host key at its address gets nothing; another client key, a shell, a forward, another command are refused; a wrong password
           leaves the prompt, at the screen and over SSH
  kernel   a kernel from the system's updates, and an image that the system itself builds anew, keep it
  broken   the build killed, and the power cut while it builds, just after it put the image in place, and while it takes it out
  room     too little space on /boot: failed, room; the old image starts; with the space back it is installed
  tang     a Tang server that answers opens it without an SSH connection, On demand after Unlock disk; one that is silent: SSH after 20 s
  off      the switch off: no SSH server in any image, port 2222 closed, its Tang binding and its part of the boot system as they were
  leave    the PC leaves the network with Boot SSH on: the same, and nothing of Kiwi Agent is left

VMHOST (sh3) has libvirt, virt-install and xorriso, Debian's cloud image in ../kiwi-lab/debian-13.qcow2 and a Fedora install ISO (FEDORA_ISO). Before
every VM it has to have 10 GB of memory available and a load under 16. Two VMs: pcboot-home (1 GB) and pcboot-pc (2 CPUs, 3 GB).
"""
import ast
import json
import os
import re
import shlex
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
VMHOST = os.environ.get("VMHOST", "sh3")
VIRT = "/mnt/nvme_2tb/share/virt"
D = VIRT + "/pcboot-lab"
S = os.path.expanduser(os.environ.get("KIWI_PCBOOT_DIR", "~/kiwi-vm/pc-boot-ssh"))
FEDORA_ISO = os.environ.get("FEDORA_ISO", VIRT + "/kiwi-desktop/silverblue/install.iso")
V = "virsh -q -c qemu:///system"
NET, HOME, PC = "10.87.61", "pcboot-home", "pcboot-pc"
MAC = {"debian": "52:54:00:76:1d:01", "fedora": "52:54:00:76:1f:01"}
UUID = {"debian": "761d0000-0000-4000-8000-000000000001", "fedora": "761f0000-0000-4000-8000-000000000001"}
PROMPT = rb"Please unlock disk|Please enter (?:passphrase|LUKS|password)|assphrase for (?:disk )?"
NETWORK = """<network><name>pcboot-net</name><forward mode='nat'/><bridge name='virbr-pcboot' stp='off' delay='0'/><domain name='lan.example'/>
<dns><host ip='%(n)s.2'><hostname>control.home</hostname></host></dns>
<ip address='%(n)s.1' netmask='255.255.255.0'><dhcp><range start='%(n)s.100' end='%(n)s.150'/></dhcp></ip></network>""" % {"n": NET}
t0 = time.time()
fails, step_now, system = [], "", ""

# ---- in the control node's VM -------------------------------------------------------------------------------------------------
HOME_PY = r'''
import json, os, re, subprocess, sys, threading, time
sys.path.insert(0, "/root/kiwi/lib")
from unittest import mock
from kiwiserver import answers, cli, clientagent, config, control, pcboot, remote, rings, roles as rolesmod, tangkeys, unlock, util
import argparse, yaml
mock.patch.object(control.Control, "locked", lambda _self: False).start()       # (a network without a secret store: keys as plain files, a test)
NET, PATH, RUN, NAME = "@NET@", "/root/net/fleet.yaml", "/root/ram", sys.argv[2]
REPORTS = RUN + "/reports"
def sh(cmd): return subprocess.run(["bash", "-c", cmd], check=True, capture_output=True, text=True).stdout
def page(): return control.Control(PATH, kiwi_cmd=["/root/kiwi/bin/kiwi-server"], run_dir=RUN)
def loaded():
    fleet, roles, ms = cli.load(argparse.Namespace(fleet=PATH))
    return fleet, unlock.ring_servers(fleet, lambda x: rolesmod.resolve_settings(roles[x.role], x, ms))
what, args = sys.argv[1], sys.argv[3:]
if what == "make":
    os.makedirs("/root/net/secrets/ca", mode=0o700, exist_ok=True)
    sh("cd /root/net/secrets; [ -s seed ] || head -c 24 /dev/urandom | base64 > seed; mkdir -p -m 700 /home/core/.ssh; [ -s admin_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f admin_ed25519;"
       "cat admin_ed25519.pub >> /home/core/.ssh/authorized_keys; chown -R core: /home/core/.ssh; ssh-keyscan -t ed25519 %s.2 > known_hosts 2>/dev/null; cd ca;"
       "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout kiwiCA.key -out kiwiCA.pem -days 30 -subj /CN=drill;"
       "openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout page.key -out page.csr -subj /CN=control.home; echo subjectAltName=DNS:control.home > ext;"
       "openssl x509 -req -in page.csr -CA kiwiCA.pem -CAkey kiwiCA.key -CAcreateserial -days 30 -extfile ext -out page.crt" % NET)
    with open(PATH, "w") as f:
        yaml.safe_dump({"defaults": {"domain": "home", "timezone": "UTC", "admin": {"user": "core", "ssh_keys": ["secrets/admin_ed25519.pub"]}},
                        "hosts": {"feijoa": {"role": "node", "target": "debian", "network": {"address": NET + ".2/24", "gateway": NET + ".1", "dhcp": False},
                                             "node": {"modules": ["tang", "control"], "tang": {"rings": {"home": "7500"}}}}},
                        "clients": {"desk-debian": {}, "desk-fedora": {}}}, f, sort_keys=False)
    fleet, servers = loaded()
    if fleet.errors:
        sys.exit("the made-up network: %s" % fleet.errors)
    c = page()
    c.answers.ready(fleet)
    h = fleet.hosts["feijoa"]
    rings.after_apply(h, remote.reach(h), fleet, servers)
elif what == "page":
    import uvicorn
    from kiwiserver import web
    uvicorn.run(web.make_app(page()), host="0.0.0.0", port=443, log_level="warning", ssl_keyfile="/root/net/secrets/ca/page.key", ssl_certfile="/root/net/secrets/ca/page.crt")
elif what == "password":
    print(clientagent.disk_password(config.Fleet.load(PATH), NAME), end="")
elif what == "invite":
    print(page().client_invite(NAME).replace("sudo sh", "sh"))
elif what == "set":
    page().set_computer(NAME, **json.loads(args[0]))
    for t in threading.enumerate():         # (the Tang servers are told beside it)
        if t.name == "tang-settle": t.join(180)
elif what == "facts":
    path = clientagent.report_path(REPORTS, NAME)
    got = {}
    if os.path.exists(path):
        got = {k: v for k, v in clientagent.parse(clientagent.read_report(path)).items() if k.startswith("boot_ssh") or k in ("disk", "unlock", "bound_to", "agent", "crypt", "clevis")}
        got["age"] = round(time.time() - os.stat(path).st_mtime)
    fleet = config.Fleet.load(PATH)
    got["pin"] = fleet.pins().get(config.PC_BOOT_KEY % NAME)
    got["password"] = bool(got.get("disk")) and got["disk"] == clientagent.disk_sum(clientagent.disk_password(fleet, NAME))
    got["from"] = util.read_text(unlock.pc_source(REPORTS, NAME)).strip() if os.path.exists(unlock.pc_source(REPORTS, NAME)) else ""
    print(json.dumps(got, default=str))
elif what == "unlock":
    # (the command that the control node's own job runs for Unlock disk)
    began, seen = time.time(), subprocess.Popen(["tcpdump", "-l", "-n", "-tt", "-i", "any", "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn and dst port 2222"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    time.sleep(1)
    with open("/root/ssh.said", "w"): pass
    # (that command; how its ssh ended is written down beside it)
    r = subprocess.run([sys.executable, "-c", """import sys
sys.path.insert(0, "/root/kiwi/lib")
from kiwiserver import cli, unlock
send = unlock._send_password
def heard(host, runner, argv, key):
    got = send(host, runner, argv, key)
    with open("/root/ssh.said", "a") as f:
        print(got.returncode, repr((got.stdout + got.stderr).replace(key.encode(), b"***")), file=f)
    return got
unlock._send_password = heard
sys.exit(cli.main(sys.argv[1:]))""", "unlock", PATH, NAME, *args], env=dict(os.environ, KIWI_AGENT_REPORTS=REPORTS, KIWI_SERVER_HOME="/root/kiwi"), capture_output=True, text=True, stdin=subprocess.DEVNULL)
    took = time.time() - began - 1
    time.sleep(1)
    seen.terminate()
    first = {}              # (a connection by the port it comes from: one that is tried again, or seen on two cards, counts once)
    for ln in seen.stdout:
        if " > " in ln:
            first.setdefault(re.search(r"IP6? (\S+) >", ln).group(1), round(float(ln.split()[0]) - began - 1, 1))
    print(json.dumps({"rc": r.returncode, "took": round(took, 1), "said": (r.stdout + r.stderr).strip()[-700:], "ssh": sorted(first.values()), "ended": util.read_text("/root/ssh.said").strip()[-400:]}))
elif what == "identity":
    print(unlock.pc_identity(config.Fleet.load(PATH), NAME))
'''

# A machine that answers at the PC's address with a host key of its own, and keeps whatever it is sent
FAKE = r'''set -e
card=$(ip -o -4 route show to default | awk '{print $5; exit}'); rm -rf /root/fake; mkdir -p -m 700 /root/fake /run/sshd; cd /root/fake
ssh-keygen -q -t ed25519 -N '' -f host; cp "$2.pub" keys
printf 'Port 2222\nListenAddress %s\nHostKey /root/fake/host\nAuthorizedKeysFile /root/fake/keys\nStrictModes no\nUsePAM yes\nPidFile /root/fake/pid\nForceCommand cat >> /root/fake/got; echo The disk is open.\n' "$1" > conf
ip addr add "$1/24" dev "$card"; : > got; /usr/sbin/sshd -f conf -E log
'''

# ---- on the VM host: the VM's console with the second of every piece, and what is to be typed there ---------------------------------
RUN_PY = r'''
import os, socket, subprocess, sys, time
xml, sock, log, keys = sys.argv[1:5]           # XML "-": somebody else starts it
with open(log, "w") as f:
    r = subprocess.run(["virsh", "-q", "-c", "qemu:///system", "create", xml] if xml != "-" else ["true"], capture_output=True, text=True)
    began = time.time()
    print("0.00\t%r" % (b"LAB-GO" if r.returncode == 0 else r.stderr.encode()), file=f, flush=True)
    if r.returncode: sys.exit(1)
    s = socket.socket(socket.AF_UNIX)
    for _ in range(4000):
        try: s.connect(sock); break
        except OSError: time.sleep(0.05)
    s.settimeout(0.05)
    while True:
        try:
            d = s.recv(4096)
            if not d: break
            at, end = time.time() - began, time.time() + 0.1        # (it comes byte by byte: a tenth of a second in one piece)
            while time.time() < end:
                try: d += s.recv(4096)
                except socket.timeout: break
            print("%.2f\t%r" % (at, d), file=f, flush=True)
        except socket.timeout: pass
        except OSError: break
        if os.path.exists(keys):
            with open(keys, "rb") as k: d = k.read()
            os.unlink(keys)
            if d: s.sendall(d); print("%.2f\t%r" % (time.time() - began, b"LAB-TYPED"), file=f, flush=True)
    print("%.2f\t%r" % (time.time() - began, b"LAB-END"), file=f, flush=True)
'''


def say(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def note(**kw):
    with open(os.path.join(S, "results.jsonl"), "a") as f:
        f.write(json.dumps(dict(kw, system=system, step=step_now, at=time.strftime("%d %b %H:%M:%S"))) + "\n")


def check(ok, what, more=""):
    say("PASS" if ok else "FAIL", what, "" if ok else "\n         " + str(more)[-1500:])
    note(check=what, ok=bool(ok), more="" if ok else str(more)[-1500:])
    if not ok:
        fails.append(what)
    return bool(ok)


def wait(test, limit, every=2):
    began = time.time()
    while True:
        got = test()
        if got:
            return got
        if time.time() - began > limit:
            return None
        time.sleep(every)


def run(argv, stdin=None, timeout=900):
    try:
        r = subprocess.run(argv, input=stdin, capture_output=True, text=True, errors="replace", timeout=timeout, **({} if stdin is not None else {"stdin": None}))
    except subprocess.TimeoutExpired:
        return 124, "no end within %d s" % timeout
    return r.returncode, (r.stdout + r.stderr).strip()


def on(cmd, stdin="", timeout=900):
    """A command on the VM host."""
    return run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", VMHOST, cmd], stdin, timeout)


def must(got, what):
    if got[0]:
        raise SystemExit("%s: %s" % (what, got[1][-1200:]))
    return got[1]


def ssh(address, cmd, stdin="", timeout=900):
    """(exit code, output) of a command as root in one of the lab's VMs."""
    known = S + "/known_hosts" + ("" if address == NET + ".2" else "." + system)
    return run(["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3", "-o", "LogLevel=ERROR",
                "-o", "ProxyCommand=ssh -o BatchMode=yes -W %%h:%%p %s" % VMHOST, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=accept-new",
                "-o", "UserKnownHostsFile=" + known, "-i", S + "/key", "root@" + address, cmd], stdin, timeout)


def home(what, *args, stdin="", timeout=900):
    """home.py on the control node, for this system's PC."""
    return ssh(NET + ".2", "python3 /root/home.py %s desk-%s %s" % (what, system or "debian", " ".join(shlex.quote(a) for a in args)), stdin, timeout)


def facts():
    return json.loads(must(home("facts"), "the PC's facts"))


def room():
    """Room for a VM on the VM host, waited for up to an hour. Its load is noted with every start."""
    def there():
        out = on("awk '/^MemAvailable/ {print int($2/1048576)}' /proc/meminfo; cut -d' ' -f1 /proc/loadavg")[1].split()
        return out if int(out[0]) >= 10 and float(out[1]) < 16 else say("      waiting for room on %s: %s GB, load %s" % (VMHOST, *out))
    got = wait(there, 3600, 60)
    if not got:
        raise SystemExit("no room on " + VMHOST)
    return float(got[1])


# ---- the PC ------------------------------------------------------------------------------------------------------------------
def xml(cable=True, cut=False):
    return """<domain type='kvm'><name>%s</name><uuid>%s</uuid><memory unit='MiB'>3072</memory><vcpu>2</vcpu><cpu mode='host-passthrough'/>
<os><type arch='x86_64' machine='q35'>hvm</type><loader readonly='yes' type='pflash'>/usr/share/OVMF/OVMF_CODE_4M.fd</loader>
<nvram template='/usr/share/OVMF/OVMF_VARS_4M.fd'>%s/%s.vars</nvram><boot dev='hd'/></os><features><acpi/><apic/></features><clock offset='utc'/>
<on_reboot>%s</on_reboot><devices><disk type='file' device='disk'><driver name='qemu' type='qcow2' discard='unmap'/><source file='%s/%s.qcow2'/><target dev='vda' bus='virtio'/></disk>
<interface type='network'><mac address='%s'/><source network='pcboot-net'/><model type='e1000e'/><link state='%s'/></interface>
<serial type='unix'><source mode='bind' path='%s/pc.sock'/></serial><rng model='virtio'><backend model='random'>/dev/urandom</backend></rng></devices></domain>""" % (
        PC, UUID[system], D, system, "destroy" if cut else "restart", D, system, MAC[system], "up" if cable else "down", D)


def running(name=PC):
    return "running" in on("%s domstate %s" % (V, name))[1]


def console():
    """[(second, bytes)] of the PC's serial console since it was switched on."""
    out = []
    for ln in on("cat %s/pc.log 2>/dev/null" % D)[1].splitlines():
        at, tab, data = ln.partition("\t")
        if tab:
            out.append((float(at), ast.literal_eval(data)))
    return out


def seen(pattern, nth=1):
    """The second at which the console showed this for the nth time, or None."""
    whole, ends, log = b"", [], console()
    for at, data in log:
        whole += data
        ends.append((len(whole), at))
    found = list(re.finditer(pattern, whole))
    return next(at for end, at in ends if end >= found[nth - 1].end()) if len(found) >= nth else None


def screen(n=1500):
    return re.sub(rb"\x1b\[[0-9;?]*[a-zA-Z]|\r", b"", b"".join(d for _t, d in console())).decode(errors="replace")[-n:]


def power_on(label, cable=True, cut=False, limit=240):
    """Switched on. The second of its password prompt, which every start has to show."""
    load = room()
    must(on("cat > %s/pc.xml" % D, xml(cable, cut)), "the PC's definition")
    on("rm -f %s/pc.keys %s/pc.log; cd %s && { setsid nohup python3 run.py pc.xml pc.sock pc.log pc.keys >run.out 2>&1 </dev/null & }" % (D, D, D))
    at = wait(lambda: seen(PROMPT), limit, 1)
    if check(at is not None, "%s: it asks for the LUKS password at its screen%s" % (label, " after %.1f s" % at if at else ""), screen()):
        note(start=label, prompt=at, cable=cable, load=load)
    return at


def power_off(hard=False):
    """Off: by its own shutdown, or its power cut."""
    if not hard and running():
        pc("systemctl poweroff")
        if wait(lambda: not running(), 120) is None:
            say("      it did not shut down within 2 minutes")
    on("%s destroy %s >/dev/null 2>&1" % (V, PC))


def typed(text=None):
    """The LUKS password (or this) typed at its screen."""
    must(on("umask 077; cat > %s/keys.new && mv %s/keys.new %s/pc.keys" % (D, D, D), (text or must(home("password"), "the password")) + "\n"), "typing")


def addresses():
    """Every address that the PC's card has from the network's DHCP server, the newest first."""
    rows = [ln.split() for ln in on("%s net-dhcp-leases pcboot-net" % V)[1].splitlines() if MAC[system] in ln]
    return [r[4].split("/")[0] for r in sorted(rows, reverse=True)]


def pc(cmd, stdin="", timeout=900):
    """(exit code, output) as root on the PC's running system."""
    got = (255, "no address")
    for a in addresses():
        got = ssh(a, cmd, stdin, timeout)
        if got[0] != 255:
            return got
    return got


def up(limit=150):
    """Its system runs: the seconds until then."""
    began = time.time()
    return None if wait(lambda: pc("true", timeout=20)[0] == 0, limit, 2) is None else max(1, round(time.time() - began))


NAMES = "getent ahostsv4 control.home >/dev/null && ! nmcli -t -f TYPE,STATE device 2>/dev/null | grep -q '^ethernet:connected (externally)'"


def opens(what, limit=150):
    """The system runs, and it has its own network settings: the boot system's leave it without names (Fedora, 2 Jan 2027)."""
    if not check(up(limit) is not None, what, screen()):
        return False
    return check(wait(lambda: pc(NAMES)[0] == 0, 60, 2) is not None, "its names resolve, and its card has its own settings", pc("nmcli device; resolvectl status; cat /etc/resolv.conf; ip addr")[1])


def listens(address=None):
    """What answers on port 2222 at the PC's addresses: {address: its greeting}. Asked from the VM host, so that no connection of the control node is counted."""
    out = {}
    for a in [address] if address else addresses():
        got = on("timeout 4 bash -c 'exec 3<>/dev/tcp/%s/2222 && head -c 7 <&3' 2>/dev/null" % a)[1]
        if got:
            out[a] = got
    return out


def waits(limit=90):
    """Its boot system answers on port 2222: where, and how many seconds after the prompt."""
    began = time.time()
    got = wait(listens, limit, 1)
    return (next(iter(got)), round(time.time() - began, 1)) if got else (None, None)


def silent(what, seconds=45):
    """Nothing answers on port 2222 for so long, while the PC waits at its prompt with an address (without one this shows nothing)."""
    began, answered = time.time(), {}
    while time.time() - began < seconds and not answered:
        answered = listens()
        time.sleep(2)
    return check(not answered and running() and not pc("true", timeout=15)[0] == 0, what, answered or "it does not wait at its prompt")


def agent(n=1):
    """Kiwi Agent's report now, not with its next minute."""
    for _ in range(n):
        pc("rm -f /run/kiwi-client-agent.last; systemctl start kiwi-client-agent.service")


def state():
    return pc("cat /var/lib/kiwi-client/ssh.state 2>/dev/null")[1]


def becomes(want, limit=600, what=""):
    """Its Boot SSH says so, on the PC and in the report that the control node has."""
    def there():
        agent()
        f = facts()
        return f if f.get("boot_ssh") == want and f.get("age", 999) < 90 else None
    began = time.time()
    got = wait(there, limit, 5)
    check(got is not None, "%sits report says %s (%d s)" % (what and what + ": ", want, time.time() - began), (facts(), state(), pc("ls -la /var/lib/kiwi-client/ssh.* /boot; cat /var/lib/kiwi-client/ssh.err; journalctl -t kiwi-client-agent -o cat -n 15 --no-pager")[1]))
    return got or facts()


IMAGES = r"""for i in /boot/initrd.img-* /boot/initramfs-*.img; do [ -e "$i" ] || continue; case $i in *rescue*) continue ;; esac
l=$({ command -v lsinitramfs >/dev/null && lsinitramfs "$i" || lsinitrd "$i"; } 2>/dev/null); n=$(wc -l <<< "$l"); ssh=$(grep -cE 'etc/kiwi-boot/|(scripts|systemd)/.*kiwi-pc-ssh|sbin/(dropbear|sshd)$|authorized_keys' <<< "$l")
echo "${i##*/} files=$n ssh=$ssh away=$(grep -c 'etc/kiwi-away/loop' <<< "$l") ask=$(grep -cE 'cryptsetup/askpass|systemd-cryptsetup$' <<< "$l") mode=$(stat -c %a "$i")"; done; ls -A /boot | grep kiwi-boot"""


def images():
    """{image: what is in it}; one that cannot be read whole is a fault."""
    out = pc("bash -s", IMAGES)[1]
    got = {ln.split()[0]: {k: int(v) for k, v in (x.split("=") for x in ln.split()[1:])} for ln in out.splitlines() if " files=" in ln}
    if not got or any(i["files"] < 200 or i["ask"] < 1 for i in got.values()) or "\n.kiwi-boot" in "\n" + out:
        check(False, "every image is whole, and no half one is left in /boot", out)
    say("      " + "; ".join("%s: %s" % (k, ", ".join("%s %s" % x for x in v.items())) for k, v in got.items()))
    return got


def unlock(*args, timeout=600):
    """Unlock disk on the control node: {rc, took, said, ssh: the seconds of its connections to port 2222}."""
    rc, out = home("unlock", *args, timeout=timeout)
    got = json.loads(out.splitlines()[-1]) if rc == 0 else {"rc": rc, "said": out, "ssh": [], "took": 0}
    say("      unlock: rc %s after %s s, SSH at %s: %s" % (got["rc"], got["took"], got["ssh"], got["said"].replace("\n", " | ")[-300:]))
    if got.get("ended"):
        say("      its ssh: " + got["ended"])
    return got


def sent(what):
    """The PC waits at its prompt: its LUKS password, sent once over SSH, opens it."""
    got = unlock()
    check(got["rc"] == 0 and len(got["ssh"]) == 1 and "is unlocked" in got["said"], what, got)
    opens("its system runs")
    return got


def kept_key(f):
    """The key that answers at the prompt is the one of its signed report."""
    at, _s = waits()
    got = ssh(NET + ".2", "ssh-keyscan -p 2222 -t ed25519 %s 2>/dev/null | grep -v '^#'" % at)[1].split() if at else []
    return check(len(got) >= 3 and f.get("pin") and " ".join(got[1:3]) == f["pin"] == f.get("boot_ssh_key"), "port 2222 at its LUKS prompt shows the host key of its report", (got, f))


STEPS = {}


def step(f):
    STEPS[f.__name__] = f
    return f


@step
def plain():
    """Without Boot SSH."""
    home("set", '{"boot_ssh": false, "rings": []}')
    agent(2)
    f = facts()
    check(f.get("password") and f.get("crypt"), "the network has the LUKS password of its disk, by its signed report", f)
    got = images()
    check(got and not any(i["ssh"] for i in got.values()), "no image has an SSH server", got)
    for n in range(2):
        power_off()
        if power_on("without Boot SSH"):
            if n == 0:
                silent("port 2222 is closed", 20)
            typed()
            opens("the LUKS password typed at its screen opens it")
    power_off()
    power_on("without Boot SSH, no cable", cable=False)
    typed()
    at = wait(lambda: seen(rb"login:"), 150, 2)
    check(at, "no cable: the typed password opens it (login after %s s)" % at, screen())
    power_off(hard=True)
    power_on("without Boot SSH")
    typed()
    opens("it runs again")


def is_on():
    """Boot SSH on and proven by a start; the facts of its report. (The steps before may have left it off.)"""
    if facts().get("boot_ssh") != "on":
        switch_on()
        power_off()
        if power_on("with Boot SSH") and check(waits()[0], "it answers on port 2222"):
            sent("the sent LUKS password opens it")
    return becomes("on")


def switch_on():
    must(home("set", '{"boot_ssh": true}'), "the switch")
    f = becomes("installed" if facts().get("boot_ssh") != "on" else "on", 900)
    got = images()
    check(got and any(i["ssh"] for i in got.values()) and all(i["mode"] == 600 for i in got.values() if i["ssh"]), "its newest image has the SSH server, for root alone", got)
    return f


@step
def on_():
    """The switch on."""
    f = switch_on()
    for n, hard in enumerate((False, True, False)):
        power_off(hard)
        label = "with Boot SSH" + (", after a power cut" if hard else "")
        if power_on(label):
            if n == 0:
                kept_key(f)
            at, took = waits()
            check(at, "port 2222 answers at %s, %s s after the prompt" % (at, took), (addresses(), screen()))
            note(listen=took, address=at, reported=f.get("from"))
            check(at == f.get("from"), "at the address of its last report", (at, f.get("from")))
            sent("the LUKS password sent once over SSH opens it")
            f = becomes("on")
    got = images()
    check(got and all(i["ssh"] for i in got.values()), "after a proven start every image has it", got)
    power_off()
    if power_on("with Boot SSH"):
        time.sleep(150)
        sent("after it has waited for more than two minutes the sent LUKS password opens it, and Unlock disk says so")
    power_off()
    if power_on("with Boot SSH"):
        check(waits()[0], "it answers on port 2222")
        typed()
        opens("the LUKS password typed at its screen opens it while the SSH server runs")
        left = pc("ps -eo args | grep -E '^(dropbear|/usr/sbin/dropbear|sleep 900|.*kiwi-away/loop|.*sshd.*kiwi-boot)' | grep -v grep; ss -Hltn sport = :2222")[1]
        check(not listens() and not left, "its running system has nothing left of the boot system's SSH server, port 2222 is closed", left or listens())
    power_off()
    if power_on("with Boot SSH, no cable", cable=False):
        typed()
        at = wait(lambda: seen(rb"login:"), 150, 2)
        check(at, "no cable: the typed password opens it (login after %s s)" % at, screen())
    power_off(hard=True)
    must(ssh(NET + ".2", "systemctl stop kiwi-page"), "the control page")
    if power_on("with Boot SSH, the control page silent"):
        silent("away (the control page does not answer): nothing listens", 60)
        must(ssh(NET + ".2", "systemctl start kiwi-page"), "the control page")
        check(waits()[0], "the control page is back: it answers on port 2222")
        sent("and the sent LUKS password opens it")
    ssh(NET + ".2", "systemctl start kiwi-page")


@step
def cable():
    """The cable out right after the LUKS password was sent."""
    is_on()
    power_off()
    if not power_on("with Boot SSH"):
        return
    check(waits()[0], "it answers on port 2222")
    ssh(NET + ".2", "rm -f /root/ssh.said")
    p = subprocess.Popen([sys.executable, __file__, "-", "python3 /root/home.py unlock desk-" + system], stdout=subprocess.PIPE, text=True)
    must(ssh(NET + ".2", "until [ -s /root/ssh.said ]; do sleep 0.05; done", timeout=60), "the password is sent")
    must(on("%s domif-setlink %s %s down" % (V, PC, MAC[system])), "the cable")
    try:
        at = wait(lambda: seen(rb"login:"), 90, 2)
        got = json.loads(p.communicate()[0].splitlines()[-1])
        say("      unlock: rc %s after %s s: %s (its ssh: %s)" % (got["rc"], got["took"], got["said"], got["ended"]))
        check(at, "the cable pulled as the password was sent: its system starts (login after %s s)" % at, screen())
        check(got["rc"] != 0 and "has not reported yet" in got["said"] and "is unlocked" not in got["said"], "Unlock disk ends after %s s and says that no report came" % got["took"], got)
    finally:
        on("%s domif-setlink %s %s up" % (V, PC, MAC[system]))
    # (Fedora's e1000e driver does not hear of the made-up cable: its NetworkManager asked four times in vain and asks again after five minutes)
    opens("with the cable back it answers", 420)
    becomes("on")


@step
def refused():
    """What it does not take, and what it never gets."""
    f = is_on()
    at = f["from"]
    key = must(home("identity"), "the network's unlock key")
    power_off()
    must(ssh(NET + ".2", "bash -s %s %s" % (at, key), FAKE), "the machine with another host key")
    try:
        got = unlock()
        caught = ssh(NET + ".2", "wc -c < /root/fake/got; cat /root/fake/log")[1]
        check(got["rc"] != 0 and "Another SSH host key" in got["said"] and len(got["ssh"]) == 1 and caught.split()[0] == "0", "another host key at its address: refused, nothing sent", (got, caught))
        ssh(NET + ".2", "echo proof | ssh -F /dev/null -i %s -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@%s unlock" % (key, at))
        check(ssh(NET + ".2", "cat /root/fake/got")[1] == "proof", "(that machine does keep what it is sent)")
    finally:
        ssh(NET + ".2", "kill $(cat /root/fake/pid); ip addr del %s/24 dev $(ip -o -4 route show to default | awk '{print $5; exit}'); rm -rf /root/fake" % at)
    if not power_on("with Boot SSH"):
        return
    at, _s = waits()
    opts = "-F /dev/null -p 2222 -o BatchMode=yes -o ConnectTimeout=8 -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
    there = lambda: bool(listens(at)) and not pc("true", timeout=12)[0] == 0
    rc, out = ssh(NET + ".2", "rm -f /root/other*; ssh-keygen -q -t ed25519 -N '' -f /root/other; echo x | timeout 20 ssh %s -i /root/other root@%s unlock" % (opts, at))
    check(rc == 255 and "Permission denied" in out, "another client key: refused", (rc, out))
    asks = {"a shell": ("-tt", ""), "a command": ("", "'id; cat /etc/kiwi-boot/host_key'"), "the SFTP server": ("-s", "sftp"), "unlock with more behind it": ("", "'unlock; id'")}
    for what, (more, cmd) in asks.items():
        rc, out = ssh(NET + ".2", "sleep 3 | timeout 8 ssh %s %s -i %s root@%s %s" % (opts, more, key, at, cmd))
        check("uid=" not in out and "PRIVATE" not in out and "#" not in out and there(), "%s: nothing of it runs (%s, %r)" % (what, rc, out[:60]), out)
    for what, flag, test in (("a forward to the control node", "-L 127.0.0.1:7999:%s.2:443" % NET, "curl -sk -m 5 https://127.0.0.1:7999/healthz"),
                             ("a forward back", "-R 7998:127.0.0.1:22", "timeout 4 bash -c 'exec 3<>/dev/tcp/%s/7998 && head -c 4 <&3'" % at)):
        out = ssh(NET + ".2", "ssh %s -i %s %s -N root@%s >/root/fwd 2>&1 & p=$!; sleep 3; %s && echo THROUGH; kill $p; cat /root/fwd" % (opts, key, flag, at, test))[1]
        check("THROUGH" not in out and there(), "%s: refused (%r)" % (what, out[-90:]), out)
    rc, out = ssh(NET + ".2", "echo wrong-password | timeout 90 ssh %s -i %s root@%s unlock" % (opts, key, at))
    check(rc and "wrong-password" not in out and wait(there, 20), "a wrong password over SSH: refused (%s, %r), the PC still waits and answers" % (rc, out[-80:]), (rc, out, screen()))
    check(wait(lambda: seen(rb"No key available") or seen(PROMPT, 2), 20), "(the disk was tried with it)", screen())
    typed("not-the-password")
    time.sleep(8)
    check(wait(there, 20), "a wrong password at its screen: it still waits", screen())
    sent("then the right one, sent once, opens it")


@step
def kernel():
    """A kernel from the system's own updates."""
    before = pc("uname -r")[1]
    had = images()
    if system == "debian":
        pc("apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq linux-image-amd64", timeout=1500)
        if len(images()) == len(had):       # (the newest is there already: another build of it)
            pc("DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $(apt-cache search --names-only '^linux-image-6[0-9.]+.deb13-(amd64|cloud-amd64)$' | awk '{print $1}' | sort -V | tail -n 1)", timeout=1500)
    else:
        pc("dnf -y -q upgrade --enablerepo=updates 'kernel*'", timeout=1500)
    got = images()
    new = set(got) - set(had)
    check(new and all(got[i]["ssh"] and got[i]["mode"] == 600 for i in new), "the new kernel's image has the SSH server as the system built it", (had, got))
    becomes("on", 900)
    power_off()
    if power_on("with Boot SSH, a new kernel"):
        check(waits()[0], "it answers on port 2222")
        sent("the sent LUKS password opens it")
        now = pc("uname -r")[1]
        check(now != before, "it runs the new kernel (%s, before %s)" % (now, before))
        becomes("on")
    pc("command -v update-initramfs && update-initramfs -u -k all || dracut -f --regenerate-all", timeout=1500)
    got = images()
    check(got and all(i["ssh"] and i["mode"] == 600 for i in got.values()), "every image built anew by the system has it", got)
    becomes("on", 900)
    power_off()
    if power_on("with Boot SSH, images built anew"):
        check(waits()[0], "it answers on port 2222")
        sent("the sent LUKS password opens it")


CUTS = {"while it writes the image": "until compgen -G '/boot/.kiwi-boot.*/*' >/dev/null; do :; done; sleep 0.4",
        "just after the image was put in place": "until ! [ $i -ef /proc/$$/fd/5 ]; do :; done"}


def cut_in(what, switch, want):
    """The switch turned, and the power gone at that moment of its work (the kernel's own reset: nothing is written out any more)."""
    power_off()
    power_on("before a cut", cut=True)
    typed()
    opens("it runs")
    must(home("set", json.dumps({"boot_ssh": switch})), "the switch")
    # (the image that the work replaces first: the newest kernel's)
    pc("cat > /run/cut.sh; systemd-run -q --unit=lab-cut bash /run/cut.sh", "i=$(ls -v /boot/initrd.img-* /boot/initramfs-*.img 2>/dev/null | grep -v rescue | tail -n 1); exec 5<$i\n%s\necho b > /proc/sysrq-trigger\n" % CUTS[what])
    gone = wait(lambda: not running() or (agent() or False), 900, 5)
    check(gone, "the power is cut %s (%s)" % (what, "on" if switch else "off"), (state(), pc("systemctl status lab-cut --no-pager; ls -la /boot")[1]))
    if power_on("after a cut " + what):
        typed()
        opens("the LUKS password typed at its screen opens it")
        left = pc("ls -lA /boot; cat /var/lib/kiwi-client/ssh.state")[1]
        say("      left: " + " | ".join(left.splitlines()[1:])[:900])
        becomes(want, 1200, "after the cut")
        got = images()
        check(got and (any(i["ssh"] for i in got.values()) if switch else not any(i["ssh"] for i in got.values())), "the work is finished", got)


def switch_off():
    must(home("set", '{"boot_ssh": false}'), "the switch")
    becomes("off", 900)


@step
def broken():
    """The build killed, and the power cut in it."""
    switch_off()
    must(home("set", '{"boot_ssh": true}'), "the switch")
    pc("cat > /run/kill.sh; systemd-run -q --unit=lab-kill bash /run/kill.sh", CUTS["while it writes the image"] + "\nsystemctl kill -s KILL kiwi-client-boot-ssh.service; ls -A /boot/.kiwi-boot.* > /run/left 2>&1; mv /run/left /run/killed\n")
    check(wait(lambda: agent() or pc("test -e /run/killed")[0] == 0, 900, 5), "the build is killed (SIGKILL) in the middle")
    left = pc("cat /run/killed")[1]
    check("initr" in left, "it left half an image in its own folder (%s)" % left, left)
    power_off(hard=True)
    if power_on("after a killed build"):
        typed()
        opens("the LUKS password typed at its screen opens it")
    becomes("installed", 1200, "after the kill")
    images()
    switch_off()
    for what in CUTS:
        cut_in(what, True, "installed")
        cut_in(what, False, "off")


@step
def room_():
    """/boot is full."""
    switch_off()
    had = images()
    pc("f=$(stat -f -c '%a %S' /boot | awk '{print int($1*$2/1048576)}'); fallocate -l $((f - 20))M /boot/fill; df -m /boot")
    must(home("set", '{"boot_ssh": true}'), "the switch")
    f = becomes("failed", 400)
    check(f.get("boot_ssh_why") == "room", "and why: room", f)
    got = images()
    check(got == had, "its images are as they were", (had, got))
    power_off()
    if power_on("no room on /boot"):
        typed()
        opens("its old image starts, the typed password opens it")
    pc("rm -f /boot/fill")
    becomes("installed", 900, "with the space back")
    images()


def tang_sets(rings, at_boot="automatic"):
    must(home("set", json.dumps({"rings": rings})), "its Tang servers")
    must(ssh(NET + ".2", "KIWI_AGENT_REPORTS=/root/ram/reports /root/kiwi/bin/kiwi-server unlock /root/net/fleet.yaml --at-boot %s desk-%s" % (at_boot, system)), "At boot")


@step
def tang():
    """Beside a Tang server."""
    if facts().get("boot_ssh") not in ("on", "installed"):
        switch_on()
    if system == "fedora" and pc("command -v clevis")[0]:          # (the agent installs Clevis on Debian and on OS images; here its person does)
        check(pc("dnf -y -q install clevis clevis-luks clevis-dracut", timeout=1500)[0] == 0, "Clevis is installed by hand, as its message asks")
    tang_sets(["home"])
    got = wait(lambda: agent() or pc("s=/var/lib/kiwi-client; [ -s $s/unlock.slot ] && [ -s $s/unlock.sum ] && [ -s $s/boot.sum ] && cat $s/unlock.slot $s/boot.sum")[1], 1200, 5)
    check(got, "its disk is bound to the Tang server", pc("ls -la /var/lib/kiwi-client; tail -n 5 /var/lib/kiwi-client/bind.log")[1])
    becomes("installed" if facts().get("boot_ssh") == "installed" else "on", 900)
    images()
    syn = "timeout 110 tcpdump -l -n -i any 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn and (dst port 2222 or dst port 7500)' 2>/dev/null | sed -n 's/.* > [0-9.]*\\.\\([0-9]*\\):.*/\\1/p' | sort | uniq -c | tr '\\n' ' '"
    for _n in range(2):
        power_off()
        p = subprocess.Popen([sys.executable, __file__, "-", syn], stdout=subprocess.PIPE, text=True)
        power_on("with Boot SSH and a Tang server")
        opens("the Tang server opens it, nobody does anything")
        took = seen(rb"login:")
        note(opened_by="tang", login=took)
        asked = p.communicate()[0].strip()
        check(" 7500" in asked and " 2222" not in asked, "and no SSH connection is made (connections by port: %s)" % asked)
    becomes("on", 600)
    tang_sets(["home"], "on-demand")
    power_off()
    if power_on("with Boot SSH, Tang On demand"):
        check(waits()[0], "On demand it waits, and answers on port 2222")
        got = unlock()
        # (a PC that starts for more than 20 s is asked at port 2222 meanwhile, which its boot system has closed)
        check(got["rc"] == 0 and "is unlocked" in got["said"] and (not got["ssh"] or "refused" in got["ended"] or "No route" in got["ended"]),
              "Unlock disk: the Tang server opens it, no SSH session (a connection after %s s)" % got["ssh"], got)
        opens("its system runs")
    tang_sets(["home"])
    for what, shut, back in (("the Tang server is stopped", "podman stop -t 1 kn-tang-home", "podman start kn-tang-home"),
                             ("the PC does not reach the Tang server", "nft add table inet lab; nft add chain inet lab pre '{ type filter hook prerouting priority -310; }'; nft add rule inet lab pre ip saddr %s.100-%s.150 tcp dport 7500 drop" % (NET, NET),
                              "nft delete table inet lab")):
        agent()
        power_off()
        must(ssh(NET + ".2", shut), what)
        try:
            if power_on("with Boot SSH, a silent Tang server"):
                check(waits()[0], "%s: it waits and answers on port 2222" % what)
                got = sent("%s: Unlock disk sends the LUKS password over SSH, once" % what)
                check(got["ssh"] and 20 <= got["ssh"][0] <= 30, "...after 20 s (%s)" % got["ssh"], got)
        finally:
            ssh(NET + ".2", back)


def is_out(with_tang):
    got = images()
    check(got and not any(i["ssh"] for i in got.values()), "no image has the SSH server, its keys or its settings", got)
    check(all(bool(i["away"]) == with_tang for i in got.values()), "its part for Tang servers is %s" % ("still in every image" if with_tang else "out too"), got)
    left = pc("ls -d /etc/kiwi-client/boot /etc/initramfs-tools/hooks/kiwi-pc-ssh /etc/initramfs-tools/conf.d/kiwi-pc-ssh /etc/dracut.conf.d/kiwi-pc.conf /usr/lib/dracut/modules.d/91kiwi-pc "
              "/var/lib/kiwi-client/ssh.active /var/lib/kiwi-client/ssh.public %s 2>/dev/null" % ("" if with_tang else "/etc/kiwi-away"))[1]
    check(not left, "none of its files is left", left)


@step
def off():
    """The switch off, with its Tang binding and then without."""
    slot = pc("cat /var/lib/kiwi-client/unlock.slot 2>/dev/null")[1]
    if not slot:
        return check(False, "it has a Tang binding (the step tang comes before)")
    header = pc("clevis luks list -d $(blkid -t TYPE=crypto_LUKS -o device)")[1]
    switch_off()
    is_out(True)
    check(header and pc("clevis luks list -d $(blkid -t TYPE=crypto_LUKS -o device)")[1] == header, "its Tang binding is as it was", header)
    power_off()
    power_on("Boot SSH off, a Tang server")
    opens("the Tang server opens it")
    ssh(NET + ".2", "podman stop -t 1 kn-tang-home")
    power_off()
    if power_on("Boot SSH off, a silent Tang server"):
        silent("port 2222 is closed", 45)
        typed()
        opens("the typed LUKS password opens it")
    ssh(NET + ".2", "podman start kn-tang-home")
    must(home("set", '{"rings": []}'), "no Tang server")
    check(wait(lambda: agent() or pc("test ! -s /var/lib/kiwi-client/unlock.slot && test ! -e /var/lib/kiwi-client/boot.sum")[0] == 0, 900, 5), "without a Tang server its binding goes", pc("ls -la /var/lib/kiwi-client")[1])
    switch_on()
    switch_off()
    is_out(False)
    power_off()
    if power_on("Boot SSH off"):
        silent("port 2222 is closed", 30)
        typed()
        opens("the typed LUKS password opens it")


@step
def leave():
    """It leaves the network with Boot SSH on."""
    is_on()
    rc, out = pc("/usr/local/sbin/kiwi-client-agent leave", timeout=1500)
    check(rc == 0, "Kiwi Agent leaves", out)
    is_out(False)
    check(not pc("ls -d /etc/kiwi-client /usr/local/sbin/kiwi-client-agent /etc/kiwi-away 2>/dev/null")[1], "nothing of Kiwi Agent is left", "")
    for _n in range(2):
        power_off()
        if power_on("after leaving"):
            silent("port 2222 is closed", 25)
            typed()
            opens("the typed LUKS password opens it")


# ---- the lab -----------------------------------------------------------------------------------------------------------------
def up_lab():
    os.makedirs(S, mode=0o700, exist_ok=True)
    if not os.path.exists(S + "/key"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "pcboot-lab", "-f", S + "/key"], check=True)
    with open(S + "/key.pub") as f:
        pub = f.read().strip()
    must(on("mkdir -p %s/seed && cat > %s/net.xml && { %s net-info pcboot-net >/dev/null 2>&1 || { %s net-define %s/net.xml && %s net-start pcboot-net; }; }" % (D, D, V, V, D, V), NETWORK), "the network")
    must(on("cat > %s/run.py" % D, RUN_PY), "run.py")
    if not running(HOME):
        room()
        must(on("cat > %s/seed/user-data" % D, "#cloud-config\ndisable_root: false\nssh_pwauth: false\nusers:\n  - {name: root, ssh_authorized_keys: ['%s']}\n"
                "  - {name: core, groups: [sudo], shell: /bin/bash, sudo: 'ALL=(ALL) NOPASSWD:ALL'}\n" % pub), "its seed")
        must(on(r"""set -e; cd %(D)s; printf 'instance-id: home1\nlocal-hostname: feijoa\n' > seed/meta-data
printf 'version: 2\nethernets:\n  lan:\n    match: {name: "e*"}\n    addresses: [%(n)s.2/24]\n    routes: [{to: default, via: %(n)s.1}]\n    nameservers: {addresses: [%(n)s.1]}\n' > seed/network-config
xorriso -as mkisofs -quiet -o seed.iso -V cidata -J -r seed/user-data seed/meta-data seed/network-config
[ -e home.qcow2 ] || { cp %(v)s/kiwi-lab/debian-13.qcow2 home.qcow2; qemu-img resize -q home.qcow2 8G; }
virt-install --connect qemu:///system --name %(h)s --memory 1024 --vcpus 1 --cpu host-passthrough --boot uefi --import --osinfo linux2022 --disk path=%(D)s/home.qcow2 \
 --disk path=%(D)s/seed.iso,device=cdrom --network network=pcboot-net,model=virtio --graphics none --noautoconsole >/dev/null""" % {"D": D, "n": NET, "v": VIRT, "h": HOME}), "the control node's VM")
        if wait(lambda: ssh(NET + ".2", "true")[0] == 0, 240) is None:
            raise SystemExit("the control node does not answer")
    must(ssh(NET + ".2", "cloud-init status --wait >/dev/null 2>&1; export DEBIAN_FRONTEND=noninteractive; command -v podman >/dev/null || { apt-get update -qq; apt-get install -y -qq --no-install-recommends "
             "podman netavark aardvark-dns nftables tcpdump curl openssl python3-yaml python3-fastapi python3-uvicorn python3-python-multipart python3-jinja2 python3-cryptography >/dev/null; }; python3 -c 'import fastapi, uvicorn, yaml, python_multipart'"), "its packages")
    tar = subprocess.run("git ls-files -z bin lib modules roles data providers VENDORED container | tar -cz --null -T -", shell=True, cwd=ROOT, capture_output=True, check=True).stdout
    r = subprocess.run(["ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "-o", "ProxyCommand=ssh -o BatchMode=yes -W %%h:%%p %s" % VMHOST, "-o", "IdentityAgent=none", "-o", "UserKnownHostsFile=%s/known_hosts" % S,
                        "-i", S + "/key", "root@%s.2" % NET, "rm -rf /root/kiwi; mkdir /root/kiwi && tar -xz -C /root/kiwi"], input=tar, capture_output=True)
    must((r.returncode, r.stderr.decode()), "this checkout's code")
    must(ssh(NET + ".2", "cat > /root/home.py", HOME_PY.replace("@NET@", NET)), "home.py")
    with open(ROOT + "/modules/tang/module.yaml") as f:
        image = re.search(r"default: (ghcr.io\S*tang:\S*)", f.read()).group(1)
    must(ssh(NET + ".2", r"""set -e; podman container exists kn-tang-home || { mkdir -p /opt/kn/kn-tang/home; podman pull -q %s >/dev/null; podman run -d -q --name kn-tang-home --restart=always -p 7500:7500 -v /opt/kn/kn-tang/home:/db %s >/dev/null; }
systemctl enable -q podman-restart.service; mkdir -p /etc/kiwi-server/agent; echo STACK_RUNTIME=podman > /etc/kiwi-server/stack.env; echo NAME=feijoa > /etc/kiwi-server/agent/conf; [ -s /etc/kiwi-server/agent/key ] || (umask 077; openssl rand -hex 32 | tr -d '\n' > /etc/kiwi-server/agent/key)
[ -s /root/net/fleet.yaml ] || python3 /root/home.py make desk
printf '[Unit]\nAfter=network-online.target\n[Service]\nExecStart=/usr/bin/python3 /root/home.py page desk\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/kiwi-page.service
systemctl daemon-reload; systemctl enable -q kiwi-page; systemctl restart kiwi-page""" % (image, image)), "the made-up network")
    check(wait(lambda: ssh(NET + ".2", "curl -s --cacert /root/net/secrets/ca/kiwiCA.pem --resolve control.home:443:%s.2 -o /dev/null -w '%%{http_code}' https://control.home/api/client/ca" % NET)[1] == "200", 60), "the control page answers, checked against the network's CA")
    check(ssh(NET + ".2", "curl -sf -o /dev/null http://%s.2:7500/adv" % NET)[0] == 0, "its Tang server answers")


PRESEED = r"""d-i debian-installer/locale string en_US.UTF-8
d-i keyboard-configuration/xkb-keymap select us
d-i netcfg/choose_interface select auto
d-i netcfg/get_hostname string desk
d-i netcfg/get_domain string lan.example
d-i mirror/country string manual
d-i mirror/http/hostname string deb.debian.org
d-i mirror/http/directory string /debian
d-i mirror/http/proxy string
d-i passwd/root-login boolean true
d-i passwd/root-password-crypted password @HASH@
d-i passwd/make-user boolean false
d-i clock-setup/utc boolean true
d-i time/zone string UTC
d-i partman-auto/disk string /dev/vda
d-i partman-auto/method string crypto
d-i partman-auto-lvm/guided_size string max
d-i partman-lvm/confirm boolean true
d-i partman-lvm/confirm_nooverwrite boolean true
d-i partman-auto/choose_recipe select atomic
d-i partman-partitioning/confirm_write_new_label boolean true
d-i partman/choose_partition select finish
d-i partman/confirm boolean true
d-i partman/confirm_nooverwrite boolean true
d-i partman-efi/non_efi_system boolean true
d-i partman-crypto/passphrase password @PW@
d-i partman-crypto/passphrase-again password @PW@
d-i partman-auto-crypto/erase_disks boolean false
d-i base-installer/kernel/image string linux-image-amd64
d-i apt-setup/services-select multiselect security, updates
tasksel tasksel/first multiselect standard
d-i pkgsel/include string network-manager openssh-server curl ca-certificates openssl
d-i pkgsel/upgrade select none
popularity-contest popularity-contest/participate boolean false
d-i grub-installer/only_debian boolean true
d-i grub-installer/bootdev string default
d-i debian-installer/add-kernel-opts string console=tty0 console=ttyS0,115200
d-i preseed/late_command string mkdir -p -m 700 /target/root/.ssh; echo '@KEY@' > /target/root/.ssh/authorized_keys
d-i finish-install/reboot_in_progress note
d-i debian-installer/exit/poweroff boolean true
"""
KICKSTART = r"""text
poweroff
lang en_US.UTF-8
keyboard us
timezone UTC --utc
url --metalink=https://mirrors.fedoraproject.org/metalink?repo=fedora-45&arch=x86_64
network --bootproto=dhcp --onboot=yes --hostname=desk
rootpw --lock
sshkey --username=root "@KEY@"
selinux --enforcing
firewall --enabled --service=ssh
services --enabled=sshd,NetworkManager
firstboot --disable
ignoredisk --only-use=vda
zerombr
clearpart --all --initlabel --drives=vda
autopart --type=btrfs --encrypted --passphrase=@PW@
bootloader --append="console=tty0 console=ttyS0,115200"
%packages
@core
@hardware-support
plymouth
plymouth-system-theme
%end
"""


def install():
    """The PC from its system's own installer, with the LUKS password that the network has for it (as its install media set it), and joined."""
    with open(S + "/key.pub") as f:
        pub = f.read().strip()
    answers = (PRESEED if system == "debian" else KICKSTART).replace("@KEY@", pub).replace("@PW@", must(home("password"), "the password"))
    # (root has a password that nobody knows: the installer asks for one where there is none)
    answers = answers.replace("@HASH@", run(["openssl", "passwd", "-6", "-stdin"], os.urandom(18).hex())[1])
    name = "preseed.cfg" if system == "debian" else "ks.cfg"
    must(on("mkdir -p -m 700 %s/inst && cat > %s/inst/%s" % (D, D, name), answers), "the installer's answers")
    room()
    if system == "debian":
        where = "--location https://deb.debian.org/debian/dists/trixie/main/installer-amd64/ --extra-args 'auto=true priority=critical console=ttyS0,115200'"
    else:
        must(on("[ -e %s/fedora.iso ] || cp %s %s/fedora.iso" % (D, FEDORA_ISO, D)), "Fedora's installer")
        label = must(on("xorriso -indev %s/fedora.iso -pvd_info 2>/dev/null | sed -n 's/^Volume Id *: *//p'" % D), "its name").strip()
        where = ("--location %s/fedora.iso,kernel=images/pxeboot/vmlinuz,initrd=images/pxeboot/initrd.img --extra-args 'inst.ks=file:/ks.cfg inst.stage2=hd:LABEL=%s inst.text console=ttyS0,115200'" % (D, label))
    say("installing %s" % system)
    began = time.time()
    on("rm -f %s/inst.sock; cd %s && { setsid nohup python3 run.py - inst.sock inst.log inst.keys >/dev/null 2>&1 </dev/null & }" % (D, D))
    if os.path.exists(S + "/known_hosts." + system):
        os.remove(S + "/known_hosts." + system)
    got = on("set -e; cd %s; rm -f %s.vars; qemu-img create -q -f qcow2 %s.qcow2 16G; virt-install --connect qemu:///system --name pcboot-inst --transient --memory 3072 --vcpus 2 --cpu host-passthrough --osinfo linux2022 "
             "--boot loader=/usr/share/OVMF/OVMF_CODE_4M.fd,loader.readonly=yes,loader.type=pflash,nvram.template=/usr/share/OVMF/OVMF_VARS_4M.fd,nvram=%s/%s.vars --disk path=%s/%s.qcow2,bus=virtio %s --initrd-inject inst/%s "
             "--network network=pcboot-net,model=e1000e,mac=%s --graphics none --noautoconsole --serial unix,path=%s/inst.sock,mode=bind --noreboot --wait 60 2>&1 | tail -n 5; rm -rf inst" % (D, system, system, D, system, D, system, where, name, MAC[system], D), timeout=4000)
    say("      %d s: %s" % (time.time() - began, got[1][-300:]))
    power_on("first start")
    typed()
    opens("the LUKS password opens the installed system", 300)
    join()


def join():
    if system == "fedora":        # (a minimal Fedora has no openssl command: the agent names it and stops, and its person installs it)
        must(pc("command -v openssl >/dev/null || dnf -y -q install openssl", timeout=900), "openssl")
    must(pc("bash -s", must(home("invite"), "the enrolment code")), "the join command")
    got = wait(lambda: agent() or (lambda f: f if f.get("agent") and f.get("disk") else None)(facts()), 240, 5)
    check(got and got.get("password"), "Kiwi Agent is on it, enrolled, and its disk takes the network's password for it", got or pc("journalctl -t kiwi-client-agent -o cat --no-pager -n 20")[1])
    say("      " + pc(". /etc/os-release; echo $PRETTY_NAME; uname -r; lsblk -o NAME,FSTYPE,SIZE,MOUNTPOINT | grep -v loop; df -m /boot | tail -n 1; cryptsetup --version; command -v dracut nmcli lsinitramfs")[1].replace("\n", "\n             "))
    f = facts()
    check(f.get("from") in addresses(), "the control node has its address on the LAN", f) if f.get("from") else None


def table():
    rows, starts = {}, {}
    with open(S + "/results.jsonl") as f:
        for r in map(json.loads, f):
            if "check" in r:
                got = rows.setdefault((r["step"], re.sub(r"\d+(\.\d+)?", "N", r["check"])), {}).setdefault(r["system"], [0, 0])
                got[0 if r["ok"] else 1] += 1
            elif "start" in r:
                starts.setdefault((r["system"], r["start"]), []).append((r["prompt"], r["load"]))
    for (s, c), got in rows.items():
        print("%-8s %-110s %s" % (s, c[:110], "  ".join("%s %d ok%s" % (k, v[0], ", %d FAILED" % v[1] if v[1] else "") for k, v in got.items())))
    for (s, c), got in starts.items():
        print("%-7s %-50s n=%d prompt after %s s (load %s)" % (s, c, len(got), ", ".join("%.1f" % p for p, _l in got), ", ".join("%.0f" % x for _p, x in got)))


def down():
    # (virt-install makes a storage pool of the disks' folder by itself: it keeps the folder's name)
    on("for d in %s pcboot-inst %s; do %s destroy $d >/dev/null 2>&1; %s undefine $d --nvram >/dev/null 2>&1; done; %s net-destroy pcboot-net; %s net-undefine pcboot-net; "
       "%s pool-destroy pcboot-lab; %s pool-undefine pcboot-lab; rm -rf %s" % (PC, HOME, V, V, V, V, V, V, D))
    left = on("%s list --all --name | grep pcboot; %s net-list --all --name | grep pcboot; %s pool-list --all --name | grep pcboot; ls -d %s 2>/dev/null; "
              "ip link | grep pcboot; pgrep -af '[p]cboot-lab/'; true" % (V, V, V, D))[1].strip()
    check(not left, "nothing of the lab is left on %s" % VMHOST, left)


def main(argv):
    global system, step_now
    what = argv[0] if argv else ""
    if what == "-":             # (a command on the control node, beside the drill)
        print(ssh(NET + ".2", argv[1])[1])
    elif what == "up":
        up_lab()
    elif what in ("table", "down"):
        globals()[what]()
    elif what in ("install", "join", "run") and argv[1:2] and argv[1] in MAC:
        system, step_now = argv[1], what
        if what != "run":
            globals()[what]()
        else:
            steps = {k.rstrip("_"): f for k, f in STEPS.items()}
            if not running() or pc("true")[0]:
                power_off(hard=True)
                power_on("before the steps")
                typed()
                opens("it runs")
            for name in argv[2:] or steps:
                step_now = name
                say("---- %s on %s: %s" % (name, system, steps[name].__doc__))
                try:
                    steps[name]()
                except Exception as e:      # noqa: BLE001     (one step that broke off: the ones after it still run)
                    check(False, "%s broke off" % name, repr(e))
    else:
        raise SystemExit(__doc__)
    if fails:
        raise SystemExit("%d FAILED: %s" % (len(fails), "; ".join(fails)))


if __name__ == "__main__":
    main(sys.argv[1:])
