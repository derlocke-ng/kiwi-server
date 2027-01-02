#!/usr/bin/env python3
"""The network's accounts with real apps, on whole machines: Kanidm, Nextcloud, Paperless and Forgejo (docs/accounts.md, docs/control-reference.md
"Disable an account" and "Offboard a person").

    tests/drills/accounts-apps-vm.py up                  three VMs on VMHOST (default sh3), the network, the control node with this checkout's code, the people
    tests/drills/accounts-apps-vm.py people | disable | rounds [N] | away | offboard [NAME] | move | backup [N] | reset | import | admin | page
    tests/drills/accounts-apps-vm.py all                 every step above, in that order
    tests/drills/accounts-apps-vm.py code                this checkout's code anew, on ctl and in the control node
    tests/drills/accounts-apps-vm.py on ctl|medlar|sloe COMMAND        root there
    tests/drills/accounts-apps-vm.py off | start | down  the VMs shut off, started again, or gone with their disks and network

What each step proves, a PASS or FAIL line with its seconds per check:
  people    anna, bert and cora sign in to each app once by the network's account; each gets a user of their own there
  disable   anna is disabled: after how many seconds each app refuses her open session, her sync password, API token and SSH key, and a new
            sign-in; bert stays in everywhere. Enabled with one click she is back. Disabled right after Enable she stays out
  rounds    N times (default 20): Enable while a look at the accounts is under way; each app has her back, or Accounts names the one that is open
  away      an app stopped while she is disabled: Accounts names it, and it ends her access once it runs again
  offboard  files, repositories, documents with tags, types and share links go to bert: once in one go, once with an app stopped in the middle,
            once with the account deleted by hand in the middle, once with another person made by the same name in the middle
  move      Forgejo moves to sloe and is installed anew on medlar: each has a sign-in of its own, also after the other one is removed
  backup    a network backup to both machines and a join at the same time: how long the join waits
  reset     a reset link with and without Tell the person: what the person's controller is told and what the audit log says
  import    a CSV import of five people with one of them disabled, and one round of SCIM against the control node
  admin     an admin made on the command line: Use accounts takes them at once. Afterwards the network has no password and Require 2FA is on
  page      after reset and admin: a disabled admin is out of the control page, a disabled person's controller out of the network

ctl is the admin's computer and everybody's browser: this file runs there again (`inside`), so that no made-up network and no login touches the
computer that starts the drill. medlar (control node, accounts, apps) and sloe are the machines. Nothing is on the LAN: a NAT network of the VM host
(KIWI_ACCLAB_NET). Every name is made up. Passwords are random, in files of ctl that only root reads, and never printed.
"""
import base64
import hashlib
import hmac
import html
import http.client
import http.cookiejar
import json
import os
import re
import secrets
import shlex
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

HOME = os.path.expanduser("~")
if os.path.isdir(HOME + "/kiwi-dev/lem-lab/bin"):       # (an ssh that knows the lab hosts)
    os.environ["PATH"] = HOME + "/kiwi-dev/lem-lab/bin:" + os.environ["PATH"]
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
VMHOST = os.environ.get("VMHOST", "sh3")
NET = os.environ.get("KIWI_ACCLAB_NET", "10.86.7")
D, IMAGES = "/mnt/nvme_2tb/share/virt/kiwi-acclab", "/mnt/nvme_2tb/share/virt/kiwi-lab"
K = os.path.join(os.environ.get("XDG_RUNTIME_DIR") or "/tmp", "kiwi-acclab")
TOOLS = os.environ.get("TOOLS", HOME + "/kiwi-dev/delnet/tools")          # (age and age-keygen 1.3 or later)
V, N, DOM = "virsh -c qemu:///system", "kiwi-acc", "orchard.internal"
#            address, MB, threads, disk (thin: about 20 GB are written in all)
VMS = {"ctl": (5, 1536, 2, "6G"), "medlar": (11, 8192, 6, "20G"), "sloe": (12, 1536, 2, "8G")}
t0, fails = time.time(), []


def say(*a):
    print("%5d s " % (time.time() - t0), *a, flush=True)


def check(ok, what, more=""):
    say("PASS" if ok else "FAIL", what, "" if ok else "\n         " + str(more)[:1500])
    if not ok:
        fails.append(what)
    return bool(ok)


def wait(test, limit, every=1.0):
    """The seconds until `test` says yes, or None."""
    began = time.time()
    while True:
        if test():
            return time.time() - began
        if time.time() - began > limit:
            return None
        time.sleep(every)


# ---- outside: the VM host and its three VMs --------------------------------------------------------------------------------------------
def vh(cmd, timeout=900, data=None):
    """(exit code, output) of a command on the VM host."""
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", VMHOST, cmd], capture_output=True, text=True, errors="replace",
                       timeout=timeout, **({"input": data} if data is not None else {"stdin": subprocess.DEVNULL}))
    return r.returncode, (r.stdout + r.stderr).strip()


def ctl_argv(cmd):
    return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ProxyJump=" + VMHOST, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
            "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=%s/known" % K, "-o", "ServerAliveInterval=10",
            "-i", K + "/key", "root@%s.5" % NET, cmd]


def ctl(cmd, timeout=900, data=None):
    r = subprocess.run(ctl_argv(cmd), capture_output=True, timeout=timeout, **({"input": data} if data is not None else {"stdin": subprocess.DEVNULL}))
    return r.returncode, (r.stdout + r.stderr).decode(errors="replace").strip()


def vm(name, pub):
    """A Debian 13 VM with a fixed address; `pub` may log in as root. Its host key is made on the VM host and checked from the first login on."""
    last, mb, cpus, size = VMS[name]
    if vh("%s dominfo %s-%s" % (V, N, name))[0] == 0:
        return
    mac = "52:54:00:86:07:%02x" % last
    user = "#cloud-config\ndisable_root: false\nssh_pwauth: false\nssh_authorized_keys:\n" + "".join("  - %s\n" % x for x in pub)
    net = ("version: 2\nethernets:\n  lan:\n    match: {macaddress: \"%s\"}\n    addresses: [%s.%d/24]\n    routes: [{to: default, via: %s.1}]\n"
           "    nameservers: {addresses: [%s.1]}\n" % (mac, NET, last, NET, NET))
    with open(os.path.join(ROOT, "tests/drills/seed-host-key.sh")) as f:
        host_key = f.read()
    rc, out = vh("set -e; cd %s; qemu-img create -q -f qcow2 -b %s/debian-13.qcow2 -F qcow2 %s.qcow2 %s; rm -rf seed-%s; mkdir -m 700 seed-%s; cd seed-%s\n"
                 "printf 'instance-id: %s-%s-%d\\nlocal-hostname: %s\\n' > meta-data\nprintf %%s %s > network-config\ncat > user-data\n%s\n"
                 "xorriso -as mkisofs -quiet -output ../seed-%s.iso -volid cidata -joliet -rock user-data meta-data network-config\n"
                 "virt-install --connect qemu:///system --name %s-%s --memory %d --vcpus %d --cpu host-passthrough --osinfo linux2022 --graphics none --noautoconsole "
                 "--import --disk path=%s/%s.qcow2,bus=virtio,discard=unmap --disk path=%s/seed-%s.iso,device=cdrom --network network=%s,model=virtio,mac=%s "
                 "--memballoon model=virtio,freePageReporting=on >/dev/null"
                 % (D, IMAGES, name, size, name, name, name, N, name, int(t0), name, shlex.quote(net), host_key, name, N, name, mb, cpus, D, name, D, name, N, mac),
                 600, user)
    if rc:
        raise SystemExit("the VM %s: %s" % (name, out[-800:]))


def answers(name):
    return vh("timeout 6 bash -c 'exec 3<>/dev/tcp/%s.%d/22; head -c 4 <&3' 2>/dev/null | grep -q SSH" % (NET, VMS[name][0]))[0] == 0


def up():
    os.makedirs(K, mode=0o700, exist_ok=True)
    vh("mkdir -p %s" % D)
    if not os.path.exists(K + "/key"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "kiwi-acclab", "-f", K + "/key"], check=True)
    rc, out = vh("%s net-info %s >/dev/null 2>&1 || { cat > %s/net.xml; %s net-define %s/net.xml && %s net-start %s; } >/dev/null" % (V, N, D, V, D, V, N), data=
                 "<network><name>%s</name><forward mode='nat'/><bridge name='virbr-acc' stp='on' delay='0'/><ip address='%s.1' netmask='255.255.255.0'/></network>" % (N, NET))
    if rc:
        raise SystemExit("the network: " + out)
    with open(K + "/key.pub") as f:
        pub = f.read().strip()
    vm("ctl", [pub])
    with open(K + "/known", "w") as f:
        f.write("%s.5 %s\n" % (NET, vh("cat %s/seed-ctl/host.pub" % D)[1]))
    check(wait(lambda: ctl("true")[0] == 0, 240, 3) is not None, "ctl answers")
    rc, out = ctl("""set -e; export DEBIAN_FRONTEND=noninteractive; cloud-init status --wait >/dev/null || true
        command -v rsync >/dev/null && test -e /root/.ssh/id_ed25519 && exit 0
        apt-get -qq update; apt-get -qq install -y --no-install-recommends python3-yaml python3-jinja2 python3-cryptography openssl xorriso cpio curl xz-utils \
            wireguard-tools rsync git sudo dnsutils netcat-openbsd >/dev/null; apt-get clean
        ssh-keygen -q -t ed25519 -N '' -C ctl -f /root/.ssh/id_ed25519
        cat > /usr/local/bin/secret-tool <<'SH'
#!/bin/sh
# the lab's keyring: a file for each key, for root alone
d=${KIWI_KEYRING:-/root/keyring}; umask 077; mkdir -p "$d"; what=$1; for id; do :; done; f=$d/$(printf %s "$id" | tr / _)
case $what in store) cat > "$f" ;; lookup) [ -f "$f" ] && cat "$f" ;; clear) rm -f "$f" ;; esac
SH
        chmod 755 /usr/local/bin/secret-tool""", 900)
    check(rc == 0, "ctl has what kiwi-server needs", out[-600:])
    for t in ("age", "age-keygen"):
        with open(os.path.join(TOOLS, t), "rb") as f:
            ctl("cat > /usr/local/bin/%s && chmod 755 /usr/local/bin/%s" % (t, t), data=f.read())
    theirs = ctl("cat /root/.ssh/id_ed25519.pub")[1]
    for name in ("medlar", "sloe"):
        vm(name, [pub, theirs])
    for name in ("medlar", "sloe"):
        check(wait(lambda: answers(name), 240, 3) is not None, "%s answers" % name)
        ctl("umask 077; mkdir -p /root/acc; cat > /root/acc/fingerprint-%s" % name, data=vh("cat %s/seed-%s/fingerprint" % (D, name))[1].encode())
    code(False)
    inside("network")


def code(control=True):
    """This checkout's files (the tracked ones, as they are now) on ctl, and from there in the control node's container."""
    files = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], capture_output=True, check=True).stdout
    me = os.path.relpath(os.path.abspath(__file__), ROOT).encode() + b"\0"
    tar = subprocess.run(["tar", "c", "-C", ROOT, "--null", "-T", "-"], input=files if me in files else files + me, capture_output=True).stdout
    rc, out = ctl("rm -rf /opt/kiwi; mkdir -p /opt/kiwi; tar x -C /opt/kiwi --no-same-owner", 300, tar)
    check(rc == 0, "ctl has this checkout's code", out)
    if control:
        inside("code")


def inside(*argv):
    """A step of this file on ctl, its lines as they come."""
    p = subprocess.Popen(ctl_argv("mkdir -p /root/acc; cd /root/acc && KIWI_ACCLAB_NET=%s exec python3 -u /opt/kiwi/tests/drills/accounts-apps-vm.py inside %s"
                                  % (NET, " ".join(shlex.quote(a) for a in argv))), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True)
    bad = 0
    for line in p.stdout:
        print(line, end="", flush=True)
        bad += " FAIL " in line
    if p.wait() or bad:
        fails.append("%s (%d)" % (argv[0], bad))


def power(what):
    for n in VMS:
        vh("%s %s %s-%s" % (V, what, N, n))
    say("%s: %s" % (what, vh("%s list --all | grep %s-" % (V, N))[1]))


def down():
    for n in VMS:
        vh("%s destroy %s-%s; %s undefine %s-%s" % (V, N, n, V, N, n))
    vh("%s net-destroy %s; %s net-undefine %s; rm -rf %s" % (V, N, V, N, D))
    subprocess.run(["rm", "-rf", K])
    say("gone: the three VMs, their disks and the network %s" % N)


# ---- inside, on ctl: the admin's computer ------------------------------------------------------------------------------------------------
ACC = "/root/acc"
FLEET, KIWI = ACC + "/net/fleet.yaml", "/opt/kiwi/bin/kiwi-server"
IP = {n: "%s.%d" % (NET, v[0]) for n, v in VMS.items()}
APPS = {"cloud": "Nextcloud", "git": "Forgejo", "paperless": "Paperless"}
ID_HOST = "id.medlar." + DOM
PEOPLE = ("anna", "bert", "cora")


def read(name, other=None):
    """A file of this drill's (its state and its secrets, for root alone)."""
    try:
        with open(os.path.join(ACC, name)) as f:
            return json.load(f)
    except FileNotFoundError:
        return other


_keep = threading.Lock()


def keep(name, **more):
    with _keep:
        d = dict(read(name, {}), **more)
        with open(os.open(os.path.join(ACC, name + ".new"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(d, f)
        os.replace(os.path.join(ACC, name + ".new"), os.path.join(ACC, name))
    return d


def kiwi(*args, data=None, timeout=3600, who="", fleet=FLEET):
    """(exit code, output) of kiwi-server as the admin, or on the controller of `who` ("raw": what it printed, secrets and all, for this drill alone).
    `args[0]` may be two words."""
    run = "/run/acc" + ("" if who == "raw" else who)
    env = dict(os.environ, HOME="/root", XDG_RUNTIME_DIR=run, KIWI_KEYRING="/root/keyring" + ("" if who == "raw" else who))
    os.makedirs(run, mode=0o700, exist_ok=True)
    r = subprocess.run([KIWI, *args[0].split(), fleet, *args[1:]], capture_output=True, text=True, timeout=timeout, env=env,
                       **({"input": data} if data is not None else {"stdin": subprocess.DEVNULL}))
    if who == "raw":
        return r.stdout
    return r.returncode, re.sub(r"AGE-SECRET-KEY-[A-Z0-9-]*|join=[A-Za-z0-9.]+|token=[A-Za-z0-9-]+", "(hidden)", (r.stdout + r.stderr).strip())


def on(name, script, timeout=600, data=None):
    """(exit code, output) of a shell script as root on a machine, by the network's own key (an adopted machine lets nobody in as root)."""
    argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=/root/acc/known",
            "-o", "LogLevel=ERROR", "-o", "ControlMaster=auto", "-o", "ControlPath=/run/acc/%h", "-o", "ControlPersist=10m", "-o", "IdentitiesOnly=yes",
            "-i", ACC + "/net/secrets/admin_ed25519", "core@" + IP[name], "sudo bash -c " + shlex.quote(script)]
    os.makedirs("/run/acc", mode=0o700, exist_ok=True)
    r = subprocess.run(argv, capture_output=True, timeout=timeout, **({"input": data} if data is not None else {"stdin": subprocess.DEVNULL}))
    return r.returncode, (r.stdout + r.stderr).decode(errors="replace").strip()


def network():
    """The network from the first-run questions, its two machines adopted, the control node with this checkout's code, single sign-on for the apps."""
    import yaml
    if not os.path.exists(FLEET):
        os.makedirs(ACC + "/net", mode=0o700, exist_ok=True)
        with open(ACC + "/answers.json", "w") as f:
            json.dump({"domain": DOM, "timezone": "Etc/UTC", "keyboard": "us", "locale": "en_US.UTF-8", "admin_account": "mira", "master_where": "none",
                       "exit": "direct", "lan_subnet": NET + ".0/24", "lan_gateway": NET + ".1", "backup": "later",
                       "nodes": [{"name": "medlar", "address": IP["medlar"], "preset": "cloud", "apps": ["accounts", "cloud", "git", "paperless"]},
                                 {"name": "sloe", "address": IP["sloe"], "preset": "minimal", "apps": ["paste"]}]}, f)
        out = kiwi("init", "--answers", ACC + "/answers.json", who="raw")
        key = re.search(r"AGE-SECRET-KEY-[A-Z0-9-]+", out)
        check(key and os.path.exists(FLEET), "the network from the first-run questions", "no recovery key in %d characters" % len(out))
        keep("net.json", recovery=key.group(0) if key else "")
        with open(FLEET) as f:
            d = yaml.safe_load(f)
        for n, h in d["hosts"].items():         # (Debian cloud images: a plain disk, no updates and no Tang server while the drill runs)
            h.update(target="debian", debian={"encrypt": False}, quiet=["disk-plain", "no-backup"], updates={"enabled": False},
                     network={"dhcp": False, "address": IP[n] + "/24", "gateway": NET + ".1"})
            h.pop("unlock", None)
            node = h["node"]
            node["modules"] = [m for m in node["modules"] if m != "tang"] + (["control"] if n == "medlar" else [])
            node.pop("tang", None)
        d["hosts"]["medlar"]["node"]["cloud"] = {"collabora": False, "imaginary": False}
        d["hosts"]["medlar"]["node"]["git"] = {"ssh_port": 2223}
        d["hosts"]["medlar"]["node"]["control"] = {"controller_lans": [NET + ".0/24"]}
        with open(os.open(FLEET, os.O_WRONLY | os.O_TRUNC), "w") as f:
            f.write(yaml.safe_dump(d, sort_keys=False))
        names = {"medlar": ["id", "cloud", "git", "paperless", "control"], "sloe": ["paste", "git"]}
        with open("/etc/hosts", "a") as f:
            f.write("".join("%s %s\n" % (IP[n], " ".join("%s.%s.%s" % (a, n, DOM) for a in apps)) for n, apps in names.items()) + "%s control.%s\n" % (IP["medlar"], DOM))
    for n in ("medlar", "sloe"):
        if on(n, "test -d /home/user/docker")[0]:
            with open(ACC + "/fingerprint-" + n) as f:
                rc, out = kiwi("adopt", n, "--as", "root@" + IP[n], "--new-host-key", "--fingerprint", f.read().strip())
            log("adopt-" + n, out)
            check(rc == 0, "%s is adopted" % n, out[-800:])
    rc, out = kiwi("apply", "medlar", "sloe")
    log("apply", out)
    check(rc == 0, "both machines have their apps", out[-1500:])
    if "pw" not in read("net.json", {}):
        keep("net.json", pw=secrets.token_urlsafe(15))
        rc, out = kiwi("serve", "--set-password", data="%s\n%s\n" % ((read("net.json")["pw"],) * 2))
        check(rc == 0, "the network password is set", out[-600:])
    rc, out = kiwi("control push")
    log("push", out)
    check(rc == 0, "the control node has the network's data", out[-800:])
    control_code()


def log(name, text):
    with open("%s/%s.log" % (ACC, name), "a") as f:
        f.write("%s\n%s\n" % (time.strftime("%H:%M:%S"), text))


def control_code():
    """The control node runs this checkout: the release's image with the checkout's files over it, by the same name."""
    tar = subprocess.run("cd /opt/kiwi && tar c --exclude=./tests --exclude=./docs --exclude=./gui .", shell=True, capture_output=True).stdout
    rc, out = on("medlar", 'set -e; i=$(podman inspect -f "{{.ImageName}}" kn-control); d=$(mktemp -d -p /var/tmp); mkdir $d/t; tar x -C $d/t --no-same-owner; '
                 'printf "FROM %s\\nCOPY t /opt/kiwi-server\\n" "$i" > $d/Containerfile; podman build -q --pull=never -t "$i" $d >/dev/null; rm -rf $d; '
                 'podman image prune -f >/dev/null; systemctl restart kn-control 2>/dev/null || podman restart kn-control >/dev/null', data=tar)
    check(rc == 0, "the control node has this checkout's code", out)
    check(open_store(), "its store is open")


def open_store():
    """The control node stands on a plain disk here: its store is closed after each start, until the page gets the network password."""
    class Stay(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a):
            return None
    data = urllib.parse.urlencode({"password": read("net.json")["pw"]}).encode()

    def post():
        try:
            urllib.request.build_opener(Stay, urllib.request.HTTPSHandler(context=tls())).open("https://control.%s/login" % DOM, data, timeout=20)
        except urllib.error.HTTPError as e:
            return e.code == 303
        except OSError:
            return False
    def by_key():
        """Once the network uses accounts: with the key of mira's controller, as Kiwi Server does (five wrong tries: ten minutes of nothing)."""
        as_controller("desk")
        from kiwiserver import controlsync, util
        try:
            controlsync.open_there("/root/desk/net")
            return True
        except (util.KiwiError, OSError):
            return False
    return wait(by_key if os.path.exists(ACC + "/2fa") and os.path.exists("/root/desk/net/control/remote") else post, 180, 3) is not None


_tls = []


def tls():
    """Only the network's own CA is believed."""
    if not _tls:
        import glob
        ca = (glob.glob(ACC + "/net/secrets/**/kiwiCA.pem", recursive=True) or [ACC + "/ca.pem"])[0]
        _tls.append(ssl.create_default_context(cafile=ca))
    return _tls[0]


# ---- a controller: what Kiwi Server and Kiwi do, over the control node's API ----------------------------------------------------------------
_apis = {}


def controller(name, person):
    """A controller of `person` in a folder of its own, joined with an invite link."""
    at = "/root/%s/net" % name
    if not os.path.exists(at + "/control/remote"):
        out = kiwi("control invite", "--person", person, who="raw")
        link = re.search(r"https?://\S+#\S+", out)
        if not check(link, "an invite for %s's controller %s" % (person, name), "no link in %d characters" % len(out)):
            return None
        os.makedirs(at, mode=0o700, exist_ok=True)
        rc, out = kiwi("control join", "--name", name, data=link.group(0) + "\n", who="-" + name, fleet=at + "/fleet.yaml")
        check(rc == 0 or "joined as controller" in out, "%s joined as %s's controller" % (name, person), out[-600:])     # (the network's data: an admin's only)
    return api(name)


def as_controller(name):
    """This process is that controller from now on: its keyring and its folder in RAM."""
    if "/opt/kiwi/lib" not in sys.path:
        sys.path.insert(0, "/opt/kiwi/lib")
    os.makedirs("/run/acc-" + name, mode=0o700, exist_ok=True)
    os.environ.update(KIWI_KEYRING="/root/keyring-" + name, XDG_RUNTIME_DIR="/run/acc-" + name, HOME="/root")


def api(name="desk", anew=False):
    """The control node's API, logged in as this controller."""
    if anew or name not in _apis:
        as_controller(name)
        from kiwiserver import controlsync
        _apis[name] = controlsync.api_for("/root/%s/net" % name, timeout=300)[0]
    return _apis[name]


def call(method, path, body=None, name="desk"):
    """(status, answer); logged in again when the control node was restarted meanwhile."""
    status, out = api(name).call(method, path, body)
    if status == 401:
        status, out = api(name, True).call(method, path, body)
    return status, out


def accounts(op, name="", **more):
    """One of the Accounts page's buttons, by mira's controller: (seconds until the answer, status, answer)."""
    began = time.time()
    status, out = call("POST", "/api/accounts", dict(more, op=op, name=name))
    return time.time() - began, status, out


def job(action, hosts=(), limit=3600, **more):
    """A job of the control node: (ok, its log, seconds)."""
    began = time.time()
    status, out = call("POST", "/api/jobs", dict(more, action=action, hosts=list(hosts)))
    if status != 200 or not out.get("job"):
        return False, "refused (%s): %s" % (status, out), 0
    return job_end(out["job"], limit) + (time.time() - began,)


def job_end(jid, limit=3600):
    state, text = "", ""

    def over():
        nonlocal state, text
        try:
            status, got = call("GET", "/api/jobs/%s/log?offset=0" % jid)
        except Exception as e:      # noqa: BLE001 -- the control node is starting again
            text = str(e)
            return False
        state, text = got.get("state") or "", got.get("text") or text
        return status == 200 and state in ("ok", "failed", "restarted", "stopped")
    wait(over, limit, 2)
    log("job-" + jid, text)
    return state == "ok", text


# ---- a person's browser and devices ----------------------------------------------------------------------------------------------------------
class Form(__import__("html.parser", fromlist=["x"]).HTMLParser):
    """The forms and links of a page: [{action, method, fields, kinds}], [href]."""
    def __init__(self, page):
        super().__init__()
        self.forms, self.links, self.text = [], [], []
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "a":
            self.links.append(a.get("href", ""))
        if tag == "form":
            self.forms.append({"action": a.get("action", ""), "method": a.get("method", "get").lower(), "fields": {}, "kinds": {}, "buttons": []})
        if self.forms and tag in ("input", "button") and a.get("name"):
            f = self.forms[-1]
            if tag == "button" or a.get("type") == "submit":
                f["buttons"].append((a["name"], a.get("value", "")))
            elif a.get("type") not in ("checkbox", "radio") or "checked" in a:
                f["fields"][a["name"]], f["kinds"][a["name"]] = a.get("value", ""), a.get("type", "text")

    def handle_data(self, data):
        self.text.append(data)


def address_of(who):
    """Everybody has a computer of their own: an address of ctl's for each person. (Nextcloud counts refused logins by address, and slows all from there.)"""
    if not who:
        return IP["ctl"]
    have = read("addresses.json", {})
    if who not in have:
        have = keep("addresses.json", **{who: "%s.%d" % (NET, 101 + len(have))})
    if have[who] not in _up:
        nic = subprocess.run("ip -o -4 route get %s.1 | grep -o 'dev [^ ]*'" % NET, shell=True, capture_output=True, text=True).stdout.split()[1]
        subprocess.run(["ip", "addr", "add", have[who] + "/24", "dev", nic], capture_output=True)
        _up.add(have[who])
    return have[who]


_up = set()


class From(urllib.request.HTTPSHandler):
    """HTTPS from the address of this person's computer."""
    def __init__(self, who):
        super().__init__(context=tls())
        self.at = address_of(who)

    def https_open(self, req):
        return self.do_open(lambda host, **kw: http.client.HTTPSConnection(host, context=tls(), source_address=(self.at, 0), **kw), req)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


class Browser:
    """One browser of one person: its cookies, and the way through the accounts' login page."""
    def __init__(self, who=""):
        self.who, self.cookies = who, http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(From(who), urllib.request.HTTPCookieProcessor(self.cookies))
        self.op_stay = urllib.request.build_opener(From(who), urllib.request.HTTPCookieProcessor(self.cookies), NoRedirect)
        self.url, self.page, self.last = "", "", None

    def open(self, url, data=None, head=None, method=None, stay=False, timeout=60):
        """(status, body); `url` and `page` are kept as a browser shows them."""
        url = urllib.parse.urljoin(self.url or url, url)
        if isinstance(data, dict):
            data = urllib.parse.urlencode(data).encode()
        q = urllib.request.Request(url, data=data, headers=dict({"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0",
                                                                 "Accept": "text/html,application/json"}, **(head or {})), method=method)
        try:
            with (self.op_stay if stay else self.op).open(q, timeout=timeout) as r:
                self.url, body, status = r.geturl(), r.read(), r.status
        except urllib.error.HTTPError as e:
            self.url, body, status = e.geturl() or url, e.read(), e.code
        except OSError as e:
            return 0, str(e)
        self.page = body.decode(errors="replace")
        return status, self.page

    def cookie(self, name):
        return next((c.value for c in self.cookies if c.name == name), "")

    def submit(self, form, **fields):
        base = self.url
        data = dict(form["fields"], **fields)
        head = {"Referer": base, "Origin": "https://" + urllib.parse.urlsplit(base).netloc}
        target = urllib.parse.urljoin(base, html.unescape(form["action"]) or base)
        return self.open(target, data, head) if form["method"] == "post" else self.open(target + "?" + urllib.parse.urlencode(data), head=head)

    def give(self, password):
        """The accounts' page filled in as it asks, until it lets go of us: the steps it asked for."""
        steps = []
        for _ in range(8):
            if urllib.parse.urlsplit(self.url).hostname != ID_HOST:
                break
            f = next((x for x in Form(self.page).forms if x["kinds"] or x["method"] == "post"), None)
            if not f:
                steps.append("nothing to fill in")
                break
            if "username" in f["fields"]:        # (beside it a hidden password and code, for password managers)
                steps.append("name")
                self.submit(f, username=self.who)
            elif "totp" in f["fields"]:
                steps.append("code")
                while self.last == int(time.time()) // 30:       # (each code counts once)
                    time.sleep(1)
                self.last = int(time.time()) // 30
                self.submit(f, totp="%06d" % totp(base64.b64decode((read("totp.json") or {})[self.who])))
            elif "password" in f["fields"]:
                steps.append("password")
                self.submit(f, password=password)
            else:
                steps.append("consent")
                self.submit(f)
        return steps


def host_of(app, machine="medlar"):
    """Forgejo keeps its name when it moves (names.json, runs_at)."""
    return (read("names.json", {}) if app == "git" else {}).get(machine) or "%s.%s.%s" % (app, machine, DOM)


def runs_at(machine, name):
    """This machine's Forgejo has this name from now on: here as the network's DNS says it (which is checked), for everybody's browser."""
    keep("names.json", **{machine: name})
    said = lambda: on("medlar", "podman exec kn-pihole dig +short @127.0.0.1 %s" % name)[1].split()       # noqa: E731
    check(wait(lambda: IP[machine] in said(), 90, 3) is not None, "the network's DNS says %s for %s" % (machine, name), said())
    with open("/etc/hosts") as f:
        lines = [" ".join(w for w in x.split() if w != name) for x in f.read().splitlines()]
    with open("/etc/hosts", "w") as f:
        f.write("\n".join([x for x in lines if len(x.split()) != 1] + ["%s %s" % (IP[machine], name)]) + "\n")


def sign_in(b, app, password, machine="medlar"):
    """Sign in to the app with the network's account, as its login page leads there: (is the person in, what happened)."""
    at = "https://" + host_of(app, machine)
    b.url = ""
    if app == "cloud":
        b.open(at + "/login")
        said = re.search(r'id="initial-state-core-alternativeLogins"[^>]*value="([^"]+)"', b.page)        # (its page draws the buttons from this)
        way = next((x["href"] for x in js(base64.b64decode(said.group(1)).decode()) if "user_oidc" in x["href"]), "") if said else ""
    elif app == "git":
        b.open(at + "/user/login")
        way = next((x for x in Form(b.page).links if "/user/oauth2/" in x), "")
    else:
        b.open(at + "/accounts/login/")
        f = next((x for x in Form(b.page).forms if "/oidc/" in x["action"]), None)
        way = f["action"] if f else next((x for x in Form(b.page).links if "/oidc/" in x), "")
    if not way:
        return False, "no button for the accounts on the login page"
    b.open(html.unescape(way).replace("\\/", "/"))
    if app == "paperless" and urllib.parse.urlsplit(b.url).hostname != ID_HOST:       # (allauth asks once before it leaves)
        f = next((x for x in Form(b.page).forms if x["method"] == "post"), None)
        if f:
            b.submit(f)
    steps = b.give(password)
    if "/3rdparty/signup/" in b.url:            # (Paperless has a user of that name already: it asks for another one)
        steps.append("another user name")
        b.submit(next(x for x in Form(b.page).forms if "username" in x["fields"]), username=b.who + "-the-second")
    status = inside_app(b, app, machine)
    return status == 200, "%s, then %s: %s" % (", ".join(steps) or "not asked", status, " ".join("".join(Form(b.page).text).split())[:160])


def inside_app(b, app, machine="medlar"):
    """The app's answer to this browser's open session: 200 is in, anything else is out."""
    at, was = "https://" + host_of(app, machine), b.url
    path, head = {"cloud": ("/ocs/v2.php/cloud/user?format=json", {"OCS-APIRequest": "true"}), "git": ("/user/settings", {}),
                  "paperless": ("/api/profile/", {"Accept": "application/json"})}[app]
    status, page = b.open(at + path, head=head, stay=True, timeout=30)
    b.url = was
    # (Forgejo says "your account is prohibited from signing in" with a 200)
    return 403 if app == "git" and status == 200 and 'name="full_name"' not in page else status


def totp(secret):
    h = hmac.new(secret, struct.pack(">Q", int(time.time()) // 30), hashlib.sha256).digest()
    o = h[-1] & 15
    return (struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 10 ** 6


def credentials(link, password, second=False):
    """What the page behind a reset link saves: a new password (asked of Kanidm as its page does), with `second` a TOTP too: its secret."""
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)
    token = (q.get("token") or [link.rstrip("/").rsplit("/", 1)[-1]])[0]

    def post(path, body):
        r = urllib.request.Request("https://%s/v1/credential/%s" % (ID_HOST, path), json.dumps(body).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(r, context=tls(), timeout=60) as x:
            return json.load(x)
    session, made = post("_exchange_intent", token)[0], None
    post("_update", [{"password": password}, session])
    if second:
        made = bytes(next(iter(post("_update", ["totpgenerate", session])["mfaregstate"].values()))["secret"])
        post("_update", [{"totpverify": [totp(made), "phone-%d" % time.time()]}, session])        # (one more of the same name is not taken)
    post("_commit", session)
    return base64.b64encode(made).decode() if made else ""


def person(name, display=""):
    """An account with a password of its own, made once: its password."""
    have = read("people.json", {})
    if name not in have:
        _s, status, out = accounts("create", name, display=display or name.title() + " Example")
        link = ((out or {}).get("shown") or {}).get("value") or ""
        if not check(status == 200 and link, "the account %s is made" % name, (status, {k: v for k, v in (out or {}).items() if k != "shown"})):
            return ""
        have[name] = secrets.token_urlsafe(18)
        code = credentials(link, have[name], os.path.exists(ACC + "/2fa"))     # (Require 2FA is on since the step admin)
        if code:
            keep("totp.json", **{name: code})
        keep("people.json", **{name: have[name]})
    return have[name]


# ---- what opens an app ------------------------------------------------------------------------------------------------------------------------
def basic(user, pw):
    return {"Authorization": "Basic " + base64.b64encode(("%s:%s" % (user, pw)).encode()).decode()}


def ask(app, path, head=None, data=None, method=None, machine="medlar", timeout=30, who=""):
    """(status, body) of one request without a browser's cookies, from the computer of `who`. `data`: bytes, or something for JSON."""
    head = dict(head or {})
    if data is not None and not isinstance(data, bytes):
        data, head["Content-Type"] = json.dumps(data).encode(), "application/json"
    q = urllib.request.Request("https://%s%s" % (host_of(app, machine), path), data=data, headers=head, method=method)
    try:
        with urllib.request.build_opener(From(who)).open(q, timeout=timeout) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except OSError as e:
        return 0, str(e)


def js(text):
    try:
        return json.loads(text)
    except ValueError:
        return {}


def occ(*argv, pw=None):
    """Nextcloud's own command line."""
    return on("medlar", "podman exec -u www-data %s nextcloud-aio-nextcloud php occ %s" % (
        "-e NC_PASS" if pw else "", " ".join(shlex.quote(a) for a in argv)))


def pl(script):
    """Django's shell in Paperless."""
    return on("medlar", "podman exec -i --user paperless -w /usr/src/paperless/src kn-paperless python3 manage.py shell -v 0 -c %s" % shlex.quote(script))


def admins():
    """The shared admin logins of the apps, as Logins… shows them: {app: (user, password)}."""
    if not read("admins.json"):
        out = kiwi("logins", "medlar", "--porcelain", who="raw")
        rows = js(out).get("hosts", [{}])[0].get("logins") or []
        keep("admins.json", **{x["module"]: (x["user"], x["password"]) for x in rows if x["module"] in APPS})
    return read("admins.json")


def users(app, machine="medlar"):
    """The app's users as its admin sees them: {id of the app: (name there, may log in)}."""
    head = dict(basic(*admins()[app]), Accept="application/json")
    if app == "cloud":
        got = js(ask(app, "/ocs/v2.php/cloud/users/details?format=json", dict(head, **{"OCS-APIRequest": "true"}))[1])
        return {u: (x.get("displayname") or x.get("display-name") or "", bool(x.get("enabled"))) for u, x in (((got.get("ocs") or {}).get("data") or {}).get("users") or {}).items()
                if isinstance(x, dict)}
    if app == "git":
        return {x["login"]: (x.get("full_name") or "", not x.get("prohibit_login") and x.get("active", True)) for x in js(ask(app, "/api/v1/admin/users?limit=50", head, machine=machine)[1]) or []}
    return {x["username"]: (x.get("first_name") or "", bool(x.get("is_active"))) for x in js(ask(app, "/api/users/?page_size=100", head)[1]).get("results") or []}


def account_id(name):
    """The account's id in Kanidm, which is its user's in Nextcloud."""
    have = read("ids.json", {})
    if name not in have:
        _s, got = call("GET", "/api/accounts")
        log("accounts", json.dumps(got)[:20000])
        rc, out = on("medlar", "S=$(ls /home/*/docker/kiwi/accounts.sh); sh $S people")
        for p in js(out.splitlines()[-1] if out else "").get("people") or []:
            a = p.get("attrs") or p
            have[(a.get("name") or [""])[0]] = (a.get("uuid") or [""])[0]
        keep("ids.json", **have)
    return have.get(name, "")


def keys(p):
    """What the devices of `p` keep: a Nextcloud sync password, a Forgejo API token and SSH key, a Paperless API token. Made once after a sign-in."""
    name = p.name
    have = read("keys.json", {}).get(name) or {}
    if "cloud" not in have:
        rc, out = occ("user:auth-tokens:add", "-n", account_id(name), "--name", "laptop")
        have["cloud"] = next((x for x in out.split() if re.fullmatch(r"[A-Za-z0-9]{40,}", x)), "")
    if "git" not in have:
        rc, out = on("medlar", "podman exec -u git kn-git forgejo admin user generate-access-token --username %s --token-name laptop-%d --scopes all --raw" % (name, time.time()))
        have["git"] = next((x for x in out.split() if re.fullmatch("[0-9a-f]{40}", x)), "")
        key = "%s/ssh-%s" % (ACC, name)
        if not os.path.exists(key):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", key])
        b = p.b["git"]
        b.url = "https://" + host_of("git")
        b.open("/user/settings/keys")           # (Forgejo takes one from a person at its page, not with a token)
        f = next((x for x in Form(b.page).forms if "content" in x["fields"] or x["fields"].get("type") == "ssh"), None)
        with open(key + ".pub") as pub:
            b.submit(f or {"action": "/user/settings/keys", "method": "post", "fields": {"type": "ssh"}}, title="laptop", content=pub.read().strip())
    if "paperless" not in have:
        rc, out = pl("from django.contrib.auth.models import User; from rest_framework.authtoken.models import Token; "
                     "print('TOKEN', Token.objects.get_or_create(user=User.objects.get(username='%s'))[0].key)" % name)
        have["paperless"] = next((x.split()[1] for x in out.splitlines() if x.startswith("TOKEN ")), "")
    keep("keys.json", **{name: have})
    return have


def key_opens(name, way, have):
    """The app's answer to a key of this person's: 200 is in."""
    if way == "cloud":
        return ask("cloud", "/ocs/v2.php/cloud/user?format=json", dict(basic(account_id(name), have["cloud"]), **{"OCS-APIRequest": "true"}), who=name)[0]
    if way == "git":
        return ask("git", "/api/v1/user", {"Authorization": "token " + have["git"]}, who=name)[0]
    if way == "paperless":
        return ask("paperless", "/api/profile/", {"Authorization": "Token " + have["paperless"]}, who=name)[0]
    r = subprocess.run(["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "LogLevel=ERROR",
                        "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=/root/acc/known-git", "-i", "%s/ssh-%s" % (ACC, name), "-p", "2223",
                        "git@" + host_of("git")], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30)
    return 200 if "authenticated" in r.stdout + r.stderr else 401


WAYS = ("cloud session", "cloud key", "git session", "git key", "git ssh", "paperless session", "paperless key")


class Person:
    """Somebody with a browser signed in to every app, and the keys of their devices."""
    def __init__(self, name):
        self.name, self.pw, self.b = name, person(name), {}

    def signs_in(self, app, machine="medlar"):
        """In a browser of its own each time: (in, what happened); the newest one is kept."""
        b = Browser(self.name)
        ok, what = sign_in(b, app, self.pw, machine)
        if ok:
            self.b[app] = b
        return ok, what

    def everywhere(self):
        """Signed in to every app with a fresh browser: {app: what happened} of those that refused."""
        return {a: got[1] for a in APPS for got in [self.signs_in(a)] if not got[0]}

    def opens(self, way):
        app, _, how = way.partition(" ")
        if how == "session":
            return inside_app(self.b[app], app)
        return key_opens(self.name, "ssh" if how == "ssh" else app, self.keys)

    def now(self):
        """{way: the app's answer} of everything this person holds, all at once."""
        return together({w: lambda w=w: self.opens(w) for w in WAYS})


def together(jobs):
    """{name: result} of the jobs, each in a thread of its own."""
    out, threads = {}, []
    for k, f in jobs.items():
        def run(k=k, f=f):
            try:
                out[k] = f()
            except Exception as e:      # noqa: BLE001
                out[k] = repr(e)
        threads.append(threading.Thread(target=run))
        threads[-1].start()
    for t in threads:
        t.join()
    return out


def access():
    """App access on the Accounts page: {waiting, open, again, unread}."""
    status, got = call("GET", "/api/accounts")
    return (got or {}).get("access") or {} if status == 200 else {"unread": status}


def waiting():
    """The apps the Accounts page names as not told yet, and the accounts app when it did not answer."""
    a = access()
    return sorted({w["app"] for w in a.get("waiting") or []}) + (["accounts"] if a.get("unread") else [])


def quiet(limit=300):
    """The seconds until Accounts has nothing that waits."""
    return wait(lambda: not waiting(), limit, 1)


STEPS = {}


def step(f):
    STEPS[f.__name__] = f
    return f


def crew(*names):
    """People who are signed in everywhere, with keys; whoever was disabled is enabled first."""
    out = []
    for n in names:
        p = Person(n)
        no = p.everywhere()
        if no:
            accounts("enable", n)
            quiet()
            no = p.everywhere()
        check(not no, "%s is signed in to every app" % n, no)
        p.keys = keys(p)
        if any(key_opens(n, w, p.keys) != 200 for w in ("cloud", "git", "paperless")):         # (a Disable ended them)
            keep("keys.json", **{n: {}})
            p.keys = keys(p)
        out.append(p)
    return out


@step
def people():
    """Single sign-on for the three apps, and each person's first sign-in."""
    controller("desk", "mira")
    began = time.time()
    status, got = call("GET", "/api/accounts")
    check(status == 200, "the control node answers mira's controller", got)
    if not read("connected.json"):
        for app in APPS:
            s, status, out = accounts("connect", "medlar", note=app)
            check(status == 200, "Enable single sign-on for %s (%.0f s)" % (APPS[app], s), out)
        ok, text, took = job("apply", ["medlar"])
        if check(ok, "medlar is applied (%.0f s)" % took, text[-1500:]):
            keep("connected.json", at=time.time())
    for n in PEOPLE:
        p = Person(n)
        for app in APPS:
            began = time.time()
            ok, what = p.signs_in(app)
            check(ok, "%s signs in to %s by the network's account (%.1f s)" % (n, APPS[app], time.time() - began), what)
        p.keys = keys(p)
        now = p.now()
        check(all(s == 200 for s in now.values()), "%s's sessions, sync password, API tokens and SSH key open the apps" % n, now)
    there = {a: users(a) for a in APPS}
    say("      users: " + "; ".join("%s: %s" % (APPS[a], ", ".join(sorted(x[0] or u for u, x in there[a].items()))) for a in APPS))


class Watch:
    """Everything `p` holds, asked every half second from now on: {way: seconds until it was refused first}, and what opened again after that."""
    def __init__(self, p, ways=WAYS):
        self.p, self.t0, self.out, self.again, self.on = p, time.time(), {}, [], True
        self.threads = [threading.Thread(target=self.run, args=(w,), daemon=True) for w in ways]
        for t in self.threads:
            t.start()

    def run(self, way):
        while self.on:
            at = time.time()
            try:
                status = self.p.opens(way)
            except Exception:           # noqa: BLE001 -- no answer is no answer: neither in nor out
                status = 0
            if status in (401, 403, 302, 303, 307, 404, 997) and way not in self.out:
                self.out[way] = time.time() - self.t0
            elif status == 200 and way in self.out and way not in self.again:
                self.again.append(way)
            time.sleep(max(0.05, (3 if way in self.out else 0.5) - (time.time() - at)))

    def end(self):
        self.on = False
        for t in self.threads:
            t.join(60)
        return self.out


def out_everywhere(p, what, press, limit=300):
    """`press` ends the access of `p`: the seconds from that click on until each way is refused, and that it stays so."""
    w = Watch(p)
    press()
    all_out = wait(lambda: len(w.out) == len(WAYS), limit, 0.5)
    time.sleep(8)
    got = w.end()
    for way in WAYS:
        check(way in got, "%s: %s's %s is refused%s" % (what, p.name, way, " after %.1f s" % got[way] if way in got else ""), "still open after %d s" % limit)
    check(not w.again, "%s: nothing opened again" % what, w.again)
    return all_out


def no_new_sign_in(p, what):
    for app in APPS:
        ok, said = p.signs_in(app)
        check(not ok, "%s: a new sign-in of %s to %s is refused" % (what, p.name, APPS[app]), said)


def back(p, limit=300):
    """After an Enable: {app: seconds until a sign-in lets them in, or None}, and the apps that were closed while Accounts named nothing."""
    began, silent = time.time(), {}

    def one(app):
        while time.time() - began < limit:
            if p.signs_in(app)[0]:
                return time.time() - began
            named = waiting()
            if app not in named and not p.signs_in(app)[0]:
                silent.setdefault(app, []).append(round(time.time() - began))
            time.sleep(1)
        return None
    return together({a: lambda a=a: one(a) for a in APPS}), silent


@step
def disable():
    """Disable, enable with one click, disable right after enable."""
    anna, bert = crew("anna", "bert")
    now = anna.now()
    check(all(s == 200 for s in now.values()), "before: everything of anna's opens", now)
    forge(anna, "user/repos", {"name": "private-notes", "private": True, "auto_init": True})
    note = "https://%s/anna/private-notes" % host_of("git")
    seen = lambda: [anna.b["git"].open(note + x, stay=True) for x in ("", "/raw/branch/main/README.md", "/archive/main.zip")]      # noqa: E731
    check([x[0] for x in seen()] == [200] * 3 and "private-notes" in seen()[1][1], "and her private repository, in her session", [x[0] for x in seen()])
    def press():
        s, status, out = accounts("disable", "anna")
        check(status == 200, "Disable anna (answer after %.1f s)" % s, out)
    out_everywhere(anna, "disabled", press)
    got = seen()
    check(not any(x[0] == 200 and "Account is suspended" not in x[1] for x in got), "disabled: her open session at Forgejo reads nothing of her private repository",
          [(x[0], " ".join("".join(Form(x[1]).text).split())[:80]) for x in got])
    no_new_sign_in(anna, "disabled")
    check(quiet(120) is not None, "Accounts has nothing left to do", access())
    tries = [anna.opens("cloud key") for _ in range(20)]        # (her laptop goes on with its old password)
    now = bert.now()
    check(all(x == 200 for x in now.values()), "bert keeps every session and key, while her sync client tries 20 times more (%s)" % "/".join(map(str, sorted(set(tries)))), now)
    rc, out = occ("security:bruteforce:attempts", address_of("anna"))
    check(rc == 0 and re.search(r"attempts: [1-9]", out), "Nextcloud counts her refused logins at her own address", " ".join(out.split()))

    s, status, out = accounts("enable", "anna")
    check(status == 200, "Enable anna, one click (answer after %.1f s)" % s, out)
    got, silent = back(anna)
    for app in APPS:
        check(got.get(app) is not None, "enabled: %s has her back%s" % (APPS[app], " after %.1f s" % got[app] if isinstance(got.get(app), float) else ""), got.get(app))
    say("      closed while Accounts named nothing, seconds after the click: %s" % (silent or "never"))
    now = {w: anna.opens(w) for w in WAYS if w.endswith("ssh")}
    say("      her SSH key at Forgejo after Enable: %s" % ("opens" if now["git ssh"] == 200 else "refused"))

    keep("keys.json", anna={})
    anna.keys = keys(anna)
    for gap in (0, 1, 3):
        anna.everywhere()
        accounts("disable", "anna")
        quiet(200)
        one = accounts("enable", "anna")
        time.sleep(gap)
        two = accounts("disable", "anna")
        check(one[1] == two[1] == 200, "Enable, and Disable %d s after its answer" % gap, (one, two))
        settled = quiet(300)
        check(settled is not None, "Accounts has nothing left to do (%s s)" % (settled and round(settled)), access())
        time.sleep(5)
        no_new_sign_in(anna, "disabled right after Enable (%d s)" % gap)
        there = {a: users(a) for a in APPS}
        mine = {"cloud": there["cloud"].get(account_id("anna")), "git": there["git"].get("anna"), "paperless": there["paperless"].get("anna")}
        check(all(x and not x[1] for x in mine.values()), "and each app has her user switched off", mine)
    accounts("enable", "anna")
    check(quiet(300) is not None, "anna is enabled again at the end", access())


@step
def rounds(n="20"):
    """Enable while a look at the accounts is under way."""
    anna = Person("anna")
    times, bad = {a: [] for a in APPS}, 0
    for i in range(int(n)):
        accounts("disable", "anna")
        if quiet(300) is None:
            check(False, "round %d: Disable was told to every app" % (i + 1), access())
        in_ = [a for a in APPS if anna.signs_in(a)[0]]
        if in_:
            bad += 1
            check(False, "round %d: disabled, and a sign-in goes through" % (i + 1), in_)
        gate = threading.Barrier(2)

        def press(op, name, **more):
            gate.wait()
            time.sleep((i % 5) * 0.4 if op == "enable" else 0)
            return accounts(op, name, **more)
        said = together({"look": lambda: press("update", "cora", display="Cora Example %d" % (i % 2)), "enable": lambda: press("enable", "anna")})
        if any(not isinstance(x, tuple) or x[1] != 200 for x in said.values()):
            check(False, "round %d: both were taken" % (i + 1), said)
        got, silent = back(anna, 240)
        for a in APPS:
            times[a].append(got.get(a) if isinstance(got.get(a), float) else None)
        late = [a for a in APPS if not isinstance(got.get(a), float)]
        unsaid = {a: x for a, x in silent.items() if max(x) > 60}
        if late or unsaid:
            bad += 1
            check(False, "round %d: each app has her back, or Accounts names it" % (i + 1), (got, silent, access()))
    for a in APPS:
        have = sorted(x for x in times[a] if x is not None)
        check(len(have) == int(n), "%s had her back in %d of %s rounds: %.1f s in the middle, %.1f s at most" % (
            APPS[a], len(have), n, have[len(have) // 2] if have else -1, have[-1] if have else -1))
    check(not bad, "%s rounds of Enable during a look" % n, "%d bad" % bad)


CONTAINER = {"cloud": "nextcloud-aio-nextcloud", "git": "kn-git", "paperless": "kn-paperless"}


@step
def away():
    """An app that is stopped while somebody is disabled."""
    anna, = crew("anna")
    for app in APPS:
        on("medlar", "podman stop -t 20 %s" % CONTAINER[app])
        s, status, out = accounts("disable", "anna")
        check(status == 200, "%s is stopped, anna is disabled (answer after %.1f s)" % (APPS[app], s), out)
        named = wait(lambda: waiting() == [app], 180)
        check(named is not None, "Accounts names %s alone%s" % (APPS[app], " after %.0f s" % named if named is not None else ""), access())
        row = next((w for w in access().get("waiting") or []), {})
        say("      the row: %s on %s: %s" % (row.get("title"), row.get("machine"), row.get("why")))
        others = [w for w in WAYS if not w.startswith(app)]
        now = {w: anna.opens(w) for w in others}
        check(all(x != 200 for x in now.values()), "the other apps refuse her meanwhile", now)
        on("medlar", "podman start %s" % CONTAINER[app])
        began = time.time()
        up = wait(lambda: inside_app(Browser(), app) not in (0, 502, 503, 504), 300, 1)
        still = [w for w in WAYS if w.startswith(app) and anna.opens(w) == 200]
        say("      %s answers again after %.0f s; of hers still open then: %s" % (APPS[app], up or -1, ", ".join(still) or "nothing"))
        end = quiet(420)
        took = time.time() - began              # (its machine reports once a minute, and it has to be healthy)
        check(end is not None and took < 180, "it is told with a report soon after it runs again (%.0f s after its start)" % took, access())
        now = {w: anna.opens(w) for w in WAYS if w.startswith(app)}
        check(all(x != 200 for x in now.values()), "and refuses her then", now)
        check(not anna.signs_in(app)[0], "a new sign-in too")
        accounts("enable", "anna")
        quiet(300)
        keep("keys.json", anna={})
        check(not anna.everywhere(), "enabled: every app has her back")
        anna.keys = keys(anna)


# ---- what somebody owns ------------------------------------------------------------------------------------------------------------------------
EVENT = ("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//kiwi drill//EN\r\nBEGIN:VEVENT\r\nUID:%s\r\nDTSTAMP:20270102T000000Z\r\nDTSTART:20270110T090000Z\r\n"
         "DTEND:20270110T100000Z\r\nSUMMARY:Visit\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
CALENDAR = ('<?xml version="1.0"?><c:mkcalendar xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:d="DAV:"><d:set><d:prop><d:displayname>%s</d:displayname>'
            "</d:prop></d:set></c:mkcalendar>")
CARD = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:%s\r\nFN:Olive Client\r\nEND:VCARD\r\n"
FILES = {"Customers/offer.txt": b"offer of %s\n", "Customers/bill.txt": b"bill of %s\n", "notes.txt": b"notes of %s\n", "big.bin": b"%s" * 400000}


def dav(p, path, method="GET", data=None, kind=""):
    """Nextcloud as the sync client of `p` asks it: (status, body). (A list of the calendars with all below them is a 501 there.)"""
    head = dict(basic(account_id(p.name), p.keys["cloud"]), Depth="infinity" if method == "PROPFIND" and path.startswith("files/") else "1", **({"Content-Type": kind} if kind else {}))
    return ask("cloud", "/remote.php/dav/" + urllib.parse.quote(path), head, data if data is None or isinstance(data, bytes) else data.encode(), method, who=getattr(p, "desk", p.name))


def ocs(p, path, data=None, method=None):
    got = js(ask("cloud", path + ("&" if "?" in path else "?") + "format=json", dict(basic(account_id(p.name), p.keys["cloud"]), **{"OCS-APIRequest": "true"}), data, method, who=p.name)[1])
    return (got.get("ocs") or {}).get("data") or {}


def forge(p, path, data=None, method=None):
    status, text = ask("git", "/api/v1/" + path, {"Authorization": "token " + p.keys["git"]}, data, method, who=p.name)
    return status, js(text)


def paper(p, path, data=None, method=None):
    status, text = ask("paperless", "/api/" + path, {"Authorization": "Token " + p.keys["paperless"], "Accept": "application/json"}, data, method, who=p.name)
    return status, js(text)


def owns(p, friend):
    """Things of `p`'s own in each app, shared with `friend`: what to look for at the new owner afterwards."""
    n, u, f = p.name, account_id(p.name), account_id(friend.name)
    dav(p, "files/%s/Customers" % u, "MKCOL")
    sent = [dav(p, "files/%s/%s" % (u, name), "PUT", body.replace(b"%s", n.encode()))[0] for name, body in FILES.items()]
    check(all(x in (201, 204) for x in sent), "%s has %d files in Nextcloud" % (n, len(FILES)), sent)
    shares = "/ocs/v2.php/apps/files_sharing/api/v1/shares"
    ocs(p, shares, {"path": "/Customers", "shareType": 0, "shareWith": f, "permissions": 31})
    link = ocs(p, shares, {"path": "/Customers/offer.txt", "shareType": 3, "permissions": 1})
    made = [dav(p, "calendars/%s/customers/" % u, "MKCALENDAR", CALENDAR % "Customers", "application/xml")[0],
            dav(p, "calendars/%s/customers/visit-%s.ics" % (u, n), "PUT", EVENT % ("visit-" + n), "text/calendar")[0],
            dav(p, "addressbooks/users/%s/" % u, "PROPFIND")[0], dav(p, "addressbooks/users/%s/contacts/olive-%s.vcf" % (u, n), "PUT", CARD % ("olive-" + n), "text/vcard")[0]]
    check(link.get("url") and made[1] == 201 and made[3] == 201, "%s has a public link, a calendar and a contact" % n, (link.get("url") and "link", made))
    repos = [forge(p, "user/repos", {"name": r, "private": True, "auto_init": True})[0] for r in ("customers", "notes")]
    repos += [forge(p, "orgs", {"username": "office-" + n, "visibility": "private"})[0], forge(p, "orgs/office-%s/repos" % n, {"name": "bills", "private": True, "auto_init": True})[0]]
    forge(p, "repos/%s/customers/contents/offer.md" % n, {"content": base64.b64encode(b"offer of " + n.encode()).decode(), "message": "offer"}, "POST")
    check(repos == [201] * 4, "%s has two repositories and an organisation alone with one" % n, repos)
    ids = {}
    for k, name, more in (("tags", "Tag", {}), ("correspondents", "Client", {}), ("document_types", "Invoice", {}), ("storage_paths", "Folder", {"path": n + "/{{ title }}"})):
        ids[k] = paper(p, k + "/", dict(more, name="%s of %s" % (name, n)))[1].get("id")
    for title in ("offer", "bill"):
        mark = "kiwi" + secrets.token_hex(8)
        fields = [("title", "%s of %s" % (title, n)), ("tags", ids["tags"]), ("correspondent", ids["correspondents"]), ("document_type", ids["document_types"]), ("storage_path", ids["storage_paths"])]
        body = "".join('--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (mark, k, v) for k, v in fields) + (
            '--%s\r\nContent-Disposition: form-data; name="document"; filename="%s-%s.txt"\r\nContent-Type: text/plain\r\n\r\n%s of %s %s\r\n--%s--\r\n' % (mark, title, n, title, n, time.time(), mark))
        ask("paperless", "/api/documents/post_document/", {"Authorization": "Token " + p.keys["paperless"], "Content-Type": "multipart/form-data; boundary=" + mark}, body.encode())

    def theirs():
        return [d for d in paper(p, "documents/?page_size=50")[1].get("results") or [] if d.get("title", "").endswith(" of " + n)]
    wait(lambda: len(theirs()) >= 2, 180, 2)
    docs = theirs()
    share = paper(p, "share_links/", {"document": docs[0]["id"], "file_version": "original", "expiration": None})[1] if docs else {}
    check(len(docs) == 2 and all(ids.values()) and share.get("slug"), "%s has two documents with a tag, a correspondent, a type, a storage path, and a share link" % n,
          (len(docs), ids, bool(share.get("slug"))))
    return {"name": n, "link": link.get("url", ""), "docs": [d["id"] for d in docs], "ids": ids, "slug": share.get("slug", ""), "uid": u}


def has(p, things):
    """Whether `p` has everything of `things` (owns) now: {what: yes or no}, by p's own keys."""
    n, u, out = things["name"], account_id(p.name), {}
    me = basic(u, p.keys["cloud"])
    hrefs = lambda text: re.findall(r"<d:href>([^<]+)</d:href>", text)        # noqa: E731
    paths = hrefs(dav(p, "files/%s/" % u, "PROPFIND")[1])
    for name, body in FILES.items():
        want = body.replace(b"%s", n.encode()).decode()
        out["file " + name] = any(ask("cloud", x, me, who=p.name) == (200, want) for x in paths if "Transferred" in urllib.parse.unquote(x) and urllib.parse.unquote(x).endswith("/" + name))
    out["calendar"] = any(ask("cloud", c + "visit-%s.ics" % n, me, who=p.name)[0] == 200 for c in hrefs(dav(p, "calendars/%s/" % u, "PROPFIND")[1]) if c.endswith("/") and "_shared_by_" not in c)
    out["contact"] = any(ask("cloud", b + "olive-%s.vcf" % n, me, who=p.name)[0] == 200 for b in hrefs(dav(p, "addressbooks/users/%s/" % u, "PROPFIND")[1]) if b.endswith("/"))
    mine = [r["name"] for r in forge(p, "user/repos?limit=50")[1] or [] if (r.get("owner") or {}).get("login") == p.name]
    for r in ("customers", "notes"):
        out["repository " + r] = any(x == r or x.startswith(r + "-") and n in x for x in mine)
    offers = [forge(p, "repos/%s/%s/contents/offer.md" % (p.name, x))[1].get("content") or "" for x in mine if x.startswith("customers")]
    out["the offer in it"] = any(base64.b64decode(x) == b"offer of " + n.encode() for x in offers)
    out["organisation"] = forge(p, "repos/office-%s/bills" % n)[0] == 200 and any(o.get("username") == "office-" + n for o in forge(p, "user/orgs")[1] or [])
    me = next((x["id"] for x in js(ask("paperless", "/api/users/?page_size=100", basic(*admins()["paperless"]))[1]).get("results") or [] if x["username"] == p.name), None)
    docs = [paper(p, "documents/%d/" % i)[1] for i in things["docs"]]
    out["documents"] = len(docs) == 2 and all(d.get("id") and d.get("owner") == me for d in docs)
    i = things["ids"]
    out["their labels"] = all(d.get("tags") == [i["tags"]] and d.get("correspondent") == i["correspondents"] and d.get("document_type") == i["document_types"]
                              and d.get("storage_path") == i["storage_paths"] for d in docs)
    for k in i:
        out[k] = paper(p, "%s/%s/" % (k, i[k]))[0] == 200
    out["public link"] = ask("cloud", urllib.parse.urlsplit(things["link"]).path + "/download")[0] == 200
    out["share link"] = ask("paperless", "/share/" + things["slug"])[0] == 200
    return out


def offboarding(name, body=None):
    return call("POST", "/api/accounts/offboard/" + name, body or {})


def steps_of(name):
    """{step: (state, what it says)} while it is under way, else None."""
    status, got = offboarding(name)
    rec = (got or {}).get("record") if status == 200 else None
    return {s["key"]: (s["state"], s.get("error") or s.get("why") or "") for s in rec["steps"]} if rec else None


def leave(p, to, middle=None, limit=1500):
    """Offboard `p`, everything to `to`. `middle(step)` is called once for each app's step when it runs."""
    status, v = offboarding(p.name)
    take = {x["key"]: x for x in (v or {}).get("take") or [] if x["app"] in APPS}
    check(status == 200 and len(take) == 3 and all(to in [q[0] for q in x["people"]] for x in take.values()), "%s's page offers %s in every app: %s" % (
        p.name, to, "; ".join("%s: %s" % (x["title"], x["has"]) for x in take.values())), v)
    w, began = Watch(p), time.time()
    status, got = offboarding(p.name, {"rotate": [], "over": {k: to for k in take}})
    check(status == 200, "the offboarding of %s begins (%.1f s)" % (p.name, time.time() - began), got)
    seen, met, tries = set(), set(), 0
    while time.time() - began < limit:
        now = steps_of(p.name)
        for k, (state, why) in (now or {}).items():
            if (k, state) not in seen:
                seen.add((k, state))
                say("      %-20s %-8s %s" % (k, state, why[:150]))
            if middle and k.startswith("over:") and state == "running" and k not in met:
                met.add(k)
                middle(k)
            if state == "failed" and tries < 12:
                tries += 1
                time.sleep(10)
                say("      Retry of %s: %s" % (k, offboarding(p.name, {"key": k, "what": "retry"})[0]))
                seen.discard((k, "failed"))
        if now is None and seen or now and all(s in ("ok", "skipped") for s, _w in now.values()):
            break
        time.sleep(0.5)
    time.sleep(5)
    closed = w.end()
    check(len(closed) == len(WAYS) and not w.again, "%s is out everywhere, for good: %s" % (p.name, ", ".join("%s %.0f s" % (k, closed[k]) for k in WAYS if k in closed)),
          (closed, w.again))
    now = steps_of(p.name) or {}
    check(all(s in ("ok", "skipped") for s, _w in now.values()), "every step of it is done (%.0f s, %d retries)" % (time.time() - began, tries), now)


def arrived(to, things):
    got = has(to, things)
    check(all(got.values()), "%s has all of %s's: %s" % (to.name, things["name"], ", ".join(got)), [k for k, x in got.items() if not x])


def finished(name):
    """What is left by hand ticked off, so that the offboarding is over."""
    rec = (offboarding(name)[1] or {}).get("record") or {}
    for h in rec.get("hand") or []:
        if not h.get("done"):
            say("      by hand: %s: %s" % (h.get("title"), h.get("why")))
            offboarding(name, {"key": h["key"], "what": "done"})
    check(steps_of(name) is None, "the offboarding of %s is over" % name)


def forget(name, old):
    """This drill's own notes of `name` are of an account that is gone: kept under `old`."""
    for f in ("people.json", "ids.json", "keys.json"):
        d = read(f, {})
        if name in d:
            d[old] = d.pop(name)
            with open(os.path.join(ACC, f), "w") as fh:
                json.dump(d, fh)


@step
def offboard(*only):
    """Files, repositories and documents of somebody who leaves go to bert."""
    bert, cora = crew("bert", "cora")
    before = {a: users(a) for a in APPS}

    def one(name, middle=None):
        say("-- " + name)
        p = crew(name)[0]
        things = owns(p, cora)
        keep("things.json", **{name: things})
        leave(p, "bert", middle)
        arrived(bert, things)
        no_new_sign_in(p, "offboarded")
        finished(name)

    def stop(k):
        app = k[5:].partition("@")[0]
        on("medlar", "podman kill %s" % CONTAINER[app])
        say("      %s is killed while its things go over" % APPS[app])
        time.sleep(12)
        on("medlar", "podman start %s" % CONTAINER[app])

    def delete(k):
        if k.startswith("over:cloud"):
            s, status, out = accounts("delete", "emil")
            say("      emil's account is deleted by hand: %s %s" % (status, (out or {}).get("error") or ""))

    def another(k):
        if k.startswith("over:cloud"):
            s, status, out = accounts("delete", "fred")
            account_id("fred")
            forget("fred", "fred-before")
            person("fred", "Fred the Second")
            say("      fred's account is deleted (%s) and another person has the name now" % status)

    def replaced(k):
        """Nextcloud is off before it gives anything; then another person has the name, and files of their own there, before the Retry."""
        if not k.startswith("over:cloud"):
            return
        on("medlar", "podman kill %s" % CONTAINER["cloud"])
        wait(lambda: (steps_of("greta") or {}).get(k, ("",))[0] in ("failed", "ok"), 120, 0.3)
        check(steps_of("greta")[k][0] == "failed", "Nextcloud is off before it gives anything of greta's", steps_of("greta")[k])
        accounts("delete", "greta")
        forget("greta", "greta-before")
        person("greta", "Greta the Second")
        on("medlar", "podman start %s" % CONTAINER["cloud"])
        wait(lambda: ask("cloud", "/status.php")[0] == 200, 300, 2)
        new = Person("greta")
        new.desk = "greta-the-second"           # (a computer of their own: the first one's still tries her old password)
        check(new.signs_in("cloud")[0], "the other greta signs in to Nextcloud")
        rc, out = occ("user:auth-tokens:add", "-n", account_id("greta"), "--name", "laptop")
        new.keys = {"cloud": next((x for x in out.split() if re.fullmatch(r"[A-Za-z0-9]{40,}", x)), "")}
        mine = lambda: dav(new, "files/%s/mine.txt" % account_id("greta"))      # noqa: E731
        check(dav(new, "files/%s/mine.txt" % account_id("greta"), "PUT", b"of the second greta")[0] in (201, 204), "and has a file there")
        theirs.append(mine)

    theirs = []
    cases = {"anna": None, "dora": stop, "emil": delete, "fred": another, "greta": replaced}
    for name in only or cases:              # (any other name: one more person, in one go)
        one(name, cases.get(name))
    for mine in theirs:
        got = mine()
        check(got == (200, "of the second greta"), "the other greta has the file still, after the Retry", got)
    if not only or "fred" in only:
        row = next((x for x in (call("GET", "/api/accounts")[1] or {}).get("people") or [] if x.get("name") == "fred"), {})
        check(row and not row.get("off"), "the other fred's account is active", row)
        p = Person("fred")
        for app in APPS:
            ok, what = p.signs_in(app)
            say("      the other fred at %s: %s (%s)" % (APPS[app], "in" if ok else "refused", what[:140]))
            if app != "git":                    # (Forgejo keeps the name for the first one: docs/accounts.md)
                check(ok, "the other fred signs in to %s" % APPS[app], what)
    after = {a: users(a) for a in APPS}
    check(all(after[a].get(u) == x for a in APPS for u, x in before[a].items() if ((x[0] or u).split() or [u])[0].lower() in ("bert", "cora", "mira", "admin", "kiwi")),
          "nobody else's user changed in any app", (before, after))


# ---- two Forgejos, one accounts app --------------------------------------------------------------------------------------------------------------
def modules_of(host):
    """The modules ticked in this machine's settings, and the field they are in."""
    groups = (call("GET", "/api/settings?host=" + host)[1] or {}).get("groups") or []
    f = next(f for g in groups for f in g.get("fields") or [] if f.get("name", "").endswith("modules") and isinstance(f.get("value"), list))
    return f["name"], f["value"]


def set_apps(host, add=(), drop=(), **more):
    """Tick or untick apps in the machine's settings (`more`: node.git's settings with them), and apply it: (ok, log, seconds)."""
    name, now = modules_of(host)
    values = dict({name: [m for m in now if m not in drop] + [m for m in add if m not in now]}, **{"node.git." + k: v for k, v in more.items()})
    status, out = call("POST", "/api/settings", {"host": host, "values": values, "apply": False})
    if status != 200:
        return False, "settings (%s): %s" % (status, out), 0
    return job("apply", [host])


def both(what, cora, machines=("medlar", "sloe")):
    for m in machines:
        began = time.time()
        ok, said = cora.signs_in("git", m)
        check(ok, "%s: cora signs in to Forgejo on %s by her account (%.1f s)" % (what, m, time.time() - began), said)


def clients(differ=False):
    """The client each Forgejo signs in with at the accounts, from its own database. `differ`: two, and not the same one."""
    ask_ = ("python3 -c \"import json, sqlite3; print(' '.join(json.loads(r[0])['ClientID'] for r in sqlite3.connect('file:/home/user/docker/kn-git/data/data/gitea.db?mode=ro', uri=True)"
            ".execute('select cfg from login_source')))\" 2>/dev/null")
    got = {m: on(m, "podman ps --format '{{.Names}}' | grep -qx kn-git && " + ask_)[1].strip() for m in ("medlar", "sloe")}
    say("      sign-in clients: " + "; ".join("%s: %s" % (m, c or "none") for m, c in got.items()))
    if differ:
        check(all(got.values()) and len(set(got.values())) == 2, "the two have a sign-in of their own each", got)


STORE = "store.%s" % DOM


def store():
    """A backup server outside the network, on ctl: a move carries an app's data through the backups, and Kiwi's own backup server needs the VPN of a
    master. restic's REST server as its image has it, with a certificate of this network's CA."""
    at = "https://%s:8443" % STORE
    if subprocess.run(["systemctl", "is-active", "-q", "acc-store"]).returncode:
        on("sloe", "podman pull -q docker.io/restic/rest-server:0.15.0 && c=$(podman create docker.io/restic/rest-server:0.15.0) && "
                   "podman cp $c:/usr/bin/rest-server /home/core/rest-server && podman rm $c && podman rmi docker.io/restic/rest-server:0.15.0; chmod 644 /home/core/rest-server")
        r = subprocess.run(["bash", "-c", """set -e; umask 077; mkdir -p /root/store/data; cd /root/store
scp -q -i /root/acc/net/secrets/admin_ed25519 -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new core@%s:rest-server rest-server; chmod 700 rest-server
openssl req -new -newkey rsa:2048 -nodes -keyout key.pem -out csr.pem -subj /CN=%s 2>/dev/null
printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' > ext
openssl x509 -req -in csr.pem -CA /root/acc/net/secrets/ca/kiwiCA.pem -CAkey /root/acc/net/secrets/ca/kiwiCA.key -set_serial 0x$(openssl rand -hex 8) -days 90 -extfile ext -out cert.pem 2>/dev/null
systemd-run -q --unit acc-store /root/store/rest-server --path /root/store/data --listen :8443 --no-auth --tls --tls-cert /root/store/cert.pem --tls-key /root/store/key.pem
""" % (IP["sloe"], STORE, STORE)], capture_output=True, text=True)
        check(r.returncode == 0, "a backup server outside the network", r.stderr[-400:])
    for m in ("medlar", "sloe"):
        on(m, "grep -q %s /etc/hosts || echo '%s %s' >> /etc/hosts" % (STORE, IP["ctl"], STORE))
        name, now = modules_of(m)
        if "backup" not in now:
            status, out = call("POST", "/api/settings", {"host": m, "values": {name: now + ["backup"], "node.backup.servers": [at]}, "apply": False})
            ok, text, took = job("apply", [m]) if status == 200 else (False, out, 0)
            check(ok, "%s has the backup app (%.0f s)" % (m, took), str(text)[-1200:])


@step
def move():
    """Forgejo moves to sloe, and a second one is installed on medlar."""
    store()
    cora = Person("cora")

    def new_on_medlar(name, what):
        """Installed there with this name, and connected to the accounts."""
        ok, text, took = set_apps("medlar", add=["git"], git_hostname=name)
        check(ok, "%s is installed on medlar as %s (%.0f s)" % (what, name, took), text[-1500:])
        _s, status, out = accounts("connect", "medlar", note="git")
        check(status == 200, "Enable single sign-on for it", out)
        ok, text, took = job("apply", ["medlar"])
        runs_at("medlar", name)
        return check(ok, "medlar is applied (%.0f s)" % took, text[-1500:])

    def moves(a, b):
        name = host_of("git", a)
        ok, text, took = job("move", [a, b], module="git")
        check(ok, "the Forgejo %s moves from %s to %s (%.0f s)" % (name, a, b, took), text[-1500:])
        runs_at(b, name)
        return ok

    def repositories(machine):
        """What the Forgejo there has of cora's, by her session (the data came along, or is another one's)."""
        cora.signs_in("git", machine)
        return sorted(set(re.findall(r'href="/cora/([A-Za-z0-9_.-]+)"', cora.b["git"].open("https://%s/cora?tab=repositories" % host_of("git", machine))[1])))

    first, second = "git.medlar." + DOM, "forge.medlar." + DOM
    if "git" not in modules_of("medlar")[1]:
        new_on_medlar(first, "the first Forgejo")
    both("before", cora, ("medlar",))
    f = cora.b["git"]
    page = f.open("https://%s/repo/create" % first)[1]
    form = next((x for x in Form(page).forms if "repo_name" in x["fields"]), None)
    if form and "moves-along" not in repositories("medlar"):
        f.submit(form, repo_name="moves-along")
    check("moves-along" in repositories("medlar"), "cora has a repository there")
    if not moves("medlar", "sloe"):
        return
    both("moved", cora, ("sloe",))
    check("moves-along" in repositories("sloe"), "and her repository came along")
    new_on_medlar(second, "another Forgejo")
    clients(True)
    both("two Forgejos", cora)
    ok, text, took = set_apps("sloe", drop=["git"])
    check(ok, "the moved one is removed from sloe (%.0f s)" % took, text[-1500:])
    clients()
    both("the moved one removed", cora, ("medlar",))
    if not moves("medlar", "sloe"):
        return
    both("the second one moved", cora, ("sloe",))
    new_on_medlar(first, "a third Forgejo")
    clients(True)
    both("two Forgejos again", cora)
    ok, text, took = set_apps("medlar", drop=["git"])
    check(ok, "the newer one is removed from medlar (%.0f s)" % took, text[-1500:])
    clients()
    both("the newer one removed", cora, ("sloe",))
    if moves("sloe", "medlar"):
        both("back on medlar", cora, ("medlar",))


# ---- the network backup and a join -----------------------------------------------------------------------------------------------------------------
def joins(name):
    """A new controller joins, as Kiwi Server does it: (seconds until POST /api/join answered, seconds in all), or why not."""
    out = kiwi("control invite", "--person", "mira", who="raw")
    link = re.search(r"https?://\S+#\S+", out)
    if not link:
        return None, "no invite"
    api()
    from kiwiserver import controlsync
    took, real = [], controlsync.Api.call

    def timed(self, method, path, *a, **k):
        began = time.time()
        try:
            return real(self, method, path, *a, **k)
        finally:
            if path == "/api/join":
                took.append(time.time() - began)

    def go():
        controlsync.Api.call = timed
        began = time.time()
        try:
            os.makedirs("/root/%s/net" % name, mode=0o700)          # (each a computer of its own)
            os.makedirs("/run/acc-" + name, mode=0o700, exist_ok=True)
            os.environ.update(KIWI_KEYRING="/root/keyring-" + name, XDG_RUNTIME_DIR="/run/acc-" + name)
            controlsync.join("/root/%s/net" % name, link.group(0), name, key_file="/root/%s/key" % name)
            return (took or [None])[0], time.time() - began
        except Exception as e:          # noqa: BLE001
            return (took or [None])[0], "%.1f s, then: %s" % (time.time() - began, str(e)[:300])
        finally:
            controlsync.Api.call = real
    return go


@step
def backup(n="3"):
    """How long a join waits while the network backup goes to both machines."""
    stamp = time.strftime("%H%M%S")

    def line(what, got):
        sec, whole = got
        check(isinstance(whole, float), "%s: the join is answered after %s s, done after %s" % (what, "%.1f" % sec if sec is not None else "-", "%.1f s" % whole if isinstance(whole, float) else whole), got)
    for i in range(int(n)):
        line("nothing else under way", joins("quiet%s%d" % (stamp, i))())
    ok, text, took = job("backup")
    check(ok, "a network backup to both machines alone (%.1f s)" % took, text[-800:])
    for i in range(int(n)):
        go = joins("busy%s%d" % (stamp, i))
        status, out = call("POST", "/api/jobs", {"action": "backup", "hosts": []})
        time.sleep(0.3)
        began = time.time()
        got = go()
        ok, text = job_end(out["job"])
        line("during a network backup", got)
        check(ok, "the backup itself went through (%.1f s)" % (time.time() - began), text[-600:])
    # sloe is silent for SSH for two minutes, as a machine that is switched off
    on("sloe", "systemd-run --quiet --on-active=100 nft delete table inet kiwi_drill; nft -f -", data=
       b"table inet kiwi_drill {\n chain in {\n  type filter hook input priority -300; policy accept;\n  ip saddr %s tcp dport 22 drop\n }\n}\n" % IP["medlar"].encode())
    check("drop" in on("sloe", "nft list table inet kiwi_drill")[1], "sloe is silent for the control node")
    go = joins("off%s" % stamp)
    status, out = call("POST", "/api/jobs", {"action": "backup", "hosts": []})
    time.sleep(0.3)
    got = go()
    line("during a network backup with sloe silent", got)
    ok, text = job_end(out["job"])
    say("      that backup: %s: %s" % ("ok" if ok else "failed", text.strip().splitlines()[-1][:200] if text.strip() else ""))
    on("sloe", "nft delete table inet kiwi_drill 2>/dev/null; true")


# ---- reset links ------------------------------------------------------------------------------------------------------------------------------------
def audit(n=40):
    """The newest lines of the control node's audit log."""
    return [js(x) for x in on("medlar", "podman exec kn-control tail -n %d /fleet/control/audit.jsonl" % n)[1].splitlines()]


def control_page(user="mira"):
    """A browser logged in at the control page with the network password, or None."""
    b = Browser(user)
    at = "https://control." + DOM
    b.open(at + "/login")
    b.open(at + "/login", {"password": read("net.json")["pw"]}, {"Origin": at, "Referer": at + "/login"})
    return b if b.open(at + "/accounts")[0] == 200 and "Log in" not in b.page[:3000] else None


@step
def reset():
    """A reset link for bert, by a controller and on the page, with and without telling him."""
    bert = Person("bert")
    _s, status, out = accounts("role", "bert", note="operator")
    check(status == 200, "bert is an operator: a controller needs a role", out)
    controller("bertpc", "bert")
    time.sleep(3)
    ways = []

    def notices():
        """What bert's controller hears, as Kiwi Server asks (control joins) and as the phone app does with its watch token: the same."""
        api("bertpc")
        from kiwiserver import controlsync
        pc = [x.get("text") for x in controlsync.joins_api("/root/bertpc/net").get("odd") or []]
        token = (call("POST", "/api/watch", {}, name="bertpc")[1] or {}).get("token") or ""
        phone = [x.get("text") for x in (js(Browser("bert").open("https://control.%s/api/watch" % DOM, head={"Authorization": "Bearer " + token})[1]) or {}).get("odd") or []]
        if [x for x in phone if "reset link" in x] != [x for x in pc if "reset link" in x]:
            say("      NOT the same: %s, %s" % (pc, phone))
        return [x for x in pc if "reset link" in x]

    def one(way, tell, make):
        was = len(notices())
        link, more = make(tell)
        check(link, "%s, Tell the person %s: a link" % (way, "on" if tell else "off"), more)
        now = notices()
        check(len(now) - was == (1 if tell else 0), "bert's controller hears %s" % (("%r" % (now or [""])[0]) if tell else "nothing of it"), now)
        line = next((x for x in reversed(audit()) if x.get("what") == "accounts: link"), {})
        check(line.get("name") == "bert" and line.get("told") is bool(tell), "the audit log: %s" % {k: line.get(k) for k in ("user", "person", "what", "name", "told")}, line)
        check(link and link not in json.dumps(audit()), "the link itself is not in the audit log")
        ways.append(link)

    def by_controller(tell):
        _s, status, out = accounts("link", "bert", tell=tell)
        return ((out or {}).get("shown") or {}).get("value"), {k: v for k, v in (out or {}).items() if k != "shown"}

    def by_page(tell):
        b = control_page()
        if not b:
            return None, "the control page did not take the network password"
        at = "https://control." + DOM
        got = js(b.open(at + "/accounts/link/bert")[1])         # (what the page's script reads: the form and where it goes)
        act = (got.get("acts") or {}).get("account-link-make:bert")
        if not act:
            return None, "no form: " + b.page[:300]
        fields = dict(act["fields"], csrf=(js(b.open(at + "/api/me")[1]) or {}).get("csrf") or "", **({"tell": "1"} if tell else {}))
        page = b.open(at + act["post"], fields)[1]
        link = re.search(r"https://%s/ui/reset\?token=[A-Za-z0-9-]+" % re.escape(ID_HOST), html.unescape(page).replace("\\/", "/"))
        return link and link.group(0), re.sub(r"token=[A-Za-z0-9-]+", "token=(hidden)", page)[:400]
    for tell in (True, False):
        one("a controller", tell, by_controller)
        one("the page", tell, by_page)
    pw = secrets.token_urlsafe(18)
    try:
        credentials(ways[-1], pw)
        ok = True
    except (urllib.error.HTTPError, OSError) as e:
        ok = repr(e)
    check(ok is True, "bert sets a new password with the last link", ok)
    old = bert.pw
    check(not bert.signs_in("cloud")[0], "his old password is refused")
    keep("people.json", bert=pw)
    bert.pw = pw
    took = wait(lambda: bert.signs_in("cloud")[0], 60, 2)          # (Kanidm takes nothing for a moment after a wrong one)
    check(took is not None and old != pw, "the new one signs in (%.0f s after the wrong one)" % (took or -1))
    accounts("role", "bert", note="none")


# ---- accounts from outside ------------------------------------------------------------------------------------------------------------------------------
def scim(token, method, path, body=None):
    b = Browser()
    status, text = b.open("https://control.%s/scim/v2%s" % (DOM, path), json.dumps(body).encode() if body is not None else None,
                          {"Authorization": "Bearer " + token, "Content-Type": "application/scim+json"}, method)
    return status, js(text)


def roles():
    """What the Accounts page says of each account: {name: entry}."""
    return {p["name"]: p for p in (call("GET", "/api/accounts")[1] or {}).get("people") or []}


@step
def import_():
    """Five people from a CSV file, one of them disabled, and one round of SCIM."""
    hugo = Person("hugo")
    hugo.everywhere()
    hugo.keys = keys(hugo)
    accounts("disable", "hugo")
    quiet()
    new = ["ivy", "jon", "kim", "lea"]
    text = "name,display name,groups\n" + "".join("%s,%s Example,\n" % (n, n.title()) for n in new) + "hugo,Hugo Example,admins\n"
    began = time.time()
    status, out = call("POST", "/api/accounts", {"op": "import", "csv": text})
    got = {x.get("name"): x for x in (out or {}).get("people") or []} if isinstance((out or {}).get("people"), list) else {}
    check(status == 200 and set(new) <= set(got), "the CSV import of five people (%.0f s)" % (time.time() - began), (status, sorted(got), (out or {}).get("error")))
    rows = roles()
    check(rows.get("hugo", {}).get("off"), "hugo, who is disabled, stays so", rows.get("hugo"))
    check(not rows.get("hugo", {}).get("admin") or rows["hugo"]["off"], "the import put him into admins: %s" % {k: rows.get("hugo", {}).get(k) for k in ("off", "admin", "role")})
    quiet()
    now = hugo.now()
    check(all(x != 200 for x in now.values()), "nothing of hugo's opens an app", now)
    no_new_sign_in(hugo, "disabled, then in the import")
    for n in new:
        link = (got.get(n) or {}).get("link") or ""
        if link:
            pw = secrets.token_urlsafe(18)
            credentials(link, pw)
            keep("people.json", **{n: pw})
    ivy = Person("ivy")
    ivy.keys = {}
    check(not ivy.everywhere(), "ivy, who is new, signs in to every app")

    token = (call("POST", "/api/scim/token", {})[1] or {}).get("token")
    check(token, "a SCIM token is made")
    user = {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"]}
    patch = lambda *ops: {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": list(ops)}        # noqa: E731
    try:
        status, got = scim(token, "POST", "/Users", dict(user, userName="nora", active=True, displayName="Nora Example", emails=[{"primary": True, "type": "work", "value": "nora@example.org"}]))
        check(status == 201, "SCIM makes nora", (status, got))
        link = (accounts("link", "nora", tell=False)[2].get("shown") or {}).get("value")
        pw = secrets.token_urlsafe(18)
        credentials(link, pw)
        keep("people.json", nora=pw)
        nora = Person("nora")
        check(not nora.everywhere(), "nora signs in to every app")
        nora.keys = keys(nora)
        def press():
            began = time.time()
            status, got = scim(token, "PATCH", "/Users/nora", patch({"op": "Replace", "path": "active", "value": "False"}))
            check(status in (200, 204), "SCIM disables her, as Entra ID writes it (%.1f s)" % (time.time() - began), (status, got))
        out_everywhere(nora, "disabled by SCIM", press)
        no_new_sign_in(nora, "disabled by SCIM")
        status, got = scim(token, "PATCH", "/Users/nora", patch({"op": "replace", "value": {"active": True}}))
        check(status in (200, 204), "SCIM enables her", (status, got))
        got, silent = back(nora)
        check(all(isinstance(x, float) for x in got.values()), "each app has her back: %s" % {k: isinstance(x, float) and round(x, 1) for k, x in got.items()}, (got, access()))
        status, got = scim(token, "PATCH", "/Groups/tech", patch({"op": "add", "path": "members", "value": [{"value": "nora"}]}))
        check(status in (200, 204) and any(m.get("value") == "nora" for m in scim(token, "GET", "/Groups/tech")[1].get("members") or []), "SCIM puts her into tech", (status, got))
        status, got = scim(token, "PATCH", "/Users/mira", patch({"op": "replace", "path": "active", "value": False}))
        check(status == 400, "SCIM may not disable the last admin", (status, got))
        nora.everywhere()
        keep("keys.json", nora={})
        nora.keys = keys(nora)

        def press():
            status, got = scim(token, "DELETE", "/Users/nora")
            check(status == 204, "SCIM deletes her", (status, got))
        out_everywhere(nora, "deleted by SCIM", press)
        check(scim("wrong", "GET", "/Users")[0] == 401, "a wrong token is refused")
    finally:
        check((call("DELETE", "/api/scim/token")[1] or {}).get("dropped") is True, "the SCIM token is withdrawn")


STEPS["import"] = STEPS.pop("import_")



# ---- Use accounts ----------------------------------------------------------------------------------------------------------------------------------
def with_code(name):
    """This account gets a new password and a code from an authenticator app."""
    link = (accounts("link", name, tell=False)[2].get("shown") or {}).get("value")
    pw = secrets.token_urlsafe(18)
    keep("totp.json", **{name: credentials(link, pw, True)})
    keep("people.json", **{name: pw})


def account_page(name):
    """A browser of this person's, logged in at the control page by their account."""
    b = Browser(name)
    b.open("https://control.%s/login/account" % DOM)
    steps = b.give(read("people.json")[name])
    return b, steps


@step
def admin():
    """An admin made on the command line, and Use accounts at once (the last step: no password opens the network afterwards)."""
    kiwi("accounts", "member", "admins", "cora", "off")     # (of a run before)
    with_code("mira")
    person("cora")
    with_code("cora")
    groups = (call("GET", "/api/settings?host=medlar")[1] or {}).get("groups") or []
    field = next(f["name"] for g in groups for f in g.get("fields") or [] if f.get("name", "").endswith("accounts.second_factor"))
    status, out = call("POST", "/api/settings", {"host": "medlar", "values": {field: "yes"}, "apply": False})
    check(status == 200, "Require 2FA is on", out)
    open(ACC + "/2fa", "w").close()
    ok, text, took = job("apply", ["medlar"])
    check(ok, "medlar is applied (%.0f s)" % took, text[-1500:])
    b, steps = account_page("mira")
    at = "https://control.%s/api/controllers/accounts" % DOM
    status, got = b.open(at)[0], js(b.page)
    check(status == 200, "mira is at the control page by her account (%s)" % ", ".join(steps), b.page[:300])

    def rows():
        return {r["key"]: (r["state"], r["line"]) for r in (js(b.open(at)[1]) or {}).get("checks") or []}
    wait(lambda: rows().get("factor", ("checking",))[0] != "checking", 60)
    check(rows().get("factor", ("",))[0] == "ok", "one admin: the second factor's line is fine", rows())
    say("      the page's checks before: %s" % rows())
    key = read("net.json").get("recovery") or ""
    if not key:                         # (a network this drill made before it kept the first one)
        key = kiwi("secrets recovery", "--make", who="raw").strip()
        rc, out = kiwi("secrets recovery", "--key-stdin", data="%s\n%s\n" % (key, read("net.json")["pw"]))
        if check(rc == 0, "a new recovery key", out[-400:]):
            keep("net.json", recovery=key)
    csrf = (js(b.open(at)[1]) or {}).get("csrf") or ""
    rc, out = kiwi("accounts", "member", "admins", "cora", "on")
    check(rc == 0, "cora is made an admin on the command line", out[-400:])
    began = time.time()
    line = rows().get("factor", ("", ""))
    check(line[0] == "ok" and "Check the admins" not in line[1], "the page asks at once for no check of the admins (%.1f s)" % (time.time() - began), line)
    began = time.time()
    status, text = b.open(at, json.dumps({"mode": "accounts", "recovery": key}).encode(),
                          {"Content-Type": "application/json", "X-Kiwi-Csrf": csrf, "Origin": "https://control." + DOM}, "POST")
    got = js(text)
    check(status == 202 and got.get("job"), "Use accounts is taken", (status, got.get("error"), got.get("missing")))
    if got.get("job"):
        end = wait(lambda: (js(b.open(at)[1]) or {}).get("mode") == "accounts", 180)
        check(end is not None, "the network uses accounts (%.0f s)" % (time.time() - began), job_end(got["job"], 20)[1][-600:])
        b, steps = account_page("cora")
        check(js(b.open("https://control.%s/api/me" % DOM)[1]).get("role") == "admin", "cora is an admin at the control page (%s)" % ", ".join(steps), b.page[:300])


@step
def page():
    """A disabled person at the control page and with a controller (after `reset` and `admin`: cora is an admin, bertpc is bert's controller)."""
    me = "https://control.%s/api/me" % DOM
    accounts("role", "bert", note="operator")
    b, steps = account_page("cora")
    check(b.open(me)[0] == 200, "cora is at the control page (%s)" % ", ".join(steps), b.page[:200])
    check(wait(lambda: (call("GET", "/api/me", name="bertpc")[1] or {}).get("role") == "operator", 60, 2) is not None, "bert's controller is in")
    for who, ask_ in (("cora", lambda: b.open(me)[0]), ("bert", lambda: call("GET", "/api/status", name="bertpc")[0])):
        began = time.time()
        _s, status, out = accounts("disable", who)
        check(status == 200, "Disable %s" % who, out)
        took = wait(lambda: ask_() in (401, 403), 60, 0.5)
        check(took is not None, "%s is refused %.1f s after the click" % (who, time.time() - began), ask_())
    time.sleep(70)
    check(b.open(me)[0] in (401, 403), "cora's session stays closed", b.page[:200])
    fresh, steps = account_page("cora")
    check(fresh.open(me)[0] != 200, "a new login of cora's is refused (%s)" % ", ".join(steps), fresh.page[:200])
    try:
        api("bertpc", True)
        status = call("GET", "/api/status", name="bertpc")[0]
    except Exception as e:                          # noqa: BLE001 (refused at the hello already)
        status = str(e)[:160]
    check(status != 200, "bert's controller stays out: %s" % status)
    for who in ("cora", "bert"):
        check(accounts("enable", who)[1] == 200, "Enable %s" % who)
    back, steps = account_page("cora")
    check(wait(lambda: back.open(me)[0] == 200 or account_page("cora")[0].open(me)[0] == 200, 120, 5) is not None, "cora is back at the control page")
    api("bertpc", True)
    check(wait(lambda: call("GET", "/api/status", name="bertpc")[0] == 200, 60, 2) is not None, "bert's controller is back")


def main(argv):
    if argv[:1] == ["inside"]:
        os.umask(0o077)
        known = {**STEPS, "network": network, "code": control_code}
        what = argv[1]
        known[what](*argv[2:])
    elif argv[:1] == ["on"] and len(argv) > 2:
        cmd = " ".join(argv[2:])
        rc, out = ctl(cmd if argv[1] == "ctl" else "ssh -o BatchMode=yes -o LogLevel=ERROR -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/root/acc/known "
                      "-o IdentitiesOnly=yes -i /root/acc/net/secrets/admin_ed25519 core@%s %s" % ("%s.%d" % (NET, VMS[argv[1]][0]), shlex.quote("sudo bash -c " + shlex.quote(cmd))))
        print(out)
        return rc
    elif argv == ["up"]:
        up()
    elif argv == ["code"]:
        code()
    elif argv == ["off"]:
        power("shutdown")
    elif argv == ["start"]:
        power("start")
    elif argv == ["down"]:
        down()
    elif argv == ["all"]:
        for name in STEPS:
            say("---- " + name)
            inside(name)
    elif argv and argv[0] in STEPS:
        inside(*argv)
    else:
        raise SystemExit(__doc__)
    if fails:
        say("%d FAILED: %s" % (len(fails), "; ".join(fails))[:3000])
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
