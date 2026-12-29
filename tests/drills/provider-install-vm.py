#!/usr/bin/env python3
"""An install at a hosting provider without a drive for the ISO (docs/design/provider-install.md), without a provider: one VM in the
lab, and beside it a stand-in of the company's API that really erases and starts it.

    provider-install-vm.py standin hetzner|aws PORT          on the VM host (virsh, qemu-img, xorriso), as root
    provider-install-vm.py drill hetzner|aws PORT DIR [WITH]  where kiwi-server's tools are, in the VM host's network

hetzner: Debian's cloud image and a script for cloud-init. aws: Fedora's CoreOS image and Ignition. The plug-ins are the released
ones. The network is a throwaway of one master, installed, set up as the app does it (next --set-up), restarted and unlocked.
WITH, any of: `ucore` (that system; SIZE=15G for the stand-in); `other` (after the install another server takes the address: nothing may
be sent there); `cut` (the first set-up is killed in the middle of the volume key and again before its clean-up); `off` (restarted before
its first set-up). One PASS or FAIL line per check."""
import base64
import http.server
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(os.path.dirname(HERE))
LAB = "/mnt/nvme_2tb/share/virt"
VM, MAC, DISK = "h714", "52:54:00:07:14:01", LAB + "/h714"
TOKEN = "lab-token-of-the-stand-in"
SIZE = os.environ.get("SIZE", "12G")            # the first apply writes the whole disk anew, so the file really gets this big


# ---- the VM ----
def virsh(*args, check=True):
    return subprocess.run(["virsh", *args], check=check, capture_output=True, text=True).stdout.strip()


def state():
    said = virsh("domstate", VM, check=False)
    return {"running": "on", "shut off": "off"}.get(said, said or "off")


def address():
    # (another system of the same VM can get another one: the newest lease)
    found = re.findall(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\s+%s\s+ipv4\s+([0-9.]+)/" % MAC, virsh("net-dhcp-leases", "default", check=False))
    return max(found)[1] if found else None


def erase(base, form, text):
    """What `rebuild` and a new root volume do: a disk from a stock image, and the user data where that image reads it."""
    os.makedirs(DISK, exist_ok=True)
    virsh("destroy", VM, check=False)
    virsh("undefine", VM, "--nvram", check=False)
    subprocess.run(["cp", "--reflink=auto", "%s/kiwi-lab/%s" % (LAB, base), DISK + "/disk.qcow2"], check=True)
    subprocess.run(["qemu-img", "resize", "-q", DISK + "/disk.qcow2", SIZE], check=True)
    more = []
    if form == "ignition":
        with open(DISK + "/config.ign", "w") as f:
            f.write(text)
        more = ["--sysinfo", "type=fwcfg,entry0.name=opt/com.coreos/config,entry0.file=%s/config.ign" % DISK]
    else:
        os.makedirs(DISK + "/seed", exist_ok=True)
        for name, body in (("user-data", text), ("meta-data", "instance-id: i-%d\nlocal-hostname: stock\n" % time.time())):
            with open("%s/seed/%s" % (DISK, name), "w") as f:
                f.write(body)
        subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", "-V", "cidata", "-J", "-r", "-o", DISK + "/seed.iso", DISK + "/seed"], check=True)
        more = ["--disk", DISK + "/seed.iso,device=cdrom"]
    subprocess.run(["virt-install", "--name", VM, "--memory", "4096", "--vcpus", "4", "--cpu", "host-passthrough", "--import",
                    "--osinfo", "generic", "--disk", DISK + "/disk.qcow2,bus=virtio", "--network", "network=default,model=virtio,mac=" + MAC,
                    "--graphics", "none", "--serial", "file,path=%s/console.log" % DISK, "--noautoconsole", *more],
                   check=True, capture_output=True)
    print(time.strftime("%H:%M:%S"), "erased with", base, flush=True)


def other(wanted):
    """Another server at the same address, with the same login and its own SSH host key; "" the one that was installed again."""
    if not wanted:
        for word in ("destroy", "undefine"):
            virsh(word, VM + "-other", check=False)
        return virsh("start", VM)
    at, d = address(), DISK + "/other"
    virsh("shutdown", VM)
    for _ in range(60):
        if state() == "off":
            break
        time.sleep(2)
    else:
        virsh("destroy", VM)
    os.makedirs(d, exist_ok=True)
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", LAB + "/kiwi-lab/debian-13.qcow2", d + "/disk.qcow2"], check=True)
    net = at.rpartition(".")[0]
    for name, body in (("user-data", "#!/bin/bash\nuseradd -m -s /bin/bash core; mkdir -p ~core/.ssh; echo '%s' > ~core/.ssh/authorized_keys\nchown -R core ~core; "
                                     "echo 'core ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/core\n" % wanted),
                       ("meta-data", "instance-id: other-%d\nlocal-hostname: other\n" % time.time()),
                       ("network-config", "version: 2\nethernets: { it: { match: { name: 'e*' }, addresses: [%s/24], gateway4: %s.1, nameservers: { addresses: [%s.1] } } }\n"
                        % (at, net, net))):
        with open("%s/%s" % (d, name), "w") as f:
            f.write(body)
    subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", "-V", "cidata", "-J", "-r", "-o", DISK + "/other.iso", d + "/user-data", d + "/meta-data",
                    d + "/network-config"], check=True)
    subprocess.run(["virt-install", "--name", VM + "-other", "--memory", "1024", "--vcpus", "1", "--import", "--osinfo", "generic", "--disk", d + "/disk.qcow2,bus=virtio",
                    "--network", "network=default,model=virtio", "--graphics", "none", "--noautoconsole", "--disk", DISK + "/other.iso,device=cdrom"],
                   check=True, capture_output=True)


def gone():
    for vm in (VM + "-other", VM):
        virsh("destroy", vm, check=False)
        virsh("undefine", vm, "--nvram", check=False)
    subprocess.run(["rm", "-rf", DISK], check=True)


# ---- the stand-ins ----
class Hetzner(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def row(self):
        return {"id": 7, "name": "lab", "status": {"on": "running", "off": "off"}.get(state(), "stopping"), "created": "2026-12-29",
                "server_type": {"name": "cx23", "architecture": "x86", "memory": 4, "disk": 20}, "iso": None, "rescue_enabled": False,
                "public_net": {"ipv4": {"ip": address()}, "ipv6": None}, "private_net": [], "protection": {"rebuild": False}}

    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            return self.answer(401, {})
        path = self.path.partition("?")[0]
        if path == "/v1/servers":
            return self.answer(200, {"servers": [self.row()], "meta": {"pagination": {"page": 1, "next_page": None}}})
        if path == "/v1/servers/7":
            return self.answer(200, {"server": self.row()})
        busy = getattr(self.server, "work", None) and self.server.work.is_alive()
        return self.answer(200, {"action": {"id": 88, "status": "running" if busy else "success"}}) if path == "/v1/actions/88" else self.answer(404, {})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/lab/other":
            return self.answer(200, other(body["key"]) or {})
        what = self.path.removeprefix("/v1/servers/7/actions/")
        if what == "rebuild":
            assert body["image"] == "debian-13"
            # (answered at once and done in the background, as Hetzner does it: a slow disk is no broken connection)
            self.server.work = threading.Thread(target=erase, args=("debian-13.qcow2", "cloud-init", body["user_data"]))
            self.server.work.start()
        elif what in ("poweron", "shutdown", "poweroff"):
            virsh({"poweron": "start", "shutdown": "shutdown", "poweroff": "destroy"}[what], VM)
        else:
            return self.answer(404, {})
        self.answer(201, {"action": {"id": 88, "status": "running"}})


def amazon():
    """The stand-in of the plug-in's own tests, which checks every signature, with the VM behind it."""
    sys.path.insert(0, os.path.join(SRC, "providers.src"))
    from tests import test_aws, test_reinstall

    class Handler(test_reinstall.TestAWS.handler):
        def do_POST(self):
            if self.path != "/lab/other":
                return super().do_POST()
            other(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["key"])
            Hetzner.answer(self, 200, {})

        def respond(self, raw):
            s, params = self.server, dict(urllib.parse.parse_qsl(raw.decode()))
            action = params["Action"]
            if action == "StopInstances":
                virsh("destroy", VM, check=False)
            elif action == "StartInstances" and state() == "off":
                virsh("start", VM, check=False)
            elif action == "CreateReplaceRootVolumeTask":
                erase("fcos.qcow2", "ignition", base64.b64decode(s.modified[1]).decode())
            s.record["instanceState"]["name"] = {"on": "running", "off": "stopped"}.get(state(), "stopping")
            s.record["ipAddress"] = address() or "192.0.2.1"
            s.states.clear()
            super().respond(raw)

        def reply(self, status, data=b"", **headers):
            text = data if isinstance(data, str) else data.decode() if isinstance(data, bytes) else None
            super().reply(status, data if text is None else text.replace("<sizeInMiB>1024<", "<sizeInMiB>4096<"), **headers)

    def ready(s):
        s.record = dict(test_aws.instance(test_aws.SID, "lab"), instanceType="t4g.micro")
        s.record["networkInterfaceSet"] = [{"association": {"publicIp": "203.0.113.7", "ipOwnerId": "123456789012"}}]
        s.record["ipAddress"] = "192.0.2.1"
        s.instances, s.calls, s.paths, s.fail, s.failures, s.retry = [s.record], [], [], None, [], "0"
        s.status, s.session, s.error, s.bad, s.change = 400, test_aws.SESSION, None, None, None
        s.tasks, s.states, s.snap_states, s.snaps = [], [], [], []
        s.rented, s.lost, s.hidden, s.refused = set(), False, False, {}
        s.streams, s.known, s.shutdown_is, s.modified = [], True, "stop", None
    return Handler, ready


def standin(company, port):
    handler, ready = (Hetzner, lambda s: None) if company == "hetzner" else amazon()
    # the server a person rented: some system that runs already
    erase("debian-13.qcow2", "cloud-init", "#!/bin/sh\ntrue\n")
    s = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
    s.url = "http://127.0.0.1:%d" % port
    ready(s)
    for _ in range(90):         # (a company names a server's address from its first minute on; this one gets its own when it is up)
        if address():
            break
        time.sleep(2)
    print("ready", flush=True)
    s.serve_forever()


# ---- the drill ----
fails = []


def check(ok, what):
    print(time.strftime("%H:%M:%S"), "PASS" if ok else "FAIL", what, flush=True)
    if not ok:
        fails.append(what)
    return ok


def surroundings(work):
    return dict(os.environ, KIWI_SERVER_HOME=SRC, KIWI_MEDIA_DIR=work + "/media", XDG_CACHE_HOME=os.path.dirname(work) + "/cache", HOME=work,
                PYTHONDONTWRITEBYTECODE="1", PYTHONUNBUFFERED="1")


def killed_at(work, words, after, *args):
    """The command, killed with everything it started `after` seconds after it said the words."""
    p = subprocess.Popen([SRC + "/bin/kiwi-server", *args], env=dict(surroundings(work), KIWI_SSH_REUSE="0"), text=True, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, start_new_session=True)
    seen = False
    for line in p.stdout:
        print("    " + line.rstrip(), flush=True)
        if words in line:
            time.sleep(after)
            os.killpg(p.pid, signal.SIGKILL)
            seen = True
            break
    p.wait()
    return seen


def kiwi(work, *args, quiet=False, timeout=3600, stdin=None):
    env = surroundings(work)
    r = subprocess.run([SRC + "/bin/kiwi-server", *args], env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=timeout, input=stdin)
    with open(work + "/log", "a") as f:
        f.write("$ kiwi-server %s\n%s\n" % (" ".join(args), r.stdout))
    if not quiet or r.returncode:
        print("    " + "\n    ".join(r.stdout.strip().splitlines()[-14:]), flush=True)
    return r


def drill(company, port, work, more):
    import urllib.request
    import yaml
    os.makedirs(work)
    fleet, api = work + "/net/fleet.yaml", "http://127.0.0.1:%d" % port
    if company == "aws":
        sys.path.insert(0, os.path.join(SRC, "providers.src"))
        from tests import test_aws
        sid, login = test_aws.SID, test_aws.LOGIN
    else:
        sid, login = "7", {"token": TOKEN}
    answers = {"domain": "example.test", "timezone": "UTC", "keyboard": "us", "locale": "en_US.UTF-8", "master_where": company,
               "provider_server": sid, "master_address": "master.example.org", "master_name": "quince", "exit": "direct",
               "lan_subnet": "192.168.77.0/24", "lan_gateway": "192.168.77.1", "nodes": []}
    with open(work + "/answers.json", "w") as f:
        json.dump(answers, f)
    r = kiwi(work, "init", fleet, "--answers", work + "/answers.json", "--no-store", quiet=True)
    if not check(r.returncode == 0, "a network of one master, rented at " + company):
        return
    with open(fleet) as f:
        data = yaml.safe_load(f)
    h = data["hosts"]["quince"]
    h.setdefault("coreos", {})["console"] = "ttyS0,115200n8"         # (what it says ends in console.log on the VM host)
    with open(fleet, "w") as f:
        yaml.safe_dump(data, f, sort_keys=False)
    check(h["target"] == "coreos" and h["unlock"].get("ssh") and "debian" not in h, "first-run setup writes CoreOS with Boot SSH for it")
    if "ucore" in more:
        h["target"] = "ucore"
        with open(fleet, "w") as f:
            yaml.safe_dump(data, f, sort_keys=False)
    with open(work + "/net/secrets/%s.token" % company, "w") as f:
        json.dump({"login": login, "at": int(time.time())}, f)
    r = kiwi(work, "build", fleet, "quince", quiet=True)
    if not check(r.returncode == 0, "its install media are made"):
        return
    t0 = time.time()
    r = kiwi(work, "vps", "install", fleet, "quince", "--yes", "--api", api)
    if not check(r.returncode == 0, "installed at the stand-in (%d s)" % (time.time() - t0)):
        return
    secrets = work + "/net/secrets/"
    where = re.findall(r"--ssh \S+@(\S+)", r.stdout)[-1]
    rec, known = json.load(open(secrets + "first-login/quince")), open(secrets + "known_hosts").read().splitlines()
    check(rec["stage"] == "proven" and rec["once"] and len(rec["keys"]) == 3
          and all("%s %s" % (a, k) in known for a in (where, "master.example.org") for k in rec["keys"]), "its proven SSH host keys are on record")
    once = open(secrets + "luks/quince.once").read().strip()

    def ssh(command, stdin=None, known=None):
        keys = [os.path.join(secrets, x) for x in os.listdir(secrets) if x.endswith(".pub") and "admin" in x]
        argv = ["ssh", "-q", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=" + ("accept-new" if known else "yes"),
                "-o", "UserKnownHostsFile=" + (known or secrets + "known_hosts"),
                "-o", "IdentitiesOnly=yes"] + [y for k in keys for y in ("-i", k[:-4])] + [data["defaults"].get("admin", {}).get("user", "core") + "@" + where, command]
        try:
            return subprocess.run(argv, input=stdin, text=True, capture_output=True, timeout=120)
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(argv, 255, "", "no answer")
    opens = "sudo cryptsetup open --test-passphrase --key-file=- /dev/disk/by-partlabel/root && echo opens"
    r = ssh("sudo cryptsetup status root | sed -n 's/^ *type: *//p'; sudo ls /boot/kiwi-install.key; cat /proc/cmdline; sudo cryptsetup luksDump /dev/disk/by-partlabel/root | grep -A9 'Digests:'")
    print("    " + r.stdout.replace("\n", "\n    "))
    before = re.findall(r"(?:[0-9a-f]{2} ){8,}", r.stdout)
    check("LUKS2" in r.stdout and "rd.luks.key=" in r.stdout, "its root is encrypted, and opens with the one-time password until the first apply")
    check("opens" in ssh(opens, once).stdout, "the one-time password opens the disk")

    set_up = ("next", fleet, "quince", "--set-up", "--yes", "--at", where)

    def answers(seconds=300):
        until = time.time() + seconds
        while time.time() < until:
            if ssh("true").returncode == 0:
                return True
            time.sleep(5)
        return False
    if "off" in more:
        ssh("sudo systemctl reboot")
        time.sleep(20)
        check(answers(600), "a restart before its first set-up needs nobody: the one-time password is on the boot partition")
    if "other" in more:
        public = open(next(os.path.join(secrets, x) for x in os.listdir(secrets) if x.endswith(".pub") and "admin" in x)).read().strip()

        def server(key):
            urllib.request.urlopen(urllib.request.Request(api + "/lab/other", json.dumps({"key": key}).encode(), method="POST"), timeout=300).read()

        def there(command):         # the drill's own login there, with a list of its own
            return ssh(command, known=work + "/other-hosts")
        server(public)
        until = time.time() + 300
        while time.time() < until and "other" not in there("hostname; cloud-init status --wait").stdout:
            time.sleep(5)
        check("other" in there("hostname").stdout, "another server has the address, with the same login")
        mine = there("sudo journalctl _COMM=sshd-session _COMM=sshd -o cat | grep -c '^Accepted'").stdout.strip()
        r = kiwi(work, *set_up)
        now = there("sudo journalctl _COMM=sshd-session _COMM=sshd -o cat | grep -c '^Accepted'; sudo ls -A /var/lib/kiwi-server 2>&1").stdout.split("\n")
        print("    logins there before and after:", mine, now, flush=True)
        check(r.returncode != 0 and "host key" in r.stdout and int(now[0]) == int(mine) + 1 and "No such file" in now[1],
              "Set up stops, and nobody but this drill logged in there")
        server("")
        check(answers(600), "the installed one is back at its address")
    if "cut" in more:
        check(killed_at(work, "new volume key", 12, *set_up), "killed in the middle of the new volume key")
        r = ssh("ps -C cryptsetup -o args=; sudo cryptsetup luksDump /dev/disk/by-partlabel/root | grep -iE 'reencrypt|requirements'; sudo ls /boot/kiwi-install.key")
        print("    " + r.stdout.replace("\n", "\n    "), flush=True)
        check("reencrypt" in r.stdout, "the disk is in the middle of it")
        check(killed_at(work, "the one-time LUKS password is replaced", 0, *set_up), "the next run takes it to its end; killed again, right after the password")
        r = ssh("sudo ls /boot/kiwi-install.key; rpm-ostree kargs")
        check("kiwi-install.key" in r.stdout.split("\n")[0] and "rd.luks.key=" in r.stdout and os.path.exists(secrets + "first-login/quince"),
              "the clean-up is still to do, and the record says so")
    r = kiwi(work, *set_up)
    check(r.returncode == 0, "set up as the app does it")
    if "ucore" in more:
        check("ucore" in ssh("rpm-ostree status --booted").stdout, "it runs uCore")
    check(not os.path.exists(secrets + "first-login/quince"), "the record of the install is gone")
    key = open(secrets + "luks/quince.key").read().strip() if os.path.exists(secrets + "luks/quince.key") else ""
    r = ssh("sudo ls /boot/kiwi-install.key /etc/luks/root /etc/kiwi-server/first-login 2>&1; sudo cat /etc/crypttab; rpm-ostree kargs; "
            "sudo cryptsetup luksDump /dev/disk/by-partlabel/root | grep -A9 'Digests:'")
    print("    " + r.stdout.replace("\n", "\n    "))
    check(r.stdout.count("No such file") == 3 and "rd.luks.key=" not in r.stdout, "nothing on the boot partition opens its disk any more")
    after = re.findall(r"(?:[0-9a-f]{2} ){8,}", r.stdout)
    check(before and after and not set(before) & set(after), "the disk has a new volume key")
    check("opens" not in ssh(opens, once).stdout and key and "opens" in ssh(opens, key).stdout, "only its own LUKS password opens the disk")
    ssh("sudo systemctl reboot")
    time.sleep(40)
    r = None
    for _ in range(20):
        r = kiwi(work, "unlock", fleet, "quince", "--manual", "--address", where, quiet=True, timeout=600)
        if r.returncode == 0:
            break
        time.sleep(15)
    check(r.returncode == 0, "after a restart its disk waits, and Unlock disk opens it")
    until = time.time() + 300
    while time.time() < until and ssh("true").returncode:
        time.sleep(5)
    r = ssh("sudo podman ps --format '{{.Names}}' 2>/dev/null; docker ps --format '{{.Names}}' 2>/dev/null; systemctl is-system-running")
    print("    " + r.stdout.replace("\n", "\n    "))
    check(r.returncode in (0, 1) and r.stdout.strip() != "", "it runs again")


if __name__ == "__main__":
    what, company, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    if what == "standin":
        standin(company, port)
    elif what == "gone":
        gone()
    else:
        drill(company, port, sys.argv[4], sys.argv[5:])
        print("all passed" if not fails else "%d failed: %s" % (len(fails), "; ".join(fails)), flush=True)
        sys.exit(1 if fails else 0)
