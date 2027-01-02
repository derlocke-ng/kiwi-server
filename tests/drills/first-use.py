#!/usr/bin/env python3
"""A newcomer's first network (docs/first-network.md), from two empty disks, on virtual machines of the lab
(tests/drills/lab-vm.sh): a "mini PC at home" started from the starter stick, a "rented server" installed from the
media the first one makes, a WireGuard client outside as the phone, an SFTP account as the outside provider for the
backups. Everything goes the way Kiwi goes (its API), each step timed.

    tests/drills/first-use.py up | network CODE | rest | lose | back CODE | place | down      (rest: master, phone, home, check, safe; each by itself too)

Needs on the VM host (VMHOST, default sh3): the lab's network and router, `gate` (Debian, 192.168.122.250), and the
starter stick as $D/kiwi-starter.iso (from the newest release, checked with its SHA256SUMS). Wipes only its own two VMs
(kiwi-fu-home, kiwi-fu-master). Two of them at once, 8 GB together. The rented server keeps its address, as a real one
does: a live DHCP entry for its card in libvirt's default network, gone with that network's next start. The network
knows it by a public address (a private one is refused, rightly), which the lab's router and `gate` translate, as a
hosting provider does. The lab's router keeps .home, .internal and the local network out of reach: a lab network with the usual names must never meet real
machines. Test secrets live in $XDG_RUNTIME_DIR/kiwi-fu only.
"""
import base64, http.client, io, json, os, re, secrets, socket, ssl, subprocess, sys, tarfile, time

VMHOST = os.environ.get("VMHOST", "sh3")
D = "/mnt/nvme_2tb/share/virt/kiwi-firstuse"
S = os.path.join(os.environ["XDG_RUNTIME_DIR"], "kiwi-fu")
HERE = os.path.dirname(os.path.abspath(__file__))
IMAGE = "ghcr.io/derlocke-ng/kiwi-server-control:2"
MASTER, GATE, PORT = "192.168.122.40", "192.168.122.250", 19443
PUBLIC = "203.0.113.40"         # the rented server's address for everyone else (a documentation address, never routed)
HOME_MAC, MASTER_MAC = "52:54:00:fa:10:01", "52:54:00:fa:10:02"
NEW_MAC = "52:54:00:fa:10:03"   # the machine that comes in place of a lost first one: other hardware
V = "virsh -c qemu:///system"
# STICK=NAME: a stick of `build --starter --debug-shell` in D instead of the released one: a root shell on port 4555 of the VM host
STICK = os.environ.get("STICK") or "kiwi-starter.iso"
SHELL = "--serial pty --serial tcp,host=127.0.0.1:4555,mode=bind,protocol=raw " if os.environ.get("STICK") else ""
os.makedirs(S, mode=0o700, exist_ok=True)
STATE = os.path.join(S, "walk.json")
T = json.load(open(STATE)) if os.path.exists(STATE) else {}
t0 = time.time()


def keep(**kw):
    T.update(kw)
    with open(os.open(STATE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(T, f)


def say(*a):
    print("%5d s " % (time.time() - t0), *a, flush=True)


def on(cmd, timeout=600, stdin=None):
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", VMHOST, cmd], capture_output=True, text=True, timeout=timeout, input=stdin)
    return (r.stdout + r.stderr).strip()


def lab(address, cmd, timeout=200):
    what = ["router"] if address == "router" else ["sh", address]
    r = subprocess.run([os.path.join(HERE, "lab-vm.sh")] + what + [cmd, VMHOST], capture_output=True, text=True, timeout=timeout)
    return "\n".join(x for x in (r.stdout + r.stderr).splitlines() if "Permanently added" not in x).strip()


def call(method, path, body=None, timeout=900, again=True):
    h = {"Content-Type": "application/json", "Accept": "application/json", "Host": T.get("at") or T["home"]}
    if T.get("token"):
        h["Authorization"] = "Bearer " + T["token"]
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    c = http.client.HTTPSConnection("127.0.0.1", PORT, timeout=timeout, context=ctx)
    # (the page on the VPN answers to its name only)
    c.sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", PORT), timeout), server_hostname=T.get("at") or T["home"])
    try:
        c.request(method, path, None if body is None else json.dumps(body).encode(), h)
        r = c.getresponse()
        s, b = r.status, r.read()
    finally:
        c.close()
    if s == 401 and again and path != "/api/controller/hello":      # the token lasts ten minutes: the key gets another
        s2, c = call("POST", "/api/controller/hello", {"name": "phone"}, again=False)
        if s2 == 200:
            r = subprocess.run(["podman", "run", "--rm", "-i", "--network", "none", "-v", S + ":/k:ro,z", "--entrypoint", "age",
                                IMAGE, "-d", "-i", "/k/phone.key"], input=base64.b64decode(c["challenge"]), capture_output=True)
            keep(token=r.stdout.decode().strip())
            return call(method, path, body, timeout, again=False)
    try:
        return s, json.loads(b)
    except ValueError:
        return s, b.decode(errors="replace")


def tunnel(to="", through_phone=False):
    """The control page on this computer's loopback: from the local network (through the VM host), or over the VPN through the
    phone. An ssh of its own, found again by its pid (one shared by the ssh config keeps a forward after this ends)."""
    if T.get("tunnel"):
        try:
            with open("/proc/%d/cmdline" % T["tunnel"]) as f:
                if "127.0.0.1:%d:" % PORT in f.read():
                    os.kill(T["tunnel"], 15)
                    time.sleep(1)
        except OSError:
            pass
    keep(tunnel=0)
    if not to:
        return
    cmd = ["ssh", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
           "-N", "-L", "127.0.0.1:%d:%s:443" % (PORT, to)]
    if through_phone:           # (with a key of this drill: a background ssh types no password)
        key = S + "/gate_key"
        if not os.path.exists(key):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "first-use drill", "-f", key], check=True)
        lab(GATE, "mkdir -p /root/.ssh; chmod 700 /root/.ssh; sed -i '/first-use drill/d' /root/.ssh/authorized_keys 2>/dev/null; echo '%s' "
            ">> /root/.ssh/authorized_keys" % open(key + ".pub").read().strip())
        cmd += ["-o", "ProxyJump=" + VMHOST, "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" + S + "/kh", "-o",
                "IdentitiesOnly=yes", "-i", key, "root@" + GATE]
    else:
        cmd.append(VMHOST)
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    keep(tunnel=p.pid)
    time.sleep(6)


def job(body, most=1500):
    s, r = call("POST", "/api/jobs", body)
    if s != 200:
        return "refused: %s" % r
    began = time.time()
    while time.time() - began < most:
        time.sleep(4)
        try:
            s, j = call("GET", "/api/jobs/%s" % r["job"])
        except OSError:
            return "the page went away"
        j = j.get("job", j) if isinstance(j, dict) else {}
        if not isinstance(j, dict) or j.get("state") not in ("running", "queued", "waiting", None):
            stopped = ((j.get("summary") or {}).get("stopped") or "") if isinstance(j, dict) else j
            return "%s %s" % (j.get("state") if isinstance(j, dict) else s, stopped)
    return "still running after %d s" % most


def card(name):
    _s, d = call("GET", "/api/steps")
    c = next((x for x in d.get("steps") or [] if x["machine"] == name), None) if isinstance(d, dict) else None
    return c and "%s | %s" % (c["title"], ", ".join(a["label"] for a in c["actions"]))


def public():
    """The rented server's public address leads to its VM, from the local network (the router) and from the phone (gate)."""
    lab("router", "nft list chain inet fw4 dstnat | grep -q %(P)s || nft insert rule inet fw4 dstnat ip daddr %(P)s dnat ip to %(M)s" % {"P": PUBLIC, "M": MASTER})
    translated(GATE)


def translated(address):
    """A machine on the VM host's own network reaches the public address too: itself, and its containers."""
    lab(address, "nft delete table ip fu 2>/dev/null; nft add table ip fu; for h in output:out prerouting:pre; do "
                 "nft \"add chain ip fu ${h#*:} { type nat hook ${h%%:*} priority -100; }\"; nft add rule ip fu ${h#*:} ip daddr %s dnat to %s; done"
        % (PUBLIC, MASTER))


def up():
    """Both machines from nothing: the first from the starter stick."""
    if not T.get("page"):
        w = "abcdefghjkmnpqrstuvwx23456789"
        keep(page="".join(secrets.choice(w) for _ in range(16)), box="".join(secrets.choice(w) for _ in range(16)))
    keep(token="", at="")
    lab("router", "uci -q delete dhcp.@dnsmasq[0].server; uci set dhcp.@dnsmasq[0].noresolv=1; for d in home internal kiwi; do "
        "uci add_list dhcp.@dnsmasq[0].server=/$d/; done; uci add_list dhcp.@dnsmasq[0].server=1.1.1.1; uci commit dhcp; "
        "/etc/init.d/dnsmasq restart")
    public()
    on("%s net-update default delete ip-dhcp-host \"<host mac='%s'/>\" --live; %s net-update default add ip-dhcp-host "
       "\"<host mac='%s' ip='%s'/>\" --live" % (V, MASTER_MAC, V, MASTER_MAC, MASTER))
    say(on("""for n in kiwi-fu-home kiwi-fu-master; do %(V)s destroy $n; %(V)s undefine $n --nvram --tpm; done >/dev/null 2>&1
        rm -f %(D)s/home.qcow2 %(D)s/master.qcow2 %(D)s/master.iso
        virt-install --connect qemu:///system --name kiwi-fu-home --memory 6144 --vcpus 4 --cpu host-passthrough --boot uefi \
          --tpm backend.type=emulator,backend.version=2.0,model=tpm-crb --disk path=%(D)s/home.qcow2,size=100,bus=virtio \
          --disk path=%(D)s/%(I)s,device=disk,bus=usb,readonly=on,boot.order=1 --osinfo fedora-unknown --import %(S)s \
          --graphics vnc,listen=127.0.0.1 --noautoconsole --network network=kiwi-lab,model=virtio,mac=%(M)s 2>&1 | tail -1
        """ % {"V": V, "D": D, "M": HOME_MAC, "I": STICK, "S": SHELL}))
    for _ in range(100):
        ip = on("for a in $(seq 100 250); do ping -c1 -W1 10.79.0.$a >/dev/null 2>&1 & done; wait; ip neigh show dev virbr-klab | "
                "grep -i %s | awk '{print $1}' | grep -v : | head -1" % HOME_MAC)
        if ip and on("curl -sk -m 4 -o /dev/null -w '%%{http_code}' https://%s/api/setup" % ip) == "200":
            break
        time.sleep(4)
    keep(home=ip, fixed=ip)
    say("the first machine waits for its network at", ip)
    tunnel(ip)
    on("%s screenshot kiwi-fu-home %s/home.ppm" % (V, D))
    print("       its screen: %s:%s/home.ppm; the setup code is on it: first-use.py network CODE" % (VMHOST, D))


def network(code):
    """The questions, answered as docs/first-network.md says, and the network made."""
    if not os.path.exists(S + "/phone.key"):
        subprocess.run(["podman", "run", "--rm", "--network", "none", "-v", S + ":/k:z", "--entrypoint", "age-keygen", IMAGE,
                        "-o", "/k/phone.key"], check=True, capture_output=True)
    pub = re.search(r"public key: (\S+)", open(S + "/phone.key").read()).group(1)
    say("a wrong code:", call("POST", "/api/setup/code", {"code": "nope"})[0], " the right one:", call("POST", "/api/setup/code", {"code": code})[0])
    b = base64.b64encode(("u12345:" + T["box"]).encode()).decode()
    lab(GATE, "id u12345 >/dev/null 2>&1 || useradd -m -s /usr/sbin/nologin u12345; echo %s | base64 -d | chpasswd; rm -rf /home/u12345/kiwi; "
        "printf 'Match User u12345\\n  ForceCommand internal-sftp\\n  PasswordAuthentication yes\\n' > /etc/ssh/sshd_config.d/90-box.conf; "
        "systemctl reload ssh" % b)
    s, r = call("POST", "/api/setup", {"code": code, "password": T["page"], "controller": {"name": "phone", "key": pub}, "answers": {
        "timezone": "Europe/Berlin", "keyboard": "de", "locale": "de_DE.UTF-8", "lan_subnet": "10.79.0.0/24", "lan_gateway": "10.79.0.1",
        "master_where": "vps", "master_address": PUBLIC, "master_name": "sorbet", "exit": "direct", "this_preset": "cloud-gateway",
        "this_apps": ["dns", "dhcp-relay", "reverse-proxy", "gateway", "cloud", "vault", "portainer", "paste"],
        "backup": "outside", "backup_url": "sftp://%s:22/kiwi" % GATE, "backup_user": "u12345", "backup_password": T["box"]}})
    if s != 200:
        sys.exit("%s %s" % (s, r))
    keep(token=r["token"], recovery=r["recovery_key"], node=re.sub(r"https://control\.([a-z]+)\..*", r"\1", r["network"]["control_url"]))
    say("the network is made:", r["network"]["control_url"], r["error"])
    say("the master's card:", card("sorbet"))


def master():
    if "Fetch install media" not in (card("sorbet") or ""):
        say("its install media:", job({"action": "build", "hosts": ["sorbet"]}))
    got = on("umask 077; curl -fsSk -H @- -o %s/master.iso https://%s/api/machines/sorbet/media && ls -s %s/master.iso" % (D, T["home"], D),
           stdin="Authorization: Bearer %s\n" % T["token"])
    say("fetched:", got)
    if "master.iso" not in got or "curl:" in got:
        sys.exit("no install media: stopped")
    on("virt-install --connect qemu:///system --name kiwi-fu-master --memory 2048 --vcpus 2 --cpu host-passthrough "
       "--disk path=%s/master.qcow2,size=40,bus=virtio --cdrom %s/master.iso --osinfo debian11 --graphics vnc,listen=127.0.0.1 "
       "--noautoconsole --network network=default,model=virtio,mac=%s" % (D, D, MASTER_MAC))
    on("for i in $(seq 1 100); do %s domstate kiwi-fu-master | grep -q 'shut off' && break; sleep 5; done" % V)
    say("it installed itself and switched off")
    on("rm -f %s/master.iso; %s start kiwi-fu-master" % (D, V))     # (the medium went with its first start)
    for n in range(1, 9):
        time.sleep(15)
        got = job({"action": "setup", "hosts": ["sorbet"], "only": True})
        say("Set up, press %d: %s" % (n, got))
        if not card("sorbet"):
            break
    say("its card is gone: the master runs" if not card("sorbet") else "its card: %s" % card("sorbet"))


def phone(group=""):
    """A WireGuard client outside, with a key of its own, as Kiwi adds this phone."""
    pub = lab(GATE, "export DEBIAN_FRONTEND=noninteractive; which wg >/dev/null || { apt-get -qq update; apt-get -qq -y install wireguard-tools "
              "curl bind9-host; } >/dev/null 2>&1; umask 077; [ -f /etc/wireguard/k ] || wg genkey > /etc/wireguard/k; wg pubkey < /etc/wireguard/k").splitlines()[-1]
    s, r = call("POST", "/api/devices", dict({"name": "my-phone", "public_key": pub}, **({"group": group} if group else {})))
    if s != 200:
        say("adding the phone: %s %s" % (s, r))
        return
    conf = "\n".join(x for x in r["config"].splitlines() if not x.startswith(("DNS", "PrivateKey")))
    # (its own name server and default route stay: only the network goes through the tunnel)
    conf = re.sub(r"AllowedIPs = .*", "AllowedIPs = %s" % re.search(r"Address = (\d+\.\d+)\.", conf).group(1) + ".0.0/16", conf)
    conf = conf.replace("[Interface]", "[Interface]\nTable = auto\nPostUp = wg set %i private-key /etc/wireguard/k", 1)
    b = base64.b64encode(conf.encode()).decode()
    say(lab(GATE, "wg-quick down kiwi >/dev/null 2>&1; "
            "echo %s | base64 -d > /etc/wireguard/kiwi.conf; wg-quick up kiwi >/dev/null 2>&1; sleep 6; wg show kiwi latest-handshakes | "
            "awk '{print ($2>0) ? \"the phone is on the VPN\" : \"no handshake\"}'" % b))
    keep(phone_at=re.search(r"Address = (\S+)", conf).group(1), dns=re.search(r"DNS = (\S+)", r["config"]).group(1))


def ask(path, name, how="-o /dev/null -w '%{http_code} %{redirect_url}'"):
    """A page as the phone opens it: by its name, from the network's own DNS."""
    return lab(GATE, "a=$(host -W 5 %s %s | awk '/has address/{print $4; exit}'); [ -n \"$a\" ] || { echo no such name on the VPN; exit; }; "
               "curl -sk -m 20 --resolve %s:443:$a %s https://%s%s" % (name, T["dns"], name, how, name, path))


def home():
    n = T["node"]
    say("its VPN:", job({"action": "setup", "hosts": [n]}))
    say("its card:", card(n))
    say("Set up:", job({"action": "setup", "hosts": [n], "only": True}))
    for _ in range(90):
        got = ask("/", "control.%s.home" % n)
        if got[:3] in ("200", "303", "302"):
            say("the control page opens on the VPN, by its name:", got)
            break
        time.sleep(10)
    else:
        sys.exit("the control page does not open on the VPN: %s" % got)
    over_vpn()


def over_vpn(address=""):
    """From here on the way the phone goes: the page by its name, through the phone's VPN."""
    name = "control.%s.home" % T["node"]
    address = address or lab(GATE, "host -W 5 %s %s | awk '/has address/{print $4; exit}'" % (name, T["dns"]))
    keep(at=name, node_at=address)
    tunnel(address, through_phone=True)
    say("over the VPN, at %s: %s" % (address, call("GET", "/api/steps")))


def check():
    n = T["node"]
    for _ in range(80):
        got = ask("/status.php", "cloud.%s.home" % n, "")
        if '"installed":true' in got:
            break
        time.sleep(15)
    say("Nextcloud:", got[:120])
    for site in ("vault", "paste", "portainer", "control"):
        say("%s from the phone:" % site, ask("/", "%s.%s.home" % (site, n)))


def machine(address, cmd, timeout=600):
    """A command on a machine of the new network, with the admin key out of the copy every controller may hold."""
    key = S + "/admin"
    if not os.path.exists(key) or T.get("admin_of") != T["recovery"]:
        _s, r = call("GET", "/api/fleet")
        d = subprocess.run(["podman", "run", "--rm", "-i", "--network", "none", "-v", S + ":/k:ro,z", "--entrypoint", "age", IMAGE, "-d",
                            "-i", "/k/phone.key"], input=base64.b64decode(r["files"]["secrets.age"]), capture_output=True, check=True)
        with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            f.write(tarfile.open(fileobj=io.BytesIO(d.stdout)).extractfile("admin_ed25519").read())
        keep(admin_of=T["recovery"])
    r = subprocess.run(["ssh", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", key,
                        "-o", "ProxyJump=" + VMHOST, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                        "core@" + address, cmd], capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def safe():
    """What keeps the network: the copy at the outside provider, the master after a restart, the Recovery report."""
    say("log in again:", call("POST", "/api/store/open", {"password": T["page"]}))
    say(machine(T["home"], "sudo systemctl start kn-backup-offsite; sudo journalctl -u kn-backup-offsite -n 30 --no-pager -o cat | grep '^the copy' | tail -1"))
    say("at the provider:", lab(GATE, "find /home/u12345/kiwi -type f | wc -l; du -sh /home/u12345/kiwi | cut -f1").replace("\n", " files, "))
    boot = machine(MASTER, "cat /proc/sys/kernel/random/boot_id")
    machine(MASTER, "sudo systemd-run --on-active=2 systemctl reboot")
    began = time.time()
    while time.time() - began < 600:
        time.sleep(10)
        now = machine(MASTER, "cat /proc/sys/kernel/random/boot_id", 60)
        if re.fullmatch(r"[0-9a-f-]{36}", now) and now != boot:
            say("the master is back by itself, its disk opened by the control node, after %d s" % (time.time() - began))
            break
    else:
        say("the master did not come back")
    time.sleep(60)
    say("its firewall:", machine(MASTER, "sudo nft list chain inet kiwi input | grep -c accept"), "rules; the page from the phone:",
        ask("/", "control.%s.home" % T["node"]))
    print(machine(T["home"], "sudo podman exec kn-control kiwi-server recovery /fleet/fleet.yaml 2>&1 | sed '/^Scenarios/,$d'"))


def adopted(address, preset, apps, name, fingerprint):
    """A machine that runs Debian already, taken in as Kiwi does it (POST /api/machines/adopt)."""
    s, r = call("POST", "/api/machines/adopt", {"kind": "home", "fingerprint": fingerprint, "address": address, "login": "root", "password": os.environ.get("LAB_PASSWORD", "kiwilab1"),
                                                "preset": preset, "modules": apps, "name": name, "gateway": address.rsplit(".", 1)[0] + ".1",
                                                "plain": True})
    if s != 200:
        sys.exit("adopting %s: %s %s" % (name, s, r))
    say("%s is taken in:" % name, wait(r["job"]))


def wait(jid, most=1500):
    began = time.time()
    while time.time() - began < most:
        time.sleep(5)
        s, j = call("GET", "/api/jobs/%s" % jid)
        if s == 200 and j.get("state") not in ("running", "queued", "waiting"):
            if j["state"] != "ok":
                print(call("GET", "/api/jobs/%s/log" % jid)[1].get("text", "")[-1500:])
            return j["state"]
    return "still running"


def fresh(vm, address, disk):
    """An older lab machine (lab-vm.sh) with a new Debian disk for this run only; its own disk stays as it is."""
    lab_d = "/mnt/nvme_2tb/share/virt/kiwi-lab"
    with open(os.path.join(HERE, "seed-host-key.sh")) as f:
        seed = f.read()
    old = vm.replace("kiwi-lab-", "")
    fp = on("set -e; cd %(D)s; mkdir -p seed-%(disk)s; cd seed-%(disk)s; cp %(L)s/seed-%(old)s/{user-data,meta-data,network-config} .; "
            "rm -f host host.pub; %(seed)s\nxorriso -as mkisofs -quiet -output ../seed-%(disk)s.iso -volid cidata -joliet -rock "
            "user-data meta-data network-config 2>/dev/null; cat fingerprint" % dict(D=D, L=lab_d, disk=disk, old=old, seed=seed))
    if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fp):
        sys.exit("The VM host did not report the machine's SSH host key.")
    say(on("%(V)s destroy %(vm)s >/dev/null 2>&1; cp %(L)s/debian-13.qcow2 %(D)s/%(disk)s.qcow2 && qemu-img resize %(D)s/%(disk)s.qcow2 20G >/dev/null; "
           "%(V)s dumpxml --inactive %(vm)s | sed 's#%(L)s/%(old)s.qcow2#%(D)s/%(disk)s.qcow2#;s#%(L)s/seed-%(old)s.iso#%(D)s/seed-%(disk)s.iso#' > %(D)s/%(disk)s.xml; %(V)s create %(D)s/%(disk)s.xml | head -1"
           % {"V": V, "vm": vm, "L": lab_d, "D": D, "disk": disk, "old": vm.replace("kiwi-lab-", "")}))
    for _ in range(40):
        if "status: done" in lab(address, "cloud-init status"):
            return fp
        time.sleep(6)
    sys.exit("The lab machine did not finish starting.")


def save(host, values):
    s, r = call("POST", "/api/settings", {"host": host, "values": values, "apply": False})
    say("%s:" % host, ", ".join(r.get("saved") or []) if s == 200 else r)


def after():
    """The network brought up to date, the page back, a backup of each machine, and Recovery."""
    say("Update network:", job({"action": "update", "hosts": []}))
    time.sleep(150)         # (the first machine sets itself up, and the page with it)
    for _ in range(40):
        try:
            if call("GET", "/api/jobs")[0] == 200:
                break
        except OSError:
            pass
        time.sleep(8)
    call("POST", "/api/store/open", {"password": T["page"]})


def keeps(*hosts):
    for h in hosts:
        for _ in range(6):
            got = job({"action": "save", "hosts": [h]})
            if got.startswith("ok"):
                break
            time.sleep(40)          # (its first backup or a restore test runs already)
        say("back up %s:" % h, got)
    print(machine(T["home"], "sudo podman exec kn-control kiwi-server recovery /fleet/fleet.yaml 2>&1 | sed '/^Scenarios/,$d'"))


def grow2():
    """The guide's "Add a second machine on site": lychee runs Debian already and is adopted. Backups both ways."""
    fp = fresh("kiwi-lab-deb2", "10.79.0.21", "second")
    adopted("10.79.0.21", "minimal", ["reverse-proxy", "paste", "backup", "backup-server"], "lychee", fp)
    say("%s backs up to lychee too:" % T["node"], job({"action": "backup-to", "hosts": [T["node"], "lychee"]}))
    after()
    say("paste on lychee, from the phone:", ask("/", "paste.lychee.home"))
    keeps("lychee", T["node"])


def grow3():
    """The guide's "Add a machine at another place": plum, at a friend's, is gateway and backup server there."""
    say("lychee goes:", job({"action": "remove", "hosts": ["lychee"]}))
    on("%s destroy kiwi-lab-deb2" % V)
    fp = fresh("kiwi-lab-gateb", "192.168.122.251", "friend")
    lab("192.168.122.251", "export DEBIAN_FRONTEND=noninteractive; which nft >/dev/null || { apt-get -qq update; apt-get -qq -y install nftables; } >/dev/null 2>&1")
    translated("192.168.122.251")
    adopted("192.168.122.251", "gateway", ["dns", "dhcp-relay", "reverse-proxy", "gateway", "backup-server"], "plum", fp)
    save("plum", {"network.site": "friend"})
    say("%s backs up to plum too:" % T["node"], job({"action": "backup-to", "hosts": [T["node"], "plum"]}))
    after()
    say("its backup server, from the phone (401: it asks for a login):", ask("/", "backup.plum.home"))
    keeps(T["node"])


SECOND, SECOND_VM = "10.79.0.22", "kiwi-lab-core1"


def second():
    """A second mini PC at home from the starter stick: an older lab machine (lab-vm.sh) with an empty disk for this run only."""
    edit = r"""
import re, sys
x = open(sys.argv[1]).read()
x = re.sub(r"<source file='[^']*/core1\.qcow2'/>", "<source file='%(D)s/second.qcow2'/><boot order='2'/>", x)
x = re.sub(r"\s*<boot dev='hd'/>", "", x)
x = x.replace("</devices>", "<disk type='file' device='disk'><driver name='qemu' type='raw'/><source file='%(D)s/%(I)s'/>"
              "<target dev='sdz' bus='usb'/><readonly/><boot order='1'/></disk>"
              "<serial type='tcp'><source mode='bind' host='127.0.0.1' service='4556'/><protocol type='raw'/><target port='1'/></serial></devices>")
open(sys.argv[1], "w").write(x)
""" % {"D": D, "I": STICK}
    say(on("%(V)s destroy %(vm)s >/dev/null 2>&1; rm -f %(D)s/second.qcow2; qemu-img create -q -f qcow2 %(D)s/second.qcow2 40G; "
           "%(V)s dumpxml --inactive %(vm)s > %(D)s/second.xml; echo %(E)s | base64 -d > %(D)s/second.py; python3 -I %(D)s/second.py %(D)s/second.xml; "
           "rm -f %(D)s/second.py; %(V)s create %(D)s/second.xml --reset-nvram 2>&1 | head -2"
           % {"V": V, "vm": SECOND_VM, "D": D, "E": base64.b64encode(edit.encode()).decode()}))
    mac = on("%s domiflist %s | awk '/network/ {print $5}'" % (V, SECOND_VM))
    ip = ""
    for _ in range(100):
        ip = on("for a in $(seq 100 250); do ping -c1 -W1 10.79.0.$a >/dev/null 2>&1 & done; wait; ip neigh show dev virbr-klab | "
                "grep -i %s | awk '{print $1}' | grep -v : | head -1" % mac)
        if ip and on("curl -sk -m 4 -o /dev/null -w '%%{http_code}' https://%s/api/setup" % ip) == "200":
            break
        time.sleep(4)
    keep(second=ip)
    say("the second machine waits at", ip)
    on("sleep 20; %s send-key %s KEY_ENTER; sleep 2; %s screenshot %s %s/second.ppm" % (V, SECOND_VM, V, SECOND_VM, D))
    print("       the setup code is on its screen (%s:%s/second.ppm): first-use.py second2 CODE" % (VMHOST, D))


def second2(code):
    """It joins the network; then both machines on site and the master have a Tang server to open them."""
    s, r = call("POST", "/api/machines/take-in", {"address": T["second"], "code": code, "preset": "minimal", "name": "quince",
                                                  "modules": ["reverse-proxy", "paste"]})
    if s != 200:
        sys.exit("taking it in: %s %s" % (s, r))
    say("quince is taken in:", wait(r["job"]))
    say("its Tang servers, each machine:", json.dumps({m["name"]: m.get("line") for m in call("GET", "/api/unlock")[1].get("machines", [])}))


MARK = "/mnt/ncdata/admin/files/kiwi-drill.txt"


def lose():
    """The first machine is gone with all its data: the page, the secrets, Nextcloud. Other hardware starts from the stick."""
    word = secrets.token_hex(8)
    keep(word=word)
    say("a file in Nextcloud:", machine(T["home"], "sudo podman exec -u www-data nextcloud-aio-nextcloud sh -c "
        "'echo %s > %s && php occ files:scan -q admin; cat %s'" % (word, MARK, MARK))[-60:])
    for _ in range(6):
        got = job({"action": "save", "hosts": [T["node"]]})
        if got.startswith("ok"):
            break
        time.sleep(40)
    say("back up %s:" % T["node"], got)
    say(machine(T["home"], "sudo systemctl start kn-backup-offsite; sudo journalctl -u kn-backup-offsite -n 30 --no-pager -o cat | grep '^the copy' | tail -1"))
    say("the key for a lost first machine lies on the master:", machine(MASTER, "sudo grep -c kiwi-last-copy /root/.ssh/authorized_keys; "
        "sudo ls -1t /var/lib/kiwi-server/backups | head -1").replace("\n", " line, newest "))
    other()


def other():
    """Other hardware (another network card) from the starter stick, in the lost machine's place."""
    say(on("%(V)s destroy kiwi-fu-home; %(V)s undefine kiwi-fu-home --nvram --tpm; rm -f %(D)s/home.qcow2; "
           "virt-install --connect qemu:///system --name kiwi-fu-home --memory 6144 --vcpus 4 --cpu host-passthrough --boot uefi "
           "--tpm backend.type=emulator,backend.version=2.0,model=tpm-crb --disk path=%(D)s/home.qcow2,size=100,bus=virtio "
           "--disk path=%(D)s/%(I)s,device=disk,bus=usb,readonly=on,boot.order=1 --osinfo fedora-unknown --import %(S)s"
           "--graphics vnc,listen=127.0.0.1 --noautoconsole --network network=kiwi-lab,model=virtio,mac=%(M)s 2>&1 | tail -1"
           % {"V": V, "D": D, "M": NEW_MAC, "I": STICK, "S": SHELL}))
    ip = ""
    for _ in range(100):
        ip = on("for a in $(seq 100 250); do ping -c1 -W1 10.79.0.$a >/dev/null 2>&1 & done; wait; ip neigh show dev virbr-klab | "
                "grep -i %s | awk '{print $1}' | grep -v : | head -1" % NEW_MAC)
        if ip and on("curl -sk -m 4 -o /dev/null -w '%%{http_code}' https://%s/api/setup" % ip) == "200":
            break
        time.sleep(4)
    keep(was=T["home"], home=ip, at="", token="")
    say("the new machine waits for its network at", ip)
    tunnel(ip)
    time.sleep(20)
    on("%s send-key kiwi-fu-home KEY_ENTER; sleep 2; %s screenshot kiwi-fu-home %s/home.ppm" % (V, V, D))
    print("       the setup code is on its screen (%s:%s/home.ppm): first-use.py back CODE" % (VMHOST, D))


def back(code):
    """Restore network… on the new machine's page, as a browser sends it: an address, the recovery key, the network password."""
    import urllib.parse
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    c = http.client.HTTPSConnection("127.0.0.1", PORT, timeout=300, context=ctx)
    began = time.time()
    c.request("POST", "/setup/fetch", urllib.parse.urlencode({"machine": PUBLIC, "recovery": T["recovery"], "password": T["page"], "code": code}),
              {"Content-Type": "application/x-www-form-urlencoded", "Host": T["home"]})
    r = c.getresponse()
    said = re.findall(r'class="banner bad">([^<]*)', r.read().decode(errors="replace"))
    say("the network is back: %s %s, %.0f s" % (r.status, r.getheader("location") or said, time.time() - began))
    say("log in:", call("POST", "/api/store/open", {"password": T["page"]}))
    say("what it says:", json.dumps(call("GET", "/api/steps")[1])[:900])


def place():
    """The new machine takes the lost one's place: published, then Set up; its page on the VPN, and the file in Nextcloud."""
    n = T["node"]
    say("its card:", card(n))
    say("publish:", call("POST", "/api/restored/publish", {}))
    say("its card:", card(n))
    say("Set up:", job({"action": "setup", "hosts": [n], "only": True}))
    began = time.time()
    got = ""
    while time.time() - began < 1500:
        got = ask("/", "control.%s.home" % n)
        if got[:3] in ("200", "303", "302"):
            break
        time.sleep(10)
    say("the control page on the VPN, by its name, after %.0f s: %s" % (time.time() - began, got))
    keep(home=T.get("fixed") or T["home"])          # (it takes the network's fixed address at its end)
    over_vpn()
    say("log in:", call("POST", "/api/store/open", {"password": T["page"]}))
    check()
    for _ in range(40):
        got = machine(T["home"], "sudo podman exec -u www-data nextcloud-aio-nextcloud cat %s" % MARK)
        if T["word"] in got:
            break
        time.sleep(15)
    say("the file in Nextcloud:", "back" if T["word"] in got else "NOT BACK: %s" % got[-200:])
    print(machine(T["home"], "sudo podman exec kn-control kiwi-server recovery /fleet/fleet.yaml 2>&1 | sed '/^Scenarios/,$d'"))


def down():
    say(on("for n in kiwi-fu-home kiwi-fu-master; do %s destroy $n; %s undefine $n --nvram --tpm; done 2>&1 | grep -v '^$'; "
           "for n in deb2 gateb core1; do %s destroy kiwi-lab-$n; done 2>/dev/null; rm -f %s/*.qcow2 %s/*.xml %s/master.iso" % (V, V, V, D, D, D)))
    lab(GATE, "wg-quick down kiwi; rm -f /etc/wireguard/kiwi.conf; rm -rf /home/u12345/kiwi")
    tunnel()


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "help"
    if what not in ("up", "network", "master", "phone", "home", "check", "safe", "grow2", "grow3", "second", "second2", "lose", "other", "back", "place", "down", "rest"):
        sys.exit(__doc__)
    if what == "rest":          # after the code: all the way
        for f in (master, phone, home, check, safe):
            say("== " + f.__name__)
            f()
    else:
        globals()[what](*sys.argv[2:])
