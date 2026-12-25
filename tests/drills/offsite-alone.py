#!/usr/bin/env python3
"""The offsite copy staged over nights, a full offsite host, and a network back from the offsite host and the recovery key
alone (backlog 472, 473). As root on a lab VM that may be changed (Debian 13: podman, restic, age 1.3 or later, python3-yaml),
from a checkout of kiwi-server whose modules/backup-server is the one to try. Nothing of it reaches another machine.

    python3 tests/drills/offsite-alone.py [--keep]

- The offsite host: rclone's WebDAV server (the pinned rclone) with a certificate of its own, on a filesystem of 700 MB, at
  https://127.0.0.1:18443/kiwi; a second one of 150 MB for the place that is full.
- A made-up network (`secrets init`, hybrid keys) with a backup server `store` and a machine `app` whose restic repository
  holds 200 MB and a file to check. `store` is rendered by this checkout: its backup-offsite.sh runs here with real rclone,
  its folders moved under the drill's (dir=, data=, nets= in the script).
- Staged: a bandwidth limit of 1 MB/s and a window of one or two minutes. Each night ends by the clock, is no failure and
  says what is there; the snapshots go last; at the end every file at the offsite host is whole and the copy is done.
- A backup that ends while the copy runs (after its first step, the packs), and the window ends right after: its snapshot
  waits for the next night, and the place's copy alone passes `restic check --read-data` and restores its newest snapshot,
  that night and the next.
- A prune here while the copy runs (restic forget --prune), between its first steps and right before its deletions: the run
  fails with its word, nothing of that repository is deleted there that night and no new index or snapshot goes there, the
  place's copy alone passes restic check and restores; the next night brings it whole.
- Full, twice: Offsite space 60 MiB above what is there (rclone stops at that byte count, the new backup's snapshot is not
  there, every file there whole); and an offsite host that is smaller than the store and says nothing of its size: Apache's
  WebDAV, which answers 507 when its disk is full (rclone's own WebDAV server answers 405 then, and nothing tells that
  from another refusal).
- The network backup, wrapped once more for the store's keys (backup.for_offsite, as kiwi-server puts it on the backup
  server), goes there first; the offsite host holds no readable name and no readable list.
- An SFTP server's host key set in the settings (rclone's SFTP server): a wrong one sends nothing and adds nothing, nor
  does a lost key file (nothing scanned); the right one copies.
- The account's password holds $, quotes and spaces: its file is data, not shell.
- The same offsite host as an SFTP account (rclone's SFTP server): another host key than the confirmed one, and none
  confirmed, send nothing; with the confirmed one the same network comes back.
- Everything else gone: the network, the backup server's folders and its store. Left: the offsite host, its login, the
  recovery key. `kiwi-server restore --offsite` brings the network back; the backup server rendered from it brings its store
  back from the offsite copy (`backup-offsite.sh first`); restic restores the app's data with the password from the
  restored network, and it is what it was.
One PASS or FAIL line per check. Afterwards the servers, the mounts and the folder are gone (--keep: left for a look).
"""
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KS = os.path.join(HERE, "bin", "kiwi-server")
W = "/var/kiwi-drill-offsite"
IMAGE = "docker.io/rclone/rclone:1.76.1"
PORT, SMALL_PORT = 18443, 18444
URL = "https://127.0.0.1:%d/kiwi" % PORT
fails = 0


def say(text):
    print(time.strftime("%H:%M:%S"), text, flush=True)


def check(ok, text):
    global fails
    say(("PASS " if ok else "FAIL ") + text)
    fails += 0 if ok else 1
    return ok


def sh(cmd, check_rc=True, env=None, inp=None):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, env=dict(os.environ, **(env or {})), input=inp)
    if check_rc and r.returncode != 0:
        say("command failed (%d): %s\n%s%s" % (r.returncode, cmd if isinstance(cmd, str) else " ".join(cmd), r.stdout[-2000:], r.stderr[-2000:]))
        if "--keep" not in sys.argv:
            cleanup()               # (the servers, the mounts and the folder go also when it stops half way)
        raise SystemExit(1)
    return r


def place(name, size_mb, port):
    """A WebDAV server on a filesystem of its own (a loop device): the offsite host, with what it can hold."""
    img, mnt = "%s/%s.img" % (W, name), "%s/%s" % (W, name)
    sh("truncate -s %dM %s && mkfs.ext4 -q -F %s && mkdir -p %s && mount -o loop %s %s && mkdir -p %s/data/kiwi"
       % (size_mb, img, img, mnt, img, mnt, mnt))
    sh(["podman", "run", "-d", "--name", "off472-" + name, "--network", "host", "-e", "RCLONE_PASS",
        "-v", "%s/dav.pem:/c.pem:ro,z" % W, "-v", "%s/dav.key:/k.pem:ro,z" % W, "-v", "%s/data:/data:z" % mnt,
        IMAGE, "serve", "webdav", "/data", "--addr", "127.0.0.1:%d" % port, "--cert", "/c.pem", "--key", "/k.pem", "--user", "drill"],
       env={"RCLONE_PASS": PW})
    time.sleep(3)
    return "%s/data/kiwi" % mnt


HTTPD = "docker.io/library/httpd:2.4"
HTTPD_CONF = """ServerRoot /usr/local/apache2
Listen 127.0.0.1:%d
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule unixd_module modules/mod_unixd.so
LoadModule authn_core_module modules/mod_authn_core.so
LoadModule authn_file_module modules/mod_authn_file.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule authz_user_module modules/mod_authz_user.so
LoadModule auth_basic_module modules/mod_auth_basic.so
LoadModule dav_module modules/mod_dav.so
LoadModule dav_fs_module modules/mod_dav_fs.so
LoadModule ssl_module modules/mod_ssl.so
User daemon
Group daemon
ErrorLog /proc/self/fd/2
DavLockDB /lock/DavLock
SSLEngine on
SSLCertificateFile /c.pem
SSLCertificateKeyFile /k.pem
DocumentRoot /data
<Directory /data>
  Dav On
  AuthType Basic
  AuthName dav
  AuthUserFile /htpasswd
  Require valid-user
</Directory>
"""


def apache(name, size_mb, port):
    """Apache's WebDAV (mod_dav_fs) on a filesystem of its own: an offsite host that says nothing of its size and answers 507
    when it is full, as WebDAV hosts do."""
    img, mnt = "%s/%s.img" % (W, name), "%s/%s" % (W, name)
    sh("truncate -s %dM %s && mkfs.ext4 -q -F %s && mkdir -p %s && mount -o loop %s %s && mkdir -p %s/data %s/lock && chown 1:1 %s/data %s/lock"
       % (size_mb, img, img, mnt, img, mnt, mnt, mnt, mnt, mnt))
    with open(mnt + "/httpd.conf", "w") as f:
        f.write(HTTPD_CONF % port)
    hashed = sh(["openssl", "passwd", "-apr1", "-stdin"], inp=PW + "\n").stdout.strip()
    with open(mnt + "/htpasswd", "w") as f:
        f.write("drill:%s\n" % hashed)
    os.chmod(mnt + "/htpasswd", 0o644)
    sh(["podman", "run", "-d", "--name", "off472-" + name, "--network", "host", "-v", "%s/httpd.conf:/usr/local/apache2/conf/httpd.conf:ro,z" % mnt,
        "-v", "%s/htpasswd:/htpasswd:ro,z" % mnt, "-v", "%s/dav.pem:/c.pem:ro,z" % W, "-v", "%s/dav.key:/k.pem:ro,z" % W,
        "-v", "%s/data:/data:z" % mnt, "-v", "%s/lock:/lock:z" % mnt, HTTPD])
    time.sleep(3)
    return "%s/data/kiwi" % mnt


def fleet_text(until, url=URL, size="", host_key=""):
    ca = open(W + "/dav.pem").read()
    bs = {"clients": ["app.drill"], "offsite_url": url, "offsite_user": "drill", "offsite_password": PW, "offsite_ca": ca,
          "offsite_bwlimit": "1M", "offsite_time": time.strftime("%H:%M", time.localtime(time.time() - 3600)), "offsite_until": until}
    if size:
        bs["offsite_size"] = size
    if host_key:
        bs["offsite_host_key"] = host_key
    return json.dumps({
        "defaults": {"target": "ucore", "domain": "drill", "timezone": "Europe/Berlin",
                     "admin": {"user": "core", "password": "drillpw", "ssh_keys": [
                         "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl drill"]}},
        "hosts": {"store": {"role": "node", "node": {"modules": ["vpn-client", "reverse-proxy", "backup-server"], "vpn_ip": "10.8.0.9",
                                                     "vpn-client": {"wireguard_config": "secrets/wg.conf"}, "backup-server": bs}},
                  "app": {"role": "node", "node": {"modules": ["vpn-client", "reverse-proxy", "backup"], "vpn_ip": "10.8.0.10",
                                                   "vpn-client": {"wireguard_config": "secrets/wg.conf"},
                                                   "backup": {"servers": ["https://backup.store.drill"]}}}}}, indent=1)


def derived(net, *parts):
    """A secret of the network as its machines get it: from its seed (the store must be open)."""
    prog = "import sys; sys.path.insert(0, %r); from kiwiserver import config; print(config.Fleet.load(sys.argv[1]).derive_secret(*sys.argv[2:]))" \
           % os.path.join(HERE, "lib")
    return sh([sys.executable, "-c", prog, net + "/fleet.yaml"] + list(parts)).stdout.strip()


def render(net, stack, nets):
    """The backup server's backup-offsite.sh and its folder, as this checkout renders them, moved under the drill's."""
    out = W + "/out"
    shutil.rmtree(out, ignore_errors=True)
    sh([KS, "render", net + "/fleet.yaml", "store", "-o", out])
    b = out + "/store/store.stack"
    os.makedirs(stack + "/kn-backup-server", exist_ok=True)
    for n in ("offsite.env", "offsite-ca.pem", "offsite-known_hosts"):
        if os.path.exists(b + "/kn-backup-server/" + n):
            shutil.copy(b + "/kn-backup-server/" + n, stack + "/kn-backup-server/" + n)
    text = open(b + "/kiwi/backup-offsite.sh").read()
    text = re.sub(r"^dir=.*$", "dir=%s/kn-backup-server" % stack, text, flags=re.M)
    text = re.sub(r"^data=[^;\n]*", "data=%s/store" % W, text, flags=re.M)
    text = re.sub(r"^nets=.*$", "nets=%s" % nets, text, flags=re.M)
    text = re.sub(r"^rt=.*$", "rt=%s/rt" % W, text, flags=re.M)
    script = stack + "/backup-offsite.sh"
    with open(script, "w") as f:
        f.write(text)
    return script


RT = """#!/bin/bash
# podman, and W/hook once after the copy's first step (the packs), W/hook-gone once before its deletions: what happens here
# while the copy runs
if [[ -e %(w)s/hook-gone && " $* " == *' lsf -R '* ]]; then mv %(w)s/hook-gone %(w)s/hook.run; bash %(w)s/hook.run; fi
podman "$@"; rc=$?
if [[ -e %(w)s/hook && " $* " == *' --exclude /*/snapshots/** '* ]]; then mv %(w)s/hook %(w)s/hook.run; bash %(w)s/hook.run; fi
exit $rc
"""


def window(script, minutes, size=""):
    """This night's window: from its start until MINUTES from now, and Offsite space SIZE (the rendered line, its values only)."""
    until = time.strftime("%H:%M", time.localtime(time.time() + 60 * minutes))
    text = re.sub(r"^start=(\S+); until=\S*; size=\S*$", lambda m: "start=%s; until=%s; size=%s" % (m.group(1), until, size),
                  open(script).read(), flags=re.M)
    with open(script, "w") as f:
        f.write(text)


def night(script, *argv):
    r = sh(["bash", script] + list(argv), check_rc=False)
    state = dict(x.split("=", 1) for x in open(os.path.dirname(script) + "/kn-backup-server/offsite-state").read().split()) \
        if not argv and os.path.exists(os.path.dirname(script) + "/kn-backup-server/offsite-state") else {}
    return r.returncode, r.stdout + r.stderr, state


def files_of(top):
    return {os.path.relpath(os.path.join(d, n), top): os.path.getsize(os.path.join(d, n)) for d, _s, ns in os.walk(top) for n in ns}


def whole_at_place(stack):
    """Every file the offsite host holds of the store, decrypted, has the size of the one here: nothing half-written there."""
    r = sh(["podman", "run", "--rm", "--network", "host", "--env-file", "%s/env" % W, "-v", "%s/kn-backup-server/offsite-ca.pem:/ca.pem:ro,z" % stack,
            IMAGE, "lsl", "kiwi:", "--exclude", "/.gone/**", "--ca-cert", "/ca.pem"], check_rc=False)
    here = files_of(W + "/store")
    there = {}
    for line in r.stdout.splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4:
            there[parts[3]] = int(parts[0])
    return r.returncode == 0 and all(here.get(n) == s for n, s in there.items()), there


def rclone_env(stack, url):
    """rclone's own settings for a look at the offsite host from here (the password and key from the rendered env)."""
    env = dict(line.split("=", 1) for line in open(stack + "/kn-backup-server/offsite.env").read().splitlines() if "=" in line and not line.startswith("#"))
    ob = lambda v: sh(["podman", "run", "--rm", "-i", "--network", "none", IMAGE, "obscure", "-"], inp=v).stdout.strip().splitlines()[-1]   # noqa: E731
    up, folder = url.rsplit("/", 1)
    lines = ["RCLONE_CONFIG_DAV_TYPE=webdav", "RCLONE_CONFIG_DAV_URL=" + up, "RCLONE_CONFIG_DAV_VENDOR=other", "RCLONE_CONFIG_DAV_USER=drill",
             "RCLONE_CONFIG_DAV_PASS=" + ob(PW), "RCLONE_CONFIG_KIWI_TYPE=crypt", "RCLONE_CONFIG_KIWI_REMOTE=dav:" + folder,
             "RCLONE_CONFIG_KIWI_PASSWORD=" + ob(env["OFFSITE_KEY"]),
             "RCLONE_CONFIG_KIWI_PASSWORD2=" + ob(hashlib.sha256((env["OFFSITE_KEY"] + " salt").encode()).hexdigest()[:32]),
             "RCLONE_CONFIG_KIWI_FILENAME_ENCRYPTION=standard", "RCLONE_CONFIG_KIWI_DIRECTORY_NAME_ENCRYPTION=true"]
    with open(os.open(W + "/env", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write("\n".join(lines) + "\n")


def restic(repo, password, *argv, check_rc=True):
    return sh(["restic", "-r", repo, "--no-cache"] + list(argv), check_rc=check_rc, env={"RESTIC_PASSWORD": password})


def cleanup():
    sh("podman rm -f off472-sftp off472-pin >/dev/null 2>&1", check_rc=False)
    for n in ("big", "small"):
        sh("podman rm -f off472-%s >/dev/null 2>&1; umount %s/%s 2>/dev/null" % (n, W, n), check_rc=False)
    shutil.rmtree(W, ignore_errors=True)


if os.geteuid() != 0:
    sys.exit("as root, on a lab VM")
cleanup()
os.makedirs(W, mode=0o700)
PW = secrets.token_urlsafe(18) + " $HOME 'q\" ;x"           # (with $, quotes and spaces: the account's file is data, not shell)
sh("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 "
   "-days 2 -keyout %s/dav.key -out %s/dav.pem 2>/dev/null" % (W, W))
with open(W + "/rt", "w") as f:
    f.write(RT % {"w": W})
os.chmod(W + "/rt", 0o700)
there = place("big", 700, PORT)
check(sh("curl -s -o /dev/null -w '%%{http_code}' --cacert %s/dav.pem https://127.0.0.1:%d/" % (W, PORT), check_rc=False).stdout == "401",
      "a stand-in WebDAV server on 700 MB answers at %s (it wants a login)" % URL)

# ---- the network, its backup server, and an app's backups -------------------------------------------------------------
net, stack, nets = W + "/net", W + "/stack", W + "/nets"
os.makedirs(net + "/secrets")
os.makedirs(nets, mode=0o700)
with open(net + "/secrets/wg.conf", "w") as f:
    f.write("[Interface]\nPrivateKey = x\n")
with open(net + "/fleet.yaml", "w") as f:
    f.write(fleet_text("07:00"))
out = sh([KS, "secrets", "init", net + "/fleet.yaml"]).stdout
recovery = re.search(r"AGE-SECRET-KEY-(?:PQ-)?1\S+", out).group(0)
with open(os.open(W + "/recovery.key", os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
    f.write(recovery + "\n")
check("PQ-" in recovery, "a made-up network with a secret store, hybrid keys (its recovery key in a file of root's)")
script = render(net, stack, nets)
check("start=" in open(script).read() and "send_networks" in open(script).read(), "its backup server rendered: backup-offsite.sh with the window")
repo, password = W + "/store/app.drill", derived(net, "app.drill", "backup", "repo_password")
os.makedirs(W + "/appdata")
with open(W + "/appdata/hello.txt", "w") as f:
    f.write("the app's data, %s\n" % secrets.token_hex(8))
sh("head -c 200M /dev/urandom > %s/appdata/big.bin" % W)
restic(repo, password, "init")
restic(repo, password, "backup", W + "/appdata", "--host", "app.drill")
want = {n: hashlib.sha256(open(W + "/appdata/" + n, "rb").read()).hexdigest() for n in ("hello.txt", "big.bin")}
check(len(restic(repo, password, "snapshots", "--json").stdout) > 10, "app.drill's repository in the store: 200 MB and a file to check")

# the network backup, as kiwi-server puts it on a backup server with an offsite copy (cli.offsite_copies)
sh([KS, "backup", net + "/fleet.yaml", "--local", W + "/local"])
tar = [n for n in os.listdir(W + "/local") if n.endswith(".tar")][0]
prog = ("import sys; sys.path.insert(0, %r); from kiwiserver import backup, config; f = config.Fleet.load(sys.argv[1]); "
        "open(sys.argv[3] + '/' + backup.offsite_name(), 'wb').write(backup.for_offsite(f, open(sys.argv[2], 'rb').read()))") % os.path.join(HERE, "lib")
sh([sys.executable, "-c", prog, net + "/fleet.yaml", W + "/local/" + tar, nets])
check(len(os.listdir(nets)) == 1, "a network backup for the offsite copy, encrypted once more (%s)" % os.listdir(nets)[0])

# ---- staged: a window of one or two minutes, 1 MB/s ---------------------------------------------------------------------
rclone_env(stack, URL)
nights, ended = 0, []
while nights < 8:
    nights += 1
    window(script, 2)
    rc, said, state = night(script)
    ended.append((rc, state.get("result")))
    if state.get("result") == "clock":
        check(rc == 0 and "the window ended at" in said, "night %d ended by the clock, no failure: %s of %s bytes there"
              % (nights, state.get("copied"), state.get("total")))
        snaps = [n for n in whole_at_place(stack)[1] if "/snapshots/" in n]
        packs_all = all(n in whole_at_place(stack)[1] for n in files_of(W + "/store") if "/data/" in n)
        check(not snaps or packs_all, "night %d: no snapshot there before all its packs" % nights)
    else:
        break
check(nights >= 2, "the first copy took %d nights (staged)" % nights)
check(ended[-1] == (0, "done"), "the last night brought it up to date: %s" % (ended[-1],))
ok, at = whole_at_place(stack)
check(ok and set(at) == set(files_of(W + "/store")), "the offsite host holds every file of the store, each whole (%d files)" % len(at))
check(os.listdir(there + "/network") == os.listdir(nets), "the network backup is there, in the folder network")
names = [n for _d, ds, fs in os.walk(there) for n in ds + fs]
check(not [n for n in names if re.search(r"drill|^(store|app|snapshots|index|data|keys|locks|config)$|fleet|^[0-9a-f]{64}$", n)],
      "the offsite host sees no readable name (%d names)" % len(names))
blob = open(there + "/network/" + os.listdir(nets)[0], "rb").read()
check(b"MANIFEST" not in blob and b"secrets.recipients" not in blob and b"drill" not in blob, "and no readable list in the network backup")

# ---- a network backup cut off at the place: put aside there, never written over, and sent again ---------------------------
name = os.listdir(nets)[0]
with open(there + "/network/" + name, "r+b") as f:
    f.truncate(len(blob) // 2)
window(script, 30)
rc, said, state = night(script)
aside = [n for n in os.listdir(there + "/network") if n.startswith(name + ".") and n.endswith(".differs")]
check(rc == 0 and state.get("network") == "ok" and open(there + "/network/" + name, "rb").read() == blob and len(aside) == 1
      and os.path.getsize(there + "/network/" + aside[0]) == len(blob) // 2,
      "a network backup cut off at the place: put aside there (%s), and the whole one sent again" % (aside or ["none"])[0])

# ---- the store a link to its disk: listed whole, nothing at the place taken for pruned ----------------------------------------
os.symlink(W + "/store", W + "/store-link")
text = open(script).read()
with open(script, "w") as f:
    f.write(re.sub(r"^data=[^;\n]*", "data=%s/store-link/" % W, text, count=1, flags=re.M))
gone = lambda: {n for n in files_of(there) if n.startswith(".gone/")}      # noqa: E731
held = gone()
rc, said, state = night(script)
check(rc == 0 and state.get("result") == "done" and gone() == held, "the store a link to its disk: done, and nothing at the place moved into .gone")
with open(script, "w") as f:
    f.write(text)

# ---- a backup that ends while the copy runs, and the window ends right after ---------------------------------------------
# (a review of #467: the second pass sent its snapshot beside packs still on the way). The place restores alone, whatever stopped
def fetched_check(label):
    """The place's copy of app.drill, fetched into a folder of its own: restic check, and its newest snapshot restored."""
    got, out = W + "/fetched", W + "/fetched-out"
    shutil.rmtree(got, ignore_errors=True)
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(got)
    sh(["podman", "run", "--rm", "--network", "host", "--env-file", "%s/env" % W, "-v", "%s/kn-backup-server/offsite-ca.pem:/ca.pem:ro,z" % stack,
        "-v", "%s:/back:z" % got, IMAGE, "copy", "kiwi:app.drill", "/back", "--ca-cert", "/ca.pem"])
    ok = restic(got, password, "check", "--read-data", check_rc=False).returncode == 0
    snaps = json.loads(restic(got, password, "snapshots", "--json").stdout)
    restored = restic(got, password, "restore", "latest", "--target", out, check_rc=False).returncode == 0
    check(ok and restored, "%s: the place's copy alone passes restic check --read-data, and its newest snapshot restores" % label)
    return {x["id"] for x in snaps}


before = {x["id"] for x in json.loads(restic(repo, password, "snapshots", "--json").stdout)}
until = time.time() + 120
with open(W + "/hook", "w") as f:
    f.write("head -c 30M /dev/urandom > %s/appdata/during.bin\nRESTIC_PASSWORD_FILE=%s/repo.pw restic -r %s --no-cache backup %s/appdata --host app.drill -q\n"
            "sleep $(( %d - $(date +%%s) - 2 )) 2>/dev/null || true\n" % (W, W, repo, W, int(until) // 60 * 60))
with open(W + "/repo.pw", "w") as f:
    f.write(password)
os.chmod(W + "/repo.pw", 0o600)
window(script, 2)
rc, said, state = night(script)
new = {x["id"] for x in json.loads(restic(repo, password, "snapshots", "--json").stdout)} - before
check(len(new) == 1 and state.get("result") in ("clock", "done") and not os.path.exists(W + "/hook"),
      "a backup ended between the copy's steps, and the window ended after (%s, %s)" % (state.get("result"), rc))
at_place = fetched_check("that night")
check(not (new & at_place) and before <= at_place, "its snapshot waits for the next night; the ones before are there")
window(script, 30)
rc, said, state = night(script)
check(rc == 0 and state.get("result") == "done" and new <= fetched_check("the next night"), "the next night brings it, whole")

# ---- a prune here while the copy runs: between its first steps, and right before its deletions -----------------------------
def at_place():
    """The files of app.drill at the place, by name (decrypted)."""
    r = sh(["podman", "run", "--rm", "--network", "host", "--env-file", "%s/env" % W, "-v", "%s/kn-backup-server/offsite-ca.pem:/ca.pem:ro,z" % stack,
            IMAGE, "lsf", "-R", "--files-only", "kiwi:app.drill", "--ca-cert", "/ca.pem"])
    return set(r.stdout.split())


def two_backups(tag):
    for n in (1, 2):
        sh("head -c 8M /dev/urandom > %s/appdata/%s-%d.bin" % (W, tag, n))
        restic(repo, password, "backup", W + "/appdata", "--host", "app.drill")


PRUNE = "RESTIC_PASSWORD_FILE=%s/repo.pw restic -r %s --no-cache forget --keep-last 1 --prune -q\n" % (W, repo)
for where, hook in (("between the packs and the indexes", "hook"), ("right before the deletions", "hook-gone")):
    two_backups(hook)
    held = at_place()
    with open(W + "/" + hook, "w") as f:
        f.write(PRUNE)
    window(script, 30)
    rc, said, state = night(script)
    now = at_place()
    if hook == "hook":
        check(rc != 0 and "app.drill changed here during the copy (a prune)" in said and not os.path.exists(W + "/hook"),
              "a prune %s: the run fails with its word" % where)
        check(held <= now and not [n for n in now - held if n.startswith(("index/", "snapshots/"))],
              "%s: no new index or snapshot of it there, nothing of it deleted there" % where)
    else:
        check(rc != 0 and "a prune here while the copy deleted what was pruned" in said and not os.path.exists(W + "/hook-gone"),
              "a prune %s: the run fails with its word" % where)
        pruned = {n for n in held if not os.path.exists("%s/%s" % (repo, n))}
        check(pruned and pruned <= now, "%s: what it pruned meanwhile is still there tonight (%d files)" % (where, len(pruned)))
    fetched_check("a prune %s, that night" % where)
    window(script, 30)
    rc, said, state = night(script)
    store_snaps = {x["id"] for x in json.loads(restic(repo, password, "snapshots", "--json").stdout)}
    check(rc == 0 and state.get("result") == "done" and fetched_check("a prune %s, the next night" % where) == store_snaps,
          "a prune %s: the next night brings it whole, as the store has it" % where)

# ---- full: Offsite space just above what is there, and a new backup of 100 MB ----------------------------------------
sh("head -c 100M /dev/urandom > %s/appdata/more.bin" % W)
restic(repo, password, "backup", W + "/appdata", "--host", "app.drill")
used = sum(files_of(there).values())
window(script, 30, str(used + ((512 + 60) << 20)))              # (in bytes; room for 60 MiB: a 50th, half a GB at least, is kept free)
rc, said, state = night(script)
check(rc != 0 and state.get("result") == "full" and "the other place is full" in said, "Offsite space: the copy stopped before it was full, and says so")
grew = sum(files_of(there).values()) - used
check((60 - 17) << 20 <= grew <= (60 + 4 * 17) << 20, "rclone stopped it at the byte count: %d MiB more there of 100 MB (room 60 MiB, four "
      "packs of 16 MiB under way at most)" % (grew >> 20))
ok, at = whole_at_place(stack)
new_snaps = [n for n in files_of(W + "/store") if "/snapshots/" in n and n not in at]
check(ok and new_snaps, "every file there whole, and the new backup's snapshot not there (%s)" % ", ".join(new_snaps)[:80])
# a prune here while the place is full: the place keeps its older state whole, it restores alone (a review of #467: the
# deletions of a full night took the old indexes and packs while the new ones had no room there)
before_prune = fetched_check("full, before a prune here")
restic(repo, password, "forget", "--keep-last", "1", "--prune")
rc, said, state = night(script)
check(rc != 0 and state.get("result") == "full", "a prune here, and the place still full: the night ends full (%s)" % state.get("result"))
check(fetched_check("full, after a prune here") == before_prune, "and the place holds the same backups as before the prune")
window(script, 30, "")
rc, said, state = night(script)
check(rc == 0 and state.get("result") == "done", "with more room the next night goes on and is done")

# ---- full: an offsite host smaller than the store, which says nothing of its size -------------------------------------
small_url = "https://127.0.0.1:%d/kiwi" % SMALL_PORT
small = apache("small", 150, SMALL_PORT)
check(sh("curl -s -o /dev/null -w '%%{http_code}' --cacert %s/dav.pem https://127.0.0.1:%d/" % (W, SMALL_PORT), check_rc=False).stdout == "401",
      "a second offsite host, Apache's WebDAV on 150 MB, answers at %s" % small_url)
text = open(net + "/fleet.yaml").read()
with open(net + "/fleet.yaml", "w") as f:
    f.write(fleet_text("07:00", small_url))
small_stack = W + "/stack-small"
small_script = render(net, small_stack, nets)
window(small_script, 30)
rc, said, state = night(small_script)
check(rc != 0 and state.get("result") == "full" and "the other place is full" in said,
      "a smaller offsite host that says nothing of its size: full, and said (%s)" % (re.findall(r"ERROR : [^\n]{0,120}", said) or ["no error line"])[-1])

# ---- an SFTP server's host key set in the settings is the only one: nothing scanned, also when its file is lost -----------
sh(["podman", "run", "-d", "--name", "off472-pin", "--network", "host", "-e", "RCLONE_PASS", "-v", "%s/big/data:/data:z" % W, IMAGE,
    "serve", "sftp", "/data", "--addr", "127.0.0.1:18023", "--user", "drill"], env={"RCLONE_PASS": PW})
time.sleep(3)
right = sh("ssh-keyscan -p 18023 -t ed25519 127.0.0.1 2>/dev/null").stdout.strip()
sh("rm -f %s/wrong %s/wrong.pub; ssh-keygen -q -t ed25519 -N '' -f %s/wrong" % (W, W, W))
wrong = "[127.0.0.1]:18023 " + " ".join(open(W + "/wrong.pub").read().split()[:2])
pin_stack, held = W + "/stack-pin", files_of(there)
with open(net + "/fleet.yaml", "w") as f:
    f.write(fleet_text("", "sftp://127.0.0.1:18023/kiwi", host_key=wrong))
pin_script = render(net, pin_stack, nets)
known = pin_stack + "/kn-backup-server/offsite-known_hosts"
rc, said, state = night(pin_script)
check(rc != 0 and open(known).read().strip() == wrong and files_of(there) == held,
      "SFTP, another host key set than the server's: nothing sent, nothing added to the key's file (%s)" % said.strip().splitlines()[-1][:90])
os.remove(known)
rc, said, state = night(pin_script)
check(rc != 0 and "is not here" in said and not os.path.exists(known) and files_of(there) == held, "SFTP, the set key's file lost: nothing scanned, nothing sent")
with open(net + "/fleet.yaml", "w") as f:
    f.write(fleet_text("", "sftp://127.0.0.1:18023/kiwi", host_key=right))
pin_script = render(net, pin_stack, nets)
rc, said, state = night(pin_script)
check(state.get("result") in ("done", "full") and state.get("used") and "host key" not in said,
      "SFTP, the server's own key set: rclone connects and the run goes on (%s: the 700 MB stand-in has less free than the half GB "
      "kept)" % state.get("result"))
sh("podman rm -f off472-pin >/dev/null 2>&1", check_rc=False)
with open(net + "/fleet.yaml", "w") as f:
    f.write(text)

# ---- every machine gone: only the offsite host, its login and the recovery key ------------------------------------------
for d in (net, stack, small_stack, nets, W + "/store", W + "/local", W + "/out"):
    shutil.rmtree(d, ignore_errors=True)
os.makedirs(W + "/store")
back = W + "/back"
r = sh([KS, "restore", "--offsite", URL, "--offsite-user", "drill", "--offsite-ca", W + "/dav.pem", "--into", back], check_rc=False,
       env={"KIWI_RECOVERY_KEY": recovery, "KIWI_OFFSITE_PASSWORD": PW}, inp="")
check(r.returncode == 0 and os.path.isfile(back + "/fleet.yaml"), "the network is back from the offsite host and the recovery key alone: %s"
      % (r.stdout + r.stderr).strip().splitlines()[-1][:120])
r = sh([KS, "restore", "--offsite", URL, "--offsite-user", "drill", "--offsite-ca", W + "/dav.pem", "--into", W + "/back-2"], check_rc=False,
       env={"KIWI_RECOVERY_KEY": recovery, "KIWI_OFFSITE_PASSWORD": "not-the-password"}, inp="")
check(r.returncode != 0 and "user name and password" in r.stdout + r.stderr, "the recovery key without the login: nothing")
other = [ln for ln in sh("age-keygen -pq 2>/dev/null").stdout.splitlines() if ln.startswith("AGE-")][0]
r = sh([KS, "restore", "--offsite", URL, "--offsite-user", "drill", "--offsite-ca", W + "/dav.pem", "--into", W + "/back-3"], check_rc=False,
       env={"KIWI_RECOVERY_KEY": other, "KIWI_OFFSITE_PASSWORD": PW}, inp="")
check(r.returncode != 0 and not os.path.exists(W + "/back-3/fleet.yaml"), "the login without the recovery key: nothing")
# the same offsite host as an SFTP account: its host key is confirmed before the password goes there
sh(["podman", "run", "-d", "--name", "off472-sftp", "--network", "host", "-e", "RCLONE_PASS", "-v", "%s/big/data:/data:z" % W, IMAGE,
    "serve", "sftp", "/data", "--addr", "127.0.0.1:18022", "--user", "drill"], env={"RCLONE_PASS": PW})
time.sleep(3)
fp = sh("ssh-keyscan -p 18022 -t ed25519 127.0.0.1 2>/dev/null | ssh-keygen -lf - | awk '{print $2}'").stdout.strip()
sftp = [KS, "restore", "--offsite", "sftp://127.0.0.1:18022/kiwi", "--offsite-user", "drill", "--into", W + "/back-sftp"]
r = sh(sftp + ["--offsite-host-key", "SHA256:not-this-one"], check_rc=False, env={"KIWI_RECOVERY_KEY": recovery, "KIWI_OFFSITE_PASSWORD": PW}, inp="")
check(r.returncode != 0 and "nothing was sent there" in r.stdout + r.stderr, "SFTP: another host key than the confirmed one: nothing sent there")
r = sh(sftp, check_rc=False, env={"KIWI_RECOVERY_KEY": recovery, "KIWI_OFFSITE_PASSWORD": PW}, inp="")
check(r.returncode != 0 and fp in r.stdout + r.stderr, "SFTP: unconfirmed, its fingerprint is shown and nothing is sent (%s)" % fp)
r = sh(sftp + ["--offsite-host-key", fp], check_rc=False, env={"KIWI_RECOVERY_KEY": recovery, "KIWI_OFFSITE_PASSWORD": PW}, inp="")
check(r.returncode == 0 and open(W + "/back-sftp/fleet.yaml").read() == open(back + "/fleet.yaml").read(),
      "SFTP: with the confirmed host key the same network comes back")
sh("podman rm -f off472-sftp >/dev/null 2>&1", check_rc=False)
sh([KS, "secrets", "open", back + "/fleet.yaml", "--identity", W + "/recovery.key"])      # (no keyring on this VM)
script = render(back, stack, nets)
rc, said, _state = night(script, "first")
check(rc == 0 and os.path.isdir(W + "/store/app.drill"), "the backup server, rendered from the restored network, brought its store back from the offsite copy")
password = derived(back, "app.drill", "backup", "repo_password")
restic(repo, password, "restore", "latest", "--target", W + "/restored")
got = {n: hashlib.sha256(open(W + "/restored" + W + "/appdata/" + n, "rb").read()).hexdigest() for n in want}
check(got == want, "the app's data restored from it with the restored network's password, as it was")
check(restic(repo, password, "check", check_rc=False).returncode == 0, "restic check: the repository is whole")

if "--keep" in sys.argv:
    say("kept: %s, the servers off472-big and off472-small" % W)
else:
    cleanup()
say("%s: %d failed" % ("PASSED" if not fails else "FAILED", fails))
sys.exit(1 if fails else 0)
