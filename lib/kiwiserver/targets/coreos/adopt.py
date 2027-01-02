"""Give a starter machine the files it would have received from Ignition."""
import shlex
import subprocess

from ... import remote, unlock, util
from ...util import KiwiError
from . import install as coreos

_COREOS_HEAD = r"""
set -eu
D=$(cd "$(dirname "$0")" && pwd)
[ -e /run/ostree-booted ] || { echo "not a CoreOS system: this adopts a machine the starter stick installed" >&2; exit 3; }
put() {     # put <file of the bundle> <mode> <path> [keep: not over a file that is there]
    if [ "${4:-}" = keep ] && [ -e "$3" ]; then return 0; fi
    install -D -m "$2" "$D/$1" "$3"
    restorecon -F "$3" 2>/dev/null || true
}
"""

_COREOS_USER = r"""
U=%(user)s
id -u "$U" >/dev/null 2>&1 || useradd -m "$U"
for g in %(groups)s; do getent group "$g" >/dev/null && usermod -aG "$g" "$U"; done
%(password)s
H=$(getent passwd "$U" | cut -d: -f6)
install -d -m 0700 -o "$U" -g "$U" "$H/.ssh" "$H/.ssh/authorized_keys.d"
# where Ignition puts the keys of an install: the machine is then like an installed one
install -m 0600 -o "$U" -g "$U" "$D/authorized_keys" "$H/.ssh/authorized_keys.d/ignition"
restorecon -RF "$H/.ssh" 2>/dev/null || true
hostnamectl set-hostname "$(cat /etc/hostname)" 2>/dev/null || true
"""


def coreos_files(host, role_script, root_encrypted=False):
    """What Ignition gives a CoreOS machine at its install, for one that runs already: a script
    and the files it puts in place, name -> (text, mode). `root_encrypted`: its root is in LUKS
    already (the starter stick's, with a TPM)."""
    rings = unlock.wanted(host)
    if rings and not root_encrypted:
        raise KiwiError("%s: its disk is not encrypted, and a disk in use cannot be encrypted. Take `unlock` out of its "
                        "settings, or install the machine anew: the starter stick encrypts it on a machine with a TPM 2.0"
                        % host.name)
    bu = coreos.build_butane(host, role_script)
    storage = bu.get("storage") or {}
    if bu.get("boot_device") or storage.get("luks") or storage.get("disks") or storage.get("filesystems"):
        raise KiwiError("%s: a disk that is in use cannot be changed. Install the machine from its own install media"
                        % host.name)
    if bu.get("kernel_arguments"):
        raise KiwiError("%s: kernel arguments come with an install, not with a machine that runs" % host.name)
    out, lines = {}, [_COREOS_HEAD]
    if rings:       # what Ignition would set for rings: the network before the root, at the next start
        lines.append(unlock.OSTREE_WAITS)
        lines.append("ostree_waits kargs %s >/dev/null" % " ".join(
            shlex.quote("--append-if-missing=%s" % k) for k in coreos._unlock_kargs(host, [True])))
    for d in storage.get("directories") or []:
        lines.append("install -d -m %04o %s" % (int(d.get("mode", 0o755)), shlex.quote(d["path"])))
    for i, f in enumerate(storage.get("files") or []):
        contents = f.get("contents") or {}
        if set(contents) - {"inline"} or set(f) - {"path", "mode", "overwrite", "contents"}:
            raise KiwiError("%s: %s cannot be put on a machine that runs (only plain files with their text are)"
                            % (host.name, f.get("path")))
        out["f%d" % i] = (contents.get("inline", ""), 0o600)
        lines.append("put f%d %04o %s%s" % (i, int(f.get("mode", 0o644)), shlex.quote(f["path"]),
                                              "" if f.get("overwrite", True) else " keep"))
    for ln in storage.get("links") or []:
        lines.append("ln -sfn %s %s" % (shlex.quote(ln["target"]), shlex.quote(ln["path"])))
    user = bu["passwd"]["users"][0]
    out["authorized_keys"] = ("".join(k.rstrip("\n") + "\n" for k in user.get("ssh_authorized_keys") or []), 0o600)
    lines.append(_COREOS_USER % {
        "user": shlex.quote(user["name"]),
        "groups": " ".join(shlex.quote(str(g)) for g in user.get("groups") or []),
        "password": ("usermod -p %s \"$U\"" % shlex.quote(user["password_hash"])) if user.get("password_hash") else ""})
    now, later = [], []
    for i, u in enumerate((bu.get("systemd") or {}).get("units") or []):
        name = shlex.quote(u["name"])
        if u.get("contents"):
            out["u%d" % i] = (u["contents"], 0o600)
            lines.append("put u%d 0644 /etc/systemd/system/%s" % (i, name))
        for j, drop in enumerate(u.get("dropins") or []):
            out["u%d-%d" % (i, j)] = (drop.get("contents", ""), 0o600)
            lines.append("put u%d-%d 0644 /etc/systemd/system/%s.d/%s" % (i, j, name, shlex.quote(drop["name"])))
        if u.get("mask"):
            later.append("systemctl mask %s" % name)
        elif u.get("enabled") is False:
            later.append("systemctl disable --now %s 2>/dev/null || true" % name)
        elif u.get("enabled"):
            # a service of the system, or a timer, starts as it would have at the first boot. The first-boot
            # units (the role) wait: `apply` runs the role right after this
            (now if not u.get("contents") or u["name"].endswith(".timer") else later).append(
                "systemctl enable %s%s" % ("--now " if not u.get("contents") or u["name"].endswith(".timer") else "", name))
    lines += ["systemctl daemon-reload"] + later + now
    lines += ["sshd -t", "systemctl reload sshd", 'echo "adopted: $U has the admin SSH keys"', ""]
    out["adopt.sh"] = ("\n".join(lines), 0o700)
    return out


def run_coreos(host, login, role_script, key=None, runner=subprocess.run):
    """Take over a machine that runs CoreOS: copy the files and run the script, as `login`
    (the user the starter made, with sudo) with `key`. Returns the admin target."""
    from ... import adopt
    opts = ["-o", "ConnectTimeout=15", "-o", "BatchMode=yes"] + remote.ALIVE_TAKEOVER
    if key:
        opts += ["-i", key, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none"]
    if remote.KNOWN_HOSTS:
        opts += ["-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=%s" % remote.KNOWN_HOSTS]
    url = login if login.startswith("ssh://") else "ssh://" + login
    who = url[len("ssh://"):].rsplit("@", 1)
    if len(who) != 2:
        raise KiwiError("--as wants the machine's login, user@address (as in: core@192.168.1.30)")
    ssh = ["ssh"] + opts + ["-p", str(remote.port_of(url)), "%s@%s" % (who[0], remote.address_of(url))]
    r = runner(ssh + ["sudo cryptsetup status root >/dev/null 2>&1 && echo encrypted || echo plain"],
               capture_output=True, text=True)
    root_encrypted = r.returncode == 0 and (r.stdout or "").strip() == "encrypted"
    files = adopt.coreos_files(host, role_script, root_encrypted)
    dest = "/var/tmp/kiwi-adopt"       # not /tmp: the files hold the role script, and /tmp is everyone's
    r = runner(ssh + ["sudo rm -rf %s && sudo install -d -m 0700 %s && sudo tar -xz -C %s" % (dest, dest, dest)],
               input=adopt.archive(files))
    if r.returncode != 0:
        raise KiwiError("%s: could not copy the files to %s" % (host.name, login))
    util.say("%s: taking it over" % host.name)
    r = runner(ssh + ["sudo bash %s/adopt.sh; rc=$?; sudo rm -rf %s; exit $rc" % (dest, dest)])
    if r.returncode != 0:
        raise KiwiError("%s: the adopt script exited with %d" % (host.name, r.returncode))
    tgt = adopt.admin_target(host, login)
    adopt._check_login(host, tgt)
    return tgt
