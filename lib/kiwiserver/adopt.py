"""A machine that already runs Debian becomes a fleet host without a reinstall: a board that
boots its maker's image from SD or eMMC (Armbian, the Odroid or Banana Pi Debian, Raspberry Pi
OS), or any Debian someone installed by hand.

Once, over SSH with the board's own login (a password works): the admin user with the fleet's
keys and passwordless sudo, the sshd and update settings — what the installer's late command
puts on a fresh install. From then on it is a host like the others and `apply` gives it its
role. Its disk, partitions and network stay as they are.

A machine that runs Fedora CoreOS already (the one the starter stick installed) is taken over
the same way: what Ignition would have written at an install (files, units, the admin user's
keys) is put in place over SSH, with a key instead of a password. What only an install can do
(encrypting the disk, kernel arguments) is refused. A disk the stick encrypted already (opened by
the machine's TPM until now) is kept: `apply` binds it to the network's rings and the key for the
console, and removes the TPM (docs/design/encryption.md).
"""
import contextlib
import io
import os
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
import time

from . import targets as systems
from . import atrest, backup, remote, util
from .targets.coreos.adopt import run_coreos  # noqa: F401
from .targets.debian.adopt import network_script, script  # noqa: F401
from .util import KiwiError


def _ssh_system(host):
    system = systems.get(host.target)
    if system.ADOPT != "ssh":
        raise KiwiError("%s: adopt is for target: debian or armbian, or coreos for a machine the starter stick installed "
                        "(its target is %s)" % (host.name, host.target))
    return system


def bundle_files(host, lock_root=False):
    return _ssh_system(host).adopt_files(host, lock_root=lock_root)


def bundle(host):
    """A tar.gz of the script and its files, as bytes."""
    return archive(bundle_files(host))


def archive(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, (text, mode) in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), mode
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def coreos_files(host, role_script, root_encrypted=False):
    """What Ignition gives a CoreOS machine at its install, for one that runs already: a script
    and the files it puts in place, name -> (text, mode). `root_encrypted`: its root is in LUKS
    already (the starter stick's, with a TPM)."""
    system = systems.get(host.target)
    if system.ADOPT != "starter":
        raise KiwiError("%s: a machine that runs CoreOS is adopted as target: coreos (its target is %s)"
                        % (host.name, host.target))
    return system.adopt_files(host, role_script, root_encrypted=root_encrypted)


# seconds between the tries of the last check: sshd has just read its settings again and takes no connection for a moment
# (a board, 27 Dec 2026, 1 of 2 runs: everything was done on it, and the adoption ended as failed)
LOGIN_WAITS = (1, 2, 4, 8, 15)


def _lets_in(tgt):
    """Does the admin user get in with the admin SSH key? Asked again for half a minute before the answer is no."""
    for wait in LOGIN_WAITS:
        if remote.run_ok(tgt):
            return True
        time.sleep(wait)
    return remote.run_ok(tgt)


def _check_login(host, tgt):
    if not _lets_in(tgt):
        raise KiwiError("%s: adopted, but %s does not let the admin SSH key in" % (host.name, tgt))


def admin_target(host, login):
    """The admin user at the address the board's login used, on the same port."""
    address = login[len("ssh://"):] if login.startswith("ssh://") else login
    address = address.rsplit("@", 1)[-1]
    if address.count(":") == 1:
        address = address.rsplit(":", 1)[0]
    return remote.with_port("%s@%s" % (host.admin["user"], address), remote.port_of(login))


def forget_host_key(login, runner=subprocess.run):
    """A board flashed again has a new host key: the fleet forgets the old one of that address."""
    if not remote.KNOWN_HOSTS:
        return
    address = remote.address_of(login if login.startswith("ssh://") else "ssh://" + login)
    port = remote.port_of(login)
    name = address if port == 22 else "[%s]:%d" % (address, port)
    with remote.writing():
        runner(["ssh-keygen", "-R", name, "-f", remote.KNOWN_HOSTS], capture_output=True)
        with contextlib.suppress(FileNotFoundError):
            os.remove(remote.KNOWN_HOSTS + ".old")


SSH_PASSWORD = "Enter the login password for SSH."
SUDO_PASSWORD = "Enter the login password for sudo."


# Before the copy: a takeover that was stopped here runs on over there until its apt-get is through. Two at once would share one folder (lab, 2 Jan 2027)
STILL = 75
EARLIER = "i=0; while pgrep -f '%%s/[a]dopt.sh' >/dev/null 2>&1; do i=$((i+1)); [ $i -le 60 ] || exit %d; sleep 2; done; " % STILL
ANOTHER_KEY = "It shows another key now."
OTHER_KEY = "Kiwi knew another key at this address."       # (a machine that had it before, or this one before it was installed anew)


def fingerprints(names):
    """The public choices passed from the command to the page and Kiwi Server."""
    return [n.removeprefix("fingerprint ") for n in names if n.startswith("fingerprint ")]


def asked_why(said):
    """ANOTHER_KEY or OTHER_KEY, whichever the command's error or its names begin with, with a space before it: it stands after
    ui.SSH_COMPARE. "" for neither."""
    said = [said] if isinstance(said, str) else said
    return next((" " + w for w in (ANOTHER_KEY, OTHER_KEY) if any(s.startswith(w) for s in said)), "")


def _question(keys, why=""):
    question([fp for _, fp in keys], why)


def question(fingerprints, why=""):
    """Ends the command with the question which of these a person sees on the machine."""
    first = fingerprints[0].split()[0]
    prefix = why + " " if why else ""
    if why:
        util.tell(why)
    error = util.NamedError("host-key-new", prefix + "Compare the SSH host key and run this again with --fingerprint %s." % first,
                           prefix + "Compare the SSH host key %s and send it again." % first)
    error.fingerprints = fingerprints
    for fp in fingerprints:
        util.tell("fingerprint " + fp)
    raise error


def _shown(login, runner):
    try:
        keys = remote.host_keys(remote.address_of(login), remote.port_of(login), runner, jump=os.environ.get("KIWI_SSH_JUMP", "").strip())
    except (OSError, subprocess.TimeoutExpired):
        keys = []
    if not keys:
        raise KiwiError("The machine did not show an SSH host key.")
    return keys


def _pin(tmp, key):
    """Only this key can authenticate the server, including on a reconnect for sudo."""
    path = os.path.join(tmp, "known_hosts")
    util.write_text(path, "kiwi-setup %s\n" % key, 0o600)
    kind = key.split()[0]
    algorithms = "rsa-sha2-512,rsa-sha2-256" if kind == "ssh-rsa" else kind
    return remote._only_known(path) + ["-o", "HostKeyAlgorithms=" + algorithms]


def image_key(host):
    """The setup key kept with a board's one-time disk key."""
    if systems.get(host.target).MEDIA == "board":
        from . import luks
        if luks.one_time_key(host):
            with contextlib.suppress(FileNotFoundError):
                return util.read_text(luks._path(host.fleet, host.name, "host")).strip()
    return ""


def _host_key(host, login, tmp, runner, new, fingerprint, terminal, proven=False):
    """SSH options, the key to record after login, what to say when the machine shows another one ("": it is refused), and the keys that
    count. A key that Kiwi handed out itself (a setup's, a board image's) or proved (`proven`: an install of its own) is the only one. One that is merely on record for the address may be that of
    a machine that had it before: a person who compares the fingerprint replaces it."""
    address, port = remote.address_of(login), remote.port_of(login)
    trust = remote.setup_opts(login)
    image = "" if trust else image_key(host)
    if trust:
        known = remote._keys_at("kiwi-setup", remote._SETUP_KEYS[address])
    elif image:         # (before the key on record for the address: a board written anew has the one that its new image brought)
        known, trust = [image], _pin(tmp, image)
    else:
        name = remote.recorded_as(address, port) if not new else ""
        known = remote._keys_at(name) if name else []
        if known:
            trust = remote._only_known(remote.KNOWN_HOSTS, name)
    fixed = bool(image or proven or remote.setup_opts(login))
    if trust:
        # A retry may carry a fingerprint after the previous login already put its key on record.
        if fingerprint:
            for line, fp in remote.fingerprints(["kiwi-setup " + k for k in known], runner):
                if fp.split()[0] == fingerprint:
                    return _pin(tmp, line.split(" ", 1)[1]), image, "", known
            if fixed:
                raise KiwiError("The SSH host key differs from the one on record.")
        else:
            return trust, image, "" if fixed else OTHER_KEY, known

    keys = _shown(login, runner)
    if not fingerprint and terminal and sys.stdin.isatty():
        print("SSH host key", keys[0][1])
        if input("Continue? [y/N] ").strip().lower() not in ("y", "yes"):
            raise KiwiError("The SSH host key was not confirmed.")
        fingerprint = keys[0][1].split()[0]
    for line, fp in keys:
        if fingerprint and fp.split()[0] == fingerprint:
            key = " ".join(line.split()[1:3])
            return _pin(tmp, key), key, ANOTHER_KEY, [key]
    _question(keys, ANOTHER_KEY if fingerprint else "")


def _remember(login, key, new):
    if not key or not remote.KNOWN_HOSTS:
        return
    address, port = remote.address_of(login), remote.port_of(login)
    name = address if port == 22 else "[%s]:%d" % (address, port)
    with remote.writing():
        recorded = remote.recorded_as(address, port)
        if recorded and (known := remote._keys_at(recorded)):
            if key in known:
                return
            if not new:
                raise KiwiError("The SSH host key on record changed during login.")
            util.say("Another SSH host key was on record for %s. It is replaced." % address)
            if recorded == name:
                for old in known:
                    remote.replace_key([name], old, key)
                return
        with open(os.open(remote.KNOWN_HOSTS, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600), "a", encoding="utf-8") as f:
            f.write("%s %s\n" % (name, key))


def _other_keys(login, known, runner, said):
    """The keys the machine shows now, where the login failed because none of them counts; [] for every other failure. `said`: what ssh
    said, None where it said it on the terminal."""
    if said is not None and not any(word in said for word in (b"Host key verification failed", b"HOST IDENTIFICATION HAS CHANGED",
                                                              b"no matching host key type")):
        return []
    try:
        keys = _shown(login, runner)
    except KiwiError:
        if said is not None:
            raise
        return []
    return [] if said is None and any(" ".join(line.split()[1:3]) in known for line, _ in keys) else keys


def run(host, login, runner=subprocess.run, new_host_key=False, password=None, taken=None, fingerprint="", proven=False):
    """Copy the bundle and run it, asking for the login's password and sudo's on this
    terminal if they are needed; `password`: given once instead (the control page, the app), to
    ssh through an askpass that reads it from a file in RAM, and to sudo on its stdin. "": a key and no prompt.
    `taken`: called once the machine has all an adoption puts on it, before the last look at its login.
    `proven`: the SSH host key on record is that of an install of Kiwi's own; no other one counts.
    Returns the admin target."""
    _ssh_system(host)
    user = (login[len("ssh://"):] if login.startswith("ssh://") else login).rsplit("@", 1)
    if len(user) != 2:
        raise KiwiError("--as wants the board's login, user@address (as in: odroid@192.168.2.40)")
    if not re.fullmatch(r"[a-zA-Z0-9._:%][a-zA-Z0-9._:%-]*", remote.address_of(login)) or user[0].startswith("-"):
        raise KiwiError("Give one SSH login and address.")
    sudo = "" if user[0] == "root" else "sudo "
    # (Stop ends the command with SIGTERM: the password must not stay in RAM, as it did in the lab, 2 Jan 2027)
    with backup.stopped_as_interrupt(), tempfile.TemporaryDirectory(prefix="kiwi-adopt-", dir=remote.ram_folder()) as tmp:
        trust, key, another, known = _host_key(host, login, tmp, runner, new_host_key, fingerprint, password is None, proven)
        env = remote.no_desktop_askpass()     # on this terminal, never the desktop's dialog
        if password:                        # no terminal: ssh asks the launcher, which reads it from RAM
            env = remote.askpass_env(password, tmp)
        # one connection, its password asked once; the host key goes to the fleet's known_hosts
        # IdentitiesOnly: an agent with many keys offers them all and the board hangs up before it
        # asks for its password ("Too many authentication failures", 23 Nov 2026)
        opts = ["-o", "ConnectTimeout=15", "-o", "ControlMaster=auto", "-o", "ControlPath=%s/c" % tmp,
                "-o", "ControlPersist=120", "-o", "IdentitiesOnly=yes"] + remote.ALIVE_TAKEOVER + remote.jump_opts()
        if remote.KNOWN_HOSTS and os.path.isfile(host.fleet.resolve_path("secrets/admin_ed25519")):
            opts += ["-i", host.fleet.resolve_path("secrets/admin_ed25519")]    # a board kiwi-server built takes it
            # and the person's own keys, which a rented server was ordered with: with an -i, ssh leaves its usual ones out
            for own in ("id_ed25519", "id_ecdsa", "id_rsa"):
                if os.path.isfile(os.path.expanduser("~/.ssh/" + own)):
                    opts += ["-i", os.path.expanduser("~/.ssh/" + own)]
        opts += trust
        dest = "/tmp/kiwi-adopt"
        if password is not None:
            opts += ["-o", "NumberOfPasswordPrompts=1", "-o", "BatchMode=no"] if password else ["-o", "BatchMode=yes"]
        # with the copy: what its disk is (atrest.py). A disk that is not encrypted gets no secret, so a machine
        # nobody accepted like that is not taken over at all
        r = runner(["ssh"] + opts + [login, EARLIER % dest + "rm -rf %s && mkdir -m 0700 %s && tar -xz -C %s && { %s}"
                                     % (dest, dest, dest, atrest.PROBE)],
                   # (without a password given, ssh asks on this terminal: what it says belongs there too, as "Permission denied, please try again.")
                   input=bundle(host), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE if password is not None else None)
        if r.returncode == 255 and another and (keys := _other_keys(login, known, runner, r.stderr)):
            _question(keys, another)
        if r.stderr:
            sys.stderr.write(r.stderr.decode(errors="replace"))
            if password is not None and r.returncode != 0 and b"Permission denied" in r.stderr:
                # (it said "could not copy the adopt files": the password was wrong)
                if password:
                    raise util.NamedError("login-refused", "%s: %s does not let %s in with this password. Is it the right one, and does its "
                                          "SSH server take passwords for %s?" % (host.name, user[1], user[0], user[0]))
                methods = r.stderr.partition(b"Permission denied (")[2].partition(b")")[0].split(b",")
                if b"password" in methods or b"keyboard-interactive" in methods:
                    raise util.NamedError("login-refused", SSH_PASSWORD)
                if r.returncode == 255:
                    raise KiwiError("Check the user name and its SSH key.")
        if r.returncode == STILL:
            raise KiwiError("%s: an earlier takeover still runs there. Try again in a few minutes." % host.name)
        if r.returncode != 0:
            raise KiwiError("%s: could not copy the adopt files to %s" % (host.name, login))
        _remember(login, key, new_host_key or bool(fingerprint) or key == image_key(host))
        why = atrest.refusal(host, atrest.said(r.stdout or b""))
        if why:
            runner(["ssh"] + opts + [login, "rm -rf %s" % dest], env=env)
            runner(["ssh"] + opts + ["-O", "exit", login], capture_output=True)
            raise KiwiError(why + ". Nothing was changed on it")
        if password is not None:            # sudo takes it on its stdin, once
            util.say("%s: taking it over" % host.name)
            inner = "sh %s/adopt.sh; rc=$?; rm -rf %s; exit $rc" % (dest, dest)
            how = "sudo -S -p ''" if password else "LC_ALL=C sudo -n"
            cmd = "%s sh -c %s" % (how, shlex.quote(inner)) if sudo else inner
            r = runner(["ssh"] + opts + [login, cmd], input=(password + "\n").encode() if password else b"", env=env,
                       stderr=subprocess.PIPE if sudo and not password else None)
            if sudo and not password and r.stderr:
                sys.stderr.write(r.stderr.decode(errors="replace"))
                if r.returncode and b"sudo: a password is required" in r.stderr:
                    # sudo never ran the script or its cleanup. The login still owns the copy.
                    runner(["ssh"] + opts + [login, "rm -rf %s" % dest], env=env)
                    runner(["ssh"] + opts + ["-O", "exit", login], capture_output=True)
                    raise util.NamedError("login-refused", SUDO_PASSWORD)
        else:
            util.say("%s: taking it over (sudo may ask for the password of %s)" % (host.name, user[0]))
            r = runner(["ssh", "-t"] + opts + [login, "%ssh %s/adopt.sh; rc=$?; %srm -rf %s; exit $rc" % (sudo, dest, sudo, dest)],
                       env=env)
        runner(["ssh"] + opts + ["-O", "exit", login], capture_output=True)
        if r.returncode != 0:
            raise KiwiError("%s: the adopt script exited with %d" % (host.name, r.returncode))
    remote.installed_anew(host, login)
    tgt = admin_target(host, login)
    if taken:
        taken()
    _check_login(host, tgt)
    return tgt
