"""The spare control node takes over (docs/design/control-twice.md), with a password, admin device or recovery key.

On the spare, in this order:

1. The key opens the received data, in RAM. What a newer release wrote in a form this one cannot read is refused before
   that, and again for the newest data of step 2 (readable).
2. The control node is asked over SSH. When it answers it hands over: no job runs there, it stops, its newest data comes
   here. Stopped it starts again by itself after BACK minutes, whatever happens here, and sooner once this machine answers
   that no takeover runs here any more (SOON: it lost its power in the middle, or it is the control node already).
3. The data goes into .taking, whole, on the disk.
4. control/charge says "acting" with a higher number: the one step that decides. Before it, a restart leaves the spare as it
   was, and the control node goes on. After it, a restart finishes the rest (settle), and the control node before learns
   the higher number from here or from a master (charge.py) and becomes the spare.
5. The files go to their place; the one before is told, when it answers; this process starts anew as the control node.
"""
import base64
import contextlib
import hmac
import io
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import zlib

from . import charge as chargemod, config, controlsync, selfupdate, shape as shapemod, spare, store as storemod, storeopen, util
from .util import KiwiError

TAKING = ".taking"
LIST = "LIST"
BACK = 15               # minutes after which the control node that was stopped for a handover starts again
# The control node's container by its machine's runtime, as its last apply wrote it (kiwi-stack's stack.env): under podman it is
# a unit, under docker a part of one compose project, which starts it again at boot too. "$@" starts it
RUNTIME = r'''c=kn-control
if [ "$(sed -n 's/^STACK_RUNTIME=//p' /etc/kiwi-server/stack.env 2>/dev/null | tr -dc a-z)" = docker ]; then
    runs() { [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = true ]; }
    halt() { docker stop "$c" >/dev/null; }
    anew() { docker restart "$c" >/dev/null; }
    set -- docker start "$c"
else
    runs() { systemctl is-active --quiet "$c.service"; }
    halt() { systemctl stop "$c.service"; }
    anew() { systemctl restart "$c.service"; }
    set -- systemctl start "$c.service"
fi
'''
# On the control node's machine while it waits for BACK: the spare is asked every 10 s at the addresses this machine reaches it
# at, with the network's CA alone (the control node's own copy; without it nothing starts here before the timer). It answers
# and no takeover runs there (its power was cut in the middle, and the person's password went with its RAM), or it is the
# control node already: this one starts now. Started as the control node it asks who has the higher number before it acts
# (charge.py), as after its timer. While the takeover runs there (also when its charge says acting already, before it told
# this one) nothing starts, and the first answer that says so ends the round. Arguments: the CA file, then curl's --resolve
# values (asked_at)
SOON = 'ca=$1; shift; asks="$*"\n[ -s "$ca" ] || exit 0\n' + RUNTIME + r'''for i in $(seq 90); do
    runs && exit 0
    for at in $asks; do
        said=$(curl -sf --max-time 5 --cacert "$ca" --resolve "$at" "https://${at%%:*}/api/charge") || continue
        case "$said" in
            *'"taking":true'*) break ;;
            *'"taking":false'*|*'"role":"acting"'*) anew; systemctl stop kiwi-control-back.timer 2>/dev/null; exit 0 ;;
        esac
    done
    sleep 10
done'''
# On the control node's machine, as root: its jobs, then it stops, and its newest data comes as a tar behind one line
HAND = r'''cd %(dir)s 2>/dev/null || { echo none; exit 0; }
''' + RUNTIME + r'''busy=$(cat /dev/shm/kn-control/working 2>/dev/null | head -c 300 | tr '\n' ' ')
if [ -n "$busy" ] && [ %(force)d = 0 ] && runs; then echo "busy $busy"; exit 0; fi
systemctl stop kiwi-control-back.timer kiwi-control-soon.service 2>/dev/null; systemctl reset-failed kiwi-control-back.service kiwi-control-soon.service 2>/dev/null
systemd-run --quiet --collect --on-active=%(back)dmin --unit=kiwi-control-back "$@" || { echo "failed its way back could not be set"; exit 0; }
halt || { "$@" >/dev/null; echo "failed it did not stop"; exit 0; }
systemd-run --quiet --collect --unit=kiwi-control-soon sh -c %(soon)s sh "$PWD/control/ca.pem" %(spare)s 2>/dev/null
echo handed
{ for f in %(files)s; do [ -f "$f" ] && echo "$f"; done; find control -type f | grep -vE '^control/(%(stays)s)(/|$)'; } | sort -u | tar -cz -T -'''
UNDO = RUNTIME + r'''"$@" >/dev/null && { systemctl stop kiwi-control-back.timer kiwi-control-soon.service 2>/dev/null; echo started; }'''
# It is the spare now: said on its disk first, then nothing of the open store stays, then it starts as the spare. Started again
# meanwhile (SOON, its timer, a person): it is left as it is. It learns the higher number itself and stands down, and keeps what
# it changed meanwhile (Control.stand_down, keep_unsent)
FINISH = r'''cd %(dir)s || exit 1; umask 077; mkdir -p control
''' + RUNTIME + r'''if runs; then systemctl stop kiwi-control-back.timer kiwi-control-soon.service 2>/dev/null; echo runs; exit 0; fi
printf '%%s\n' %(charge)s > control/charge.new && sync control/charge.new && mv -f control/charge.new control/charge && sync control || exit 1
rm -f control/auto.key control/auto.jwe control/auto.jwe.json; rm -rf /dev/shm/kn-control/* /dev/shm/kn-control/.[!.]*
anew; systemctl stop kiwi-control-back.timer kiwi-control-soon.service 2>/dev/null; echo spare'''


def ram():
    return os.environ.get("KIWI_STORE_RAM") or os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm"


# ---- the files on this disk ------------------------------------------------------------------
def laid(folder):
    """{name: bytes} of the network data in `folder` and what goes along with it."""
    return dict(spare.net_files(folder), **spare.state_files(folder))


def readable(folder, me):
    """This release reads the network data in `folder` (shape.py). KiwiError: it cannot."""
    why = shapemod.unread(shapemod.mark(os.path.join(folder, "control")), me)
    if why:
        raise KiwiError("the network data cannot be used: %s" % why)


def lay_out(fleet_dir, files):
    """`files` ({path in the network folder: bytes}) into .taking, whole on the disk; nothing counts yet."""
    folder = os.path.join(fleet_dir, TAKING)
    shutil.rmtree(folder, ignore_errors=True)
    for name, data in dict(files, **{LIST: "".join(n + "\n" for n in sorted(files)).encode()}).items():
        path = os.path.join(folder, "files" if name != LIST else "", name)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        tmp = util.tmp_name(path)
        util.write_bytes(tmp, data, 0o644 if name == storemod.RECIPIENTS else 0o600)
        util.settle(tmp, path)


def settle(fleet_dir):
    """At every start, before anything is read: a takeover cut off is finished when this machine is the control node by its
    charge, and forgotten when it is not. True when files were moved."""
    folder = os.path.join(fleet_dir, TAKING)
    if not os.path.isdir(folder):
        return False
    done = False
    if chargemod.read(fleet_dir)["role"] == chargemod.ACTING:
        try:
            listed = util.read_text(os.path.join(folder, LIST)).split("\n")[:-1]
        except OSError:
            listed = None           # (moved in already: only the folder is left)
        if listed is not None:
            olds = list(spare.NETWORK + controlsync.PLAIN)
            if any(spare.travels(n) for n in listed):
                olds += spare.state_names(fleet_dir)
            for name in olds:
                if name not in listed:      # an older file of this machine's own time as the control node
                    with contextlib.suppress(FileNotFoundError):
                        os.remove(os.path.join(fleet_dir, name))
            for name in listed:
                src, path = os.path.join(folder, "files", name), os.path.join(fleet_dir, name)
                if os.path.exists(src):     # (moved before the restart: in its place)
                    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
                    util.settle(src, path)
                    done = True
            os.remove(os.path.join(folder, LIST))
    shutil.rmtree(folder, ignore_errors=True)
    return done


def tidy(fleet_dir):
    """At the start of a spare: nothing here opens the network's data, on the disk or in RAM (a control node that stood
    down and was cut off in the middle of it)."""
    from . import control
    for name in ("auto.key", "auto.jwe", "auto.jwe.json", selfupdate.HANDED):      # (and no update waits for its restart any more)
        with contextlib.suppress(FileNotFoundError):
            os.remove(os.path.join(fleet_dir, "control", name))
    st = storemod.Store(fleet_dir)
    if st.exists() and st.is_open():
        with contextlib.suppress(FileNotFoundError):        # (first: closing it is refused while a push lies there that was never opened)
            os.remove(os.path.join(st.runtime(), "fleet", control.Control.KEY))
        with st.closing() as free:
            if free:
                st.lock()
            else:
                data = storemod.snapshot(st.link) if st.changed() else None
                if data is not None:
                    st.keep("secrets", data)
                else:
                    data = st.keep_if_replaced()
                st.close_kept(data)
    for name in ("fleet.yaml", "federation.yaml"):
        if os.path.islink(os.path.join(fleet_dir, name)):
            os.remove(os.path.join(fleet_dir, name))


# ---- what a control node that is replaced had and never sent -----------------------------------
UNSENT = "unsent"


def keep_unsent(fleet_dir, work, acked, now=None):
    """The network data here into unsent/<time>, encrypted as it is, when the spare never had it (`acked`: what it confirmed
    last, spare.net_digest). Before the charge changes; done twice it keeps one."""
    digest = spare.net_digest(fleet_dir)
    try:
        files, _all = spare.bundle(fleet_dir, work, now)
        for name in (storeopen.FILE, storeopen.DUE):
            files.pop(name, None)
        files[spare.SUMS] = spare._sums(files)
    except KiwiError:
        return ""
    folder = os.path.join(fleet_dir, UNSENT)
    if digest == acked or any(n.endswith("-" + digest[:12]) for n in (os.listdir(folder) if os.path.isdir(folder) else [])):
        return ""
    name = "%d-%s" % (int(time.time() if now is None else now), digest[:12])
    fresh = os.path.join(folder, "." + name)
    shutil.rmtree(fresh, ignore_errors=True)
    for rel, data in files.items():
        os.makedirs(os.path.dirname(os.path.join(fresh, rel)), mode=0o700, exist_ok=True)
        util.write_bytes(os.path.join(fresh, rel), data, 0o600)
    os.rename(fresh, os.path.join(folder, name))
    return name


def unsent(fleet_dir):
    """The times of what was kept, newest first."""
    folder = os.path.join(fleet_dir, UNSENT)
    names = os.listdir(folder) if os.path.isdir(folder) else []
    return sorted((int(n.split("-")[0]) for n in names if n[:1].isdigit()), reverse=True)


# ---- over SSH, run by the command line (control charge NETWORK hand|undo|finish) ------------------
def asked_at(urls, places):
    """curl's --resolve values for this spare's page at each of its names `urls` and each of `places` (SOON). Both names: on
    the way back the machine before has the control page's certificate until it is applied as the spare."""
    out = []
    for url in urls:
        name = urllib.parse.urlsplit(url or "").hostname or ""
        out += ["%s:443:%s" % (name, "[%s]" % a if ":" in a else a) for a in places if a] if name else []
    return list(dict.fromkeys(out))


def hand(host, tgt, out, force, run, spare_at=()):
    """The control node's machine `host` hands over: {state: handed, busy, failed, none or broken, why}; its data into `out`.
    broken: it said it stopped, and its data did not come whole (the connection broke): nothing is taken from it. A KiwiError
    when it said nothing at all. `spare_at`: where it asks this spare while it waits (asked_at)."""
    names = {"dir": shlex.quote(controlsync.remote_dir(host)), "back": BACK, "force": 1 if force else 0,
             "soon": shlex.quote(SOON), "spare": " ".join(shlex.quote(x) for x in spare_at),
             "files": " ".join(spare.NETWORK + spare.KNOWN), "stays": "|".join(n.replace(".", "[.]") for n in spare.STAYS)}
    heard = []

    def runner(argv, **k):          # (what came before the connection broke)
        try:
            r = subprocess.run(argv, **k)
        except subprocess.TimeoutExpired as e:
            heard.append(e.output or b"")
            raise
        heard.append(r.stdout or b"")
        return r
    broken = {"state": "broken", "why": "%s stopped, and the connection broke while it sent its network data" % host.name}
    try:
        said = run(tgt, HAND % names, None, timeout=240, runner=runner)
    except KiwiError:
        if heard and heard[0].startswith(b"handed\n"):
            return broken
        raise
    line, _nl, data = said.partition(b"\n")
    state, _s, why = line.decode(errors="replace").partition(" ")
    if state != "handed":
        return {"state": state if state in ("busy", "failed", "none") else "failed", "why": why}
    try:
        unpack(data, out)
    except (tarfile.TarError, EOFError, zlib.error):
        return broken
    return {"state": "handed", "why": ""}


def unpack(data, out):
    """A tar of the control node's files into `out`: the network data and what goes along (spare.travels), nothing else."""
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for info in tar:
            if info.isfile() and (info.name in spare.NETWORK or spare.travels(info.name)):
                path = os.path.join(out, info.name)
                os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
                util.write_bytes(path, tar.extractfile(info).read(), 0o600)


# ---- the whole of it, on the spare --------------------------------------------------------------
class Taker:
    """One takeover at a time, in a thread of its own; `state()` for the page and the API. `again`: starts this process anew."""

    def __init__(self, fleet_path, me, kiwi=None, clock=time.time, again=None):
        self.path = os.path.abspath(fleet_path)
        self.dir, self.me, self.clock = os.path.dirname(self.path), me, clock
        self.kiwi = kiwi or [sys.executable, "-m", "kiwiserver"]
        self.again = again or (lambda: os.execv(sys.executable, [sys.executable, "-m", "kiwiserver"] + sys.argv[1:]))
        self.failures = {}
        self._session_key = secrets.token_bytes(32)
        self.step, self.error, self.busy, self.done = "", "", "", False
        self.lock = threading.Lock()

    def state(self):
        return {"taking": self.lock.locked() or self.done, "step": self.step, "error": self.error, "busy": self.busy}

    def challenge(self, name):
        got = spare.received(self.dir)
        if not got or got["wrong"] or not isinstance(name, str) or name in storemod.OWN_WAYS:
            return None
        if not os.path.isfile(os.path.join(got["dir"], storeopen.FILE)):
            return None
        public = dict(storemod.Store(got["dir"]).ways()).get(name)
        if not public:
            return None
        body = "%s|%d|%s" % (name, int(self.clock()) + 600, secrets.token_hex(16))
        return storemod.encrypt_to(public, self._token(body, got, public))

    def _token(self, body, got, public):
        data = ("%s|%s|%s" % (body, got["digest"], public)).encode()
        return base64.urlsafe_b64encode(body.encode() + hmac.digest(self._session_key, data, "sha256")).rstrip(b"=")

    def _device(self, token, got):
        if got and not got["wrong"] and isinstance(token, str):
            try:
                body = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))[:-32].decode()
                name, end, _nonce = body.split("|")
                public = dict(storemod.Store(got["dir"]).ways()).get(name)
                if public and int(end) > self.clock() and hmac.compare_digest(self._token(body, got, public), token.encode()):
                    return name, public, storeopen.read(got["dir"])
            except ValueError:
                pass
        raise KiwiError("Log in with the device again.")

    def blob(self, token):
        try:
            name, _public, seal = self._device(token, spare.received(self.dir))
            return storeopen.blob(seal, name)
        except (KiwiError, OSError):
            return None

    def start(self, password=None, address="?", anyway=False, *, recovery=None, token=None, gen=None, key=None):
        """Check the way in, then take over in the background."""
        now = self.clock()
        recent = self.failures.setdefault(address, [])      # (always the same list: the try under way adds to it)
        recent[:] = [t for t in recent if 0 <= now - t < 600]
        if len(recent) >= 5:
            raise util.NamedError("too-many-tries", "too many wrong tries: wait ten minutes")
        if self.done or not self.lock.acquire(blocking=False):
            raise util.NamedError("taking-over", "it takes over already")
        tmp = None
        try:
            tmp = tempfile.mkdtemp(prefix="take-", dir=ram())
            self.step, self.error, self.busy = "Opening the network data", "", ""
            net = os.path.join(tmp, "net")
            got = spare.received(self.dir)
            if got is None:
                raise KiwiError("no network data came here yet")
            if got["wrong"]:
                raise KiwiError("the network data here cannot be used: %s" % got["wrong"])
            files = {n: util.read_bytes(os.path.join(got["dir"], n)) for n in spare.NETWORK + (spare.STATE_FILE,)
                     if os.path.isfile(os.path.join(got["dir"], n))}
            # (a network password: no try at the key, so it does not count as one)
            if storeopen.FILE in files and (password is not None or recovery is not None and not recovery.strip().upper().startswith("AGE-SECRET-KEY-")):
                raise util.NamedError("recovery-key-asked", "Admins log in with accounts here. Enter the recovery key.")
            identity = device = None
            try:
                ways = dict(storemod.list_ways(files[storemod.RECIPIENTS].decode()))
                if recovery is not None:
                    identity = "".join(recovery.split()).upper()
                    if not storemod.is_identity(identity) or storemod.public_of(identity) != ways.get("recovery"):
                        raise KiwiError("This is not the recovery key.")
                elif token is not None:
                    name, public, seal = self._device(token, got)
                    device = name, public
                    storeopen.blob(seal, name)
                    identity = storeopen.unseal(seal, gen, key, ways.get("control"))
                identity = opened(net, files, password, identity, device)
            except (KiwiError, OSError, ValueError, KeyError, tarfile.TarError):
                recent.append(now)
                raise util.NamedError("wrong-password", "wrong password" if password is not None else "The key did not open the store.")
            readable(net, self.me)
            config.Fleet.load(os.path.join(net, "fleet.yaml"))
            t = threading.Thread(target=self._run, args=(tmp, net, password, got, anyway, identity, device), daemon=True)
            t.start()
            return t
        except BaseException:
            self.step = ""
            self._clean(tmp)
            self.lock.release()
            raise

    @staticmethod
    def _clean(tmp):
        if tmp:                     # (all of it is in RAM: the open copies too, Aside)
            shutil.rmtree(tmp, ignore_errors=True)

    def _run(self, tmp, net, password, got, anyway, identity, device):
        from . import fleetstate, unlock
        handed, said, number = False, {}, None
        try:
            self.step = "Asking %s" % (got["control"] or "the control node")
            said = self._cli(net, "hand", "--dir", os.path.join(tmp, "out"), *(["--force"] if anyway else []))
            handed = said.get("state") == "handed"
            if said.get("state") == "broken":           # (also with anyway: what it had is not here, it starts again)
                raise KiwiError("%s: nothing was taken over, it starts again; take over again" % said.get("why"))
            if said.get("state") in ("busy", "failed") and not anyway:
                self.busy = said["state"]
                raise KiwiError("%s answers and does not hand over: %s" % (said.get("old") or "the control node", said.get("why") or "?"))
            source = net
            if handed:
                self.step = "Taking its newest network data"
                source = os.path.join(tmp, "newest")
                out = os.path.join(tmp, "out")
                files = laid(out)
                readable(out, self.me)          # (before the password: another form may not open with it at all)
                try:
                    if device and files.get(storeopen.FILE) != util.read_bytes(os.path.join(net, storeopen.FILE)):
                        raise KiwiError("The opening key changed.")
                    identity = opened(source, files, password, identity if password is None else None, device)
                except KiwiError:
                    if password is None:
                        raise KiwiError("The newest copy has changed. Wait for the next copy and try again.")
                    raise KiwiError("the newest network data does not open with this password: was it changed a moment ago?")
                config.Fleet.load(os.path.join(source, "fleet.yaml"))
            files = laid(source)
            if not handed and fleetstate.FILE in files:     # (as old as its last copy: Boot SSH may have gone since. What is handed over is of now)
                files[fleetstate.FILE] = fleetstate.restored(files[fleetstate.FILE], (unlock.BOOT_SSH,))
            old = said.get("old") or got["control"]
            if old and old != self.me:
                files[chargemod.HOLDERS] = (json.dumps({old: {"urls": said.get("urls") or [got["url"]], "at": said.get("at") or [],
                                                              "dropped": False}}, sort_keys=True) + "\n").encode()
            number = chargemod.above(max(chargemod.read(self.dir)["number"], int(got.get("number") or 0)), [int(n) for n in said.get("numbers") or []])
            self.step = "Becoming the control node"
            lay_out(self.dir, files)
            chargemod.write(self.dir, chargemod.ACTING, number, self.me, before=old, free=False, since=int(self.clock()))
            settle(self.dir)
            if handed:
                with contextlib.suppress(KiwiError, OSError, ValueError, subprocess.SubprocessError):   # (else it learns the number when it starts again)
                    if self._cli(net, "finish", "--number", str(number), "--name", self.me).get("state") == "spare":
                        chargemod.write(self.dir, **dict(chargemod.read(self.dir), free=True))
            self.done = True
            self._open(identity, device)
        except Exception as e:      # noqa: BLE001 -- whatever it is: said, and one of the two goes on
            now = chargemod.read(self.dir)
            if now["role"] == chargemod.ACTING and now["number"] == number:     # it is the control node: the start finishes the rest
                util.warn("control: after taking over: %s" % e)
                self.done = True
            else:
                self.error, self.step = (str(e).splitlines() or ["?"])[-1][:300], ""
                shutil.rmtree(os.path.join(self.dir, TAKING), ignore_errors=True)
                if said.get("state") not in ("busy", "none", "silent"):     # (it may have stopped, also when no answer came back)
                    with contextlib.suppress(KiwiError, OSError, ValueError, subprocess.SubprocessError):   # (else its own timer starts it)
                        self._cli(net, "undo")
        finally:
            self._clean(tmp)
            self.lock.release()
        if self.done:
            self.again()

    def _open(self, identity, device):
        """The store in its place, open in RAM, as after a login: the process that follows finds it open."""
        from . import control
        c = control.Control(self.path)
        with c.lock.anyway():
            c.store.recover_move()
            c._open(identity)
            if c.network_mode() == "accounts":
                c._arm_after_open()
            elif c._identity:
                c._arm_disk(identity)
        c.audit(device[0] if device else "admin" if c._identity == identity else "recovery", "this spare control node took over")
        c.say_cut_before()

    def _cli(self, net, what, *more):
        r = subprocess.run(self.kiwi + ["control", "charge", os.path.join(net, "fleet.yaml"), what] + list(more) + ["--porcelain"], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, cwd=net, timeout=900, env=dict(os.environ, KIWI_FROM_APP="1", KIWI_NO_FORWARD="1"))
        if r.returncode:
            raise KiwiError(util.failed(r.stderr, "it was not asked", 300))
        return json.loads(r.stdout)


class Aside(storemod.Store):
    """A copy of the store, open in a folder of its own beside it: the store's usual place in RAM goes by its id, and the one
    in its place on this disk has the same."""

    def _home_runtime(self):
        return os.path.join(self.dir + ".ram", "kiwi-server-%s" % self.store_id())


def opened(net, files, password=None, identity=None, device=None):
    """Open this copy in private memory and check the device against its own records before taking over."""
    for name, data in files.items():
        if name != spare.STATE_FILE:
            os.makedirs(os.path.dirname(os.path.join(net, name)), mode=0o700, exist_ok=True)
            util.write_bytes(os.path.join(net, name), data, 0o600)
    st = Aside(net)
    if identity is None:
        if password is None or storeopen.FILE in files or "control/salt" not in files:
            raise KiwiError("This copy needs an opening key.")
        identity = storemod.password_identity(password.strip(), files["control/salt"].decode().strip(), pq=st.pq())
    if device and storeopen.FILE not in files:
        raise KiwiError("This device cannot take over.")
    if storemod.public_of(identity) != dict(st.ways()).get("control" if device or password is not None else "recovery"):
        raise KiwiError("The key does not match the copy.")
    st.unlock(identity)
    if (storeopen.mode(st) == "accounts") != (storeopen.FILE in files):
        raise KiwiError("The network's kind does not match the copy.")
    for name in ("fleet.yaml", "federation.yaml"):
        if os.path.isfile(os.path.join(net, name + ".age")):
            data = storemod.decrypt_file(identity, os.path.join(net, name + ".age"))
            util.write_bytes(os.path.join(net, name), data, 0o600)
    if spare.STATE_FILE in files:
        path = os.path.join(net, spare.STATE_FILE)
        util.write_bytes(path, files[spare.STATE_FILE], 0o600)
        data = storemod.decrypt_file(identity, path)
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            for info in tar:
                if info.isfile() and spare.travels(info.name):
                    os.makedirs(os.path.dirname(os.path.join(net, info.name)), mode=0o700, exist_ok=True)
                    util.write_bytes(os.path.join(net, info.name), tar.extractfile(info).read(), 0o600)
    if device:
        from .control import Control
        c = Control(os.path.join(net, "fleet.yaml"), run_dir=net + ".run")
        if c._open_devices().get(device[0]) != device[1]:
            raise KiwiError("This device cannot take over.")
    return identity
