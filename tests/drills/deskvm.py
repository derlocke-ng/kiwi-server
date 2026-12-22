"""A desktop VM on a libvirt host, worked from outside: commands on the VM host and on the desktop, its keyboard and its
screen. Shared by the drills that play with such a VM (managed-desktop.py, killswitch-full.py)."""
import os
import re
import shlex
import subprocess
import time

KEYS = {"-": ["KEY_MINUS"], ".": ["KEY_DOT"], " ": ["KEY_SPACE"]}


def until(what, seconds, every=10):
    end = time.time() + seconds
    while time.time() < end:
        got = what()
        if got:
            return got
        time.sleep(every)
    return None


class Vm:
    """VM on VMHOST (an ssh name with libvirt); KEY opens its admin's ssh, SHOTS takes the pictures of its screen."""

    def __init__(self, vmhost, vm, key, shots, admin="kiwi"):
        self.vmhost, self.vm, self.key, self.shots, self.admin = vmhost, vm, key, shots, admin
        self.fixed = ""                 # its address, where VMHOST cannot know it (a network without leases of libvirt's)

    def host(self, cmd, data=None, timeout=120):
        """A command on VMHOST."""
        return subprocess.run(["ssh", "-o", "BatchMode=yes", self.vmhost, cmd], input=data, capture_output=True,
                              text=data is None or isinstance(data, str), timeout=timeout).stdout

    def virsh(self, args, **kw):
        return self.host("virsh -c qemu:///system " + args, **kw)

    def address(self):
        """The desktop's address: its lease on VMHOST's network, else what VMHOST's neighbour table says of its card."""
        if self.fixed:
            return self.fixed
        for source in ("", " --source arp"):
            ip = re.search(r"(\d+\.\d+\.\d+\.\d+)/", self.virsh("domifaddr %s%s" % (self.vm, source)) or "")
            if ip:
                return ip.group(1)
        return ""

    def run(self, cmd, data=None, timeout=90):
        """(exit status, output) of a command on the desktop, as the network's admin (the key on its media); DATA on its
        stdin (a password: never on a command line). 255 and nothing when there is no way in."""
        ip = self.address()
        if not ip:
            return 255, ""
        try:        # (bootc status waits while an update is being written: no answer is "not yet", not an end)
            r = subprocess.run(["ssh"] + ([] if data is not None else ["-n"]) + [
                "-i", self.key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=no",
                "-o", "ConnectTimeout=8", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                "-o", "ProxyCommand=ssh -o BatchMode=yes -W %%h:%%p %s" % self.vmhost, "%s@%s" % (self.admin, ip), cmd],
                input=data, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 255, ""
        return r.returncode, r.stdout

    def desk(self, cmd, timeout=90):
        return self.run(cmd, None, timeout)[1]

    def desk_in(self, cmd, data, timeout=90):
        return self.run(cmd, data, timeout)[1]

    def press(self, *names):
        self.virsh("send-key %s %s" % (self.vm, " ".join(names)))

    def typed(self, text):
        """Typed on the VM's keyboard (US layout), then Enter. The text goes to VMHOST on stdin, never on a command line."""
        prog = ("import subprocess,sys,time\nK=%r\n"
                "def s(*k): subprocess.run(['virsh','-c','qemu:///system','send-key',%r,*k],stdout=subprocess.DEVNULL); time.sleep(.07)\n"
                "for c in sys.stdin.read(): s(*(K.get(c) or (['KEY_LEFTSHIFT'] if c.isupper() else [])+['KEY_'+c.upper()]))\n"
                "s('KEY_ENTER')" % (KEYS, self.vm))
        self.host("python3 -c %s" % shlex.quote(prog), data=text)

    def screen(self):
        """The picture on its screen now (PNG or PPM, as virsh gives it)."""
        return subprocess.run(["ssh", "-o", "BatchMode=yes", self.vmhost,
                               "f=$(mktemp); virsh -c qemu:///system screenshot %s $f >/dev/null 2>&1; cat $f; rm -f $f" % self.vm], capture_output=True).stdout

    def shot(self, name, folder=None):
        raw = self.screen()
        path = os.path.join(folder or self.shots, name + (".png" if raw[:4] == b"\x89PNG" else ".ppm"))
        with open(path, "wb") as f:
            f.write(raw)
        return path
