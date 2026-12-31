"""cryptsetup, clevis and the rest of a machine's tools over disks whose LUKS2 header is a JSON file: for the scripts that read
and change one (selfunlock.SCRIPT). What they answer looks as cryptsetup 2.7 and clevis 21 answer. A read of a header can be
made to fail, and the power to go after the first, second … change of one: everything ends there, as on a real machine."""
import json
import os
import shutil
import signal
import subprocess
import sys

import fake_token

TPM = '{"hash":"sha256","key":"ecc","pcr_bank":"sha256","pcr_ids":"7"}'
TANG = '{"t":1,"pins":{"tang":[{"url":"http://192.0.2.61:7500"}]}}'


def _tool(home, me, args):
    at = lambda name: os.path.join(home, name)      # noqa: E731
    with open(at("log"), "a") as fh:
        fh.write("%s %s\n" % (me, " ".join(args)))

    def count(name):
        n = int(open(at(name)).read() or 0) + 1 if os.path.exists(at(name)) else 1
        with open(at(name), "w") as fh:
            fh.write(str(n))
        return n
    opt = lambda *names: next((a.split("=", 1)[1] if "=" in a else args[i + 1] for i, a in enumerate(args)      # noqa: E731
                               if a.split("=", 1)[0] in names and ("=" in a or i + 1 < len(args))), None)
    dev = next((a for a in args if a.startswith("/") and os.path.exists(a + ".json")), None)
    if dev is None:
        return 4
    with open(dev + ".json") as fh:
        head = json.load(fh)
    slots, tokens = head["slots"], head["tokens"]

    def save():
        with open(dev + ".new", "w") as fh:
            json.dump(head, fh, sort_keys=True)
        os.replace(dev + ".new", dev + ".json")
        n = count("writes")
        if os.path.exists(at("cut")) and n == int(open(at("cut")).read()):
            os.killpg(0, signal.SIGKILL)

    def free(of):
        return str(next(i for i in range(32) if str(i) not in of))
    key = lambda f: sys.stdin.read() if f == "-" else open(f).read()        # noqa: E731
    if me == "cryptsetup" and args[0] == "luksDump":
        if os.path.exists(at("unread")) and str(count("dumps")) in open(at("unread")).read().split():
            return 1
        print("LUKS header information\nVersion:       \t%d\nEpoch:         \t9" % head.get("version", 2))
        if head.get("version") == 1:
            print("\nKey Slot 0: ENABLED\n\tIterations:         \t1000\nKey Slot 1: DISABLED")
            return 0
        print("Metadata area: \t%d [bytes]\nKeyslots area: \t16744448 [bytes]\n\nData segments:\n  0: crypt\n\nKeyslots:" % head.get("area", 16384))
        for n in sorted(slots, key=int):
            print("  %s: luks2\n\tKey:        512 bits\n\tPriority:   normal\n%s\tAF hash:    sha256\n\tDigest ID:  0" % (
                n, "\tPBKDF:      pbkdf2\n\tHash:       sha256\n\tIterations: %d\n" % slots[n]["rounds"] if "rounds" in slots[n] else
                "\tPBKDF:      argon2id\n\tTime cost:  4\n"))
        print("Tokens:")
        for n in sorted(tokens, key=int):
            print("  %s: %s%s" % (n, tokens[n]["type"], "".join("\n\tKeyslot:    %s" % s for s in tokens[n]["keyslots"])))
        print("Digests:\n  0: pbkdf2\n\tIterations: 1000")
        return 0
    if me == "cryptsetup" and args[0] == "token":
        if args[1] == "import":
            tokens[free(tokens)] = json.loads(sys.stdin.read())
        elif opt("--token-id") not in tokens:
            return 1
        elif args[1] == "export":
            print(json.dumps(tokens[opt("--token-id")], separators=(",", ":")))
            return 0
        else:
            del tokens[opt("--token-id")]
        save()
        return 0
    if me == "cryptsetup" and args[0] == "luksKillSlot":
        n = args[-1]
        if slots.pop(n, None) is None:
            return 1
        for t in tokens.values():
            t["keyslots"] = [s for s in t["keyslots"] if s != n]
        save()
        return 0
    if me == "cryptsetup" and args[0] == "open":
        given, one = key(opt("--key-file")), opt("--key-slot")
        return 0 if given and any(s["key"] == given for n, s in slots.items() if one in (None, n)) else 2
    if me == "clevis" and args[1] == "list":
        for n in sorted(tokens, key=int):
            if tokens[n]["type"] == "clevis" and tokens[n]["keyslots"] and opt("-s") in (None, tokens[n]["keyslots"][0]):
                print("%s: %s '%s'" % (tokens[n]["keyslots"][0], tokens[n]["pin"], TPM if tokens[n]["pin"] == "tpm2" else TANG))
        return 0
    if me == "clevis" and args[1] == "pass":
        n = opt("-s")
        pin = next((t["pin"] for t in tokens.values() if t["type"] == "clevis" and t["keyslots"] == [n]), None)
        if n not in slots or pin is None or os.path.exists(at("no-tpm" if pin == "tpm2" else "no-tang")):
            return 1
        sys.stdout.write(slots[n]["key"])
        return 0
    if me == "clevis" and args[1] == "unbind":
        n = opt("-s")
        slots.pop(n)
        head["tokens"] = {k: t for k, t in tokens.items() if t["keyslots"] != [n]}
        save()
        return 0
    if me == "clevis" and args[1] == "bind":
        n, given = opt("-s") or free(slots), key(opt("-k")).split("\n")[0]
        if n in slots or not any(s["key"] == given for s in slots.values()) or os.path.exists(at("no-bind")):
            return 1
        slots[n] = {"key": "random-%d" % count("keys"), "rounds": int(open(at("rounds")).read()) if os.path.exists(at("rounds")) else 1000}
        save()
        tokens[free(tokens)] = {"type": "clevis", "keyslots": [n], "pin": next(a for a in args if a in ("tpm2", "sss", "tang"))}
        save()
        if os.path.exists(at("meanwhile")):         # (what else happens on the machine while this takes its seconds)
            subprocess.run(["sh", at("meanwhile")])
        return 0
    return 9


class Disks:
    """A machine's folder with its tools and disks: `home`/bin first in PATH. Its system is on `own`; `others` are listed
    before it and open with the same password."""
    PASSWORD = "the-luks-password"

    def __init__(self, home, others=()):
        self.home = home
        for d in ("bin", "dev", "run/kiwi-server", "tpm/tpm0", "sbin", "lib", "etc"):
            os.makedirs(os.path.join(home, d), exist_ok=True)
        self.put("tpm/tpm0/tpm_version_major", "2\n")
        self.put("boot", "aaaaaaaa-0000")
        self.put("etc/crypttab")
        self.own = self.disk("sda4")
        self.others = [self.disk(n) for n in others]
        for name in ("cryptsetup", "clevis"):
            self.script(name, 'exec "%s" "%s" "%s" %s "$@"' % (sys.executable, os.path.abspath(__file__), home, name))
        # (as systemd does: with one unit that is not there `stop` stops none of them)
        units = "cd %s/units; " % home
        os.makedirs(os.path.join(home, "units"), exist_ok=True)
        fake_token.reader(os.path.join(home, "bin"), "echo '%s'" % fake_token.token(fake_token.ONE))
        for name, body in (("systemctl", units + '[ "$1" = stop ] || exit 0; shift; for u; do case $u in *.timer) [ -e "$u" ] || exit 5 ;; esac; done; rm -f "$@"'),
                           ("systemd-run", units + '[ ! -e ../no-timer ] || exit 1; for a; do case $a in --unit=*) : > "${a#--unit=}.timer" ;; esac; done'), ("tpm2_getcap", "cat %s/lockout 2>/dev/null" % home),
                           ("sleep", ""), ("blkid", "printf '%%s\\n' %s" % " ".join(self.others + [self.own]))):
            self.script(name, 'echo "%s $*" >> %s/log\n%s' % (name, home, body))
        self.on([self.own])

    def on(self, disks):
        """Its system is on these disks, one LUKS device each; none: / is on a disk in the clear."""
        self.script("findmnt", "case \"$*\" in *FSTYPE*) echo xfs ;; *) echo /dev/mapper/root ;; esac")
        self.script("lsblk", "printf '%%s\\n' '/dev/mapper/root %s' %s" % ("crypt" if disks else "part", " ".join("'/dev/mapper/r%d crypt' '%s part'" % (i, d)
                                                                                                            for i, d in enumerate(disks)) or "'/dev/sda disk'"))

    def disk(self, name):
        path = os.path.join(self.home, "dev", name)
        with open(path, "wb") as fh:
            fh.write(b"\0" * 32768)
        with open(path + ".json", "w") as fh:
            json.dump({"slots": {"0": {"key": self.PASSWORD}, "1": {"key": "of-tang", "rounds": 1000}},
                       "tokens": {"0": {"type": "clevis", "keyslots": ["1"], "pin": "sss"}}}, fh, sort_keys=True)
        return path

    def head(self, disk=None):
        with open((disk or self.own) + ".json") as fh:
            return json.load(fh)

    def set_head(self, head, disk=None):
        with open((disk or self.own) + ".json", "w") as fh:
            json.dump(head, fh, sort_keys=True)

    def put(self, path, text=""):
        with open(os.path.join(self.home, path), "w") as fh:
            fh.write(text)

    def gone(self, *paths):
        for p in paths:
            if os.path.exists(os.path.join(self.home, p)):
                os.remove(os.path.join(self.home, p))

    def there(self, path):
        return os.path.exists(os.path.join(self.home, path))

    def script(self, name, body, where="bin"):
        self.put(os.path.join(where, name), "#!/bin/sh\n%s\n" % body)
        os.chmod(os.path.join(self.home, where, name), 0o755)

    def log(self, *names):
        try:
            with open(os.path.join(self.home, "log")) as fh:
                return [ln for ln in fh.read().splitlines() if not names or ln.split()[0] in names]
        except OSError:
            return []

    def here(self, text):
        for a, b in (("/usr/local/sbin/", "/sbin/"), ("/run/", "/run/"), ("/var/lib/kiwi-server", "/lib"), ("/sys/class/tpm", "/tpm"),
                     ("/proc/sys/kernel/random/boot_id", "/boot"), ("/etc/crypttab", "/etc/crypttab")):
            text = text.replace(a, self.home + b) if a != "/run/" else text.replace("/run/", self.home + "/run/")
        return text

    def sh(self, text, *args, data="", shell="sh"):
        """The script with this machine's folders. Its return code is -9 where the power went."""
        self.gone("log")
        return subprocess.run([shell, "-c", self.here(text), "x"] + list(args), input=data, capture_output=True, text=True, start_new_session=True,
                              env={"PATH": self.home + "/bin:" + os.environ["PATH"], "HOME": self.home})

    def timers(self):
        return sorted(os.listdir(os.path.join(self.home, "units")))

    def boot(self):
        """It starts again: /run is empty, the boot id another, its transient timers are gone."""
        for u in self.timers():
            self.gone("units/" + u)
        shutil.rmtree(os.path.join(self.home, "run"))
        os.makedirs(os.path.join(self.home, "run", "kiwi-server"))
        self.put("boot", "%08x-0000" % (int(open(os.path.join(self.home, "boot")).read()[:8], 16) + 1))
        self.gone("cut", "writes", "unread", "dumps")


if __name__ == "__main__":
    sys.exit(_tool(sys.argv[1], sys.argv[2], sys.argv[3:]))
