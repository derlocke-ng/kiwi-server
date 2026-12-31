#!/usr/bin/env python3
"""Stand-ins for the disk tools the data disks' scripts call (tests/test_datadisk_keys.py): cryptsetup, clevis, blkid,
findfs, wipefs, mkfs.*, findmnt, mount and systemctl, as one program (its first argument: the tool). The disks are a JSON file
($FAKE_LUKS): {"disks": {DEVICE: {"uuid", "luks", "slots": {SLOT: sha256 of the key}, "clevis": {SLOT: {"cfg", "key"}},
"luks": true, or 1 for LUKS1, "fs", "open", "mounted", "content": bytes at its beginning that no tool knows, "size": its megabytes (1), "blocks": {MEGABYTE: bytes
there that no tool knows}, "dump_fails": luksDump does, "used": bytes of its metadata area in use, "each": ...and by each binding}}, "tang": does a Tang server answer, "dead": [the URLs of those that do not],
"now": the URLs of the servers whose emergency key is open (then a binding opens as its whole policy says),
"busy": does something use what is mounted, "silent": a Tang server answers, but not for this machine's keys (its At boot)}.
A binding keeps the tree it was made with ("tree"): luksDump lists it among the tokens, and `cryptsetup token export` gives
its token as Clevis writes it (the advertisements in the JWE's protected header). A key slot opens with the key whose sum it holds, as LUKS
does, so the tests see what really opens a disk after a script ran. Every call is a line of $FAKE_LUKS.log."""
import hashlib
import json
import os
import sys

from fake_token import b64, head, opens, shown, token

STATE = os.environ["FAKE_LUKS"]


def load():
    with open(STATE) as f:
        return json.load(f)


def save(s):
    with open(STATE + ".new", "w") as f:
        json.dump(s, f, indent=1, sort_keys=True)
    os.replace(STATE + ".new", STATE)


def sum_of(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def opt(args, name, default=None):
    """The value of --name VALUE, --name=VALUE or -n VALUE; taken out of args."""
    for i, a in enumerate(args):
        if a == name and i + 1 < len(args):
            del args[i]
            return args.pop(i)
        if a.startswith(name + "="):
            del args[i]
            return a.split("=", 1)[1]
    return default


def flags(args, *names):
    got = [n for n in names if n in args]
    for n in got:
        args.remove(n)
    return got


def disk(s, dev):
    d = s["disks"].get(os.path.realpath(dev)) or s["disks"].get(dev)
    if d is None:
        sys.exit(4)
    return d


def free_slot(d):
    n = 0
    while str(n) in d["slots"] or str(n) in d["clevis"]:
        n += 1
    return str(n)


def answers(s):
    """Does the server of a Tang pin answer: not one that is away ("dead"), and for an emergency key (its advertisement says "now") only one
    whose minutes run ("now": their URLs)."""
    return lambda p: bool(s.get("tang")) and not s.get("silent") and p["url"] not in (s.get("dead") or []) \
        and (not (p.get("adv") or {}).get("now") or p["url"] in (s.get("now") or []))


def cryptsetup(args, s):
    flags(args, "--batch-mode", "-q")
    opt(args, "--type")
    uuid = opt(args, "--uuid")
    kf = opt(args, "--key-file")
    slot = opt(args, "--key-slot")
    test = flags(args, "--test-passphrase")
    token = opt(args, "--token-id")
    cmd = args.pop(0)
    if cmd == "token" and args[:1] == ["export"]:
        d = disk(s, args[-1])
        if token not in d["clevis"] or "tree" not in d["clevis"][token]:
            return 1
        print(json.dumps({"type": "clevis", "keyslots": [token], "jwe": {"protected": b64(head(d["clevis"][token]["tree"]))}}))
        return 0
    if cmd == "luksFormat":
        opt(args, "--luks2-metadata-size")
        opt(args, "--luks2-keyslots-size")
        d = disk(s, args[0])
        if s.get("cut") == "wipe":                      # (the power goes while the place of the header is overwritten)
            d["content"] = "a piece of it"
            s["cut"] = ""
            return 1
        if s.get("cut") == "luks":                      # (the power goes: a header, no key slot yet)
            d.update(luks=True, slots={}, clevis={}, fs="", uuid=uuid)
            s["cut"] = ""
            return 1
        d.update(luks=True, slots={"0": sum_of(kf)}, clevis={}, fs="", uuid=uuid or d.get("uuid") or "luks-" + hashlib.sha256(args[0].encode()).hexdigest()[:8])
        return 0
    if cmd == "open":
        d = disk(s, args[0])
        if not d.get("luks") or sum_of(kf) not in (d["slots"].values() if slot is None else [d["slots"].get(slot)]):
            return 2
        if not test:
            d["open"] = args[1]
            open(os.path.join(os.environ.get("FAKE_MAPPER", "/nonexistent"), args[1]), "w").close()
        return 0
    if cmd == "close":
        for d in s["disks"].values():
            if d.get("open") == args[0]:
                if d.get("mounted"):
                    return 5
                d["open"] = None
                os.remove(os.path.join(os.environ["FAKE_MAPPER"], args[0]))
                return 0
        return 4
    if cmd == "luksAddKey":
        d = disk(s, args[0])
        if sum_of(kf) not in d["slots"].values():
            return 2
        d["slots"][free_slot(d)] = sum_of(args[1])
        return 0
    if cmd == "luksRemoveKey":
        d = disk(s, args[0])
        gone = [k for k, v in d["slots"].items() if v == sum_of(args[1])]
        if not gone or len(d["slots"]) == 1:        # (the last key slot never goes this way)
            return 2
        for k in gone:
            del d["slots"][k]
        return 0
    if cmd == "luksChangeKey":
        d = disk(s, args[0])
        old = [k for k, v in d["slots"].items() if v == sum_of(kf)]
        if not old:
            return 2
        d["slots"][old[0]] = sum_of(args[1])
        return 0
    if cmd == "luksDump":
        d = disk(s, args[-1])
        if d.get("dump_fails"):
            return 1
        if "--dump-json-metadata" in args:
            print(json.dumps({"keyslots": {}, "tokens": {}, "fill": "x" * (d.get("used", 900) + d.get("each", 0) * len(d["clevis"]))}))
            return 0
        print("Version:       \t%d" % (2 if d["luks"] is True else 1))
        if d["luks"] is not True:
            print("Key Slot 0: ENABLED")
            return 0
        print("Metadata area: %d [bytes]" % d.get("area", 16384))
        print(json.dumps({"slots": sorted(d["slots"]), "clevis": sorted(d["clevis"])}))
        print("Keyslots:" + "".join("\n  %s: luks2" % n for n in sorted(d["slots"])))
        print("Tokens:" + "".join("\n  %s: clevis\n\tKeyslot:    %s" % (n, n) for n in sorted(d["clevis"])))
        print("Digests:")
        return 0
    return 1


def clevis(args, s):
    if args[:2] == ["encrypt", "sss"]:
        print(token(json.loads(args[2])))
        return 0
    if args == ["decrypt"]:             # (a part of a binding's policy, asked alone)
        return 0 if opens(sys.stdin.read(), answers(s)) else 1
    if args[:1] != ["luks"]:
        return 1
    cmd = args[1]
    args = args[2:]
    flags(args, "-y", "-f", "-q")
    dev, slot, key, name = opt(args, "-d"), opt(args, "-s"), opt(args, "-k"), opt(args, "-n")
    d = disk(s, dev)
    if cmd == "list":
        if d["luks"] is not True and not d["clevis"]:      # (so on Debian 13, Ubuntu 26.04 and Fedora 45: "The … device is not valid!")
            return 1
        for k in sorted(d.get("clevis") or {}):
            print("%s: sss '%s'" % (k, d["clevis"][k]["cfg"]))
        return 0
    if cmd == "bind":
        if sum_of(key) not in d["slots"].values():
            return 2
        cfg = json.loads(args[-1])
        n = free_slot(d)
        secret = "clevis-key-%s-%s" % (dev, n)
        d["slots"][n] = hashlib.sha256(secret.encode()).hexdigest()
        d["clevis"][n] = {"cfg": json.dumps(shown(cfg), separators=(",", ":")), "key": secret, "tree": cfg}
        return 0
    if cmd == "unbind":
        if slot not in d["clevis"]:
            return 2
        del d["clevis"][slot]
        d["slots"].pop(slot, None)
        return 0
    if cmd == "read-slot":              # (clevis-luks-common-functions: OnTheMachine.setUp)
        if slot not in d["clevis"]:
            return 1
        print(token(d["clevis"][slot].get("tree") or json.loads(d["clevis"][slot]["cfg"])))
        return 0
    if cmd == "pass":
        if slot not in d["clevis"] or not s.get("tang") or d["clevis"][slot].get("old_keys"):      # (bound to Tang keys that are gone)
            return 2
        if s.get("silent"):
            return 2
        one = d["clevis"][slot]
        if "now" in s:                  # (which part of its policy opens it: with an emergency key either does)
            if not opens(token(one.get("tree") or json.loads(one["cfg"])), answers(s)):
                return 2
        elif any('"%s"' % u in one["cfg"] for u in s.get("dead") or []):
            return 2
        if s.get("low_memory"):     # (cryptsetup's own warning, which Clevis lets through: tests/test_opens.py)
            print("Warning: keyslot operation could fail as it requires more than available memory.")
        sys.stdout.write(os.environ.get("FAKE_PASS") or d["clevis"][slot]["key"])
        return 0
    if cmd == "unlock":
        if not d.get("clevis") or not s.get("tang") or s.get("silent"):
            return 2
        d["open"] = name
        open(os.path.join(os.environ.get("FAKE_MAPPER", "/nonexistent"), name), "w").close()
        if s.get("race"):           # (another one opened and mounted it in this moment: this one finds it in use)
            d["mounted"] = s["race"]
            return 2
        return 0
    return 1


def blkid(args, s):
    opt(args, "-c")
    by_uuid, want, tag, out = opt(args, "-U"), opt(args, "-s"), opt(args, "-t"), opt(args, "-o")
    if by_uuid is not None:
        for dev, d in s["disks"].items():
            if d.get("uuid") == by_uuid and not d.get("gone"):
                print(dev)
                return 0
        return 2
    if tag == "TYPE=crypto_LUKS":
        for dev, d in sorted(s["disks"].items()):
            if d.get("luks") and not d.get("gone"):
                print(dev)
        return 0
    if tag and tag.startswith("UUID="):         # (which devices have it)
        got = [dev for dev, d in sorted(s["disks"].items()) if not d.get("gone") and tag[5:] in (d.get("uuid") if d.get("luks") else d.get("fs_uuid"),)]
        print("".join(x + "\n" for x in got), end="")
        return 0 if got else 2
    dev = args[-1]
    inner = next((d for d in s["disks"].values() if d.get("open") and dev.endswith("/" + d["open"])), None)
    if inner is not None:           # the opened volume: what is in it
        if want in ("TYPE", "UUID") and inner.get("fs"):
            print(inner["fs"] if want == "TYPE" else inner.get("fs_uuid") or "")
        return 0
    d = disk(s, dev)
    if d.get("unreadable"):
        return 2
    if want == "TYPE":
        value = "crypto_LUKS" if d.get("luks") else d.get("fs") or ""
    else:
        value = (d.get("uuid") if d.get("luks") else d.get("fs_uuid") or d.get("uuid")) or ""
    if value:
        print(value)
    return 0 if value else 2


def main():
    tool, args = sys.argv[1], sys.argv[2:]
    with open(STATE + ".log", "a") as f:
        f.write("%s %s\n" % (tool, " ".join(args)))
    s = load()
    if tool == "cryptsetup":
        sys.stdin.close()           # (it would read a password from there: nothing of a script's own lines may be lost to it)
        rc = cryptsetup(args, s)
    elif tool == "clevis":
        rc = clevis(args, s)
    elif tool == "blkid":
        rc = blkid(args, s)
    elif tool == "findfs":
        dev = args[0]
        rc = 0 if os.path.realpath(dev) in s["disks"] and not s["disks"][os.path.realpath(dev)].get("gone") else 1
        if rc == 0:
            print(os.path.realpath(dev))
    elif tool == "wipefs":
        inner = next((x for x in s["disks"].values() if x.get("open") and args[-1].endswith("/" + x["open"])), None)
        d = {"fs": inner.get("fs"), "unreadable": inner.get("unreadable")} if inner is not None else disk(s, args[-1])
        if d.get("unreadable"):
            sys.stderr.write("wipefs: error: %s: probing initialization failed: Input/output error\n" % args[-1])
            save(s)
            sys.exit(1)
        if "-n" in args and (d.get("fs") or d.get("luks") or d.get("signs")):
            print("0x0 something")
        rc = 0
    elif tool.startswith("mkfs."):
        dev = args[-1]
        inner = next((d for d in s["disks"].values() if d.get("open") and dev.endswith("/" + d["open"])), None)
        d = inner if inner is not None else disk(s, dev)
        if s.get("cut") == "mkfs":              # (the power goes before anything of the filesystem is written)
            s["cut"] = ""
            rc = 1
        elif d.get("fs") and not flags(args, "-f", "-F"):
            rc = 1                          # (mkfs.xfs: it appears to contain an existing filesystem)
        else:
            cut, s["cut"] = s.get("cut") == "fs", ""
            d.update(fs=tool.split(".", 1)[1], fs_uuid=(opt(args, "-m") or opt(args, "-U") or "").replace("uuid=", ""), broken=cut, files=False)
            rc = int(cut)                   # (the power goes: a filesystem that does not mount)
    elif tool == "findmnt" and "--target" in args:          # what the system is on (atrest.OWN_DISKS; lsblk's part: OnTheMachine.system)
        print("xfs" if "FSTYPE" in args else "/dev/mapper/root")
        rc = 0
    elif tool == "findmnt":
        at = args[-1]
        if at in (s.get("left") or []):         # (a bind mount that a killed apply left)
            sys.exit(0)
        on = [(dev, d) for dev, d in s["disks"].items() if d.get("mounted") == at]
        rc = 0 if on else 1
        if on and "SOURCE" in args:
            print(os.path.join(os.environ["FAKE_MAPPER"], on[0][1]["open"]) if on[0][1].get("open") else on[0][0])
    elif tool == "curl":            # does a Tang server answer
        rc = 0 if s.get("tang") else 7
    elif tool == "umount":
        busy = os.path.join(args[-1], "still-mounted")
        rc, left = 0, args[-1] in (s.get("left") or [])
        if os.path.islink(args[-1]):        # (a bind mount: below)
            os.unlink(args[-1])
            os.mkdir(args[-1])
            if left:                        # (what lies under it is a mount still: rmdir fails)
                open(busy, "w").close()
        elif left:
            s["left"].remove(args[-1])
            if os.path.exists(busy):
                os.unlink(busy)
        for d in s["disks"].values():
            if d.get("mounted") == args[-1]:
                rc = 32 if s.get("busy") else 0
                d["mounted"] = d["mounted"] if rc else None
    elif tool == "dmsetup":         # info -c --noheadings -o uuid NAME: whose volume is open under this name
        d = next((x for x in s["disks"].values() if x.get("open") and x["open"] == args[-1]), None)
        rc = 0 if d else 1
        if d:
            print("CRYPT-LUKS2-%s-%s" % (d["uuid"].replace("-", ""), args[-1]))
    elif tool == "mount" and args[0] == "--bind":
        os.rmdir(args[2])
        os.symlink(args[1], args[2])
        rc = 0
    elif tool == "chattr":
        rc = 0
    elif tool in ("blockdev", "dd"):        # is it there, can it be read
        dev = next((a[3:] for a in args if a.startswith("if=")), args[-1])
        d = next((x for x in s["disks"].values() if x.get("open") and dev.endswith("/" + x["open"])), None) or disk(s, dev)
        rc = 1 if d.get("unreadable") else 0
        if tool == "blockdev":
            print(1048576 * d.get("size", 1))
            rc = 0
        elif not rc:
            n = {k: int(v) for k, _, v in (a.partition("=") for a in args) if k in ("skip", "count")}
            first = n.get("skip", 0)
            for mb in range(first, min(d.get("size", 1), first + n.get("count", 1 << 30))):
                what = (d.get("content") or "") if mb == 0 else ""
                sys.stdout.buffer.write((what or (d.get("blocks") or {}).get(str(mb), "")).encode().ljust(1048576, b"\0"))
    elif tool == "systemd-escape":  # (the place itself stands for the unit's escaped name)
        print(args[-1] + ".mount")
        rc = 0
    elif tool == "systemctl" and args[0] == "start" and args[-1].endswith(".mount"):      # systemd's unit for a line of fstab
        d = next((x for x in s["disks"].values() if x.get("at") == args[-1][:-len(".mount")]), None)
        rc = 0 if d is not None and not d.get("gone") and (not d.get("luks") or d.get("open")) else 1
        if rc == 0:
            d["mounted"] = d["at"]
    elif tool == "mount":
        look = opt(args, "-o")
        if look:                    # a look, read-only
            d = next((x for x in s["disks"].values() if x.get("open") and args[0].endswith("/" + x["open"])), None) or disk(s, args[0])
            rc = 32 if d.get("broken") else 0
        elif len(args) == 1:          # by its fstab line: the disk whose place this is, when it can be mounted now
            d = next((x for x in s["disks"].values() if x.get("at") == args[0]), None)
            rc = 0 if d is not None and not d.get("gone") and (not d.get("luks") or d.get("open")) else 32
            if rc == 0:
                d["mounted"] = args[0]
        else:
            src, at = args
            src = next((dev for dev, x in s["disks"].items() if src == "UUID=%s" % (x.get("fs_uuid") or "-") and not x.get("gone")), src)
            d = next((x for x in s["disks"].values() if x.get("open") and src.endswith("/" + x["open"])), None) or disk(s, src)
            rc = 32 if d.get("broken") else 0
            if rc == 0:
                d["mounted"] = at
    else:                           # systemctl, udevadm: nothing to do
        rc = 0
    save(s)
    sys.exit(rc)


main()
