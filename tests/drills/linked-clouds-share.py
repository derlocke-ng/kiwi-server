"""The share between two Nextclouds, as two people make and use it (run by linked-clouds.sh on its VM `ctl`).

nora has her account on north's Nextcloud, sara on south's. Each one uses only her own network's device and her own cloud,
by WebDAV and Nextcloud's sharing API, as its web page and its apps do. Both are tried as the giver.

    python3 linked-clouds-share.py [--big MB] [--keep]     --keep: the share stays (for `unlink`); no big file

/run/lk/people holds "NAME PASSWORD" lines (made-up, in RAM). Prints PASS and FAIL lines; exit 1 with a FAIL.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time

p = argparse.ArgumentParser()
p.add_argument("--big", type=int, default=300)
p.add_argument("--keep", action="store_true")
p.add_argument("--look", action="store_true", help="the share that stands: sara changes it, nora reads the change")
p.add_argument("--while-cut", action="store_true", help="what sara sees of it while the link is away")
args = p.parse_args()
PW = dict(x.split() for x in open("/run/lk/people"))
CLOUD = {"north": "cloud.quince.north.internal", "south": "cloud.medlar.south.internal"}
fails = 0


def say(ok, what):
    global fails
    fails += not ok
    print("%s %s %s" % (time.strftime("%H:%M:%S"), "PASS" if ok else "FAIL", what), flush=True)
    return ok


class Person:
    def __init__(self, name, net):
        self.name, self.net, self.cloud = name, net, CLOUD[net]
        self.id = "%s@%s" % (name, self.cloud)
        self.conf = "/run/lk/dev/%s.curl" % name
        with os.fdopen(os.open(self.conf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write('user = "%s:%s"\n' % (name, PW[name]))

    def curl(self, method, path, *more, timeout=60, auth=True):
        """(HTTP code, body bytes)"""
        with tempfile.NamedTemporaryFile(dir="/var/tmp") as out:
            r = subprocess.run(["ip", "netns", "exec", "dev-" + self.net, "curl", "-sS", "-m", str(timeout), "--cacert", "/run/lk/dev/both-%s.pem" % self.net,
                                "-X", method, "-H", "OCS-APIRequest: true", "-H", "Accept: application/json", "-o", out.name, "-w", "%{http_code}"]
                               + (["-K", self.conf] if auth else []) + list(more) + ["https://%s%s" % (self.cloud, path)], capture_output=True, text=True)
            return int(r.stdout or 0), (open(out.name, "rb").read() if r.returncode == 0 else r.stderr.encode())

    def dav(self, method, path, *more, timeout=60):
        return self.curl(method, "/remote.php/dav/files/%s/%s" % (self.name, path), *more, timeout=timeout)

    def put(self, path, data):
        with tempfile.NamedTemporaryFile(dir="/var/tmp") as f:
            f.write(data); f.flush()
            return self.dav("PUT", path, "-T", f.name, timeout=900)[0]

    def get(self, path):
        code, body = self.dav("GET", path, timeout=900)
        return body if code == 200 else None

    def names(self, path=""):
        code, body = self.dav("PROPFIND", path, "-H", "Depth: 1")
        return [x.split("</d:href>")[0].split("/files/%s/" % self.name)[-1].rstrip("/") for x in body.decode().split("<d:href>")[1:]] if code == 207 else None

    def ocs(self, method, call, **data):
        more = [x for k, v in data.items() for x in ("--data-urlencode", "%s=%s" % (k, v))]
        code, body = self.curl(method, "/ocs/v2.php/apps/files_sharing/api/v1/" + call, *more)
        try:
            d = json.loads(body)["ocs"]
        except (ValueError, KeyError, TypeError):
            return code, body[:200].decode("utf-8", "replace"), None
        return code, d["meta"].get("message") or "", d["data"]

    def give(self, path, who, permissions):
        code, said, data = self.ocs("POST", "shares", path="/" + path, shareType=6, shareWith=who.id, permissions=permissions)
        say(code == 200, "%s shares %s with %s (%s %s)" % (self.name, path, who.id, code, said))
        return data["id"] if code == 200 else None

    def accept(self, name):
        for _ in range(12):
            _c, _s, waiting = self.ocs("GET", "remote_shares/pending")
            mine = [x for x in waiting or [] if x["name"].strip("/") == name]
            if mine:
                return self.ocs("POST", "remote_shares/pending/%s" % mine[0]["id"])[0] == 200
            time.sleep(5)
        return False

    def at(self, name):
        """Where an accepted share is among this person's files (Nextcloud puts it into /Shared); "": nowhere."""
        _c, _s, inc = self.ocs("GET", "remote_shares")
        return next((x["mountpoint"].strip("/") for x in inc or [] if x["name"].strip("/") == name), "")


def until(check, limit=60):
    end = time.time() + limit
    while time.time() < end:
        if check():
            return True
        time.sleep(3)
    return False


def round_trip(a, b, big):
    tag = "%s-%s" % (a.name, time.strftime("%H%M%S"))
    letter, folder = "letter-%s.txt" % tag, "folder-%s" % tag
    say(a.put(letter, b"one") in (201, 204), "%s writes %s" % (a.name, letter))
    say(a.dav("MKCOL", folder)[0] == 201 and a.put(folder + "/inside.txt", b"one") == 201, "%s makes %s with a file" % (a.name, folder))
    s1 = a.give(letter, b, 1 | 2)
    s2 = a.give(folder, b, 1 | 2 | 4 | 8)
    if not (s1 and s2):
        return
    say(b.accept(letter) and b.accept(folder), "%s is told of both and accepts them" % b.name)
    there, inside = b.at(letter), b.at(folder)
    say(bool(there and inside) and b.get(there) == b"one" and b.get(inside + "/inside.txt") == b"one", "%s reads both (%s)" % (b.name, there))
    if args.keep:
        with open("/run/lk/kept", "w") as f:
            f.write(letter + " " + there)
        return
    say(b.put(there, b"two, by " + b.name.encode()) == 204 and until(lambda: a.get(letter) == b"two, by " + b.name.encode()), "%s changes the file, %s reads the change" % (b.name, a.name))
    say(a.put(letter, b"three") == 204 and until(lambda: b.get(there) == b"three"), "%s changes it, %s reads the change" % (a.name, b.name))
    say(b.put(inside + "/new.txt", b"new") == 201 and until(lambda: a.get(folder + "/new.txt") == b"new"), "%s adds a file to the folder, %s has it" % (b.name, a.name))
    if big:
        data = os.urandom(1 << 20) * big
        t = time.time(); code = b.put(inside + "/big.bin", data); up = time.time() - t
        t = time.time(); got = a.get(folder + "/big.bin"); down = time.time() - t
        say(code == 201 and got is not None and hashlib.sha256(got).digest() == hashlib.sha256(data).digest(),
            "%s puts %d MB into the shared folder (%s, %.0f s), %s reads the same bytes (%.0f s)" % (b.name, big, code, up, a.name, down))
        t = time.time(); got = b.get(inside + "/big.bin")
        say(got is not None and hashlib.sha256(got).digest() == hashlib.sha256(data).digest(), "%s reads it back over the link (%.0f s)" % (b.name, time.time() - t))
        del data, got
        say(b.dav("DELETE", inside + "/big.bin")[0] == 204 and until(lambda: a.get(folder + "/big.bin") is None), "%s deletes it, it is gone for %s" % (b.name, a.name))
    say(a.dav("DELETE", folder + "/new.txt")[0] == 204 and until(lambda: b.get(inside + "/new.txt") is None), "%s deletes a file of the folder, it is gone for %s" % (a.name, b.name))
    # what b sees of a's cloud beside the share
    private = "private-%s.txt" % tag
    a.put(private, b"private")
    _c, _s, inc = b.ocs("GET", "remote_shares")
    seen = sorted(x["name"].strip("/") for x in inc or [] if tag in x["name"])
    say(seen == sorted([letter, folder]) and private not in (b.names(os.path.dirname(there)) or []) + (b.names() or []), "%s sees the two shares and not %s" % (b.name, private))
    found = json.dumps([b.ocs("GET", "sharees?itemType=file&lookup=false&perPage=50&search=" + x)[2] for x in ("n", "s", a.name)])
    say(CLOUD[a.net] not in found, "%s's search offers nobody of the other cloud, %s's name included" % (b.name, a.name))
    code, _s, _d = a.ocs("DELETE", "shares/%s" % s1)
    code2, _s, _d = a.ocs("DELETE", "shares/%s" % s2)
    say(code == 200 and code2 == 200 and until(lambda: not {there, inside} & set(b.names(os.path.dirname(there)) or [there])), "%s takes both back, they are gone for %s" % (a.name, b.name))
    say(b.get(there) is None and a.get(letter) == b"three", "%s cannot read it any more, %s still has it" % (b.name, a.name))
    for x in (letter, folder, private):
        a.dav("DELETE", x)
    a.curl("DELETE", "/remote.php/dav/trashbin/%s/trash" % a.name)


nora, sara = Person("nora", "north"), Person("sara", "south")
if args.look or args.while_cut:
    letter, there = open("/run/lk/kept").read().split()
    if args.look:
        word = ("again " + time.strftime("%H%M%S")).encode()
        sys.exit(0 if sara.get(there) is not None and sara.put(there, word) == 204 and nora.get(letter) == word else 1)
    for what, do in (("lists her files", lambda: sara.names() is not None), ("sees the share in Shared", lambda: there in (sara.names(os.path.dirname(there)) or [])),
                     ("reads the shared file", lambda: sara.get(there) is not None), ("lists her files again", lambda: sara.names() is not None)):
        t = time.time(); ok = do()
        print("sara %s: %s, %.0f s;" % (what, "yes" if ok else "no", time.time() - t))
    sys.exit(0)
round_trip(nora, sara, args.big)
if not args.keep:
    round_trip(sara, nora, 0)
sys.exit(1 if fails else 0)
