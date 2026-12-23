#!/usr/bin/env python3
"""A hosting provider over one libvirt VM: as much of netcup's SCP API as lib/kiwiserver/netcup.py uses (the login's refresh
token, images uploaded and deleted, one attached as the CD-ROM, power on and off). For drills in a lab (ram-renew-vm.sh); it
listens on 127.0.0.1 only and touches no VM but the one it is given.

  scp-standin.py --vm NAME --address IP --dir FOLDER [--port 8099] [--min-free-mb 6000] [--max-load 16]
                  [--virsh "virsh -c qemu:///system"]

FOLDER/isos/       the images "in the provider's storage", readable for libvirt
FOLDER/attached    the name of the attached one
FOLDER/calls.log   what was asked, a line each: upload, delete, attach, on, off
FOLDER/hold        holds the name of a call: it is done, FOLDER/held appears, and its answer waits until `hold` is gone (the
                   drill ends the process that asked meanwhile)
FOLDER/spoil       the next image uploaded does not start: its first 64 KiB, where the boot loader is, are erased"""
import argparse
import contextlib
import http.server
import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse

AUTH, API = "/realms/scp/protocol/openid-connect", "/scp-core/api/v1"
KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.iso$")
p = argparse.ArgumentParser()
p.add_argument("--vm", required=True)
p.add_argument("--address", required=True)
p.add_argument("--dir", required=True)
p.add_argument("--port", type=int, default=8099)
p.add_argument("--min-free-mb", type=int, default=6000)
p.add_argument("--max-load", type=float, default=16)
p.add_argument("--virsh", default="virsh -c qemu:///system")
A = p.parse_args()
ISOS = os.path.join(A.dir, "isos")
os.makedirs(ISOS, exist_ok=True)


def virsh(*args):
    r = subprocess.run(A.virsh.split() + list(args), capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or "virsh %s failed" % args[0])
    return r.stdout.strip()


def at(name):
    return os.path.join(A.dir, name)


def read(name):
    try:
        with open(at(name)) as fh:
            return fh.read().strip()
    except OSError:
        return ""


def done(what, key=""):
    """Noted; and held back when the drill asked for that."""
    with open(at("calls.log"), "a") as fh:
        fh.write("%s %s %s\n" % (time.strftime("%H:%M:%S"), what, key))
    if read("hold") == what:
        open(at("held"), "w").close()
        while read("hold") == what:
            time.sleep(0.2)


def running():
    return virsh("domstate", A.vm) != "shut off"


def free_mb():
    with open("/proc/meminfo") as fh:
        return next(int(ln.split()[1]) >> 10 for ln in fh if ln.startswith("MemAvailable"))


def attach(key):
    if running():
        raise RuntimeError("the server is not SHUTOFF")
    if not os.path.isfile(os.path.join(ISOS, key)):
        raise RuntimeError("there is no image %s" % key)
    drive = next(ln.split()[2] for ln in virsh("domblklist", A.vm, "--details").splitlines() if " cdrom " in ln)
    virsh("change-media", A.vm, drive, os.path.join(ISOS, key), "--update", "--config")
    with open(at("attached"), "w") as fh:
        fh.write(key)
    done("attach", key)


def power(on):
    if on and not running():
        if free_mb() < A.min_free_mb:
            raise RuntimeError("the VM host has only %d MB free" % free_mb())
        if os.getloadavg()[0] >= A.max_load:        # (its own work goes first; who asked tries again later)
            raise RuntimeError("the VM host is busy: load %.1f" % os.getloadavg()[0])
        virsh("start", A.vm)
    elif not on and running():
        virsh("destroy", A.vm)
    done("on" if on else "off")


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_a):
        pass

    def send(self, code, obj=None):
        payload = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        with contextlib.suppress(ConnectionError):      # (who asked was killed meanwhile: the drill does that)
            self.end_headers()
            self.wfile.write(payload)

    def body(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        return json.loads(raw) if raw else {}

    def task(self, what, *args):
        """As netcup: the answer is a task, and its end says whether it went well (done here already)."""
        try:
            what(*args)
            T["t"] = {"uuid": "t", "state": "FINISHED"}
        except RuntimeError as e:
            T["t"] = {"uuid": "t", "state": "ERROR", "responseError": {"message": str(e)[:200]}}
        self.send(202, {"uuid": "t", "state": "RUNNING"})

    def key(self, path):
        k = urllib.parse.unquote(path.rsplit("/", 1)[-1])
        return k if KEY.match(k) else None

    def do_POST(self):
        path = self.path.split("?")[0]
        if path == AUTH + "/token":
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            return self.send(200, {"access_token": "a", "expires_in": 300, "refresh_token": "drill"})
        body = self.body()
        if path.startswith(API + "/users/1/isos/") and self.key(path):
            return self.send(201, {"presignedUrl": "http://127.0.0.1:%d/store/%s" % (A.port, self.key(path))})
        if path == API + "/servers/7/iso" and KEY.match(str(body.get("userIsoName"))):
            return self.task(attach, body["userIsoName"])
        self.send(404, {"message": "no such path"})

    def do_PUT(self):
        key = self.key(self.path)
        if not self.path.startswith("/store/") or not key:
            return self.send(404)
        left, path = int(self.headers.get("Content-Length") or 0), os.path.join(ISOS, key)
        with open(path + ".part", "wb") as out:
            while left > 0:
                got = self.rfile.read(min(left, 1 << 20))
                if not got:                     # (the one who uploads is gone: nothing is stored)
                    os.remove(path + ".part")
                    return None
                out.write(got)
                left -= len(got)
        if os.path.exists(at("spoil")):
            os.remove(at("spoil"))
            with open(path + ".part", "r+b") as out:
                out.write(b"\0" * 65536)
        os.chmod(path + ".part", 0o644)
        os.replace(path + ".part", path)
        done("upload", key)
        self.send(200)

    def do_PATCH(self):
        body = self.body()
        if self.path.split("?")[0] == API + "/servers/7" and body.get("state") in ("ON", "OFF"):
            return self.task(power, body["state"] == "ON")
        self.send(404, {"message": "no such path"})

    def do_DELETE(self):
        key = self.key(self.path)
        if not self.path.startswith(API + "/users/1/isos/") or not key or not os.path.isfile(os.path.join(ISOS, key)):
            return self.send(404, {"message": "no such image"})
        os.remove(os.path.join(ISOS, key))
        done("delete", key)
        self.send(204)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == AUTH + "/userinfo":
            return self.send(200, {"id": 1})
        server = {"id": 7, "name": A.vm, "hostname": A.vm, "nickname": A.vm, "ipv4Addresses": [{"ip": A.address}],
                  "serverLiveInfo": {"state": "RUNNING" if running() else "SHUTOFF", "uefi": True, "bootorder": ["CDROM"],
                                     "maxServerMemoryInMiB": 2048, "cpuCount": 2}}
        if path == API + "/servers":
            return self.send(200, [server])
        if path == API + "/servers/7":
            return self.send(200, server)
        if path == API + "/users/1/isos":
            return self.send(200, [{"key": n, "type": "MANUAL"} for n in sorted(os.listdir(ISOS)) if KEY.match(n)])
        if path == API + "/servers/7/iso":
            return self.send(200, {"isoAttached": bool(read("attached")), "iso": read("attached") or None})
        if path == API + "/tasks/t":
            return self.send(200, T["t"])
        self.send(404, {"message": "no such path"})


T = {"t": {"uuid": "t", "state": "FINISHED"}}
if __name__ == "__main__":
    if not shutil.which(A.virsh.split()[0]):
        raise SystemExit("no virsh here")
    print("the stand-in for the provider: 127.0.0.1:%d, the VM %s" % (A.port, A.vm), flush=True)
    http.server.ThreadingHTTPServer(("127.0.0.1", A.port), H).serve_forever()
