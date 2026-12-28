#!/usr/bin/env python3
"""A board's disk image fetched once through a throwaway control page on 127.0.0.1 (backlog 539): the made-up network
(madeup.py) with its board loquat, whose image is IMAGE (a real one, as `kiwi-server build` fetched it). The page's Image ready
is read, the file downloaded as its Download does, with the page's login, and as Kiwi fetches it with a controller's token
(GET /api/machines/loquat/media); the sizes and SHA-256 sums of the three are compared with the file's own.

    podman run --rm --network none -v "$PWD":/src:ro,z -v DIR:/image:ro,z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib -e KIWI_PREVIEW_BOARD=/image/NAME.img.xz ghcr.io/derlocke-ng/kiwi-server-control:2 \\
        tests/drills/board-download.py /image/NAME.img.xz

Exit 0 when all of them are the file's. Nothing real is asked or changed: the page listens on 127.0.0.1 in the container.
"""
import hashlib
import importlib.util
import json
import os
import re
import sys
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "lib"), os.path.join(HERE, ".."), HERE]
import test_kiwiserver as t                                  # noqa: E402
import madeup                                                # noqa: E402

spec = importlib.util.spec_from_file_location("page_files", os.path.join(HERE, "page-files.py"))
pf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pf)


def summed(answer):
    """(bytes, SHA-256) of a download, read as it comes."""
    h, n = hashlib.sha256(), 0
    for chunk in iter(lambda: answer.read(1 << 20), b""):
        h.update(chunk)
        n += len(chunk)
    return n, h.hexdigest()


def main():
    image = sys.argv[1]
    with open(image, "rb") as fh:
        size, sha = summed(fh)
    from kiwiserver import control as controlmod
    controlmod.Control.settings = pf.made_up_settings
    case = t.TestWeb("test_the_page_changes_its_password_and_replaces_the_keys")
    case.setUp()
    try:
        listed, status = madeup.answers()
        stand_in = os.path.join(case.tmp, "stand-in.py")
        with open(stand_in, "w") as fh:
            fh.write(pf.STAND_IN % {"here": HERE, "listed": json.dumps(listed), "status": json.dumps(status),
                                    "lib": os.path.join(HERE, "..", "..", "lib")})
        case.c.kiwi = [sys.executable, stand_in]
        case.ask("/login", {"password": case.PW})
        folder = os.path.join(case.c.media_dir(), "loquat")
        os.makedirs(folder, exist_ok=True)
        os.symlink(image, os.path.join(folder, "loquat.img.xz"))       # (as the build leaves it; read, never copied here)
        case.c.media_state("loquat", sha=True)                         # (a build's end takes it)
        case.c.refresh_status()
        page = case.ask("/hosts/loquat")[1]
        shown = re.search(r"SHA-256</span> <code[^>]*>([0-9a-f]{64})</code>", page)
        mb = re.search(r"loquat\.img\.xz <span class=\"muted\">(\d+) MB", page)
        said = {"file": (size, sha), "page shows": (int(mb.group(1)) if mb else None, shown.group(1) if shown else None)}
        req = urllib.request.Request(case.url + "/hosts/loquat/media", headers={"Cookie": case.cookie})
        with urllib.request.urlopen(req) as r:
            said["Download (page)"] = summed(r)
            disposition = r.headers.get("Content-Disposition")
        with mock.patch.object(case.c, "controller", lambda tok: "phone" if tok == "tok" else None):
            req = urllib.request.Request(case.url + "/api/machines/loquat/media", headers={"Authorization": "Bearer tok"})
            with urllib.request.urlopen(req) as r:
                said["Kiwi (API)"] = summed(r)
                header = r.headers.get("X-Content-SHA256")
        for k, v in said.items():
            print("%-16s %s" % (k, v))
        print("file name        %s" % disposition)
        ok = (said["page shows"] == (int(round(size / 1048576.0)), sha) and said["Download (page)"] == (size, sha) and said["Kiwi (API)"] == (size, sha)
              and header == sha)
        print("OK: the same file everywhere" if ok else "NOT THE SAME")
        return 0 if ok else 1
    finally:
        case.tearDown()
        case.doCleanups()


if __name__ == "__main__":
    sys.exit(main())
