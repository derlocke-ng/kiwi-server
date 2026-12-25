#!/usr/bin/env python3
"""The control node's first page with Restore network… From offsite copy… open (backlog 473), saved as HTML for pictures
taken without a network (tests/drills/add-shots.sh). Nothing is asked of any server: the offsite host and the SFTP server's
host key are stand-ins.

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib:/src/tests ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/offsite-files.py /out
    tests/drills/add-shots.sh OUT OUT

OUT gets 01-setup-offsite-sftp.html (the SFTP server's host key shown before its password goes there) and
02-setup-offsite-login.html (the offsite host refused the login).
"""
import os
import sys
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "lib"), os.path.join(HERE, "..")]
os.environ.setdefault("KIWI_UI", "shared")
import test_kiwiserver as t                                  # noqa: E402
from test_offsite_network import URL, Dav, Sftp              # noqa: E402
from kiwiserver import offsite                               # noqa: E402

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
case = t.TestFirstRunPage("test_a_network_back_from_the_offsite_copy_alone")
case.setUp()
form = {"url": "sftp://u1234.your-storagebox.de:23/kiwi", "user": "u1234", "offsite_password": "x", "recovery": "AGE-SECRET-KEY-1",
        "code": case.c.setup_code(), "password": "x", "again": "x"}
with mock.patch.object(offsite, "host_keys", lambda url, runner=None: [(Sftp.KEY, "SHA256:Xw9oE1cNq3cGz2T0m3S3JbqgDqz0yM5fJ1nB7oVq0kE (ED25519)")]):
    pages = [("01-setup-offsite-sftp", case.ask("/setup/offsite", form)[1])]
with mock.patch.object(offsite, "_open", Dav({}, password="another")):
    pages.append(("02-setup-offsite-login", case.ask("/setup/offsite", dict(form, url=URL, user="me@example.org", password="a new network password",
                                                                          again="a new network password",
                                                                          recovery="AGE-SECRET-KEY-1" + "Q" * 58))[1]))
for name, body in pages:
    with open(os.path.join(out, name + ".html"), "w") as fh:
        fh.write(body)
    print("wrote", name)
case.doCleanups()
