"""A network and the control node's workers live as long as their test."""
import os
import socket
import threading
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def checkout():
    # The image running the tests may have a kiwi-server of its own.
    unittest.enterModuleContext(mock.patch.dict(os.environ, KIWI_SERVER_HOME=ROOT))


def own_server_locks(shard=None):
    """An install's lock holds for the whole computer (cli._local_install), and every test installs the same made-up server 7:
    each process of run-parallel.py has a name of its own for it, at every provider (28 Dec 2026, 1 Jan 2027: two installs of two shards met). `shard`: that
    process says so for itself and for those its tests start; without one, a process that a test started asks."""
    if shard:
        os.environ["KIWI_TEST_SHARD"] = str(shard)
    mark = os.environ.get("KIWI_TEST_SHARD")
    if not mark:
        return

    def named(real):
        def call(self, address):
            ours = isinstance(address, str) and address.startswith("\0kiwi-server-")
            return real(self, address + "-" + mark if ours else address)
        return call
    for what in ("bind", "connect"):
        setattr(socket.socket, what, named(getattr(socket.socket, what)))


def own_network(test):
    """The CLI and a control node remember which network they work on, even after its folder is gone."""
    from kiwiserver import control, health, iso, remote, util
    test.enterContext(mock.patch.dict(os.environ, KIWI_SERVER_HOME=ROOT))
    test.enterContext(mock.patch.dict(util._network))
    test.addCleanup(setattr, util, "QUIET", util.QUIET)
    test.enterContext(mock.patch.dict(health.PAGES))
    test.addCleanup(remote.configure, remote.KNOWN_HOSTS, remote.IDENTITIES, remote.CERTIFICATES)
    test.addCleanup(setattr, iso, "LAN_CACHE", iso.LAN_CACHE)
    wait_for_workers(test, control)


def wait_for_workers(test, module):
    workers = test.enterContext(mock.patch.object(module, "threading", Workers()))
    test.addCleanup(workers.finish)


class Workers:
    """Only the workers the test starts here. A job may itself start another look."""
    def __init__(self):
        self.started = []

    def __getattr__(self, name):
        return getattr(threading, name)

    def Thread(self, *args, **kw):
        t = threading.Thread(*args, **kw)
        self.started.append(t)
        return t

    def Timer(self, *args, **kw):
        t = threading.Timer(*args, **kw)
        self.started.append(t)
        return t

    def finish(self):
        for t in self.started:
            if isinstance(t, threading.Timer):
                t.cancel()
            if t.ident is not None:
                t.join()


def check_build_free(path):
    """Another builder and another reader can work while the image is in use."""
    import fcntl
    root = os.path.dirname(os.path.dirname(path))
    folder = os.open(root, os.O_DIRECTORY)
    try:
        fcntl.flock(folder, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(folder)
    lock = os.path.join(root, ".build-" + os.path.basename(os.path.dirname(path)))
    if os.path.exists(lock):
        with open(lock) as build:
            fcntl.flock(build, fcntl.LOCK_EX | fcntl.LOCK_NB)


def check_media_lock(test, path, reading):
    import fcntl
    check_build_free(path)
    with open(path, "rb") as image:
        fcntl.flock(image, fcntl.LOCK_SH | fcntl.LOCK_NB)
        if reading:
            with test.assertRaises(BlockingIOError):
                fcntl.flock(image, fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            fcntl.flock(image, fcntl.LOCK_EX | fcntl.LOCK_NB)
