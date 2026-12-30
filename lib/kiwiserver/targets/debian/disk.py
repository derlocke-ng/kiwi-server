"""Debian installs an encrypted root with a password from the start."""
from .._disk import (can_unbind_existing as can_unbind, opens_itself_once, password_announced, pending_install,  # noqa: F401
                     plain_without_password, saved_key, window_disk)


def password_at_boot(host):
    from ... import atrest
    return atrest.written(host)


def check_install_memory(host, memory):
    pass


def without_rings(host, tgt, *, control=False, failed=False):
    from ... import luks, remote, unlock
    if not control and (failed or luks.uses_one_time_key(host)):
        remote.run(tgt, unlock.INSTALL_KEY_ONLY)
