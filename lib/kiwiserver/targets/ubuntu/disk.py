"""Keep a way into the running disk even after the settings for the next install change."""
from ..coreos.disk import saved_key
from ..debian.disk import (can_unbind, check_install_memory, opens_itself_once, password_announced,  # noqa: F401
                           pending_install, plain_without_password)


def window_disk(cfg):
    from . import encrypted
    return encrypted(cfg)


def password_at_boot(host):
    return window_disk(host.cfg) or saved_key(host)


def without_rings(host, tgt, *, control=False, failed=False):
    from ... import remote, unlock
    if failed or password_at_boot(host):
        remote.run(tgt, unlock.INSTALL_KEY_GUARD)
