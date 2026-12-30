"""Armbian uses the same boot prompt as Debian, including on cards made by hand."""
from .._disk import check_install_memory, opens_itself_once, window_disk  # noqa: F401
from ..debian.disk import password_at_boot, pending_install, plain_without_password, saved_key  # noqa: F401


def password_announced():
    from ... import util
    return util.from_an_app()


def can_unbind(host):
    from . import encrypted
    return encrypted(host.cfg)


def without_rings(host, tgt, *, control=False, failed=False):
    """No Tang server opens it: a board with an encrypted card or disk does not restart for updates into its password prompt."""
    from ... import remote, unlock
    from . import encrypted
    if not control and (failed or encrypted(host.cfg)):
        remote.run(tgt, unlock.INSTALL_KEY_ONLY)


def before_role(host, tgt):
    from ... import unlock
    from . import encrypted
    if encrypted(host.cfg):
        unlock.grow(host, tgt)  # The role's images do not fit the image's 2 GB root.


def after_binding(host, tgt, key):
    from ... import unlock
    unlock.grow(host, tgt, key)
