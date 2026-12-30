"""Armbian uses the same boot prompt as Debian, including on cards made by hand."""
from .._disk import check_install_memory, opens_itself_once, window_disk, without_rings  # noqa: F401
from ..debian.disk import password_at_boot, pending_install, plain_without_password, saved_key  # noqa: F401


def password_announced():
    from ... import util
    return util.from_an_app()


def can_unbind(host):
    from . import encrypted
    return encrypted(host.cfg)


def before_role(host, tgt):
    from ... import unlock
    from . import encrypted
    if encrypted(host.cfg):
        unlock.grow(host, tgt)  # The role's images do not fit the image's 2 GB root.


def after_binding(host, tgt, key):
    from ... import unlock
    unlock.grow(host, tgt, key)
