"""Shared disk policies and defaults for a machine without a persistent root."""


def check_install_memory(host, memory):
    # Historically only the preseed installer was exempt from this provider check.
    from .coreos import disk
    disk.check_install_memory(host, memory)


def password_announced():
    return False


def password_at_boot(host):
    return False


def pending_install(host):
    return False


def plain_without_password(host):
    return True


def saved_key(host):
    return False


def opens_itself_once(host):
    return False


def can_unbind_existing(host):
    # The settings may have changed since the disk was bound.
    return True


def can_unbind(host):
    return False


def without_rings(host, tgt, *, control=False, failed=False):
    """On a failed binding, only a remote apply installs the password-only restart guard."""
    if failed and not control:
        from .. import remote, unlock
        remote.run(tgt, unlock.INSTALL_KEY_ONLY)


def window_disk(cfg):
    """The restart planner has always used the fleet-wide switch, even with separate partition settings."""
    return cfg.get("encryption", True) is not False
