"""Neither the live root nor the scratch disk waits for Tang at the next boot."""
from .._disk import (can_unbind, check_install_memory, opens_itself_once, password_announced,  # noqa: F401
                     password_at_boot, pending_install, plain_without_password, saved_key, without_rings)


def window_disk(cfg):
    return False
