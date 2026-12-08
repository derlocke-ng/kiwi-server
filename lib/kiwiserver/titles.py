"""What a module is called where people read it: its title, as its own module.yaml has it.

A list of titles kept by hand beside the modules drifts from them: the status page still said
"Ad blocker (Pi-hole)" after the module had become the DNS server (the word list, 8 Dec 2026).
So the places that name a module read its title here, from the built-in modules, read once.
"""
from . import modules as modmod
from .util import KiwiError

_READ = []      # [ModuleSet], or [None] when the modules could not be read


def built_in():
    """The built-in modules (kiwimodules' ModuleSet), read once; None when they cannot be read."""
    if not _READ:
        try:
            _READ.append(modmod.discover())
        except (KiwiError, OSError, ValueError):
            _READ.append(None)
    return _READ[0]


def title(module):
    """A built-in module's title ("Files (Nextcloud)" for cloud), or its name when there is no such module."""
    ms = built_in()
    m = ms.modules.get(module) if ms is not None else None
    return m.title if m is not None else str(module)
