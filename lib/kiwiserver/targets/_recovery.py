"""Recovery commands shared by the existing targets and the warnings for a disk installation."""


def rebuild_commands(h, fleet_arg):
    """What installs a machine anew from a terminal: one command per line. A machine its
    router gives an address is set up at the address it has right now."""
    from .. import providers
    from ..recovery import _lan_ip
    f = fleet_arg
    if providers.installs(h.provider()):
        return "kiwi-server next %s %s --install-again" % (f, h.name)     # makes the media and installs it there
    if _lan_ip(h) or h.role == "master":
        last = "kiwi-server next %s %s" % (f, h.name)
    else:
        last = "kiwi-server apply %s %s --ssh %s@<its address> --new-host-key" % (f, h.name, h.admin["user"])
    return "kiwi-server build %s %s\n%s" % (f, h.name, last)


def provider_steps(at):
    from ..recovery import names
    return ["%s: install it again at its hosting provider, with one button. Everything on that server is erased; then it "
            "is set up as the first time." % names(h.name for h, _ in at)]


def rebuild_info(host):
    return "Everything on that server is erased."
