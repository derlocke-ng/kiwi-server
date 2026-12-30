"""Instructions and actions shared by machines that boot from an ISO."""
LABEL = "Install media"
BUILD = "Make install media"
FETCH = "Fetch install media"
REMOVE = "Remove install media"
BUILT = "Done. Go back: the machine's page has the install media and says what to do with them."
WRITERS = ("Fedora Media Writer and balenaEtcher write sticks. The file holds this machine's secrets: delete it "
           "from your computer afterwards.")
FIRST = {"build": "Waits for its install media", "install": "Next: boot its install media"}
BUILD_HINT = "Make install media, write them to a USB stick and start it from it"
BUILD_COMMAND = "kiwi-server build %s %s, write the ISO to a USB stick and boot it"
INSTALL_HINT = "Start it from its install media, then Set up"


def build_words(machine):
    from .. import providers
    text = " ".join(x for x in ("Making it takes a few minutes.", providers.iso_words(machine.get("provider"))) if x)
    return "Next: its install media, a file of about 1 GB.", text, ""


def fetch_words(machine, mb):
    from .. import providers
    there = providers.iso_words(machine.get("provider"))
    if there:
        return "Fetch its install media (%d MB). %s" % (mb, there)
    if machine["role"] == "master":
        return ("Fetch its install media (%d MB) and upload them as an ISO at your hosting provider "
                "(a master on site: write them to a USB stick)." % mb)
    return "Fetch its install media (%d MB) and write them to a USB stick." % mb


def parts(name, media, *, system, provider, disk, job, words, **options):
    from .. import providers
    from ..ui import button, group, media_ready_row, row
    make = words["build"].rstrip("…")
    state = media.get("state") or "none"
    rows = []
    if state == "building":
        rows.append(row("Being made", "A few minutes", go="/jobs/%s" % job if job else None))      # (to its job, as the audit log)
    elif state == "none" and media.get("outdated"):
        from .. import install
        rows.append(row("Make install media again", install.MAKE_AGAIN, buttons=[button("Remove", "media-drop:%s" % name, "flat")]))
    elif state == "ready":
        rows.append(media_ready_row(name, media, "Make it again", [button("Fetch", "media-file:%s" % name, "suggested")]))
    if state != "building":
        wipes = system.INSTALLS or not system.NAME
        if wipes and not disk:
            rows.append(row(make, "No disk in its settings: set one first", off=True))
        else:
            ask = ["Make install media for %s?" % name,
                   ("They install without asking and wipe %s. " % disk if wipes else "") +
                   "They carry the base system only: Apply brings its role afterwards.", "Make media"]
            rows.append(row(make, "%s is wiped when it starts from them" % disk if wipes else
                            "It starts from them every time",
                            buttons=[button("Make again" if state == "ready" else "Make", "run:build:%s" % name, ask=ask)]))
    return [group("", rows, desc=providers.iso_words(provider))]


def confirmation(host, status, doc):
    """The desktop asks once, listing every disk when building for the whole fleet."""
    names = [host] if host else doc.hosts()
    lines = []
    for n in names:
        disk = doc.get(n, ("disk",)) or doc.get("defaults", ("disk",))
        lines.append("%s  →  %s" % (n, disk or "(no disk set — the build will refuse)"))
    heading = "Make install media%s?" % ("" if len(names) == 1 else " for %d machines" % len(names))
    body = ("Install media install WITHOUT ASKING and wipe the disk they are told to:\n\n%s\n\n"
            "Base images are downloaded once into the cache. The media carry the base "
            "system only; Apply brings the machine's role and its secrets afterwards." % "\n".join(lines))
    return heading, body, "Make media", True, "Making install media for %s…" % (host or "every machine")
