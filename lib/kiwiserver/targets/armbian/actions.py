"""A board's disk image is downloaded or saved, then written to the card only when asked."""
LABEL = "Disk image"
FIRST = {"build": "Waits for its disk image", "install": "Next: write its image to its SD card"}
BUILD_HINT = "Build its disk image, then write it to its SD card"
BUILD_COMMAND = "kiwi-server build %s %s, write the disk image to its SD card and boot it"
INSTALL_HINT = "Write its disk image to its SD card and start it, then Set up"

# a board's steps after Add (backlog 539, the owner on 26 Dec 2026: "just build the image so that we can write it ... downloadable
# through the app ... I want that we can write it manually too"): its image is built on the network, downloaded on the page,
# in Kiwi Server or in Kiwi, written with any image writer or by Write card… (backlog 542); never written to a card unasked
FETCH = "Download"
REMOVE = "Remove image"
BUILT = "Done. Go back: its page has Image ready, with Download and what follows."
IMAGE_READY = "Image ready"
BUILD = "Build image"
BUILD_ASK = "Build the disk image of %s?"
BOARD_STEPS = ("Write it to its SD card: Write card…, or any image writer (balenaEtcher, Raspberry Pi Imager, GNOME Disks).",
               "Put the card into the board, then its network cable and power.",
               "Its first start waits for its LUKS password: Set up gives it, then sets the board up.")
BOARD_STEP_PLAIN = "It sets itself up at its first start. Then Set up."


def board_build(builder, kernel_build=False):
    """(title, line, info) of a board's step before its image: built encrypted on `builder`, or Armbian's own made here."""
    if builder:
        # minutes only where Armbian's cache has the kernel; else the build stops and says so, or with Build kernel (armbian.kernel_build)
        # the builder compiles it for hours (26-27 Dec 2026: the page said "Some minutes", the builder began a kernel unasked)
        title = "Next: its encrypted disk image, built on %s." % builder
        if kernel_build:
            return title, "Minutes, or hours if Armbian has no kernel ready.", "Without a kernel from Armbian the builder builds it. The download follows here."
        return title, "Some minutes if Armbian has the kernel ready.", "If not, the job stops and says why. The download follows here."
    return "Next: its disk image, Armbian's own, not encrypted.", "A file of about 1 GB, made here.", ""


def build_words(machine):
    return board_build(machine.get("builder"), machine.get("kernel_build"))


def board_steps(builder):
    """The three lines after Image ready, numbered: encrypted (`builder`) or Armbian's own."""
    lines = list(BOARD_STEPS[:2]) + [BOARD_STEPS[2] if builder else BOARD_STEP_PLAIN]
    return ["%d. %s" % (i + 1, x) for i, x in enumerate(lines)]


def board_image_parts(name, media, builder="", job="", kernel_build=False):
    """A board's disk image (backlog 539): Being built, or Image ready with its file, size and SHA-256, Download, and the three
    lines of what follows; Build image (again). `builder`: the machine that builds it encrypted ("": Armbian's own)."""
    from ...ui import button, group, info_of, media_ready_row, row, WRITE_CARD
    state = media.get("state") or "none"
    _title, line, info = board_build(builder, kernel_build)
    if state == "building":
        return [group("", [row("Being built", ("On %s" if kernel_build else "On %s, some minutes") % builder if builder else "Some minutes",
                               go="/jobs/%s" % job if job else None)])]
    build = row(BUILD, ("Encrypted, on %s" % builder) if builder else "Armbian's own, not encrypted",
                info=info_of(line, info) if builder else "",
                buttons=[button("Build again" if state == "ready" else "Build", "run:build:%s" % name,
                                ask=[BUILD_ASK % name, " ".join((line, info)).strip(), BUILD])])
    if state != "ready":
        return [group("", [build])]
    sha = media.get("sha256") or ""
    ready = [media_ready_row(name, media, "Build it again", [
        button(FETCH, "media-file:%s" % name, "suggested"), button(WRITE_CARD, "/hosts/%s/card" % name)])]
    if sha:
        ready.append(row("SHA-256", sha, copy=True, lines=0, buttons=[button("Copy", "copy:" + sha, icon="edit-copy-symbolic")]))
    return [group(IMAGE_READY, ready), group("Then", [row(x, lines=0) for x in board_steps(builder)]), group("", [build])]


def parts(name, media, *, builder, job, kernel_build, **options):
    return board_image_parts(name, media, builder, job, kernel_build)


def confirmation(host, status, doc):
    body = " ".join(build_words(status)).strip()
    return BUILD_ASK % host, body, BUILD, False, "Building the disk image of %s…" % host
