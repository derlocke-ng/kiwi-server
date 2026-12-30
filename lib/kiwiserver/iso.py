"""Shared media storage, downloads and signature checks. Keep the original ISO entry points for callers."""
import hashlib
import os
import secrets
import shutil
from urllib.parse import urlparse

from . import targets, util
from .util import KiwiError
from .targets.coreos.iso import (  # noqa: F401
    AUTO_DISK_SCRIPT, GUARD_SCRIPT, MARK, MARK_SCRIPT, ONCE_SCRIPT, OTHER_DISKS_SCRIPT, OTHER_DISKS_SH,
    POWEROFF_SCRIPT, TPM_CHECK_SCRIPT, _fcos_from_cache, coreos_iso, customize_args, customized, fcos_base_iso,
    fcos_download, guard_script, live_butane, mark_script, once_script)
from .targets.debian.iso import (  # noqa: F401
    CURRENT_RELEASES, DEBIAN_BASE, INSTALL_DIR, _debian_iso, _extract, _md5, auto_grub_cfg, auto_txt_cfg,
    debian_base_iso, debian_iso, debian_sums, resolve_netinst, rewrite_isolinux_cfg, update_md5sums)

# The LAN's cache of install images (the cache module, files: cache.<hostname>/files/<server>/<path>),
# set by the CLI when the fleet has one: {"name", "address", "ca"} (ca: a copy of the fleet CA's
# certificate inside the image folder, so the toolchain sees it). The owner, 22 Nov 2026: one
# download for the LAN, at the LAN's speed.
LAN_CACHE = None


def through_cache(tc, url, path, cache_dir):
    """`url` fetched to `path` from the LAN's cache, when there is one and it answers: True. The caller checks
    the signature or checksum. False: nothing there, the caller fetches it from its server."""
    c, u = LAN_CACHE, urlparse(url)
    if not c or u.query:        # (the cache keeps a file under its path alone: another query could get the wrong one)
        return False
    via = "https://%s/files/%s%s" % (c["name"], u.netloc, u.path)
    r = tc.run(["curl", "-fL", "--retry", "2", "--connect-timeout", "3", "--resolve", "%s:443:%s" % (c["name"], c["address"]),
                "--cacert", c["ca"], "-o", path + ".part", via], mounts=[cache_dir], capture=True, check=False)
    if r.returncode != 0:
        if os.path.exists(path + ".part"):
            os.unlink(path + ".part")
        return False
    os.replace(path + ".part", path)
    util.say("%s from the LAN's cache (%s)" % (os.path.basename(u.path), c["name"]))
    return True


MEDIA_ROOM = 1000 * 1024 * 1024     # what one machine's install media may take
DESK_ROOM = 1400 * 1024 * 1024      # ...and a person's computer's: Fedora's installer with its kickstart
THIN_ROOM = 8 * 1024 * 1024         # ...and the ones kept thin (Fedora CoreOS, uCore, in RAM; thin.py)
MEDIA_ENDS = tuple(dict.fromkeys(end for s in targets.every() for end in s.media.ENDS))


def room_for(media_dir, name, need=MEDIA_ROOM):
    """KiwiError when the media of `name` have no room in `media_dir` (a folder a machine each), with whose media are in the
    way. Its own old ones do not count: they are replaced. A control node keeps media in its memory, and the job that set a
    machine up ended in "No space left on device" (17 Dec 2026)."""
    here = {}
    for n in os.listdir(media_dir) if os.path.isdir(media_dir) else ():
        size = sum(os.path.getsize(p) for p in (os.path.join(media_dir, n, n + e) for e in MEDIA_ENDS) if os.path.isfile(p))
        if size:
            here[n] = size
    free = shutil.disk_usage(media_dir if os.path.isdir(media_dir) else util.parent(media_dir)).free + here.pop(name, 0)
    if free < need:
        raise KiwiError("there is no room for more install media here: %d MB are free, %d are needed. %s" % (
            free >> 20, need >> 20, "Remove those of %s first (on its page)" % max(here, key=here.get) if here else
            "Give this machine more memory for them (the control app's ram_mb), or free some disk"))


def media_id():
    return secrets.token_hex(8)


KEYS = os.path.join(os.path.dirname(__file__), "keys")


def cache_name(url):
    return hashlib.sha256(url.encode()).hexdigest()


def fetch(tc, path, *urls, saved=None):
    """Use a saved copy only if no server answered. Always verify the result."""
    for url in dict.fromkeys(urls):
        if not tc.run(["curl", "-fsSL", "--retry", "3", "-o", path, url], mounts=[util.parent(path)], capture=True, check=False).returncode:
            return True
    if saved and os.path.isfile(saved):
        shutil.copyfile(saved, path)
        return True
    return False


def verify_signature(tc, work, publisher, sig, path=None):
    """The host and the toolchain container need a visible copy of the bundled key."""
    ring = os.path.join(work, publisher + ".gpg")
    source = os.path.join(KEYS, publisher + ".gpg")
    if not os.path.isfile(source):
        raise KiwiError("The signing key for %s is missing. Install kiwi-server again." % publisher)
    shutil.copyfile(source, ring)
    out = os.path.join(work, "verified")
    args = [sig, path] if path else ["--output", out, sig]
    mounts = [work, util.parent(path)] if path else [work]
    r = tc.run(["gpgv", "--keyring", ring] + args, mounts=mounts, capture=True, check=False)
    if r.returncode in (126, 127):
        raise KiwiError("Kiwi needs gpgv to check the signature.")
    if r.returncode:
        raise KiwiError("The signature of %s did not check out. Fetch the image again" % publisher)
    if not path:
        return util.read_text(out)


def manual_image(cfg, kind):
    """A person's own file or URL. Only a checksum they supplied can vouch for it."""
    path = cfg[kind + "_url"]
    sha = str(cfg.get(kind + "_sha256") or cfg.get("sha256") or "").strip().lower() or None
    if not sha:
        util.warn("This image is unchecked because no %s_sha256 was set." % kind)
    if not os.path.isfile(path):
        return None, sha
    if sha and util.sha256_file(path) != sha:
        raise KiwiError("The checksum for %s does not match. Check the file" % path)
    return os.path.abspath(path), sha


def download_image(tc, work, url, path, sha):
    """Keep new bytes separate until the caller has checked any signature."""
    if os.path.isfile(path) and (not sha or util.sha256_file(path) == sha):
        util.say("using cached %s" % os.path.basename(urlparse(url).path))
        return path
    part = os.path.join(work, "image.part")
    if through_cache(tc, url, part, util.parent(path)) and (not sha or util.sha256_file(part) == sha):
        return part
    util.say("downloading %s" % url)
    util.write_bytes(part, b"", 0o600)
    tc.run(["curl", "-fL", "--retry", "5", "-o", part, url], mounts=[work])
    if sha and util.sha256_file(part) != sha:
        raise KiwiError("checksum mismatch for %s — download corrupted?" % url)
    return part
