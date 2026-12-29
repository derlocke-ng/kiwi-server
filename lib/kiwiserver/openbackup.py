"""Open a backup (docs/design/open-a-backup.md, backlog 604): what a machine's backups hold, read on the backup server that keeps
them, without the machine they are of. Its node can be gone: nothing here asks it, stops an app or brings data back.

The control page sends a question (`kiwi-server backups NETWORK MACHINE --open`, JSON on standard input) and gets JSON back.
restic runs on the backup server (kiwi/backup-open.sh of the module backup-server) over SSH: the names and the repository's
password go on standard input, never into a command. Every question is checked here against the network's data and against what
restic says is in the backup: which server, which backup, which folder. A name out of a backup is data, whatever it says.

Which files of an app a person may open is said in APPS, app by app: the others hold passwords and keys beside the files.

A download (`download`) is a stream from restic to the browser: one file as it is, several or a folder as one ZIP that is made here
(zipstream.py) out of what restic says of each. restic reads one path a run, and each run takes most of a second, or two on a
small board: so many files of one folder come in one run over the whole folder where what is left out of it is little (`plan`)."""
import concurrent.futures
import contextlib
import datetime
import fcntl
import hashlib
import itertools
import json
import os
import posixpath
import re
import select
import shlex
import signal
import subprocess
import threading
import time

from . import backup, cli, remote, roles as rolesmod, util, zipstream
from .util import KiwiError

ROWS = 200                      # entries an answer
ENTRIES = 100000                # read of one folder: a larger one is refused
ASKED_MOST = 256 << 10          # bytes of a question
TICKS = 500                     # files and folders of one download, named one by one
NAMES_MOST = 32 << 20           # bytes of the names in one ZIP
PATHS_MOST = 512 << 10          # ...and of the paths asked of the backup server at once (the script takes twice that)
FEW = 5                         # so many come one by one, whatever else is in their folder
SKIP = 60 << 20                 # bytes read for nothing that take as long as a run of restic (measured: 0.65 s, 230 MB/s; a disk is slower)
SKIP_MOST = 256 << 20           # ...in one download: the browser hears nothing meanwhile
LINE_MOST = 1 << 20             # of one record of restic's
LIST_MOST = 32 << 20            # of its list of backups, and of the names in one folder
PATH_MOST = 4096                # of a path in a backup (the script takes no more)
SECONDS = {"snapshots": 100, "ls": 175, "tree": 175}    # an answer may take: both come before control.OPEN_MOST, so that a server that
                                # hangs is said beside the good answer of another
KINDS = ("frozen", "bulk")      # the two parts of a run (the backup app's tags)
SORTS = ("changed", "name")
ID = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}")


class Refused(KiwiError):
    """Why there is no answer, in words for a person, with the HTTP status that says it to a program."""

    def __init__(self, status, text):
        super().__init__(text)
        self.status = status


# ---- which files of an app a person may open ---------------------------------------------------------------------------

# Nextcloud: under a person's name their files, the older versions and the deleted ones (as export.CLOUD_DIRS). Not beside them:
# their encryption keys, uploads half done; nor beside the people: Nextcloud's own data (appdata_…), its log, its updater
PERSON = re.compile(r"(?!appdata_|updater-|files_external$|files_encryption$|__)[A-Za-z0-9_@'-][A-Za-z0-9 _.@'-]{0,63}")
PERSON_DIRS = ("files", "files_versions", "files_trashbin")
TRASH_DIRS = ("files", "versions")          # (beside them the keys of deleted files that were encrypted)


def cloud(host):
    """[(path on the machine, label, whose)] of Nextcloud's folders in its backup: the data directory, by person ("people"), and
    the writable shared folders, whole ("all"). One that holds the data directory or the apps' own folders is left out: the
    settings and passwords of the apps lie there."""
    s = (host.module_settings or {}).get("cloud") or (host.role_settings_raw or {}).get("cloud") or {}
    own = backup.docker_dir(host)
    data = (s.get("nextcloud_datadir") or own + "/knnc-data").rstrip("/")
    shared = s.get("shared_folders") if isinstance(s.get("shared_folders"), dict) else {}
    out = [(data, "", "people")]
    # (compared as the machine reads them: /mnt/x/../data is /mnt/data; named as the backup has them)
    whole = lambda p: posixpath.normpath("/" + p.lstrip("/")).rstrip("/") + "/"      # noqa: E731
    for label, path in sorted(shared.items()):
        path = str(path).rstrip("/")
        if path.startswith("/") and not any(whole(x).startswith(whole(path)) or whole(path).startswith(whole(x)) for x in (data, own)):
            out.append((path, str(label) or path, "all"))
    return out


# app: (its folders, the part of a run they are in)
APPS = {"cloud": (cloud, "bulk")}


def name_ok(name):
    """May this name be a step of a path here? One that is no name, or that the same name would not find again (a byte that is
    no UTF-8 comes as U+FFFD), or that another system would read as a path."""
    return isinstance(name, str) and name not in ("", ".", "..") and not re.search(r"[/\\:\x00-\x1f\x7f-\x9f\ufffd\ud800-\udfff]", name)


def allowed(whose, path):
    """May a person open this folder (its steps below a root of `whose`)?"""
    if whose == "people":
        return (not path or PERSON.fullmatch(path[0]) is not None) and (len(path) < 2 or path[1] in PERSON_DIRS) and (
            len(path) < 3 or path[1] != "files_trashbin" or path[2] in TRASH_DIRS)
    return whose == "all"


def whole(whose, path):
    """May everything below this folder be taken as it is? Not where keys lie beside a person's files."""
    if whose == "people":
        return allowed(whose, path) and len(path) > (2 if path[1:2] == ["files_trashbin"] else 1)
    return whose == "all"


def shown(whose, path, entry):
    """Is this entry of an allowed folder one to list?"""
    if whose == "people" and (len(path) < 2 or path[1:] == ["files_trashbin"]):
        return entry["type"] == "dir" and allowed(whose, path + [entry["name"]])
    return True


def pick_ok(name):
    """May this name be asked for in a download? As name_ok, and with : and \\ in it (pictures named after a time have them):
    restic gets it as it is, and in the ZIP and in the file's name it is cleaned."""
    return isinstance(name, str) and name_ok(re.sub(r"[\\:]", "_", name))


# ---- the question ------------------------------------------------------------------------------------------------------

def question(data):
    """What was asked, checked: {what, source, app, id, root, path, sort, cursor}, for a download names and as; Refused for
    anything else. names: what is wanted of the folder `path`, by name, or a shared folder by its number; none: the folder itself."""
    if len(data) > ASKED_MOST:
        raise Refused(400, "The question is too long.")
    try:
        q = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        raise Refused(400, "The question is no JSON.") from None
    if not isinstance(q, dict) or set(q) - ({"what", "source", "app", "id", "root", "path", "sort", "cursor"} | (
            {"names", "as"} if q.get("what") == "download" else {"after"} if q.get("what") == "ls" else set())):
        raise Refused(400, "The question has fields nobody knows.")
    none = {"source": "", "app": "", "id": "", "root": None, "path": [], "sort": "changed", "cursor": ""}
    q = dict(dict(none, names=[], **{"as": ""}) if q.get("what") == "download" else none, **{k: v for k, v in q.items() if v is not None})
    if q.get("what") not in ("open", "ls", "download") or not all(isinstance(q[k], str) for k in ("source", "app", "id", "sort", "cursor")):
        raise Refused(400, "The question has a field of the wrong kind.")
    if q["source"] and not NAME.fullmatch(q["source"]):
        raise Refused(400, "Not a backup server's name.")
    if q["id"] and not ID.fullmatch(q["id"]):
        raise Refused(400, "Not a backup's full ID.")
    if q["what"] == "download" and not (q["id"] and q["root"] is not None):
        raise Refused(400, "A download names its backup and its folder.")
    if q["what"] != "open" and (q["app"] not in APPS or bool(q["source"]) != bool(q["id"])):
        raise Refused(400, "Its files cannot be opened here." if q["app"] not in APPS else "A backup is named by its server and its ID.")
    if q["what"] == "ls" and not q["id"] and (q["root"] is not None or q["path"] or q["cursor"]):
        raise Refused(400, "A folder is named with its backup.")
    if not isinstance(q.get("after", ""), str) or len(q.get("after", "")) > 512 or len(q["cursor"]) > (512 if q["what"] == "open" else 64):
        raise Refused(400, "The question has a field of the wrong kind.")
    if q["root"] is not None and (type(q["root"]) is not int or not 0 <= q["root"] < 1000) or q["sort"] not in SORTS:
        raise Refused(400, "The question has a field of the wrong kind.")
    if not isinstance(q["path"], list) or not all(name_ok(x) for x in q["path"]) or len("/".join(q["path"]).encode()) > PATH_MOST:
        raise Refused(400, "Not a folder's path.")
    if q["what"] != "download":
        return q
    if not isinstance(q["names"], list) or q["as"] not in ("", "file", "zip"):
        raise Refused(400, "The question has a field of the wrong kind.")
    if len(q["names"]) > TICKS:
        raise Refused(413, "At most %d files and folders in one download. Download the whole folder instead." % TICKS)
    if not all(type(x) is int and 0 <= x < 1000 or pick_ok(x) for x in q["names"]) or len({repr(x) for x in q["names"]}) != len(q["names"]):
        raise Refused(400, "One of the names cannot be asked for.")
    return q


def mark(host, q):
    """What a cursor belongs to: this folder of this backup in this order."""
    return hashlib.sha256(json.dumps([host.hostname] + [q[k] for k in ("source", "app", "id", "root", "path", "sort")]).encode()).hexdigest()[:16]


def cursor(host, q, at):
    return "%d.%s" % (at, mark(host, q))


def begin(host, q):
    """Where the asked page begins: the entry's number."""
    if not q["cursor"]:
        return 0
    at, _dot, of = q["cursor"].partition(".")
    if not re.fullmatch(r"[0-9]{1,6}", at) or of != mark(host, q):
        raise Refused(400, "This page belongs to another folder.")
    return int(at)


# ---- the backup servers ------------------------------------------------------------------------------------------------

# what backup-open.sh and restic end with -> (HTTP status, what it says of the server {on} and the machine {of})
ENDS = {10: (404, "{on} holds no backups of {of}."), 11: (409, "Stopped: the backups on {on} are being pruned. Try again later."),
        12: (502, "The password of {of}'s backups on {on} is another one than the network's."),
        66: (503, "The backup disk of {on} is not mounted."), 67: (503, "{on} does not have restic yet. Apply {on}, then try again."),
        75: (429, "{on} is reading another backup. Try again when that is done."),
        124: (504, "{on} did not answer in time."), 125: (503, "{on} could not start restic."),
        127: (503, "{on} cannot open backups yet. Apply {on}, then try again.")}


def why(e, server, host):
    """A failure on the backup server as a person's words. What restic and ssh said stays out: it can hold a path or a name."""
    names = {"on": server.name, "of": host.name}
    if isinstance(e, remote.Silent):
        return Refused(504, ENDS[124][1].format(**names))
    if util.named(e, "host-key-changed"):
        return Refused(503, "%s shows another SSH host key than the one on record." % server.name)
    if isinstance(e, remote.Unreachable) or getattr(e, "unopened", False):
        return Refused(503, "%s does not answer." % server.name)
    if getattr(e, "status", None) == 1 and "no space left" in str(e).lower():
        return Refused(507, "The backup disk of %s is full." % server.name)
    status, text = ENDS.get(getattr(e, "status", None), (502, "The backup on {on} could not be read."))
    return Refused(status, text.format(**names))


class Budget:
    """So many bytes for several who read at the same time."""

    def __init__(self, left):
        self.left, self.lock = left, threading.Lock()

    def take(self, n):
        with self.lock:
            self.left -= n
            return self.left >= 0


class Source:
    """One backup server's copy of a machine's backups."""

    def __init__(self, server, host):
        self.server, self.host = server, host
        _rt, _repo, _image, self.password = backup.repository(server, host)
        self.script = "%s/kiwi/backup-open.sh" % backup.docker_dir(server)
        self.tgt = ""

    def pieces(self, mode, ident="", path=""):
        """What backup-open.sh writes in this mode: a remote.Pieces."""
        if not self.password or set("\n\0") & set(self.password):
            raise Refused(503, "The password of %s's backups is not here." % self.host.name)
        data = "%s\0%s\0%s\0%s\n" % (self.host.hostname, ident, path, self.password)
        self.tgt = self.tgt or remote.reach(self.server)
        most = SECONDS.get(mode)            # (a download: Pieces' own limits)
        return remote.Pieces(self.tgt, "exec bash %s %s" % (shlex.quote(self.script), mode), data.encode("utf-8"),
                             **({"first": most, "quiet": most, "total": most} if most else {}))

    def backups(self, budget=None):
        """Its finished backups of the machine, newest first: [{id, time, app, kind, paths, size}]. One that is not as the backup
        app writes them (another machine's, other tags) is no backup of an app and is left out. `budget`: what the lists of all
        servers may have together."""
        budget = budget or Budget(LIST_MOST)
        text = bytearray()
        try:
            with self.pieces("snapshots") as out:
                for piece in out:
                    text += piece
                    if not budget.take(len(piece)):
                        raise Refused(413, "%s holds too many backups of %s to list. Prune them first." % (self.server.name, self.host.name))
            found = json.loads(text.decode("utf-8", "replace"))
            if not isinstance(found, list):
                raise ValueError
        except ValueError:
            raise Refused(502, "The answer of %s could not be read." % self.server.name) from None
        except Refused:
            raise
        except KiwiError as e:
            raise why(e, self.server, self.host) from None
        rows = []
        for s in found:
            tags = {t for t in (s.get("tags") or []) if t != "rewrite"} if isinstance(s, dict) else set()     # (restic's own, of the rename)
            kind = tags & set(KINDS)
            if len(tags) != 2 or len(kind) != 1 or s.get("hostname") != self.host.hostname or not ID.fullmatch(str(s.get("id") or "")):
                continue
            try:
                at = backup.taken(s).timestamp()
            except (KeyError, ValueError, OverflowError):
                continue
            size = (s.get("summary") or {}).get("total_bytes_processed")
            rows.append({"id": s["id"], "time": s["time"], "at": at, "app": (tags - kind).pop(), "kind": kind.pop(),
                         "paths": [str(p) for p in s.get("paths") or []], "size": size if type(size) is int and size >= 0 else None})
        return sorted(rows, key=lambda r: r["at"], reverse=True)

    def nodes(self, mode, ident, path):
        """restic's records of what is in a backup, one by one: (path, name, {name, type, size, mtime})."""
        head = False
        try:
            with self.pieces(mode, ident, path) as out:
                for line in lines(out):
                    try:
                        r = json.loads(line.decode("utf-8", "replace"))
                    except (ValueError, RecursionError):
                        raise Refused(502, "The answer of %s could not be read." % self.server.name) from None
                    what = r.get("message_type") if isinstance(r, dict) else None
                    if what == "snapshot":
                        if r.get("id") != ident:
                            raise Refused(502, "The answer of %s is about another backup." % self.server.name)
                        head = True
                    elif what == "node" and head and isinstance(r.get("path"), str) and isinstance(r.get("name"), str):
                        size = r.get("size")
                        yield r["path"], r["name"], {
                            "name": r["name"], "type": {"dir": "dir", "file": "file", "symlink": "link"}.get(r.get("type"), "other"),
                            "size": size if type(size) is int and size >= 0 else 0 if r.get("type") == "file" else None,
                            "mtime": str(r.get("mtime") or "")[:40]}
        except Refused:
            raise
        except KiwiError as e:
            raise why(e, self.server, self.host) from None

    def folder(self, ident, top):
        """What is right in a folder of a backup, record by record as restic says it: {name, type, size, mtime}. Refused (404)
        where there is no such folder: restic goes through folders only, so its record of the folder itself says that every
        step to it is one, and none a link."""
        there, names = False, 0
        with contextlib.closing(self.nodes("ls", ident, top)) as nodes:
            for path, name, e in nodes:
                if path == top:
                    there = e["type"] == "dir"
                elif there and "/" not in name and path == "%s/%s" % (top.rstrip("/"), name):
                    names += len(name.encode("utf-8", "replace"))       # (a backup is what its machine wrote, also one that somebody broke into)
                    if names > LIST_MOST:
                        raise Refused(413, "The names in this folder are too long to show.")
                    yield e
        if not there:
            raise Refused(404, "This folder is not in this backup.")

    def tree(self, ident, paths):
        """What is at these paths of a backup, down to the last file: {path: [(its steps from there on, entry)]}, the first of each
        the file or folder itself. Refused where one is not there, or where it is too much for one ZIP. In the order restic
        goes through a folder in, which is the one it writes a tar of it in."""
        found, at, read, size, asked = {}, None, 0, 0, set(paths)
        with contextlib.closing(self.nodes("tree", ident, "".join(p + "\0" for p in paths))) as nodes:
            for path, name, e in nodes:
                read, size = read + 1, size + len(path.encode("utf-8", "replace"))
                if read > ENTRIES + len(paths) or size > 2 * NAMES_MOST:
                    raise Refused(413, "More than %s files and folders: too many for one ZIP. Take a smaller folder." % format(ENTRIES, ","))
                if path in asked:
                    at = path
                    found[at] = [((), e)]
                    continue
                if at is None or not path.startswith(at + "/"):
                    continue                # (the way to it)
                steps = tuple(path[len(at) + 1:].split("/"))
                if not all(x and x not in (".", "..") for x in steps) or steps[-1] != name:
                    raise Refused(502, "The answer of %s could not be read." % self.server.name)
                found[at].append((steps, e))
        if set(found) != asked:
            raise Refused(404, "What was chosen is not in this backup.")
        return found


def lines(pieces):
    """The lines of an answer, one in memory at a time."""
    left = b""
    for piece in pieces:
        *whole, left = (left + piece).split(b"\n")
        yield from (x for x in whole if x)
        if len(left) > LINE_MOST:
            raise Refused(502, "A record of the backup is too long to read.")
    if left:
        yield left


def sources(fleet, roles, ms, host):
    """The backup servers that take this machine's backups, as Source."""
    try:
        rolesmod.resolve_settings(roles[host.role], host, ms)
    except KeyError:
        raise Refused(404, "%s has no backups." % host.name) from None
    if "backup" not in (host.modules or []) or host.standby_of:
        raise Refused(404, "%s has no backups." % host.name)
    out = []
    for h in fleet.hosts.values():
        if h.standby_of or h.role not in roles:
            continue
        try:
            rolesmod.resolve_settings(roles[h.role], h, ms)
        except KiwiError:           # (that machine's own mistake: said where its settings are)
            continue
        if "backup-server" in (h.modules or []):
            cli.fill_backup_clients(h)
            if backup.takes(h, host):
                out.append(Source(h, host))
    if not out:
        raise Refused(404, "No backup server of this network takes %s's backups." % host.name)
    return out


# ---- the answers -------------------------------------------------------------------------------------------------------

def roots(host, row):
    """The folders of a backup a person may open: [{root (its number in the backup), label, whose, path}]."""
    if row["app"] not in APPS or row["kind"] != APPS[row["app"]][1]:
        return []
    known = {"/source" + path: (label, whose) for path, label, whose in APPS[row["app"]][0](host)}
    return sorted(({"root": i, "label": known[p][0], "whose": known[p][1], "path": p} for i, p in enumerate(row["paths"]) if p in known),
                  key=lambda r: (r["whose"] != "people", r["root"]))


def listed(host, source, row):
    """A backup as the answers name it."""
    return {"source": source.server.name, "app": row["app"], "time": row["time"], "kind": row["kind"], "id": row["id"],
            "roots": [{"root": r["root"], "label": r["label"]} for r in roots(host, row)]}


def backup_order(item):
    """Newest first. Keep the last three digits of restic's fractional seconds, lost in datetime."""
    at, source, row = item
    fraction = re.search(r"\.(\d+)", row["time"])
    nanos = int((fraction[1] + "000000000")[6:9]) if fraction else 0
    return -at, -nanos, source.server.name, row["id"]


def backup_page(host, q, every, after):
    """Resume after the last choice, even if a prune took it away. Folder pages have their own cursor."""
    if after:
        try:
            of, at, ns, server, ident = json.loads(after)
            if of != mark(host, q) or type(at) not in (int, float) or type(ns) is not int or not NAME.fullmatch(server) or not ID.fullmatch(ident):
                raise ValueError
        except (ValueError, TypeError):
            raise Refused(400, "This page belongs to another backup list.") from None
        every = [item for item in every if backup_order(item) > (at, ns, server, ident)]
    page = [listed(host, s, r) for _at, s, r in every[:ROWS]]
    more = json.dumps([mark(host, q), *backup_order(every[ROWS - 1])]) if len(every) > ROWS else None
    return page, more


def answer_open(host, found, missed, q):
    """Every backup of the machine, newest first and a page at a time, and in short what there is of each app."""
    every = sorted(((r["at"], s, r) for s, rows in found for r in rows), key=backup_order)
    if q["app"]:
        every = [x for x in every if x[2]["app"] == q["app"]]
    apps = {}
    for at, s, r in every:
        a = apps.setdefault(r["app"], {"app": r["app"], "runs": set(), "parts": {}, "sources": [], "opens": False, "on": s.server.name, "time": r["time"]})
        a["runs"].add(r["time"])
        if a["on"] == s.server.name and a["time"] == r["time"]:
            a["parts"].setdefault(r["kind"], r["size"])
        if s.server.name not in a["sources"]:
            a["sources"].append(s.server.name)
        a["newest"], a["oldest"] = max(at, a.get("newest", at)), min(at, a.get("oldest", at))
        a["opens"] = a["opens"] or bool(roots(host, r))
    page, more = backup_page(host, q, every, q["cursor"])
    return {"backups": page, "missed": missed, "next": more,
            "apps": [{"app": a["app"], "backups": len(a["runs"]), "newest": a["newest"], "oldest": a["oldest"], "sources": a["sources"], "on": a["on"],
                      "size": sum(x or 0 for x in a["parts"].values()) or None, "opens": a["opens"]} for _n, a in sorted(apps.items())]}


def answer_ls(host, found, missed, q):
    """A folder of a backup, a page of it."""
    every = sorted(((r["at"], s, r) for s, rows in found for r in rows if r["app"] == q["app"] and roots(host, r)),
                   key=backup_order)
    if not every and missed:
        raise Refused(503, missed[0]["error"])
    if not every:
        raise Refused(404, "No backup with files to open.")
    pick = next(((s, r) for _at, s, r in every if (s.server.name, r["id"]) == (q["source"], q["id"])), None) if q["id"] else every[0][1:]
    if pick is None:
        raise Refused(404, "This backup is not there any more.")
    source, row = pick
    mine = roots(host, row)             # (none named: the first, the people's)
    root = mine[0] if q["root"] is None else next((r for r in mine if r["root"] == q["root"]), None)
    if root is None or not allowed(root["whose"], q["path"]):
        raise Refused(403, "This folder cannot be opened here.")
    q = dict(q, source=source.server.name, id=row["id"], root=root["root"])
    at = begin(host, q)
    choices, more = backup_page(host, q, every, q.get("after"))
    top = "/".join([root["path"]] + q["path"])
    if len(top.encode()) > PATH_MOST:
        raise Refused(400, "Not a folder's path.")
    folders, files, read = [], [], 0
    with contextlib.closing(source.folder(row["id"], top)) as entries:
        for e in entries:
            read += 1
            if read > ENTRIES:
                raise Refused(413, "This folder has more than %s entries: too many to show." % format(ENTRIES, ","))
            if shown(root["whose"], q["path"], e):
                (folders if e["type"] == "dir" else files).append(e)
    zone, months, years = util.zone(), {}, []
    for e in files:
        try:
            t = backup.taken({"time": e["mtime"]})
            here = t.astimezone(zone)
            e["at"], e["month"] = t.timestamp(), "%04d-%02d" % (here.year, here.month)
        except (ValueError, OverflowError, OSError):
            e["at"], e["month"], e["mtime"] = 0.0, "", None
        months[e["month"]] = months.get(e["month"], 0) + 1
    by_name = lambda e: (e["name"].casefold(), e["name"])      # noqa: E731
    folders.sort(key=by_name)
    files.sort(key=by_name)
    if q["sort"] == "changed":
        files.sort(key=lambda e: e["at"], reverse=True)
        for i, e in enumerate(files):
            if e["month"] and (not years or years[-1][0] != e["month"][:4]):
                years.append((e["month"][:4], i + len(folders)))
    rows = folders + files
    if at and at >= len(rows):
        raise Refused(400, "This page belongs to another folder.")
    page = [{"name": e["name"], "type": e["type"], "size": e["size"], "mtime": e["mtime"] or None, "month": e.get("month") or None,
             "opens": e["type"] == "dir" and name_ok(e["name"]), "download": taken(root["whose"], q["path"], e)} for e in rows[at:at + ROWS]]
    return {"backup": listed(host, source, row), "root": q["root"], "path": q["path"], "sort": q["sort"], "whose": root["whose"],
            "entries": page, "begin": at, "count": {"folders": len(folders), "files": len(files), "size": sum(e["size"] or 0 for e in files)},
            "months": {k: v for k, v in months.items() if k}, "years": [[y, cursor(host, q, i) if n or i >= ROWS else ""] for n, (y, i) in enumerate(years)],
            "before": None if not at else cursor(host, q, at - ROWS) if at > ROWS else "",
            "next": cursor(host, q, at + ROWS) if len(rows) > at + ROWS else None,
            "backups": choices, "after": q.get("after", ""), "more": more, "cursor": q["cursor"],
            "many": len({s.server.name for _at, s, _r in every}) > 1, "missed": missed}


# ---- a download --------------------------------------------------------------------------------------------------------

def steps_of(whose, path, name):
    """The steps to an entry of a folder as it is taken: a person's folder is their files, as it opens."""
    return path + [name] + (["files"] if whose == "people" and not path else [])


def taken(whose, path, e):
    """How an entry of a listing can be downloaded: "file", "zip" or None."""
    if not pick_ok(e["name"]) or e["type"] not in ("file", "dir") or not whole(whose, steps_of(whose, path, e["name"])):
        return None
    return "file" if e["type"] == "file" else "zip"


class Chosen:
    """What a download has in it: [(its name for a person, its path in the backup)], the folder they are all in, when that may be
    read as a whole, and a name for the ZIP."""

    def __init__(self, host, row, q):
        mine = roots(host, row)
        root = next((r for r in mine if r["root"] == q["root"]), None)
        if root is None or not allowed(root["whose"], q["path"]):
            raise Refused(403, "This folder cannot be opened here.")
        whose, path = root["whose"], q["path"]
        self.items = []
        for name in q["names"]:
            if isinstance(name, int):       # a shared folder, which stands beside the people
                other = next((r for r in mine if r["root"] == name and r["whose"] == "all"), None) if whose == "people" and not path else None
                if other is None:
                    raise Refused(403, "This folder cannot be opened here.")
                self.items.append((other["label"] or "Files", other["path"]))
            else:
                steps = steps_of(whose, path, name)
                if not whole(whose, steps):
                    raise Refused(403, "This cannot be downloaded here.")
                self.items.append((name, "/".join([root["path"]] + steps)))
        self.folder = "/".join([root["path"]] + path) if whole(whose, path) else ""
        # (a person's folder is their files: named after them)
        label = path[0] if whose == "people" and path[1:] == ["files"] else path[-1] if path else root["label"]
        if not self.items:
            if not self.folder:
                raise Refused(403, "This cannot be downloaded here.")
            self.items = [(label or "Files", self.folder)]
        self.label = self.items[0][0] if len(self.items) == 1 else label or "Files"
        size = [len(p.encode()) for _n, p in self.items]
        if max(size) > PATH_MOST or sum(size) > PATHS_MOST:
            raise Refused(413, "Too many long names for one download. Download the whole folder instead.")
        paths = sorted(p + "/" for _n, p in self.items)
        if any(b.startswith(a) for a, b in zip(paths, paths[1:])):
            raise Refused(400, "One of the chosen folders lies in another one.")


def plan(source, ident, chosen):
    """How the chosen files come out of the backup: (paths for the script's `data`, each with f or d before it; and for each
    of them its files in the order they come, as (optional ZIP folder label, steps relative to the dump, entry, wanted))."""
    paths, label = [p for _n, p in chosen.items], {p: n for n, p in chosen.items}
    top = chosen.folder
    if len(paths) > FEW and top and all(p.rpartition("/")[0] == top for p in paths):
        try:
            every = source.tree(ident, [top])[top]
        except Refused as e:
            if e.status != 413:
                raise
            every = []                      # (too many beside them: one by one)
        mine = {p[len(top) + 1:] for p in paths}
        there = {steps[0]: e["type"] for steps, e in every if len(steps) == 1}
        if every and not mine <= there.keys():
            raise Refused(404, "What was chosen is not in this backup.")
        if every and any(there[name] not in ("dir", "file") for name in mine):
            raise Refused(400, "A link is no file to download.")
        rest = sum(e["size"] or 0 for steps, e in every if steps and steps[0] not in mine)
        if every and rest <= min(SKIP * (len(paths) - 1), SKIP_MOST):
            return [("d" + top, [(None, steps, e, steps[0] in mine) for steps, e in every if steps])]
    found = source.tree(ident, paths)
    if not all(rows[0][1]["type"] in ("dir", "file") for rows in found.values()):
        raise Refused(400, "A link is no file to download.")
    return [(("d" if rows[0][1]["type"] == "dir" else "f") + p, [(label[p], steps, e, True) for steps, e in rows]) for p, rows in found.items()]


def local(mtime):
    """(seconds since 1970, how far the network's clock was ahead then) of restic's time, or (None, 0)."""
    try:
        t = backup.taken({"time": mtime})
        return t.timestamp(), int((t.astimezone(util.zone()).utcoffset() or datetime.timedelta(0)).total_seconds())
    except (ValueError, OverflowError, OSError):
        return None, 0


LEFT = "Not in this ZIP.txt"


def packed(runs, single):
    """The entries of the ZIP, and for each run its files as they come: ([Entry], [[(name in the tar, size, Entry or None)]]). A name is
    cleaned (zipstream.Names). What is neither file nor folder (a link) has nothing to pack: it is named in a text beside the files."""
    names, entries, coming, left, bytes_ = zipstream.Names(), [], [], [], 0
    for _path, rows in runs:
        files, into = [], {}                # (into: a folder's steps in the backup -> its name in the ZIP)
        for label, steps, e, wanted in rows:
            entry, key = None, steps if label is None else (label,) + steps
            if wanted:
                # one folder alone: its content is at the top. One of several has a folder of its own
                if single and not steps and e["type"] == "dir":
                    into[key] = ""
                elif e["type"] in ("dir", "file"):
                    folder = into.get(key[:-1], "")
                    if len(key) > 1 and key[:-1] not in into:
                        raise Refused(502, "The answer of the backup server could not be read.")
                    at, ahead = local(e["mtime"])
                    said = names.free(folder, key[-1], "/" if e["type"] == "dir" else "")
                    entry = zipstream.Entry(said, e["size"] if e["type"] == "file" else 0, at, ahead)
                    size = len(said.encode("utf-8"))
                    if size > zipstream.NAME_MOST:
                        raise Refused(413, "A path is too long for a ZIP. Take a smaller folder.")
                    bytes_ += size
                    if e["type"] == "dir":
                        into[key] = said
                    entries.append(entry)
                    if len(entries) > ENTRIES or bytes_ > NAMES_MOST:
                        raise Refused(413, "More than %s files and folders: too many for one ZIP. Take a smaller folder." % format(ENTRIES, ","))
                else:
                    left.append("/".join(steps if single else key))
            if not steps:                   # the dump starts below its root
                if e["type"] == "file":
                    files.append((e["name"], e["size"], entry))
            elif e["type"] != "other" or len(steps) == 1:  # restic's recursive walk skips devices
                name = "/".join(steps) + ("/" if e["type"] == "dir" else "")
                files.append((name, e["size"] if e["type"] == "file" else None, entry))
        coming.append(files)
    if left:
        text = "These are links or devices in the backup, not files:\n\n" + "".join(re.sub(r"[\x00-\x1f\x7f-\x9f]", "_", x) + "\n" for x in left)
        text = text.encode("utf-8", "replace")
        entries.append(zipstream.Entry(names.free("", LEFT), len(text)))
        coming.append([(None, text, entries[-1])])
    return entries, coming


class Broken(Exception):
    """What came is not what restic said would come."""


END = b"\nkiwi-part-end\n"  # backup-open.sh reads one path at a time in request order and ends each with this marker.


class Reader:
    """The bytes of an answer, as many as asked for."""

    def __init__(self, pieces):
        # Even a ZIP starting with folders must wait for data (or the script's refusal) before its first header.
        self.it = filter(None, pieces)
        self.have = memoryview(next(self.it, b""))
        if not self.have:
            raise Broken("no data")

    def some(self, most):
        if not self.have:
            self.have = memoryview(next(self.it, b""))
            if not self.have:
                raise Broken("too short")
        got, self.have = self.have[:most], self.have[most:]
        return got

    def exactly(self, n):
        out = b""
        while len(out) < n:
            out += self.some(n - len(out))
        return out

    def body(self, n):
        while n:
            got = self.some(n)
            n -= len(got)
            yield got

    def ended(self):
        """This path was read to its end, says the script."""
        if self.exactly(len(END)) != END:
            raise Broken("no end")

    def over(self):
        """Nothing more comes, and restic, the script and ssh ended well (Pieces raises otherwise)."""
        if self.have or next(self.it, None) is not None:
            raise Broken("too long")


def tar_member(r):
    """The next member of a tar as restic writes it (Go's archive/tar: ustar, pax or GNU):
    (is it a file, its relative path, its size), or None at the end. What follows its header is the caller's to read."""
    more = {}
    while True:
        h = r.exactly(512)
        if not any(h):
            if any(r.exactly(512)):
                raise Broken("a tar with a hole")
            return None
        if h[257:262] != b"ustar":
            raise Broken("no tar")
        try:
            size = int.from_bytes(h[125:136], "big") if h[124] == 0x80 else int(h[124:136].strip(b"\0 ") or b"0", 8)
            if not 0 <= size < 1 << 63:
                raise ValueError
        except ValueError:
            raise Broken("no tar") from None
        kind = h[156:157]
        if kind in (b"x", b"L", b"K"):
            if size > 4 << 20:
                raise Broken("a header too large")
            text = r.exactly(size)
            r.exactly(-size % 512)
            if kind == b"L":
                more[b"path"] = text.rstrip(b"\0")
                continue
            if kind == b"K":                # link targets are never followed
                continue
            while text:
                n, _sp, _rest = text.partition(b" ")
                if not n.isdigit() or not len(n) + 1 < int(n) <= len(text):
                    raise Broken("no pax record")
                k, _eq, v = text[len(n) + 1:int(n) - 1].partition(b"=")
                more[k], text = v, text[int(n):]
            continue
        prefix = h[345:500].partition(b"\0")[0] if h[262] == 0 else b""   # GNU puts times here
        name = (prefix + b"/" if prefix else b"") + h[:100].partition(b"\0")[0]
        if b"size" in more:
            size = int(more[b"size"])
            if not 0 <= size < 1 << 63:
                raise Broken("bad pax size")
        return kind in (b"0", b"\0"), more.get(b"path", name).decode("utf-8", "replace"), size


def same(a, b):
    """The same name, said by restic as JSON and in a tar: bytes that are no UTF-8 are said in two ways."""
    return a == b or re.sub("\ufffd+", "\ufffd", a) == re.sub("\ufffd+", "\ufffd", b)


def bodies(r, kinds, coming):
    """body(entry) and done() for zipstream.write: the files as they come from the script, each checked against what restic
    listed; what is not wanted is read and dropped. The ZIP gets the list at its end only after restic and ssh ended well."""
    def files():
        for kind, wanted in zip(kinds, coming):
            if kind == "f":
                (_name, size, entry), = wanted
                yield entry, size
            else:
                wanted = iter(wanted)
                while True:
                    m = tar_member(r)
                    if m is None:
                        break
                    is_file, name, size = m
                    said, there, entry = next(wanted, (None, None, None))
                    if said is None or not same(said, name) or is_file != (there is not None) or size != (there or 0):
                        raise Broken("another member than listed")
                    if is_file:
                        if entry is None:
                            for _piece in r.body(size):
                                pass
                        else:
                            yield entry, size
                    r.exactly(-size % 512)
                if next(wanted, None) is not None:
                    raise Broken("a file is missing")
            r.ended()
        r.over()
        for wanted in coming[len(kinds):]:
            for _name, text, entry in wanted:
                yield entry, text
    each = files()

    def body(entry):
        got, what = next(each, (None, None))
        if got is not entry:
            raise Broken("another file than listed")
        if isinstance(what, bytes):
            yield what
        else:
            yield from r.body(what)

    def done():
        if next(each, None) is not None:
            raise Broken("a file too many")
    return body, done


def held(pieces):
    """The pieces, the last one only once all of it ended well."""
    last = None
    for p in pieces:
        if not len(p):
            continue
        if last is not None:
            yield last
        last = p
    if last is not None:
        yield last


def download(host, found, q):
    """({name, type, length}, its bytes piece by piece) of what was chosen. One file comes as it is, everything else as a ZIP."""
    row = next(((s, r) for s, rows in found for r in rows if r["app"] == q["app"] and (s.server.name, r["id"]) == (q["source"], q["id"])), None)
    if row is None:
        raise Refused(404, "This backup is not there any more.")
    source, row = row
    chosen = Chosen(host, row, q)
    runs = plan(source, row["id"], chosen)
    file = len(chosen.items) == 1 and runs[0][0][0] == "f"
    if q["as"] == "file" and not file:
        raise Refused(400, "This is no single file.")
    paths = "".join(p + "\0" for p, _rows in runs)
    if file and q["as"] != "zip":
        size = runs[0][1][0][2]["size"]

        def one(r):
            yield from r.body(size)
            r.ended()
            r.over()
        head, make = {"name": file_name(chosen.label), "type": "application/octet-stream", "length": size}, one
    else:
        entries, coming = packed(runs, len(chosen.items) == 1 and not file)
        kinds = [p[0] for p, _rows in runs]     # let the tree listing go before streaming

        def make(r):
            yield from zipstream.write(entries, *bodies(r, kinds, coming))
        head = {"name": file_name(chosen.label, ".zip"), "type": "application/zip", "length": zipstream.length(entries)}

    def pieces():
        try:
            with source.pieces("data", row["id"], paths) as out:
                yield from held(make(Reader(out)))
        except Refused:
            raise
        except (Broken, ValueError):
            raise Refused(502, "The backup on %s could not be read." % source.server.name) from None
        except KiwiError as e:
            raise why(e, source.server, host) from None
    return head, pieces()


def file_name(name, end=""):
    """A name out of a backup as the name of a file on the computer of who downloads it: no path, nothing hidden, nothing that Windows
    keeps for itself, 150 bytes at most with its ending kept."""
    name = zipstream.clean(name or "file", visible=True)
    if len((name + end).encode()) <= 150:
        return name + end
    stem, dot, ext = name.rpartition(".")
    stem, ext = (stem, dot + ext) if stem and not end and len(ext) <= 16 else (name, "")
    stem = stem.encode()[:150 - len((ext + end).encode())].decode("utf-8", "ignore")
    return zipstream.clean(stem, visible=True) + ext + end


# ---- both --------------------------------------------------------------------------------------------------------------

def answer(fleet, roles, ms, host, q):
    """The answer to a checked question."""
    found, missed = [], []
    every = sources(fleet, roles, ms, host)
    if q["source"] and not any(s.server.name == q["source"] for s in every):
        raise Refused(404, "%s does not take %s's backups." % (q["source"], host.name))
    if q["source"] and q["what"] != "ls":
        every = [s for s in every if s.server.name == q["source"]]
    budget = Budget(LIST_MOST)

    def asked(s):
        try:
            return s.backups(budget)
        except Refused as e:
            return e
        except KiwiError as e:              # (no address of it answers)
            return why(e, s.server, host)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for s, got in zip(every, pool.map(asked, every)):
            if not isinstance(got, Refused):
                found.append((s, got))
            elif q["source"] == s.server.name:
                raise got
            else:
                missed.append({"source": s.server.name, "error": str(got)})
    if q["what"] == "download":
        return download(host, found, q)
    return (answer_open if q["what"] == "open" else answer_ls)(host, found, missed, q)


PRUNED = 11             # what the command ends with where a prune stopped the download


def command(fleet, roles, ms, host, data, out):
    """`backups --open`: one line of JSON, {"answer": …} or {"error": words, "status": the HTTP status}. After the line of a
    download come its bytes, `length` of them: fewer where it broke off. No seed is made: a password made up here would open
    nothing."""
    fleet.make_seed = False
    pieces, first = None, b""
    try:
        q = question(data)
        said = {"answer": answer(fleet, roles, ms, host, q)}
        if q["what"] == "download":
            said["answer"], pieces = said["answer"]
            first = next(pieces, b"")       # (what fails before its first byte is said in words)
    except Refused as e:
        said = {"error": str(e), "status": e.status}
    except KiwiError as e:
        util.warn("open a backup: %s" % e)
        said = {"error": "The backups of %s could not be opened." % host.name, "status": 503}
    out.write(json.dumps(said) + "\n")
    if "answer" not in said:
        return 1
    if pieces is not None:
        out.flush()
        try:
            with contextlib.closing(pieces):
                for piece in itertools.chain((first,), pieces):
                    out.buffer.write(piece)
            out.buffer.flush()
        except KiwiError as e:
            util.warn("open a backup: the download broke off")
            return PRUNED if getattr(e, "status", 0) == ENDS[11][0] else 1
    return 0


# ---- the control page's side of a download -----------------------------------------------------------------------------

def end(p, reading=None):
    """End a `backups --open` and what it started, and wait for it. `reading`: the lock of who reads from it: its pipe closes after
    that (another file could get its number meanwhile)."""
    # (its whole group, also where it is over itself: an ssh that ends slowly is no member it waits for)
    for sig, most in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
        until = time.monotonic() + most
        try:
            os.killpg(p.pid, sig)
            while time.monotonic() < until:
                p.poll()
                os.killpg(p.pid, 0)
                time.sleep(0.02)
        except OSError:                     # (nobody of it is left)
            break
    p.wait()
    with reading or contextlib.nullcontext():
        for f in (p.stdin, p.stdout, p.stderr):
            if f:
                with contextlib.suppress(OSError, ValueError):
                    f.close()


class Download:
    """A running `backups --open` that sends files: `name`, `type`, `length`, then read() until it gives b"". Fewer bytes than
    `length`: it broke off. It ends with close(), or on its own where nobody reads for STALLS seconds: a browser that stopped
    taking the bytes would hold restic, its lock and the only download of that backup server."""
    STALLS = 600
    PIECE = 1 << 18         # bytes in the page's memory at a time: each piece goes through every layer of the page
    SILENT = 300            # seconds without a byte from the backup server (it says so itself after 60)

    def __init__(self, p, host, most, stop=None, finished=None):
        self.p, self.used, self.shut = p, time.monotonic(), threading.Event()
        self.finished = finished
        self.reading, self.closing = threading.Lock(), threading.Lock()
        try:
            with contextlib.suppress(OSError, AttributeError):          # (a pipe as large as a piece, where the system lets it)
                fcntl.fcntl(p.stdout, fcntl.F_SETPIPE_SZ, self.PIECE)
            said, until = b"", time.monotonic() + most
            while not said.endswith(b"\n"):
                ready = select.select([p.stdout], [], [], 0.5)[0]
                if time.monotonic() > until or (stop is not None and stop.is_set()):
                    raise Refused(504, "The backup server did not answer in time.")
                if ready:
                    got = os.read(p.stdout.fileno(), 1)         # (the line's end and no further: the files follow)
                    if not got:
                        break
                    said += got
            try:
                said = json.loads(said)
                if "answer" not in said:
                    raise Refused(int(said["status"]), str(said["error"]))
                self.name, self.type, self.length = (said["answer"][k] for k in ("name", "type", "length"))
            except (ValueError, KeyError, TypeError):
                raise Refused(502, "The backups of %s could not be read." % host) from None
            if stop is not None and stop.is_set():
                raise Refused(504, "Stopped.")
            threading.Thread(target=self._watch, daemon=True).start()
        except BaseException:
            self.close()
            raise

    def _watch(self):
        while not self.shut.wait(min(30, self.STALLS / 4)):
            if time.monotonic() - self.used > self.STALLS:
                self.close()

    def read(self):
        """The next bytes, at most PIECE; b"" at the end, or where it broke off."""
        with self.reading:
            self.used = time.monotonic()
            try:
                if self.shut.is_set() or not select.select([self.p.stdout], [], [], self.SILENT)[0]:
                    return b""
                return os.read(self.p.stdout.fileno(), self.PIECE)
            finally:
                self.used = time.monotonic()

    def pruned(self):
        """Once it broke off: did a prune stop it, which goes first?"""
        with contextlib.suppress(subprocess.TimeoutExpired):
            return self.p.wait(5) == PRUNED

    def close(self):
        with self.closing:
            if not self.shut.is_set():
                self.shut.set()
                try:
                    end(self.p, self.reading)
                finally:
                    if self.finished:
                        self.finished()
