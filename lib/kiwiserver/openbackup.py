"""Open a backup (docs/design/open-a-backup.md, backlog 604): what a machine's backups hold, read on the backup server that keeps
them, without the machine they are of. Its node can be gone: nothing here asks it, stops an app or brings data back.

The control page sends a question (`kiwi-server backups NETWORK MACHINE --open`, JSON on standard input) and gets JSON back.
restic runs on the backup server (kiwi/backup-open.sh of the module backup-server) over SSH: the names and the repository's
password go on standard input, never into a command. Every question is checked here against the network's data and against what
restic says is in the backup: which server, which backup, which folder. A name out of a backup is data, whatever it says.

Which files of an app a person may open is said in APPS, app by app: the others hold passwords and keys beside the files."""
import concurrent.futures
import contextlib
import hashlib
import json
import posixpath
import re
import shlex

from . import backup, cli, remote, roles as rolesmod, util
from .util import KiwiError

ROWS = 200                      # entries an answer
ENTRIES = 100000                # read of one folder: a larger one is refused
ASKED_MOST = 64 << 10           # bytes of a question
LINE_MOST = 1 << 20             # of one record of restic's
LIST_MOST = 32 << 20            # of its list of backups, and of the names in one folder
PATH_MOST = 4096                # of a path in a backup (the script takes no more)
SECONDS = {"snapshots": 100, "ls": 175}         # an answer may take: both come before control.OPEN_MOST, so that a server that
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
PERSON = re.compile(r"(?!appdata_|updater-|files_external$|__)[A-Za-z0-9_@'-][A-Za-z0-9 _.@'-]{0,63}")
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
        if path.startswith("/") and not any(whole(x).startswith(whole(path)) for x in (data, own)) and not whole(path).startswith(whole(data)):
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


def shown(whose, path, entry):
    """Is this entry of an allowed folder one to list?"""
    if whose == "people" and (len(path) < 2 or path[1:] == ["files_trashbin"]):
        return entry["type"] == "dir" and allowed(whose, path + [entry["name"]])
    return True


# ---- the question ------------------------------------------------------------------------------------------------------

def question(data):
    """What was asked, checked: {what, source, app, id, root, path, sort, cursor}; Refused for anything else."""
    if len(data) > ASKED_MOST:
        raise Refused(400, "The question is too long.")
    try:
        q = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        raise Refused(400, "The question is no JSON.") from None
    if not isinstance(q, dict) or set(q) - {"what", "source", "app", "id", "root", "path", "sort", "cursor"}:
        raise Refused(400, "The question has fields nobody knows.")
    q = dict({"source": "", "app": "", "id": "", "root": None, "path": [], "sort": "changed", "cursor": ""},
             **{k: v for k, v in q.items() if v is not None})
    if q.get("what") not in ("open", "ls") or not all(isinstance(q[k], str) for k in ("source", "app", "id", "sort", "cursor")):
        raise Refused(400, "The question has a field of the wrong kind.")
    if q["source"] and not NAME.fullmatch(q["source"]):
        raise Refused(400, "Not a backup server's name.")
    if q["id"] and not ID.fullmatch(q["id"]):
        raise Refused(400, "Not a backup's full ID.")
    if q["what"] == "ls" and (q["app"] not in APPS or bool(q["source"]) != bool(q["id"])):
        raise Refused(400, "Its files cannot be opened here." if q["app"] not in APPS else "A backup is named by its server and its ID.")
    if q["what"] == "ls" and not q["id"] and (q["root"] is not None or q["path"] or q["cursor"]):
        raise Refused(400, "A folder is named with its backup.")
    if q["root"] is not None and (type(q["root"]) is not int or not 0 <= q["root"] < 1000) or q["sort"] not in SORTS or len(q["cursor"]) > 64:
        raise Refused(400, "The question has a field of the wrong kind.")
    if not isinstance(q["path"], list) or not all(name_ok(x) for x in q["path"]) or len("/".join(q["path"]).encode()) > PATH_MOST:
        raise Refused(400, "Not a folder's path.")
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
ENDS = {10: (404, "{on} holds no backups of {of}."), 11: (409, "The backups on {on} are being pruned. Try again in some minutes."),
        12: (502, "The password of {of}'s backups on {on} is another one than the network's."),
        66: (503, "The backup disk of {on} is not mounted."), 67: (503, "{on} does not have restic yet. Apply {on}, then try again."),
        75: (429, "{on} is reading another backup. Try again in a moment."),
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
        most = SECONDS[mode]
        return remote.Pieces(self.tgt, "exec bash %s %s" % (shlex.quote(self.script), mode), data.encode("utf-8"), first=most, quiet=most, total=most)

    def backups(self):
        """Its finished backups of the machine, newest first: [{id, time, app, kind, paths, size}]. One that is not as the backup
        app writes them (another machine's, other tags) is no backup of an app and is left out."""
        text = bytearray()
        try:
            with self.pieces("snapshots") as out:
                for piece in out:
                    text += piece
                    if len(text) > LIST_MOST:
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

    def folder(self, ident, top):
        """What is right in a folder of a backup, record by record as restic says it: {name, type, size, mtime}. Refused (404)
        where there is no such folder: restic goes through folders only, so its record of the folder itself says that every
        step to it is one, and none a link."""
        there, head, names = False, False, 0
        try:
            with self.pieces("ls", ident, top) as out:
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
                    elif what == "node" and head:
                        path, name = r.get("path"), r.get("name")
                        if path == top:
                            there = r.get("type") == "dir"
                        elif there and isinstance(name, str) and "/" not in name and path == "%s/%s" % (top.rstrip("/"), name):
                            names += len(name)          # (a backup is what its machine wrote, also one that somebody broke into)
                            if names > LIST_MOST:
                                raise Refused(413, "The names in this folder are too long to show.")
                            size = r.get("size")
                            yield {"name": name, "type": {"dir": "dir", "file": "file", "symlink": "link"}.get(r.get("type"), "other"),
                                   "size": size if type(size) is int and size >= 0 else 0 if r.get("type") == "file" else None,
                                   "mtime": str(r.get("mtime") or "")[:40]}
        except Refused:
            raise
        except KiwiError as e:
            raise why(e, self.server, self.host) from None
        if not there:
            raise Refused(404, "This folder is not in this backup.")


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


def answer_open(host, found, missed, q):
    """Every backup of the machine, newest first and a page at a time, and in short what there is of each app."""
    every = sorted(((r["at"], s, r) for s, rows in found for r in rows), key=lambda x: x[0], reverse=True)
    if q["app"]:
        every = [x for x in every if x[2]["app"] == q["app"]]
    apps = {}
    for at, s, r in every:
        a = apps.setdefault(r["app"], {"app": r["app"], "runs": set(), "parts": {}, "sources": [], "opens": False})
        a["runs"].add(r["time"])
        a["parts"].setdefault(r["kind"], r["size"])             # (its newest one: the list is newest first)
        if s.server.name not in a["sources"]:
            a["sources"].append(s.server.name)
        a["newest"], a["oldest"] = max(at, a.get("newest", at)), min(at, a.get("oldest", at))
        a["opens"] = a["opens"] or bool(roots(host, r))
    at = begin(host, q)
    return {"backups": [listed(host, s, r) for _at, s, r in every[at:at + ROWS]], "missed": missed,
            "next": cursor(host, q, at + ROWS) if len(every) > at + ROWS else None,
            "apps": [{"app": a["app"], "backups": len(a["runs"]), "newest": a["newest"], "oldest": a["oldest"], "sources": a["sources"],
                      "size": sum(x or 0 for x in a["parts"].values()) or None, "opens": a["opens"]} for _n, a in sorted(apps.items())]}


def answer_ls(host, found, missed, q):
    """A folder of a backup, a page of it."""
    every = sorted(((r["at"], s, r) for s, rows in found for r in rows if r["app"] == q["app"] and roots(host, r)),
                   key=lambda x: x[0], reverse=True)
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
            e["at"], e["month"] = t.timestamp(), t.astimezone(zone).strftime("%Y-%m")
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
             "opens": e["type"] == "dir" and name_ok(e["name"]), "download": None} for e in rows[at:at + ROWS]]
    return {"backup": listed(host, source, row), "root": q["root"], "path": q["path"], "sort": q["sort"], "whose": root["whose"],
            "entries": page, "begin": at, "count": {"folders": len(folders), "files": len(files), "size": sum(e["size"] or 0 for e in files)},
            "months": {k: v for k, v in months.items() if k}, "years": [[y, cursor(host, q, i) if n else ""] for n, (y, i) in enumerate(years)],
            "before": None if not at else cursor(host, q, at - ROWS) if at > ROWS else "",
            "next": cursor(host, q, at + ROWS) if len(rows) > at + ROWS else None,
            "backups": [listed(host, s, r) for _at, s, r in every[:ROWS]], "missed": missed}


def answer(fleet, roles, ms, host, q):
    """The answer to a checked question."""
    found, missed = [], []
    every = sources(fleet, roles, ms, host)
    if q["source"]:
        every = [s for s in every if s.server.name == q["source"]]
        if not every:
            raise Refused(404, "%s does not take %s's backups." % (q["source"], host.name))
    def asked(s):
        try:
            return s.backups()
        except Refused as e:
            return e
        except KiwiError as e:              # (no address of it answers)
            return why(e, s.server, host)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for s, got in zip(every, pool.map(asked, every)):
            if not isinstance(got, Refused):
                found.append((s, got))
            elif q["source"]:
                raise got
            else:
                missed.append({"source": s.server.name, "error": str(got)})
    return (answer_open if q["what"] == "open" else answer_ls)(host, found, missed, q)


def command(fleet, roles, ms, host, data, out):
    """`backups --open`: one line of JSON, {"answer": …} or {"error": words, "status": the HTTP status}. No seed is made: a
    password made up here would open nothing."""
    fleet.make_seed = False
    try:
        said = {"answer": answer(fleet, roles, ms, host, question(data))}
    except Refused as e:
        said = {"error": str(e), "status": e.status}
    except KiwiError as e:
        util.warn("open a backup: %s" % e)
        said = {"error": "The backups of %s could not be opened." % host.name, "status": 503}
    out.write(json.dumps(said) + "\n")
    return 0 if "answer" in said else 1
