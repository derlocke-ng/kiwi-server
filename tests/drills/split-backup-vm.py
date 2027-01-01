#!/usr/bin/env python3
"""Backup and restore of an app whose database is in a container volume on the system disk and whose files are on a data disk.

    tests/drills/split-backup-vm.py ready | night | changed | away | test | lost       after tests/drills/first-disk-vm.py up and used
    tests/drills/split-backup-vm.py all                                                 every step above, in that order
    tests/drills/split-backup-vm.py down                                                the backup server's VM alone

The machine is the one of first-disk-vm.py that took its empty disk at the first apply; the app is Paperless (PostgreSQL). What each
step proves, a PASS or FAIL line per check:
  ready    a second VM with a backup server; Paperless on the machine, its files on the data disk, its database in a volume on the
           system disk; documents in it
  night    the nightly run stores both, and a dump of the database
  changed  documents and rows changed and deleted, files too; a restore brings back every file and row, and the app gives each document
  away     the data disk is out at the next nightly run: nothing is stored, the older backup stays, the problem names the disk; with
           the disk back the next run is complete
  test     the weekly restore test says ok for it, its dump included
  lost     both disks new and empty, the same settings: after the apply everything is back, each part in its place
"""
import importlib.util
import json
import os
import sys
import time


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(os.path.dirname(os.path.abspath(__file__)), file))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


first = load("firstdisk", "first-disk-vm.py")
dd = first.dd
server = load("datadiskvm2", "data-disk-vm.py")         # the same functions for the other VM
server.VM, server.MAC, server.MEMORY, server.SYSTEM, server.DISKS = dd.VM + "-b", dd.MAC[:-2] + "b%s" % dd.MAC[-1], 2048, "12G", []
server.D, server.S, server.KEY = dd.D + "/server", os.path.join(dd.S, "server"), dd.KEY
server.STATE = os.path.join(server.S, "state.json")
os.makedirs(server.S, mode=0o700, exist_ok=True)
server.T = json.load(open(server.STATE)) if os.path.exists(server.STATE) else {}
server.make_fleet = lambda system: None
V, VM, HOST, FLEET, check, say, on, vm, wait = dd.V, dd.VM, dd.HOST, dd.FLEET, dd.check, dd.say, dd.on, dd.vm, dd.wait
STORE = "fig"
FILES = "/mnt/data/docker/kn-paperless"
DB = "podman exec -i kn-paperless-db psql -U paperless -d paperless -At"
SCRIPT = "/mnt/data/docker/kiwi/backup.sh"
STEPS = {}


def step(f):
    STEPS[f.__name__] = f
    return f


def sql(q):
    return vm("%s -c %s" % (DB, dd.shlex.quote(q)))[1]


def documents():
    return sql("select id, title, checksum from documents_document order by id").splitlines()


def state():
    """What the app holds: its documents' files, and its rows, each as a sum; then the documents."""
    files = vm("cd %s/media/documents && find . -type f | LC_ALL=C sort | xargs -r -d '\\n' sha256sum" % FILES)[1]
    rows = vm("for t in documents_document documents_tag documents_document_tags auth_user; do echo \"$t $(%s -c \"select md5(string_agg(x, '|')) from "
              "(select (to_jsonb(t) - 'last_login')::text x from $t t order by id) s\" </dev/null)\"; done" % DB)[1]
    return {"files": files, "rows": rows, "documents": documents()}


def opened():
    """Each document as the app itself gives it: its text, over its API."""
    return vm("for i in %s; do podman exec kn-paperless sh -c 'curl -fsS -u \"admin:$PAPERLESS_ADMIN_PASSWORD\" http://localhost:8000/api/documents/'$i'/download/?original=true' | head -n 1; echo; done"
              % " ".join(d.split("|")[0] for d in documents()))[1].split("\n")


def up_now():
    return vm("podman inspect -f '{{.State.Health.Status}}' kn-paperless kn-paperless-db")[1].split() == ["healthy", "healthy"]


def stored():
    """The app's complete backups on the server: [(time, its parts, files), ...]."""
    out = vm("bash %s snapshots --json paperless" % SCRIPT, 300)[1]
    rows = json.loads(next(ln for ln in out.splitlines() if "\t[" in ln or ln.startswith("[")).split("\t")[-1])
    return [(r["time"][:19], ",".join(r.get("tags") or []), r.get("id", "")[:8]) for r in rows]


def night():
    """The nightly run as its timer starts it, its last one more than a day ago. What systemd and the script said of it."""
    began = vm("date +%s")[1]
    vm("touch -c -d '25 hours ago' /mnt/data/docker/kiwi/backup/last-success; systemctl start kn-backup.service", 1500)
    return vm("systemctl show -p Result,ExecMainStatus --value kn-backup.service | tr '\\n' ' '; echo; journalctl -u kn-backup.service --since @%s -o cat --no-pager | tail -n 25" % began)[1]


@step
def ready():
    """The backup server's VM, and Paperless."""
    if not server.T.get("address"):
        server.up("debian13")

    def change(h, d):
        d["hosts"][STORE] = {"role": "node", "target": "debian", "quiet": ["disk-plain"], "updates": {"enabled": False}, "debian": {"encrypt": False},
                             "network": {"dhcp": False, "address": server.T["address"] + "/24", "gateway": "192.168.122.1"},
                             "node": {"vpn": False, "modules": ["reverse-proxy", "backup-server"], "backup-server": {"clients": [HOST + ".home"]}}}
        n = h["node"]
        n["modules"] = ["reverse-proxy", "paste", "paperless", "backup"]
        n.pop("backup-server", None)
        n["backup"] = {"servers": ["https://backup.%s.home" % STORE], "restore_test": "weekly"}
    dd.fleet_edit(change)
    rc, out = dd.kiwi("apply", FLEET, STORE, "--ssh", server.ssh_target())
    check(rc == 0, "the backup server runs on a VM of its own", out[-900:])
    rc, out = dd.apply()
    check(rc == 0, "Paperless and the backup are on the machine that took its empty disk", out[-900:])
    took = wait(up_now, 900, 5)
    check(took is not None, "Paperless runs (%s s)" % took, vm("podman ps -a")[1])
    where = vm("findmnt -no TARGET --target %s/media; findmnt -no TARGET --target $(podman volume inspect -f '{{.Mountpoint}}' paperless_db); "
               "findmnt -no TARGET --target $(podman volume inspect -f '{{.Mountpoint}}' privatebin_data)" % FILES)[1].split()
    check(where == ["/mnt/data", "/", "/"], "its files are on the data disk, its database and PrivateBin's pastes on the system disk", where)
    for n in range(1, 6):
        vm("cat > %s/consume/letter-%d.txt" % (FILES, n), stdin="Letter number %d of the made-up archive.\n" % n + "line\n" * n)
    took = wait(lambda: len(documents()) == 5, 600, 5)
    check(took is not None, "five made-up documents are in it (%s s)" % took, documents())
    sql("insert into documents_tag (name, color, match, matching_algorithm, is_insensitive, is_inbox_tag) select 'tag '||g, '#a6cee3', '', 1, true, false from generate_series(1,20) g")
    vm("echo kept > $(podman volume inspect -f '{{.Mountpoint}}' privatebin_data)/drill-mark")
    got = opened()
    check(sum("Letter number" in x for x in got) == 5, "the app gives each of them", got)


@step
def night_():
    """The nightly run."""
    had = state()
    out = night()
    check(out.startswith("success 0"), "the nightly run goes through", out)
    got = stored()
    check(len(got) >= 1, "Paperless is on the backup server: " + "; ".join("%s %s" % g[:2] for g in got[-3:]), out[-600:])
    dd.keep(before=had, stored=got)
    say("      %d documents, %d tables with a sum, %d files" % (len(had["documents"]), len(had["rows"].splitlines()), len(had["files"].splitlines())))


@step
def changed():
    """Changes and losses, then the restore."""
    had = dd.T["before"]
    ids = [d.split("|")[0] for d in documents()]
    vm("cd %s/media/documents/originals && f=$(ls | head -n 1) && rm -f \"$f\" && echo 'not what it was' > \"$(ls | head -n 1)\" && echo new > strange.txt" % FILES)
    sql("update documents_document set title = 'changed' where id = %s; delete from documents_tag where name like 'tag 1%%'; insert into documents_tag (name, color, match, matching_algorithm, is_insensitive, is_inbox_tag) "
        "values ('later', '#000000', '', 1, true, false)" % ids[-1])
    now = state()
    check(now["files"] != had["files"] and now["rows"] != had["rows"], "a file deleted, one overwritten, one more; a row changed, eleven deleted, one more", now)
    rc, out = vm("kiwi-stack restore paperless", 1500)
    check(rc == 0, "kiwi-stack restore paperless", out[-900:])
    took = wait(up_now, 600, 5)
    same(had, "after the restore (%s s)" % took)


def same(had, words):
    now = state()
    check(now["documents"] == had["documents"] and now["rows"] == had["rows"], "%s: every row is as it was backed up (%d documents)" % (words, len(now["documents"])), (had["rows"], now["rows"]))
    check(now["files"] == had["files"], "%s: every file is, byte for byte (%d)" % (words, len(now["files"].splitlines())), (had["files"], now["files"]))
    got = opened()
    check(sum("Letter number" in x for x in got) == len(had["documents"]), "%s: the app gives each document" % words, got)


def problems():
    from kiwiserver import facts
    out = vm(facts.PROBE, 120)[1]
    f = facts.parse(out)
    f["uptime"] = max(f.get("uptime") or 0, 3600)
    return [(p["key"], p["text"] + " " + (p.get("hint") or "")) for p in facts.assess(f)[1]], f


@step
def away():
    """The data disk out at the next nightly run."""
    had, was = dd.T["before"], stored()
    target = next(t for t, _b, s, _w in dd.DISKS if s == "KIWIEMPTY1")
    on("%s shutdown %s >/dev/null" % (V, VM))
    if wait(lambda: "shut off" in on("%s domstate %s" % (V, VM))[1], 150, 3) is None:
        on("%s destroy %s >/dev/null" % (V, VM))
    on("%s detach-disk %s %s --config; %s start %s" % (V, VM, target, V, VM))
    check(wait(lambda: vm("true", 15)[0] == 0, 300, 3) is not None and vm("test ! -e /dev/disk/by-id/virtio-KIWIEMPTY1")[0] == 0, "the machine started without its data disk")
    time.sleep(60)
    out = night()
    say("      the run says: " + " / ".join(out.splitlines()[-6:])[:900])
    check("success 0" not in out.splitlines()[0] or "skipped" in out or "condition" in out.lower(), "the nightly run stores nothing", out)
    found, f = problems()
    say("      its problems: " + " | ".join("%s: %s" % p for p in found)[:900])
    check(any(k == "data-disk" and "/mnt/data" in t and "Paperless" in t for k, t in found) or any(k == "data-disk" and "more app" in t for k, t in found), "the problem names the disk and says that its apps wait", found)
    check(any(k == "data-disk" and t.endswith("No backups until it is back.") for k, t in found) and not any(k == "failed-units" for k, _t in found),
          "it says that no backups run until then, and no failed unit stands beside it", found)
    check(not vm("find /mnt/data -mindepth 1 | head")[1], "nothing is in the empty folder", "")
    began = float(vm("date +%s.%N")[1])
    rc, out = on("%s attach-disk %s %s/%s.qcow2 %s --targetbus virtio --serial KIWIEMPTY1 --driver qemu --subdriver qcow2 --live --config" % (V, VM, dd.D, target, target))
    took = wait(up_now, 600, 5)
    check(rc == 0 and took is not None, "the disk is back: Paperless runs again by itself (%s s)" % took, out)
    lines = vm("journalctl -b -o short-unix --no-pager --since @%d" % began)[1].splitlines()
    when = lambda *words: next(("%.0f s" % (float(ln.split()[0]) - began) for ln in lines if all(w in ln for w in words)), "-")
    say("      after the disk came: mounted %s, seen by kiwi-stack %s, PostgreSQL started %s, Paperless started %s, its web server answers %s, healthy %s" % (
        when("ounted", "mnt-data"), when("a disk is mounted now"), when("Started kn-paperless-db"), when("Started kn-paperless.service"),
        when("Listening at") if when("Listening at") != "-" else when("granian") if when("granian") != "-" else "-", when("health_status", "name=kn-paperless,", "health_status=healthy")))
    now = stored()
    check(sorted(now) == sorted(was), "the backups on the server are the ones of before, none was made without the disk", (was, now))
    same(had, "with the disk back")
    out = night()
    now = stored()
    check(out.startswith("success 0") and len(now) > len(was) or now[-1:] != was[-1:], "the next nightly run is complete: " + "; ".join("%s %s" % g[:2] for g in now[-2:]), out)


@step
def test():
    """The weekly restore test."""
    rc, out = vm("bash %s restore-test paperless" % SCRIPT, 1500)
    line = vm("grep ' paperless ' /mnt/data/docker/kiwi/backup/restore-test")[1]
    check(rc == 0 and " paperless ok 0 " in line, "the restore test of Paperless: " + line, out[-900:])
    say("      " + " / ".join(out.splitlines()[-4:])[:600])
    found, f = problems()
    check(not [p for p in found if "restore test" in p[1].lower()], "the machine's report has no problem with it", found)


@step
def lost():
    """Both disks new and empty."""
    had = dd.T["before"]
    fleet, held = open(FLEET).read(), dict(dd.T)
    keep_fleet, dd.make_fleet = dd.make_fleet, lambda system: None
    try:
        dd.up(held["system"])           # (its own down() takes both disks: the system's and every other)
    finally:
        dd.make_fleet = keep_fleet
    dd.keep(before=had)
    with open(FLEET, "w") as f:
        f.write(fleet.replace(held["address"] + "/24", dd.T["address"] + "/24"))
    check(vm("blkid -p /dev/disk/by-id/virtio-KIWIEMPTY1; test -e /etc/kiwi-server")[0] != 0, "a machine with a new system disk and an empty data disk")
    began = time.time()
    rc, out = dd.kiwi("apply", FLEET, HOST, "--ssh", dd.ssh_target(), "--new-host-key")
    check(rc == 0, "set up again with the same settings (%d s)" % (time.time() - began), out[-1200:])
    took = wait(lambda: len(documents()) == len(had["documents"]) and up_now(), 1800, 10)
    check(took is not None, "its apps are restored by themselves (%s s after the apply)" % took, vm("podman ps -a; journalctl -u kn-backup --no-pager -o cat | tail -n 20")[1])
    same(had, "after the loss of both disks")
    where = vm("findmnt -no TARGET --target %s/media; findmnt -no TARGET --target $(podman volume inspect -f '{{.Mountpoint}}' paperless_db); cat $(podman volume inspect -f '{{.Mountpoint}}' privatebin_data)/drill-mark" % FILES)[1].split()
    check(where == ["/mnt/data", "/", "kept"], "its files are on the data disk, its database in its volume, PrivateBin's volume is back too", where)


STEPS["night"] = STEPS.pop("night_")

if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    if what == "down":
        server.down()
    elif what == "all":
        for name in ("ready", "night", "changed", "away", "test", "lost"):
            say("---- %s" % name)
            try:
                STEPS[name]()
            except Exception as e:      # noqa: BLE001
                check(False, "%s broke off" % name, repr(e))
    elif what in STEPS:
        STEPS[what]()
    else:
        raise SystemExit(__doc__)
    if dd.fails or server.fails:
        raise SystemExit("%d FAILED: %s" % (len(dd.fails + server.fails), "; ".join(dd.fails + server.fails)))
