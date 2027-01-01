#!/usr/bin/env python3
"""Pages of the control page with the made-up network (madeup.py), each saved as an HTML file in the
order given, for pictures taken without a network (tests/drills/add-shots.sh). No login is needed for
/status; the others are asked logged in.

    podman run --rm --network none -v "$PWD":/src:ro,z -v OUT:/out:z -w /src --entrypoint python3 \\
        -e PYTHONPATH=/src/lib ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/page-files.py /out /status [/federation …]
    tests/drills/add-shots.sh OUT OUT

OUT gets 01-status.html, 02-federation.html, … Nothing real is asked or changed: the stand-in for
kiwi-server answers `list`, `status`, `access`, `recovery`, `unlock` and `backups` from madeup.py, and the page listens on 127.0.0.1.
The pages in the page's own look (KIWI_UI=shared, as a control node serves them); -e KIWI_UI=classic for its
former templates (the tests' default, which drew a machine's problems without their buttons: #761, 14 Dec 2026).
-e KIWI_SHOTS_NET=first_run (or media_made): the pages of a network just made, nothing installed (tests/networks.py).
-e KIWI_SHOTS_UNFOLD=ID: the folded group with that id, open (who-family on /access).
-e KIWI_PREVIEW_GROUPS=1: devices in several VPN groups and in none, a group that blocks, a change that waits for its Apply.
-e KIWI_SHOTS_DOWN=papaya: that machine restarts, as anna asked, and does not answer.
-e KIWI_SHOTS_JOB=running|failed: an apply of every machine runs (6 of 9 through, kumquat failed), or ended so (the bar, 521 A).
-e KIWI_PREVIEW_AWAY=1: guava, medlar and quince are off, and quince cannot be woken; -e KIWI_SHOTS_JOB=woken: Power on for the
   three ended (/jobs/20261227-190000-wake); -e KIWI_SHOTS_TICK=guava,medlar: these ticked on /machines, and
   -e KIWI_SHOTS_OPEN=menu|ask: the bar's menu open, or its button pressed.
-e KIWI_PREVIEW_LAPTOPS=home|waits|private|public|hours|away: PCs and laptops that a Tang server unlocks (madeup.py), on /unlock, / and /desktops/annas-laptop.
-e KIWI_SHOTS_FILES="IMG_2071.jpg,Scans": these ticked in a folder of a backup.
-e KIWI_SHOTS_FOLLOW=N: every machine fetches a saved change itself, N of them have not got it yet.
-e KIWI_SHOTS_CHANGE=FIELD: the page as after a person changed that setting (a switch turned), for the Settings foot.
-e KIWI_PREVIEW_BOARD=/tmp/loquat.img.xz: a board, loquat, whose encrypted image is built (Image ready, backlog 539).
-e KIWI_PREVIEW_CARDS=1: papaya reports an SD card in its card reader, a USB stick and a mounted backup disk (Write card…, backlog 542),
   and KIWI_PREVIEW_BOARD, when it is a file there (an .img.xz), is loquat's image;
-e KIWI_SHOTS_CARD=done|failed: loquat's image written onto it, ended so (its job page).
-e KIWI_SHOTS_PEOPLE=1: whose the devices and controllers are is known; =carla: carla is being offboarded, with hand-overs (backlog 742).
-e KIWI_SHOTS_ACCOUNTS=1: the page in a network where admins have accounts, as /controllers/recovery and /controllers/move say it.
-e KIWI_SHOTS_TIME=N: each page asked N times after a first one, and its line says the middle time in ms, the least, the most, and its size.
post:/api/machines/papaya/backups/open and post:/api/machines/papaya/backups/ls?q={"app":"cloud"}: Open… of its backups, and a folder
   (or ls?in=anna/files/Photos: that folder of the newest one, madeup.in_backup).
post:/refresh?back=/machines: the form sent as the page's button sends it, and the page it leads to, with its answer on top.
"""
import json
import os
import re
import sys
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "lib"), os.path.join(HERE, ".."), HERE]
import test_kiwiserver as t                                  # noqa: E402
import madeup                                                # noqa: E402

STAND_IN = r'''import json, sys
sys.path.insert(0, %(here)r)
import madeup
what = sys.argv[1] if len(sys.argv) > 1 else ""
if what == "access" and "--porcelain" in sys.argv:
    print(json.dumps(madeup.access(json.loads(%(listed)r))))
elif what == "recovery":
    sys.path.insert(0, %(lib)r)
    print(json.dumps(madeup.recovery(sys.argv[sys.argv.index("--status") + 1])))
elif what == "backups" and "--open" in sys.argv:            # what a backup holds: the real answers over a made-up repository
    sys.path.insert(0, %(lib)r)
    madeup.send_backup(sys.argv[3], json.loads(sys.stdin.read()), sys.stdout)
elif what == "backups" and "--porcelain" in sys.argv:
    print(json.dumps(madeup.snapshots(sys.argv[3])))
elif what == "unlock" and "--porcelain" in sys.argv:
    sys.path.insert(0, %(lib)r)
    print(json.dumps({"machines": madeup.nbde(), "groups": madeup.unlock_groups(), "pcs": madeup.unlock_pcs()}))
elif what in ("roles", "targets") and "--porcelain" in sys.argv:
    # what the program itself knows (roles, modules, their settings): the real CLI's answer, no network, no fleet,
    # so Add machine shows its presets and apps (a preview without them showed an empty Preset, 12 Dec 2026)
    sys.path.insert(0, %(lib)r)
    from kiwiserver import cli
    sys.exit(cli.main(sys.argv[1:]))
elif what == "vps" and sys.argv[2:3] == ["snapshots"]:      # a rented machine's server snapshots, made up
    print(json.dumps([{"name": "kiwi-20261206-0300", "creationTime": "2026-12-06T03:00:12Z", "online": True, "description": "before the update"},
                      {"name": "kiwi-20261213-1400", "creationTime": "2026-12-13T14:00:40Z", "online": True, "description": ""}]))
else:
    print(%(listed)r if what == "list" else %(status)r if what == "status" else "ran " + " ".join(sys.argv[1:]))
'''


def made_up_settings(self, host=None):
    """Settings of the made-up network's fleet file (madeup.fleet_yaml), as shared-ui-files.py has them."""
    from kiwiserver import form as formmod
    schema = self.schema()
    doc = formmod.Doc.parse(madeup.fleet_yaml())
    doc.block(host)
    return {"host": host, "groups": formmod.groups(schema, schema.get("targets") or {}, doc, host)}
def write(out, n, path, code, body):
    name = "%02d-%s.html" % (n, re.sub(r"[^a-z0-9]+", "-", path.lower()).strip("-") or "home")
    field = os.environ.get("KIWI_SHOTS_CHANGE")
    if field:                   # (as a person's click would: the switch turned, and the form told)
        body = body.replace("</body>", "<script>(function(){var e=document.querySelector('[name=\"f:%s\"][type=checkbox]');"
                                       "if(e){e.checked=!e.checked;e.dispatchEvent(new Event('change',{bubbles:true}))}})()</script></body>" % field)
    tick, what = os.environ.get("KIWI_SHOTS_TICK"), os.environ.get("KIWI_SHOTS_OPEN")
    if tick:                    # (as a person's clicks would)
        body = body.replace("</body>", "<script>%s.forEach(function(n){var b=document.querySelector('#mt input[value=\"'+n+'\"]');if(b)b.click()});%s</script></body>" % (
            json.dumps(tick.split(",")), {"menu": "document.querySelector('#mbx').open=true",
                                          "ask": "document.querySelector('#mbf button:not([hidden])').click()"}.get(what, "")))
    files = os.environ.get("KIWI_SHOTS_FILES")
    if files:                   # (ticked in a backup's folder)
        body = body.replace("</body>", "<script>%s.forEach(function(n){var b=[].filter.call(document.querySelectorAll('input[name=pick]'),function(x){"
                            "return x.value==JSON.stringify(n)})[0];if(b)b.click()})</script></body>" % json.dumps(files.split(",")))
    fold = os.environ.get("KIWI_SHOTS_UNFOLD")
    if fold:                    # (as a person's clicks on their titles would: ID,ID, and what each is in)
        body = body.replace("</body>", "<script>%s.forEach(function(i){for(var e=document.getElementById(i);e;e=e.parentElement)if(e.tagName=='DETAILS')e.open=true})"
                                       "</script></body>" % json.dumps(fold.split(",")))
    with open(os.path.join(out, name), "w") as fh:
        fh.write(body)
    print("wrote %s (%d)" % (name, code), flush=True)


def form_of(path):
    """"post:/refresh?back=/machines" -> ("/refresh", {"back": "/machines"})."""
    to, _q, fields = path[len("post:"):].partition("?")
    return to, dict(urllib.parse.parse_qsl(fields))


def main():
    os.environ.setdefault("KIWI_UI", "shared")
    out, paths = sys.argv[1], sys.argv[2:] or ["/status"]
    os.makedirs(out, exist_ok=True)
    if os.environ.get("KIWI_SHOTS_ALONE"):                  # (Add machine as in a network without a master)
        from kiwiserver import addflow
        ways = addflow.ways
        addflow.ways = lambda kind, alone=False, master="": ways(kind, True, "")
    if os.environ.get("KIWI_SHOTS_NET"):
        import networks
        with getattr(networks, os.environ["KIWI_SHOTS_NET"])() as net:
            for n, path in enumerate(paths, 1):
                if path.startswith("post:"):
                    to, fields = form_of(path)
                write(out, n, path, 200, net.html(net.form(to, **fields)[2] if path.startswith("post:") else path))
        return
    from kiwiserver import control as controlmod
    controlmod.Control.settings = made_up_settings
    # its linked network; KIWI_LINK_ENDED=DAY: as after that one ended the link
    controlmod.Control.federation = lambda self: {n: dict(p, ended=os.environ.get("KIWI_LINK_ENDED") or None) for n, p in madeup.partners().items()}
    controlmod.Control.link_groups = lambda self, name: ["family"]
    controlmod.Control.compliance_checks = lambda self: madeup.compliance()       # (as page-preview.py has them)
    case = t.TestWeb("test_the_page_changes_its_password_and_replaces_the_keys")
    case.setUp()
    listed, status = madeup.answers()
    if os.environ.get("KIWI_SHOTS_ASKING"):                 # (a control node that just started: these have not reported yet)
        asking = os.environ["KIWI_SHOTS_ASKING"].split(",")
        listed["changed"], case.c.asking = asking, lambda: asking
    gone = os.environ.get("KIWI_SHOTS_DOWN")
    for h in status["hosts"]:
        if h["host"] == gone:
            h.update(ok=False, state="down", facts={}, notes=[], details=[],
                     problems=[madeup.worded({"level": "bad", "text": "unreachable", "key": "unreachable"})])
            case.c._goes_down(gone, "reboot", by="anna", boot="made-up")
    stand_in = os.path.join(case.tmp, "stand-in.py")
    with open(stand_in, "w") as fh:
        fh.write(STAND_IN % {"here": HERE, "listed": json.dumps(listed), "status": json.dumps(status),
                             "lib": os.path.join(HERE, "..", "..", "lib")})
    case.c.kiwi = [sys.executable, stand_in]
    case.c.accounts = madeup.accounts                       # people, requests, codes (as page-preview.py has them)
    case.c.onion = lambda: {"%s.%s" % (x["service"], x["host"]): x for x in madeup.hidden()["services"]}
    case.c.has_jabber_join = lambda: True
    case.c.unlock_groups = madeup.unlock_groups
    if madeup.LAPTOPS:                                      # (PCs and laptops: Unlock disk, Publicly available, Away from home)
        import yaml
        with open(case.c.fleet_path) as fh:
            data = yaml.safe_load(fh)
        data["clients"] = madeup.laptop_blocks()
        with open(case.c.fleet_path, "w") as fh:
            yaml.safe_dump(data, fh, sort_keys=False)
        case.c.unlock_pcs, case.c.clients = madeup.unlock_pcs, lambda: list(madeup.laptop_rows().values())
        case.c.pcs_waiting = lambda away=False: [n for n, r in madeup.laptop_rows().items() if r.get("waits_away" if away else "waits")]
    case.ask("/login", {"password": case.PW})               # the store opens: the devices go into it, not beside it
    if os.environ.get("KIWI_PREVIEW_BOARD"):                # loquat's image, made up (madeup.py): its file here, its sum taken
        image = os.path.join(case.c.media_dir(), "loquat", "loquat.img.xz")
        os.makedirs(os.path.dirname(image), exist_ok=True)
        if os.environ.get("KIWI_PREVIEW_CARDS") and os.path.isfile(os.environ["KIWI_PREVIEW_BOARD"]):
            import shutil                                   # (Write card… unpacks the image's size from its xz index: a real one)
            shutil.copyfile(os.environ["KIWI_PREVIEW_BOARD"], image)
        else:
            with open(image, "wb") as fh:
                fh.truncate(312 << 20)
        case.c.media_state("loquat", sha=True)
    case.c.refresh_status()
    os.makedirs(os.path.join(case.f.dir, "secrets", "devices"), exist_ok=True)
    for d, text in madeup.devices():
        with open(os.path.join(case.f.dir, "secrets", "devices", d + ".conf"), "w") as fh:
            fh.write(text)
    if os.environ.get("KIWI_SHOTS_PEOPLE"):                 # (whose the devices and controllers are; KIWI_SHOTS_PEOPLE=carla: her offboarding is under way)
        from kiwiserver import store as storemod
        for c, kind, who in (("office-laptop", "computer", "carla"), ("annas-pc", "computer", "anna")):
            if c not in dict(case.c.controllers()):
                case.c.store.add(c, storemod.keygen(case.c.store.pq())[1])
            case.c.note_kind(c, kind)
            case.c.set_person(c, who)
        for d, who in (("annas-phone", "anna"), ("tablet", "carla")):
            case.c.persons().set(d, who)
        case.c.handover_look = lambda name: madeup.accounts("handover", name)["apps"]
        if os.environ["KIWI_SHOTS_PEOPLE"] != "1":
            who, case.c.start = os.environ["KIWI_SHOTS_PEOPLE"], lambda *a, **k: "20261230-120000-%s" % a[0]
            case.c.job = lambda jid: {"id": jid, "action": jid.rpartition("-")[2], "state": "running", "hosts": []}
            case.c.remove_device = lambda *a, **k: None
            case.c.offboarding().begin(who, ["ssh", "seed"], over={"cloud@papaya": "anna", "paperless@papaya": "bert"})
            case.c.offboarding().tick()
    names = [h["name"] for h in listed["hosts"]]
    if os.environ.get("KIWI_SHOTS_JOB") == "woken":         # (Power on for several, ended: a row each)
        from kiwiserver import jobsummary
        three = ["guava", "medlar", "quince"]
        woke = {"id": "20261227-190000-wake", "action": "wake", "hosts": three, "user": "anna", "state": "ok", "started": time.time() - 200,
                "ended": time.time() - 20, "summary": jobsummary.summarize(three, [
                    "quince: not woken: Wake-on-LAN is off", "guava: packet sent from lime (sent)", "medlar: packet sent from lime (sent)",
                    "guava: is on", "medlar: is on and waits for unlock: Unlock disk"], "ok")}
        case.c.jobs = lambda n=20: [woke]
        case.c.job = lambda jid: woke if jid == woke["id"] else None
    elif os.environ.get("KIWI_SHOTS_JOB"):                    # (an apply of every machine, made up: the bar)
        ended = os.environ["KIWI_SHOTS_JOB"] != "running"
        states = ["ok"] * 5 + ["failed"] + (["ok"] * 3 if ended else ["running", "waiting", "waiting"])
        made = {"id": "20261226-023605-apply", "action": "apply", "hosts": names, "user": "anna", "state": "failed" if ended else "running",
                "started": time.time() - 300, "ended": time.time() - 30 if ended else None,
                "summary": {"steps": [{"name": n, "state": x, "step": "", "error": "its disk is full" if x == "failed" else ""}
                                      for n, x in zip(names, states)], "stopped": "", "left": []}}
        case.c.jobs = lambda n=20: [made]
        case.c.job = lambda jid: made if jid == made["id"] else None
    if os.environ.get("KIWI_SHOTS_QUEUE"):                  # (an update of papaya runs, three jobs of two people wait for their turn)
        asked = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        waits = [{"id": "20261230-19000%d-%s" % (i, action), "action": action, "hosts": hosts, "user": person, "person": person, "state": "waiting",
                  "priority": 0, "asked": asked, "position": i, "waits": why} for i, (action, hosts, person, why) in enumerate((
                      ("save", ["papaya"], "anna", "1 job before it"), ("apply", ["lychee"], "bert", "2 jobs before it"),
                      ("update", [], "anna", "until its maintenance window opens at 02:00")), 1)]
        case.c.queue = lambda: [dict(j) for j in waits]
        old_job = case.c.job
        case.c.job = lambda i: next((dict(j) for j in waits if j["id"] == i), None) or old_job(i)
    if os.environ.get("KIWI_SHOTS_CARD"):                   # (Write card…: loquat's image written onto the SD card in papaya, ended so)
        ok = os.environ["KIWI_SHOTS_CARD"] == "done"
        card = {"id": "20261226-203110-card", "action": "card", "hosts": ["loquat", "papaya"], "user": "anna",
                "state": "ok" if ok else "failed", "started": time.time() - 95, "ended": time.time() - 40,
                "at": "/dev/disk/by-id/usb-Generic_SD_MMC_000000000101-0:0", "module": "seen-0123456789abcdef"}
        log = os.path.join(case.c.jobs_dir, card["id"] + ".log")
        os.makedirs(case.c.jobs_dir, exist_ok=True)
        with open(log, "w") as fh:
            fh.write("".join(":: %d %% written\n" % n for n in range(5, 101, 5)) + (
                ":: Written and read back: loquat's image is on the 32 GB SD card in papaya (Generic SD/MMC); "
                "SHA-256 of the image 705e17d6103b56ff6836e6140f23c4b086d9503f437f3eba271c6c5cbac4ae2f\n" if ok else
                "error: the card does not read back as written (SHA-256 9b1f04c2e7aa…, written 705e17d6103b…): it is not usable; "
                "its partition table was cleared. Try another card\n"))
        case.c.jobs = lambda n=20: [card]
        case.c.job = lambda jid: card if jid == card["id"] else None
    if os.environ.get("KIWI_SHOTS_FOLLOW"):                 # (a saved change: the machines fetch it, so many not yet)
        behind = int(os.environ["KIWI_SHOTS_FOLLOW"])
        case.c.engine = lambda: {n: {"state": "follows" if i < behind else "current", "held": [], "window": "", "whole": True}
                                 for i, n in enumerate(names)}
    if os.environ.get("KIWI_SHOTS_HELD"):                   # (lychee: a restart that waits for its maintenance window)
        case.c.engine = lambda: {"lychee": {"state": "held", "held": ["reverse-proxy"], "window": "Sunday from 03:30", "whole": True}}
    with open(case.c.health_file, "w") as fh:                # what the status checks would have kept
        json.dump(madeup.health(time.time()), fh)
    csrf = re.search(r'name="csrf" value="([^"]+)"', case.ask("/")[1]).group(1)
    if os.environ.get("KIWI_SHOTS_ACCOUNTS"):               # (what the page says where admins have accounts; the login stays the password's)
        case.c.network_mode = lambda: "accounts"
    for n, path in enumerate(paths, 1):
        if path.startswith("post:"):
            to, fields = form_of(path)
            if "in" in fields:
                fields = {"q": madeup.in_backup(fields["in"])}
            where = case.ask(to, dict(fields, csrf=csrf))[1]
            code, body = case.ask(where) if where.startswith("/") else (0, where)
        else:
            code, body = case.ask(path)
            if os.environ.get("KIWI_SHOTS_TIME"):
                took = []
                for _ in range(int(os.environ["KIWI_SHOTS_TIME"])):
                    start = time.perf_counter()
                    case.ask(path)
                    took.append((time.perf_counter() - start) * 1000)
                took.sort()
                print("%s: %d ms (%d to %d, %d runs), %d kB" % (path, took[len(took) // 2], took[0], took[-1], len(took),
                                                                len(body.encode()) // 1000), flush=True)
        if re.fullmatch(r"/jobs/[\w.-]+", path):           # (a job's page reads its log from here: what it answers, kept in the file)
            log = case.ask("/api/jobs/%s/log?offset=0" % path.rsplit("/", 1)[1])[1]
            body = body.replace("<head>", "<head><script>window.fetch=function(u){return String(u).indexOf('/api/jobs/')==0&&String(u)"
                                ".indexOf('offset=0')>0?Promise.resolve(new Response(%s,{status:200,headers:{'Content-Type':"
                                "'application/json'}})):new Promise(function(){})}</script>" % json.dumps(log).replace("</", "<\\/"), 1)
            body = body.replace("<details ><summary>Log</summary>", "<details open><summary>Log</summary>", 1)   # (opened, as by a click)
        write(out, n, path, code, body)
    case.doCleanups()
    case.tearDown()


if __name__ == "__main__":
    main()
