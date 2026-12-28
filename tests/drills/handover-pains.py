#!/usr/bin/env python3
"""Moving from one PC to another (docs/design/handover.md, a proposal): the three pains of file sync as repeatable cases,
for two lab PCs and one server. Nothing of a network is touched: the PCs and the server are lab machines named in a lab file.

    A  data synced that a device does not need: what arrives on the second PC, how much of it was needed, the traffic,
       the time for many small files, and what one append to a big file costs
    B  the same thing open on two PCs at once: a text file edited on both, a SQLite database written on both while open
    C  a PC left before its sync finished: its sync is killed half-way, the second PC goes on from the server, the first
       comes back later with its unfinished sync
    G  code: a git work tree moved by push and pull, and the same tree moved by the file sync tool (cases C and B for it)

    python3 tests/drills/handover-pains.py LAB.json CASE... [--tool NAME] [--out DIR]
        CASE: A, B, C, G, all

The lab file names the hosts, how to reach them and each sync tool as shell commands run on a PC:

    {"allowed": ["pc1", "pc2"],
     "ssh": ["-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", "KEY", "-o", "UserKnownHostsFile=FILE", "-J", "sh3"],
     "pcs": {"pc1": "user@10.20.0.11", "pc2": "user@10.20.0.12"},
     "server": "cloud.lab.example",
     "tools": {
       "nextcloud": {"sync": "nextcloudcmd -n --non-interactive --path {path} {limit} {exclude} {dir} https://cloud.lab.example",
                     "limit": "--uplimit {kbps}", "exclude": "--exclude {file}",
                     "remote": "https://cloud.lab.example/remote.php/dav/files/drill",
                     "dav": "curl -sfn"},
       "git": {"remote": "ssh://git@git.lab.example:2222/drill/work.git"}}}

`sync` is one sync pass of folder {dir} with the remote folder {path} (`/h511-CASE-TOOL`), by the tool's command-line
client: the same sync engine as its desktop app. `remote` + `dav` create and delete that folder over WebDAV before a case. Credentials are the lab account's, in ~/.netrc on the PCs: never on a command line.
`count`: the server's addresses, counted by an nft table on each PC (needs nft and root there). `server` in a tool: its host, when it is not the lab's `server` (the card whose bytes are counted). Hidden files must
be synced (nextcloudcmd `-h`, opencloudcmd `--sync-hidden-files`), as the desktop apps do.
`reset` in place of `remote`/`dav`: a command that empties {path} on the server. A PC given as `local:DIR` is a stand-in
on this computer with DIR as its home, to try the drill itself (with a stand-in tool its numbers mean nothing).
Every host in `pcs` must be in `allowed`. Data stays small (under 150 MB a case).

One RESULT line a case: what each side holds at the end, what was lost, what the person was told.
Details and every measured number in OUT/CASE-TOOL.json.
"""
import argparse
import json
import os
import shlex
import subprocess
import sys
import time

MARK = "EDIT"


def say(*words):
    print(time.strftime("%H:%M:%S"), *words, flush=True)


class Lab:
    def __init__(self, path):
        with open(path) as f:
            self.conf = json.load(f)
        allowed = set(self.conf.get("allowed") or [])
        for name in self.conf["pcs"]:
            if name not in allowed:
                sys.exit(f"{name} is not in the lab file's allowed list: refused")
        if len(self.conf["pcs"]) < 2:
            sys.exit("two PCs are needed")
        self.names = list(self.conf["pcs"])[:2]

    def run(self, pc, script, timeout=900, check=False):
        """(exit code, output) of a bash script on a PC, as its user."""
        target = self.conf["pcs"][pc]
        env = None
        if target.startswith("local:"):  # a stand-in PC: a home folder of its own on this computer (to try the drill)
            argv, env = ["bash", "-s"], dict(os.environ, HOME=os.path.expanduser(target[6:]))
        else:
            argv = ["ssh"] + self.conf.get("ssh", []) + ["-o", "ConnectTimeout=10", target, "bash -s"]
        try:
            r = subprocess.run(argv, input="set -u\n" + script, capture_output=True, text=True, timeout=timeout, env=env)
        except subprocess.TimeoutExpired:
            return 124, "timeout"
        out = (r.stdout + r.stderr).strip()
        if check and r.returncode:
            raise RuntimeError(f"{pc}: exit {r.returncode}: {out[-800:]}")
        return r.returncode, out

    def out(self, pc, script, timeout=900):
        return self.run(pc, script, timeout, check=True)[1]


# ------------------------------------------------------------------------------ on a PC
def counters(lab, pc, server):
    """Bytes sent to and received from the server by the PC: the nft table `inet h511` with a counter rule per address of
    the server (the lab file's `count`), else the card toward the server (a WireGuard card that is made anew resets them)."""
    out = lab.out(pc, f"""
        if command -v nft >/dev/null && nft list table inet h511 >/dev/null 2>&1; then
            nft list table inet h511 | awk '/daddr/ {{for (i=1;i<=NF;i++) if ($i=="bytes") tx+=$(i+1)}}
                                            /saddr/ {{for (i=1;i<=NF;i++) if ($i=="bytes") rx+=$(i+1)}} END {{print tx+0, rx+0}}'
        else
            ip=$(getent ahostsv4 {shlex.quote(server)} | awk 'NR==1 {{print $1}}')
            dev=$(ip route get "$ip" | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p')
            echo $(cat /sys/class/net/$dev/statistics/tx_bytes) $(cat /sys/class/net/$dev/statistics/rx_bytes)
        fi""")
    tx, rx = out.split()[-2:]
    return int(tx), int(rx)


def count_setup(lab, pc):
    """The nft counters of `counters` (needs nft and root on the PC; without them the card's counters are read)."""
    rules = "".join(f"nft add rule inet h511 out ip daddr {a} counter; nft add rule inet h511 in ip saddr {a} counter; "
                    for a in lab.conf.get("count", []))
    if rules:
        lab.run(pc, "command -v nft >/dev/null || exit 0; nft delete table inet h511 2>/dev/null; nft add table inet h511; "
                    "nft add chain inet h511 out '{ type filter hook output priority 0; }'; "
                    "nft add chain inet h511 in '{ type filter hook input priority 0; }'; " + rules)


def manifest(lab, pc, folder):
    """{relative path: first 12 of sha256} of everything in a folder but the sync tool's own files."""
    out = lab.out(pc, f"""
        cd {folder} 2>/dev/null || exit 0
        find . -type f ! -name '.sync_*' ! -name '._sync_*' ! -name '.owncloudsync.log' ! -name '.nextcloudsync.log' \\
            ! -name '.sync-exclude.lst' ! -path './.git/*' -print0 | xargs -0r sha256sum | sed 's#  \\./#  #'""")
    files = {}
    for line in out.splitlines():
        if "  " in line:
            digest, path = line.split("  ", 1)
            files[path] = digest[:12]
    return files


def marks(lab, pc, folder):
    """{mark: [files that hold it]}: every EDIT line in the folder's text files, conflict copies included."""
    out = lab.out(pc, f"cd {folder} 2>/dev/null && grep -r --include='*.txt' -o '{MARK} [a-z0-9]* [0-9]*' . || true")
    found = {}
    for line in out.splitlines():
        path, _, mark = line.partition(":")
        found.setdefault(mark, []).append(path[2:] if path.startswith("./") else path)
    return found


def told(output):
    """What a sync said that a person should read: conflicts, refusals, failed transfers (not the clients' own chatter)."""
    words = ("conflict", "Conflict", "CONFLICT", "Fatal", "rejected", "error: ", "! [", "propagator ]", "Locked", "locked")
    noise = ("NetrcParser", "checkserver", "pushnotifications", "capabilities", "httplogger", "Websocket", "status.php",
             "user_status", "JsonApiJob", "push notifications", "Completed propagation", "starting", "Starting")
    return [line.strip()[:200] for line in output.splitlines()
            if any(w in line for w in words) and not any(n in line for n in noise)][:8]


class Tool:
    """One sync tool as the lab file describes it."""

    def __init__(self, lab, name):
        self.lab, self.name = lab, name
        self.conf = lab.conf["tools"][name]

    def folder(self, case):
        return f"$HOME/h511/{case}-{self.name}"

    def remote(self, case):
        return f"{self.conf.get('remote', '')}/h511-{case}-{self.name}"

    def fresh(self, case):
        """An empty remote folder and empty local folders (with no sync journal) on both PCs."""
        pc1 = self.lab.names[0]
        if "reset" in self.conf:  # a tool without WebDAV: its own command
            self.lab.out(pc1, self.conf["reset"].format(path=f"/h511-{case}-{self.name}"))
        else:
            remote = shlex.quote(self.remote(case))
            dav = self.conf.get("dav", "curl -sfn")
            self.lab.run(pc1, f"{dav} -X DELETE {remote} >/dev/null 2>&1; true")
            self.lab.out(pc1, f"{dav} -X MKCOL {remote} >/dev/null")
        for pc in self.lab.names:
            self.lab.out(pc, f"rm -rf {self.folder(case)}; mkdir -p {self.folder(case)}")

    def exclude(self, case, listing):
        """The exclusion list for a case on both PCs: as the tool's option (returns the file) or, with `"exclude": "folder"`,
        as `.sync-exclude.lst` in the folder (Nextcloud's per-folder list, which ensconce places; returns None)."""
        path = "$HOME/h511/exclude.lst"
        for pc in self.lab.names:
            self.lab.out(pc, f"cat > {path} <<'EOF'\n{listing}EOF")
            if self.conf.get("exclude") == "folder":
                self.lab.out(pc, f"cp {path} {self.folder(case)}/.sync-exclude.lst")
        return None if self.conf.get("exclude") == "folder" else path

    def sync_cmd(self, case, kbps=None, exclude=None):
        conf = self.conf
        limit = conf.get("limit", "").format(kbps=kbps) if kbps else ""
        excl = conf.get("exclude", "").format(file=exclude) if exclude else ""
        url = self.remote(case)
        return conf["sync"].format(dir=self.folder(case), path=f"/h511-{case}-{self.name}", limit=limit, exclude=excl,
                                   remote=url)

    def sync(self, pc, case, kbps=None, exclude=None, kill_after=None):
        """One sync pass; with kill_after it is killed (SIGKILL) after that many seconds, as a lid closed or a power
        cut would end it. Returns (seconds, bytes sent, bytes received, output)."""
        cmd = self.sync_cmd(case, kbps, exclude)
        if kill_after:
            cmd = f"timeout -s KILL {kill_after} {cmd}"
        server = self.conf.get("server", self.lab.conf["server"])
        tx0, rx0 = counters(self.lab, pc, server)
        t0 = time.time()
        rc, out = self.lab.run(pc, cmd + " 2>&1", timeout=1800)
        took = time.time() - t0
        tx1, rx1 = counters(self.lab, pc, server)
        say(f"  {pc} sync {self.name}: exit {rc}, {took:.1f} s, sent {(tx1 - tx0) / 1e6:.2f} MB, got {(rx1 - rx0) / 1e6:.2f} MB")
        return {"exit": rc, "seconds": round(took, 1), "sent_mb": round((tx1 - tx0) / 1e6, 3),
                "got_mb": round((rx1 - rx0) / 1e6, 3), "told": told(out)}

    def look(self, case):
        """What the server holds: a fresh folder on the second PC synced from it (download only, nothing local)."""
        pc = self.lab.names[1]
        obs = f"{self.folder(case)}-look"
        cmd = self.sync_cmd(case).replace(self.folder(case), obs)
        self.lab.out(pc, f"rm -rf {obs}; mkdir -p {obs}; {cmd} >/dev/null 2>&1; true")
        files = manifest(self.lab, pc, obs)
        found = marks(self.lab, pc, obs)
        self.lab.run(pc, f"rm -rf {obs}")
        return files, found


# ------------------------------------------------------------------------------ test data
def make_tree(lab, pc, folder, kind):
    """Small, made-up data. kind: 'needed' (documents), 'unneeded' (what a project carries along), 'base' (for B, C)."""
    scripts = {
        "needed": f"""
            mkdir -p {folder}/docs; cd {folder}/docs
            for i in $(seq 1 40); do head -c 20000 /dev/urandom | base64 > note-$i.txt; done""",
        "unneeded": f"""
            cd {folder}
            mkdir -p project/node_modules project/.venv/lib project/build project/.cache
            for i in $(seq 1 1500); do d=project/node_modules/pkg$((i % 60)); mkdir -p $d; head -c $((1000 + i % 3000)) /dev/urandom > $d/f$i.js; done
            for i in $(seq 1 400); do head -c 2500 /dev/urandom > project/.venv/lib/m$i.py; done
            for i in $(seq 1 200); do head -c 8000 /dev/urandom > project/build/o$i.o; done
            for i in $(seq 1 100); do head -c 4000 /dev/urandom > project/.cache/c$i; done
            head -c 40000000 /dev/urandom > project/disk.img
            head -c 20000000 /dev/urandom | base64 -w 200 | head -c 20000000 > project/session.jsonl""",
        "base": f"""
            cd {folder}; mkdir -p project
            printf '%s\\n' 'base line' > doc.txt
            for i in $(seq 1 10); do printf 'file %s\\n' $i > project/f$i.txt; done
            printf '%s\\n' 'base line' > project/zdoc.txt
            python3 -c "import sqlite3; d = sqlite3.connect('app.sqlite'); d.execute('create table t (who text, n int)'); d.commit()"
            """,
    }
    lab.out(pc, scripts[kind], timeout=600)


def edit(lab, pc, folder, path, n):
    lab.out(pc, f"echo '{MARK} {pc} {n}' >> {folder}/{path}")


# ------------------------------------------------------------------------------ cases
# a list given to a client replaces its built-in one (opencloudcmd 5.0.0 then uploads its own journal): its files first
EXCLUDES = """.sync_*.db*
._sync_*.db*
.sync_journal.db*
.owncloudsync.log*
.nextcloudsync.log*
node_modules
.venv
build
.cache
*.img
"""


def case_a(lab, tool, out):
    """Data a device does not need, without and with an exclusion list."""
    rows = {}
    for variant in ("plain", "excluded"):
        case = f"A{variant[0]}"
        tool.fresh(case)
        pc1, pc2 = lab.names
        folder = tool.folder(case)
        make_tree(lab, pc1, folder, "needed")
        make_tree(lab, pc1, folder, "unneeded")
        exclude = tool.exclude(case, EXCLUDES) if variant == "excluded" else None
        up = tool.sync(pc1, case, exclude=exclude)
        down = tool.sync(pc2, case, exclude=exclude)
        held = manifest(lab, pc2, folder)
        needed = [p for p in held if p.startswith("docs/")]
        sizes = lab.out(pc2, f"cd {folder} && du -sb --exclude='.sync_*' . | cut -f1; du -sb docs | cut -f1").split()
        # one append of 200 kB to a 20 MB file, three times
        appends = []
        for n in range(3):
            lab.out(pc1, f"head -c 150000 /dev/urandom | base64 -w 200 | head -c 200000 >> {folder}/project/session.jsonl")
            run = tool.sync(pc1, case, exclude=exclude)
            run["local_bytes"] = int(lab.out(pc1, f"stat -c %s {folder}/project/session.jsonl"))
            appends.append(run)
        rows[variant] = {
            "up": up, "down": down, "files_on_pc2": len(held), "needed_files": len(needed),
            "bytes_on_pc2": int(sizes[0]) if sizes else None, "needed_bytes": int(sizes[1]) if len(sizes) > 1 else None,
            "append_200kb": appends,
        }
        r = rows[variant]
        print(f"RESULT A {tool.name} {variant}: pc2 holds {r['files_on_pc2']} files ({(r['bytes_on_pc2'] or 0) / 1e6:.1f} MB), "
              f"{r['needed_files']} of them needed ({(r['needed_bytes'] or 0) / 1e6:.1f} MB) | up {up['sent_mb']} MB in "
              f"{up['seconds']} s, down {down['got_mb']} MB in {down['seconds']} s | an append of 0.2 MB sent "
              f"{', '.join(str(a['sent_mb']) for a in appends)} MB | told: {len(up['told']) + len(down['told'])} lines",
              flush=True)
    return rows


SQLITE_WRITER = r"""
import sqlite3, sys, time
db = sqlite3.connect(sys.argv[1])
db.execute("pragma journal_mode=wal")
db.execute("create table if not exists t (who text, n int)")
db.commit()
for n in range(int(sys.argv[3])):
    db.execute("insert into t values (?, ?)", (sys.argv[2], n))
    db.commit()
    time.sleep(1)
time.sleep(3600)
"""


def sqlite_state(lab, pc, folder):
    """The database as this PC sees it: integrity, and how many rows of each PC."""
    script = (f"cd {folder} && for f in app*.sqlite; do [ -f \"$f\" ] || continue; python3 - \"$f\" <<'EOF'\n"
              "import sqlite3, sys\n"
              "try:\n"
              "    db = sqlite3.connect(sys.argv[1])\n"
              "    ok = db.execute('pragma integrity_check').fetchone()[0]\n"
              "    rows = dict(db.execute('select who, count(*) from t group by who').fetchall())\n"
              "    print(sys.argv[1], ok, rows)\n"
              "except Exception as e:\n"
              "    print(sys.argv[1], 'error:', e)\n"
              "EOF\ndone")
    return lab.out(pc, script).splitlines()


def case_b(lab, tool, out):
    """The same files open on two PCs: a text file edited on both, a database written on both while it is open."""
    case = "B"
    tool.fresh(case)
    pc1, pc2 = lab.names
    folder = tool.folder(case)
    make_tree(lab, pc1, folder, "base")
    tool.sync(pc1, case)
    tool.sync(pc2, case)
    # both open the database (as a browser keeps its profile open) and write a row a second
    for pc in lab.names:
        lab.out(pc, f"cat > $HOME/h511/writer.py <<'EOF'\n{SQLITE_WRITER}EOF\n"
                    f"nohup python3 $HOME/h511/writer.py {folder}/app.sqlite {pc} 20 >/dev/null 2>&1 & echo $! > $HOME/h511/writer.pid")
    time.sleep(5)
    edit(lab, pc1, folder, "doc.txt", 1)
    edit(lab, pc2, folder, "doc.txt", 1)
    runs = []
    for rnd in range(3):  # a background client syncs every so often on both
        for pc in lab.names:
            runs.append((pc, tool.sync(pc, case)))
        time.sleep(5)
    for pc in lab.names:
        lab.run(pc, "kill $(cat $HOME/h511/writer.pid) 2>/dev/null; true")
    for pc in lab.names:
        runs.append((pc, tool.sync(pc, case)))
    return report(lab, tool, case, "B", runs, {f"{MARK} {pc1} 1", f"{MARK} {pc2} 1"}, extra=lambda pc: sqlite_state(lab, pc, folder))


def case_c(lab, tool, out):
    """A PC left before its sync finished; the next one goes on from the server; the first comes back."""
    case = "C"
    tool.fresh(case)
    pc1, pc2 = lab.names
    folder = tool.folder(case)
    make_tree(lab, pc1, folder, "base")
    tool.sync(pc1, case)
    tool.sync(pc2, case)
    # pc1 works: an edit, 300 new files and a 10 MB one, a rename; its sync dies after 4 s at 200 kB/s
    edit(lab, pc1, folder, "project/zdoc.txt", 1)
    lab.out(pc1, f"cd {folder}/project && for i in $(seq 1 300); do head -c 4000 /dev/urandom > new$i.bin; done; "
                 f"head -c 10000000 /dev/urandom > big.bin; mv f1.txt renamed.txt")
    made = set(manifest(lab, pc1, folder))
    runs = [(pc1, tool.sync(pc1, case, kbps=200, kill_after=4))]
    on_server, _ = tool.look(case)
    arrived = len(made & set(on_server))
    say(f"  the server has {arrived} of the {len(made)} files pc1 holds")
    # pc2 goes on from the server: an edit, a deletion, a new file
    runs.append((pc2, tool.sync(pc2, case)))
    edit(lab, pc2, folder, "project/zdoc.txt", 1)
    lab.out(pc2, f"cd {folder}/project && rm -f f2.txt && echo 'from pc2' > pc2-new.txt")
    runs.append((pc2, tool.sync(pc2, case)))
    # pc1 comes back and its client goes on
    runs.append((pc1, tool.sync(pc1, case)))
    runs.append((pc2, tool.sync(pc2, case)))
    runs.append((pc1, tool.sync(pc1, case)))
    return report(lab, tool, case, "C", runs, {f"{MARK} {pc1} 1", f"{MARK} {pc2} 1"}, doc="project/zdoc.txt",
                  note=f"server had {arrived} of {len(made)} files of pc1 when pc2 went on")


def report(lab, tool, case, label, runs, made_marks, extra=None, note="", doc="doc.txt"):
    """Who holds what, what was lost, what was said; one RESULT line."""
    folder = tool.folder(case)
    sides = {pc: {"files": manifest(lab, pc, folder), "marks": marks(lab, pc, folder)} for pc in lab.names}
    server_files, server_marks = tool.look(case)
    sides["server"] = {"files": server_files, "marks": server_marks}
    if extra:
        for pc in lab.names:
            sides[pc]["db"] = extra(pc)
    lost = sorted(m for m in made_marks if not any(m in s["marks"] for s in sides.values()))
    if extra:  # the database: a PC whose rows are in no PC's app.sqlite lost them (a -wal of a conflict copy opens nowhere)
        for pc in lab.names:
            if not any(line.startswith("app.sqlite ") and f"'{pc}'" in line for k in lab.names for line in sides[k]["db"]):
                lost.append(f"the database rows of {pc}")
    only_copy = sorted(m for m in made_marks if m not in lost and not any(
        any(p == doc for p in s["marks"].get(m, [])) for s in sides.values()))
    conflicts = {k: sorted(p for p in s["files"] if "conflict" in p.lower()) for k, s in sides.items()}
    agree = len({json.dumps(s["files"], sort_keys=True) for s in sides.values()}) == 1
    said = [line for _, r in runs for line in r["told"]]
    parts = []
    for k, s in sides.items():
        held = sorted(m for m, paths in s["marks"].items() if doc in paths)
        parts.append(f"{k}: {len(s['files'])} files, {doc} has {held or 'no edit'}, {len(conflicts[k])} conflict copies"
                     + (f", db {s['db']}" if s.get("db") else ""))
    print(f"RESULT {label} {tool.name}: {' | '.join(parts)} | all three alike: {agree} | lost: {lost or 'none'} | "
          f"only in a conflict copy: {only_copy or 'none'} | told: {said[:3] or 'nothing'}"
          + (f" | {note}" if note else ""), flush=True)
    return {"runs": runs, "sides": {k: {"files": len(s["files"]), "marks": s["marks"], "conflicts": conflicts[k],
                                        "db": s.get("db")} for k, s in sides.items()},
            "lost": lost, "only_in_copy": only_copy, "alike": agree, "note": note}


def case_g(lab, tool, out):
    """Code: one work tree moved by push and pull, and the same tree moved by the file sync tool."""
    pc1, pc2 = lab.names
    rows = {}
    git = lab.conf["tools"].get("git", {}).get("remote")
    if git:
        # by git: pc1 commits and leaves without pushing; pc2 goes on from the remote; pc1 comes back
        lab.out(pc1, f"""rm -rf $HOME/h511/G-git; git clone -q {git} $HOME/h511/G-git && cd $HOME/h511/G-git
            git config user.name pc1; git config user.email pc1@lab.example
            printf 'base line\\n' > doc.txt; git add doc.txt; git commit -qm base; git push -q -f origin HEAD:main""")
        lab.out(pc2, f"""rm -rf $HOME/h511/G-git; git clone -q -b main {git} $HOME/h511/G-git && cd $HOME/h511/G-git
            git config user.name pc2; git config user.email pc2@lab.example""")
        lab.out(pc1, f"cd $HOME/h511/G-git && echo '{MARK} pc1 1' >> doc.txt && git commit -qam pc1")
        lab.out(pc2, f"cd $HOME/h511/G-git && git pull -q && echo '{MARK} pc2 1' >> doc.txt && git commit -qam pc2 && git push -q origin HEAD:main")
        rc, pushed = lab.run(pc1, "cd $HOME/h511/G-git && git push origin HEAD:main 2>&1")
        rc2, rebased = lab.run(pc1, "cd $HOME/h511/G-git && git pull --rebase 2>&1; git status --short")
        kept = lab.out(pc1, f"cd $HOME/h511/G-git && {{ cat doc.txt; git log --all -p; git diff ORIG_HEAD 2>/dev/null; }} | "
                            f"grep -o '{MARK} pc[12] 1' | sort -u")
        lost = sorted({f"{MARK} pc1 1", f"{MARK} pc2 1"} - set(kept.split("\n")))
        rows["git"] = {"push_exit": rc, "push_said": told(pushed), "rebase_exit": rc2, "after": rebased[-600:], "lost": lost}
        print(f"RESULT G git: pc1's late push exit {rc}, said {told(pushed)[:2]} | pull --rebase exit {rc2}, "
              f"said {told(rebased)[:2] or 'nothing'} | lost: {lost or 'none'}", flush=True)
    if tool.name != "git":
        # by file sync: the same repository inside the synced folder, its sync killed half-way after three commits
        case = "G"
        tool.fresh(case)
        folder = tool.folder(case)
        lab.out(pc1, f"""cd {folder} && git init -q -b main repo && cd repo && git config user.name pc1
            git config user.email pc1@lab.example
            for i in 1 2 3; do head -c 300000 /dev/urandom | base64 > data$i.txt; echo "{MARK} pc1 $i" >> doc.txt
                git add -A; git commit -qm "pc1 $i"; done""")
        runs = [(pc1, tool.sync(pc1, case, kbps=200, kill_after=3)), (pc2, tool.sync(pc2, case))]
        rc, fsck2 = lab.run(pc2, f"cd {folder}/repo 2>/dev/null && git fsck --no-progress 2>&1; git log --oneline 2>&1 | head -5")
        lab.run(pc2, f"cd {folder}/repo && git config user.name pc2 && git config user.email pc2@lab.example && "
                     f"echo '{MARK} pc2 1' >> doc.txt && git commit -qam pc2 2>&1")
        runs.append((pc2, tool.sync(pc2, case)))
        runs.append((pc1, tool.sync(pc1, case)))
        runs.append((pc2, tool.sync(pc2, case)))
        states = {pc: lab.run(pc, f"cd {folder}/repo && git fsck --no-progress 2>&1 | head -5; git log --oneline | head -6; "
                                   f"ls {folder}/repo | grep -ci conflict")[1] for pc in lab.names}
        rows["file_sync"] = {"fsck_pc2_midway": fsck2[-600:], "runs": runs, "after": states}
        print(f"RESULT G {tool.name}: pc2 half-way: {fsck2.splitlines()[:2]} | at the end pc1: {states[pc1].splitlines()[:3]} | "
              f"pc2: {states[pc2].splitlines()[:3]}", flush=True)
    return rows


CASES = {"A": case_a, "B": case_b, "C": case_c, "G": case_g}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("lab")
    p.add_argument("cases", nargs="+", choices=list(CASES) + ["all"])
    p.add_argument("--tool", default="nextcloud")
    p.add_argument("--out", default=".")
    args = p.parse_args()
    lab = Lab(args.lab)
    tool = Tool(lab, args.tool)
    for pc in lab.names:
        lab.out(pc, "mkdir -p $HOME/h511")
        count_setup(lab, pc)
    os.makedirs(args.out, exist_ok=True)
    for name in (list(CASES) if "all" in args.cases else args.cases):
        say(f"case {name} with {tool.name}")
        found = CASES[name](lab, tool, args.out)
        with open(os.path.join(args.out, f"{name}-{tool.name}-{time.strftime('%Y%m%d-%H%M')}.json"), "w") as f:
            json.dump(found, f, indent=1, default=str)


if __name__ == "__main__":
    main()
