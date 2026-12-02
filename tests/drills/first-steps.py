#!/usr/bin/env python3
"""The steps after the first run, on networks the first run makes (the answers of
tests/drills/first-run-answers.py), many times over. Four parts; each must leave a network that
validates or be refused in words with the fleet file untouched, and nothing may end in a Python
error:

  machines   networks with and without a master: machines added (uCore, Debian, a starter's
             system; a fixed address or the router's), a master added to a network that had
             none, people's computers, machines taken out and added again
  settings   every field the settings form shows, for the defaults and for each machine, sent
             back with other values, the way the control page saves them
  access     `kiwi-server access` with generated commands (groups, what they reach, new groups)
  render     the master of each network renders its set-up script
  slips      what a hand edit gets wrong: each section of the defaults and of a machine left
             empty or written as one value, a role nobody knows; validate, list and status
             must answer in words

    podman run --rm --network none -v "$PWD":/src:ro,z -w /src --tmpfs /tmp --entrypoint python3 \\
        ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/first-steps.py [PART …] [--seconds N] [--seed N]

Without a part: all five, each for N seconds (default 90). It found (2 Dec 2026) that an "Address
range" that is no range ended every command in a Python error, and that an empty `network:` or
`unlock:` and a typo in `role:` did so too.
"""
import collections, importlib.util, json, os, random, re, shutil, sys, tempfile, time, traceback
here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("first_run_answers", os.path.join(here, "first-run-answers.py"))
fra = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fra)            # sets KIWI_SERVER_HOME to this checkout and puts its lib first
import yaml
from kiwiserver import form, setup
from kiwiserver.util import KiwiError
pick, run_cli = fra.pick, fra.run_cli

args = sys.argv[1:]


def option(name, default):
    if name in args:
        at = args.index(name)
        value = int(args[at + 1])
        del args[at:at + 2]
        return value
    return default


SECONDS, SEED = option("--seconds", 90), option("--seed", 7)
PARTS = args or ["machines", "settings", "access", "render", "slips"]
problems = collections.OrderedDict()
counts = collections.Counter()
base = tempfile.mkdtemp()
os.environ["HOME"] = os.path.join(base, "home")
os.makedirs(os.environ["HOME"])


def problem(kind, what, more=""):
    problems.setdefault(kind, []).append((what, more))


def error_line():
    return traceback.format_exc().strip().split("\n")[-1][:160]


def errors(path):
    rc, out, err = run_cli("validate", path, "--porcelain")
    try:
        return [str(e) for e in json.loads(out)["errors"] if not str(e).startswith("riseup: its API does not answer")]
    except ValueError:
        return ["validate says nothing readable: " + err.strip().split("\n")[-1][:160]]


def plain(text, hosts):
    text = re.sub(r"\b(%s)\b" % "|".join(re.escape(x) for x in hosts), "NAME", str(text)) if hosts else str(text)
    return re.sub(r"[0-9]+", "N", text)[:140]


def networks(seconds, want=lambda a: True):
    """New networks from answers the questions offer, until the time is up: (answers, fleet file)."""
    t0 = time.time()
    while time.time() - t0 < seconds:
        a, wrong = fra.answers()
        if wrong or a.get("exit") == "riseup" or not want(a) or setup.check(json.loads(json.dumps(a))):
            continue
        d = tempfile.mkdtemp(dir=base)
        try:
            with open(os.path.join(d, "answers.json"), "w") as fh:
                json.dump(a, fh)
            path = os.path.join(d, "fleet.yaml")
            if run_cli("init", path, "--answers", os.path.join(d, "answers.json"))[0] == 0:
                yield a, path
        finally:        # also when whoever asked takes one network and goes
            shutil.rmtree(d, ignore_errors=True)


def hosts_of(path):
    return yaml.safe_load(open(path).read())["hosts"]


def step(part, label, path, do, a):
    """One step: validates afterwards, or refused in words with the file as it was."""
    before = open(path).read()
    try:
        r = do()
    except KiwiError:
        r = (1, "", "")
    except Exception:
        problem("%s: %s ends in an error: %s" % (part, label, error_line()), a)
        open(path, "w").write(before)
        return False
    if isinstance(r, tuple) and r[0] != 0:
        counts["%s: refused in words" % part] += 1
        if "Traceback" in r[2]:
            problem("%s: %s shows a Python error" % (part, label), a, r[2][-300:])
        if open(path).read() != before:
            problem("%s: %s is refused, and the file changed" % (part, label), a)
            open(path, "w").write(before)
        return False
    new = errors(path)
    if new:
        problem("%s: after \"%s\" the network does not validate: %s" % (part, label, plain(new[0], list(hosts_of(path)))), a)
        open(path, "w").write(before)
        return False
    counts["%s: done, validates" % part] += 1
    return True


def machines():
    for a, path in networks(SECONDS):
        net3 = a["lan_subnet"].split("/")[0].rsplit(".", 1)[0]
        alone = a["master_where"] == "none"
        router = any(n.get("address") for n in a["nodes"])     # a machine names the router (see the note at the top)
        fixed = lambda last, *more: (lambda: setup.add_home_machine(path, pick("cloud", "minimal"), "%s.%d" % (net3, last), "", *more))   # noqa: E731
        steps = []
        if router:
            steps += [("a machine with a fixed address", fixed(77)), ("a Debian machine with a fixed address", fixed(78, "debian"))]
        else:       # no machine names the router: it is asked for (without it: refused in words), then every machine has it
            gw = a["lan_gateway"]
            steps += [("a machine with a fixed address, the router's not given", fixed(76)),
                      ("a machine with a fixed address and the router's", lambda: setup.add_home_machine(path, "minimal", "%s.77" % net3, "", "", gw)),
                      ("a Debian machine with a fixed address", fixed(78, "debian"))]
        if alone:
            steps.append(("a master for a network that had none", lambda: run_cli("add", path, "master", "--address", "203.0.113.10")))
        else:
            steps += [("a node by command", lambda: run_cli("add", path, "node", "--preset", pick("cloud", "gateway", "minimal"))),
                      ("a Debian node by command", lambda: run_cli("add", path, "node", "--target", "debian")),
                      ("a person's computer", lambda: run_cli("client", "add", path, "annas-laptop")),
                      ("a managed computer", lambda: run_cli("client", "add", path, "office-pc", "--managed"))]
        steps.append(("a machine on the router's address", lambda: setup.add_home_machine(path, "minimal", "", "", pick("", "debian"))))
        steps.append(("a starter's machine taken in", fixed(79, "coreos")))
        steps.append(("a machine taken out", lambda: setup.remove_host(path, pick(*[h for h, v in hosts_of(path).items() if v.get("role") != "master"]))))
        if not alone:
            steps.append(("a person's computer taken out", lambda: run_cli("client", "remove", path, "annas-laptop")))
        steps.append(("a machine added again", fixed(80)))
        for label, do in steps:
            step("machines", label, path, do, a)
        counts["machines: networks"] += 1


def candidates(f):
    kind = f["type"]
    if kind == "bool":
        return ["yes", "no"]
    if kind == "enum":
        return [o["value"] for o in f["options"]][:6]
    if kind == "int":
        return ["0", "1", "65536", "-1", "abc", ""]
    if kind == "modules":
        on = [o["value"] for o in f["options"] if o["on"]]
        return [[m for m in on if m != o["value"]] if o["on"] else on + [o["value"]] for o in f["options"]]
    if f.get("secret"):
        return ["made-up-for-the-drill", None]
    if kind in ("list", "map", "object"):
        return ["a\nb", "A=b", "{}", "- x", "x: [1", ""]
    return ["", "x", "10.0.0.1", "a b", "yes", "0", "{", "- a", "ü", "07:30", "192.168.1.20-192.168.1.99", "x" * 300]


def settings():
    schema = {}
    for what in ("roles", "targets"):
        schema.update(json.loads(run_cli(what, "--porcelain")[1]))
    t0 = time.time()
    shapes = [lambda a: a["master_where"] != "none" and len(a["nodes"]) >= 2 and any(n["preset"] == "gateway" for n in a["nodes"]),
              lambda a: a["master_where"] == "none", lambda a: a.get("exit") in setup.EXITS and a["nodes"]]
    while time.time() - t0 < SECONDS:
        for a, path in networks(max(5, SECONDS - (time.time() - t0)), shapes[counts["settings: networks"] % len(shapes)]):
            counts["settings: networks"] += 1
            text, was = open(path).read(), errors(path)
            for host in [None] + list(hosts_of(path)):
                found = form.groups(schema, schema.get("targets") or {}, form.Doc.parse(text), host)
                fields = [f for g in found for f in g["fields"]]
                random.shuffle(fields)
                for f in fields:
                    for value in candidates(f):
                        if time.time() - t0 > SECONDS:
                            break
                        what = "%s, %s (%s) set to %r" % ("the defaults" if host is None else "a " + hosts_of(path)[host]["role"], f["name"], f["type"], value)
                        try:
                            doc = form.Doc.parse(text)
                            fresh = form.groups(schema, schema.get("targets") or {}, doc, host)
                            changes, wrong = form.changes(fresh, {f["name"]: value})
                            if wrong or not changes:
                                counts["settings: refused at the form" if wrong else "settings: no change"] += 1
                                continue
                            doc.apply(host, changes)
                            new = doc.dump()
                            yaml.safe_load(new)
                            open(path, "w").write(new)
                            now = [e for e in errors(path) if e not in was]
                            if now and (now[0].startswith("validate says nothing readable") and "error: " not in now[0]):
                                problem("settings: validate ends in an error: " + plain(now[0], []), what)
                            elif now:
                                form.plain(now[0], fresh, host)      # the sentence the page shows
                                counts["settings: refused by validate, in words"] += 1
                            else:
                                counts["settings: saved, validates"] += 1
                        except KiwiError:
                            counts["settings: refused in words"] += 1
                        except Exception:
                            problem("settings: an error: " + error_line(), what)
                        finally:
                            open(path, "w").write(text)
            break


def access():
    for a, path in networks(SECONDS, lambda a: a["master_where"] != "none" and a["nodes"]):
        counts["access: networks"] += 1
        nodes = [n["name"] for n in a["nodes"]]
        groups = ["guests", "pentest", "devices", "routers", "family"]
        for _ in range(12):
            who = pick(*groups, *groups, "friends", "kids", "Bad Name", "all", nodes[0])
            whats = random.sample(["all", "nodes", "apps", "nothing", pick(*nodes), "%s:8080" % pick(*nodes), "%s:99999" % pick(*nodes), "nobody",
                                   "cloud.%s" % pick(*nodes), "portainer.%s" % pick(*nodes), a["master_name"], "wg.%s" % a["master_name"],
                                   "192.168.1.30", "10.0.0.0/8"], pick(0, 1, 1, 2, 3))
            flags = [x for f in ("--peers", "--internet", "--admin") if random.random() < 0.2 for x in (f, pick("yes", "no"))]
            mode = pick([], [], ["--add"], ["--remove"], ["--new"], ["--new", "--lan", pick("192.168.50.0/24", a["lan_subnet"], "nope")])
            argv = ["access", path, who] + whats + mode + flags
            if step("access", " ".join(argv[2:]), path, lambda: run_cli(*argv), a) and "--new" in mode and re.fullmatch(r"[a-z0-9-]+", who):
                groups.append(who)
        try:        # and the master of the network as the commands left it still renders
            rc, out, err = run_cli("render", path, a["master_name"], "--no-backup", "-o", os.path.join(os.path.dirname(path), "out"))
            if rc != 0:
                problem("access: after the commands the master does not render: " + plain(err.strip().split("\n")[-1], list(hosts_of(path))), a)
        except Exception:
            problem("access: rendering the master ends in an error: " + error_line(), a)


def render():
    for a, path in networks(SECONDS, lambda a: a["master_where"] != "none"):
        try:
            out_dir = os.path.join(os.path.dirname(path), "out")
            rc, out, err = run_cli("render", path, a["master_name"], "--no-backup", "-o", out_dir)
            script = os.path.join(out_dir, a["master_name"], a["master_name"] + ".role.sh")
            if rc != 0:
                problem("render: refused: " + plain(err.strip().split("\n")[-1], list(hosts_of(path))), a)
            elif not os.path.isfile(script) or os.path.getsize(script) < 2000:
                problem("render: no set-up script was made", a)
            else:
                counts["render: masters rendered"] += 1
        except Exception:
            problem("render: an error: " + error_line(), a)


def slips():
    sections = ("admin", "coreos", "debian", "network", "ucore", "unlock", "updates", "install", "tls")
    for a, path in networks(SECONDS, lambda a: a["master_where"] != "none" and len(a["nodes"]) >= 2):
        t0 = time.time()
        data = yaml.safe_load(open(path).read())
        role_of = {name: h["role"] for name, h in data["hosts"].items()}
        cases = [(("hosts", name, "role"), value) for name in data["hosts"] for value in (None, "nodes", "Node", "")]
        cases += [((where + (key,)), value) for where in [("defaults",)] + [("hosts", n) for n in data["hosts"]]
                  for key in sections for value in (None, "away", 5, ["x"], True)
                  if not (where == ("defaults",) and key == "admin" and value is None)]     # (the defaults' admin block is needed)
        cases += [(("hosts", name, role_of[name]), value) for name in data["hosts"] for value in (None, "cloud", 5, ["x"])]
        cases += [(("defaults", role), value) for role in set(role_of.values()) for value in ("cloud", 5, ["x"])]
        random.shuffle(cases)
        for at, value in cases:
            if time.time() - t0 > SECONDS:
                break
            new = json.loads(json.dumps(data))
            node = new
            for k in at[:-1]:
                node = node[k]
            node[at[-1]] = value
            open(path, "w").write(yaml.safe_dump(new, sort_keys=False))
            for cmd in ("validate", "list", "status"):
                what = "%s written as %s (%s)" % (".".join(at), "nothing" if value is None else json.dumps(value), cmd)
                try:
                    rc, out, err = run_cli(cmd, path, *(["--porcelain"] if cmd != "status" else []))
                    if "Traceback" in err:
                        problem("slips: %s shows a Python error" % cmd, what, err.strip().split("\n")[-1][:200])
                    else:
                        counts["slips: answered in words or fine"] += 1
                except Exception:
                    problem("slips: %s ends in an error: %s" % (cmd, error_line()), what)
        return


for part in PARTS:
    if part not in ("machines", "settings", "access", "render", "slips"):
        sys.exit("first-steps.py: a part is machines, settings, access, render or slips, not %r" % part)
    random.seed(SEED)
    globals()[part]()
shutil.rmtree(base, ignore_errors=True)
for key in sorted(counts):
    print("%6d  %s" % (counts[key], key))
for kind, cases in problems.items():
    what, more = cases[0]
    print("\n%s: %d times; the first:\n  %s%s" % (kind, len(cases), what if isinstance(what, str) else json.dumps(what), ("\n  " + more) if more else ""))
print("\n%s" % ("%d kinds of problems" % len(problems) if problems else "nothing wrong in %s" % ", ".join(PARTS)))
sys.exit(1 if problems else 0)
