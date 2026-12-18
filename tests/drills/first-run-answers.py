#!/usr/bin/env python3
"""The first run's answers, many sets of them: each set either makes a network that lists and
validates, or is refused in words and leaves no fleet file. Most sets are ones the questions
offer (every way of placing the master, every way out to the Internet, up to five machines at
home on uCore or Debian, with and without fixed addresses); about half then get one or two things
wrong on purpose (a name, an address outside the local network, a key left out).

`init --check` (what the app and the page ask while someone types) and `init --answers` must
agree: what the check lets through is made, what it objects to is not.

It found (2 Dec 2026) three sets the questions offer that made a network which did not validate:
a Debian machine on site with a fixed address, a fixed address with the router's address left
empty, and, without a master, a machine called what a master would have been called.

    podman run --rm --network none -v "$PWD":/src:ro,z -w /src --tmpfs /tmp --entrypoint python3 \\
        ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/first-run-answers.py [SETS] [SEED]

Without network on purpose: nothing here needs one. (A network that leaves through Riseup asks
Riseup's API when it is listed; "does not answer" is expected here and not counted.)
"""
import collections, contextlib, io, json, os, random, re, shutil, sys, tempfile, traceback
root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
os.environ["KIWI_SERVER_HOME"] = os.path.abspath(root)      # this checkout's roles and modules, not an installed release's
sys.path.insert(0, os.path.join(root, "lib"))
import yaml
from kiwiserver import cli, setup

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ7hOZ0k1mFqX4x0v0m3o0c0o0c0o0c0o0c0o0c0o0c0 drill"       # made up
WG = "kPq3mV0lYw1b2c3d4e5f6g7h8i9j0kLmNoPqRsTuVwX="       # 44 letters and digits ending in =, made up


def pick(*xs):
    return random.choice(xs)


def answers():
    """A set of answers that should do, and what was then made wrong with it."""
    a = {"store": False, "admin_key": pick("generate", "generate", KEY), "domain": pick("home", "home", "internal", "my.corp", "corp")}
    where = pick("vps", "vps", "netcup", "home", "none")
    a["master_where"] = where
    if where != "none":
        a["master_address"] = pick("203.0.113.10", "vpn.example.org", "2001:db8::1")
        a["master_name"] = pick("trifle", "strudel", "a-1")
        if random.random() < 0.2:
            a["master_disk"] = pick("auto", "/dev/vda")
    ex = pick("direct", "direct", "riseup", *setup.EXITS) if where != "none" else "direct"
    a["exit"] = ex
    if ex in setup.EXITS:
        a.update(exit_key=WG, exit_address=pick("10.66.1.2/32", "10.66.1.2"), exit_country=pick("Germany", "Sweden"))
        if setup.EXITS[ex][2] or random.random() < 0.3:
            a["exit_psk"] = WG
        if ex == "custom":
            a.update(exit_peer=WG, exit_endpoint=pick("185.65.135.1:51820", "[2001:db8::5]:51820"))
    if random.random() < 0.2:
        a["mesh"] = pick("10.37.0.0/16", "10.200.0.0/16")
    if random.random() < 0.15:
        a["master_ring"] = True         # a ring on the master for the first machine on site: only when asked for
    lan, gw, addrs = pick(("192.168.1.0/24", "192.168.1.1", ["192.168.1.30", "192.168.1.31/24", "192.168.1.32", "192.168.1.40", "192.168.1.41"]),
                          ("192.168.0.0/16", "192.168.2.1", ["192.168.2.30", "192.168.2.31/16", "192.168.2.32", "192.168.3.40", "192.168.2.41"]),
                          ("10.20.0.0/24", "10.20.0.1", ["10.20.0.30", "10.20.0.31", "10.20.0.32", "10.20.0.40", "10.20.0.41"]))
    a["lan_subnet"] = lan
    a["lan_gateway"] = gw
    names = random.sample(["plum", "cherry", "fig", "lime", "quince", "mango", "trifle" if where == "none" else "kiwi"], 5)
    nodes = []
    for i in range(pick(1, 1, 2, 2, 3, 5) if where == "none" else pick(0, 1, 1, 2, 2, 3, 5)):
        n = {"name": names[i], "preset": pick("cloud", "minimal") if where == "none" else pick("cloud", "gateway", "minimal")}
        if where == "none" or random.random() < 0.7:
            n["address"] = addrs[i]
        if random.random() < 0.4:
            n["target"] = pick("ucore", "debian", "debian")
        if random.random() < 0.15:
            n["disk"] = pick("auto", "/dev/nvme0n1")
        nodes.append(n)
    a["nodes"] = nodes
    with_addr = [n for n in nodes if n.get("address") and n.get("target") != "debian"]
    if with_addr and random.random() < 0.25:
        a["this_address"] = with_addr[0]["address"].split("/")[0]      # a machine the starter stick installed
    for k, vals in (("timezone", ("Europe/Berlin", "UTC")), ("keyboard", ("de", "us")), ("locale", ("de_DE.UTF-8", "en_US.UTF-8"))):
        if random.random() < 0.2:
            a[k] = pick(*vals)
    wrong = []
    for _ in range(pick(0, 0, 0, 1, 1, 2)):
        w = pick("domain", "address", "master_name", "exit", "mesh", "lan", "gateway", "node", "this", "disk")
        if w == "domain":
            a["domain"] = pick("Home_x", "x y", "local", "-a")
        elif w == "address" and where != "none":
            a["master_address"] = pick("192.168.1.5", "", "not an address", "127.0.0.1", "example")
        elif w == "master_name" and where != "none":
            a["master_name"] = pick("tri fle", "", (nodes[0]["name"] if nodes else "x" * 64), "x" * 64)
        elif w == "exit" and ex in setup.EXITS:
            k = pick("exit_key", "exit_address", "exit_peer", "exit_endpoint")
            a[k] = pick("", "nope", "185.65.135.1", "vpn.example.org:51820", "185.65.135.1:0")
        elif w == "mesh":
            a["mesh"] = pick("10.0.0.0/16", "10.255.0.0/16", "10.37.0.0/24", "192.168.0.0/16", "10.20.0.0/16")
        elif w == "lan":
            a["lan_subnet"] = pick("192.168.1.5/24", "", "fd00::/64", "home", "172.16.0.0/12")
        elif w == "gateway":
            a["lan_gateway"] = pick("router", "", "192.168.1.1/24", addrs[0].split("/")[0])
        elif w == "node" and nodes:
            n = pick(*nodes)
            k = pick("name", "preset", "address")
            n[k] = {"name": pick("", "a b", nodes[0]["name"], a.get("master_name") or "plum"),
                    "preset": pick("nope", None, ""),
                    "address": pick("192.168.1.300", "fd00::30", "192.168.1.33/33", "172.31.0.9", gw, addrs[0])}[k]
        elif w == "this":
            a["this_address"] = pick("192.168.1.99", "nope")
        elif w == "disk":
            if nodes and random.random() < 0.5:
                pick(*nodes)["disk"] = pick("vda", "sda1")
            else:
                a["master_disk"] = pick("vda", "sda1")
        else:
            continue
        wrong.append(w)
    return a, wrong


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(args))
        except SystemExit as e:
            rc = e.code
    return rc or 0, out.getvalue(), err.getvalue()


def main(argv=None):
    """The drill itself. Another drill loads this file for answers() and run_cli() (tests/drills/first-steps.py)."""
    argv = sys.argv[1:] if argv is None else argv
    N = int(argv[0]) if argv else 600
    random.seed(int(argv[1]) if len(argv) > 1 else 11)
    problems = collections.OrderedDict()        # what must not be: {kind: [answers, …]}
    phases = collections.Counter()
    let_through = collections.Counter()


    def problem(kind, a, more=""):
        problems.setdefault(kind, []).append((a, more))


    def plain(text, hosts):
        text = re.sub(r"\b(%s)\b" % "|".join(re.escape(x) for x in hosts), "NAME", str(text)) if hosts else str(text)
        return re.sub(r"[0-9]+", "N", text)[:130]


    base = tempfile.mkdtemp()
    os.environ["HOME"] = os.path.join(base, "home")
    os.makedirs(os.environ["HOME"])
    made = refused = riseup = 0
    for i in range(N):
        a, wrong = answers()
        try:
            bad = setup.check(json.loads(json.dumps(a)))
        except Exception:
            problem("the check ends in an error: " + traceback.format_exc().strip().split("\n")[-1][:100], a)
            continue
        d = os.path.join(base, "n%d" % i)
        os.makedirs(d)
        path = os.path.join(d, "fleet.yaml")
        with open(os.path.join(d, "answers.json"), "w") as fh:
            json.dump(a, fh)
        try:
            rc, out, err = run_cli("init", path, "--answers", os.path.join(d, "answers.json"))
        except Exception:
            problem("init ends in an error: " + traceback.format_exc().strip().split("\n")[-1][:100], a)
            shutil.rmtree(d)
            continue
        if bad:
            refused += 1
            if rc == 0:
                problem("the check objects, init makes the network anyway", a, str(bad)[:200])
            elif os.path.exists(path):
                problem("refused, and a fleet file is left", a)
            elif not err.strip() or "Traceback" in err:
                problem("refused without words", a, err[-200:])
            shutil.rmtree(d)
            continue
        if wrong:
            let_through["+".join(sorted(set(wrong)))] += 1
        if rc != 0:
            problem("the check objects to nothing, init refuses: " + plain(err.strip().split("\n")[-1], []), a)
            shutil.rmtree(d)
            continue
        made += 1
        riseup += a.get("exit") == "riseup"
        try:
            hosts = list(yaml.safe_load(open(path).read())["hosts"])
            rc, out, err = run_cli("list", path, "--porcelain")
            if rc != 0:
                problem("the new network does not list: " + plain(err.strip().split("\n")[-1], hosts), a)
            else:
                for h in json.loads(out)["hosts"]:
                    phases["%s, a %s" % (h.get("phase"), h.get("role"))] += 1
                    for e in h.get("errors") or []:
                        if "not enrolled yet" not in str(e) and not str(e).startswith("riseup: its API does not answer"):
                            problem("a machine of the new network has an error: " + plain(e, hosts), a)
            rc, out, err = run_cli("validate", path, "--porcelain")
            try:
                said = json.loads(out)
            except ValueError:
                problem("validate says nothing readable: " + plain(err.strip().split("\n")[-1], hosts), a)
                said = {}
            for e in said.get("errors") or []:
                if not str(e).startswith("riseup: its API does not answer"):
                    problem("the new network does not validate: " + plain(e, hosts), a)
        except Exception:
            problem("after init, an error: " + traceback.format_exc().strip().split("\n")[-1][:100], a)
        shutil.rmtree(d)
    shutil.rmtree(base, ignore_errors=True)
    print("%d sets of answers: %d made a network that lists and validates, %d were refused in words" % (N, made, refused))
    print("where the machines of the new networks stand: " + "; ".join("%s (%d)" % kv for kv in phases.most_common()))
    if riseup:
        print("(%d of the networks leave through Riseup: listed without network, their master is \"invalid\" until Riseup's API answers)" % riseup)
    if let_through:
        print("made wrong on purpose and let through: " + ", ".join("%s (%d)" % kv for kv in let_through.most_common())
              + "\n(looked at, 2 Dec 2026: a value nothing uses, or one that is right after all; and the form of a VPN provider's "
              "key is not checked, a wrong one shows at the first apply)")
    for kind, cases in problems.items():
        a, more = cases[0]
        print("\n%s: %d sets; the first:\n  %s%s" % (kind, len(cases), json.dumps(a), ("\n  " + more) if more else ""))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
