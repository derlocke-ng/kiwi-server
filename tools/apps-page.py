#!/usr/bin/env python3
"""Writes docs/apps.md, the list of all apps, from what each module says about itself (modules/*/module.yaml).

    python3 tools/apps-page.py            write it
    python3 tools/apps-page.py --check    fail if it is not up to date (tests/test_docs_apps.py does the same)
"""
import glob
import os
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "apps.md")
GROUPS = [  # the order of the app picker's categories that suits a reader: what people use first, what carries it last
    ("productivity", "For people", "What you and the people on your network open every day."),
    ("gaming", "Games", ""),
    ("storage", "Files, downloads and backups", ""),
    ("security", "Security", ""),
    ("network", "Network", ""),
    ("core", "The basics", "A machine's role brings these. You rarely choose them yourself."),
    ("system", "Looking after the machines", ""),
]
HEAD = """# Apps

<!-- written by tools/apps-page.py from modules/*/module.yaml: change it there -->

An app is what a machine in your network runs: Nextcloud, a password manager, the DNS server. You choose a machine's
apps when you add the machine, and later on the control page under **Machines**, or in Kiwi Server.

The last column is the app's name in the [fleet file](fleet.md) and in commands. Apps that run on the *master* are on your
rented server, the others on a machine at home (a *node*).
"""


def page():
    apps = {}
    for path in glob.glob(os.path.join(ROOT, "modules", "*", "module.yaml")):
        with open(path, encoding="utf-8") as f:
            m = yaml.safe_load(f)
        m = m.get("module", m)
        apps.setdefault(m["category"], []).append(m)
    unknown = set(apps) - {g[0] for g in GROUPS}
    if unknown:
        sys.exit("apps-page.py: no group for the category " + ", ".join(sorted(unknown)))
    out = [HEAD]
    for key, title, text in GROUPS:
        rows = ["| App | What it does | Runs on | Name |", "|---|---|---|---|"]
        for m in sorted(apps.get(key, []), key=lambda m: m["title"].lower()):
            where = m.get("node_types") or ["master", "node"]
            rows.append("| %s | %s | %s | `%s` |" % (m["title"], m["summary"], ", ".join(sorted(where)), m["name"]))
        out.append("## %s\n\n%s%s\n" % (title, text + "\n\n" if text else "", "\n".join(rows)))
    out.append("""## More

- Guides: [accounts](accounts.md), [messenger](messenger.md), [game servers](game-servers.md), [AI](local-ai.md), and
  [opening a service to the Internet](public-services.md).
- An app's settings, with their defaults: `kiwi-server modules -v`, or the app's page in Kiwi Server and on the control page.
- Apps that are not in this list: [from another source](modules.md#modules-from-elsewhere), or
  [written by you](modules.md#adding-a-module).
""")
    return "\n".join(out)


if __name__ == "__main__":
    text = page()
    if "--check" in sys.argv:
        with open(PAGE, encoding="utf-8") as f:
            sys.exit(0 if f.read() == text else "docs/apps.md is not up to date: python3 tools/apps-page.py")
    with open(PAGE, "w", encoding="utf-8") as f:
        f.write(text)
