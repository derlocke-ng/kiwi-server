# Lab walk: the Apply rule (8 Dec 2026, "why always apply?") on every machine's page and on Home (engine-lab.sh walk
# FILE): a primary Apply only where something waits, with its line; otherwise "Apply again" at the end.
import html
text = lambda b: re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"<(script|style)[^>]*>.*?</\1>", "", b, flags=re.S))))  # noqa: E731
st, h, home = ask("/", None, cookie)
st2, h2, machines = ask("/api/machines", None, cookie)
names = sorted({m.get("name") for m in json.loads(machines).get("machines", []) if m.get("name")}) if st2 == 200 else []
names = names or sorted(set(re.findall(r'href="/hosts/([a-z0-9-]+)"', home)))
print("Home:", st, "primary Apply buttons: %d" % len(re.findall(r'<button class="primary">Apply</button>', home)),
      "| 'not applied' lines: %d" % text(home).lower().count("not applied"))
for n in names:
    st, h, body = ask("/hosts/" + n, None, cookie)
    primary = len(re.findall(r'<button class="primary">Apply</button>', body))
    # a plain button before 8 Dec 2026 (#576); since then an entry of the machine's ⋮ menu
    again = len(re.findall(r"<button>Apply again</button>|<b>Apply again…</b>", body))
    t = text(body)
    i = t.find("Nothing is waiting")
    why = t[i:i + 60] if i >= 0 else ""
    w = re.search(r"[^.|]*(?:not applied|waits|restart in its maintenance window)[^.|]*\.", t)
    print("%-6s %s primary Apply: %d, Apply again: %d | %s%s" % (n, st, primary, again, why, (" | " + w.group(0).strip()[:160]) if w else ""))
