# Lab walk: Apply one machine from its page, as a person clicks it (engine-lab.sh walk FILE NAME); its task's end.
name = sys.argv[1]
tok = csrf("/hosts/" + name)
st, h, body = ask("/run", {"action": "apply", "host": name, "csrf": tok}, cookie)
where = h.get("location") or ""
if not where.startswith("/jobs/"):
    print("not started: %s %s" % (st, re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body))[:300]))
    sys.exit(1)
state, log = job(where)
print(state, log[-900:])
