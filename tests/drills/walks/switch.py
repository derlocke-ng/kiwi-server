# Lab walk: Switch over on a machine's page (engine-lab.sh walk FILE NAME PART): PART goes to the machine that keeps it
# ready; the control node's job and its end.
name, part = sys.argv[1], sys.argv[2]
tok = csrf("/hosts/%s" % name)
st, h, body = ask("/hosts/%s/switch" % name, {"part": part, "csrf": tok}, cookie)
where = h.get("location") or ""
if not where.startswith("/jobs/"):
    print("not started: %s %s" % (st, re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body))[:400]))
    sys.exit(1)
state, log = job(where)
print(state, log[-1500:])
