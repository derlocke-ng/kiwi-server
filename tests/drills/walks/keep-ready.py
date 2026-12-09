# Lab walk: Warm standby… on a machine's page (engine-lab.sh walk FILE NAME PART TO): TO keeps PART of NAME ready; the
# apply of both, and its end.
name, part, to = sys.argv[1], sys.argv[2], sys.argv[3]
tok = csrf("/hosts/%s" % name)
st, h, body = ask("/hosts/%s/keep-ready" % name, {"part": part, "to": to, "csrf": tok}, cookie)
where = h.get("location") or ""
if not where.startswith("/jobs/"):
    print("not started: %s %s %s" % (st, where, re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body))[:300]))
    sys.exit(1)
state, log = job(where)
print(state, log[-1200:])
