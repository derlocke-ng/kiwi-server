# Lab walk: Move… on a machine's page, as a person sends it (engine-lab.sh walk FILE NAME PART TO [gone]): the
# control node's move job and its end.
name, part, to = sys.argv[1], sys.argv[2], sys.argv[3]
gone = len(sys.argv) > 4 and sys.argv[4] == "gone"
tok = csrf("/hosts/%s/move?part=%s&to=%s%s" % (name, part, to, "&gone=1" if gone else ""))
st, h, body = ask("/hosts/%s/move" % name, dict({"part": part, "to": to, "csrf": tok}, **({"gone": "1"} if gone else {})), cookie)
where = h.get("location") or ""
if not where.startswith("/jobs/"):
    print("not started: %s %s" % (st, re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body))[:400]))
    sys.exit(1)
state, log = job(where)
print(state, log[-1500:])
