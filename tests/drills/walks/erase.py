# Lab walk: People, a person's "Erase everywhere…" (engine-lab.sh walk FILE NAME [erase]): the list of what each
# part keeps of them; with "erase", the ticked parts erased and the account deleted, as the page's button does.
import html
name = sys.argv[1]
tok = csrf("/accounts")
st, h, body = ask("/accounts/erase/list", {"name": name, "csrf": tok}, cookie)
text = lambda b: re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"<(script|style)[^>]*>.*?</\1>", "", b, flags=re.S))))  # noqa: E731
rows = re.findall(r"<tr>(.*?)</tr>", body, re.S)
print(st, "%d rows" % len(rows))
for r in rows:
    print("  ", text(r).strip()[:200])
ticked = re.findall(r'name="part" value="([^"]+)" checked', body)
print("ticked:", ticked)
if len(sys.argv) > 2 and sys.argv[2] == "erase":
    form = [("csrf", tok), ("name", name)] + [("part", p) for p in ticked]
    req = urllib.request.Request(B + "/accounts/erase", data=urllib.parse.urlencode(form).encode(), headers={"Origin": "null", "Cookie": cookie})
    try:
        r = op.open(req, timeout=600); st2, h2, b2 = r.status, r.headers, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        st2, h2, b2 = e.code, e.headers, e.read().decode(errors="replace")
    where = h2.get("location") or ""
    print("erase:", st2, where)
    if where.startswith("/jobs/"):
        state, log = job(where)
        print(state, log[-600:])
    else:
        print(text(b2)[:600])
