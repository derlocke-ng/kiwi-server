# Lab walk: Controllers, Move to combined keys, as a person does it (engine-lab.sh walk FILE): the plan, the new
# recovery key (written to /tmp/new-recovery.key in the control node's container, 0600, never printed), its last
# 8 characters and the page's password typed back, then what the page says.
import html, os
tok = csrf("/controllers/move")
st, h, body = ask("/controllers/move", None, cookie)
text = lambda b: re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"<(script|style)[^>]*>.*?</\1>", "", b, flags=re.S))))  # noqa: E731
print("plan:", text(body[body.find("<h1>"):])[:400])
st, h, body = ask("/controllers/move-key", {"csrf": tok}, cookie)
m = re.search(r"<pre[^>]*>\s*(AGE-SECRET-KEY-[A-Z0-9-]+)\s*</pre>", body)
if not m:
    print("no key shown:", st, text(body)[:400]); sys.exit(1)
key = m.group(1)
fd = os.open("/tmp/new-recovery.key", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, (key + "\n").encode()); os.close(fd)
print("a new recovery key was shown:", key[:18] + "…", "(%d characters, written to /tmp/new-recovery.key)" % len(key))
tok = csrf("/controllers/move")
st, h, body = ask("/controllers/move", {"csrf": tok, "typed": key[-8:], "password": pw}, cookie)
t = text(body)
i = t.find("Move to combined keys")
print(st, t[i:i + 700])
