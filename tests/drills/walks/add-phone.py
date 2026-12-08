# Lab walk: Add a phone or computer, Smartphone, as a person fills it in on the page (engine-lab.sh walk FILE
# NAME [FIELD=VALUE...]). Prints what the page answered without the one-time code: whether the QR code and the
# kiwi:// link are there, and the page's text around them.
import html.parser
name, changes = sys.argv[1], dict(a.split("=", 1) for a in sys.argv[2:])
st, h, body = ask("/add?kind=phone", None, cookie)
start = body.find('<form method="post" action="/add/phone"')
if start < 0:
    print("no phone form on /add?kind=phone (%s)" % st); sys.exit(1)
form_html = body[start:body.find("</form>", start)]
fields = {}
for tag in re.findall(r"<(?:input|select)[^>]*>", form_html):
    n = re.search(r'name="([^"]+)"', tag)
    if not n:
        continue
    if 'type="checkbox"' in tag or 'type="radio"' in tag:
        if "checked" in tag:
            fields[n.group(1)] = (re.search(r'value="([^"]*)"', tag) or re.search("()", "")).group(1) or "on"
    elif tag.startswith("<select"):
        sel = form_html[form_html.find(tag):]
        sel = sel[:sel.find("</select>")]
        opt = re.search(r'<option[^>]*selected[^>]*value="([^"]*)"', sel) or re.search(r'<option[^>]*value="([^"]*)"', sel)
        fields[n.group(1)] = opt.group(1) if opt else ""
    else:
        v = re.search(r'value="([^"]*)"', tag)
        fields[n.group(1)] = v.group(1) if v else ""
fields["name"] = name
fields.update(changes)
print("sent:", {k: v for k, v in fields.items() if k != "csrf"})
st, h, body = ask("/add/phone", fields, cookie)
if st == 303:
    st, h, body = ask(h.get("location"), None, cookie)
text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", re.sub(r"(?s)<(script|style)[^>]*>.*?</\1>", "", body)))
print(st, "qr:", "<svg" in body, "join link:", "#join=" in body, "kiwi link:", "kiwi://" in body)
print(re.sub(r"#join=\S+|kiwi://\S+", "[link]", text)[:900])
