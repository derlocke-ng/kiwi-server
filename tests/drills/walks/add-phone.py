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
        # the option marked selected, wherever the attribute stands (8 Dec 2026: the page writes it after the
        # value, and the walk took the first group, one with the admin pages); else the first, as a browser does
        opts = re.findall(r"<option[^>]*>", sel)
        opt = next((o for o in opts if re.search(r"\sselected\b", o)), opts[0] if opts else "")
        v = re.search(r'value="([^"]*)"', opt)
        fields[n.group(1)] = v.group(1) if v else ""
    else:
        v = re.search(r'value="([^"]*)"', tag)
        fields[n.group(1)] = v.group(1) if v else ""
fields["name"] = name
fields.update(changes)
print("sent:", {k: v for k, v in fields.items() if k != "csrf"})
st, h, body = ask("/add/phone", fields, cookie)
if st == 303:
    st, h, body = ask(h.get("location"), None, cookie)
# the page's own part (since the popup menus, 8 Dec 2026, the menus come first and hold icons drawn as <svg>)
main = body[body.find("<main>"):body.find("</main>")] if "<main>" in body else body
text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", re.sub(r"(?s)<(script|style)[^>]*>.*?</\1>", "", main)))
print(st, "qr:", 'shape-rendering="crispEdges"' in main, "join link:", "#join=" in main, "kiwi link:", "kiwi://" in main)
print(re.sub(r"#join=\S+|kiwi://\S+", "[link]", text)[:900])
