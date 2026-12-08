# Lab walk: a group's Internet through a master, as Access rules' "Internet through" does it
# (engine-lab.sh walk FILE GROUP MASTER). The whole form goes back as the page shows it, with that one choice changed.
import html.parser
group, master = sys.argv[1], sys.argv[2]
st, h, body = ask("/access", None, cookie)
start = body.find('<form method="post" action="/access">')
form_html = body[start:body.find("</form>", start)]


class Form(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields, self.select, self.textarea = {}, None, None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "input" and a.get("name"):
            kind = a.get("type", "text")
            if kind in ("checkbox", "radio"):
                if "checked" in a:
                    self.fields[a["name"]] = a.get("value", "on")
            elif kind not in ("submit", "button"):
                self.fields[a["name"]] = a.get("value", "")
        elif tag == "select":
            self.select = a.get("name")
        elif tag == "option" and self.select:
            if "selected" in a or self.select not in self.fields:
                self.fields[self.select] = a.get("value", "")
        elif tag == "textarea":
            self.textarea = a.get("name")
            self.fields[self.textarea] = ""

    def handle_endtag(self, tag):
        if tag == "select":
            self.select = None
        elif tag == "textarea":
            self.textarea = None

    def handle_data(self, data):
        if self.textarea:
            self.fields[self.textarea] += data


f = Form()
f.feed(form_html)
key = "exit." + group
if key not in f.fields:
    print("no 'Internet through' for %s on the page: %s" % (group, sorted(k for k in f.fields if k.startswith("exit."))))
    sys.exit(1)
print("was:", f.fields[key])
f.fields[key] = master
st, h, body = ask("/access", f.fields, cookie)
print(st, h.get("location") or re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body))[:300])
