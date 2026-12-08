# Lab walk: a page's form sent back as it is shown, with some fields changed (engine-lab.sh walk FILE PATH
# [NAME=VALUE...]): as a person changes a few fields and saves. Without NAME=VALUE: the form's field names.
import html.parser
path, changes = sys.argv[1], dict(a.split("=", 1) for a in sys.argv[2:])
st, h, body = ask(path, None, cookie)
action = path.split("?")[0]
start = body.find('<form method="post" action="%s"' % action)
if start < 0:
    print("no form posting to %s on %s" % (action, path)); sys.exit(1)
form_html = body[start:body.find("</form>", start)]


class Form(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields, self.select, self.textarea, self.names = {}, None, None, []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "input" and a.get("name"):
            kind = a.get("type", "text")
            self.names.append(a["name"])
            if kind in ("checkbox", "radio"):
                if "checked" in a:
                    self.fields[a["name"]] = a.get("value", "on")
            elif kind not in ("submit", "button"):
                self.fields[a["name"]] = a.get("value", "")
        elif tag == "select":
            self.select = a.get("name")
            self.names.append(self.select)
        elif tag == "option" and self.select:
            if "selected" in a or self.select not in self.fields:
                self.fields[self.select] = a.get("value", "")
        elif tag == "textarea":
            self.textarea = a.get("name")
            self.names.append(self.textarea)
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
if not changes:
    print(" ".join(n for n in f.names if n != "csrf")); sys.exit(0)
for k, v in changes.items():
    if k not in f.names:
        print("no field %s (there are: %s)" % (k, " ".join(f.names)[:500])); sys.exit(1)
    print("%s: %r -> %r" % (k, f.fields.get(k, ""), v))
    f.fields[k] = v
st, h, body = ask(action, f.fields, cookie)
print(st, h.get("location") or re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body))[:400])
