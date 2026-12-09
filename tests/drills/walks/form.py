# Lab walk: a page's form sent back as it is shown, with some fields changed (engine-lab.sh walk FILE PATH
# [NAME=VALUE... NAME+=VALUE...]): as a person changes a few fields and saves; NAME+=VALUE ticks one more of a list
# (a machine's modules). Without NAME=VALUE: the form's field names.
import html.parser
path = sys.argv[1]
changes = dict(a.split("=", 1) for a in sys.argv[2:] if "+=" not in a.split("=", 1)[0] + "=")
more = [a.split("+=", 1) for a in sys.argv[2:] if "+=" in a]
st, h, body = ask(path, None, cookie)
action = path.split("?")[0]
m = re.search(r'<form[^>]*\smethod="post"[^>]*\saction="%s"' % re.escape(action), body)   # (the shared look puts a class first)
start = m.start() if m else -1
if start < 0:
    print("no form posting to %s on %s" % (action, path)); sys.exit(1)
form_html = body[start:body.find("</form>", start)]


class Form(html.parser.HTMLParser):
    """The form's fields as the browser sends them: (name, value) pairs in order, a name as often as it is ticked
    (a list of checkboxes such as a machine's modules sends each one; 8 Dec 2026: a dict kept only the last)."""
    def __init__(self):
        super().__init__()
        self.pairs, self.select, self.chosen, self.textarea, self.names = [], None, None, None, []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "input" and a.get("name"):
            kind = a.get("type", "text")
            self.names.append(a["name"])
            if kind in ("checkbox", "radio"):
                if "checked" in a:
                    self.pairs.append([a["name"], a.get("value", "on")])
            elif kind not in ("submit", "button"):
                self.pairs.append([a["name"], a.get("value", "")])
        elif tag == "select":
            self.select, self.chosen = a.get("name"), None
            self.names.append(self.select)
        elif tag == "option" and self.select:
            if "selected" in a or self.chosen is None:
                self.chosen = a.get("value", "")
        elif tag == "textarea":
            self.textarea = [a.get("name"), ""]
            self.names.append(self.textarea[0])
            self.pairs.append(self.textarea)

    def handle_endtag(self, tag):
        if tag == "select" and self.select:
            self.pairs.append([self.select, self.chosen or ""])
            self.select = None
        elif tag == "textarea":
            self.textarea = None

    def handle_data(self, data):
        if self.textarea:
            self.textarea[1] += data


f = Form()
f.feed(form_html)
if not changes:
    print(" ".join(dict.fromkeys(n for n in f.names if n != "csrf"))); sys.exit(0)
then = changes.pop("then", None)       # (Save & apply: the form's button, then=apply)
for k, v in changes.items():
    if k not in f.names:
        print("no field %s (there are: %s)" % (k, " ".join(dict.fromkeys(f.names))[:500])); sys.exit(1)
    had = [p[1] for p in f.pairs if p[0] == k]
    if len(had) > 1:
        print("%s is sent %d times (a list): not changed by this walk" % (k, len(had))); sys.exit(1)
    print("%s: %r -> %r" % (k, had[0] if had else "", v))
    if had:
        next(p for p in f.pairs if p[0] == k)[1] = v
    else:
        f.pairs.append([k, v])
for k, v in more:
    if k not in f.names:
        print("no field %s" % k); sys.exit(1)
    print("%s: + %r" % (k, v))
    f.pairs.append([k, v])
if then:
    f.pairs.append(["then", then])
st, h, body = ask(action, [tuple(p) for p in f.pairs], cookie)
print(st, h.get("location") or re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body))[:400])
