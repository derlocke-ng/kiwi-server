"""The control page's drawing of kiwiserver.ui: the same place as Kiwi Server's window, as HTML whose CSS copies
libadwaita's own measures (libadwaita 1.10's stylesheet: a button 34 px high, 5 px 10 px inside, 9 px corners, bold;
a row of a boxed list at least 50 px, 12 px in from the sides, its subtitle smaller and dimmed; a group's title bold
above its list, 24 px between groups; the sidebar's rows 36 px with 9 px corners). Kiwi Server is the reference
(the owner, 8 Dec 2026: "like i prefer the gtk gui"); this is the copy.

`draw(parts, ctx)`: ctx.act(do, label) says what a `do` is here ({"href"} or {"post", "fields", "confirm"}, or None
for something only Kiwi Server does), ctx.slot(name, part) draws what is not moved onto the model yet, ctx.tok is the
form's hidden token.
"""
import html
import json
import os
import re

import markupsafe

from . import areas, power, ui


def esc(text):
    return html.escape(str(text or ""), quote=True)


DOTS = '<circle cx="12" cy="5.5" r="1.9" fill="currentColor" stroke="none"/><circle cx="12" cy="12" r="1.9" fill="currentColor" stroke="none"/><circle cx="12" cy="18.5" r="1.9" fill="currentColor" stroke="none"/>'


ICONS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icons")
_THEME = {}


def theme_icon(name, cls="ico sym"):
    """An icon by the name Kiwi Server asks its icon theme for ("view-more-symbolic"): Papirus's, bundled in icons/
    (NOTICE there), drawn in the text's colour as GTK draws a symbolic icon."""
    if name not in _THEME:
        body = ""
        path = os.path.join(ICONS_DIR, os.path.basename(name) + ".svg")
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            text = re.sub(r"<defs>.*?</defs>", "", text, flags=re.S)      # (its colour scheme: the text's colour instead)
            m = re.search(r"<svg[^>]*>(.*)</svg>", text, flags=re.S)
            body = re.sub(r'\s+class="ColorScheme-[A-Za-z]+"', "", m.group(1)).strip() if m else ""
            body = body.replace("fill:#444444", "fill:currentColor")      # (Papirus 2025's symbolic colour: GTK recolours it)
        _THEME[name] = body
    return ('<svg class="%s" viewBox="0 0 16 16" aria-hidden="true">%s</svg>' % (cls, _THEME[name])) if _THEME[name] else ""


def icon(name, cls="ico"):
    if name.endswith("-symbolic"):
        return theme_icon(name)
    body = DOTS if name == "dots" else areas.ICONS.get(name)
    return ('<svg class="%s" viewBox="0 0 24 24" aria-hidden="true">%s</svg>' % (cls, body)) if body else ""


# libadwaita's avatar: the text's colour is its g_str_hash over these (text, top, bottom)
FACES = (("cfe1f5", "83b6ec", "337fdc"), ("caeaf2", "7ad9f1", "0f9ac8"), ("cef8d8", "8de6b1", "29ae74"), ("e6f9d7", "b5e98a", "6ab85b"),
         ("f9f4e1", "f8e359", "d29d09"), ("ffead1", "ffcb62", "d68400"), ("ffe5c5", "ffa95a", "ed5b00"), ("f8d2ce", "f78773", "e62d42"),
         ("fac7de", "e973ab", "e33b6a"), ("e7c2e8", "cb78d4", "9945b5"), ("d5d2f5", "9e91e8", "7a59ca"), ("f2eade", "e3cf9c", "b08952"),
         ("e5d6ca", "be916d", "785336"), ("d8d7d3", "c0bfbc", "6e6d71"))


def face(name):
    """Somebody's picture as Kiwi Server's Adw.Avatar draws it: the first letters of the first and the last word, in the name's colour."""
    n = 5381
    for c in name.encode():
        n = (n * 33 + (c - 256 if c > 127 else c)) & 0xffffffff
    words = name.split()
    return '<span class="adw-face" aria-hidden="true" style="color:#%s;background:linear-gradient(#%s,#%s)">%s</span>' % (
        *FACES[n % len(FACES)], esc("".join(w[0] for w in words[:1] + words[1:][-1:]).upper()))


def control(b, ctx, cls="adw-btn"):
    """A button: a link for a place, a form for something to do (with its question), nothing where the page has no way."""
    a = ctx.act(b["do"], b["label"])
    if a is None:
        return ""
    style = {"suggested": " suggested", "destructive": " destructive", "flat": " flat"}.get(b.get("style") or "", "")
    label = (theme_icon(b["icon"]) if b.get("icon") else "") + ("" if b.get("only_icon") else esc(b["label"]))
    if b.get("only_icon"):
        style += " circular"
    if "copy" in a:                 # (copied here, in the browser: nothing goes to the control node)
        return ('<button type="button" class="%s%s" title="%s" aria-label="%s" onclick="navigator.clipboard.writeText(%s)">%s</button>' % (
            cls, style, esc(b["label"]), esc(b["label"]), esc(_js(a["copy"])), label))
    if "href" in a:
        return '<a class="%s%s" href="%s"%s>%s</a>' % (cls, style, esc(a["href"]),
                                                     ' download="%s"' % esc(a.get("name") or a["download"]) if a.get("download") else
                                                     ' target="_blank" rel="noopener"' if a["href"].startswith("http") else "", label)
    return posted(a, asks(None if a.get("confirm") else b.get("ask"), a.get("confirm") or "", b["label"], a.get("switch")),
                  '<button class="%s%s">%s</button>' % (cls, style, label), ctx)


def choice(c, ctx, title):
    """A drop-down that acts at once (a row's `choice`: {value, options [(value, label)], do with %s for the value chosen}): a
    form whose select is the field that carries the value, sent when another one is chosen."""
    a = ctx.act(c["do"] % c["value"], title)
    if a is None or "post" not in a:
        return ""
    key = next((k for k, v in (a.get("fields") or {}).items() if v == c["value"]), None)
    if key is None:
        return ""
    keep = dict(a, fields={k: v for k, v in a["fields"].items() if k != key})
    select = ('<select class="adw-select" name="%s" aria-label="%s" onchange="this.form.requestSubmit()">%s</select>' % (
        esc(key), esc(title), "".join('<option value="%s"%s>%s</option>' % (esc(v), " selected" if v == c["value"] else "", esc(label))
                                      for v, label in c["options"])))
    return posted(keep, "", select, ctx, "adw-f adw-choice")


def posted(a, ask, button, ctx, cls="adw-f"):
    """A button that posts: in a form of its own; inside another form (Settings) the form goes after it, and the
    button names it (HTML has no form in a form)."""
    inner = str(ctx.tok) + "".join('<input type="hidden" name="%s" value="%s">' % (esc(k), esc(v)) for k, vs in a.get("fields", {}).items()
                                   for v in (vs if isinstance(vs, list) else [vs]))
    outside = getattr(ctx, "outside", None)
    if outside is not None:
        ident = "xf%d" % len(outside)
        outside.append('<form id="%s" class="%s" method="post" action="%s"%s>%s</form>' % (ident, cls, esc(a["post"]), ask, inner))
        return button.replace("<button ", '<button form="%s" ' % ident, 1)
    return '<form class="%s" method="post" action="%s"%s>%s%s</form>' % (cls, esc(a["post"]), ask, inner, button)


# the verbs Kiwi Server's alert dialog shows in red (ui_then): the page's says them the same way
DESTRUCTIVE = ("Remove", "Revoke", "End link", "Delete", "Skip", "Prune", "Restore", "Reboot", "Power off", "Reinstall")


def asks(ask=None, confirm="", label="", switch=None):
    """The page's alert dialog for a form or a button (ALERT below): [heading, body, verb, destructive] from the model's
    `ask`, or from a question the page's act says (its first sentence the heading, the button's words the verb). A
    model's `ask` with a switch ({name, label}, its fourth) adds it as a fifth: the form carries name=1 when it is on. `switch`: the act's
    own, as beside its `confirm`; with `off` it stands on, and the form carries name=1 when it is turned off (ui.UNLOCK_SWITCH)."""
    if ask:
        heading, body, verb = (list(ask) + ["", "", ""])[:3]
        switch = ask[3] if len(ask) > 3 and isinstance(ask[3], dict) else switch
    elif confirm:
        heading, mark, body = confirm.partition("? ")
        heading += "?" if mark else ""
        verb = (label or "OK").rstrip("…")
    else:
        return ""
    verb = verb or (label or "OK").rstrip("…")
    said = [heading, body.strip(), verb, verb.split(" ")[0] in DESTRUCTIVE or verb in DESTRUCTIVE]
    if switch:
        said.append(dict({"name": switch.get("name") or "", "label": switch.get("label") or ""}, **({"off": True} if switch.get("off") else {})))
    return ' data-ask="%s"' % esc(_js(said))


def _js(text):
    import json
    return json.dumps(text)


def pill(text, kind):
    return '<span class="ks-pill %s">%s</span>' % (esc(kind), esc(text))


def dot(state, big=False):
    return '<span class="ks-dot %s%s"></span>' % (esc(state), " ks-big" if big else "")


def menu(entries, ctx, title):
    items = []
    for e in ui.menu_lines(entries):         # (a line between sections; Remove… last, apart: GNOME HIG)
        if e is None:
            items.append("<hr>")
            continue
        a = ctx.act(e["do"], e["label"])
        if a is None:
            continue
        inner = '<span><b>%s</b>%s</span>' % (esc(e["label"]), ('<small>%s</small>' % esc(e["line"])) if e.get("line") else "")
        if e.get("more"):               # (Kiwi Server's submenu: here a place of its own with its entries)
            inner += '<span class="go">›</span>'
        if e.get("off"):                # greyed, its line says why (Kiwi Server: an insensitive entry)
            items.append('<span class="mi off" role="menuitem" aria-disabled="true">%s</span>' % inner)
            continue
        mi = "mi adw-narrow" if e.get("narrow") else "mi"         # (an entry only a narrow window has here: a button beside it on a wide one)
        if "href" in a:
            items.append('<a class="%s" role="menuitem" href="%s"%s>%s</a>' % (
                mi, esc(a["href"]), ' target="_blank" rel="noopener"' if a["href"].startswith("http") else "", inner))
        else:                           # (inside a form of setting rows its form goes after that one: posted())
            items.append(posted(a, asks(None if a.get("confirm") else e.get("ask"), a.get("confirm") or "", a.get("verb") or e["label"], a.get("switch")),
                                '<button class="%s" role="menuitem">%s</button>' % (mi, inner), ctx, "mf adw-narrow" if e.get("narrow") else "mf"))
    items = ui.no_stray_lines(items, "<hr>")
    if not items:
        return ""
    return ('<details class="pm adw-menu" data-menu="row"><summary class="adw-btn flat circular" title="%s" aria-label="%s">%s</summary>'
            '<div class="pop" role="menu">%s</div></details>' % (esc(title), esc(title), icon("view-more-symbolic"), "".join(items)))


def said(pieces, ctx=None):
    """A sentence of kiwiserver.ui (said_link, 514 step 3) as HTML: the words that name a setting or a place are its link.
    A link the reader's role may not open goes as plain words where the page is filtered (only()). With `ctx`, a link that
    is a `do` (device-group:NAME) goes where the page's act says, and stays plain words where it has no way for it."""
    def href(go):
        if ctx is None or go.startswith("/"):
            return go
        a = ctx.act(go, "")
        return a["href"] if a and "href" in a else None
    out = []
    for p in pieces or []:
        to = None if isinstance(p, str) else href(p["go"])
        out.append(esc(p if isinstance(p, str) else p["words"]) if to is None else '<a class="said" href="%s">%s</a>' % (esc(to), esc(p["words"])))
    return "".join(out)


def help_mark(text, link=""):
    """Kiwi Server's ⓘ beside a group's title (info_button): a flat round button, its popover the text, and the docs
    one click away where there is a link."""
    more = ('<a class="adw-btn flat" href="%s" target="_blank" rel="noopener">More in the docs</a>' % esc(ui_docs(link))) if link else ""
    return ('<details class="pm adw-help"><summary class="adw-btn flat circular" title="More" aria-label="More about this">'
            '%s</summary><div class="pop adw-pop">%s%s</div></details>' % (theme_icon("help-about-symbolic"), "<p>%s</p>" % esc(text), more))


def ui_docs(link):
    return "https://github.com/derlocke-ng/kiwi-server/blob/main/" + link


def row(r, ctx):
    if r.get("field"):                      # a setting: what is typed or chosen in it (Settings)
        return setting(r, ctx)
    if r.get("kind") == "slot-row":         # a row the page draws itself (a form): kiwiserver.ui leaves it to the side
        return str(ctx.slot(r["name"], r) or "")
    if r.get("button_row"):                 # AdwButtonRow: the whole row one button, its words in the middle
        a = ctx.act(r.get("go"), r["title"])
        if a is None:
            return ""
        if "href" in a:                     # (`more`: Show 50 more of a long list, and of how many; LIST_JS)
            return '<a class="adw-row button-row"%s href="%s">%s%s</a>' % (" data-more" if r.get("more") else "", esc(a["href"]), esc(r["title"]), (
                '<span class="caption dim">%s</span>' % esc(r["more"])) if r.get("more") else "")
        return posted(a, asks(None, a.get("confirm") or "", r["title"]), '<button class="adw-row button-row">%s%s</button>' % (
            theme_icon(r["icon"][0]) if r.get("icon") else "", esc(r["title"])), ctx, "adw-rowform")
    if r.get("expand"):                     # AdwExpanderRow: a row that opens to the rows inside
        inside = "".join(row(x, ctx) for x in r["expand"])
        head = row(dict(r, expand=None, go=None, arrow=True), ctx)
        return '<details class="adw-exp"%s%s><summary>%s</summary><div class="adw-exp-in"%s>%s</div></details>' % (
            (' id="%s"' % esc("-".join(r["mark"]))) if r.get("mark") else "", " open" if r.get("open") else "", head, listed(r), inside)
    if r.get("off"):                        # an action that cannot work now: dimmed, its reason as its subtitle
        return ('<div class="adw-row off" aria-disabled="true"><span class="adw-rt"><span class="title">%s</span>%s</span></div>' % (
            esc(r["title"]), ('<span class="subtitle">%s</span>' % esc(r["sub"])) if r.get("sub") else ""))
    go = ctx.act(r["go"], r["title"]) if r.get("go") else None
    if go is None and (r.get("act") or str(r.get("go")).startswith("add:")) and refused(ctx, r["go"]):
        return ""                           # (a button and nothing else: not for this role)
    if r.get("act") and go is not None and "post" in go:     # the row is the action's button (no button beside it)
        return posted(go, asks(r.get("ask"), go.get("confirm") or "", r["title"]),
                      '<button class="adw-row activatable adw-act"><span class="adw-rt"><span class="title">%s</span>%s</span></button>' % (
                          esc(r["title"]), ('<span class="subtitle">%s</span>' % esc(r["sub"])) if r.get("sub") else ""), ctx, "adw-rowform")
    buttons = [control(b, ctx) for b in r.get("buttons") or []]
    chevron = go is not None and r["go"].startswith("/") and not any(b["do"] == r["go"] for b in r.get("buttons") or [])
    tail = spark(r["spark"]) if r.get("spark") else ""
    pills = "".join(pill(t, k) for t, k in r.get("pills") or [])
    # (beside buttons in a box of their own: on a phone they get a line under the name where both do not fit)
    split = bool(pills and buttons and not tail)
    tail += ("" if split else pills) + (pill(r["tag"], "acc") if r.get("tag") else "")
    if r.get("parts"):                      # (a chip each with the app's name, as Machines has them)
        tail += '<span class="adw-parts">%s</span>' % "".join('<span class="ks-part"%s>%s</span>' % (
            (' title="%s"' % esc(t)) if t else "", esc(n)) for n, t in r["parts"])
    if r.get("value") is not None:
        tail += '<span class="adw-value dim%s">%s</span>' % (" sel" if r.get("copy") else "", esc(r["value"]))
    if r.get("choice"):
        tail += choice(r["choice"], ctx, r["title"])
    tail += "".join(buttons)
    if r.get("opens") and r.get("arrow"):   # (the head of an expander: a click on it opens the row, as the arrow does)
        tail += '<span class="adw-btn adw-opens">%s</span>' % esc(r["opens"])
    if r.get("switch"):
        tail += switch(r["switch"], ctx, r["title"])
    if r.get("bar"):                        # how full it is, of 1, and its colour: last, so that they stand under each other
        used, level = r["bar"]
        tail += '<span class="ks-meter wide" title="%d %%"><span class="%s" style="width:%d%%"></span></span><span class="adw-value dim ks-pct">%d %%</span>' % (
            round(used * 100), esc(level), round(used * 100), round(used * 100))
    if r.get("info"):
        tail += help_mark(r["info"])
    more = menu(r["menu"], ctx, "More for %s" % r["title"]) if r.get("menu") else ""
    tail += more or ('<span class="adw-gap"></span>' if r.get("gap") else "")
    if chevron:
        tail += icon("go-next-symbolic")
    elif r.get("link") and go is not None:
        tail += icon("adw-external-link-symbolic")
    elif r.get("arrow"):
        tail += theme_icon("pan-end-symbolic", "ico sym adw-exparrow")
    if split:
        tail = '<span class="adw-pills">%s</span><span class="adw-acts">%s</span>' % (pills, tail)
    pic = ""
    if r.get("icon"):
        name, level, tip = (list(r["icon"]) + ["", ""])[:3]
        pic = '<span class="adw-ricon %s"%s>%s</span>' % (esc(level or ""), (' title="%s"' % esc(tip)) if tip else "", theme_icon(name))
    attrs = ""
    if go is not None:
        attrs = ' data-go="%s"' % esc(go["href"]) if "href" in go else ' data-go="button"'
    sub = esc(r.get("sub") or "").replace("\n", "<br>")
    if r.get("tip"):
        attrs += ' title="%s"' % esc(r["tip"])
    if r.get("anchor"):                     # (an address leads to it: /help#about)
        attrs += ' id="%s"' % esc(r["anchor"])
    if r.get("copy") and r.get("value") is None:
        sub = '<span class="sel">%s</span>' % sub
    return ('<div class="adw-row%s%s%s"%s>%s%s<span class="adw-rt"><span class="title"%s>%s</span>%s</span>%s</div>' % (
        " activatable" if go is not None or r.get("arrow") else "", " even" if r.get("gap") or r.get("menu") else "",
        " property" if r.get("property") else "", attrs, dot(r["dot"]) if r.get("dot") else "", pic, " data-password" if r.get("password") else "", esc(r["title"]),
        ('<span class="subtitle">%s</span>' % sub) if sub else "", ('<span class="adw-rs">%s</span>' % tail) if tail else ""))


def refused(ctx, do):
    """Is this left out because the role of who looks may not do it (and not because the page has no way for it)?"""
    return do in (getattr(ctx.act, "refused", None) or {})


TAG = r"""(?:[^>"']|"[^"]*"|'[^']*')*"""
FORM = re.compile(r"<form\b(%s)>(.*?)</form>" % TAG, re.S)
LINK = re.compile(r"<a\b(%s)>(.*?)</a>" % TAG, re.S)
FIELD = re.compile(r"<(?:input|button)\b(%s)>" % TAG, re.S)


def _attr(tag, name):
    m = re.search(r"""(?:^|\s)%s=(?:"([^"]*)"|'([^']*)')""" % name, tag)
    return html.unescape(m.group(1) if m.group(1) is not None else m.group(2)) if m else ""


def only(text, may):
    """A page without the forms and links its reader's role may not use. `may(method, url, fields)`. For the page's own
    templates; what kiwiserver.ui says is left out where it is drawn (ctx.act). A button goes, a link in a text stays as text."""
    def form(m):
        fields = {}
        for f in FIELD.findall(m.group(2)):
            if _attr(f, "name") and _attr(f, "type") not in ("checkbox", "radio"):
                fields.setdefault(_attr(f, "name"), _attr(f, "value"))
        return m.group(0) if may((_attr(m.group(1), "method") or "get").upper(), _attr(m.group(1), "action"), fields) else ""

    def link(m):
        if may("GET", _attr(m.group(1), "href"), {}):
            return m.group(0)
        cls = _attr(m.group(1), "class")
        if {"btn", "adw-btn", "mi", "nav"} & set(cls.split()):
            return ""
        return '<span class="%s">%s</span>' % (esc(cls), m.group(2)) if cls else m.group(2)
    return LINK.sub(link, FORM.sub(form, text))


def switch(s, ctx, title):
    """A GtkSwitch: a form whose button looks like the switch and turns it (its `do` says to on or off)."""
    a = ctx.act(s["do"], title)
    if a is None and refused(ctx, s["do"]):         # (how it is, for who may not turn it)
        return '<span class="adw-value dim">%s</span>' % ("On" if s.get("on") else "Off")
    if a is None or "post" not in a:
        return ""
    on = bool(s.get("on"))
    return posted(a, asks(s.get("ask"), a.get("confirm") or "", title), '<button class="adw-switch%s" role="switch" aria-checked="%s" '
                  'aria-label="%s" title="%s"><span></span></button>' % (
                      " on" if on else "", "true" if on else "false", esc(s.get("tip") or title), esc(s.get("tip") or title)), ctx)


def spark(bars):
    """The last 90 days of a service, a bar a day (the status page's): full where it answered, lower where it did not."""
    out = []
    for b in bars:
        pct = b.get("pct")
        level = ui.bar_level(pct)
        out.append('<span class="%s" style="height:%d%%" title="%s: %s"></span>' % (
            level, 100 if pct is None or pct >= 99.9 else max(pct, 25), esc(b.get("day") or ""),
            "not checked" if pct is None else "%.1f %% available" % pct))
    return '<span class="ks-spark">%s</span>' % "".join(out)


def search(f, ctx):
    """A list's search (kiwiserver.ui.long_lists; a table's filter): what is typed is asked of the server, Enter or not (LIST_JS).
    Inside another form (Access rules) its form goes after that one, as posted()'s."""
    keep = "".join('<input type="hidden" name="%s" value="%s">' % (esc(k), esc(v)) for k, v in sorted((f.get("keep") or {}).items()))
    outside = getattr(ctx, "outside", None)
    ident = "xf%d" % len(outside) if outside is not None else ""
    entry = '%s<input type="search" name="%s" value="%s" placeholder="%s" aria-label="%s"%s%s>' % (
        theme_icon("system-search-symbolic"), esc(f.get("name") or "q"), esc(f["q"]), esc(f.get("placeholder") or "Search"),
        esc(f.get("label") or "Filter"), " autofocus" if f["q"] else "", ' form="%s"' % ident if ident else "")
    if ident:
        outside.append('<form id="%s" method="get" action="%s" role="search">%s</form>' % (ident, esc(f["go"]), keep))
        return '<div class="adw-filter">%s</div>' % entry
    return '<form class="adw-filter" method="get" action="%s" role="search">%s%s</form>' % (esc(f["go"]), keep, entry)


def listed(p):
    """The mark of a long list's rows, by which LIST_JS puts the next ones in their place; "" for any other list."""
    return ' data-list="%s"' % esc(p["long"]["key"]) if p.get("long") else ""


def group(p, ctx):
    """AdwPreferencesGroup: its title, its description, and on the title's line its ⓘ and small flat buttons (Kiwi
    Server's header); then its rows in a boxed list."""
    head = ""
    heads = "".join(control(b, ctx, "adw-btn adw-hbtn") for b in p.get("buttons") or [])
    if p.get("title") or p.get("desc") or p.get("info") or heads or p.get("menu"):
        suffix = (help_mark(p["info"], p.get("link") or "") if p.get("info") else "") + heads + (
            menu(p["menu"], ctx, "More for %s" % (p.get("title") or "this")) if p.get("menu") else "")
        head = '<div class="adw-gh"><div class="adw-gl">%s%s</div>%s</div>' % (
            ('<h2 class="heading">%s</h2>' % esc(p["title"])) if p.get("title") else "",
            ('<p class="adw-desc dim">%s</p>' % esc(p["desc"])) if p.get("desc") else "",
            ('<div class="adw-hs">%s</div>' % suffix) if suffix else "")
    find = search(p["long"]["search"], ctx) if (p.get("long") or {}).get("search") else ""
    rows = "".join(row(r, ctx) for r in p["rows"])
    if not rows and p["rows"] and all(r.get("act") for r in p["rows"]):
        return ""
    rows = '%s<div class="boxed-list"%s>%s</div>' % (find, listed(p), rows) if rows else ""
    anchor = (' id="%s"' % esc(p["key"].replace(":", "-"))) if p.get("key") else ""      # (an address leads to it: /access#tor)
    if p.get("fold"):                   # (Kiwi Server: a toggle in the heading hides the list; the heading stays)
        return ('<details class="adw-group adw-gfold"%s><summary>%s%s</summary>%s</details>' % (
            anchor, head, theme_icon("pan-end-symbolic", "ico sym adw-exparrow"), rows))
    return '<section class="adw-group"%s>%s%s</section>' % (anchor, head, rows)


def tiles(p, ctx):
    if p.get("chips"):
        return chips(p, ctx)
    out = []
    for t in p["tiles"]:
        a = ctx.act(t["go"], t["label"]) if t.get("go") else None
        inner = '<b class="adw-tv%s">%s</b><span class="caption dim">%s</span>' % (
            (" " + t["level"]) if t.get("level") else "", esc(t["value"]), esc(t["label"]))
        if a and "href" in a:
            out.append('<a class="adw-tile card%s" href="%s" title="%s"%s>%s</a>' % (
                " on" if t.get("on") else "", esc(a["href"]), esc(t.get("tip") or ""), ' aria-current="true"' if t.get("on") else "", inner))
        else:
            out.append('<div class="adw-tile card">%s</div>' % inner)
    return '<div class="adw-tiles" style="--most:%d">%s</div>' % (p.get("most") or 4, "".join(out))


def chips(p, ctx):
    """The tiles as a line of chips (Overview, 521 B1): the number bold, its words beside it, each leading where it comes
    from; they wrap on a phone."""
    out = []
    for t in p["tiles"]:
        a = ctx.act(t["go"], t["label"]) if t.get("go") else None
        inner = '<b class="adw-tv%s">%s</b><span>%s</span>' % ((" " + t["level"]) if t.get("level") else "", esc(t["value"]), esc(t["label"]))
        if a and "href" in a:
            out.append('<a class="adw-chip" href="%s" title="%s">%s</a>' % (esc(a["href"]), esc(t.get("tip") or ""), inner))
        else:
            out.append('<span class="adw-chip">%s</span>' % inner)
    return '<div class="adw-chips">%s</div>' % "".join(out)


def bar(b):
    """The bar of a running job (ui.applying): what runs, how far, what failed, Open job; a failed one red. Under the
    header bar of every place; BAR_JS follows it."""
    if not b:
        return ""
    words = [x for x in (b.get("count"), b.get("failed")) if x]
    said = '<b>%s</b>%s' % (esc(b["title"]), "".join(
        ' · <span%s>%s</span>' % (' class="f"' if x == b.get("failed") else "", esc(x)) for x in words))
    mark = '<span class="adw-spin" aria-hidden="true"></span>' if b["level"] == "run" else '<b class="adw-bang" aria-hidden="true">!</b>'
    fill = ('<span class="adw-fill" style="width:%d%%"></span>' % round(100 * b["fraction"])) if b.get("fraction") is not None else ""
    return ('<div class="adw-jobbar %s" id="kiwi-bar" role="status" data-level="%s" data-job="%s">%s<span class="adw-bt">%s</span>'
            '<a class="adw-btn pill" href="%s">%s</a>%s</div>' % (
                esc(b["level"]), esc(b["level"]), esc(b.get("job") or ""), mark, said, esc(b["go"]), esc(b["button"]), fill))


# the bar's script, once per page (outside what a page's live update replaces): while a job runs it asks /api/applying
# every 3 s and puts the answer in place; when the job ended well the bar goes and a toast says so for 4 s; a failed one
# stays until its job is opened (remembered in this browser); a job's own page needs no bar
BAR_JS = """<script>(function(){var K='kiwi-seen-jobs',d=document;
function seen(){try{return JSON.parse(localStorage.getItem(K)||'[]')}catch(x){return[]}}
var m=location.pathname.split('/');if(m[1]=='jobs'&&m[2]){var s=seen();if(s.indexOf(m[2])<0){s.push(m[2]);try{localStorage.setItem(K,JSON.stringify(s.slice(-50)))}catch(x){}}}
function own(){var b=d.getElementById('kiwi-bar');if(b&&b.dataset.level=='bad'&&seen().indexOf(b.dataset.job)>=0)b.remove();return d.getElementById('kiwi-bar')}
function toast(t){var o=d.getElementById('kiwi-toast');if(!o){o=d.createElement('div');o.id='kiwi-toast';o.className='adw-toast';o.setAttribute('role','status');d.body.appendChild(o)}
o.textContent=t;o.hidden=false;clearTimeout(o._t);o._t=setTimeout(function(){o.hidden=true},4000)}
var busy=false;function ask(){var b=own();if(!b||b.dataset.level!='run'||busy||d.hidden)return;busy=true;
fetch('/api/applying?job='+encodeURIComponent(b.dataset.job||''),{cache:'no-store',credentials:'same-origin'}).then(function(r){if(!r.ok)throw 0;return r.json()}).then(function(a){
var now=d.getElementById('kiwi-bar');if(!now)return;if(a.html){var t=d.createElement('div');t.innerHTML=a.html;now.replaceWith(t.firstChild);own()}else now.remove();if(a.toast)toast(a.toast)
}).catch(function(){}).then(function(){busy=false})}
own();setInterval(ask,3000)})()</script>"""


def _menu_entries(entries, ctx):
    return [e for e in entries if ctx.act(e["do"], e["label"]) is not None]


def _ticked(b, css, more=""):
    """A button for the ticked machines, in sight or in the bar's ⋮: it sends the table's form. What Reboot and Power on
    ask names the ticked machines: TABLE_JS writes it from these words (power.several, ui.power_on_ask)."""
    words = {"ticked:reboot": [power.ONE, power.EACH, power.WAITS, power.CONTROL, ui.UNLOCK_TOO],
             "ticked:wake": [ui.POWER_ON_BODY, ui.UNLOCK_TOO, ui.POWER_ON_NONE, ui.POWER_ON_ALREADY]}.get(b["do"])
    inner = esc(b["label"]) if css != "mi" else '<span><b>%s</b><small hidden></small></span>' % esc(b["label"])
    return '<button class="%s" form="mt" name="action" value="%s" title="%s"%s%s%s>%s</button>' % (
        css, esc(b["do"].split(":", 1)[1]), esc(b.get("tip") or ""), more, asks(b.get("ask")),
        ' data-several="%s"' % esc(_js(words)) if words else "", inner)


def table(p, ctx):
    """The Machines table (kiwiserver.ui.machines) as Kiwi Server's: the counts as toggle buttons, the filter with
    the buttons for every machine and their ⋮, the bar for the ticked ones, then a fold per site with its boxed list,
    every row a grid of the same columns (Kiwi Server's size groups)."""
    counts = "".join('<a class="adw-btn ks-count %s%s" href="%s" title="%s"%s>%s</a>' % (
        esc(c["level"]), " on" if c["on"] else "", esc((ctx.act(c["go"]) or {}).get("href") or c["go"]), esc(c["tip"]),
        ' aria-pressed="true"' if c["on"] else "", esc(c["label"])) for c in p["counts"])
    f = p["filter"]
    buttons = "".join(control(dict(b), ctx, "adw-btn adw-wide" if b.get("narrow") == "menu" else "adw-btn").replace(
        "<a ", '<a title="%s" ' % esc(b["tip"]), 1) if b.get("tip") else control(b, ctx) for b in p["buttons"])
    narrow = [{"label": b["label"], "line": b.get("tip") or "", "do": b["do"], "narrow": True}
              for b in p["buttons"] if b.get("narrow") == "menu"]
    more = menu(_menu_entries(narrow + p["menu"], ctx), ctx, "For every machine")
    line = '<div class="adw-mline">%s%s%s</div>' % (search(dict(f, go="/machines", label="Filter the machines"), ctx), buttons, more)
    bar = p["bar"]
    many, desks = ([b for b in (bar or {}).get(k) or [] if not (ctx.act(b["do"], b["label"]) is None and refused(ctx, b["do"]))] for k in ("machines", "desktops"))
    # (GNOME HIG's selection mode, the UX review of 8 Dec 2026: the bar comes up at the foot when something is ticked)
    # one button in sight, the others in the ⋮ beside it (backlog 575); which one: ui.ticked_first, TABLE_JS alike
    bar_html = ('<div class="adw-mbar" hidden><span id="mn" class="dim" data-hint="%s">%s</span><span id="mbf">%s</span>'
                '<details class="pm adw-menu" id="mbx"><summary class="adw-btn flat circular" title="%s" aria-label="%s">%s</summary>'
                '<div class="pop" role="menu"><span id="mbm">%s</span><hr hidden><span id="mbd" hidden>%s</span></div></details></div>' % (
                    esc(bar["hint"]), esc(bar["hint"]),
                    "".join(_ticked(b, "adw-btn suggested", " hidden") for b in many + desks if b["do"] in ("ticked:wake", "ticked:apply", "ticked:desk-update")),
                    esc(bar["more"]), esc(bar["more"]), icon("view-more-symbolic"),
                    "".join(_ticked(b, "mi", ' role="menuitem"') for b in many),
                    "".join(_ticked(b, "mi", ' role="menuitem"') for b in desks))) if many or desks else ""
    hide = " ".join("hide-%s-%s" % (w, k) for w, keys in p["hide"].items() for k in keys)
    sites = []
    for g in p["groups"]:
        state = '<span class="caption ok-t">all OK</span>' if g["fine"] else "".join(
            '<span class="caption %s">%s%s</span>' % ({"ok": "ok-t", "warn": "warn-t", "bad": "bad-t"}.get(lv, "dim"), "· " if i else "", esc(w))
            for i, (w, lv) in enumerate(g["counts"]))
        ticks = bool(g["machines"] and many or g["desktops"] and desks)
        head = '<div class="adw-tr adw-thead">%s</div>' % "".join(
            ('<label class="c-tick"><input type="checkbox" aria-label="Tick all of %s"%s onclick="mtall(this)"></label>' % (
                esc(g["title"]), "" if ticks else " disabled")) if k == "tick" else
            # (the load's three bars, each under its word: ui.LOAD_HEADS)
            '<span class="c-use"%s>%s</span>' % ((' title="%s"' % esc(tip)) if tip else "", "".join(
                '<span class="ks-mh">%s</span>' % esc(w) for w in ui.LOAD_HEADS)) if k == "use" else
            '<span class="c-%s"%s>%s</span>' % (k, (' title="%s"' % esc(tip)) if tip else "", esc(h)) for k, h, tip in p["cols"])
        rows = []
        for r in g["rows"]:
            a = ctx.act(r["go"], r["name"]) or {}
            tick = ('<input type="checkbox" name="%s" value="%s" aria-label="Tick %s" onclick="mtn()"%s%s%s>' % (
                "desk" if r.get("desk") else "host", esc(r["name"]), esc(r["name"]), (" data-waits" if r.get("waits") else "") + (" data-too" if r.get("too") else ""),
                (" data-control" if r.get("control") else "") + (" data-away" if r.get("away") else "") + (" data-wakes" if r.get("wakes") else "")
                + (' data-why="%s"' % esc(_js(dict(r["why"], go=(ctx.act(r["why"]["go"], "") or {}).get("href") or "" if r["why"]["go"] else ""))) if r.get("why") else ""),
                "" if r["tick"] and (desks if r.get("desk") else many) else " disabled"))
            who = '<span class="c-name"><span class="n1"><a class="heading" href="%s">%s</a>%s</span><span class="caption dim">%s</span></span>' % (
                esc(a.get("href") or "#"), esc(r["name"]), ('<span class="caption dim">%s</span>' % esc(" · ".join(r["tags"]))) if r["tags"] else "",
                esc(r["sub"]))
            words, level, tip = r["state"]
            cells = ['<label class="c-tick">%s</label>' % tick, who,
                     '<span class="c-state"><span class="ks-pill %s"%s>%s</span>%s</span>' % (
                         esc(level), (' title="%s"' % esc(tip)) if tip else "", esc(words), _why(r.get("why"), ctx))]
            if r.get("desk"):
                cells += ['<span class="c-parts caption"%s>%s</span>' % ((' title="%s"' % esc(r["system"][1])) if r["system"][1] else "", esc(r["system"][0])),
                          '<span class="c-use"></span>', '<span class="c-backup"></span>', '<span class="c-applied"></span>']
            else:
                chips, extra, titles = r["parts"]
                # (its apps lead to where they are set, its Settings tab's Apps: 514 step 2)
                to = (ctx.act(r["parts_go"], "Apps") or {}).get("href") if r.get("parts_go") else None
                cells.append('<%s class="c-parts"%s%s>%s%s</%s>' % ("a" if to else "span", (' href="%s"' % esc(to)) if to else "",
                                                                     (' title="%s"' % esc(titles)) if titles else "",
                                                                       "".join('<span class="ks-part">%s</span>' % esc(x) for x in chips)
                                                                       or '<span class="caption dim">–</span>',
                                                                       ('<span class="ks-part more">+%d</span>' % extra) if extra else "",
                                                                       "a" if to else "span"))
                cells.append('<span class="c-use">%s</span>' % ("".join(
                    ('<span class="ks-meter" title="%s %d %%"><span class="%s" style="width:%d%%"></span></span>' % (
                        esc(label), used * 100, "bad" if used > .95 else "warn" if used > .85 else "ok", round(used * 100)))
                    if used is not None else '<span class="ks-meter" title="%s: not reported"></span>' % esc(label)
                    for label, used in r["use"]) or '<span class="caption dim">–</span>'))
                cells.append('<span class="c-backup caption%s">%s</span>' % ({"warn": " warning", "bad": " error"}.get(r["backup"][1], " dim"),
                                                                            esc(r["backup"][0])))
                cells.append('<span class="c-applied caption dim">%s</span>' % esc(r["applied"]))
                if r.get("load"):       # (its load as words, a line under its name and state where the load's column is left out)
                    cells.append('<span class="caption dim c-load">%s</span>' % esc(r["load"]))
            rows.append('<div class="adw-tr"%s%s>%s</div>' % ((' data-go="%s"' % esc(a["href"])) if a.get("href") else "",
                                                              (' title="%s"' % esc(r["tip"])) if r.get("tip") else "", "".join(cells)))
        sites.append('<details class="adw-fold adw-site" open><summary>%s<span class="heading">%s</span><span class="caption dim">(%d)</span>%s</summary>'
                     '<div class="boxed-list adw-table">%s%s</div></details>' % (theme_icon("pan-end-symbolic", "ico sym arrow"), esc(g["title"]), g["n"],
                                                                                 state, head, "".join(rows)))
    empty = ('<p class="caption dim adw-empty">%s</p>' % esc(p["empty"])) if p["empty"] else ""
    return ('<div class="adw-mtop"><div class="adw-counts">%s</div>%s</div>'
            '<form id="mt" class="adw-col adw-mt %s" method="post" action="/run-many">%s%s%s</form>%s%s' % (
                counts, line, hide, ctx.tok, long_rows(p, "".join(sites), ctx), bar_html, empty, TABLE_JS))


def long_rows(p, rows, ctx):
    """A table's rows; of a long one with the mark LIST_JS knows them by, and Show 50 more under them."""
    if not p.get("long"):
        return rows
    return '<div class="adw-long"%s>%s%s</div>' % (listed(p), rows, '<div class="boxed-list">%s</div>' % row(p["more"], ctx) if p.get("more") else "")


def _why(why, ctx):
    """Why Power on cannot wake a machine that is away: a badge below its state, the whole of it when pointed at; it leads to where that
    is set. Not the colour of a warning: the machine is not one."""
    if not why:
        return ""
    to = (ctx.act(why["go"], why["line"]) or {}).get("href") if why["go"] else ""
    return ('<a class="ks-pill acc" href="%s" title="%s" aria-label="%s">%s</a>' % (esc(to), esc(why["line"]), esc(why["line"]), esc(why["badge"])) if to else
            '<span class="ks-pill acc" title="%s">%s</span>' % (esc(why["line"]), esc(why["badge"])))


def grid(p, ctx):
    """A table of kiwiserver.ui whose rows say their cells (Devices, Desktops): a group's heading with its ⓘ and its small
    flat buttons, the counts as toggle buttons, the filter's line with the other buttons, then a boxed list (a fold per
    group where they have titles) of rows on one grid: the same columns, Kiwi Server's size groups."""
    ident = "tbl-" + esc(p.get("mark") or "t")
    cols = [c for c in p["cols"]]
    flat = [b for b in p.get("buttons") or [] if b.get("style") == "flat"]
    others = [b for b in p.get("buttons") or [] if b.get("style") != "flat"]
    heads = "".join(control(b, ctx, "adw-btn adw-hbtn") for b in flat)
    suffix = (help_mark(p["info"], p.get("link") or "") if p.get("info") else "") + heads
    out = ['<div class="adw-gh"><div class="adw-gl"><h2 class="heading">%s</h2></div>%s</div>' % (
        esc(p.get("title") or ""), ('<div class="adw-hs">%s</div>' % suffix) if suffix else "")] if p.get("title") or suffix else []
    if p.get("counts"):
        out.append('<div class="adw-counts">%s</div>' % "".join('<a class="adw-btn ks-count %s%s" href="%s" title="%s"%s>%s</a>' % (
            esc(c["level"]), " on" if c["on"] else "", esc((ctx.act(c["go"]) or {}).get("href") or c["go"]), esc(c["tip"]),
            ' aria-pressed="true"' if c["on"] else "", esc(c["label"])) for c in p["counts"]))
    f, buttons = p.get("filter"), "".join(control(b, ctx) for b in others)
    if f or buttons:
        out.append('<div class="adw-mline">%s%s</div>' % (
            search(f, ctx) if f else '<span class="adw-fill"></span>',
            buttons))
    head = '<div class="adw-tr adw-thead">%s</div>' % "".join(
        '<span class="c-%s"%s>%s</span>' % (esc(k), (' title="%s"' % esc(tip)) if tip else "", esc(h)) for k, h, tip in cols)
    folds = []
    for g in p["groups"]:
        rows = []
        for r in g["rows"]:
            a = ctx.act(r["go"], r["name"]) or {} if r.get("go") else {}
            cells = []
            for k, _h, _tip in cols:
                if k == "name":
                    name = ('<a class="heading" href="%s">%s</a>' % (esc(a["href"]), esc(r["name"])) if a.get("href")
                            else '<span class="heading">%s</span>' % esc(r["name"]))
                    cells.append('<span class="c-name"><span class="n1">%s%s</span>%s</span>' % (
                        name, ('<span class="caption dim">%s</span>' % esc(" · ".join(r["tags"]))) if r.get("tags") else "",
                        ('<span class="caption dim">%s</span>' % esc(r["sub"])) if r.get("sub") else ""))
                elif k == "menu":
                    cells.append('<span class="c-menu">%s</span>' % (menu(r.get("menu") or [], ctx, "More for %s" % r["name"]) or ""))
                else:
                    c = r["cells"].get(k) or {"text": "–", "dim": True}
                    tip = (' title="%s"' % esc(c["tip"])) if c.get("tip") else ""
                    if c.get("pill"):
                        cells.append('<span class="c-%s"><span class="ks-pill %s"%s>%s</span></span>' % (esc(k), esc(c["pill"]), tip, esc(c["text"])))
                    else:
                        cells.append('<span class="c-%s caption%s%s"%s>%s</span>' % (
                            esc(k), " dim" if c.get("dim") else "", " mono" if c.get("mono") else "", tip, esc(c["text"])))
            mark = r.get("mark") or ("", "")
            rows.append('<div class="adw-tr"%s data-%s="%s">%s</div>' % ((' data-go="%s"' % esc(a["href"])) if a.get("href") else "",
                                                                     esc(mark[0] or "row"), esc(mark[1]), "".join(cells)))
        lst = '<div class="boxed-list adw-table">%s%s</div>' % (head, "".join(rows))
        if g.get("title"):
            folds.append('<details class="adw-fold adw-site" open><summary>%s<span class="heading">%s</span><span class="caption dim">(%d)</span>'
                       '</summary>%s</details>' % (theme_icon("pan-end-symbolic", "ico sym arrow"), esc(g["title"]), g["n"], lst))
        else:
            folds.append(lst)
    out.append(long_rows(p, "".join(folds), ctx))
    if p.get("empty"):
        out.append('<p class="caption dim adw-empty">%s</p>' % esc(p["empty"]))
    widths = list(p.get("widths") or [])

    def template(hidden, phone=False):
        return " ".join(fits(k, w) if phone else w for (k, _h, _t), w in zip(cols, widths) if k not in hidden)

    def fits(key, width):
        """A column at a phone's width: the name keeps its least width, ⋮ is 44 px to tap, every other column gives way
        rather than pushing the row past the screen (Kiwi Server's window is never narrower than 480 px)."""
        if key == "name":
            return width if re.match(r"minmax\(\d+px", width) and not width.startswith("minmax(0") else "minmax(96px,1fr)"
        if key in ("menu", "tick"):
            return "44px"
        m = re.match(r"(?:minmax\(\w+,\s*)?(\d+px)\)?$", width)
        return "minmax(0,%s)" % m.group(1) if m else width
    medium, narrow = p.get("hide", {}).get("medium") or (), p.get("hide", {}).get("narrow") or ()
    style = ("#%s .adw-tr{grid-template-columns:%s}@media (max-width:1150px){#%s .adw-tr{grid-template-columns:%s}%s}"
             "@media (max-width:760px){#%s .adw-tr{grid-template-columns:%s}%s}" % (
                 ident, template(()), ident, template(medium), "".join("#%s .c-%s{display:none}" % (ident, k) for k in medium),
                 ident, template(narrow, True), "".join("#%s .c-%s{display:none}" % (ident, k) for k in narrow)))
    return '<section class="adw-group adw-grid" id="%s">%s<style>%s</style></section>' % (ident, "".join(out), style)


def form(p, ctx):
    """A form of kiwiserver.ui: its heading as a group's, its fields as AdwEntryRows (the label small above what is
    typed), a choice as a combo row, a tick as a switch row; its button under them."""
    a = ctx.act(p["do"], p.get("title") or "")
    if a is None or not ("post" in a or "get" in a):
        return ""
    suffix = help_mark(p["info"], p.get("link") or "") if p.get("info") else ""
    said = '<p class="adw-desc dim">%s</p>' % esc(p["desc"]) if p.get("desc") else ""
    head = '<div class="adw-gh"><div class="adw-gl"><h2 class="heading">%s</h2>%s</div>%s</div>' % (
        esc(p.get("title") or ""), said, ('<div class="adw-hs">%s</div>' % suffix) if suffix else "") if p.get("title") or suffix else ""
    rows = []
    # a tick that goes with another one (`with`): on whenever that one is, in the browser; the server does the same
    needs = {f["with"]: f["name"] for f in p["fields"] if f.get("with")}
    for f in p["fields"]:
        kind = f.get("kind")
        if kind == "text":
            rows.append('<label class="adw-row adw-entry adw-text"><span class="adw-elabel">%s</span><textarea name="%s" rows="6" '
                        'spellcheck="false" placeholder="%s"%s>%s</textarea></label>' % (
                            esc(f["label"]), esc(f["name"]), esc(f.get("hint") or ""), " required" if f.get("required") else "",
                            esc(f.get("value") or "")))
        elif kind == "choice":
            rows.append('<label class="adw-row adw-set"><span class="adw-rt"><span class="title">%s</span></span><span class="adw-rs">'
                        '<select class="adw-combo" name="%s">%s</select></span></label>' % (esc(f["label"]), esc(f["name"]), "".join(
                            '<option value="%s"%s>%s</option>' % (esc(v), " selected" if str(v) == str(f.get("value") or "") else "", esc(lb))
                            for v, lb in f.get("options") or [])))
        elif kind == "check":
            tie = ""
            if f.get("with"):
                tie = ' onchange="var o=this.form.elements[%s];if(o&amp;&amp;o.checked)this.checked=true"' % esc(_js(f["with"]))
            elif f["name"] in needs:
                tie = ' onchange="var t=this.form.elements[%s];if(t&amp;&amp;this.checked)t.checked=true"' % esc(_js(needs[f["name"]]))
            rows.append('<label class="adw-row adw-set"><span class="adw-rt"><span class="title">%s</span>%s</span><span class="adw-rs">'
                        '<input class="adw-sw" type="checkbox" role="switch" name="%s" value="1"%s%s%s></span></label>' % (
                            esc(f["label"]), ('<span class="subtitle">%s</span>' % esc(f["hint"])) if f.get("hint") else "", esc(f["name"]),
                            " checked" if f.get("value") else "", " required" if f.get("required") else "", tie))
        elif kind == "password":        # (AdwPasswordEntryRow: nothing typed comes back into the page)
            rows.append('<label class="adw-row adw-entry"><span class="adw-elabel">%s</span><input type="password" name="%s" '
                        'autocomplete="%s"%s%s%s></label>' % (
                            esc(f["label"]), esc(f["name"]), esc(f.get("autocomplete") or "new-password"),
                            (' placeholder="%s"' % esc(f["hint"])) if f.get("hint") else "",
                            (' minlength="%d"' % int(f["minlength"])) if f.get("minlength") else "", " required" if f.get("required") else ""))
        else:
            rows.append('<label class="adw-row adw-entry"><span class="adw-elabel">%s</span><input name="%s" placeholder="%s" value="%s"%s%s%s></label>' % (
                esc(f["label"]), esc(f["name"]), esc(f.get("hint") or ""), esc(f.get("value") or ""),
                (' pattern="%s"' % esc(f["pattern"])) if f.get("pattern") else "", ' inputmode="numeric"' if f.get("number") else "",
                " required" if f.get("required") else ""))
    b = p.get("submit") or {"label": "Save", "style": "suggested"}
    method, action = ("get", a["get"]) if "get" in a else ("post", a["post"])
    # a text a file holds (another network's link file): Kiwi Server's Open…, read into the field here, in the browser
    opens = "".join(' <label class="adw-btn pill">Open…<input type="file" accept="%s" hidden '
                    'onchange="var f=this.files[0],t=this.form.elements[%s];if(f)f.text().then(function(x){t.value=x})"></label>'
                    % (esc(f.get("accept") or ".yaml,.yml,.txt,text/plain"), esc(_js(f["name"])))
                    for f in p["fields"] if f.get("kind") == "text" and f.get("file"))
    # (a button whose `ask` says what follows: the page's alert dialog first, as Kiwi Server's)
    return ('<section class="adw-group"%s><form class="adw-form" method="%s" action="%s"%s>%s%s%s%s'
            '<div><button class="adw-btn pill%s">%s</button>%s</div></form></section>' % (
                (' id="%s"' % esc(p["key"])) if p.get("key") else "", method, esc(action), asks(b.get("ask"), label=b["label"]),
                ctx.tok if method == "post" else "",
                "".join('<input type="hidden" name="%s" value="%s">' % (esc(k), esc(v)) for k, v in a.get("fields", {}).items()),
                head, '<div class="boxed-list">%s</div>' % "".join(rows) if rows else "", " " + b["style"] if b.get("style") in ("suggested", "destructive") else "", esc(b["label"]), opens))


# ---- Settings (ui.settings): Kiwi Server's list of sections beside the section one looks at, in one form ----
def setting(r, ctx):
    """A setting as Kiwi Server draws it: an entry row (the label small above what is typed, the inherited value as the
    hint), a switch row, a combo row, a row that opens to a text box; its ⓘ, and what is wrong with it under it."""
    f = r["field"]
    name = f.get("post") or "f:" + f["name"]        # (Settings' fields are sent as f:NAME; a sheet's by their own names)
    if f["kind"] == "hidden":
        return '<input type="hidden" name="%s" value="%s">' % (esc(name), esc(f["value"]))
    tail = help_mark(f["help"], f.get("doc") or "") if f.get("help") else ""
    tail += "".join(control(b, ctx, "adw-btn" if b.get("style") else "adw-btn flat") for b in r.get("buttons") or [])
    if f.get("set") and not f.get("secret") and getattr(ctx, "here", None):
        tail = pill("set here", "dim") + tail
    error = ('<span class="subtitle error">%s</span>' % esc(f["error"])) if f.get("error") else ""
    if r.get("sub") and f["kind"] in ("switch", "choice"):        # (AdwSwitchRow's and AdwComboRow's subtitle)
        error = '<span class="subtitle">%s</span>' % esc(r["sub"]).replace("\n", "<br>") + error
    mark = ' id="f-%s"' % esc(f["name"])
    if f.get("when"):
        mark += ' hidden data-when="%s"' % esc(f["when"])
    if f["kind"] in ("entry", "password"):
        extra = ' type="password" autocomplete="new-password"' if f["kind"] == "password" else (
            ' inputmode="numeric"' if f["type"] == "int" else "")
        extra += "".join(' %s="%s"' % (k, esc(v)) for k, v in (("pattern", f.get("pattern")), ("maxlength", f.get("most"))) if v) + (
            " required" if f.get("required") else "")
        if f.get("when"):
            extra += " disabled"
        if f.get("suggestions"):
            extra += ' list="s-%s"' % esc(f["name"])
            tail += '<datalist id="s-%s">%s</datalist>' % (esc(f["name"]), "".join('<option value="%s">' % esc(x) for x in f["suggestions"]))
        clear = ('<label class="adw-check"><input type="checkbox" name="clear:%s" value="1"> Remove it</label>' % esc(f["name"])
                 if f["kind"] == "password" and f.get("set") else "")
        # (empty and not being typed in: the title in the row and the inherited value as a dim hint at its end, as
        # Kiwi Server's AdwEntryRow with its hint label; typed in: the title small above the text)
        hint = ('<span class="adw-ehint caption dim">%s</span>' % esc(f["hint"])) if f["hint"] else ""
        return ('<div class="adw-row adw-entry adw-set"%s><label class="adw-rt"><span class="adw-elabel">%s</span>'
                '<input name="%s" value="%s" placeholder="%s"%s>%s</label><span class="adw-rs">%s%s%s</span></div>' % (
                    mark, esc(r["title"]), esc(name), esc(f["value"]), esc(f["hint"]) or " ", extra, error, hint, clear, tail))
    if f["kind"] == "switch":           # (Settings sends a switch turned off as "no"; a sheet's is not sent when off)
        # (one that goes with another one, ui.tied: on whenever that one is, in the browser; the server does the same)
        tie = ' onchange="var o=this.form.elements[%s];if(o&amp;&amp;o.checked)this.checked=true"' % esc(_js(f["with"])) if f.get("with") else \
            ' onchange="var t=this.form.elements[%s];if(t&amp;&amp;this.checked)t.checked=true"' % esc(_js(f["ties"])) if f.get("ties") else ""
        off = "" if f.get("post") else '<input type="hidden" name="%s" value="%s">' % (esc(name), esc(f.get("off", "no")))
        return ('<label class="adw-row adw-set"%s><span class="adw-rt"><span class="title">%s</span>%s</span><span class="adw-rs">%s'
                '%s<input class="adw-sw" type="checkbox" role="switch" name="%s" value="yes"%s%s></span></label>' % (
                    mark, esc(r["title"]), error, tail, off, esc(name), " disabled" if f.get("shut") else " checked" if f["value"] else "", tie))
    if f["kind"] == "multi":            # (a switch each, in sight, the row open: Kiwi Server's AdwExpanderRow of switches)
        said = " ".join(f["value"]) or f["hint"] or "none"
        inner = "".join('<label class="adw-row adw-set"><span class="adw-rt"><span class="title">%s</span>%s</span><span class="adw-rs">'
                        '<input class="adw-sw" type="checkbox" role="switch" name="%s" value="%s"%s></span></label>' % (
                            esc(o["label"]), ('<span class="subtitle">%s</span>' % esc(o["sub"])) if o.get("sub") else "", esc(name),
                            esc(o["value"]), " checked" if o["value"] in f["value"] else "") for o in f["options"])
        return ('<details class="adw-exp adw-set"%s open><summary><div class="adw-row activatable"><span class="adw-rt"><span class="title">%s</span>'
                '<span class="subtitle">%s</span>%s</span><span class="adw-rs">%s%s</span></div></summary><div class="adw-exp-in">'
                '<input type="hidden" name="multi:%s" value="1">%s</div></details>' % (
                    mark, esc(r["title"]), esc(said), error, tail, theme_icon("pan-end-symbolic", "ico sym adw-exparrow"),
                    esc(f["name"]), inner or '<div class="adw-row"><span class="adw-rt dim">No machine runs a Tang server yet (the tang app)</span></div>'))
    if f["kind"] == "choice":
        # (what a form's script goes by: the apps a preset ticks, whether a group opens the admin services)
        data = lambda o: "".join(' data-%s="%s"' % (k, esc(v)) for k, v in (     # noqa: E731
            ("apps", " ".join(o["apps"]) if "apps" in o else None), ("admin", int(o["admin"]) if "admin" in o else None)) if v is not None)
        opts = "".join('<option value="%s"%s%s>%s</option>' % (esc(o["value"]), data(o), " selected" if str(o["value"]) == str(f["value"]) else "",
                                                              esc(": ".join(x for x in (o["label"], o.get("sub")) if x))) for o in f["options"])
        return ('<label class="adw-row adw-set"%s><span class="adw-rt"><span class="title">%s</span>%s</span><span class="adw-rs">%s'
                '<select class="adw-combo" name="%s"%s>%s</select></span></label>' % (
                    mark, esc(r["title"]), error, tail, esc(name), " disabled" if f.get("when") else "", opts))
    hint = esc(f["hint"])                   # (a text: AdwExpanderRow with a text box inside, open where it is set)
    return ('<details class="adw-exp adw-set"%s%s><summary><div class="adw-row activatable"><span class="adw-rt"><span class="title">%s</span>%s%s</span>'
            '<span class="adw-rs">%s%s</span></div></summary><div class="adw-exp-in"><textarea name="%s" rows="%d" placeholder="%s">%s</textarea>'
            '</div></details>' % (mark, " open" if f["value"] or f.get("error") else "", esc(r["title"]),
                                  ('<span class="subtitle">%s</span>' % hint) if hint and not f["value"] else "", error, tail,
                                  theme_icon("pan-end-symbolic", "ico sym adw-exparrow"), esc(name),
                                  2 if f["type"] == "list" else 4, hint, esc(f["value"])))


def apps(p, ctx):
    """Add or remove apps: a field that finds one, then every app on offer by what it is for, each a switch row. `fold`: a
    new machine's (ui.add_machine_place), each category folded but the ones its preset ticks something in."""
    on = set(p["on"])
    name = p.get("post") or "f:" + p["name"]
    if p.get("fold"):
        out = ['<input type="hidden" name="parts_shown" value="1">']
    else:
        out = ['<section class="adw-group"><div class="adw-gh"><div class="adw-gl"><h2 class="heading">%s</h2><p class="adw-desc dim">%s</p>'
               '</div></div><input type="hidden" name="shown:%s" value="1"><input class="adw-search" type="search" placeholder="Find an app: '
               'files, photos, backup, vpn …" oninput="ksAppFind(this)"></section>' % (esc(p["title"]), esc(p["desc"]), esc(p["name"]))]
    for c in p["categories"]:
        rows = []
        for o in c["apps"]:
            bits = [o.get("help") or ""] + (["needs " + ", ".join(o["needs"])] if o.get("needs") else []) + (
                ["from the module source " + o["source"]] if o.get("source") else [])
            rows.append('<label class="adw-row adw-set" data-find="%s"><span class="adw-rt"><span class="title">%s</span>'
                        '<span class="subtitle">%s</span></span><span class="adw-rs"><span class="caption dim mono">%s</span>'
                        '<input class="adw-sw" type="checkbox" role="switch" name="%s" value="%s"%s data-module="%s"></span></label>' % (
                            esc(" ".join((o["label"], o["value"], o.get("help") or "", c["title"])).lower()), esc(o["label"]),
                            esc(" · ".join(b for b in bits if b)), esc(o["value"]), esc(name), esc(o["value"]),
                            " checked" if o["value"] in on else "", esc(o["value"])))
        if p.get("fold"):
            out.append('<details class="adw-exp"%s><summary><div class="adw-row activatable"><span class="adw-rt"><span class="title">%s</span>'
                       '</span><span class="adw-rs">%s</span></div></summary><div class="adw-exp-in">%s</div></details>' % (
                           " open" if any(o["value"] in on for o in c["apps"]) else "", esc(c["title"]),
                           theme_icon("pan-end-symbolic", "ico sym adw-exparrow"), "".join(rows)))
            continue
        out.append('<section class="adw-group adw-cat"><div class="adw-gh"><div class="adw-gl"><h2 class="heading">%s</h2></div></div>'
                   '<div class="boxed-list">%s</div></section>' % (esc(c["title"]), "".join(rows)))
    if p.get("fold"):
        return '<section class="adw-group"><div class="boxed-list">%s</div></section>%s' % ("".join(out[1:]), out[0]) + PRESET_JS
    return "".join(out)


# another preset: its apps ticked, and the categories they are in open (Kiwi Server's Add machine does the same)
PRESET_JS = """<script>(function(){var f=document.currentScript.closest('form'),p=f.elements.preset;if(!p)return;p.addEventListener('change',function(){
var on=(p.selectedOptions[0].dataset.apps||'').split(' ');f.querySelectorAll('input[data-module]').forEach(function(x){x.checked=on.indexOf(x.value)>=0});
f.querySelectorAll('details.adw-exp').forEach(function(d){if(d.querySelector('input[data-module]'))d.open=!!d.querySelector('input[data-module]:checked')})})})()</script>"""
ACCOUNT_JS = """<script>(function(){var f=document.currentScript.closest('form'),e=f.elements;
function show(){f.querySelectorAll('[data-when]').forEach(function(row){
var input=row.querySelector('input,select'),role=row.dataset.when==='new_controller';
input.disabled=row.hidden=e.person.value!=='+'||(role&&!!e.manage&&!e.manage.checked);
if(role)input.required=!row.hidden})}
f.addEventListener('change',show);f.addEventListener('reset',function(){setTimeout(show)});show()})()</script>"""


# a new device's form: Controller switched on picks a group that opens the admin services and offers only such (addone.controller_groups),
# off brings the group from before back; only for a phone that is one the admin says whether its person may change the tunnel
CONTROLLER_JS = """<script>(function(){var f=document.currentScript.closest('form'),e=f.elements,g=e.group,m=e.manage,t=e.tunnel_choice,was=null;if(!m)return;
var o=g?[].slice.call(g.options):[],ok=o.filter(function(x){return x.dataset.admin==='1'});
function show(){if(t)t.closest('.adw-row').hidden=!m.checked;if(ok.length)o.forEach(function(x){x.hidden=x.disabled=m.checked&&ok.indexOf(x)<0})}
m.addEventListener('change',function(){if(m.checked&&ok.length){was=g.value;if(ok.indexOf(g.selectedOptions[0])<0)g.value=ok[0].value}
show();if(!m.checked&&was!==null){g.value=was;was=null}});show()})()</script>"""


# (at a phone's width the sections are a list of their own: one opens its page, whose back button, or the browser's,
# returns to the list; a page that was asked for by its address or by an error opens at once)
SETTINGS_JS = """<script>var ksPhone=matchMedia('(max-width:760px)');
function ksSec(k,push){var f=document.querySelector('.adw-settings');if(!f)return;var on=null;
f.querySelectorAll('.adw-spage').forEach(function(x){var it=x.dataset.sec==k;x.hidden=!it;if(it)on=x});
f.querySelectorAll('.adw-snav a[data-sec]').forEach(function(a){a.classList.toggle('on',a.dataset.sec==k);
if(a.dataset.sec==k){var t=document.getElementById('adw-stitle');if(t)t.textContent=a.textContent}});
if(on&&push){var u=new URL(location);u.searchParams.set('section',k);u.hash='';history.replaceState(null,'',u)}return on}
function ksIn(on){var f=document.querySelector('.adw-settings');if(f)f.classList.toggle('adw-in',on)}
document.querySelectorAll('.adw-snav a[data-sec]').forEach(function(a){a.addEventListener('click',function(e){
var k=a.dataset.sec;if(!ksSec(k,!ksPhone.matches))return;e.preventDefault();
if(ksPhone.matches){ksIn(true);var u=new URL(location);u.searchParams.set('section',k);u.hash='';history.pushState({ksin:1},'',u)}window.scrollTo(0,0)})});
document.querySelectorAll('[data-sback]').forEach(function(a){a.addEventListener('click',function(e){e.preventDefault();
if(history.state&&history.state.ksin){history.back();return}ksIn(false);var u=new URL(location);u.searchParams.delete('section');
history.replaceState(null,'',u);window.scrollTo(0,0)})});
addEventListener('popstate',function(){var k=new URL(location).searchParams.get('section');ksIn(!!k);if(k)ksSec(k)});
function ksAppFind(e){var w=e.value.toLowerCase().split(/\\s+/).filter(Boolean);document.querySelectorAll('.adw-cat').forEach(function(g){var any=0;
g.querySelectorAll('[data-find]').forEach(function(r){var fit=w.every(function(x){return r.dataset.find.indexOf(x)>=0});r.hidden=!fit;any=any||fit});g.hidden=!any})}
document.querySelectorAll('input[data-module]').forEach(function(c){c.addEventListener('change',function(){
var a=document.querySelector('.adw-snav a[data-sec="mod:'+c.dataset.module+'"]');if(a)a.hidden=!c.checked})});
(function(){var h=location.hash.slice(1),e=h&&document.getElementById(h);if(!e)return;var pg=e.closest('.adw-spage');
if(pg){ksSec(pg.dataset.sec);ksIn(true)}e.querySelectorAll('details').forEach(function(d){d.open=true});if(e.tagName=='DETAILS')e.open=true;
var d=e.closest('details');if(d)d.open=true;e.scrollIntoView();e.classList.add('adw-hit')})()</script>"""


def pages(p, ctx):
    """Settings: the sections in a list (Kiwi Server's sidebar of its settings), each section's groups beside it, every
    section in one form (what is typed in one stays when another is looked at), Save and Save and apply at the foot,
    always in reach; Enter in a field is Save."""
    first = p.get("at") or next((it["key"] for it in p["items"] if it.get("key") and not it.get("off")), "")
    if not any(it.get("key") == first and not it.get("off") for it in p["items"]):
        first = next((it["key"] for it in p["items"] if it.get("key") and not it.get("off")), "")
    nav, body = [], []

    def inside():
        for it in p["items"]:
            if it.get("heading"):
                nav.append(['<h3 class="adw-shead caption-heading dim">%s</h3>' % esc(it["heading"])])
                continue
            k = it["key"]
            if not nav:
                nav.append([""])
            nav[-1].append('<a href="?section=%s" data-sec="%s"%s%s%s>%s</a>' % (
                esc(k), esc(k), ' class="on"' if k == first else "", " hidden" if it.get("off") else "",
                (' title="%s"' % esc(it["tip"])) if it.get("tip") else "", esc(it["title"])))
            inner = []
            for part in it["parts"]:
                inner.append(apps(part, ctx) if part["kind"] == "apps" else str(draw([part], ctx)))
            body.append('<div class="adw-spage adw-col" id="s-%s" data-sec="%s"%s>%s</div>' % (
                esc(k.replace(":", "-")), esc(k), "" if k == first else " hidden", "".join(inner)))
        title = next((it["title"] for it in p["items"] if it.get("key") == first), "")
        back = ('<div class="adw-sback"><a class="adw-btn flat circular" href="?" data-sback title="Back to the sections" '
                'aria-label="Back to the sections">%s</a><h2 class="heading" id="adw-stitle">%s</h2></div>' % (
                    theme_icon("go-previous-symbolic"), esc(title)))
        groups = "".join('%s<div class="adw-sgroup">%s</div>' % (g[0], "".join(g[1:])) for g in nav if len(g) > 1)
        return '<nav class="adw-snav">%s%s</nav><div class="adw-spages">%s%s</div>' % (groups, only, back, "".join(body))
    only = ""
    if p.get("only"):
        a = ctx.act(p["only"]["do"], p["only"]["label"])
        if a and "href" in a:
            only = '<a class="adw-only%s" href="%s">%s<span>%s</span></a>' % (
                " on" if p["only"]["on"] else "", esc(a["href"]), '<span class="adw-tick"></span>', esc(p["only"]["label"]))
    said = ('<p class="adw-said dim">%s</p>' % esc(p["said"])) if p.get("said") else ""
    made = form_of(p, ctx, inside, "adw-settings adw-in" if p.get("at") else "adw-settings", bool(p.get("only")))
    return (said + made + SETTINGS_JS) if made else ""


def form_of(p, ctx, inside, cls, here=False):
    """A form of setting rows (Settings, a sheet): `inside()` draws them; a button among them that posts somewhere else
    posts by a form after this one (posted(): HTML has no form in a form), so Enter in a field is the first button of
    the bar at the foot, Save; the bar's buttons say which they are by then= (Save and apply: "apply")."""
    save = ctx.act(p["buttons"][0]["do"], p["buttons"][0]["label"])
    if save is None and refused(ctx, p["buttons"][0]["do"]):     # (it is read, and nothing of it is changed)
        body = inside()
        if 'type="search"' in body:         # (a long list in it is searched all the same: each of the others is off by itself)
            body = re.sub(r'<(input|select|textarea|button)(?= )(?![^>]*(?:type="search"|name="[qn]-))', r"<\1 disabled", body)
            return '<div class="%s adw-readonly">%s</div>' % (cls, body)
        return '<fieldset class="%s adw-readonly" disabled>%s</fieldset>' % (cls, body)
    if save is None or "post" not in save:
        return ""
    ctx.outside, ctx.here = [], here
    try:
        body = inside()
        outside = "".join(ctx.outside)
    finally:
        ctx.outside, ctx.here = None, None
    hidden = "".join('<input type="hidden" name="%s" value="%s">' % (esc(k), esc(v)) for k, v in save.get("fields", {}).items())
    # (the foot as Discard / Save, 521 A: how many changes, Discard takes them back; Save is the blue one, Save and apply
    # once a setting only an apply carries out is among them: data-apply, ui.APPLY_ONLY; FOOT_JS)
    bar = '<button class="adw-btn pill" type="reset" disabled>Discard</button>' + "".join(
        '<button class="adw-btn pill%s" name="then" value="%s"%s>%s</button>' % (
            " " + b["style"] if b.get("style") in ("suggested", "destructive") else "", "apply" if b["do"].startswith("settings-apply") else "",
            ' data-blue="apply"' if b["do"].startswith("settings-apply") else ' data-blue="save"' if b.get("style") == "suggested" else "",
            esc(b["label"])) for b in p["buttons"])
    note = p.get("note", "Only what you change is saved.")
    return ('<form class="%s" method="post" action="%s" autocomplete="off"%s>%s%s%s<div class="adw-sbar" data-apply="%s"><span class="dim caption" '
            'data-note="%s">%s</span>%s</div></form>%s%s' % (cls, esc(save["post"]), asks(p["buttons"][0].get("ask"), label=p["buttons"][0]["label"]), ctx.tok, hidden, body,
                                                          esc(" ".join(".".join(k) for k in ui.APPLY_ONLY)), esc(note), esc(note),
                                                          bar, FOOT_JS, outside))


# the foot of a form of settings: how many changed (a setting counts once, a switch of several too), Discard while there
# are any; the blue button moves to Save and apply while one only an apply carries out is among them
FOOT_JS = """<script>(function(){var f=document.currentScript.previousElementSibling;while(f&&f.tagName!='FORM')f=f.previousElementSibling;
if(!f||f.dataset.foot)return;f.dataset.foot=1;var bar=f.querySelector('.adw-sbar'),note=bar.querySelector('[data-note]'),only=(bar.dataset.apply||'').split(' ').filter(Boolean);
function key(n){return n.replace(/^[a-z]+:/,'')}
function count(){var names={},late=false;f.querySelectorAll('input[name],select[name],textarea[name]').forEach(function(e){
var t=e.type;if(e.dataset.kept){names[key(e.name)]=1;return}if(t=='hidden'||t=='search'||t=='submit'||e.name=='csrf')return;var ch=(t=='checkbox'||t=='radio')?e.checked!=e.defaultChecked:
e.tagName=='SELECT'?[].some.call(e.options,function(o){return o.selected!=o.defaultSelected}):e.value!=e.defaultValue;
if(ch){var k=key(e.name);names[k]=1;if(only.some(function(p){return k==p||k.indexOf(p+'.')==0}))late=true}});
var n=Object.keys(names).length;note.textContent=n?n+(n==1?' change':' changes'):note.dataset.note;note.classList.toggle('dim',!n);
var r=bar.querySelector('[type=reset]');if(r)r.disabled=!n;var s=bar.querySelector('[data-blue=save]'),a=bar.querySelector('[data-blue=apply]');
if(s&&a){s.classList.toggle('suggested',!late);a.classList.toggle('suggested',late)}}
f.addEventListener('input',count);f.addEventListener('change',count);
f.addEventListener('reset',function(){if(f.querySelector('[data-kept]')){location.reload();return}setTimeout(function(){f.querySelectorAll('input[data-module]').forEach(function(c){c.dispatchEvent(new Event('change'))});count()})});count()})()</script>"""


# a long list's search and its Show 50 more, without the page anew: the same address is asked, and the list's rows are taken from
# the answer; ticks, open rows and settings changed but not saved stay (one that the search leaves out goes along in a hidden field)
LIST_JS = """<script>(function(){if(window.ksList)return;window.ksList=1;var asked=0,made=0,wait;
function at(path,k,v){var p=new URLSearchParams(location.pathname==path?location.search:'');['auto','answer'].forEach(function(x){p.delete(x)});
if(k.indexOf('q-')==0)p.delete('n-'+k.slice(2));if(v)p.set(k,v);else p.delete(k);var q=p.toString();return path+(q?'?'+q:'')}
function state(l){var s={open:[],ticks:[],kept:l.ksKept||{}};l.querySelectorAll('details[id][open]').forEach(function(d){s.open.push(d.id)});
l.querySelectorAll('input[name=host]:checked,input[name=desk]:checked').forEach(function(x){s.ticks.push(x.name+' '+x.value)});
if(l.closest('form.adw-sheet'))l.querySelectorAll('input[name],select[name],textarea[name]').forEach(function(e){if(e.type=='hidden')return;var b=e.type=='checkbox';
var was=e.tagName=='SELECT'?[].filter.call(e.options,function(o){return o.defaultSelected})[0]:0;
if(b?e.checked!=e.defaultChecked:e.tagName=='SELECT'?!(was&&was.selected):e.value!=e.defaultValue)s.kept[e.name]={on:!b||e.checked,value:e.value};else delete s.kept[e.name]});return s}
function put(l,s){l.ksKept=s.kept;s.open.forEach(function(i){var d=document.getElementById(i);if(d)d.open=true});
l.querySelectorAll('input[name=host],input[name=desk]').forEach(function(x){if(s.ticks.indexOf(x.name+' '+x.value)>=0)x.checked=true});
Object.keys(s.kept).forEach(function(n){var k=s.kept[n],e=[].filter.call(l.querySelectorAll('[name]'),function(x){return x.name==n}),v=e.filter(function(x){return x.type!='hidden'})[0];
if(v){if(v.type=='checkbox')v.checked=k.on;else v.value=k.value;return}e.forEach(function(x){x.remove()});
var h=document.createElement('input');h.type='hidden';h.name=n;h.value=k.value;h.dataset.kept='1';h.disabled=!k.on;l.appendChild(h)});
if(window.mtn&&document.getElementById('mt'))mtn();var f=l.closest('form');if(f)f.dispatchEvent(new Event('change'))}
function get(url,key,then){var mine=++asked;fetch(url,{headers:{Accept:'text/html'}}).then(function(r){if(!r.ok||r.redirected)throw 0;return r.text()}).then(function(t){
if(mine!=asked)return;var d=new DOMParser().parseFromString(t,'text/html'),at='[data-list="'+key+'"]',n=d.querySelector(at),l=document.querySelector(at);if(!n||!l)throw 0;
n.querySelectorAll('[form]').forEach(function(b){var f=d.getElementById(b.getAttribute('form'));if(!f)return;if(!f.dataset.at){var c=document.importNode(f,true);
c.id=f.dataset.at='xl'+(++made);document.body.appendChild(c)}b.setAttribute('form',f.dataset.at)});var s=state(l);l.innerHTML=n.innerHTML;put(l,s);history.replaceState(null,'',url);if(then)then(l)}).catch(function(){if(mine==asked&&!document.querySelector('.adw-sheet [data-kept]'))location.href=url})}
document.addEventListener('click',function(e){var a=e.target.closest&&e.target.closest('a[data-more]');if(!a||e.ctrlKey||e.metaKey||e.shiftKey)return;
var l=a.closest('[data-list]');if(!l)return;e.preventDefault();var u=new URL(a.href),k='n-'+l.dataset.list;
get(at(u.pathname,k,u.searchParams.get(k)),l.dataset.list,function(l){var b=l.querySelector('a[data-more]'),r=l.querySelectorAll('.adw-row a,.adw-tr a.heading,summary');if(b)b.focus({preventScroll:true});else if(r.length)r[r.length-1].focus({preventScroll:true})})});
function ask(i){get(at(i.form.getAttribute('action'),i.name,i.value.trim()),i.name.slice(2))}
document.addEventListener('input',function(e){var i=e.target;if(i.type!='search'||!i.name||i.name.indexOf('q-')!=0)return;clearTimeout(wait);wait=setTimeout(function(){ask(i)},250)});
document.addEventListener('submit',function(e){var i=[].filter.call(e.target.elements,function(x){return x.type=='search'&&x.name.indexOf('q-')==0})[0];
if(i){e.preventDefault();clearTimeout(wait);ask(i)}},true)})()</script>"""


# The password stays in the form while the job reads the key, and the question stands over it (ALERT's dialog). Without the script, and after a
# reload, the job's own page asks, with an empty password field.
ADOPT_JS = """<script>(function(W){
const f=document.currentScript.closest("form");
if(!f)return;
const make=(at,tag,text,more)=>{const e=Object.assign(document.createElement(tag),more||{});e.textContent=text;at.append(e);return e};
function compare(state){
  adwAsk([W.title,(W.compare+" "+state.error.split(W.cut)[0]).trim(),W.go],function(){
    f.querySelector("[name=fingerprint]")?.remove();
    f.append(Object.assign(document.createElement("input"),{type:"hidden",name:"fingerprint",value:picked}));
    f.requestSubmit(f.querySelector(".adw-sbar [name=then]"));
  });
  const list=document.querySelector("#adw-alert .adw-alert-l"),value=x=>x.split(" ")[0];
  let picked=value(state.fingerprints[0]);
  list.hidden=false;
  const shown=make(make(list,"div",""),"code",state.fingerprints[0]);
  if(state.fingerprints.length>1){
    const more=make(list,"details","");make(more,"summary",W.more);
    state.fingerprints.forEach(function(x,i){
      const row=make(more,"label","",{style:"display:flex;align-items:center;gap:8px;margin:0;padding:6px 0"});
      row.append(Object.assign(document.createElement("input"),{type:"radio",name:"ssh-key",style:"margin:0",checked:!i,onchange(){picked=value(x);shown.textContent=x}}));
      make(row,"span",x.replace(/^.*[(]|[)]$/g,""));
    });
  }
  make(list,"div",W.where,{className:"adw-small"});
}
/* a confirmed key is that of the machine typed then: another address or login asks anew */
f.addEventListener("input",e=>{if(e.target.name=="address"||e.target.name=="login")f.querySelector("[name=fingerprint]")?.remove()});
f.addEventListener("submit",async function(e){
  if(!window.adwAsk)return;
  e.preventDefault();
  if(f.inert)return;
  f.inert=true;
  f.parentNode.querySelector("#adopt-said")?.remove();
  const status=Object.assign(document.createElement("p"),{id:"adopt-said",className:"banner",textContent:"Kiwi is checking the SSH host key."});
  const say=text=>{status.textContent=text;status.setAttribute("role","alert");f.inert=false;status.scrollIntoView({block:"center"})};
  f.before(status);status.scrollIntoView({block:"center"});
  let job;
  try{
    const reply=await fetch(f.action,{method:"POST",body:new FormData(f),headers:{Accept:"application/json"}});
    const path=new URL(reply.url).pathname;
    if(!path.startsWith("/jobs/")){
      const no=reply.status==400&&await reply.json().catch(()=>0);
      if(no&&no.error)return say(no.error);       /* the form keeps what was typed */
      location.reload();return                    /* locked or logged out: the page asks for that */
    }
    job=path;
    make(status,"a","Open job",{href:job});
    for(;;){
      const state=await (await fetch("/api"+job,{cache:"no-store"})).json();
      if(state.state!="waiting"&&state.state!="running"){
        if(state.reason!="host-key-new"){location.href=job;return}
        status.remove();
        f.inert=false;
        return compare(state);
      }
      await new Promise(resolve=>setTimeout(resolve,1000));
    }
  }catch(err){
    if(job){location.href=job;return}
    say("Kiwi could not check the SSH host key. Check Activity before trying again.");
  }
});
})(%s)</script>"""


def sheet(p, ctx):
    """Groups of setting rows saved together (Access rules, Linked networks): one form, Save at its foot."""
    scripts = CONTROLLER_JS if p.get("controller") else ""
    if p.get("do", "").startswith("add-machine:debian:"):
        scripts += ADOPT_JS % json.dumps({"title": ui.SSH_HOST_KEY, "cut": ui.SSH_ASKED, "compare": ui.SSH_COMPARE, "where": ui.SSH_KEY_INFO,
                                          "more": "Other key types", "go": "Continue"})
    if "new_account" in ui.typed_fields(p["parts"]):
        scripts += ACCOUNT_JS
    return form_of(p, ctx, lambda: str(draw(p["parts"], ctx)) + scripts, "adw-sheet adw-col")


TABLE_JS = """<script>function mtn(){var t=document.getElementById('mt');if(!t)return;var m=t.querySelectorAll('input[name=host]:checked').length,
d=t.querySelectorAll('input[name=desk]:checked').length,n=document.getElementById('mn'),said=[m?m+(m==1?' machine':' machines'):'',d?d+(d==1?' desktop':' desktops'):''].filter(Boolean);
n.textContent=said.length?said.join(' and ')+' ticked:':n.dataset.hint;n.className=said.length?'heading':'dim';
var bar=document.querySelector('.adw-mbar');if(!bar)return;bar.hidden=!(m||d);
var of=function(q){return Array.prototype.filter.call(t.querySelectorAll('input[name=host]:checked'),function(x){return !q||x.hasAttribute(q)})},
names=function(l){return l.map(function(x){return x.value})},all=names(of('')),away=of('data-away').length,wakes=names(of('data-wakes')),
first=!m?'desk-update':away==m&&wakes.length?'wake':'apply';
bar.querySelectorAll('#mbf button').forEach(function(b){b.hidden=b.value!=first;if(b.value=='wake')b.textContent='Power on'+(wakes.length>1?' '+wakes.length:'')});
document.getElementById('mbm').hidden=!m;document.getElementById('mbd').hidden=!d;bar.querySelector('.pop hr').hidden=!(m&&d);
bar.querySelectorAll('.pop button').forEach(function(b){b.hidden=b.value==first});if(!m)return;
bar.querySelectorAll('[data-several]').forEach(function(r){var w=JSON.parse(r.dataset.several);
if(r.value=='reboot'){var p=names(of('data-waits')),b=[w[m>1?1:0].replace('%s',all.join(', '))];if(p.length)b.push(w[2].replace('%s',p.join(', ')));
if(of('data-control').length)b.push(w[3]);r.dataset.ask=JSON.stringify([m>1?'Reboot '+m+' machines?':'Reboot '+all[0]+'?',b.join(' '),'Reboot',true].concat(of('data-too').length?[{name:'no-unlock',label:w[4],off:true}]:[]));return}
var not=of('').filter(function(x){return !x.hasAttribute('data-wakes')}).map(function(x){var y=x.dataset.why?JSON.parse(x.dataset.why):{line:w[3],go:''};y.name=x.value;return y}),s=r.querySelector('small');
r.disabled=!wakes.length;if(s){s.hidden=!r.disabled;s.textContent=away&&not.length==1?not[0].line:w[2]}
r.dataset.ask=JSON.stringify([wakes.length>1?'Power on '+wakes.length+' machines?':'Power on '+wakes[0]+'?',w[0],'Power on',false,of('data-wakes').some(function(x){return x.hasAttribute('data-too')})?{name:'no-unlock',label:w[1],off:true}:null,{names:wakes.join(', '),not:not}])})}
function mtall(b){b.closest('.adw-table').querySelectorAll('input[name=host]:not([disabled]),input[name=desk]').forEach(function(x){x.checked=b.checked});mtn()}
mtn()</script>"""


def draw(parts, ctx):
    out = []
    for p in ui.for_side(parts, "page"):
        if p["kind"] == "tiles":
            out.append(tiles(p, ctx))
        elif p["kind"] == "table":
            out.append(grid(p, ctx) if p.get("widths") else table(p, ctx))
        elif p["kind"] == "note":
            links = [(label, ctx.act(go, label)) for label, go in p.get("links") or []]
            words = said(p["said"], ctx) if p.get("said") else esc(p["text"])      # (its words that lead somewhere: links)
            out.append('<p class="caption adw-note">%s%s</p>' % (
                ('<span class="warn-t">%s %s</span>' % (theme_icon("dialog-warning-symbolic"), words) if p.get("warn")
                 else '<span class="dim">%s</span>' % words), "".join(
                ' <a href="%s">%s</a>' % (esc(a["href"]), esc(label)) for label, a in links if a and "href" in a)))
        elif p["kind"] == "status":
            buttons = "".join(control(b, ctx, "adw-btn pill") for b in p.get("buttons") or [])
            out.append('<div class="adw-status">%s<h2 class="title-1">%s</h2><p class="dim">%s</p>%s</div>' % (
                theme_icon(p["icon"], "ico sym big"), esc(p["title"]), esc(p["desc"]), ('<div>%s</div>' % buttons) if buttons else ""))
        elif p["kind"] == "many":            # groups that are one long list (Services: a group a machine)
            out.append('%s<div class="adw-long"%s>%s</div>' % (search(p["long"]["search"], ctx) if p["long"].get("search") else "", listed(p),
                                                              draw(p["parts"], ctx)))
        elif p["kind"] == "sheet":
            out.append(sheet(p, ctx))
        elif p["kind"] == "apps":
            out.append(apps(p, ctx))
        elif p["kind"] == "banner":          # AdwBanner: a machine's one state on top, with its one next step
            out.append('<div class="adw-banner" data-level="%s" role="status"><span>%s</span>%s</div>' % (
                esc(p.get("level") or ""), esc(p["title"]), control(p["button"], ctx, "adw-btn") if p.get("button") else ""))
        elif p["kind"] == "group":
            out.append(group(p, ctx))
        elif p["kind"] == "form":
            out.append(form(p, ctx))
        elif p["kind"] == "pages":
            out.append(pages(p, ctx))
        elif p["kind"] == "filters":         # linked toggle buttons: one is on
            links = [(i, ctx.act(i["do"], i["label"])) for i in p["items"]]
            out.append('<div class="adw-gh"><nav class="adw-linked">%s</nav><span class="adw-fill"></span>%s</div>' % ("".join(
                '<a class="adw-btn%s" href="%s"%s>%s</a>' % (" on" if i["on"] else "", esc(a["href"]), ' aria-current="page"' if i["on"] else "",
                                                          esc(i["label"])) for i, a in links if a and "href" in a),
                help_mark(p["info"]) if p.get("info") else ""))
        elif p["kind"] == "fold":
            inner = draw(p["parts"], ctx)
            out.append('<details class="adw-fold" id="details"%s><summary class="heading">%s%s</summary><div class="adw-col">%s</div></details>' % (
                " open" if ctx.open_details else "", theme_icon("pan-end-symbolic", "ico sym arrow"), esc(p["title"]), inner))
        elif p["kind"] == "slot":
            out.append(str(ctx.slot(p["name"], p) or ""))
        elif p["kind"] == "files":           # a folder of a backup (Open files…)
            out.append(files(p, ctx))
        elif p["kind"] == "code":            # a file as it is, in a monospace block (Inspect: a role script, a Compose file)
            head = ('<div class="adw-gh"><div class="adw-gl"><h2 class="heading">%s</h2>%s</div></div>' % (
                esc(p["title"]), ('<p class="adw-desc dim">%s</p>' % esc(p["desc"])) if p.get("desc") else "")) if p.get("title") else ""
            out.append('<section class="adw-group">%s<pre class="adw-code">%s</pre></section>' % (head, esc(p["code"])))
    return markupsafe.Markup("".join(out))


_LINE = 'viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"'
FILE_ICONS = {k: "<svg %s>%s</svg>" % (_LINE, v) for k, v in {
    "folder": '<path d="M3 6.5h6l2 2.2h10v10H3z"/>',
    "image": '<rect x="3.5" y="4.5" width="17" height="15" rx="1.5"/><circle cx="8.6" cy="9.4" r="1.5"/><path d="M4 17l5-4.6 3.4 3 3.2-3.6 5 5"/>',
    "video": '<rect x="3.5" y="5" width="17" height="14" rx="1.5"/><path d="M10 9.3v5.4l4.6-2.7z"/>',
    "doc": '<path d="M6 3.5h8l4 4v13H6zM14 3.5v4h4M9 12h6M9 15.5h6"/>', "link": '<path d="M9 15l6-6M8 11l-2 2a3.5 3.5 0 005 5l2-2M16 13l2-2a3.5 3.5 0 00-5-5l-2 2"/>',
    "down": '<path d="M12 4v11M7.5 11L12 15.4 16.5 11M5 19.5h14"/>',
    "clock": '<circle cx="12" cy="12" r="8.2"/><path d="M12 7.3V12l3.2 2"/>', "chev": '<path d="M7 10l5 5 5-5"/>'}.items()}


def files(p, ctx):
    """A folder of a backup: the pick of the backup, the crumbs, the years, its rows. One form for all of it: each way on is a
    button that carries what it asks for (`q`), so no name of a file stands in an address. A name is text here, whatever it
    says: escaped, and with a writing direction of its own. A click on a file downloads it, so does the arrow of each row; the
    ticks (`pick`, each a name as JSON) go with the Download of the bar, which stands there once something is ticked."""
    a, get = ctx.act(p["do"], ""), ctx.act(p["get"], "")
    if a is None or "post" not in a:
        return ""
    get = ' formaction="%s"' % esc(get["post"]) if get and "post" in get else ""

    def way(q, inner, cls="", more=""):
        return '<button class="%s" name="q" value="%s"%s>%s</button>' % (cls, esc(_js(q)), more, inner) if q else '<span class="%s">%s</span>' % (cls, inner)
    name = lambda text: "<bdi>%s</bdi>" % esc(text)     # noqa: E731
    days = "".join(way(None if d["on"] else d["q"], "<span><b>%s</b>%s</span>" % (esc(d["label"]), "<small>%s</small>" % esc(d["sub"]) if d["sub"] else ""),
                       "mi on" if d["on"] else "mi", ' role="menuitem"') for d in p["days"])
    out = ['<div class="fb-bar"><details class="pm fb-pick" data-menu="backup"><summary class="adw-btn">%s%s%s</summary><div class="pop" role="menu">%s</div></details></div>' % (
        FILE_ICONS["clock"], esc(p["day"]), FILE_ICONS["chev"], days)]
    out.append('<nav class="fb-crumb" aria-label="Folder">%s%s</nav>' % ('<i aria-hidden="true">›</i>'.join(way(c["q"], name(c["label"])) for c in p["crumbs"]),
                                                                       '<span class="n">%s</span>' % esc(p["count"]) if p["count"] else ""))
    if p["jump"]:
        out.append('<div class="fb-jump">%s</div>' % "".join(way(j["q"], esc(j["label"]), "on" if j["on"] else "", ' aria-current="true"' if j["on"] else "")
                                                             for j in p["jump"]))
    if p["rows"]:
        head = lambda k, words: way(p["sorts"][k] if p["sort"] != k else None, words + (" ↓" if p["sort"] == k == "changed" else " ↑" if p["sort"] == k else ""))    # noqa: E731
        rows = ['<tr><th scope="col" class="t">%s</th><th scope="col" colspan="2">%s</th><th scope="col" class="hid">%s</th><th scope="col" class="r">Size</th>'
                '<th class="d"></th></tr>' % ('<input type="checkbox" data-page hidden aria-label="Select this page">' if get else "",
                                              head("name", "Name"), head("changed", "Changed"))]
        for r in p["rows"]:
            if "month" in r:
                rows.append('<tr class="mon"><td colspan="6">%s</td></tr>' % esc(r["month"]))
                continue
            can = get and r["get"]
            rows.append('<tr><td class="t">%s</td><td class="c %s">%s</td><td>%s</td><td class="w hid">%s</td><td class="w r">%s</td><td class="d">%s</td></tr>' % (
                '<input type="checkbox" name="pick" value="%s"%s aria-label="Select %s">' % (
                    esc(_js(r["pick"])), "" if r["bytes"] is None else ' data-bytes="%d"' % r["bytes"], esc(r["name"])) if can else "",
                esc(r["icon"]), FILE_ICONS[r["icon"]], way(r["q"] or (r["get"] if can else None), name(r["name"]), "nm", "" if r["q"] else get),
                esc(r["changed"]), esc(r["size"]),
                way(r["get"], FILE_ICONS["down"], "", '%s aria-label="Download %s"' % (get, esc(r["name"]))) if can else ""))
        out.append('<div class="boxed-list"><table>%s</table></div>' % "".join(rows))
    else:
        out.append('<div class="adw-status"><h2 class="title-1">Empty folder</h2><p class="dim">Nothing in it in this backup.</p></div>')
    if p["before"] or p["next"]:
        out.append('<div class="fb-pages">%s%s</div>' % (way(p["before"], "Previous", "adw-btn") if p["before"] else "",
                                                         way(p["next"], "Next", "adw-btn") if p["next"] else ""))
    if get:
        out.append('<div class="fb-foot" role="status"><span class="n"><b>Selected</b><small></small></span><button type="reset">Clear</button>%s</div>' % (
            way(p["here"], "Download", "go", get)))
    return '<form class="fb" method="post" action="%s" data-at="%s">%s%s</form>' % (esc(a["post"]), esc(_js(p["here"])), ctx.tok, "".join(out))


def files_js(url, q):
    """The places of a backup without a new page for each folder: the browser's Back goes a folder up again instead of asking
    whether to send a form twice, and while the backup server reads it says so, with Cancel. It keeps the ticks of a folder over its
    pages and orders, counts them, and says what became of a download that did not begin: the form goes into a frame that nobody
    sees, where an answer that is no file lands. Without it the forms work as they are, with the ticks of one page."""
    return '<script data-url="%s" data-q="%s">%s</script>' % (esc(url), esc(q), FILES_JS)


FILES_JS = r"""(function(){var s=document.currentScript.dataset,on=null;if(!window.fetch||!window.DOMParser||!window.FormData)return;
var pages=new Map(),seq=Date.now();
function remember(u,q){pages.set(++seq,[u,q]);return {kiwi:seq}}
function own(u){return /^\/api\/machines\/[a-z0-9-]+\/backups\/(open|ls)$/.test(u)}
function go(u,q,push){var c=new AbortController(),t=Date.now(),b=new FormData(),k=document.querySelector('input[name=csrf]'),w=document.createElement('div');
if(on)on.abort();on=c;b.append('csrf',k?k.value:'');b.append('q',q);
document.querySelectorAll('.fb-wait').forEach(function(x){x.remove()});
w.className='fb-wait';w.setAttribute('role','status');w.innerHTML='<b>Opening the backup…</b><span></span><button type="button">Cancel</button>';
w.querySelector('button').onclick=function(){c.abort()};document.querySelector('main').appendChild(w);
var n=setInterval(function(){w.querySelector('span').textContent=Math.round((Date.now()-t)/1000)+' s'},1000);
fetch(u,{method:'POST',body:b,signal:c.signal,credentials:'same-origin'}).then(function(r){
if(r.redirected){location.href=r.url;throw 0}return r.text()}).then(function(x){
var d=new DOMParser().parseFromString(x,'text/html'),m=d.querySelector('main'),o=document.querySelector('main');if(!m)throw {page:1};
[['main'],['header.hb']].forEach(function(p){var a=d.querySelector(p[0]),z=document.querySelector(p[0]);if(a&&z)z.innerHTML=a.innerHTML});
document.title=d.title;draw();if(push)history.pushState(remember(u,q),'');o.scrollTop=0;scrollTo(0,0)}).catch(function(e){
if(e&&e.name!='AbortError'){var x=w.querySelector('b');if(x&&w.isConnected){x.textContent=e.page?'Not opened. Reload the page.':'The control node does not answer.';w.querySelector('span').textContent='';w.querySelector('button').textContent='Close';w.querySelector('button').onclick=function(){w.remove()};clearInterval(n);w=null}}
}).then(function(){clearInterval(n);if(w)w.remove();if(on===c)on=null})}
var at='',on2={},n2=0,T='input[type=checkbox][name=pick]';
function put(k,v){if(!(k in on2))n2++;on2[k]=v}function drop(k){if(k in on2){n2--;delete on2[k]}}
function size(n){var u=['B','kB','MB','GB','TB'];while(n>=999.5&&u.length>1){n/=1000;u.shift()}return (n<9.95&&u[0]!='B'&&u[0]!='kB'?n.toFixed(1):n.toFixed(0))+' '+u[0]}
function fresh(f){if(f.dataset.at!=at){at=f.dataset.at;on2={};n2=0}}
function draw(){var f=document.querySelector('form.fb[data-at]');if(!f)return;fresh(f);
var here=0,b=f.querySelectorAll(T),a=f.querySelector('[data-page]'),t=f.querySelector('.fb-foot');if(!t)return;
b.forEach(function(x){x.checked=x.value in on2;if(x.checked)here++;x.closest('tr').classList.toggle('sel',x.checked)});
if(a){a.hidden=!b.length;a.checked=here&&here==b.length;a.indeterminate=here&&here<b.length}
var k=Object.keys(on2),sum=0,folders=0;k.forEach(function(x){if(on2[x]==null)folders++;else sum+=on2[x]});var files=n2-folders;
t.classList.toggle('on',n2>0);t.querySelector('b').textContent=n2+' selected';
t.querySelector('small').textContent=(files?size(sum):'')+(files&&folders?' + ':'')+(folders?folders+(folders>1?' folders':' folder'):'');
t.querySelector('.go').textContent=n2==1&&files?'Download':'Download as ZIP'}
document.addEventListener('change',function(e){var x=e.target;if(!x.closest||!x.closest('form.fb'))return;fresh(x.form);
function one(x){if(x.checked)put(x.value,x.dataset.bytes==null?null:+x.dataset.bytes);else drop(x.value)}
if(x.name=='pick')one(x);else if(x.dataset.page!=null)x.form.querySelectorAll(T).forEach(function(y){y.checked=x.checked;one(y)});draw()});
document.addEventListener('reset',function(e){if(e.target.matches('form.fb')){on2={};n2=0;setTimeout(draw,0)}});
function get(f,all){var m=Array.prototype.map.call(crypto.getRandomValues(new Uint8Array(8)),function(x){return ('0'+x.toString(16)).slice(-2)}).join(''),
w=document.createElement('div'),r=document.querySelector('iframe[name=fb-get]'),t=Date.now(),on=true;
f.querySelectorAll('.fb-more').forEach(function(x){x.remove()});
function more(k,v){var i=document.createElement('input');i.type='hidden';i.className='fb-more';i.name=k;i.value=v;f.appendChild(i)}
more('mark',m);if(all){var seen={};f.querySelectorAll(T).forEach(function(x){seen[x.value]=1});Object.keys(on2).forEach(function(k){if(!seen[k])more('pick',k)})}
if(r)r.remove();r=document.createElement('iframe');r.name='fb-get';r.hidden=true;document.body.appendChild(r);f.target='fb-get';
document.querySelectorAll('.fb-wait').forEach(function(x){x.remove()});
w.className='fb-wait';w.setAttribute('role','status');w.innerHTML='<b>Preparing the download…</b><span></span><button type="button">Cancel</button>';document.querySelector('main').appendChild(w);
function done(){on=false;clearInterval(n);f.removeAttribute('target');f.querySelectorAll('.fb-more').forEach(function(x){x.remove()})}
w.querySelector('button').onclick=function(){if(on){done();r.remove()}w.remove()};
var n=setInterval(function(){if(document.cookie.indexOf('kiwi-download='+m)>=0){done();w.remove();document.cookie='kiwi-download=; Path=/; Max-Age=0; SameSite=Strict';return}
w.querySelector('span').textContent=Math.round((Date.now()-t)/1000)+' s'},300);
r.onload=function(){if(!on)return;var d,x;try{d=r.contentDocument;if(!d||d.URL=='about:blank')return;x=d.getElementById('said')}catch(e){}
done();w.querySelector('b').textContent=x?x.textContent:'The download did not start. Log in again, then try again.';w.querySelector('span').textContent='';w.querySelector('button').textContent='Close'}}
draw();addEventListener('DOMContentLoaded',draw);history.replaceState(remember(s.url,s.q),'');
document.addEventListener('submit',function(e){var f=e.target,b=e.submitter,u=b&&b.getAttribute('formaction')||f.getAttribute('action')||'',q=b&&b.name=='q'?b.value:f.elements.q&&f.elements.q.value;
if(/^\/api\/machines\/[a-z0-9-]+\/backups\/download$/.test(u)&&!e.defaultPrevented)return get(f,b.className=='go');
if(!own(u)||!q||e.defaultPrevented)return;e.preventDefault();go(u,q,true)});
addEventListener('popstate',function(e){if(!e.state||!e.state.kiwi)return;var k=pages.get(e.state.kiwi);
if(k)go(k[0],k[1],false);else go(s.url.replace(/\/ls$/,'/open'),'{}',false)})})()"""


def hero(h):
    return markupsafe.Markup(
        '<div class="adw-hero">%s<div class="adw-hc"><div class="adw-h1"><h1 class="title-1">%s</h1>%s</div>'
        '<div class="caption dim">%s</div>%s%s%s</div></div>' % (
            dot(h["dot"], True), esc(h["title"]), pill(*h["pill"]), esc(h["line"]),
            ('<div class="adw-story">%s</div>' % esc(h["story"])) if h.get("story") else "",
            ('<div class="heading warning">%s</div>' % esc(h["pending"])) if h.get("pending") else "",
            ('<div class="adw-chips">%s</div>' % "".join(pill(t, k) for t, k in h["chips"])) if h.get("chips") else ""))


def view_switcher(tabs, on, href):
    return markupsafe.Markup('<nav class="adw-vs">%s</nav>' % "".join(
        '<a href="%s"%s>%s<span>%s</span></a>' % (esc(href(t)), ' class="on" aria-current="page"' if t["key"] == on else "",
                                                  icon(t["icon"]), esc(t["title"])) for t in tabs))


# libadwaita's measures and colours (1.10: its stylesheet's own values), for the shared places and the frame around
# every page: the sidebar, the header bar, buttons and fields. Light first; dark from the same named colours.
CSS = """
:root{--adw-fg:rgb(0 0 6/80%);--adw-bg:#fafafb;--adw-side:#ebebed;--adw-card:#fff;--adw-shade:rgb(0 0 6/7%);
--adw-accent-bg:#3584e4;--adw-accent:#0461be;--adw-destructive-bg:#e01b24;--adw-destructive:#c30000;--adw-success:#007c3d;
--adw-warning:#905400;--adw-error:#c30000;--adw-success-bg:#2ec27e;--adw-warning-bg:#e5a50a;--adw-error-bg:#e01b24}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--adw-fg:#fff;--adw-bg:#222226;--adw-side:#2e2e32;--adw-card:rgb(255 255 255/8%);
--adw-shade:rgb(0 0 6/36%);--adw-accent:#81d0ff;--adw-destructive-bg:#c01c28;--adw-destructive:#ff938c;--adw-success:#78e9ab;--adw-warning:#ffc252;
--adw-error:#ff938c;--adw-success-bg:#26a269;--adw-warning-bg:#cd9309;--adw-error-bg:#c01c28}}
:root[data-theme=dark]{--adw-fg:#fff;--adw-bg:#222226;--adw-side:#2e2e32;--adw-card:rgb(255 255 255/8%);--adw-shade:rgb(0 0 6/36%);--adw-accent:#81d0ff;
--adw-destructive-bg:#c01c28;--adw-destructive:#ff938c;--adw-success:#78e9ab;--adw-warning:#ffc252;--adw-error:#ff938c;--adw-success-bg:#26a269;
--adw-warning-bg:#cd9309;--adw-error-bg:#c01c28}
body{font:11pt/normal 'Adwaita Sans',Cantarell,system-ui,sans-serif;color:var(--adw-fg);background:var(--adw-bg)}
.heading{font-weight:700;font-size:1em;margin:0}.caption{font-size:82%;line-height:140%;font-weight:400}.dim{opacity:.55}
.title-1{font-weight:800;font-size:181%;margin:0;line-height:normal}.warning{color:var(--adw-warning)}
/* buttons: libadwaita's button, .flat, .suggested-action, .destructive-action, .pill, .circular */
button,.btn,.adw-btn{font:inherit;font-weight:700;line-height:normal;min-height:34px;padding:5px 10px;border:0;border-radius:9px;
background:color-mix(in srgb,currentColor 10%,transparent);color:inherit;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;
justify-content:center;gap:6px;box-sizing:border-box;white-space:nowrap}
button:hover,.btn:hover,.adw-btn:hover{background:color-mix(in srgb,currentColor 15%,transparent)}
button:active,.btn:active,.adw-btn:active{background:color-mix(in srgb,currentColor 30%,transparent)}
.adw-btn.flat,button.flat{background:transparent}.adw-btn.flat:hover,button.flat:hover{background:color-mix(in srgb,currentColor 7%,transparent)}
.adw-btn.suggested,button.primary,.btn.primary{background:var(--adw-accent-bg);color:#fff}
.adw-btn.destructive{background:var(--adw-destructive-bg);color:#fff}
.adw-btn.suggested:hover,button.primary:hover,.btn.primary:hover,.adw-btn.destructive:hover{background-image:linear-gradient(rgb(255 255 255/10%),rgb(255 255 255/10%))}
.adw-btn.pill{padding:10px 32px;border-radius:9999px}.adw-btn.circular{min-width:34px;width:34px;height:34px;padding:0;border-radius:9999px}
button:focus-visible,.adw-btn:focus-visible,summary:focus-visible{outline:2px solid color-mix(in srgb,var(--adw-accent) 50%,transparent);outline-offset:1px}
input,select,textarea{min-height:34px;padding:0 9px;border-radius:9px;border:0;background:color-mix(in srgb,currentColor 10%,transparent);font:inherit;color:inherit}
textarea{padding:6px 9px}
/* a page's column: Kiwi Server's Column (an AdwClamp of 1040 px, tightening from 760 px; 24 px between its parts) */
.adw-col{display:flex;flex-direction:column;gap:24px}
.shell main.adw-main{max-width:none;padding:18px 14px 30px}.adw-main>.adw-clamp{width:var(--clamp,100%);max-width:1012px;margin:0 auto}
/* a group: AdwPreferencesGroup: its title bold, its description dimmed, 12 px above its boxed list */
.adw-group{display:flex;flex-direction:column;gap:12px}.adw-gh{display:flex;align-items:center;gap:6px}.adw-hs>details.adw-help{height:22px}
.adw-gl{flex:1;display:flex;flex-direction:column;gap:6px;min-width:0}.adw-desc{margin:0}
.boxed-list{background:var(--adw-card);border-radius:12px;box-shadow:0 0 0 1px rgb(0 0 6/3%),0 1px 3px 1px rgb(0 0 6/7%),0 2px 6px 2px rgb(0 0 6/3%)}
.boxed-list>.adw-row+.adw-row{border-top:1px solid var(--adw-shade)}
.boxed-list>.adw-row:first-child{border-radius:12px 12px 0 0}.boxed-list>.adw-row:last-child{border-radius:0 0 12px 12px}
.boxed-list>.adw-row:only-child{border-radius:12px}
/* a row: AdwActionRow: at least 50 px, 12 px in, 6 px between its pieces; the title box 6 px from top and bottom */
.adw-row{display:flex;align-items:center;gap:6px;min-height:50px;padding:2px 14px;box-sizing:content-box}.adw-row[hidden]{display:none}
.adw-row.activatable{cursor:pointer}.adw-row.activatable:hover{background-color:color-mix(in srgb,currentColor 3%,transparent)}
.adw-rt{flex:1;min-width:0;display:flex;flex-direction:column;gap:3px;margin:6px 0;overflow-wrap:anywhere}
.adw-rt .subtitle{font-size:smaller;opacity:.55}
.adw-rs{display:flex;align-items:center;gap:6px;flex:none}.adw-pills,.adw-acts{display:flex;align-items:center;gap:6px}.adw-rs form{display:inline-flex;margin:0}
.adw-value{text-align:right;max-width:60ch}.adw-value.sel{user-select:text}
.adw-row>.ks-dot{margin:0 6px 0 4px}.adw-gap{display:inline-block;width:34px;flex:none}.adw-row.even{min-height:58px}
.adw-hs{display:flex;align-items:center;gap:4px}.adw-hbtn .ico{width:16px;height:16px}.adw-hs form{display:inline-flex;margin:0}
.adw-rowform{margin:0}
button.adw-row.adw-act{width:100%;box-sizing:border-box;border:0;background:none;color:inherit;font:inherit;text-align:start;border-radius:0}
.boxed-list>.adw-rowform:first-child button.adw-row{border-radius:12px 12px 0 0}.boxed-list>.adw-rowform:last-child button.adw-row{border-radius:0 0 12px 12px}
.boxed-list>.adw-rowform:only-child button.adw-row{border-radius:12px}
.adw-row.off{opacity:.55}
.adw-banner{display:flex;align-items:center;gap:12px;padding:6px 6px 6px 18px;font-weight:700;text-align:center;
background:color-mix(in srgb,currentColor 10%,transparent)}
.adw-banner>span{flex:1;min-width:0}.boxed-list>.adw-rowform+.adw-row,.boxed-list>.adw-row+.adw-rowform,.boxed-list>.adw-rowform+.adw-rowform{border-top:1px solid var(--adw-shade)}
.adw-row.button-row{width:100%;box-sizing:border-box;min-height:54px;justify-content:center;font-weight:700;background:none;border-radius:12px;color:inherit;text-decoration:none}
.adw-pwd{flex-wrap:wrap;padding-top:8px;padding-bottom:8px}.adw-pwd .rt{flex:1 1 100%}.adw-pwd .full{flex:1 1 100%;display:grid;gap:6px}
.adw-pwd .ra{margin-left:auto}.adw-row.button-row:hover{background-color:color-mix(in srgb,currentColor 3%,transparent)}
svg.ico.sym{width:16px;height:16px;flex:none;fill:currentColor;stroke:none}
/* AdwExpanderRow: the row opens to its rows (a lighter list inside), its arrow turns; .property rows; an icon before
   the words; GtkSwitch */
.boxed-list>*+.adw-exp,.boxed-list>.adw-exp+*{border-top:1px solid var(--adw-shade)}
details.adw-exp{margin:0}details.adw-exp>summary{list-style:none;display:block;color:inherit}details.adw-exp>summary::-webkit-details-marker{display:none}
.adw-exparrow{transform:rotate(90deg);transition:transform .2s;opacity:.8}details.adw-exp[open]>summary .adw-exparrow{transform:rotate(-90deg)}
.adw-exp-in{border-top:1px solid var(--adw-shade);background:color-mix(in srgb,currentColor 2%,transparent)}
.adw-exp-in>*+*{border-top:1px solid var(--adw-shade)}.boxed-list>.adw-exp:last-child .adw-exp-in{border-radius:0 0 12px 12px}
.adw-row.property .title{font-size:smaller;opacity:.55}.adw-row.property .subtitle{font-size:inherit;opacity:1}
.adw-ricon{display:inline-flex;flex:none;margin:0 6px 0 2px}.adw-ricon.ok{color:var(--adw-success)}.adw-ricon.warn{color:var(--adw-warning)}
.adw-ricon.bad{color:var(--adw-error)}.adw-ricon.dim{opacity:.55}
.adw-switch{box-sizing:border-box;flex:none;width:48px;min-width:48px;height:26px;min-height:26px;padding:0;border-radius:13px;position:relative;background:color-mix(in srgb,currentColor 15%,transparent)}
.adw-switch>span{position:absolute;top:3px;left:3px;width:20px;height:20px;border-radius:50%;background:#fff;box-shadow:0 2px 4px rgb(0 0 6/20%);transition:left .2s}
.adw-switch.on,.adw-switch.on:hover{background:var(--adw-accent-bg)}.adw-switch.on>span{left:25px}
/* dots and pills as Kiwi Server's (its own CSS: ks-dot, ks-pill) */
.ks-dot{display:inline-block;flex:none;width:10px;height:10px;border-radius:999px;background:color-mix(in srgb,currentColor 25%,transparent)}
.ks-dot.ks-big{width:16px;height:16px}.ks-dot.ok{background:var(--adw-success-bg)}.ks-dot.warn{background:var(--adw-warning-bg)}
.ks-dot.bad{background:var(--adw-error-bg)}.ks-dot.down{background:none;box-shadow:inset 0 0 0 2px var(--adw-error-bg)}
.ks-dot.new{background:none;box-shadow:inset 0 0 0 2px var(--adw-accent)}.ks-dot.asleep{background:none;box-shadow:inset 0 0 0 2px color-mix(in srgb,currentColor 35%,transparent)}
.ks-pill{display:inline-block;border-radius:999px;padding:1px 9px;font-size:.76em;font-weight:700;line-height:normal;white-space:nowrap}
.ks-pill.ok{background:color-mix(in srgb,var(--adw-success) 20%,transparent);color:var(--adw-success)}
.ks-pill.warn{background:color-mix(in srgb,var(--adw-warning) 22%,transparent);color:var(--adw-warning)}
.ks-pill.bad,.ks-pill.down{background:color-mix(in srgb,var(--adw-error) 20%,transparent);color:var(--adw-error)}
.ks-pill.new,.ks-pill.acc{background:color-mix(in srgb,var(--adw-accent-bg) 24%,transparent);color:var(--adw-accent)}
.ks-pill.dim{background:color-mix(in srgb,var(--adw-fg) 10%,transparent);opacity:.75}
/* tiles: Kiwi Server's: a card, 12 px 16 px inside, the number 1.7em bold; a homogeneous FlowBox, 12 px apart */
.adw-tiles{display:grid;grid-template-columns:repeat(var(--most),minmax(0,1fr));gap:12px}.adw-tiles>*{margin:3px}
/* the counts as chips (Overview): a pill each, the number bold; they wrap */
.adw-chips{display:flex;flex-wrap:wrap;gap:8px}.adw-chip{display:inline-flex;align-items:baseline;gap:6px;padding:6px 14px;border-radius:999px;
font-size:.9em;color:inherit;text-decoration:none;background:color-mix(in srgb,currentColor 8%,transparent)}
a.adw-chip:hover{background:color-mix(in srgb,currentColor 13%,transparent)}.adw-chip .adw-tv{font-size:inherit}
/* the bar of a running job (AdwBanner in Kiwi Server): blue while it runs, red once it failed; its progress at its foot */
.adw-jobbar{position:relative;overflow:hidden;display:flex;align-items:center;gap:12px;padding:6px 6px 6px 16px;margin:0 0 14px;border-radius:12px;
background:color-mix(in srgb,var(--adw-accent-bg) 16%,transparent);color:var(--adw-accent)}
.adw-jobbar.bad{background:color-mix(in srgb,var(--adw-error-bg) 16%,transparent);color:var(--adw-error)}
.adw-jobbar .adw-bt{flex:1;min-width:0}.adw-jobbar .adw-bt>span:not(.f){color:var(--adw-fg)}.adw-jobbar .f{color:var(--adw-error);font-weight:700}
.adw-jobbar>.adw-btn{padding:6px 18px;min-height:30px;background:color-mix(in srgb,currentColor 14%,transparent);color:inherit}
.adw-fill{position:absolute;left:0;bottom:0;height:3px;background:var(--adw-accent-bg);transition:width .4s}
.adw-spin{flex:none;width:14px;height:14px;border-radius:50%;border:2px solid color-mix(in srgb,currentColor 30%,transparent);border-top-color:currentColor;
animation:adw-spin 1s linear infinite}@keyframes adw-spin{to{transform:rotate(360deg)}}.adw-bang{flex:none;width:14px;text-align:center}
.adw-toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);z-index:60;padding:10px 20px;border-radius:999px;font-weight:700;
background:#353538;color:#fff;box-shadow:0 2px 8px rgb(0 0 6/30%)}.adw-toast[hidden]{display:none}
@media (max-width:900px){.adw-tiles{grid-template-columns:repeat(auto-fill,minmax(150px,1fr))}}
.card{background:var(--adw-card);border-radius:12px;box-shadow:0 0 0 1px rgb(0 0 6/3%),0 1px 3px 1px rgb(0 0 6/7%),0 2px 6px 2px rgb(0 0 6/3%)}
.adw-tile{display:flex;flex-direction:column;gap:2px;padding:12px 16px;color:inherit;text-decoration:none;margin:0}
a.adw-tile.on{box-shadow:inset 0 0 0 2px var(--adw-accent)}
a.adw-tile:hover{background-image:linear-gradient(color-mix(in srgb,currentColor 3%,transparent),color-mix(in srgb,currentColor 3%,transparent))}
.adw-tv{font-size:1.7em;font-weight:700;font-variant-numeric:tabular-nums;line-height:normal}
.adw-tv.ok{color:var(--adw-success)}.adw-tv.warn{color:var(--adw-warning)}.adw-tv.bad{color:var(--adw-error)}
/* the Machines table: Kiwi Server's (counts as toggle buttons, the filter's line, the bar, a fold per site, rows of
   the same columns: its size groups); a narrower window leaves out columns as Kiwi Server's breakpoints do */
.adw-mtop{display:flex;flex-direction:column;gap:10px}.adw-counts{display:flex;flex-wrap:wrap;gap:6px 38px;padding:0 4px}
.ks-count{border-radius:999px;padding:1px 12px;min-height:30px;font-size:.86em;font-weight:600}
.ks-count.warn{color:var(--adw-warning)}.ks-count.bad{color:var(--adw-error)}.ks-count.ok{color:var(--adw-success)}
.ks-count.on{background:color-mix(in srgb,currentColor 25%,transparent)}
.adw-mline{display:flex;align-items:center;gap:8px}.adw-filter{flex:1;position:relative;margin:0}
.adw-long{display:contents}.adw-group>.adw-filter,.adw-col>.adw-filter{flex:none;margin-bottom:8px}
.adw-filter input{width:100%;box-sizing:border-box;padding-left:32px}.adw-filter .ico{position:absolute;left:9px;top:9px;opacity:.8}
.adw-mbar{display:flex;align-items:center;gap:8px;min-height:34px;position:sticky;bottom:0;z-index:3;padding:8px 12px;margin:0 -12px;
background:var(--adw-bg);border-top:1px solid var(--adw-shade)}
.adw-mbar[hidden]{display:none}.adw-mbar #mn{flex:1}.adw-mbar>span{display:inline-flex;gap:8px}.adw-mbar>span[hidden]{display:none}
.adw-mbar button:disabled{opacity:.5;cursor:default}.adw-mbar [hidden]{display:none!important}.adw-mbar .pop>span{display:block}
.adw-alert-l{text-align:left;margin:10px 0 0;overflow-wrap:anywhere;max-height:30vh;overflow:auto}.adw-alert-l[hidden]{display:none}.adw-alert-l>div{padding:3px 0}.adw-alert-l a{color:inherit}
.adw-mt{gap:24px;margin:-14px 0 0}.adw-site>summary{gap:8px}.adw-site>.boxed-list{margin-top:8px}
.adw-tr{display:grid;grid-template-columns:28px minmax(0,1fr) 112px 274px 96px 72px 72px;column-gap:14px;align-items:center;padding:7px 12px;min-height:41px}
.adw-tr.adw-thead{min-height:30px}
.adw-tr[data-go]{cursor:pointer}.adw-tr[data-go]:hover{background-color:color-mix(in srgb,currentColor 3%,transparent)}
.boxed-list>.adw-tr+.adw-tr{border-top:1px solid var(--adw-shade)}
.adw-thead>span{font-size:.7em;font-weight:700;opacity:.55;letter-spacing:.04em}.adw-thead>.c-tick{opacity:1}
.c-name{display:flex;flex-direction:column;gap:1px;min-width:0}.c-state{display:flex;flex-direction:column;align-items:flex-start;gap:3px}a.ks-pill{text-decoration:none}a.ks-pill:hover{text-decoration:underline}.c-name .n1{display:flex;align-items:baseline;gap:8px;min-width:0}
.c-name a.heading{color:inherit;text-decoration:none}.c-name .caption{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.c-parts{display:flex;gap:4px;overflow:hidden;white-space:nowrap}a.c-parts{color:inherit;text-decoration:none;border-radius:6px}a.c-parts:hover .ks-part{background:color-mix(in srgb,var(--adw-fg) 14%,transparent)}
.ks-mh{display:inline-block;width:30px;text-align:center;letter-spacing:0}.c-load{display:none}.c-parts>.ks-part:not(.more){flex:0 1 auto;min-width:0;overflow:hidden;text-overflow:clip}.c-use{display:flex;gap:3px}
.ks-part{font-family:monospace;font-size:.82em;padding:1px 6px;border-radius:6px;background:color-mix(in srgb,var(--adw-fg) 7%,transparent);opacity:.9}
.ks-part.more{background:transparent}.adw-parts{display:flex;flex-wrap:wrap;gap:4px;justify-content:flex-end}
.ks-meter{display:inline-block;width:30px;height:8px;border-radius:99px;background:color-mix(in srgb,currentColor 15%,transparent);overflow:hidden}
.ks-meter.wide{width:120px;flex:none}.ks-pct{min-width:3.2em;text-align:right}.ks-meter>span{display:block;height:100%;border-radius:99px;background:var(--adw-accent-bg)}.ks-meter>.warn{background:var(--adw-warning-bg)}.ks-meter>.bad{background:var(--adw-error-bg)}
.c-tick input{margin:0 0 0 6px;width:18px;height:18px}details.adw-fold{margin:0}.ok-t{color:var(--adw-success)}.warn-t,.caption.warning{color:var(--adw-warning)}.bad-t,.caption.error{color:var(--adw-error)}
@media (max-width:1150px){.adw-tr{grid-template-columns:28px minmax(0,1fr) 112px 96px 72px}.hide-medium-parts .c-parts,.hide-medium-applied .c-applied{display:none}}
@media (max-width:760px){.adw-tr{grid-template-columns:28px minmax(0,1fr) 112px 72px}.hide-narrow-use .c-use{display:none}}
.adw-grid .adw-mline{gap:8px}.adw-fill{flex:1}.adw-grid .adw-tr{min-height:41px}.c-menu{display:flex;justify-content:flex-end}
.adw-tr .mono{font-family:monospace;font-size:.82em;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.adw-grid .adw-tr>span:not(.c-name){min-width:0}.adw-grid .adw-tr>.caption{overflow:hidden;text-overflow:ellipsis}
.adw-form{display:flex;flex-direction:column;gap:12px;margin:0}.adw-form>div>.pill{margin-top:2px}
label.adw-row.adw-entry{display:flex;flex-direction:column;align-items:stretch;justify-content:center;gap:0;cursor:text;margin:0;font-weight:400}
.adw-entry input::placeholder{color:inherit;opacity:.45}
.adw-elabel{font-size:smaller;opacity:.55;margin-top:6px}.adw-entry input{background:none;padding:0;min-height:26px;margin-bottom:4px;border-radius:0}
.adw-entry input:focus{outline:none}.adw-entry:focus-within{box-shadow:inset 0 0 0 2px color-mix(in srgb,var(--adw-accent) 50%,transparent)}
.boxed-list>label.adw-row{margin:0}.boxed-list>label.adw-row+label.adw-row{border-top:1px solid var(--adw-shade)}
.adw-linked{display:inline-flex}.adw-linked>.adw-btn{border-radius:0}.adw-linked>.adw-btn:first-child{border-radius:9px 0 0 9px}
.adw-linked>.adw-btn:last-child{border-radius:0 9px 9px 0}.adw-linked>.adw-btn+.adw-btn{margin-left:1px}
.adw-linked>.adw-btn.on{background:color-mix(in srgb,currentColor 25%,transparent)}
dialog.adw-alert{border:0;border-radius:13px;padding:24px 24px 18px;width:min(372px,90vw);box-sizing:border-box;text-align:center;
background:#fafafb;color:var(--adw-fg);box-shadow:0 0 0 1px rgb(0 0 6/5%),0 2px 14px 4px rgb(0 0 6/20%)}
:root[data-theme=dark] dialog.adw-alert{background:#36363a}@media (prefers-color-scheme:dark){:root:not([data-theme=light]) dialog.adw-alert{background:#36363a}}
dialog.adw-alert::backdrop{background:rgb(0 0 6/32%)}dialog.adw-alert h2{font-size:123%;font-weight:800;margin:0 0 10px}
dialog.adw-alert p{margin:0 0 6px;white-space:pre-line;overflow-wrap:anywhere}.adw-alert-b{display:flex;gap:12px;margin-top:18px}.adw-alert-b>.adw-btn{flex:1;border-radius:999px;min-height:40px}
.adw-alert-b .destructive-t{color:var(--adw-destructive)}.adw-alert-b .suggested-t{color:var(--adw-accent)}
.adw-alert-sw{display:flex;align-items:center;gap:12px;margin:14px 0 0;padding:0 12px;min-height:50px;border-radius:12px;text-align:left;
background:var(--adw-card);box-shadow:0 0 0 1px rgb(0 0 6/3%),0 1px 3px 1px rgb(0 0 6/7%),0 2px 6px 2px rgb(0 0 6/3%);cursor:pointer}.adw-alert-sw[hidden]{display:none}.adw-alert-sw>span{flex:1}
.pop .mi.off{cursor:default;opacity:.55}.pop .mi.off:hover{background:none}
.adw-note,.adw-empty{margin:0}.adw-note a{color:var(--adw-accent);margin-left:8px}.adw-note a.said{margin-left:0}.adw-rt .sel{user-select:text;cursor:text}
.adw-status{display:flex;flex-direction:column;align-items:center;text-align:center;gap:12px;padding:48px 12px}.adw-status .big{width:128px;height:128px;opacity:.55}
.adw-status p{margin:0;max-width:60ch}
.ks-spark{display:inline-flex;align-items:flex-end;gap:1px;height:22px;margin-right:6px}.ks-spark>span{width:2px;border-radius:1px;background:var(--adw-success-bg)}
.ks-spark>.none{background:color-mix(in srgb,currentColor 15%,transparent)}.ks-spark>.dip{background:var(--adw-warning-bg)}
.ks-spark>.part,.ks-spark>.down{background:var(--adw-error-bg)}
@media (max-width:1150px){.ks-spark{display:none}}
/* a fold: GtkExpander with its heading */
details.adw-fold>summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:6px;color:inherit}
details.adw-fold>summary::-webkit-details-marker{display:none}
details.adw-fold>summary>.arrow{margin:0 -2px 0 -4px}details.adw-fold[open]>summary>.arrow{transform:rotate(90deg)}details.adw-fold>.adw-col{margin-top:14px}
/* a machine: the hero above its view switcher (Kiwi Server's render_hero) */
.adw-hero{display:flex;gap:14px;padding:16px 0 2px;margin-top:-18px}.adw-ov{margin-top:18px}.adw-hero>.ks-dot{margin-top:13px}
.adw-hc{flex:1;display:flex;flex-direction:column;gap:3px}.adw-h1{display:flex;align-items:center;gap:10px}
.adw-story{margin-top:2px}.adw-chips{display:flex;gap:6px;margin-top:4px;flex-wrap:wrap}
.adw-vs{display:flex;justify-content:center;gap:3px;min-height:34px;margin:8px 0 2px}
.adw-vs a{display:inline-flex;align-items:center;gap:6px;padding:2px 12px;min-height:34px;box-sizing:border-box;border-radius:9px;color:inherit;
text-decoration:none;font-weight:700}.adw-vs a:hover{background:color-mix(in srgb,currentColor 7%,transparent)}
.adw-vs a.on{background:color-mix(in srgb,currentColor 10%,transparent)}.adw-vs .ico{width:16px;height:16px}
/* the "?" of a group, and a row's ⋮: popovers */
details.adw-help,details.adw-menu{position:relative;display:inline-flex;margin:0}
details.adw-help>summary,details.adw-menu>summary{list-style:none;width:34px;height:34px;min-height:34px}
details.adw-help>summary,details.adw-help>summary.adw-btn{width:22px;height:22px;min-height:22px;min-width:22px;font-weight:700}
details.adw-help>summary::-webkit-details-marker,details.adw-menu>summary::-webkit-details-marker{display:none}
.adw-pop{width:min(420px,80vw);padding:10px 12px}.adw-pop p{margin:0 0 8px}
/* the frame: Kiwi Server's sidebar (its own header bar, Find under it, the areas, the machines by state, the store) */
.shell{grid-template-columns:clamp(250px,27vw,340px) minmax(0,1fr)}
.side.adw-side{padding:0;gap:0;background:var(--adw-side);border-right:1px solid rgb(0 0 6/7%)}
.side.adw-side:has(details[open]){z-index:30}
.adw-shb{display:grid;grid-template-columns:auto auto 1fr auto;align-items:center;gap:6px;min-height:47px;padding:0 6px;position:sticky;top:0;background:var(--adw-side);z-index:2}
.adw-shb .adw-wt{display:flex;flex-direction:column;align-items:center;min-width:0;line-height:normal;text-align:center;padding:0 6px}
.adw-wt b{font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%}
.adw-wt small{font-size:smaller;opacity:.55;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%}
.adw-shb details.pm>summary{background:transparent;width:34px;height:34px;border-radius:9px}
.adw-shb details.pm>summary:hover,.adw-shb details.pm[open]>summary{background:color-mix(in srgb,currentColor 7%,transparent)}
.adw-shb .adw-btn{width:34px;padding:0}.adw-shb .ico,header.hb .ib .ico{width:17px;height:17px;stroke-width:2.1}
.adw-find{margin:0 8px 6px;position:relative}.adw-find input{width:100%;padding-left:32px;box-sizing:border-box}
.adw-find .ico{position:absolute;left:9px;top:9px;width:16px;height:16px;opacity:.8}
.adw-nav{display:flex;flex-direction:column;padding:6px 0 4px;flex:1}
.adw-nav .nav{display:flex;align-items:center;gap:10px;min-height:36px;padding:7px 12px;margin:0 6px 2px;border-radius:9px;color:inherit;text-decoration:none;box-sizing:border-box}
.adw-nav .nav:hover{background:color-mix(in srgb,currentColor 7%,transparent)}.adw-nav .nav.on{background:color-mix(in srgb,currentColor 10%,transparent)}
.adw-nav .nav .ico{width:18px;height:18px;stroke-opacity:.78}.adw-nav .nav>span:first-of-type{flex:1}
.adw-nav .count{font-size:82%;opacity:.55}.adw-nav .ks-pill{font-size:.66em}
.adw-nav .grp{font-size:.72em;font-weight:700;opacity:.55;margin:14px 10px 2px 10px;letter-spacing:.06em;color:inherit}
.adw-found{display:none;flex-direction:column;padding:6px 0}.adw-side.finding .adw-nav{display:none}.adw-side.finding .adw-found{display:flex}
.adw-found a,.adw-found p{display:flex;flex-direction:column;gap:1px;padding:5px 12px;margin:0 6px 2px;border-radius:9px;color:inherit;text-decoration:none}
.adw-found a:hover{background:color-mix(in srgb,currentColor 7%,transparent)}
.adw-mi{font-weight:400;min-height:32px}
.adw-found span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.adw-found small{font-size:82%;opacity:.55}
.adw-foot{position:sticky;bottom:0;background:var(--adw-side);border-top:1px solid rgb(0 0 6/7%)}
.adw-states{display:flex;flex-direction:column;gap:2px;margin:8px 8px 4px 10px}
.adw-states a{display:flex;align-items:center;gap:8px;padding:1px 4px;border-radius:9px;color:inherit;text-decoration:none;font-size:82%;line-height:140%}
.adw-states a:hover{background:color-mix(in srgb,currentColor 7%,transparent)}.adw-states a span:nth-child(2){flex:1}.adw-states a b{font-weight:400;opacity:.55}
.adw-store{display:flex;align-items:center;gap:8px;margin:4px 6px 4px 12px}.adw-store span{flex:1;font-size:82%}.adw-store form{margin:0}
.adw-store .ico{width:16px;height:16px}
details.adw-me{display:block;margin:0 4px 4px}details.adw-me>summary,.adw-shell details.adw-me>summary{display:flex;align-items:center;justify-content:flex-start;gap:8px;width:100%;min-height:34px;
height:auto;padding:5px 8px;box-sizing:border-box;border-radius:9px;background:none}
details.adw-me>summary:hover,details.adw-me[open]>summary{background:color-mix(in srgb,currentColor 7%,transparent)}
.adw-me summary b,.adw-me summary small{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.adw-me summary small{flex:1;font-size:82%;opacity:.55}
details.adw-me>summary .ico{width:16px;height:16px;flex:none;transform:rotate(-90deg);opacity:.55}.adw-me .mi b{font-weight:400;font-size:inherit}
.adw-face{flex:none;width:24px;height:24px;border-radius:50%;display:grid;place-items:center;font-size:10px;font-weight:700}
/* the content's header bar: AdwHeaderBar, 47 px, its buttons flat */
header.hb{min-height:47px;padding:0 6px;background:var(--adw-bg)}header.hb .ib{width:34px;height:34px;border-radius:9px}header.hb .ib .ico{width:16px;height:16px}
header.hb h1{font-size:1em;font-weight:700}.hb-t small{font-size:smaller;opacity:.55;color:inherit}
/* Settings (ui.settings): Kiwi Server's list of sections (GtkListBox .navigation-sidebar, 180 px) beside the section's page */
.adw-settings{display:grid;grid-template-columns:200px minmax(0,1fr);gap:0 24px;margin:0;align-items:start}
.adw-snav{position:sticky;top:12px;display:flex;flex-direction:column;gap:2px;padding-right:12px;border-right:1px solid var(--adw-shade)}
.adw-snav a{display:block;padding:8px 10px;border-radius:9px;color:inherit;text-decoration:none;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.adw-snav a:hover{background:color-mix(in srgb,currentColor 7%,transparent)}.adw-snav a.on{background:color-mix(in srgb,currentColor 10%,transparent);font-weight:700}
.adw-snav a[hidden]{display:none}.adw-shead{margin:14px 10px 4px;font-size:.8em}.adw-shead:first-child{margin-top:2px}
.adw-only{display:flex!important;gap:8px;align-items:center;margin-top:10px;border-top:1px solid var(--adw-shade);border-radius:0!important;white-space:normal!important;font-size:.85em}
.adw-tick{width:14px;height:14px;border-radius:4px;border:2px solid color-mix(in srgb,currentColor 35%,transparent);flex:none}
.adw-only.on .adw-tick{background:var(--adw-accent-bg);border-color:var(--adw-accent-bg)}
.adw-spages{min-width:0}.adw-spage[hidden]{display:none}.adw-spage .boxed-list>*+*{border-top:1px solid var(--adw-shade)}
.adw-sbar{grid-column:1/-1;position:sticky;bottom:0;display:flex;gap:12px;align-items:center;justify-content:flex-end;padding:12px 0;margin-top:18px;
background:var(--adw-bg);border-top:1px solid var(--adw-shade)}.adw-sbar>span{flex:1}
label.adw-set,label.adw-set .title,.adw-set summary .title{font-weight:400}.adw-set .adw-rs{gap:6px}.adw-set select.adw-combo{max-width:clamp(180px,42vw,420px);width:auto;margin:0}
.adw-set textarea{width:100%;box-sizing:border-box;font-family:monospace;margin:6px 0}
.adw-entry.adw-set{flex-direction:row;align-items:center}.adw-entry.adw-set>.adw-rt{display:flex;flex-direction:column;flex:1;min-width:0;cursor:text}
.adw-entry.adw-set>.adw-rt{position:relative}.adw-ehint{max-width:28ch;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.adw-entry.adw-set:not(:focus-within):has(input:placeholder-shown) .adw-elabel{font-size:inherit;opacity:.55;margin:0}
.adw-entry.adw-set:not(:focus-within):has(input:placeholder-shown) input{position:absolute;opacity:0;height:1px;min-height:0;margin:0}
.adw-entry.adw-set:focus-within .adw-ehint,.adw-entry.adw-set:has(input:not(:placeholder-shown)) .adw-ehint{display:none}
.adw-entry.adw-set input{width:100%;border:0;color:inherit;font:inherit;font-weight:400}.adw-entry.adw-set .adw-elabel{font-weight:400}.adw-set .subtitle.error{color:var(--adw-error)}
.adw-sheet{margin:0}.adw-sheet .boxed-list>*+*{border-top:1px solid var(--adw-shade)}.adw-sheet>.adw-sbar{margin-top:0}
details.adw-gfold>summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:6px;color:inherit}
details.adw-gfold>summary::-webkit-details-marker{display:none}details.adw-gfold>summary>.adw-gh{flex:1}
details.adw-gfold[open]>summary>.adw-exparrow{transform:rotate(-90deg)}details.adw-gfold>.boxed-list{margin-top:12px}
.adw-status>div{display:flex;gap:12px;justify-content:center;margin-top:12px}
label.adw-entry.adw-text textarea{width:100%;box-sizing:border-box;font-family:monospace;margin:2px 0 8px;background:none;padding:0}
input.adw-sw{appearance:none;-webkit-appearance:none;box-sizing:border-box;flex:none;width:48px;min-width:48px;height:26px;min-height:26px;max-height:26px;padding:0;margin:0;border-radius:13px;position:relative;cursor:pointer;
background:color-mix(in srgb,currentColor 15%,transparent);transition:background .2s}
input.adw-sw::after{content:"";position:absolute;top:3px;left:3px;width:20px;height:20px;border-radius:50%;background:#fff;box-shadow:0 2px 4px rgb(0 0 6/20%);transition:left .2s}
input.adw-sw:checked{background:var(--adw-accent-bg)}input.adw-sw:checked::after{left:25px}input.adw-sw:focus-visible{outline:2px solid var(--adw-accent)}
.adw-check{display:flex;gap:6px;align-items:center;font-size:.85em;white-space:nowrap}.adw-search{width:100%;box-sizing:border-box;margin-top:8px}
.adw-cat[hidden],.adw-cat [hidden]{display:none}.adw-hit{outline:2px solid var(--adw-accent);outline-offset:2px;border-radius:12px}
.adw-set .mono{font-family:monospace}.adw-said{margin:0 0 12px}
.adw-sgroup{display:contents}.adw-sback,.adw-sidebtn,.adw-scrim,.adw-narrow{display:none}.c-tick{margin:0;display:flex;align-items:center;font-weight:400}
/* from 760 to 860 px Kiwi Server's sidebar still stands beside the page (the page's own narrow frame stays the classic look's) */
@media (min-width:761px) and (max-width:860px){.shell.adw-shell{display:grid}.adw-shell>aside.adw-side{display:flex}.adw-shell .top,.adw-shell .bar{display:none}
.adw-settings{grid-template-columns:170px minmax(0,1fr);gap:0 16px}}
/* a machine's tabs as Kiwi Server's narrow view switcher (its icon above its name) where the page's column is narrow */
@media (max-width:860px){.adw-shell .adw-vs{gap:0;margin:6px 0 0}.adw-shell .adw-vs a{flex:1 1 0;min-width:0;flex-direction:column;gap:2px;padding:4px 2px;
min-height:52px;font-size:.78em}.adw-vs a span{max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.adw-vs .ico{width:18px;height:18px}}
/* A phone's width: the page as Kiwi Server at its narrowest (under 760 px). A row with a line and buttons puts its buttons
   under its text, so that the text keeps the width (the owner, 13 Dec 2026, on his phone). The header bar alone on top, its first button
   (and the bottom bar's More) the sidebar over the page, with Find, ☰, +, the areas, the machines by state and the store;
   menus, a group's ⓘ and the Preferences as sheets from the foot, a question as a bottom sheet; at least 44 px to tap;
   tables leave out Kiwi Server's columns and give way rather than reach past the screen; Settings' sections a list that
   opens a section (back returns to it); Save at the foot only once something was changed. */
@media (max-width:760px){
.adw-shell .top,.adw-shell .adw-wide{display:none}.adw-shell .pop .adw-narrow{display:flex}.adw-shell .pop form.adw-narrow{display:block}
.adw-row:has(.subtitle):has(.adw-rs .adw-btn){flex-wrap:wrap;row-gap:4px;padding-top:8px;padding-bottom:8px}
.adw-row:has(.subtitle):has(.adw-rs .adw-btn)>.adw-rt{flex:1 1 calc(100% - 28px)}
.adw-row:has(.subtitle):has(.adw-rs .adw-btn)>.adw-rs{margin-left:auto}
.adw-rs:has(>.adw-pills){flex:0 1 auto;flex-wrap:wrap;justify-content:flex-end}.adw-pills{margin-right:auto}
.adw-shell>aside.adw-side{display:flex;position:fixed;top:0;bottom:0;left:0;z-index:40;width:min(340px,88vw);height:auto;transform:translateX(-100%);
visibility:hidden;transition:transform .2s ease,visibility 0s linear .2s;box-shadow:0 0 0 1px rgb(0 0 6/7%),0 4px 24px rgb(0 0 6/24%);overscroll-behavior:contain}
html.adw-sideopen .adw-shell>aside.adw-side{transform:none;visibility:visible;transition:transform .2s ease}
html.adw-sideopen .adw-scrim{display:block;position:fixed;inset:0;z-index:39;background:rgb(0 0 6/32%)}html.adw-sideopen{overflow:hidden}
.adw-shell .adw-sidebtn{display:inline-flex}
.adw-shell header.hb{grid-template-columns:auto minmax(0,1fr) auto;gap:4px;padding:4px 6px;min-height:52px}
.adw-shell header.hb .ib,.adw-shell header.hb details.pm>summary{width:44px;height:44px}
.adw-shell main.adw-main{padding:18px 12px calc(84px + env(safe-area-inset-bottom,0px))}
.adw-shell .bar>a{min-height:44px}.adw-shell .bar>.adw-sidemore{display:flex;flex-direction:column;align-items:center;gap:2px;padding:6px 2px;min-height:44px;
border-radius:8px;background:none;color:var(--muted);font:inherit;font-size:.74rem;font-weight:400}.adw-shell .bar .ico{width:22px;height:22px}
.adw-shell .adw-shb{min-height:52px}.adw-shell .adw-shb details.pm>summary,.adw-shell .adw-shb .adw-btn{width:44px;height:44px}
.adw-shell .adw-nav .nav{min-height:44px}.adw-shell .adw-foot{position:static}.adw-shell .adw-states a{min-height:44px;font-size:inherit}
.adw-shell details.pm>.pop{position:fixed;left:0;right:0;bottom:0;top:auto;z-index:50;width:auto;min-width:0;max-width:none;max-height:75vh;overflow:auto;
border:0;border-radius:12px 12px 0 0;padding:8px 8px calc(8px + env(safe-area-inset-bottom,0px));box-shadow:0 -4px 24px rgb(0 0 6/24%)}
.adw-shell details.pm[open]>summary::before{content:"";position:fixed;inset:0;z-index:49;background:rgb(0 0 6/32%);cursor:default}
.adw-shell .pop .mi{min-height:48px;white-space:normal}
dialog.adw-alert{width:100%;max-width:100%;margin:auto 0 0;border-radius:13px 13px 0 0;padding:24px 18px calc(18px + env(safe-area-inset-bottom,0px))}
dialog.adw-alert .adw-alert-b>.adw-btn{min-height:48px}
.adw-shell button,.adw-shell .btn,.adw-shell .adw-btn,.adw-shell input,.adw-shell select{min-height:44px}
.adw-shell input[type=checkbox],.adw-shell input[type=radio]{min-height:0}.adw-shell .adw-entry input{min-height:26px}.adw-shell .adw-switch{min-height:26px}
.adw-shell .adw-btn.circular,.adw-shell details.pm>summary,.adw-shell details.adw-help>summary{width:44px;min-width:44px;height:44px;min-height:44px}
.adw-shell details.adw-me>summary{width:100%}
.adw-shell .adw-hs>details.adw-help{height:44px}.adw-shell main details:not(.pm)>summary{min-height:44px}.adw-shell main details:not(.pm)>summary:not([class]){padding:11px 0}.adw-switch::before{content:"";position:absolute;inset:-9px -2px}
.adw-counts{gap:6px 8px;padding:0}
.adw-tr{grid-template-columns:44px minmax(96px,1fr) minmax(0,112px) minmax(0,72px);column-gap:8px;padding:7px 8px;min-height:48px}
.adw-shell .adw-tr.adw-thead{min-height:44px}.adw-tr>.c-tick{align-self:stretch;margin:-7px 0 -7px -8px;padding-left:8px;justify-content:center}
.c-tick input{margin:0;width:20px;height:20px}
.adw-tr .ks-pill{max-width:100%;white-space:normal;overflow-wrap:anywhere;text-align:center;border-radius:10px;vertical-align:middle}
.hide-narrow-use .c-load{display:block;grid-column:2/-1;margin-top:-4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.adw-shell .adw-mbar{bottom:calc(60px + env(safe-area-inset-bottom,0px))}
.adw-settings{display:block}.adw-settings>.adw-snav{position:static;display:flex;flex-direction:column;gap:0;padding:0;border:0;margin:0}
.adw-sgroup{display:flex;flex-direction:column;margin:0 0 24px;background:var(--adw-card);border-radius:12px;overflow:hidden;
box-shadow:0 0 0 1px rgb(0 0 6/3%),0 1px 3px 1px rgb(0 0 6/7%),0 2px 6px 2px rgb(0 0 6/3%)}.adw-sgroup:not(:has(>a:not([hidden]))){display:none}
.adw-snav .adw-sgroup>a{display:flex;align-items:center;gap:6px;min-height:50px;padding:0 14px;border-radius:0;white-space:normal}
.adw-snav .adw-sgroup>a::after{content:"";flex:none;width:7px;height:7px;margin:0 4px 0 auto;border:solid currentColor;border-width:0 2px 2px 0;transform:rotate(-45deg);opacity:.55}
.adw-snav .adw-sgroup>a.on{background:none;font-weight:400}.adw-sgroup>a~a{border-top:1px solid var(--adw-shade)}
.adw-snav .adw-shead{margin:0 2px 10px;font-size:.8em}.adw-snav .adw-only{margin:0;padding:8px 4px;min-height:44px;border:0}
.adw-settings>.adw-spages,.adw-settings.adw-in>.adw-snav{display:none}.adw-settings.adw-in>.adw-spages{display:block}
.adw-sback{display:flex;align-items:center;gap:6px;margin:-8px 0 14px -6px}
.adw-sbar{position:static;padding:12px 0 0;margin-top:18px;border-top:0;background:none;flex-wrap:wrap}.adw-sbar>span{flex:1 1 100%}
.adw-sbar>.adw-btn{flex:1;padding:10px 12px}
.adw-settings:not(.adw-in):not(.adw-dirty)>.adw-sbar{display:none}
.adw-dirty>.adw-sbar{position:sticky;bottom:calc(60px + env(safe-area-inset-bottom,0px));padding:8px 0;border-top:1px solid var(--adw-shade);background:var(--adw-bg)}
.adw-toast{bottom:calc(76px + env(safe-area-inset-bottom,0px))}}
/* a folder of a backup (the drafts of 28 Dec 2026) */
.fb svg{width:19px;height:19px;flex:none;display:block}.fb button:where(:not(.mi,.adw-btn)){min-height:0;padding:0;background:none;border:0;font:inherit;color:inherit;text-align:left;cursor:pointer}
.fb-bar{display:flex;gap:8px;margin:0 0 10px}.fb details.fb-pick>summary{display:inline-flex;align-items:center;gap:8px;width:auto;padding:7px 12px;background:color-mix(in srgb,currentColor 10%,transparent)}.fb details.fb-pick>.pop{left:0;right:auto;max-height:60vh;overflow:auto}
.fb-pick .mi.on{font-weight:700;background:color-mix(in srgb,var(--adw-accent-bg) 12%,transparent)}
.fb-crumb{display:flex;align-items:center;gap:6px;margin:4px 2px 10px;font-weight:700;flex-wrap:wrap;overflow-wrap:anywhere}.fb .fb-crumb button{color:var(--adw-accent);font-weight:600}
.fb-crumb button:hover,.fb .nm:is(button):hover{text-decoration:underline}.fb-crumb i{font-style:normal;opacity:.4}.fb-crumb .n{margin-left:auto;font-weight:400;font-size:.9em;opacity:.6;white-space:nowrap}
.fb-jump{display:flex;gap:6px;margin:0 0 10px;flex-wrap:wrap}.fb .fb-jump button{padding:3px 11px;border-radius:99px;background:color-mix(in srgb,currentColor 8%,transparent);font-size:.88em;font-weight:600}
.fb .fb-jump button.on{background:var(--adw-accent-bg);color:#fff}
.fb .boxed-list{overflow:hidden}.fb table{width:100%;border-collapse:collapse;table-layout:auto}.fb th{font-size:.82em;text-align:left;font-weight:700;padding:9px 10px;color:color-mix(in srgb,currentColor 65%,transparent)}
.fb th[colspan]{padding-left:40px}.fb td.t,.fb th.t{width:18px;padding-right:0}.fb input[type=checkbox]{width:18px;height:18px;margin:0;display:block;cursor:pointer;accent-color:var(--adw-accent-bg)}.fb input[hidden]{display:none}
.fb td.d,.fb th.d{width:20px}.fb td.d button{display:block;padding:6px;margin:-6px;opacity:.65}.fb td.d button:hover{opacity:1}.fb tr.sel td{background:color-mix(in srgb,var(--adw-accent-bg) 9%,transparent)}
.fb-foot,.fb-wait{position:fixed;bottom:16px;left:50%;transform:translateX(-50%);width:max-content;z-index:60;align-items:center;gap:14px;background:#303035;color:#fff;border-radius:13px;padding:10px 12px 10px 18px;box-shadow:0 6px 22px rgb(0 0 0/28%);white-space:nowrap}
.fb-foot{display:none;z-index:50}.fb-wait{display:flex}.fb-foot.on,.fb:has(input[name=pick]:checked) .fb-foot{display:flex}body:has(.fb-wait) .fb .fb-foot{display:none!important}
.fb-foot .n{display:flex;gap:14px;align-items:baseline}.fb-foot b,.fb-wait b{font-weight:600}.fb-foot small{font-size:1em;opacity:.75}.fb .fb-foot button{font-weight:600;padding:6px 8px}.fb .fb-foot .go{background:var(--adw-accent-bg);border-radius:9px;padding:8px 15px;font-weight:700}
.fb:has(.fb-foot.on){padding-bottom:64px}@media(min-width:701px){.fb-foot,.fb-wait{left:calc(50% + 159px)}}.fb th button{font-weight:700}.fb td{padding:0 10px;height:41px;border-top:1px solid var(--adw-shade)}.fb td.r,.fb th.r{text-align:right;white-space:nowrap}
.fb td.w{color:color-mix(in srgb,currentColor 65%,transparent);white-space:nowrap;font-size:.93em}.fb td.c{width:30px;padding-right:0}.fb td.c.folder{color:var(--adw-accent-bg)}.fb .nm{overflow-wrap:anywhere}.fb button.nm{display:block;width:100%;padding:10px 0}
.fb tr.mon td{height:30px;background:color-mix(in srgb,currentColor 4%,transparent);font-weight:700;font-size:.86em}
.fb-pages{display:flex;gap:8px;justify-content:center;margin:14px 0 0}
.fb-wait span{opacity:.75;min-width:2.5em}.fb-wait button{min-height:0;background:none;border:0;color:#fff;font:inherit;font-weight:600;padding:6px 8px;cursor:pointer}
@media(max-width:700px){.fb .hid{display:none}.fb td{height:52px;padding:0 6px}.fb th[colspan]{padding-left:36px}.fb td.t,.fb th.t{padding-left:10px}
.fb-foot,.fb-wait{bottom:calc(76px + env(safe-area-inset-bottom,0px));gap:10px;padding:8px 10px 8px 14px;max-width:calc(100vw - 16px);box-sizing:border-box}.fb-foot .n{flex-direction:column;gap:0}.fb-foot small{font-size:.86em}.fb-wait b{white-space:normal}
.fb-crumb .n{margin-left:0;flex-basis:100%}}
"""

# Find (Ctrl+K) in the sidebar as Kiwi Server's: what is typed is asked of /find (kiwiserver.ui.find, the same code
# Kiwi Server ranks with); what it finds stands where the areas stood; Enter opens the first, Escape empties it.
FIND_JS = """<script>(function(){var s=document.querySelector('aside.adw-side');if(!s)return;var i=s.querySelector('.adw-find input'),
o=s.querySelector('.adw-found'),t=null,n=0;if(!i)return;
function go(a){if(!a)return;if(a.dataset.post){var f=document.getElementById('adw-findpost');f.action=a.dataset.post;
f.querySelectorAll('.x').forEach(function(x){x.remove()});JSON.parse(a.dataset.fields||'{}');var fs=JSON.parse(a.dataset.fields||'{}');
for(var k in fs){var h=document.createElement('input');h.type='hidden';h.name=k;h.value=fs[k];h.className='x';f.appendChild(h)}
var c=a.dataset.confirm||'',q=c.indexOf('? ');if(c&&window.adwAsk){adwAsk([q<0?c:c.slice(0,q+1),q<0?'':c.slice(q+2),a.querySelector('span').textContent.replace(/…$/,''),false],function(){f.submit()});return}
if(c&&!confirm(c))return;f.submit()}else location.href=a.href}
function show(q){var me=++n;if(!q.trim()){s.classList.remove('finding');o.innerHTML='';return}
fetch('/find?q='+encodeURIComponent(q),{credentials:'same-origin'}).then(function(r){return r.json()}).then(function(d){if(me!=n)return;
o.innerHTML='';(d.found||[]).forEach(function(h,k){var a=document.createElement('a');a.href=h.href||'#';if(h.post){a.dataset.post=h.post;
a.dataset.fields=JSON.stringify(h.fields||{});if(h.confirm)a.dataset.confirm=h.confirm}if(!k)a.className='first';
var b=document.createElement('span');b.textContent=h.title;var c=document.createElement('small');c.textContent=[h.kind,h.where].filter(Boolean).join(' · ');
a.appendChild(b);a.appendChild(c);a.addEventListener('click',function(e){e.preventDefault();i.value='';s.classList.remove('finding');go(a)});o.appendChild(a)});
if(!(d.found||[]).length){var p=document.createElement('p');p.className='caption dim';p.textContent='Nothing of that name: a machine, an area, an app, a service, a setting, or something to do.';o.appendChild(p)}
s.classList.add('finding')})}
i.addEventListener('input',function(){clearTimeout(t);t=setTimeout(function(){show(i.value)},120)});
i.addEventListener('keydown',function(e){if(e.key=='Enter'){e.preventDefault();var a=o.querySelector('a');if(a){i.value='';s.classList.remove('finding');go(a)}}
else if(e.key=='Escape'){i.value='';show('')}});
document.addEventListener('keydown',function(e){if((e.ctrlKey||e.metaKey)&&!e.altKey&&!e.shiftKey&&(e.key=='k'||e.key=='K')){e.preventDefault();
if(window.adwSide&&matchMedia('(max-width:760px)').matches)adwSide(true);i.focus();i.select()}})})()</script>"""

# At a phone's width the sidebar is a page over the page (Kiwi Server's under 760 px is a page of its own): the header
# bar's first button and the bottom bar's More open it, the shade beside it, Escape or a wider window close it.
SIDEBAR_JS = """<script>(function(){var h=document.documentElement,s=document.getElementById('adw-side');if(!s)return;
function set(on){h.classList.toggle('adw-sideopen',on);document.querySelectorAll('[data-side][aria-controls]').forEach(function(b){b.setAttribute('aria-expanded',on?'true':'false')})}
window.adwSide=function(on){set(on===undefined?!h.classList.contains('adw-sideopen'):!!on)};
document.addEventListener('click',function(e){var b=e.target.closest&&e.target.closest('[data-side]');if(!b)return;e.preventDefault();adwSide(b.classList.contains('adw-scrim')?false:undefined)});
document.addEventListener('keydown',function(e){if(e.key=='Escape'&&h.classList.contains('adw-sideopen')&&!document.querySelector('details.pm[open]')&&!s.classList.contains('finding'))set(false)});
var wide=matchMedia('(min-width:761px)');(wide.addEventListener?wide.addEventListener('change',function(m){if(m.matches)set(false)}):0)})()</script>"""

# The page's alert dialog, as Kiwi Server's AdwAlertDialog (the UX review of 8 Dec 2026: the page asked with the
# browser's OK/Cancel): a form or a button with data-ask shows it first, its heading, its body, Cancel and the verb
# (red where it removes or restarts something); Escape is Cancel. Without JavaScript a form is sent as it is.
ALERT = """<dialog id="adw-alert" class="adw-alert" aria-labelledby="adw-alert-h"><h2 id="adw-alert-h" class="heading"></h2><p></p><div class="adw-alert-l" hidden></div>
<label class="adw-alert-sw" hidden><span></span><input class="adw-sw" type="checkbox" role="switch"></label>
<div class="adw-alert-b"><button type="button" class="adw-btn cancel">Cancel</button><button type="button" class="adw-btn verb"></button></div></dialog>
<script>(function(){var d=document.getElementById('adw-alert');if(!d||!d.showModal)return;var go=null,v=d.querySelector('.verb'),sw=d.querySelector('.adw-alert-sw'),on=sw.querySelector('input'),l=d.querySelector('.adw-alert-l'),sn='',so=false;
function ask(a,then){d.querySelector('h2').textContent=a[0];var p=d.querySelector('p');p.textContent=a[1]||'';p.hidden=!a[1];
sn=a[4]&&a[4].name||'';sw.hidden=!sn;sw.querySelector('span').textContent=sn?a[4].label:'';so=!!(sn&&a[4].off);on.checked=so;who(a[5]);
v.textContent=a[2]||'OK';v.className='adw-btn verb '+(a[3]?'destructive-t':'suggested-t');go=then;d.showModal();v.focus()}
/* whom it is for, and whom not and why (Power on for several) */
function who(w){l.textContent='';l.hidden=!w;if(!w)return;var add=function(p,tag,text){var e=document.createElement(tag);e.textContent=text;p.appendChild(e);return e};
add(add(l,'div',''),'b',w.names);w.not.forEach(function(x){var r=add(l,'div','');r.className='warn-t';add(r,'b',x.name);r.appendChild(document.createTextNode(': not woken · '));
if(x.go)add(r,'a',x.line).href=x.go;else r.appendChild(document.createTextNode(x.line))})}
function put(f){if(!f)return;f.querySelectorAll('input[data-sw]').forEach(function(x){x.remove()});if(sn&&(so?!on.checked:on.checked)){var h=document.createElement('input');h.type='hidden';h.dataset.sw='1';h.name=sn;h.value='1';f.appendChild(h)}}
d.querySelector('.cancel').onclick=function(){d.close()};v.onclick=function(){var g=go;d.close();if(g)g()};
d.addEventListener('close',function(){go=null});window.adwAsk=ask;
document.addEventListener('submit',function(e){var f=e.target;if(!f.dataset||!f.dataset.ask)return;e.preventDefault();var s=e.submitter;
ask(JSON.parse(f.dataset.ask),function(){if(s&&s.name){var h=document.createElement('input');h.type='hidden';h.name=s.name;h.value=s.value;f.appendChild(h)}
if(f.elements.peer_confirmed)f.elements.peer_confirmed.value='1';
if(f.elements.action&&f.elements.action.value==='remove-left')f.elements.confirmed.value='1';
put(f);HTMLFormElement.prototype.submit.call(f)})},true);
document.addEventListener('click',function(e){var b=e.target.closest&&e.target.closest('button[data-ask]');if(!b||b.form&&b.form.dataset.ask)return;
if(b.dataset.asked){delete b.dataset.asked;return}e.preventDefault();e.stopPropagation();ask(JSON.parse(b.dataset.ask),function(){put(b.form);b.dataset.asked=1;b.click()})},true)})()</script>"""

# a row with somewhere to go opens it at a click anywhere on it (not on its own buttons): an AdwActionRow's activation;
# a column as wide as Kiwi Server's AdwClamp gives it (1040 px at most, tightening from 760 px)
ROW_JS = """<script>(function(){document.addEventListener('click',function(e){var r=e.target.closest&&e.target.closest('.adw-row[data-go],.adw-tr[data-go]');
if(!r||e.target.closest('a,button,summary,form,details,input,select,textarea,label'))return;var g=r.dataset.go;
if(g=='button'){var b=r.querySelector('.adw-rs button,.adw-rs a');if(b)b.click()}else if(/^https?:/.test(g))window.open(g,'_blank','noopener');else location.href=g});
function clamp(){var m=document.querySelector('main.adw-main');if(!m)return;var w=m.clientWidth,lo=760,hi=1040,up=lo+3*(hi-lo),c;
if(w<=lo)c=w;else if(w>=up)c=hi;else{var p=(w-lo)/(up-lo);c=lo+(hi-lo)*(1-Math.pow(1-p,3))}m.style.setProperty('--clamp',Math.round(c-28)+'px')}
clamp();addEventListener('resize',clamp);
function dirty(e){var f=e.target.form;if(f&&f.querySelector(':scope>.adw-sbar'))f.classList.add('adw-dirty')}
document.addEventListener('input',dirty);document.addEventListener('change',dirty)})()</script>"""
