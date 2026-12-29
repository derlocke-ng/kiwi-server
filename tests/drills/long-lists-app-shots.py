#!/usr/bin/env python3
"""Long lists in Kiwi Server with the large made-up network (backlog 396): how many rows Machines, Devices, Accounts, Access rules, Services
and Backups show at first, after Show 50 more and with something in their search, the network map's boxes per site and one of them
opened. Each a picture and a line `long-lists: …`; ends with OK, or with what was not as it should be.

    KIWI_SHOTS=FOLDER KIWI_PREVIEW_MANY=300 [KIWI_SHOTS_SIZE=480x900] tests/drills/app-preview.sh tests/drills/long-lists-app-shots.py
"""
import os
import runpy
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.argv = [os.path.join(HERE, "app-shots.py")] + sys.argv[1:]
shots = runpy.run_path(os.path.join(HERE, "app-shots.py"), run_name="app_shots")
gui, shot, settled, BASE = shots["gui"], shots["shot"], shots["settled"], shots["BASE"]
Gtk, Adw = shots["Gtk"], shots["Adw"]
WRONG = []


def rows(page):
    """The rows of the lists on a page that stand for something (no head, no search, no button)."""
    return [w for w in gui.below(page) if isinstance(w, Gtk.ListBoxRow) and not isinstance(w, Adw.ButtonRow)
            and "ks-thead" not in w.get_css_classes() and not isinstance(w, (Adw.SwitchRow, Adw.EntryRow, Adw.ComboRow))]


def said(what, ok, text):
    print("long-lists: %s: %s%s" % (what, text, "" if ok else "  <-- WRONG"), flush=True)
    if not ok:
        WRONG.append(what)


def more(page):
    return [w for w in gui.below(page) if isinstance(w, Adw.ButtonRow) and w.get_title().startswith("Show ")]


def script(win):
    yield 1200
    win.open_path(shots["FLEET"], sync=False)
    waited = 0
    while (win.polling or not win.live) and waited < 90000:
        yield 500
        waited += 500
    BASE[0] = shots["threading"].active_count()
    yield from settled()
    for n, (do, word) in enumerate((("/machines", None), ("/services", "cloud"), ("/devices", None), ("/accounts", "zoe"),
                                    ("/access", None), ("/backups", "berl")), 1):
        win.ui_action(do)()
        win.split.set_show_content(True)
        yield from settled(3000)
        name, page = "%02d-%s" % (n, do[1:]), win.pages.get_visible_child()
        first, button = len(rows(page)), more(page)
        said(do, bool(button), "%d rows, %s" % (first, ", ".join(w.get_title() for w in button) or "no button"))
        yield from shot(name, win)
        if button:
            start = time.perf_counter()
            button[-1].emit("activated")
            took = (time.perf_counter() - start) * 1000
            yield from settled(1000)
            page = win.pages.get_visible_child()
            said(do + " after Show 50 more", len(rows(page)) > first, "%d rows, %d ms" % (len(rows(page)), took))
        finds = [w for w in gui.below(page) if isinstance(w, Gtk.SearchEntry)]
        if word and finds:
            before = len(rows(page))
            finds[-1].set_text(word)
            yield 1500
            page = win.pages.get_visible_child()
            now = [w for w in gui.below(page) if isinstance(w, Gtk.SearchEntry)]
            said(do + " search " + word, 0 < len(rows(page)) < before and finds[-1] in now, "%d rows" % len(rows(page)))
            yield from shot(name + "-search", win)
    win.ui_action("/access")()              # (a switch turned and not saved stays while its list is searched)
    yield from settled(2000)
    area = next(w for w in gui.below(win.pages) if isinstance(w, gui.AccessDialog) and w.get_mapped())
    sent = lambda: {n: g() for n, g in area.fields.items() if g()}      # noqa: E731
    was = sent()
    for w in gui.below(area):
        if isinstance(w, Adw.SwitchRow) and getattr(w, "ks_field", "") in ("s.guests.papaya.cloud", "m.guests.stut03"):
            w.set_active(not w.get_active())
    want = sent()
    for word in ("zuri", ""):
        area.ks_finds["q-who-guests"].set_text(word)
        yield 1500
        said("/access, two changes, search %r" % word, sent() == want and len(set(was.items()) ^ set(want.items())) == 2,
             "%d settings, %d changes" % (len(want), len(set(was.items()) ^ set(sent().items()))))
    win.ui_action("/")()
    yield from settled(2000)
    pics = [w for w in gui.below(win.pages.get_visible_child()) if isinstance(w, gui.NetworkPicture)]
    boxes = [b for b in pics[0].lay["boxes"] if b["kind"] == "site"] if pics else []
    said("map", len(boxes) > 5 and len(pics[0].lay["boxes"]) < 60, "%d site boxes of %d" % (len(boxes), len(pics[0].lay["boxes"]) if pics else 0))
    if boxes:
        site = next(b for b in boxes if b.get("opens"))
        pics[0].clicked(site)
        yield 800
        alone = [b for b in pics[0].lay["boxes"] if b["kind"] == "machine"]
        said("map: %s opened" % site["title"], len(alone) == len(site["holds"]), "%d machines" % len(alone))
        now = [b["title"] for b in pics[0].lay["boxes"] if b["kind"] == "site"][:-1]       # (without N more sites: less room, fewer boxes)
        said("map: the order stays", len(now) > 5 and now == [b["title"] for b in boxes][:len(now)], "%d boxes" % len(now))
        shots["whole"]("07-home-site", win.pages.get_visible_child())
    print("long-lists: " + ("WRONG: " + ", ".join(WRONG) if WRONG else "OK"), flush=True)


shots["script"] = script
shots["main"].__globals__["script"] = script
shots["main"].__globals__["narrow"] = script        # (a narrow window too: KIWI_SHOTS_SIZE=480x900)
shots["main"]()
