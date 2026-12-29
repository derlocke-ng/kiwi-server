"""Where everything stands in the picture of the network, as a family tree: the masters on top
(this network's master, its standbys beside it, the networks linked to it on the right), under
them the machines in a zone per site (at home, and every other place), each site's line coming
down from the master to a bar, a drop for each column and a short line into each machine. A
linked network's dotted line goes the way its traffic does: over the link into the master and beside the master's own line to each machine it may reach here. Pure geometry, no drawing:
the control page draws it as SVG (web.picture), the app with Cairo (NetworkPicture); both from
this, so that they show the same. The app loads this file by its path: it imports nothing.

    layout(master, machines, standbys=(), linked=(), width=860, narrow=False)

master, each standby: {name, state, cap}; each machine: {name, state, cap, up, site}; each linked
network: {name, cap, reach: [what it may reach here: cloud.papaya, lychee, papaya:22], theirs:
[what it opens to this network, as its DNS said; None: it did not say]}. What a linked network
opens stands in a zone of its own, its machines as boxes of kind `partner`.
Returns {w, h, boxes, lines, zones}:
  boxes  {name, state, cap, kind (master, standby, linked, machine, partner, site: a whole site, from sites()), up, site, net, reached: [linked
         networks that may reach it], hosts: [the machine it is], x, y, w, h}
  lines  {d: [["M", x, y], ["L", x, y], ["C", x1, y1, x2, y2, x, y]], kind, up, hosts, nets}
         kind: trunk (a site's line from the master), away (the same, to a site that is not
         home: over the Internet), bar, drop, stub (into one machine; up while it answers),
         standby, link (the master to a linked network), reach (a linked network to a machine),
         fed (in the zone of what a linked network opens: its line down, bar, drops and stubs)
  zones  {label, site, away, partner, x, y, w, h, lx (where the label starts, when not x + 14)}
"""

BW, BH, MW, MH, SW, PAD, ZGAP = 172, 54, 260, 58, 190, 10, 16
CW = BW + 30            # a column: its box and, left of it, the room for its drop
ROW = BH + 14           # a row: its boxes and the gap above the next (where a reach line runs)
TOP, BAR = 46, 34       # in a zone: where the first row starts, where the bar runs


FEW = 30                # so many machines stand in the picture one by one; of more, a box per site (the owner, 23 and 29 Dec 2026)
SPARE = 3               # of more columns than that the sites leave one free for the site that is opened: their boxes keep their places
ROWS, MOST_NARROW = 10, 8       # so many rows of sites' boxes, and so many of them on a phone; the others are one box more
SITES = "sites:"        # the zone those boxes stand in
WRONG = (("bad", "critical"), ("down", "unreachable"), ("warn", "with warnings"))


def _site_name(site):
    return "On site" if site in ("", "home") else str(site)[:1].upper() + str(site)[1:]


def site_order(machines, kept=()):
    """The sites in the order the picture has them, one site opened or none: those with something wrong first (critical, unreachable,
    with warnings), then home and the others as they first come. `kept`: the order it had before, which stays (new sites after it):
    a machine that goes down moves no box under the pointer."""
    order = {k: i for i, (k, _words) in enumerate(WRONG)}
    worst = lambda ms: min(order.get(m["state"], len(order)) for m in ms)      # noqa: E731
    found = [site for site, _ms in sorted(_zones(machines), key=lambda z: worst(z[1]))]
    return [s for s in kept if s in found] + [s for s in found if s not in kept]


def room(width, linked=(), opened=""):
    """How many sites' boxes a picture of this width has room for: a phone's a few, a wide one ten in each column that the linked
    networks' machines and the opened site leave."""
    if width < 700:
        return MOST_NARROW
    others = len(_partner_zones(list(linked))) + bool(opened)       # (the zones beside them, a column each: _wide)
    cols = int((width - 2 * PAD - others * ZGAP - (others + 1) * 14) // CW) - others
    return ROWS * max(1, cols - (not opened and cols > SPARE))


def sites(machines, opened="", most=MOST_NARROW, order=()):
    """The machines as the picture shows them: one by one while they are few; else a box per site (how many, how many of
    them unreachable; in `order`, site_order(); `most` of them: room()), and the machines of the site that is `opened`.
    A site's box has `opens`: its site ("" for the opened one: a click closes it), or `lists`: it has too many, or it is the box
    of the sites that did not fit: the Machines table lists them (of that site; "" all)."""
    machines = list(machines)
    if len(machines) <= FEW:
        return machines

    def box(name, title, ms, **more):
        wrong = next(((k, words, n) for k, words in WRONG for n in [sum(1 for m in ms if m["state"] == k)] if n), None)
        up = any(m.get("up") for m in ms)
        return dict(more, name=SITES + name, title=title, kind="site", site=SITES, state=wrong[0] if wrong else "ok" if up else "", up=up,
                    cap="%d of %d %s" % (wrong[2], len(ms), wrong[1]) if wrong else "%d machine%s" % (len(ms), "" if len(ms) == 1 else "s"),
                    holds=[m["name"] for m in ms])
    own, boxes, by = [], [], dict(_zones(machines))
    for site in site_order(machines, order):
        ms = by[site]
        if site == opened and len(ms) <= FEW:
            own = ms
        way = {"lists": site} if len(ms) > FEW else {"opens": "" if site == opened else site}
        boxes.append((site, box("-".join(site.lower().split()), _site_name(site), ms, **way)))
    if len(boxes) > most:
        at = next((i for i, (site, _b) in enumerate(boxes) if own and site == opened), 0)
        if at >= most:                      # (it was opened where there was room for more boxes: it takes the last place)
            boxes.insert(most - 1, boxes.pop(at))
        rest = boxes[most:]
        boxes = boxes[:most] + [("", box("", "%d more site%s" % (len(rest), "" if len(rest) == 1 else "s"),
                                         [m for site, _b in rest for m in by[site]], lists=""))]
    boxes = [b for _site, b in boxes]
    return own + boxes


def zone_label(site):
    if site == SITES:
        return "Sites"
    return "On site" if site in ("", "home") else str(site)[:1].upper() + str(site)[1:] + " · over the Internet"


def _zones(machines):
    """[(site, [machines])], home first, then the others as they first come."""
    order, out = [], {}
    for m in machines:
        s = m.get("site") or "home"
        if s not in out:
            out[s] = []
            order.append(s)
        out[s].append(m)
    order.sort(key=lambda s: (s == SITES, s != "home"))
    return [(s, out[s]) for s in order]


def opened(net):
    """What a linked network opens to this one, by machine: [(machine, [services])], services
    empty for the whole machine. git.damson, damson:22, damson -> damson."""
    out = {}
    for e in net.get("theirs") or []:
        e = str(e).split(":")[0].strip().lower()
        if not e:
            continue
        service, _, machine = e.partition(".") if "." in e else ("", "", e)
        out.setdefault(machine, [])
        if service and service not in out[machine]:
            out[machine].append(service)
    return sorted(out.items())


def _partner_zones(linked):
    """The zones of what the linked networks open: ("fed:" + name, [boxes to be])."""
    out = []
    for n in linked:
        found = opened(n)
        if found:
            out.append(("fed:" + n["name"], [{"name": m, "state": "", "cap": ", ".join(sv) if sv else "the whole machine",
                                              "net": n["name"], "up": None} for m, sv in found]))
    return out


def target(entry, names):
    """The machine a `share` entry is on: cloud.papaya, papaya, papaya:22 -> papaya; None when it
    names none of these."""
    e = str(entry).split(":")[0].strip().lower()
    if e in names:
        return e
    tail = e.split(".", 1)[1] if "." in e else ""
    return tail if tail in names else None


def _box(boxes, item, kind, x, y, w, h):
    boxes.append(dict(item, kind=kind, x=int(x), y=int(y), w=int(w), h=int(h), up=item.get("up"), net=item.get("net", ""),
                      reached=list(item.get("reached") or []),
                      hosts=[item["name"]] if kind in ("master", "standby", "machine", "partner", "site") else []))
    return boxes[-1]


def box_nets(box):
    """The linked networks a box belongs to: a linked network itself, the one a partner's machine is
    in, those that may reach a machine here."""
    if box["kind"] == "linked":
        return [box["name"]]
    if box["kind"] == "partner":
        return [box["net"]] if box.get("net") else []
    return list(box.get("reached") or [])


def related(focus, kind, hosts, nets, link=False):
    """Does an item of the picture (a box, a line, a site's frame: its kind, its machines, its linked
    networks; `link`: the line of a link to a linked network) belong to what is pointed at (`focus`,
    a box)? What does not steps back. The app draws with this; the page's PICTURE_JS (web.py) says
    the same in JavaScript, rule for rule.
    The master: everything. A linked network: all it reaches here, what it opens to you, its link.
    One of its machines: its own lines and group, the linked network and the link. A machine here:
    its lines, its site, the linked networks that reach it and their link. The master's box always."""
    if not focus or focus["kind"] == "master" or kind == "master":
        return True
    hosts, nets = set(hosts or ()), set(nets or ())
    if focus["kind"] == "linked":
        return focus["name"] in nets
    through = (kind == "linked" or link) and bool(nets & set(box_nets(focus)))
    return bool(hosts & set(focus.get("hosts") or ())) or through


def _nets_of(ms):
    """The linked networks that may reach any of these machines, once each."""
    out = []
    for mm in ms:
        out += [n for n in mm.get("reached") or [] if n not in out]
    return out


def _line(lines, d, kind, up=None, hosts=(), nets=()):
    lines.append({"d": [[p[0]] + [round(float(v), 1) for v in p[1:]] for p in d], "kind": kind, "up": up,
                  "hosts": list(hosts), "nets": list(nets)})


def _reached(machines, master, standbys, linked):
    """Each linked network's targets here, and for each machine the networks that reach it."""
    names = {h: m["name"] for m in machines for h in m.get("holds") or ()}        # (a machine that is in its site's box)
    names.update({m["name"]: m["name"] for m in [*machines, master, *standbys]})
    reach = {}
    for n in linked:
        reach[n["name"]] = sorted({names[t] for t in (target(e, names) for e in n.get("reach") or []) if t})
    by = {}
    for net, ts in reach.items():
        for t in ts:
            by.setdefault(t, []).append(net)
    return reach, by


def fit_width(machines, linked=(), rows=3, least=860, most=1400):
    """A width at which no zone needs more than `rows` rows (for the page, whose picture scales to
    its place; the app lays out at the width it has)."""
    zones = _zones(list(machines)) + _partner_zones(list(linked))
    cols = sum(min(-(-len(ms) // rows), 8) for _s, ms in zones)
    return int(max(least, min(most, 2 * PAD + cols * CW + len(zones) * 14 + (len(zones) - 1) * ZGAP)))


def standby_cap(master):
    """What a standby's box says under its name, on the page and in the app alike."""
    return "standby of %s" % master


def linked_cap(where, exits=False, opens=None):
    """The same for a linked network: `where` its master is, its exit in use here, and that it opens nothing (`opens` is [])."""
    return "linked%s · %s" % (", exit" if exits else "", "opens nothing to you" if opens == [] else where or "no word of it yet")


def fit(text, width):
    """`text` as it fits into a box of that width, beside its dot (5.5 units a letter): cut with … when it does not."""
    room = int((width - 44) / 5.5)
    return text if len(text) <= room else text[:max(1, room - 1)].rstrip(" ·,") + "…"


def layout(*args, **kw):
    """_layout, and in each box `line`: its caption as it fits there (`cap` stays whole, for what pointing at it says)."""
    out = _layout(*args, **kw)
    for b in out["boxes"]:
        b["line"] = fit(str(b.get("cap") or ""), b["w"])
    return out


def _layout(master, machines, standbys=(), linked=(), width=860, narrow=False):
    standbys, linked = list(standbys), list(linked)
    reach, by = _reached(list(machines), master, standbys, linked)
    master = dict(master, reached=by.get(master["name"], []))
    standbys = [dict(s, reached=by.get(s["name"], [])) for s in standbys]
    machines = [dict(m, reached=by.get(m["name"], [])) for m in machines]
    zones = _zones(machines) + _partner_zones(linked)
    if not narrow:
        wide = _wide(master, zones, standbys, linked, reach, width)
        if wide:
            return wide
    return _narrow(master, zones, standbys, linked, min(width, 560) if not narrow else width)


def _top(master, standbys, linked, width, boxes, lines):
    """The masters' row: the standbys to the left, the linked networks to the right; on a row of
    their own under the master when one row is too narrow. Returns the master's box and the foot."""
    side = len(standbys) + len(linked)
    one_row = MW + side * (SW + 28) <= width - 2 * PAD
    if one_row:
        x = (width - (MW + side * (SW + 28))) / 2
        for s in standbys:
            _box(boxes, s, "standby", x, 10, SW, MH - 6)
            x += SW + 28
        m = _box(boxes, master, "master", x, 8, MW, MH)
        x += MW + 28
        for n in linked:
            _box(boxes, n, "linked", x, 10, SW, MH - 6)
            x += SW + 28
        for b in boxes:
            cy = b["y"] + b["h"] / 2
            if b["kind"] == "standby":
                _line(lines, [["M", b["x"] + b["w"], cy], ["L", m["x"], cy]], "standby", hosts=[b["name"], m["name"]])
            elif b["kind"] == "linked":
                _line(lines, [["M", m["x"] + m["w"], cy], ["L", b["x"], cy]], "link", hosts=[m["name"]], nets=[b["name"]])
        return m, 8 + MH
    m = _box(boxes, master, "master", (width - MW) / 2, 8, MW, MH)
    if not side:
        return m, 8 + MH
    sw = min(SW, (width - 2 * PAD - (side - 1) * 16) / side)
    x, y = (width - (side * sw + (side - 1) * 16)) / 2, 8 + MH + 22
    for kind, items in (("standby", standbys), ("linked", linked)):
        for s in items:
            b = _box(boxes, s, kind, x, y, sw, MH - 6)
            d = [["M", b["x"] + b["w"] / 2, b["y"]], ["L", m["x"] + m["w"] / 2, m["y"] + m["h"]]]
            if kind == "standby":
                _line(lines, d, "standby", hosts=[b["name"], m["name"]])
            else:
                _line(lines, d, "link", hosts=[m["name"]], nets=[b["name"]])
            x += sw + 16
    return m, y + MH - 6


def _columns(zones, columns):
    """How many columns each zone gets out of `columns`: one each, then one more where the most
    rows wait, until every zone has a row or less to spare or none are left."""
    cols = [1] * len(zones)
    extra = min(columns, 8) - len(zones)
    while extra > 0:
        rows = [-(-len(ms) // c) if c < len(ms) else 0 for (_s, ms), c in zip(zones, cols)]
        i = max(range(len(zones)), key=lambda k: rows[k])
        if rows[i] <= 1:
            break
        cols[i] += 1
        extra -= 1
    return cols


def _wide(master, zones, standbys, linked, reach, width):
    """The zones side by side, the machines in columns under a bar; None when not even one column
    for each zone fits at this width."""
    nz = len(zones)
    nets = [n["name"] for n in linked if reach.get(n["name"])]
    avail = width - 2 * PAD - (nz - 1) * ZGAP - nz * 14
    columns = int(avail // CW)
    if columns < nz:
        return None
    if any(site == SITES for site, _ms in zones) and all(site == SITES or site.startswith("fed:") for site, _ms in zones) and columns - nz + 1 > SPARE:
        columns -= 1                        # (none is opened: the place of its column, as room() counts)
    cols = _columns(zones, columns)
    boxes, lines, zlist = [], [], []
    m, foot = _top(master, standbys, linked, width, boxes, lines)
    zy = foot + 58
    widths = [c * CW + 14 for c in cols]
    x = PAD + (width - 2 * PAD - (sum(widths) + (nz - 1) * ZGAP)) / 2
    rows_max = max(-(-len(ms) // c) for (_s, ms), c in zip(zones, cols))
    zh = TOP + rows_max * ROW - 14 + 16
    by_name = {}
    ours = sum(1 for site, _ms in zones if not site.startswith("fed:"))
    route = {}          # a machine of ours: (trunk start x, its zone's middle, the bar's y, its drop's x, the zone's top)
    for k, ((site, ms), c, zw) in enumerate(zip(zones, cols, widths)):
        net = site[4:] if site.startswith("fed:") else ""
        away = not net and site not in ("", "home", SITES)
        hosts = [mm["name"] for mm in ms]
        nets = [net] if net else []
        bar_y = zy + BAR
        drops = []
        for i, mm in enumerate(ms):
            r, j = divmod(i, c)
            bx, by_ = x + 30 + j * CW, zy + TOP + r * ROW
            b = _box(boxes, mm, "partner" if net else mm.get("kind") or "machine", bx, by_, BW, BH)
            if not net:
                by_name[mm["name"]] = b
            _line(lines, [["M", bx - 14, by_ + BH / 2], ["L", bx, by_ + BH / 2]], "fed" if net else "stub",
                  None if net else bool(mm.get("up")), [mm["name"]], nets or mm.get("reached") or [])
            if j == len(drops):
                drops.append([bx - 14, by_ + BH / 2, []])
            drops[j][1] = by_ + BH / 2
            drops[j][2].append(mm["name"])
        for dx, end, hs in drops:
            _line(lines, [["M", dx, bar_y], ["L", dx, end]], "fed" if net else "drop", hosts=hs, nets=nets)
        # its line comes in at the middle, or right of the label where that is longer: it ran through "over the Internet"
        label = net + " · opened to you" if net else zone_label(site)
        tx = min(max(x + zw / 2, x + 14 + 5.6 * len(label) + 8), x + zw - 10)
        if not net:
            for dx, _end, hs in drops:
                for h in hs:
                    route[h] = (m["x"] + 30 + (m["w"] - 60) * (k + 0.5) / max(ours, 1), tx, bar_y, dx, zy)
        left, right = min(drops[0][0], tx), max(drops[-1][0], tx)
        if right > left:
            _line(lines, [["M", left, bar_y], ["L", right, bar_y]], "fed" if net else "bar", hosts=hosts, nets=nets)
        if net:                         # down from the linked network's own box
            lb = next(b for b in boxes if b["kind"] == "linked" and b["name"] == net)
            sx, top = lb["x"] + lb["w"] / 2, lb["y"] + lb["h"]
        else:
            sx, top = m["x"] + 30 + (m["w"] - 60) * (k + 0.5) / max(ours, 1), m["y"] + m["h"]
        mid = (top + zy) / 2
        _line(lines, [["M", sx, top], ["C", sx, mid, tx, mid, tx, zy], ["L", tx, bar_y]],
              "fed" if net else "away" if away else "trunk", hosts=hosts + ([] if net else [m["name"]]), nets=nets)
        zlist.append({"label": label, "site": site, "away": away, "partner": net,
                      "x": int(x), "y": int(zy), "w": int(zw), "h": int(zh), "hosts": hosts, "nets": nets or _nets_of(ms)})
        x += zw + ZGAP
    # each linked network to what it may reach here, along the way its traffic goes: over the
    # link into the master, then beside the master's own line to the machine's site, along the
    # bar, down the machine's column and into it
    for k, net in enumerate(nets):
        lb = next(b for b in boxes if b["kind"] == "linked" and b["name"] == net)
        o = 4 + 4 * k
        cy = lb["y"] + lb["h"] / 2 + o
        for t in reach[net]:
            b = by_name.get(t)
            if b is None or t not in route:     # the master or a standby: the link reaches it already
                continue
            sx, tx, bar_y, dx, top = route[t]
            mid = (m["y"] + m["h"] + top) / 2
            ty = b["y"] + b["h"] / 2 - o
            _line(lines, [["M", lb["x"], cy], ["L", m["x"] + m["w"] - 24, cy], ["L", sx + o, m["y"] + m["h"] - 2],
                          ["L", sx + o, m["y"] + m["h"]], ["C", sx + o, mid, tx + o, mid, tx + o, top], ["L", tx + o, bar_y + o],
                          ["L", dx + o, bar_y + o], ["L", dx + o, ty], ["L", b["x"], ty]],
                  "reach", hosts=[t], nets=[net])
    return {"w": int(width), "h": int(zy + zh + 8), "boxes": boxes, "lines": lines, "zones": zlist}


def _narrow(master, zones, standbys, linked, width):
    """One under the other: the master, its standbys and linked networks (what each opens to this
    one right under it, indented), then each site with its machines; a line down from the master
    and a branch to each machine. The networks a machine is reached by are named on it
    (`reached`), without lines."""
    boxes, lines, zlist = [], [], []
    w = width - 2 * PAD
    x0 = PAD
    m = _box(boxes, master, "master", x0, 8, min(MW, w), MH)
    y = 8 + MH + 16
    tx = x0 + 22
    theirs = {site[4:]: ms for site, ms in zones if site.startswith("fed:")}
    zones = [(site, ms) for site, ms in zones if not site.startswith("fed:")]

    def turn(x, cy, to):
        # a quarter turn off a line down, as a cubic: the same in SVG and Cairo
        return [["M", x, cy - 10], ["C", x, cy - 3.3, x + 3.3, cy, x + 10, cy], ["L", to, cy]]
    for kind, items in (("standby", standbys), ("linked", linked)):
        for s in items:
            b = _box(boxes, s, kind, x0 + 48, y, w - 48, MH - 10)
            d = [["M", tx, b["y"] + b["h"] / 2], ["L", b["x"], b["y"] + b["h"] / 2]]
            if kind == "standby":
                _line(lines, d, "standby", hosts=[b["name"], m["name"]])
            else:
                _line(lines, d, "link", hosts=[m["name"]], nets=[b["name"]])
            y += MH - 10 + 10
            ms = theirs.get(s["name"]) if kind == "linked" else None
            if ms:                      # what it opens to this one: under it, its own line down
                net, px, zx = s["name"], b["x"] + 20, b["x"] - 6
                zy = y - 4
                y = zy + 30
                for mm in ms:
                    pb = _box(boxes, mm, "partner", px + 26, y, x0 + w - (px + 26), BH)
                    _line(lines, turn(px, y + BH / 2, pb["x"]), "fed", hosts=[mm["name"]], nets=[net])
                    last = y + BH / 2 - 10
                    y += BH + 10
                theirs_here = [mm["name"] for mm in ms]
                _line(lines, [["M", px, b["y"] + b["h"]], ["L", px, last]], "fed", hosts=theirs_here, nets=[net])
                zlist.append({"label": net + " · opened to you", "site": "fed:" + net, "away": False, "partner": net,
                              "x": int(zx), "y": int(zy), "w": int(x0 + w + 6 - zx), "h": int(y - 10 + 14 - zy),
                              "lx": int(px + 12), "hosts": theirs_here, "nets": [net]})   # the label right of the line down
                y += 18
    last, everyone = 8 + MH, [m["name"]]
    for site, ms in zones:
        away = site not in ("", "home", SITES)
        zy = y + 6
        y = zy + 30
        for mm in ms:
            b = _box(boxes, mm, mm.get("kind") or "machine", x0 + 48, y, w - 48, BH)
            cy = y + BH / 2
            _line(lines, turn(tx, cy, b["x"]), "away" if away else "stub", bool(mm.get("up")), [mm["name"]], mm.get("reached") or [])
            everyone.append(mm["name"])
            last = cy - 10
            y += BH + 10
        zlist.append({"label": zone_label(site), "site": site, "away": away, "partner": "",
                      "x": int(x0 - 6), "y": int(zy), "w": int(w + 12), "h": int(y - 10 + 14 - zy),
                      "hosts": [mm["name"] for mm in ms], "nets": _nets_of(ms)})
        y += 14
    _line(lines, [["M", tx, 8 + MH], ["L", tx, last]], "trunk", hosts=everyone)
    return {"w": int(width), "h": int(y + 4), "boxes": boxes, "lines": lines, "zones": zlist}
