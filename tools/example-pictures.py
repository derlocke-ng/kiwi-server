#!/usr/bin/env python3
"""Draws the pictures of docs/examples.md: docs/images/example-NAME.svg. Change one here, then

    python3 tools/example-pictures.py            writes them
    python3 tools/example-pictures.py --check    fails when a file is not what this writes

They look like the Network map of the control page and of Kiwi Server: cards with a dot, sites with a dashed outline, the master with
the accent's outline, violet for a linked network. The drawing is the website's (kiwi-network, tools/pictures.py).
"""
import os
import sys
from html import escape

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "images")
# the colours of the app's map (libadwaita's, lib/kiwiserver/web.py)
LOOKS = {
    "": dict(panel="#ffffff", edge="#d9dde0", fg="#2e2e33", muted="#6b6b70", card="#ffffff", line="rgba(0,0,6,.18)", zone="rgba(0,0,6,.035)",
             zoneline="rgba(0,0,6,.22)", accent="#0461be", vpn="#007c3d", ok="#2ec27e", lan="#5e5e66", net="#8a8a90", fed="#7a4fd0", off="#9a9a9e",
             out="rgba(229,165,10,.18)", outline="#905400", no="#c30000"),
}
STYLE = """
text{font:600 15px system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",Ubuntu,Cantarell,"Helvetica Neue",Arial,sans-serif;fill:%(fg)s}
text.c{font-weight:400;font-size:12.5px;fill:%(muted)s}text.zl{font-weight:400;font-size:12.5px;fill:%(muted)s}
text.n{font-size:12px;font-weight:700;fill:#fff}text.lg{font-weight:400;font-size:13px;fill:%(muted)s}text.lgb{font-size:13.5px}text.chip{font-size:10px;fill:#fff}
text.lb{font-weight:400;font-size:12px;fill:%(muted)s;paint-order:stroke;stroke:%(panel)s;stroke-width:6px;stroke-linejoin:round}
.panel{fill:%(panel)s;stroke:%(edge)s;stroke-width:1.2}rect.card{fill:%(card)s;stroke:%(line)s;stroke-width:1.2}
rect.zone{fill:%(zone)s;stroke:%(zoneline)s;stroke-dasharray:2 4}rect.away{stroke-dasharray:7 5}rect.fz{stroke:%(fed)s}
rect.master{fill:%(card)s;stroke:%(accent)s;stroke-width:1.6}rect.standby{fill:%(card)s;stroke:%(muted)s;stroke-width:1.2;stroke-dasharray:6 4}rect.chip{fill:%(fed)s}rect.out{fill:%(out)s;stroke:%(outline)s;stroke-width:1.2}
rect.web{fill:%(card)s;stroke:%(net)s;stroke-width:1.2;stroke-dasharray:6 4}rect.linked{fill:%(card)s;stroke:%(fed)s;stroke-width:1.4;stroke-dasharray:2 3}
circle.ring{opacity:.22}circle.m{fill:%(ok)s}circle.d{fill:%(off)s}circle.l{fill:%(fed)s}circle.b{fill:#3584e4}
path{fill:none;stroke-linecap:round;stroke-linejoin:round}
path.vpn{stroke:%(vpn)s;stroke-width:2.2;stroke-opacity:.85}
path.lan{stroke:%(lan)s;stroke-width:1.8}path.net{stroke:%(net)s;stroke-width:1.8;stroke-dasharray:7 5}
path.fed{stroke:%(fed)s;stroke-width:2.2;stroke-dasharray:9 3 2 3}path.fedt{stroke:%(fed)s;stroke-width:1.8;stroke-opacity:.8}path.standby{stroke:%(muted)s;stroke-width:1.5;stroke-dasharray:6 5}path.sep{stroke:%(edge)s;stroke-width:1.2}path.no{stroke:%(no)s;stroke-width:3}
path.ah{stroke:none}path.ah.lan,path.ah.net{fill:%(lan)s}path.ah.tun{fill:%(vpn)s}
"""
DOT = {"machine": "m", "master": "m", "standby": "m", "device": "d", "linked": "l"}


class Picture:
    def __init__(self, name, width, top, bottom, title, desc):
        self.name, self.w, self.top, self.bottom, self.title, self.desc = name, width, top, bottom, title, desc
        self.under, self.lines, self.boxes, self.over = [], [], [], []

    def region(self, x, y, w, h, label, kind="", low=False):
        self.under.append('<rect class="zone %s" x="%d" y="%d" width="%d" height="%d" rx="14"/><text class="zl" x="%d" y="%d">%s</text>'
                          % (kind, x, y, w, h, x + 14, y + h - 12 if low else y + 19, escape(label)))

    def box(self, x, y, w, h, title, lines=(), kind="machine"):
        """A card as the app's: a dot, its name, and under it what it is. The master and what has no dot have their text in the middle."""
        cy = y + h / 2
        cls = kind if kind in ("master", "standby", "out", "web", "linked") else "card"
        self.boxes.append('<rect class="%s" x="%d" y="%d" width="%d" height="%d" rx="12"/>' % (cls, x, y, w, h))
        first = cy - (len(lines) * 17) / 2 + 5
        if kind in DOT:
            self.boxes.append('<circle class="ring %s" cx="%d" cy="%g" r="9"/><circle class="%s" cx="%d" cy="%g" r="5"/>'
                              % (DOT[kind], x + 20, cy, DOT[kind], x + 20, cy))
            tx, anchor, t, c = x + 36, "start", "", "c"
        else:
            tx, anchor = x + w / 2, "middle"
            t, c = "", "c"
        self.boxes.append('<text class="%s" x="%g" y="%g" text-anchor="%s">%s</text>' % (t, tx, first, anchor, escape(title)))
        for i, line in enumerate(lines):
            self.boxes.append('<text class="%s" x="%g" y="%g" text-anchor="%s">%s</text>' % (c, tx, first + 18 + i * 16, anchor, escape(line)))

    def line(self, points, kind="tun", arrow=False):
        d = "M" + " L".join("%g,%g" % p for p in points)
        self.lines.append('<path class="%s" d="%s"/>' % ("vpn" if kind == "tun" else kind, d))
        if arrow:
            (ax, ay), (bx, by) = points[-2], points[-1]
            n = ((bx - ax) ** 2 + (by - ay) ** 2) ** .5 or 1
            ux, uy, s = (bx - ax) / n, (by - ay) / n, 7
            px, py = bx - ux * s * 1.7, by - uy * s * 1.7
            self.lines.append('<path class="ah %s" d="M%g,%g L%g,%g L%g,%g z"/>' % (kind, bx, by, px - uy * s, py + ux * s, px + uy * s, py - ux * s))

    def path(self, d, kind="tun"):
        """A line by its path, for the curves of the tree."""
        self.lines.append('<path class="%s" d="%s"/>' % ("vpn" if kind == "tun" else kind, d))

    def chip(self, x, y, word):
        """The small violet mark on a card that a linked network may reach, as the app sets it."""
        self.over.append('<rect class="chip" x="%d" y="%d" width="%d" height="15" rx="7.5"/><text class="chip" x="%d" y="%d">%s</text>'
                         % (x, y, 12 + len(word) * 6, x + 6, y + 11, escape(word)))

    def badge(self, x, y, n):
        self.over.append('<circle class="b" cx="%g" cy="%g" r="9.5"/><text class="n" x="%g" y="%g" text-anchor="middle">%s</text>' % (x, y, x, y + 4.2, n))

    def text(self, x, y, t, cls="c", anchor="start"):
        self.over.append('<text class="%s" x="%g" y="%g" text-anchor="%s">%s</text>' % (cls, x, y, anchor, escape(t)))

    def raw(self, svg):
        self.over.append(svg)

    def svg(self, look):
        i = self.name + look
        return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 %d %d %d" role="img" aria-labelledby="%s-t %s-d">\n<title id="%s-t">%s</title>\n'
                '<desc id="%s-d">%s</desc>\n<style>%s</style>\n<rect class="panel" x="1" y="%d" width="%d" height="%d" rx="14"/>\n%s\n</svg>\n'
                % (self.top, self.w, self.bottom - self.top, i, i, i, escape(self.title), i, escape(self.desc), STYLE % LOOKS[look],
                   self.top + 1, self.w - 2, self.bottom - self.top - 2, "\n".join(self.under + self.lines + self.boxes + self.over)))


def site(p, label, x, y, w, items, mx, mb, kind="tun", zone="", bar=True):
    """A site or a group of devices below a master, on its tree: `items` are (name, what, kind, way): way "tun" hangs on the VPN's
    trunk at the left, "lan" on the local network at the right. Returns the middle of the curve, for a number."""
    h = 34 + len(items) * 68
    p.region(x, y, w, h, label, zone)
    cx, left, right = x + w // 2, x + 18, x + w - 18
    rows = [y + 34 + i * 68 + 27 for i in range(len(items))]
    vpn = [r for r, it in zip(rows, items) if it[3] in ("tun", "both")]
    lan = [r for r, it in zip(rows, items) if it[3] in ("lan", "both")]
    c = ((mx, mb), (mx, mb + 34), (cx, y - 34), (cx, y))
    p.path("M%d,%d C%d,%d %d,%d %d,%d L%d,%d L%d,%d L%d,%d" % (c[0] + c[1] + c[2] + c[3] + (cx, y + 24, left, y + 24, left, vpn[-1])), kind)
    for r in vpn:
        p.path("M%d,%d L%d,%d" % (left, r, left + 16, r), kind)
    if len(lan) > 1:
        p.line([(right, lan[0]), (right, lan[-1])], "lan")
        for r in lan:
            p.line([(right - 16, r), (right, r)], "lan")
    for r, (name, what, k, _way) in zip(rows, items):
        p.box(x + 34, r - 27, w - 68, 54, name, [what], k)
    return tuple((1 - .5) ** 3 * a + 3 * .125 * b + 3 * .125 * e + .125 * d for a, b, e, d in zip(*c))


def legend(p, y, ways, kinds):
    """The numbered ways in words, and what the lines mean."""
    p.raw('<path class="sep" d="M24,%d L%d,%d"/>' % (y, p.w - 24, y))
    half = (p.w - 48) // 2
    for i, (title, way) in enumerate(ways):
        x, yy = 24 + (i % 2) * half, y + 26 + (i // 2) * 44
        p.badge(x + 10, yy, i + 1); p.text(x + 28, yy - 2, title, "lgb"); p.text(x + 28, yy + 15, way, "lg")
    yy = y + 26 + ((len(ways) + 1) // 2) * 44 + 6
    x = 24
    for kind, word in kinds:
        p.raw('<path class="%s" d="M%d,%d L%d,%d"/>' % (kind, x, yy, x + 34, yy)); p.text(x + 43, yy + 4, word, "lg")
        x += 70 + len(word) * 7.4


def small():
    p = Picture("one-office", 760, 0, 432, "One office: a rented server, and one machine that keeps the data",
                "The master sorbet, a rented server, connects the office and the staff on the road by VPN. In the office the machine papaya runs the "
                "file server, the accounts and the control page. Workstations, laptops and phones are each on the VPN and reach it through the "
                "master, in the office as on the road.")
    p.box(270, 18, 220, 58, "sorbet", ["master · rented server"], "master")
    site(p, "Office", 20, 124, 340, [("papaya", "files, accounts, control node", "machine", "tun"), ("Workstations", "on the VPN", "device", "tun")], 340, 76)
    at = site(p, "On the road", 400, 124, 340, [("Laptops", "split tunnel", "device", "tun"), ("Phones", "with Kiwi", "device", "tun")], 420, 76)
    p.badge(at[0], at[1], 1)
    legend(p, 320, (("Open a file, in the office or on the road", "Laptop → sorbet → papaya"),),
           (("vpn", "VPN, encrypted"),))
    p.bottom = 424
    return p


def gateway():
    p = Picture("gateway", 860, 0, 560, "An office whose every device is in the network: the gateway",
                "The office has three machines on the VPN and on one local network: lime is the gateway and the DNS server, papaya runs the apps, "
                "lychee keeps the backups. Workstations, printers and a guest Wi-Fi hang on the same local network and need no software.")
    p.box(320, 18, 220, 58, "sorbet", ["master · rented server"], "master")
    p.region(20, 116, 820, 262, "Office")
    p.path("M430,76 L430,152"); p.path("M148,152 L712,152")
    p.line([(148, 246), (712, 246)], "lan")
    for x, name, what in ((48, "lime", "gateway · DNS"), (330, "papaya", "files, git, accounts"), (612, "lychee", "backup server")):
        p.path("M%d,152 L%d,168" % (x + 100, x + 100)); p.line([(x + 100, 222), (x + 100, 246)], "lan")
        p.box(x, 168, 200, 54, name, [what])
    for x, name, what in ((48, "Workstations", "no software needed"), (330, "Printers, phones", "no software needed"), (612, "Guest Wi-Fi", "a group, reaches no app")):
        p.line([(x + 100, 246), (x + 100, 276)], "lan"); p.box(x, 276, 200, 54, name, [what], "device")
    p.badge(148, 261, 1); p.badge(571, 246, 2)
    p.text(34, 364, "Every device gets lime as DNS server and default gateway from the office's router.", "lg")
    legend(p, 402, (("Names and the Internet", "Workstation → lime → sorbet → Internet"), ("Backup, every night", "papaya → lychee, on the local network")),
           (("vpn", "VPN, encrypted"), ("lan", "local network")))
    p.bottom = 520
    return p


def two_sites():
    p = Picture("two-sites", 860, 0, 470, "Two sites that keep each other's backups",
                "A head office with the machine papaya and a branch office with the machine guava, both on the master sorbet by VPN. Each is its site's gateway, "
                "keeps the other's backups and runs the Tang server that unlocks the other's disk at boot.")
    p.box(320, 18, 220, 58, "sorbet", ["master · rented server"], "master")
    a = site(p, "Head office", 20, 130, 390, [("papaya", "gateway, apps, guava's backups", "machine", "both"), ("Workstations", "on the local network", "device", "lan")], 390, 76)
    b = site(p, "Branch office", 450, 130, 390, [("guava", "gateway, apps, papaya's backups", "machine", "both"), ("Workstations", "on the local network", "device", "lan")], 470, 76)
    p.badge(a[0], a[1], 1); p.badge(b[0], b[1], 2)
    legend(p, 326, (("Offsite backup, every night", "papaya → sorbet → guava, encrypted"), ("At boot", "guava's disk → sorbet → papaya's Tang server")),
           (("vpn", "VPN, encrypted"), ("lan", "local network")))
    p.bottom = 444
    return p


def linked():
    p = Picture("partner", 860, 0, 470, "Two organisations that share one service",
                "Two networks, each with its own master, are linked: sorbet with the machines papaya and lychee, and the partner's master crumble with "
                "quince. The partner's staff reach one service on papaya and nothing else.")
    p.box(110, 18, 220, 58, "sorbet", ["your master"], "master"); p.box(530, 18, 220, 58, "crumble", ["the partner's master"], "linked")
    p.line([(330, 47), (530, 47)], "fed")
    site(p, "Your network", 20, 130, 400, [("papaya", "cloud is shared, vault is not", "machine", "tun"), ("lychee", "not shared", "machine", "tun")], 220, 76)
    site(p, "Partner's network · linked", 440, 130, 400, [("quince", "their own machine", "linked", "tun"), ("Their laptops", "in their own groups", "device", "tun")], 640, 76, "fedt", "fz")
    p.chip(296, 157, "kiwi2"); p.badge(430, 47, 1)
    legend(p, 326, (("The partner opens one service", "Laptop → crumble → sorbet → cloud on papaya"),),
           (("vpn", "VPN, encrypted"), ("fed", "linked network")))
    p.bottom = 444
    return p


def main():
    bad = []
    for make in (small, gateway, two_sites, linked):
        p = make()
        path, text = os.path.join(OUT, "example-%s.svg" % p.name), p.svg("")
        if "--check" in sys.argv:
            if not os.path.exists(path) or open(path, encoding="utf-8").read() != text:
                bad.append(os.path.relpath(path))
        else:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
    if bad:
        sys.exit("not what tools/example-pictures.py writes: " + ", ".join(bad))


if __name__ == "__main__":
    main()
