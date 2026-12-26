#!/usr/bin/env python3
"""A picture of the messages after a restart nobody planned (health.restarts, docs/design/unlock.md), as a phone shows a push
message: the title, its line, the network's name. Made-up machines and times (the example network's).

    python3 tests/drills/restart-message-shots.py OUT.png
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "lib"))
from PIL import Image, ImageDraw, ImageFont  # noqa: E402

from kiwiserver import health  # noqa: E402

NOW = time.mktime((2026, 12, 25, 4, 20, 0, 0, 0, -1))
AT = NOW - 8 * 60


def waits(host):
    return {"kind": "did", "level": "bad", "text": "%s is waiting for unlock at boot: it waits for Unlock disk" % host,
            "host": host, "what": "locked", "first": True}


CASES = [("It waits", [waits("quince")], [], {"quince": AT}),
         ("Tang unlocked it", [], [{"host": "quince", "at": AT, "how": "tang"}], {}),
         ("A power cut: one message", [waits("lime")], [{"host": "quince", "at": AT + 30, "how": "tang"},
                                                         {"host": "lychee", "at": AT + 20, "how": "tang"}], {"lime": AT})]


def font(size, bold=False):
    import subprocess
    names = ["DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"]
    try:            # (what the system has: fontconfig's pick)
        names.append(subprocess.run(["fc-match", "-f", "%{file}", "Sans:bold" if bold else "Sans"], capture_output=True, text=True).stdout)
    except OSError:
        pass
    for name in names:
        try:
            f = ImageFont.truetype(name, size)
            if bold and hasattr(f, "set_variation_by_name"):
                try:
                    f.set_variation_by_name("Bold")
                except (OSError, ValueError):
                    pass
            return f
        except OSError:
            pass
    return ImageFont.load_default()


def main(out):
    w, card, gap = 760, 120, 26
    img = Image.new("RGB", (w, 40 + len(CASES) * (card + gap + 26)), "#eceff1")
    d = ImageDraw.Draw(img)
    y = 20
    for label, events, restarted, last in CASES:
        title, text, level = health.message(health.restarts({}, events, restarted, last, NOW), "example")
        go = next(e["go"] for e in health.restarts({}, events, restarted, last, NOW) if e.get("go"))
        d.text((24, y), label, fill="#455a64", font=font(15, True))
        y += 26
        d.rounded_rectangle((20, y, w - 20, y + card), radius=18, fill="white", outline="#cfd8dc")
        d.ellipse((40, y + 22, 64, y + 46), fill="#d32f2f" if level == "bad" else "#43a047")
        d.text((80, y + 18), "ntfy · now", fill="#78909c", font=font(13))
        d.text((80, y + 40), title, fill="#212121", font=font(18, True))
        d.text((80, y + 68), text, fill="#424242", font=font(16))
        d.text((80, y + 94), "Tap: %s" % go, fill="#1e88e5", font=font(13))
        y += card + gap
    img.save(out)
    print(out)


if __name__ == "__main__":
    main(sys.argv[1])
