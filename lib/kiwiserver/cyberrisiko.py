"""The 27 points of the CyberRisikoCheck (DIN SPEC 27076:2023-05, table A.1), the check for companies of up to 50 people that the
BSI promotes: which of them this network answers, and which a person has to (the owner, 16 Dec 2026, who read the catalogue and
called it what it is: it certifies nothing). The points are in our own words, after the catalogue's numbers: its text is DIN's.

A point names the measures of conformity.checks that answer it, and what is left for a person. Without measures it is all theirs.
"""

# (number, German, English, measures, what is left for a person: German, English)
POINTS = (
    (1, "Die Geschäftsführung trägt die Verantwortung für die Informationssicherheit", "Management answers for information security", (), "", ""),
    (2, "Eine Person ist zuständig, hat Zeit dafür und kennt sich aus", "Someone is in charge, with the time and the knowledge", (), "", ""),
    (3, "Alle wissen, wem sie Auffälliges oder ein verlorenes Gerät melden", "Everyone knows whom to tell about something odd or lost", (), "", ""),
    (4, "Es gibt einen Notfallplan, und alle kennen ihn", "There is an emergency plan, and everyone knows it", (), "", ""),
    (5, "Beschäftigte und Externe sind geschult, auch gegen Phishing", "Staff and contractors are trained, against phishing too", (), "", ""),
    (6, "Vertraulichkeit ist geregelt, mit Externen schriftlich", "Confidentiality is agreed, with contractors in writing", (), "", ""),
    (7, "Für Homeoffice und unterwegs gibt es eine unterschriebene Regelung", "Working from home and on the road has signed rules", (), "", ""),
    (8, "Zutritt und Zugriff hat nur, wer sie braucht", "Only those who need it get in, to rooms and to data", ("access",),
     "wer in welche Räume darf", "who may enter which rooms"),
    (9, "Jede Person hat ein eigenes, langes Passwort", "Everyone has a long password of their own", ("people",),
     "dass die Passwörter lang sind", "that the passwords are long"),
    (10, "Wo es geht, gibt es einen zweiten Faktor", "There is a second factor wherever possible", ("2fa",),
     "Dienste außerhalb des Netzwerks, etwa die Bank", "services outside the network, such as the bank"),
    (11, "Daten werden regelmäßig gesichert, mindestens wöchentlich", "Data is backed up regularly, at least every week", ("backups",), "", ""),
    (12, "Die Sicherungen sind vor fremdem Zugriff geschützt", "Nobody else can read the backups", ("backups",), "", ""),
    (13, "Es ist aufgeschrieben, wie gesichert wird und wer es tut", "How backups are made, and by whom, is written down", ("docs",),
     "wer für die Sicherung zuständig ist", "who is in charge of the backups"),
    (14, "Die Sicherungen liegen anderswo und werden getestet", "Backups are kept elsewhere and are tested", ("offsite", "restore"), "", ""),
    (15, "Updates werden sofort eingespielt", "Updates are installed at once", ("updates",),
     "Geräte außerhalb des Netzwerks", "devices outside the network"),
    (16, "Es ist festgelegt, wer Updates einspielt", "Someone is named for the updates", (), "", ""),
    (17, "Was keine Sicherheitsupdates mehr bekommt, wird ersetzt", "What gets no security updates any more is replaced", (), "", ""),
    (18, "Geräte sind vor Schadprogrammen geschützt", "Devices are protected against malware", (), "", ""),
    (19, "Software kommt nur von Zuständigen und aus sicheren Quellen", "Only those in charge install software, from safe sources", (), "", ""),
    (20, "Makros sind ausgeschaltet", "Macros are switched off", (), "", ""),
    (21, "Es gibt eine Firewall", "There is a firewall", ("firewall",), "die Firewall im Router", "the router's firewall"),
    (22, "Die Firewall lässt nur durch, was nötig ist", "The firewall lets through only what is needed", ("firewall",),
     "wer darüber entscheidet", "who decides about it"),
    (23, "Jeder Computer und jedes Telefon hat ein Passwort", "Every computer and phone has a password", (), "", ""),
    (24, "Von unterwegs geht es nur verschlüsselt ins Firmennetz", "From outside, the way into the network is encrypted", ("vpn",), "", ""),
    (25, "Das WLAN ist gut verschlüsselt, Gäste haben ein eigenes", "The Wi-Fi is well encrypted, guests have their own", (), "", ""),
    (26, "Fernwartung ist geregelt und verschlüsselt", "Remote maintenance has rules and is encrypted", ("vpn",),
     "wann und unter welchen Bedingungen", "when, and under which conditions"),
    (27, "Die Technik ist vor Feuer, Wasser, Hitze und Überspannung geschützt", "Fire, water, heat and surges are planned for", (), "", ""),
)
_WORSE = ("ok", "partly", "unknown", "open")


def answers(checks, lang="en"):
    """Each point as {no, text, state, line, rest}: `state` the worst of its measures, "" where only a person can say."""
    by = {c["key"]: c for c in checks}
    out = []
    for no, de, en, keys, rest_de, rest_en in POINTS:
        mine = [by[k] for k in keys if k in by]
        out.append({"no": no, "text": de if lang == "de" else en, "rest": rest_de if lang == "de" else rest_en,
                    "state": max((c["state"] for c in mine), key=_WORSE.index) if mine else "",
                    "line": "; ".join("%s: %s" % (c["title"], c["line"]) for c in mine)})
    return out
