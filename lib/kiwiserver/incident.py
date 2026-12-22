"""An incident report (NIS2 §32 / BSIG 2025, DSGVO Art. 33; docs/design/compliance.md, proposal 9): what the network
recorded in a period, from the control node's audit log, as one Markdown file a person completes and sends. The early
warning within 24 hours, the notification within 72 hours and the final report within a month ask for the same facts;
the report says what the network knows and leaves the rest as fields to fill in.
"""
import datetime
import json
import re

# what in the audit log matters for an incident, and how it is grouped (by the words the control node writes)
NOTABLE = (("access", re.compile(r"^(login failed|join refused|removed controller|made a controller invite|joined as controller|"
                                 r"changed the control password|opened the secret store|closed the secret store|login)\b")),
           ("machines", re.compile(r"(answers again|is reachable again|unreachable|gave up applying|lost|rebuil|removed|wiped)")),
           ("changes", re.compile(r"^(apply|update|restore|remove|rotate|move|switch|erase|netboot|setup)\b")),
           ("data", re.compile(r"(downloaded|backup|restore|erase|shown)")))

WORDS = {
    "de": {"title": "Sicherheitsvorfall: Bericht", "period": "Zeitraum", "made": "Erstellt", "network": "Netzwerk",
           "draft": "Entwurf: vom Netzwerk aus seinem Audit-Log geschrieben. Eine verantwortliche Person ergänzt, prüft und meldet.",
           "deadlines": "Fristen", "dl": ["Frühwarnung an das BSI: innerhalb von 24 Stunden (§32 Abs. 1 Nr. 1 BSIG)",
                                          "Meldung an das BSI: innerhalb von 72 Stunden (§32 Abs. 1 Nr. 2 BSIG)",
                                          "Meldung an die Datenschutzaufsicht: innerhalb von 72 Stunden (Art. 33 DSGVO)",
                                          "Abschlussbericht: innerhalb eines Monats (§32 Abs. 1 Nr. 4 BSIG)"],
           "fill": "Zu ergänzen", "fields": ["Art des Vorfalls und vermutete Ursache", "Betroffene Personen (ungefähre Zahl) und "
                                            "Kategorien der Daten", "Wahrscheinliche Folgen", "Ergriffene und geplante Maßnahmen",
                                            "Kontakt (Datenschutzbeauftragte/r, IT-Sicherheit)", "Grenzüberschreitende Auswirkungen"],
           "recorded": "Was das Netzwerk aufgezeichnet hat", "counts": "Zusammengefasst",
           "groups": {"access": "Zugänge", "machines": "Maschinen", "changes": "Änderungen", "data": "Daten"},
           "head": ["Zeit", "Wer", "Was", "Maschinen", "Ergebnis"], "none": "Nichts aufgezeichnet in diesem Zeitraum.",
           "failed_logins": "Fehlgeschlagene Anmeldungen", "failed_jobs": "Fehlgeschlagene Aufträge", "entries": "Einträge"},
    "en": {"title": "Security incident: report", "period": "Period", "made": "Made", "network": "Network",
           "draft": "Draft: written by the network from its audit log. A responsible person completes, checks and reports it.",
           "deadlines": "Deadlines", "dl": ["Early warning to the BSI: within 24 hours (§32 (1) no. 1 BSIG)",
                                            "Notification to the BSI: within 72 hours (§32 (1) no. 2 BSIG)",
                                            "Notification to the data protection authority: within 72 hours (Art. 33 GDPR)",
                                            "Final report: within one month (§32 (1) no. 4 BSIG)"],
           "fill": "To complete", "fields": ["Nature of the incident and its suspected cause", "People affected (approximate number) "
                                             "and categories of data", "Likely consequences", "Measures taken and planned",
                                             "Contact (data protection officer, IT security)", "Effects across borders"],
           "recorded": "What the network recorded", "counts": "In short",
           "groups": {"access": "Access", "machines": "Machines", "changes": "Changes", "data": "Data"},
           "head": ["Time", "Who", "What", "Machines", "Result"], "none": "Nothing recorded in this period.",
           "failed_logins": "Failed logins", "failed_jobs": "Failed jobs", "entries": "Entries"}}


def parse_time(text):
    """A time as a person types it ("2026-12-12 20:00", "2026-12-12"), or ISO; None when it is none."""
    text = str(text or "").strip()
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M", "%Y-%m-%d", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            t = datetime.datetime.strptime(text, fmt)
            return t.timestamp() if t.tzinfo else t.replace(tzinfo=datetime.datetime.now().astimezone().tzinfo).timestamp()
        except ValueError:
            continue
    return None


def entries(lines, since, until):
    """The audit log's entries in [since, until], oldest first."""
    out = []
    for raw in lines:
        try:
            e = json.loads(raw)
            t = datetime.datetime.strptime(str(e.get("time")), "%Y-%m-%dT%H:%M:%S%z").timestamp()
        except (ValueError, TypeError, AttributeError):
            continue
        if since <= t <= until:
            out.append((t, e))
    return out


def kind(e):
    what = str(e.get("what") or "")
    return next((k for k, rx in NOTABLE if rx.search(what)), "")


def report(lines, since, until, lang="de", network="", now=None):
    """The report's Markdown."""
    w = WORDS["de" if lang not in WORDS else lang]
    now = now or datetime.datetime.now().astimezone()
    got = entries(lines, since, until)

    def fmt(t):
        return datetime.datetime.fromtimestamp(t).astimezone().strftime("%Y-%m-%d %H:%M")
    out = ["# %s" % w["title"], "", "_%s_" % w["draft"], "",
           "- %s: %s" % (w["network"], network or "–"), "- %s: %s – %s" % (w["period"], fmt(since), fmt(until)),
           "- %s: %s" % (w["made"], now.strftime("%Y-%m-%d %H:%M")), "", "## %s" % w["deadlines"], ""]
    out += ["- %s" % x for x in w["dl"]] + ["", "## %s" % w["fill"], ""]
    out += ["### %s\n\n…\n" % f for f in w["fields"]]
    failed_logins = sum(1 for _t, e in got if str(e.get("what")) == "login failed")
    failed_jobs = sum(1 for _t, e in got if e.get("result") == "failed")
    out += ["## %s" % w["counts"], "", "- %s: %d" % (w["entries"], len(got)),
            "- %s: %d" % (w["failed_logins"], failed_logins), "- %s: %d" % (w["failed_jobs"], failed_jobs), ""]
    out += ["## %s" % w["recorded"], ""]
    if not got:
        return "\n".join(out + [w["none"], ""])
    for k, title in w["groups"].items():
        mine = [(t, e) for t, e in got if kind(e) == k]
        if not mine:
            continue
        out += ["### %s" % title, "", "| %s |" % " | ".join(w["head"]), "|%s|" % "|".join(["---"] * len(w["head"]))]
        for t, e in mine:
            hosts = ", ".join(h for h in (e.get("hosts") or ([e["host"]] if e.get("host") else [])) if not str(h).startswith("-"))
            result = " ".join(x for x in (str(e.get("result") or ""), str(e.get("error") or "")) if x)
            who = ("%s, " % e["person"] if e.get("person") else "") + str(e.get("user") or "") + (" (%s)" % e["address"] if e.get("address") else "")   # (where a login came from)
            cells = [fmt(t), who, str(e.get("what") or ""), hosts, result]
            out.append("| %s |" % " | ".join(c.replace("|", "/").replace("\n", " ") for c in cells))
        out.append("")
    return "\n".join(out)
