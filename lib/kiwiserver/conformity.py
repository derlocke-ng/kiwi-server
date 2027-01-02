"""Compliance at a glance (the owner, 12 Dec 2026: "can we create seals/text/info for that? because this is a huge
selling point in germany … not only dsgvo, all what is necessary"): each measure the rules ask for, checked live
against the network, with the rules it serves. Facts only, never a seal: no software is compliant by itself
(docs/design/compliance.md), so this says what the network does and what is still open.

The facts are compliance.gather()'s, the same the documents for audits are written from; what gather does not hold
(a setting of a part) is read from the machines it resolved. Each check: {key, title, line, state, rules, info, go}.
`state`: ok, partly, open, or unknown where there is nothing to judge yet (never met); `rules`: [(family, where)] with the families of FAMILIES.
"""
from . import baseline, facts as factsmod, privacy, timeline, util

# the rule families, as their own names (German law under its German names: they are the terms)
CRC = "DIN SPEC 27076"           # (the CyberRisikoCheck, 27 points: cyberrisiko.py)
FAMILIES = ("DSGVO", "GoBD", "NIS2", "BSI", "TR-02102", "CRA", CRC)
LINKS = {"DSGVO": "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
         "GoBD": "https://www.bundesfinanzministerium.de/Content/DE/Downloads/BMF_Schreiben/Weitere_Steuerthemen/Abgabenordnung/2019-11-28-GoBD.html",
         "NIS2": "https://www.gesetze-im-internet.de/bsig_2025/__30.html",
         "BSI": "https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/IT-Grundschutz/it-grundschutz_node.html",
         "TR-02102": "https://www.bsi.bund.de/dok/TR-02102",
         "CRA": "https://eur-lex.europa.eu/eli/reg/2024/2847/oj",
         CRC: "https://www.bsi.bund.de/dok/crc"}

NIS2 = "§30 (2) Nr. %s"         # the ten measures are the numbers of its second paragraph


def _title(facts, part):
    return (facts.get("titles") or {}).get(part) or part


def _set(hosts, name, module):
    h = hosts.get(name)
    return ((h.module_settings or {}).get(module) or {}) if h is not None else {}


def _names(xs, most=3):
    xs = list(xs)
    return ", ".join(xs[:most]) + (" +%d" % (len(xs) - most) if len(xs) > most else "")


def _gone_and_unseen(marks):
    """Of what is judged per machine ({name: True, False or None}): the names that failed, and those nobody can say."""
    return sorted(n for n, ok in marks.items() if ok is False), sorted(n for n, ok in marks.items() if ok is None)


def checks(facts, hosts, fleet, pq=None, audit=None, people=False, new=(), proof=None):
    """The measures, checked. `facts`: compliance.gather(); `hosts`: its resolved machines {name: host};
    `pq`: whether the secret store has hybrid keys (None: unknown); `audit`: auditchain.verify() of the control node's
    audit log (None: not on this machine); `new`: the machines never installed (cli.not_installed), which are no gap and
    prove nothing; `proof`: what the last look at the machines saw of their backups (recovery.proof). A setting alone is no
    proof: what it should have done, and nobody has seen, is unknown (an outside review, 20 Dec 2026, backlog 249)."""
    out = []
    there = lambda xs, key="machine": [x for x in xs or [] if x[key] not in new]            # noqa: E731
    proof = proof or {}
    said = proof.get("said") or {}
    seen = {n: o.get("facts") or {} for n, o in said.items() if o.get("ok")}

    def unseen(xs, else_):
        """Of machines nobody can say: the ones the last look did not reach by that name, else `else_`."""
        off = [n for n in xs if n in said and not said[n].get("ok")]
        return "Not known, unreachable: %s" % _names(off) if off else else_ % _names(xs)

    def add(key, title, state, line, rules, info="", go="", of=None, all_of=(), none=""):
        """`of`: what the state was judged by, of `all_of`. Nothing to judge by: unknown, never well; `none` says so."""
        if of is not None and not of:
            names = sorted({x if isinstance(x, str) else x.get("name") or x.get("machine") for x in all_of})
            state, line = "unknown", "Not installed yet: %s" % _names(names) if names else none or "No machine yet"
        out.append({"key": key, "title": title, "state": state, "line": line, "info": info, "go": go,
                    "rules": [(f, w) for f, w in rules]})

    every = facts.get("machines") or []
    machines = there(every, "name")
    by = {m["name"]: m for m in machines}
    # encryption at rest: as each machine reported it, else as it was installed
    plain = [n for n, m in by.items() if m.get("disk") in ("plain", "accepted") or (seen.get(n) or {}).get("encryption") == "none"]
    plain += [n for n, m in by.items() if n not in plain and ((seen.get(n) or {}).get("plain_data_disks") or any(
        d["state"] == "plain" for d in m.get("data_disks") or []))]
    asfound = [n for n, m in by.items() if n not in plain and any(d["state"] == "as-found" for d in m.get("data_disks") or [])
               and "plain_data_disks" not in (seen.get(n) or {})]
    dark = [n for n, m in by.items() if n not in seen]
    ram = [n for n, m in by.items() if m.get("disk") == "ram"]
    add("disks", "Disks encrypted", "open" if plain else "unknown" if asfound or dark else "ok",
        "Not encrypted: %s" % _names(plain) if plain else "Data disk not known: %s" % _names(asfound) if asfound else
        unseen(dark, "No report yet: %s") if dark else "LUKS" + ("; in RAM only: %s" % _names(ram) if ram else ", as each machine reports"),
        [("DSGVO", "Art. 32"), ("NIS2", NIS2 % "8"), ("BSI", "CON.1")],
        "A machine whose disk is not encrypted gets no secrets unless a person accepted it.", "/unlock", machines, every)
    copy = facts.get("netcopy") or {}
    add("store", "Secrets encrypted", ("ok" if pq else "partly") if copy.get("store") else "open",
        ("Secret store, hybrid keys" if pq else "Secret store, classic keys") if copy.get("store") else "No secret store",
        [("DSGVO", "Art. 32"), ("BSI", "CON.1"), ("TR-02102", "")],
        "Hybrid: X25519 with ML-KEM-768, safe if one of them is broken.", "" if pq else "/controllers/move")
    # backups and restore: well only as the last look saw it
    keep = [b for b in facts.get("backups") or [] if b.get("parts")]
    data = there(keep)
    nodata = "No app with data yet"
    fresh = {b["machine"]: (proof.get("data") or {}).get(b["machine"]) for b in data}
    unbacked = [b["machine"] for b in data if not (b.get("backed") and b.get("servers"))]
    late, dark = _gone_and_unseen({n: ok for n, ok in fresh.items() if n not in unbacked})
    whys = {}
    for n in late:
        whys.setdefault((proof.get("why") or {}).get(n) or "None in the last 36 h", []).append(n)
    add("backups", "Full backups", "open" if unbacked or late else "unknown" if dark else "ok",
        "No backup: %s" % _names(unbacked) if unbacked else "; ".join("%s: %s" % (w, _names(ns)) for w, ns in whys.items()) if late else
        unseen(dark, "Set up, none seen yet: %s") if dark else "%d machines with data, each in the last 36 h" % len(data),
        [("DSGVO", "Art. 32 (1c)"), ("NIS2", NIS2 % "3"), ("BSI", "CON.3"), (CRC, "Nr. 11, 12")], go="/backups", of=data, all_of=keep, none=nodata)
    together = [b["machine"] for b in data if b.get("backed") and b.get("together")]
    backed = [b["machine"] for b in data if b["machine"] not in unbacked]
    gone, dark = _gone_and_unseen({n: (proof.get("copies") or {}).get(n) for n in backed if n not in together})
    add("offsite", "Offsite copy", "open" if unbacked or gone else "partly" if together else "unknown" if dark else "ok",
        "No backup: %s" % _names(unbacked) if unbacked else "None in the last 36 h: %s" % _names(gone) if gone else
        "Same site only: %s" % _names(together) if together else unseen(dark, "Set up, none seen yet: %s") if dark else
        "At another site or offsite, in the last 36 h",
        [("BSI", "CON.3"), ("NIS2", NIS2 % "3"), (CRC, "Nr. 14")],
        "A fire or a theft takes the backup with the machine when both are at one site.", "/backups", data, keep, nodata)
    off = [n for n in backed if str(_set(hosts, n, "backup").get("restore_test") or "off") == "off"]
    failed, dark = _gone_and_unseen({n: (proof.get("tests") or {}).get(n) for n in backed if n not in off})
    add("restore", "Restore tested", "open" if unbacked or failed or off and len(off) == len(backed) else "partly" if off else
        "unknown" if dark else "ok",
        "No backup: %s" % _names(unbacked) if unbacked else "Failed or too old: %s" % _names(failed) if failed else
        "Not tested: %s" % _names(off) if off else unseen(dark, "Weekly, no result yet: %s") if dark else "Passed on each machine in the last 14 days",
        [("DSGVO", "Art. 32 (1d)"), ("BSI", "CON.3"), ("NIS2", NIS2 % "3, 6"), (CRC, "Nr. 14")],
        "One app a week per machine, to a scratch folder, not started.", "/recovery", data, keep, nodata)
    # what is kept and for how long: as each machine has it, its own setting before the network's
    def longest(key, part, setting):
        """The longest any machine keeps it: a number of days, 0 without a limit, None where no machine has such a log."""
        kept = [(m, _set(hosts, m, part).get(setting) if part else privacy.days(getattr(hosts.get(m), "cfg", None) or fleet.defaults, key))
                for m in by if not part or part in (by[m].get("parts") or [])]
        return max(((int(d or 0) or float("inf"), m) for m, d in kept), default=None)
    logs = max([x for x in (longest("logs_days", "", ""), longest("logs_days", "reverse-proxy", "logs_days"),
                            longest("logs_days", "fail2ban", "logs_days")) if x], default=None)
    dns = longest("dns_days", "dns", "query_days")
    said_days = lambda x, none: none if x[0] == float("inf") else "%d days" % x[0]      # noqa: E731
    long = [(x, key) for x, key in ((logs, "logs_days"), (dns, "dns_days")) if x and x[0] > 14]
    own = [x[1] for x, key in long if x[0] != (privacy.days(fleet.defaults, key) or float("inf"))]      # (a machine's own setting)
    add("logs", "Logs kept briefly", "ok" if not long else "open" if all(x[0] == float("inf") for x in (logs, dns) if x) else "partly",
        ", ".join(x for x in ("Logs %s" % said_days(logs, "unlimited") if logs else "", "DNS %s" % said_days(dns, "91 days") if dns else "") if x)
        + (" (%s)" % own[0] if own else ""),
        [("DSGVO", "Art. 5 (1e)")], "Set under Network settings, Privacy. A machine may have its own.", "/settings", machines, every)
    # transport and cryptography
    proxies = [m["name"] for m in machines if m.get("public")]
    standard = [n for n in proxies if str(_set(hosts, n, "reverse-proxy").get("tls_profile") or "standard") != "bsi"]
    add("tls", "TLS after TR-02102", "partly" if standard else "ok",
        "Standard profile: %s" % _names(standard) if standard else "BSI profile",
        [("TR-02102", "-2"), ("NIS2", NIS2 % "8")],
        "TLS profile bsi of the reverse proxy: AES-GCM and the curves the BSI lists, with ML-KEM hybrids.", of=proxies,
        all_of=[] if machines else every, none="No public services")
    add("pq", "Post-quantum key exchange", "ok" if pq else "partly",
        "SSH, TLS%s hybrid" % (", secret store" if pq else ""),
        [("TR-02102", ""), ("BSI", "CON.1")],
        "SSH: mlkem768x25519. TLS: X25519MLKEM768. WireGuard: a preshared key on every peer.", of=machines, all_of=every)
    # the network's edge
    master = any(getattr(h, "role", "") == "master" for n, h in hosts.items() if n not in new)
    add("vpn", "Encrypted transport", "ok" if master else "partly",
        "WireGuard, and SSH with keys" if master else "No master: on site only",
        [("BSI", "NET.3.3"), (CRC, "Nr. 24, 26")],
        "Devices and machines reach the network over the VPN, its admins too.", "/devices", machines, every)
    # the network's firewall is the master's: the one door from the Internet, and what each group may reach past it (the
    # owner, 16 Dec 2026: "aren't our iptables and our vpn setup a firewall? and don't we have access groups"). A machine's
    # own comes on top: uCore has firewalld, every other system the network's rules (baseline.py)
    rules = facts.get("groups") or []
    add("firewall", "Network firewall", "ok" if master and rules else "partly",
        "%s with rules" % util.count(len(rules), "VPN group") if master and rules else
        "No groups: every device reaches everything" if master else "No master: the site's router only",
        [("BSI", "NET.3.2"), ("NIS2", NIS2 % "9"), (CRC, "Nr. 21, 22")],
        "Only the master is open to the Internet; Access rules drop the rest.", "/access", machines, every)
    bare = [n for n, h in hosts.items() if n not in new and baseline.applies(h) and not baseline.firewall_on(h)]
    add("hostfw", "Host firewalls", "partly" if bare else "ok",
        "None of its own: %s" % _names(sorted(bare)) if bare else "Only the ports their apps need",
        [("BSI", "SYS.1.1")],
        "A second layer behind the network's. Without it, the ports of the machine's apps and SSH are what listens.", "/machines",
        machines, every)
    # access
    groups = facts.get("groups") or []
    open_admin = facts.get("admin_from_mesh")
    add("access", "Admin-only services", "partly" if open_admin else "ok",
        "Also for devices in no group" if open_admin else "Only groups with admin",
        [("NIS2", NIS2 % "9"), ("DSGVO", "Art. 32"), ("BSI", "ORP.4"), (CRC, "Nr. 8")],
        "%d VPN groups with their own rules." % len(groups), "/access", of=machines if master and open_admin is not None else [],
        all_of=[] if machines else every, none="No master: every device on site reaches them")
    acc = facts.get("accounts")
    if acc and acc.get("machine") in new:
        acc = None
    add("2fa", "Second factor", "ok" if acc and acc.get("second_factor") else "open",
        "New accounts and the control page" if acc and acc.get("second_factor") else "Not required" if acc else "No accounts app",
        [("NIS2", NIS2 % "10"), ("DSGVO", "Art. 32"), (CRC, "Nr. 10")], "Require 2FA, in Accounts' settings: for new accounts and the control page.", "/accounts")
    add("people", "Logins by person", ("ok" if acc and acc.get("second_factor") else "partly") if people else "open",
        "Admins by their account" if people else "The control page has one password",
         [("NIS2", NIS2 % "10"), ("GoBD", "Rz. 111"), (CRC, "Nr. 9")],
         "Accounts, Single sign-on, Control page: each admin with an account.",
        "/accounts")
    days = privacy.days(fleet.defaults, "audit_days")
    kept = "%d days" % days if days else "for good"
    if audit is None:
        state, line = "partly", "Kept %s; chained on the control node" % kept
    elif audit["broken"]:
        state, line = "open", "Changed: %d lines do not match" % len(audit["broken"])
    elif audit.get("torn"):
        state, line = "partly", "A power cut took its newest entries" + (" %d times" % len(audit["torn"]) if len(audit["torn"]) > 1 else "")
    elif audit["signed"] < audit["chained"]:
        state, line = "partly", "%d of %d chained entries are unsigned" % (audit["chained"] - audit["signed"], audit["chained"])
    elif audit["chained"]:
        state, line = "ok", "Chained and signed since %s" % timeline.said_at(audit["since"], "%Y-%m-%d")
    else:
        state, line = "partly", "Kept %s; chained from its next entry" % kept
    add("audit", "Audit log", state, line, [("GoBD", "Rz. 107–111"), ("BSI", "OPS.1.1.5"), ("NIS2", NIS2 % "2")],
        "Each entry holds the hash of the one before, signed while the secret store is open.", "/activity")
    # people's rights and records: what a person has to do is said, not counted as done
    by_hand = sorted({_title(facts, x["part"]) for x in there(facts.get("by_hand"))})
    add("erase", "Erase a person", "partly" if by_hand or not acc else "ok",
        ("By hand: %s" % _names(by_hand, 2) if by_hand else "In each app, as one action") if acc else "Without accounts: in each app",
        [("DSGVO", "Art. 17")], "Backups keep what was erased until they are pruned.", "/accounts", machines, every)
    add("docs", "Documents for audits", "partly", "Drafts: a person checks and signs them",
        [("DSGVO", "Art. 30"), ("GoBD", "Rz. 151"), ("BSI", ""), (CRC, "Nr. 13")],
        "TOM, Art. 30 record, procedure and more: under Settings, Documents.", "/settings")
    processors = facts.get("processors") or []
    add("processors", "Processors listed", "partly", "%d found, their contracts are yours to check" % len(processors),
        [("DSGVO", "Art. 28, 30")], "The hoster, the exit and the offsite host, in the documents, with what each of them gets.",
        of=processors, none="None found in the settings")
    # GoBD
    taxed = facts.get("tax") or []
    tax = there(taxed)
    company = [a["machine"] for a in tax if a.get("part") == "cloud" and not _set(hosts, a["machine"], "cloud").get("company")]
    others = sorted({_title(facts, a["part"]) for a in tax if a.get("part") != "cloud"})
    if taxed:
        add("company", "GoBD retention", "partly" if company else "unknown" if others else "ok",
            "Nextcloud not in company mode" if company else "Not checked: %s" % _names(others, 2) if others else "Versions and deletions kept",
            [("GoBD", "Rz. 110")], "For a company (GoBD), in the settings of Nextcloud: audit log on, versions and trash kept ten years.",
            of=tax, all_of=taxed)
    stores = there(facts.get("stores"))
    years = min((s["kept"].get("yearly") or 0 for s in stores), default=0)
    add("archive", "Records kept 10 years", "partly" if years >= 10 else "open",
        "Yearly backups: %d years" % years if years else "No yearly backups",
        [("GoBD", "Rz. 107–111"), ("BSI", "OPS.1.2.2")],
        "Years to keep: 10, on the backup server. A write-once offsite copy is planned.", "/backups")
    # operation
    manual = [m["name"] for m in machines if not (m.get("updates") or {}).get("enabled", True)]
    put_off = sorted(n for n in by if (seen.get(n) or {}).get("update_postponed"))
    # an OS update that is there and not in use for two weeks: its reboot never came, or its OS image never changes (in RAM)
    waits = sorted(n for n in by if factsmod.update_waits(seen.get(n) or {}) >= factsmod.REBOOT_WAITS)
    add("updates", "Update windows", "partly" if manual or put_off or waits else "ok",
        "Off: %s" % _names(manual) if manual else "OS update overdue: %s" % _names(waits) if waits
        else "Postponed: %s" % _names(put_off) if put_off else "On for all machines",
        [("NIS2", NIS2 % "5"), ("BSI", "OPS.1.1.3"), ("CRA", ""), (CRC, "Nr. 15")], go="/settings", of=machines, all_of=every)
    add("incident", "Incident report", "partly", "A draft; a person decides and reports",
        [("NIS2", "§32"), ("DSGVO", "Art. 33")], "Compliance, ⋮, Incident report: from the audit log, with the deadlines and the "
        "fields asked for.", "/compliance/incident")
    add("security", "Vulnerability handling", "partly", "Of Kiwi: SECURITY.md, SBOM, image scans",
        [("CRA", "Art. 14"), ("NIS2", NIS2 % "5")], "A reporting address and a bill of materials per release. Your own process is yours.")
    return out


def score(found):
    """{family: (met, of)}: a measure counts for each family it serves; partly is not met, nor is one without evidence."""
    out = {f: [0, 0] for f in FAMILIES}
    for c in found:
        for fam in dict.fromkeys(f for f, _w in c["rules"]):
            out[fam][1] += 1
            out[fam][0] += c["state"] == "ok"
    return {f: tuple(v) for f, v in out.items() if v[1]}
