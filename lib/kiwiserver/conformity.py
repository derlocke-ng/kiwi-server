"""Compliance at a glance (the owner, 12 Dec 2026: "can we create seals/text/info for that? because this is a huge
selling point in germany … not only dsgvo, all what is necessary"): each measure the rules ask for, checked live
against the network, with the rules it serves. Facts only, never a seal: no software is compliant by itself
(docs/design/compliance.md), so this says what the network does and what is still open.

The facts are compliance.gather()'s, the same the documents for audits are written from; what gather does not hold
(a setting of a part) is read from the machines it resolved. Each check: {key, title, line, state, rules, info, go}.
`state`: ok, partly, open, or unknown where there is nothing to judge yet (never met); `rules`: [(family, where)] with the families of FAMILIES.
"""
from . import baseline, privacy, timeline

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


def _set(hosts, name, module):
    h = hosts.get(name)
    return ((h.module_settings or {}).get(module) or {}) if h is not None else {}


def _names(xs, most=3):
    xs = list(xs)
    return ", ".join(xs[:most]) + (" +%d" % (len(xs) - most) if len(xs) > most else "")


def checks(facts, hosts, fleet, pq=None, audit=None, people=False, new=()):
    """The measures, checked. `facts`: compliance.gather(); `hosts`: its resolved machines {name: host};
    `pq`: whether the secret store has hybrid keys (None: unknown); `audit`: auditchain.verify() of the control node's
    audit log (None: not on this machine); `new`: the machines never installed (cli.not_installed), which are no gap and
    prove nothing."""
    out = []
    there = lambda xs, key="machine": [x for x in xs or [] if x[key] not in new]            # noqa: E731

    def add(key, title, state, line, rules, info="", go="", of=None, all_of=()):
        """`of`: what the state was judged by, of `all_of`: only machines not installed yet, and nothing is known."""
        if all_of and not of:
            names = sorted({x if isinstance(x, str) else x.get("name") or x.get("machine") for x in all_of})
            state, line = "unknown", "Not installed yet: %s" % _names(names)
        out.append({"key": key, "title": title, "state": state, "line": line, "info": info, "go": go,
                    "rules": [(f, w) for f, w in rules]})

    every = facts.get("machines") or []
    machines = there(every, "name")
    # encryption at rest
    plain = [m["name"] for m in machines if m.get("disk") in ("plain", "accepted")]
    add("disks", "Disks encrypted", "open" if plain else "ok",
        "Not encrypted: %s" % _names(plain) if plain else "LUKS, network unlock (NBDE)",
        [("DSGVO", "Art. 32"), ("NIS2", "§30 (8)"), ("BSI", "CON.1")],
        "A machine whose disk is not encrypted gets no secrets unless a person accepted it.", "/unlock", machines, every)
    copy = facts.get("netcopy") or {}
    add("store", "Secrets encrypted", ("ok" if pq else "partly") if copy.get("store") else "open",
        ("Secret store, hybrid keys" if pq else "Secret store, classic keys") if copy.get("store") else "No secret store",
        [("DSGVO", "Art. 32"), ("BSI", "CON.1"), ("TR-02102", "")],
        "Hybrid: X25519 with ML-KEM-768, safe if one of them is broken.", "" if pq else "/controllers/move")
    # backups and restore
    keep = [b for b in facts.get("backups") or [] if b.get("parts")]
    data = there(keep)
    unbacked = [b["machine"] for b in data if not (b.get("backed") and b.get("servers"))]
    add("backups", "Full backups", "open" if unbacked else "ok",
        "No backup: %s" % _names(unbacked) if unbacked else "%d machines with data" % len(data),
        [("DSGVO", "Art. 32 (1c)"), ("NIS2", "§30 (3)"), ("BSI", "CON.3"), (CRC, "Nr. 11, 12")], go="/backups", of=data, all_of=keep)
    together = [b["machine"] for b in data if b.get("backed") and b.get("together")]
    add("offsite", "Offsite copy", "partly" if together else "ok",
        "Same site only: %s" % _names(together) if together else "Another site or offsite",
        [("BSI", "CON.3"), ("NIS2", "§30 (3)"), (CRC, "Nr. 14")],
        "A fire or a theft takes the backup with the machine when both are at one site.", "/backups", data, keep)
    backed = [b["machine"] for b in data if b.get("backed")]
    untested = [n for n in backed if str(_set(hosts, n, "backup").get("restore_test") or "off") == "off"]
    add("restore", "Restore tested", "open" if untested and len(untested) == len(backed) else "partly" if untested else "ok",
        "Not tested: %s" % _names(untested) if untested else "Weekly, by each machine",
        [("DSGVO", "Art. 32 (1d)"), ("BSI", "CON.3"), ("NIS2", "§30 (3)"), (CRC, "Nr. 14")],
        "Setting Restore test: a backup is restored to a scratch folder.", "/recovery", data, keep)
    # what is kept and for how long
    logs, dns = privacy.days(fleet.defaults, "logs_days"), privacy.days(fleet.defaults, "dns_days")
    short = logs is not None and dns is not None and logs <= 14 and dns <= 14
    add("logs", "Logs kept briefly", "ok" if short else "partly" if logs or dns else "open",
        "Logs %s, DNS %s" % ("%d days" % logs if logs else "unlimited", "%d days" % dns if dns else "91 days"),
        [("DSGVO", "Art. 5 (1e)")], "Set under Network settings, Privacy.", "/settings")
    # transport and cryptography
    proxies = [m["name"] for m in machines if m.get("public")]
    standard = [n for n in proxies if str(_set(hosts, n, "reverse-proxy").get("tls_profile") or "standard") != "bsi"]
    add("tls", "TLS after TR-02102", "partly" if standard else "ok",
        "Standard profile: %s" % _names(standard) if standard else "BSI profile" if proxies else "No public services",
        [("TR-02102", "-2"), ("NIS2", "§30 (8)")],
        "TLS profile bsi of the reverse proxy: AES-GCM and the curves the BSI lists, with ML-KEM hybrids.", of=machines, all_of=every)
    add("pq", "Post-quantum key exchange", "ok" if pq else "partly",
        "SSH, TLS%s hybrid" % (", secret store" if pq else ""),
        [("TR-02102", ""), ("BSI", "CON.1")],
        "SSH: mlkem768x25519. TLS: X25519MLKEM768. WireGuard: a preshared key on every peer.")
    # the network's edge
    master = any(getattr(h, "role", "") == "master" for h in hosts.values())
    add("vpn", "Encrypted transport", "ok" if master else "partly",
        "WireGuard, and SSH with keys" if master else "No master: on site only",
        [("BSI", "NET.3.3"), (CRC, "Nr. 24, 26")],
        "Devices and machines reach the network over the VPN, its admins too.", "/devices")
    # the network's firewall is the master's: the one door from the Internet, and what each group may reach past it (the
    # owner, 16 Dec 2026: "aren't our iptables and our vpn setup a firewall? and don't we have access groups"). A machine's
    # own comes on top: uCore has firewalld, every other system the network's rules (baseline.py)
    rules = facts.get("groups") or []
    add("firewall", "Network firewall", "ok" if master and rules else "partly",
        "%d VPN groups with rules" % len(rules) if master and rules else
        "No groups: every device reaches everything" if master else "No master: the site's router only",
        [("BSI", "NET.3.2"), ("NIS2", "§30 (9)"), (CRC, "Nr. 21, 22")],
        "Only the master is open to the Internet; Access rules drop the rest.", "/access")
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
        [("NIS2", "§30 (9)"), ("DSGVO", "Art. 32"), ("BSI", "ORP.4"), (CRC, "Nr. 8")],
        "%d VPN groups with their own rules." % len(groups), "/access")
    acc = facts.get("accounts")
    add("2fa", "Second factor", "ok" if acc and acc.get("second_factor") else "open",
        "For the accounts" if acc and acc.get("second_factor") else "Not required" if acc else "No accounts app",
        [("NIS2", "§30 (10)"), ("DSGVO", "Art. 32"), (CRC, "Nr. 10")], "Require 2FA, in the settings of Accounts: a passkey or TOTP for every login.", "/accounts")
    add("people", "Logins by person", ("ok" if acc and acc.get("second_factor") else "partly") if people else "open",
        "Admins by their account" if people else "The control page has one password",
        [("NIS2", "§30 (10)"), ("GoBD", "Rz. 111"), (CRC, "Nr. 9")],
        "Accounts, Single sign-on, Control page (admins): each admin with an account.",
        "/accounts")
    days = privacy.days(fleet.defaults, "audit_days")
    kept = "%d days" % days if days else "for good"
    if audit is None:
        state, line = "partly", "Kept %s; chained on the control node" % kept
    elif audit["broken"]:
        state, line = "open", "Changed: %d lines do not match" % len(audit["broken"])
    elif audit["chained"]:
        state, line = "ok", "Chained and signed since %s" % timeline.said_at(audit["since"], "%Y-%m-%d")
    else:
        state, line = "partly", "Kept %s; chained from its next entry" % kept
    add("audit", "Audit log", state, line, [("GoBD", "Rz. 107–111"), ("BSI", "OPS.1.1.5"), ("NIS2", "§30 (2)")],
        "Each entry has the hash of the one before, signed with the network's key.", "/activity")
    # people's rights and records
    add("erase", "Erase a person", "ok" if acc else "partly",
        "In every app, as one action" if acc else "Without accounts: in each app",
        [("DSGVO", "Art. 17")], go="/accounts")
    add("docs", "Documents for audits", "ok", "TOM, Art. 30 record, procedure",
        [("DSGVO", "Art. 30"), ("GoBD", "Rz. 151"), ("BSI", ""), (CRC, "Nr. 13")],
        "Drafts under Settings, Documents. A person checks and signs them.", "/settings")
    processors = facts.get("processors") or []
    add("processors", "Processors listed", "ok", "%d listed" % len(processors) if processors else "None",
        [("DSGVO", "Art. 28, 30")], "The hoster, the exit and the offsite host, in the documents, with what each of them gets.")
    # GoBD
    taxed = facts.get("tax") or []
    tax = there(taxed)
    company = [a["machine"] for a in tax if a.get("part") == "cloud" and not _set(hosts, a["machine"], "cloud").get("company")]
    if taxed:
        add("company", "GoBD retention", "partly" if company else "ok",
            "Nextcloud not in company mode" if company else "Versions and deletions kept",
            [("GoBD", "Rz. 110")], "For a company (GoBD), in the settings of Nextcloud: audit log on, versions and trash kept ten years.",
            of=tax, all_of=taxed)
    stores = facts.get("stores") or []
    years = min((s["kept"].get("yearly") or 0 for s in stores), default=0)
    add("archive", "Records kept 10 years", "partly" if years >= 10 else "open",
        "Yearly backups: %d years" % years if years else "No yearly backups",
        [("GoBD", "Rz. 107–111"), ("BSI", "OPS.1.2.2")],
        "Years to keep: 10, on the backup server. A write-once offsite copy is planned.", "/backups")
    # operation
    manual = [m["name"] for m in machines if not (m.get("updates") or {}).get("enabled", True)]
    add("updates", "Update windows", "partly" if manual else "ok",
        "Off: %s" % _names(manual) if manual else "All machines, automatic",
        [("NIS2", "§30 (5)"), ("BSI", "OPS.1.1.3"), ("CRA", ""), (CRC, "Nr. 15")], go="/settings", of=machines, all_of=every)
    add("incident", "Incident report", "ok", "From the audit log, any period",
        [("NIS2", "§32"), ("DSGVO", "Art. 33")], "Compliance, ⋮, Incident report: a draft with the deadlines and the fields "
        "the reports ask for.", "/compliance/incident")
    add("security", "Vulnerability handling", "ok", "SECURITY.md, SBOM, image scans",
        [("CRA", "Art. 14"), ("NIS2", "§30 (5)")], "Of the project: reporting address, a bill of materials per release.")
    return out


def score(found):
    """{family: (met, of)}: a measure counts for each family it serves; partly is not met, nor is one without evidence."""
    out = {f: [0, 0] for f in FAMILIES}
    for c in found:
        for fam in dict.fromkeys(f for f, _w in c["rules"]):
            out[fam][1] += 1
            out[fam][0] += c["state"] == "ok"
    return {f: tuple(v) for f, v in out.items() if v[1]}
