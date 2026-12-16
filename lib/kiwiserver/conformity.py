"""Compliance at a glance (the owner, 12 Dec 2026: "can we create seals/text/info for that? because this is a huge
selling point in germany … not only dsgvo, all what is necessary"): each measure the rules ask for, checked live
against the network, with the rules it serves. Facts only, never a seal: no software is compliant by itself
(docs/design/compliance.md), so this says what the network does and what is still open.

The facts are compliance.gather()'s, the same the documents for audits are written from; what gather does not hold
(a setting of a part) is read from the machines it resolved. Each check: {key, title, line, state, rules, info, go}.
`state`: ok, partly, open; `rules`: [(family, where)] with the families of FAMILIES.
"""
from . import baseline, privacy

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


def checks(facts, hosts, fleet, pq=None, audit=None, people=False):
    """The measures, checked. `facts`: compliance.gather(); `hosts`: its resolved machines {name: host};
    `pq`: whether the secret store has hybrid keys (None: unknown); `audit`: auditchain.verify() of the control node's
    audit log (None: not on this machine)."""
    out = []

    def add(key, title, state, line, rules, info="", go=""):
        out.append({"key": key, "title": title, "state": state, "line": line, "info": info, "go": go,
                    "rules": [(f, w) for f, w in rules]})

    machines = facts.get("machines") or []
    # encryption at rest
    plain = [m["name"] for m in machines if m.get("disk") in ("plain", "accepted")]
    add("disks", "Disks encrypted", "open" if plain else "ok",
        "Not encrypted: %s" % _names(plain) if plain else "LUKS, opened by NBDE (Tang)",
        [("DSGVO", "Art. 32"), ("NIS2", "§30 (8)"), ("BSI", "CON.1")],
        "A machine whose disk is not encrypted gets no secrets unless a person accepted it.", "/unlock")
    copy = facts.get("netcopy") or {}
    add("store", "Secrets encrypted", ("ok" if pq else "partly") if copy.get("store") else "open",
        ("Secret store, hybrid keys" if pq else "Secret store, classic keys") if copy.get("store") else "No secret store",
        [("DSGVO", "Art. 32"), ("BSI", "CON.1"), ("TR-02102", "")],
        "Hybrid: X25519 with ML-KEM-768, safe if one of them is broken.", "" if pq else "/controllers/move")
    # backups and restore
    data = [b for b in facts.get("backups") or [] if b.get("parts")]
    unbacked = [b["machine"] for b in data if not (b.get("backed") and b.get("servers"))]
    add("backups", "Backups of all data", "open" if unbacked else "ok",
        "No backup: %s" % _names(unbacked) if unbacked else "%d machines with data" % len(data),
        [("DSGVO", "Art. 32 (1c)"), ("NIS2", "§30 (3)"), ("BSI", "CON.3"), (CRC, "Nr. 11, 12")], go="/backups")
    together = [b["machine"] for b in data if b.get("backed") and b.get("together")]
    add("offsite", "A copy at another place", "partly" if together else "ok",
        "Same site only: %s" % _names(together) if together else "Another site or offsite",
        [("BSI", "CON.3"), ("NIS2", "§30 (3)"), (CRC, "Nr. 14")],
        "A fire or a theft takes the backup with the machine when both are at one site.", "/backups")
    backed = [b["machine"] for b in data if b.get("backed")]
    untested = [n for n in backed if str(_set(hosts, n, "backup").get("restore_test") or "off") == "off"]
    add("restore", "Restore tested", "open" if untested and len(untested) == len(backed) else "partly" if untested else "ok",
        "Not tested: %s" % _names(untested) if untested else "Weekly, by each machine",
        [("DSGVO", "Art. 32 (1d)"), ("BSI", "CON.3"), ("NIS2", "§30 (3)"), (CRC, "Nr. 14")],
        "backup.restore_test: weekly restores a snapshot into a scratch folder and checks it.", "/recovery")
    # what is kept and for how long
    logs, dns = privacy.days(fleet.defaults, "logs_days"), privacy.days(fleet.defaults, "dns_days")
    short = logs is not None and dns is not None and logs <= 14 and dns <= 14
    add("logs", "Logs kept briefly", "ok" if short else "partly" if logs or dns else "open",
        "Logs %s, DNS %s" % ("%d days" % logs if logs else "unlimited", "%d days" % dns if dns else "91 days"),
        [("DSGVO", "Art. 5 (1e)")], "privacy: logs_days and dns_days in Defaults.", "/settings")
    # transport and cryptography
    proxies = [m["name"] for m in machines if m.get("public")]
    standard = [n for n in proxies if str(_set(hosts, n, "reverse-proxy").get("tls_profile") or "standard") != "bsi"]
    add("tls", "TLS after TR-02102", "partly" if standard else "ok",
        "Standard profile: %s" % _names(standard) if standard else "BSI profile" if proxies else "No public services",
        [("TR-02102", "-2"), ("NIS2", "§30 (8)")],
        "reverse-proxy.tls_profile: bsi takes AES-GCM and the curves the BSI lists, with ML-KEM hybrids.")
    add("pq", "Post-quantum key exchange", "ok" if pq else "partly",
        "SSH, TLS%s hybrid" % (", secret store" if pq else ""),
        [("TR-02102", ""), ("BSI", "CON.1")],
        "SSH: mlkem768x25519. TLS: X25519MLKEM768. WireGuard: a preshared key on every peer.")
    # the network's edge
    master = any(getattr(h, "role", "") == "master" for h in hosts.values())
    add("vpn", "From outside only encrypted", "ok" if master else "partly",
        "WireGuard, and SSH with keys" if master else "No master: at home only",
        [("BSI", "NET.3.3"), (CRC, "Nr. 24, 26")],
        "Devices and machines reach the network over the VPN, its admins too.", "/devices")
    # the network's firewall is the master's: the one door from the Internet, and what each group may reach past it (the
    # owner, 16 Dec 2026: "aren't our iptables and our vpn setup a firewall? and don't we have access groups"). A machine's
    # own comes on top: uCore has firewalld, Debian and Armbian the network's rules, Fedora CoreOS none (backlog 157)
    rules = facts.get("groups") or []
    add("firewall", "A firewall for the network", "ok" if master and rules else "partly",
        "%d groups, each with what it may reach" % len(rules) if master and rules else
        "No groups: every device reaches everything" if master else "No master: the home's router only",
        [("BSI", "NET.3.2"), ("NIS2", "§30 (9)"), (CRC, "Nr. 21, 22")],
        "Only the master is open to the Internet. It and the machines drop what Access rules do not allow.", "/access")
    bare = [n for n, h in hosts.items() if str(getattr(h, "target", "")).startswith("coreos")
            or (baseline.applies(h) and not baseline.firewall_on(h))]
    add("hostfw", "A firewall on each machine too", "partly" if bare else "ok",
        "None of its own: %s" % _names(sorted(bare)) if bare else "Only the ports their apps need",
        [("BSI", "SYS.1.1")],
        "A second layer behind the network's. Without it, the ports of the machine's apps and SSH are what listens.", "/machines")
    # access
    groups = facts.get("groups") or []
    open_admin = facts.get("admin_from_mesh")
    add("access", "Admin services for admins", "partly" if open_admin else "ok",
        "Also for devices in no group" if open_admin else "Only groups with admin",
        [("NIS2", "§30 (9)"), ("DSGVO", "Art. 32"), ("BSI", "ORP.4"), (CRC, "Nr. 8")],
        "%d VPN groups with their own rules." % len(groups), "/access")
    acc = facts.get("accounts")
    add("2fa", "Second factor", "ok" if acc and acc.get("second_factor") else "open",
        "For the accounts" if acc and acc.get("second_factor") else "Not required" if acc else "No accounts app",
        [("NIS2", "§30 (10)"), ("DSGVO", "Art. 32"), (CRC, "Nr. 10")], "accounts.second_factor: a passkey or TOTP for every login.", "/accounts")
    add("people", "Logins by person", ("ok" if acc and acc.get("second_factor") else "partly") if people else "open",
        "Admins by their account" if people else "The control page has one password",
        [("NIS2", "§30 (10)"), ("GoBD", "Rz. 111"), (CRC, "Nr. 9")],
        "Accounts, Single sign-on, Control page (admins): each admin logs in with their account, the audit log names them.",
        "/accounts")
    days = privacy.days(fleet.defaults, "audit_days")
    kept = "%d days" % days if days else "for good"
    if audit is None:
        state, line = "partly", "Kept %s; chained on the control node" % kept
    elif audit["broken"]:
        state, line = "open", "Changed: %d lines do not match" % len(audit["broken"])
    elif audit["chained"]:
        state, line = "ok", "Chained and signed since %s" % audit["since"][:10]
    else:
        state, line = "partly", "Kept %s; chained from its next entry" % kept
    add("audit", "Audit log", state, line, [("GoBD", "Rz. 107–111"), ("BSI", "OPS.1.1.5"), ("NIS2", "§30 (2)")],
        "Each entry names the hash of the one before and is signed with the network's key: a change shows.", "/activity")
    # people's rights and records
    add("erase", "Erase a person", "ok" if acc else "partly",
        "In every app, as one action" if acc else "Without accounts: in each app",
        [("DSGVO", "Art. 17")], go="/accounts")
    add("docs", "Documents for audits", "ok", "TOM, Art. 30 record, procedure",
        [("DSGVO", "Art. 30"), ("GoBD", "Rz. 151"), ("BSI", ""), (CRC, "Nr. 13")],
        "Drafts written from the network: Settings, Documents. A person checks and signs them.", "/settings")
    processors = facts.get("processors") or []
    add("processors", "Processors listed", "ok", "%d: hoster, exit, offsite …" % len(processors) if processors else "None",
        [("DSGVO", "Art. 28, 30")], "In the documents, with what each of them gets.")
    # GoBD
    tax = facts.get("tax") or []
    company = [a["machine"] for a in tax if a.get("part") == "cloud" and not _set(hosts, a["machine"], "cloud").get("company")]
    if tax:
        add("company", "Files kept for GoBD", "partly" if company else "ok",
            "Nextcloud not in company mode" if company else "Versions and deletions kept",
            [("GoBD", "Rz. 110")], "cloud.company: audit log on, versions and trash kept ten years.")
    stores = facts.get("stores") or []
    years = min((s["kept"].get("yearly") or 0 for s in stores), default=0)
    add("archive", "Records kept 10 years", "partly" if years >= 10 else "open",
        "Yearly snapshots: %d years" % years if years else "No yearly snapshots",
        [("GoBD", "Rz. 107–111"), ("BSI", "OPS.1.2.2")],
        "backup-server.keep_yearly: 10. Still planned: a write-once offsite copy (S3 Object Lock) and an archive role "
        "in Paperless.", "/backups")
    # operation
    manual = [m["name"] for m in machines if not (m.get("updates") or {}).get("enabled", True)]
    add("updates", "Updates in a window", "partly" if manual else "ok",
        "Off: %s" % _names(manual) if manual else "Every machine, by itself",
        [("NIS2", "§30 (5)"), ("BSI", "OPS.1.1.3"), ("CRA", ""), (CRC, "Nr. 15")], go="/settings")
    add("incident", "Incident report", "ok", "From the audit log, any period",
        [("NIS2", "§32"), ("DSGVO", "Art. 33")], "Compliance, ⋮, Incident report: a draft with the deadlines and the fields "
        "the reports ask for.", "/compliance/incident")
    add("security", "Vulnerability handling", "ok", "SECURITY.md, SBOM, image scans",
        [("CRA", "Art. 14"), ("NIS2", "§30 (5)")], "Of the project: reporting address, a bill of materials per release.")
    return out


def score(found):
    """{family: (met, of)}: a measure counts for each family it serves; partly is not met."""
    out = {f: [0, 0] for f in FAMILIES}
    for c in found:
        for fam in dict.fromkeys(f for f, _w in c["rules"]):
            out[fam][1] += 1
            out[fam][0] += c["state"] == "ok"
    return {f: tuple(v) for f, v in out.items() if v[1]}
