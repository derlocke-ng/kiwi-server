"""Documents for audits (compliance.py, docs/design/compliance.md proposal 3): drafts written from
a made-up fleet, in German and English, with the facts the fleet holds and no secret in them."""
import argparse
import contextlib
import copy
import datetime
import io
import os
import re
import shutil
import sys
import tempfile
import time
import unittest

from kiwi_test import own_network
import zipfile
from unittest import mock

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import cli, compliance  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMadeUpKeyMadeUpKeyMadeUpKeyMadeUpKey0001 test"
# every value below is made up; none of them may show up in a document
SECRETS = ("made-up-admin-password-77", "made-up-mail-password-12", "made-up-ntfy-token-34", "made-up-wg-private-key-56",
           "made-up-pihole-password-90", "made-up-cloud-password-11",
           "made-up-offsite-password-22", "ops@example.org", "someone@example.org", "secret-topic-name")
ADDRESSES = ("203.0.113.7", "192.0.2.10", "192.0.2.11", "192.0.2.1", "10.8.0.25", "10.8.0.26", "10.66.1.2")
FLEET = {
    "defaults": {
        "target": "ucore", "role": "bare", "domain": "home", "timezone": "Europe/Berlin", "disk": "/dev/sda",
        "admin": {"user": "core", "password": "made-up-admin-password-77", "ssh_keys": [KEY]},
        "notify": {"mail": {"host": "smtp.example.org", "user": "mailer", "password": "made-up-mail-password-12",
                            "to": ["ops@example.org"]},
                   "ntfy": {"url": "https://ntfy.example.org/secret-topic-name", "token": "made-up-ntfy-token-34"}},
    },
    "hosts": {
        "sorbet": {"role": "master", "target": "debian", "debian": {"encrypt": True}, "vps": {"provider": "netcup"},
                   "master": {"vpn-client": {"vpn_provider": "mullvad", "wireguard_private_key": "made-up-wg-private-key-56",
                                             "wireguard_addresses": "10.66.1.2/32", "server_countries": "Germany"},
                              "vpn-server": {"wg_host": "203.0.113.7"},
                              "dns": {"pihole_password": "made-up-pihole-password-90"}}},
        "papaya": {"role": "node", "network": {"dhcp": False, "address": "192.0.2.10/24", "gateway": "192.0.2.1"},
                   "unlock": {"rings": ["home2"]},
                   "node": {"vpn_ip": "10.8.0.25",
                            "modules": ["vpn-client", "reverse-proxy", "cloud", "paperless", "accounts", "backup", "control"],
                            "vpn-client": {"wireguard_config": "secrets/wg.conf"},
                            "cloud": {"admin_password": "made-up-cloud-password-11"},
                            "paperless": {"ocr_language": "deu+eng"},
                            "backup": {"servers": ["https://backup.lychee.home"]},
                            "accounts": {"second_factor": True}}},
        "lychee": {"role": "node", "encryption": False, "quiet": ["disk-plain"],
                   "network": {"dhcp": False, "address": "192.0.2.11/24", "gateway": "192.0.2.1", "site": "friend"},
                   "node": {"vpn_ip": "10.8.0.26",
                            "modules": ["vpn-client", "reverse-proxy", "backup-server", "tang", "immich", "backup"],
                            "vpn-client": {"wireguard_config": "secrets/wg.conf"},
                            "backup-server": {"clients": ["papaya.home", "lychee.home"],
                                              "offsite_url": "sftp://u12345.your-storagebox.de:23/kiwi",
                                              "offsite_user": "someone@example.org",
                                              "offsite_password": "made-up-offsite-password-22", "keep_monthly": 12},
                            "backup": {"servers": ["https://backup.lychee.home"]},
                            "tang": {"rings": {"home2": 7500}}}},
    },
}
NOW = datetime.datetime(2026, 12, 8, 9, 30)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-compliance-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        own_network(self)
        os.makedirs(os.path.join(self.tmp, "secrets"))
        with open(os.path.join(self.tmp, "secrets", "seed"), "w") as f:
            f.write("S" * 32)
        with open(os.path.join(self.tmp, "secrets", "wg.conf"), "w") as f:
            f.write("[Interface]\nPrivateKey=made-up-node-key-0000000000000000000000000=\n")
        env = mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": os.path.join(self.tmp, "run")})
        env.start()
        self.addCleanup(env.stop)

    def load(self, data=None):
        path = os.path.join(self.tmp, "fleet.yaml")
        with open(path, "w") as f:
            yaml.safe_dump(data or FLEET, f, sort_keys=False)
        with contextlib.redirect_stderr(io.StringIO()):
            return cli.load(argparse.Namespace(fleet=path, porcelain=True))

    def make(self, lang, data=None):
        fleet, roles, ms = self.load(data)
        return compliance.make(fleet, roles, ms, lang, now=NOW)


class TestDocuments(Base):
    def test_log_settings_in_the_drafts(self):
        data = copy.deepcopy(FLEET)
        data["defaults"]["privacy"] = {"logs_days": 5, "dns_days": 3, "audit_days": 90}
        for lang, word in (("de", "Tage"), ("en", "days")):
            docs = self.make(lang, data)
            for kind, days in (("tom", (3, 5, 90)), ("processing", (3, 90))):
                for n in days:
                    with self.subTest(lang=lang, kind=kind, days=n):
                        self.assertRegex(docs[compliance.FILES[lang][kind]], r"\b%d %s\b" % (n, word))

    def test_both_languages_write_every_document_as_a_marked_draft(self):
        for lang, draft, blank in (("de", "**Entwurf.**", "_[auszufüllen]_"), ("en", "**Draft.**", "_[to be filled in]_")):
            docs = self.make(lang)
            self.assertEqual(sorted(docs), sorted(compliance.FILES[lang].values()))
            for name, text in docs.items():
                self.assertIn(draft, text, name)
                self.assertIn("2026-12-08", text, name)
                self.assertTrue(text.startswith("# "), name)
                self.assertNotIn("\n\n\n", text, name)
            self.assertIn(blank, docs[compliance.FILES[lang]["tom"]])
        # the machines and their apps ("part" became "app" in the word list of 8 Dec 2026)
        self.assertEqual((compliance.FILES["en"]["lists"], compliance.FILES["de"]["lists"]),
                         ("06-machines-and-apps.md", "06-maschinen-und-apps.md"))
        self.assertTrue(self.make("de")["06-maschinen-und-apps.md"].startswith("# Maschinen und Apps\n"))
        self.assertTrue(self.make("en")["06-machines-and-apps.md"].startswith("# Machines and apps\n"))
        with self.assertRaisesRegex(KiwiError, "de or en"):
            compliance.write({}, "fr")

    def test_what_the_documents_say_comes_from_the_fleet(self):
        en = self.make("en")
        tom, rec, crypto, backup, proc, lists = (en[compliance.FILES["en"][k]] for k in
                                                 ("tom", "processing", "crypto", "backup", "procedure", "lists"))
        # encryption at rest per machine, the plain one with the mark a person set
        self.assertIn("| sorbet | yes (LUKS2) | its LUKS password | none |", tom)
        self.assertIn("| papaya | yes (LUKS2) | 1 Tang server automatically (NBDE), else its LUKS password | none |", tom)
        self.assertIn("| lychee | no, accepted by a person |", tom)
        self.assertIn("**Not encrypted:** lychee.", tom)
        self.assertIn("A second factor (a passkey,\n  or a code from an authenticator app) is required.", tom)
        self.assertIn("**The control page** on papaya answers the VPN only.", tom)
        self.assertIn("| Pi-hole's query log | sorbet |", tom)
        self.assertIn("| sorbet | Debian | unattended-upgrades | Sun at 03:30, 90 minutes |", tom)
        # the record: processors from vps.provider, the exit, the offsite place; activities per part
        for who in ("| netcup |", "| Mullvad |", "| Cloudflare |", "| Hetzner (Storage Box) |",
                    "| example.org | Gets the network's notifications by mail"):
            self.assertIn(who, rec)
        self.assertNotIn("smtp.example.org", rec)                      # the registrable domain only
        self.assertEqual(rec.count("| Runs the server "), 1)
        data = copy.deepcopy(FLEET)                                     # a rented node: its hoster takes part too
        data["hosts"]["lychee"]["vps"] = {"server": "v2202612"}
        both = self.make("en", data)[compliance.FILES["en"]["processing"]]
        for name in ("sorbet", "lychee"):
            self.assertRegex(both, r"\| netcup \| Runs the server %s\. " % name)
        self.assertIn("the hosting provider of lychee", both)
        for title in ("Files (Nextcloud)", "Documents (Paperless)", "Photos (Immich)", "Accounts (Kanidm)",
                      "VPN and name lookups", "Control node (kiwi-server)"):
            self.assertRegex(rec, r"### \d\. %s\n" % re.escape(title))
        self.assertIn("Faces recognised by machine learning", rec)
        self.assertIn("Deleted data stays in the backups until they are pruned; pruned, for up to 12 months, at the offsite place 30 days longer.", rec)
        self.assertIn("Recipients | The people the controller lets in; the hosting provider of sorbet; Mullvad and Cloudflare |", rec)
        self.assertIn("Name lookups with the device's address: 91 days", rec)
        # the crypto concept with its TR-02102 notes
        self.assertIn("RSA 4096 bit", crypto)
        self.assertIn("RSA with 3000 bit or more is listed.", crypto)
        self.assertIn("X25519 and ChaCha20-Poly1305 are not listed.", crypto)
        self.assertIn("ML-KEM", crypto)
        self.assertIn("The disk of lychee is not encrypted", crypto)
        # the backup concept: schedules, retention, the offsite copy, restore by the page's buttons
        self.assertIn("| papaya | cloud, paperless, accounts, control | cloud, paperless | lychee | 03:00 |", backup)
        self.assertIn("| lychee | friend | 7 days, 4 weeks, 12 months | Hetzner (Storage Box), every night at 05:30", backup)
        self.assertIn("**Gap:** lychee keeps its backups only on itself.", backup)
        self.assertIn("**Old backups go only when someone prunes them.**", backup)
        self.assertIn("a timer that prunes is **not** set up. The last prune noted here: none.", backup)
        # no secret store in this fleet: the copies are openssl's, with a passphrase, and not signed
        self.assertIn("openssl (AES-256) with a passphrase, and not signed", backup)
        self.assertIn("**The backup passphrase** opens every network backup", backup)
        self.assertNotIn("recovery key", backup + crypto)
        self.assertIn("PBKDF2 (HMAC-SHA-256, 600,000 rounds); not signed", crypto)
        self.assertIn("**Gap:** network backups are locked with a backup passphrase and not signed", tom)
        self.assertIn("On uCore and Fedora CoreOS kiwi-server encrypts it unless a person switched that off", tom)
        self.assertIn("provider's VPN tunnel (WireGuard)", tom)
        self.assertIn("Pi-hole's page on the master is open to every device on the VPN", tom)
        self.assertIn("*Backups*, *Restore*", backup)
        self.assertIn("sorbet, lychee, papaya", backup)
        # the Verfahrensdokumentation for the parts with tax-relevant documents
        self.assertIn("| Documents (Paperless) | papaya | home | uCore (Fedora CoreOS) | yes (LUKS2) |", proc)
        self.assertIn("OCR, language `deu+eng`", proc)
        self.assertIn("**Nextcloud:**", proc)
        # the lists
        self.assertIn("| sorbet | sorbet.home | Master | Debian | at a hosting provider (netcup) | yes (LUKS2) |", lists)
        self.assertIn("| lychee | lychee.home | Node | uCore (Fedora CoreOS) | site friend | no, accepted by a person |", lists)
        self.assertIn("`immich` (Photos (Immich))", lists)
        de = self.make("de")
        self.assertIn("| lychee | nein, von einer Person akzeptiert |", de[compliance.FILES["de"]["tom"]])
        self.assertIn("So um 03:30, 90 Minuten", de[compliance.FILES["de"]["tom"]])
        self.assertIn("Die Seite von Pi-hole auf dem Master ist für jedes Gerät im VPN offen", de[compliance.FILES["de"]["tom"]])
        self.assertIn("Verzeichnis von Verarbeitungstätigkeiten", de[compliance.FILES["de"]["processing"]])
        self.assertIn("Datenzugriff der Finanzverwaltung", de[compliance.FILES["de"]["procedure"]])

    def test_how_long_chats_stay_is_the_set_number_of_days(self):
        """xmpp.history_days as the machine has it: its default, a number of its own, and 0 (nothing deletes them)."""
        for set_, en, de in (({}, "Messages: on the server until the account or the room goes",
                              "Nachrichten: auf dem Server, bis das Konto oder der Raum gelöscht wird"),
                             ({"history_days": 90}, "Messages: 90 days on the server", "Nachrichten: 90 Tage auf dem Server"),
                             ({"history_days": 0}, "Messages: on the server until the account or the room goes",
                              "Nachrichten: auf dem Server, bis das Konto oder der Raum gelöscht wird")):
            data = copy.deepcopy(FLEET)
            node = data["hosts"]["papaya"]["node"]
            node["modules"] = node["modules"] + ["xmpp"]
            node["xmpp"] = dict(set_)
            for lang, said in (("en", en), ("de", de)):
                docs = self.make(lang, data)
                self.assertIn(said, docs[compliance.FILES[lang]["processing"]])
                row = next(ln for ln in docs[compliance.FILES[lang]["tom"]].splitlines()
                           if ln.startswith(("| XMPP's message history", "| Der Nachrichtenverlauf von Jabber")))
                if set_.get("history_days"):
                    self.assertIn("90 ", row)
                else:                       # (never "0 days": nothing deletes them)
                    self.assertIn({"en": "until the account or the room goes", "de": "bis das Konto oder der Raum gelöscht wird"}[lang], row)

    def test_no_secret_and_no_address_is_in_any_document(self):
        fleet, roles, ms = self.load()
        from kiwiserver import recovery
        known = compliance.secret_values(fleet, recovery._resolved(fleet, roles, ms), ms)
        self.assertTrue({s for s in SECRETS if len(s) >= 8} <= set(known))
        generated = [v for v, where in known.items() if where.endswith(".backup.repo_password")]
        self.assertTrue(generated, "the generated secrets are checked too")
        with open(os.path.join(self.tmp, "secrets", "wg.conf")) as f:
            node_key = f.read().split("PrivateKey=")[1].strip()
        for lang in compliance.LANGS:
            docs = compliance.make(fleet, roles, ms, lang, now=NOW)
            for name, text in docs.items():
                for value in list(SECRETS) + list(known) + list(ADDRESSES) + ["S" * 32, node_key, KEY.split()[1], "u12345"]:
                    self.assertNotIn(value, text, "%s shows %s" % (name, value))
                self.assertIsNone(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text), name)

    def test_a_document_that_would_show_a_secret_is_not_written(self):
        fleet, roles, ms = self.load()
        with mock.patch.object(compliance, "write", lambda facts, lang, *_more: {"a.md": "the key is made-up-pihole-password-90"}):
            with self.assertRaises(KiwiError) as said:
                compliance.make(fleet, roles, ms, "en")
        self.assertIn("sorbet.master.dns.pihole_password", str(said.exception))
        self.assertNotIn("made-up-pihole-password-90", str(said.exception))
        self.assertEqual(compliance.leaks({"a.md": "nothing here"}, {"made-up-pihole-password-90": "x"}), [])

    def test_a_network_without_personal_data_still_gets_every_document(self):
        data = {"defaults": dict(FLEET["defaults"]), "hosts": {"quince": {}}}
        for lang, nothing in (("en", "No app of this network holds personal data"),
                              ("de", "Keine App dieses Netzwerks hält personenbezogene Daten")):
            docs = self.make(lang, data)
            self.assertEqual(len(docs), len(compliance.DOCS))
            self.assertIn(nothing, docs[compliance.FILES[lang]["processing"]])
            self.assertIn("BTCPay", docs[compliance.FILES[lang]["procedure"]])

    def test_every_branch_of_the_templates_renders(self):
        """Facts the made-up fleet does not have (standbys, two masters, parts kept ready, linked
        networks, hidden services, public names, data disks, no store, an exit of one's own): every
        template still renders, in both languages."""
        fleet, roles, ms = self.load()
        f = compliance.gather(fleet, roles, ms, now=NOW)
        f = copy.deepcopy(f)
        f["standbys"] = [("sorbet", "crumble")]
        f["masters"] = ["sorbet", "compote"]
        f["ready"] = [{"machine": "papaya", "part": "vault", "on": "lychee"}]
        f["partners"] = ["friends"]
        f["onion"] = ["papaya"]
        f["ssh"]["ca"], f["ssh"]["password"] = True, ["lychee"]
        f["accounts"], f["control"], f["groups"] = None, None, []
        f["processors"].append({"kind": "exit", "name": "", "machine": "compote", "proto": "openvpn"})
        f["processors"].append({"kind": "hoster", "name": "", "machine": "compote"})
        f["activities"].append(dict(f["activities"][0], part="btcpay", kept=[("keep_days", 30), ("paste_expire", "1day"),
                                                                             ("history_days", 365), ("file_days", 0)]))
        f["tax"] = [a for a in f["activities"] if a["part"] in compliance.TAX]
        for m in f["machines"]:
            m["public"], m["hsts"] = m["name"] == "papaya", m["name"] != "lychee"
            m["data_disks"] = [{"at": "/mnt/data", "state": "encrypted"}, {"at": "/mnt/old", "state": "as-found"}]
            m["updates"]["enabled"] = m["name"] != "sorbet"
            m["leash"], m["opens"] = m["name"] == "papaya", "by-itself"
        f["netcopy"].update(store=True, signed=True, computers=2, hosts=["papaya"], last="2026-12-01")
        f["clients"] = [{"name": "annas-laptop", "managed": True}]
        f["groups"] = [{"name": "office", "reach": ["@range", "papaya"], "admin": False, "peers": True, "internet": True}]
        f["backups"].append({"machine": "quince", "site": "home", "parts": ["vault"], "dumped": [], "backed": False,
                             "servers": [], "elsewhere": [], "at": "", "restore": "auto", "longest": None, "endless": [], "tested": False, "offsite": [],
                             "together": False, "itself": False})
        for lang in compliance.LANGS:
            docs = compliance.write(f, lang)
            joined = "\n".join(docs.values())
            for said in ("crumble", "compote", "friends", "vault", "/mnt/data", "annas-laptop"):
                self.assertIn(said, joined, lang)
            self.assertNotIn("\n\n\n", joined)


class TestReview(Base):
    """What the first review of the documents found (PR 520)."""

    def fleet_with(self, **change):
        data = copy.deepcopy(FLEET)
        for path, value in change.items():
            node = data
            keys = path.split("__")
            for k in keys[:-1]:
                node = node.setdefault(k, {})
            node[keys[-1]] = value
        return data

    def test_a_machine_whose_parts_do_not_resolve_stops_the_documents(self):
        data = self.fleet_with(hosts__papaya__node__modules=["vpn-client", "cloud", "paperless", "backup", "nosuchpart"])
        with self.assertRaises(KiwiError) as said:
            self.make("en", data)
        self.assertIn("the apps of papaya could not be worked out", str(said.exception))
        self.assertIn("nosuchpart", str(said.exception))
        # the command says so and writes nothing
        path = os.path.join(self.tmp, "fleet.yaml")
        out = os.path.join(self.tmp, "none")
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
            self.assertNotEqual(cli.main(["compliance", path, "--out", out]), 0)
        self.assertIn("could not be worked out", err.getvalue())
        self.assertFalse(os.path.exists(out))

    def test_addresses_in_a_group_become_words_and_no_document_shows_one(self):
        data = self.fleet_with(hosts__sorbet__master__vpn_server_placeholder=None)
        data["hosts"]["sorbet"]["master"].pop("vpn_server_placeholder")
        data["hosts"]["sorbet"]["master"]["vpn-server"]["groups"] = {
            "office": {"subnet": "10.8.6.0/24", "reach": ["192.168.1.20", "10.8.0.0/24", "fd00::1", "papaya"]}}
        tom = self.make("en", data)[compliance.FILES["en"]["tom"]]
        self.assertIn("| office | an address, an address range, papaya | no |", tom)
        self.assertIn("| office | eine Adresse, einen Adressbereich, papaya | nein |",
                      self.make("de", data)[compliance.FILES["de"]["tom"]])
        for text in ("192.168.1.20", "10.8.0.0/24", "fd00::1", "2001:db8::/32 here", "at 10.0.0.1."):
            self.assertTrue(compliance.addresses(text), text)
        for text in ("03:30", "TLS 1.2 and 1.3", "kiwi-server 2.336.0", "Rz. 151 ff.", "Art. 32(1)(a)", "N = 2^16", "10:00-12:00"):
            self.assertEqual(compliance.addresses(text), [], text)
        fleet, roles, ms = self.load()
        with mock.patch.object(compliance, "write", lambda facts, lang, *_more: {"a.md": "it answers at 198.51.100.4"}):
            with self.assertRaisesRegex(KiwiError, r"would show an address \(a\.md\)"):
                compliance.make(fleet, roles, ms, "en")

    def test_with_a_store_the_copies_are_age_and_signed_or_said_not_to_be(self):
        fleet, roles, ms = self.load()
        f = compliance.gather(fleet, roles, ms, now=NOW)
        for store, signed, says, not_says in ((True, True, ("HMAC-SHA-256, with a key derived from the recovery key",
                                                            "encrypted with age\n  for the store's keys and signed"),
                                               ("openssl", "passphrase")),
                                              (True, False, ("none yet: the store has no signing key",
                                                             "**gap:** it is not signed yet"), ("openssl",)),
                                              (False, False, ("openssl", "The backup passphrase"), ("recovery key",))):
            f["netcopy"].update(store=store, signed=signed, computers=2)
            docs = compliance.write(f, "en")
            joined = docs[compliance.FILES["en"]["crypto"]] + docs[compliance.FILES["en"]["backup"]]
            for x in says:
                self.assertIn(x, joined, (store, signed))
            for x in not_says:
                self.assertNotIn(x, joined, (store, signed))
            compliance.write(f, "de")

    def test_the_log_table_says_where_web_requests_are_kept(self):
        """nginx keeps log files of its own only where strangers reach it. Every other machine's requests go to its journal, which
        had four weeks of them where the document said "today and yesterday" (kiwi2, 30 Dec 2026)."""
        for lang, journal, row in (("en", "every request to the web pages", "nginx's access log"),
                                   ("de", "jede Anfrage an die Webseiten", "Das Zugriffsprotokoll von nginx")):
            data = copy.deepcopy(FLEET)
            for host in data["hosts"].values():
                for role in ("master", "node"):
                    (host.get(role) or {}).pop("reverse-proxy", None)
            tom = self.make(lang, data)[compliance.FILES[lang]["tom"]]
            self.assertIn(journal, next(x for x in tom.splitlines() if "(journald)" in x))
            self.assertNotIn(row, tom)
            data["hosts"]["papaya"]["node"]["reverse-proxy"] = {"public": True}
            data["hosts"]["papaya"]["node"].setdefault("nostr-relay", {})["relay_domain"] = "relay.example.org"
            line = next(x for x in self.make(lang, data)[compliance.FILES[lang]["tom"]].splitlines() if row in x)
            self.assertIn("papaya", line)
            self.assertIn("sorbet", line)       # the master hands it on

    def test_the_record_and_log_table_use_each_machines_days(self):
        data = self.fleet_with(defaults__privacy={"dns_days": 8, "logs_days": 11, "audit_days": 78},
                               hosts__papaya__privacy={"logs_days": 12}, hosts__papaya__node__cloud__company=True)
        for lang, days in (("en", "days"), ("de", "Tage")):
            docs = self.make(lang, data)
            tom, rec, proc = (docs[compliance.FILES[lang][k]] for k in ("tom", "processing", "procedure"))
            for text in (rec, tom):
                for n in (8, 78, 90):
                    self.assertIn(" %d %s" % (n, days), text)
                for n in (91, 365):
                    self.assertNotIn(" %d %s" % (n, days), text)
            self.assertRegex(tom, r"journald.*papaya.*12 " + days)
            self.assertRegex(tom, r"journald.*sorbet.*11 " + days)
            for text in (rec, proc):
                self.assertIn("3650 " + days, text)
        cloud = data["hosts"]["papaya"]["node"]["cloud"]
        cloud.update(activity_keep_days=48, versions_keep_days=503, trash_keep_days=504)
        data["hosts"]["sorbet"]["master"]["dns"]["query_days"] = 13
        docs = self.make("en", data)
        for kind in ("processing", "tom"):
            for n in (13, 48):
                self.assertIn(" %d days" % n, docs[compliance.FILES["en"][kind]])
        for kind in ("processing", "procedure"):
            for n in (503, 504):
                self.assertIn("%d days" % n, docs[compliance.FILES["en"][kind]])
        data["hosts"]["sorbet"]["master"]["dns"]["extra_env"] = {"FTLCONF_database_maxDBdays": "17"}
        cloud.update(company=False, activity_keep_days=0)
        docs = self.make("en", data)
        for kind in ("processing", "tom"):
            self.assertIn("17 days", docs[compliance.FILES["en"][kind]])
            self.assertIn("check in Nextcloud", docs[compliance.FILES["en"][kind]])

    def test_where_admins_have_accounts_no_network_password_is_named(self):
        words = {"en": ("the network password", "an account of each admin's own", "There is no shared password"),
                 "de": ("etzwerkpasswort", "ein eigenes Konto je Admin", "Ein gemeinsames Passwort gibt es nicht")}
        for lang, (password, sign_in, shared) in words.items():
            before = "\n".join(self.make(lang).values())
            self.assertIn(password, before)
            with mock.patch.object(compliance.controlsync, "by_accounts", return_value=True):
                docs = self.make(lang)
            text = "\n".join(docs.values())
            self.assertNotIn(password, text)
            self.assertIn(sign_in, docs[compliance.FILES[lang]["processing"]])
            self.assertIn(shared, docs[compliance.FILES[lang]["tom"]])
            self.assertNotIn("\n\n\n", text)
            self.assertNotIn(sign_in, before)

    def test_the_controller_reports_the_control_nodes_prune_schedule(self):
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": ""}):
            for lang, word in (("en", "every week"), ("de", "jede Woche")):
                name = compliance.FILES[lang]["backup"]
                self.assertIn(word, self.make(lang)[name])
                self.assertNotIn(word, self.make(lang, self.fleet_with(**{"hosts__lychee__node__backup-server__prune_every": "off"}))[name])

    def test_the_prune_timer_and_the_last_prune_are_said(self):
        os.makedirs(os.path.join(self.tmp, "output"))
        with open(os.path.join(self.tmp, "output", "prune.json"), "w") as fh:
            fh.write('{"time": %d, "nodes": ["lychee"], "failed": []}' % int(datetime.datetime(2026, 12, 1, 12).timestamp()))
        from kiwiserver import backup as backupmod
        with mock.patch.object(backupmod, "timer_on", lambda path: True):
            en, de = self.make("en"), self.make("de")
        self.assertIn("a timer that prunes is set up. The last prune noted here: 2026-12-01.", en[compliance.FILES["en"]["backup"]])
        self.assertIn("Timer zum Ausdünnen eingerichtet. Das letzte hier vermerkte Ausdünnen: 2026-12-01.",
                      de[compliance.FILES["de"]["backup"]])

    def test_a_token_in_a_host_name_stays_out(self):
        data = self.fleet_with(defaults__notify__webhook={"url": "https://eo1a2b3c4d5e6f7a8.m.pipedream.net/hook"})
        rec = self.make("en", data)[compliance.FILES["en"]["processing"]]
        self.assertIn("| pipedream.net | Gets the network's notifications through a webhook", rec)
        self.assertNotIn("eo1a2b3c4d5e6f7a8", rec)
        fleet, roles, ms = self.load(data)
        from kiwiserver import recovery
        self.assertIn("eo1a2b3c4d5e6f7a8", compliance.secret_values(fleet, recovery._resolved(fleet, roles, ms), ms))
        self.assertEqual(compliance._domain("smtp.mail.example.co.uk"), "example.co.uk")
        self.assertEqual(compliance._domain("ntfy.sh"), "ntfy.sh")

    def test_what_the_store_keeps_is_checked_too(self):
        os.makedirs(os.path.join(self.tmp, "secrets", "luks"))
        with open(os.path.join(self.tmp, "secrets", "luks", "papaya.key"), "w") as fh:
            fh.write("Zm9vYmFyMadeUpDiskKey0123456789abcdef\n")
        with open(os.path.join(self.tmp, "secrets", "pins.json"), "w") as fh:
            fh.write('{"notify/mail/password": "kept-in-the-store-pw-1"}')
        fleet, roles, ms = self.load()
        from kiwiserver import recovery
        known = compliance.secret_values(fleet, recovery._resolved(fleet, roles, ms), ms)
        for value in ("Zm9vYmFyMadeUpDiskKey0123456789abcdef", "kept-in-the-store-pw-1", ("S" * 32).encode().hex(), "S" * 32):
            self.assertIn(value, known)
        with mock.patch.object(compliance, "write", lambda facts, lang, *_more: {"a.md": "kept-in-the-store-pw-1"}):
            with self.assertRaisesRegex(KiwiError, "secrets/pins.json"):
                compliance.make(fleet, roles, ms, "en")

    def test_an_openvpn_exit_is_called_so(self):
        data = self.fleet_with(hosts__sorbet__master__vpn_client_placeholder=None)
        data["hosts"]["sorbet"]["master"].pop("vpn_client_placeholder")
        data["hosts"]["sorbet"]["master"]["vpn-client"].update(vpn_provider="protonvpn", vpn_type="openvpn")
        docs = self.make("en", data)
        self.assertIn("provider's VPN tunnel (OpenVPN)", docs[compliance.FILES["en"]["tom"]])
        crypto = docs[compliance.FILES["en"]["crypto"]]
        self.assertIn("| The exit (OpenVPN) | sorbet |", crypto)
        self.assertIn("| The VPN: machines, devices |", crypto)
        self.assertIn("| Proton VPN |", docs[compliance.FILES["en"]["processing"]])

    def test_a_network_without_a_master_and_with_peoples_computers(self):
        data = {"defaults": dict(FLEET["defaults"]), "hosts": {"papaya": copy.deepcopy(FLEET["hosts"]["papaya"])},
                "clients": {"annas-laptop": {"kind": "managed"}, "ben": {}}}
        data["hosts"]["papaya"]["node"]["modules"] = ["cloud", "backup"]
        docs = self.make("en", data)
        tom = docs[compliance.FILES["en"]["tom"]]
        self.assertIn("The network has no master", tom)
        self.assertNotIn("Only the master", tom)
        self.assertNotIn("The way to the Internet", tom)
        self.assertIn("**Desktops** the network looks after: annas-laptop and ben.", tom)
        self.assertIn("| annas-laptop | managed desktop: its logins come from the network's accounts |", docs[compliance.FILES["en"]["lists"]])
        self.assertIn("| ben | gehört seiner Person |", self.make("de", data)[compliance.FILES["de"]["lists"]])

    def test_the_vpn_names_each_recipient_once(self):
        fleet, roles, ms = self.load()
        f = compliance.gather(fleet, roles, ms, now=NOW)
        f["processors"] += [{"kind": "exit", "name": "Mullvad", "machine": "compote", "proto": "wireguard"},
                            {"kind": "resolver", "name": "Cloudflare", "machine": "compote"}]
        rec = compliance.write(f, "en")[compliance.FILES["en"]["processing"]]
        self.assertIn("; Mullvad and Cloudflare |", rec)
        self.assertNotIn("Cloudflare and Cloudflare", rec)


class TestOffline(Base):
    """Writing the documents touches no network and changes nothing: no socket, no subprocess (no
    SSH, no git), Riseup only ever settled offline (no certificate fetched or renewed), no seed made,
    no file of the fleet's folder written."""

    def snapshot(self):
        found = {}
        for root, _dirs, files in os.walk(self.tmp):
            for name in files:
                path = os.path.join(root, name)
                with open(path, "rb") as fh:
                    found[os.path.relpath(path, self.tmp)] = (os.stat(path).st_mtime_ns, fh.read())
        return found

    def run_offline(self, data):
        from kiwiserver import riseup
        import socket
        import subprocess
        import urllib.request
        path = os.path.join(self.tmp, "fleet.yaml")
        with open(path, "w") as f:
            yaml.safe_dump(data, f, sort_keys=False)
        before = self.snapshot()
        outdir = tempfile.mkdtemp(prefix="kiwi-compliance-out-")
        self.addCleanup(shutil.rmtree, outdir, True)
        target = os.path.join(outdir, "docs.zip")

        def refuse(*a, **kw):
            raise AssertionError("the documents touched the network or ran a program: %r" % (a[:1],))
        settle = riseup.settle

        def settle_offline(host):           # settled only ever in its offline way
            if not riseup._offline:
                raise AssertionError("riseup.settle outside riseup.offline()")
            return settle(host)
        err = io.StringIO()
        with mock.patch.object(socket, "socket", refuse), mock.patch.object(socket, "create_connection", refuse), \
                mock.patch.object(urllib.request, "urlopen", refuse), mock.patch.object(subprocess, "run", refuse), \
                mock.patch.object(subprocess, "Popen", refuse), mock.patch.object(riseup, "ensure", refuse), \
                mock.patch.object(riseup, "settle", settle_offline), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            rc = cli.main(["compliance", path, "--lang", "en", "--zip", target])
        self.assertEqual(self.snapshot(), before, "the fleet's folder changed")
        return rc, err.getvalue(), target

    def test_a_riseup_exit_without_a_seed_is_described_without_the_network(self):
        data = copy.deepcopy(FLEET)
        data["hosts"]["sorbet"]["master"]["vpn-client"] = {"vpn_provider": "riseup", "server_countries": "Germany"}
        os.remove(os.path.join(self.tmp, "secrets", "seed"))
        rc, err, target = self.run_offline(data)
        self.assertEqual(rc, 0, err)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "secrets", "seed")))       # no seed made
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "secrets", "riseup")))     # no certificate fetched
        with zipfile.ZipFile(target) as z:
            text = "\n".join(z.read(n).decode() for n in z.namelist())
        self.assertIn("| Riseup |", text)
        self.assertIn("| The exit (OpenVPN) | sorbet |", text)

    def test_a_module_source_not_fetched_here_stops_them_instead_of_fetching(self):
        data = copy.deepcopy(FLEET)
        data["module_sources"] = [{"name": "community", "url": "https://example.org/modules.git", "commit": "0" * 40}]
        with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": os.path.join(self.tmp, "cache")}):
            rc, err, target = self.run_offline(data)
        self.assertNotEqual(rc, 0)
        self.assertIn("the module source community is not on this computer yet", err)
        self.assertFalse(os.path.exists(target))


class TestCommand(Base):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(list(args))
        return rc, out.getvalue(), err.getvalue()

    def test_the_command_writes_a_folder_or_a_zip(self):
        self.load()
        path = os.path.join(self.tmp, "fleet.yaml")
        folder = os.path.join(self.tmp, "docs")
        rc, out, err = self.run_cli("compliance", path, "--lang", "en", "--out", folder)
        self.assertEqual(rc, 0, err)
        self.assertEqual(sorted(os.listdir(folder)), sorted(compliance.FILES["en"].values()))
        self.assertIn("8 documents for audits", out + err)
        target = os.path.join(self.tmp, "docs.zip")
        rc, out, err = self.run_cli("compliance", path, "--zip", target)
        self.assertEqual(rc, 0, err)
        with zipfile.ZipFile(target) as z:
            names = z.namelist()
            self.assertEqual(len(names), 8)
            self.assertTrue(all(re.match(r"^pruefunterlagen-\d{4}-\d{2}-\d{2}-de/[0-9]{2}-[a-z-]+\.md$", n) for n in names), names)
            self.assertIn("**Entwurf.**", z.read(names[0]).decode())
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                cli.main(["compliance", path, "--lang", "fr"])


HOUR = 3600


def looked(hosts=("sorbet", "papaya", "lychee"), **change):
    """What `status --porcelain` says of the machines above when all is well; `change`: {machine: {fact: value}}, None: it
    did not answer."""
    out = []
    for n in hosts:
        facts = {"encryption": "none" if n == "lychee" else "clevis"}
        if n != "sorbet":
            facts["backup"] = {"last": 1, "age": 6 * HOUR, "copies": [{"server": "backup.lychee.home", "last": 1, "age": 6 * HOUR}], "test_on": True,
                               "tests": [{"part": "cloud" if n == "papaya" else "immich", "ok": True, "at": 1, "age": 50 * HOUR}]}
        if n == "lychee":
            facts["backup_store"] = {"mount": "/var", "free_kib": 1, "repos": [], "offsite": {"last": 1, "age": 4 * HOUR}}
        facts.update(change.get(n) or {})
        out.append({"host": n, "ok": True, "facts": facts} if change.get(n, 0) is not None else {"host": n, "ok": False, "error": "timed out"})
    return {"time": time.time(), "hosts": out}


class TestEvidence(Base):
    """A measure is met only by what was seen (the outside review of 20 Dec 2026, backlog 249): what is only set up, or has
    nothing to judge by, is unknown, never met. Its acceptance fixtures."""

    def fleet(self, change=None):
        data = copy.deepcopy(FLEET)
        for n in ("papaya", "lychee"):
            data["hosts"][n]["node"]["backup"]["restore_test"] = "weekly"
        if change:
            change(data["hosts"])
        return data

    def checks(self, data, status=None, installed=True):
        fleet, roles, ms = self.load(data)
        if installed:
            cli.record_applied(fleet, *fleet.hosts)
        got = compliance.checked(fleet, roles, ms, status)
        return {c["key"]: (c["state"], c["line"]) for c in got["checks"]}, got["score"]

    def test_an_empty_network_proves_nothing(self):
        got, score = self.checks({"defaults": FLEET["defaults"], "hosts": {"fig": {"role": "bare"}}}, installed=False)
        for key in ("disks", "logs", "pq", "vpn", "firewall", "hostfw", "access", "tls", "updates", "erase"):
            self.assertEqual(got[key], ("unknown", "Not installed yet: fig"), key)
        for key in ("backups", "offsite", "restore"):
            self.assertEqual(got[key], ("unknown", "No app with data yet"), key)
        self.assertEqual(got["processors"][0], "partly")                        # (its settings name two; a contract is a person's)
        self.assertEqual({met for met, _of in score.values()}, {0})             # (nothing at all counts as met)

    def test_an_os_update_that_waits_two_weeks_is_said(self):
        """A machine in RAM starts from the same OS image every time and was counted as current (23 Dec 2026)."""
        day = 86400
        late = {"version": "45.20261118.3.0", "days": 35, "newer": "45.20261201.3.0", "waits": 16 * day}
        for facts in ({"image": late}, {"reboot": True, "reboot_age": 16 * day}):
            self.assertEqual(self.checks(self.fleet(), looked(papaya=facts))[0]["updates"], ("partly", "OS update overdue: papaya"))
        for facts in ({"image": dict(late, waits=3 * day)}, {"image": dict(late, newer="")}, {"reboot": True, "reboot_age": 3 * day}):
            self.assertEqual(self.checks(self.fleet(), looked(papaya=facts))[0]["updates"], ("ok", "On for all machines"))

    def test_what_is_set_up_and_was_never_seen_is_unknown(self):
        got, _score = self.checks(self.fleet())
        self.assertEqual({k: got[k][0] for k in ("backups", "offsite", "restore")}, {"backups": "unknown", "offsite": "unknown", "restore": "unknown"})
        self.assertEqual(got["backups"][1], "Set up, none seen yet: lychee, papaya")
        got, _score = self.checks(self.fleet(), looked(papaya=None))            # one that does not answer: the same, by its name
        self.assertEqual(got["backups"], ("unknown", "Not known, unreachable: papaya"))
        self.assertEqual(got["restore"], ("unknown", "Not known, unreachable: papaya"))

    def test_a_healthy_network(self):
        got, _score = self.checks(self.fleet(lambda h: h["lychee"].pop("encryption")), looked(lychee={"encryption": "clevis"}))
        self.assertEqual(got["disks"], ("ok", "LUKS, as each machine reports"))
        self.assertEqual(got["backups"], ("ok", "2 machines with data, each in the last 36 h"))
        self.assertEqual(got["offsite"], ("ok", "At another site or offsite, in the last 36 h"))
        self.assertEqual(got["restore"], ("ok", "Passed on each machine in the last 14 days"))

    def test_a_backup_app_without_a_server(self):
        got, _score = self.checks(self.fleet(lambda h: h["papaya"]["node"].update(backup={"servers": [], "restore_test": "weekly"})), looked())
        for key in ("backups", "offsite", "restore"):
            self.assertEqual(got[key], ("open", "No backup: papaya"), key)

    def test_a_data_disk_nobody_knows_and_one_that_is_plain(self):
        def disk(h):
            h["papaya"]["mounts"] = ["LABEL=data /var/mnt/data"]        # (with its data on it already: opened as it is)
        got, _score = self.checks(self.fleet(disk), looked())
        self.assertEqual(got["disks"], ("open", "Not encrypted: lychee"))
        data = self.fleet(disk)
        data["hosts"]["lychee"].pop("encryption")
        got, _score = self.checks(data, looked(lychee={"encryption": "clevis"}))
        self.assertEqual(got["disks"], ("unknown", "Data disk not known: papaya"))
        got, _score = self.checks(data, looked(lychee={"encryption": "clevis"}, papaya={"plain_data_disks": 1}))
        self.assertEqual(got["disks"], ("open", "Not encrypted: papaya"))

    def test_an_offsite_copy_that_never_arrived(self):
        store = {"mount": "/var", "free_kib": 1, "repos": []}
        for offsite in ({"last": 0, "age": None}, {"last": 1, "age": 90 * HOUR}):
            got, _score = self.checks(self.fleet(), looked(lychee={"backup_store": dict(store, offsite=offsite)}))
            self.assertEqual(got["offsite"], ("open", "None in the last 36 h: lychee"), offsite)    # (papaya's is at another site)
            self.assertEqual(got["backups"][0], "ok")
        got, _score = self.checks(self.fleet(), looked(lychee={"backup_store": store}))
        self.assertEqual(got["offsite"], ("unknown", "Set up, none seen yet: lychee"))

    def test_a_copy_at_the_same_site_only(self):
        def near(hosts):
            hosts["lychee"]["network"].pop("site")
            for k in ("offsite_url", "offsite_user", "offsite_password"):
                hosts["lychee"]["node"]["backup-server"].pop(k)
        got, _score = self.checks(self.fleet(near), looked())
        self.assertEqual(got["offsite"], ("partly", "Same site only: lychee, papaya"))

    def rented(self, **lychee):
        """lychee, the backup server, stands at a hosting provider, and no person wrote a site for it; no offsite copy."""
        def change(hosts):
            hosts["lychee"]["network"].pop("site")
            hosts["lychee"].update(lychee)
            for k in ("offsite_url", "offsite_user", "offsite_password"):
                hosts["lychee"]["node"]["backup-server"].pop(k)
        return change

    def test_a_rented_backup_server_is_elsewhere(self):
        """Backlog 305: only a master counted as rented, a node at a hoster as standing at its site."""
        for vps in ({"provider": "netcup"}, {"server": "v2202612"}):
            got, _score = self.checks(self.fleet(self.rented(vps=vps)), looked())
            self.assertEqual(got["offsite"], ("partly", "Same site only: lychee"), vps)        # its own backups are on itself

    def test_two_rented_machines_are_apart_at_two_providers_or_named_sites(self):
        def both(a, b, sites=(None, None)):
            def change(hosts):
                self.rented(vps={"provider": b})(hosts)
                hosts["papaya"]["vps"] = {"provider": a}
                for n, site in zip(("papaya", "lychee"), sites):
                    hosts[n]["network"].update({"site": site} if site else {})
            fleet, roles, _ms = self.load(self.fleet(change))
            return compliance.recovery._apart(fleet.hosts["papaya"], fleet.hosts["lychee"], roles)
        self.assertEqual([both("netcup", "netcup"), both("netcup", "hetzner"), both("netcup", "netcup", ("vienna", "nuremberg")),
                          both("netcup", "netcup", ("vienna", None)), both("netcup", "netcup", ("vienna", "vienna"))],
                         [False, True, True, False, False])

    def alone(self, hosts):
        """One machine that keeps its backups only on itself, beside the master."""
        hosts.pop("papaya")
        hosts["lychee"]["network"].pop("site")
        hosts["lychee"]["node"]["backup-server"]["clients"] = ["lychee.home"]
        for k in ("offsite_url", "offsite_user", "offsite_password"):
            hosts["lychee"]["node"]["backup-server"].pop(k)

    def test_a_machine_that_keeps_its_backups_on_itself(self):
        """Review of 22 Dec 2026: "None in the last 36 h" of a machine that backed up 6 hours ago, and its passed test unseen."""
        got, _score = self.checks(self.fleet(self.alone), looked(("sorbet", "lychee")))
        self.assertEqual(got["backups"], ("open", "Only on itself: lychee"))
        self.assertEqual(got["restore"], ("ok", "Passed on each machine in the last 14 days"))
        got, _score = self.checks(self.fleet(self.alone))
        self.assertEqual(got["backups"], ("open", "Only on itself: lychee"))
        self.assertEqual(got["restore"], ("unknown", "Weekly, no result yet: lychee"))

    def test_backups_on_hold_and_a_machine_that_was_off(self):
        held = {"last": 1, "age": 5 * HOUR, "held": "it was rebuilt", "copies": [{"server": "backup.lychee.home", "last": 1, "age": 5 * HOUR}]}
        got, _score = self.checks(self.fleet(), looked(papaya={"backup": held}))
        self.assertEqual(got["backups"], ("open", "On hold: papaya"))
        got, _score = self.checks(self.fleet(lambda h: h["lychee"].pop("encryption")), looked(papaya=None, lychee={"encryption": "clevis"}))
        for key in ("backups", "offsite", "restore", "disks"):
            self.assertEqual(got[key], ("unknown", "Not known, unreachable: papaya"), key)

    def steps(self, change, case):
        from kiwiserver import recovery
        fleet, roles, ms = self.load(self.fleet(change))
        cli.record_applied(fleet, *fleet.hosts)
        got = next(c for c in recovery.report(fleet, roles, ms, looked())["cases"] if c["id"] == case)
        return {h["app"]: (h["line"], h["info"]) for h in got["how"] if h["app"]}

    def test_a_lost_site_never_reinstalls_the_other_one(self):
        """Review of 22 Dec 2026: the backup server at the other site was to be installed anew, which erases the backups."""
        got = self.steps(None, "home")
        self.assertTrue(got["rebuild:sorbet"][0].startswith("Only if it is lost too: it stands elsewhere. First set vps.server"), got["rebuild:sorbet"])
        self.assertEqual(got["rebuild:lychee"], ("Only if it was at the lost site", "It is at friend. Installed anew: data from its backups."))
        self.assertEqual(got["rebuild:papaya"], ("Only if it was at the lost site", "It is at home. Installed anew: data from its backups."))

    def test_a_lost_site_leaves_a_rented_node_alone(self):
        got = self.steps(self.rented(vps={"provider": "netcup"}), "home")
        self.assertTrue(got["rebuild:lychee"][0].startswith("Only if it is lost too: it stands elsewhere. First set vps.server"), got["rebuild:lychee"])
        self.assertEqual(got["rebuild:lychee"][1], "Installed anew, it loses what it has now.")
        self.assertEqual(got["rebuild:papaya"][0], "New install media, data from its backups")

    def test_no_data_is_promised_from_backups_that_are_lost_too(self):
        def near(hosts):            # one backup server on site, no offsite copy
            hosts["lychee"]["network"].pop("site")
            for k in ("offsite_url", "offsite_user", "offsite_password"):
                hosts["lychee"]["node"]["backup-server"].pop(k)
        gone, back = "New install media, starts empty: its backups were there too", "New install media, data from its backups"
        self.assertEqual({k: v[0] for k, v in self.steps(near, "home").items() if k in ("rebuild:lychee", "rebuild:papaya")},
                         {"rebuild:lychee": gone, "rebuild:papaya": gone})
        got = self.steps(near, "machine")
        self.assertEqual((got["rebuild:papaya"][0], got["rebuild:lychee"][0]), (back, "New install media, starts empty: its backups were on it"))
        self.assertIn("move:papaya", got)
        self.assertNotIn("move:lychee", got)
        self.assertEqual(self.steps(None, "machine")["rebuild:lychee"][0], back)           # (its offsite copy)

    def test_an_old_backup_and_an_overdue_test(self):
        old = {"last": 1, "age": 80 * HOUR, "copies": [{"server": "backup.lychee.home", "last": 1, "age": 80 * HOUR}], "test_on": True,
               "tests": [{"part": "cloud", "ok": True, "at": 1, "age": 20 * 24 * HOUR}]}
        got, _score = self.checks(self.fleet(), looked(papaya={"backup": old}))
        self.assertEqual(got["backups"], ("open", "None in the last 36 h: papaya"))
        self.assertEqual(got["offsite"], ("open", "None in the last 36 h: papaya"))
        self.assertEqual(got["restore"], ("open", "Failed or too old: papaya"))

    def test_a_machines_own_setting_counts_not_only_the_networks(self):
        data = self.fleet()
        data["defaults"] = dict(FLEET["defaults"], privacy={"logs_days": 7, "dns_days": 7})
        self.assertEqual(self.checks(data)[0]["logs"], ("ok", "Logs 7 days, DNS 7 days"))
        data["hosts"]["papaya"]["privacy"] = {"logs_days": 400}
        self.assertEqual(self.checks(data)[0]["logs"], ("partly", "Logs 400 days, DNS 7 days (papaya)"))

    def test_the_documents_say_what_was_seen_and_what_is_only_set_up(self):
        fleet, roles, ms = self.load(self.fleet())
        cli.record_applied(fleet, *fleet.hosts)
        concept = lambda lang, status=None: compliance.make(fleet, roles, ms, lang, now=NOW, status=status)[      # noqa: E731
            compliance.FILES[lang]["backup"]]
        said = concept("en")
        self.assertIn("No status check stands behind this draft", said)
        self.assertIn("Set up, and not confirmed by a status check: lychee and papaya.", said)
        self.assertIn("| No result reported yet |", said)
        self.assertNotIn("snapshot", said)
        said = concept("en", looked())
        self.assertIn("Seen at the last status check, not older than 36 hours: lychee and papaya.", said)
        self.assertRegex(said, r"\| papaya \| cloud \| .* \| passed \|")
        self.assertIn("**Not tested by it:** whether the app starts", said)
        de = concept("de", looked(papaya=None))
        self.assertIn("Bei der letzten Abfrage gesehen, nicht älter als 36 Stunden: lychee.", de)
        self.assertIn("Eingerichtet, von keiner Abfrage bestätigt: papaya.", de)
        fleet, roles, ms = self.load()                                      # the restore test off: the gap it is
        self.assertIn("**Gap:** no restore test is set up on lychee and papaya.", concept("en"))

    def test_retention_is_the_longest_rule_or_has_no_end(self):
        def years(hosts):
            hosts["lychee"]["node"]["backup-server"].update(keep_yearly=10)
        name = compliance.FILES["en"]["processing"]
        self.assertIn("pruned, for up to 10 years, at the offsite place", self.make("en", self.fleet(years))[name])
        self.assertIn("Deleted data stays in the backups without an end: pruning is off on lychee.", self.make("en", self.fleet(
            lambda h: h["lychee"]["node"]["backup-server"].update(prune_every="off")))[name])

    def test_a_company_with_paperless_only(self):
        def paper(hosts):
            hosts["papaya"]["node"]["modules"].remove("cloud")
            hosts["papaya"]["node"].pop("cloud")
        got, _score = self.checks(self.fleet(paper), looked())
        self.assertEqual(got["company"], ("unknown", "Not checked: Documents (Paperless)"))

    def test_drafts_and_what_a_person_does_are_never_met(self):
        got, _score = self.checks(self.fleet(), looked())
        self.assertEqual({k: got[k][0] for k in ("docs", "processors", "incident", "security")},
                         {"docs": "partly", "processors": "partly", "incident": "partly", "security": "partly"})
        got, _score = self.checks(self.fleet(lambda h: h["papaya"]["node"]["modules"].append("vault")), looked())
        self.assertEqual(got["erase"], ("partly", "By hand: Passwords (Vaultwarden)"))

    def test_the_law_is_cited_by_its_paragraph_and_number(self):
        """The ten measures are numbers of the second paragraph: "§30 (3)" is another one, about the Commission's act."""
        from kiwiserver import conformity
        fleet, roles, ms = self.load(self.fleet())
        cited = {c["key"]: dict(c["rules"]).get("NIS2") for c in compliance.checked(fleet, roles, ms)["checks"]}
        self.assertEqual(cited["backups"], "§30 (2) Nr. 3")
        self.assertEqual(cited["restore"], "§30 (2) Nr. 3, 6")
        self.assertEqual({w for w in cited.values() if w and not re.fullmatch(r"§30 \(2\) Nr\. \d+(, \d+)*", w)}, {"§32"})
        self.assertIn("__30.html", conformity.LINKS["NIS2"])

    def test_recovery_calls_no_copy_well_that_nobody_saw(self):
        from kiwiserver import recovery
        fleet, roles, ms = self.load(self.fleet())
        cli.record_applied(fleet, *fleet.hosts)

        def copies(status):
            return next(c for c in recovery.report(fleet, roles, ms, status)["checks"] if c["id"] == "copies")
        self.assertEqual([copies(None)[k] for k in ("ok", "line")], [None, "Set up, not seen yet: lychee, papaya"])
        self.assertEqual([copies(looked())[k] for k in ("ok", "line")], [True, "Two copies, one of them elsewhere"])
        store = {"mount": "/var", "free_kib": 1, "repos": [], "offsite": {"last": 0, "age": None}}
        self.assertEqual([copies(looked(lychee={"backup_store": store}))[k] for k in ("ok", "line")], [False, "No fresh copy of lychee offsite"])


class TestChecks(Base):
    """Compliance at a glance (conformity.py; the owner, 12 Dec 2026): each measure checked against the network, with
    the rules it serves; facts, never a seal."""

    def test_each_measure_says_what_holds_and_which_rules_it_serves(self):
        from kiwiserver import conformity, ui
        fleet, roles, ms = self.load()
        # nothing installed yet: no gap, and no proof either (the outside review of 20 Dec 2026: "ok" without facts)
        new = compliance.checked(fleet, roles, ms)
        state = {c["key"]: (c["state"], c["line"].split(":")[0]) for c in new["checks"]}
        for key in ("disks", "backups", "offsite", "restore", "tls", "hostfw", "updates"):
            self.assertEqual(state[key], ("unknown", "Not installed yet"), key)
        cli.record_applied(fleet, *fleet.hosts)
        got = compliance.checked(fleet, roles, ms, looked())
        self.assertLess(new["score"]["BSI"][0], got["score"]["BSI"][0])         # (not counted as met)
        by = {c["key"]: c for c in got["checks"]}
        for key in ("disks", "store", "backups", "restore", "logs", "tls", "pq", "access", "2fa", "people", "audit",
                    "erase", "docs", "processors", "archive", "updates", "incident", "security", "vpn", "firewall", "hostfw"):
            self.assertIn(key, by)
        for c in got["checks"]:
            self.assertIn(c["state"], ("ok", "partly", "open") if c["key"] != "tls" else ("unknown",), c["key"])      # (no public service)
            self.assertTrue(c["rules"] and all(f in conformity.FAMILIES for f, _w in c["rules"]), c["key"])
            limits = getattr(ui, "TEXT_LIMITS", {"title": 40, "sub": 60, "info": 140})
            self.assertLessEqual(len(c["title"]), limits["title"], c["title"])
            self.assertLessEqual(len(c["line"]), limits["sub"], c["line"])
            self.assertLessEqual(len(c["info"]), limits["info"], c["info"])
        # every machine has one: uCore's firewalld, or the network's rules, Fedora CoreOS too (backlog 157)
        bare = [h for h in fleet.hosts.values() if h.target != "ucore" and h.cfg.get("firewall") is False]
        self.assertEqual(by["hostfw"]["state"], "partly" if bare else "ok")
        # the network's firewall is the master with its groups, whatever runs on the machines behind it
        self.assertEqual(by["firewall"]["state"], "ok")
        self.assertEqual(by["people"]["state"], "open")         # (one shared password: said as it is)
        self.assertEqual(by["archive"]["state"], "open")                 # (no yearly snapshots in the made-up network)
        self.assertEqual(by["store"]["state"], "open")          # (this made-up network has no secret store)
        met, of = got["score"]["DSGVO"]
        self.assertTrue(0 < met < of)
        self.assertEqual(set(got["score"]) - set(conformity.FAMILIES), set())

    def test_an_audit_log_that_a_power_cut_tore_is_not_called_changed(self):
        from kiwiserver import conformity
        fleet, _roles, _ms = self.load()
        for torn, broken, want in (([4], [], ("partly", "A power cut took its newest entries")), ([4, 90], [], ("partly", "A power cut took its newest entries 2 times")),
                                   ([4], [(7, "not an entry")], ("open", "Changed: 1 lines do not match"))):
            audit = {"lines": 99, "chained": 98, "signed": 98, "since": "", "broken": broken, "torn": torn}
            c = next(c for c in conformity.checks({}, {}, fleet, audit=audit) if c["key"] == "audit")
            self.assertEqual((c["state"], c["line"]), want)

    def test_the_cyberrisikocheck_says_what_the_network_answers_and_leaves_the_rest_to_a_person(self):
        """Its 27 points (DIN SPEC 27076; the owner, 16 Dec 2026): each once, a measure behind each that the network answers,
        the others named as a person's, on the page and in the sheet. Never the catalogue's own words."""
        from kiwiserver import conformity, cyberrisiko, ui
        fleet, roles, ms = self.load()
        got = compliance.checked(fleet, roles, ms)
        self.assertEqual([p[0] for p in cyberrisiko.POINTS], list(range(1, 28)))
        keys = {c["key"] for c in got["checks"]}
        for no, _de, _en, measures, *_ in cyberrisiko.POINTS:
            self.assertEqual(set(measures) - keys, set(), no)
            for m in measures:      # and the measure says the point's number itself
                rules = dict(next(c for c in got["checks"] if c["key"] == m)["rules"])
                self.assertIn(str(no), rules[conformity.CRC].replace("Nr. ", "").split(", "), (no, m))
        place = ui.conformity(got, conformity.CRC)
        theirs = next(p for p in place["parts"] if p.get("title") == "For a person to answer")
        self.assertEqual(len(theirs["rows"]), 15)
        self.assertFalse([p for p in ui.conformity(got, "NIS2")["parts"] if p.get("title") == "For a person to answer"])
        for lang, blank in (("de", "_[auszufüllen]_"), ("en", "_[to be filled in]_")):
            sheet = compliance.make(fleet, roles, ms, lang)[compliance.FILES[lang]["cyberrisiko"]]
            rows = [l for l in sheet.splitlines() if re.match(r"\| \d+ \|", l)]
            self.assertEqual(len(rows), 27)
            self.assertEqual(len([l for l in rows if l.rstrip(" |").endswith(blank) and "| — |" in l]), 15, lang)


if __name__ == "__main__":
    unittest.main()
