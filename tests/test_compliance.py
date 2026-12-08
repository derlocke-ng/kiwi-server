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
import unittest
import zipfile
from unittest import mock

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import cli, compliance  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMadeUpKeyMadeUpKeyMadeUpKeyMadeUpKey0001 test"
# every value below is made up; none of them may show up in a document
SECRETS = ("made-up-admin-password-77", "made-up-mail-password-12", "made-up-ntfy-token-34", "made-up-wg-private-key-56",
           "made-up-wg-password-78", "made-up-pihole-password-90", "made-up-cloud-password-11",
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
                              "vpn-server": {"wg_host": "203.0.113.7", "wg_password": "made-up-wg-password-78"},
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
        with self.assertRaisesRegex(KiwiError, "de or en"):
            compliance.write({}, "fr")

    def test_what_the_documents_say_comes_from_the_fleet(self):
        en = self.make("en")
        tom, rec, crypto, backup, proc, lists = (en[compliance.FILES["en"][k]] for k in
                                                 ("tom", "processing", "crypto", "backup", "procedure", "lists"))
        # encryption at rest per machine, the plain one with the mark a person set
        self.assertIn("| sorbet | yes (LUKS2) | its LUKS password | none |", tom)
        self.assertIn("| papaya | yes (LUKS2) | 1 ring (Tang) by itself, else its LUKS password | none |", tom)
        self.assertIn("| lychee | no, accepted by a person |", tom)
        self.assertIn("**Not encrypted:** lychee.", tom)
        self.assertIn("A second factor (a passkey,\n  or a code from an authenticator app) is required.", tom)
        self.assertIn("**The control page** on papaya answers the VPN only.", tom)
        self.assertIn("| Pi-hole's query log | sorbet |", tom)
        self.assertIn("| sorbet | Debian | unattended-upgrades | Sun at 03:30, 90 minutes |", tom)
        # the record: processors from vps.provider, the exit, the offsite place; activities per part
        for who in ("| netcup |", "| Mullvad |", "| Cloudflare |", "| Hetzner (Storage Box) |", "| smtp.example.org |",
                    "| ntfy.example.org |"):
            self.assertIn(who, rec)
        for title in ("Files (Nextcloud)", "Documents (Paperless)", "Photos (Immich)", "Accounts (Kanidm)",
                      "VPN and name lookups", "Control page"):
            self.assertRegex(rec, r"### \d\. %s\n" % re.escape(title))
        self.assertIn("Faces recognised by machine learning", rec)
        self.assertIn("Deleted data stays in the backups for up to 12 months.", rec)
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
        self.assertIn("*Bring something back*", backup)
        self.assertIn("sorbet, lychee, papaya", backup)
        # the Verfahrensdokumentation for the parts with tax-relevant documents
        self.assertIn("| Documents (Paperless) | papaya | home | uCore (Fedora CoreOS) | yes (LUKS2) |", proc)
        self.assertIn("OCR, language `deu+eng`", proc)
        self.assertIn("**Nextcloud:**", proc)
        # the lists
        self.assertIn("| sorbet | sorbet.home | Master | Debian | at a hoster (netcup) | yes (LUKS2) |", lists)
        self.assertIn("| lychee | lychee.home | Node | uCore (Fedora CoreOS) | site friend | no, accepted by a person |", lists)
        self.assertIn("`immich` (Photos (Immich))", lists)
        de = self.make("de")
        self.assertIn("| lychee | nein, von einer Person akzeptiert |", de[compliance.FILES["de"]["tom"]])
        self.assertIn("So um 03:30, 90 Minuten", de[compliance.FILES["de"]["tom"]])
        self.assertIn("Verzeichnis von Verarbeitungstätigkeiten", de[compliance.FILES["de"]["processing"]])
        self.assertIn("Datenzugriff der Finanzverwaltung", de[compliance.FILES["de"]["procedure"]])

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
        with mock.patch.object(compliance, "write", lambda facts, lang: {"a.md": "the key is made-up-wg-password-78"}):
            with self.assertRaises(KiwiError) as said:
                compliance.make(fleet, roles, ms, "en")
        self.assertIn("sorbet.master.vpn-server.wg_password", str(said.exception))
        self.assertNotIn("made-up-wg-password-78", str(said.exception))
        self.assertEqual(compliance.leaks({"a.md": "nothing here"}, {"made-up-wg-password-78": "x"}), [])

    def test_a_network_without_personal_data_still_gets_every_document(self):
        data = {"defaults": dict(FLEET["defaults"]), "hosts": {"quince": {}}}
        for lang, nothing in (("en", "No part of this network holds personal data"),
                              ("de", "Kein Teil dieses Netzwerks hält personenbezogene Daten")):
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
        f["processors"].append({"kind": "exit", "name": "", "machine": "compote"})
        f["processors"].append({"kind": "hoster", "name": "", "machine": "compote"})
        f["activities"].append(dict(f["activities"][0], part="btcpay", kept=[("keep_days", 30), ("paste_expire", "1day"),
                                                                             ("history_days", 365), ("file_days", 0)]))
        f["tax"] = [a for a in f["activities"] if a["part"] in compliance.TAX]
        for m in f["machines"]:
            m["public"], m["hsts"] = m["name"] == "papaya", m["name"] != "lychee"
            m["data_disks"] = [{"at": "/mnt/data", "state": "encrypted"}, {"at": "/mnt/old", "state": "as-found"}]
            m["updates"]["enabled"] = m["name"] != "sorbet"
            m["leash"], m["opens"] = m["name"] == "papaya", "by-itself"
        f["netcopy"].update(store=True, computers=2, hosts=["papaya"], last="2026-12-01")
        f["backups"].append({"machine": "quince", "site": "home", "parts": ["vault"], "dumped": [], "backed": False,
                             "servers": [], "elsewhere": [], "at": "", "restore": "auto", "months": None, "offsite": [],
                             "together": False, "itself": False})
        for lang in compliance.LANGS:
            docs = compliance.write(f, lang)
            joined = "\n".join(docs.values())
            for said in ("crumble", "compote", "friends", "vault", "/mnt/data"):
                self.assertIn(said, joined, lang)
            self.assertNotIn("\n\n\n", joined)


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
        self.assertIn("7 documents for audits", out + err)
        target = os.path.join(self.tmp, "docs.zip")
        rc, out, err = self.run_cli("compliance", path, "--zip", target)
        self.assertEqual(rc, 0, err)
        with zipfile.ZipFile(target) as z:
            names = z.namelist()
            self.assertEqual(len(names), 7)
            self.assertTrue(all(re.match(r"^pruefunterlagen-\d{4}-\d{2}-\d{2}-de/[0-9]{2}-[a-z-]+\.md$", n) for n in names), names)
            self.assertIn("**Entwurf.**", z.read(names[0]).decode())
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                cli.main(["compliance", path, "--lang", "fr"])


if __name__ == "__main__":
    unittest.main()
