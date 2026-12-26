"""What Kiwi (the Android app) draws of the control page is the page's JSON (docs/design/ui.md): three places where it lacked
what the page has (backlog 527, the app's parity table of 26 Dec 2026). The CA certificate's Download is a file to
download, a machine's Disks and its Use for data… are places with their buttons as acts, and an entry of a menu the page
has no way for (Kiwi Server's own: Render every machine, Make all media…) is not sent, as the page leaves it out."""
import hashlib
import os
import re
import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_kiwiserver import _have_web, have  # noqa: E402
import test_api_node_writes  # noqa: E402
from test_datadisk import SSD  # noqa: E402
from test_datadisk_surfaces import ARCHIVE, MARK, WD, canned  # noqa: E402
from kiwiserver import config  # noqa: E402

CA_SHAPE = ("download", "name", "size", "sha256")


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestPlaceJson(test_api_node_writes.NodeApi):
    def setUp(self):
        # (a save checks the fleet file with `validate`: that one runs for real here too, as in test_datadisk_surfaces)
        self.enterContext(mock.patch.object(test_api_node_writes, "KIWI", test_api_node_writes.KIWI.replace(
            "(['list'], ", "(['list'], ['validate'], ")))
        super().setUp()
        self.enterContext(mock.patch.dict(os.environ, {"KIWI_UI": "shared"}))     # (the page's places: the shared look)
        self.host = next(n for n, h in self.fleet_file()["hosts"].items() if h.get("role") != "master")
        self.enterContext(mock.patch.object(self.c, "disks", lambda name: canned(config.mounts_of({"mounts": self.lines()}))))

    def lines(self):
        return list((self.fleet_file()["hosts"][self.host] or {}).get("mounts") or [])

    def place(self, path):
        """A place as Kiwi asks it: with its token, as JSON."""
        st, out = self.call("GET", path + ("&" if "?" in path else "?") + "format=json")
        self.assertEqual(st, 200, out)
        return out

    def form(self, act):
        """A form's act posted as Kiwi posts it (its fields, with its token): (status, where its 303 sends on)."""
        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        req = urllib.request.Request(self.url + act["post"], data=urllib.parse.urlencode(act.get("fields") or {}).encode(),
                                     headers={"Authorization": "Bearer tok"})
        try:
            with urllib.request.build_opener(Stay).open(req) as r:
                return r.status, ""
        except urllib.error.HTTPError as e:
            with e:
                return e.code, urllib.parse.unquote(e.headers.get("location") or "")

    def html(self, path):
        req = urllib.request.Request(self.url + path, headers={"Cookie": self.cookie})
        with urllib.request.urlopen(req) as r:
            return r.read().decode()

    @staticmethod
    def every(x, key):
        if isinstance(x, dict):
            if key in x:
                yield x
            for v in x.values():
                yield from TestPlaceJson.every(v, key)
        elif isinstance(x, list):
            for v in x:
                yield from TestPlaceJson.every(v, key)

    # ---- (a) the CA certificate -------------------------------------------------------------------------------------
    def test_the_ca_certificate_is_a_file_to_download(self):
        """Devices' Download came as type page: Kiwi asked it as a place and got nothing. Now file_act's shape, the
        same as a board's image (#1255), and the page's link saves it as kiwiCA.pem."""
        with urllib.request.urlopen(self.url + "/api/client/ca?download=1") as r:
            ca = r.read()
        self.assertIn(b"BEGIN CERTIFICATE", ca)
        shape = {"download": "/api/client/ca?download=1", "name": "kiwiCA.pem", "size": len(ca), "sha256": hashlib.sha256(ca).hexdigest()}
        act = self.place("/devices")["acts"]["/api/client/ca?download=1"]
        self.assertEqual(({k: act.get(k) for k in CA_SHAPE}, act["type"]), (shape, "download"), act)
        for do in ("/api/client/ca?download=1", "/api/client/ca"):         # (Devices'; Rotate keys' while the CA's rotation runs)
            st, act = self.call("POST", "/api/act", {"do": do, "here": "/devices"})
            self.assertEqual((st, {k: act.get(k) for k in CA_SHAPE}, act["type"], act["href"]), (200, shape, "download", do), act)
        links = re.findall(r'<a [^>]*/api/client/ca[^>]*>', self.html("/devices"))
        self.assertEqual(links, ['<a class="adw-btn flat" href="/api/client/ca?download=1" download="kiwiCA.pem">'])

    # ---- (b) a machine's Disks --------------------------------------------------------------------------------------
    def test_the_disks_place_is_json_with_the_pages_buttons(self):
        """It answered HTML only: Kiwi showed the page inside itself. Every button of the page is in it, each as an act."""
        out = self.place("/hosts/%s/disks" % self.host)
        place, acts = out["place"], out["acts"]
        self.assertEqual((place["key"], place["title"], place["sub"]), ("disks", "Disks", self.host))
        groups = {p["title"]: p for p in place["parts"] if p["kind"] == "group"}
        self.assertEqual(sorted(groups), ["Disks"])         # (no filesystem of its own outside a whole disk: test_add_data_disk_…)
        drives = {r["sub"]: r for r in groups["Disks"]["rows"]}
        self.assertNotIn("usb-Stick_1", drives)                                 # (no disk for data: not listed, as on the page)
        use = {n: [b["do"] for b in r["buttons"]] for n, r in drives.items()}
        self.assertEqual(use[WD], ["/hosts/%s/disks/use?disk=%s" % (self.host, WD)])
        self.assertEqual(use["nvme-Samsung_SSD_980_250GB_S64DNX0R"], [])        # the system
        self.assertEqual(use["virtio-pci-0000:04:00.0"], ["/hosts/%s/disks/use?disk=virtio-pci-0000%%3A04%%3A00.0" % self.host])
        # the page's own: the same buttons, to the same places
        text = self.html("/hosts/%s/disks" % self.host)
        page_uses = sorted(urllib.parse.unquote(u) for u in re.findall(r'href="(/hosts/[^"]+/disks/use\?disk=[^"]+)"', text))
        self.assertEqual(page_uses, sorted(urllib.parse.unquote(d) for ds in use.values() for d in ds))
        for do in (d for ds in use.values() for d in ds):
            self.assertEqual(acts[do], {"href": do, "type": "page"})

    def test_use_for_data_is_a_place_whose_forms_are_acts(self):
        out = self.place("/hosts/%s/disks/use?disk=%s" % (self.host, urllib.parse.quote(SSD)))
        place, acts = out["place"], out["acts"]
        self.assertEqual((place["key"], place["back"]["to"]), ("disk-use", "/hosts/%s/disks" % self.host))
        forms = [p for p in place["parts"] if p["kind"] == "form"]
        self.assertEqual([f["title"] for f in forms], ["Erase it"])           # (what is on it can only go)
        erase = forms[0]
        self.assertEqual([(f["name"], f["required"], f["pattern"]) for f in erase["fields"]], [("typed", True, re.escape(SSD))])
        self.assertIn("Erasing cannot be undone.", erase["info"])
        act = acts[erase["do"]]
        self.assertEqual((act["post"], act["fields"], act["type"]),
                         ("/hosts/%s/disks/use" % self.host, {"disk": SSD, "how": "erase", "mark": MARK}, "form"))
        # a disk with data has two ways: one form each, as the page's two choices
        out = self.place("/hosts/%s/disks/use?disk=%s" % (self.host, ARCHIVE))
        keep = next(p for p in out["place"]["parts"] if p.get("key") == "use-keep")
        self.assertEqual([p.get("key") for p in out["place"]["parts"] if p["kind"] == "form"], ["use-keep", "use-erase"])
        self.assertEqual(out["acts"][keep["do"]]["fields"], {"disk": ARCHIVE, "how": "keep", "mark": canned()["drives"][3]["mark"]})
        # a by-path name has colons: the form's act gives it back whole
        out = self.place("/hosts/%s/disks/use?disk=%s" % (self.host, urllib.parse.quote("virtio-pci-0000:04:00.0", safe="")))
        form = next(p for p in out["place"]["parts"] if p["kind"] == "form")
        self.assertEqual(out["acts"][form["do"]]["fields"]["disk"], "virtio-pci-0000:04:00.0")

    def test_kiwi_uses_an_empty_disk_and_is_told_to_apply(self):
        out = self.place("/hosts/%s/disks/use?disk=%s" % (self.host, WD))
        form = next(p for p in out["place"]["parts"] if p["kind"] == "form")
        st, to = self.form(out["acts"][form["do"]])
        self.assertEqual((st, to.split("?")[0]), (303, "/hosts/%s/disks" % self.host))
        self.assertEqual(self.lines(), ["/dev/disk/by-id/%s /mnt/data xfs" % WD])
        out = self.place(to)                                                    # the 303's place: what was done, and Apply
        self.assertIn("is a data disk now", out["said"])
        apply_ = [b for b in self.every(out["place"], "do") if b.get("label") == "Apply %s" % self.host]
        self.assertEqual(len(apply_), 1)
        self.assertEqual(out["acts"][apply_[0]["do"]], {"post": "/run", "fields": {"action": "apply", "host": self.host}, "type": "job"})

    def test_add_data_disk_on_a_filesystem_not_mounted(self):
        line = "/dev/disk/by-uuid/66666666-ffff /mnt/data xfs"
        got = dict(canned(), disks=[{"NAME": "sdc", "SIZE": "3.6T", "TYPE": "disk", "FSTYPE": "xfs", "LABEL": "archive",
                                     "MOUNTPOINT": "", "mounts": line}])
        with mock.patch.object(self.c, "disks", lambda name: got):
            out = self.place("/hosts/%s/disks" % self.host)
            text = self.html("/hosts/%s/disks" % self.host)
        rows = next(p for p in out["place"]["parts"] if p.get("title") == "Block devices")["rows"]
        self.assertEqual([(r["title"], r["sub"], [b["label"] for b in r["buttons"]]) for r in rows],
                         [("sdc", "3.6T · disk · xfs · archive", ["Add data disk"])])
        act = out["acts"][rows[0]["buttons"][0]["do"]]
        self.assertEqual((act["post"], act["fields"]), ("/hosts/%s/disks" % self.host, {"line": line}))
        self.assertIn('action="/hosts/%s/disks"' % self.host, text)
        self.assertIn('name="line" value="%s"' % line, text)                    # the page posts the same

    # ---- (c) what only Kiwi Server does -----------------------------------------------------------------------------
    def test_an_entry_the_page_has_no_way_for_is_not_sent(self):
        """Render every machine and Make all media… are Kiwi Server's alone (docs/design/ui.md): the page leaves them out
        of Machines' menu, and so does its JSON, instead of an entry whose act is null."""
        out = self.place("/machines")
        entries = [e["do"] for t in self.every(out["place"], "menu") for e in t["menu"] if isinstance(e, dict)]
        self.assertIn("/settings", entries)
        self.assertNotIn("render-all", entries)
        self.assertNotIn("build-all", entries)
        self.assertEqual([d for d, a in out["acts"].items() if a is None and d in ("render-all", "build-all")], [])
        self.assertNotIn("Render every machine", self.html("/machines"))

    # ---- (d) a settings field's own buttons in /api/settings --------------------------------------------------------
    def fields(self, host=None):
        st, out = self.call("GET", "/api/settings" + ("?host=%s" % host if host else ""))
        self.assertEqual(st, 200, out)
        return {f["name"]: f for g in out["groups"] for f in g["fields"]}

    def test_a_settings_field_has_the_buttons_of_its_place(self):
        """Kiwi draws Settings from /api/settings, whose fields had no buttons: no way to Disks from there. Now a field
        has the buttons its row has in the settings place, each with its act as the place's JSON answers it."""
        got = self.fields(self.host)
        act = {"href": "/hosts/%s/disks" % self.host, "type": "page"}
        self.assertEqual(got["mounts"]["buttons"], [{"label": "Disks it has…", "do": "disks:" + self.host, "style": "flat", "ask": None,
                                                     "icon": "", "act": act}])
        self.assertEqual(self.place("/hosts/%s/settings" % self.host)["acts"]["disks:" + self.host], act)
        # nothing else changed: the field as before, and no other field has buttons
        before = {f["name"]: f for g in self.c.settings(self.host)["groups"] for f in g["fields"]}
        self.assertEqual({k: v for k, v in got["mounts"].items() if k != "buttons"}, before["mounts"])
        self.assertEqual([n for n, f in got.items() if "buttons" in f], ["mounts"])
        self.assertEqual([n for n, f in self.fields().items() if "buttons" in f], [])          # (Network settings: none)

    def test_a_field_button_the_page_has_no_way_for_or_the_role_may_not_use(self):
        """The rule a place's JSON has (#1271): one the page has no way for is not sent, one the role may not use has a
        null act."""
        from kiwiserver import may, ui
        real = ui.setting

        def more(f, host=None, *a, **kw):
            r = real(f, host, *a, **kw)
            return dict(r, buttons=r["buttons"] + [ui.button("Render all", "render-all")]) if f["name"] == "mounts" else r
        with mock.patch.object(ui, "setting", more):
            self.assertEqual([b["label"] for b in self.fields(self.host)["mounts"]["buttons"]], ["Disks it has…"])
        # (only an admin may read /api/settings, who may open Disks too: a role that reads it and may not open Disks)
        with mock.patch.dict(may.ROUTES, {("GET", "/api/settings"): "read"}), \
                mock.patch.object(self.c, "role_of", lambda who, **kw: "viewer"):
            self.assertEqual([(b["label"], b["act"]) for b in self.fields(self.host)["mounts"]["buttons"]], [("Disks it has…", None)])

    # ---- (e) Use for data…: each way's sentence under its form's title ----------------------------------------------
    def test_each_ways_sentence_is_its_forms_line(self):
        """On a phone the sentence, a note above its form, read as the end of the way before it ("Erased now…" under Keep
        its data). Now the form's `desc`, as the page has it under each choice: the same words, in the same order."""
        drive = canned()["drives"][3]
        out = self.place("/hosts/%s/disks/use?disk=%s" % (self.host, ARCHIVE))
        parts = out["place"]["parts"]
        self.assertEqual([p["text"] for p in parts if p["kind"] == "note"], ["On it: %s." % drive["what"]])
        forms = [(p["title"], p["desc"]) for p in parts if p["kind"] == "form"]
        said = [("Keep its data", drive["lines"]["keep"]["text"]), ("Erase it", drive["lines"]["erase"]["text"])]
        self.assertEqual(forms, said)
        self.assertTrue(said[1][1].startswith("Erased now. "))
        # the page: each sentence under its choice, in the same order
        text = self.html("/hosts/%s/disks/use?disk=%s" % (self.host, ARCHIVE))
        at = [text.index(x) for x in (said[0][0], said[0][1], said[1][0], said[1][1])]
        self.assertEqual(at, sorted(at), text)
