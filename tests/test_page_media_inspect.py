"""A machine's ⋮ on the control page offers what Kiwi Server's does (page parity, 14 Dec 2026): Install media, made on
the control node by a job and fetched from the page, and Inspect: Full status as the node knows it, the Compose file
and the role script rendered now with every secret as •••• and its setting's name (masking.py).

A made-up network with secret values this test knows, written and generated: none of them may come out of Inspect,
on the command line (`script --masked`) or on the page. Nothing here reaches a machine and nothing builds an ISO: the
build job's command only says what it was asked."""
import hashlib
import json
import os
import re
import sys
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(ROOT, "lib"), os.path.join(ROOT, "tests", "drills"), os.path.join(ROOT, "tests")]

from test_kiwiserver import KEY, Base, StoreBase, _have_web, have, serve_app, write  # noqa: E402
from kiwiserver import areas, cli, machineagent, masking, pieces, store, ui, uihtml, unlock, util  # noqa: E402
from kiwiserver import control as controlmod  # noqa: E402
from kiwiserver.toolchain import Toolchain  # noqa: E402
import test_ui  # noqa: E402

PW = "a long enough password"
# what the made-up network writes; the rest it generates from its seed
WRITTEN = {"admin": "Adm1nPassw0rd-Never-Shown", "cloud": "Cl0udAdminSecret-Never-Shown",
           "wg": "WgPr1vateKeyAAAA1111bbbbCCCC2222dddd3333eE=", "master_wg": "Mstr+WgKey/AbCdEf0123456789xyzXYZ0123456789=",
           "pihole": "P1holePassw0rd-Never"}
# what the review of #748 made come out (14 Dec 2026): a value YAML writes escaped, role variables and an app's extra
# environment under any name, short ones, a game's password in its command line, a post script
PLANTED = {"umlaut": "Schlüssel-Bund-2026", "var_smtp": "Sm7pPassValue", "var_db7": "hunt3r7",
           "var_api": "abcdefghijklmnopqrstuvwxyz", "env_mysql": "Hunter2Hunter2", "env_admin": "Adm1nPw99",
           "env_smtp7": "hunt3r8", "env_b32": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "game5": "zan5!",
           "game_pin": "48151623", "game_rcon4": "rc0n",
           "bearer": "abcdefghijklmnopqrstuvwxyzab", "mysql": "Hunter2Secret"}


def network(test):
    """The made-up network: a node with Nextcloud and a data disk, a master, and a machine without a disk."""
    write(os.path.join(test.tmp, "secrets", "wg.conf"),
          "[Interface]\nPrivateKey=%s\nAddress=10.8.0.25/32\n" % WRITTEN["wg"])
    return test.fleet({
        "defaults": test.base_defaults(admin={"user": "core", "password": WRITTEN["admin"], "ssh_keys": [KEY]}),
        "hosts": {
            "n": {"role": "node-cloud", "mounts": ["LABEL=data /mnt/data xfs"],
                  "post_script": "curl -fsS -H 'Authorization: Bearer %s' https://x.example/ping\nmysql -p%s -e 'select 1'\n"
                                 % (PLANTED["bearer"], PLANTED["mysql"]),
                  "node-cloud": test.node_cloud(**node_more(PLANTED["umlaut"]))},
            "gate": {"role": "master", "target": "debian", "debian": {"encrypt": True}, "mounts": ["LABEL=more /mnt/data xfs"],
                     "master": test.master(**{"vpn-client": {"wireguard_private_key": WRITTEN["master_wg"],
                                                             "wireguard_addresses": "10.66.1.2/32", "server_countries": "Germany"},
                                              "vpn-server": {"wg_host": "vpn.example.org"},
                                              "dns": {"pihole_password": WRITTEN["pihole"]}})},
            "b": {"role": "bare", "disk": None}}})


def node_more(db_password):
    """The node's apps beyond Nextcloud (games, Firefox Sync, a moving address), with the planted values."""
    return {"modules": ["vpn-client", "reverse-proxy", "cloud", "vault", "portainer", "games", "firefox-sync", "vip"],
            "cloud": {"admin_password": WRITTEN["cloud"]}, "firefox-sync": {"db_password": db_password},
            "vip": {"address": "192.168.1.250/24"},
            "variables": {"smtp_pass": PLANTED["var_smtp"], "DB_PASSWORD": PLANTED["var_db7"], "api_key_2": PLANTED["var_api"]},
            "vault": {"extra_env": {"MYSQL_PWD": PLANTED["env_mysql"], "ADMIN_PW": PLANTED["env_admin"],
                                    "SMTP_PASSWORD": PLANTED["env_smtp7"], "TOTP_SEED_B32": PLANTED["env_b32"]}},
            "games": {"servers": {"doom": {"game": "zandronum", "password": PLANTED["game5"],
                                           "env": {"ADMIN_PIN": PLANTED["game_pin"], "RCON_PW": PLANTED["game_rcon4"],
                                                   "MOTD": "Hey"},
                                           "args": "zandronum-server -port 10666 -iwad /data/freedoom2.wad "
                                                   "+sv_password {password} +map MAP01"}}}}


def every_secret(path, names=("n", "gate")):
    """Every secret value the network renders its machines with, found without masking.py: what it writes, its secret
    settings after a render (generated ones too) and the files they name, each value of its stack's env files, the
    keys in its files, its data disk's key, its agents' keys and its seed."""
    out = set(WRITTEN.values()) | set(PLANTED.values())
    args = cli.build_parser().parse_args(["script", path, names[0]])
    fleet, roles, ms = cli.load(args)
    for name in names:
        h = fleet.hosts[name]
        _script, bundle = cli.Renderer(fleet, roles, os.path.join(os.path.dirname(path), "out"), Toolchain(mode="native"),
                                       ms).script(h)
        out |= {v.decode("utf-8", "replace") for v in pieces.secret_values(h, ms)}
        for rel, (content, _mode) in (bundle.files if bundle else {}).items():
            text = content.decode("utf-8", "replace") if isinstance(content, bytes) else str(content)
            if rel.endswith(".env"):
                out |= {line.split("=", 1)[1] for line in text.splitlines() if "=" in line}
            if "password" in rel:
                out.add(text.strip())
            out |= set(re.findall(r"(?:PrivateKey|PresharedKey|PASSWORD|SECRET)\s*=\s*(\S+)", text))
            if "PRIVATE KEY-----" in text:         # a key's lines, each
                out |= {line for line in text.splitlines() if len(line) >= 20 and "-----" not in line}
        for _d, at, _f, _e in __import__("kiwiserver.config", fromlist=["mounts_of"]).mounts_of(h.cfg):
            out.add(util.b64(h.secrets.derive_secret(h.hostname, "disk", at)))
        out.add(machineagent.key(fleet, h))
        out |= {fleet.derive_secret(str(v["address"]).split("/")[0], "vip", "password", length=8)
                for v in [h.module_settings.get("vip")] if v}          # (8 characters: no net would see it)
    out.add(util.read_bytes(os.path.join(os.path.dirname(path), "secrets", "seed")).hex())
    return {v for v in out if isinstance(v, str) and len(v.strip()) >= masking.SHORT_KNOWN}


class TestTheMenus(unittest.TestCase):
    def test_both_sides_take_install_media_and_inspect_from_one_list(self):
        self.assertEqual([(k, n) for k, n, *_ in areas.MACHINE_SUBMENUS], [("media", "Install media"), ("inspect", "Inspect")])
        self.assertEqual([k for k, _n in areas.MACHINE_SUBMENUS[0][4]], ["build", "folder"])
        self.assertEqual([n for _k, n in areas.MACHINE_SUBMENUS[1][4]], ["Role script", "Compose file", "Full status", "Render"])
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui")) as fh:
            gui = fh.read()
        self.assertIn("areasmod.MACHINE_SUBMENUS", gui)
        for _k, _n, _l, _s, entries in areas.MACHINE_SUBMENUS:       # (Kiwi Server's actions: win.<key>-host)
            for key, _label in entries:
                self.assertIn('"%s-host"' % key, gui)
        limits = ui.TEXT_LIMITS
        for _k, name, line, _s, entries in areas.MACHINE_SUBMENUS:
            self.assertLessEqual(len(name), limits["label"])
            self.assertLessEqual(len(line), limits["line"])
            self.assertTrue(all(len(n) <= limits["label"] for _x, n in entries))

    def test_the_pages_machine_menu_has_both_before_the_last_section(self):
        net = test_ui.made_up_net(checked=1)
        m = net["machines"][0]
        m["luks_kept"] = True
        menu = ui.menu_lines(ui.machine_place(net, m["name"])["menu"])
        labels = [e["label"] if e else None for e in menu]
        i = labels.index("Install media")
        self.assertEqual(labels[i:i + 3], ["Install media", "Inspect", "Show LUKS password…"])
        self.assertIsNone(labels[i - 1])                                    # (a section of their own, with Show LUKS password…)
        self.assertEqual(labels[-1], "Remove…")
        self.assertLess(i, labels.index("Rebuild…"))
        got = {e["label"]: e for e in menu if e}
        self.assertEqual((got["Install media"]["do"], got["Inspect"]["do"]), ("machine:media:%s" % m["name"],
                                                                           "machine:inspect:%s" % m["name"]))
        self.assertTrue(got["Install media"]["more"] and got["Inspect"]["more"])

        class Ctx:
            def act(self, do, _label=""):
                return {"href": "/x/" + do}
        drawn = uihtml.menu(ui.machine_place(net, m["name"])["menu"], Ctx(), "More")
        self.assertIn("<b>Install media</b><small>Its ISO or disk image</small></span><span class=\"go\">›</span>", drawn)
        self.assertIn("<b>Inspect</b><small>What kiwi-server makes of its settings</small></span><span class=\"go\">›</span>", drawn)
        self.assertNotIn("<b>Reboot…</b><small>Gone for a few minutes, then back by itself</small></span><span class=\"go\">", drawn)

    def test_the_places_keep_their_texts_short(self):
        import test_short_texts
        out, seen = [], set()
        status = {"host": "n", "target": "10.8.0.25", "ok": True, "output": "uptime: up 3 days", "problems": [{"text": "x"}],
                  "notes": [], "facts": "os: Fedora", "seen": time.time() - 90}
        places = [ui.media_place("n", {"state": s, "size": 900 << 20, "file": "n.iso"}, disk=d, target="ucore", job="j1")
                  for s in ("none", "building", "ready") for d in ("", "/dev/sda")]
        places += [ui.inspect_place("n", v, said) for v in ui.INSPECT_VIEWS
                   for said in ({"status": status, "code": "x"}, {"error": "n: reverse-proxy needs tls_fullchain " * 4}, {})]
        for p in places:
            test_short_texts.too_long(p, p["key"], out, seen)
        self.assertEqual(out, [])
        self.assertEqual(ui.inspect_place("n", "nonsense", {"status": status})["parts"][1]["title"], "Full status")


class TestMasking(Base):
    """`kiwi-server script NETWORK MACHINE --masked [--compose]`: what Inspect shows, made where the secrets are."""

    def run_cli(self, *args):
        import contextlib
        import io
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(list(args))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()

    def masked(self, path, name, *more):
        rc, out, err = self.run_cli("script", path, name, "--masked", *more)
        self.assertEqual(rc, 0, err)
        return out

    def test_no_secret_of_the_network_comes_out(self):
        f = network(self)
        secrets = every_secret(f.path)      # (first: the seed, the CA and the certificates made, as an apply makes them)
        self.assertGreater(len(secrets), 40)            # (generated ones: Nextcloud's database, Redis, Talk …)
        shown = {(name, tuple(more)): self.masked(f.path, name, *more) for name in ("n", "gate") for more in ([], ["--compose"])}
        for where, text in shown.items():
            self.assertEqual([s for s in sorted(secrets) if s in text], [], where)
            # ...nor as a file writes it: YAML's \xFC, JSON's \u00fc, a shell's or YAML's quotes, an address
            forms = {f for s in secrets for f in masking._forms(s) if len(s) >= 6}
            self.assertEqual([f for f in sorted(forms) if f in text], [], where)
        script, compose = shown[("n", ())], shown[("n", ("--compose",))]
        self.assertTrue(script.startswith("#!/usr/bin/env bash\n"))
        self.assertIn("KS_ROLE_DOCKER_DIR=", script)                     # (what is no secret stays)
        self.assertIn("ks_role_apply()", script)
        # a file it carries: never its content, its size; with a secret in it, ••••
        files = re.findall(r"^KS_FILES\[([^\]]+)\]=(.*)$", script, re.M)
        self.assertGreater(len(files), 10)
        for key, value in files:
            self.assertRegex(value, r"^(••••|…)  # [\d.]+ (bytes|kB|MB)(, with secrets)?$", key)
        said = dict(files)
        self.assertTrue(said["stack/kn-vpn-client/wg0.conf"].startswith("••••"))
        self.assertTrue(said["stack/kn-nginx/privkey.pem"].startswith("••••"))
        self.assertTrue(said["ca_cert"].startswith("…"))                 # (a certificate is public)
        # a data disk's key is not in its role script at all: how it is kept is (roles.mount_lines)
        self.assertRegex(script, r"(?m)^LABEL=data /mnt/data xfs 1 file$")       # (a new uCore machine is encrypted: a key file, which comes apart)
        self.assertRegex(shown[("gate", ())], r"(?m)^LABEL=more /mnt/data xfs 1 file$")
        self.assertNotIn(unlock.data_key(f.hosts["gate"], "/mnt/data"), shown[("gate", ())])
        self.assertNotIn("disk key /mnt/data", script + shown[("gate", ())])
        # its Compose file: each secret by the name of its setting
        self.assertIn("ADMIN_PASSWORD=••••(cloud.admin_password)", compose)
        self.assertRegex(compose, r"POSTGRES_PASSWORD=••••\(cloud\.[a-z_]+\)")
        self.assertIn("image: ", compose)
        gate = shown[("gate", ("--compose",))]
        for line in ("WIREGUARD_PRIVATE_KEY=••••(vpn-client.wireguard_private_key)",
                     "FTLCONF_webserver_api_password=••••(dns.pihole_password)"):
            self.assertIn(line, gate)

    def test_a_secret_yaml_writes_escaped_or_reads_as_a_mapping(self):
        """Review of #748, 1: the Compose file is written by YAML, ASCII only (ü as \\xFC, ' as ''), and a value with
        ": " in it turns an environment item into a mapping whose " #…" is read as a comment: masked as data now."""
        for db in ("Schlüssel-Bund-2026", "it's: geheim #1 ok"):
            f = self.fleet({"defaults": self.base_defaults(), "hosts": {"n": {"role": "node-cloud",
                                                                              "node-cloud": self.node_cloud(**node_more(db))}}})
            compose = self.masked(f.path, "n", "--compose")
            for piece in ("Schlüssel", "Schl\\xFC", "Schl\\u00fc", "geheim", "it''s"):
                self.assertNotIn(piece, compose, db)
            self.assertRegex(compose, r"- SYNC_SYNCSTORAGE__DATABASE_URL=(postgres://sync:••••\(firefox-sync\.db_password\)@|••••)")
            self.assertIn("- POSTGRES_USER=sync", compose)                  # (the rest as it is)

    def test_what_a_person_writes_free_form(self):
        """Review of #748, 2 to 5: role variables (one line of the role script), an app's extra environment under any
        name, short values, a game's password in its command line, a post script: none of them shows."""
        f = network(self)
        every_secret(f.path)
        script, compose = self.masked(f.path, "n"), self.masked(f.path, "n", "--compose")
        for key, value in sorted(PLANTED.items()):
            self.assertNotIn(value, script + compose, key)
        self.assertRegex(script, r"declare -A KS_ROLE_VARIABLES=\(\['smtp_pass'\]='••••[^']*' \['DB_PASSWORD'\]='••••")
        for name in ("MYSQL_PWD", "ADMIN_PW", "SMTP_PASSWORD", "TOTP_SEED_B32"):
            self.assertRegex(compose, r"- %s=••••" % name)
        self.assertIn("+sv_password ••••(", compose)
        # a game server's env is free-form (review of #748, second round): its values go, its names stay
        self.assertIn("- ADMIN_PIN=••••(games.servers.doom.env.ADMIN_PIN)", compose)
        self.assertIn("- RCON_PW=••••(games.servers.doom.env.RCON_PW)", compose)
        self.assertIn("- MOTD=Hey", compose)      # (free-form under no password's name: a guess, from 6 characters)
        # the post script: by its size, as a file it carries
        head = script.index("ks_post_script() {\n")
        self.assertRegex(script[head:], r"^ks_post_script\(\) \{\n    ••••  # \d+ bytes, with secrets\n\}\n")

    def test_a_look_changes_nothing(self):
        """Review of #748, 7: Inspect renders in a copy of secrets/ that is thrown away; what is missing is said."""
        f = network(self)
        top = os.path.join(self.tmp, "secrets")
        had = sorted(os.path.relpath(os.path.join(d, x), top) for d, _s, files in os.walk(top) for x in files)
        self.assertNotIn("seed", had)
        script = self.masked(f.path, "n")
        compose = self.masked(f.path, "gate", "--compose")
        self.assertEqual(sorted(os.path.relpath(os.path.join(d, x), top) for d, _s, files in os.walk(top) for x in files), had)
        self.assertFalse([x for x in os.listdir(self.tmp) if x.startswith("inspect-")])
        for text, host in ((script, "n"), (compose, "gate")):
            self.assertTrue(text.startswith("# Not made yet, shown as Apply would make it: secrets/ca/hosts/%s.kiwi, "
                                            "secrets/ca/kiwiCA.key" % host), text[:200])
            missing = text.split("\n", 1)[0].split(", ")
            for path in ("secrets/seed", "secrets/wg-easy/gate.conf", "secrets/wg-easy/gate.json"):
                self.assertIn(path, missing)

    def test_the_whole_file_only_masked_and_a_machine_without_apps(self):
        f = network(self)
        for more in ("--compose", "--stdin"):
            rc, _out, err = self.run_cli("script", f.path, "n", more)
            self.assertNotEqual(rc, 0)
            self.assertIn("--compose and --stdin go with --masked", err)
        rc, _out, err = self.run_cli("script", f.path, "b", "--masked", "--compose")
        self.assertNotEqual(rc, 0)
        self.assertIn("b runs no apps: it has no Compose file", err)
        rc, out, err = self.run_cli("script", f.path, "b", "--masked")
        self.assertEqual(rc, 0, err)
        self.assertIn("KS_STACK=0", out)

    def test_the_nets_catch_what_the_network_does_not_know(self):
        said = masking.mask("API_TOKEN=abcDEF123ghiJKL456mnoPQR\n  password: hunter2hunter2\n"
                            "x Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA== y\nPresharedKey = 9f3a1c0b7e6d5f4a3b2c1d0e9f8a7b6c\n"
                            "export DB_PASS='s3cr3t-value'\nKS_ROLE_DB_HASH=\"$2b$12$abcdefghijABCDEFGHIJ0123456789xyzXYZ\"",
                            {"hunter2hunter2": "notes.mine"})
        for secret in ("abcDEF123ghiJKL456mnoPQR", "hunter2hunter2", "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA",
                       "9f3a1c0b7e6d5f4a3b2c1d0e9f8a7b6c", "s3cr3t-value", "abcdefghijABCDEFGHIJ0123456789xyzXYZ"):
            self.assertNotIn(secret, said)
        self.assertIn("password: ••••(notes.mine)", said)
        self.assertIn("export DB_PASS='••••'", said)
        plain = ("image: docker.io/library/nginx@sha256:" + "ab12" * 16 + "\n"
                 "    ls /usr/lib64/podman/catatonit\nKS_ROLE_IPV6_ENABLED=1\n" + KEY + "\n"
                 "After=NetworkManagerWaitOnline.service\nvolume: nextcloud-aio-database-dump2\n"
                 "ks_fw_bus /org/fedoraproject/FirewallD1 getDefaultZone\nkey=$(ks_key \"$at\")\n"
                 "password: ''\n    local token=$1\n")
        self.assertEqual(masking.mask(plain, {}), plain)
        self.assertEqual(masking.mask("short ab", {"ab": "x"}), "short ab")         # (too short to look for)
        # a known secret of 3 to 5 characters: as a word of its own only, never the letters inside another word
        self.assertEqual(masking.mask("+sv_password zan5! +map MAP01 zan5!x abc abcdef 'abc' x=abc", {"zan5!": "doom", "abc": "p"}),
                         "+sv_password ••••(doom) +map MAP01 zan5!x ••••(p) abcdef '••••(p)' x=••••(p)")
        # [NAME]=value anywhere in a line, and names that sound secret (review of #748, 2 and 3)
        said = masking.nets("declare -A V=(['smtp_pass']='Sm7pPassValue' [port]=587 ['seed_b32']=\"x y\" [api_key_2]=k1)\n"
                            "MYSQL_PWD=Hunter2\nADMIN_PW=Adm1nPw\nTOTP_SEED=JBSW\nGH_CRED=c")
        self.assertEqual(said, "declare -A V=(['smtp_pass']='••••' [port]=587 ['seed_b32']=\"••••\" [api_key_2]=••••)\n"
                               "MYSQL_PWD=••••\nADMIN_PW=••••\nTOTP_SEED=••••\nGH_CRED=••••")

    def test_key_material_of_one_case(self):
        """Review of #748, 6: one run of letters and digits in one case (base32, a lower case token) is key material
        too; letters alone count when they have fewer vowels than words. (A seeded draw: the same every run.)"""
        import base64
        import random
        import string
        r = random.Random(748)

        def shown(make, n=500):
            return sum(1 for _ in range(n) if (lambda t: t in masking.nets("v %s w" % t))(make())) / n
        self.assertEqual(shown(lambda: "".join(r.choice(string.ascii_lowercase + string.digits) for _ in range(32))), 0)
        self.assertEqual(shown(lambda: base64.b32encode(bytes(r.getrandbits(8) for _ in range(20))).decode()), 0)
        self.assertEqual(shown(lambda: base64.b64encode(bytes(r.getrandbits(8) for _ in range(32))).decode()), 0)
        self.assertLess(shown(lambda: "".join(r.choice(string.ascii_lowercase) for _ in range(32))), 0.03)

    def test_only_a_line_of_checksums_is_no_secret(self):
        """The VPN rules' checksums of themselves are shown; anything else on such a line is masked as anywhere."""
        a, b = "1a666922ad53adc642551e5937c8e5e1545cfb95191dc0b18a64dff0be800121", "318ae90c15bd9cb2cbcc827fa0443543e6536777d8fcf3b15b3b71c15bd6b65e"
        own = '  if (kind != "live") sum["10.8.239.0/24"] = kind == "minimum" ? "%s" : "%s"' % (a, b)
        for line in ("# sum 10.8.1.0/24 " + a, "# minimum %s %s" % (a, b), "x\n# minimum %s\ny" % a, own):
            self.assertEqual((masking.nets(line), masking.key_material(line)), (line, []))
        for line in ("# sum 10.8.1.0/24 %s and more" % a, "# minimum token=" + a, "# sum " + a, "#sum 10.8.1.0/24 " + a, " # minimum " + a, own + "; pw=" + a,
                     "# minimum %s %s" % (a, a[:40] + "zZ9qLw2xVb7nMk4tRc8yHs1d")):
            self.assertNotEqual(masking.key_material(line), [], line)
            self.assertNotIn(a, masking.nets(line).split("token=")[-1] if "token=" in line else masking.nets(line).replace(a + " " + a[:40], ""), line)

    def test_the_checksum_of_nothing_is_no_key(self):
        empty = hashlib.sha256(b"").hexdigest()
        self.assertEqual(masking.key_material("case $x in *%s*) echo unreadable ;; esac" % empty), [])
        self.assertEqual(masking.key_material("x=" + empty[:-1] + "4"), [empty[:-1] + "4"])

    def test_nothing_ordinary_is_taken_for_key_material(self):
        """...and nothing a real render holds besides its secrets: image digests, volume, unit and container names,
        paths, the role's code, nginx's and the quadlets' files."""
        f = network(self)
        secrets = every_secret(f.path)
        args = cli.build_parser().parse_args(["script", f.path, "n"])
        fleet, roles, ms = cli.load(args)
        for name in ("n", "gate"):
            script, bundle = cli.Renderer(fleet, roles, os.path.join(self.tmp, "o"), Toolchain(mode="native"),
                                          ms).script(fleet.hosts[name])
            texts = {"script": "\n".join(x for x in script.split("\n") if not x.startswith("KS_FILES["))}
            for rel, (content, _m) in bundle.files.items():
                if not re.search(r"\.env$|env/given$|password|privkey|fullchain|\.crt$|\.pem$|wg0\.conf", rel):
                    texts[rel] = content.decode() if isinstance(content, bytes) else str(content)
            for rel, text in texts.items():
                for value in sorted(secrets, key=len, reverse=True):
                    text = text.replace(value, "SECRET")
                self.assertEqual(masking.key_material(text), [], "%s: %s" % (name, rel))


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestThePage(StoreBase):
    def setUp(self):
        super().setUp()
        from kiwiserver import web
        self.f = network(self)
        self.init()
        self.fake = [sys.executable, "-c", "import sys; print('ran', *sys.argv[1:])"]
        self.real = [sys.executable, "-m", "kiwiserver"]
        self.c = controlmod.Control(self.f.path, kiwi_cmd=self.fake, run_dir=os.path.join(self.tmp, "ram"))
        self.enterContext(mock.patch.object(self.c, "arm_auto", lambda *a, **kw: None))     # (no Clevis binding here)
        self.c.set_password(PW)
        store.Store.for_fleet(self.f.path).lock()
        self.assertTrue(self.c.login(PW))
        info = {"hosts": [{"name": n, "hostname": n + ".kiwi", "role": r, "phase": "applied", "modules": [], "sites": [],
                           "target": t, "disk": d}
                          for n, r, t, d in (("n", "node-cloud", "ucore", "/dev/sda"), ("gate", "master", "debian", "/dev/sda"),
                                             ("b", "bare", "ucore", None))]}
        self.enterContext(mock.patch.object(self.c, "fleet_info", lambda *a, **kw: info))
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: "phone" if t == "tok" else None))
        self.enterContext(mock.patch.object(self.c, "look", lambda: None))      # (no look at the machines: Full status is written here)
        self.enterContext(mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "ctl", "PYTHONPATH": os.path.abspath(os.path.join(ROOT, "lib")),
                                                      "XDG_CACHE_HOME": os.path.join(self.tmp, "cache")}))
        self.server, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url = "http://127.0.0.1:%d" % port
        _st, _to, self.cookie = self.form("/login", {"password": PW})
        self.csrf = self.c.csrf(self.cookie.split("=", 1)[1])

    def get(self, path, cookie=None, token=None, json_too=False):
        """(status, body or Location) of a GET, as a browser or Kiwi asks it; a redirect is not followed."""
        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        h = {"Cookie": self.cookie if cookie is None else cookie} if (cookie is None or cookie) else {}
        if token:
            h = {"Authorization": "Bearer " + token}
        if json_too:
            h["Accept"] = "application/json"
        try:
            with urllib.request.build_opener(Stay).open(urllib.request.Request(self.url + path, headers=h)) as r:
                body = r.read()
                return r.status, (json.loads(body) if json_too else body.decode("utf-8", "replace")), dict(r.headers)
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers.get("location") or e.read().decode("utf-8", "replace"), dict(e.headers)

    def form(self, path, fields, cookie="", token=None):
        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        h = dict({"Origin": "null"}, **({"Cookie": cookie} if cookie else {}))
        if token:
            h["Authorization"] = "Bearer " + token
        req = urllib.request.Request(self.url + path, data=urllib.parse.urlencode(fields).encode(), headers=h)
        try:
            with urllib.request.build_opener(Stay).open(req) as r:
                return r.status, "", ""
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers.get("location") or "", (e.headers.get("set-cookie") or "").split(";")[0]

    def ended(self, jid):
        for _ in range(200):
            j = self.c.job(jid)
            if j["state"] in ("ok", "failed"):
                return j
            time.sleep(0.05)
        self.fail("the job did not end")

    def test_the_machines_menu_leads_to_both(self):
        st, body, _h = self.get("/hosts/n?look=shared")
        self.assertEqual(st, 200)
        for where in ("/hosts/n/install-media", "/hosts/n/inspect"):
            self.assertIn('href="%s"' % where, body)
        self.assertIn('<span class="go">›</span>', body)
        st, body, _h = self.get("/hosts/n?look=classic")        # (the former look's ⋮ too)
        self.assertIn('href="/hosts/n/install-media"', body)
        self.assertIn('href="/hosts/n/inspect"', body)
        # Kiwi draws the machine's place from the same model, both entries included (Kiwi 0.1.270)
        st, got, _h = self.get("/hosts/n", token="tok", json_too=True)
        self.assertEqual(st, 200)
        self.assertEqual(got["acts"]["machine:media:n"]["href"], "/hosts/n/install-media")     # Kiwi 0.1.270 draws both
        self.assertEqual(got["acts"]["machine:inspect:n"]["href"], "/hosts/n/inspect")
        self.assertEqual(got["acts"]["machine:apply:n"]["post"], "/run")

    def test_inspect_masks_every_secret(self):
        self.c.kiwi = self.real             # rendered for real, from the made-up network
        secrets = every_secret(self.f.path)
        for show, title in (("script", "n.role.sh"), ("stack", "docker-compose.yml")):
            st, body, headers = self.get("/hosts/n/inspect?show=%s" % show)
            self.assertEqual(st, 200, body[-2000:])
            self.assertIn(title, body)
            self.assertIn("••••", body)
            self.assertNotIn("Not rendered", body)
            self.assertEqual([s for s in sorted(secrets) if s in body or str(markup(s)) in body], [], show)
            self.assertNotIn("Not made yet", body)
            self.assertEqual(headers.get("cache-control") or headers.get("Cache-Control"), "no-store")
        self.assertIn("ADMIN_PASSWORD=••••(cloud.admin_password)", body)
        # in the audit log, under who asked; Kiwi gets the same place as data (a code part)
        shown = [(e["what"], e["user"], e.get("hosts")) for e in self.c.audit_tail(5)]
        self.assertIn(("role script shown, secrets masked", "admin", ["n"]), shown)
        self.assertIn(("Compose file shown, secrets masked", "admin", ["n"]), shown)
        st, got, _h = self.get("/hosts/gate/inspect?show=stack", token="tok", json_too=True)
        self.assertEqual(st, 200)
        code = [p for p in got["place"]["parts"] if p["kind"] == "code"]
        self.assertEqual(code[0]["title"], "docker-compose.yml")
        self.assertIn("FTLCONF_webserver_api_password=••••(dns.pihole_password)", code[0]["code"])
        self.assertEqual([s for s in sorted(secrets) if s in json.dumps(got, ensure_ascii=False)], [])
        self.assertEqual(self.c.audit_tail(1)[0]["user"], "phone")
        # a machine without apps: said, nothing shown
        st, body, _h = self.get("/hosts/b/inspect?show=stack")
        self.assertIn("Not rendered", body)
        self.assertIn("b runs no apps", body)

    def test_inspect_changes_nothing_and_says_what_is_missing(self):
        """Review of #748, 7: a GET that renders makes nothing: no seed, no CA, no certificate in the store."""
        self.c.kiwi = self.real
        top = os.path.realpath(os.path.join(self.tmp, "secrets"))

        def files():
            return sorted(os.path.relpath(os.path.join(d, x), top) for d, _s, fs in os.walk(top) for x in fs)
        had = files()
        self.assertNotIn("ca/kiwiCA.key", had)
        st, body, _h = self.get("/hosts/n/inspect?show=script")
        self.assertEqual(st, 200)
        self.assertIn("# Not made yet, shown as Apply would make it: secrets/ca/hosts/n.kiwi", body)
        self.assertEqual(files(), had)

    def test_nothing_while_the_secret_store_is_closed(self):
        """Review of #748, 6: with the store closed no secret is known, so nothing is shown by patterns alone; for a
        controller's key as for the page's login."""
        self.c.kiwi = self.real
        write(os.path.join(self.c.run, "status.json"), json.dumps({"hosts": [
            {"host": "n", "target": "x", "ok": True, "output": "uptime: up", "problems": [], "notes": [], "facts": {}}]}))
        self.c.lock_store()
        for show in ui.INSPECT_VIEWS:
            st, got, _h = self.get("/hosts/n/inspect?show=%s" % show, token="tok", json_too=True)
            self.assertEqual(st, 200, got)
            parts = got["place"]["parts"]
            self.assertEqual([p.get("title") for p in parts if p["kind"] == "status"], ["Unlock the page first"], show)
            self.assertEqual([p for p in parts if p["kind"] == "code"], [], show)

    def test_full_status_as_the_node_knows_it(self):
        self.c.kiwi = self.real             # (masked by the machine's own secrets: `script --masked --stdin`)
        secrets = every_secret(self.f.path)
        vip = self.f.derive_secret("192.168.1.250", "vip", "password", length=8)
        self.assertIn(vip, secrets)
        st, body, _h = self.get("/hosts/n/inspect")
        self.assertIn("Nothing heard yet", body)
        row = {"host": "n", "target": "10.8.0.25", "ok": True, "state": "warn", "seen": time.time() - 120,
               "output": "applied: 2026-12-14 08:00 with kiwi-server 2.358.0\nuptime: up 3 days\nAPI_TOKEN=Tok3nNeverShownXYZ123abc"
                         "\nlast word: %s\nkeepalived: auth %s, %s" % (WRITTEN["admin"], vip, PLANTED["game5"]),
               "problems": [{"level": "warn", "text": "disk 91% full", "key": "disk"}], "notes": ["backups kept 7 days"],
               "facts": {"os": "Fedora CoreOS 43", "cpu": {"load": 0.5}, "token": "Tok3nNeverShownXYZ123abc"}}
        write(os.path.join(self.c.run, "status.json"), json.dumps({"hosts": [row], "time": time.time()}))
        st, body, _h = self.get("/hosts/n/inspect?show=status")
        self.assertEqual(st, 200)
        for said in ("Full status", "== n (10.8.0.25)", "uptime: up 3 days", "! disk 91% full", "- backups kept 7 days",
                     "Last look 2 min ago", "Facts", "os: Fedora CoreOS 43", "cpu: {&quot;load&quot;: 0.5}", "token: ••••"):
            self.assertIn(said, body)
        self.assertNotIn("Tok3nNeverShownXYZ123abc", body)
        self.assertNotIn(WRITTEN["admin"], body)            # (the fleet's own, said by the machine: masked too)
        self.assertNotIn(vip, body)                         # (generated from the seed, 8 characters: known, not guessed)
        self.assertNotIn(PLANTED["game5"], body)
        self.assertIn("API_TOKEN=••••", body)
        self.assertIn("keepalived: auth ••••(vip.password)", body)

    def test_install_media_made_here_and_fetched_from_here(self):
        st, body, _h = self.get("/hosts/n/install-media")
        self.assertEqual(st, 200)
        self.assertIn("Make install media", body)
        self.assertIn("/dev/sda is wiped when it starts from them", body)
        self.assertIn('name="action" value="build"', body)
        st, body, _h = self.get("/hosts/b/install-media")          # no disk: no installer
        self.assertIn("No disk in its settings: set one first", body)
        self.assertNotIn('value="build"', body)
        # Make: the control node's build job, in the audit log under who asked
        st, to, _c = self.form("/run", {"action": "build", "host": "n", "csrf": self.csrf}, self.cookie)
        self.assertEqual(st, 303)
        jid = to.rsplit("/", 1)[1]
        self.ended(jid)
        self.assertIn("ran build %s n" % self.c.fleet_path, self.c.log(jid)[0])
        self.assertEqual({k: self.c.audit_tail(1)[0].get(k) for k in ("user", "what", "hosts")},
                         {"user": "admin", "what": "build", "hosts": ["n"]})
        # while a build runs: said, with its job
        busy = {"id": "20991231-000000-aaaaaa", "action": "build", "hosts": ["n"], "user": "admin", "state": "running",
                "started": 1, "ended": None, "rc": None}
        write(os.path.join(self.c.jobs_dir, busy["id"] + ".json"), json.dumps(busy))
        st, body, _h = self.get("/hosts/n/install-media")
        self.assertIn("Being made", body)
        self.assertIn('data-go="/jobs/%s"' % busy["id"], body)
        os.remove(os.path.join(self.c.jobs_dir, busy["id"] + ".json"))
        # made: fetched from here (audited), removed from here
        iso = os.path.join(self.c.media_dir(), "n", "n.iso")
        write(iso, "ISO" * 1000)
        from kiwiserver import install
        write(iso + ".id", "fresh")
        install.made(self.f.hosts["n"], iso)
        st, body, _h = self.get("/hosts/n/install-media")
        self.assertIn("n.iso", body)
        self.assertIn('href="/hosts/n/media"', body)
        self.assertIn("Make again", body)
        st, body, headers = self.get("/hosts/n/media")
        self.assertEqual((st, body), (200, "ISO" * 1000))
        self.assertEqual(headers.get("cache-control") or headers.get("Cache-Control"), "no-store")      # (review, 8)
        self.assertEqual(self.c.audit_tail(1)[0]["what"], "install media fetched")
        st, to, _c = self.form("/hosts/n/media/drop", {"csrf": self.csrf, "back": "media"}, self.cookie)
        self.assertEqual((st, to.partition("?answer=")[0]), (303, "/hosts/n/install-media"))
        self.assertFalse(os.path.exists(iso))
        self.assertEqual(self.c.audit_tail(1)[0]["what"], "install media removed")

    def test_none_of_it_without_a_controller(self):
        write(os.path.join(self.c.media_dir(), "n", "n.iso"), "ISO")
        for path in ("/hosts/n/inspect", "/hosts/n/inspect?show=script", "/hosts/n/install-media", "/hosts/n/media"):
            self.assertEqual(self.get(path, cookie="")[:2], (303, "/login"), path)                  # not logged in
            self.assertEqual(self.get(path, token="stranger")[:2], (401, '{"error":"log in"}'), path)          # no controller's key
            self.assertEqual(self.get(path, cookie="kiwi_session=forged")[:2], (303, "/login"), path)
        n = len(self.c.audit_tail(50))
        # forms: the session's token, or a controller's key
        self.assertEqual(self.form("/run", {"action": "build", "host": "n"}, self.cookie)[:2], (303, "/login"))
        self.assertEqual(self.form("/run", {"action": "build", "host": "n", "csrf": "wrong"}, self.cookie)[:2], (303, "/login"))
        self.assertEqual(self.form("/run", {"action": "build", "host": "n"}, token="stranger")[:2], (401, ""))
        self.assertEqual(self.form("/hosts/n/media/drop", {"back": "media"}, self.cookie)[:2], (303, "/login"))
        self.assertTrue(os.path.exists(os.path.join(self.c.media_dir(), "n", "n.iso")))
        self.assertEqual(len(self.c.audit_tail(50)), n)          # nothing was done, nothing shown
        self.assertEqual(self.get("/hosts/nobody/inspect")[:2], (303, "/machines"))
        self.assertEqual(self.get("/hosts/nobody/install-media")[:2], (303, "/machines"))


def markup(s):
    import markupsafe
    return markupsafe.escape(s)


if __name__ == "__main__":
    unittest.main()
