"""The local AI's model as a setting (backlog 41, 18 Dec 2026): ai.model names the model its machine keeps loaded.
Unsloth Studio starts with none: kn-ai-model.service on the machine loads it after every start of Studio and lists
the models Studio has for the machine's report; llama.cpp loads it at its start (models.ini). The control page,
Kiwi Server and Kiwi show a Model row with those models and Load: the control node's job ai-load loads it now and
keeps it as the setting (`ai load --save`). Nothing here reaches a real machine: Studio is a stand-in on 127.0.0.1,
the container runtime a script that says when the container started."""
import contextlib
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(ROOT, "lib"), os.path.join(ROOT, "tests", "drills"), HERE]

import yaml  # noqa: E402

from kiwiserver import ai, cli, config, control as controlmod, facts, fleettext, modules as modmod, roles as rolesmod  # noqa: E402
from kiwiserver import timeline, ui, uihtml  # noqa: E402
from kiwiserver.toolchain import Toolchain  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

TIEL = "peculiar-ragdoll/Tiel-Coder-35B-A3B-GGUF-MTP"
QWEN = "unsloth/Qwen3-8B-GGUF"
KEY = "key-made-on-studios-page-0123"
SSH = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEh+golden+kiwi+server+key+00000000000000000000 golden@kiwi"
WG = ("[Interface]\nPrivateKey = Z29sZGVuLXByaXZhdGUta2V5LW5vdC1yZWFsLTAwMDAwMDAwMDA=\nAddress = 10.8.0.30/24\nDNS = 10.8.0.1\n\n"
      "[Peer]\nPublicKey = Z29sZGVuLXNlcnZlci1wdWJsaWMta2V5LW5vdC1yZWFsLTAwMDA=\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n")


def a_fleet(tmp, ai_block, key=True, docker_dir=None):
    """A fleet with one AI machine, lemonaide (its secrets, a WireGuard config, a certificate of its own)."""
    os.makedirs(os.path.join(tmp, "secrets", "ai"), exist_ok=True)
    with open(os.path.join(tmp, "secrets", "seed"), "wb") as f:
        f.write(b"kiwi-golden-seed-0123456789abcdef")
    for name, text in (("fc.pem", "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n"),
                       ("pk.pem", "-----BEGIN PRIVATE KEY-----\nX\n-----END PRIVATE KEY-----\n"), ("lemonaide.home.conf", WG)):
        with open(os.path.join(tmp, "secrets", name), "w") as f:
            f.write(text)
    if key:
        with open(os.path.join(tmp, "secrets", "ai", "lemonaide.key"), "w") as f:
            f.write(KEY + "\n")
    node = {"modules": ["vpn-client", "reverse-proxy", "ai"], "ai": dict(ai_block),
            "reverse-proxy": {"tls_fullchain": "secrets/fc.pem", "tls_privkey": "secrets/pk.pem"}}
    if docker_dir:
        node["docker_dir"] = docker_dir
    data = {"defaults": {"target": "ucore", "role": "bare", "domain": "home", "timezone": "Europe/Berlin", "disk": "/dev/sda",
                         "tls": {"auto": False}, "admin": {"user": "core", "password": "pw-golden", "ssh_keys": [SSH]}},
            "hosts": {"lemonaide": {"role": "node", "node": node,
                                    "network": {"dhcp": False, "address": "192.168.2.40/24", "gateway": "192.168.2.1"}}}}
    path = os.path.join(tmp, "fleet.yaml")
    with open(path, "w") as f:
        yaml.safe_dump(data, f, sort_keys=False)
    return config.Fleet.load(path)


def render(fleet):
    """The stack lemonaide's render makes, as Renderer.bundle does it (its scan first, then ai.allow and Studio's key)."""
    roles, ms = rolesmod.discover(), modmod.discover()
    r = cli.Renderer(fleet, roles, os.path.join(fleet.dir, "out"), Toolchain(mode="native"), ms)
    h = fleet.hosts["lemonaide"]
    role = r.prepare(h)
    records = r.dns_records()
    cli.fill_ai(h)
    spec = rolesmod.stack_spec(h, role, records, master_ip=r._master_ip, ca_cert="x")
    return h, modmod.Renderer(ms).render(spec)


class TestTheModule(unittest.TestCase):
    """modules/ai: the setting, Studio's key from the store, the unit and its files; llama.cpp's models.ini."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-ai-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_studio_gets_the_unit_with_the_key_from_the_store_and_the_model(self):
        h, b = render(a_fleet(self.tmp, {"gpu": "amd", "model": TIEL + ":UD-Q4_K_S", "studio_context": 262144}))
        env, mode = b.files["kiwi/ai-model.env"]
        self.assertEqual(mode, 0o600)                       # the key: root only
        self.assertEqual(b.files["kiwi/ai-model.sh"][1], 0o700)
        lines = dict(x.split("=", 1) for x in env.splitlines() if x and not x.startswith("#"))
        self.assertEqual(lines["KIWI_AI_KEY"], KEY)
        self.assertEqual((lines["KIWI_AI_MODEL"], lines["KIWI_AI_MODEL_ID"], lines["KIWI_AI_QUANT"], lines["KIWI_AI_CONTEXT"]),
                         (TIEL + ":UD-Q4_K_S", TIEL, "UD-Q4_K_S", "262144"))
        self.assertRegex(lines["KIWI_AI_API"], r"^http://172\.\d+\.\d+\.\d+:8000$")     # the container on the stack network
        unit = b.units["kn-ai-model.service"]
        self.assertIn("ExecStart=/usr/bin/bash /home/user/docker/kiwi/ai-model.sh watch", unit)
        self.assertIn("After=kiwi-stack.service", unit)
        # (the key reaches curl on its input: it is on no command line of the script)
        self.assertNotIn(KEY, b.files["kiwi/ai-model.sh"][0])
        self.assertIn("-K -", b.files["kiwi/ai-model.sh"][0])
        # the store's key is the setting now, for kiwi-server's own calls too
        self.assertEqual(ai.api_key(h.fleet, h), KEY)
        script = os.path.join(self.tmp, "ai-model.sh")
        with open(script, "w") as f:
            f.write(b.files["kiwi/ai-model.sh"][0])
        self.assertEqual(subprocess.run(["bash", "-n", script]).returncode, 0)
        if shutil.which("shellcheck"):
            r = subprocess.run(["shellcheck", "-S", "warning", "-s", "bash", script], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_a_key_set_as_its_setting_wins_and_without_any_there_is_no_unit(self):
        _h, b = render(a_fleet(self.tmp, {"gpu": "amd", "studio_key": "key-typed-on-the-page-4567"}))
        env = b.files["kiwi/ai-model.env"][0]
        self.assertIn("KIWI_AI_KEY=key-typed-on-the-page-4567", env)
        self.assertIn("KIWI_AI_MODEL=''", env)              # no model chosen: it lists, and loads nothing
        self.assertIn("KIWI_AI_CONTEXT=131072", env)        # (ai.CONTEXT, as `ai load` has it)
        self.assertEqual(int(env.split("KIWI_AI_CONTEXT=")[1].split()[0]), ai.CONTEXT)
        other = tempfile.mkdtemp(prefix="kiwi-ai-")
        self.addCleanup(shutil.rmtree, other, True)
        _h, b = render(a_fleet(other, {"gpu": "amd", "model": TIEL}, key=False))
        self.assertNotIn("kiwi/ai-model.env", b.files)      # nothing it could ask Studio with
        self.assertNotIn("kn-ai-model.service", b.units)

    def test_a_model_is_named_as_the_machine_lists_it(self):
        for i, bad in enumerate(("tiel", "../etc/passwd:x", "a/b:c:d", "a b/c")):
            with self.assertRaises(KiwiError) as e:
                render(a_fleet(os.path.join(self.tmp, str(i)), {"gpu": "amd", "model": bad}))
            self.assertIn("ai.model", str(e.exception))
        with self.assertRaises(KiwiError) as e:
            render(a_fleet(os.path.join(self.tmp, "small"), {"gpu": "amd", "model": TIEL, "studio_context": 100}))
        self.assertIn("ai.studio_context", str(e.exception))

    def test_llama_cpp_loads_ai_model_at_its_start_and_the_first_without_it(self):
        models = ["ggml-org/gemma-3-4b-it-GGUF:Q4_K_M", "unsloth/Qwen3-8B-GGUF:UD-Q4_K_XL"]

        def ini(**more):
            tmp = tempfile.mkdtemp(prefix="kiwi-ai-")
            self.addCleanup(shutil.rmtree, tmp, True)
            _h, b = render(a_fleet(tmp, dict({"engine": "llama", "gpu": "vulkan", "models": models}, **more)))
            self.assertNotIn("kn-ai-model.service", b.units)        # llama.cpp loads it itself
            text = b.files["kn-ai/models.ini"][0]
            return [s.split("]")[0].lstrip("[") for s in text.split("\n[")[1:] if "load-on-startup = true" in s]
        self.assertEqual(ini(), [models[0]])
        self.assertEqual(ini(model=models[1]), [models[1]])
        with self.assertRaises(KiwiError) as e:
            ini(model="unsloth/Other-GGUF:Q4_K_M")
        self.assertIn("one of ai.models", str(e.exception))
        # the file is the one it was without ai.model (a changed file restarts the container)
        before = os.path.join(ROOT, "modules", "ai", "models.ini.j2")
        with open(before) as fh:
            self.assertIn("{% if m == (model or models[0]) %}", fh.read())


class Studio(http.server.ThreadingHTTPServer):
    """Unsloth Studio as it answered on 25 Nov 2026, on 127.0.0.1: a model with several quants is listed as its id and
    once more as id:QUANT for each; one is loaded at a time; the API key as a bearer token."""
    quants = {TIEL: ["UD-Q4_K_S", "UD-Q4_K_XL"], QWEN: ["UD-IQ3_S"]}

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Answer)
        self.loaded, self.loads, self.key, self.fail = None, [], KEY, None
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def models(self):
        data = []
        for repo, qs in self.quants.items():
            on = self.loaded if self.loaded and self.loaded[0] == repo else None
            row = lambda mid, q: dict({"id": mid, "object": "model", "quant": q, "loaded": bool(on and on[1] == q)},     # noqa: E731
                                      **({"context_length": on[2]} if on and on[1] == q else {}))
            data.append(row(repo, on[1] if on else qs[0]))
            data += [row("%s:%s" % (repo, q), q) for q in qs] if len(qs) > 1 else []
        return {"object": "list", "data": data}


class Answer(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, code, body):
        data = json.dumps(body, indent=1).encode()          # (with line breaks and spaces, as a server may write it)
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def allowed(self):
        if self.headers.get("Authorization") != "Bearer " + self.server.key:
            self.answer(401, {"detail": "Invalid API key"})
            return False
        return True

    def do_GET(self):
        if self.allowed():
            self.answer(200, self.server.models()) if self.path == "/v1/models" else self.answer(404, {"detail": "no"})

    def do_POST(self):
        if not self.allowed():
            return
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        self.server.loads.append(body)
        if self.server.fail:
            return self.answer(500, {"detail": self.server.fail})
        self.server.loaded = (body["model_path"], body.get("gguf_variant", ""), body["max_seq_length"])
        self.answer(200, {"status": "loaded", "context_length": body["max_seq_length"]})


@unittest.skipUnless(shutil.which("bash") and shutil.which("curl"), "bash and curl")
class TestTheMachineLoadsItAfterAStart(unittest.TestCase):
    """kiwi/ai-model.sh, as the render makes it, one round at a time against the stand-in: Studio started anew
    (`podman inspect`'s StartedAt) gets ai.model; one chosen on Studio's own page in between stays."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-ai-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        docker = os.path.join(self.tmp, "docker")
        _h, b = render(a_fleet(self.tmp, {"gpu": "amd", "model": TIEL + ":UD-Q4_K_S", "studio_context": 262144},
                               docker_dir=docker))
        os.makedirs(os.path.join(docker, "kiwi"))
        self.script = os.path.join(docker, "kiwi", "ai-model.sh")
        with open(self.script, "w") as f:
            f.write(b.files["kiwi/ai-model.sh"][0])
        self.studio = Studio()
        self.addCleanup(self.studio.server_close)
        self.addCleanup(self.studio.shutdown)
        self.env_file = os.path.join(docker, "kiwi", "ai-model.env")
        self.env = b.files["kiwi/ai-model.env"][0]
        self.write_env()
        self.bin, self.state = os.path.join(self.tmp, "bin"), os.path.join(self.tmp, "state")
        os.makedirs(self.bin)
        self.started = os.path.join(self.tmp, "started")
        with open(os.path.join(self.bin, "podman"), "w") as f:      # the container runtime: when kn-ai started, or nothing
            f.write("#!/bin/sh\n[ \"$1 $4\" = 'inspect kn-ai' ] && [ -s %s ] && cat %s\n" % (self.started, self.started))
        os.chmod(os.path.join(self.bin, "podman"), 0o755)
        self.start("2026-12-18T07:00:00Z")

    def write_env(self, **more):
        lines = [x for x in self.env.splitlines() if not x.startswith("KIWI_AI_API=") and x.split("=")[0] not in more]
        lines += ["KIWI_AI_API=http://127.0.0.1:%d" % self.studio.server_address[1]] + ["%s=%s" % kv for kv in more.items()]
        with open(self.env_file, "w") as f:
            f.write("\n".join(lines) + "\n")

    def start(self, when):
        with open(self.started, "w") as f:
            f.write(when)

    def once(self):
        r = subprocess.run(["bash", self.script, "once"], capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], KIWI_AI_STATE=self.state))
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def said(self):
        with open(os.path.join(self.state, "said")) as f:
            return f.read().split(" ", 2)

    def test_after_a_start_it_loads_ai_model_once_and_never_against_a_person(self):
        out = self.once()
        self.assertIn("loading %s:UD-Q4_K_S with 262144 tokens" % TIEL, out)
        # what kiwi-server's `ai load` asks for, to the letter
        self.assertEqual(self.studio.loads, [ai.load_body(TIEL, "UD-Q4_K_S", 262144)])
        self.assertEqual(self.said()[1], "loaded")
        self.assertIn("262144 tokens of context", self.said()[2])
        with open(os.path.join(self.state, "models.json")) as f:    # what it has, for the machine's report
            got = facts.ai_of(f.read(), " ".join(self.said()), 0)
        self.assertEqual([(e["id"], e["loaded"], e["quant"]) for e in got["models"]], [(TIEL, True, "UD-Q4_K_S"), (QWEN, False, "UD-IQ3_S")])
        self.once()
        self.assertEqual(len(self.studio.loads), 1)                 # loaded: not again
        self.studio.loaded = (QWEN, "UD-IQ3_S", 32768)               # a person chose another on Studio's page
        self.once()
        self.assertEqual(len(self.studio.loads), 1)                 # it stays
        self.studio.loaded = None
        self.start("2026-12-18T09:30:00Z")                         # Studio started anew: it has none
        self.once()
        self.assertEqual(len(self.studio.loads), 2)
        self.write_env(KIWI_AI_MODEL=QWEN + ":UD-IQ3_S", KIWI_AI_MODEL_ID=QWEN, KIWI_AI_QUANT="UD-IQ3_S")      # ai.model changed
        self.once()
        self.assertEqual(self.studio.loads[-1]["model_path"], QWEN)

    def test_one_loaded_already_is_kept_and_a_failed_load_is_said_once(self):
        self.studio.loaded = (TIEL, "UD-Q4_K_S", 131072)            # (Load on the page did it before the machine heard of it)
        self.once()
        self.assertEqual(self.studio.loads, [])
        self.assertEqual(self.said()[1], "loaded")
        self.studio.loaded, self.studio.fail = None, "out of memory on the card"
        self.start("2026-12-18T10:00:00Z")
        self.once()
        self.once()                                                 # not again and again: once per start
        self.assertEqual(len(self.studio.loads), 1)
        self.assertEqual(self.said()[1], "failed")
        self.assertIn("did not load (500: out of memory on the card)", self.said()[2])

    def test_a_refused_key_and_a_stopped_container(self):
        self.studio.key = "another-key-made-since"
        self.once()
        self.assertEqual(self.said()[1], "refused")
        self.assertFalse(os.path.exists(os.path.join(self.state, "models.json")))
        self.studio.key = KEY
        self.once()
        self.assertTrue(os.path.exists(os.path.join(self.state, "models.json")))
        self.start("")                                              # stopped: what it listed is gone
        self.once()
        self.assertFalse(os.path.exists(os.path.join(self.state, "models.json")))

    def test_the_machines_report_reads_what_the_script_writes(self):
        self.assertIn("/run/kiwi-server/ai/models.json", facts.PROBE)
        self.assertIn("/run/kiwi-server/ai/said", facts.PROBE)
        with open(self.script) as f:
            self.assertIn("state=${KIWI_AI_STATE:-/run/kiwi-server/ai}", f.read())


class TestTheReport(unittest.TestCase):
    def test_facts_take_the_models_and_what_the_load_did(self):
        listing = json.dumps(Studio.models(types.SimpleNamespace(quants=Studio.quants, loaded=(TIEL, "UD-Q4_K_XL", 65536))))
        got = facts.parse("now=1000\nai_models=%s\nai_said=900 failed %s did not load (500: no room)\n" % (listing, TIEL))["ai"]
        self.assertEqual([(e["id"], sorted(e["quants"]), e["quant"], e["loaded"], e["context"]) for e in got["models"]],
                         [(TIEL, ["UD-Q4_K_S", "UD-Q4_K_XL"], "UD-Q4_K_XL", True, 65536), (QWEN, ["UD-IQ3_S"], "UD-IQ3_S", False, None)])
        self.assertEqual(got["said"], {"age": 100, "ok": False, "what": "failed", "text": TIEL + " did not load (500: no room)"})
        odd = json.dumps({"data": [{"id": "../../etc/x", "loaded": True}, {"id": "a/b", "quant": "Q4 $(x)"}]})
        self.assertEqual([(e["id"], e["quants"]) for e in facts.parse("ai_models=%s\n" % odd)["ai"]["models"]], [("a/b", [])])
        self.assertEqual(facts.parse("ai_models=not json\n")["ai"], {"models": [], "listed": False, "said": None})
        self.assertNotIn("ai", facts.parse("now=1\n"))


def a_host(tmp, **settings):
    fleet = types.SimpleNamespace(dir=tmp, resolve_path=lambda p: os.path.join(tmp, p))
    return fleet, types.SimpleNamespace(name="lemonaide", hostname="lemonaide.home", modules=["ai"], role="node", fleet=fleet,
                                        module_settings={"ai": dict({"engine": "studio", "studio_context": 131072}, **settings)})


class TestTheSettingInKiwiServer(unittest.TestCase):
    """ai.py: the setting is the model `load` loads after a start, at its context; what --save keeps."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-ai-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def stand_in(self, loaded=None):
        studio = types.SimpleNamespace(quants=Studio.quants, loaded=loaded, loads=[])

        class Reply(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def call(fleet, host, path, body=None, timeout=300):
            if path == "/v1/models":
                return Reply(json.dumps(Studio.models(studio)).encode())
            if path == "/v1/status":
                on = studio.loaded
                return Reply(json.dumps({"active_model": on[0], "gguf_variant": on[1], "context_length": on[2],
                                         "disable_vision": True} if on else {}).encode())
            self.assertEqual(path, "/v1/load")
            studio.loads.append(body)
            studio.loaded = (body["model_path"], body.get("gguf_variant", ""), body["max_seq_length"])
            return Reply(json.dumps({"status": "loaded", "context_length": body["max_seq_length"]}).encode())
        return studio, call

    def test_the_setting_is_what_load_loads_after_a_start_and_save_keeps(self):
        fleet, h = a_host(self.tmp, model=QWEN + ":UD-IQ3_S", studio_context=65536)
        self.assertEqual(ai.setting(h), {"model": QWEN, "quant": "UD-IQ3_S", "context": 65536})
        self.assertEqual(ai.chosen(fleet, h), {"model": QWEN, "quant": "UD-IQ3_S", "context": 65536, "images": False})
        studio, call = self.stand_in()
        with mock.patch.object(ai, "_call", call):
            now = ai.ready(fleet, h, say=lambda *a: None)          # nothing named after a start: the setting's
            self.assertEqual(studio.loads[-1], ai.load_body(QWEN, "UD-IQ3_S", 65536))
            self.assertEqual(ai.save_values(h, now), {})            # it says so already
            now = ai.ready(fleet, h, TIEL + ":UD-Q4_K_XL", say=lambda *a: None)   # another, at the setting's context
            self.assertEqual(studio.loads[-1]["max_seq_length"], 65536)
            self.assertEqual(ai.save_values(h, now), {("node", "ai", "model"): TIEL + ":UD-Q4_K_XL"})
            now = ai.ready(fleet, h, TIEL + ":UD-Q4_K_S", context=262144, say=lambda *a: None)
            self.assertEqual(ai.save_values(h, now), {("node", "ai", "model"): TIEL + ":UD-Q4_K_S",
                                                      ("node", "ai", "studio_context"): 262144})
        # without a setting, as before: the record of the last load (ai/HOST.json)
        fleet, h = a_host(self.tmp)
        self.assertEqual(ai.setting(h), {})
        self.assertEqual(ai.chosen(fleet, h)["model"], TIEL)

    def test_llama_cpp_keeps_the_fleets_name_and_loads_ai_model_first(self):
        _fleet, h = a_host(self.tmp, engine="llama", models=["ggml-org/gemma-3-4b-it-GGUF:Q4_K_M", "unsloth/Qwen3-8B-GGUF:UD-Q4_K_XL"],
                           api_key="k")
        # llama.cpp lists the second as …:Q4_K_XL (ai.lean_id); the setting keeps the fleet's name
        now = {"model": "unsloth/Qwen3-8B-GGUF:Q4_K_XL", "quant": "", "context": 8192}
        self.assertEqual(ai.save_values(h, now), {("node", "ai", "model"): "unsloth/Qwen3-8B-GGUF:UD-Q4_K_XL"})
        self.assertEqual(ai.setting(h), {})

    def test_the_cli_saves_it_in_the_fleet_files_text_or_at_the_control_node(self):
        tmp = self.tmp
        path = os.path.join(tmp, "fleet.yaml")
        text = ("# my network\nhosts:\n  lemonaide:\n    role: node   # the AI box\n    node:\n"
                "      modules: [vpn-client, reverse-proxy, ai]\n      ai: { gpu: amd, listen: [lan, vpn] }\n")
        with open(path, "w") as f:
            f.write(text)
        fleet = types.SimpleNamespace(dir=tmp, path=path)
        _f, h = a_host(tmp)
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "", "KIWI_NO_FORWARD": "1"}):
            with contextlib.redirect_stdout(io.StringIO()):
                cli.save_ai_model(fleet, h, {("node", "ai", "model"): TIEL + ":UD-Q4_K_S", ("node", "ai", "studio_context"): 262144})
        with open(path) as f:
            got = f.read()
        self.assertIn("# my network", got)
        self.assertIn("role: node   # the AI box", got)                    # its comments stay
        self.assertEqual(yaml.safe_load(got)["hosts"]["lemonaide"]["node"]["ai"],
                         {"gpu": "amd", "listen": ["lan", "vpn"], "model": TIEL + ":UD-Q4_K_S", "studio_context": 262144})
        # with a control node: there, as its page saves settings
        sent = []
        with mock.patch.object(cli, "to_control_node", lambda d: True), \
                mock.patch("kiwiserver.controlsync.settings_api", lambda d, bodies: sent.extend(bodies) or {"error": ""}), \
                contextlib.redirect_stdout(io.StringIO()):
            cli.save_ai_model(fleet, h, {("node", "ai", "model"): QWEN + ":UD-IQ3_S"})
        self.assertEqual(sent, [{"host": "lemonaide", "values": {"node.ai.model": QWEN + ":UD-IQ3_S"}}])
        with open(path) as f:
            self.assertEqual(f.read(), got)                                  # nothing here

    def test_the_key_and_the_store(self):
        fleet, h = a_host(self.tmp)
        self.assertEqual(ai.api_key(fleet, h), "")
        os.makedirs(os.path.join(self.tmp, "secrets", "ai"))
        with open(ai.key_path(fleet, h), "w") as f:
            f.write(KEY + "\n")
        self.assertEqual(ai.api_key(fleet, h), KEY)
        cli.fill_ai(h)                                                       # (h.module_settings["ai"]["allow"] too)
        self.assertEqual(h.module_settings["ai"]["studio_key"], KEY)
        _f, own = a_host(self.tmp, studio_key="typed-on-the-page-0000")
        cli.fill_ai(own)
        self.assertEqual((own.module_settings["ai"]["studio_key"], ai.api_key(fleet, own)), ("typed-on-the-page-0000",) * 2)
        _f, lean = a_host(self.tmp, engine="llama", api_key="k")
        cli.fill_ai(lean)
        self.assertNotIn("studio_key", lean.module_settings["ai"])


class TestTheJob(unittest.TestCase):
    def test_the_control_nodes_job_loads_and_keeps_it(self):
        c = controlmod.Control.__new__(controlmod.Control)
        c.kiwi, c.fleet_path = ["kiwi-server"], "/run/kiwi/fleet.yaml"
        self.assertEqual(c.argv("ai-load", ["lemonaide"], TIEL + ":UD-Q4_K_S"),
                         ["kiwi-server", "ai", "load", "/run/kiwi/fleet.yaml", "lemonaide", TIEL + ":UD-Q4_K_S", "--save"])
        for hosts, at in ((["lemonaide"], ""), (["lemonaide"], "--context=1"), (["lemonaide"], "tiel; rm -rf /"), ([], TIEL),
                          (["a", "b"], TIEL)):
            with self.assertRaises(KiwiError):
                c.argv("ai-load", hosts, at)
        self.assertIn("ai-load", controlmod.CHANGES)          # in the audit log, with who
        self.assertEqual(timeline.VERBS["ai-load"], "Loaded a model on")
        self.assertEqual(timeline.KIND_OF["ai-load"], "change")


def ai_machine(**more):
    """A machine of the shared places (ui.machine) running Studio with its models listed."""
    listing = Studio.models(types.SimpleNamespace(quants=Studio.quants, loaded=(TIEL, "UD-Q4_K_S", 262144)))
    m = ui.machine("lemonaide", {"name": "lemonaide", "role": "node", "modules": ["vpn-client", "reverse-proxy", "ai"],
                                 "phase": "applied", "applied": 1,
                                 "ai": {"engine": "studio", "model": TIEL + ":UD-Q4_K_S", "context": 262144, "key": True, "models": []}},
                   {"host": "lemonaide", "ok": True, "state": "ok", "problems": [], "notes": [],
                    "facts": {"ai": facts.ai_of(json.dumps(listing), "")}}, last_seen=1)
    m.update(more)
    return m


class TestTheRow(unittest.TestCase):
    """Its Services tab: Local AI, a Model to choose and Load (one part for the page, Kiwi Server and Kiwi)."""

    def test_studios_models_to_choose_and_load(self):
        parts = ui.machine_services(ai_machine(), {})
        form = next(p for p in parts if p.get("key") == "ai-model")
        self.assertEqual((form["kind"], form["title"], form["do"], form["submit"]["label"]), ("form", "Local AI", "ai-load:lemonaide", "Load"))
        self.assertNotIn("where", form)                    # both sides draw it
        field = form["fields"][0]
        self.assertEqual((field["name"], field["label"], field["kind"], field["value"]), ("at", "Model", "choice", TIEL + ":UD-Q4_K_S"))
        self.assertEqual(field["options"], [(TIEL + ":UD-Q4_K_S", "Tiel-Coder-35B-A3B-GGUF-MTP UD-Q4_K_S · loaded"),
                                            (TIEL + ":UD-Q4_K_XL", "Tiel-Coder-35B-A3B-GGUF-MTP UD-Q4_K_XL"),
                                            (QWEN + ":UD-IQ3_S", "Qwen3-8B-GGUF UD-IQ3_S")])
        self.assertEqual(form["info"], "lemonaide loads it after every start. Load loads it now and keeps it.")

    def test_without_its_key_off_or_after_a_failed_load(self):
        m = ai_machine()
        m["ai"] = dict(m["ai"], key=False)
        row = next(p for p in ui.machine_services(m, {}) if p.get("key") == "ai-model")["rows"][0]
        self.assertEqual((row["title"], row["sub"], row["pills"]), ("Model", "Tiel-Coder-35B-A3B-GGUF-MTP UD-Q4_K_S", [("no API key", "warn")]))
        self.assertEqual(row["go"], "/hosts/lemonaide?tab=settings&section=mod:ai")
        off = ai_machine(ok=False, state="asleep")
        row = next(p for p in ui.machine_services(off, {}) if p.get("key") == "ai-model")["rows"][0]
        self.assertEqual(row["pills"], [("not running", "dim")])
        failed = ai_machine()
        failed["facts"]["ai"]["said"] = {"age": 5, "ok": False, "what": "failed", "text": TIEL + ":UD-Q4_K_S did not load (500: no room)"}
        note = ui.machine_services(failed, {})
        note = note[[p.get("key") for p in note].index("ai-model") + 1]
        self.assertEqual([(r["title"], r["sub"], r["info"]) for r in note["rows"]], [("Not loaded", "After its last start", "500: no room.")])
        failed["facts"]["ai"]["said"] = {"age": 5, "ok": False, "what": "refused", "text": "Studio refused its API key (ai.studio_key)"}
        notes = [p["text"] for p in ui.machine_services(failed, {}) if p["kind"] == "note"]
        self.assertEqual(notes, ["Studio refused its API key. Make a new one on its page."])
        self.assertEqual([p for p in ui.machine_services(ai_machine(ai=None), {}) if p.get("key") == "ai-model"], [])

    def test_llama_cpps_models_come_from_the_fleet(self):
        m = ai_machine(ai={"engine": "llama", "model": "", "context": None, "key": True,
                           "models": ["ggml-org/gemma-3-4b-it-GGUF:Q4_K_M", "unsloth/Qwen3-8B-GGUF:UD-Q4_K_XL"]})
        field = next(p for p in ui.machine_services(m, {}) if p.get("key") == "ai-model")["fields"][0]
        self.assertEqual(field["value"], "ggml-org/gemma-3-4b-it-GGUF:Q4_K_M")
        self.assertEqual([v for v, _l in field["options"]], ["ggml-org/gemma-3-4b-it-GGUF:Q4_K_M", "unsloth/Qwen3-8B-GGUF:UD-Q4_K_XL"])

    def test_the_page_draws_it_and_posts_the_job(self):
        class Ctx:
            tok, open_details = "", False

            @staticmethod
            def act(do, label=""):
                self.assertEqual(do, "ai-load:lemonaide")
                return {"post": "/run", "fields": {"action": "ai-load", "host": "lemonaide"}}

            @staticmethod
            def slot(name, part):
                return ""
        html = str(uihtml.draw([p for p in ui.machine_services(ai_machine(), {}) if p.get("key") == "ai-model"], Ctx()))
        self.assertIn('<form class="adw-form" method="post" action="/run"', html)
        self.assertIn('<input type="hidden" name="action" value="ai-load">', html)
        self.assertIn('<select class="adw-combo" name="at">', html)
        self.assertIn('<option value="%s:UD-Q4_K_S" selected>Tiel-Coder-35B-A3B-GGUF-MTP UD-Q4_K_S · loaded</option>' % TIEL, html)
        self.assertIn(">Load</button>", html)

    def test_the_list_says_what_the_row_needs_and_no_secret(self):
        h = types.SimpleNamespace(modules=["ai"], module_settings={"ai": {"engine": "studio", "model": TIEL, "studio_context": 131072,
                                                                          "studio_key": KEY, "studio_password": "pw"}})
        self.assertEqual(cli.ai_listed(h), {"engine": "studio", "model": TIEL, "context": 131072, "key": True, "models": []})
        self.assertNotIn(KEY, json.dumps(cli.ai_listed(h)))
        self.assertIsNone(cli.ai_listed(types.SimpleNamespace(modules=["cloud"], module_settings={})))


class TestThePage(unittest.TestCase):
    """The control page with the made-up network, guava on (KIWI_PREVIEW_AI): its Services tab offers the models its
    Studio has, Load starts the control node's job, and Kiwi Server and the page know the same `do`."""

    def test_both_sides_know_load(self):
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui")) as fh:
            app = fh.read()
        self.assertIn('"ai-load": lambda typed: self.ai_load(host, typed)', app)
        self.assertIn('return (["control", "run", self.doc.path, "ai-load", args[3], "--at", args[4]]', app)    # the node does it
        with open(os.path.join(ROOT, "lib", "kiwiserver", "web.py")) as fh:
            page = fh.read()
        self.assertIn('if verb == "ai-load":', page[page.index("    def page_act(net"):page.index("    class PageCtx")])

    def test_activity_names_the_machine_and_keeps_the_model(self):
        model = "ai: %s:UD-Q4_K_S" % TIEL
        start = {"what": "ai-load", "job": "1", "hosts": ["guava"], "part": model}
        end = {"what": "ai-load", "job": "1", "hosts": ["guava"], "result": "ok"}
        for state, log, title in (("running", [start], "Loading"), ("ok", [start], "Loaded"), ("ok", [end, start], "Loaded")):
            items = timeline.merge(jobs=[{"id": "1", "action": "ai-load", "state": state}], log=log)
            self.assertEqual([(i["what"], i["hosts"]) for i in items], [(title + " a model on · " + model, ["guava"])])
            rows = [r for p in ui.audit_log(items)["parts"] if p["kind"] == "group" for r in p["rows"] if r.get("go") == "/jobs/1"]
            self.assertEqual([r["title"] for r in rows], [title + " a model on guava"])
            self.assertIn(model[4:], rows[0]["sub"] + rows[0]["info"])

    def test_guavas_services_tab_and_its_load(self):
        import re
        import time
        import test_kiwiserver as t
        if not (t._have_web() and t.have("age") and t.have("age-keygen")):
            self.skipTest("fastapi, uvicorn or age not installed")
        import madeup
        with mock.patch.dict(os.environ, KIWI_PREVIEW_AI="1"):
            listed, said = madeup.answers()
        self.enterContext(mock.patch.dict(os.environ, KIWI_UI="shared"))
        case = t.TestWeb("test_the_page_changes_its_password_and_replaces_the_keys")
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.addCleanup(case.tearDown)
        case.ask("/login", {"password": case.PW})
        case.wait_look()                            # the look the login starts is over before the stand-in answers
        stand_in = os.path.join(case.tmp, "stand-in.py")
        with open(stand_in, "w") as fh:
            fh.write("import sys\nwhat = sys.argv[1] if len(sys.argv) > 1 else ''\n"
                     "print(%r if what == 'list' else %r if what == 'status' else 'ran ' + ' '.join(sys.argv[1:]))\n"
                     % (json.dumps(listed), json.dumps(said)))
        case.c.kiwi = [sys.executable, stand_in]
        case.c.refresh_status()
        status, body = case.ask("/hosts/guava?tab=services")
        self.assertEqual(status, 200)
        group = body[body.index('<section class="adw-group" id="ai-model">'):]
        group = group[:group.index("</section>")]
        self.assertIn('<input type="hidden" name="action" value="ai-load"><input type="hidden" name="host" value="guava">', group)
        model = madeup.AI_MODELS[0][0] + ":" + madeup.AI_MODELS[0][1][0]
        self.assertIn('<option value="%s" selected>Tiel-Coder-35B-A3B-GGUF-MTP UD-Q4_K_S · loaded</option>' % model, group)
        self.assertEqual(group.count("<option "), 4)            # each quant of each model
        self.assertIn(">Load</button>", group)
        tok = re.search(r'name="csrf" value="([^"]+)"', group).group(1)
        other = madeup.AI_MODELS[1][0] + ":" + madeup.AI_MODELS[1][1][0]
        # Activity can read the job's end with only its first audit line.
        writing, go = threading.Event(), threading.Event()
        audit = case.c.audit

        def slow(user, what, **more):
            if what == "ai-load" and more.get("result"):
                writing.set()
                go.wait()
            audit(user, what, **more)

        case.c.audit = slow
        self.addCleanup(go.set)
        code, where = case.ask("/run", {"action": "ai-load", "host": "guava", "at": other, "csrf": tok})
        self.assertEqual(code, 303)
        jid = where.rsplit("/", 1)[-1]
        self.assertTrue(writing.wait(60))
        self.assertEqual(case.c.job(jid)["state"], "ok")
        self.assertIn("ran ai load %s guava %s --save" % (case.c.fleet_path, other), case.c.log(jid)[0])
        body = case.ask("/activity")[1]
        self.assertIn("Loaded a model on guava", body)
        self.assertIn(other, body)
        go.set()
        # a name that is not a model's: no job
        code, where = case.ask("/run", {"action": "ai-load", "host": "guava", "at": "x; reboot", "csrf": tok})
        self.assertEqual(code, 303)
        self.assertNotIn("/jobs/", where)
        self.assertIn("Which model?", case.ask(where)[1])


if __name__ == "__main__":
    unittest.main()
