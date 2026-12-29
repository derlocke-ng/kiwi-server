"""What first-run setup, the registry and the website answer over HTTP."""
import contextlib
import http.client
import io
import json
import os
import shutil
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from unittest import mock

from test_control_name import Net
from test_kiwiserver import _have_web, serve_app, write
from kiwiserver import publicpages, site, sources
from kiwiserver.util import KiwiError


class Pictures(unittest.TestCase):
    def test_picture_text(self):
        text = 'Tom & "Jerry" <here> &amp;'
        parser = HTMLParser()
        with mock.patch.object(parser, "handle_starttag") as start:
            parser.feed(site.inline("![%s](assets/one.png)" % text))
        self.assertEqual(start.call_args.args, ("img", [("src", "/assets/one.png"), ("alt", text), ("loading", "lazy")]))

    def test_numbers_in_the_page(self):
        self.assertEqual(site.markdown("\x0099\x00 [Home](home) \x000\x00"), '<p>99 <a href="/home">Home</a> 0</p>')


@unittest.skipUnless(_have_web(), "needs fastapi")
class Host(unittest.TestCase):
    def test_an_address_nobody_can_read_reaches_no_page(self):
        """Some versions of Python and Starlette raise at the first look at the request's address: 500 on GitHub, 28 Dec 2026."""
        import asyncio
        from kiwiserver import bodylimit
        for host, status in ((b"[bad]", 400), (b"[::1", 400), (b"[fe80::1]:8741", 200), (b"example.org", 200), (b"", 200)):
            sent = []

            async def page(scope, receive, send):
                await send({"type": "http.response.start", "status": 200, "headers": []})

            async def send(m):
                sent.append(m)
            with self.subTest(host):
                scope = {"type": "http", "method": "GET", "path": "/", "headers": [(b"host", host)] if host else []}
                asyncio.run(bodylimit.HostReadable(page)(scope, None, send))
                self.assertEqual(sent[0]["status"], status)


class Checkout(unittest.TestCase):
    def test_another_fetch_finished_first(self):
        import tempfile
        ready = threading.Barrier(2)
        commit = "a" * 40

        def git(command, *args, cwd):
            if command == "init":
                os.mkdir(os.path.join(cwd, ".git"))
            if command == "rev-parse":
                write(os.path.join(cwd, "site.yaml"), "name: Welcome")
                ready.wait(5)        # both have fetched before either can put the folder in place
                return commit
        with tempfile.TemporaryDirectory() as cache, mock.patch.object(sources, "_git", git), ThreadPoolExecutor(2) as workers:
            both = [workers.submit(site.fetch, "https://example.org/site.git", commit, cache) for _ in range(2)]
            self.assertEqual([x.result()["name"] for x in both], ["Welcome", "Welcome"])
            self.assertEqual(len(os.listdir(cache)), 1)


def get(port, host, path):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request("GET", path, headers={"Host": host})
        with conn.getresponse() as r:
            return r.status, r.headers, r.read()
    finally:
        conn.close()


@unittest.skipUnless(_have_web(), "fastapi or uvicorn not installed")
class Pages(Net):
    def test_first_run_redirect(self):
        from kiwiserver import web
        _, port = serve_app(self, web.redirect_app(8743), log_level="error")
        for host, there in (("desk.local", "desk.local"), ("desk.local:8740", "desk.local:8743"),
                            ("192.0.2.1", "192.0.2.1"), ("[::1]", "[::1]"), ("[2001:db8::1]:8740", "[2001:db8::1]:8743")):
            with self.subTest(host):
                code, headers, _ = get(port, host, "/setup")
                self.assertEqual((code, headers.get("Location")), (308, "https://%s/setup" % there))
        for host in ("one/two", "one@two", "one:bad", "one:65536", "[bad]", "one,two"):
            with self.subTest(host):
                code, headers, _ = get(port, host, "/setup")
                self.assertEqual((code, headers.get("Location")), (400, None))

    def public(self, pinned=False):
        from kiwiserver import web
        c = publicpages.PublicControl(self.tmp)
        self.addCleanup(shutil.rmtree, c.run, True)
        with mock.patch.dict(os.environ, KIWI_SITE_HOST="example.org", KIWI_SITE_CDN="cdn.example.org",
                             KIWI_SITE_DIR="" if pinned else self.tmp, KIWI_SITE_REPO="https://example.org/site.git", KIWI_SITE_COMMIT="a" * 40):
            return serve_app(self, web.make_app(c), log_level="error")[1]

    def test_sign_up_on_the_website(self):
        port = self.public()
        write(os.path.join(self.tmp, "info.json"), '{"domain":"kiwi"}')
        for join, shown in (("https://id.example.org/join", "https://id.example.org/join"), ("https://id.node.kiwi/join", ""),
                            ("https://id.node.kiwi:8443/join", ""), ("https://kiwi/join", ""), ("https://ID.node.KIWI./join", ""),
                            ("https://id.akiwi/join", "https://id.akiwi/join"), ("join", ""), ("", "")):
            write(os.path.join(self.tmp, "health.json"), json.dumps({"join": join}))
            for path in ("/api/registry", "/.well-known/kiwi"):
                with self.subTest(join=join, path=path):
                    self.assertEqual(json.loads(get(port, "example.org", path)[2])["join"], shown)

    def test_strangers_are_not_told_the_control_page(self):
        """The public answer, on the control node and in the container for the Internet, by each way it has."""
        from kiwiserver import control, web
        port = self.public()
        for host, path in (("example.org", "/api/registry"), ("example.org", "/.well-known/kiwi"), ("desk.local", "/api/registry/public")):
            with self.subTest(host=host, path=path):
                code, _headers, body = get(port, host, path)
                self.assertEqual(code, 200)
                self.assertNotIn("control", json.loads(body))
        write(os.path.join(self.tmp, "fleet.yaml"), "hosts: {}\n")
        c = control.Control(os.path.join(self.tmp, "fleet.yaml"), run_dir=os.path.join(self.tmp, "run"))
        with mock.patch.object(c, "pages", return_value=("https://control.node.kiwi", "")):
            inside = serve_app(self, web.make_app(c), log_level="error")[1]
            self.assertEqual(json.loads(get(inside, "status.node.kiwi", "/api/registry")[2])["control"], "https://control.node.kiwi/")
            self.assertNotIn(b"control.node.kiwi", get(inside, "status.node.kiwi", "/api/registry/public")[2])

    def test_registry_before_the_first_status_check(self):
        port = self.public()
        path = "/api/registry/public"
        self.assertEqual(json.loads(get(port, "desk.local:8741", path)[2])["status"], "https://desk.local:8741/")
        for host, url in (("desk.local:bad", path), ("example.org:bad", "/api/registry"), ("[bad]", path)):
            with self.subTest(host):
                self.assertEqual(get(port, host, url)[0], 400)

    def test_svg(self):
        port = self.public()
        write(os.path.join(self.tmp, "site.yaml"), "{}")
        write(os.path.join(self.tmp, "assets", "map.svg"), "<svg/>")
        for host in ("example.org", "cdn.example.org"):
            with self.subTest(host):
                code, headers, body = get(port, host, "/assets/map.svg?v=abc")
                self.assertEqual((code, headers["Content-Type"], body), (200, "image/svg+xml", b"<svg/>"))
                self.assertIn("immutable", headers["Cache-Control"])
                self.assertIn("sandbox", headers.get("Content-Security-Policy", "").split("; "))

    def test_two_first_visitors(self):
        port = self.public(pinned=True)
        write(os.path.join(self.tmp, "site.yaml"), "{}")
        write(os.path.join(self.tmp, "pages", "home.md"), "# Welcome")
        started, again = threading.Event(), threading.Event()

        def checkout(*args):
            if started.is_set():
                again.set()
                raise FileExistsError("already fetched")
            started.set()
            again.wait(1)
            return self.tmp
        with mock.patch.object(site.sources, "checkout", checkout), ThreadPoolExecutor(2) as visitors:
            first = visitors.submit(get, port, "example.org", "/")
            self.assertTrue(started.wait(5))
            second = visitors.submit(get, port, "example.org", "/")
            for reply in (first, second):
                self.assertTrue(b"<h1>Welcome</h1>" in reply.result()[2])
            self.assertFalse(again.is_set())

    def test_who_waited_for_a_fetch_that_failed_does_not_wait_for_the_next(self):
        port, asked, go = self.public(pinned=True), [], threading.Event()

        def checkout(*args):
            asked.append(1)
            go.wait(5)
            raise KiwiError("no way there")
        with mock.patch.object(site.sources, "checkout", checkout), ThreadPoolExecutor(3) as visitors, \
                contextlib.redirect_stderr(io.StringIO()):
            all_three = [visitors.submit(get, port, "example.org", "/") for _ in range(3)]
            for _ in range(100):
                if asked:
                    break
                time.sleep(.05)
            go.set()
            self.assertEqual({r.result()[0] for r in all_three}, {200})        # (the status page, until the site can be had)
        self.assertEqual(len(asked), 1)
