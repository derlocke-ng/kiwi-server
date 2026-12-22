"""The page of a spare control node (spare.py): whose spare it is, how old its network data is, and Take over.

An app of its own, not the control page's: nothing of that runs here, no timer, no job, no login. Whatever asks this
machine for the control page gets 421, "not the control node": a machine agent then asks at its next address."""
import hmac
import ipaddress
import os
import secrets as pysecrets
import time
import urllib.parse

import jinja2
from fastapi import FastAPI, Form, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import VERSION, charge as chargemod, spare, takeover, util, web
from .util import KiwiError

SCREEN = """{% extends "base.html" %}{% block title %}Spare control node · Kiwi{% endblock %}{% block main %}
{% if s.taking %}<meta http-equiv="refresh" content="3">{% endif %}
<h1>Spare control node</h1><p class="muted">{{ "of " + s.control if s.control else "Waiting for the control node" }}</p>
{% if s.taking %}<div class="banner warn">Taking over: {{ s.step or "starting" }}…</div>
{% elif s.error %}<div class="banner bad">{{ s.error }}</div>{% endif %}
{% if s.wrong %}<div class="banner bad">Its network data cannot be used: {{ s.wrong }}. It is sent again within a minute while the control node runs.</div>{% endif %}
<div class="card"><table>
<tr><td>Control node</td><td>{{ s.control or "none yet" }}</td></tr>
<tr><td>Last heard</td><td class="{{ "warn" if s.old else "" }}">{{ s.heard }}</td></tr>
<tr><td>Network data</td><td>{% if s.wrong %}<span class="bad">not usable</span>{% elif s.at %}as of {{ s.when }}{% else %}none yet{% endif %}</td></tr>
{% if s.unsent %}<tr><td>Changes never sent</td><td>{{ s.unsent_words }}</td></tr>{% endif %}
</table></div>
{% if s.url %}<p class="muted">The control page: <a href="{{ s.url }}">{{ s.url }}</a></p>{% endif %}
{% if s.ready and not s.taking %}<form method="post" action="/take" class="card"><h2>Take over</h2>
<p>This machine becomes the control node. If {{ s.control }} answers, it hands over its newest data first and becomes the spare.</p>
<input type="hidden" name="csrf" value="{{ csrf }}"><label for="pw">Control page's password</label><input id="pw" type="password" name="password" autocomplete="current-password" required>
{% if s.busy %}<label><input type="checkbox" name="anyway" value="1"> Take over without its newest changes</label>{% endif %}
<p><button class="primary">Take over</button></p></form>{% endif %}{% endblock %}"""


def state(fleet_dir, now=None, taker=None):
    """What the screen and GET /api/spare say."""
    now = time.time() if now is None else now
    got = spare.received(fleet_dir) or {}
    charge, zone = chargemod.read(fleet_dir), util.zone_named(got.get("timezone"))
    at, left = got.get("at") or 0, takeover.unsent(fleet_dir)
    # (just replaced: nothing came from the one that took over yet, and its name is in the charge)
    control = got.get("control") or (charge["name"] if charge["number"] else "")
    return dict({"spare": True, "machine": os.environ.get("KIWI_CONTROL_HOST") or "", "control": control,
                 "url": got.get("url") or "", "at": at, "heard": spare.heard(at, now), "old": not at or now - at > spare.OLD,
                 "when": util.at(at, "%d %b %H:%M", zone) if at else "", "wrong": got.get("wrong") or "",
                 "ready": bool(got) and not got.get("wrong"), "unsent": left,
                 "unsent_words": ", ".join(util.at(t, "%d %b %H:%M", zone) for t in left[:5])},
                **(taker.state() if taker else {"taking": False, "step": "", "error": "", "busy": ""}))


def make_app(fleet_path, clock=time.time, taker=None):
    fleet_dir = os.path.dirname(os.path.abspath(fleet_path))
    taker = taker or takeover.Taker(fleet_path, os.environ.get("KIWI_CONTROL_HOST") or "control", clock=clock)
    env = jinja2.Environment(loader=jinja2.DictLoader(dict(web.TEMPLATES, **{"spare.html": SCREEN})), autoescape=True)
    env.globals.update(nav=None, navitems=web.NAV, brand_name="", brand_accent="", version=VERSION, alone=True)
    app = FastAPI(title="Kiwi spare control node", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None)
    csrf = pysecrets.token_hex(16)          # in this page's form: another page cannot read it
    lans = [ipaddress.ip_network(n, strict=False) for n in os.environ.get("KIWI_CONTROLLER_LANS", "").split()]

    def from_lan(request):
        try:
            ip = ipaddress.ip_address((request.client.host if request.client else "") or "")
        except ValueError:
            return False
        return any(ip in n for n in lans)

    @app.middleware("http")
    async def lan(request: Request, call_next):
        """The page and its password on the VPN only, as the control page (web.make_app, lan_token_only)."""
        path = request.url.path.replace("/api/v1/", "/api/", 1)
        if from_lan(request) and not (request.method == "GET" and path in ("/healthz", "/api/spare", "/api/charge")):
            taking = path in ("/api/spare/take", "/take") or not path.startswith("/api/")
            return JSONResponse({"error": "on the VPN only" if taking else "not the control node"}, status_code=403 if taking else 421)
        return await call_next(request)

    @app.middleware("http")
    async def own_page_only(request: Request, call_next):
        """What changes something comes from this page, or from a program (web.make_app, own_pages_only)."""
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            came = urllib.parse.urlsplit(request.headers.get("origin") or "").hostname
            here = urllib.parse.urlsplit("//" + (request.headers.get("host") or "")).hostname
            if request.headers.get("sec-fetch-site") in ("cross-site", "same-site") or (came and came != here):
                return JSONResponse({"error": "from this page only"}, status_code=403)
        return await call_next(request)

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "version": VERSION, "spare": True}

    def screen_of(more=None, status=200):
        return HTMLResponse(env.get_template("spare.html").render(csrf=csrf, s=dict(state(fleet_dir, clock(), taker), **(more or {}))),
                            status_code=status, headers={"Cache-Control": "no-store"})

    @app.get("/")
    def screen():
        return screen_of()

    @app.get("/api/spare")
    @app.get("/api/v1/spare")
    def api_spare():
        return state(fleet_dir, clock(), taker)

    @app.get("/api/charge")
    @app.get("/api/v1/charge")
    def api_charge():
        """Public: {role, number, name, acts, unsent}, for the control node, which asks each minute (charge.ask)."""
        charge = chargemod.read(fleet_dir)
        return {"role": charge["role"], "number": charge["number"], "name": charge["name"], "acts": False, "unsent": takeover.unsent(fleet_dir)}

    def take(request, password, anyway):
        taker.start(password, (request.client.host if request.client else "") or "?", anyway)

    CODES = {"wrong-password": 403, "too-many-tries": 429, "taking-over": 409}

    def code(e):
        return next((status for name, status in CODES.items() if util.named(e, name)), 409)

    @app.post("/take")
    async def take_page(request: Request, password: str = Form(""), anyway: str = Form(""), token: str = Form("", alias="csrf")):
        if not hmac.compare_digest(token.encode(), csrf.encode()):      # (or this page was opened before it started anew)
            return screen_of({"error": "Enter the password again: this page was out of date"}, 403)
        try:
            await run_in_threadpool(take, request, password, bool(anyway))
        except KiwiError as e:
            return screen_of({"error": str(e)[:1].upper() + str(e)[1:]}, code(e))
        return RedirectResponse("/", status_code=303)

    @app.post("/api/spare/take")
    @app.post("/api/v1/spare/take")
    async def api_take(request: Request):
        """{password, anyway}: this spare becomes the control node. 202, then GET /api/spare says each step (`taking`, `step`,
        `error`) until the control page answers here. 403 a wrong password, 429 too many, 409 it cannot, 415 not sent as JSON."""
        if (request.headers.get("content-type") or "").partition(";")[0].strip().lower() != "application/json":
            return JSONResponse({"error": "Content-Type: application/json"}, status_code=415)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict) or not isinstance(body.get("password"), str):
            return JSONResponse({"error": "a JSON object: {password, anyway}"}, status_code=400)
        try:
            await run_in_threadpool(take, request, body["password"], body.get("anyway") is True)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=code(e))
        return JSONResponse({"taking": True}, status_code=202)

    @app.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "DELETE"])
    def not_here(path: str, request: Request):
        if request.method == "GET" and not path.startswith("api/"):
            return RedirectResponse("/", status_code=303)
        return JSONResponse({"error": "this is the spare control node: not in charge"}, status_code=421)
    return app


def serve(fleet_path, listen="127.0.0.1:8740"):
    import uvicorn
    host, port = listen.rsplit(":", 1)
    uvicorn.run(make_app(fleet_path), host=host.strip("[]"), port=int(port), log_level="warning", proxy_headers=True,
                forwarded_allow_ips=util.forwarded_allow(), timeout_graceful_shutdown=web.STOP_WAIT)
