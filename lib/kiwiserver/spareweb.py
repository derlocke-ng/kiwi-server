"""The page of a spare control node (spare.py): whose spare it is, how old its network data is, and Take over.

An app of its own, not the control page's: nothing of that runs here, no timer, no job, no login. An agent that asks this
machine for the control node gets 421 and asks at its next address; a person's program gets who is in charge, and where
(charge.refusal)."""
import base64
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

from . import VERSION, bodylimit, charge as chargemod, spare, storeopen, takeover, util, web
from .util import KiwiError

SCREEN = """{% extends "base.html" %}{% block title %}Spare control node · Kiwi{% endblock %}{% block main %}
{% if s.taking %}<meta http-equiv="refresh" content="3">{% endif %}
<h1>Spare control node</h1><p class="muted">{{ "of " + s.control if s.control else "Waiting for the control node" }}</p>
{% if s.taking %}<div class="banner warn">Taking over: {{ s.step or "starting" }}…</div>
{% elif s.error %}<div class="banner bad">{{ s.error }}</div>{% endif %}
{% if s.wrong %}<div class="banner bad">Its network data cannot be used: {{ s.wrong }}.{% if not s.newer %} It is sent again within a minute while the control node runs.{% endif %}</div>{% endif %}
<div class="card"><table>
<tr><td>Control node</td><td>{{ s.control or "none yet" }}</td></tr>
<tr><td>Last heard</td><td class="{{ "warn" if s.old else "" }}">{{ s.heard }}</td></tr>
{% if s.release %}<tr><td>Kiwi Server</td><td class="warn">{{ s.release }}</td></tr>{% endif %}
<tr><td>Network data</td><td>{% if s.wrong %}<span class="bad">not usable</span>{% elif s.at %}as of {{ s.when }}{% else %}none yet{% endif %}</td></tr>
{% if s.unsent %}<tr><td>Changes never sent</td><td>{{ s.unsent_words }}</td></tr>{% endif %}
</table></div>
{% if s.url %}<p class="muted">The control page: <a href="{{ s.url }}">{{ s.url }}</a></p>{% endif %}
{% if s.ready and not s.taking %}<form method="post" action="/take" class="card"><h2>Take over</h2>
<p>This machine becomes the control node. If {{ s.control }} answers, it hands over its newest data first and becomes the spare.</p>
<input type="hidden" name="csrf" value="{{ csrf }}">{% if s.accounts %}<label for="rk">Recovery key</label><input id="rk" type="password" name="recovery" autocomplete="off" spellcheck="false" required>
<p class="muted">Without it: Kiwi Server on an admin's own computer, <em>Controllers</em>, <em>Take over</em>.</p>
{% else %}<label for="pw">Network password</label><input id="pw" type="password" name="password" autocomplete="current-password" required>{% endif %}
{% if s.busy %}<label><input type="checkbox" name="anyway" value="1"> Take over without its newest changes</label>{% endif %}
<p><button class="primary">Take over</button></p></form>{% endif %}{% endblock %}"""


def pages(fleet_dir):
    """(the control page's address, this page's): as the control node said last, or as this machine noted them while it was
    the control node."""
    word, noted = spare.about(fleet_dir), chargemod.pages(fleet_dir)
    return str(word.get("url") or "") or noted[0], str(word.get("page") or "") or noted[1]


def in_charge(fleet_dir):
    """The control node's machine, "" while this one never heard of one."""
    charge = chargemod.read(fleet_dir)
    # (just replaced: nothing came from the one that took over yet, and its name is in the charge)
    return charge["name"] if charge["number"] else str(spare.about(fleet_dir).get("control") or "")


def by_accounts(got):
    """Is the network data here (spare.received) one whose admins have accounts? No password opens that: the recovery key or an admin's device."""
    return bool(got and got.get("dir")) and os.path.isfile(os.path.join(got["dir"], storeopen.FILE))


def state(fleet_dir, now=None, taker=None):
    """What the screen says."""
    now = time.time() if now is None else now
    got = spare.received(fleet_dir) or {}
    zone = util.zone_named(got.get("timezone"))
    at, left = got.get("at") or 0, takeover.unsent(fleet_dir)
    return dict({"control": got.get("control") or in_charge(fleet_dir), "url": got.get("url") or "", "at": at, "heard": spare.heard(at, now),
                 "old": not at or now - at > spare.OLD,
                 "when": util.at(at, "%d %b %H:%M", zone) if at else "", "wrong": got.get("wrong") or "", "newer": bool(got.get("newer")),
                 "ready": bool(got) and not got.get("wrong"), "accounts": by_accounts(got), "unsent": left, "release": spare.behind(VERSION, got.get("release")),
                 "unsent_words": ", ".join(util.at(t, "%d %b %H:%M", zone) for t in left[:5])},
                **(taker.state() if taker else {"taking": False, "step": "", "error": "", "busy": ""}))


def make_app(fleet_path, clock=time.time, taker=None):
    fleet_dir = os.path.dirname(os.path.abspath(fleet_path))
    taker = taker or takeover.Taker(fleet_path, os.environ.get("KIWI_CONTROL_HOST") or "control", clock=clock)
    env = jinja2.Environment(loader=jinja2.DictLoader(dict(web.TEMPLATES, **{"spare.html": SCREEN})), autoescape=True)
    env.globals.update(nav=None, navitems=web.NAV, brand_name="", brand_accent="", version=VERSION, alone=True)
    app = FastAPI(title="Kiwi spare control node", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(bodylimit.BodyLimit)
    csrf = pysecrets.token_hex(16)          # in this page's form: another page cannot read it
    ticket = [""]                           # who started a takeover over the API asks with it how that goes
    lans = [ipaddress.ip_network(n, strict=False) for n in os.environ.get("KIWI_CONTROLLER_LANS", "").split()]

    def plain(request):
        return request.url.path.replace("/api/v1/", "/api/", 1)

    def from_lan(request):
        try:
            ip = ipaddress.ip_address(util.client_address(request))
        except ValueError:
            return False
        return any(ip in n for n in lans)

    @app.middleware("http")
    async def lan(request: Request, call_next):
        """The page and its password on the VPN only, as the control page (web.make_app, lan_token_only)."""
        path = plain(request)
        if from_lan(request) and path != "/healthz" and (path in ("/api/spare/take", "/api/spare/hello") or not path.startswith("/api/")):
            return JSONResponse({"error": "on the VPN only"}, status_code=403)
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

    def program(request):
        """Shows a token or asks for JSON (web.py, in_charge_only): no browser."""
        return "authorization" in request.headers or web.wants_json(request)

    def refused(request):
        return JSONResponse(chargemod.refusal(in_charge(fleet_dir), pages(fleet_dir), request.headers.get("host")), status_code=409)

    def screen_of(more=None, status=200):
        return HTMLResponse(env.get_template("spare.html").render(csrf=csrf, s=dict(state(fleet_dir, clock(), taker), **(more or {}))),
                            status_code=status, headers={"Cache-Control": "no-store"})

    @app.get("/")
    def screen(request: Request):
        return refused(request) if program(request) else screen_of()     # (Kiwi reads its first page here)

    @app.get("/api/spare")
    @app.get("/api/v1/spare")
    def api_spare(request: Request):
        """Without a login, as nothing here could check one: {spare: true, name, copy_at}, this machine and when its copy of
        the network data is from (null: it has none it could take over with); `accounts`: true where the recovery key or an admin's
        device takes over, and no password. With the ticket that POST /api/spare/take
        gave: how that goes too, {taking, step, error, busy}."""
        got = spare.received(fleet_dir) or {}
        out = {"spare": True, "name": os.environ.get("KIWI_CONTROL_HOST") or "", "copy_at": None if got.get("wrong") else got.get("at") or None,
               **({"accounts": True} if by_accounts(got) else {})}
        asks = (request.headers.get("authorization") or "").encode()
        if ticket[0] and hmac.compare_digest(asks, b"Bearer " + ticket[0].encode()):
            out.update(taker.state())
        return JSONResponse(out, headers={"Cache-Control": "no-store"})

    @app.get("/api/charge")
    @app.get("/api/v1/charge")
    def api_charge(request: Request):
        """Public: {role, number, name, acts, unsent, url, version, taking}, for the control node, which asks each minute
        (charge.ask). `url`: where the control node's page is. `taking`: a takeover runs here; a control node that handed over
        and waits starts again once it is false (takeover.SOON)."""
        charge = chargemod.read(fleet_dir)
        return chargemod.with_url({"role": charge["role"], "number": charge["number"], "name": charge["name"], "acts": False,
                                   "unsent": takeover.unsent(fleet_dir), "version": VERSION, "taking": taker.state()["taking"]},
                                  chargemod.other(pages(fleet_dir), request.headers.get("host")))

    def take(request, password, anyway):
        taker.start(password, util.client_address(request), anyway)

    CODES = {"wrong-password": 403, "too-many-tries": 429, "taking-over": 409}

    def code(e):
        return next((status for name, status in CODES.items() if util.named(e, name)), 409)

    @app.post("/take")
    async def take_page(request: Request, password: str = Form(""), recovery: str = Form(""), anyway: str = Form(""),
                        token: str = Form("", alias="csrf")):
        if not hmac.compare_digest(token.encode(), csrf.encode()):      # (or this page was opened before it started anew)
            return screen_of({"error": "Enter it again: this page was out of date"}, 403)
        try:
            if await run_in_threadpool(lambda: by_accounts(spare.received(fleet_dir))):
                await run_in_threadpool(taker.start, address=util.client_address(request), anyway=bool(anyway), recovery=recovery)
            else:
                await run_in_threadpool(take, request, password, bool(anyway))
        except KiwiError as e:
            return screen_of({"error": str(e)[:1].upper() + str(e)[1:]}, code(e))
        return RedirectResponse("/", status_code=303)

    def bearer(request):
        auth = request.headers.get("authorization") or ""
        return auth[7:] if auth.startswith("Bearer ") else ""

    hellos = []

    @app.post("/api/spare/hello")
    @app.post("/api/v1/spare/hello")
    async def api_hello(request: Request):
        try:
            body = await request.json()
        except ValueError:
            body = None
        if len(hellos) >= 4:            # (each one runs age, and nobody has proved anything yet)
            return JSONResponse({"error": "too many at once: try again"}, status_code=429, headers={"Retry-After": "2"})
        hellos.append(1)
        try:
            challenge = await run_in_threadpool(taker.challenge, body.get("name")) if isinstance(body, dict) else None
        finally:
            hellos.pop()
        if not challenge:
            return JSONResponse({"error": "unknown"}, status_code=404)
        return {"challenge": base64.b64encode(challenge).decode()}

    @app.get("/api/spare/take")
    @app.get("/api/v1/spare/take")
    def api_blob(request: Request):
        blob = taker.blob(bearer(request))
        if not blob:
            return JSONResponse({"error": "This device cannot take over."}, status_code=403)
        return JSONResponse(blob, headers={"Cache-Control": "no-store"})

    @app.post("/api/spare/take")
    @app.post("/api/v1/spare/take")
    async def api_take(request: Request):
        """{password, anyway}: this spare becomes the control node. 202 {taking, url, ticket}: `url` is where its page answers
        now, and GET /api/spare with the ticket (Authorization: Bearer) says each step (`taking`, `step`, `error`) until
        the control page answers here. 403 a wrong password, 429 too many, 409 it cannot, 415 not sent as JSON."""
        if (request.headers.get("content-type") or "").partition(";")[0].strip().lower() != "application/json":
            return JSONResponse({"error": "Content-Type: application/json"}, status_code=415)
        try:
            body = await request.json()
        except ValueError:
            body = None
        body = body if isinstance(body, dict) else {}
        anyway = body.get("anyway") is True
        if not isinstance(body.get("password"), str):
            if not await run_in_threadpool(lambda: by_accounts(spare.received(fleet_dir))):
                return JSONResponse({"error": "a JSON object: {password, anyway}"}, status_code=400)
        try:
            if isinstance(body.get("password"), str):
                await run_in_threadpool(take, request, body["password"], anyway)
            elif isinstance(body.get("recovery"), str):
                await run_in_threadpool(taker.start, address=util.client_address(request), anyway=anyway, recovery=body["recovery"])
            elif "gen" in body and "key" in body:
                await run_in_threadpool(taker.start, address=util.client_address(request), anyway=anyway,
                                        token=bearer(request), gen=body["gen"], key=body["key"])
            else:
                return JSONResponse({"error": "a JSON object: {password, anyway}"}, status_code=400)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=code(e))
        ticket[0] = pysecrets.token_urlsafe(32)
        return JSONResponse(chargemod.with_url({"taking": True, "ticket": ticket[0]}, pages(fleet_dir)[1]), status_code=202, headers={"Cache-Control": "no-store"})

    @app.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"])
    def not_here(path: str, request: Request):
        if chargemod.AGENTS.fullmatch(plain(request)):
            return JSONResponse({"error": "this is the spare control node: not in charge"}, status_code=421)
        if request.method == "GET" and not path.startswith(("api/", "scim/")) and not program(request):
            return RedirectResponse("/", status_code=303)
        return refused(request)
    app.add_middleware(bodylimit.HostReadable)          # (the last one added is asked first)
    return app


def serve(fleet_path, listen="127.0.0.1:8740"):
    import uvicorn
    host, port = listen.rsplit(":", 1)
    uvicorn.run(make_app(fleet_path), host=host.strip("[]"), port=int(port), log_level="warning", proxy_headers=True,
                forwarded_allow_ips=util.forwarded_allow(), timeout_graceful_shutdown=web.STOP_WAIT)
