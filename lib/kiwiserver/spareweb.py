"""The page of a spare control node (spare.py): one screen, whose spare it is and how old its network data is.

An app of its own, not the control page's: nothing of that runs here, no timer, no job, no login. Whatever asks this
machine for the control page gets 421, "not the control node": a machine agent then asks at its next address."""
import ipaddress
import os
import time

import jinja2
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import VERSION, spare, util, web

SCREEN = """{% extends "base.html" %}{% block title %}Spare control node · Kiwi{% endblock %}{% block main %}
<h1>Spare control node</h1><p class="muted">{{ "of " + s.control if s.control else "Waiting for the control node" }}</p>
{% if s.wrong %}<div class="banner bad">Its network data cannot be used: {{ s.wrong }}. It is sent again within a minute while the control node runs.</div>{% endif %}
<div class="card"><table>
<tr><td>Control node</td><td>{{ s.control or "none yet" }}</td></tr>
<tr><td>Last heard</td><td class="{{ "warn" if s.old else "" }}">{{ s.heard }}</td></tr>
<tr><td>Network data</td><td>{% if s.wrong %}<span class="bad">not usable</span>{% elif s.at %}as of {{ s.when }}{% else %}none yet{% endif %}</td></tr>
</table></div>
{% if s.url %}<p class="muted">The control page: <a href="{{ s.url }}">{{ s.url }}</a></p>{% endif %}{% endblock %}"""


def state(fleet_dir, now=None):
    """What the screen and GET /api/spare say."""
    now = time.time() if now is None else now
    got = spare.received(fleet_dir) or {}
    at = got.get("at") or 0
    return {"spare": True, "machine": os.environ.get("KIWI_CONTROL_HOST") or "", "control": got.get("control") or "",
            "url": got.get("url") or "", "at": at, "heard": spare.heard(at, now), "old": not at or now - at > spare.OLD,
            "when": util.at(at, "%d %b %H:%M", util.zone_named(got.get("timezone"))) if at else "", "wrong": got.get("wrong") or "",
            "ready": bool(got) and not got.get("wrong")}


def make_app(fleet_dir, clock=time.time):
    env = jinja2.Environment(loader=jinja2.DictLoader(dict(web.TEMPLATES, **{"spare.html": SCREEN})), autoescape=True)
    env.globals.update(nav=None, navitems=web.NAV, brand_name="", brand_accent="", version=VERSION, alone=True)
    app = FastAPI(title="Kiwi spare control node", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None)
    lans = [ipaddress.ip_network(n, strict=False) for n in os.environ.get("KIWI_CONTROLLER_LANS", "").split()]

    def from_lan(request):
        try:
            ip = ipaddress.ip_address((request.client.host if request.client else "") or "")
        except ValueError:
            return False
        return any(ip in n for n in lans)

    @app.middleware("http")
    async def lan(request: Request, call_next):
        """The page itself on the VPN only, as the control page (web.make_app, lan_token_only)."""
        if from_lan(request) and request.url.path not in ("/healthz", "/api/spare", "/api/v1/spare"):
            return JSONResponse({"error": "not the control node" if request.url.path.startswith("/api/") else "on the VPN only"},
                                status_code=421 if request.url.path.startswith("/api/") else 403)
        return await call_next(request)

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "version": VERSION, "spare": True}

    @app.get("/")
    def screen():
        return HTMLResponse(env.get_template("spare.html").render(s=state(fleet_dir, clock())), headers={"Cache-Control": "no-store"})

    @app.get("/api/spare")
    @app.get("/api/v1/spare")
    def api_spare():
        return state(fleet_dir, clock())

    @app.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "DELETE"])
    def not_here(path: str, request: Request):
        if request.method == "GET" and not path.startswith("api/"):
            return RedirectResponse("/", status_code=303)
        return JSONResponse({"error": "this is the spare control node: not in charge"}, status_code=421)
    return app


def serve(fleet_dir, listen="127.0.0.1:8740"):
    import uvicorn
    host, port = listen.rsplit(":", 1)
    uvicorn.run(make_app(fleet_dir), host=host.strip("[]"), port=int(port), log_level="warning", proxy_headers=True,
                forwarded_allow_ips=util.forwarded_allow(), timeout_graceful_shutdown=web.STOP_WAIT)
