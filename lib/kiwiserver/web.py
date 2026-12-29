"""`kiwi-server serve`: the control node's pages and API (design/control-plane.md). FastAPI
with Jinja templates and a few lines of JavaScript for a job's live log: no build toolchain.
Meant behind the reverse proxy on the mesh (the control module). Control.network_mode()
determines how admins sign in and how the encrypted store opens.
"""
import asyncio
import base64
import contextlib
import functools
import hashlib
import http.client
import json
import math
import ipaddress
import os
import re
import secrets as pysecrets
import subprocess
import threading
import time
import urllib.parse
import weakref

import jinja2
import markupsafe
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from starlette.requests import ClientDisconnect
from starlette.routing import Match

from . import targets as systems
from . import addflow, addone, adminlogin, adopt, freshlogin
from .access import DeviceError
from . import areas as areasmod
from .areas import ICONS, NAV
from . import rotate as rotatemod, selfupdate, ui as uimod, uihtml, unlockset as unlocksetmod
from . import VERSION, charge as chargemod, credreset, datadisk, emergencylogin, firmware as firmwaremod, form as formmod, health as healthmod, install as installmod, logins as loginsmod, machtable, joinlogin, pagelock, partstandby, play as playmod, providers as providersmod, site as sitemod, timeline, util, wgconf
from . import facts, may as maymod, openbackup, scim as scimmod, store as storemod, storeopen, thin, titles as titlesmod, windows as windowsmod
from .control import ACTIONS, ASKS, HOST, HOSTS_MOST, MANY, MIN_PASSWORD, MODULE, PERSON, SAID_PERSON, Control, not_taken

controlmod_job = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")      # a job's id, as Control.start makes it
from .util import KiwiError

COOKIE = "kiwi_session"
COPY_MAX = 64 * 1024 * 1024         # a copy of a network is a few hundred KB; an upload larger than this is refused
RESTORE_SEND_MAX = 180              # seconds it may take to arrive: COPY_MAX over a slow LAN (3 Mbit/s), with room
DESKTOP_WAIT = 10                   # desktops in an office often all ask from one address (their curl gives up after 20)
DESKTOP_QUEUE = 200                 # as many wait at once: more are told to come back
DESKTOP_BODY = 15                   # seconds for a report to arrive: a computer that went to sleep in the middle holds no place
HELLO_WAIT = 10                     # seconds a controller's hello waits for its turn before it is told to come back


class Hellos:
    """The hellos that are answered now, here and on the spare control node. An `age` of its own each time, for anyone on the
    controllers' network: a few at a time for one address, and not more of them than leave threads for the pages. One too many waits for
    its turn: Kiwi up to 0.1.340 took any refusal here for "this phone is not known, join again"."""

    def __init__(self):
        self.now, self.waiting = {}, 0      # address -> its hellos being answered now

    async def turn(self, who):
        """Wait for one. False: too many for too long."""
        until = time.monotonic() + HELLO_WAIT
        while self.now.get(who, 0) >= 4 or sum(self.now.values()) >= 12:
            if time.monotonic() > until or self.waiting >= 200:
                return False
            self.waiting += 1
            try:
                await asyncio.sleep(0.1)
            finally:
                self.waiting -= 1
        return True

    @contextlib.contextmanager
    def going(self, who):
        self.now[who] = self.now.get(who, 0) + 1
        try:
            yield
        finally:
            self.now[who] -= 1
            if not self.now[who]:
                del self.now[who]

    @staticmethod
    def refused():
        return JSONResponse({"error": "too many at once: try again"}, status_code=429, headers={"Retry-After": "2"})
RESTORE_HELD_LONG = 5               # an upload that held the one place this long and then broke off locks its address out

# the kiwi icon (data/icons), inline: the pages answer under many names, a path of its own might not pass
FAVICON = '<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMjggMTI4Ij48Y2lyY2xlIGN4PSI2NCIgY3k9IjY0IiByPSI1OCIgZmlsbD0iIzhCNjEwMCIvPjxjaXJjbGUgY3g9IjY0IiBjeT0iNjQiIHI9IjUxIiBmaWxsPSIjRTdCNjQzIi8+PGcgZmlsbD0iIzQ3MkQwMCI+PGVsbGlwc2UgY3g9IjY0IiBjeT0iMzMiIHJ4PSI0IiByeT0iNS42Ii8+PGVsbGlwc2UgY3g9IjkwLjgiIGN5PSI0OC41IiByeD0iNCIgcnk9IjUuNiIgdHJhbnNmb3JtPSJyb3RhdGUoNjAgOTAuOCA0OC41KSIvPjxlbGxpcHNlIGN4PSI5MC44IiBjeT0iNzkuNSIgcng9IjQiIHJ5PSI1LjYiIHRyYW5zZm9ybT0icm90YXRlKDEyMCA5MC44IDc5LjUpIi8+PGVsbGlwc2UgY3g9IjY0IiBjeT0iOTUiIHJ4PSI0IiByeT0iNS42Ii8+PGVsbGlwc2UgY3g9IjM3LjIiIGN5PSI3OS41IiByeD0iNCIgcnk9IjUuNiIgdHJhbnNmb3JtPSJyb3RhdGUoNjAgMzcuMiA3OS41KSIvPjxlbGxpcHNlIGN4PSIzNy4yIiBjeT0iNDguNSIgcng9IjQiIHJ5PSI1LjYiIHRyYW5zZm9ybT0icm90YXRlKDEyMCAzNy4yIDQ4LjUpIi8+PC9nPjxjaXJjbGUgY3g9IjY0IiBjeT0iNjQiIHI9IjIxIiBmaWxsPSIjRkVGNERGIi8+PGcgdHJhbnNmb3JtPSJ0cmFuc2xhdGUoNjQgNjQpIHNjYWxlKDAuOTUpIHRyYW5zbGF0ZSgtNjQgLTY0KSI+PHBhdGggZD0iTTU2IDU0LjVINzJhMiAyIDAgMCAxIDIgMnYzYTIgMiAwIDAgMS0yIDJINTZhMiAyIDAgMCAxLTItMnYtM2EyIDIgMCAwIDEgMi0yWk01NiA2Ni41SDcyYTIgMiAwIDAgMSAyIDJ2M2EyIDIgMCAwIDEtMiAySDU2YTIgMiAwIDAgMS0yLTJ2LTNhMiAyIDAgMCAxIDItMloiIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzQ3MkQwMCIgc3Ryb2tlLXdpZHRoPSIzLjYiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCIvPjwvZz48L3N2Zz4=">'

# Pushed changes (docs/design/ui.md, step 5): a page that shows the network's state follows
# /api/v1/events and takes its new content when the mark there moves, without a reload. Someone who
# has typed, ticked, opened or clicked something on it keeps the page as it is and gets a line
# that says so instead. A hidden tab lets go of its stream (a browser keeps only six per address).
LIVE = """<script>(function () {
  var meta = document.querySelector('meta[name="kiwi-mark"]'), es = null, touched = false, typed = false;
  if (!window.EventSource || !window.fetch || !window.DOMParser) return;
  var mark = meta ? meta.content : "";              /* (a page without a mark stays as it is; it hears of a restart) */
  function main() { return document.querySelector("main"); }
  /* what a person does (not "toggle": an open <details> sends one by itself as the page loads) */
  ["input", "change", "click", "keydown"].forEach(function (t) {
    document.addEventListener(t, function (e) {
      var m = main(); if (m && m.contains(e.target) && !(t === "click" && e.target.closest("a"))) { touched = true; if (t === "input" || t === "change") typed = true; }
    }, true);
  });
  function say() {
    if (document.getElementById("kiwi-changed")) return;
    var b = document.createElement("div"); b.id = "kiwi-changed"; b.className = "banner";
    b.innerHTML = 'Something changed meanwhile. <a href="">Show it</a>';
    main().insertBefore(b, main().firstChild);
  }
  var inflight = false, again = false, last = 0;
  function take() {                                  /* at most one fetch every four seconds */
    if (touched) return say();
    var wait = 4000 - (Date.now() - last);
    if (inflight || wait > 0) {
      if (!again) { again = true; setTimeout(function () { again = false; take(); }, Math.max(wait, 500)); }
      return;
    }
    inflight = true; last = Date.now();
    var u = new URL(location.href); u.searchParams.set("auto", "1");
    fetch(u, {cache: "no-store", credentials: "same-origin", redirect: "manual"}).then(function (r) {
      if (r.status !== 200) throw 0; return r.text();
    }).then(function (t) {
      var d = new DOMParser().parseFromString(t, "text/html"), nm = d.querySelector('meta[name="kiwi-mark"]');
      if (!nm) { stop(); return; }                  /* the login ended: the page stays as it is */
      if (touched) return say();
      [["main"], ["aside.side"], ["header.top"], ["header.hb"]].forEach(function (p) {   /* a popup menu open there stays open */
        var n = d.querySelector(p[0]), o = document.querySelector(p[0]); if (n && o && !o.querySelector("details.pm[open]")) o.innerHTML = n.innerHTML;
      });
      main().querySelectorAll("script").forEach(function (old) {
        var x = document.createElement("script"); x.textContent = old.textContent; old.replaceWith(x);
      });
      mark = nm.content;
    }).catch(function () {}).then(function () { inflight = false; });
  }
  function stop() { if (es) { es.close(); es = null; } clearInterval(asks); asks = 0; missed = 0; }
  /* this node goes down on purpose: said before it goes, by whom, and kept while it is away; the page loads again when it is
     back (the owner, 19 Dec 2026: "it is off because we restarted it ... I want that properly") */
  var planned = null, asks = 0, missed = 0, since = 0, reopened = 0;
  function goes(say, back) {
    var b = document.getElementById("kiwi-down");
    if (!say || window.kiwiAway) { if (b) b.remove(); return; }      /* (a job's own page counts by itself) */
    if (!b) { b = document.createElement("div"); b.id = "kiwi-down"; b.className = "banner"; b.setAttribute("role", "status"); document.body.appendChild(b); }
    var t = document.createElement("strong"), l = document.createElement("span"), a = document.createElement("a");
    t.textContent = say.title; l.textContent = say.line + (say.back && meta && !typed ? " This page loads again when it is back." : ""); a.textContent = "Reload"; a.href = "";
    b.replaceChildren(t, l); if (back) b.append(a);
  }
  function hm(d) {      /* in the network's time zone, as every other time here */
    try { return d.toLocaleTimeString("en-GB", {hour: "2-digit", minute: "2-digit", timeZone: document.documentElement.dataset.zone}); }
    catch (x) { return d.toTimeString().slice(0, 5); }
  }
  function ask() {
    fetch("/healthz", {cache: "no-store"}).then(function (r) { if (!r.ok) throw 0; }).then(function () {
      if (missed) {                                 /* it was away: what it says now, but nothing typed here is lost */
        clearInterval(asks); asks = 0; missed = 0;
        /* a page without a mark is the answer to a form: it may show something once (a token, a code), so it stays */
        if (typed || !meta) goes({title: "The control node is back", line: typed ? "What you typed here is not saved." : "What this page shows may be shown only once."}, true);
        else kiwiReload();
      } else if (!planned || planned.quiet) {       /* only the stream ended */
        clearInterval(asks); asks = 0;
        if (es && es.readyState === 2) { es = null; if (!reopened++) start(); else if (!touched && meta) kiwiReload(); }   /* (or the login) */
      }
    }).catch(function () {
      if (!missed++) since = new Date();
      if (planned) { if (planned.quiet) goes(planned); }
      else if (missed === 3) goes({title: "The control node does not answer", line: "Since " + hm(since) +
        ". Check its power, its network and your VPN."});
    });
  }
  function away() { if (!asks) asks = setInterval(ask, 4000); }
  /* a machine that waits for its unlock: a browser notification, once per wait (backlog 74); the stream stays open in a
     tab in the background while notifications are allowed, and what changed is fetched when it is shown again */
  var later = false, N = window.Notification;
  function allowed() { return N && N.permission === "granted"; }
  function waits(list) {
    var seen = {}, before = {};
    try { before = JSON.parse(localStorage.getItem("kiwi-waits") || "{}"); } catch (x) {}
    (list || []).forEach(function (w) {
      var k = w.name + ":" + w.since; seen[k] = 1;
      if (!before[k] && allowed()) {
        var n = new N(w.name + " waits for unlock", {body: "Tap to unlock.", tag: k});
        n.onclick = function () { window.focus(); location.href = "/hosts/" + encodeURIComponent(w.name); };
      }
    });
    try { localStorage.setItem("kiwi-waits", JSON.stringify(seen)); } catch (x) {}
  }
  function start() {
    if (es) return;
    es = new EventSource("/api/v1/events");
    es.addEventListener("change", function (e) { if (!meta) return; var m = JSON.parse(e.data).mark; if (m !== mark) { mark = m; if (document.hidden) later = true; else take(); } });
    es.addEventListener("waiting", function (e) { waits(JSON.parse(e.data).waiting); });
    es.addEventListener("gone", stop);
    es.onopen = function () { if (planned && planned.quiet) planned = null; };        /* (a new stream says it again, if it still holds) */
    es.addEventListener("down", function (e) {
      planned = JSON.parse(e.data).say; if (planned && !planned.quiet) { goes(planned); away(); } else if (!missed) goes(null);
    });
    es.onerror = function () { if (planned && !planned.quiet) missed = missed || 1; away(); };
  }
  document.addEventListener("visibilitychange", function () {
    if (document.hidden) { if (!allowed() && !asks) stop(); } else { start(); if (later) { later = false; take(); } }
  });
  /* asked once per browser, at the first click (a browser asks only after one) */
  document.addEventListener("click", function () {
    if (N && N.permission === "default" && !localStorage.getItem("kiwi-asked")) { localStorage.setItem("kiwi-asked", "1"); N.requestPermission(); }
  }, {once: true});
  addEventListener("kiwi-locked", stop);
  addEventListener("kiwi-unlocked", function () { if (!document.hidden) start(); });
  if (!document.hidden) start();
})();</script>"""

# a popup menu (details.pm): placed where its button is (a table's scrolling would cut it off), the others closed,
# closed by a click outside or Escape; a link to a fold (#rebuild, #remove, #link) opens it
MENUS_JS = """<script>(function(){
var phone=matchMedia('(max-width:760px)');
function place(d){var p=d.querySelector(':scope>.pop'),s=d.querySelector(':scope>summary');if(!p||!s)return;
if(phone.matches&&document.querySelector('.adw-shell')){p.style.position=p.style.left=p.style.top=p.style.right='';return}var r=s.getBoundingClientRect();
p.style.position='fixed';p.style.right='auto';var w=p.offsetWidth,l=d.classList.contains('start')?r.left:r.right-w;
p.style.left=Math.max(8,Math.min(l,innerWidth-w-8))+'px';var h=p.offsetHeight,t=r.bottom+6;if(t+h>innerHeight-8&&r.top-6-h>8)t=r.top-6-h;p.style.top=t+'px'}
function all(){document.querySelectorAll('details.pm[open]').forEach(place)}
var kb=false;addEventListener('pointerdown',function(){kb=false},true);
function items(d){return [].filter.call(d.querySelectorAll('.pop .mi'),function(x){return x.offsetParent!==null&&x.tagName!='SPAN'})}
document.addEventListener('toggle',function(e){var d=e.target;if(!d.matches)return;if(d.matches('details.pm')&&d.open){
document.querySelectorAll('details.pm[open]').forEach(function(x){if(x!==d&&!x.contains(d))x.open=false});place(d);if(kb){var f=items(d)[0];if(f)f.focus()}}else if(d.matches('details.sub'))all()},true);
document.addEventListener('click',function(e){document.querySelectorAll('details.pm[open]').forEach(function(d){if(!d.contains(e.target))d.open=false})});
/* the keyboard as in Kiwi Server's menus: Escape closes and gives the focus back to the button, the arrows go through the entries */
document.addEventListener('keydown',function(e){kb=true;var open=[].slice.call(document.querySelectorAll('details.pm[open]'));
if(e.key=='Escape'){if(!open.length){document.querySelectorAll('nav.bar details[open]').forEach(function(d){d.open=false});return}
var s=open[0].querySelector(':scope>summary');open.forEach(function(d){d.open=false});if(s)s.focus();return}
if(open.length&&['ArrowDown','ArrowUp','Home','End'].indexOf(e.key)>=0){var xs=items(open[open.length-1]);if(!xs.length)return;e.preventDefault();
var i=xs.indexOf(document.activeElement),n=xs.length;i=e.key=='Home'?0:e.key=='End'?n-1:e.key=='ArrowDown'?(i+1)%n:(i<=0?n-1:i-1);xs[i].focus()}});
addEventListener('scroll',all,true);addEventListener('resize',all);addEventListener('load',all);all();
function hash(){var e=location.hash&&document.getElementById(location.hash.slice(1));if(!e)return;
for(var p=e;p;p=p.parentElement){if(p.tagName=='DETAILS')p.open=true;if(p.id=='adw-side'&&phone.matches)window.adwSide(true)}
e.scrollIntoView()}
addEventListener('hashchange',hash);hash()})()</script>"""

# the header bar works as Kiwi Server's (the owner, 8 Dec 2026: "the webui should look and work like an app and not
# like a website"): its line shows once the page is scrolled under it; back goes the way one came when one came from
# the place above (the browser's history keeps where that page was scrolled to), else to that place; Alt+Left goes
# back as well, to the place above when there is no page of this control page to go back to. Without JavaScript the
# back button is a plain link to the place above.
APP_JS = """<script>(function(){var d=document,h=d.documentElement;
function sc(){h.classList.toggle('scrolled',scrollY>2)}addEventListener('scroll',sc,{passive:true});sc();
function ours(u){try{return new URL(u,location.href).origin==location.origin}catch(e){return false}}
function came(a){if(!d.referrer||!ours(d.referrer))return false;var r=new URL(d.referrer),t=new URL(a.href,location.href);return r.pathname==t.pathname&&r.search==t.search}
d.addEventListener('click',function(e){var a=e.target.closest&&e.target.closest('a[data-back]');
if(a&&!e.defaultPrevented&&!e.button&&!e.ctrlKey&&!e.metaKey&&!e.shiftKey&&!e.altKey&&history.length>1&&came(a)){e.preventDefault();history.back()}});
d.addEventListener('keydown',function(e){if(!e.altKey||e.key!='ArrowLeft'||e.ctrlKey||e.metaKey||e.shiftKey)return;
var a=d.querySelector('header.hb a[data-back]');if(a&&!(history.length>1&&d.referrer&&ours(d.referrer))){e.preventDefault();location.href=a.href}})})()</script>"""

# the sidebar stays where it was scrolled to, from one page to the next (before it is drawn, so it does not jump)
SIDE_JS = """<script>(function(){var s=document.querySelector('aside.side');if(!s)return;try{var y=+sessionStorage.getItem('kiwi-side');if(y)s.scrollTop=y}catch(e){}
addEventListener('pagehide',function(){try{sessionStorage.setItem('kiwi-side',s.scrollTop)}catch(e){}})})()</script>"""

BASE = """{% set hb = bar if bar is defined else {} %}{% set hbn = namespace(title=hb.title or "") %}{% if not hbn.title and nav %}{% for href, label, pic, group in navitems if href == nav %}{% set hbn.title = label %}{% endfor %}{% endif %}
{%- set hb_on = bar is defined or (nav and not open_frame) -%}
<!doctype html><html lang="en"{% if zone %} data-zone="{{ zone }}"{% endif %}><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
{% if live %}<meta name="kiwi-mark" content="{{ mark }}">{% endif %}
<title>{% block title %}{% if hb_on and hbn.title %}{{ hbn.title }} · {% endif %}Kiwi{% endblock %}</title>
""" + FAVICON + """
<script>function kiwiReload(){if(window.kiwiLock&&kiwiLock.on)return;var u=new URL(location.href);u.searchParams.set("auto","1");location.replace(u)}
(function(){var t=document.cookie.match(/(?:^|; )kiwi_theme=(light|dark)/);if(t)document.documentElement.dataset.theme=t[1]})()</script>
""" + pagelock.IN_HEAD + """<style>
/* libadwaita's named colours (1.6 and later), light and dark, as Kiwi Server shows them: one product (the owner, 8 Dec 2026) */
:root{color-scheme:light;--bg:#fafafb;--fg:rgb(0 0 6/80%);--card:#fff;--side:#ebebed;--line:rgb(0 0 6/7%);--line2:rgb(0 0 6/15%);--muted:rgb(0 0 6/45%);
--accent:#0461be;--accentbg:#3584e4;--onaccent:#fff;--fed:#7a4fd0;--tint:rgb(53 132 228/12%);--hover:rgb(0 0 6/4%);--btn:rgb(0 0 6/8%);--btnh:rgb(0 0 6/12%);--off:#9a9a9e;
--ok:#007c3d;--warn:#905400;--bad:#c30000;--okfill:#2ec27e;--warnfill:#e5a50a;--badfill:#e01b24;
--okbg:rgb(46 194 126/16%);--warnbg:rgb(229 165 10/18%);--badbg:rgb(224 27 36/12%);
--shade:0 0 0 1px rgb(0 0 6/3%),0 1px 3px 1px rgb(0 0 6/7%),0 2px 6px 2px rgb(0 0 6/3%)}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){color-scheme:dark;--bg:#222226;--fg:#fff;--card:#343437;--side:#2e2e32;--line:rgb(0 0 6/36%);--line2:rgb(255 255 255/15%);--muted:rgb(255 255 255/55%);
--accent:#81d0ff;--accentbg:#3584e4;--onaccent:#fff;--fed:#a98bf0;--tint:rgb(53 132 228/22%);--hover:rgb(255 255 255/5%);--btn:rgb(255 255 255/10%);--btnh:rgb(255 255 255/15%);--off:#77767b;
--ok:#78e9ab;--warn:#ffc252;--bad:#ff938c;--okfill:#26a269;--warnfill:#cd9309;--badfill:#c01c28;
--okbg:rgb(38 162 105/22%);--warnbg:rgb(205 147 9/22%);--badbg:rgb(192 28 40/25%);
--shade:0 0 0 1px rgb(0 0 6/9%),0 1px 3px 1px rgb(0 0 6/12%),0 2px 6px 2px rgb(0 0 6/6%)}}
:root[data-theme=dark]{color-scheme:dark;--bg:#222226;--fg:#fff;--card:#343437;--side:#2e2e32;--line:rgb(0 0 6/36%);--line2:rgb(255 255 255/15%);--muted:rgb(255 255 255/55%);
--accent:#81d0ff;--accentbg:#3584e4;--onaccent:#fff;--fed:#a98bf0;--tint:rgb(53 132 228/22%);--hover:rgb(255 255 255/5%);--btn:rgb(255 255 255/10%);--btnh:rgb(255 255 255/15%);--off:#77767b;
--ok:#78e9ab;--warn:#ffc252;--bad:#ff938c;--okfill:#26a269;--warnfill:#cd9309;--badfill:#c01c28;
--okbg:rgb(38 162 105/22%);--warnbg:rgb(205 147 9/22%);--badbg:rgb(192 28 40/25%);
--shade:0 0 0 1px rgb(0 0 6/9%),0 1px 3px 1px rgb(0 0 6/12%),0 2px 6px 2px rgb(0 0 6/6%)}
{% if brand_accent %}:root{--accent:{{ brand_accent }};--accentbg:{{ brand_accent }}}{% endif %}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:11pt/1.45 'Adwaita Sans',Cantarell,Inter,system-ui,-apple-system,'Segoe UI',sans-serif;-webkit-font-smoothing:antialiased}
main{max-width:860px;margin:0 auto;padding:12px 16px 48px}
.shell{display:grid;grid-template-columns:236px minmax(0,1fr);min-height:100vh}
.shell main{max-width:1180px;width:100%;padding:10px 32px 64px}
html{scroll-padding-top:60px}@media (min-width:861px){html{scrollbar-gutter:stable}}
header.hb{position:sticky;top:0;z-index:6;display:grid;grid-template-columns:1fr minmax(0,auto) 1fr;align-items:center;gap:8px;min-height:52px;
padding:7px 12px;background:var(--bg);transition:box-shadow .15s}html.scrolled header.hb{box-shadow:0 1px 0 var(--line),0 3px 10px rgba(0,0,0,.05)}
.hb-s,.hb-e{display:flex;align-items:center;gap:4px;min-width:0}.hb-e{justify-content:flex-end}header.hb form{display:inline-flex;margin:0}
.hb-t{display:flex;flex-direction:column;align-items:center;min-width:0;line-height:1.25;text-align:center}.hb-h{display:flex;align-items:center;max-width:100%;min-width:0}
header.hb h1{margin:0;font-size:.98rem;font-weight:700;letter-spacing:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.hb-t small{display:block;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--muted);font-size:.78rem}
.ib{display:inline-flex;align-items:center;justify-content:center;flex:none;width:36px;height:36px;padding:0;border:0;border-radius:8px;background:none;color:var(--fg);cursor:pointer}
.ib:hover{background:var(--hover);border-color:transparent}.ib .ico{width:19px;height:19px}header.hb details.pm>summary{width:36px;height:36px}header.hb details.pm>summary .ico{width:19px;height:19px}
details.pm>summary:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
.lead{display:flex;flex-wrap:wrap;align-items:center;gap:4px 10px;margin:8px 0 6px;color:var(--muted);font-size:.92rem}
@view-transition{navigation:auto}
.side{view-transition-name:side}header.hb{view-transition-name:hb}.top{view-transition-name:top}nav.bar{view-transition-name:bar}
::view-transition-group(root),::view-transition-old(root),::view-transition-new(root),::view-transition-group(hb),::view-transition-old(hb),::view-transition-new(hb){animation-duration:.12s}
::view-transition-group(side),::view-transition-group(top),::view-transition-group(bar),::view-transition-new(side),::view-transition-new(top),::view-transition-new(bar){animation:none}
::view-transition-old(side),::view-transition-old(top),::view-transition-old(bar){display:none}
@media (prefers-reduced-motion:reduce){::view-transition-group(*),::view-transition-old(*),::view-transition-new(*){animation:none!important}}
.side{position:sticky;top:0;height:100vh;overflow-y:auto;display:flex;flex-direction:column;gap:2px;padding:14px 10px;
border-right:1px solid var(--line);background:var(--side)}
.brand{display:flex;align-items:center;gap:10px;padding:4px 10px 14px;font-weight:700;font-size:1.05rem;color:var(--fg);text-decoration:none}
.brand svg{width:26px;height:26px;flex:none}.brand small{font-weight:400;color:var(--muted);font-size:.8rem}
.nav{display:flex;align-items:center;gap:12px;padding:8px 10px;border-radius:6px;color:var(--fg);text-decoration:none}
.nav:hover{background:var(--hover)}.nav.on{background:var(--btn);color:var(--fg)}
.ico{width:18px;height:18px;flex:none;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.grp{display:block;margin:16px 10px 4px;font-size:.72em;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.ico{width:17px;height:17px}.nav .count{margin-left:auto;padding:0 4px;border:0;background:none;font-size:.8em;color:var(--muted);font-weight:400}
.side .foot{margin-top:auto;padding-top:14px;display:flex;flex-direction:column;gap:8px}
.health{border-radius:8px;padding:8px 10px;font-size:.85em;display:grid;grid-template-columns:1fr auto;gap:2px 8px}
.health b{text-align:right}.health .t{grid-column:1/3;color:var(--muted);font-size:.78rem}
.side .foot .row2{display:flex;gap:6px}.side .foot button{padding:6px 10px;font-size:.88rem;flex:1}
button.icon{display:inline-flex;align-items:center;justify-content:center;gap:6px}
.top,.bar{display:none}
@media (max-width:860px){.shell{display:block}.side{display:none}.shell main{padding:12px 12px 96px}
.top{display:flex;align-items:center;gap:10px;padding:8px 16px;border-bottom:1px solid var(--line);background:var(--card);position:sticky;top:0;z-index:3}
.top .brand{padding:0;flex:1}.top button{padding:6px 9px}.top:has(+header.hb){position:static}header.hb{padding:6px 8px;gap:4px}
.bar{display:grid;grid-template-columns:repeat(4,1fr);position:fixed;left:0;right:0;bottom:0;z-index:3;background:var(--card);
border-top:1px solid var(--line);padding:4px 4px calc(4px + env(safe-area-inset-bottom))}
.bar>a,.bar summary{display:flex;flex-direction:column;align-items:center;gap:2px;padding:6px 2px;border-radius:8px;color:var(--muted);
text-decoration:none;font-size:.74rem;list-style:none;cursor:pointer}.bar summary::-webkit-details-marker{display:none}
.bar .ico{width:22px;height:22px}.bar>a.on,.bar details[open] summary{color:var(--accent);font-weight:600}.bar details{margin:0}
.sheet{position:fixed;left:8px;right:8px;bottom:calc(66px + env(safe-area-inset-bottom));background:var(--card);border:1px solid var(--line);
border-radius:12px;padding:8px;box-shadow:0 8px 30px rgba(0,0,0,.25);max-height:70vh;overflow:auto}.sheet form{padding:6px 2px 2px}.sheet button{width:100%}}
.pill{display:inline-flex;align-items:center;gap:6px;padding:2px 10px;border-radius:999px;font-size:.8em;font-weight:700;border:1px solid transparent;background:var(--btn)}
.pill.ok{color:var(--ok);background:var(--okbg);border-color:transparent}.pill.warn{color:var(--warn);background:var(--warnbg);border-color:transparent}
.pill.bad{color:var(--bad);background:var(--badbg);border-color:transparent}
h1{font-size:1.4rem;font-weight:800;margin:14px 0 2px}h2{font-size:1em;font-weight:700;margin:26px 0 8px}h3{font-size:1em;font-weight:700}
.sub{color:var(--muted);margin:0 0 14px}p{margin:8px 0}
a{color:var(--accent)}.muted{color:var(--muted)}.small{font-size:.88em}
.card{background:var(--card);border:0;border-radius:12px;box-shadow:var(--shade);padding:14px 16px;margin:10px 0}
.info{position:relative;display:inline-flex;align-items:center;justify-content:center;width:18px;height:18px;margin-left:6px;border:1.5px solid var(--muted);border-radius:50%;color:var(--muted);font:italic 700 12px/1 Georgia,serif;cursor:help;vertical-align:-3px}
.info:hover::after,.info:focus::after{content:attr(data-tip);position:absolute;left:50%;top:1.6em;transform:translateX(-50%);z-index:9;width:max-content;max-width:min(320px,80vw);padding:8px 11px;border-radius:12px;background:var(--card);border:1px solid var(--line2);color:var(--fg);font:400 .85rem/1.4 'Adwaita Sans',Cantarell,Inter,system-ui,sans-serif;font-style:normal;white-space:normal;text-align:left;box-shadow:0 1px 5px 1px rgb(0 0 6/9%),0 2px 14px 3px rgb(0 0 6/5%)}
@media (max-width:600px){.info:hover::after,.info:focus::after{position:fixed;left:12px;right:12px;top:auto;bottom:calc(76px + env(safe-area-inset-bottom));transform:none;width:auto;max-width:none}}
.jc{font-family:ui-monospace,monospace;margin:6px 0}.jc span{font-size:.85rem}.jc b{white-space:nowrap;letter-spacing:.04em;font-size:clamp(.8rem,4.1vw,1.35rem)}
.row{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.banner{border-radius:12px;padding:12px 16px;margin:12px 0;font-weight:600;border:0;background:var(--btn)}
.banner.ok{background:var(--okbg);color:var(--ok)}.banner.warn{background:var(--warnbg);color:var(--warn)}
.banner.bad{background:var(--badbg);color:var(--bad)}
#kiwi-down{position:fixed;z-index:60;left:50%;top:58px;transform:translateX(-50%);width:max-content;max-width:min(560px,calc(100vw - 32px));margin:0;font-weight:400;background:var(--card);color:var(--fg);box-shadow:0 0 0 1px var(--line2),0 8px 30px rgba(0,0,0,.18)}
#kiwi-down strong{display:block}#kiwi-down a{margin-left:8px}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:8px;background:var(--off)}
.dot.ok{background:var(--okfill)}.dot.warn{background:var(--warnfill)}.dot.bad,.dot.down,.dot.failed{background:var(--badfill)}
.dot.busy{animation:pulse 1.4s ease-in-out infinite}@keyframes pulse{50%{opacity:.35}}
.tabs{display:flex;gap:4px;border-bottom:1px solid var(--line);margin:14px 0 6px;overflow-x:auto}
.tabs a{padding:8px 12px;color:var(--muted);text-decoration:none;font-size:.92em;border-bottom:2px solid transparent;white-space:nowrap}
.tabs a.on{color:var(--fg);font-weight:700;border-bottom-color:var(--accentbg)}
.tabs.vs{justify-content:center;gap:6px;border-bottom:0;margin:14px 0 10px;padding:2px}
.tabs.vs a{display:inline-flex;align-items:center;gap:8px;padding:6px 14px;border:0;border-radius:6px;color:var(--fg);font-weight:700;font-size:1em}
.tabs.vs a:hover{background:var(--hover)}.tabs.vs a.on{background:var(--btn)}.tabs.vs .ico{width:16px;height:16px}
@media (max-width:600px){.tabs.vs{gap:2px}.tabs.vs a{flex:1 1 0;flex-direction:column;gap:2px;padding:6px 2px;font-size:.78em;min-width:60px}.tabs.vs .ico{width:20px;height:20px}}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:6px 0 4px}
.state{font-weight:600}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad,.down,.failed{color:var(--bad)}
button,.btn{font:inherit;font-weight:700;padding:6px 14px;border-radius:6px;border:0;background:var(--btn);
color:var(--fg);cursor:pointer;text-decoration:none;display:inline-block;line-height:1.45}button:hover,.btn:hover{background:var(--btnh)}
button.primary,.btn.primary{background:var(--accentbg);color:var(--onaccent)}button.danger,form:has(input[name=how][value=erase]:checked) button.primary{background:var(--badfill);color:#fff}button.danger:hover,form:has(input[name=how][value=erase]:checked) button.primary:hover{background:color-mix(in srgb,var(--badfill) 88%,#000)}button.primary:hover,.btn.primary:hover{background:color-mix(in srgb,var(--accentbg) 88%,#000)}
button:disabled{opacity:.45;cursor:not-allowed}
form.inline{display:inline}.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:12px}
.tile{display:block;background:var(--card);border:0;border-radius:12px;box-shadow:var(--shade);padding:12px 14px;text-decoration:none;color:var(--fg)}
.tile:hover,.mach:hover,a.stat:hover{background:color-mix(in srgb,var(--card) 96%,var(--fg))}
.tile b{display:block}.tile span{color:var(--muted);font-size:.82rem;overflow-wrap:anywhere}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:12px 0}
.stat{display:flex;flex-direction:column;background:var(--card);border:0;border-radius:12px;box-shadow:var(--shade);padding:12px 16px;
text-decoration:none;color:var(--fg);min-width:0}.stat .lbl{color:var(--muted);font-size:.85em}
.stat.ok b{color:var(--ok)}.stat.bad b{color:var(--bad)}.stat.warn b{color:var(--warn)}
.stat b{order:-1;font-size:1.7em;line-height:1.25;font-weight:700;font-variant-numeric:tabular-nums}
.stat b small{font-size:.6em;font-weight:700}.stat .cap{color:var(--muted);font-size:.8em;line-height:1.3;overflow-wrap:anywhere}
.counts{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0}.count{border:0;border-radius:999px;padding:3px 13px;text-decoration:none;color:var(--fg);background:var(--btn);font-size:.88em;font-weight:600}.count:hover{background:var(--btnh)}.count.on{box-shadow:inset 0 0 0 2px var(--line2)}.count.bad{color:var(--bad);background:var(--badbg)}.count.warn{color:var(--warn);background:var(--warnbg)}.count.ok{color:var(--ok);background:var(--okbg)}
.mfilter{display:flex;gap:8px;margin:0 0 10px}.mfilter input{flex:1;min-width:0;margin:0}
details.site{margin:0 0 12px}details.site>summary{padding:6px 2px;cursor:pointer}.sitec{font-size:.85rem;margin-left:6px}.sitec .ok{color:var(--ok)}.sitec .bad{color:var(--bad)}.sitec .warn{color:var(--warn)}.sitec .plain{color:var(--muted)}
.tbl.mt{table-layout:fixed}.tbl.mt th.cm{width:17%}.tbl.mt th.cs{width:156px}.tbl.mt th.cr{width:160px}.tbl.mt th.cd{width:112px}.mini{display:inline-block;width:26px;height:8px;border-radius:3px;background:var(--line);overflow:hidden;margin-right:4px;vertical-align:middle}.tbl.mt th.cb{width:118px}.tbl.mt td{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.tbl.mt td,.tbl.mt th{padding-left:10px;padding-right:10px}.tbl.mt td.tick,.tbl.mt th.tick{width:30px;padding-right:0}.tbl.mt td{padding-top:8px;padding-bottom:8px}.tbl.mt .chip{margin-right:4px}.tbl.mt span.bad{color:var(--bad)}.tbl.mt span.warn{color:var(--warn)}
.mbar{position:sticky;bottom:10px;display:flex;flex-wrap:wrap;align-items:center;gap:8px;background:var(--card);border:0;box-shadow:var(--shade),0 0 0 2px var(--accentbg);border-radius:12px;padding:8px 12px;margin-top:8px}.mbar[hidden]{display:none}
.tbl.dt td{padding-top:7px;padding-bottom:7px}.tbl.dt td.acts{text-align:right;white-space:nowrap}.tbl.dt td.acts button{padding:4px 10px}
@media(max-width:1400px){.tbl.mt .w4{display:none}}@media(max-width:1000px){.tbl.mt .w3,.tbl.dt .w3{display:none}}@media(max-width:600px){.tbl.dt .w2{display:none}}@media(max-width:860px){.mbar{bottom:76px}}@media(max-width:600px){.tbl.mt .w2{display:none}.tbl.mt th.cm{width:auto}.tbl.mt th.cs{width:170px}}
.machines{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:10px}
.mach{display:flex;flex-direction:column;gap:4px;background:var(--card);border:0;box-shadow:var(--shade);border-radius:12px;padding:12px 14px;
text-decoration:none;color:var(--fg)}.mach .cap{color:var(--muted);font-size:.82rem}.mach .state{font-size:.88rem}
.meter{display:grid;grid-template-columns:62px 1fr auto;align-items:center;gap:8px;font-size:.8rem;color:var(--muted)}.meter:first-of-type{margin-top:6px}
.track{display:block;height:6px;border-radius:3px;background:var(--btn);overflow:hidden}
.fill{display:block;height:100%;border-radius:3px;background:var(--accentbg)}.fill.warn{background:var(--warnfill)}.fill.bad{background:var(--badfill)}
.svc{display:flex;flex-wrap:wrap;gap:4px 16px;align-items:center;padding:9px 0;border-top:1px solid var(--line)}.svc:first-child{border-top:0}
.svc .what{min-width:230px}.svc .tor{flex-basis:100%;overflow-wrap:anywhere;color:var(--muted)}
.chips{display:flex;flex-wrap:wrap;gap:4px;margin-top:6px}.chip{font-size:.76em;font-weight:700;padding:1px 9px;border-radius:999px;border:0;background:var(--btn);color:var(--muted)}
.chip.ok{color:var(--ok);background:var(--okbg)}.chip.warn{color:var(--warn);background:var(--warnbg)}.chip.bad{color:var(--bad);background:var(--badbg)}
.partpick fieldset{border:1px solid var(--line2);border-radius:12px;margin:6px 0;padding:4px 10px 6px}.partpick legend{font-size:.78rem;color:var(--muted);padding:0 4px}.partpick label{display:inline-flex;align-items:center;gap:5px;margin:3px 12px 3px 0;font-weight:400;cursor:pointer}.partpick input{width:auto;margin:0}
ol.steps{display:flex;gap:6px 14px;flex-wrap:wrap;padding:0;margin:2px 0 16px;list-style:none;counter-reset:s}ol.steps li{counter-increment:s;color:var(--muted);font-size:.86rem}ol.steps li::before{content:counter(s) ". "}ol.steps li.on{color:var(--fg);font-weight:600}
.pic svg{display:block;width:100%;height:auto;margin:0 auto}.pic .narrow{display:none}
@media (max-width:640px){.pic .wide{display:none}.pic .narrow{display:block}}
.pic rect{fill:var(--card);stroke:var(--line2)}.pic rect.m{stroke:var(--accent);stroke-width:1.5}
.pic rect.zone{fill:var(--fg);fill-opacity:.035;stroke:var(--line2);stroke-dasharray:2 4}.pic text.zl{fill:var(--muted);font:400 11px system-ui,sans-serif}
.pic circle.ring{opacity:.22}
.pic text{fill:var(--fg);font:600 14px system-ui,sans-serif}.pic text.c{fill:var(--muted);font-weight:400;font-size:11px}
.pic path{fill:none;stroke:var(--line2);stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.pic path.stub.up,.pic path.away.up{stroke:var(--ok);stroke-opacity:.8}.pic path.stub.off,.pic path.away.off{stroke:var(--off)}
.pic path.stub.off{stroke-dasharray:4 4}.pic path.away{stroke-dasharray:7 5}.pic path.bar,.pic path.drop{stroke-width:1.6}.pic path.bar{display:inline}
.pic path.standby{stroke:var(--muted);stroke-dasharray:6 5;stroke-width:1.4}.pic rect.sb{stroke-dasharray:6 4}
.pic path.link{stroke:var(--fed);stroke-width:2.2;stroke-dasharray:9 3 2 3}.pic path.reach{stroke:var(--fed);stroke-width:1.5;stroke-dasharray:1 4}
.pic rect.ln{stroke:var(--fed);stroke-dasharray:2 3}.pic rect.pt{stroke:var(--fed);stroke-opacity:.6}
.pic path.fed{stroke:var(--fed);stroke-opacity:.7;stroke-width:1.6}.pic rect.zone.fz{stroke:var(--fed);stroke-opacity:.6}.pic circle.lk{fill:var(--fed)}.pic rect.zone.away{stroke-dasharray:7 5}
.pic rect.chip{fill:var(--fed);stroke:none}.pic text.chip{fill:#fff;font:600 9.5px system-ui,sans-serif}
.pic .x{transition:opacity .15s}.pic svg.focus .x:not(.hi){opacity:.15}.pic path.reach.hi{stroke-width:2.4}
.pic circle{fill:var(--off)}.pic circle.ok{fill:var(--okfill)}.pic circle.warn{fill:var(--warnfill)}.pic circle.bad,.pic circle.down{fill:var(--badfill)}
.what{display:grid;grid-template-columns:auto 1fr;gap:10px 14px;align-items:start;margin-top:8px}
.what p{margin:0}ul{margin:6px 0;padding-left:20px}li{margin:3px 0}
pre{white-space:pre-wrap;word-break:break-word;background:var(--card);border:0;box-shadow:var(--shade);border-radius:12px;
padding:12px;font-size:.85rem;max-height:60vh;overflow:auto}
input,select,textarea{font:inherit;padding:7px 10px;border-radius:6px;border:0;width:100%;background:var(--btn);color:var(--fg)}
input:focus,select:focus,textarea:focus{outline:2px solid color-mix(in srgb,var(--accentbg) 60%,transparent);outline-offset:-2px}
button:focus-visible,a:focus-visible{outline:2px solid color-mix(in srgb,var(--accentbg) 60%,transparent);outline-offset:1px}
input[type=checkbox],input[type=radio]{width:auto;margin:0;accent-color:var(--accentbg)}.check{display:flex;gap:8px;align-items:baseline;font-weight:400;margin:8px 0}
details.card>summary{font-weight:600}
label.check:has(>input[type=radio]:not(:checked))+p.way,form:has(input[value=keep]:checked) .erasing{display:none}
label{display:block;margin:10px 0 4px;font-weight:600}label:has(>input[type=checkbox]),label:has(>input[type=radio]){font-weight:400}details{margin:8px 0}summary{cursor:pointer;color:var(--accent)}
.qr{background:#fff;padding:10px;border-radius:10px;display:inline-block}.qr svg{display:block;width:260px;height:260px}
dl{display:grid;grid-template-columns:auto 1fr;gap:4px 14px;margin:8px 0}dt{color:var(--muted)}dd{margin:0}
/* a table is a boxed list with columns: the box casts the shadow, since a scrolling box would cut it off */
.scroll{overflow-x:auto;border-radius:12px;box-shadow:var(--shade);background:var(--card);margin:6px 0 12px}
.tbl{width:100%;border:0;border-radius:12px;background:var(--card);box-shadow:var(--shade);border-collapse:separate;border-spacing:0;overflow:hidden}.scroll>.tbl{box-shadow:none}
.tbl th{font-size:.7em;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:var(--muted);text-align:left;padding:10px 14px;border-bottom:1px solid var(--line)}
.tbl td{padding:11px 14px;border-bottom:1px solid var(--line);vertical-align:middle}.tbl tr:last-child td{border-bottom:0}
.tbl tbody tr:hover td{background:var(--hover)}.tbl .sm{color:var(--muted);font-size:.8rem}
.tbl.mt th.cp{width:24%}.tbl.mt td.parts{text-overflow:clip}.pcw{display:flex;align-items:center;gap:4px;min-width:0}.pc{display:flex;flex-wrap:wrap;gap:4px;height:21px;overflow:hidden;min-width:0}.pm:empty{display:none}.part.pm{flex-shrink:0;max-width:none;overflow:visible}.part{display:inline-block;white-space:nowrap;max-width:100%;overflow:hidden;text-overflow:ellipsis;font:.76em/16px ui-monospace,SFMono-Regular,Menlo,monospace;padding:1px 6px;margin-right:4px;border-radius:6px;background:var(--btn);border:0;color:var(--fg)}
.tbl a:has(>b:only-child){color:inherit;text-decoration:none}.tbl a:has(>b:only-child):hover{text-decoration:underline}.part.more{background:none;border-color:transparent;color:var(--muted)}.pcs{display:inline-flex;flex-wrap:wrap;gap:4px;vertical-align:middle}.pcs .part{margin:0}
/* a state as Kiwi Server's pill: round, tinted, its word */
.badge{display:inline-flex;align-items:center;gap:6px;padding:1px 9px;border-radius:999px;font-size:.78em;font-weight:700;border:0;background:var(--btn);white-space:nowrap}
.badge.ok{color:var(--ok);background:var(--okbg)}.badge.bad{color:var(--bad);background:var(--badbg)}.badge.warn{color:var(--warn);background:var(--warnbg)}
.spark{display:flex;align-items:flex-end;gap:2px;height:28px;min-width:120px}.spark span{flex:1;min-width:2px;border-radius:1px;background:var(--okfill);opacity:.85}
.spark span.none{background:var(--btn);height:30%!important}.spark span.dip{background:color-mix(in srgb,var(--okfill) 55%,var(--warnfill))}
.spark span.part{background:var(--warnfill)}.spark span.down{background:var(--badfill)}
@media (max-width:1250px){.shell .tbl .wide2{display:none}}
@media (max-width:700px){.tbl .wide{display:none}.tbl td,.tbl th{padding:10px}}
details.pm{position:relative;display:inline-block;margin:0;vertical-align:middle}details.pm>summary{list-style:none;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;width:34px;height:34px;border-radius:6px;border:0;background:var(--btn);color:var(--fg)}
details.pm>summary::-webkit-details-marker{display:none}details.pm>summary:hover,details.pm[open]>summary{background:var(--btnh)}details.pm>summary .ico{width:18px;height:18px}
details.pm.flat>summary{border-color:transparent;background:none}details.pm.flat>summary:hover,details.pm.flat[open]>summary{background:var(--hover)}
.pop{position:absolute;right:0;top:calc(100% + 6px);z-index:20;width:max-content;min-width:250px;max-width:min(340px,92vw);background:var(--card);border:1px solid var(--line2);border-radius:12px;padding:6px;box-shadow:0 10px 30px rgba(0,0,0,.18);text-align:left;white-space:normal}
details.pm.start>.pop{left:0;right:auto}.pop form{display:block;margin:0}
.mi{display:flex;align-items:center;gap:12px;width:100%;padding:8px 10px;border:0;border-radius:8px;background:none;color:var(--fg);text-decoration:none;font:inherit;text-align:left;cursor:pointer;list-style:none;white-space:normal}
.mi:hover,.mi:focus-visible,details.sub[open]>summary.mi{background:var(--hover)}.mi .ico{width:20px;height:20px;color:var(--muted)}.mi>span{display:flex;flex-direction:column;min-width:0;flex:1}
.mi b{font-weight:600;font-size:.92rem}.mi small{color:var(--muted);font-size:.8rem;line-height:1.3}.mi .go{flex:none;color:var(--muted);font-size:1.1rem}
summary.mi::-webkit-details-marker{display:none}details.sub{margin:0}details.sub[open]>summary .go{transform:rotate(90deg)}
.sublist{margin:2px 0 4px 32px;border-left:2px solid var(--line);padding-left:4px}.pop .mh{margin:4px 10px 2px;font-size:.72rem;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.pop hr{border:0;border-top:1px solid var(--line);margin:4px 6px}.brandrow{display:flex;align-items:center;gap:6px}.brandrow .brand{flex:1;min-width:0}.side .brandrow{padding:0 0 6px}.side .brandrow .brand{padding-bottom:4px}
details.later:not([open]):not(:target){display:none}
/* a boxed list as libadwaita's (the owner, 8 Dec 2026: the page as the app): rows of the same height with a separator
   between them, a title and one grey line on the left, what the row does on the right; a fold (details) is a row that opens */
.list{background:var(--card);border-radius:12px;box-shadow:var(--shade);margin:10px 0 18px;padding:0}
.list>*{margin:0}.list>*+*{border-top:1px solid var(--line)}
.list>:first-child,.list>:first-child>summary{border-top-left-radius:12px;border-top-right-radius:12px}
.list>:last-child,.list>details:last-child:not([open])>summary{border-bottom-left-radius:12px;border-bottom-right-radius:12px}
.list>.row,.list>details>summary,.list .q{display:flex;flex-wrap:wrap;align-items:center;justify-content:flex-start;gap:6px 12px;min-height:56px;padding:8px 12px 8px 14px}
.row>.rt{flex:1 1 180px;min-width:0;overflow-wrap:anywhere}
.rt small{display:block;margin-top:1px;color:var(--muted);font-size:.85em;line-height:1.35}.rt>b:first-child,.rt>strong:first-child{font-weight:400}
.row>.ra{display:flex;flex-wrap:wrap;align-items:center;justify-content:flex-end;gap:6px;margin-left:auto}
.ra form,.ra .actions{display:inline-flex;flex-wrap:wrap;gap:6px;margin:0}.row>.dot{margin:0 2px 0 0;flex:none}
.row>.full{flex:1 1 100%;min-width:0;margin:0}.row>.full details,.row>.full p{margin:2px 0}
a.row{color:inherit;text-decoration:none}a.row:hover,.list>details>summary:hover{background:var(--hover)}
a.row::after,.list>details>summary::after{content:"";flex:none;width:7px;height:7px;margin:0 4px 0 auto;border:solid var(--muted);border-width:0 2px 2px 0;transform:rotate(-45deg)}
.list>details>summary{list-style:none;cursor:pointer;color:inherit}.list>details>summary::-webkit-details-marker{display:none}
.list>details>summary::after{transform:rotate(45deg);margin-top:-4px}.list>details[open]>summary::after{transform:rotate(225deg);margin-top:4px}
.list>details>.in{padding:2px 14px 12px}.list>div.in{padding:4px 14px 14px}.list p.in{padding:8px 14px;margin:0;font-size:.88em;border-top:1px solid var(--line)}
details.list>summary{display:flex;align-items:center;gap:12px;min-height:56px;padding:8px 12px 8px 14px;list-style:none;cursor:pointer;color:inherit;border-radius:12px}
details.list[open]>summary{border-radius:12px 12px 0 0}details.list>summary::-webkit-details-marker{display:none}details.list>summary:hover{background:var(--hover)}
details.list>summary::after{content:"";flex:none;width:7px;height:7px;margin:-4px 4px 0 auto;border:solid var(--muted);border-width:0 2px 2px 0;transform:rotate(45deg)}
details.list[open]>summary::after{transform:rotate(225deg);margin-top:4px}
.ra label{display:inline;margin:0;font-weight:400}.ra select{width:auto}
.row>.pwd{display:grid;gap:6px}.row>.pwd input{margin:0}.rt.dotted small{padding-left:18px}
/* a setting as a row: its name and help on the left, the field on the right; long fields and lists of ticks under it */
.list .q{display:grid;grid-template-columns:minmax(0,1fr) minmax(170px,42%);gap:0 16px;padding:10px 14px}
.list .q>*{grid-column:1;margin:0}.list .q>label:first-child{font-weight:400;margin:0}.list .q>p.muted{font-size:.85em;line-height:1.35}
.list .q>input:not([type=checkbox]):not([type=radio]),.list .q>select{grid-column:2;grid-row:1}
.list .q>p.muted~input:not([type=checkbox]):not([type=radio]),.list .q>p.muted~select{grid-row:1/span 2}
.list:not(:has(>:not([hidden]))){display:none}
.list .q>.check{grid-column:2;margin:6px 0 0}.list .q>p.bad{grid-column:1/-1}
.list .q.wide{display:block}.list .q.wide>textarea{margin-top:6px}.list .q.wide>.check{margin:6px 0}
.list .q~.q{border-top:1px solid var(--line)}.list>details>.q{border-top:1px solid var(--line)}
@media (max-width:600px){.list .q{display:block}.list .q>input,.list .q>select{margin-top:6px}}
.card.list{padding:0;overflow:visible}.li{display:flex;align-items:center;justify-content:space-between;gap:10px;min-height:58px;padding:6px 10px 6px 16px;border-top:1px solid var(--line)}
.list>.li:first-child,.list>details:first-child>.li{border-top:0}.li>span{display:flex;flex-direction:column;min-width:0}.li small{color:var(--muted);font-size:.82rem}
.lh{margin:0;padding:12px 16px 4px;font-size:.72rem;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);border-top:1px solid var(--line)}
details.lf{margin:0}details.lf>summary{list-style:none;cursor:pointer;color:var(--fg);font-weight:400}details.lf>summary:hover{background:var(--hover)}details.lf>summary::-webkit-details-marker{display:none}details.lf>summary .go{color:var(--muted);font-size:1.1rem;padding-right:8px}
details.lf[open]>summary .go{transform:rotate(90deg)}.lb{padding:0 16px 14px}.lb p:first-child{margin-top:0}
.gh{display:flex;align-items:center;justify-content:space-between;gap:10px;margin:28px 0 8px}.gh h1,.gh h2{margin:0}.gh>span{display:inline-flex;align-items:center;gap:4px}
.gh:first-child,main>.gh:first-of-type{margin-top:14px}.sb,button.sb{padding:5px 12px;font-size:.86rem;white-space:nowrap}.pmgap{display:inline-block;width:34px;flex:none}
.li code{font-size:.78rem}.li>span.ra{display:inline-flex;flex-direction:row;align-items:center;gap:8px;flex:none}
button.hb{display:inline-flex;align-items:center;gap:6px;padding:6px 12px;font-size:.88rem;margin-left:4px;border-color:transparent;background:none;font-weight:600}button.hb:hover{background:var(--hover);border-color:transparent}button.hb .ico{width:16px;height:16px}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
""" + uihtml.CSS + """
</style></head><body>
{% if nav %}{% set sh = shell %}{% macro links(items, cls) %}{% set seen = namespace(group="") %}{% for href, label, pic, group in items %}
{% if cls == "nav" and group != seen.group %}{% set seen.group = group %}<span class="grp">{{ group }}</span>{% endif %}
<a class="{{ cls }}{% if nav == href %} on{% endif %}" href="{{ href }}">{{ icon(pic) }}<span>{{ label }}</span>{% if cls == "nav" and sh.counts.get(href) %}<span class="count">{{ sh.counts[href] }}</span>{% endif %}</a>{% endfor %}{% endmacro %}
{% macro theme() %}<button type="button" class="icon" title="Style" aria-label="Style" onclick="var d=document.documentElement,t=(d.dataset.theme||(matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light'))=='dark'?'light':'dark';d.dataset.theme=t;document.cookie='kiwi_theme='+t+';path=/;max-age=31536000;samesite=strict'">{{ icon("moon") }}</button>{% endmacro %}
{% macro brand() %}<a class="brand" href="{{ open_frame.home if open_frame else "/" }}">{{ icon("kiwi") }}<span>{% if open_frame %}{{ open_frame.name }}{% else %}Kiwi <small>{{ sh.domain }}</small>{% endif %}</span></a>{% endmacro %}
{% from "menus.html" import addmenu with context %}
<div class="shell{% if not open_frame and sh.side %} adw-shell{% endif %}">{% if not open_frame and sh.side %}{% set sd = sh.side %}<aside class="side adw-side" id="adw-side" aria-label="Sidebar">
{#- Kiwi Server's sidebar (kiwiserver.ui.sidebar): its header bar (the main menu, +, the network, Preferences), Find,
    the areas, the machines by their state and the secret store at its foot -#}
<div class="adw-shb"><details class="pm start" data-menu="main"><summary class="adw-btn flat" title="Menu" aria-label="Menu">{{ icon("open-menu-symbolic") }}</summary>
<div class="pop" role="menu">{% for e in main_menu %}{% if e is none %}<hr>{% elif e[1] == "preferences" %}<a class="mi adw-mi" role="menuitem" href="#adw-prefs" onclick="document.getElementById('adw-prefs').open=true;event.preventDefault()"><span>{{ e[0] }}</span></a>
{% else %}<a class="mi adw-mi" role="menuitem" href="{{ "/help#about" if e[1] == "about" else e[1] }}"><span>{{ e[0] }}</span></a>{% endif %}{% endfor %}</div></details>
{{ addmenu("list-add-symbolic", sidebar=true) }}<div class="adw-wt"><b>{{ brand_name or "Kiwi" }}</b><small>{{ sh.domain or "control page" }}</small></div>
<details class="pm" id="adw-prefs" data-menu="prefs"><summary class="adw-btn flat" title="Preferences" aria-label="Preferences">{{ icon("emblem-system-symbolic") }}</summary>
<div class="pop" role="menu"><p class="mh">Style</p>{% for t, w in (("", "Follow the system"), ("light", "Light"), ("dark", "Dark")) %}<button class="mi" role="menuitem" type="button"
onclick="var d=document.documentElement;{% if t %}d.dataset.theme='{{ t }}';document.cookie='kiwi_theme={{ t }};path=/;max-age=31536000;samesite=strict'{% else %}delete d.dataset.theme;document.cookie='kiwi_theme=;path=/;max-age=0;samesite=strict'{% endif %}"><span><b>{{ w }}</b></span></button>{% endfor %}</div></details></div>
<label class="adw-find">{{ icon("system-search-symbolic") }}<input type="search" placeholder="Find…  (Ctrl+K)" aria-label="Find" autocomplete="off"
title="A machine, an area, an app, a service, a setting, or something to do"></label>
<nav class="adw-nav">{% set seen = namespace(group="") %}{% for key, label, pic, group in sd.areas %}{% set href = "/" if key == "home" else "/" ~ key %}
{% if group and group != seen.group %}{% set seen.group = group %}<span class="grp">{{ group|upper }}</span>{% endif %}
<a class="nav{% if nav == href %} on{% endif %}" href="{{ href }}">{{ icon(pic) }}<span>{{ label }}</span>{% set c = sd.counts.get(key) %}{% if c %}{% if c[0] == "pill" %}<span class="ks-pill warn">{{ c[1] }}</span>{% else %}<span class="count">{{ c[1] }}</span>{% endif %}{% endif %}</a>{% endfor %}</nav>
<div class="adw-found" role="listbox" aria-label="Found"></div>
<div class="adw-foot">{% if sd.states %}<div class="adw-states">{% for c in sd.states %}<a href="{{ c.go }}" title="Show {{ "this machine" if c.n == 1 else "these " ~ c.n ~ " machines" }}"><span class="ks-dot {{ c.dot }}"></span><span>{{ c.words }}</span><b>{{ c.n }}</b></a>{% endfor %}</div>{% endif %}
{% if sd.store %}<div class="adw-store"{% if sd.store.tip %} title="{{ sd.store.tip }}"{% endif %}>{{ icon({"open": "changes-allow-symbolic", "warn": "dialog-warning-symbolic"}.get(sd.store.icon, "changes-prevent-symbolic")) }}<span>{{ sd.store.words }}</span>
{% if sd.store.icon == "open" %}<form method="post" action="/lock">{{ tok }}<button class="adw-btn flat">{{ sd.store.button.label }}</button></form>{% else %}<a class="adw-btn flat" href="/login">{{ sd.store.button.label }}</a>{% endif %}</div>{% endif %}
{% if sd.person %}<details class="pm start adw-me" data-menu="person"><summary title="Logged in as {{ sd.person.name }}">{{ face(sd.person.name) }}<b>{{ sd.person.name }}</b><small>{{ sd.person.role }}</small>{{ icon("pan-end-symbolic") }}</summary>
<div class="pop" role="menu">{% for title, line, do in sd.person.menu %}<form method="post" action="/{{ "logout" if do == "switch-user" else do }}">{{ tok }}<button class="mi" role="menuitem"><span><b>{{ title }}</b><small>{{ line }}</small></span></button></form>{% endfor %}</div></details>{% endif %}</div>
<form id="adw-findpost" method="post" hidden>{{ tok }}</form></aside><div class="adw-scrim" data-side></div>""" + uihtml.FIND_JS + uihtml.SIDEBAR_JS + """
{% else %}<aside class="side">{% if not open_frame %}<div class="brandrow">{{ brand() }}{{ addmenu() }}</div>{% else %}{{ brand() }}{% endif %}
{{ links(navitems, "nav") }}
<div class="foot">{% if open_frame %}<div class="row2">{{ theme() }}</div>{% elif sh.total %}<div class="health"><span class="t">Your machines</span>
<span><span class="dot ok"></span>OK</span><b>{{ sh.ok }}</b>
{% if sh.warn %}<span><span class="dot warn"></span>warning</span><b>{{ sh.warn }}</b>{% endif %}
{% if sh.bad %}<span><span class="dot bad"></span>critical</span><b>{{ sh.bad }}</b>{% endif %}
{% if sh.down %}<span><span class="dot down"></span>unreachable</span><b>{{ sh.down }}</b>{% endif %}
<a class="t" href="/status">Status page</a></div>{% endif %}
{% if not open_frame %}<div class="row2">{{ theme() }}<form class="inline" method="post" action="/logout" style="flex:3;display:flex">{{ tok }}<button>Log out</button></form></div>{% endif %}</div></aside>{% endif %}""" + SIDE_JS + """
<div><header class="top">{{ brand() }}{% if not open_frame %}{{ addmenu() }}{% endif %}
{% if sh.total and not open_frame %}<span class="pill {{ sh.level }}">{{ sh.word }}</span>{% endif %}{{ theme() }}</header>
{#- the header bar, as Kiwi Server's (the owner, 8 Dec 2026): back to the place above and Check now on the left, the place's
    name and one line about it in the middle, its own actions (its ⋮) on the right. A page names it with `bar` (title, sub,
    tip, info, back, to) and its actions in the block `acts`; an area of the menu needs neither: its name comes from the menu -#}
{% block hb %}{% if hb_on %}<header class="hb">
<div class="hb-s">{% if nav and not open_frame and shell is defined and shell and shell.side %}<button type="button" class="ib adw-sidebtn" data-side aria-controls="adw-side" aria-expanded="false" title="Show the sidebar" aria-label="Show the sidebar">{{ icon("sidebar-show-symbolic") }}</button>{% endif %}{% if hb.back %}<a class="ib" href="{{ hb.back }}" data-back title="{{ hb.to }}" aria-label="Back to {{ hb.to }}" aria-keyshortcuts="Alt+ArrowLeft">{{ icon("go-previous-symbolic" if adw_look() else "back") }}</a>{% endif %}
{% if nav and not open_frame and tok %}<form method="post" action="/refresh">{{ tok }}<input type="hidden" name="back" value="{{ here or "/" }}"><button class="ib" title="Check now" aria-label="Check now">{{ icon("view-refresh-symbolic" if adw_look() else "refresh") }}</button></form>{% endif %}</div>
<div class="hb-t"><div class="hb-h"><h1>{{ hbn.title }}</h1>{% if hb.info %}{{ info(hb.info) }}{% endif %}</div>{% if hb.sub %}<small{% if hb.tip %} title="{{ hb.tip }}"{% endif %}>{{ hb.sub }}</small>{% endif %}</div>
<div class="hb-e">{% block acts %}{% endblock %}</div></header>{% endif %}{% endblock %}
<main{% if adw %} class="adw-main"{% endif %}>{% if jobbar %}{% if adw %}<div class="adw-clamp">{{ jobbar }}</div>{% else %}{{ jobbar }}{% endif %}{% endif %}{% if answer is defined and answer %}{% if answer.say %}<p class="banner ok" role="status">{{ answer.say }}</p>{% endif %}
{% if answer.error %}<p class="banner bad" role="alert">{{ answer.error }}</p>{% endif %}{% endif %}{% block main %}{% endblock %}</main></div>
<nav class="bar">{{ links(navitems[:3], "") }}{% if not open_frame and sh.side %}<button type="button" class="adw-sidemore" data-side aria-controls="adw-side" aria-expanded="false">{{ icon("more") }}<span>More</span></button>
{% elif navitems|length > 3 or not open_frame %}<details><summary>{{ icon("more") }}<span>More</span></summary>
<div class="sheet">{{ links(navitems[3:], "nav") }}{% if not open_frame %}<form method="post" action="/logout">{{ tok }}<button>Log out</button></form>{% endif %}</div></details>{% endif %}</nav></div>
{% else %}{{ self.hb() }}<main>{{ self.main() }}</main>{% endif %}{% if live or (nav and not open_frame and tok) %}""" + LIVE + uihtml.BAR_JS + """{% endif %}""" + MENUS_JS + APP_JS + uihtml.ROW_JS + """{% if adw %}""" + uihtml.ALERT + """{% endif %}""" + pagelock.IN_BODY + """</body></html>"""

STEP = """{% macro step(m, tok) %}<div class="card"><div class="row"><strong>{{ m.name }}</strong>
<span class="muted">{{ kind(m.role, m.standby_of) }}</span></div>
{% if m.phase == "build" and m.media_wrong %}<p>{{ without_media(m) }}</p>{% endif %}
{% if m.moving %}{% set mv = moving_words(m) %}<p{% if mv[2] %} class="bad"{% endif %}><strong>{{ mv[0] }}</strong></p><p>{{ mv[1] }}</p>
{% if mv[2] %}<form method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="apply"><input type="hidden" name="host" value="{{ m.name }}">
<button class="primary">Try again</button></form>{% endif %}
{% elif m.phase == "invalid" %}<p class="bad">Its settings are not complete: {{ m.next }}</p>
<div class="actions"><a class="btn primary" href="/hosts/{{ m.name }}/settings">Open settings</a></div>
{% elif m.phase == "bare" %}<p>No role yet. <span class="muted">{{ sentence(uimod.no_role_words(m.name)) }}</span></p>
<div class="actions"><a class="btn primary" href="/hosts/{{ m.name }}/settings">Open settings</a></div>
{% elif m.again %}<p><strong>{{ not_taken_in }}</strong></p><p>{{ again_words }}</p>
<form method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="adopt"><input type="hidden" name="host" value="{{ m.name }}">
<input type="hidden" name="at" value="{{ (m.address | string).split('/')[0] }}"><button class="primary">Adopt again</button></form>
{% elif m.adopted %}<p><strong>{{ adopted_words[0] }}</strong></p><p>{{ adopted_words[1] }}</p>
<div class="actions"><form class="inline" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="setup"><input type="hidden" name="only" value="1">
<input type="hidden" name="host" value="{{ m.name }}"><button class="primary">Set up</button></form>
<a class="btn" href="{{ adopt_href(m) }}">Adopt again</a></div>
{% elif m.phase == "enroll" and not m.master_ready %}<p>Its turn comes when the master is set up.</p>
{% elif m.adopts %}<p><strong>{{ not_adopted_words[0] }}</strong></p><p>{{ not_adopted_words[1] }}</p>
<div class="actions"><a class="btn primary" href="{{ adopt_href(m) }}">Adopt machine</a></div>
{% elif m.phase == "enroll" %}<p>First it goes onto the network's VPN.</p>
<form method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="setup"><input type="hidden" name="only" value="1"><input type="hidden" name="host" value="{{ m.name }}">
<button class="primary">Connect to VPN</button></form>
{% elif m.phase == "build" and m.installs_at %}<p>It is a rented server at {{ m.installs_at }}: the control node makes its install media
and installs it there by itself. <strong>{{ m.ram_boot or "Everything on that server is erased." }}</strong>
<span class="muted">The first time, the job shows a page of {{ m.installs_at }} to log in at.</span></p>
{% set ask, confirmed = install_ask(m.name) %}<form method="post" action="/run" onsubmit="return confirm({{ ask | tojson | forceescape }})">{{ tok }}
<input type="hidden" name="confirmed" value="{{ confirmed }}"><input type="hidden" name="action" value="setup"><input type="hidden" name="host" value="{{ m.name }}"><input type="hidden" name="again" value="1">
<button class="primary">Install at {{ m.installs_at }}</button></form>
{% elif m.phase == "build" and system(m.target).MEDIA == "board" %}{% set bb = board_build(m.builder, m.kernel_build) %}<p>{{ bb[0] }} <span class="muted">{{ bb[1] }}</span>{% if bb[2] %}{{ info(bb[2]) }}{% endif %}</p>
<form method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="build"><input type="hidden" name="host" value="{{ m.name }}">
<button class="primary">{{ board_words.build }}</button></form>
{% elif m.phase == "build" %}<p>Next: its install media, a file of about 1 GB. <span class="muted">Making it takes a few minutes.</span></p>
<form method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="build"><input type="hidden" name="host" value="{{ m.name }}">
<button class="primary">Make install media</button></form>
{% elif m.phase == "install" and m.here and m.lost and unpublished() %}<p><strong>This machine can take the place of {{ m.name }}.</strong></p><p>{{ look_first }}</p>
{% elif m.phase == "install" and m.here and not page_reach().ok %}{% set to = m.control_url %}
<p><strong>First put the phone or PC you hold on the VPN.</strong></p>{% for line in reach_words(page_reach(), to).split("\\n") %}<p>{{ line }}</p>{% endfor %}
<div class="actions"><a class="btn primary" href="/devices">Devices</a>
<form class="inline" method="post" action="/run" onsubmit="return confirm({{ (reach_ask % to) | tojson | forceescape }})">{{ tok }}<input type="hidden" name="action" value="setup"><input type="hidden" name="only" value="1">
<input type="hidden" name="host" value="{{ m.name }}"><button>Set up anyway</button></form></div>
{% elif m.phase == "install" and m.here %}{% if m.lost %}<p><strong>This machine takes the place of {{ m.name }}.</strong></p><p>{{ lost_words % m.name }}</p>
{% else %}<p>It is the machine this page runs on: nothing is installed again. Setting it up
takes a few minutes; it downloads what it runs.</p>{% endif %}
<p><strong>The control page moves then.</strong> Like every service of your network it opens on your VPN only, at
<code>{{ m.control_url }}</code>: put the phone or PC you hold on the VPN first
(<a href="/devices">Devices</a>), and log in there again when the machine is set up.</p>
<div class="actions"><form class="inline" method="post" action="/run" onsubmit="return confirm('{% if m.lost %}{{ lost_ask % (m.name, m.control_url) }}{% else %}Set up {{ m.name }} now? The control page moves to {{ m.control_url }}, on your VPN.{% endif %}')">{{ tok }}<input type="hidden" name="action" value="setup"><input type="hidden" name="only" value="1">
<input type="hidden" name="host" value="{{ m.name }}"><button class="primary">Set up</button></form></div>
{% elif m.phase == "install" %}{% if m.media and system(m.target).MEDIA == "board" %}{% set im = media_info(m.name) %}<p><strong>{{ board_words.ready }}</strong></p>
<p>{{ im.file }} <span class="muted">{{ (m.media / 1048576) | round | int }} MB</span><br><span class="muted">SHA-256</span> <code style="word-break:break-all">{{ im.sha256 or "" }}</code></p>
<div class="actions"><a class="btn primary" href="/hosts/{{ m.name }}/media" download>Download</a>
<a class="btn" href="/hosts/{{ m.name }}/card">Write card…</a>
<form class="inline" method="post" action="/hosts/{{ m.name }}/media/drop">{{ tok }}<button>Remove image</button></form></div>
{% for line in board_steps(m.builder) %}<p>{{ line }}</p>{% endfor %}
{% elif m.media %}<p><strong>1.</strong> Fetch its install media ({{ (m.media / 1048576) | round | int }} MB)
{% if m.role == "master" %}and upload them as an ISO at your hosting provider (a master on site: write them to a USB stick).
{% else %}and write them to a USB stick.{% endif %}
<span class="muted">Fedora Media Writer and balenaEtcher write sticks. The file holds this machine's secrets: delete it
from your computer afterwards.</span></p>
<div class="actions"><a class="btn" href="/hosts/{{ m.name }}/media">Fetch install media</a>
<form class="inline" method="post" action="/hosts/{{ m.name }}/media/drop">{{ tok }}<button>Remove install media</button></form></div>
<p><strong>2.</strong> {{ m.ram_boot or sentence(uimod.install_done_words(m.name, m.on_done, "them" if m.role == "master" else "the USB stick")) }}</p>
<p>{% if m.over_vpn %}<strong>3.</strong> {{ (over_vpn_key if m.luks_kept else over_vpn_words)[3:] }}{% else %}<strong>3.</strong> When it is on again:{% endif %}</p>{% else %}<p>{{ without_media(m) }} When the machine is installed and on:</p>{% endif %}
<div class="actions">{% if m.media and m.over_vpn and m.luks_kept %}<a class="btn" href="/hosts/{{ m.name }}">Show LUKS password</a> {% endif %}<form class="inline" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="setup">
<input type="hidden" name="only" value="1"><input type="hidden" name="host" value="{{ m.name }}">{% if m.address == "dhcp" and m.role != "master" and not m.over_vpn %}
<label for="at-{{ m.name }}">IP address{{ info("Its DHCP lease: the address your router gave it.") }}</label><p class="muted" style="margin:0 0 4px">The
router's page lists it under the name {{ m.name }}.</p><input id="at-{{ m.name }}" name="at" required>{% endif %}
<button class="primary"{% if m.address == "dhcp" and m.role != "master" and not m.over_vpn %} style="margin-top:8px"{% endif %}>Set up</button></form>
{% if not m.media %}<form class="inline" method="post" action="/hosts/{{ m.name }}/media/make">{{ tok }}<button>{{ board_words.build if system(m.target).MEDIA == "board" else "Make install media" }}</button></form>{% endif %}
{#- a rented server whose installation failed, or is wanted again: Retry and Set up never install it -#}
{% if m.installs_at and system(m.target).MEDIA != "board" %}{% set ask, confirmed = install_ask(m.name) %}<form class="inline" method="post" action="/run" onsubmit="return confirm({{ ask | tojson | forceescape }})">{{ tok }}
<input type="hidden" name="confirmed" value="{{ confirmed }}"><input type="hidden" name="action" value="setup"><input type="hidden" name="host" value="{{ m.name }}"><input type="hidden" name="again" value="1">
<button>Install at {{ m.installs_at }}</button></form>{% endif %}</div>
{% endif %}</div>{% endmacro %}"""

# a popup menu (the owner, 8 Dec 2026): the + in the corner (areas.ADD, the same in Kiwi Server); a machine's,
# a device's, a desktop's and a controller's ⋮ use item() inside one
MENUS = """{% macro item(name, line="", pic="") %}{% if pic %}{{ icon(pic) }}{% endif %}<span><b>{{ name }}</b>{% if line %}<small>{{ line }}</small>{% endif %}</span>{% endmacro %}
{% macro addmenu(pic="plus", sidebar=false) %}{% if add_menu %}<details class="pm start add" data-menu="add"><summary title="Add" aria-label="Add">{{ icon(pic) }}</summary>
<div class="pop" role="menu">{% for key, name, line, pic in add_menu %}{% if not loop.first and add_section.get(key, 3) != add_section.get(add_menu[loop.index0 - 1][0], 3) %}<hr>{% endif %}{% if key == "app" %}{% set names = shell.machines if shell and shell.machines else [] %}
{% if names %}<details class="sub" data-menu="add-app"{% if sidebar %} id="add-app"{% endif %}><summary class="mi" role="menuitem">{{ item(name, line, pic) }}<span class="go">›</span></summary>
<div class="sublist"><p class="mh">{{ add_app }}</p>{% for n, kind in names %}<a class="mi" role="menuitem" href="/hosts/{{ n }}/settings{{ "?section=parts" if adw_look() else "#s-role" }}">{{ item(n, kind) }}</a>{% endfor %}</div></details>
{% else %}<span class="mi" style="opacity:.55">{{ item(name, "No machine yet: add one first", pic) }}</span>{% endif %}
{% else %}<a class="mi" role="menuitem" href="{{ add_links[key] }}">{{ item(name, line, pic) }}</a>{% endif %}{% endfor %}</div></details>{% endif %}{% endmacro %}"""

TEMPLATES = {
    **pagelock.TEMPLATES, **joinlogin.TEMPLATES,
    "base.html": BASE,
    "menus.html": MENUS,
    "step.html": STEP,
    "setup.html": """{% extends "base.html" %}{% set bar = {"title": "Start a new network"} %}{% block main %}
{% macro field(q, name, value, err, preset="") %}{% if q.type == "choice" and q.options | length == 1 %}
<input type="hidden" name="{{ name }}" value="{{ q.options[0].value }}">{% else %}<div class="q"{% if q.when %} data-when="{{ q.when }}"{% endif %}>
<label{% if q.type != "apps" %} for="f-{{ name }}"{% endif %}>{{ q.label }}</label>
{% if q.help %}<p class="muted" style="margin:0 0 4px">{{ q.help }}</p>{% endif %}
{% if q.type == "apps" %}{% set start = (q.starts | selectattr("preset", "equalto", preset) | list or [{"apps": []}])[0].apps %}
<input type="hidden" class="apps-from" name="{{ name }}_from" value="{{ preset }}">
<div class="partpick" data-starts="{{ q.starts | tojson | forceescape }}">{% for g in q.groups %}<fieldset><legend>{{ g.category }}</legend>
{% for x in g.apps %}<label title="{{ x.title }}{% if x.text %}: {{ x.text }}{% endif %}"><input type="checkbox" name="{{ name }}" value="{{ x.name }}"
{%- if x.name in (start if value is string or value is none else value) %} checked{% endif %}><span class="part">{{ x.name }}</span></label>{% endfor %}</fieldset>{% endfor %}</div>
{% elif q.type == "choice" %}<select id="f-{{ name }}" name="{{ name }}">{% for o in q.options if not o.group %}
<option value="{{ o.value }}"{% if o.value == value %} selected{% endif %}>{{ o.label }}</option>{% endfor %}
{% for head, some in q.options | selectattr("group", "defined") | groupby("group") %}<optgroup label="{{ head }}">{% for o in some %}
<option value="{{ o.value }}"{% if o.value == value %} selected{% endif %}>{{ o.short or o.label }}</option>{% endfor %}</optgroup>{% endfor %}</select>
{% else %}<input id="f-{{ name }}" name="{{ name }}" value="{{ value }}"{% if q.secret %} type="password" autocomplete="off"{% endif %}>{% endif %}
{% if err %}<p class="bad">{{ err }}</p>{% endif %}</div>{% endif %}{% endmacro %}
{% macro lookup(q) %}<div class="q lookup" data-when="{{ q.when }}" data-names="{{ q.names | tojson | forceescape }}" data-by="{{ q.lookup }}">
<label>{{ q.label }}</label><p class="muted" style="margin:0 0 4px">{{ q.help }}</p>
<input type="hidden" name="hoster" value=""><input type="hidden" name="provider_server" value="">
<div class="hoster-ask"><label for="h-code">Setup code</label><p class="muted" style="margin:0 0 4px">The same as below: it
proves that this is your machine.</p><input id="h-code" autocomplete="off">
<div class="actions"><button type="button" class="hoster-go">Log in, pick</button></div></div>
<select class="hoster-list" style="display:none" aria-label="{{ q.label }}"></select>
<p class="hoster-say muted" aria-live="polite"></p></div>{% endmacro %}
<p class="muted">First-run setup: nothing is set up on this machine yet. The suggestions are fine for most networks.</p>
<details class="card"{% if back_error or back_offsite %} open{% endif %}><summary>Restore network…</summary>
<p>{% if back_offsite %}Use the offsite login and the recovery key that goes with the backup.{% else %}
Choose a machine that received the network backup and lets a new machine fetch it.{% endif %}</p>
{% if back_error and not back_file and not back_offsite %}<p class="banner bad">{{ back_error }}</p>{% endif %}
<form method="post" action="/setup/fetch" autocomplete="off">
<label for="f-at">Address of one of its machines</label><p class="muted" style="margin:0 0 4px">The rented server's, for example: 203.0.113.40.
Where its SSH has another port: 203.0.113.40:2222.</p>
<input id="f-at" name="machine" value="{{ back_machine }}" autocapitalize="off" spellcheck="false" required>
<label for="f-key">Recovery key</label><p class="muted" style="margin:0 0 4px">It starts with AGE-SECRET-KEY-.</p>
<input id="f-key" name="recovery" autocomplete="off" required>
<label for="f-pw">Network password</label><p class="muted" style="margin:0 0 4px">As it was last. It stays the same. Leave empty if admins log in with accounts.</p>
<input id="f-pw" type="password" name="password" autocomplete="current-password">
<label for="f-code">Setup code</label>{{ info("Shown where the control page was started: its terminal, or the log of kn-control.") }}
<input id="f-code" name="code" value="{{ back_code }}" required>
<p class="muted">When it is back, look at the machines' names on the first page: they should be yours.</p>
<div class="actions"><button class="primary">Restore network</button></div></form>
<details{% if back_error and back_file and not back_offsite %} open{% endif %}><summary>From a file…</summary>
<p>If you have a file, you need two things: a <strong>network backup</strong>
(a file named <code>fleet-….tar</code>, from <em>Backup to file</em> on the Backups page, or kept on one of your machines) and
its <strong>recovery key</strong>, the one the network had when that backup was made.</p>
<p class="muted">An older <code>fleet-….tar.enc</code> opens with its <strong>backup passphrase</strong> instead.
This machine then makes a new recovery key.</p>
{% if back_error and back_file and not back_offsite %}<p class="banner bad">{{ back_error }}</p>{% endif %}
<form method="post" action="/setup/restore" enctype="multipart/form-data" autocomplete="off">
<label for="b-copy">Network backup</label><input id="b-copy" type="file" name="copy" required>
<label for="b-key" id="b-key-l">Recovery key</label><p class="muted" id="b-key-h" style="margin:0 0 4px">It starts with AGE-SECRET-KEY-.</p>
<input id="b-key" name="recovery" autocomplete="off" required>
<script>
(function () {     // the older kind (openssl's "Salted__" in front, backup.kind) opens with its backup passphrase
  var copy = document.getElementById("b-copy"), key = document.getElementById("b-key");
  copy.addEventListener("change", function () {
    if (!copy.files[0]) return;
    copy.files[0].slice(0, 8).text().then(function (head) {
      var old = head === "Salted__";
      document.getElementById("b-key-l").textContent = old ? "Backup passphrase" : "Recovery key";
      document.getElementById("b-key-h").textContent = old ? "The one the network backup was made with." : "It starts with AGE-SECRET-KEY-.";
      key.type = old ? "password" : "text";
    });
  });
})();
</script>
<label for="b-code">Setup code</label>{{ info("Shown where the control page was started: its terminal, or the log of kn-control.") }}
<input id="b-code" name="code" value="{{ back_code }}" required>
<label for="b-pw">New network password</label><p class="muted" style="margin:0 0 4px">12 characters at least.
The network password from before stops working.</p>
<input id="b-pw" type="password" name="password" autocomplete="new-password">
<label for="b-pw2">The password again</label><input id="b-pw2" type="password" name="again" autocomplete="new-password">
<label style="display:flex;gap:8px;align-items:flex-start;font-weight:400"><input type="checkbox" name="unsigned" value="1" style="width:auto;margin-top:3px">
<span>Open it without a signature{{ info("Only for a network backup made before 2.170.0: nobody can tell whether it was changed.") }}</span></label>
<p class="muted">When it is back, look at the machines' names on the first page: they should be yours.</p>
<div class="actions"><button class="primary">Restore network</button></div></form></details>
<details{% if back_offsite %} open{% endif %}><summary>From offsite copy…</summary>
<p>Use this if the offsite copy includes a network backup, even if every machine is gone.</p>
<p>You need its <strong>login</strong> and the <strong>recovery key</strong>. One alone opens nothing.</p>
{% if back_offsite and back_offsite.error %}<p class="banner bad">{{ back_offsite.error }}</p>{% endif %}
<form method="post" action="/setup/offsite" autocomplete="off">
<label for="o-url">Offsite URL</label><p class="muted" style="margin:0 0 4px">As in the backup server's settings: https://… or sftp://….</p>
<input id="o-url" name="url" value="{{ back_offsite.url if back_offsite else '' }}" autocapitalize="off" spellcheck="false" required>
<label for="o-user">Offsite user name</label>
<input id="o-user" name="user" value="{{ back_offsite.user if back_offsite else '' }}" autocapitalize="off" spellcheck="false" required>
{% if back_offsite and back_offsite.fingerprints %}<div class="banner"><p>The SFTP server's host key:
{% for fp in back_offsite.fingerprints %}<code>{{ fp }}</code>{{ ", " if not loop.last }}{% endfor %}.
Is it the one its provider shows? Then send again: the password goes to that server only.</p></div>
<input type="hidden" name="fingerprint" value="{{ back_offsite.fingerprints[0].split()[0] }}">{% endif %}
<label for="o-pw">Offsite password</label>
<input id="o-pw" type="password" name="offsite_password" autocomplete="off" required>
<label for="o-key">Recovery key</label><p class="muted" style="margin:0 0 4px">It starts with AGE-SECRET-KEY-.</p>
<input id="o-key" name="recovery" autocomplete="off" required>
<label for="o-code">Setup code</label>{{ info("Shown where the control page was started: its terminal, or the log of kn-control.") }}
<input id="o-code" name="code" value="{{ back_code }}" required>
<label for="o-npw">New network password</label><p class="muted" style="margin:0 0 4px">12 characters at least.</p>
<input id="o-npw" type="password" name="password" autocomplete="new-password">
<label for="o-npw2">The password again</label><input id="o-npw2" type="password" name="again" autocomplete="new-password">
<p class="muted">When it is back, look at the machines' names on the first page: they should be yours.</p>
<div class="actions"><button class="primary">Restore network</button></div></form></details></details>
{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
<form method="post" action="/setup" autocomplete="off">
{% for step in steps %}<div class="card"><h2 style="margin-top:0">{{ step.step }}</h2>
<p>{{ step.intro }}</p>{% if step.notes %}<ul>{% for n in step.notes %}<li>{{ n }}</li>{% endfor %}</ul>{% endif %}
{% for q in step.questions if not q.advanced and q.type != "machines" %}
{% if q.type == "lookup" %}{{ lookup(q) }}{% else %}{{ field(q, q.id, values.get(q.id, q.default or ""), errors.get(q.id)) }}{% endif %}{% endfor %}
{% for q in step.questions if q.type == "machines" %}
<div id="machines">{% for m in machines %}{% set i = loop.index0 %}<div class="card machine"><div class="row"><strong>{{ "This machine" if m.this else "Node" }}</strong>
{% if not m.this %}<button type="button" class="drop">Remove</button>{% endif %}</div>
{% if m.this %}<p class="muted">Becomes your first node as it is, at {{ m.address }}.</p>
<input type="hidden" name="nodes.{{ i }}.address" value="{{ m.address }}">{% endif %}
{% for f in q.fields if not f.advanced and not (m.this and f.id == "address") %}{{ field(f, "nodes.%d.%s" % (i, f.id), m.get(f.id, ""), errors.get("nodes.%d.%s" % (i, f.id)), m.get("preset") or "cloud") }}{% endfor %}
<details><summary>More settings</summary>
{% for f in q.fields if f.advanced and not (m.this and f.id in ("target", "disk")) %}{{ field(f, "nodes.%d.%s" % (i, f.id), m.get(f.id, ""), errors.get("nodes.%d.%s" % (i, f.id))) }}{% endfor %}
</details></div>{% endfor %}</div>
{% if errors.get("nodes") %}<p class="bad">{{ errors.nodes }}</p>{% endif %}
<p class="muted" id="none">{{ q.none }}</p>
<div class="actions"><button type="button" id="add">{{ q.add }}</button></div>
<template id="machine"><div class="card machine"><div class="row"><strong>Node</strong>
<button type="button" class="drop">Remove</button></div>
{% for f in q.fields if not f.advanced %}{{ field(f, "nodes.N." + f.id, blank.get(f.id, ""), None, blank.get("preset") or "cloud") }}{% endfor %}
<details><summary>More settings</summary>
{% for f in q.fields if f.advanced %}{{ field(f, "nodes.N." + f.id, blank.get(f.id, ""), None) }}{% endfor %}
</details></div></template>{% endfor %}
{% set more = step.questions | selectattr("advanced") | list %}{% if more %}<details{% if step.id in open %} open{% endif %}>
<summary>More settings</summary>{% for q in more %}
{{ field(q, q.id, values.get(q.id, q.default or ""), errors.get(q.id)) }}{% endfor %}</details>{% endif %}
{% if step.id == "keys" %}
<label for="code">Setup code</label>{{ info("Shown where the control page was started: its terminal, or the log of kn-control.") }}
<input id="code" name="code" value="{{ values.get('code', '') }}">{% if errors.get("code") %}<p class="bad">{{ errors.code }}</p>{% endif %}
<label for="pw">Network password</label><p class="muted" style="margin:0 0 4px">12 characters at least. It opens
the secret store after every reboot of this machine.</p>
<input id="pw" type="password" name="password" autocomplete="new-password">
{% if errors.get("password") %}<p class="bad">{{ errors.password }}</p>{% endif %}
<label for="pw2">The password again</label><input id="pw2" type="password" name="again" autocomplete="new-password">
<div class="actions"><button class="primary">Start network</button></div>{% endif %}
</div>{% endfor %}</form>
<script>
(function () {
  var box = document.getElementById("machines"), tpl = document.getElementById("machine"), free = {{ free | tojson }};
  function shown() {
    var v = {};
    document.querySelectorAll("form [name]").forEach(function (e) { v[e.name] = e.value; });
    document.querySelectorAll("[data-when]").forEach(function (q) {
      var w = q.dataset.when, m, key, on = true, card = q.closest(".machine"), pre = "";
      if (card) { var f = card.querySelector("[name]"); pre = f.name.split(".").slice(0, 2).join(".") + "."; }
      if ((m = w.match(/^(\\w+) == '(.*)'$/))) { on = (v[pre + m[1]] !== undefined ? v[pre + m[1]] : v[m[1]]) === m[2]; }
      else if ((m = w.match(/^(\\w+) in (.*)$/))) { key = v[pre + m[1]] !== undefined ? v[pre + m[1]] : v[m[1]]; on = m[2].split(",").indexOf(key) >= 0; }
      q.style.display = on ? "" : "none";
    });
    document.getElementById("none").style.display = box.children.length ? "none" : "";
  }
  function number() {
    Array.prototype.forEach.call(box.children, function (card, i) {
      card.querySelectorAll("[name]").forEach(function (e) {
        e.name = e.name.replace(/^nodes\\.[^.]+\\./, "nodes." + i + ".");
        e.id = "f-" + e.name; });
      card.querySelectorAll("label[for]").forEach(function (l) { l.htmlFor = "f-" + l.htmlFor.replace(/^f-/, "").replace(/^nodes\\.[^.]+\\./, "nodes." + i + "."); });
    });
  }
  document.getElementById("add").addEventListener("click", function () {
    var card = tpl.content.firstElementChild.cloneNode(true), i = box.children.length;
    box.appendChild(card); number();
    var a = card.querySelector('[name$=".address"]'), n = card.querySelector('[name$=".name"]');
    if (a && free.addresses[i]) a.value = free.addresses[i];
    if (n && free.names[i]) n.value = free.names[i];
    shown();
  });
  document.addEventListener("click", function (e) {
    if (e.target.classList.contains("drop")) { e.target.closest(".machine").remove(); number(); shown(); }
  });
  document.addEventListener("change", shown);
  document.addEventListener("change", function (e) {                // another preset: its apps are ticked
    if (!/\\.preset$/.test(e.target.name || "")) return;
    var pick = e.target.closest(".machine").querySelector(".partpick");
    var start = JSON.parse(pick.dataset.starts).filter(function (s) { return s.preset === e.target.value; })[0] || {apps: []};
    pick.querySelectorAll("input").forEach(function (b) { b.checked = start.apps.indexOf(b.value) >= 0; });
    pick.parentNode.querySelector(".apps-from").value = e.target.value;
  });
  document.querySelectorAll(".lookup").forEach(function (box) {      // sign in at the hoster, pick the server
    var go = box.querySelector(".hoster-go"), say = box.querySelector(".hoster-say"), list = box.querySelector(".hoster-list");
    var code = box.querySelector("#h-code"), main = document.getElementById("code"), names = JSON.parse(box.dataset.names || "{}");
    var by = function () { return document.querySelector('[name="' + box.dataset.by + '"]').value; };
    var field = function (n) { return document.querySelector('[name="' + n + '"]'); };
    code.addEventListener("input", function () { if (main) main.value = code.value; });
    if (main) main.addEventListener("input", function () { code.value = main.value; });
    function failed(why) { say.textContent = "That did not work: " + why + ". Type the public IP address below instead."; go.disabled = false; }
    function take() {
      var r = JSON.parse(list.value); field("provider_server").value = r.id; field("master_address").value = r.address;
      say.textContent = "Its public IP address is " + r.address + ".";
    }
    list.addEventListener("change", take);
    function poll(handle, name, opened) {
      fetch("/setup/hoster/" + encodeURIComponent(handle), {cache: "no-store"}).then(function (r) { return r.json(); }).then(function (s) {
        if (s.error && !s.state) return failed(s.error);
        if (s.state === "failed") return failed(s.error || "no answer");
        if (s.url && !opened) {
          opened = true; say.innerHTML = "";
          var a = document.createElement("a"); a.href = s.url; a.target = "_blank"; a.rel = "noopener"; a.textContent = "Log in to " + name;
          say.append(a, " in a new tab and confirm it there; setup continues automatically.");
        }
        if (s.state !== "listed") return setTimeout(function () { poll(handle, name, opened); }, 2000);
        list.innerHTML = "";
        s.rows.forEach(function (r) { var o = document.createElement("option"); o.value = JSON.stringify({id: r.id, address: r.address}); o.textContent = r.label; list.appendChild(o); });
        field("hoster").value = handle; list.style.display = ""; box.querySelector(".hoster-ask").style.display = "none"; take();
      }).catch(function () { setTimeout(function () { poll(handle, name, opened); }, 4000); });
    }
    go.addEventListener("click", function () {
      var p = by(), name = names[p] || p;
      go.disabled = true; say.textContent = "Asking " + name + "…";
      fetch("/setup/hoster", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({provider: p, code: code.value})})
        .then(function (r) { return r.json(); }).then(function (d) { if (d.error) return failed(d.error); poll(d.handle, name, false); })
        .catch(function () { failed("this page did not answer"); });
    });
  });
  if ({{ guess | tojson }}) {       // the machine could not tell (a container): what this browser says
    // the layout and the countries of each language Debian has a locale for, the first where the browser's is none of
    // them (Kiwi's FromPhone.kt has the same); another language: the machine's own answers stay
    var f = function (n) { return document.querySelector('[name="' + n + '"]'); }, lang = (navigator.language || "en-US").split("-");
    var tongues = {en: "us US GB AU CA IE NZ ZA SG HK PH DK", de: "de DE AT CH BE LU LI IT", fr: "fr FR BE CA CH LU", it: "it IT CH",
                   es: "es ES", pt: "pt PT BR", nl: "us NL BE", da: "dk DK", sv: "se SE FI", nb: "no NO", fi: "fi FI", pl: "pl PL",
                   cs: "cz CZ", sk: "sk SK", hu: "hu HU", sl: "si SI", hr: "hr HR", ro: "ro RO", tr: "tr TR"};
    var layouts = {en_GB: "gb", de_AT: "at", de_CH: "ch", fr_CH: "ch", it_CH: "ch", fr_BE: "be", nl_BE: "be", de_BE: "be", fr_CA: "ca",
                   pt_BR: "br", sv_FI: "fi"};
    var tz = Intl.DateTimeFormat().resolvedOptions().timeZone, l = lang[0].toLowerCase(), t = (tongues[l] || "").split(" ");
    if (tz && f("timezone")) f("timezone").value = tz;
    if (t[1]) {
      var cc = (lang[lang.length - 1] || "").toUpperCase(), there = l + "_" + (t.indexOf(cc) > 0 ? cc : t[1]);
      if (f("locale")) f("locale").value = there + ".UTF-8";
      if (f("keyboard")) f("keyboard").value = layouts[there] || t[0];
    }
  }
  shown();
})();
</script>{% endblock %}""",
    "recovery.html": """{% extends "base.html" %}{% set bar = {"title": "Your network is restored" if restored else "Your network is made"} %}{% block main %}
{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
<div class="card"><p><strong>{{ "New r" if restored else "R" }}ecovery key. Write it down before you leave this page</strong>, on paper or in a password manager.
If you forget the network password, it is the only way back into the secret store.</p>
<p>Keep it outside the machines it opens: a password manager that runs on one of them is lost with it.</p>
{% if restored %}<p>The network backup had no secret store: this machine made one. From now on this key opens your network
backups, not the backup passphrase.</p>{% endif %}
<pre style="font-size:1.05rem">{{ recovery }}</pre>
{% if csrf %}<form method="post" action="/recovery-kept" autocomplete="off"><input type="hidden" name="csrf" value="{{ csrf }}">
<input type="hidden" name="restored" value="{{ 1 if restored }}"><input type="hidden" name="alone" value="{{ 1 if alone }}">
<label for="rk-typed">Its last 8 characters</label><input id="rk-typed" name="typed" required minlength="8" maxlength="8" autocomplete="off" autocapitalize="characters" spellcheck="false">
<div class="actions"><button class="primary">Continue</button></div></form>{% else %}<div class="actions"><a class="btn primary" href="/">Continue</a></div>{% endif %}</div>
{% if restored %}<p class="muted">Next, on the page that follows: are these your machines?</p>{% else %}
<p class="muted">Next, set up the machines one after the other.{% if not alone %} Start with the master.
Put your phone or computer on the VPN before you set up the first node.{% endif %}</p>{% endif %}{% endblock %}""",
    "recover.html": """{% extends "base.html" %}{% set bar = {"title": "A new password with the recovery key", "back": "/login", "to": "Log in"} %}{% block main %}
<form method="post" action="/recover" class="card" autocomplete="off">
<label for="rk">Recovery key</label><p class="muted" style="margin:0 0 4px">It starts with AGE-SECRET-KEY-.</p>
<input id="rk" name="recovery" autocomplete="off">
<label for="pw">New password</label><p class="muted" style="margin:0 0 4px">12 characters at least.</p>
<input id="pw" type="password" name="password" autocomplete="new-password">
<label for="pw2">The password again</label><input id="pw2" type="password" name="again" autocomplete="new-password">
{% if error %}<p class="bad">{{ error }}</p>{% endif %}
<div class="actions"><button class="primary">Set password</button></div></form>
<div class="card"><h2>Recovery key lost?</h2><p>A controller asks for a credential reset: Kiwi Server, <em>Controllers</em>.
After 24 hours it sets a new network password and recovery key. A second admin controller can confirm it at once.</p></div>{% endblock %}""",
    "index.html": """{% extends "base.html" %}{% set bar = {"title": "Overview", "sub": checked_line(looked, looking),
"tip": ("Checked " ~ ago(looked) ~ " ago. A status check runs every ten minutes by itself.") if looked else ""} %}{% block main %}
{% set bad = machines|selectattr("state", "in", ["bad", "down"])|list %}{% set warn = machines|selectattr("state", "equalto", "warn")|list %}
{% set running = machines|rejectattr("phase", "in", ["enroll", "build", "install", "invalid", "bare"])|list %}
{% if machines and not running %}<div class="banner ok">Your network is made. Now its machines, one after the other.</div>
{% elif machines|selectattr("moving")|list and not bad %}<div class="banner">{{ (machines|selectattr("moving")|list)[0].name }} sets itself up</div>
{% elif looking or not looked %}<div class="banner warn">Checking your machines… this takes a minute.</div>
<script>setTimeout(function(){location.replace(location.pathname + '?auto=1')},6000)</script>
{% elif bad %}<div class="banner bad">{{ bad|length }} of {{ machines|length }} machines {{ "is" if bad|length == 1 else "are" }} critical or unreachable</div>
{% elif silent %}<div class="banner bad">{{ silent|length }} {{ "service is" if silent|length == 1 else "services are" }} unreachable</div>
{% elif warn %}<div class="banner warn">Everything runs. {{ warn|length }} {{ "machine has a warning" if warn|length == 1 else "machines have warnings" }}.</div>
{% elif machines|selectattr("state", "in", ["restarting", "off"])|list %}<div class="banner ok">Nothing is wrong. {{ machines|selectattr("state", "in", ["restarting", "off"])|list|length }} restarting or switched off.</div>
{% else %}<div class="banner ok">{{ "All " ~ machines|length ~ " machines are OK" if machines|length != 1 else "The machine is OK" }}</div>{% endif %}
{% if error %}<p class="bad">{{ error }}</p>{% endif %}
{% if stats %}<div class="stats">{% for x in stats %}<a class="stat" href="{{ x.href }}"><span class="lbl">{{ x.label }}</span>
<b class="{{ x.level }}">{{ x.value }}{% if x.of is defined %}<small> of {{ x.of }}</small>{% endif %}</b><span class="cap">{{ x.caption }}</span></a>{% endfor %}</div>{% endif %}
{% if masters %}<h2>Masters{{ info("Every machine and device has the same VPN address on both masters. When one is unreachable, the other carries the network.") }}</h2>
<div class="list">{% for x in masters %}<a class="row" href="/hosts/{{ x.name }}"><span class="rt">{{ x.name }}<small><code>{{ x.address or x.mesh }}</code>{% if x.away_from %} · {{ x.away_from }}{% endif %}</small></span>
<span class="badge {{ x.level }}">{{ x.words }}</span></a>{% endfor %}</div>
{% if carries %}<p class="small" style="margin:-8px 0 0">{{ carries }}.</p>{% endif %}{% endif %}
{#- what wants a look, as Kiwi Server's: one boxed list, a row each with its dot, what it is, and the buttons on the right -#}
{% set heed = (gone or []) or (leftover or []) or silent or emergencies or changed or newer or (not shared_home and machines|selectattr("engine")|rejectattr("engine.state", "in", ["current", "held"])|list) %}
{% if emergencies %}<span id="emergencies"></span>{% endif %}{% if heed %}<div class="list">
{% for e in gone %}<div class="row"><span class="dot {{ "warn" if e.kind in ["waiting", "restarted", "unlocked"] else "bad" }}"></span>
<span class="rt">{{ e.host }}<small>{{ e.text }}.</small>
{% if e.kind == "waiting" %}<small>Nothing is done yet: a short break is normal.</small>
{% elif e.kind == "restarted" %}<small>It needs a few minutes to come back. The audit log says when it was done.</small>
{% elif e.kind == "unlocked" %}<small>It needs a minute or two to start. The audit log says when it was done.</small>
{% elif e.kind == "locked" %}<small>Open the machine's page: <em>Unlock disk</em> is there.</small>
{% elif e.kind == "tell" %}<small>The control node does not reboot it. <a href="/help#gone">What you can do, and the runbook that lets the control node reboot it.</a></small>{% endif %}</span>
<span class="ra"><a class="btn" href="/hosts/{{ e.host }}">Open</a></span></div>{% endfor %}
{% for x in leftover or [] %}<div class="row"><span class="dot warn"></span><span class="rt">{{ x.name }}<small>The one-time VPN that the QR code of {{ x["for"] }} brought along is still there: its time is up and a master
did not take it off ({{ x.said }}).{{ info("It is tried again by itself, later each time; each master ends it by itself as well.") }}</small></span>
<span class="ra"><a class="btn" href="/devices">Devices</a></span></div>{% endfor %}
{% for s in silent %}<div class="row"><span class="dot bad"></span><span class="rt">{{ s.label }}<small>It does not answer at {{ s.site }}, for {{ age(now - s.since) }}.
{{- info("The service gave no page; its machine may still say that everything runs. Apply sets it up again; its Logs are under Details.") }}</small></span>
<span class="ra"><a class="btn" href="/hosts/{{ s.host }}">Open {{ s.host }}</a></span></div>{% endfor %}
{% for e in emergencies or [] %}<div class="row"><span class="dot bad"></span><span class="rt">Incident<small>{{ e.text }}</small>
<small>{% if e.by %}No more notifications.{% else %}Notifications go out on every channel that is set, and again every 15 minutes until someone acknowledges it.{% endif %}</small></span>
<span class="ra">{% if e.by %}<span class="muted small">Acknowledged by {{ e.by }}</span>{% else %}<form class="inline" method="post" action="/ack">{{ tok }}
<input type="hidden" name="key" value="{{ e.key }}"><button class="primary">Acknowledge</button></form>{% endif %}</span></div>{% endfor %}
{% if changed %}<div class="row"><span class="dot warn"></span><span class="rt">Not applied
<small>{{ changed|join(", ") }}: {{ "its" if changed|length == 1 else "their" }} settings changed, or something elsewhere that reaches
{{ "it" if changed|length == 1 else "them" }} (a new name the DNS must know, a public name the master hands on). Until applied,
{{ "it keeps" if changed|length == 1 else "they keep" }} the old.</small></span>
<form class="ra" method="post" action="/run-many" onsubmit="return confirm('Apply {{ changed|join(", ") }} now? Apps that changed restart for a moment.')">{{ tok }}
<input type="hidden" name="action" value="apply">{% for h in changed %}<input type="hidden" name="host" value="{{ h }}">{% endfor %}
<button class="primary">Apply{{ "" if changed|length == 1 else " all " ~ changed|length }}</button></form></div>{% endif %}
{% if newer %}<div class="row"><span class="dot warn"></span><span class="rt">A newer kiwi-server release changes {{ newer|length }} machine{{ "" if newer|length == 1 else "s" }}
<small>{{ newer|join(", ") }}: a network update brings them.</small></span>
<form class="ra" method="post" action="/run" onsubmit="return confirm('Update the network now? This takes a while; apps that changed restart for a moment.')">{{ tok }}
<input type="hidden" name="action" value="update"><button>Update network</button></form></div>{% endif %}
{% for m in machines if m.engine and m.engine.state not in ["current", "held"] and not shared_home %}<div class="row"><span class="dot {{ "bad" if m.engine.state == "failed" else "" }}"></span>
<span class="rt">{{ m.name }}<small>{{ engine_words(m.engine) }}</small></span>
<span class="ra">{% if m.engine.state == "failed" %}<form class="inline" method="post" action="/hosts/{{ m.name }}/again">{{ tok }}<button>Try again</button></form>{% endif %}<a class="btn" href="/hosts/{{ m.name }}">Open</a></span></div>{% endfor %}
</div>{% endif %}
{% set todo = machines|selectattr("problems")|list %}{% if todo %}<h2>Problems</h2><div class="list">
{% for m in todo %}{% for p in m.problems %}<div class="row"><span class="dot {{ p.level }}"></span>
{% set tip = p.hint or hint(p.text) %}<span class="rt">{{ m.name }}<small>{{ p.text }}</small>{% if tip %}<small>{{ tip }}</small>{% endif %}</span>
<span class="ra">{% from "acts.html" import acts with context %}{{ acts(m, p, tok) }}
{% if p.level == "warn" and p.key in quietable %}<form class="inline" method="post" action="/hosts/{{ m.name }}/quiet">{{ tok }}
<input type="hidden" name="key" value="{{ p.key }}"><button title="It stays as a note on the machine's page; Muted warnings in its settings bring it back">Mute</button></form>{% endif %}
<a class="btn" href="/hosts/{{ m.name }}">Open</a></span></div>{% endfor %}{% endfor %}</div>{% endif %}

{% from "step.html" import step with context %}
{% set fresh = machines|selectattr("moving")|list + machines|selectattr("phase", "in", ["enroll", "build", "install", "invalid", "bare"])|list %}
{% if fresh %}<h2>Setup steps</h2><p class="muted">One machine after the other{% if not alone %}: the master first{% endif %}.</p>
{% for m in fresh %}{{ step(m, tok) }}{% endfor %}{% endif %}

{% if wide %}<h2>Network map</h2><div class="card pic"><div class="wide">{{ wide }}</div><div class="narrow">{{ narrow }}</div>
<p class="muted small" style="margin:10px 0 0">Every machine holds a link to the master. A green line: the machine answers; a grey, broken one: it does not, or is not installed. Dashed: over the Internet, from another site. Violet dots: what a linked network may reach here; in violet below it, what it opens to you. Point at a machine or a network to see its lines.</p></div>{% endif %}
<h2>Shortcuts</h2><div class="list">
<a class="row" href="/machines"><span class="rt">Machines<small>The state of each, add one, update the network</small></span></a>
<a class="row" href="/services"><span class="rt">Services<small>Open what runs on them, with its logins</small></span></a>
<a class="row" href="/add"><span class="rt">Add device<small>{% if alone %}Without a master: your services on site{% else %}Phone or PC: VPN, desktop, controller{% endif %}</small></span></a>
{% if not alone %}<a class="row" href="/access"><span class="rt">Access rules<small>Which groups and linked networks reach which machine or service</small></span></a>{% endif %}</div>
{% endblock %}""",
    "machines.html": """{% extends "base.html" %}{% set bar = {"title": "Machines", "sub": checked_line(looked, looking),
"tip": ("Checked " ~ ago(looked) ~ " ago.") if looked else ""} %}{% block main %}
{% set running = machines|rejectattr("phase", "in", ["enroll", "build", "install", "invalid", "bare"])|list %}
{% if not machines %}<div class="row"><span class="muted">No machines yet.</span><a class="btn primary" href="/machines/add">Add machine</a></div>{% else %}
<div class="counts"><a class="count{{ " on" if not t.q }}" href="/machines"><b>{{ t.all }}</b> {{ "machine" if t.all == 1 else "machines" }}</a>
{% for c in t.counts %}<a class="count {{ c.level }}{{ " on" if ("state:" ~ c.key) in t.q.split() }}" href="/machines?q={{ toggled(t.q, "state", c.key)|urlencode }}"
title="Show only these"><b>{{ c.n }}</b> {{ c.words }}</a>{% endfor %}</div>
<form class="mfilter" method="get" action="/machines" role="search"><input type="search" name="q" value="{{ t.q }}" aria-label="Filter the machines"
placeholder="Filter: a name, state:unreachable, site:{{ t.sites[0]|slug }}, app:dns, role:node"{% if t.q %} autofocus{% endif %}>
<button>Filter</button>{% if t.q %}<a class="btn" href="/machines">Show all</a>{% endif %}<a class="btn primary" href="/machines/add">Add machine</a></form>
{% if t.filtered %}<p class="muted small" style="margin:0 0 8px">{{ t.shown }} of {{ t.all }} shown. This view has its own address: bookmark it.</p>{% endif %}
{% if not t.shown and not t.desks %}<p class="muted">No machine matches. A filter is words like <code>state:unreachable</code>, <code>site:NAME</code>,
<code>app:NAME</code>, <code>role:node</code>, or a piece of a machine's name; several narrow it down.</p>{% endif %}
<form method="post" action="/run-many" id="mt">{{ tok }}
{% for g in t.groups %}<details class="site" open><summary><b>{{ g.site }}</b> <span class="muted">({{ g.machines|length + (g.desktops or [])|length }})</span>
<span class="sitec">{% if g.fine %}<span class="ok">all OK</span>{% else %}{% for c in g.counts %}<span class="{{ c.level }}">{{ c.n }} {{ c.words }}</span>{{ " · " if not loop.last }}{% endfor %}{% endif %}</span></summary>
<div class="scroll"><table class="tbl mt"><thead><tr><th class="tick"><input type="checkbox" aria-label="Tick all of {{ g.site }}"
onclick="for(const b of this.closest('table').querySelectorAll('tbody input[type=checkbox]'))b.checked=this.checked;mtn()"></th>
<th class="cm">Machine</th><th class="cs">State</th><th class="w2 cr">Role</th><th class="w3 cp">Apps</th><th class="w2 cd" title="CPU load per core, RAM in use, the fullest disk">CPU RAM SSD</th><th class="w3 cb">Backup</th><th class="w4 cb" title="When settings were last applied to it">Last apply</th><th class="w4 cb">Last report</th></tr></thead><tbody>
{% for m in g.machines %}<tr><td class="tick">{% if m.phase not in fresh %}<input type="checkbox" name="host" value="{{ m.name }}" aria-label="Tick {{ m.name }}" onclick="mtn()">{% endif %}</td>
<td><a href="/hosts/{{ m.name }}"><b>{{ m.name }}</b></a>{% if g.masters and m.site and m.site != "home" %} <span class="sm">{{ m.site }}</span>{% endif %}{% if m.mesh %} <span class="sm" title="Its range for phones with the plain WireGuard app: it translates it to the VPN subnet">{{ m.mesh }}</span>{% endif %}{% for x in m.tags %} <span class="sm">{{ x }}</span>{% endfor %}{% if m.moved %} <span class="sm" title="{{ m.name }} reports from {{ m.site }}; its settings say {{ m.written_site }}">moved here</span>{% endif %}{% if m.waiting %} <span class="sm warn" title="An apply did not reach it. It gets it by itself when it answers again.">apply waits</span>{% endif %}</td>
<td><span class="badge {{ level(m.st) }}{{ " busy" if looking }}"{% if m.story %} title="{{ m.story }}"{% endif %}>{{ stword(m.st) }}</span></td>
<td class="w2">{{ kind(m.role, m.standby_of) }}</td>
<td class="w3 parts"{% if m.part_titles %} title="{{ m.part_titles|join(", ") }}"{% endif %}>{% if m.part_all %}<div class="pcw"><div class="pc">{% for p in m.part_all %}<span class="part">{{ p }}</span>{% endfor %}</div><span class="part more pm"></span></div>{% else %}-{% endif %}</td>
<td class="w2">{% for b in m.bars %}<span class="mini" title="{{ b.label }} {{ b.pct }} %: {{ b.more }}"><span class="fill {{ b.level }}" style="width:{{ b.pct }}%"></span></span>{% else %}<span class="sm">-</span>{% endfor %}</td>
<td class="w3">{% set bk = m.facts.backup %}{% if bk and bk.age is not none %}<span class="{{ "warn" if bk.age > 172800 }}">{{ age(bk.age) }} ago</span>{% elif bk %}<span class="bad">never</span>{% else %}<span class="sm">-</span>{% endif %}</td>
<td class="w4 sm">{% if m.applied %}{{ ago(m.applied) }} ago{% else %}-{% endif %}</td>
<td class="w4 sm">{% if m.seen %}{{ ago(m.seen) }} ago{% else %}-{% endif %}</td></tr>
{% endfor %}{% for d in g.desktops or [] %}<tr><td class="tick"><input type="checkbox" name="desk" value="{{ d.name }}" aria-label="Tick {{ d.name }}" onclick="mtn()"></td><td><a href="/desktops/{{ d.name }}"><b>{{ d.name }}</b></a></td>
<td><span class="badge {{ d.level if d.level != "dim" }}">{{ deskword(d.state) }}</span></td><td class="w2">{{ d.kind }}</td>
<td class="w3">{{ d.system or "-" }}{% if d.line %} <span class="sm">{{ d.line }}</span>{% endif %}</td><td class="w2"></td><td class="w3"></td><td class="w4"></td><td class="w4"></td></tr>
{% endfor %}</tbody></table></div></details>{% endfor %}
<script>function pfit(){for(const c of document.querySelectorAll('.pc')){const k=[...c.children];if(!k.length)continue;const n=k.filter(x=>x.offsetTop>k[0].offsetTop).length;c.nextElementSibling.textContent=n?'+'+n:''}}pfit();addEventListener('resize',pfit)</script>
<div class="mbar" id="mbar" hidden><span id="mn"></span><span id="mbm"><button name="action" value="status">Check now</button><button name="action" value="plan">Preview</button>
<button name="action" value="apply" onclick="return confirm('Apply to the ticked machines now? Apps that changed restart for a moment.')">Apply</button>
<button name="action" value="reboot" onclick="return confirm('Reboot the ticked machines? One after the other, the next when the one before is back.')">Reboot</button></span>
<span id="mbd"><button name="action" value="desk-update" title="OS update of the ticked desktops, now">Update OS</button><button name="action" value="desk-restart" title="The ticked managed desktops restart; whoever is logged in has 5 minutes">Restart</button><button name="action" value="desk-profile" title="The network's CA and VPN set up again on the ticked desktops">Apply profile</button></span>
<span class="muted small">One after the other; one that fails does not stop the others.</span></div></form>
<script>function mtn(){const m=document.querySelectorAll('#mt tbody input[name=host]:checked').length,d=document.querySelectorAll('#mt tbody input[name=desk]:checked').length,b=document.getElementById('mbar');
b.hidden=!(m||d);document.getElementById('mbm').hidden=!m;document.getElementById('mbd').hidden=!d;
document.getElementById('mn').textContent=[m?m+(m==1?' machine':' machines'):'',d?d+(d==1?' desktop':' desktops'):''].filter(Boolean).join(' and ')+' ticked:'}mtn()</script>
{% endif %}


{% if running %}<h2>Network update</h2><div class="card"><p>Brings every machine to your network's current settings and the
newest versions of its apps, one machine after the other. <span class="muted">Apps that changed restart for a
moment. Do it now and then, and after changing Network settings.</span></p>
<form method="post" action="/run" onsubmit="return confirm('Update the network now? This takes a while; apps that changed restart for a moment.')">{{ tok }}
<input type="hidden" name="action" value="update"><button class="primary">Update network</button></form></div>{% endif %}

<p class="muted"><a href="/settings">Network settings</a>: time zone, OS updates and what else the machines share.</p>
{% endblock %}""",
    "services.html": """{% extends "base.html" %}{% block main %}
<p class="sub">What runs on your machines. A service opens from a device on your VPN; one that is
open to the Internet or to Tor says so.</p>
{% if everything %}<div class="stats"><div class="stat ok"><span class="lbl">Up</span><b>{{ up }}</b></div>
<div class="stat {{ "bad" if down else "" }}"><span class="lbl">Down</span><b>{{ down }}</b></div>
<div class="stat"><span class="lbl">On the Internet</span><b>{{ public }}</b></div>
<div class="stat"><span class="lbl">Onion services</span><b>{{ tor }}</b></div></div>
<div class="scroll"><table class="tbl"><thead><tr><th>Service</th><th class="wide">Machine</th><th>State</th><th class="wide">Last 90 days</th><th>Availability</th><th class="wide wide2">Response time</th><th class="wide">Exposure</th></tr></thead><tbody>
{% for t in everything %}<tr><td><b>{{ t.label }}</b><br><a class="sm" href="https://{{ t.site }}" target="_blank" rel="noopener">{{ t.site }}</a>
<br><span class="sm">{% if t.module %}<a href="/hosts/{{ t.machine }}/settings#s-mod-{{ t.module }}" title="What the network sets for the app: web addresses, registration, sizes, switches">Settings</a>{% endif %}
{% if t.admin %} · <a href="https://{{ t.site }}{{ t.admin }}" target="_blank" rel="noopener" title="{{ t.label }}'s own admin page: users, rooms, repositories">Admin page</a>{% endif %}
{% if t.login %} · <a href="/hosts/{{ t.machine }}?tab=services#logins">login</a>{% endif %}</span></td>
<td class="wide"><a href="/hosts/{{ t.machine }}">{{ t.machine }}</a></td>
<td>{% if t.down %}<span class="badge bad">Down</span>{% elif t.asked %}<span class="badge ok">Up</span>{% else %}<span class="badge">Pending</span>{% endif %}
{% if t.since and t.asked %}<br><span class="sm">for {{ age(now - t.since) }}</span>{% endif %}</td>
<td class="wide"><div class="spark">{% for b in t.bars %}<span class="{% if b.pct is none %}none{% elif b.pct >= 99.9 %}up{% elif b.pct >= 99 %}dip{% elif b.pct >= 90 %}part{% else %}down{% endif %}" style="height:{{ 100 if b.pct is none or b.pct >= 99.9 else [b.pct, 25]|max|int }}%" title="{{ b.day }}: {% if b.pct is none %}not checked{% else %}{{ "%.1f"|format(b.pct) }} % available{% endif %}"></span>{% endfor %}</div></td>
<td>{% if t.uptime is none %}<span class="sm">–</span>{% else %}<span class="badge plain {{ "ok" if t.uptime >= 99 else "warn" if t.uptime >= 90 else "bad" }}">{{ "%.2f"|format(t.uptime) if t.uptime < 100 else "100" }} %</span>{% endif %}</td>
<td class="wide wide2">{% if t.ms is not none %}{{ t.ms }} <span class="sm">ms</span>{% else %}<span class="sm">–</span>{% endif %}</td>
<td class="wide"><span class="badge plain">VPN</span>{% if t.public %} <span class="badge plain warn">Internet</span>{% endif %}
{% if t.onion %} <span class="badge plain" title="http://{{ t.onion.address }}{% if t.onion.clients %} — only {{ t.onion.clients|join(", ") }}{% endif %}" style="cursor:copy"
onclick="navigator.clipboard.writeText('http://{{ t.onion.address }}');this.textContent='copied'">Tor{% if t.onion.clients %} (client authorization){% endif %}</span>{% endif %}</td></tr>{% endfor %}</tbody></table></div>
{% else %}<p class="muted">No services yet: they come with the machines.</p>{% endif %}
<p class="muted small"><b>Settings</b>: what the network sets for the app (its web addresses, registration, sizes, switches).
<b>Admin page</b>: the app's own, for what is inside it (users, rooms, repositories); its admin login is under the machine's Logins.<br>
90 days ago on the left, today on the right. A Tor badge copies the onion address: it opens in Tor Browser,
without your VPN. <a href="/access#tor">Onion services and client authorization</a> · <a href="/status">Status page</a></p>
{% endblock %}""",

    "desktop.html": """{% extends "base.html" %}{% set bar = {"title": d.name, "sub": (d.kind or "desktop")|lower, "back": "/machines", "to": "Machines"} %}
{% block acts %}{% from "menus.html" import item %}<details class="pm flat" data-menu="desktop-page"><summary title="More for {{ d.name }}" aria-label="More for {{ d.name }}">{{ icon("dots") }}</summary>
<div class="pop" role="menu"><form method="post" action="/desktops/{{ d.name }}/join">{{ tok }}<button class="mi" role="menuitem">{{ item("Enrolment code…", "A new one-time code for Kiwi Agent on it") }}</button></form>
<form method="post" action="/desktops/{{ d.name }}/media">{{ tok }}<button class="mi" role="menuitem">{{ item("Make install media", inst_words ~ ": an encrypted install that enrols it, about 1.3 GB") }}</button></form>
<a class="mi" role="menuitem" href="/desktops/{{ d.name }}?tab=settings#install">{{ item("Install settings", "What its install media install") }}</a>
<form method="post" action="/desktops/{{ d.name }}/remove" onsubmit="return confirm('Remove {{ d.name }}? The network refuses its reports from now on, and it is taken off the VPN.')">{{ tok }}
<button class="mi" role="menuitem">{{ item("Remove…", "Its reports are refused, and it goes off the VPN") }}</button></form></div></details>{% endblock %}{% block main %}
<p class="lead"><span class="badge {{ d.level if d.level != 'dim' }}">{{ deskword(d.state) }}</span><span>{{ d.kind }}{% if f.os %} · {{ f.os }}{% endif %} · at {{ d.site }}{% if d.line %} · {{ d.line }}{% endif %}</span></p>
{% if said %}<p class="banner ok">{{ said }}</p>{% endif %}{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
{% if join %}{{ join_card(d.name, join) }}{% endif %}{% if invite %}{{ invite_card(d.name, invite) }}{% endif %}
{% if media_old %}<div class="card"><p>{{ media_old_words }}</p>
<div class="actions"><form class="inline" method="post" action="/desktops/{{ d.name }}/media-drop">{{ tok }}<button>Remove install media</button></form></div></div>
{% elif media %}<div class="card"><p><b>Its install media</b> ({{ (media / 1048576)|round|int }} MB): write them to a USB stick (balenaEtcher,
Rufus, GNOME Disks) and start {{ d.name }} from it. It installs its operating system on an encrypted disk (its LUKS password is asked at the install)
and is enrolled at its first start, once, within 14 days.</p>
<div class="actions"><a class="btn primary" href="/desktops/{{ d.name }}/media">Fetch install media</a>
<form class="inline" method="post" action="/desktops/{{ d.name }}/media-drop">{{ tok }}<button>Remove install media</button></form></div></div>{% endif %}
{% if takes %}<div class="actions"><form class="inline" method="post" action="/desktops/{{ d.name }}/update">{{ tok }}<button title="OS update, now: rpm-ostree or apt">Update OS</button></form>
<form class="inline" method="post" action="/desktops/{{ d.name }}/profile">{{ tok }}<button title="Reapply CA and VPN">Apply profile</button></form>
{% set en = desk_enforce(d.name, f, managed) %}{% if en %}<form class="inline" method="post" action="/desktops/{{ d.name }}/enforce" onsubmit='return confirm({{ (en.ask[0] ~ " " ~ en.ask[1]) | tojson }})'>{{ tok }}<button class="primary" title="{{ en.line }}">Enforce again</button></form>{% endif %}</div>{% endif %}
{% from "tabs.html" import desktop_tabs %}{{ desktop_tabs(d.name, tab) }}
{% if tab == "overview" %}{% if luks_password %}<details class="card"><summary><b>LUKS password</b>{{ info("Fallback when no Tang server answers at boot.") }}</summary>
<p>{% if luks_password is true %}<a class="btn" href="/desktops/{{ d.name }}?show=luks">Show</a>{% else %}<code class="jc">{{ luks_password }}</code>{% endif %}</p></details>{% endif %}
<div class="card"><dl>
<dt>State</dt><dd>{{ deskword(d.state) }}{% if seen %} <span class="muted">(last report {{ age(seen) }} ago)</span>{% endif %}</dd>
<dt>Site</dt><dd>{{ d.site }}</dd><dt>Operating system</dt><dd>{{ f.os or "-" }}</dd>
<dt>VM host</dt><dd>{{ box_of or ("bare metal" if f.box else "-") }}</dd>
<dt>VPN</dt><dd>{% if f.vpn %}{{ f.vpn | map(attribute="link") | join(", ") }}{% else %}none{% endif %}</dd>
{% if exit_master %}<dt>Exit{{ info("Full tunnel: all its traffic goes through the VPN and out through the master its group exits by (the first master, unless the group names another), and through the other while that one is unreachable. Its machine agent moves it.") }}</dt><dd>through {{ exit_master }}</dd>{% endif %}
{% set en = enrol_words({"enrol": enrol}) %}{% if en %}<dt>Enrolment{{ info(en[2]) }}</dt><dd><span class="badge {{ en[1] }}">{{ en[0] }}</span></dd>{% endif %}
{% set kw = killswitch_words({"facts": f, "kind": "managed" if managed else ""}) %}{% if kw %}<dt>Kill switch{{ info(kw[2]) }}</dt><dd><span class="badge {{ kw[1] }}">{{ kw[0] }}</span></dd>{% endif %}
<dt>Disk</dt><dd>{% if f.crypt %}encrypted{% if f.clevis %}, network unlock (NBDE): bound to the network's Tang servers{% else %}, LUKS password only{% endif %}{% elif f.crypt == 0 %}not encrypted{% else %}-{% endif %}</dd>
{% set u = f.updates %}<dt>OS updates</dt><dd>{{ "-" if not u else "one staged, applied at the next reboot" if u == "staged" else "none waiting" if u in ("none-staged", "0") else u ~ " waiting" }}</dd>
<dt>Machine agent</dt><dd>{% if f.agent %}version {{ f.agent }}{% if not takes %} (takes no jobs: a new enrolment code renews it){% endif %}{% else %}-{% endif %}</dd>
<dt>Profile</dt><dd>{{ f.profile or "-" }}</dd></dl></div>
{% elif tab == "settings" %}<div class="card"><h2 style="margin-top:0">This desktop</h2>
<form method="post" action="/desktops/{{ d.name }}/managed">{{ tok }}<label><input type="checkbox" name="managed" value="yes"{% if managed %} checked{% endif %}
onchange="this.form.submit()"> Managed desktop</label><p class="muted small">Its people log in with the network's accounts and are
no admins on it. The next Apply profile brings it.</p></form>
<dl><dt>VPN{{ info("Its WireGuard peer on the masters.") }}</dt><dd>{{ vpn_place }}</dd></dl>
<form method="post" action="/desktops/{{ d.name }}/settings">{{ tok }}
<h3>Tunnel</h3>{% if managed %}<label for="d_tunnel">Traffic{{ info(uimod.TUNNEL_INFO) }}</label><select id="d_tunnel" name="tunnel">
{% for k, label in uimod.TUNNEL_WORDS.items() %}<option value="{{ k }}"{% if desk_tunnel[0] == k %} selected{% endif %}>{{ label }}</option>{% endfor %}</select>
<label class="check"><input type="checkbox" name="tunnel_choice" value="yes"{% if desk_tunnel[1] %} checked{% endif %}><span>The person may change it{{ info(uimod.TUNNEL_CHOICE_INFO) }}</span></label>
{% else %}<p class="muted">Its person sets it on the desktop. It started with {{ uimod.TUNNEL_WORDS[ks_added]|lower }}, as it was added.{{ info(uimod.TUNNEL_OWN_INFO) }}</p>{% endif %}
<h3>Disk</h3>{% if rings %}<p class="muted small">Network unlock (NBDE): its Clevis binding to these Tang servers of the network, and its LUKS password at its console:</p>
{% for r in rings %}<label class="inline"><input type="checkbox" name="rings" value="{{ r }}"{% if r in desk_rings %} checked{% endif %}> {{ r }}</label> {% endfor %}
<input type="hidden" name="rings_shown" value="1">{% else %}<p class="muted">LUKS password only: the network has no Tang server.</p>{% endif %}
<div class="actions"><button class="primary">Save</button></div></form></div>
<div class="card" id="install"><h2 style="margin-top:0">Installation</h2>
<p class="muted small">Its next install media are made with these.</p>
<form method="post" action="/desktops/{{ d.name }}/install">{{ tok }}
<label for="i_sys">Operating system</label><select id="i_sys" name="system">{% for k, label in desk_systems %}<option value="{{ k }}"{% if inst.system == k %} selected{% endif %}>{{ label }}</option>{% endfor %}</select>
<label for="i_key">Keyboard layout{{ info("us, de, fr…: at the install and at the LUKS password prompt.") }}</label><input id="i_key" name="keymap" value="{{ inst.keymap }}">
<label for="i_tz">Time zone</label><input id="i_tz" name="timezone" value="{{ inst.timezone }}">
<label for="i_lang">Language</label><input id="i_lang" name="lang" value="{{ inst.lang }}">
<h3>Disk</h3>
<label class="check"><input type="radio" name="disk" value="all"{% if inst.disk == "all" %} checked{% endif %}><span>Wipe every disk; the operating system goes on the first</span></label>
<label class="check"><input type="radio" name="disk" value="one"{% if inst.disk != "all" %} checked{% endif %}><span>Only this disk: <input name="disk_path" value="{{ inst.disk if inst.disk != "all" else "" }}" placeholder="/dev/nvme0n1" size="22"></span></label>
<label class="check"><input type="radio" name="disk_key" value="network"{% if inst.disk_key == "network" %} checked{% endif %}><span>LUKS password: network-managed{{ info("The network makes it and keeps it; it is on the desktop's Overview. Its Tang servers unlock the disk at boot (network unlock, NBDE).") }}</span></label>
<label class="check"><input type="radio" name="disk_key" value="own"{% if inst.disk_key == "own" %} checked{% endif %}><span>LUKS password: user-set{{ info("Its person sets it at the install. The Tang servers unlock the disk once Kiwi Agent binds it (Bind).") }}</span></label>
<h3>LAN</h3>
<label class="check"><input type="radio" name="net" value="dhcp"{% if inst.network == "dhcp" %} checked{% endif %}><span>DHCP</span></label>
<label class="check"><input type="radio" name="net" value="fixed"{% if inst.network != "dhcp" %} checked{% endif %}><span>Static IP address</span></label>
<div class="row"><input name="address" value="{{ inst.network.address if inst.network != "dhcp" else "" }}" placeholder="192.168.1.40/24" aria-label="Static IP (CIDR)">
<input name="gateway" value="{{ inst.network.gateway if inst.network != "dhcp" else "" }}" placeholder="default gateway: 192.168.1.1" aria-label="Default gateway">
<input name="dns" value="{{ (inst.network.dns or [])|join(", ") if inst.network != "dhcp" else "" }}" placeholder="DNS servers (the router)" aria-label="DNS servers"></div>
<label for="i_ssid">Wi-Fi{{ info("Its SSID and password. Empty: a cable.") }}</label><input id="i_ssid" name="ssid" value="{{ (inst.wifi or {}).ssid or "" }}" placeholder="SSID">
<input type="password" name="wifi_pw" placeholder="{{ "its password is kept: type to change it" if (inst.wifi or {}).password else "its password" }}" aria-label="The Wi-Fi's password" autocomplete="off">
<h3>Admin access</h3>
<label for="i_admin">Admin SSH key{{ info("An SSH public key that may log in as the local admin user kiwi. Empty: none.") }}</label><input id="i_admin" name="admin_key" value="{{ inst.admin_key or "" }}" placeholder="ssh-ed25519 AAAA… it@company">
<div class="actions"><button class="primary">Save</button></div></form></div>
{% else %}<div class="card"><h2 style="margin-top:0">Jobs</h2>{% if orders %}<table class="tbl"><tbody>
{% for o in orders %}<tr><td>{{ {"update": "OS update", "profile": "Apply profile", "restart": "Restart", "enforce": "Enforce again"}.get(o.what, o.what) }}</td>
<td class="sm">{{ when(o.at) }}</td><td>{{ {"ok": "done", "failed": "failed", "gone": "not taken", "waiting": "waiting", "sent": "sent"}.get(o.state, o.state) }}</td>
<td class="sm">{{ o.said or "" }}</td></tr>{% endfor %}</tbody></table>{% else %}<p class="muted">Nothing in the last hours.</p>{% endif %}</div>{% endif %}
{% endblock %}""",
    "host.html": """{% extends "base.html" %}{% set bar = {"title": m.name, "sub": m.hostname, "back": "/machines", "to": "Machines"} %}
{% block acts %}{% if acts_html %}{{ acts_html }}{% else %}{% from "menus.html" import item %}<details class="pm flat" data-menu="machine"><summary title="More for this machine" aria-label="More for this machine">{{ icon("view-more-symbolic" if adw_look() else "dots") }}</summary>
<div class="pop" role="menu">{% if not m.new %}
<form method="post" action="/run" onsubmit="return confirm('{{ power_ask(m, "restart") }}')">{{ tok }}
<input type="hidden" name="action" value="reboot"><input type="hidden" name="host" value="{{ m.name }}"><button class="mi" role="menuitem">{{ item(*machine_menu.reboot) }}</button></form>
<form method="post" action="/run" onsubmit="return confirm('{{ power_ask(m, "off") }}')">{{ tok }}
<input type="hidden" name="action" value="poweroff"><input type="hidden" name="host" value="{{ m.name }}"><button class="mi" role="menuitem">{{ item(machine_menu.poweroff[0], "Power on starts it again (Wake-on-LAN)" if m.wol else machine_menu.poweroff[1]) }}</button></form>
<hr><form method="post" action="/run" onsubmit="return confirm('Apply {{ m.name }} again? Apps that changed restart for a moment.')">{{ tok }}
<input type="hidden" name="action" value="apply"><input type="hidden" name="host" value="{{ m.name }}"><button class="mi" role="menuitem">{{ item(*machine_menu.apply) }}</button></form>
{% if m.role == "node" %}<form method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="mtu"><input type="hidden" name="host" value="{{ m.name }}"><button class="mi" role="menuitem">{{ item(*machine_menu.mtu) }}</button></form>{% endif %}
<hr>{% endif %}<a class="mi" role="menuitem" href="/hosts/{{ m.name }}/install-media">{{ item(*machine_more.media) }}<span class="go">›</span></a>
<a class="mi" role="menuitem" href="/hosts/{{ m.name }}/inspect">{{ item(*machine_more.inspect) }}<span class="go">›</span></a>
<hr>{% if m.phase == "applied" %}<a class="mi" role="menuitem" href="#rebuild">{{ item(*machine_menu.rebuild) }}</a>{% endif %}
<a class="mi" role="menuitem" href="#remove">{{ item(*machine_menu.remove) }}</a></div></details>{% endif %}{% endblock %}{% block main %}{% if ui_hero %}<div class="adw-clamp">{% endif %}{% macro overview_details() %}{% if m.notes or m.facts %}<h2>Details</h2><div class="card"><dl>
{% if m.facts.running is defined and m.facts.expected is defined %}<dt>Containers</dt><dd>{{ m.facts.running|length if m.facts.running is iterable and m.facts.running is not string else m.facts.running }} running</dd>{% endif %}
{% if m.facts.backup and m.facts.backup.age is not none %}<dt>Last backup</dt><dd>{{ age(m.facts.backup.age) }} ago</dd>{% endif %}
{# (the shared look says its settings in the fold's Settings group, with their links and switches: ui.system_settings) #}
{% if not ui_body %}{% if m.facts.reboot %}<dt>OS updates</dt><dd>installed, it reboots in its maintenance window</dd>{% endif %}
{% if m.window %}<dt>Maintenance window{% if m.window_why %}{{ info(m.window_why) }}{% endif %}</dt><dd>{{ m.window }}</dd>{% endif %}
{% if m.window and m.window_overlap %}<dt><span class="dot warn"></span>{{ m.window_overlap.title }}</dt><dd>{{ m.window_overlap.line }}{% if m.window_overlap.info %}{{ info(m.window_overlap.info) }}{% endif %}</dd>{% endif %}{% endif %}
{% if m.places and not m.vpn_client_note %}<dt>VPN address{{ info("The same on every master in use. When one master is unreachable, the machine is reached through the other.") }}</dt>
<dd>{% for a, on in places_by(m.places) %}{{ a or "none yet" }} <span class="muted">on {{ on|join(", ") }}</span>{% if not loop.last %}<br>{% endif %}{% endfor %}</dd>
{% elif m.vpn_ip %}<dt>VPN address{% if m.vpn_client_note %}{{ info(m.vpn_client_note) }}{% endif %}</dt><dd>{{ m.vpn_ip }}</dd>{% endif %}
{% if not ui_body %}{% if m.vpn_open %}<dt>Open on the VPN{{ info(VPN_OPEN_INFO) }}</dt><dd>{{ m.vpn_open }}</dd>{% endif %}
{% if m.mesh %}<dt>Range for phones{{ info("For devices with the plain WireGuard app, which tell masters apart by range. This master translates it to the VPN subnet.") }}</dt><dd>{{ m.mesh }}</dd>{% endif %}
<dt>Apps</dt><dd>{{ m.modules|parts }}</dd>{% endif %}</dl>
{% if m.notes %}<ul class="muted">{% for n in m.notes %}<li>{{ n }}</li>{% endfor %}</ul>{% endif %}
{% if m.output %}<details><summary>Logs</summary><pre>{{ m.output }}</pre></details>{% endif %}</div>{% endif %}

{% include "rebuild.html" %}
<details id="remove" class="later" style="margin-top:28px;scroll-margin-top:64px"><summary>Remove this machine</summary><div class="card"><p>{{ m.name }} leaves the network
for good: it is taken off the VPN, and its secrets and its entry in the settings go. <span class="muted">The machine itself is not
touched: wipe it, or power it off. A machine that is the backup server of others, or a Tang server for another one,
is named first.</span></p>
<form method="post" action="/run" onsubmit="return confirm('Remove {{ m.name }} from the network for good?')">{{ tok }}
<input type="hidden" name="action" value="remove"><input type="hidden" name="host" value="{{ m.name }}">
<button>Remove {{ m.name }}</button></form>
<p><a href="/hosts/{{ m.name }}/remove#erase">Remove and erase…</a></p></div></details>
{% endmacro %}{% macro overview_extras() %}{% if m.state in ["asleep", "restarting", "off"] %}<div class="list"><div class="row"><span class="dot"></span><span class="rt">{{ {"restarting": "Restarting. ", "off": "Switched off. "}.get(m.state, "") }}{{ (m.notes or ["Suspended"])[0] | capitalize }}.</span>
{% if (m.wake.can if m.wake else m.wol) %}<form class="ra" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="wake">
<input type="hidden" name="host" value="{{ m.name }}"><button>Power on</button></form>{% endif %}</div></div>{% endif %}
{% if m.phase == "applied" and m.output and "resolve" in m.output %}<div class="card"><p><span class="dot bad"></span>Its name
does not resolve from here, and no other address of it is on record. <span class="muted">Applied once over its IP address, the
control node remembers that address.</span></p>
<form method="post" action="/run" onsubmit="return confirm('Apply {{ m.name }} over this IP address now? Apps that changed restart for a moment.')">{{ tok }}
<input type="hidden" name="action" value="apply"><input type="hidden" name="host" value="{{ m.name }}">
<label for="ip-{{ m.name }}">IP address</label><input id="ip-{{ m.name }}" name="at" required placeholder="192.168.1.30" value="{{ m.address.split("/")[0] if m.address and m.address != "dhcp" else "" }}">
<button style="margin-top:8px">Apply over IP address</button></form></div>{% endif %}
{% if m.firmware and m.firmware.needs_restart %}<div class="list"><form class="row" method="post" action="/run" onsubmit="return confirm({{ m.firmware.ask_now|tojson|forceescape }})">
<span class="rt">The same, and it reboots at once to finish them.<small>{{ m.firmware.now }}</small></span>
<span class="ra">{{ tok }}<input type="hidden" name="action" value="firmware-now"><input type="hidden" name="host" value="{{ m.name }}"><input type="hidden" name="at" value="{{ m.firmware.only }}"><button>Install and reboot now</button></span></form></div>{% endif %}{% endmacro %}{% macro overview_step() %}{% from "step.html" import step with context %}
{% if m.moving or m.phase and m.phase != "applied" %}{{ step(m, tok) }}
{% elif not m.known %}<div class="card"><p>This machine has not reported yet.</p></div>{% endif %}

{% endmacro %}
{% if ui_hero %}{{ ui_hero }}{% else %}<p class="lead"><span class="badge {{ 'bad' if m.state in ('bad', 'down') else m.state if m.state in ('ok', 'warn') else '' }}">{{ words(m.state) }}</span>
<span>{{ kind(m.role, m.standby_of) }}{% for t in m.tags %} · {{ t }}{% endfor %}{% if m.facts.os %} · {{ m.facts.os }}{% endif %}</span></p>
{% if chips %}<div class="chips">{% for c in chips %}<span class="chip {{ c.level }}">{{ c.text }}</span>{% endfor %}</div>{% endif %}{% endif %}
{% if m.waiting %}<p class="banner warn">An apply did not reach this machine. It gets it by itself as soon as it answers again; nothing to do here.</p>{% endif %}
{% if m.engine and not (ui_hero and (m.engine.state == "held" or tab == "overview" and m.engine.state != "current")) %}<p class="banner {{ "bad" if m.engine.state == "failed" else "" }}">{{ engine_words(m.engine) }}
{% if m.engine.state == "held" %}<form class="inline" method="post" action="/hosts/{{ m.name }}/now">{{ tok }}<button>Restart now</button></form>{% endif %}
{% if m.engine.state == "failed" %}<form class="inline" method="post" action="/hosts/{{ m.name }}/again">{{ tok }}<button>Try again</button></form>{% endif %}</p>{% endif %}
{% if ui_tabs %}{{ ui_tabs }}{% else %}{% from "tabs.html" import machine_tabs %}{{ machine_tabs(m.name, tab) }}{% endif %}
{% if tab == "overview" and ui_body %}<div class="adw-col adw-ov">{{ ui_body|replace("<!--kiwi:details-->"|safe, overview_details())|replace("<!--kiwi:extras-->"|safe, overview_extras())|replace("<!--kiwi:next-step-->"|safe, overview_step()) }}</div>
{% elif tab in ("services", "backups", "history") and ui_body %}<div class="adw-col adw-ov">{{ ui_body }}</div>
{% elif tab == "overview" %}
{% if m.bars %}<div class="stats">{% if m.facts.uptime is number and m.facts.uptime %}<div class="stat"><span class="lbl">Uptime</span>
<b>{{ age(m.facts.uptime) }}</b><span class="cap">since its last boot</span></div>{% endif %}
{% for b in m.bars %}<div class="stat"><span class="lbl">{{ b.label }}</span><b class="{{ b.level }}">{{ b.pct }}<small> %</small></b>
<span class="cap">{{ b.more }}</span></div>{% endfor %}</div>{% endif %}
{% if m.state in ["asleep", "restarting", "off"] %}<div class="list"><div class="row"><span class="dot"></span><span class="rt">{{ {"restarting": "Restarting. ", "off": "Switched off. "}.get(m.state, "") }}{{ (m.notes or ["Suspended"])[0] | capitalize }}.</span>
{% if (m.wake.can if m.wake else m.wol) %}<form class="ra" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="wake">
<input type="hidden" name="host" value="{{ m.name }}"><button>Power on</button></form>{% endif %}</div></div>{% endif %}
{#- its problems as Kiwi Server's: one boxed list, a row each with its dot, what is wrong, what to do, and the buttons right -#}
{% if m.problems %}<h2>Problems</h2><div class="list">{% for p in m.problems %}<div class="row"><span class="dot {{ p.level }}"></span>
{% set tip = p.hint or hint(p.text) %}<span class="rt">{{ p.text }}{% if tip %}<small>{{ tip }}</small>{% endif %}
{% if (m.wake.can if m.wake else m.wol) and p.key == "unreachable" %}<small>Another machine of its LAN sends it the wake-up signal (Wake-on-LAN).</small>{% endif %}
{% if m.wake and m.wake.line and p.key == "unreachable" %}<small>Power on: {% if m.wake.go %}<a href="/hosts/{{ m.name }}/settings?section={{ m.wake.go }}">{{ m.wake.line }}</a>{% else %}{{ m.wake.line }}{% endif %}</small>{% endif %}</span>
<span class="ra">{% from "acts.html" import acts with context %}{{ acts(m, p, tok) }}
{% if p.level == "warn" and p.key in quietable %}<form class="inline" method="post" action="/hosts/{{ m.name }}/quiet">{{ tok }}
<input type="hidden" name="key" value="{{ p.key }}"><button title="It stays as a note here; Muted warnings in its settings bring it back">Mute</button></form>{% endif %}
{% if (m.wake.can if m.wake else m.wol) and p.key == "unreachable" %}<form method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="wake">
<input type="hidden" name="host" value="{{ m.name }}"><button class="primary">Power on</button></form>{% endif %}</span></div>{% endfor %}</div>{% endif %}
{% if m.phase == "applied" and m.output and "resolve" in m.output %}<div class="card"><p><span class="dot bad"></span>Its name
does not resolve from here, and no other address of it is on record. <span class="muted">Applied once over its IP address, the
control node remembers that address.</span></p>
<form method="post" action="/run" onsubmit="return confirm('Apply {{ m.name }} over this IP address now? Apps that changed restart for a moment.')">{{ tok }}
<input type="hidden" name="action" value="apply"><input type="hidden" name="host" value="{{ m.name }}">
<label for="ip-{{ m.name }}">IP address</label><input id="ip-{{ m.name }}" name="at" required placeholder="192.168.1.30" value="{{ m.address.split("/")[0] if m.address and m.address != "dhcp" else "" }}">
<button style="margin-top:8px">Apply over IP address</button></form></div>{% endif %}
{% from "step.html" import step with context %}
{% if m.moving or m.phase and m.phase != "applied" %}<h2>Setup steps</h2>{{ step(m, tok) }}
{% elif not m.known %}<div class="card"><p>This machine has not reported yet.</p></div>{% endif %}

{#- its actions as Kiwi Server's: a row each, what it does on the left, its button on the right -#}
<h2>Actions</h2><div class="list">
{% if pending %}<form class="row" method="post" action="/run" onsubmit="return confirm('Apply to {{ m.name }} now? Apps that changed restart for a moment.')">
<span class="rt">Not applied.<small>Apply brings them to {{ m.name }}; apps that changed restart for a moment.</small></span>
<span class="ra">{{ tok }}<input type="hidden" name="action" value="apply"><input type="hidden" name="host" value="{{ m.name }}"><button class="primary">Apply</button></span></form>{% endif %}
<form class="row" method="post" action="/run"><span class="rt">A status check: asks the machine for its state.<small>Changes nothing.</small></span>
<span class="ra">{{ tok }}<input type="hidden" name="action" value="status"><input type="hidden" name="host" value="{{ m.name }}"><button>Check now</button></span></form>
<form class="row" method="post" action="/run"><span class="rt">Shows what <em>Apply</em> would change on it.<small>Changes nothing.</small></span>
<span class="ra">{{ tok }}<input type="hidden" name="action" value="plan"><input type="hidden" name="host" value="{{ m.name }}"><button>Preview</button></span></form>
<div class="row"><span class="rt">What this machine does and how: its apps, its IP address, its OS updates.<small>Saving a change there offers Apply.</small></span>
<span class="ra"><a class="btn" href="/hosts/{{ m.name }}/settings">Settings</a></span></div>
{% if m.firmware %}<form class="row" method="post" action="/run" onsubmit="return confirm({{ m.firmware.ask|tojson|forceescape }})">
<span class="rt">fwupd, the firmware updater, offers {{ m.firmware.list }}.<small>{{ m.firmware.restart }}</small></span>
<span class="ra">{{ tok }}<input type="hidden" name="action" value="firmware"><input type="hidden" name="host" value="{{ m.name }}"><input type="hidden" name="at" value="{{ m.firmware.only }}"><button>Install firmware updates</button></span></form>
{% if m.firmware.needs_restart %}<form class="row" method="post" action="/run" onsubmit="return confirm({{ m.firmware.ask_now|tojson|forceescape }})">
<span class="rt">The same, and it reboots at once to finish them.<small>{{ m.firmware.now }}</small></span>
<span class="ra">{{ tok }}<input type="hidden" name="action" value="firmware-now"><input type="hidden" name="host" value="{{ m.name }}"><input type="hidden" name="at" value="{{ m.firmware.only }}"><button>Install and reboot now</button></span></form>{% endif %}{% endif %}</div>
<p class="muted small" style="margin:-8px 0 18px">Reboot, Power off, Apply again, Rebuild and Remove: under ⋮ at the top.</p>

{% endif %}{% if tab == "services" and not ui_body %}
{% if tiles %}<h2>Services</h2><div class="tiles">{% for t in tiles %}<a class="tile" href="https://{{ t.site }}" target="_blank" rel="noopener">
<b>{{ t.label }}</b><span>{{ t.site }}</span></a>{% endfor %}</div>{% else %}<p class="muted">No services of its own: its apps are {{ (m.modules|parts) or "none" }}.</p>{% endif %}

{% include "logins.html" %}
{% if m.facts.services %}<h2 id="containers">Containers</h2>
<p class="muted small">As the last status check saw them. Restart one that hangs; <em>Log</em> shows its last lines. A stopped one stays
stopped until you start it or the machine reboots.</p>
<div class="scroll"><table class="tbl"><thead><tr><th>Container</th><th>State</th><th></th></tr></thead><tbody>
{% for s in m.facts.services %}<tr><td><b>{{ s.name }}</b>{% if s.image %}<br><span class="sm">{{ s.image.split("/")[-1] }}</span>{% endif %}</td>
<td>{% if s.state == "switched-off" %}<span class="badge" title="Network unlock is off">off</span>{% elif s.asleep %}<span class="badge" title="Nobody played for a while; it starts when someone joins">idle</span>{% else %}
<span class="badge {{ 'ok' if s.running and s.health != 'unhealthy' else 'bad' }}">{{ s.health or s.state }}</span>{% endif %}
{% if not s.stack %}<br><span class="sm">not of its Compose project</span>{% endif %}</td>
<td>{% if s.stack %}{% for act, label in (("restart", "Restart"), ("stop", "Stop"), ("start", "Start"), ("logs", "Log")) %}
{% if not (act == "stop" and not s.running) and not (act == "start" and s.running) %}<form class="inline" method="post" action="/run"
{% if act == "stop" %}onsubmit="return confirm('Stop {{ s.name }} on {{ m.name }}? It stays stopped until you start it.')"{% endif %}>{{ tok }}
<input type="hidden" name="action" value="service"><input type="hidden" name="host" value="{{ m.name }}">
<input type="hidden" name="module" value="{{ s.name }}"><input type="hidden" name="at" value="{{ act }}"><button>{{ label }}</button></form>
{% endif %}{% endfor %}{% endif %}</td></tr>{% endfor %}</tbody></table></div>{% endif %}
{% set ku = m.facts.kiwi_units or [] %}{% if ku %}{% set bad = ku | selectattr("active", "equalto", "failed") | list %}
<details id="kiwi-units"{% if bad %} open{% endif %}><summary>kiwi-server units: {{ ku | length }}{% if bad %},
<span class="badge bad">{{ bad | length }} failed</span>{% else %}, none failed{% endif %}</summary>
<p class="muted small">The update, the runbook, the role. Start runs one that has finished once more; Log shows its last lines.</p>
<div class="scroll"><table class="tbl"><tbody>{% for u in ku %}<tr><td><b>{{ u.name }}</b></td>
<td><span class="badge {{ 'bad' if u.active == 'failed' else 'ok' if u.active == 'active' else '' }}">{{ u.active }}</span>
<span class="sm">{{ u.sub }}</span></td><td>{% for act, label in (("restart", "Restart"), ("start", "Start"), ("logs", "Log")) %}
{% if not (act == "start" and u.active == "active") and not (act == "restart" and u.active != "active") %}<form class="inline" method="post" action="/run">{{ tok }}
<input type="hidden" name="action" value="service"><input type="hidden" name="host" value="{{ m.name }}">
<input type="hidden" name="module" value="{{ u.name }}"><input type="hidden" name="at" value="{{ act }}"><button>{{ label }}</button></form>
{% endif %}{% endfor %}</td></tr>{% endfor %}</tbody></table></div></details>{% endif %}
{% if m.stops or m.runbook %}<h2 id="when">Runbook</h2>{% if m.stops %}<p>{{ m.stops }}</p>
<details><summary class="muted small">Each app</summary><ul class="small">{% for r in m.parts_table %}<li>{{ r.sentence }}</li>{% endfor %}</ul>
<p class="muted small">How much the network needs an app: <code>defaults.parts</code> in the fleet file
(<code>need: must|normal|wait</code>).</p></details>{% endif %}
<p class="small">{% for r in m.runbook %}{{ r.sentence }} {% if r.error %}{{ r.error }} {% endif %}{% endfor %}{% if runbook_rest(m.runbook) %}{% if m.runbook %}Every other case: you are told,
nothing is done.{% else %}In every case you are told, and nothing is done.{% endif %}{% endif %}
<span class="muted">What happens in which case: <code>defaults.runbook</code> in the fleet file.</span></p>{% endif %}
{% if m.phase not in fresh and (targets or standby) %}<h2 id="move">Move app · Warm standby</h2>
<p class="muted small">An app moves to another machine with its data, its secrets and its name. An app in warm standby has its
data copied to a second machine every minute (its replica): a switchover moves it there while this machine runs, with nothing lost.
While this machine does not answer you start it there with the last replica. Nothing switches over automatically.</p>
{% for x in starts %}<div class="card row"><div><b>{{ ptitle(x.part) }}</b> {{ x.line }}</div>{% if x.can %}
<form class="inline" method="post" action="/hosts/{{ m.name }}/switch" onsubmit="return confirm(this.dataset.ask)" data-ask="{{ x.ask }}">{{ tok }}
<input type="hidden" name="part" value="{{ x.part }}"><input type="hidden" name="gone" value="1"><button class="primary">Start on {{ x.to }}</button></form>{% endif %}</div>{% endfor %}
{% for l in standby if not starts %}<div class="card row"><div><b>{{ ptitle(l.part) }}</b> has a warm standby on <a href="/hosts/{{ l.ready_on }}">{{ l.ready_on }}</a>:
{% if l.age is none %}no replica there yet{% elif l.age < 90 %}its replica is current{% else %}its replica is {{ age(l.age) }} old{% endif %}.</div>
<form class="inline" method="post" action="/hosts/{{ m.name }}/switch"
onsubmit="return confirm('Switch over {{ l.part }} to {{ l.ready_on }} now? It stops on {{ m.name }}, {{ l.ready_on }} fetches the last of its data and starts it.')">{{ tok }}
<input type="hidden" name="part" value="{{ l.part }}"><button class="primary">Switch over to {{ l.ready_on }}</button></form></div>{% endfor %}
{% if targets %}<form method="get" action="/hosts/{{ m.name }}/move" class="card">
<label for="mv_part">App</label><select id="mv_part" name="part">{% for p in m.modules %}<option value="{{ p }}">{{ ptitle(p) }}</option>{% endfor %}</select>
<label for="mv_to">Target machine</label><select id="mv_to" name="to">{% for t in targets %}<option value="{{ t }}">{{ t }}</option>{% endfor %}</select>
<label class="check"><input type="checkbox" name="gone" value="1"><span>{{ m.name }} is lost
<span class="muted small">(the app comes from its last backup; later changes are lost)</span></span></label>
<div class="actions"><button>Preview move</button></div></form>{% endif %}{% endif %}
{% endif %}{% if tab == "history" and not ui_body %}
<p class="muted">What was done to {{ m.name }} and what it did, newest first: from the control page, the Kiwi Server app or a terminal,
and what {{ m.name }} itself remembers of the last 30 days.</p>
<nav class="tabs small">{% for k, label in show_filters %}<a href="?tab=history&show={{ k }}"{% if k == show %} class="on"{% endif %}>{{ label }}</a>{% endfor %}</nav>
{% if own is none %}<p class="muted small">{{ m.name }} did not answer: what it remembers itself is not here.</p>{% endif %}
{% for day, entries in days %}<h2>{{ day }}</h2><div class="list">{% for i in entries[:150] %}<div class="row"><span class="rt">
{% if i.job %}<a href="/jobs/{{ i.job }}">{{ i.what }}</a>{% else %}{{ i.what }}{% endif %}{% if badge(i) %} <span class="state {{ i.state }}">{{ badge(i) }}</span>{% endif %}
{% if i.detail %}<small>{{ i.detail }}</small>{% endif %}</span>
<span class="ra muted small">{{ clock(i) }}{% if i.who %} · {{ i.who }}{% endif %}</span></div>{% endfor %}</div>
{% else %}<p class="muted">Nothing of this kind in the last 30 days.</p>{% endfor %}
{% endif %}{% if tab == "backups" and not ui_body %}{% set b = m.facts.backup %}
{% if "backup" in m.modules or m.facts.backup_store %}<div class="list">{% if "backup" in m.modules %}<div class="row"><span class="rt">Backup
<small>{% if b and b.last %}<span class="state {{ 'ok' if b.age < 129600 else 'bad' }}">last backup {{ age(b.age) }} ago</span>{% else %}<span class="state warn">no backup seen yet</span>{% endif %}</small>
{% if b and b.copies %}<small>Repositories: {% for c in b.copies %}{{ c.server }}{{ ", " if not loop.last }}{% endfor %}</small>{% endif %}</span>
<span class="ra"><form class="inline" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="save"><input type="hidden" name="host" value="{{ m.name }}"><button>Back up now</button></form>
<a class="btn" href="/backups/{{ m.name }}">Restore…</a></span></div>{% endif %}
{% if m.facts.backup_store %}<div class="row"><span class="rt">Repositories: {% for r in m.facts.backup_store.repos %}{{ r.client }} ({{ r.snapshots }} backups){{ ", " if not loop.last }}{% endfor %}
<small>{{ size(m.facts.backup_store.free_kib) }} free</small></span></div>{% endif %}</div>{% endif %}
{% if "backup" not in m.modules %}<p class="muted">Nothing on {{ m.name }} is backed up. A machine with your data should have the <em>backup</em> app (Settings).</p>{% endif %}
<p class="muted small">Every machine's backups, and the network backup: <a href="/backups">Backups</a>.</p>
{% endif %}{% if tab == "overview" %}{% if not ui_body %}{{ overview_details() }}{% endif %}{% endif %}
{% if ui_hero %}</div>{% endif %}{% endblock %}""",
    "settings.html": """{% extends "base.html" %}{% set bar = {"title": "Settings of " + host, "back": "/hosts/" + host, "to": host} if host
else {"title": "Network settings", "sub": "What every machine takes unless it sets its own"} %}{% block main %}
{% macro field(f, under="") %}{% set id = "f-" + f.name %}<div class="q{{ ' wide' if f.type in ('modules', 'list', 'lines', 'map', 'text', 'object') }}">
{% if f.type == "modules" %}<label>{{ f.label }}</label><p class="muted" style="margin:0 0 4px">{{ f.help }}</p>
<input type="hidden" name="shown:{{ f.name }}" value="1">
{% for o in f.options %}<label class="check"><input type="checkbox" name="f:{{ f.name }}" value="{{ o.value }}" onchange="var g=document.querySelector('[data-module=&quot;{{ o.value }}&quot;]');if(g){g.hidden=!this.checked;if(this.checked)g.open=true}"
{%- if ((o.value in typed[f.name]) if f.name in typed else o.on) %} checked{% endif %}><span>{{ o.label }}
<span class="muted small">{{ o.help }}{% if o.needs %} (needs {{ o.needs|join(", ") }}){% endif %}</span></span></label>{% endfor %}
{% else %}{% set long = f.help and f.help|length > 100 %}{#- a long help behind its ⓘ, as Kiwi Server's ? beside a setting -#}
<label for="{{ id }}">{% if under %}{{ under }}: {% endif %}{{ f.label }}{% if long %}{{ info(f.help) }}{% endif %}{% if host and f.set and not f.secret %} <span class="chip">set here</span>{% endif %}</label>
{% if f.help and not long %}<p class="muted" style="margin:0 0 4px">{{ f.help }}</p>{% endif %}
{% if host and f.name == "mounts" %}<p style="margin:0 0 6px"><a class="btn small" href="/hosts/{{ host }}/disks">Disks</a></p>{% endif %}
{% if f.secret %}<input id="{{ id }}" type="password" name="f:{{ f.name }}" autocomplete="new-password"
placeholder="{{ "set; leave empty to keep it" if f.set else "set in Network settings; leave empty to keep it" if f.inherited_set else "" }}">
{% if f.set %}<label class="check"><input type="checkbox" name="clear:{{ f.name }}" value="1"><span>Remove it</span></label>{% endif %}
{% elif f.type in ("bool", "enum") %}{% set now = typed[f.name] if f.name in typed else yesno(f.value) if f.type == "bool" else (f.value | string if f.value is not none else "") %}
{% set usual = yesno(f.inherited) if f.type == "bool" else f.inherited %}
<select id="{{ id }}" name="f:{{ f.name }}"><option value="">{{ same }}{% if usual %} ({{ usual }}){% endif %}</option>
{% for o in ([{"value": "yes", "label": "yes"}, {"value": "no", "label": "no"}] if f.type == "bool" else f.options) %}
<option value="{{ o.value }}"{% if o.value == now %} selected{% endif %}>{{ o.label }}</option>{% endfor %}</select>
{% elif f.type in ("list", "lines", "map", "text", "object") %}
<textarea id="{{ id }}" name="f:{{ f.name }}" rows="{{ 2 if f.type == "list" else 4 }}" placeholder="{{ to_text(f.type, f.inherited) }}">
{{- typed[f.name] if f.name in typed else to_text(f.type, f.value) }}</textarea>
{% else %}<input id="{{ id }}" name="f:{{ f.name }}" value="{{ typed[f.name] if f.name in typed else to_text(f.type, f.value) }}"
{%- if f.type == "int" %} inputmode="numeric"{% endif %} placeholder="{{ to_text(f.type, f.inherited) or (f.placeholder and "e.g. " + f.placeholder) }}">
{% endif %}{% endif %}{% if host and f.set and not f.secret and f.type != "modules" %}<label class="check"><input type="checkbox"
name="reset:{{ f.name }}" value="1"><span>From Network settings{% set as_all = yesno(f.inherited) if f.type == "bool" else to_text(f.type, f.inherited) %}{% if as_all %} ({{ as_all|truncate(60) }}){% endif %}</span></label>{% endif %}
{% if wrong.get(f.name) %}<p class="bad">{{ wrong[f.name] }}</p>{% endif %}</div>{% endmacro %}
{% if host %}{% from "tabs.html" import machine_tabs %}{{ machine_tabs(host, "settings") }}{% endif %}
{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
{% if saved in ("1", "apply") and running and follow and saved != "apply" %}<p class="banner ok">Saved. {{ "It takes" if host else "The machines take" }} it within a minute.</p>
{% elif saved in ("1", "apply") and host and running %}<p class="banner ok">Saved. Apply brings it to the machine.</p>
<form method="post" action="/run" onsubmit="return confirm('Apply to {{ host }} now? Apps that changed restart for a moment.')">{{ tok }}
<input type="hidden" name="action" value="apply"><input type="hidden" name="host" value="{{ host }}"><button class="primary">Apply</button></form>
{% elif saved in ("1", "apply") and host %}<p class="banner ok">Saved. The machine gets it when it is set up.</p>
{% elif saved in ("1", "apply") and running %}<p class="banner ok">Saved. Update network brings it to every machine.</p>
<form method="post" action="/run" onsubmit="return confirm('Update the network now? This takes a while; apps that changed restart for a moment.')">{{ tok }}
<input type="hidden" name="action" value="update"><button class="primary">Update network</button></form>
{% elif saved in ("1", "apply") %}<p class="banner ok">Saved. Every machine gets it when it is set up.</p>
{% elif saved %}<p class="banner warn">Nothing was changed.</p>{% elif warning %}<p class="banner warn">{{ warning[:1]|upper }}{{ warning[1:] }}</p>{% endif %}
{% if groups %}<p class="muted">{% if host %}What you leave empty comes from Network settings; the grey text says what that is.
{% else %}What a machine does not set for itself, it takes from here.{% endif %} Only what you change is saved.</p>
{% if host %}<p class="small">{% if only %}<a href="/hosts/{{ host }}/settings">Every setting</a> · <b>Only what {{ host }} sets itself</b>
{% else %}<b>Every setting</b> · <a href="/hosts/{{ host }}/settings?only=set">Only what {{ host }} sets itself</a>{% endif %}</p>{% endif %}
<form method="post" action="{{ "/hosts/" + host + "/settings" if host else "/settings" }}" autocomplete="off">{{ tok }}
{% for g in groups if not only or g.fields|selectattr("set")|list %}{% set more = g.fields|selectattr("more")|selectattr("set" if only else "more")|list %}
{#- a group of settings as Kiwi Server's: its title over a boxed list, a setting per row; a rarer group is a row that opens -#}
{% if g.advanced %}{% if not (loop.previtem and loop.previtem.advanced) %}<div class="list">{% endif %}<details class="fold" id="s-{{ g.id|replace(':', '-') }}" style="scroll-margin-top:64px"{% if g.id in open %} open{% endif %}{% if g.module %} data-module="{{ g.module }}"{% endif %}{% if g.off %} hidden{% endif %}><summary>{{ g.title }}</summary>
{% if g.help %}<p class="muted in">{{ g.help }}</p>{% endif %}
{% else %}<section id="s-{{ g.id|replace(':', '-') }}" style="scroll-margin-top:64px"><h2>{{ g.title }}</h2>
{% if g.help %}<p class="muted">{{ g.help }}</p>{% endif %}<div class="list">{% endif %}
{#- (a base section's own heading, form.BASE_GROUPS' `group`: said before the label here, "Secret store: Tang servers") -#}
{% for f in g.fields if not f.more and (not only or f.set) %}{{ field(f, f.group if g.kind == "base" else "") }}{% else %}{% if not more %}<div class="row"><span class="rt muted">{{ "Nothing set here." if only else "Nothing to set: it is on or off." }}</span></div>{% endif %}{% endfor %}
{% if more %}<details{% if more|selectattr("name", "in", touched)|list %} open{% endif %}><summary>More settings</summary>
{% for f in more %}{{ field(f) }}{% endfor %}</details>{% endif %}
{% if g.advanced %}</details>{% if not (loop.nextitem and loop.nextitem.advanced) %}</div>{% endif %}{% else %}</div></section>{% endif %}{% endfor %}
<div class="actions"><button name="then" value="">Save</button>
<button class="primary" name="then" value="apply" title="Save, then apply {{ host or "every machine" }} and every other machine the change reaches">Save and apply</button></div></form>{% endif %}
<script>(function(){var e=location.hash&&document.getElementById(location.hash.slice(1));if(e){if(e.tagName=="DETAILS")e.open=true;
e.querySelectorAll("details").forEach(function(d){d.open=true});e.scrollIntoView();e.style.outline="2px solid var(--accent)"}})()</script>
{% if not host %}<section id="documents" style="scroll-margin-top:64px"><h2>Documents for audits</h2>
{% if documents_error %}<p class="banner bad">{{ documents_error }}</p>{% endif %}
<form class="list" method="get" action="/settings/documents.zip"><div class="row"><span class="rt">Drafts of what an audit asks for, written from what the network knows: the technical and organisational measures,
the record of processing, the crypto and backup concepts, an outline of a Verfahrensdokumentation (GoBD), and the
machines with their apps.<small>Your data protection officer, tax advisor or security officer checks
them and fills in the blanks. They hold no password, key or address.</small></span>
<span class="ra"><label for="doc-lang">Language</label>
<select id="doc-lang" name="lang" style="width:auto;display:inline-block"><option value="de" selected>Deutsch</option>
<option value="en">English</option></select> <button>Download</button></span></div></form></section>{% endif %}
{% if not host %}<h2>Notifications</h2><form class="list" method="post" action="/run"><div class="row"><span class="rt">Sends one test notification to every channel set in the
notification settings above (save first).<small>Real ones come when something has been wrong for a
while, and when it is OK again. What everyone on your network sees without a login is <a href="/status">the status page</a>.</small></span>
<span class="ra">{{ tok }}<input type="hidden" name="action" value="tell-test"><button>Send test notification</button></span></div></form>{% endif %}
{% endblock %}""",

    "job.html": """{% extends "base.html" %}{% set bar = {"title": title, "back": back, "to": place_name(back)} %}{% block main %}
<p id="say" class="banner {{ 'warn' if job.state == 'ok' and (job.kept or job.said or woken|default([], true)|selectattr('button')|list) or job.state == 'stopped' and job.rc == 75 else 'ok' if job.state in ('ok', 'restarted') else 'bad' if job.state in ('failed', 'stopped') else 'warn' }}">{{ say[job.state] }}</p>
{% if adoption %}<form method="post" action="/machines/adopt">{{ tok }}
<input type="hidden" name="name" value="{{ job.hosts[0] }}"><input type="hidden" name="login" value="{{ adoption[0] }}"><input type="hidden" name="address" value="{{ adoption[1] }}">
<label for="pw">Password for {{ job.ask.at }}</label><input id="pw" type="password" name="password" aria-describedby="say" autocomplete="off" required>
<button class="primary">Adopt again</button></form>{% endif %}
{% if archive %}<a class="btn primary" href="{{ archive.href }}">Download zip</a> <span class="muted">One download only.</span>{% endif %}
{% if job.state == "running" %}<form id="stop" class="inline" method="post" action="/jobs/{{ job.id }}/stop" onsubmit="return confirm('Stop this job? What it changed until now stays; the machine it works on may be half done, and the next Apply finishes it.')">{{ tok }}<button>Stop</button></form>{% endif %}
{#- a job in the queue is taken out with the same button: it has not begun (docs/design/jobs.md) -#}
{% if job.state == "waiting" %}<form id="stop" class="inline" method="post" action="/jobs/{{ job.id }}/stop" onsubmit="return confirm('Stop this job? It has not begun: nothing changes.')">{{ tok }}<button>Stop</button></form>{% endif %}
{#- each machine: how it went, why one failed, who is left (jobsummary.py); the full log behind it -#}
{% set sm = job.summary or {} %}{% set steps = sm.steps or [] %}
{% if woken %}<div class="list" id="steps">{% for x in woken %}<div class="row"><span class="dot {{ {'ok': 'ok', 'failed': 'bad', 'wait': 'warn'}.get(x.state, '') }}"></span>
<span class="rt"><b>{{ x.name }}</b><small>{% if x.go %}not woken · <a href="/hosts/{{ x.name }}/settings?section=base:LAN">{{ x.why }}</a>{% else %}{{ x.line }}{% endif %}</small></span>
{% if x.button and may_log %}<form class="ra" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="unlock"><input type="hidden" name="host" value="{{ x.name }}"><button class="primary">{{ x.button.label }}</button></form>{% endif %}</div>{% endfor %}</div>
{% elif steps %}<div class="list" id="steps">{% for x in steps %}<div class="row"><span class="dot {{ {'ok': 'ok', 'failed': 'bad', 'skipped': 'warn', 'running': 'busy'}.get(x.state, '') }}"></span>
<span class="rt"><b>{{ x.name }}</b><small>{{ x.said if x.said else {'ok': 'done', 'failed': 'failed', 'skipped': 'skipped', 'left': 'not reached', 'running': x.step or 'working', 'waiting': 'waiting'}.get(x.state, x.state) }}{% if x.error %}: {{ x.error }}{% endif %}{% for image in x.images %}<br>{{ image }}{% endfor %}{% if x.unlocked %} · unlocked by {{ x.unlocked.by }}{% endif %}</small></span></div>{% endfor %}</div>
{% endif %}
{% if retry %}<div class="actions">
<form class="inline" method="post" action="/jobs/{{ job.id }}/again"{% if retry.ask %} onsubmit="return confirm({{ retry.ask | tojson | forceescape }})"{% endif %}>{{ tok }}<button class="primary">Retry</button></form>
{% if retry.skip %}<form class="inline" method="post" action="/jobs/{{ job.id }}/again">{{ tok }}<input type="hidden" name="skip" value="1"><button>Skip {{ steps | selectattr("state", "equalto", "failed") | map(attribute="name") | join(", ") }}</button></form>{% endif %}
</div>{% endif %}
{#- Power on that came up waiting for unlock: Unlock disk is its next step (backlog 459) -#}
{% if woke and woke.do %}<div class="actions"><form class="inline" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="unlock"><input type="hidden" name="host" value="{{ woke.host }}"><button class="primary">{{ woke.label }}</button></form></div>{% endif %}
{% if write_mtu %}<div class="actions"><form class="inline" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="mtu-write"><input type="hidden" name="host" value="{{ job.hosts[0] }}"><button class="primary">Write MTU</button></form></div>{% endif %}
{% if may_log %}<p id="open" class="card" style="display:none">Open this page to go on: <a id="openlink" target="_blank" rel="noopener"></a></p>
<details {% if (job.state == 'failed' and not steps) or job.action == 'service' %}open{% endif %}><summary>Log</summary><pre id="log"></pre>
<p class="small"><a href="/api/jobs/{{ job.id }}/log?text=1" target="_blank" rel="noopener">Open as text</a> ·
<a href="/api/jobs/{{ job.id }}/log?text=1&amp;show=errors" target="_blank" rel="noopener">Errors only</a> ·
<a href="/api/jobs/{{ job.id }}/log?text=1&amp;show=changes" target="_blank" rel="noopener">Changes</a> ·
<a href="/api/jobs/{{ job.id }}/log?text=1&amp;download=1">Download</a></p></details>{% endif %}
<script>
const say={{ say|tojson }};let off=0,since=0;const log=document.getElementById("log"),el=document.getElementById("say");
function clock(){const s=Math.round((Date.now()-since)/1000);return Math.floor(s/60)+":"+String(s%60).padStart(2,"0")}
// the control node restarts (its own apply, an update): a count while it is away, the page again when it is back
async function away(){if(!since)since=Date.now();window.kiwiAway=1;const kd=document.getElementById("kiwi-down");if(kd)kd.remove();el.className="banner warn";
el.textContent="The control node restarts{{ ' to update itself' if job.restarts_control and job.action != 'reboot' else '' }} · "+clock()+". This page reloads when it is back.";
let up=false;try{up=(await fetch("/healthz",{cache:"no-store"})).ok}catch(e){}
if(up){setTimeout(()=>kiwiReload(),1500)}else setTimeout(away,3000)}
async function poll(){let r;try{r=await fetch("/api/jobs/{{ job.id }}{% if may_log %}/log?offset="+off{% else %}"{% endif %})}catch(e){r={ok:false,status:0}}
if(!r.ok){if(r.status==401||r.status==404){if(since){kiwiReload();return}}return away()}
let d;try{d=await r.json()}catch(e){return away()}
{% if may_log %}log.textContent+=d.text;off=d.offset;{% endif %}el.textContent=d.state=="waiting"&&d.waits?"Waiting: "+d.waits+".":say[d.state]||d.state;
el.className="banner "+(d.state=="ok"||(d.state=="restarted"&&!{{ "true" if cut else "false" }})?"{{ 'warn' if job.said else 'ok' }}":d.state=="failed"?"bad":"warn");
if(d.state!="{{ job.state }}"&&(d.state=="ok"||d.state=="failed"||d.state=="stopped"||"{{ job.state }}"=="waiting"))return kiwiReload();
{% if may_log %}const u=log.textContent.match(/https:\\/\\/[^\\s"']+/g),o=document.getElementById("open");
if(u&&d.state=="running"){const a=document.getElementById("openlink");a.href=a.textContent=u[u.length-1];o.style.display=""}else o.style.display="none";{% endif %}
if(d.state=="waiting"||d.state=="running")setTimeout(poll,1500)}
poll();
</script>{% endblock %}""",

    "disks.html": """{% extends "base.html" %}{% set bar = {"title": "Disks of " + name, "back": "/hosts/" + name + "/settings", "to": "Settings of " + name} %}{% block main %}
<p class="muted">As {{ name }} sees them.{{ info(free_info) }}</p>
{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
{% if added %}<form method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="apply">
<input type="hidden" name="host" value="{{ name }}"><button class="primary">Apply {{ name }}</button></form>{% endif %}
{% if drives %}<div class="scroll"><table class="tbl" id="drives"><thead><tr><th>Disk</th><th>Its name</th><th>On it</th><th></th></tr></thead><tbody>
{% for d in drives %}<tr><td>{{ d.title }}</td><td><code class="sm">{{ d.type_name or d.path }}</code></td><td>{{ d.what if d.is in ("empty", "has-data", "unreadable") else {"system": "the system", "data": "a data disk"}.get(d.is, d.is) }}</td>
<td class="acts">{% if d.ways %}<a class="btn" href="/hosts/{{ name }}/disks/use?disk={{ d.type_name|urlencode }}">Use for data…</a>{% elif d.is in ("empty", "has-data", "unreadable") %}<span class="muted small">{{ d.why }}</span>{% endif %}</td></tr>
{% endfor %}</tbody></table></div>{% endif %}
{% if disks %}<div class="scroll"><table class="tbl"><thead><tr><th>Disk</th><th>Size</th><th>Type</th><th>Filesystem</th><th>Label</th><th>Mounted at</th><th></th></tr></thead><tbody>
{% for r in disks %}<tr><td><code class="sm">{{ r.NAME }}</code></td><td>{{ r.SIZE }}</td><td>{{ r.TYPE }}</td><td>{{ r.FSTYPE or "-" }}</td>
<td>{{ r.LABEL or "-" }}</td><td>{{ r.MOUNTPOINT or "-" }}</td>
<td class="acts">{% if r.mounts and r.mounts.split()[0] not in set_up %}<form class="inline" method="post" action="/hosts/{{ name }}/disks">{{ tok }}
<input type="hidden" name="line" value="{{ r.mounts }}"><button>Add data disk</button></form>{% elif r.mounts %}<span class="muted small">a data disk</span>{% endif %}</td></tr>
{% endfor %}</tbody></table></div>{% elif not error and not drives %}<p class="muted">It said nothing about its disks.</p>{% endif %}
{% endblock %}""",

    "disk-use.html": """{% extends "base.html" %}{% set bar = {"title": "Use for data", "back": "/hosts/" + name + "/disks", "to": "Disks of " + name} %}{% block main %}
<h2>{{ d.title }}</h2>
<p><code class="sm">{{ d.id }}</code></p>
<p>On it: {{ d.what }}.</p>
<form method="post" action="/hosts/{{ name }}/disks/use">{{ tok }}<input type="hidden" name="disk" value="{{ d.type_name }}">
<input type="hidden" name="mark" value="{{ d.mark }}">
{% for w in d.ways %}{% if d.ways|length > 1 %}<label class="check"><input type="radio" name="how" value="{{ w }}"{% if loop.first %} checked{% endif %}><span>{{ {"use": "Use it", "keep": "Keep its data", "erase": "Erase it"}[w] }}</span></label>
{% else %}<input type="hidden" name="how" value="{{ w }}">{% endif %}<p class="muted small way">{{ said[w].text }}{% if said[w].info %}{{ info(said[w].info) }}{% endif %}</p>
{% endfor %}{% if "erase" in d.ways %}<div class="erasing"><label>Its name, to erase it<input name="typed" autocomplete="off" spellcheck="false" placeholder="{{ d.type_name }}"></label>
<p class="muted small">Erasing cannot be undone.</p></div>{% endif %}
<button class="{{ "danger" if d.ways == ["erase"] else "primary" }}">Use for data</button> <a class="btn" href="/hosts/{{ name }}/disks">Cancel</a></form>
{% endblock %}""",

    "move.html": """{% extends "base.html" %}{% set bar = {"title": "Move " ~ ptitle(plan.part), "back": "/hosts/" ~ src ~ ("?tab=backups#move" if adw_look() else "?tab=services#move"), "to": src} %}{% block main %}
<p class="muted">From {{ src }}{% if gone %} (lost: from its last backup){% endif %} to {{ dst }}{% if plan.name %}. It stays <b>{{ plan.name }}</b>{% endif %}.</p>
{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
{% if plan.stops %}<div class="banner warn">Move blocked</div>
<ul>{% for x in plan.stops %}<li>{{ x }}</li>{% endfor %}</ul>
{% else %}<h2>Plan</h2><ol>{% for x in plan.steps %}<li>{{ x }}</li>{% endfor %}</ol>
{% for n in plan.notes %}<p class="muted small">{{ n | capitalize }}.</p>{% endfor %}
<div class="actions"><form class="inline" method="post" action="/hosts/{{ src }}/move"
onsubmit="return confirm('Move {{ plan.part }} from {{ src }} to {{ dst }} now? It is away for the minutes the move takes.')">{{ tok }}
<input type="hidden" name="part" value="{{ plan.part }}"><input type="hidden" name="to" value="{{ dst }}">
{% if gone %}<input type="hidden" name="gone" value="1">{% endif %}<button class="primary">Move app</button></form>
{% if not gone %}<form class="inline" method="post" action="/hosts/{{ src }}/keep-ready">{{ tok }}
<input type="hidden" name="part" value="{{ plan.part }}"><input type="hidden" name="to" value="{{ dst }}">
<button title="It stays on {{ src }}; {{ dst }} keeps a replica, fetched every minute, and can take it over by a switchover">Warm standby on {{ dst }} instead</button></form>{% endif %}</div>
{% endif %}{% endblock %}""",

    "devices.html": """{% extends "base.html" %}{% block main %}{% from "menus.html" import item %}
<div class="row"><p class="muted" style="margin:0;flex:1 1 260px">Phones, tablets and laptops that use your VPN. On the VPN a device reaches your
services from anywhere and browses through your network.</p><a class="btn primary" href="/add">Add device</a></div>
{% for x in leftover %}<p class="banner warn">{{ x.name }}, the one-time VPN that the QR code of {{ x["for"] }} brought along, is still there: its time is up and a
master did not take it off ({{ x.said }}). It is tried again by itself; each master ends it by itself as well.</p>{% endfor %}
{% if alone %}<div class="banner warn">Your network has no master yet, so there is no VPN to put a device on.</div>
<div class="card"><p>At home, your services open by their names when a device asks {{ alone }} for names: set {{ alone }}'s
address as the DNS server in your router (or in the device's Wi-Fi settings). Without that, open them by IP address.
Away from the site they do not open: a master gives your devices the VPN.</p></div>{% endif %}
{% if say %}<p class="banner warn">{{ say }}</p>{% endif %}{% if config %}{% from "addbits.html" import qr_steps with context %}<div class="card"><h2 style="margin-top:0">{{ shown }} is ready</h2>
{% if through %}<p class="banner ok">{{ through }}. Scan this QR code on the device again, or import the WireGuard config: the one it has still sends as before.</p>{% endif %}
{% if moved %}<p class="banner ok">{{ moved }}. Scan this QR code on the device again, or import the WireGuard config: the one it has no longer connects.</p>{% endif %}
{{ qr_steps(shown, qr) }}
{% if "0.0.0.0/0" not in config %}<p class="muted small">Split tunnel: only the network goes through this one. For a PC,
<a href="/add?kind=pc&amp;way=desktop">Add device, Desktop</a> does it all with Kiwi Agent: the VPN connection, and only the network's names asked through it.</p>{% endif %}
<form method="post" action="/devices/download">{{ tok }}<input type="hidden" name="name" value="{{ shown }}"><button>Download config ({{ shown }}.conf)</button></form>
<p class="warn small">Whoever has this QR code or WireGuard config is on your VPN as this device. Do not send it around.</p></div>{% endif %}
{% if own %}<div class="card">{% if through %}<p class="banner ok">{{ through }}.</p>{% endif %}<p>{{ own }}</p></div>{% endif %}
{% if error %}<p class="banner bad">{{ error }}</p>{% if again %}<form class="inline" method="post" action="/devices/remove">{{ tok }}<input type="hidden" name="name" value="{{ again }}"><button class="primary">Remove again</button></form>{% endif %}{% endif %}
<h2>Devices on your VPN</h2>
{% if not t.all %}<p class="muted">None yet.</p>{% else %}
{% if t.groups|length > 1 %}<div class="counts"><a class="count{{ " on" if not t.q }}" href="/devices"><b>{{ t.all }}</b> {{ "device" if t.all == 1 else "devices" }}</a>
{% for g in t.groups %}<a class="count{{ " on" if ("group:" ~ g.group) in t.q.split() }}" href="/devices?q={{ toggled(t.q, "group", g.group)|urlencode }}"
title="Show only this group"><b>{{ g.n }}</b> {{ g.group }}</a>{% endfor %}</div>{% endif %}
{% if t.all > 8 or t.q %}<form class="mfilter" method="get" action="/devices" role="search"><input type="search" name="q" value="{{ t.q }}"
aria-label="Filter the devices" placeholder="Filter: a piece of a name, a VPN address, group:NAME, site:NAME"{% if t.q %} autofocus{% endif %}>
<button>Filter</button>{% if t.q %}<a class="btn" href="/devices">Show all</a>{% endif %}</form>{% endif %}
{% if t.filtered %}<p class="muted small" style="margin:0 0 8px">{{ t.shown }} of {{ t.all }} shown.</p>{% endif %}
{% if not t.shown %}<p class="muted">No device matches.</p>{% else %}
{% set by_site = t.site_names|length > 1 %}
{% if by_site %}<div class="counts">{% for x in t.site_names %}<a class="count{{ " on" if ("site:" ~ x) in t.q.split() }}"
href="/devices?q={{ toggled(t.q, "site", x)|urlencode }}" title="Show only this site">{{ x }}</a>{% endfor %}</div>{% endif %}
<form method="post" action="/devices/show">{{ tok }}{% for g in (t.sites if by_site else [{"site": "", "devices": t.devices}]) %}
{% if by_site %}<h3 id="site-{{ g.slug }}">{{ g.site or "Master not known" }} <span class="muted small">({{ g.devices|length }})</span></h3>{% endif %}
<div class="scroll"><table class="tbl dt"><thead><tr><th>Device</th><th class="w2">Group</th><th class="w2">VPN address</th><th class="w3">VPN traffic</th><th></th></tr></thead><tbody>
{% for d in g.devices %}<tr><td><b>{{ d.name }}</b></td><td class="w2">{{ groups_words(d) or "-" }}{% if d.waits %}<small>Waits for Apply. {{ groups_wait(d) }}</small>{% endif %}</td><td class="w2">{% if d.places %}{% for a, on in places_by(d.places) %}<code class="sm">{{ a or "-" }}</code> <span class="sm">{{ on|join(", ") }}</span>{% if not loop.last %}<br>{% endif %}{% endfor %}{% else %}<code class="sm">{{ d.address or "-" }}</code>{% endif %}</td>
<td class="w3">{{ "Split tunnel" if d.split else "Full tunnel" }}{% if d.internet %} <span class="sm" title="Exit through {{ d.internet }}: the first master in its WireGuard config">exit {{ d.internet }}</span>{% endif %}</td>
<td class="acts"><details class="pm flat" data-menu="device"><summary title="More for {{ d.name }}" aria-label="More for {{ d.name }}">{{ icon("dots") }}</summary><div class="pop" role="menu">
<button class="mi" role="menuitem" name="name" value="{{ d.name }}" formaction="/devices/show">{{ item("Show QR code", "Its WireGuard config again, to scan or save") }}</button>
<button class="mi" role="menuitem" name="name" value="{{ d.name }}" formaction="/devices/through"
onclick="return confirm('{{ ("VPN traffic of " ~ d.name ~ ": Full tunnel?") if d.split else ("VPN traffic of " ~ d.name ~ ": Split tunnel? Its own Internet stays as it is.") }}{{ "" if d.own_key else " It needs its new QR code or WireGuard config afterwards." }}')">{{
item("Full tunnel…", "Everything, the Internet too, goes through the VPN") if d.split else item("Split tunnel…", "Only the network goes through the VPN") }}</button>
<button class="mi" role="menuitem" name="name" value="{{ d.name }}" formaction="/devices/remove" onclick="return confirm('Take '+this.value+' off the VPN? Its connection stops working at once.')">{{ item("Remove…", "Off the VPN: its connection stops at once") }}</button></div></details></td></tr>
{% endfor %}</tbody></table></div>{% endfor %}</form>{% endif %}{% endif %}
<span id="add-computer"></span>{% if join %}{{ join_card(joining, join) }}{% endif %}
{% if clients %}<h2 id="computers">Desktops</h2>
<p class="muted small">Desktops with Kiwi Agent on them: their machine agent reports to the control node every minute. A desktop is its
installed operating system: one on a portable disk shows the hardware it runs on now.</p>
<div class="scroll"><table class="tbl"><thead><tr><th>Desktop</th><th>State</th><th>VM host</th><th>Operating system</th><th>VPN</th><th>Disk</th><th>OS updates</th><th></th></tr></thead><tbody>
{% for c in clients %}{% set f = c.facts %}<tr><td><b>{{ c.name }}</b>{% if f.hostname and f.hostname != c.name %}<br><span class="sm">{{ f.hostname }}</span>{% endif %}</td>
<td>{% set en = enrol_words(c) %}{% if en %}<span class="badge {{ en[1] }}" title="{{ en[2] }}">{{ en[0] }}</span><br>{% endif %}{% set ck = clock_words(c) %}{% if ck %}<span class="badge {{ ck[1] }}" title="Set its date and time to automatic.">{{ ck[0] }}</span><br>{% endif %}{% set kw = killswitch_words(c) %}{% if kw %}<span class="badge {{ kw[1] }}" title="{{ kw[2] }}">{{ kw[0] }}</span><br>{% endif %}<span class="badge {{ 'ok' if c.state == 'on' else '' }}" {% if c.seen %}title="Last report {{ age(now - c.seen) }} ago"{% endif %}>{{
{"on": "Reporting", "away": "Away", "never": "Not enrolled"}[c.state] }}</span></td>
<td>{{ c.box_of if c.box_of else ("bare metal" if f.box else "-") }}</td>
<td>{{ f.os or "-" }}{% if f.profile %}<br><span class="sm" title="The profile it applied: the network's CA, its VPN">profile {{ f.profile[:7] }}</span>{% endif %}</td>
<td>{% if f.vpn %}{{ f.vpn | map(attribute="link") | join(", ") }}{% else %}<span class="muted">none</span>{% endif %}{% if c.exit_master %}<br><span class="sm">Exit through {{ c.exit_master }}</span>{% endif %}</td>
<td>{% if f.crypt %}encrypted{% if f.clevis %}, network unlock{% endif %}{% elif f.crypt == 0 %}<span class="badge bad">not encrypted</span>{% else %}-{% endif %}</td>
{% set u = f.updates %}<td>{{ "-" if not u else "one staged, applied at the next reboot" if u == "staged" else "none waiting" if u in ("none-staged", "0") else u ~ " waiting" }}</td>
<td class="acts"><details class="pm flat" data-menu="desktop"><summary title="More for {{ c.name }}" aria-label="More for {{ c.name }}">{{ icon("dots") }}</summary><div class="pop" role="menu">
{% set en = desk_enforce(c.name, f, c.kind == "managed") %}{% if en %}<form method="post" action="/devices/computer-enforce" onsubmit='return confirm({{ (en.ask[0] ~ " " ~ en.ask[1]) | tojson }})'>{{ tok }}
<input type="hidden" name="name" value="{{ c.name }}"><button class="mi" role="menuitem">{{ item("Enforce again", en.line) }}</button></form>{% endif %}
{% if (f.agent or "0") | int >= 2 %}<form method="post" action="/devices/computer-update">{{ tok }}
<input type="hidden" name="name" value="{{ c.name }}"><button class="mi" role="menuitem">{{ item("Update OS", "Its OS update, now: rpm-ostree or apt") }}</button></form>
<form method="post" action="/devices/computer-profile">{{ tok }}<input type="hidden" name="name" value="{{ c.name }}">
<button class="mi" role="menuitem">{{ item("Apply profile", "Reapply CA and VPN") }}</button></form>{% endif %}
<form method="post" action="/devices/computer-join">{{ tok }}<input type="hidden" name="name" value="{{ c.name }}">
<button class="mi" role="menuitem">{{ item("Enrolment code…", "A new one-time code for Kiwi Agent on it") }}</button></form>
<form method="post" action="/desktops/{{ c.name }}/remove" onsubmit="return confirm('Remove {{ c.name }}? The network refuses its reports from now on, and it is taken off the VPN.')">{{ tok }}
<button class="mi" role="menuitem">{{ item("Remove…", "Its reports are refused, and it goes off the VPN") }}</button></form></div></details></td></tr>
{% endfor %}</tbody></table></div>{% endif %}
<details><summary>Lost device</summary><p class="muted">Remove it here. From that moment it cannot reach
your network, even with its WireGuard config still in the Kiwi app or the WireGuard app on it.</p></details>
{% endblock %}""",

    "backups.html": """{% extends "base.html" %}{% block main %}
<p class="muted">Two things are backed up: what is <strong>on</strong> each machine (your files, photos,
passwords), every night, and the <strong>network backup</strong>: the network's own settings and keys.</p>
{#- a machine a row, as Kiwi Server's Backups: its last backup and its repositories on the left, its buttons on the right -#}
<h2>Your machines' data</h2>
{% if machines %}<div class="list">{% for m in machines %}{% set b = m.facts.backup %}<div class="row"><span class="rt">{{ m.name }}
<small>{% if b and b.last %}<span class="state {{ 'ok' if b.age < 129600 else 'bad' }}">last backup {{ age(b.age) }} ago</span>
{% elif "backup" in m.modules %}<span class="state warn">no backup seen yet</span>
{% else %}not backed up{% endif %}</small>
{% if b and b.copies %}<small>Repositories: {% for c in b.copies %}{{ c.server }}{{ ", " if not loop.last }}{% endfor %}</small>{% endif %}
{% if "backup" not in m.modules %}<small>Nothing on this machine is backed up. Machines with your data should have the <em>backup</em> app.</small>{% endif %}
{% if m.facts.backup_store %}<small>Repositories: {% for r in m.facts.backup_store.repos %}{{ r.client }} ({{ r.snapshots }} backups){{ ", " if not loop.last }}{% endfor %}
· {{ size(m.facts.backup_store.free_kib) }} free</small>{% endif %}</span>
{% if "backup" in m.modules or m.facts.backup_store %}<span class="ra">{% if "backup" in m.modules %}<form class="inline" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="save">
<input type="hidden" name="host" value="{{ m.name }}"><button>Back up now</button></form>
<a class="btn" href="/backups/{{ m.name }}">Restore…</a>{% endif %}
{% if m.facts.backup_store %}<form class="inline" method="post" action="/run" onsubmit="return confirm('Remove the old backups on {{ m.name }}? It keeps what its retention policy says.')">{{ tok }}
<input type="hidden" name="action" value="prune"><input type="hidden" name="host" value="{{ m.name }}"><button>Prune now</button></form>{% endif %}</span>{% endif %}
{% if b and b.held %}<div class="full"><p class="banner warn">Rebuilt: its backups wait. {{ b.held }}</p>
<p class="muted small">"Restore…" fetches its data from its backups; "Back up without restoring" keeps what it has now and
backs that up instead (the old backups stay until the retention policy prunes them).</p>
<form class="inline" method="post" action="/run" onsubmit="return confirm('Back up {{ m.name }} without restoring? It keeps what it has now and backs that up; the old backups stay until pruned.')">{{ tok }}
<input type="hidden" name="action" value="start-new"><input type="hidden" name="host" value="{{ m.name }}"><button>Back up without restoring</button></form></div>{% endif %}
</div>{% endfor %}</div>{% else %}<p class="muted">No machines yet.</p>{% endif %}
<h2>Network backup</h2>
{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
<div class="list"><div class="row"><span class="rt">The network's settings and keys, as one encrypted file.
<small>Keep the file and your recovery key away from this machine, on a USB stick or another computer.
<strong>Your files need a machine backup too.</strong></small></span>
<span class="ra"><a class="btn primary" href="/backups/network.tar">Backup to file</a>
<form class="inline" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="backup"><button>Network backup</button></form></span></div></div>
<p class="muted small" style="margin:-8px 0 0">"Backup to file" gives you the file as it is now. "Network backup" puts one on each of your machines that is
set up. Only the recovery key opens a network backup{% if not accounts_mode %}: the network password does not{% endif %}.</p>
<details><summary>Restoring</summary><p class="muted">A file: open the service (Nextcloud, Immich…) and use its
own trash or versions first. A whole app as it was on another day: "Restore…" at its machine above.
A machine that was lost: rebuild it (Overview lists the setup steps); it fetches its data by itself. The network: a new
control node offers <em>Restore network…</em> on its first page; on a controller, the Kiwi Server app's
<em>Restore network…</em>. Both take a network backup and the recovery key.</p></details>
{% endblock %}""",

    "snapshots.html": """{% extends "base.html" %}{% set bar = {"title": "Restore on " + host, "back": "/backups", "to": "Backups"} %}{% block main %}
<p class="muted">Every app is backed up each night. Restore puts one back as it was then:
<strong>what it has now is replaced.</strong> The app stops for a moment.</p>
{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
{% if snaps %}{% if snaps.missed %}<div class="card"><p><span class="dot warn"></span>Nothing found on {{ snaps.missed|join(", ") }}.
<span class="muted">It is unreachable, or it holds no repository of this machine.</span></p></div>{% endif %}
{% for part, times in snaps.parts.items() %}{% set title = titles.get(part) or part %}<h2{% if title != part %} title="{{ part }}"{% endif %}>{{ title }}</h2><div class="list">
{% for at, servers in times %}<div class="row"><span class="rt">{{ local_time(at) }}
<small>on {{ servers|join(", ") }}</small></span>
<form class="ra" method="post" action="/run" onsubmit="return confirm('Restore {{ title }} on {{ host }} to {{ local_time(at) }}? What it has now is replaced.')">{{ tok }}
<input type="hidden" name="action" value="restore"><input type="hidden" name="host" value="{{ host }}">
<input type="hidden" name="module" value="{{ part }}"><input type="hidden" name="at" value="{{ at }}">
<button>Restore…</button></form></div>{% endfor %}</div>
{% else %}<p class="muted">No backups yet. The first backup runs in the night, or with "Back up now" on the Backups page.</p>{% endfor %}
{% if snaps.parts %}<h2>Restore all</h2><div class="list"><div class="row"><span class="rt">Every app of {{ host }}, from its newest backup.</span>
<form class="ra" method="post" action="/run" onsubmit="return confirm('Restore everything on {{ host }} from its newest backups? What it has now is replaced.')">{{ tok }}
<input type="hidden" name="action" value="restore"><input type="hidden" name="host" value="{{ host }}">
<button>Restore all…</button></form></div></div>{% endif %}{% endif %}
{% endblock %}""",

    "federation.html": """{% extends "base.html" %}{% block main %}
<p class="muted">Other networks this one is linked to. Each reaches here only what is shared with it.</p>
{% if said %}<div class="banner ok">{% for x in said %}{{ x }}{% if not loop.last %}<br>{% endif %}{% endfor %}</div>{% endif %}
{% if signed %}<div class="card"><h2>Return to {{ signed['for'] }}</h2>
<p>Give these certificates to {{ signed['for'] }}'s admin to open as a link file. Shown once.</p>
<a class="btn" href="data:application/yaml;charset=utf-8,{{ signed.text | urlencode }}" download="{{ signed.file }}">Download {{ signed.file }}</a>
<textarea readonly rows="4" spellcheck="false">{{ signed.text }}</textarea></div>{% endif %}
<details id="link" style="scroll-margin-top:64px"{% if card_error %} open{% endif %}><summary>Link a new network</summary><div class="card">
<p>Two networks link by giving each other their link file. A link file holds nothing secret: the master's public IP address, its public
WireGuard key, the network's VPN subnet and the ending of its names.</p>
<ol><li>Give the other network this network's link file: <a class="btn" href="/federation/card.yaml" download>Download link file</a></li>
<li>Take theirs: paste the text of their link file here.</li>
<li>They take yours the same way, on their control page.</li></ol>
<form method="post" action="/federation/card">{{ tok }}
<label for="card">Their link file</label>
<textarea id="card" name="card" rows="8" spellcheck="false" required placeholder="federation-card: 1 ..."></textarea>
{% if card_error %}<p class="bad">{{ card_error }}</p>{% endif %}
<div class="actions"><button class="primary">Link network</button></div></form>
<p class="muted small">Linking shares nothing. Set access here, then apply the master.</p></div></details>
{% if saved %}<p class="banner ok">Saved. Apply this network's master, and the machines that share something, to bring it there.</p>{% endif %}
{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
{% if partners %}<form method="post" action="/federation">{{ tok }}
{% for name, p in partners.items() %}<div class="list"><div class="row"><span class="rt"><strong>{{ name }}</strong>
<small>its names end in .{{ p.domain or "?" }} · VPN subnet {{ p.mesh }}</small></span></div><div class="in">
<p>Shared with it: {{ p.share | join(", ") or "nothing" }}. <a href="/access">Access rules</a></p>
{% set c = cas.get(name) %}{% if c and c.offered %}<p>CA certificate: <a href="/federation/{{ name }}/ca.pem" download>{{ name }}'s CA</a>
<span class="muted">· fingerprint <code>{{ c.mark }}</code> · {{ c.why }}. Import it on your devices to open {{ name }}'s pages
without a warning.</span></p>{% elif c %}<p class="muted">CA certificate: not offered here, {{ c.why }}.</p>{% endif %}
<label for="f-{{ name }}">Allowed IPs</label><p class="muted" style="margin:0 0 4px">VPN groups, addresses or networks of
{{ name }}, like 10.10.3.0/24. Empty: all of {{ name }}.</p>
<input id="f-{{ name }}" name="from.{{ name }}" value="{{ p['from'] | join(' ') }}">
<label><input type="checkbox" name="exit.{{ name }}" style="width:auto"{% if p.exit %} checked{% endif %}>
Exit through {{ name }}</label><p class="muted" style="margin:0">Your devices' Internet traffic exits at its master.
It has to allow that on its side (Allow as exit).</p>
<label for="eg-{{ name }}">Only these VPN groups</label><p class="muted" style="margin:0 0 4px">Like the field staff's phones: only
their devices exit through {{ name }}, the others through your own master. Empty: every device.</p>
<input id="eg-{{ name }}" name="exit_groups.{{ name }}" value="{{ p.exit | join(' ') if p.exit is not sameas true and p.exit else '' }}">
<label><input type="checkbox" name="internet.{{ name }}" style="width:auto"{% if p.internet %} checked{% endif %}>
Allow as exit for {{ name }}</label><p class="muted" style="margin:0">Its devices' Internet traffic
exits at your master. To the Internet only, never to your machines.</p>
</div></div>{% endfor %}
<div class="actions"><button class="primary">Save</button></div></form>
{% else %}<p class="muted">This network is linked to no other.</p>{% endif %}
{% endblock %}""",
    "access.html": """{% extends "base.html" %}{% block main %}
{% macro permission(w, field, word, label, on) -%}
<label>{{ label }}
{% if w.kind == "group" %}<select name="{{ field }}">
{% set current = "block" if word in w.block else "yes" if on else "no" %}
{% for value, text in choices %}<option value="{{ value }}"{% if value == current %} selected{% endif %}>{{ text }}</option>{% endfor %}
</select>{% else %}<input type="checkbox" name="{{ field }}"{% if on %} checked{% endif %}>{% endif %}</label>
{%- endmacro %}
<p class="muted">A device can belong to several VPN groups. Choose what each group allows.</p>
{% for n, wait in (waits or {}).items() %}<p>{{ n }} · Waits for Apply. {{ wait }}</p>{% endfor %}
{% if saved %}<div class="banner ok">Saved: {{ saved }}. The machines get it with the next Apply.
<form class="inline" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="update">
<button>Update network</button></form></div>{% endif %}
{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
<form method="post" action="/access">{{ tok }}
{#- a group a boxed list: its row (what it is, what it reaches now) over its ticks -#}
{% for w in who %}<div class="list"><div class="row"><span class="rt"><strong>{{ w.name }}</strong>{% if w.kind == "group" %}{{ info(block_info) }}{% endif %}
<small>{{ {"group": "VPN group", "lan": "LAN group"}.get(w.kind, "linked network") }} · {{ w.range }}{% if w.devices %} ·
{{ w.devices | join(", ") }}{% endif %}</small><small>Now: {{ w.says }}.</small></span></div><div class="in">
{% if w.kind in ("group", "lan") %}<label><input type="checkbox" name="all.{{ w.name }}" style="width:auto"{% if w.open.all %} checked{% endif %}>
Everything on the VPN</label>
<label><input type="checkbox" name="apps.{{ w.name }}" style="width:auto"{% if w.open.apps %} checked{% endif %}>
Every app <span class="muted">· the services of every machine, no admin services, nothing else of the machines</span></label>{% endif %}
{% for m in machines if not m.master %}{% set o = w.open.machines[m.name] %}<div style="margin:6px 0">
<label style="display:inline"><input type="checkbox" name="m.{{ w.name }}.{{ m.name }}" style="width:auto"{% if o.whole %} checked{% endif %}>
<strong>{{ m.name }}</strong>, all of it</label>{% if m.services %}<span class="muted"> · or only:</span>
{% for s in m.services if s not in m.admin %}{{ permission(w, "s." ~ w.name ~ "." ~ m.name ~ "." ~ s, s ~ "." ~ m.name, s, s in o.services) }}{% endfor %}
{% if m.admin %}<span class="muted">admin services:</span>
{% for s in m.admin %}{{ permission(w, "s." ~ w.name ~ "." ~ m.name ~ "." ~ s, s ~ "." ~ m.name, s, s in o.services) }}{% endfor %}{% endif %}{% endif %}
</div>{% endfor %}
<label for="p-{{ w.name }}">Single ports{{ ", addresses and linked networks" if w.kind == "group" else "" }}</label>
<input id="p-{{ w.name }}" name="p.{{ w.name }}" placeholder="{{ "lychee:22 kiwi2" if w.kind == "group" else "lychee:22" }}" value="{{ w.extra | join(' ') }}">
{% if w.kind == "group" %}<p class="muted small">{{ port_info }}</p>{% endif %}
{% if w.kind in ("group", "lan") %}<div>
{% if w.kind == "group" %}{{ permission(w, "peers." ~ w.name, "peers", "Reach other devices", w.peers) }}
{{ permission(w, "internet." ~ w.name, "internet", "Internet egress", w.internet) }}
{% if masters|length > 1 %}<label for="x-{{ w.name }}">Exit through{{ info("The master its devices exit through to the Internet. When that master is unreachable, a desktop switches to the other by itself. A phone gets a new WireGuard config: scan its QR code again.") }}</label>
<select id="x-{{ w.name }}" name="exit.{{ w.name }}">{% for m in masters %}<option value="{{ m }}"{% if m == (w.exit or masters[0]) %} selected{% endif %}>{{ m }}</option>{% endfor %}</select>{% endif %}{% endif %}
{{ permission(w, "admin." ~ w.name, "admin", "Admin services", w.admin) }}
<p class="muted">Admin services include the control page, Portainer, Pi-hole and backups.</p></div>{% else %}<p class="muted" style="margin:6px 0 0">Allowed IPs and exit of {{ w.name }}:
<a href="/federation">Linked networks</a>.</p>{% endif %}
</div></div>{% endfor %}
<div class="card"><label for="new">New group</label><p class="muted" style="margin:0 0 4px">A name like interns or
work. A device goes into it under <a href="/add">Add device</a>.</p>
<input id="new" name="new" placeholder="interns" pattern="[a-z0-9][a-z0-9-]*">
<label for="newlan">Subnet (LAN group)</label><p class="muted" style="margin:0 0 4px">Empty: a VPN group. A subnet
(192.168.20.0/24: a guest Wi-Fi, a VLAN) makes a LAN group: each machine enforces it itself.</p>
<input id="newlan" name="new_lan" placeholder="192.168.20.0/24">
<label for="newas">Initial access</label><select id="newas" name="new_as">
<option value="nothing">nothing: tick what it may open after saving</option>
<option value="apps">every app: for the people of the house</option>
<option value="all">everything on the VPN and admin services: for your own devices</option></select></div>
<div class="actions"><button class="primary">Save</button></div></form>
{% if loose %}<p class="muted">Devices in no group that reach everything on the VPN: {{ loose | join(", ") }}.</p>{% endif %}

<h2 id="tor" style="scroll-margin-top:64px">Onion services</h2>
<p class="muted">An onion service gives one service an onion address that anyone opens with Tor Browser, without your VPN:
for people you do not know. Leave the authorized clients empty and anyone with the address gets in, and meets the service's own
login. With client authorization, only who holds a client authorization key finds it. Tor never leaves through this site's connection: it goes to the
master and exits there.</p>
{% if key %}<div class="banner ok">{{ key.client }} opens <code>http://{{ key.address }}</code> in Tor Browser and
types this client authorization key when it asks:<br><code>{{ key.line }}</code></div>{% endif %}
{% if tor_saved %}<div class="banner ok">Saved: {{ tor_saved }}. The machine gets it with the next Apply.
<form class="inline" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="update">
<button>Update network</button></form></div>{% endif %}
<form method="post" action="/onion">{{ tok }}
{% for m in machines %}{% set names = (m.tor or [])|list %}
{% for k in hidden if k.endswith("." ~ m.name) and k[:-(m.name|length + 1)] not in names %}{% set _ = names.append(k[:-(m.name|length + 1)]) %}{% endfor %}
{% if names %}<div class="card"><strong>{{ m.name }}</strong>
{% for s in names %}{% set h = hidden.get(s ~ "." ~ m.name) %}<div style="margin:6px 0">
<label style="display:inline"><input type="checkbox" name="on.{{ m.name }}.{{ s }}" style="width:auto"{% if h %} checked{% endif %}> {{ s }}</label>
{% if h %}<code class="small">http://{{ h.address }}</code>{% endif %}
<input name="who.{{ m.name }}.{{ s }}" value="{{ h.clients | join(' ') if h else '' }}" placeholder="anyone; or authorized clients, like anna ben"
style="margin-top:2px">
{% if h %}{% for c in h.clients %}<button class="small" name="show" value="{{ s }}.{{ m.name }}:{{ c }}">Client authorization key: {{ c }}</button>
{% endfor %}<button class="small" name="new" value="{{ s }}.{{ m.name }}"
onclick="return confirm('A new address for {{ s }}.{{ m.name }}? The old one stops answering with its next apply, and whoever had it needs the new one.')">New onion address</button>{% endif %}</div>{% endfor %}</div>{% endif %}{% endfor %}
<p class="muted small">Listed are the services that were seen to work through Tor.</p>
{% set ns = namespace(any=false) %}{% for m in machines %}{% for s in m.services or [] if s not in (m.tor or []) and s not in (m.admin or []) and not hidden.get(s ~ "." ~ m.name) %}{% set ns.any = true %}{% endfor %}{% endfor %}
{% if ns.any %}<details class="card"><summary>Services not seen to work through Tor</summary>
<p class="muted small">They send a visitor to their web address on the VPN, or need it. An onion service for one all the same
(admin services are never offered to strangers):</p>
{% for m in machines %}{% for s in m.services or [] if s not in (m.tor or []) and s not in (m.admin or []) and not hidden.get(s ~ "." ~ m.name) %}
<label class="check"><input type="checkbox" name="anyway.{{ m.name }}.{{ s }}"><span>{{ s }} <span class="muted small">on {{ m.name }}</span></span></label>
{% endfor %}{% endfor %}</details>{% endif %}
<div class="actions"><button class="primary">Save onion services</button></div></form>
{% endblock %}""",
    "sources.html": """{% extends "base.html" %}{% block main %}
<p class="sub">Modules besides the built-in ones, from a git repository of your own or a community one.
Each is held at one version: nothing of it changes until you update it.</p>
{% if said %}<div class="banner ok" style="white-space:pre-line">{{ said }}</div>{% endif %}
{% if error %}<div class="banner bad" style="white-space:pre-line">{{ error }}</div>{% endif %}
{% if sources %}<div class="list">{% endif %}{% for s in sources %}{% set new = news.get(s.name) %}<div class="row"><span class="rt">{{ s.name }}
{% if s.url %}<span class="muted small"> · <a href="{{ s.url }}" rel="noopener" target="_blank">{{ s.url.split("//", 1)[1] }}</a></span>{% endif %}
<small>{% if s.modules %}Modules: {{ s.modules|join(", ") }}{% else %}No modules found in it.{% endif %}{% if not s.url %} A folder on the controller that added it: this
machine does not have it.{% endif %}</small></span>
<span class="ra">{% if s.tag %}<span class="badge plain">{{ s.tag }}</span>{% elif s.commit %}<span class="badge plain">commit {{ s.commit[:12] }}</span>{% else %}<span class="badge plain">a folder</span>{% endif %}
{% if new and new.tag and new.commit != s.commit %}<span class="badge warn">{{ new.tag }} is out</span>{% elif new and new.error %}<span class="badge plain" title="{{ new.error }}">check failed</span>{% elif new %}<span class="badge ok">newest</span>{% endif %}
{% if s.url %}<form class="inline" method="post" action="/modules/update">{{ tok }}<input type="hidden" name="name" value="{{ s.name }}">
<button{% if new and new.tag and new.commit != s.commit %} class="primary"{% endif %}>Update{% if new and new.tag and new.commit != s.commit %} to {{ new.tag }}{% endif %}</button></form>{% endif %}
<form class="inline" method="post" action="/modules/remove" onsubmit="return confirm('Remove the module source {{ s.name }}?')">{{ tok }}
<input type="hidden" name="name" value="{{ s.name }}"><button>Remove</button></form></span></div>
{% else %}<div class="list"><div class="row"><span class="rt muted">None yet: only the built-in modules.</span></div>{% endfor %}</div>
{% if sources %}<p class="small"><a href="/modules?check=1">Check for updates</a>{% if checked %} · checked just now{% endif %}</p>{% endif %}
<h2>Add source</h2>
<form method="post" action="/modules/add" class="card">{{ tok }}
<label for="url">Repository URL</label><input id="url" name="url" required placeholder="https://github.com/someone/kiwi-modules-community" pattern="https://[A-Za-z0-9.:-]+/[A-Za-z0-9._~/-]+">
<label for="name">Name <span class="muted small">(empty: from the repository URL)</span></label><input id="name" name="name" pattern="[a-z0-9][a-z0-9-]{0,39}">
<label for="ref">Version <span class="muted small">(empty: its newest version tag, or its main branch as it is now)</span></label><input id="ref" name="ref" placeholder="v0.1.0" pattern="[A-Za-z0-9][A-Za-z0-9._/-]{0,99}">
<p class="muted small">Its modules' templates and scripts run as root on the machines that use them: add only sources you trust.
Then a machine takes its modules in its settings, like the built-in ones.</p>
<button class="primary">Add source</button></form>
<p class="muted small">How a source of your own is made: <a href="https://kiwi-network.eu/docs/server/kiwi-server/own-apps/" rel="noopener" target="_blank">An app of your own</a>.</p>
{% endblock %}""",

    "controllers.html": """{% extends "base.html" %}{% block main %}{% from "menus.html" import item %}
{% if changed %}<p class="banner ok">The password is changed. Use the new one from now on.</p>{% endif %}
{% if removed %}<p class="muted small">{{ removed }} gets nothing new. If it was lost or stolen, it still knows
the secrets it saw: <a href="/controllers/lost">Rotate keys</a>.</p>{% endif %}
{% macro dots(label, kind) %}<details class="pm flat" data-menu="{{ kind }}"><summary title="{{ label }}" aria-label="{{ label }}">{{ icon("dots") }}</summary><div class="pop" role="menu">{{ caller() }}</div></details>{% endmacro %}
<div class="gh" id="add" style="scroll-margin-top:64px"><h2>Controllers</h2><span>{{ info("The computers and phones that manage this network with the Kiwi Server app or the Kiwi app; each has its own controller key. Add controller makes a controller invite: pasted into the Kiwi Server app on another computer, or scanned with the Kiwi app, it makes that computer or phone a controller. A new phone or PC: Add device, with Controller ticked, does this and its VPN in one go.") }}
<form class="inline" method="post" action="/controllers/invite">{{ tok }}<button class="hb">{{ icon("plus") }}Add controller…</button></form></span></div>
{% if invite %}<div class="card"><ol><li>On the new controller, open the <strong>Kiwi Server app</strong> (on a phone: the <strong>Kiwi app</strong>).</li>
<li>Choose <strong>Join as controller</strong> and paste this controller invite, or scan its QR code.</li></ol>
<pre id="inv">{{ invite }}</pre>
{% if invite_qr %}<div class="qr">{{ invite_qr }}</div><p class="muted small">The same controller invite as a QR code.</p>{% endif %}
<button class="primary" onclick="navigator.clipboard.writeText(document.getElementById('inv').textContent);this.textContent='Copied'">Copy controller invite</button>
<p class="muted small">It works once, for fifteen minutes. The controller must be on your VPN.</p></div>{% endif %}
<div class="card list">{% for name, key in ways %}<div class="li"><span><b>{{ name }}</b><small>{{ "Control node" if accounts_mode and name == "control" else controller_words(name, kinds.get(name)) }}</small></span>
{% if name not in ("control", "recovery", "emergency") %}{% call dots("More for " ~ name, "controller") %}<form method="post" action="/controllers/remove"
onsubmit="return confirm('Remove {{ name }}? It can no longer open the secret store.' + {{ remove_device.get(name, '') | tojson | forceescape }})">{{ tok }}
<input type="hidden" name="name" value="{{ name }}"><button class="mi" role="menuitem">{{ item("Remove…", "It can no longer open the secret store") }}</button></form>{% endcall %}
{% else %}<span class="pmgap"></span>{% endif %}</div>{% endfor %}
<div class="li"><span><b>Controller keys</b><small>{{ "Hybrid: classical and post-quantum combined" if keys_pq else "Classic" }}</small></span>
<span class="ra">{% if not keys_pq %}<a class="btn sb" href="/controllers/move">Rekey to hybrid…</a>{% endif %}<span class="pmgap"></span></span></div>
{% if old_store %}<div class="li"><span><b>Secret store before the rekey</b><small>Kept beside it; the old keys open it</small></span>
<span class="ra"><form class="inline" method="post" action="/controllers/delete-old" onsubmit="return confirm('Delete the secret store as it was before the rekey? The old keys open it.')">{{ tok }}<button class="sb">Delete…</button></form><span class="pmgap"></span></span></div>{% endif %}</div>
{% if invites %}<div class="gh" id="invites"><h2>Controller invites</h2><span>{{ info("Single use, valid 15 min. Revoke also drops a phone's one-time VPN.") }}</span></div>
<div class="card list">{% for i in invites %}<div class="li"><span><b>{{ i.for or "a controller" }}</b>
<small>until {{ hhmm(i.expires) }} · made by {{ i.by or "?" }}{% if i.phone %} · a phone's QR code{% endif %}</small></span>
{% call dots("More for this controller invite", "invite") %}<form method="post" action="/controllers/withdraw" onsubmit="return confirm('Revoke the controller invite for {{ i.for or "a controller" }}? It no longer works.')">{{ tok }}<input type="hidden" name="name" value="{{ i.id }}">
<button class="mi" role="menuitem">{{ item("Revoke…", "Invalidated" ~ (", with its one-time VPN" if i.phone else "")) }}</button></form>{% endcall %}</div>{% endfor %}</div>{% endif %}
{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
<div class="gh" id="lost"><h2>Lost controller</h2><span>{{ info("Removing a controller stops it from getting anything new. It still knows the secrets it saw: rotate them here, one after the other.") }}</span></div>
<div class="card list">
<details class="lf"{% if rot.pending %} open{% endif %}><summary class="li"><span><b>1. SSH keys</b><small>{% if rot.pending %}Under way: {{ rot.pending|join(", ") }} still on the old SSH keys
{%- elif rot.last %}Last rotated {{ said_at(rot.last, "%Y-%m-%d") }}{% endif %}</small></span><span class="go">›</span></summary><div class="lb">
<p class="muted small">{% if rot.pending %}Power them on, then press again. {% endif %}Every machine gets a new SSH key; the old one stops working when the last machine has changed. Nothing restarts.</p>
<form method="post" action="/run" onsubmit="return confirm('Rotate the SSH keys on every machine now?')">{{ tok }}
<input type="hidden" name="action" value="rotate"><button class="primary">Rotate SSH keys</button></form>
{% for n in rot.pending %}<form class="inline" method="post" action="/run"
onsubmit="return confirm('Skip {{ n }}? Its old SSH key stops working when the others are done. Only for a machine that is lost or will be rebuilt.')">{{ tok }}
<input type="hidden" name="action" value="rotate"><input type="hidden" name="host" value="{{ n }}">
<button>Skip {{ n }}</button></form>{% endfor %}
<p class="muted small">Something outside this network that you gave the network's SSH key by hand (a PC, a NAS) is not
reached: it needs the new SSH key.</p></div></details>
<details class="lf"{% if rot.seed_pending %} open{% endif %}><summary class="li"><span><b>2. Service secrets</b><small>{% if rot.seed_pending %}Under way: {{ rot.seed_pending|join(", ") }} still on the old ones
{%- elif rot.seed_last %}Last rotated {{ said_at(rot.seed_last, "%Y-%m-%d") }}{% endif %}</small></span><span class="go">›</span></summary><div class="lb">
<p class="muted small">{% if rot.seed_pending %}Power them on, then press again. {% endif %}The passwords your apps use among themselves, and the password for Pi-hole's admin page. Each
machine is updated; some apps restart for a moment and may ask you to log in again. The generated database and
admin passwords change too where the app has a way for it. A password you gave an app's admin yourself stays. Desktop
enrolment codes that are out stop working.{% if rot.seed_desktops %}
Desktops with keys from before: {{ rot.seed_desktops|join(", ") }}. Each takes the new ones while it is on.{% endif %}</p>
{% if rot.seed_left %}<form method="post" action="/run">{{ tok }}<p class="muted small">Still the old value: {{ rot.seed_left|join(", ") }}</p>
<input type="hidden" name="action" value="rotate-seed"><input type="hidden" name="at" value="again"><button>Retry</button></form>{% endif %}
{% if rot.seed_off %}<p class="muted small">From before, and no rotation reaches them: {{ rot.seed_off|join(", ") }}. An app: switch it on, then press Retry here. A desktop: its person changes the LUKS password.</p>{% endif %}
<form method="post" action="/run" onsubmit="return confirm('Rotate the service secrets on every machine now? Some apps restart.')">{{ tok }}
<input type="hidden" name="action" value="rotate-seed"><button class="primary">Rotate service secrets</button></form>
{% for n in rot.seed_pending %}<form class="inline" method="post" action="/run"
onsubmit="return confirm('Skip {{ n }}? It takes the new service secrets at its next update.')">{{ tok }}
<input type="hidden" name="action" value="rotate-seed"><input type="hidden" name="host" value="{{ n }}">
<button>Skip {{ n }}</button></form>{% endfor %}</div></details>
{% if rot.rings %}<details class="lf"{% if rot.rings|selectattr("pending")|list %} open{% endif %}><summary class="li"><span><b>3. Tang keys (network unlock)</b><small>{{ rot.rings|map(attribute="name")|join(", ") }}</small></span><span class="go">›</span></summary><div class="lb">
<p class="muted small">Each Tang server makes new Tang keys; every disk bound to it gets a new Clevis binding, in place, and the old keys go when the last
machine has changed. A machine that is off meanwhile still unlocks with the old ones: power it on, then press again.
Nothing restarts.</p>
{% for r in rot.rings %}<div style="margin:6px 0"><strong>{{ r.name }}</strong> <span class="muted small">·
{% if r.pending %}under way: {{ r.pending|join(", ") }} still on the old Tang keys{% elif r.last %}last rotated {{ said_at(r.last, "%Y-%m-%d") }}{% else %}never rotated{% endif %}</span>
<form class="inline" method="post" action="/run" onsubmit="return confirm('Rotate the Tang keys of {{ r.name }}, and bind every disk bound to it again?')">{{ tok }}
<input type="hidden" name="action" value="rotate-ring"><input type="hidden" name="module" value="{{ r.name }}"><button class="small">Rotate</button></form>
{% for n in r.pending %}<form class="inline" method="post" action="/run"
onsubmit="return confirm('Skip {{ n }}? It unlocks with the old Tang keys until they go, then only with its LUKS password.')">{{ tok }}
<input type="hidden" name="action" value="rotate-ring"><input type="hidden" name="module" value="{{ r.name }}"><input type="hidden" name="host" value="{{ n }}">
<button class="small">Skip {{ n }}</button></form>{% endfor %}</div>{% endfor %}</div></details>{% endif %}
{% set n0 = 3 if rot.rings else 2 %}
{% if rot.ca %}<details class="lf"{% if rot.ca.under_way or rot.ca.finishing %} open{% endif %}><summary class="li"><span><b>{{ n0 + 1 }}. CA certificate</b><small>{% if rot.ca.under_way %}Under way since {{ said_at(rot.ca.begun, "%Y-%m-%d") }}: the old and the new CA are trusted
{%- elif rot.ca.finishing %}Finish was interrupted{% elif rot.ca.last %}Last rotated {{ said_at(rot.ca.last, "%Y-%m-%d") }}{% endif %}</small></span><span class="go">›</span></summary><div class="lb">
<p class="muted small">A new CA beside the old one. Every machine gets a certificate from the new CA at once; machines, desktops and
controllers trust both with their next update, and a device that has only the old CA certificate still reaches every machine.
A day after every machine and desktop trusts the new CA, and the apps that read it at their start have restarted in their
maintenance window, the control node finishes: from then on only the new CA is trusted.</p>
{% if rot.ca.finishing %}<form method="post" action="/run">{{ tok }}
<input type="hidden" name="action" value="rotate-ca"><input type="hidden" name="at" value="finish"><button class="primary">Finish now</button></form>
{% elif rot.ca.under_way %}<p class="muted small">Before it finishes: phones and computers where the CA certificate was imported by hand
need the new one (linked networks learn it over the link): <a href="/api/client/ca" download="kiwiCA.pem">kiwiCA.pem</a> (both CA certificates).</p>
{% if rot.ca.waits %}<p class="small">Finish waits for: {% for w in rot.ca.waits %}<strong>{{ w.name }}</strong> ({{ w.why }}){{ ", " if not loop.last }}{% endfor %}.</p>
<button class="primary" disabled title="Finish waits until every machine, desktop and linked network trusts the new CA and their apps have restarted">Finish now</button>
{% for n in rot.ca.linked %}<form class="inline" method="post" action="/run"
onsubmit="return confirm('Skip {{ n }}? It knows only the old CA until it takes your new link file.')">{{ tok }}
<input type="hidden" name="action" value="rotate-ca"><input type="hidden" name="at" value="skip:{{ n }}"><button>Skip {{ n }}</button></form>{% endfor %}
{% else %}<p class="small">Finishes by itself on {{ rot.ca.finishes_words }}.</p>
<form class="inline" method="post" action="/run" onsubmit="return confirm('Finish now? From now on only the new CA is trusted; a device with only the old CA certificate no longer reaches the machines.')">{{ tok }}
<input type="hidden" name="action" value="rotate-ca"><input type="hidden" name="at" value="finish"><button class="primary">Finish now</button></form>{% endif %}
<form class="inline" method="post" action="/run" onsubmit="return confirm('Undo? The old CA signs again, and the new one is no longer trusted.')">{{ tok }}
<input type="hidden" name="action" value="rotate-ca"><input type="hidden" name="at" value="undo"><button>Undo</button></form>
{% else %}<form method="post" action="/run" onsubmit="return confirm('Rotate the CA? Every machine gets a certificate from a new CA; the old one stays trusted until you finish.')">{{ tok }}
<input type="hidden" name="action" value="rotate-ca">
<label class="small">Kind of key {{ info("The new CA's key. Browsers and Android take RSA and ECDSA; Ed25519 only curl and the network's own tools, no browser.") }}
<select name="module"><option value="">As the network's settings say (RSA-4096 unless set)</option><option value="rsa4096">RSA-4096</option>
<option value="ecdsa-p384">ECDSA P-384</option><option value="ecdsa-p256">ECDSA P-256</option><option value="ed25519">Ed25519 (no browser)</option></select></label>
<button class="primary">Rotate CA</button></form>{% endif %}</div></details>{% endif %}
{% if rot.wireguard %}<details class="lf"{% if rot.wireguard|selectattr("begun")|list %} open{% endif %}><summary class="li"><span><b>{{ n0 + 2 }}. Master WireGuard keys</b><small>{{ rot.wireguard|map(attribute="name")|join(", ") }}</small></span><span class="go">›</span></summary><div class="lb">
<p class="muted small">Three steps per master. Announce: every machine and desktop learns its new WireGuard key; nothing changes yet.
Switch, in the master's maintenance window once they all have it: its VPN server takes the new key and starts again; machines and
desktops follow by themselves within a few minutes. Finish, a day after they all answer through the new key: the announcement goes.</p>
{% for w in rot.wireguard %}<div style="margin:6px 0"><strong>{{ w.name }}</strong> <span class="muted small">·
{% if w.switched %}switched {{ said_at(w.switched) }}{% elif w.begun %}announced {{ said_at(w.begun) }}, not switched{% elif w.last %}last rotated {{ said_at(w.last, "%Y-%m-%d") }}{% else %}never rotated{% endif %}</span>
{% if not w.begun %}<form class="inline" method="post" action="/run" onsubmit="return confirm('Announce a new WireGuard key for {{ w.name }}? Nothing changes until it switches.')">{{ tok }}
<input type="hidden" name="action" value="rotate-wireguard"><input type="hidden" name="module" value="{{ w.name }}"><button class="small">Announce new key</button></form>
{% elif not w.switched or w.cut_off %}<form class="inline" method="post" action="/run" onsubmit="return confirm({{ ('Switch ' ~ w.name ~ ' to its new WireGuard key now? Machines lose their tunnel to it for a few minutes; ' ~ ((w.devices|join(', ') ~ ' need their new WireGuard config') if w.devices else 'every machine and desktop follows by itself') ~ '.' ~ (' ' ~ not_fetched_words(switch_names(w)) if w.switch_waits else '')) | tojson | forceescape }})">{{ tok }}
<input type="hidden" name="action" value="rotate-wireguard"><input type="hidden" name="module" value="{{ w.name }}"><input type="hidden" name="at" value="{{ 'switch-anyway:' ~ switch_names(w)|join(',') if w.switch_waits else 'switch' }}"><button class="small">Switch now</button></form>
<form class="inline" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="rotate-wireguard"><input type="hidden" name="module" value="{{ w.name }}"><input type="hidden" name="at" value="{{ 'back' if w.cut_off else 'cancel' }}"><button class="small">{{ "Use old key" if w.cut_off else "Cancel" }}</button></form>
{% if w.cut_off %}<p class="small" style="margin:4px 0 0">The last change did not end: {{ w.name }} may have either key.</p>{% endif %}
{% if w.switch_waits %}<p class="small" style="margin:4px 0 0">The switch waits for: {% for x in w.switch_waits %}<strong>{{ x.name }}</strong> ({{ x.why }}){{ ", " if not loop.last }}{% endfor %}.</p>
{% elif w.switches_words %}<p class="small" style="margin:4px 0 0">Switches by itself {{ "in its maintenance window, " if w.window }}on {{ w.switches_words }}.</p>{% endif %}
{% else %}{% if w.waits %}<p class="small" style="margin:4px 0 0">Finish waits for: {% for x in w.waits %}<strong>{{ x.name }}</strong> ({{ x.why }}){{ ", " if not loop.last }}{% endfor %}.</p>
<button class="small primary" disabled title="Finish waits until every machine and desktop answers through the new key">Finish now</button>
{% else %}{% if w.finishes_words %}<p class="small" style="margin:4px 0 0">Finishes by itself on {{ w.finishes_words }}.</p>{% endif %}
<form class="inline" method="post" action="/run">{{ tok }}
<input type="hidden" name="action" value="rotate-wireguard"><input type="hidden" name="module" value="{{ w.name }}"><input type="hidden" name="at" value="finish"><button class="small primary">Finish now</button></form>{% endif %}
<form class="inline" method="post" action="/run" onsubmit="return confirm('Put the old WireGuard key on {{ w.name }} again? Its VPN server starts again; machines and desktops go back by themselves.')">{{ tok }}
<input type="hidden" name="action" value="rotate-wireguard"><input type="hidden" name="module" value="{{ w.name }}"><input type="hidden" name="at" value="back"><button class="small">Use old key</button></form>{% endif %}
{% if w.devices and w.begun %}<p class="muted small" style="margin:4px 0 0">{{ "Need" if w.switched else "After the switch, these need" }} their new WireGuard config (Devices, its QR code):
{{ w.devices|join(", ") }}. A device with only a WireGuard app does not follow by itself.</p>{% endif %}</div>{% endfor %}</div></details>{% endif %}
{% if not accounts_mode %}<details class="lf"><summary class="li"><span><b>{{ n0 + (1 if rot.ca else 0) + (1 if rot.wireguard else 0) + 1 }}. Network password</b><small>Logs in to this page</small></span><span class="go">›</span></summary><div class="lb">
<form method="post" action="/controllers/password">{{ tok }}
<input type="password" name="old" placeholder="Current password" autocomplete="current-password" required>
<input type="password" name="new" placeholder="New password (12 characters or more)" autocomplete="new-password" minlength="12" required>
<input type="password" name="again" placeholder="New password again" autocomplete="new-password" minlength="12" required>
<button>Change password</button></form></div></details>{% endif %}</div>
<div class="li"><span><b>WireGuard keys of the machines</b><small>{% if rot.machine_pending %}Under way: {{ rot.machine_pending|join(", ") }} still on the old ones
{%- elif rot.machine_last %}Last rotated {{ said_at(rot.machine_last, "%Y-%m-%d") }}{% endif %}</small></span>
<form class="inline" method="post" action="/run" onsubmit="return confirm('Rotate the WireGuard keys? Each machine makes a new one and updates.')">{{ tok }}
<input type="hidden" name="action" value="rotate-machine-key"><button class="small">Rotate</button></form>
{% for n in rot.machine_pending %}<form class="inline" method="post" action="/run" onsubmit="return confirm('Skip {{ n }}? Its master keeps accepting the key it has.')">{{ tok }}
<input type="hidden" name="action" value="rotate-machine-key"><input type="hidden" name="at" value="skip"><input type="hidden" name="host" value="{{ n }}">
<button class="small">Skip {{ n }}</button></form>{% endfor %}</div>
<p class="muted small">Not rotated by the control page: the admin passwords of a few apps.
<code>kiwi-server rotate NETWORK</code> lists what stays.</p>
<details><summary>Removing a controller</summary><p class="muted">It can no longer open the secret store or get
anything new. It still knows what it saw before; if that controller was lost or stolen, rotate the keys above.</p></details>
<div class="gh" id="ssh"><h2>SSH CA</h2><span>{{ info("With the network's SSH certificate authority (SSH CA), each machine shows a certificate for its SSH host key, and an SSH key you sign here opens every machine for as long as you said, then no more. Someone who helps you for a week gets a certificate for a week.") }}</span></div>
<div class="card list"><div class="li"><span><b>SSH CA</b><small>Fingerprint <code>{{ ca.fingerprint }}</code></small></span>
<span class="ra"><span class="pmgap"></span></span></div></div>
{% if ca.made %}<div class="card">{% if cert %}<p class="banner ok">This certificate lets the SSH key in on every machine for {{ cert_days }} days. Save it next to the key, with
<code>-cert.pub</code> at the end of the key's name (<code>id_ed25519-cert.pub</code> beside <code>id_ed25519.pub</code>): ssh finds it there.</p>
<pre class="mono" id="cert" style="white-space:pre-wrap;word-break:break-all">{{ cert }}</pre>
<button class="primary" onclick="navigator.clipboard.writeText(document.getElementById('cert').textContent);this.textContent='Copied'">Copy certificate</button>
{% endif %}
<form method="post" action="/controllers/sshca-sign">{{ tok }}
<label for="k">SSH public key (the contents of its .pub file)</label>
<textarea id="k" name="key" rows="3" placeholder="ssh-ed25519 AAAA… name@computer" required></textarea>
<label for="d">Valid for (days)</label><input id="d" name="days" type="number" min="1" max="365" value="30">
<button>Sign SSH key</button></form></div>{% endif %}
{% endblock %}""",

    "keysmove.html": """{% extends "base.html" %}{% set bar = {"title": "Rekey to hybrid", "back": "/controllers", "to": "Controllers"} %}{% block main %}
{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
{% if done %}<p class="banner ok">The keys are hybrid now: classical and post-quantum combined.</p>
<div class="card">{% if done.dropped %}<p>These no longer open the secret store. Each joins again as controller with a controller invite
(<a href="/controllers">Add controller</a>): <strong>{{ done.dropped|join(", ") }}</strong>.</p>{% endif %}
<p>{% if not accounts %}The network password stays the same. {% endif %}The old recovery key opens only the network backups made before.</p>
{% if done.old %}<p class="muted">The secret store as it was stays beside the new one until you delete it (Controllers).</p>{% endif %}</div>
{% elif key %}<div class="card"><p><strong>New recovery key. Write it down now</strong>, on paper or in a password manager.</p>
<pre style="white-space:pre-wrap;word-break:break-all">{{ key }}</pre>
{% if accounts %}<p>{{ key_alone }}</p>{% endif %}
<p class="muted small">Nothing changes until you press the button below.</p>
<form method="post" action="/controllers/move" autocomplete="off">{{ tok }}
<label for="mv-typed">Its last 8 characters</label><input id="mv-typed" name="typed" required minlength="8" maxlength="8" autocomplete="off">
{% if accounts %}<p class="muted">Log in again to confirm this change.</p>{% else %}<label for="mv-pw">Network password</label><input id="mv-pw" type="password" name="password" autocomplete="current-password" required>{% endif %}
<button class="primary">Rekey to hybrid</button></form></div>
{% elif plan["keys"] == "combined" %}<div class="card"><p>The secret store's keys are hybrid: classical and post-quantum combined.</p>
{% if plan.old %}<p class="muted">The secret store as it was before the rekey stays beside it until you delete it (Controllers).</p>{% endif %}</div>
{% else %}<div class="card"><p>The secret store's keys are classic (X25519). Hybrid keys pair each with a post-quantum one
(ML-KEM-768): the secret store stays closed while either holds.</p>
<ul><li>You get a new recovery key to keep offline. The old one opens only the network backups made before.</li>
<li>{% if plan.join_again %}These can no longer open the secret store and join again as controller with a controller invite:
<strong>{{ plan.join_again|join(", ") }}</strong>. On a phone, the Kiwi app joins again the same way.
{% else %}No controller has to join again.{% endif %}</li>
{% if accounts %}<li>Use the new recovery key until an admin's device joins again.</li>{% else %}<li>The network password stays the same.</li>{% endif %}
<li>The secret store as it is stays beside the new one until you delete it.</li></ul>
{% if plan.can %}<form method="post" action="/controllers/move-key">{{ tok }}<button class="primary">Show recovery key</button></form>
{% else %}<p class="banner bad">{{ plan.why }}</p>{% endif %}</div>{% endif %}{% endblock %}""",

    "recovery-new.html": """{% extends "base.html" %}{% set bar = {"title": "New recovery key", "back": "/controllers", "to": "Controllers"} %}{% block main %}
{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
{% if done %}<p class="banner ok">The secret store opens with the new recovery key. The old one opens only the network backups made before.</p>
{% elif key %}<div class="card"><p><strong>New recovery key. Write it down now</strong>, on paper or in a password manager.</p>
<pre style="white-space:pre-wrap;word-break:break-all">{{ key }}</pre>
{% if accounts %}<p>{{ key_alone }}</p>{% endif %}
<p class="muted small">Nothing changes until you press the button below.</p>
<form method="post" action="/controllers/recovery" autocomplete="off">{{ tok }}
<label for="rc-typed">Its last 8 characters</label><input id="rc-typed" name="typed" required minlength="8" maxlength="8" autocomplete="off">
{% if accounts %}<p class="muted">Log in again to confirm this change.</p>{% else %}<label for="rc-pw">Network password</label><input id="rc-pw" type="password" name="password" autocomplete="current-password" required>{% endif %}
<button class="primary">Replace key</button></form></div>
{% else %}<div class="card"><p>The recovery key opens the network's secret store when every controller is lost. A new one replaces
it: for one that is lost, or seen by someone.</p>
<form method="post" action="/controllers/recovery-key">{{ tok }}<button class="primary">Show recovery key</button></form></div>{% endif %}
{% endblock %}""",

    "activity.html": """{% extends "base.html" %}{% block main %}
<p class="muted">What was done here, by whom, newest first. A machine's own audit log is on its page.</p>
<nav class="tabs small">{% for k, label in show_filters %}<a href="?show={{ k }}"{% if k == show %} class="on"{% endif %}>{{ label }}</a>{% endfor %}</nav>
{% for day, items in days %}<h2>{{ day }}</h2><div class="list">{% for i in items[:150] %}<div class="row"><span class="rt">
{% if i.job %}<a href="/jobs/{{ i.job }}">{{ i.what }}</a>{% else %}{{ i.what }}{% endif %} {{ i.hosts|join(", ") }}{% if badge(i) %} <span class="state {{ i.state }}">{{ badge(i) }}</span>{% endif %}</span>
<span class="ra muted small">{{ clock(i) }}{% if i.who %} · {{ i.who }}{% endif %}</span></div>{% endfor %}</div>
{% else %}<p class="muted">Nothing of this kind since the secret store was last opened.</p>{% endfor %}
<div class="actions"><form class="inline" method="post" action="/lock"
onsubmit="return confirm('Close the secret store? Automation stops until the next login.')">{{ tok }}<button>Close store</button></form></div>
{% endblock %}""",

    "joined.html": """{% extends "base.html" %}{% set bar = {"title": "Adopted by " ~ network} %}{% block main %}
<div class="banner ok">The network's control node has adopted this machine and sets it up now.</div>
<p>Nothing more to do here. In a few minutes this page goes away, and the machine shows up on the control page of
your network, under Machines.</p>
{% endblock %}""",
    # the network's website for strangers (site.py): its pages from the pinned repository, the services
    # and the sign-up from the network itself
    "site.html": """{% extends "base.html" %}{% block title %}{{ site.name or brand_name or "Kiwi" }}{% if pg and pg.slug != home %}: {{ pg.title }}{% endif %}{% endblock %}{% block main %}
<style>{% if site.accent %}:root{--accent:{{ site.accent }}}{% endif %}
.prose{line-height:1.65}.prose>:first-child{margin-top:0}.prose pre{overflow:auto;background:var(--hover);padding:12px;border-radius:10px}
.svcs{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px;margin:10px 0 18px}.svcs .card{margin:0;display:flex;flex-direction:column;gap:6px}
.svcs .card p{margin:0;flex:1}</style>
{% if pg and pg.slug == home %}
<div class="row" style="margin-top:8px"><h1 style="margin:0">{{ site.tagline or pg.title }}</h1></div>
<div class="actions" style="margin:14px 0 18px">{% if join_url %}<a class="btn primary" href="{{ join_url }}">Sign up</a>{% endif %}
<a class="btn" href="/services">Services</a><a class="btn" href="{{ status_url }}">Status page</a></div>
<div class="card prose">{{ pg.html|safe }}</div>
{% elif pg %}<div class="card prose" style="margin-top:8px">{{ pg.html|safe }}</div>{% endif %}
{% if not pg or pg.slug == home %}<h2>Services</h2><p class="sub">What is open to everyone, and whether it works right now.</p>
{% if h.services %}<div class="svcs">{% for s in h.services %}<div class="card"><div class="row"><b>{{ s.label }}</b><span class="badge {{ "ok" if s.ok else "bad" }}">{{ "Up" if s.ok else "Down" }}</span></div>
{% if s.about %}<p class="muted small">{{ s.about }}</p>{% else %}<p></p>{% endif %}<a class="small" href="https://{{ s.site }}" rel="noopener">{{ s.site }}</a></div>{% endfor %}</div>
{% else %}<p class="muted">No service is open to the Internet yet.</p>{% endif %}
{% if join_url %}<div class="card"><div class="row"><div><b>Want an account?</b><p class="muted" style="margin:4px 0 0">One account for every service that needs one.</p></div>
<a class="btn primary" href="{{ join_url }}">Sign up</a></div></div>{% endif %}{% endif %}
<p class="muted small" style="margin-top:24px">{% if contact %}Contact: {{ contact }} · {% endif %}{% if cdn %}Images come through {{ cdn }}, which sees your address for them. · {% endif %}Made with Kiwi Network</p>
{% endblock %}""",
    "status.html": """{% extends "base.html" %}{% block title %}{{ (brand_name if h.strangers else "") or "Kiwi" }}: {{ one.name if one else "status" }}{% endblock %}{% block main %}
<meta http-equiv="refresh" content="120;url=?auto=1"><style>main{max-width:1120px}.tbl td:first-child{min-width:190px}
.cta{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.about{color:var(--muted);font-size:.86rem}</style>
<div class="row" style="margin-top:8px"><h1 style="display:flex;align-items:center;gap:10px;margin:0"><span style="width:26px;height:26px;display:inline-flex">{{ icon("kiwi") }}</span>{% if one %}{{ one.name }}{% else %}{{ (brand_name if h.strangers else "") or "Kiwi" }}{% endif %}</h1>
<div class="cta">{% if one %}<a class="btn" href="/">The whole network</a>{% endif %}{% if play_host %}<a class="btn" href="https://{{ play_host }}/">Game servers</a>{% endif %}
{% if h.join and (not h.strangers or h.join_public) %}<a class="btn primary" href="{{ h.join }}">Sign up</a>{% endif %}</div></div>
<p class="sub">{% if one %}{% set w = {"ok": "This machine is OK.", "warn": "This machine answers, and has a warning.", "bad": "This machine answers, and something on it is critical.", "down": "This machine is unreachable."} %}{{ w.get(one.state, "Pending: no status check of this machine yet.") }}
Its services, asked from the network itself.{% else %}{% if h.strangers and about_text %}{{ about_text }} {% endif %}{{ "The services that are open to the Internet, asked the way you reach them." if h.strangers else "Every service of the network, asked from the network itself." }}{% endif %}{% if h.checked %}
<span class="muted small">Checked {{ age(now - h.checked) }} ago, every ten minutes.</span>{% endif %}</p>
{% set down = h.services|rejectattr("ok")|list %}{% set off = (h.machines.of or 0) - (h.machines.on or 0) %}
{% if not h.checked %}<div class="banner warn">Nothing has been checked yet.</div>
{% elif stale %}<div class="banner warn">Not checked for {{ age(now - h.checked) }}: its checker is off or locked.</div>
{% elif down %}<div class="banner bad">{{ down|length }} {{ "service is" if down|length == 1 else "services are" }} down</div>
{% elif off > 0 and not one %}<div class="banner warn">The services are up. {{ off }} {{ "machine is" if off == 1 else "machines are" }} unreachable.</div>
{% else %}<div class="banner ok">Everything works</div>{% endif %}
{% if h.services %}{% set known = h.services|selectattr("uptime", "ne", none)|map(attribute="uptime")|list %}
<div class="stats"><div class="stat ok"><span class="lbl">Up</span><b>{{ h.services|selectattr("ok")|list|length }}</b></div>
<div class="stat {{ "bad" if down else "" }}"><span class="lbl">Down</span><b>{{ down|length }}</b></div>
<div class="stat"><span class="lbl">Availability, 90 days</span><b>{% if known %}{{ "%.2f"|format(known|sum / known|length) }}<small> %</small>{% else %}–{% endif %}</b></div>
{% if h.machines.of and not one %}<div class="stat {{ "warn" if off > 0 else "" }}"><span class="lbl">Machines</span><b>{{ h.machines.on }}<small> of {{ h.machines.of }}</small></b></div>{% endif %}</div>
<table class="tbl"><thead><tr><th>Service</th><th>State</th><th class="wide">Last 90 days</th><th>Availability</th><th class="wide">Response time</th></tr></thead><tbody>
{% for s in h.services %}<tr><td><b>{{ s.label }}</b>{% if s.about %}<br><span class="about">{{ s.about }}</span>{% endif %}<br><a class="sm" href="https://{{ s.site }}" rel="noopener">{{ s.site }}</a></td>
<td><span class="badge {{ "ok" if s.ok else "bad" }}">{{ "Up" if s.ok else "Down" }}</span><br><span class="sm">for {{ age(now - s.since) }}</span></td>
<td class="wide"><div class="spark" role="img" aria-label="{{ s.label }}: each of the last 90 days">{% for b in s.bars %}<span class="{% if b.pct is none %}none{% elif b.pct >= 99.9 %}up{% elif b.pct >= 99 %}dip{% elif b.pct >= 90 %}part{% else %}down{% endif %}" style="height:{{ 100 if b.pct is none or b.pct >= 99.9 else [b.pct, 25]|max|int }}%" title="{{ b.day }}: {% if b.pct is none %}not checked{% else %}{{ "%.1f"|format(b.pct) }} % available{% if b.ms is not none %}, {{ b.ms }} ms{% endif %}{% endif %}"></span>{% endfor %}</div></td>
<td>{% if s.uptime is none %}<span class="sm">not yet</span>{% else %}<span class="badge plain {{ "ok" if s.uptime >= 99 else "warn" if s.uptime >= 90 else "bad" }}">{{ "%.2f"|format(s.uptime) if s.uptime < 100 else "100" }} %</span>{% endif %}</td>
<td class="wide">{% if s.ms is not none %}{{ s.ms }} <span class="sm">ms</span>{% else %}<span class="sm">–</span>{% endif %}</td></tr>{% endfor %}</tbody></table>
<p class="muted small">90 days, today on the right{{ info("Green: up all day. Yellow: gaps. Red: down most of the day.") }}</p>{% endif %}
{% if linked %}{% include "shared.html" %}{% endif %}
{% if games %}<h2 id="games">Game servers</h2>
<div class="scroll"><table class="tbl"><thead><tr><th>Server</th><th>State</th><th class="wide">Where to connect</th></tr></thead><tbody>
{% for g in games %}<tr><td><b>{{ g.title or g.name }}</b>{% if g.title %}<br><span class="sm">{{ g.name }}</span>{% endif %}</td>
<td>{% if g.state == "running" %}<span class="badge ok">Running</span>{% elif g.state == "asleep" %}<span class="badge plain">Idle</span><br><span class="sm">starts when you join</span>{% elif g.state == "stopped" %}<span class="badge bad">Stopped</span>{% else %}<span class="badge plain">Pending</span>{% endif %}</td>
<td class="wide">{% if g.address %}<code class="sm">{{ g.address }}</code>{% else %}<span class="sm">–</span>{% endif %}</td></tr>{% endfor %}</tbody></table></div>
{% if play_host %}<p class="muted small">Start, stop and read the logs on <a href="https://{{ play_host }}/">the game page</a>, with your account.</p>{% endif %}{% endif %}
{% set hidden = h.services|selectattr("onion")|list %}{% if hidden %}<h2 id="tor">Onion services</h2>
<p class="muted small">Checked through Tor every ten minutes.{% for site, a in h.onion.items() if site.startswith("status.") %} This page: <code>{{ a }}</code>.{% endfor %}</p>
<div class="scroll"><table class="tbl"><thead><tr><th>Service</th><th class="wide">Onion address</th><th>State</th></tr></thead><tbody>
{% for s in hidden %}{% set t = tor.get(s.onion) %}<tr><td><b>{{ s.label }}</b><br><code class="sm" style="overflow-wrap:anywhere">{{ s.onion }}</code></td>
<td class="wide"><a class="sm" href="#" onclick="navigator.clipboard.writeText('http://{{ s.onion }}');this.textContent='copied';return false">copy the address</a></td>
<td>{% if not t %}<span class="badge plain">Pending</span>{% elif t.ok %}<span class="badge ok">Up</span>{% else %}<span class="badge bad">Down</span>{% endif %}
{% if t and t.at %}<br><span class="sm">{{ age(now - t.at) }} ago</span>{% endif %}</td></tr>{% endfor %}</tbody></table></div>{% endif %}
{% if h.strangers and h.services %}<div class="grid3">
<div class="card" style="margin:0"><b>Run by people, not by a company</b><p class="muted small">No tracking, no ads, no selling of what you do here.
The services are free software.</p></div>
{% if h.onion %}<div class="card" style="margin:0"><b>Over Tor too</b><p class="muted small">Onion addresses open in Tor Browser.</p></div>{% endif %}
{% if h.join and h.join_public %}<div class="card" style="margin:0"><b>One account for everything</b><p class="muted small">With an invite code,
or by asking. No email address is needed. <a href="{{ h.join }}">Sign up</a>.</p></div>{% endif %}</div>
<style>.grid3{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:12px;margin-top:22px}</style>{% endif %}
{% if h.checked %}<h2>Incidents, last 7 days</h2>
{% for i in h.incidents %}<div class="card"><div class="row"><b>{{ i.text }}</b><span class="badge {{ "ok" if i.to else "bad" }}">{{ "resolved" if i.to else "ongoing" }}</span></div>
<span class="muted small">{{ i.when }} · {% if i.to %}for {{ age(i.to - i.from) }}{% else %}for {{ age(now - i.from) }} so far{% endif %}</span></div>
{% else %}<p class="muted">No incidents.</p>{% endfor %}{% endif %}
{% if h.window %}<p class="muted small">Maintenance window: {{ h.window }}.</p>{% endif %}
{% if not h.strangers %}<p class="muted small">Off the VPN these do not open{% if h.onion %}; the onion addresses do{% endif %}.</p>{% endif %}
<p class="muted small" style="margin-top:28px">{% if h.strangers %}Public services only.{% else %}Which services work. No login, no admin services.{% if mark %} CA fingerprint: <code>{{ mark }}</code>{% endif %}{% endif %}{% if contact %} Contact: {{ contact }}.{% endif %}</p>
{% endblock %}""",

    "accounts.html": """{% extends "base.html" %}{% block main %}
<p class="sub">The network's accounts (Kanidm): who may log in to its services, and who asked to.
People sign up at <a href="https://{{ id_host }}/join" target="_blank" rel="noopener">{{ id_host }}/join</a>, with an invite code or by asking.</p>
{% if error %}<div class="banner bad">{{ error }}</div>{% endif %}
{% if shown %}<div class="banner ok">{{ shown.title }}</div><div class="card"><p>{{ shown.text }}</p>
{% if shown.value %}<p><code style="font-size:1rem;word-break:break-all">{{ shown.value }}</code>
<button type="button" onclick="navigator.clipboard.writeText('{{ shown.value }}');this.textContent='Copied'">Copy</button></p>{% endif %}
<p class="muted small">{{ shown.note }}</p>{% if shown.job %}<a class="btn" href="/jobs/{{ shown.job }}">Open job</a>{% endif %}</div>{% endif %}
{% if not available %}<div class="card"><p>No machine runs the accounts app yet. Add <code>accounts</code> to a machine's apps
(its Settings), then Apply it.</p></div>{% else %}
<div class="stats"><div class="stat"><span class="lbl">Accounts</span><b>{{ people|length }}</b></div>
<div class="stat {{ "warn" if waiting else "" }}"><span class="lbl">Sign-up requests</span><b>{{ waiting|length }}</b></div>
<div class="stat"><span class="lbl">Invite codes</span><b>{{ live|length }}</b></div></div>
<h2>Sign-up requests</h2>
{% if waiting %}<div class="scroll"><table class="tbl"><thead><tr><th>Name</th><th>Who, and why</th><th class="wide">When</th><th></th></tr></thead><tbody>
{% for r in waiting %}<tr><td><b>{{ r.name }}</b></td><td>{{ r.why }}</td><td class="wide sm">{{ age(now - r.at) }} ago</td>
<td style="white-space:nowrap"><form class="inline" method="post" action="/accounts/accept">{{ tok }}<input type="hidden" name="hint" value="{{ r.hint }}"><button class="primary">Accept</button></form>
<form class="inline" method="post" action="/accounts/deny" onsubmit="return confirm('Deny {{ r.name }}?')">{{ tok }}<input type="hidden" name="hint" value="{{ r.hint }}"><button>Deny</button></form></td></tr>{% endfor %}</tbody></table></div>
<p class="muted small">Accepted: the account is made, and the person sees the reset link that sets their password when they come back with their request code.</p>
{% else %}<p class="muted">Nobody is waiting.</p>{% endif %}
<h2>Invite codes</h2>
<form class="card row" method="post" action="/accounts/invite" style="justify-content:flex-start;align-items:flex-end">{{ tok }}
<div><label for="inv-note">Note</label><input id="inv-note" name="note" placeholder="Anna, the climbing club" maxlength="80"></div>
<div style="max-width:120px"><label for="inv-uses">Uses</label><input id="inv-uses" name="uses" type="number" min="1" max="50" value="1"></div>
<div style="max-width:120px"><label for="inv-days">Valid for (days)</label><input id="inv-days" name="days" type="number" min="1" max="90" value="14"></div>
<button class="primary">Make invite code</button></form>
{% if invites %}<div class="scroll"><table class="tbl"><thead><tr><th>Code</th><th>Note</th><th>Used</th><th class="wide">Valid for</th><th></th></tr></thead><tbody>
{% for i in invites|reverse %}<tr><td>…{{ i.hint }}</td><td>{{ i.note or "–" }}</td><td>{{ i.used }} of {{ i.uses }}</td>
<td class="wide sm">{% if i.live %}{{ age(i.until - now) }} more{% else %}<span class="badge plain">expired</span>{% endif %}</td>
<td>{% if i.live %}<form class="inline" method="post" action="/accounts/revoke">{{ tok }}<input type="hidden" name="hint" value="{{ i.hint }}"><button>Revoke</button></form>{% endif %}</td></tr>{% endfor %}</tbody></table></div>{% endif %}
<h2>All accounts</h2>
<form class="card row" method="post" action="/accounts/create" style="justify-content:flex-start;align-items:flex-end">{{ tok }}
<div><label for="acc-name">New account</label><input id="acc-name" name="name" pattern="[a-z][a-z0-9_-]{1,31}" placeholder="lowercase letters and digits" required></div>
<button>Create account</button></form>
{% if people %}<div class="scroll"><table class="tbl"><thead><tr><th>Name</th><th class="wide">Shown as</th><th class="wide">XMPP</th>{% if play_group %}<th>Game page</th>{% endif %}<th title="May log in to the network's managed desktops with this account">Desktop login</th><th title="An admin of Forgejo, Nextcloud and Immich, from the next login there; sudo on the managed desktops">Admin</th><th></th></tr></thead><tbody>
{% for p in people %}<tr><td><b>{{ p.name }}</b></td><td class="wide">{{ p.display }}</td><td class="wide">{{ "yes" if p.jabber else "–" }}</td>
{% if play_group %}<td><form class="inline" method="post" action="/accounts/games">{{ tok }}<input type="hidden" name="name" value="{{ p.name }}">
<input type="hidden" name="note" value="{{ 'off' if p.games else 'on' }}"><button title="Members of {{ play_group }} start and stop the game servers at the game page">{{ "In · Revoke" if p.games else "Grant" }}</button></form></td>{% endif %}
<td><form class="inline" method="post" action="/accounts/computers">{{ tok }}<input type="hidden" name="name" value="{{ p.name }}">
<input type="hidden" name="note" value="{{ 'off' if p.computers else 'on' }}"><button title="Logs in to the network's managed desktops with this account and its password">{{ "Desktop login · Revoke" if p.computers else "Grant" }}</button></form></td>
<td><form class="inline" method="post" action="/accounts/admins"{% if not p.admin %} onsubmit="return confirm('Make {{ p.name }} an admin of Forgejo, Nextcloud and Immich? It takes effect at the next login there.')"{% elif remove_admin.get(p.name) %}
onsubmit="return confirm({{ ('Remove ' ~ p.name ~ ' from admins?' ~ remove_admin[p.name]) | tojson | forceescape }})"{% endif %}>{{ tok }}
<input type="hidden" name="name" value="{{ p.name }}"><input type="hidden" name="note" value="{{ 'off' if p.admin else 'on' }}">
<button title="An admin of Forgejo, Nextcloud and Immich, from the next login there">{{ "Admin · Revoke" if p.admin else "Make admin" }}</button></form></td>
<td style="white-space:nowrap"><form class="inline" method="post" action="/accounts/link">{{ tok }}<input type="hidden" name="name" value="{{ p.name }}"><button>Reset link</button></form>
<form class="inline" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="export"><input type="hidden" name="at" value="{{ p.name }}"><button>Download their data</button></form>
<form class="inline" method="post" action="/accounts/delete" onsubmit="return confirm('Delete the account {{ p.name }}? Its person can no longer log in anywhere. Their public links close, and what they shared in Nextcloud stops for colleagues too.' + {{ remove_admin.get(p.name, '') | tojson | forceescape }})">{{ tok }}<input type="hidden" name="name" value="{{ p.name }}"><button>Delete</button></form>
<form class="inline" method="post" action="/accounts/erase/list">{{ tok }}<input type="hidden" name="name" value="{{ p.name }}"><button>Erase everywhere…</button></form></td></tr>{% endfor %}</tbody></table></div>
{% else %}<p class="muted">No accounts yet.</p>{% endif %}
<form class="row" method="post" action="/accounts/erase/list" style="justify-content:flex-start;align-items:flex-end">{{ tok }}
<div><label for="erase-name">Erase someone deleted before{{ info("Delete takes the account only: their files, documents and photos stay in the apps. This finds them by the account's name.") }}</label>
<input id="erase-name" name="name" pattern="[a-z][a-z0-9_-]{1,31}" placeholder="their account's name" required></div>
<button>Find their data</button></form>
<h2>Single sign-on</h2>
{% if connectable %}<div class="scroll"><table class="tbl"><thead><tr><th>Service</th><th>Machine</th><th>Single sign-on{{ info("OpenID Connect: the service logs people in with these accounts.") }}</th><th></th></tr></thead><tbody>
{% for c in connectable %}<tr><td><b>{{ c.label }}</b></td><td>{{ c.host }}</td><td>{% if c.connected %}<span class="badge ok">yes</span>{% else %}<span class="badge plain">not yet</span>{% endif %}</td>
<td>{% if not c.connected %}<form class="inline" method="post" action="/accounts/connect">{{ tok }}<input type="hidden" name="name" value="{{ c.host }}"><input type="hidden" name="note" value="{{ c.module }}">
<button>Enable single sign-on</button></form>{% endif %}</td></tr>{% endfor %}</tbody></table></div>
<p class="muted small">Enabled: after its next Apply the service shows "Sign in with accounts", and a person's first login makes their user there.</p>
{% else %}<p class="muted">None of your machines runs a service that can do so yet (Forgejo and Nextcloud can).</p>{% endif %}{% endif %}
{% if jabber %}<h2>XMPP sign-up</h2>
<p class="muted small">XMPP addresses are kept apart from these accounts. People sign up at <code>/join</code> on the XMPP server's web address.</p>
{% if jabber.waiting %}<div class="scroll"><table class="tbl"><thead><tr><th>Name</th><th>Who, and why</th><th class="wide">When</th><th></th></tr></thead><tbody>
{% for r in jabber.waiting %}<tr><td><b>{{ r.name }}</b></td><td>{{ r.why }}</td><td class="wide sm">{{ age(now - r.at) }} ago</td>
<td style="white-space:nowrap"><form class="inline" method="post" action="/accounts/jabber-accept">{{ tok }}<input type="hidden" name="hint" value="{{ r.hint }}"><button class="primary">Accept</button></form>
<form class="inline" method="post" action="/accounts/jabber-deny" onsubmit="return confirm('Deny {{ r.name }}?')">{{ tok }}<input type="hidden" name="hint" value="{{ r.hint }}"><button>Deny</button></form></td></tr>{% endfor %}</tbody></table></div>
{% else %}<p class="muted">No sign-up requests for an XMPP address.</p>{% endif %}
<form class="card row" method="post" action="/accounts/jabber-invite" style="justify-content:flex-start;align-items:flex-end">{{ tok }}
<div><label for="jinv-note">Note</label><input id="jinv-note" name="note" maxlength="80"></div>
<div style="max-width:120px"><label for="jinv-uses">Uses</label><input id="jinv-uses" name="uses" type="number" min="1" max="50" value="1"></div>
<div style="max-width:120px"><label for="jinv-days">Valid for (days)</label><input id="jinv-days" name="days" type="number" min="1" max="90" value="14"></div>
<button class="primary">Make XMPP invite code</button></form>
{% if jabber.invites %}<div class="scroll"><table class="tbl"><thead><tr><th>Code</th><th>Note</th><th>Used</th><th></th></tr></thead><tbody>
{% for i in jabber.invites|reverse %}<tr><td>…{{ i.hint }}</td><td>{{ i.note or "–" }}</td><td>{{ i.used }} of {{ i.uses }}</td>
<td>{% if i.live %}<form class="inline" method="post" action="/accounts/jabber-revoke">{{ tok }}<input type="hidden" name="hint" value="{{ i.hint }}"><button>Revoke</button></form>{% else %}<span class="badge plain">expired</span>{% endif %}</td></tr>{% endfor %}</tbody></table></div>{% endif %}{% endif %}
{% endblock %}""",

    "erase.html": """{% extends "base.html" %}{% set bar = {"title": "Erase " ~ (name or "a person") ~ " everywhere", "back": "/accounts", "to": "Accounts"} %}{% block main %}
<p class="sub">What the apps keep of the account {{ name }}. The ticked apps delete it, then the account goes. Where nothing was asked, a person does it.</p>
{% if error %}<div class="banner bad">{{ error }}</div>{% endif %}
{% if not anything and not error %}<div class="card"><p>No app knows {{ name }}.</p></div>{% endif %}
{% if rows %}<form method="post" action="/accounts/erase" onsubmit="return confirm('Erase {{ name }} in the ticked apps and delete the account? This cannot be undone.' + {{ (warning or '') | tojson | forceescape }})">{{ tok }}
<input type="hidden" name="name" value="{{ name }}">
<div class="scroll"><table class="tbl"><thead><tr><th></th><th>App</th><th>Machine</th><th>What it keeps of them</th></tr></thead><tbody>
{% for r in rows %}<tr><td>{% if r.found and r.part != "accounts" %}<input type="checkbox" name="part" value="{{ r.key }}"{% if r.tick %} checked{% endif %} aria-label="Erase in {{ r.label }} on {{ r.machine }}">{% endif %}</td>
<td><b>{{ r.label }}</b></td><td>{{ r.machine }}</td>
<td>{% if r.error %}<span class="badge bad">unreachable</span>{% elif r.found is none %}<span class="badge plain">by hand</span> <span class="muted">{{ r.what }}</span>{% elif not r.found %}<span class="muted">nothing</span>
{% else %}{{ r.what }}{% if r.why == "retention" %} <span class="badge warn">kept: retention duty</span>{{ info("A legal duty to keep these documents comes first (GDPR Art. 17(3)(b)). Tick it to erase them anyway.") }}
{% elif r.why == "own" %} <span class="badge plain">kept: its own user</span>{{ info("No id of an account there, so whose it is, is not known: it may be someone else. Tick it if it is them.") }}
{% elif r.why == "earlier" %} <span class="badge plain">kept: earlier account</span>{{ info("A deleted account had this name. Tick only this to erase its files and keep the account of today.") }}
{% elif r.why == "other" %} <span class="badge plain">kept: another account</span>{{ info("Its sign-in is another account's. Only the name or the address is the same. Ticked, it is erased and today's account stays.") }}
{% elif r.why == "denied" %} <span class="badge plain">kept: denied</span>{{ info("No account came of this request, so whose it is, is not known. Tick it to delete it.") }}
{% elif r.why == "shared" %} <span class="badge plain">kept: name used before</span>{{ info("A request says only a name, and several accounts had this one. Tick it if it is theirs.") }}
{% elif r.why == "orgs" %} <span class="badge warn">kept: owns organisations</span>{{ info("Erasing them in Forgejo deletes the organisations they own alone, with all their repositories. Hand them over to someone else in Forgejo first, or tick it to delete them too.") }}{% endif %}{% endif %}</td></tr>{% endfor %}</tbody></table></div>
<div class="card"><p>It deletes what the ticked apps keep of {{ name }}, and the account. This cannot be undone.</p>
<p>{{ sentence(uimod.kept_words(backups)) }}
The audit log keeps the account's name and what was done.</p>
{% if failing %}<p class="bad">{{ failing|join(", ") }}: unreachable. The account stays until they answer: erase again then.</p>{% endif %}
{% if anything %}<button class="primary">Erase {{ name }}</button>{% endif %}</div></form>{% endif %}
<p><a href="/accounts">Back to Accounts</a></p>
{% endblock %}""",

    "play.html": """{% extends "base.html" %}{% set bar = {"title": title, "back": "./", "to": "Game servers"} if ready and person and log is not none
else {"title": "Game servers"} %}{% block title %}Kiwi: game servers{% endblock %}{% block main %}
<style>main{max-width:980px}.who{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.who form{display:inline}.acts form{display:inline}.acts button{margin:2px 4px 2px 0}pre{white-space:pre-wrap;max-height:70vh;overflow:auto}</style>
{% if refresh %}<meta http-equiv="refresh" content="{{ refresh }};url=?job={{ job }}&amp;auto=1">{% endif %}
{% if person %}<div class="who"><span></span><span class="muted">{{ person }} ·
<form method="post" action="out">{{ tok }}<button>Log out</button></form></span></div>{% endif %}
{% if error %}<div class="banner bad">{{ error }}</div>{% endif %}
{% if not ready %}<p>{{ why }}</p>
{% elif not person %}<p>Start and stop the game servers{% if group %} (group <b>{{ group }}</b>){% endif %}.</p>
<p><a class="btn primary" href="signin">Log in</a></p>
{% elif log is not none %}<p class="muted small">{{ "still running" if running else "done" }}</p><pre>{{ log }}</pre>
{% else %}<p class="muted">An idle server starts when someone joins{{ info("Or with Start. One stopped here stays stopped until someone starts it. Your clicks are logged with your name.") }}</p>
{% if rows %}<div class="scroll"><table class="tbl"><thead><tr><th>Server</th><th>Where to connect</th><th>State</th><th></th></tr></thead><tbody>
{% for r in rows %}<tr><td><b>{{ r.name }}</b>{% if r.title %}<br><span class="sm">{{ r.title }} · {{ r.machine }}</span>{% else %}<br><span class="sm">{{ r.machine }}</span>{% endif %}</td>
<td>{% if r.address %}<code>{{ r.address }}</code>{% else %}<span class="sm">–</span>{% endif %}{% if r.password %}<br><span class="sm">Password</span> <code>{{ r.password }}</code>{% endif %}</td>
<td><span class="badge {{ {'running': 'ok', 'stopped': 'bad'}.get(r.state, '') }}">{{ {"running": "Running", "asleep": "Idle", "stopped": "Stopped"}.get(r.state, r.state) }}</span></td>
<td class="acts">{% for act, label in (("start", "Start"), ("stop", "Stop"), ("restart", "Restart"), ("logs", "Log")) %}
{% if (act == "start" and r.state != "running") or (act in ("stop", "restart") and r.state == "running") or act == "logs" %}
<form method="post" action="do"{% if act == "stop" %} onsubmit="return confirm('Stop {{ r.name }}? Whoever plays on it is thrown out.')"{% endif %}>{{ tok }}
<input type="hidden" name="machine" value="{{ r.machine }}"><input type="hidden" name="container" value="{{ r.container }}">
<input type="hidden" name="action" value="{{ act }}"><button{% if act == "start" %} class="primary"{% endif %}>{{ label }}</button></form>{% endif %}{% endfor %}</td></tr>
{% endfor %}</tbody></table></div>{% else %}<p class="muted">No game servers yet: they come with the games app of a machine.</p>{% endif %}
{% if did %}<p class="muted small">Asked. <a href="log?job={{ did }}">What it said</a>. The state here follows within a few minutes.</p>{% endif %}
{% endif %}{% endblock %}""",

    "help.html": """{% extends "base.html" %}{% block main %}
<h2>What is the control page?</h2><p>The control node looks after your network. A status check of every machine runs every ten minutes, and from
here you see their state, bring one up to date, add a device to your VPN and add a controller. Version {{ version }}.</p>
<h2>How do I…</h2><div class="card"><dl>
<dt>…use my services on the go?</dt><dd><a href="/add?kind=phone">Add your phone</a>, scan its QR code with the Kiwi app (or, without it, the WireGuard app), switch the VPN on.</dd>
<dt>…fix a critical machine?</dt><dd>Open it from <a href="/">Overview</a> and read what it says: each problem names what helps, with its button. If it is unreachable, check that it is on.</dd>
<dt>…find the password of a service?</dt><dd>Open its machine from <a href="/">Overview</a>. Its <em>Logins</em> list the
user name of each service and show the password when you ask.</dd>
<dt>…change a setting?</dt><dd>Open the machine from <a href="/">Overview</a> and choose <em>Settings</em>. What all machines
share is under <a href="/settings">Network settings</a>. <em>Save and apply</em> brings it to the machines.</dd>
<dt>…restore something that broke?</dt><dd><a href="/recovery">Recovery plan</a> says what happens by
itself and what to press: for an app's data, a lost machine, the master, a lost device or controller. It also says
now whether you could.</dd>
<dt>…hand an auditor the documents about the network?</dt><dd><a href="/settings#documents">Network
settings</a>, <em>Documents for audits</em>: drafts of the measures, the record of processing, the crypto and backup
concepts, for your data protection officer or tax advisor to check and complete.</dd>
<dt>…add a machine?</dt><dd><a href="/machines/add">Add machine</a>, at the top of <a href="/machines">Machines</a>: kind, install method, preset and name.</dd>
<dt id="gone" style="scroll-margin-top:64px">…get an unreachable machine back?</dt><dd>Check that it is on and has a
connection. A rented server: reboot it in its hosting provider's panel. The control node can do that by itself, by its runbook: under
<a href="/settings?section=base:Runbook">Network settings</a>, <em>Runbook</em>, choose <em>restart</em>. It then
powers a master that has been unreachable for 15 minutes off and on at its hosting provider, at most three times a day, and
the <a href="/activity">audit log</a> says when.</dd>
<dt>…get in after a restart?</dt><dd>{% if auto and auto.disk %}Nothing to do: the control node's disk is encrypted, and
the secret store opens by itself with its key there.{% elif auto %}Nothing to do: the control node opens its secret store by itself with the
Tang server “{{ auto.ring }}” on {{ auto.server }}. If that machine is off, log in here once.{% else %}Log in here once: that
opens the secret store again. On a control node whose own disk is encrypted it opens by itself from the next login on;
it can also open with a Tang server on another of your machines: this machine's settings,
<code>unlock: { control: &lt;a Tang server on another machine&gt; }</code>.{% endif %}</dd></dl></div>
<h2>Build tools</h2><div class="card"><p>To make install media and check settings, the control node
needs a few programs of its own. The check lists each one; "!!" marks one that is missing (some are optional).</p>
<form class="inline" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="doctor"><button>Check tools</button></form></div>
<h2 id="glossary">Glossary</h2><div class="card"><dl>
<dt>Network</dt><dd>Everything the control node manages: masters, nodes, desktops, devices, controllers.</dd>
<dt>Machine</dt><dd>A server of your network: a master or a node.</dd>
<dt>Master</dt><dd>The VPN server, reachable from the Internet, usually a rented server. Every machine and device connects to its VPN server; services may run on it too.</dd>
<dt>Standby master</dt><dd>A second master that takes over when the master is gone (failover).</dd>
<dt>Node</dt><dd>A machine behind a master, at any site: at the head office, at a branch office, at home. Your files, photos and passwords live on nodes.</dd>
<dt>Control node</dt><dd>The node that holds the network data and serves this control page.</dd>
<dt>Site</dt><dd>Where machines stand: the LAN behind one router. Worked out from where each machine reports from.</dd>
<dt>App</dt><dd>Nextcloud, Immich, Pi-hole and others. Each comes from a module.</dd>
<dt>Desktop</dt><dd>A person's computer with Kiwi Agent, which the network looks after: its VPN, the network's CA, its OS updates. A managed desktop has its settings locked by the network.</dd>
<dt>Device</dt><dd>A phone, tablet, laptop or router on the VPN by its WireGuard config only (a WireGuard peer). A laptop with Kiwi Agent is a desktop.</dd>
<dt>Controller</dt><dd>A computer with the Kiwi Server app, or a phone with the Kiwi app, with its own controller key: it may manage the network.</dd>
<dt>Group</dt><dd>A block of VPN addresses with what it may reach (Access rules). A LAN group is a subnet or VLAN at a site.</dd>
<dt>VPN</dt><dd>The private network between your machines and devices, with the master in the middle. On it, your services open from anywhere.</dd>
<dt>Apply</dt><dd>Set a machine up the way the settings say: needed after a change (Overview lists what waits) or a repair, never by habit. Safe to repeat.</dd>
<dt>Secret store</dt><dd>The network's secrets, stored encrypted on the control node and each controller. Your password opens it into memory;
a reboot closes it again. A thief with this machine's disk gets nothing readable.</dd>
<dt>Network unlock (NBDE)</dt><dd>Network-bound disk encryption: Clevis on each machine unlocks its LUKS disk at boot while its Tang servers answer.</dd></dl></div>
{% endblock %}""",
}

# what each linked network shares with this one, on the status page: the rows of this network's own services
TEMPLATES["shared.html"] = """{% for n in linked if n.services %}<h2>Shared by {{ n.network }}</h2>
<p class="muted small">What {{ n.network }}, a linked network, shares with this one.</p>
<table class="tbl"><thead><tr><th>Service</th><th>Now</th><th class="wide">The last 90 days</th><th>Worked</th><th class="wide">Answers in</th></tr></thead><tbody>
{% for s in n.services %}<tr><td><b>{{ s.label }}</b>{% if s.about %}<br><span class="about">{{ s.about }}</span>{% endif %}<br><a class="sm" href="https://{{ s.site }}" rel="noopener">{{ s.site }}</a></td>
<td>{% if s.ok is none %}<span class="badge plain">not checked here</span>{% else %}<span class="badge {{ "ok" if s.ok else "bad" }}">{{ "Up" if s.ok else "Down" }}</span>{% if s.since %}<br><span class="sm">for {{ age(now - s.since) }}</span>{% endif %}{% endif %}</td>
<td class="wide"><div class="spark" role="img" aria-label="{{ s.label }}: each of the last 90 days">{% for b in s.bars %}<span class="{% if b.pct is none %}none{% elif b.pct >= 99.9 %}up{% elif b.pct >= 99 %}dip{% elif b.pct >= 90 %}part{% else %}down{% endif %}" style="height:{{ 100 if b.pct is none or b.pct >= 99.9 else [b.pct, 25]|max|int }}%" title="{{ b.day }}: {% if b.pct is none %}not checked{% else %}{{ "%.1f"|format(b.pct) }} % worked{% if b.ms is not none %}, {{ b.ms }} ms{% endif %}{% endif %}"></span>{% endfor %}</div></td>
<td>{% if s.uptime is none %}<span class="sm">not yet</span>{% else %}<span class="badge plain {{ "ok" if s.uptime >= 99 else "warn" if s.uptime >= 90 else "bad" }}">{{ "%.2f"|format(s.uptime) if s.uptime < 100 else "100" }} %</span>{% endif %}</td>
<td class="wide">{% if s.ms is not none %}{{ s.ms }} <span class="sm">ms</span>{% else %}<span class="sm">–</span>{% endif %}</td></tr>{% endfor %}</tbody></table>{% endfor %}"""


# a master at a hosting provider (Add machine): the login there, then the server picked from the account's list. The slot
# "hoster" of its form (ui.add_machine_place)
TEMPLATES["hoster.html"] = """{% for p, pname in hosters.items() %}<div class="lookup-m card" data-provider="{{ p }}" data-name="{{ pname }}">
<input type="hidden" name="hoster" value=""><input type="hidden" name="provider_server" value="">
<div class="actions" style="margin-top:0"><button type="button" class="hoster-go">{{ pname }} login</button></div>
<select class="hoster-list" style="display:none" aria-label="Your server at {{ pname }}"></select>
<p class="hoster-say muted" aria-live="polite"></p></div>{% endfor %}
<script>
document.querySelectorAll(".lookup-m").forEach(function (box) {
  var go = box.querySelector(".hoster-go"), say = box.querySelector(".hoster-say"), list = box.querySelector(".hoster-list");
  var csrf = box.closest("form").querySelector('[name="csrf"]').value, name = box.dataset.name;
  function failed(why) { say.textContent = "That did not work: " + why + ". Type the public IP address instead."; go.disabled = false; }
  function take() { var r = JSON.parse(list.value); box.querySelector('[name="provider_server"]').value = r.id;
    box.closest("form").elements.address.value = r.address; say.textContent = "Its public IP address is " + r.address + "."; }
  list.addEventListener("change", take);
  function poll(handle, opened) {
    fetch("/machines/hoster/" + encodeURIComponent(handle), {cache: "no-store"}).then(function (r) { return r.json(); }).then(function (s) {
      if (s.state === "failed" || (s.error && !s.state)) return failed(s.error || "no answer");
      if (s.url && !opened) { opened = true; say.innerHTML = ""; var a = document.createElement("a"); a.href = s.url;
        a.target = "_blank"; a.rel = "noopener"; a.textContent = "Log in to " + name; say.append(a, " in a new tab and confirm it there."); }
      if (s.state !== "listed") return setTimeout(function () { poll(handle, opened); }, 2000);
      list.innerHTML = ""; s.rows.forEach(function (r) { var o = document.createElement("option");
        o.value = JSON.stringify({id: r.id, address: r.address}); o.textContent = r.label; list.appendChild(o); });
      box.querySelector('[name="hoster"]').value = handle; list.style.display = ""; go.style.display = "none"; take();
    }).catch(function () { setTimeout(function () { poll(handle, opened); }, 4000); });
  }
  go.addEventListener("click", function () {
    go.disabled = true; say.textContent = "Asking " + name + "…";
    fetch("/machines/hoster", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({provider: box.dataset.provider, csrf: csrf})}).then(function (r) { return r.json(); })
      .then(function (d) { if (d.error) return failed(d.error); poll(d.handle, false); }).catch(function () { failed("this page did not answer"); });
  });
});
</script>"""

# a device's QR code, and what one does with it (Devices, Add device)
TEMPLATES["addbits.html"] = """{% macro qr_steps(name, qr, for_kiwi=True) %}{% if for_kiwi %}<p>{{ aw.KIWI_VPN }}</p>{% else %}<ol><li>On the PC: import the WireGuard config into the WireGuard app or NetworkManager (below).</li>
<li>Or on a phone: {{ aw.KIWI_VPN[0]|lower }}{{ aw.KIWI_VPN[1:] }}</li></ol>{% endif %}
{% if qr %}<div class="qr">{{ qr }}</div>{% else %}<p class="warn">No QR code could be made here; use the WireGuard config.</p>{% endif %}
<p class="muted small">{{ aw.WITHOUT_KIWI }}</p>{% if for_kiwi %}<p class="muted small">{{ aw.ANDROID_VPN }}</p>{% endif %}{% endmacro %}"""

# Add device's end: the QR code or the WireGuard config, shown once (its steps are ui.add_device_place)
TEMPLATES["addone.html"] = """{% extends "base.html" %}{% set bar = {"title": "Add device", "back": "/devices", "to": "Devices"} %}{% block main %}{% from "addbits.html" import qr_steps with context %}
<style>.qr.big svg{width:320px;height:320px}</style>
{% if say %}<p class="banner warn">{{ say }}</p>{% endif %}{% if made.link %}<div class="card"><h2 style="margin-top:0">{{ made.name }}: QR code</h2>
<p>{{ aw.KIWI_JOIN }}</p><div class="qr big">{{ qr }}</div>
<p>VPN and controller, with one scan.{% if not made.vpn %} No VPN yet: it joins on your Wi-Fi.{% endif %}</p>
<p class="muted small">Once, for 15 minutes. Do not send it around. <a href="/controllers?show=invites#invites">Revoke</a></p>
<p class="row" id="kiwi-wait" data-name="{{ made.name }}" hidden><span><span class="dot busy"></span><span>Waiting for {{ made.name }} to scan the QR code…</span></span></p>
<p class="muted small">{{ aw.ANDROID_VPN }}</p>
<p><a class="btn primary" id="kiwi-open" href="{{ aw.app_link(made.link, android) }}">Open in Kiwi</a>
<span class="muted small">on the phone itself: the same QR code as a link, which the Kiwi app opens</span></p>
<details><summary>As a link</summary><pre id="pl">{{ made.link }}</pre>
<button type="button" onclick="navigator.clipboard.writeText(document.getElementById('pl').textContent);this.textContent='Copied'">Copy link</button></details>
<div class="actions"><a class="btn primary" href="/devices">Done</a><a class="btn" href="/add">Add another</a></div></div>
{#- while its invite is out the phone has not scanned it; when it is gone the phone is a controller, or the code ran out
    or was revoked: the page asks what it lists already (/api/invites, /api/controllers), every 3 seconds, at most 16 minutes -#}
<script>(function(){var w=document.getElementById('kiwi-wait');if(!w||!window.fetch)return;w.hidden=false;var n=w.dataset.name,
t=w.querySelector('.dot+span'),d=w.querySelector('.dot'),end=Date.now()+16*60000;function say(x,c){t.textContent=x;d.className='dot '+c}
function ask(u){return fetch(u,{credentials:'same-origin',headers:{'Accept':'application/json'}}).then(function(r){if(!r.ok)throw r;return r.json()})}
function look(){ask('/api/invites').then(function(j){if((j.invites||[]).some(function(x){return x['for']==n})){if(Date.now()<end)setTimeout(look,3000);
else say('This QR code no longer works: it ran out.','warn');return}return ask('/api/controllers').then(function(c){
if((c.controllers||[]).some(function(x){return x.name==n}))say(n+' joined as controller.','ok');
else say('This QR code no longer works: it ran out or was revoked.','warn')})}).catch(function(){if(Date.now()<end)setTimeout(look,6000)})}
setTimeout(look,3000)})()</script>
{% else %}<div class="card"><h2 style="margin-top:0">{{ made.name }} is ready</h2>
{{ qr_steps(made.name, qr, made.kind == "phone") }}
<form method="post" action="/devices/download">{{ tok }}<input type="hidden" name="name" value="{{ made.name }}"><button>Download config ({{ made.name }}.conf)</button></form>
<p class="warn small">Whoever has this QR code or WireGuard config is on your VPN as {{ made.name }}. Do not send it around.</p>
{% if not made.invite %}<p class="row" id="vpn-wait" data-name="{{ made.name }}" hidden><span><span class="dot busy"></span><span>Waiting for {{ made.name }} on the VPN…</span></span></p>
<script>(function(){var w=document.getElementById('vpn-wait');if(!w||!window.fetch)return;w.hidden=false;var n=w.dataset.name,
t=w.querySelector('.dot+span'),d=w.querySelector('.dot'),end=Date.now()+20*60000;
function look(){fetch('/api/devices/'+encodeURIComponent(n)+'/seen',{credentials:'same-origin',headers:{'Accept':'application/json'}})
.then(function(r){return r.ok?r.json():null}).then(function(j){if(j&&j.seen>0){t.textContent=n+' is on the VPN.';d.className='dot ok';return}
if(Date.now()<end)setTimeout(look,5000);else{t.textContent=n+' is not on the VPN yet. Its QR code still works.';d.className='dot warn'}})
.catch(function(){if(Date.now()<end)setTimeout(look,10000)})}
setTimeout(look,3000)})()</script>{% endif %}
{% if not made.invite %}<div class="actions"><a class="btn primary" href="/devices">Done</a><a class="btn" href="/add{{ "?kind=phone" if made.kind == "phone" else "" }}">Add another</a></div>{% endif %}</div>
{% if made.invite %}{{ invite_card(made.name, made.invite) }}<div class="actions"><a class="btn primary" href="/devices">Done</a><a class="btn" href="/add">Add another</a></div>{% endif %}{% endif %}
{% endblock %}"""

# a machine's page: what a person types to get into each of its services. The rows come from
# `list --porcelain`, which has no passwords; one is fetched from /api/hosts/<name>/logins
# when it is asked for, and is in the page only from then on
TEMPLATES["logins.html"] = """{% if logins %}<h2 id="logins" style="scroll-margin-top:64px">Logins</h2>
<div class="card"><p class="muted">Logins of its services{{ info("A password is fetched when you ask for it; the audit log notes it.") }}</p>
{% for l in logins %}{% set web = l.address.startswith("https://") or l.address.startswith("http://") %}
<div class="login" data-key="{{ l.module }}|{{ l.label }}|{{ l.address }}"
{%- if not loop.first %} style="border-top:1px solid var(--line);margin-top:12px;padding-top:12px"{% endif %}>
<div class="row"><strong>{% if web %}<a href="{{ l.address }}" target="_blank" rel="noopener">{{ l.label }}</a>{% else %}{{ l.label }}{% endif %}</strong>
{% if l.has_password %}<span><button type="button" class="showpw">Show password</button>
<button type="button" class="copypw" style="display:none">Copy</button></span>{% endif %}</div>
{% if l.user or l.has_password or (l.address and not web) %}<dl>
{% if l.address and not web %}<dt>Address</dt><dd>{{ l.address }}</dd>{% endif %}
{% if l.user %}<dt>User name</dt><dd>{{ l.user }}</dd>{% endif %}
{% if l.has_password %}<dt>Password</dt><dd><code class="pw" style="word-break:break-all">••••••••</code></dd>{% endif %}</dl>{% endif %}
{% if l.note %}<p class="muted small">{{ l.note }}</p>{% endif %}</div>{% endfor %}
<p class="bad" id="pwerr" style="display:none"></p></div>
<script>
(function () {
  var got = null, err = document.getElementById("pwerr"), dots = "••••••••";
  function all() {
    if (got) return Promise.resolve(got);
    return fetch("/api/hosts/" + encodeURIComponent({{ m.name | tojson }}) + "/logins", {cache: "no-store"})
      .then(function (r) {
        if (r.status == 401) throw new Error("You are logged out. Load the page again and log in.");
        return r.json().then(function (d) {
          if (!r.ok) throw new Error(d.error || "The password could not be fetched.");
          got = {};
          d.logins.forEach(function (l) { got[l.module + "|" + l.label + "|" + l.address] = l.password; });
          return got; });
      }, function () { throw new Error("Control page not answering. Retry."); });
  }
  document.querySelectorAll(".login").forEach(function (row) {
    var show = row.querySelector(".showpw"), copy = row.querySelector(".copypw"), pw = row.querySelector(".pw");
    if (!show) return;
    show.addEventListener("click", function () {
      err.style.display = "none";
      if (show.dataset.on) { pw.textContent = dots; show.textContent = "Show password"; delete show.dataset.on; copy.style.display = "none"; return; }
      all().then(function (found) {
        if (!found[row.dataset.key]) throw new Error("This login has changed. Load the page again.");
        pw.textContent = found[row.dataset.key]; show.textContent = "Hide password"; show.dataset.on = "1"; copy.style.display = "";
      }).catch(function (e) { err.textContent = e.message; err.style.display = ""; });
    });
    copy.addEventListener("click", function () {
      function said(text) { copy.textContent = text; setTimeout(function () { copy.textContent = "Copy"; }, 2000); }
      (navigator.clipboard ? navigator.clipboard.writeText(pw.textContent) : Promise.reject()).then(function () {
        said("Copied");
      }).catch(function () {             // the browser does not let the page copy: mark it, to copy by hand
        var range = document.createRange(); range.selectNodeContents(pw);
        window.getSelection().removeAllRanges(); window.getSelection().addRange(range);
        said("Selected: copy it");
      });
    });
  });
})();
</script>{% endif %}"""


# a machine that is set up and was lost or replaced: the steps of its first install again, with
# the "Still to set up" card's macro in the phase that fits (recovery.py, docs/recovery.md)
TEMPLATES["rebuild.html"] = """{% if m.phase == "applied" %}{% from "step.html" import step with context %}
<details id="rebuild" class="later" style="margin-top:28px;scroll-margin-top:64px"{% if m.media %} open{% endif %}>
<summary>Rebuild…</summary>
{% if m.installs_at %}<p>{{ replacement }}</p>{% endif %}
<p>{{ m.name }} installed anew, same name.{% if m.ram_boot %} {{ m.ram_boot }}{% elif m.installs_at %} Erased and installed at {{ m.installs_at }}.{% else %} Its install media erase the disk.{% endif %}</p>
<p class="muted">{{ sentence(uimod.rebuild_data_words(m.name, m.modules, m.role)) }}</p>
{% if "backup" in m.modules and m.state != "down" %}<div class="card"><p><strong>First: back up its data.</strong>
It gets back its last backup{% if m.facts.backup and m.facts.backup.age is not none %} ({{ age(m.facts.backup.age) }} old){% endif %}; newer changes are lost.</p>
<form class="inline" method="post" action="/run">{{ tok }}<input type="hidden" name="action" value="save">
<input type="hidden" name="host" value="{{ m.name }}"><button class="primary">Back up now</button></form></div>{% endif %}
{{ step(dict(m, phase="build" if m.installs_at or not m.media else "install"), tok) }}</details>{% endif %}"""

# if something breaks: the report of `kiwi-server recovery`, its checks and its cases
TEMPLATES["breaks.html"] = """{% extends "base.html" %}{% block main %}
<p class="muted">Before anything breaks: could you restore your network? When something breaks: what happens by
itself, and what you do.</p>
{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
{% if rep %}{% set gaps = rep.checks|selectattr("ok", "sameas", false)|list %}<h2>Readiness</h2>
{% if gaps %}<p class="banner warn">{{ gaps|length }} {{ "gap" if gaps|length == 1 else "gaps" }}: each says what to do.</p>
{% else %}<p class="banner ok">No gaps found.</p>{% endif %}
<div class="list">{% for c in rep.checks %}<div class="row"><span class="rt dotted"><span class="dot {{ 'ok' if c.ok else 'warn' if c.ok is sameas false else '' }}"></span>{{ c.text }}
{% if c.fix and c.ok is not sameas true %}<small>{{ c.fix }}</small>{% endif %}</span></div>{% endfor %}</div>
<p class="muted small" style="margin:-8px 0 0">Green: ready. Amber: a gap. Grey: the control page cannot tell.
{% if rep.looked %}Last status check {{ ago(rep.looked) }} ago.{% endif %}</p>
<h2>Scenarios</h2><div class="list">
{% for k in rep.cases %}<details id="{{ k.id }}"><summary>{{ k.title }}</summary><div class="in">
<p><strong>Automatic:</strong> {{ k.by_itself }}</p><p><strong>Your steps:</strong> {{ k.you }}</p>
{% set links = k.how|selectattr("page")|list %}{% if links %}<div class="actions">{% for h in links
if h.page.startswith("/") and not h.page.startswith("//") %}<a class="btn" href="{{ h.page }}">{{ h.label }}</a>{% endfor %}</div>{% endif %}
{% set apps = k.how|rejectattr("page")|selectattr("app")|list %}{% if apps %}<p class="muted small">On a controller, in the Kiwi Server app:
{% for h in apps %}<em>{{ {"restore-copy": "Restore network…"}.get(h.app, h.label) }}</em>{{ ", " if not loop.last }}{% endfor %}.</p>{% endif %}</div></details>{% endfor %}</div>{% endif %}
{% endblock %}"""


# what a person can do about a problem (facts.ACTIONS): a job for this machine as a button, a page as a link
TEMPLATES["acts.html"] = """{% macro acts(m, p, tok) %}{% set list = p.actions if p.actions else
([{"label": "Unlock disk", "run": "unlock"}] if "disk is locked" in p.text|lower else []) %}{% if list %}<div class="actions">
{% for a in list %}{% if a.run == "firmware" and not m.firmware %}{# never without its question and the updates it names #}
{% elif a.run %}<form class="inline" method="post" action="/run"{% if a.run == "apply" %}
onsubmit="return confirm('Apply to {{ m.name }} now? Apps that changed restart for a moment.')"{% elif a.run == "switch" %}
onsubmit="return confirm('{{ a.label }} now? It goes on with the replica there; when {{ m.name }} is back it gives the app up.')"{% elif a.run == "firmware" and m.firmware %}
onsubmit="return confirm({{ m.firmware.ask|tojson|forceescape }})"{% endif %}>{{ tok }}
<input type="hidden" name="action" value="{{ a.run }}"><input type="hidden" name="host" value="{{ m.name }}">
{% if a.part %}<input type="hidden" name="module" value="{{ a.part }}">{% endif %}{% if a.run == "firmware" %}<input type="hidden" name="at" value="{{ m.firmware.only }}">{% endif %}
<button{% if loop.first %} class="primary"{% endif %}>{{ a.label }}</button></form>
{% elif a.page and a.page.startswith("/") and not a.page.startswith("//") %}<a class="btn" href="{{ a.page }}">{{ a.label }}</a>{% endif %}{% endfor %}
</div>{% endif %}{% endmacro %}"""

# a machine's and a desktop's tabs as Kiwi Server's view switcher (the owner, 8 Dec 2026: the page as the app): centred,
# a picture and a word each, the open one shaded; on a phone the picture over the word
TEMPLATES["tabs.html"] = """{% macro switcher(items, on) %}<nav class="tabs vs">{% for key, href, label, pic in items %}<a href="{{ href }}"
{%- if on == key %} class="on" aria-current="page"{% endif %}>{{ icon(pic) }}<span>{{ label }}</span></a>{% endfor %}</nav>{% endmacro %}
{% macro machine_tabs(name, on) %}{% set at = "/hosts/" ~ name %}{{ switcher((("overview", at, "Overview", "screen"),
("services", at ~ "?tab=services", "Services", "grid"), ("settings", at ~ "/settings", "Settings", "gear"),
("backups", at ~ "?tab=backups", "Backups", "disk"), ("history", at ~ "?tab=history", "Audit log", "clock")), on) }}{% endmacro %}
{% macro desktop_tabs(name, on) %}{% set at = "/desktops/" ~ name %}{{ switcher((("overview", at, "Overview", "screen"),
("settings", at ~ "?tab=settings", "Settings", "gear"), ("history", at ~ "?tab=history", "Jobs", "clock")), on) }}{% endmacro %}"""

# What the shared places leave to the page's own templates (kiwiserver.ui's slots), cut out of the page's templates
# above so that their words stay in one place: Home's notices (without the incidents: the shared Incident group says
# them) and setup steps; Controllers' messages, its invites, its SSH certificate form and Lost controller as a page.
def _cut(name, start, end, keep_start=True):
    text = TEMPLATES[name]
    a = text.index(start)
    b = text.index(end, a + len(start))
    return text[a if keep_start else a + len(start):b]


# (the banner, the incidents and the services that do not answer: the shared Home says them; the page keeps its
# reload while the machines are being checked)
# a network restored from a network backup that has not reached the machines yet (Control.restored): said first
# (the network's data came back without a record of whose the controllers are: backup.roles_restored)
PERSONS_BANNER = ("{% if persons_gone %}<div class=\"banner warn\"><strong>No controller has a person.</strong> Roles are on, so no controller "
                  "may do anything until its person is set again. <a href=\"/controllers\">Controllers</a></div>{% endif %}")
RESTORED_BANNER = ("{% if restored is not none %}<div class=\"banner warn\"><strong>Restored from a network backup{% if restored.made %} of "
                   "{{ restored.made|day_time }}{% endif %}.</strong> The machines keep "
                   "what they run until the restored network is published: a network backup can be older than they are. "
                   "Check first whether an app was moved or a machine was added since that network backup."
                   "{% if roles_off %} <strong>Roles are off in it: every controller is an admin.</strong> They are turned on under <a href=\"/controllers\">Controllers</a>.{% endif %}"
                   "<form method=\"post\" "
                   "action=\"/restored/publish\" onsubmit=\"return confirm('Publish the restored network? Every machine then "
                   "follows it, as after a change.')\" style=\"margin-top:8px\">{{ tok }}{% if restored.controllers %}<p>These controllers "
                   "open the secret store again. Untick who was removed since that network backup.</p>{% for n in restored.controllers %}"
                   "<label class=\"check\"><input type=\"hidden\" name=\"asked\" value=\"{{ n }}\"><input type=\"checkbox\" name=\"keep\" "
                   "value=\"{{ n }}\" checked><span>{{ n }}</span></label>{% endfor %}{% endif %}<button class=\"primary\">Publish network</button>"
                   "</form></div>{% endif %}")
TEMPLATES["notices.html"] = (PERSONS_BANNER + RESTORED_BANNER + "{% if looking or not looked %}" + _cut("index.html", "{% elif looking or not looked %}", "{% elif bad %}", False)
                             .replace('<div class="banner warn">Checking your machines… this takes a minute.</div>', "")
                             + "{% endif %}" + re.sub(r"\{% for (e in emergencies or \[\]|s in silent) %\}.*?\{% endfor %\}", "",
                                                      _cut("index.html", "{% set heed = ", "{% set todo = "), flags=re.S)
                             .replace("{% set heed = (gone or []) or (leftover or []) or silent or emergencies or ",
                                      "{% set heed = (gone or []) or (leftover or []) or "))
TEMPLATES["steps.html"] = _cut("index.html", '{% from "step.html" import step with context %}\n{% set fresh', "{% if wide %}")
# (what an action did or why it did not stands at the page's top, in `say` and `error`: these are the cards beside it)
TEMPLATES["admin-key.html"] = """<div class="adw-row" id="admin-key">
<span class="ks-dot {{ row.dot }}"></span><span class="adw-rt"><span class="title">Recovery key</span>
<span class="subtitle" role="status">{{ row.sub }}</span></span>
<span class="adw-rs" style="flex:0 1 auto;flex-wrap:wrap">
<input form="admin-switch" type="password" name="recovery" aria-label="Recovery key" autocomplete="off" required
placeholder="AGE-SECRET-KEY-…" style="width:300px;max-width:48vw">
<button type="button" class="adw-btn">Check key</button></span></div>"""

TEMPLATES["admin-switch.html"] = """<form id="admin-switch" method="post" action="/controllers/accounts"
style="display:flex;align-items:center;gap:14px;flex-wrap:wrap">{{ tok }}
<input type="hidden" name="mode" value="accounts">
<button class="adw-btn pill suggested" disabled>Use accounts</button>
<span class="dim" role="status">Missing: {{ missing|join(', ') }}</span></form>
<script>(function () {
  const form = document.getElementById("admin-switch"), key = document.getElementById("admin-key");
  const input = key.querySelector("input"), submit = form.querySelector("button");
  let needed = {{ missing|tojson }}, checked = false, change = 0;
  function show() {
    if (!needed) {
      submit.disabled = true;
      form.querySelector(".dim").textContent = "Checks unavailable. Trying again…";
      return;
    }
    const left = needed.filter(name => !checked || name !== "recovery key");
    submit.disabled = left.length > 0;
    form.querySelector(".dim").textContent = left.length ? "Missing: " + left.join(", ") : "";
  }
  function answer(ok, line) {
    checked = ok;
    key.querySelector(".subtitle").textContent = line;
    key.querySelector(".ks-dot").className = "ks-dot " + (ok ? "ok" : "warn");
    show();
  }
  input.addEventListener("input", () => { change++; answer(false, "Check the recovery key"); });
  key.querySelector("button").onclick = async function () {
    if (!input.reportValidity()) return;
    const mark = ++change, data = new FormData(form);
    data.set("mode", "check");
    answer(false, "Checking…");
    try {
      const result = await fetch(form.action, {method:"POST", body:data, redirect:"error"});
      if (!result.ok) throw Error();
      const row = await result.json();
      if (mark === change) answer(row.state === "ok", row.line);
    } catch { if (mark === change) answer(false, "Check failed. Try again."); }
  };
  input.addEventListener("keydown", e => {
    if (e.key === "Enter") { e.preventDefault(); key.querySelector("button").click(); }
  });
  async function poll() {
    if (!form.isConnected) return;
    try {
      if (document.hidden) return;
      const reply = await fetch(form.action + "?auto=1&poll=1", {cache:"no-store", redirect:"error"});
      if (!reply.ok) throw Error();
      const result = await reply.json();
      if (!form.isConnected) return;
      if (result.mode !== "password") { location.replace(form.action); return; }
      const next = new DOMParser().parseFromString(result.html, "text/html");
      const list = document.querySelector("#login-checks .boxed-list");
      const other = next.querySelector("#login-checks .boxed-list");
      if (!other.querySelector("#admin-key")) throw Error();
      const beside = el => [...el.children].filter(row => row.id !== key.id).map(row => row.outerHTML).join("");
      if (beside(other) !== beside(list)) {
        const rows = [...other.children], at = rows.indexOf(other.querySelector("#admin-key"));
        while (key.previousElementSibling) key.previousElementSibling.remove();
        while (key.nextElementSibling) key.nextElementSibling.remove();
        key.before(...rows.slice(0, at));
        key.after(...rows.slice(at + 1));
      }
      needed = result.missing;
      show();
    } catch { needed = null; show(); }
    finally { setTimeout(poll, 3000); }
  }
  poll();
})();</script>"""


TEMPLATES["ctl-said.html"] = ('{% if removed %}<p class="muted small">Lost or stolen? <a href="/controllers/lost">Rotate keys</a></p>{% endif %}'
                              + _cut("controllers.html", "{% if invite %}", '<div class="card list">'))
TEMPLATES["dev-said.html"] = ('{% from "menus.html" import item %}' + re.sub(
    r'\{% if (through|moved) %\}<p class="banner ok">.*?</p>\{% endif %\}\n?', "", _cut("devices.html", "{% for x in leftover %}", "{% if own %}"))
                              + '{% if error and again %}<form class="inline" method="post" action="/devices/remove">{{ tok }}<input type="hidden" '
                              'name="name" value="{{ again }}"><button class="primary">Remove again</button></form>{% endif %}'
                              '<span id="add-computer"></span>{% if join %}{{ join_card(joining, join) }}{% endif %}')
TEMPLATES["ctl-sign.html"] = '<div class="card" style="padding:14px 16px">' + _cut("controllers.html", "{% if cert %}", "</form></div>{% endif %}") + "</form></div>"
TEMPLATES["ctl-lost.html"] = ('{% extends "base.html" %}{% set bar = {"title": "Rotate keys", "back": "/controllers", "to": "Controllers"} %}'
                              '{% block main %}' + _cut("controllers.html", '<div class="card list">\n<details class="lf"', '<div class="gh" id="ssh">')
                              + "{% endblock %}")


# a place said once in kiwiserver.ui (Kiwi Server's Home, Controllers, a machine's Overview), drawn by uihtml
TEMPLATES["ui.html"] = """{% extends "base.html" %}{% set bar = {"title": place.title, "sub": place.sub, "back": place.back.to if place.back else "",
"to": place.back.label if place.back else ""} %}{% block acts %}{{ acts_html or "" }}{% endblock %}
{% block main %}<div class="adw-clamp"><div class="adw-col">{% if say %}<p class="banner {{ 'warn' if caution else 'ok' }}" role="status">{{ say }}</p>{% endif %}
{% if error %}<p class="banner bad" role="alert">{{ error }}</p>{% endif %}{{ said or "" }}{{ body }}</div></div>{% endblock %}"""

TEMPLATES["unlock.html"] = """{% extends "base.html" %}{% set bar = {"title": "Disk unlock",
"info": "Network unlock (NBDE), Network-bound disk encryption: Clevis on each machine unlocks its LUKS disk at boot while its Tang servers answer."} %}{% block main %}
{% if error %}<p class="banner bad">{{ error }}</p>{% endif %}
{% if said %}<p class="banner {{ said[0] if said[0] in ('ok', 'warn') else 'bad' }}">{{ said[1] }}</p>{% endif %}
{#- each machine a row, as Kiwi Server's: what unlocks it, its switch on the right, its Clevis binding as a fold under it -#}
{% if machines %}<div class="list">{% for m in machines %}<div class="row"><span class="rt"><strong>{{ m.name }}</strong>
{% if m.attention %} <span class="badge warn">Waiting for unlock</span>{% endif %}<small>{{ m.line or m.way }}</small></span>
{% if m.chip %}<span class="ra"><span class="badge">{{ m.chip }}</span> <form class="inline" method="post" action="/run">{{ tok }}<input type="hidden"
name="action" value="unlock"><input type="hidden" name="host" value="{{ m.name }}"><button>Unlock disk</button></form></span>{% endif %}
{% if m.rings %}<details class="full small muted"><summary>Bound to (Clevis binding)</summary><ul>{% for r in m.rings %}<li>{{ r.ring }} on {{ r.server or "nobody" }}{% if r.path != "the LAN" %}:
{{ r.path }}{% endif %}</li>{% endfor %}</ul>
</details>{% endif %}</div>{% endfor %}</div>{% endif %}
<p class="muted small">Machine stolen? Rotate the Tang keys (Controllers, <a href="/controllers#lost">Rotate keys</a>). A machine's Tang servers and At boot are in its Settings (Disk unlock).</p>
{% endblock %}"""


# what the pages call things
KIND = machtable.KIND
# a device's row for a controller (GET /api/devices): what control.device_rows() reads, never its key or config
DEVICE_FIELDS = ("name", "address", "group", "groups", "reaches", "waits", "exit_from", "master", "site", "split", "places", "internet", "own_key", "tunnel_choice")
WORDS = {"ok": "OK", "warn": "Warning", "bad": "Critical", "down": "Unreachable", "unknown": "Pending"}
JOBWORD = {"waiting": "waiting", "running": "running", "ok": "done", "failed": "failed", "stopped": "stopped"}
FRESH = ("enroll", "build", "install", "invalid", "bare")      # a machine's phases before it is set up
VERB = timeline.DOING        # what a task does, while it runs (timeline: also what it did)
HINTS = (
    ("unreachable", "Is it powered on and online? After a reboot, give it a minute, then Check now."),
    ("disk is locked", "Its LUKS disk is waiting for unlock after a reboot. \"Unlock disk\" on its page "
                       "does that; so does the Kiwi Server app."),
    ("reboot", "It installed OS updates and reboots by itself in its maintenance window. Nothing to do."),
    ("backup", "Its last backup is older than it should be. Is its backup server on?"),
    ("not running", "A container on it stopped. Apply again (its page) usually brings it back."),
    ("role", "Its setup did not finish. Apply again (its page) runs it once more."),
    ("clock", "Its clock is off, which breaks certificates and backups. Apply again (its page) sets it right."),
)


def hint(text):
    low = (text or "").lower()
    return next((h for key, h in HINTS if key in low), "")


def age(seconds):
    s = max(0, int(seconds or 0))
    return (util.count(s, "second") if s < 90 else util.count(s // 60, "minute") if s < 5400
            else util.count(s // 3600, "hour") if s < 172800 else util.count(s // 86400, "day"))


def ago(t):
    return age(time.time() - t)


def hhmm(t):
    return util.at(int(t or 0))


def checked_line(t, looking=False):
    """The header bar's line under Home and Machines, as Kiwi Server's: when the last status check was."""
    return ("checked " + hhmm(t)) if t else "checking the machines…" if looking else ""


def place_name(path):
    """Where a back button goes, in its tooltip: an area's name from the menu, else the machine or desktop."""
    bare = (path or "/").split("?")[0].split("#")[0]
    named = {address: words for address, words, _pic, _group in NAV}
    if bare in named:
        return named[bare]
    parts = [p for p in bare.split("/") if p]
    return urllib.parse.unquote(parts[1]) if len(parts) >= 2 and parts[0] in ("hosts", "desktops") else "Back"


# the menu and its line drawings: areas.py, which the app reads too
KIWI = ('<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="11" fill="#7b5a3c"/>'
        '<circle cx="12" cy="12" r="9.3" fill="#8dc63f"/><circle cx="12" cy="12" r="3.3" fill="#f4f1d6"/>%s</svg>'
        % "".join('<circle cx="%.1f" cy="%.1f" r=".75" fill="#1f2a1a"/>' % (12 + 5.7 * math.cos(i * math.pi / 5), 12 + 5.7 * math.sin(i * math.pi / 5))
                  for i in range(10)))


def icon(name):
    if name == "kiwi":
        return markupsafe.Markup(KIWI)
    if name.endswith("-symbolic"):          # Kiwi Server's icon by its name (Papirus, bundled: uihtml.theme_icon)
        return markupsafe.Markup(uihtml.theme_icon(name))
    return markupsafe.Markup('<svg class="ico" viewBox="0 0 24 24" aria-hidden="true">%s</svg>' % ICONS.get(name, ""))


def size(kib):
    g = (kib or 0) / 1048576
    return "%.0f GB" % g if g >= 10 else "%.1f GB" % g if g >= 1 else "%d MB" % ((kib or 0) / 1024)


def bars(facts):
    """How busy and how full a machine is: its load, its memory and its fullest disk, in percent."""
    out = []

    def row(label, pct, warn, bad, more):
        pct = max(0, min(100, int(round(pct))))
        out.append({"label": label, "pct": pct, "level": "bad" if pct >= bad else "warn" if pct >= warn else "", "more": more})
    load, cpus = facts.get("load") or [], facts.get("cpus") or 0
    if load and cpus:
        row("CPU", 100 * load[0] / cpus, 90, 101, "load %.2f on %d %s" % (load[0], cpus, "core" if cpus == 1 else "cores"))
    mem = facts.get("memory") or {}
    if mem.get("total"):
        used = mem["total"] - (mem.get("available") or 0)
        row("RAM", 100 * used / mem["total"], 85, 95, "%s of %s in use" % (size(used), size(mem["total"])))
    disks = [d for d in facts.get("disks") or [] if d.get("size")]
    if disks:
        d = max(disks, key=lambda d: d["used"] / d["size"])
        row("SSD", 100 * d["used"] / d["size"], 80, 92, "%s of %s in use on %s" % (size(d["used"]), size(d["size"]), d["mount"]))
    return out


def machine_chips(m, mine):
    """One look at a machine, part by part (after Foreman's sub-statuses): set up or not, how its
    last apply ended, its backup, its fullest disk. The app shows the same (its machine_chips)."""
    out = []
    if m.get("phase") and m["phase"] != "applied":
        out.append({"text": "not installed", "level": "warn"})
    last = next((e for e in mine if e.get("result") and e.get("what") in ("apply", "update", "setup", "restore")), None)
    if last:
        at = timeline._ts(last.get("time"))
        when = " %s ago" % age(time.time() - at) if at else ""
        out.append({"text": "last %s: %s%s" % ({"update": "apply"}.get(last["what"], last["what"]),
                                                JOBWORD.get(last["result"], last["result"]), when),
                    "level": "ok" if last["result"] == "ok" else "bad"})
    b = (m.get("facts") or {}).get("backup")
    if "backup" in (m.get("modules") or []):
        if b and b.get("last") and b.get("age") is not None:
            out.append({"text": "backup %s ago" % age(b["age"]), "level": "ok" if b["age"] < 129600 else "bad"})
        else:
            out.append({"text": "no backup seen yet", "level": "warn"})
    disks = [x for x in m.get("bars") or [] if x.get("label") == "SSD"]
    if disks:
        d = max(disks, key=lambda x: x.get("pct") or 0)
        out.append({"text": "disk %s %%" % d.get("pct"), "level": d.get("level") or "ok"})
    return out


def tags(modules, facts=None):
    """What a machine is for the others, from its apps; and the site's virtual IP while it holds it."""
    out = [word for part, word in (("control", "control node"), ("gateway", "gateway"), ("backup-server", "backup server"))
           if part in (modules or [])]
    vip = (facts or {}).get("vip") or {}
    if vip.get("holds"):
        out.append("virtual IP %s" % vip.get("address"))
    return out


def stats(machines, devices):
    """Home's row of numbers: the machines that answer, their services, the oldest last backup, the devices."""
    run = [m for m in machines if m["phase"] not in FRESH]
    if not run:
        return []
    out = []
    on = [m for m in run if m["state"] in ("ok", "warn", "bad")]
    down = [m["name"] for m in run if m["state"] == "down"]
    cap = ("%s is unreachable" % down[0] if len(down) == 1 else "%d are unreachable" % len(down) if down
           else "all reachable" if len(on) == len(run) else "some pending")
    out.append({"label": "Machines reachable", "pic": "server", "value": len(on), "of": len(run), "caption": cap,
                "level": "bad" if down else "ok" if len(on) == len(run) else "", "href": "/machines"})
    running = sum(m["facts"].get("running") or 0 for m in on)
    expected = sum(m["facts"].get("expected") or 0 for m in on)
    if expected:
        out.append({"label": "Containers", "pic": "stack", "value": running, "of": expected,
                    "caption": "all running" if running >= expected else "%d not running" % (expected - running),
                    "level": "ok" if running >= expected else "warn", "href": "/machines"})
    saved = [(m["facts"]["backup"].get("age"), m["name"]) for m in on if m["facts"].get("backup")]
    if saved:
        never = [n for a, n in saved if a is None]
        worst, who = max(((a, n) for a, n in saved if a is not None), default=(None, ""))
        if never:
            out.append({"label": "Last backup", "pic": "box", "value": "never", "caption": "%s has no backup yet" % never[0],
                        "level": "bad", "href": "/backups"})
        else:
            out.append({"label": "Last backup", "pic": "box", "value": age(worst), "caption": "ago at the oldest: %s" % who,
                        "level": "bad" if worst > facts.BACKUP_BAD else "warn" if worst > facts.BACKUP_LATE else "ok", "href": "/backups"})
    else:
        out.append({"label": "Last backup", "pic": "box", "value": "none", "caption": "no machine is backed up", "level": "warn",
                    "href": "/backups"})
    out.append({"label": "Devices", "pic": "phone", "value": len(devices), "caption": "on your VPN", "level": "",
                "href": "/devices"})
    return out


def map_state(m):
    """A machine's state in the network map: one never installed is not down."""
    return "new" if not m.get("seen") and machtable.state(m) == "new" else m["state"]


def picture_layout(machines, devices=0, per_row=4, linked=(), opened=None, order=()):
    """The network map's layout (picture.layout: boxes, lines, zones), as the page draws it (picture) and Kiwi reads it
    (/api/home's map): (layout, linked networks) or (None, []) without a master and another machine. `opened`: a box per
    site where there are many machines, and the machines of that site ("": of none; picture.sites), the sites in `order`;
    None: each machine."""
    from . import picture as picmod
    masters = [m for m in machines if m["role"] == "master" and not m.get("standby_of")]
    rest = [m for m in machines if m["role"] and m["role"] != "master"]
    if not masters or not rest:
        return None, []
    master = masters[0]
    seen = map_state
    cap = lambda m: "not installed" if seen(m) == "new" else ", ".join(tags(m["modules"])[:2]) or ("master" if m["role"] == "master" else "node")   # noqa: E731,E501
    mcap = "not installed" if seen(master) == "new" else \
        "master" + (" · %d %s on its VPN" % (devices, "device" if devices == 1 else "devices") if devices else "")
    standbys = [dict(name=m["name"], state=seen(m), cap="not installed" if seen(m) == "new" else picmod.standby_cap(master["name"]))
                for m in machines if m.get("standby_of") == master["name"]]
    said = (master.get("facts") or {}).get("opened") or {}        # what each opens to us, as its DNS told the master
    masters_of = (master.get("facts") or {}).get("partner_masters") or {}
    nets = [dict(name=n["name"], state="", reach=list(n.get("reach") or []), theirs=said.get(n["name"]),
                 cap=picmod.linked_cap(masters_of.get(n["name"]) or n.get("mesh"), bool(n.get("exit")), said.get(n["name"])))
            for n in linked or []]
    others = [m for m in masters[1:]] + rest
    rows = [dict(name=m["name"], state=seen(m), cap=cap(m), site=m.get("site") or "home", up=m["state"] in ("ok", "warn", "bad"))
            for m in others]
    if opened is not None:
        rows = picmod.sites(rows, opened, picmod.room(340 if per_row == 1 else 1400, nets, opened), order)
    return picmod.layout(dict(name=master["name"], state=seen(master), cap=mcap), rows, standbys, nets,
                         width=340 if per_row == 1 else picmod.fit_width(rows, nets), narrow=per_row == 1), nets


def picture_goes(b):
    """Where a click on a box of the network map leads."""
    if b["kind"] in ("linked", "partner"):
        return "/federation"
    if b["kind"] == "site":             # (the map with its machines, or the table where they are too many)
        if "lists" in b:
            return "/machines" + ("?q=site:" + machtable.slug(b["lists"]) if b["lists"] else "")
        return "/?" + urllib.parse.urlencode({"map": b["opens"]}) + "#map"
    return "/hosts/%s" % b["name"]


def picture(machines, devices=0, per_row=4, linked=(), opened=None, order=()):
    """The network as a family tree (SVG; the app draws the same, both from picture.layout): the
    masters on top, this network's with its standbys and the networks linked to it, the machines
    under it in a zone per site, a dotted line from each linked network to what it may reach here.
    Pointing at a machine or a linked network shows its lines and dims the rest. `per_row=1` is
    the narrow one for a phone: a list with a branch to each machine."""
    lay, nets = picture_layout(machines, devices, per_row, linked, opened, order)
    if lay is None:
        return ""
    esc = markupsafe.escape
    allhosts = " ".join(b["name"] for b in lay["boxes"] if b["kind"] != "linked")
    allnets = " ".join(n["name"] for n in nets)
    shares = {n["name"]: n["reach"] for n in nets}
    out = []
    for z in lay["zones"]:          # a site's frame steps back with its machines, as everything does
        out.append('<g class="x" data-k="zone" data-h="%s" data-n="%s"><rect class="zone%s" x="%d" y="%d" width="%d" height="%d" '
                   'rx="14"/><text class="zl" x="%d" y="%d">%s</text></g>'
                   % (esc(" ".join(z.get("hosts") or [])), esc(" ".join(z.get("nets") or [])),
                      " away" if z["away"] else " fz" if z.get("partner") else "", z["x"], z["y"], z["w"], z["h"], z.get("lx") or z["x"] + 14,
                      z["y"] + 18, esc(z["label"])))
    for ln in lay["lines"]:
        d = " ".join(p[0] + " ".join("%.1f" % v for v in p[1:]) for p in ln["d"])
        cls = ln["kind"] + ("" if ln["up"] is None else " up" if ln["up"] else " off")
        out.append('<path class="x %s" data-h="%s" data-n="%s" d="%s"/>' % (cls, esc(" ".join(ln["hosts"])), esc(" ".join(ln["nets"])), d))
    for b in lay["boxes"]:
        kind = b["kind"]
        cls = {"master": "m", "standby": "sb", "linked": "ln", "partner": "pt"}.get(kind, "")
        href, name = esc(picture_goes(b)), b.get("title") or b["name"]
        if b.get("opens") == "":            # (the site whose machines stand beside: a click closes it)
            cls = "m"
        cy = b["y"] + b["h"] // 2
        dot = ('<circle class="ring %s" cx="%d" cy="%d" r="9"/><circle class="%s" cx="%d" cy="%d" r="5"/>'
               % (esc(b["state"]), b["x"] + 20, cy, esc(b["state"]), b["x"] + 20, cy)
               if kind not in ("linked", "partner") else '<circle class="lk" cx="%d" cy="%d" r="5"/>' % (b["x"] + 20, cy))
        if kind == "partner":
            title = "%s, in %s — opened to you: %s" % (b["name"], b["net"], b["cap"])
        elif kind == "linked":
            what = shares.get(b["name"]) or []
            title = "%s — %s. May reach here: %s" % (b["name"], b["cap"], ", ".join(what) if what else "nothing")
        else:
            title = "%s — %s%s" % (name, b["cap"], ". Reached from: " + ", ".join(b["reached"]) if b["reached"] else "")
        chips, cx = [], b["x"] + b["w"] - 8
        for net in b["reached"] if kind not in ("linked", "partner") else []:
            cw = 10 + 6 * len(net)
            cx -= cw
            chips.append('<rect class="chip" x="%d" y="%d" width="%d" height="15" rx="7.5"/><text class="chip" x="%d" y="%d">%s</text>'
                         % (cx, b["y"] - 7, cw, cx + 5, b["y"] + 4, esc(net)))
            cx -= 4
        h = allhosts if kind == "master" else " ".join(b["hosts"])
        n = b["name"] if kind == "linked" else b["net"] if kind == "partner" else allnets if kind == "master" else " ".join(b["reached"])
        out.append('<g class="x" data-k="%s" data-h="%s" data-n="%s"><a href="%s"><title>%s</title><rect %sx="%d" y="%d" width="%d" '
                   'height="%d" rx="12"/>%s<text x="%d" y="%d">%s</text><text class="c" x="%d" y="%d">%s</text>%s</a></g>'
                   % (kind, esc(h), esc(n), href, esc(title), 'class="%s" ' % cls if cls else "", b["x"], b["y"], b["w"], b["h"], dot,
                      b["x"] + 36, cy - 4, esc(name), b["x"] + 36, cy + 13, esc(b["line"]), "".join(chips)))
    return markupsafe.Markup('<svg viewBox="0 0 %d %d" style="max-width:%dpx" role="img" aria-label="Your network: the masters on top, '
                             'the machines under them, and what the linked networks may reach">%s</svg>%s'
                             % (lay["w"], lay["h"], lay["w"], "".join(out), PICTURE_JS))


# pointing at something: what belongs to it stays, everything else steps back, the sites' frames too
# (2 Dec 2026: frames never stepped back, a linked network's machines did even for the master).
# The rule is picture.related, which the app draws with; this says the same, rule for rule.
PICTURE_JS = """<script>(function(){document.querySelectorAll('.pic svg').forEach(function(s){if(s.dataset.hov)return;s.dataset.hov=1;
var xs=s.querySelectorAll('.x');function sp(e,a){return (e.getAttribute(a)||'').split(' ').filter(Boolean)}
function any(a,b){return a.some(function(v){return b.indexOf(v)>=0})}
function on(g){var k=g.getAttribute('data-k'),h=sp(g,'data-h'),n=sp(g,'data-n');s.classList.add('focus');
xs.forEach(function(o){var ok=o.getAttribute('data-k'),oh=sp(o,'data-h'),nn=sp(o,'data-n'),lk=o.classList.contains('link'),r;
if(k==='master'||ok==='master')r=true;else if(k==='linked')r=nn.indexOf(n[0])>=0;
else r=any(oh,h)||((ok==='linked'||lk)&&any(nn,n));
o.classList.toggle('hi',r)})}
function off(){s.classList.remove('focus');xs.forEach(function(o){o.classList.remove('hi')})}
s.querySelectorAll('g.x:not([data-k=zone])').forEach(function(g){g.addEventListener('mouseenter',function(){on(g)});g.addEventListener('mouseleave',off);
g.addEventListener('focusin',function(){on(g)});g.addEventListener('focusout',off)})})})()</script>"""

# a service by the first part of its name: the page in the app where its admin changes what is
# inside it (users, rooms, repositories). The module whose settings it has is health.module_of.
ADMIN_PATH = uimod.ADMIN_PATH      # a service's own admin page (kiwiserver.ui: Kiwi Server shows them too)


# the Android app that belongs to a service, where there is one (free software, on F-Droid where it
# is there): an app on the phone opens that instead of the web page. By module; later each module
# can name its own
ANDROID_APPS = {"cloud": "com.nextcloud.client", "vault": "com.x8bit.bitwarden", "immich": "app.alextran.immich",
                "xmpp": "eu.siacs.conversations", "paperless": "de.astubenbord.paperless_mobile",
                "authenticator": "", "git": "", "paste": ""}


def shared_with_us(linked, hosts, state, now, cas=None):
    """What each linked network shares with this one, in rows like this network's own services
    (health.public): [{network, domain, ca, services: [{site, label, about, ok, since, bars, uptime, ms,
    android}]}], one per network of `linked` (list --porcelain's). The names are what its DNS tells the
    masters for this network's mesh (their facts' `opened`, docs/design/federation.md); only a service
    (cloud.papaya), not a whole machine or a port, under its domain as this network reaches it. Whether it
    works only where this network's checks know it (`state`), else None. `cas`: control.partner_cas():
    a CA only where this network's devices may import it."""
    from . import federation as fedmod
    said = {}
    for x in hosts or []:
        for name, names in ((x.get("facts") or {}).get("opened") or {}).items():
            if names is not None:           # None: it did not say
                said.setdefault(name, names)
    known = {s.get("site"): s for s in (state or {}).get("services") or []}
    out = []
    for n in linked or []:
        dom, rows = str(n.get("domain") or ""), {}
        for e in said.get(n["name"]) or []:
            e = str(e).strip().lower()
            if not dom or "." not in e or not all(fedmod.LABEL.fullmatch(p) for p in e.split(".")):
                continue                    # a whole machine, a port, or not a name: nothing to open
            site = "%s.%s" % (e, dom)
            bars, uptime = healthmod.history(state or {}, site, now)
            s = known.get(site) or {}
            rows[site] = {"site": site, "label": healthmod.label(site), "about": healthmod.about(site), "ok": s.get("ok"),
                          "since": s.get("since"), "bars": bars, "uptime": uptime,
                          "ms": next((b["ms"] for b in reversed(bars) if b["ms"] is not None), None),
                          "android": ANDROID_APPS.get(healthmod.module_of(e), "")}
        out.append({"network": n["name"], "domain": dom, "ca": ((cas or {}).get(n["name"]) or {}).get("pem") or None,
                    "services": sorted(rows.values(), key=lambda r: (r["label"], r["site"]))})
    return out


def ca_mark(pem):
    """The CA's mark: the first 32 hex digits of its certificate's SHA-256, as a controller invite ends with
    (util.ca_mark). A person compares it with what an app shows before trusting that app's network.
    In the registry (`ca_mark`) it is only a check that the network still names the CA a phone took: the
    registry comes over a connection checked against that CA already. So a reader may take the 8 digits an
    older control node gives there; a controller invite's mark may never be that short (controlsync.join)."""
    return util.ca_mark(pem)


def tiles(machines):
    out = []
    for m in machines:
        for site in m["sites"]:
            first = site.split(".", 1)[0]
            out.append({"site": site, "label": healthmod.label(site), "machine": m["name"],
                        "module": healthmod.module_of(site), "admin": ADMIN_PATH.get(first)})
    return out


def logins_of(info, name):
    """A machine's logins as `list --porcelain` has them: every row, and no password."""
    return next((h.get("logins") or [] for h in (info or {}).get("hosts") or [] if h.get("name") == name), [])


def with_logins(tiles, info):
    """The tiles, each with `login`: does its machine's Logins card have a row for that site?"""
    for t in tiles:
        t["login"] = any(urllib.parse.urlsplit(x.get("address") or "").hostname == t["site"]
                         for x in logins_of(info, t["machine"]))
    return tiles


def wants_json(request):
    return request is not None and ("application/json" in (request.headers.get("accept") or "")
                                    or request.query_params.get("format") == "json")



# what the page hands ui.machine of a machine's listing, as the app hands it all of `list`'s (a key missing here is a
# field the page shows empty while the app shows it: At boot on the Overview, 25 Dec 2026)
LISTED = ("role", "standby_of", "second_of", "going_back", "standby_waits", "hostname", "modules", "phase", "site", "reported", "vpn_ip",
          "applied", "wol", "wake", "engine", "luks_kept", "luks_disk", "luks_waits", "opens", "provider", "ai", "offsite", "unbacked", "keep_ready",
          "standby", "address", "at_boot")


def in_a_thread(route):
    """An async route whose work may wait: for the network's lock while a job runs, or for a command. Its request's body is
    read here, on the page's one event loop; then the route runs whole in one of the page's threads, on an event loop of its
    own, and the page's loop goes on answering everything else (backlog 547, 26 Dec 2026: one request that waited on the loop
    held every other one, /healthz and the agents' reports too, for the two minutes of a job). Where it waits for the lock
    it waits in line (control.Gate.WAITERS). tests/test_control_answers.py finds every route that would wait on the loop."""
    @functools.wraps(route)
    async def run(*args, **kwargs):
        request = kwargs.get("request") or next(a for a in args if isinstance(a, Request))
        if not getattr(request, "_stream_consumed", False):      # (FastAPI read its form already for its Form() fields)
            await request.body()        # (kept on the request: its form() and json() read it from there)
        return await run_in_threadpool(lambda: asyncio.run(route(*args, **kwargs)))
    return run


class BackupFiles(Response):
    """Files out of a backup (openbackup.Download) on their way to who asked: the next piece is read once the one before is taken, so
    nothing piles up here. Where it breaks off, the connection ends short of the length it announced, and the browser says
    that the download failed. However it ends, what reads the backup ends too."""

    CHECK = 20              # seconds, including while a read or a send is blocked

    def __init__(self, got, headers, broke, valid):
        super().__init__(None, media_type=got.type, headers=dict(headers, **{"Content-Length": str(got.length)}))
        self.got, self.broke, self.valid = got, broke, valid
        self.close = weakref.finalize(self, self._close, got)  # also if the response is dropped before __call__

    @staticmethod
    def _close(got):
        try:
            threading.Thread(target=got.close, daemon=True).start()  # waiting for ssh can take seconds
        except RuntimeError:
            got.close()

    @classmethod
    async def wait(cls, work, left, valid=None):
        """Wait for preparation or streaming, checking the login even while no bytes move."""
        while True:
            done, _ = await asyncio.wait({work, left}, timeout=cls.CHECK if valid else None, return_when=asyncio.FIRST_COMPLETED)
            if done:
                return True
            if not await asyncio.to_thread(valid):
                return False

    async def __call__(self, scope, receive, send):
        left = asyncio.ensure_future(receive())     # (its body is read: what comes next is its end)
        sending = asyncio.create_task(self._send(send))
        try:
            if await self.wait(sending, left, self.valid) and sending.done():
                await sending
        finally:
            left.cancel()
            sending.cancel()
            self.close()
            await asyncio.gather(sending, left, return_exceptions=True)

    async def _send(self, send):
        got, sent = self.got, 0
        await send({"type": "http.response.start", "status": self.status_code, "headers": self.raw_headers})
        while sent < got.length:
            piece = await asyncio.to_thread(got.read)    # outside the pages' AnyIO worker pool
            sent += len(piece)
            if not piece or sent > got.length:
                await asyncio.to_thread(lambda: self.broke(got.pruned()))
                raise ConnectionError("a download from a backup broke off")
            await send({"type": "http.response.body", "body": piece, "more_body": sent < got.length})
        if not got.length:
            await send({"type": "http.response.body", "body": b""})


def make_app(control: Control):
    env = jinja2.Environment(loader=jinja2.DictLoader(TEMPLATES), autoescape=True)
    # the network's own name, colour and words on the pages for everyone (the control module's settings)
    from .facts import QUIETABLE
    env.globals.update(quietable=QUIETABLE, key_alone=uimod.KEY_ALONE)
    from . import clientagent as clientagentmod
    env.globals.update(clock_words=clientagentmod.clock_words, enrol_words=clientagentmod.enrol_words, killswitch_words=clientagentmod.killswitch_words, desk_enforce=uimod.desk_enforce)

    env.globals.update(engine_words=uimod.engine_words, uimod=uimod)
    env.globals.update(sentence=lambda pieces: markupsafe.Markup(uihtml.said(pieces)))     # (a sentence of ui.py with its links)

    def power_ask(m, action, self_unlock=False):
        """The page's question before Reboot or Power off, in power.words' sentences: the same on every surface, true
        for this machine (its disk may wait for its LUKS password after), and without a command."""
        from . import power as powermod
        said = powermod.words(action, master=m.get("role") == "master", control="control" in (m.get("modules") or []),
                              opens=m.get("opens") or "", ssh=bool(m.get("unlock_ssh")), wake=uimod.wake_of(m),
                              rented=bool(m.get("provider")), self_unlock=self_unlock)
        return "%s %s%s? %s" % ("Reboot" if action == "restart" else "Power off", m.get("name") or "it",
                                " with self-unlock" if self_unlock else "", " ".join(said))
    env.globals.update(power_ask=power_ask, system=systems.get)

    def join_card(name, code):
        """How a person's computer joins, as the page shows it: its join code, to copy into Kiwi Agent. Never
        a command (the owner, 7 Dec 2026: "use nice looking tokens, not shell commands")."""
        page, _, key = str(code).partition("/")
        esc = markupsafe.escape
        return markupsafe.Markup(
            '<div class="card joincode"><h2 style="margin-top:0">%s: enrolment code</h2>'
            '<p>On the desktop, open <strong>Kiwi Agent</strong> and enrol it with this code.</p>'
            '<p class="jc"><span class="muted">%s/</span><br><b>%s</b><span id="jc" hidden>%s</span></p>'
            '<p><button type="button" class="primary" onclick="navigator.clipboard.writeText(document.getElementById(\'jc\')'
            '.textContent);this.textContent=\'Copied\'">Copy</button></p>'
            '<p class="muted small">It works once, within a day. Whoever uses it makes their computer this desktop: '
            'do not send it around.</p></div>' % (esc(name), esc(page), esc(key), esc(code)))
    env.globals.update(join_card=join_card)

    def invite_card(name, link):
        """The invite a computer that may manage the network joins with, as the page shows it: the link to paste
        into Kiwi Server there, and the same as a picture."""
        esc = markupsafe.escape
        svg = control.qr_svg(link)
        return markupsafe.Markup(
            '<div class="card"><h2 style="margin-top:0">%s: controller invite</h2>'
            '<p>In the <strong>Kiwi Server app</strong> on %s: <em>Join as controller</em>, and paste this controller invite, once its VPN is on.</p>'
            '<pre id="inv">%s</pre>%s<p><button type="button" class="primary" onclick="navigator.clipboard.writeText('
            'document.getElementById(\'inv\').textContent);this.textContent=\'Copied\'">Copy controller invite</button></p>'
            '<p class="muted small">It works once, for fifteen minutes, and lets %s manage the network. A new one: '
            '<a href="/controllers">Controllers, Add controller</a>.</p></div>'
            % (esc(name), esc(name), esc(link), ('<div class="qr">%s</div>' % svg) if svg else "", esc(name)))
    env.globals.update(invite_card=invite_card, aw=addone)

    def info(text):
        """An info mark beside a term: what it means, on hover or a tap, so the term itself stays the real one
        (the owner, 7 Dec 2026: "a notice what it means, an info symbol")."""
        t = markupsafe.escape(text)
        return markupsafe.Markup('<span class="info" tabindex="0" role="note" aria-label="%s" data-tip="%s">i</span>' % (t, t))
    env.globals.update(info=info, places_by=machtable.places_by, VPN_OPEN_INFO=machtable.VPN_OPEN_INFO)
    # the + in the corner: what to add, and where each entry leads (the flow that was there already)
    env.globals.update(controller_words=areasmod.controller_words)
    env.globals.update(main_menu=uimod.main_menu("page"), face=lambda name: markupsafe.Markup(uihtml.face(name)), runbook_rest=uimod.runbook_rest, adw_look=lambda: os.environ.get("KIWI_UI") != "classic")
    env.globals.update(add_menu=areasmod.ADD, add_section=areasmod.ADD_SECTION, add_app=areasmod.ADD_APP, machine_menu={k: (n, ln) for k, n, ln, _s in areasmod.MACHINE_MENU},
                       machine_more={k: (n, ln) for k, n, ln, _s, _e in areasmod.MACHINE_SUBMENUS},
                       add_links={"phone": "/add?kind=phone", "pc": "/add?kind=pc", "node": "/machines/add?kind=home",
                                  "board": "/machines/add?kind=board", "master": "/machines/add?kind=rented",
                                  "router": "/machines/add?kind=router", "account": "/accounts/new",
                                  "link": "/federation#link", "controller": "/controllers#add"})

    def parts(names):
        """A machine's parts as the Machines table shows them: a chip each with the module's name
        (what runs), its title only when pointed at; the titles belong to Settings (2 Dec 2026)."""
        try:
            titles = {m["name"]: m.get("title") for m in (control.schema() or {}).get("modules") or []}
        except (KiwiError, OSError, ValueError, KeyError):
            titles = {}
        esc = markupsafe.escape
        chips = "".join('<span class="part"%s>%s</span>' % (' title="%s"' % esc(titles[n]) if titles.get(n) else "", esc(n))
                        for n in names or [])
        return markupsafe.Markup('<span class="pcs">%s</span>' % chips) if chips else ""
    env.filters["parts"] = parts

    def ptitle(name):
        """A part by its title, as plain words: "Passwords (Vaultwarden)" for vault."""
        try:
            return next((m.get("title") or name for m in (control.schema() or {}).get("modules") or [] if m["name"] == name), name)
        except (KiwiError, OSError, ValueError, KeyError):
            return name
    env.globals.update(ptitle=ptitle)

    env.filters["slug"] = machtable.slug
    env.filters["day_time"] = lambda t: util.at(t, "%d %b %Y %H:%M")
    env.globals.update(toggled=machtable.toggled, stword=lambda k: machtable.WORDS.get(k, k), level=lambda k: machtable.LEVEL.get(k, "plain"),
                       deskword=lambda w: machtable.DESKTOP_WORDS.get(w, w))
    env.globals.update(brand_name=os.environ.get("KIWI_BRAND", ""), brand_accent=re.sub(r"[^#0-9a-fA-F]", "", os.environ.get("KIWI_ACCENT", ""))[:7],
                       about_text=os.environ.get("KIWI_ABOUT", ""), contact=os.environ.get("KIWI_CONTACT", ""))
    env.globals.update(version=VERSION, ago=ago, age=age, hint=hint, words=lambda s: WORDS.get(s, s),
                       kind=lambda r, standby_of="": ("Standby master of %s" % standby_of) if standby_of else KIND.get(r, r), verb=lambda a: VERB.get(a, a), jobword=lambda s: JOBWORD.get(s, s),
                       to_text=formmod.to_text, icon=icon, size=size, navitems=NAV, yesno=lambda v: "" if v is None else "yes" if v else "no")
    env.globals.update(switch_names=uimod.switch_names, not_fetched_words=uimod.not_fetched_words, hhmm=hhmm, said_at=timeline.said_at, checked_line=checked_line, place_name=place_name)

    # ---- roles (may.py; docs/design/controllers.md, Roles): one gate before every route. It only ever refuses: who is
    # not logged in gets each route's own answer, as before. -------------------------------------------------------------
    class Refused(Exception):
        """A request whose role may not do what it asks: 403 (`refused`). `word`: of may.MAY; `role`: the one it has."""
        def __init__(self, word, role):
            super().__init__(word)
            self.word, self.role = word, role

    def asking(request):
        """Who asks, by every way the request is logged in: [(who, a controller?)]. The page's login (never from a
        controller LAN, as `user`), a controller's token."""
        out = []
        if not getattr(request.state, "lan_only", False):
            out.append((control.session(request.cookies.get(COOKIE)), False))
        if "authorization" in request.headers:
            out.append((bearer(request), True))
        return [(who, c) for who, c in out if who]

    def role(request, kept=False):
        """The role of who asks ("": none); None when nobody is logged in. Logged in two ways: the lesser role. `kept`: an
        admin's as last read, however long ago (may.KEPT)."""
        who = asking(request)
        return maymod.least_of(control.role_of(w, controller=c, kept=kept) for w, c in who) if who else None

    def allowed(request, word):
        """May who asks do `word` (of may.MAY)? Nobody logged in: yes, the route says so itself."""
        r = role(request)
        return r is None or maymod.allows(r, word)

    def need(request, word, kept=False):
        """Refuses a request whose role may not do `word`: for what a route's rule leaves to the route (a job by its
        action, a secret shown only when asked for)."""
        r = role(request, kept)
        if r is not None and not maymod.allows(r, word):
            raise Refused(word, r)

    class Frozen(Exception):
        """A change that is refused while a credential reset is under way (may.frozen)."""

    def need_job(request, action, at=""):
        """Refuses the start of a job its role may not start (may.JOBS). An action that is none: the route says so."""
        word = maymod.job_needs(action, at)
        if word:
            need(request, word)
            if word in maymod.FROZEN and control.cred_reset().waits():
                raise Frozen()

    @functools.lru_cache(maxsize=4096)
    def route_of(method, path):
        """(the route's path as declared, its path parameters) of what `method` `path` reaches; ("", {}) for none."""
        if path.startswith("/api/v1/") and path[8:].split("/", 1)[0] not in V1_OWN:
            path = "/api/" + path[8:]
        for route in app.routes:
            m, child = route.matches({"type": "http", "method": method, "path": path, "headers": [], "root_path": ""})
            if m == Match.FULL:
                return getattr(route, "path", ""), dict(child.get("path_params") or {})
        return "", {}

    def lacks(who, method, url, fields=None):
        """The word of may.MAY the role `who` lacks for a link or a form of a page, by the gate's own tables; "" when it may."""
        if who is None or who == "admin":
            return ""
        url, _h, mark = str(url or "").partition("#")
        path, _q, query = url.partition("?")
        if not path.startswith("/") or path.startswith("//"):
            if path or mark not in maymod.MARKS:        # (another site, a file in the link itself)
                return ""
        declared, params = route_of(method, path) if path else ("", {})
        if path and not declared:
            return ""
        job = (control.job(params["jid"]) or {}).get("action") if "jid" in params else ""
        word = maymod.takes(method, declared, params, fields, dict(urllib.parse.parse_qsl(query)), mark, job) if path \
            else maymod.MARKS[mark]
        return "" if not word or maymod.allows(who, word) else word

    def own(request, path):
        """Is this what a controller may do with its own phone (may.OWN), asked by that controller and nobody else?"""
        who = asking(request)
        return (request.method, path) in maymod.OWN and len(who) == 1 and who[0][1] \
            and control.may_own(who[0][0], request.method, path, str(request.path_params.get("name") or "").strip().lower())

    def may_watch(who):
        """May the controller of a watch token ask at all (GET /api/watch)? One that waits for its person hears of itself only."""
        return maymod.allows(control.role_of(who, controller=True, watch=True), "read") or control.may_own(who, "GET", "/api/watch")

    # Retired entry points, including older controllers. In particular, a password sent to
    # store/open must never be treated as a failed device key, even before the role check.
    password_posts = {"/login", "/unlock-page", "/recover", "/controllers/password", "/controllers/password-mode",
                      "/api/controllers/password", "/api/control/password", "/api/recover", "/api/credential-reset/finish",
                      "/api/store/recovery", "/api/store/move", "/api/store/rekey"}

    async def password_route(request):
        path = request.scope["path"]
        if path in password_posts or re.fullmatch(r"/join/[^/]+/password", path) or (path == "/api/credential-reset" and request.query_params.get("what") == "finish"):
            return True
        if path in ("/controllers/recovery", "/controllers/move", "/controllers/recovery-key", "/controllers/move-key",
                    "/login/recovery", "/login/who", "/login/finish", "/api/store/open"):
            if path == "/api/store/open" or request.headers.get("content-type", "").startswith("application/json"):
                body = await api_body(request)
                if body is not None:
                    return "password" in body
            return "password" in await request.form()
        return False

    async def gate(request: Request):
        if request.method == "POST" and await password_route(request) and control.network_mode() == "accounts":
            raise HTTPException(404, storeopen.NO_PASSWORD)
        route = request.scope.get("route")
        rule = maymod.route_rule(request.method, getattr(route, "path", ""), request.path_params)
        if rule in (maymod.OPEN, maymod.SELF, maymod.JOB, maymod.ORDER):    # (a job, an order: the route, by what is asked)
            return
        if getattr(route, "path", "") == "/api/store/open":
            if bearer(request) and control.network_mode() == "password" and request.method == "POST":
                return
            if not allowed(request, rule):
                control._failed(address(request))
        if rule == maymod.WATCH:            # its watch token is no login: the controller it belongs to may read
            auth = request.headers.get("authorization") or ""
            who = control.watch_of(auth[7:]) if auth.startswith("Bearer ") else None
            if who and not may_watch(who) and not control.cred_reset().odd(who):        # (that one is for every controller)
                raise Refused("read", control.role_of(who, controller=True, watch=True))
            return
        if maymod.frozen(request.method, getattr(route, "path", ""), request.path_params) and control.cred_reset().waits() and asking(request):
            need(request, rule)
            raise Frozen()
        if not allowed(request, rule or maymod.WORDS[-1]) and own(request, getattr(route, "path", "")):
            return
        # (a route without a rule, which tests/test_may.py fails for: an admin's)
        need(request, rule or maymod.WORDS[-1], getattr(route, "path", "") in maymod.KEPT)

    @contextlib.asynccontextmanager
    async def lifespan(app):
        try:
            yield
        finally:
            if not getattr(control, "public_only", False):
                control.stop_downloads()    # before uvicorn raises the stop signal again

    # (openapi_url: the list of every route was served without a login, and outside the gate)
    app = FastAPI(title="Kiwi control node", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None,
                  dependencies=[Depends(gate)], lifespan=lifespan)

    @app.exception_handler(storeopen.Damaged)
    async def damaged(request: Request, exc):
        if request.url.path.startswith("/api/") or wants_json(request) or "authorization" in request.headers:
            return JSONResponse({"error": str(exc)}, status_code=503, headers={"Cache-Control": "no-store"})
        return await run_in_threadpool(login_view, request, damage=[exc.file])

    @app.exception_handler(Refused)
    async def refused(request: Request, exc):
        """403 {"error": "role", "needs": the least role that may}: Kiwi and Kiwi Server tell it from an ended login by
        that (a bare 403 or 401 is one). A browser gets the same as a page."""
        needs = maymod.needs(exc.word)
        if wants_json(request) or request.url.path.startswith("/api/") or "authorization" in request.headers:
            if not exc.role and control.locked():       # (nobody's role can be read then. A stranger never gets here: Refused is for a login)
                return JSONResponse({"error": util.STORE_CLOSED, "closed": True}, status_code=409, headers={"Cache-Control": "no-store"})
            return JSONResponse({"error": "role", "needs": needs}, status_code=403, headers={"Cache-Control": "no-store"})
        try:
            r = await run_in_threadpool(shared_place, request, "/", uimod.refused_place(needs, exc.role))
        except (KiwiError, OSError, ValueError):
            r = PlainTextResponse("Needs the role %s.\n" % needs)
        r.status_code = 403
        return r

    @app.exception_handler(Frozen)
    async def frozen(request: Request, exc):
        """423 {"error", "reset": true}: a credential reset is under way (GET /api/credential-reset), and one click stops it."""
        if wants_json(request) or request.url.path.startswith("/api/") or "authorization" in request.headers:
            return JSONResponse({"error": credreset.FROZEN, "reset": True}, status_code=423, headers={"Cache-Control": "no-store"})
        return await run_in_threadpool(went, request, "/", error=credreset.FROZEN)

    @app.exception_handler(DeviceError)
    @app.exception_handler(util.Unsaved)
    async def not_done(request: Request, exc):
        """A change that Control's lock refused before it began, or that was not saved at its end, where the route did not answer
        it: never a page or an answer that says it is done. Any other error stays the server's own (what it says is for nobody
        who has not logged in)."""
        if wants_json(request) or request.url.path.startswith("/api/") or "authorization" in request.headers:
            return JSONResponse({"error": str(exc)}, status_code=409, headers={"Cache-Control": "no-store"})
        if request.method in ("GET", "HEAD"):
            return PlainTextResponse("kiwi-server: %s\n" % exc, status_code=503)
        return await run_in_threadpool(went, request, "/", error=str(exc))

    @app.exception_handler(ClientDisconnect)
    async def hung_up(request: Request, exc):
        """The asker hung up before its request was read whole (an agent whose report waited too long): one line each in
        the log, never a traceback (backlog 544 h). Nobody reads the answer. The path as a line of printable characters:
        it is the asker's, and no login was asked for."""
        path = "".join(ch if ch.isprintable() else "?" for ch in request.url.path[:80])
        util.warn("control: %s %s: the asker hung up before its request was read" % (request.method, path))
        return Response(status_code=400)

    @app.exception_handler(util.Busy)
    async def busy(request: Request, exc):
        """503 at once: Gate.WAITERS requests of the page's wait for the control node's lock already (a job runs). This one is
        not held too, so that the page's threads stay there for /healthz, the agents' reports and the reads (backlog 547)."""
        head = {"Retry-After": "5", "Cache-Control": "no-store"}
        if wants_json(request) or request.url.path.startswith("/api/") or "authorization" in request.headers:
            return JSONResponse({"error": util.Busy.TEXT, "busy": True}, status_code=503, headers=head)
        return PlainTextResponse(util.Busy.TEXT + "\n", status_code=503, headers=head)

    from . import bodylimit, machineagent
    # what a request may carry, where it is not bodylimit.DEFAULT (1 MiB)
    BODY_LIMITS = [("/setup/restore", None), ("/api/setup/restore", None),                    # counts for itself (upload)
                   ("/api/report", machineagent.LIMIT), ("/api/machines/report", machineagent.LIMIT),
                   ("/api/client-report", clientagentmod.LIMIT), ("/api/desktops/report", clientagentmod.LIMIT),
                   ("/api/client/report", clientagentmod.LIMIT), ("/api/client/first-key", 1024),
                   ("/api/fleet", COPY_MAX), ("/api/state", COPY_MAX),      # a controller's, read once its token is checked
                   ("/scim/", 2 << 20), ("/accounts/import", 4 << 20)]      # (each says in its own words what is too much)
    app.add_middleware(bodylimit.BodyLimit, limits=BODY_LIMITS)
    PASSIVE = ("/page-lock", "/play/", "/setup/hoster/", "/machines/hoster/", "/static/", "/favicon", "/api/v1/events")
    V1_OWN = ("state", "ack", "events")      # /api/v1/ routes with no older name

    @app.middleware("http")
    async def asks(request: Request, call_next):
        """What this request runs in the page's threads waits for the lock in line (control.ASKS, Gate.WAITERS)."""
        ASKS.set(True)
        return await call_next(request)

    @app.middleware("http")
    async def api_v1(request: Request, call_next):
        """Every /api/NAME answers at /api/v1/NAME too (ui.md step 5): the versioned names for the
        app and the phone, without a second copy of each route."""
        path = request.scope.get("path") or ""
        if path.startswith("/api/v1/") and path[8:].split("/", 1)[0] not in V1_OWN:
            request.scope["path"] = "/api/" + path[8:]
            request.scope["raw_path"] = request.scope["path"].encode()
        return await call_next(request)

    @app.middleware("http")
    async def programs_log_in(request: Request, call_next):
        """A page without a login leads a browser to the login page (login_page). A program, whose token ended or that asks for
        JSON, gets what the API says: it cannot tell a redirect to a page from an answer."""
        response = await call_next(request)
        if response.status_code == 303 and response.headers.get("location") == "/login" and not request.url.path.startswith(("/login", "/logout")) \
                and ("authorization" in request.headers or wants_json(request)):
            return JSONResponse({"error": "log in"}, status_code=401, headers={"Cache-Control": "no-store"})
        return response

    # what a node that another one replaced goes on answering: whether it is one, a login, and a person's word that the
    # other one is gone (Control.act_again)
    STAYS_OPEN = ("/healthz", "/api/charge", "/api/charge/again", "/api/controller/hello", "/login", "/login/who", "/login/account",
                  "/login/back", "/login/recovery", "/page-lock", "/page-used", "/lock-page", "/unlock-page", "/logout", "/lock", "/controllers/act-again")

    @app.middleware("http")
    async def in_charge_only(request: Request, call_next):
        """Another machine is the control node (docs/design/control-twice.md): nothing of the network is read here by a program
        or changed by anybody, or the change would be lost. A program gets who is in charge and where (charge.refusal), an
        agent 421. Right after a start nobody knows yet whether one took over meanwhile: that is waited for."""
        path = request.url.path.replace("/api/v1/", "/api/", 1)
        # (one that shows its token is a program too, as in programs_log_in: old pages, documents and backups would be read)
        program = path.startswith(("/api/", "/scim/")) or "authorization" in request.headers or wants_json(request)
        # (a page may be read and says it; the game page's jobs are refused where they start, Control.start)
        reads = not program and (request.method in ("GET", "HEAD") or path.startswith("/play/"))
        if path in STAYS_OPEN or reads or getattr(control, "public_only", False):
            return await call_next(request)
        agent = bool(chargemod.AGENTS.fullmatch(path))
        if control.charge.over is None and not agent and await run_in_threadpool(control.looks_first):
            until = time.monotonic() + LOOK_WAIT
            while control.charge.over is None and not control._looked:
                if time.monotonic() > until:
                    return JSONResponse({"error": "starting"}, status_code=503, headers={"Retry-After": "5"})
                await asyncio.sleep(0.1)
        over = control.charge.over
        if over is None:
            # Machine reports have their own hold below. The CA is public, even while the control nodes wait.
            if agent and path not in ("/api/report", "/api/machines/report", "/api/client/ca", "/api/device/near") and control.charge.holds():
                return JSONResponse({"error": "waiting for the control node"}, status_code=503)
            return await call_next(request)
        if agent:
            return JSONResponse({"error": control.charge.holds()}, status_code=421)
        if not program:
            return RedirectResponse("/controllers", status_code=303)
        return JSONResponse(chargemod.refusal(over[1], await run_in_threadpool(control.pages), request.headers.get("host")), status_code=409)

    # networks from which a controller reaches this node when the VPN is away (control module's controller_lans; the
    # research of 13 Dec 2026, B6): the proxy lets them in, and here only a controller's token counts from there, never
    # the page's login (nginx cannot check a token). Before a token: hello, the CA, health; signed reports and pieces.
    LANS = []
    for _n in os.environ.get("KIWI_CONTROLLER_LANS", "").split():
        try:
            LANS.append(ipaddress.ip_network(_n, strict=False))
        except ValueError:
            pass
    LAN_OPEN = ("/api/controller/hello", "/api/ca", "/healthz", "/api/charge", "/api/client/ca",
                "/api/client/join/{code}", "/api/desktops/enrol/{code}", "/api/client/code/{code_id}")
    LAN_SIGNED = ("/api/report", "/api/machines/report", "/api/client-report", "/api/client/report", "/api/desktops/report",
                  "/api/agent/first-key", "/api/device/near", "/api/pieces/{kind}", "/api/bundle/{kind}", "/api/netboot/{mac}",
                  "/api/client/first-key", "/api/client/agent", "/api/client/profile", "/api/client/near")

    def from_lan(request):
        """Does this request come from a controller LAN (not the VPN, not this node)?"""
        try:
            ip = ipaddress.ip_address(util.client_address(request))
        except ValueError:
            return False
        return any(ip in n for n in LANS)

    def logged_in(r, token, secure):
        """The login's cookie, and the one that the page's script reads (pagelock.MARK): which login this browser has, until it locks."""
        r.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=secure, max_age=12 * 3600)
        state, left = control.page_state(token)
        if state == "open":
            r.set_cookie(pagelock.MARK, control.page_mark(token), samesite="strict", secure=secure, max_age=max(1, math.ceil(left)))

    def lock_of(request, back="/", script=True):
        """What the lock screen of this request's login says ({}: no login, or one that no script has to lock)."""
        tok = None if getattr(request.state, "lan_only", False) else request.cookies.get(COOKIE)
        who, _login = control.page_login(tok)
        state, left = control.page_state(tok)
        if not who or (script and state != "open"):
            return {}
        named = who.startswith("account:")
        account = named or control.network_mode() == "accounts"
        after = control.lock_after() * 60
        used = page_use(request)
        return {"name": who[8:] if named else who, "account": account, "switch": account and not named,
                "help": account or control.account_login(), "mark": control.page_mark(tok), "back": back,
                "js": {"after": after, "left": after if used and after else math.floor(left), "used": used,
                       "csrf": control.csrf(tok)} if script else None}

    def own_place(where):
        """A place of this page to go back to, else its front page: never another site's address."""
        return where if re.fullmatch(r"/(?![/\\])[^\s\\]*", where or "") else "/"

    def closed_page(request):
        """Keep the original address. The authenticated event stream is unavailable until the store opens."""
        ways = uimod.group("Open it with", [uimod.row("Kiwi", "On your phone: Open secret store"),
                                            uimod.row("Kiwi Server", "On your computer: Open secret store")],
                           info="After a restart or Close, an admin's own phone or computer opens the store. No automation until then.")
        r = page("closed.html", keys_wait=control.OPENING_DUE if control._opening_due() else "", parts=uihtml.draw([ways], PageCtx(request, {"machines": []})),
                 domain=(control.fleet_info() or {}).get("domain"), resume=request.url.path not in ("/setup", "/recover") and not request.url.path.startswith("/login"))
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.middleware("http")
    async def page_lock(request: Request, call_next):
        """423 for everything a locked login asks (pagelock.py), but what anybody gets without a login: the lock screen, unlocking,
        logging in and out are among it. A controller's token beside the cookie is no login of the page: its request goes on."""
        path = request.url.path
        if request.method == "GET" and not path.startswith(("/api/", "/scim/", "/play/", "/static/")) and not wants_json(request) \
                and "authorization" not in request.headers and path not in ("/healthz", "/page-lock", "/login/recovery") and control.locked():
            route, params = route_of("GET", path)
            if path in ("/login", "/login/help", "/login/back", "/login/account", "/recover", "/setup") or \
                    (route and maymod.route_rule("GET", route, params) != maymod.OPEN):
                try:
                    if control.network_mode() == "accounts":
                        return await run_in_threadpool(closed_page, request)
                except storeopen.Damaged as e:
                    return await damaged(request, e)
        tok = request.cookies.get(COOKIE)
        if not tok or getattr(request.state, "lan_only", False) or control.page_state(tok)[0] != "locked" \
                or ("authorization" in request.headers and bearer(request)):
            return await call_next(request)
        path, params = route_of(request.method, request.url.path)
        if path and maymod.route_rule(request.method, path, params) == maymod.OPEN or path == "/logout":
            return await call_next(request)
        head = {pagelock.HEAD: "1", "Cache-Control": "no-store"}
        if wants_json(request) or request.url.path.startswith("/api/") or request.headers.get("sec-fetch-mode", "navigate") != "navigate":
            return JSONResponse({"error": "locked"}, status_code=423, headers=head)
        came_from = urllib.parse.urlsplit(request.headers.get("referer") or "")
        at = urllib.parse.urlsplit(str(request.url)) if request.method in ("GET", "HEAD") else came_from
        back = at.path + ("?" + at.query if at.query else "") if at.netloc == request.headers.get("host") else "/"
        return await run_in_threadpool(locked_page, request, own_place(back))

    def locked_page(request, back="/", error=""):
        r = page("locked.html", request, lock=lock_of(request, back, script=False), error=error)
        r.status_code = 423
        r.headers.update({pagelock.HEAD: "1", "Cache-Control": "no-store"})
        return marked_locked(request, r)

    def marked_locked(request, r):
        r.set_cookie(pagelock.MARK, "locked", samesite="strict", secure=request.url.scheme == "https", max_age=12 * 3600)
        return r

    @app.middleware("http")
    async def lan_token_only(request: Request, call_next):
        if LANS and from_lan(request):
            request.state.lan_only = True
            path, _ = route_of(request.method, request.url.path)
            auth = request.headers.get("authorization") or ""
            # These have a proof of their own. In particular /api/client/invite, unlike the desktop's own requests,
            # needs a login. Leave the directory and the watch to their own token checks.
            independent = path in ("/scim/v2", "/scim/v2/{rest:path}") or (path == "/api/watch" and request.method == "GET")
            token = auth.startswith("Bearer ")
            if not independent and not (path in LAN_SIGNED and "x-kiwi-sign" in request.headers) and not bearer(request):
                # (an open route answers an old token as it answers none: the login itself, controller/hello, is one)
                if token and path == "/api/store/open":
                    try:
                        if control.network_mode() == "accounts":
                            if request.method == "POST":
                                # The route counts a failed device key, after rejecting old password submissions.
                                return await call_next(request)
                            control._failed(address(request))
                        else:
                            return JSONResponse({"error": "who?"}, status_code=401)
                    except storeopen.Damaged as e:       # outside the route exception handlers
                        return await damaged(request, e)
                if token and path and path not in LAN_OPEN and path != "/recover" and not path.startswith(("/login", "/setup", "/api/setup")):
                    return JSONResponse({"error": "who?"}, status_code=401)
                if path not in LAN_OPEN and path not in LAN_SIGNED:
                    return JSONResponse({"error": "from this network, a controller's token only"}, status_code=403)
        return await call_next(request)

    # These API changes take the page's login too. The others ask for their own token or proof.
    PAGE_WRITES = ("/api/controllers/accounts", "/api/controllers/waiting/{name}", "/api/controllers/joined/{name}", "/api/controllers/stopped/{person}",
                   "/api/emergency-logins/{ident}/{what}", "/api/jobs/{jid}/stop", "/api/jobs/{jid}/again", "/api/client/invite", "/api/credential-reset", "/api/credential-reset/{what}", "/api/unlock/group")

    @app.middleware("http")
    async def own_pages_only(request: Request, call_next):
        """A change over /api with the page's login comes from the page itself. The cookie is SameSite=Strict, and for a
        browser another app under this machine's name is the same site: its page could have sent one along."""
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.url.path.startswith("/api/") \
                and COOKIE in request.cookies and not (LANS and from_lan(request)) and not ("authorization" in request.headers and bearer(request)):
            site = request.headers.get("sec-fetch-site")
            origin = (request.headers.get("origin") or "").lower()
            # Names only: behind nginx neither the scheme nor the port of this page is known here (Host $host). Another
            # port of the same name is `same-site` to the browser.
            try:
                came = urllib.parse.urlsplit(origin).hostname if origin != "null" else None
                here = urllib.parse.urlsplit("//" + (request.headers.get("host") or "")).hostname
            except ValueError:              # "http://[" is no page of ours
                return JSONResponse({"error": "from this page only"}, status_code=403)
            # Under no-referrer the browser may say "null". It can still name the page by Fetch Metadata, or
            # send the same mark as its forms. A different app can be on the very same machine at another port.
            marked = request.headers.get("x-kiwi-csrf") or ""
            own = site == "same-origin" or (marked and util.same_mark(marked, control.csrf(request.cookies[COOKIE])))
            unknown = origin in ("", "null")
            if site in ("cross-site", "same-site") or (came and here and came != here) \
                    or (unknown and not own and route_of(request.method, request.url.path)[0] in PAGE_WRITES):
                return JSONResponse({"error": "from this page only"}, status_code=403)
        return await call_next(request)

    @app.exception_handler(413)
    async def too_big(request: Request, exc):
        return JSONResponse({"error": "too big"}, status_code=413)

    def page_use(request):
        if "authorization" in request.headers:
            return False
        if request.method == "GET":
            if "auto" in request.query_params or request.url.path.startswith(PASSIVE):
                return False
            mode = request.headers.get("sec-fetch-mode")
            if mode is not None:
                return mode == "navigate"
            return "text/html" in request.headers.get("accept", "").lower() and not wants_json(request)
        route = getattr(request.scope.get("route"), "path", "")
        return request.method not in ("HEAD", "OPTIONS") and (getattr(request.state, "posted", False) or route in PAGE_WRITES)

    @app.middleware("http")
    async def keep_session(request: Request, call_next):
        """A page used: the time of the login's last use moves on (Control.refresh). The page's own reloads
        (?auto=1) and polls do not count, or a tab left open would never end its login. And at which of the page's names a
        controller asks is noted: a former one is served as long as somebody uses it (names.py)."""
        response = await call_next(request)
        if getattr(request.state, "secret_shown", False):
            response.headers["Cache-Control"] = "no-store"
        if getattr(request.state, "controller", None):
            await run_in_threadpool(control.save_controller_logins)
            await run_in_threadpool(control.client_at, request.state.controller, request.headers.get("host"), who="controller_at")
        tok = request.cookies.get(COOKIE)
        if tok and not getattr(request.state, "lan_only", False) and page_use(request) \
                and COOKIE not in (response.headers.get("set-cookie") or ""):
            new = control.refresh(tok)
            if new and new != tok:
                secure = request.url.scheme == "https"
                logged_in(response, new, secure)
        return response

    answers = {}            # token -> what an action answered, for the page it leads to: {until, who, say, error, …}

    def went(request, where, say="", error="", status=400, who="", drawn=False, **more):
        """Back to a page after an action, with its answer at that page's top: `say`, what was done, or `error`, why it was
        not (the owner, 19 Dec 2026: "we need feedback when we did something"). Every form's way back goes through here
        (tests/test_page_answers.py). The words stay here under a token in the address (?answer=): a link that carried them
        would let anyone put a sentence of their own on this page. They are for the login or controller that sent the form
        (`who`: the one a new login is for), and for the first page asked with the token (came). A controller goes the same
        way: the place at Location has them as `said`; when nothing was done it gets why at once, as {error}. `drawn`: the page has a row of
        its own for it, so only a controller gets the words. `more`: what the page itself makes of it."""
        say, error = plain(say)[:400], why(error)[:400]
        if error and not say and wants_json(request):
            return JSONResponse({"error": error}, status_code=status)
        now = time.time()
        for k in [k for k, a in list(answers.items()) if a["until"] < now]:
            answers.pop(k, None)
        while len(answers) >= 200:
            answers.pop(next(iter(answers)), None)
        token = pysecrets.token_urlsafe(9)
        answers[token] = dict(more, until=now + 300, who=who or asks(request), say=say if wants_json(request) or not drawn else "", error=error)
        path, mark, anchor = where.partition("#")
        return RedirectResponse(path + ("&" if "?" in path else "?") + "answer=" + token + mark + anchor, status_code=303)

    def asks(request):
        """Whose request this is, for an answer nobody else gets: the page's login or the controller, and the person at it."""
        name = user(request)
        return (name, SAID_PERSON.get()) if name else None

    def why(error):
        """Why an action was not done, as a sentence: a capital first, but where it starts with a name (papaya, anna-phone)."""
        text = plain(error)
        first = text.split(" ", 1)[0].strip(":,")
        names = {h.get("name") for h in ((control.fleet_info() or {}).get("hosts") or [])} | set(control.devices()) if HOST.match(first) else ()
        return text if first in names else uimod.capital(text)

    def came(request):
        """The answer this page was reached with (went), {} for none, and for anybody but the one it is for: said once, and
        kept by the page's own reloads (?auto=1) for a minute. A controller's place has it once."""
        if request is None or request.method != "GET" or "answer" not in request.query_params:
            return {}
        if not hasattr(request.state, "answer"):
            token, now = request.query_params["answer"], time.time()
            a = answers.get(token) or {}
            if a and a["who"] != asks(request):
                a = {}
            elif a and wants_json(request):
                answers.pop(token, None)
            elif a and (a["until"] < now or a.get("shown") and "auto" not in request.query_params):
                answers.pop(token, None)
                a = {}
            elif a and not a.get("shown"):
                a.update(shown=True, until=now + 60)
            request.state.answer = a
        return request.state.answer

    def page(template, request=None, nav=None, **kw):
        """A page, or its place as JSON for a controller. After an action: `say`, what was done, one plain sentence, or
        `error`, why it was not; both sides show them at the top (Kiwi as `said` and `error`). `said` is the page's own card
        beside them, HTML, and never goes to a controller: a code to show once goes there as `shown_once` (kw_once)."""
        a = came(request)
        if a and (template == "ui.html" or wants_json(request)):
            kw["say"], kw["error"] = kw.get("say") or a["say"], kw.get("error") or a["error"]
        elif a:                         # (any other page: its frame says it)
            kw["answer"] = a
        if kw.get("error") and "place" in kw:
            kw["error"] = why(kw["error"])
        if wants_json(request):
            return place_json(template, request, kw)
        # tok: the hidden field every form of a logged-in page carries (see posted())
        tok = ""
        if request is not None:
            tok = markupsafe.Markup('<input type="hidden" name="csrf" value="%s">'
                                    % control.csrf(request.cookies.get(COOKIE)))
        if template in ("controllers.html", "ctl-lost.html", "backups.html"):
            kw["accounts_mode"] = control.network_mode() == "accounts"
        kw.setdefault("alone", alone())
        if request is not None and "lock" not in kw:
            kw["lock"] = lock_of(request)
        kw["zone"] = getattr(util.zone(), "key", "")        # (for the times the page's script says)
        if template == "login.html":            # (nobody is logged in: that there is one, not who asked)
            kw["reset"] = control.cred_reset().waits()
        if kw.get("live"):
            kw["mark"] = control.changes()
        # where the header bar's Check now comes back to: this page, or its area after a form was sent
        kw.setdefault("here", here(request, nav))
        # the bar of a running job, on every page of the frame but the job's own (521 A)
        if nav and not kw.get("open_frame") and template != "job.html" and request is not None and user(request):
            kw["jobbar"] = markupsafe.Markup(uihtml.bar(applying_now()))
        frame =({"counts": {}, "total": 0, "domain": ""} if kw.get("open_frame") else shell_state(request)) if nav else None
        # what the role of who looks may not do is not offered: the areas, the + menu, then every form and link (lacks)
        who = role(request) if request is not None and nav else None
        limited = who is not None and who != "admin"
        if limited:
            kw["navitems"] = [x for x in NAV if not lacks(who, "GET", x[0])]
            if lacks(who, "GET", "/add"):
                kw["add_menu"] = ()
            if frame.get("side"):
                frame["side"] = dict(frame["side"], areas=[a for a in frame["side"]["areas"]
                                                           if not lacks(who, "GET", "/" if a[0] == "home" else "/" + a[0])])
        # a page with a private key, a recovery key, an invite or a join code in it is kept by no browser and no proxy
        secret = any(kw.get(k) for k in ("config", "invite", "invite_qr", "join", "made", "cert", "signed", "key", "luks_password", "recovery", "shown"))
        place = kw.get("place") or {}
        secret = secret or place.get("shown_once") or any(
            p.get("once") or any(r.get("password") for r in p.get("rows", [])) for p in place.get("parts", []))
        if 'data-list="' in str(kw.get("body") or ""):
            kw["body"] += markupsafe.Markup(uihtml.LIST_JS)
        text = env.get_template(template).render(tok=tok, nav=nav, shell=frame, **kw)
        if limited:
            text = uihtml.only(text, lambda method, url, fields: not lacks(who, method, url, fields))
        return HTMLResponse(text,
                            headers={"Cache-Control": "no-store"} if secret else None)

    # where each slot's data is for a controller (the page fills them from its own templates)
    SLOT_DATA = {"notices": ["/api/status", "/api/machines"], "next": ["/api/steps"], "next-step": ["/api/steps?machine={host}"],
                 "picture": ["/api/home"], "logins": ["/api/hosts/{host}/logins"], "said": [],
                 "hoster": ["/api/machines/add"], "details": ["/api/machines/{host}"], "extras": [], "sshca-sign": ["/api/sshca"],
                 "documents": ["/settings/documents.zip?lang=de", "/settings/documents.zip?lang=en"]}

    def place_json(template, request, kw):
        """A place of kiwiserver.ui as data, for a controller that draws it in its own widgets (Kiwi): the same place the
        page draws, without what is Kiwi Server's alone; a slot names the API with its data. 406 for a page that is no
        place (a form of its own, a file)."""
        place = kw.get("place")
        once = list((place or {}).get("shown_once") or []) if isinstance(place, dict) else []
        once += kw_once(kw)
        if not isinstance(place, dict):
            if once:                    # (a form's answer that is no place, e.g. a device's configuration: only the code)
                return JSONResponse({"place": None, "said": plain(kw.get("say")), "here": here(request, None), "acts": {}, "shown_once": once},
                                    headers={"Cache-Control": "no-store"})
            return JSONResponse({"error": "this page is no place of kiwiserver.ui", "page": template, "said": plain(kw.get("say"))},
                                status_code=406)
        place = {k: v for k, v in place.items() if k != "shown_once"}
        host = (request.path_params or {}).get("name") or ""

        def slots(parts):
            out = []
            for p in parts:
                if p.get("once"):           # a code shown once: in shown_once, never in the place a controller keeps
                    continue
                if p.get("secret"):         # a secret shown on asking (a LUKS password): a button that asks for it
                    p = uimod.group(p.get("title") or "", [uimod.row("Show", buttons=[uimod.button("Show", p["secret"])])],
                                    info=p.get("info") or "")
                p = dict(p)
                if p.get("kind") == "slot":
                    p["data"] = [u.format(host=host) for u in SLOT_DATA.get(p.get("name"), [])]
                    if p["name"] == "documents":
                        p.update(info=DOCUMENTS_INFO, buttons=[uimod.button(label, url) for label, url in zip(("Deutsch", "English"), p["data"])])
                for k in ("parts", "pages", "items"):
                    if isinstance(p.get(k), list):
                        p[k] = slots(p[k])
                out.append(p)
            return out
        drawn = dict(place, parts=slots(uimod.for_side(place.get("parts") or [], ("page", "controller"))))
        where = here(request, None)
        known, act = {}, []

        def way(do):
            if not act:             # (the page's net once, and only for a place with buttons)
                act.append(page_act(page_net()[0], where, role(request), place.get("confirmed")))
            if do not in known:         # (what a backup holds: a part only the browser draws so far, backlog 604)
                known[do] = act[0](do) if not do.startswith(("backup-open:", "backup-files:", "backup-ls:", "backup-get:")) else None
            return known[do]

        def offered(x):
            """The place without the buttons and menu entries the page has no way for (Kiwi Server's own: Render every
            machine, Make all media…), as the page leaves them out; one the role may not use stays, with a null act."""
            if isinstance(x, dict):
                return {k: [offered(e) for e in v if not (isinstance(e, dict) and isinstance(e.get("do"), str) and e["do"]
                                                         and no_way(e["do"], way(e["do"]), act[0]))]
                        if k in ("buttons", "menu") and isinstance(v, list) else offered(v) for k, v in x.items()}
            if isinstance(x, list):
                return [offered(v) for v in x]
            return x
        drawn = offered(drawn)
        # what each button of it does, as the page's ctx.act answers it: none of them needs a round trip (/api/act
        # stays for one that is not here); null where the page leaves it out
        dos = set()

        def collect(x):
            if isinstance(x, dict):
                for k in ("do", "go"):
                    if isinstance(x.get(k), str) and x[k]:
                        dos.add(x[k])
                for v in x.values():
                    collect(v)
            elif isinstance(x, list):
                for v in x:
                    collect(v)
        collect(drawn)
        answer = {"place": drawn, "said": plain(kw.get("say")), "here": where,
                  "acts": {d: sent_act(d, way) for d in sorted(dos)}}
        if once:
            answer["shown_once"] = once
        error = plain(kw.get("error"))
        if error:                       # what the page shows in red at its top (a refused order): Kiwi shows it so, apart from said
            answer["error"] = error
        # (an action that was not done is no 200: a controller would say it was)
        return JSONResponse(answer, status_code=400 if error and request.method == "POST" else 200, headers={"Cache-Control": "no-store"})

    def plain(text):
        """What an action did, or why it did not, in one line of text."""
        return " ".join(str(text or "").split())

    # pages a controller cannot draw (classic, a secret shown and typed back): null in its acts, so Kiwi leaves the row
    # out (Kiwi's session, 13 Dec 2026: a secret shown once is never a place)
    PAGE_ONLY = {"/controllers/recovery"}

    def no_way(do, got, act):
        """Is `do` a button the page has no way for (Kiwi Server's own: Render every machine, Make all media…)? Then a
        controller is not sent it. `got`: what `act` (page_act) made of it; one the role may not use (act.refused) is
        sent, with a null act."""
        return got is None and do not in act.refused and do not in PAGE_ONLY

    def sent_act(do, way):
        """A button's act as a controller is sent it (a place's `acts`, a settings field's `buttons`): `way(do)`, null
        for one only the page draws."""
        return None if do in PAGE_ONLY else way(do)

    def kw_once(kw):
        """What a page shows once, from what it was given (an enrolment code, a controller invite, a device's
        configuration, a phone's QR link, an SSH certificate, an onion service's key), as a controller shows it:
        [{title, text, code, qr (an SVG), note}]."""
        out = []
        name = kw.get("shown") if isinstance(kw.get("shown"), str) else kw.get("joining") or ""
        made = kw.get("made") if isinstance(kw.get("made"), dict) else {}
        name = name or made.get("name") or ""
        if kw.get("join"):
            out.append({"title": "%s: enrolment code" % name if name else "Enrolment code",
                        "text": "Copy it into Kiwi Agent on that computer. It works once.", "code": str(kw["join"])})
        if kw.get("invite"):
            out.append({"title": "%s: controller invite" % name if name else "Controller invite",
                        "text": "Paste it into Kiwi Server on that computer, or scan it with Kiwi. It works once.",
                        "code": str(kw["invite"]), "qr": str(kw.get("invite_qr") or control.qr_svg(str(kw["invite"])))})
        if made.get("link"):
            out.append({"title": "%s: QR code" % made.get("name"), "text": "Scan it with Kiwi on the phone. It works once, for "
                        "fifteen minutes.", "code": made["link"], "qr": str(kw.get("qr") or control.qr_svg(made["link"])),
                        "note": "Whoever scans it gets in as %s: do not send it around." % made.get("name")})
        config = kw.get("config") or made.get("config")
        if config:
            out.append({"title": "%s: VPN configuration" % name if name else "VPN configuration",
                        "text": "Scan it with the WireGuard app, or import the text.", "code": str(config),
                        "qr": str(kw.get("qr") or control.qr_svg(str(config))),
                        "note": "Whoever has it is on your VPN as %s: do not send it around." % (name or "this device")})
        if kw.get("cert"):
            out.append({"title": "SSH certificate", "text": "Save it next to the SSH key, with -cert.pub at the end of its name.",
                        "code": str(kw["cert"])})
        if isinstance(kw.get("key"), dict) and kw["key"].get("line"):
            out.append({"title": "%s: client authorization key" % kw["key"]["client"],
                        "text": "Tor Browser asks for it at the onion service's address.", "code": kw["key"]["line"]})
        return out

    def here(request, nav):
        """The address of the page being shown, for coming back to it (`auto` is the page's own reload)."""
        if request is None or request.method != "GET":
            return nav or "/"
        query = urllib.parse.urlencode([(k, v) for k, v in request.query_params.multi_items() if k not in ("auto", "answer")])
        return request.url.path + ("?" + query if query else "")

    def alone():
        """A network without a master (docs/design/no-master.md): the name of the machine that answers
        for the names at home (its dns part), or "" when the network has a master or no machines."""
        if control.locked() or not os.path.isfile(os.path.join(control.run, "fleet.json")):
            return ""                   # only what is known already: a page never waits for it
        hosts = (control.fleet_info() or {}).get("hosts") or []
        if not hosts or any(h.get("role") == "master" for h in hosts):
            return ""
        return next((h["name"] for h in hosts if "dns" in (h.get("modules") or [])), hosts[0]["name"])

    def applying_now(watched=""):
        """ui.applying from what this node knows: its newest jobs (the running one and the newest that ended, with their
        summaries) and the machines that fetch a saved change themselves. `watched`: a job a page follows, read whole."""
        listed = control.jobs(8)
        pick = {j["id"] for j in (next((x for x in listed if x.get("state") in ("waiting", "running")), None),
                                  next((x for x in listed if x.get("ended")), None)) if j} | ({watched} if watched else set())
        full = {jid: control.job(jid) for jid in pick}
        return uimod.applying([full.get(j["id"]) or j for j in listed], control.engine())

    def logged_in_here(request):
        """Whose login of the page this is, for the foot of its sidebar (ui.logged_in). With one password "admin"."""
        who = request is not None and control.session(request.cookies.get(COOKIE))
        if not who:
            return None
        account, once = who.startswith("account:"), emergencylogin.is_one(who)
        return {"name": who[8:] if account else who[len("emergency ("):-1] if once else who,
                "role": role(request) if account else "Emergency login" if once else "",
                "by": "account" if account or control.network_mode() == "accounts" else "password",
                "switch": account or bool(control.admin_client() and control.admin_back())}

    def shell_state(request=None):
        """What every page's frame shows: how the machines are, and how many there are; Kiwi Server's sidebar
        (kiwiserver.ui.sidebar), but with KIWI_UI=classic."""
        info = control.fleet_info() or {}
        side = uimod.sidebar(page_net()[0], logged_in_here(request)) if os.environ.get("KIWI_UI") != "classic" else None
        states = [h.get("state") or "unknown" for h in machtable.as_planned(control.status() or {}, control.down()).get("hosts") or []]
        n = {k: states.count(k) for k in ("ok", "warn", "bad", "down")}
        wrong = n["bad"] + n["down"]
        return dict(n, total=sum(n.values()), level="bad" if wrong else "warn" if n["warn"] else "ok",
                    word="%d critical or unreachable" % wrong if wrong else "%d %s" % (n["warn"], "warning" if n["warn"] == 1 else "warnings") if n["warn"] else "all OK",
                    domain="." + info["domain"] if info.get("domain") else "",
                    counts={"/machines": len(info.get("hosts") or []), "/devices": len(control.devices())},
                    machines=[(h["name"], machtable.kind(h.get("role") or "bare", h.get("standby_of") or ""))
                              for h in info.get("hosts") or [] if h.get("name")], side=side)

    def user(request):
        """Who asks: the page's login (its cookie), or a controller by its token (Kiwi draws the page's places, 12 Dec
        2026: GET a place with Accept: application/json, POST a form as the page does). From a controller LAN the
        token only (lan_token_only)."""
        if getattr(request.state, "lan_only", False):
            return bearer(request) if "authorization" in request.headers else None
        return control.session(request.cookies.get(COOKIE)) or (bearer(request) if "authorization" in request.headers else None)

    def address(request):
        return util.client_address(request)

    def posted(request, csrf):
        return posted_login(request, csrf)[0]

    def posted_login(request, csrf):
        """The user, when the form came from one of this session's own pages. Not by the
        Origin header: under the proxy's no-referrer policy browsers send `Origin: null` with
        a form, the same as a hostile page can. The session's token in the form is what another
        site cannot know, and the cookie is SameSite=Strict besides."""
        if not getattr(request.state, "lan_only", False):     # from a controller LAN: the token only (lan_token_only)
            u = control.session(request.cookies.get(COOKIE))
            if u and util.same_mark(control.csrf(request.cookies.get(COOKIE)), csrf):
                request.state.posted = True
                return u, False
        # a controller by its token: no browser sends that header by itself, so no other site can make it post
        return (bearer(request) if "authorization" in request.headers else None), True

    def login_page():
        return RedirectResponse("/login", status_code=303)

    def to_apply(ms, info):
        """The machines whose changes a person still has to apply: `list`'s changed (what the network says for
        them is another than at their last apply; a newer kiwi-server alone is not, see to_update), without the
        machines that keep themselves current (they fetch what changed by themselves, their whole role: a
        machine whose agent is an older one applies its stack only, and stays in the list), and without those
        that have not reported since this node started (control.asking): nobody knows it of them yet."""
        own = {m["name"] for m in ms if m.get("asking") or (m.get("engine") or {}).get("whole")}
        return [n for n in (info or {}).get("changed") or [] if n not in own]

    def to_update(ms, info):
        """The machines a newer kiwi-server release has steps for, and nothing else (`list`'s newer_release):
        a network update brings them, never Apply. Not the machines that keep themselves current: their
        pieces bring every release. A fix that lies in the role's steps or kiwi-stack alone reaches the
        others only so (a machine with an older agent or without parts, a network without a control node)."""
        own = {m["name"] for m in ms if m.get("asking") or (m.get("engine") or {}).get("whole")}
        return [n for n in (info or {}).get("newer_release") or [] if n not in own]

    def machines():
        """Every machine of the fleet file with what it last said: (machines, status, fleet)."""
        st = machtable.as_planned(control.status() or {}, control.down())
        info = control.fleet_info() or {}
        # the first machine took its role and sets itself up (detached): this page goes on until it moves. "No role yet:
        # Apply" under a machine that is at it was wrong for these minutes (the first-use walk, 15 Dec 2026)
        moving = {h["name"] for h in info.get("hosts") or [] if h.get("here") and h.get("phase") == "applied"}
        if moving:
            st = dict(st, hosts=[dict(h, problems=[x for x in h.get("problems") or [] if x.get("key") != "not-applied"])
                                 if h.get("host") in moving else h for h in st.get("hosts") or []])
        again = control.not_taken_in() if any(h.get("phase") in ("enroll", "build", "install") for h in info.get("hosts") or []) else set()
        said = {h.get("host"): h for h in st.get("hosts") or []}
        waits = control.waiting()
        two = machtable.masters_in_use(info)
        busy = control.building()
        out = []
        for h in info.get("hosts") or []:
            s = said.get(h["name"])
            media = control.media_state(h["name"], building=busy)
            image = media.get("install") or h       # without media the warning describes the proposed build
            out.append({"name": h["name"], "hostname": h["hostname"], "role": h["role"], "standby_of": h.get("standby_of") or "", "second_of": h.get("second_of") or "",
                        "going_back": bool(h.get("going_back")), "standby_waits": control.standby_waits(h["name"]) if h.get("going_back") else None,
                        "site": h.get("site") or "home", "reported": h.get("reported"), "modules": h.get("modules") or [],
                        "sites": h.get("sites") or [], "vpn_ip": h.get("vpn_ip") or "", "next": h.get("next") or "",
                        "places": (h.get("places") or []) if two else [],     # two masters: its address on each
                        "vpn_client_note": machtable.vpn_client_note(h.get("vpn_client_for")),
                        "vpn_open": machtable.vpn_open_line(h.get("vpn_open")),
                        "phase": h.get("phase") or "", "provider": h.get("provider") or "", "installs_at": providersmod.installs(h.get("provider") or ""), "address": h.get("address") or "",
                        "target": h.get("target") or "",       # (a board's steps are its own: an image for its SD card)
                        "ram_boot": providersmod.ram_boot(image.get("scratch", h.get("scratch_disk"))) if systems.get(image.get("target")).IN_RAM else "",
                        "installed": bool(h.get("installed")),
                        "builder": h.get("builder") or "",
                        "kernel_build": bool(h.get("kernel_build")),
                        "here": bool(h.get("here")), "lost": bool(h.get("lost")), "moving": h["name"] in moving, "adopts": machtable.not_adopted(h) and h.get("phase") != "invalid",
                        "adopted": machtable.not_set_up(h),
                        "again": h["name"] in again and h.get("phase") in ("enroll", "build", "install"), "wol": bool(h.get("wol")),
                        "wake": h.get("wake") if isinstance(h.get("wake"), dict) else None,       # (Power on as it last said: wake.able)
                        "opens": h.get("opens") or "", "unlock_ssh": bool(h.get("unlock_ssh")), "luks_kept": bool(h.get("luks_kept")),
                        "at_boot": h.get("at_boot") or "",
                        "luks_disk": bool(h.get("luks_disk")), "luks_waits": bool(h.get("luks_waits")),
                        "over_vpn": bool(h.get("over_vpn")) and h.get("role") != "master", "control_url": h.get("control_url") or "",
                        "locked": bool((s or {}).get("locked")), "stage": (s or {}).get("stage") or "",
                        "waiting": h["name"] in waits,
                        "keep_ready": h.get("keep_ready") or {}, "standby": h.get("standby"), "applied": h.get("applied") or 0,
                        "offsite": h.get("offsite"),    # a backup server's copy at another place: {place, time}
                        "unbacked": h.get("unbacked") or [],     # what it keeps while nobody turned its backups on
                        "ai": h.get("ai"),      # its local AI: engine, ai.model, whether it has Studio's key (backlog 41)
                        # what its stop does to its parts (policy.py): one sentence, and one per part
                        "stops": h.get("stops") or "", "stops_line": h.get("stops_line") or "", "parts_table": h.get("parts_table") or [],
                        "runbook": h.get("runbook") or [],
                        "story": (s or {}).get("story") or "", "seen": (s or {}).get("answered") or 0,       # its last answer
                        "media": 0 if media["outdated"] else media["size"],
                        "media_old": media["outdated"], "media_wrong": media["outdated"] and media["state"] == "none",
                        "on_done": "" if systems.get(h.get("target")).MEDIA == "board" else h.get("on_done") or "poweroff",     # (a board: none)
                        "known": bool(s), "state": (s or {}).get("state") or "unknown",
                        "problems": (s or {}).get("problems") or [], "notes": (s or {}).get("notes") or [], "details": (s or {}).get("details") or [],
                        "facts": (s or {}).get("facts") or {}, "output": (s or {}).get("output") or "",
                        # its maintenance window as it keeps it, and why when not as set (after its Tang servers' machines')
                        "window": windowsmod.words(h.get("updates")), "window_why": h.get("updates_why") or "",
                        "window_overlap": h.get("updates_overlap") if isinstance(h.get("updates_overlap"), dict) else None})
            out[-1]["new"] = uimod.not_installed(out[-1]["phase"], s, out[-1]["seen"], out[-1]["applied"])
            # the firmware updates fwupd offers there, with what restarts it (firmware.py): its button and question
            out[-1]["firmware"] = firmwaremod.offer(out[-1]["facts"], h["name"], h.get("target") or "", h.get("updates"),
                                                    h["role"], out[-1]["modules"]) if s and s.get("ok", True) else None
        ready = all(m["phase"] == "applied" for m in out if m["role"] == "master")
        engine, asking = control.engine(), set(control.asking())
        for m in out:
            m["asking"] = m["name"] in asking           # it has not reported since this node started
            m["engine"] = None if m["asking"] else engine.get(m["name"])        # keeps itself current (docs/design/engine.md), or None
            m["master_ready"] = ready
            m["bars"], m["tags"] = bars(m["facts"]), tags(m["modules"], m["facts"])
            m["chips"] = [healthmod.label(x) for x in m["sites"]]
        for name, s in said.items():            # a look at a machine the fleet file no longer names
            if name not in [m["name"] for m in out]:
                out.append({"name": name, "hostname": name, "role": "", "standby_of": "", "modules": [], "sites": [], "vpn_ip": "",
                            "next": "", "phase": "", "provider": "", "installs_at": "", "address": "", "media": 0, "on_done": "", "master_ready": True, "here": False, "known": True, "bars": bars(s.get("facts") or {}), "tags": [], "chips": [], "state": s.get("state") or "unknown",
                            "problems": s.get("problems") or [], "notes": s.get("notes") or [],
                            "facts": s.get("facts") or {}, "output": s.get("output") or ""})
        return out, st, info

    def tor_checks():
        """The hidden services as each machine's onion part last asked them through Tor: address -> answer."""
        out = {}
        for h in (control.status() or {}).get("hosts") or []:
            for o in (h.get("facts") or {}).get("onion") or []:
                out[o["address"]] = o
        return out

    def games():
        """The network's game servers as their machines last said: for the status page on the VPN."""
        return [g for g in playmod.servers(control.fleet_info(), control.status()) if g["game"]]

    @app.get("/status")
    @app.get("/start")
    def status_page(machine: str = ""):
        """How the network is, for everyone on it: no login, every service people use, what it is for and
        whether it works, the game servers, and how to get an account. status.<host> answers with it.
        `?machine=NAME`: one machine's part of it, where its own name (https://NAME.<domain>) leads."""
        now = time.time()
        h = healthmod.public(control.health(), now)
        h["services"] = [s for s in h["services"] if not s["site"].startswith("status.")]
        found, one = games(), None
        if machine and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", machine):
            mine = {s["site"] for s in h["services"] if s.get("host") == machine}
            h["services"] = [s for s in h["services"] if s["site"] in mine]
            h["incidents"] = [i for i in h["incidents"] if i.get("key") in ["machine:" + machine] + ["service:" + x for x in mine]]
            said = next((x for x in (control.status() or {}).get("hosts") or [] if x.get("host") == machine), None)
            one = {"name": machine, "state": (said or {}).get("state") or ("down" if said and not said.get("ok") else "unknown")}
            found = [g for g in found if g["machine"] == machine]
        return page("status.html", h=h, now=now, tor=tor_checks(), games=found, play_host=PLAY_HOST, one=one,
                    linked=[] if one else linked_shares(now),
                    mark=ca_mark(control.ca_pem() or ""), stale=bool(h["checked"]) and now - h["checked"] > 45 * 60,
                    **status_frame(h, play=PLAY_HOST, games=bool(found)))

    def linked_shares(now, ca=False):
        """shared_with_us for this network: its linked networks, what the masters last heard each share,
        and with `ca` each one's CA where this network's devices may import it."""
        linked = (control.fleet_info() or {}).get("linked") or []
        cas = {}
        if linked and ca:
            try:
                cas = control.partner_cas()
            except KiwiError:
                pass
        return shared_with_us(linked, (control.status() or {}).get("hosts"), control.health(), now, cas) if linked else []

    def public_join(h, info):
        """The sign-up page for strangers, "": there is none, or it is inside this network. Without the network's domain (the store
        is closed) nobody can tell, so it is left out."""
        join, domain = h.get("join") or "", str((info or {}).get("domain") or "")
        try:
            name = (urllib.parse.urlsplit(join).hostname or "").rstrip(".")
        except ValueError:
            name = ""
        return join if name and domain and not ("." + name).endswith("." + domain.lower().strip(".")) else ""

    def registry(request, strangers=False, machine=""):
        """The network as a person on it uses it, as data for an app (kiwi-app's user side): its name,
        every service with what it is for, where it is and whether it works, the game servers, how to
        get an account, and where the status page and the network's CA are. No login and no setting: what
        the status page shows. `control`: the control page's address, "" when it is not known, for a phone
        whose person logs in to join (joinlogin.py). `strangers`: an answer for the Internet has no such field.
        `machine`: one machine's part."""
        now = time.time()
        h = healthmod.public(control.health(), now, strangers=strangers)
        found = [] if strangers else games()
        one = None
        if machine and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", machine) and not strangers:
            said = next((x for x in (control.status() or {}).get("hosts") or [] if x.get("host") == machine), None)
            one = {"name": machine, "state": (said or {}).get("state") or "unknown"}
            h["services"] = [x for x in h["services"] if x.get("host") == machine]
            found = [g for g in found if g["machine"] == machine]
        info = control.fleet_info() or {}
        base = "https://%s/" % page_host((request.headers.get("host") or request.url.netloc).split(",")[0].strip())
        join = public_join(h, info) if strangers else h.get("join") or ""
        strangers = strangers or getattr(control, "public_only", False)
        page = "" if strangers else control.page_url()
        return {**({} if strangers else {"control": page.rstrip("/") + "/" if page else ""}), "kind": "kiwi-registry", "version": 1, "network": (os.environ.get("KIWI_BRAND") if strangers else "") or "Kiwi",
                "domain": "" if strangers else info.get("domain") or "", "checked": h.get("checked") or 0,
                "status": base, "machine": one,
                "join": join,
                "play": ("https://%s/" % PLAY_HOST) if PLAY_HOST and not strangers else "",
                "ca": "" if strangers else base + "api/ca",
                "ca_mark": "" if strangers else ca_mark(control.ca_pem() or ""),
                "services": [{"label": x["label"], "about": x.get("about") or "", "url": "https://%s/" % x["site"], "ok": bool(x["ok"]),
                              "uptime": x.get("uptime"), "onion": x.get("onion") or "",
                              "android": ANDROID_APPS.get(healthmod.module_of(x["site"]), "")}
                             for x in h["services"] if not x["site"].startswith("status.")],
                "games": [{"name": g["name"], "title": g["title"], "address": g["address"], "state": g["state"]} for g in found],
                # what each linked network shares with this one, its services in the same fields
                "linked": [] if strangers or one else [
                    {"network": n["network"], "domain": n["domain"], "ca": n["ca"],
                     "services": [{"label": x["label"], "about": x["about"], "url": "https://%s/" % x["site"], "ok": x["ok"],
                                   "uptime": x["uptime"], "onion": "", "android": x["android"]} for x in n["services"]]}
                    for n in linked_shares(now, ca=True)]}

    @app.get("/api/registry")
    def api_registry(request: Request, machine: str = ""):
        return registry(request, machine=machine)

    @app.get("/api/registry/public")
    def api_registry_public(request: Request):
        return registry(request, strangers=True)

    def status_frame(h, strangers=False, play="", games=False):
        """The status page in the control page's frame: itself, the website, the sign-up, the game page."""
        items = [("/", "Status", "pulse", "")]
        if SITE_HOST and strangers:
            items.append(("https://%s/" % SITE_HOST, "Website", "home", ""))
        if h.get("join") and (not strangers or h.get("join_public")):
            items.append((h["join"], "Get an account", "people", ""))
        if play and games:
            items.append(("https://%s/" % play, "Game servers", "grid", ""))
        name = (os.environ.get("KIWI_BRAND") if strangers else "") or "Kiwi"
        return {"nav": "/", "navitems": items, "open_frame": {"name": name, "home": "/"}}

    @app.get("/status/public")
    @app.get("/start/public")
    def status_public():
        """The same for the Internet (the control module's public_status_hostname): the services that are
        open to it, whether they work, what was wrong with them, and how to get an account. Nothing else."""
        now = time.time()
        h = healthmod.public(control.health(), now, strangers=True)
        h["services"] = [s for s in h["services"] if not s["site"].startswith("status.")]
        h["join_public"] = bool(public_join(h, control.fleet_info()))
        return page("status.html", h=h, now=now, tor=tor_checks(), games=[], play_host="",
                    stale=bool(h["checked"]) and now - h["checked"] > 45 * 60, **status_frame(h, strangers=True))

    # ---- the website (site.py): at its name and www., where only the site's pages answer ------------
    SITE_HOST, SITE_REPO, SITE_COMMIT = sitemod.settings()
    SITE_CDN = sitemod.cdn() if SITE_HOST else ""
    SITE = {}
    SITE_AGAIN = 20                    # seconds after a failed fetch until the next visitor tries again
    site_lock = threading.Lock()       # two first visitors must not both fetch the same pin
    site_waits = threading.BoundedSemaphore(5)      # so many visitors wait for a fetch; the others get the status page meanwhile

    def the_site():
        """The site at its pin: fetched once, kept; None while it cannot be had (said in the log)."""
        if not site_lock.acquire(blocking=False):
            if not site_waits.acquire(blocking=False):          # (a fetch that hangs does not hold every thread of the server)
                return None
            try:
                if not site_lock.acquire(timeout=SITE_AGAIN):
                    return None
            finally:
                site_waits.release()
        try:
            if "got" not in SITE or SITE_COMMIT == "dir":       # a folder being written: read anew each time
                if SITE.get("away", 0) > time.time():           # (who waited here meanwhile does not wait for the same again)
                    return None
                try:
                    SITE["got"] = sitemod.fetch(SITE_REPO, SITE_COMMIT, os.path.join(control.run, "site"),   # fetched again after a restart
                                                sitemod.assets_base(SITE_CDN))
                except (KiwiError, OSError, subprocess.SubprocessError) as e:       # (git's five minutes are over)
                    util.warn("the website %s at %s: %s" % (SITE_REPO, SITE_COMMIT[:12], e))
                    SITE["away"] = time.time() + SITE_AGAIN
                    return None
            return SITE["got"]
        finally:
            site_lock.release()

    SITE_ICONS = {"home": "home", "join": "people", "terms": "shield", "rules": "shield", "privacy": "shield", "about": "help"}

    def site_nav(site, home, status_url):
        """The website's menu in the control page's frame: its pages, the services, the status page."""
        items = [("/" if p["slug"] == home else "/" + p["slug"], p["title"], SITE_ICONS.get(p["slug"], "link"), "") for p in site["pages"]]
        return items[:1] + [("/services", "Services", "grid", "")] + items[1:] + [(status_url, "Status", "pulse", "")]

    def site_answer(request):
        path = request.url.path
        if path == "/status":
            h = healthmod.public(control.health(), time.time(), strangers=True)
            there = next(("https://%s/" % x["site"] for x in h["services"] if x["site"].startswith("status.")), "")
            return RedirectResponse(there, status_code=302) if there else status_public()
        if path in ("/api/registry", "/.well-known/kiwi"):
            try:
                return JSONResponse(api_registry_public(request))
            except HTTPException as e:       # the website answers before FastAPI handles a bad Host
                return JSONResponse({"detail": e.detail}, status_code=e.status_code)
        site = the_site()
        if site is None:
            return status_public()          # the front page there is, until the site can be had
        if path.startswith("/assets/"):
            found = sitemod.asset(site, path[len("/assets/"):])
            if not found:
                return Response("Not here.", status_code=404, media_type="text/plain")
            with open(found[0], "rb") as fh:       # a pinned commit's file never changes: kept a year when asked with ?v=
                keep = "public, max-age=31536000, immutable" if request.query_params.get("v") else "public, max-age=86400"
                headers = {"Cache-Control": keep}
                if found[1] == "image/svg+xml":       # a picture opened on its own must not run a script on the website
                    headers["Content-Security-Policy"] = "sandbox; script-src 'none'"
                return Response(fh.read(), media_type=found[1], headers=headers)
        home = site["pages"][0]["slug"] if site["pages"] else ""
        slug = path.strip("/") or home
        pg = next((p for p in site["pages"] if p["slug"] == slug), None)
        if pg is None and slug != "services":
            return Response("Not here.", status_code=404, media_type="text/plain")
        now = time.time()
        h = healthmod.public(control.health(), now, strangers=True)
        status_url = next(("https://%s/" % x["site"] for x in h["services"] if x["site"].startswith("status.")), "/status")
        h["services"] = [x for x in h["services"] if not x["site"].startswith("status.") and x["site"] not in sitemod.hosts(SITE_HOST)]
        h["join_public"] = bool(h.get("join")) and not h["join"].split("/")[2].endswith(
            "." + str((control.fleet_info() or {}).get("domain") or "home"))
        join_url = h["join"] if h.get("join") and h["join_public"] else ("/join" if any(p["slug"] == "join" for p in site["pages"]) else "")
        return page("site.html", nav="/" + ("" if not pg or pg["slug"] == home else pg["slug"]) if pg else "/services",
                    navitems=site_nav(site, home, status_url), open_frame={"name": site["name"] or os.environ.get("KIWI_BRAND") or "Kiwi",
                                                                         "home": "/"},
                    site=site, pg=pg, home=home, h=h, status_url=status_url, join_url=join_url, contact=os.environ.get("KIWI_CONTACT", ""),
                    cdn=SITE_CDN if any("<img " in p["html"] for p in site["pages"]) else "")

    @app.middleware("http")
    async def site_only(request: Request, call_next):
        host = (request.headers.get("host") or "").split(":")[0].lower()
        if SITE_CDN and host == SITE_CDN:               # a CDN's name: the site's files and nothing else
            if request.method not in ("GET", "HEAD") or not request.url.path.startswith("/assets/") or "/.." in request.url.path:
                return Response("Not here.", status_code=404, media_type="text/plain")
            return await run_in_threadpool(site_answer, request)
        if SITE_HOST and host in sitemod.hosts(SITE_HOST):
            if "/.." in request.url.path or "//" in request.url.path or request.method not in ("GET", "HEAD"):
                return Response("Not here.", status_code=404, media_type="text/plain")
            if host == "www." + SITE_HOST:        # one address for the site: www. leads to the bare name
                return RedirectResponse("https://%s%s" % (SITE_HOST, request.url.path), status_code=301)
            return await run_in_threadpool(site_answer, request)
        return await call_next(request)

    # ---- the game page (play.py): at play.<this node>, where nothing but /play/ answers ----------
    PLAY_HOST, PLAY_GROUP, PLAY_EXTRA = playmod.settings()

    @app.middleware("http")
    async def play_only(request: Request, call_next):
        host = (request.headers.get("host") or "").split(":")[0].lower()
        path = request.url.path
        if PLAY_HOST and host == PLAY_HOST.lower() and (not path.startswith("/play/") or "/.." in path or "//" in path):
            return Response("Not here.", status_code=404, media_type="text/plain")
        return await call_next(request)

    def play_person(request):
        tok = request.cookies.get(playmod.COOKIE)
        if not tok or getattr(request.state, "lan_only", False) or playmod.csrf(control._session_key, tok) in control._logged_out:
            return None
        return playmod.who(control._session_key, tok, ended=control.play_ended_since)

    def play_page(request, **kw):
        tok = request.cookies.get(playmod.COOKIE) or ""
        kw.setdefault("person", play_person(request))
        kw.setdefault("group", PLAY_GROUP)
        ready, why = True, ""
        if not PLAY_HOST:
            ready, why = False, "The game page is off (the control app's setting play_page)."
        elif control.locked():
            ready, why = False, "The network's control node waits for its admin after a reboot: its secret store is closed. Try again later."
        elif not control.play_client():
            ready, why = False, ("The game page has no single sign-on with the network's accounts yet: on the control page, Accounts, "
                                 "Single sign-on, Game page (play) on %s." % (os.environ.get("KIWI_CONTROL_HOST") or "the control node"))
        kw.update(ready=ready, why=why, log=kw.get("log"))
        if ready and kw["person"] and "rows" not in kw and kw["log"] is None:
            kw["rows"] = playmod.servers(control.fleet_info(), control.status(), PLAY_EXTRA)
        form = markupsafe.Markup('<input type="hidden" name="csrf" value="%s">' % playmod.csrf(control._session_key, tok))
        # in the control page's frame, for the people of the network's accounts: the game servers only
        r = HTMLResponse(env.get_template("play.html").render(
            tok=form, nav="/play/", navitems=[("/play/", "Game servers", "grid", "")],
            open_frame={"name": os.environ.get("KIWI_BRAND") or "Kiwi", "home": "/play/"},
            shell={"counts": {}, "total": 0, "domain": ""}, alone="", **kw))
        r.headers["Cache-Control"] = "no-store"
        return r

    def play_back():
        return "https://%s/back" % PLAY_HOST

    def play_secure(request):
        return request.url.scheme == "https"

    @app.get("/play/")
    def play_home(request: Request, did: str = ""):
        return play_page(request, did=did if controlmod_job.match(did or "") else "")

    @app.get("/play/signin")
    def play_signin(request: Request):
        c = control.play_client()
        if not PLAY_HOST or not c:
            return play_page(request)
        try:
            where, state = playmod.begin(control._session_key, c["client"], control.play_conf(c["issuer"]), play_back())
        except KiwiError as e:
            return play_page(request, error=str(e))
        r = RedirectResponse(where, status_code=303)
        r.set_cookie(playmod.STATE_COOKIE, state, httponly=True, samesite="lax", secure=play_secure(request), max_age=600)
        return r

    @app.get("/play/back")
    def play_return(request: Request, code: str = "", state: str = "", error: str = ""):
        c = control.play_client()
        if not PLAY_HOST or not c:
            return play_page(request)
        verifier = playmod.verifier_of(control._session_key, request.cookies.get(playmod.STATE_COOKIE), state)
        if error or not code or not verifier:
            r = play_page(request, error="The sign-in did not finish%s. Try again." % (" (%s)" % error[:80] if error else ""))
            if verifier:        # a later sign-in in another tab may have its own state already
                r.delete_cookie(playmod.STATE_COOKIE)
            return r
        try:
            person = playmod.finish(control.play_conf(c["issuer"]), c["client"], c["secret"], code, verifier, play_back(),
                                    control.play_ca(), PLAY_GROUP)
        except KiwiError as e:
            r = play_page(request, error=str(e))
            r.delete_cookie(playmod.STATE_COOKIE)
            return r
        control.audit("play:" + person, "signed in on the game page", address=address(request))
        r = RedirectResponse("./", status_code=303)
        r.set_cookie(playmod.COOKIE, playmod.token(control._session_key, person), httponly=True, samesite="lax",
                     secure=play_secure(request), max_age=playmod.HOURS * 3600)
        r.delete_cookie(playmod.STATE_COOKIE)
        return r

    @app.post("/play/do")
    def play_do(request: Request, machine: str = Form(""), container: str = Form(""), action: str = Form(""), csrf: str = Form("")):
        person = play_person(request)
        tok = request.cookies.get(playmod.COOKIE) or ""
        if not person or not util.same_mark(playmod.csrf(control._session_key, tok), csrf):
            return RedirectResponse("./", status_code=303)
        try:
            jid = control.play_start(person, machine, container, action, PLAY_EXTRA)
        except KiwiError as e:
            return play_page(request, error=str(e))
        return RedirectResponse(("log?job=" if action == "logs" else "./?did=") + jid, status_code=303)

    @app.get("/play/log")
    def play_log(request: Request, job: str = ""):
        person = play_person(request)
        j = control.job(job) if person and controlmod_job.match(job or "") else None
        if not j or j.get("action") != "service" or not str(j.get("user") or "").startswith("play:"):
            return RedirectResponse("./", status_code=303)
        text, _off = control.log(job)
        running = j.get("state") in ("waiting", "running")
        return play_page(request, log=text, job=job, running=running, refresh=2 if running else 0,
                         title="%s, asked by %s" % ((j.get("hosts") or ["?"])[0], j["user"][5:]))

    @app.post("/play/out")
    def play_out(request: Request, csrf: str = Form("")):
        r = RedirectResponse("./", status_code=303)
        mark = playmod.csrf(control._session_key, request.cookies.get(playmod.COOKIE))
        if play_person(request) and util.same_mark(mark, csrf):
            control.end_login(mark)
            r.delete_cookie(playmod.COOKIE)
        return r

    @app.get("/healthz")
    async def healthz():            # (on the loop, in no thread: it answers while every thread waits)
        return {"ok": True, "version": VERSION, "locked": control.locked(), "damaged": bool(control.damaged())}

    def first_run_questions(host=""):
        """The first-run setup's questions as this machine asks them, the same for the page and the Kiwi app:
        (found, steps, the machines on site it starts with). `host`: the address the page was opened at."""
        from . import setup as setupmod
        found = setupmod.detect()
        at = host.rsplit(":", 1)[0].strip("[]")
        if not found["subnet"] and any(at.startswith(p) for p in ("192.168.", "10.", "172.")) and at.count(".") == 3:
            # a container sees no local network: the address this page was opened at is in it
            found["subnet"], found["gateway"] = at.rsplit(".", 1)[0] + ".0/24", at.rsplit(".", 1)[0] + ".1"
        steps = setupmod.questions(found)
        for st in steps:            # found by a machine that may sit in a container: shown, to be checked
            st["notes"] = [n for n in st.get("notes") or [] if not n.startswith("Found on this computer")]
            for q in st["questions"]:
                if q["id"] in ("lan_subnet", "lan_gateway"):
                    q["advanced"] = False
                    q["help"] = "Check that it is your site's. " + q.get("help", "")
        return found, steps, first_machines(found)

    def first_machines(found):
        """The machines on site the questions start with: on a starter, the machine itself, the first one."""
        from . import setup as setupmod
        return [{"address": found["this"], "name": setupmod.free_name("node")}] if found.get("this") else []

    def setup_page(values=None, errors=None, error=None, host="", back_error=None, back_code="", back_machine=None, back_offsite=None):
        """The questionnaire of `kiwi-server init`, as the terminal and the app ask it; above it,
        the way back for a network that exists (back_error: what went wrong with that; back_machine: the address it was
        to come from, None for a file; back_offsite: {url, user, error, fingerprints} of the way from an offsite copy)."""
        from . import setup as setupmod
        found, steps, first = first_run_questions(host)
        values = dict(values or {})
        if first and "nodes" not in values:
            values["nodes"] = first
        fields = next(q["fields"] for st in steps for q in st["questions"] if q.get("type") == "machines")
        blank = {f["id"]: f.get("default", "") for f in fields}
        machines = [dict(blank, **m) for m in values.get("nodes") or []]
        for m in machines:
            m["this"] = bool(found.get("this")) and str(m.get("address") or "").split("/")[0] == found["this"]
        free = {"addresses": found.get("addresses") or [], "names": list(setupmod.NODES)}
        errors = errors or {}
        opened = [st["id"] for st in steps if any(q.get("advanced") and q["id"] in errors for q in st["questions"])]
        return page("setup.html", steps=steps, values=values, errors=errors, error=error, machines=machines,
                    blank=blank, free=free, open=opened, guess=not values and found["timezone"] in ("UTC", "Etc/UTC"),
                    back_error=back_error, back_code=back_code, back_machine=back_machine or "", back_file=back_machine is None,
                    back_offsite=back_offsite)

    def setup_answers(form):
        """The posted form as the answers `setup.make` takes; a question that does not apply is left out."""
        nodes = {}
        for key, value in form.items():
            if key.startswith("nodes."):
                _n, i, field = key.split(".", 2)
                if i.isdigit():
                    nodes.setdefault(int(i), {})[field] = value if isinstance(value, list) else str(value).strip()
        for n in nodes.values():
            # the ticks count only when they were made from the preset that is chosen (without JavaScript another
            # preset leaves the first one's ticks), and a machine with none ticked sends none
            if n.pop("apps_from", None) == (n.get("preset") or "cloud"):
                n.setdefault("apps", [])
            else:
                n.pop("apps", None)
        given = {k: v for k, v in form.items() if not k.startswith("nodes.")}
        return first_run_answers(given, [nodes[i] for i in sorted(nodes)], bool(form.get("hoster")))

    def first_run_answers(given, nodes, picked):
        """The answers `setup.make` takes, from what the page's form or the Kiwi app sent: a question's
        answer or its default, a question that does not apply left out. `nodes`: the machines on site, a
        dict of fields each; `picked`: provider_server was picked from the hosting provider's list."""
        from . import setup as setupmod
        steps = setupmod.questions(setupmod.detect(probe=False))
        a = {}
        for st in steps:
            for q in st["questions"]:
                if q.get("type") in ("machines", "lookup"):
                    continue
                value = str(given.get(q["id"], q.get("default") or ""))
                a[q["id"]] = value if q.get("secret") else value.strip()       # (a password is kept as it was typed)
        server = str(given.get("provider_server") or "").strip()
        if server and picked:       # picked from the hoster's list after signing in there
            a["provider_server"] = server
        for st in steps:
            for q in st["questions"]:
                if q.get("when") and q["id"] in a and not setupmod._when(q, a):
                    del a[q["id"]]
        this = setupmod.detect(probe=False).get("this")
        if this:
            a["this_address"] = this        # from the machine, never from the form
        taken = set()
        a["nodes"] = []
        for m in nodes[:8]:
            m = dict(m)
            if not m.get("name"):
                m["name"] = setupmod.free_name("node", taken | {a.get("master_name")})
            taken.add(m["name"])
            m.pop("download_dir", None)         # an old answer: a gateway has no downloads since 2.306.2
            a["nodes"].append(m)
        return a

    @app.post("/setup/hoster")
    async def setup_hoster(request: Request):
        """The first run's "Sign in and pick it": a device login at the hoster, guarded by the setup code."""
        closed = first_run_closed()         # (as the app's route: also while this machine is taken into a network)
        if closed:
            return closed
        if not request.headers.get("content-type", "").startswith("application/json"):
            return JSONResponse({"error": "JSON only"}, status_code=415)     # a form from another site cannot send it
        try:
            body = await request.json()
        except ValueError:
            body = {}
        try:
            handle = await run_in_threadpool(control.hoster_start, str(body.get("provider") or ""),
                                             str(body.get("code") or ""), address(request))
        except KiwiError as e:
            await asyncio.sleep(1)
            return JSONResponse({"error": str(e)}, status_code=403)
        return JSONResponse({"handle": handle}, headers={"Cache-Control": "no-store"})

    @app.get("/setup/hoster/{handle}")
    def setup_hoster_state(handle: str):
        closed = first_run_closed()         # (as the app's route: also while this machine is taken into a network)
        if closed:
            return closed
        s = control.hoster_state(handle)
        if s is None:
            return JSONResponse({"error": "no such sign-in"}, status_code=404)
        return JSONResponse(s, headers={"Cache-Control": "no-store"})

    # ---- the first-run setup for the Kiwi app (docs/design/starter.md, From the Kiwi app) ------------
    # The page's questions and the page's code path, as JSON: the app asks them natively and starts the
    # network from the phone; its controller key becomes the secret store's first controller.
    def first_run_closed():
        """None while this machine waits for its first run; else the answer that says why not (409)."""
        if not control.fresh():
            return JSONResponse({"error": "this machine has a network already: log in"}, status_code=409)
        if control.joined():
            return JSONResponse({"error": "this machine is being taken into %s" % control.joined()}, status_code=409)
        return None

    def code_waits(until, wrong=None):
        """429: five wrong setup codes from this address (the page's count): when the next try is taken."""
        at = int(math.ceil(until))
        why = "Five wrong setup codes: the next try is taken at %s." % util.at(at)
        body = {"error": why, "locked_until": at, "reason": "code"}
        if wrong:
            body["wrong"] = {"code": why}
        return JSONResponse(body, status_code=429,
                            headers={"Retry-After": str(max(1, at - int(control.clock()))), "Cache-Control": "no-store"})

    THIS_PRESET = {"id": "this_preset", "label": "What this machine does", "type": "choice", "default": "cloud"}

    def json_answers(raw, first):
        """(given, nodes, wrong) of the app's answers, {question id: answer, nodes: [{field: answer}]}, for
        first_run_answers. Without `nodes`, the machines the page starts with (`first`: this machine)."""
        from . import setup as setupmod
        if not isinstance(raw, dict):
            return {}, [], {"answers": "An object: {question id: answer}."}
        qs = {q["id"]: q for st in setupmod.questions(setupmod.detect(probe=False)) for q in st["questions"]}
        fields = {f["id"] for q in qs.values() if q.get("type") == "machines" for f in q["fields"]}

        def text(v):
            return None if isinstance(v, bool) or not isinstance(v, (str, int, float)) else str(v)
        given, nodes, wrong = {}, [dict(m) for m in first] if "nodes" not in raw else [], {}
        for k, v in raw.items():
            if k == THIS_PRESET["id"]:
                if v not in setupmod.PRESETS:
                    wrong[k] = "One of %s." % ", ".join(setupmod.PRESETS)
                elif "nodes" not in raw and nodes:
                    nodes[0]["preset"] = v
            elif k == "this_apps":
                if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                    wrong[k] = "A list of apps, by their module names."
                elif "nodes" not in raw and nodes:
                    nodes[0]["apps"] = v
            elif k not in qs:
                wrong[k] = "There is no such question."
            elif qs[k].get("type") == "machines":
                if not isinstance(v, list) or not all(isinstance(m, dict) for m in v):
                    wrong[k] = "A list of machines, each {field: answer}."
                    continue
                for i, m in enumerate(v):
                    node = {}
                    for f, x in m.items():
                        if f not in fields:
                            wrong["nodes.%d.%s" % (i, f)] = "There is no such field."
                        elif f == "apps" and x is not None:
                            if isinstance(x, list) and all(isinstance(y, str) for y in x):
                                node[f] = x
                            else:
                                wrong["nodes.%d.%s" % (i, f)] = "A list of apps, by their module names."
                        elif x is not None and text(x) is None:
                            wrong["nodes.%d.%s" % (i, f)] = "A text."
                        elif x is not None:
                            node[f] = text(x).strip()
                    nodes.append(node)
            elif v is not None and text(v) is None:
                wrong[k] = "A text."
            elif v is not None:
                given[k] = text(v)
        return given, nodes, wrong

    @app.get("/api/setup")
    def api_setup(request: Request):
        """While this machine waits for its first run: its questions as the page asks them, for the Kiwi app
        to ask natively. No login: nothing secret is in it (the setup code is on the machine's screen only)."""
        closed = first_run_closed()
        if closed:
            return closed
        from . import setup as setupmod
        found, steps, first = first_run_questions(request.headers.get("host", ""))
        picker = next(f for st in steps for q in st["questions"] if q.get("type") == "machines" for f in q["fields"] if f["type"] == "apps")
        with_apps = request.query_params.get("apps") == "1"         # (a Kiwi before 0.1.275 would draw it as a text field)
        for st in steps if first else []:
            # Kiwi draws no machines' fields: what this machine does is a question of its own there, and with one
            # machine there is no other to back up to (its session, 15 Dec 2026)
            if st["id"] == "home":
                st["questions"] = [dict(THIS_PRESET, options=[{"value": k, "label": v} for k, v in setupmod.PRESETS.items()])] + (
                    [{"id": "this_apps", "label": picker["label"], "type": "apps", "preset": THIS_PRESET["id"], "help": picker["help"]}]
                    if with_apps else []) + st["questions"]
            for q in st["questions"]:
                if q["id"] == "backup":
                    q["options"] = [o for o in q["options"] if o["value"] != "machine"]
        until = control.setup_code_locked(address(request))
        return JSONResponse({"found": found, "steps": steps,
                             "code_state": {"locked_until": int(math.ceil(until))} if until else "waiting",
                             "starter": os.environ.get("KIWI_STARTER") == "1",
                             "this_machine": first[0] if first else None,
                             **({"apps": picker["groups"], "presets": picker["starts"]} if with_apps else {}),
                             "free": {"addresses": found.get("addresses") or [], "names": list(setupmod.NODES)}},
                            headers={"Cache-Control": "no-store"})

    @app.post("/api/setup")
    async def api_setup_do(request: Request):
        """{code, answers, password, controller: {name, key}, hoster} -> {recovery_key, token, network}: the
        network made as the page's first-run setup makes it (Control.first_run); the controller key becomes
        the secret store's first controller. 400 {error, wrong: {field: why}}; 429 after five wrong codes."""
        from . import setup as setupmod
        from .control import first_controller_problems
        closed = first_run_closed()
        if closed:
            return closed
        if not request.headers.get("content-type", "").startswith("application/json"):
            return JSONResponse({"error": "JSON only"}, status_code=415)     # a form from another site cannot send it
        body = await api_body(request)
        if body is None:
            return JSONResponse({"error": "a JSON object: {code, answers, password, controller}", "wrong": {}}, status_code=400)
        who = address(request)
        until = control.setup_code_locked(who)
        if until:
            return code_waits(until)
        first = first_machines(await run_in_threadpool(setupmod.detect, False))
        given, nodes, wrong = await run_in_threadpool(json_answers, body.get("answers"), first)
        hoster = str(body.get("hoster") or "")
        answers = {}
        if not wrong:
            answers = await run_in_threadpool(first_run_answers, given, nodes, bool(hoster))
            wrong.update(setupmod.check(answers))
            for mine, his in (("nodes.0.preset", THIS_PRESET["id"]), ("nodes.0.apps", "this_apps")):
                if first and mine in wrong and "nodes" not in (body.get("answers") or {}):
                    wrong[his] = wrong[mine]        # said at the question Kiwi asked
        pw = body.get("password") if isinstance(body.get("password"), str) else ""
        if len(pw.strip()) < MIN_PASSWORD:
            wrong["password"] = "The password needs %d characters at least." % MIN_PASSWORD
        c = body.get("controller")
        if not isinstance(c, dict):
            wrong["controller"] = "An object: {name, key}, the controller's name and its controller key."
            c = {}
        # (not chosen: the kind of the controller's key, so that a controller with classic keys still starts a network)
        combined = str(given.get("store_keys") or "").strip() == "combined" if given.get("store_keys") \
            else storemod.is_public(str(c.get("key") or "")) and storemod.is_pq(str(c.get("key") or ""))
        if isinstance(answers, dict) and not given.get("store_keys"):
            answers["store_keys"] = "combined" if combined else "classic"
        for k, why in first_controller_problems((c.get("name"), c.get("key")), combined).items():
            wrong["controller.%s" % ("key" if k == "kind" else k)] = why
        if wrong:
            return JSONResponse({"error": next(iter(wrong.values())), "wrong": wrong}, status_code=400)
        code = str(body.get("code") or "")
        if not control.setup_code_ok(code, who):
            await asyncio.sleep(1)
            until = control.setup_code_locked(who)
            if until:
                return code_waits(until, wrong=True)
            why = "That is not the setup code. After five wrong tries, wait ten minutes."
            return JSONResponse({"error": why, "wrong": {"code": why}}, status_code=400)
        name, key = str(c["name"]).strip(), str(c["key"]).strip()
        try:
            recovery, _session = await run_in_threadpool(control.first_run, code, pw, answers, who, hoster, (name, key))
        except storemod.KindError as e:
            return JSONResponse({"error": str(e), "wrong": {"controller.key": str(e)}}, status_code=400)
        except KiwiError as e:
            closed = first_run_closed()
            if closed:
                return closed
            return JSONResponse({"error": str(e), "wrong": {}}, status_code=400)
        # the network is made: from here on the answer always carries the recovery key, which is shown this
        # once (a retry gets 409). What fails of the rest is null, and `error` says what to do instead.
        network = token = None
        try:
            network = await run_in_threadpool(control.first_network)
        except Exception as e:      # noqa: BLE001 - whatever it was, the recovery key must still reach the app
            util.warn("first-run setup: the network's details could not be read: %s" % e)
        try:
            token = control.controller_token(name)
        except Exception as e:      # noqa: BLE001
            util.warn("first-run setup: no token for the controller %s: %s" % (name, e))
        try:
            control.note_kind(name, "phone")        # the first run from the Kiwi app: the phone is the first controller
        except OSError as e:
            util.warn("first-run setup: what %s is could not be noted: %s" % (name, e))
        error = "" if network is not None and token is not None else (
            "The network is made. Write down the recovery key now: it is shown only this once. "
            "Then log in on the control page with the password.")
        return JSONResponse({"recovery_key": recovery, "token": token, "network": network, "error": error},
                            headers={"Cache-Control": "no-store"})

    @app.post("/api/setup/code")
    async def api_setup_code(request: Request):
        """{code} -> {ok: true}: is it the setup code? Kiwi asks on its first page, before all the questions. A wrong one
        (400) counts as at the end: five, and the address waits (429)."""
        closed = first_run_closed()
        if closed:
            return closed
        if not request.headers.get("content-type", "").startswith("application/json"):
            return JSONResponse({"error": "JSON only"}, status_code=415)
        body = await api_body(request) or {}
        who = address(request)
        until = control.setup_code_locked(who)
        if until:
            return code_waits(until)
        if not control.setup_code_ok(str(body.get("code") or ""), who):
            await asyncio.sleep(1)
            until = control.setup_code_locked(who)
            if until:
                return code_waits(until, wrong=True)
            why = "That is not the setup code. After five wrong tries, wait ten minutes."
            return JSONResponse({"error": why, "wrong": {"code": why}}, status_code=400)
        return JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})

    async def hoster_answer(handle):
        # Kiwi opens the login address from this first answer. It asks again only for the list of servers.
        s = control.hoster_state(handle) or {}
        for _ in range(150):
            if s.get("state") != "starting":
                break
            await asyncio.sleep(0.1)
            s = control.hoster_state(handle) or {}
        return JSONResponse({"handle": handle, "url": s.get("url") or "", "user_code": s.get("user_code") or "",
                             "state": s.get("state") or "failed", "error": s.get("error") or ""},
                            headers={"Cache-Control": "no-store"})

    @app.post("/api/setup/hoster")
    async def api_setup_hoster(request: Request):
        """{code, hoster} -> {handle, url, user_code, state, error}: the page's "Sign in and pick it", for the
        Kiwi app, which opens `url` in a browser. Then GET /api/setup/hoster/{handle} lists the servers."""
        closed = first_run_closed()
        if closed:
            return closed
        if not request.headers.get("content-type", "").startswith("application/json"):
            return JSONResponse({"error": "JSON only"}, status_code=415)
        body = await api_body(request) or {}
        who = address(request)
        until = control.setup_code_locked(who)
        if until:
            return code_waits(until)
        hoster = str(body.get("hoster") or "")
        if hoster not in providersmod.hosters():
            why = "Kiwi Server signs in at %s." % " or ".join(providersmod.hosters())
            return JSONResponse({"error": why, "wrong": {"hoster": why}}, status_code=400)
        code = str(body.get("code") or "")
        if not control.setup_code_ok(code, who):
            await asyncio.sleep(1)
            until = control.setup_code_locked(who)
            if until:
                return code_waits(until, wrong=True)
            why = "That is not the setup code. After five wrong tries, wait ten minutes."
            return JSONResponse({"error": why, "wrong": {"code": why}}, status_code=400)
        try:
            handle = await run_in_threadpool(control.hoster_start, hoster, code, who)
        except KiwiError as e:
            return JSONResponse({"error": str(e), "wrong": {}}, status_code=400)
        return await hoster_answer(handle)

    @app.get("/api/setup/hoster/{handle}")
    def api_setup_hoster_state(handle: str):
        """{state (starting, signing-in, listed, failed), url, user_code, error, servers: [{id, name, address}]}:
        how the sign-in goes; `servers` once listed. The handle is what the setup code gave. 409 as the other
        setup routes after the first run or while this machine is taken into a network; 404: no such handle."""
        closed = first_run_closed()
        if closed:
            return closed
        s = control.hoster_state(handle)
        if s is None:
            return JSONResponse({"error": "no such sign-in"}, status_code=404)
        return JSONResponse({"state": s["state"], "url": s["url"], "user_code": s["user_code"], "error": s["error"],
                             "servers": [{"id": r["id"], "name": r.get("name") or r.get("label") or "", "address": r["address"]}
                                         for r in s["rows"]]}, headers={"Cache-Control": "no-store"})

    @app.post("/api/join-me")
    @app.post("/api/adopt")          # the word list of 8 Dec 2026; the old name stays
    async def api_join_me(request: Request):
        """A starter, taken into a network that exists: its control node proves it has the code from this
        machine's screen (without sending it) and sends the key it will come in with (Control.join_as_starter)."""
        try:
            body = await request.json()
        except ValueError:
            body = {}
        try:
            out = await run_in_threadpool(control.join_as_starter, str(body.get("nonce") or ""), str(body.get("mac") or ""),
                                          str(body.get("key") or ""),
                                          str(body.get("network") or ""), address(request))
        except KiwiError as e:
            await asyncio.sleep(1)
            return JSONResponse({"error": str(e)}, status_code=403)
        return out

    @app.get("/setup")
    def setup_form(request: Request):
        if not control.fresh():
            return login_page()
        if control.joined():
            return page("joined.html", network=control.joined())
        return setup_page(host=request.headers.get("host", ""))

    @app.post("/setup")
    @in_a_thread
    async def setup_do(request: Request):
        if not control.fresh():
            return login_page()
        from . import setup as setupmod
        sent = await request.form()
        form = dict(sent)
        form.update({k: [str(v) for v in sent.getlist(k)] for k in form if re.fullmatch(r"nodes\.\d+\.apps", k)})
        answers = await run_in_threadpool(setup_answers, form)
        shown = dict(answers, code=form.get("code", ""))
        errors = setupmod.check(answers)
        pw = str(form.get("password", "")).strip()
        if len(pw) < 12:
            errors["password"] = "The password needs 12 characters at least."
        elif pw != str(form.get("again", "")).strip():
            errors["password"] = "The two passwords are not the same."
        if not errors and not control.setup_code_ok(str(form.get("code", "")), address(request)):
            await asyncio.sleep(1)
            errors["code"] = "That is not the setup code. After five wrong tries, wait ten minutes."
        if errors:
            return await run_in_threadpool(setup_page, shown, errors, "Something is missing below.", request.headers.get("host", ""))
        try:
            recovery, token = await run_in_threadpool(control.first_run, str(form.get("code", "")), pw, answers, address(request),
                                                      str(form.get("hoster") or ""))
        except KiwiError as e:
            return await run_in_threadpool(setup_page, shown, {}, str(e), request.headers.get("host", ""))
        mine = control.csrf(token) if token else ""
        control.recovery_shown(recovery, mine)
        r = page("recovery.html", recovery=recovery, alone=answers.get("master_where") == "none", csrf=mine)
        secure = request.url.scheme == "https"
        logged_in(r, token, secure)
        return r

    async def upload(request, limit):
        """A multipart form whose body may be `limit` bytes: ({field: text}, {field: bytes}),
        or "large" or "broken" when it is not. The file stays in memory. What is over the limit
        is read and dropped, not kept: a browser shows the answer only once it has sent it all."""
        from starlette.formparsers import MultiPartException, MultiPartParser
        seen = 0

        async def body():
            nonlocal seen
            async for chunk in request.stream():
                seen += len(chunk)
                if seen <= limit:
                    yield chunk
            if seen > limit:
                raise MultiPartException("too large")     # (the parser closes what it opened)
        try:
            declared = int(request.headers.get("content-length") or 0)
        except ValueError:
            declared = 0
        multipart = request.headers.get("content-type", "").startswith("multipart/form-data")
        if declared > limit or not multipart:
            async for _chunk in request.stream():
                pass
            return "large" if declared > limit else "broken"
        parser = MultiPartParser(request.headers, body(), max_files=1, max_fields=8)
        parser.spool_max_size = limit
        try:
            form = await parser.parse()
        except MultiPartException:
            return "large" if seen > limit else "broken"
        except ClientDisconnect:            # (gone half way: nobody reads the answer)
            return "broken"
        try:
            fields, files = {}, {}
            for key, value in form.multi_items():
                if isinstance(value, str):
                    fields[key] = value
                else:
                    files[key] = await value.read()
            return fields, files
        finally:
            await form.close()

    # One network backup sent at a time: the setup code is in the form, so each one is read (up to COPY_MAX, in
    # memory) before it can be checked; whoever sends more at once, or never finishes sending, is refused.
    restoring = asyncio.Lock()

    async def drained(request):
        """The rest of a body, read and dropped: a browser shows the answer only once it has sent it all."""
        with contextlib.suppress(ClientDisconnect):
            async for _chunk in request.stream():
                pass

    # What the setup page asks of a machine or an offsite host can take minutes, each in one of the server's threads: with all of
    # them waiting nobody else had an answer
    FETCHES = 3
    fetching = [0]

    async def fetched(run, *args):
        if fetching[0] >= FETCHES:
            raise util.NamedError("setup-busy", "%d network backups are asked for at this moment. Try again in a minute" % FETCHES)
        fetching[0] += 1
        try:
            return await run_in_threadpool(run, *args)
        finally:
            fetching[0] -= 1

    @app.post("/setup/fetch")
    async def setup_fetch(request: Request):
        """A network back from the network backup one of its machines keeps (Control.restore_from)."""
        if not control.fresh():
            return login_page()
        form = await request.form()
        machine, code = (str(form.get(k, "")).strip() for k in ("machine", "code"))
        try:
            _recovery, token = await fetched(control.restore_from, code, str(form.get("password", "")), machine,
                                            str(form.get("recovery", "")), address(request))
        except KiwiError as e:
            await asyncio.sleep(1)
            said = str(e)
            return await run_in_threadpool(setup_page, None, None, None, request.headers.get("host", ""),
                                           said[:1].upper() + said[1:] + ("" if said.endswith((".", "?")) else "."), code, machine)
        if not token:
            return login_page()
        return network_is_back(request, RedirectResponse("/", status_code=303), token)

    @app.post("/setup/offsite")
    async def setup_offsite(request: Request):
        """A network back from the newest network backup at a backup server's offsite host, with its login and the recovery key
        (Control.restore_offsite). An SFTP server's host key is shown first, and the password goes there once it is confirmed."""
        if not control.fresh():
            return login_page()
        form = await request.form()
        url, user, code, fp = (str(form.get(k, "")).strip() for k in ("url", "user", "code", "fingerprint"))
        pw = str(form.get("password", ""))

        async def back(why, fingerprints=()):
            said = why[:1].upper() + why[1:] + ("" if not why or why.endswith((".", "?")) else ".")
            return await run_in_threadpool(setup_page, None, None, None, request.headers.get("host", ""), said or None, code, None,
                                           {"url": url, "user": user, "error": said, "fingerprints": list(fingerprints)})
        if pw != str(form.get("again", "")):
            return await back("The two passwords differ")
        try:
            from . import offsite as offsitemod
            if offsitemod.where(url)[0] == "sftp" and not fp:
                keys = await fetched(control.offsite_host_keys, code, url, address(request))
                return await back("", keys)
            _recovery, token = await fetched(control.restore_offsite, code, pw, url, user, str(form.get("offsite_password", "")),
                                                       str(form.get("recovery", "")), address(request), fp)
        except NOT_FETCHED as e:
            await asyncio.sleep(1)
            return await back(not_fetched(e)[0])
        if not token:
            return login_page()
        return network_is_back(request, RedirectResponse("/", status_code=303), token)

    # what the offsite host's address or answer can do to urllib, ssh-keyscan and sftp
    NOT_FETCHED = (KiwiError, OSError, ValueError, subprocess.TimeoutExpired, http.client.HTTPException)

    def not_fetched(e, offsite=True):
        """(why no network backup was fetched, its fixed word). Only a refusal of our own is repeated: another's text may hold what
        was typed. `offsite`: it was asked of an offsite host, not of a machine."""
        if isinstance(e, KiwiError):
            return str(e), getattr(e, "name", "")
        kind = type(e).__name__
        util.warn("restore: no network backup was fetched (%s)" % kind)
        if offsite and isinstance(e, (ValueError, http.client.InvalidURL)):
            return "that is no offsite address: a port that is no number, or a character it cannot hold", "offsite-address"
        if offsite and isinstance(e, (subprocess.TimeoutExpired, TimeoutError, ConnectionError, http.client.HTTPException)):
            return "the offsite host does not answer (%s)" % kind, "offsite-unreachable"
        return "no network backup was fetched (%s)" % kind, ""

    def network_is_back(request, r, token):
        """The answer once the network is back: logged in, and a first look at the machines."""
        control.look()
        secure = request.url.scheme == "https"
        logged_in(r, token, secure)
        return r

    @app.post("/setup/restore")
    async def setup_restore(request: Request):
        """A network back from its copy, on a machine with nothing on it (Control.restore_run)."""
        if not control.fresh():
            return login_page()
        host = request.headers.get("host", "")

        async def again(why, code="", status=200, _reason=""):
            r = await run_in_threadpool(setup_page, None, None, None, host, why, code)
            r.status_code = status
            return r

        async def done(recovery, token, _key):
            if not token and not recovery:
                return login_page()
            # an older network backup had no secret store: this machine made one, and its recovery key is shown once
            if recovery:
                mine = control.csrf(token) if token else ""
                control.recovery_shown(recovery, mine)
                r = await run_in_threadpool(page, "recovery.html", recovery=recovery, restored=True, csrf=mine)
            else:
                r = RedirectResponse("/", status_code=303)
            return network_is_back(request, r, token) if token else r
        return await restore_asked(request, again, done)

    @app.post("/api/setup/restore")
    async def api_setup_restore(request: Request):
        """The same for the Kiwi app: the form's fields (multipart: code, copy, recovery, password, again, unsigned) and
        `controller_name`, `controller_key` of the phone -> {recovery_key, token, network, controller, role, controllers, error},
        as POST /api/setup answers; `controllers`: the others in the network backup, one removed since it was made among them.
        `recovery_key` only where this machine made a new one; `role` "": the network counts roles
        and does not know whose this phone is, which an admin sets with the network password. Refused: {error, reason}."""
        closed = first_run_closed()
        if closed:
            return closed

        async def again(why, _code="", status=200, reason=""):
            until = control.setup_code_locked(address(request)) if reason == "code" else None
            if until:
                return code_waits(until, wrong=True)
            return JSONResponse({"error": why, "reason": reason}, status_code=400 if status == 200 else status,
                                headers={"Cache-Control": "no-store"})

        async def done(recovery, _token, keys):
            return await back_on_phone(recovery, keys)
        return await restore_asked(request, again, done, phone=True)

    PHONE = ("controller_name", "controller_key", "controller_key_pq")      # (the phone does not know the network's kind of keys)

    async def back_on_phone(recovery, keys):
        """The Kiwi app's answer once the network is back, whichever way it came: `keys` are the phone's controller keys, of which the
        network has one."""
        control.look()
        return JSONResponse(await run_in_threadpool(phone_answer, recovery, keys), headers={"Cache-Control": "no-store"})

    def phone_answer(recovery, keys):
        got = {"recovery_key": recovery, "token": None, "network": None, "controller": None, "controller_key": None, "role": "",
               "controllers": [], "error": ""}

        def itself():
            name, got["controller_key"] = next((n, k) for n, k in control.controllers() if k and k in keys)
            got["controller"] = name
            got.update(token=control.controller_token(name), role=control.role_of(name, controller=True))
        # whatever fails from here on: the network is back, and a new recovery key is shown this once
        for part in (lambda: got.update(network=control.first_network()), itself,
                     lambda: got.update(controllers=[n for n in control.restored_who() if n != got["controller"]])):
            try:
                part()
            except Exception as e:      # noqa: BLE001
                util.warn("restore: the network is back, but not all of the answer for the phone: %s" % e)
                got["error"] = "The network is back. Log in on the control page with the password."
        if got["token"] is None:
            got["error"] = "The network is back. Log in on the control page with the password."
        if got["controller"]:
            try:
                control.note_kind(got["controller"], "phone")
            except OSError as e:
                util.warn("restore: that %s is a phone was not noted: %s" % (got["controller"], e))
        return got

    def not_back(request, why, reason, status=400, **more):
        """A refusal of the two ways below: {error, reason}. After five wrong tries 429, with `locked_until` too."""
        until = control.setup_code_locked(address(request)) if reason == "code" else None
        if until:
            return code_waits(until, wrong=True)
        said = why[:1].upper() + why[1:] + ("" if why.endswith((".", "?")) else ".")
        return JSONResponse(dict(more, error=said, reason=reason), status_code=status, headers={"Cache-Control": "no-store"})

    async def asked_by_phone(request):
        """What the two ways below check first: ({field: text}, None), or (None, the refusal). The setup code comes before
        anything else that was sent is looked at."""
        closed = first_run_closed()
        if closed:
            return None, closed
        if not request.headers.get("content-type", "").startswith("application/json"):
            return None, not_back(request, "JSON only", "broken", 415)       # a form from another site cannot send it
        wrong_code = "That is not the setup code. After five wrong tries, wait ten minutes."
        if control.setup_code_locked(address(request)) is not None:
            return None, not_back(request, wrong_code, "code", 429)
        body = await api_body(request)
        sent = {k: v for k, v in (body or {}).items() if isinstance(v, str)}
        if body is None or any(re.search("[\ud800-\udfff]", v) for v in sent.values()):      # (half a character: no text)
            return None, not_back(request, "a JSON object, each field a text", "broken")
        if not control.setup_code_ok(sent.get("code", "").strip(), address(request)):
            await asyncio.sleep(1)
            return None, not_back(request, wrong_code, "code")
        if any(body.get(k) is not None and k not in sent for k in ("password", "new_password")):
            return None, not_back(request, "The password needs %d characters at least." % MIN_PASSWORD, "password")
        return sent, None

    async def tried(request, run, *args, offsite=True):
        """(what `run` gives, None), or (None, the refusal)."""
        try:
            return await fetched(run, *args), None
        except NOT_FETCHED as e:
            closed = first_run_closed()     # (another restore was done first)
            if closed:
                return None, closed
            if getattr(e, "name", "") == "password":
                return None, not_back(request, "The password needs %d characters at least." % MIN_PASSWORD, "password")
            await asyncio.sleep(1)
            return None, not_back(request, *not_fetched(e, offsite))

    async def brought_back(request, sent, run, *args, offsite=True):
        """`run` (Control.restore_from or restore_offsite) for the phone that asks, and the answer to it."""
        who = tuple(sent.get(k, "").strip() for k in PHONE)
        got, no = await tried(request, functools.partial(run, *args, controller=who), offsite=offsite)
        return no or await back_on_phone(got[0], who[1:])

    @app.post("/api/setup/fetch")
    async def api_setup_fetch(request: Request):
        """/setup/fetch for the Kiwi app: {code, machine, recovery, password, controller_name, controller_key} -> what POST
        /api/setup/restore answers (`recovery_key` is always null). Send `new_password` for this page, or `password`
        for an older machine that refused the recovery key alone.
        The answer comes when the network is back, after copylogin.WAIT seconds and a restore at most. Refused: {error, reason};
        `reason` is code (429 with `locked_until` after five wrong tries), broken (no JSON object), password (too short),
        not-a-recovery-key, copy-address, copy-unreachable, copy-none (that machine keeps no network backup),
        copy-login-refused (recovery key and password do not fit together), copy (what came is no network backup), copy-key-wrong,
        copy-needs-passphrase, unsigned-copy, controller-name, controller-key or controller-refused; else "". 409: first_run_closed."""
        sent, no = await asked_by_phone(request)
        if no:
            return no
        pw = sent.get("password") or sent.get("new_password", "")
        if pw and len(pw.strip()) < MIN_PASSWORD:
            return not_back(request, "The password needs %d characters at least." % MIN_PASSWORD, "password")
        run = functools.partial(control.restore_from, new_password=sent.get("new_password"))
        return await brought_back(request, sent, run, sent["code"].strip(), sent.get("password"),
                                  sent.get("machine", "").strip(), sent.get("recovery", ""), address(request), offsite=False)

    @app.post("/api/setup/offsite")
    async def api_setup_offsite(request: Request):
        """/setup/offsite for the Kiwi app: {code, url, user, offsite_password, recovery, password, again, fingerprint,
        controller_name, controller_key} -> as /api/setup/fetch; `password`: the new one of the network. An sftp:// address without
        `fingerprint` is refused with the reason offsite-confirm and `fingerprints`, the server's host keys as it shows them now
        (`code` and `url` are enough for that, nothing else is looked at): a person compares them with the provider's, and the one
        confirmed is sent as `fingerprint` with the rest. Refused as there; `reason` is code, broken, password (too short, or
        `again` differs), not-a-recovery-key, offsite-address, offsite-confirm, offsite-host-key (not the one confirmed: nothing was sent
        there), offsite-user, offsite-login, offsite-none (no network backup there), offsite-unreachable, offsite-answer (no WebDAV
        server's), copy, copy-key-wrong, unsigned-copy, controller-name, controller-key or controller-refused; else ""."""
        from . import offsite as offsitemod
        sent, no = await asked_by_phone(request)
        if no:
            return no
        code, url, user, fp = (sent.get(k, "").strip() for k in ("code", "url", "user", "fingerprint"))
        pw = sent.get("password", "").strip()
        where, no = await tried(request, offsitemod.where, url)
        if not no and where[0] == "sftp" and not fp:
            keys, no = await tried(request, control.offsite_host_keys, code, url, address(request))
            no = no or not_back(request, "Is this the host key the SFTP server's provider shows? Confirm it first: no password was sent there.",
                                "offsite-confirm", fingerprints=keys)
        if no:
            return no
        if pw and len(pw) < MIN_PASSWORD:
            return not_back(request, "The password needs %d characters at least." % MIN_PASSWORD, "password")
        if pw != sent.get("again", "").strip():
            return not_back(request, "The two passwords are not the same.", "password")
        return await brought_back(request, sent, control.restore_offsite, code, pw, url, user, sent.get("offsite_password", ""),
                                  sent.get("recovery", ""), address(request), fp)

    async def restore_asked(request, again, done, phone=False):
        """What both take: `again(why, code, status, reason)` answers that it was refused, `done(recovery key, session, the
        phone's key)` that the network is back. `phone`: the phone that sends it becomes a controller."""
        wrong_code = "That is not the setup code. After five wrong tries, wait ten minutes."
        large = "That file is too large to be a network backup (%d MB at most)." % (COPY_MAX >> 20)
        if control.setup_code_locked(address(request)) is not None:     # five wrong tries: nothing of it is kept
            await drained(request)
            return await again(wrong_code, "", 429, "code")
        try:
            declared = int(request.headers.get("content-length") or 0)
        except ValueError:
            declared = 0
        if declared > COPY_MAX + 65536:     # said before a byte of it: refused without taking the one place for uploads
            await drained(request)
            return await again(large, "", 413, "large")
        if restoring.locked():
            await drained(request)
            return await again("Another network backup is being sent to this machine. Send yours again in a minute.", "", 429, "busy")
        async with restoring:
            return await restore_sent(request, again, done, wrong_code, large, phone)

    async def restore_sent(request, again, done, wrong_code, large, phone):
        started = time.monotonic()
        try:
            got = await asyncio.wait_for(upload(request, COPY_MAX + 65536), RESTORE_SEND_MAX)   # (the other fields, the form's lines)
        except asyncio.TimeoutError:
            got = "slow"
        # one that held the one place for uploads, until it timed out or a while before it failed, locks its address out at
        # once (five tries at 180 s each would never add up within ten minutes); one that broke off at once is a wrong try
        if got == "slow" or (got in ("broken", "large") and time.monotonic() - started >= RESTORE_HELD_LONG):
            control.lock_out(address(request))
        elif got == "broken":
            control.wrong_try(address(request))
        if got == "slow":
            return await again("The network backup took too long to arrive. Send it again.", "", 408, "slow")
        if got == "large":
            return await again(large, "", 413, "large")
        if got == "broken":
            return await again("The form did not arrive whole. Choose the network backup and send it again.", "", 200, "broken")
        fields, files = got
        code, pw = fields.get("code", "").strip(), fields.get("password", "").strip()
        if not control.setup_code_ok(code, address(request)):           # first: the file goes at once
            files.clear()
            await asyncio.sleep(1)
            return await again(wrong_code, code, 200, "code")
        if not files.get("copy"):
            return await again("Choose the network backup: a file named fleet-….tar or fleet-….tar.enc.", code, 200, "copy")
        if len(files["copy"]) > COPY_MAX:
            return await again(large, code, 413, "large")
        # Only the opened store tells whether a password is needed. Never set an unconfirmed one.
        same = pw == fields.get("again", "").strip()
        who = tuple(fields.get(k, "").strip() for k in PHONE) if phone else None
        try:            # (the field takes the recovery key, or an older network backup's backup passphrase)
            recovery, token = await run_in_threadpool(control.restore_run, code, pw if same else "", files["copy"], fields.get("recovery", ""),
                                                      address(request), fields.get("unsigned") == "1", who)
        except KiwiError as e:
            if util.named(e, "password"):
                why = "The password needs 12 characters at least." if len(pw) < MIN_PASSWORD else "The two passwords are not the same."
                return await again(why, code, 200, "password")
            await asyncio.sleep(1)
            said = str(e)
            return await again(said[:1].upper() + said[1:] + ("" if said.endswith(".") else "."), code, 200, getattr(e, "name", ""))
        return await done(recovery, token, who[1:] if who else ())

    @app.post("/recovery-kept")
    def recovery_kept(request: Request, typed: str = Form(""), restored: str = Form(""), alone: str = Form(""), csrf: str = Form("")):
        """The new network's recovery key, its last characters typed back once before the way on (backlog 224)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        if control.recovery_kept(typed, csrf, u, address(request)):
            return went(request, "/", "Recovery key kept.")
        key = control.recovery_again(csrf)
        if not key:         # shown more than a quarter of an hour ago: if it was not kept, a new one takes its place
            return recovery_page(request, error="The recovery key is no longer shown. Not kept? Make a new one here.")
        return page("recovery.html", recovery=key, restored=restored == "1", alone=alone == "1", csrf=csrf,
                    error="Those are not its last 8 characters. Compare what you wrote down.")

    def accounts_out():
        at = urllib.parse.urlsplit((control.admin_client() or {}).get("issuer") or "")
        return "https://%s/ui/logout" % at.netloc if at.scheme == "https" and at.netloc else ""

    def names_here(request):
        """Who logged in with this browser before, its own word alone: nothing here says which names there are (outside review, 29 Dec 2026)."""
        return [n for n in (request.cookies.get(BEEN) or "").split(".") if re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", n)][:5]

    def login_view(request, error=None, account=None, out=False, damage=None, typed=False):
        """After logout, end the accounts' sign-in too. Its cookie goes only to the same site. A network with one password shows it beside
        the accounts' login while Control.login would take it. `typed`: one was, and it was wrong."""
        accounts = not damage and control.network_mode() == "accounts"
        names = names_here(request) if accounts and not control.locked() else []
        if account is None:
            account = accounts or control.account_login()
        here, there = (request.url.hostname or "").split("."), accounts_out()
        r = page("login.html", locked=control.locked(), auto=control.auto_state(), damaged=damage or control.damaged(), account_login=account,
                    error=error, out=out, accounts_out=there, keys_wait=control.OPENING_DUE if control._opening_due() else "", names=names,
                    accounts=accounts, password=not account or not accounts and control.password_shown(),
                    emergency=account and not accounts and control.password_emergency(), typed=typed,
                    help=not account and not damage and bool(control.admin_accounts()),
                    same_site=len(here) > 2 and here[1:] == (urllib.parse.urlsplit(there).hostname or "").split(".")[1:],
                    domain=(control.fleet_info() or {}).get("domain") or "")
        if names:
            r.headers["Cache-Control"] = "no-store"
        return r

    @app.get("/login/help")
    def login_help(request: Request):
        if control.fresh():
            return RedirectResponse("/setup", status_code=303)
        accounts = control.network_mode() == "accounts"
        # (nobody is logged in: the same rows for everybody, by what the login page shows, never how many admins or devices there are)
        rows = [uimod.row("Another admin", "Sends you a reset link",
                          info="In Accounts, choose your name and Reset link. It sets a new password and second factor."),
                uimod.row("Your phone or computer", "Makes a reset link in Kiwi or Kiwi Server",
                          info="Use your own device in Controllers. In Kiwi or Kiwi Server, choose your name and Reset link."),
                ] if accounts or control.account_login() else []
        recover = "/login/recovery" if accounts else "/recover"
        rows.append(uimod.row("Recovery key", "Logs you in once. All admins are told." if accounts else "Sets a new network password", go=recover))
        return page("login-help.html", parts=uihtml.draw([uimod.group(rows=rows)], PageCtx(request, {"machines": []})), recover=recover,
                    domain=(control.fleet_info() or {}).get("domain"), password=not accounts and control.password_shown(), accounts_out=accounts_out())

    @app.get("/login")
    def login_form(request: Request, out: str = ""):
        if control.fresh():
            return RedirectResponse("/setup", status_code=303)
        return login_view(request, out=out == "1")

    @app.post("/login")
    def login(request: Request, password: str = Form("")):
        token = control.login(password, address(request), look=True)    # needs the password itself: nothing to forge
        if not token:
            time.sleep(1)
            return login_view(request, control.login_why or "Wrong password. After five tries, wait ten minutes.", typed=True)
        if token.startswith(emergencylogin.PENDING):
            return who_view(token)
        r = RedirectResponse("/", status_code=303)
        secure = request.url.scheme == "https"
        logged_in(r, token, secure)
        return r

    RECOVERY_MARK = "kiwi_recovery_login"

    @app.get("/login/recovery")
    def recovery_login_form(request: Request, wrong: str = ""):
        if control.network_mode() != "accounts":
            raise HTTPException(404)
        mark = request.cookies.get(RECOVERY_MARK)
        if mark and control.emergency_logins.waits(mark):
            r = who_view(mark)
            r.delete_cookie(RECOVERY_MARK, path="/login/recovery")
            return r
        r = page("login-recovery.html", wrong=wrong == "1")
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.post("/login/recovery")
    def recovery_login(request: Request, recovery: str = Form("")):
        """Redirect even on failure. History holds a GET, and only the single-use question survives the POST."""
        if control.network_mode() != "accounts":
            raise HTTPException(404)
        try:
            mark = control.open_with_recovery(recovery, address(request), login=True)
        except storeopen.Damaged:
            raise
        except KiwiError:               # (files are missing: the login page says which)
            return RedirectResponse("/login", status_code=303)
        r = RedirectResponse("/login/recovery" if mark else "/login/recovery?wrong=1", status_code=303, headers={"Cache-Control": "no-store"})
        if mark:
            r.set_cookie(RECOVERY_MARK, mark, path="/login/recovery", httponly=True, samesite="strict",
                         secure=request.url.scheme == "https", max_age=emergencylogin.PENDING_SECONDS)
        return r

    def who_view(token, error=""):
        """Only after the right password or recovery key may the page show the admins' names."""
        ones = control.emergency_logins
        r = page("who.html", mark=token, names=ones.known(), why=ones.why_of(token), error=error)
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.post("/login/who")
    def login_who(request: Request, mark: str = Form(""), person: str = Form(""), known: str = Form("")):
        """The name for an emergency login; any name is taken (emergencylogin.py)."""
        try:
            token = control.emergency_logins.enter(mark, known or person, address(request))
        except KiwiError as e:
            return who_view(mark, str(e))
        if not token:
            return login_view(request, "That took too long. Log in again.")
        r = page("arrived.html", to="/", resume=True) if control.network_mode() == "accounts" else RedirectResponse("/", status_code=303)
        logged_in(r, token, request.url.scheme == "https")
        return r

    # ---- the lock screen (pagelock.py): these answer a locked login too ----
    @app.get("/page-lock")
    def page_lock_state(request: Request):
        """{state: open, locked or "" (no login), left: seconds, mark: which login}, for the page's script. No use of the page."""
        tok = None if getattr(request.state, "lan_only", False) else request.cookies.get(COOKIE)
        state, left = control.page_state(tok)
        return JSONResponse({"state": state, "left": math.floor(left), "mark": control.page_mark(tok) if state else ""},
                            headers={"Cache-Control": "no-store"})

    @app.post("/page-used")
    def page_used(request: Request, csrf: str = Form("")):
        """Somebody clicked or typed on the page: keep_session moves the login's last use on."""
        if not posted(request, csrf):
            if own_mark(request, csrf):
                return JSONResponse({"error": "locked"}, status_code=423, headers={pagelock.HEAD: "1", "Cache-Control": "no-store"})
            return JSONResponse({"error": "log in"}, status_code=401)
        return Response(status_code=204)

    def own_mark(request, csrf):
        """This browser's login, open or locked, when the form is one of its own pages'."""
        tok = None if getattr(request.state, "lan_only", False) else request.cookies.get(COOKIE)
        return tok if tok and control.page_login(tok)[1] and util.same_mark(control.csrf(tok), csrf) else None

    @app.post("/lock-page")
    def lock_page_now(request: Request, csrf: str = Form("")):
        """Lock now, for every tab of this browser."""
        tok = own_mark(request, csrf)
        if not tok:
            return login_page()
        control.lock_page(tok)
        r = JSONResponse({"state": "locked"}) if wants_json(request) else RedirectResponse("/", status_code=303)
        return marked_locked(request, r)

    @app.post("/unlock-page")
    def unlock_page(request: Request, password: str = Form(""), back: str = Form("/"), csrf: str = Form("")):
        """The locked login goes on with the network password (Control.unlock_page)."""
        tok = own_mark(request, csrf)
        if not tok:
            return JSONResponse({"error": "log in"}, status_code=401) if wants_json(request) else login_page()
        new = control.unlock_page(tok, password, address(request))
        if not new:
            time.sleep(1)
            if not control.page_login(tok)[1]:          # (ended meanwhile)
                return JSONResponse({"error": "log in"}, status_code=401) if wants_json(request) else login_page()
            error = "Wrong password. After five tries, wait ten minutes."
            return JSONResponse({"error": error}, status_code=403) if wants_json(request) else locked_page(request, own_place(back), error)
        r = JSONResponse({"left": math.floor(control.page_state(new)[1])}) if wants_json(request) else RedirectResponse(own_place(back), status_code=303)
        logged_in(r, new, request.url.scheme == "https")
        return r

    ACCOUNT_STATE = "kiwi_login_state"
    BEEN = "kiwi_been"                  # who logged in with this browser, for its login page
    confirmations = freshlogin.FreshLogins(control)

    def account_redirect(c, home, about):
        where, state = playmod.begin(control._session_key, c["client"], control.play_conf(c["issuer"]), home, fresh=True, about=about)
        r = RedirectResponse(where, status_code=303, headers={"Cache-Control": "no-store"})
        r.set_cookie(ACCOUNT_STATE, state, httponly=True, samesite="lax", secure=True, max_age=600)
        return r

    def fresh_login(request, what, typed):
        """Keep just the fields used by this action. Only a CSRF-checked page login can start one."""
        c, home = control.admin_client(), control.admin_back()
        if not c or not home or not getattr(request.state, "posted", False):
            raise KiwiError("Log in with your admin account first.")
        key = control.recovery_pending() if what == "recovery" else control.keys_pending_key()
        ref = confirmations.begin(request.cookies.get(COOKIE), what, typed, key)
        return account_redirect(c, home, "confirm:" + ref)

    @app.get("/login/account")
    def login_account(request: Request, unlock: str = "", back: str = "/"):
        """An admin logs in with their own account at the network's accounts (and its second factor there): the audit
        log names them (docs/design/compliance.md, proposal 2). Only with the store open. The accounts
        ask for the password every time, also of somebody who is signed in there. `unlock`: for the login that is locked here,
        in this tab ("1", then `back`) or in one of its own ("tab")."""
        c, home = control.admin_client(), control.admin_back()
        if not c or not home:
            return RedirectResponse("/login", status_code=303)
        about = ""
        if unlock and not getattr(request.state, "lan_only", False):
            who, login = control.page_login(request.cookies.get(COOKIE))
            place = "" if unlock == "tab" else base64.urlsafe_b64encode(own_place(back).encode()[:1000].decode(errors="ignore").encode()).decode()
            if who and (who.startswith("account:") or control.network_mode() == "accounts"):
                about = login + "." + place
            elif place:         # (the network password's login: its page goes on with the account)
                about = "." + place
        try:
            return account_redirect(c, home, about)
        except KiwiError as e:
            return login_view(request, str(e))

    @app.get("/login/back")
    def login_account_back(request: Request, code: str = "", state: str = "", error: str = ""):
        c, home = control.admin_client(), control.admin_back()
        if not c or not home:
            return RedirectResponse("/login", status_code=303)
        verifier, since, about = playmod.begun(control._session_key, request.cookies.get(ACCOUNT_STATE), state)
        confirming, joins = (about or "").startswith("confirm:"), (about or "").startswith("join:")
        fail = token = None
        if error or not code or not verifier:
            fail = "The sign-in did not finish%s." % (" (%s)" % error[:80] if error else "")
        else:
            try:        # (its groups as the accounts say them now: its role, may.GROUPS)
                person, groups = playmod.signed_in(control.play_conf(c["issuer"]), c["client"], c["secret"], code, verifier, home,
                                                   control.play_ca(), since=since, max_age=freshlogin.MAX_AGE if confirming else None)
            except KiwiError as e:
                fail = str(e)
        if confirming:
            proof = confirmations.confirm(about.partition(":")[2], "" if fail else person, () if fail else groups)
            r = page("finish.html", proof=proof) if proof else login_view(request, fail or freshlogin.EXPIRED)
            r.headers["Cache-Control"] = "no-store"
            r.delete_cookie(ACCOUNT_STATE)
            return r
        if joins:           # (no login of this browser: only the request of this device goes on)
            ident = about.partition(":")[2]
            r = join_page(request, ident, fail) if fail else join_shown(control.join_logins.login(ident, address(request), person, groups))
            r.delete_cookie(ACCOUNT_STATE)
            return r
        # (the browser sends no login along from the accounts' page, SameSite=Strict: the signed state says which one is locked)
        login, _, place = (about or "").partition(".")
        if not fail and login:
            token = control.unlock_person(login, person, address(request), groups)
            if not token:                   # somebody else, or it ended: a login of their own, and nothing of the one before
                control.end_login(login)
                login = place = ""
        token = token or (None if fail else control.login_person(person, address(request), groups))
        if not token:
            r = login_view(request, fail or "That account may not manage the network.", account=True)
            if verifier:
                r.delete_cookie(ACCOUNT_STATE)
            return r
        r = page("unlocked.html") if login and not place else page(
            "arrived.html", to=own_place(base64.urlsafe_b64decode(place).decode()) if place else "/",
            resume=not login and not place and control.network_mode() == "accounts")
        logged_in(r, token, True)
        # (lax: the accounts' page sends the browser here, and a strict one would not come along with the names of before)
        r.set_cookie(BEEN, ".".join([person] + [n for n in names_here(request) if n != person][:4]), path="/login", httponly=True, samesite="lax",
                     secure=True, max_age=90 * 86400)
        r.delete_cookie(ACCOUNT_STATE)
        return r

    # ---- a device joins by its person's login (joinlogin.py): the page its request named -------------------------------
    def join_shown(a, error=""):
        r = page("join.html", **joinlogin.page_of(control.join_logins, a, error))
        r.headers["Cache-Control"] = "no-store"
        r.status_code = 200 if a else 404
        return r

    def join_page(request, ident, error=""):
        return join_shown(control.join_logins.at(ident, address(request)), error)

    @app.get("/join/{ident}")
    def join_by_login(request: Request, ident: str):
        """The page of a request to join (POST /api/join with login). Its person logs in at the accounts, always anew. From another
        address than the request's, or with an id that is none, it says the same: over."""
        a = control.join_logins.at(ident, address(request))
        c, home = control.admin_client(), control.admin_back()
        if a and c and home and control.join_logins.shown(a)["state"] in ("login", "elsewhere") and control.account_login():
            try:
                return account_redirect(c, home, "join:" + a.id)
            except KiwiError as e:
                return join_shown(a, str(e))
        return join_shown(a)

    @app.post("/join/{ident}/add")
    def join_add(request: Request, ident: str, proof: str = Form("")):
        """Add, by the person who logged in on this page: `proof` is in the form of the page they came back to, once."""
        try:
            return join_shown(control.join_logins.confirm(ident, address(request), proof))
        except (KiwiError, OSError) as e:
            return join_page(request, ident, str(e))

    @app.post("/join/{ident}/password")
    def join_password(request: Request, ident: str, password: str = Form("")):
        """The network password there, in a network that has one: it opens the store, or is the yes (JoinLogins.password)."""
        try:
            error = control.join_logins.password(ident, address(request), password)
        except (KiwiError, OSError) as e:
            error = str(e)
        if error:
            time.sleep(1)
        return join_page(request, ident, error)

    @app.get("/recover")
    def recover_form():
        if control.fresh():
            return RedirectResponse("/setup", status_code=303)
        if control.network_mode() == "accounts":
            raise HTTPException(404)
        return page("recover.html")

    @app.post("/recover")
    def recover(request: Request, recovery: str = Form(""), password: str = Form(""), again: str = Form("")):
        if control.fresh():
            return RedirectResponse("/setup", status_code=303)
        if len(password.strip()) < 12:
            return page("recover.html", error="The password needs 12 characters at least.")
        if password.strip() != again.strip():
            return page("recover.html", error="The two passwords are not the same.")
        try:
            token = control.reset_password(recovery, password, address(request))
        except storeopen.Damaged:
            raise
        except KiwiError as e:
            return page("recover.html", error=str(e))
        if not token:
            time.sleep(1)
            return page("recover.html", error="That is not this network's recovery key. After five wrong tries, wait ten minutes.")
        pending = control.emergency_logins.begin("recovery-key", address(request)) if control.password_emergency() else None
        control.look()
        if pending:
            return who_view(pending)
        r = went(request, "/", "The new password is set: log in with it from now on.", who=(control.session(token), ""))
        secure = request.url.scheme == "https"
        logged_in(r, token, secure)
        control.audit("admin", "login", address=address(request))
        return r

    @app.post("/logout")
    def logout(request: Request, csrf: str = Form("")):
        """Log out, and Switch user on the lock screen: the login ends, locked or not, and while the store is closed too: it would go on
        with the store's next opening (outside review, 29 Dec 2026)."""
        r, token = login_page(), None if getattr(request.state, "lan_only", False) else request.cookies.get(COOKIE)
        if token and util.same_mark(control.csrf(token), csrf):
            control.logout(token)
            r = RedirectResponse("/login?out=1", status_code=303)
            r.delete_cookie(COOKIE)
            r.delete_cookie(pagelock.MARK)
        return r

    @app.post("/lock")
    def lock(request: Request, csrf: str = Form("")):
        u = posted(request, csrf)
        if u:
            control.lock_store(u)
        return login_page()

    @app.get("/")
    def index(request: Request):
        if control.fresh():
            return RedirectResponse("/setup", status_code=303)
        if not user(request):
            return login_page()
        if not classic(request):
            return shared_home(request)
        ms, st, _info = machines()
        from . import setup as setupmod
        devs = control.devices()
        up = {m["name"] for m in ms if m["state"] in ("ok", "warn", "bad")}
        silent = [s for s in control.health().get("services") or [] if not s["ok"] and s["host"] in up]
        two, carries = machtable.masters_now(machtable.masters_in_use(_info), ms)    # two masters in use: each, and whether it answers
        return page("index.html", request, "/", live=True, machines=ms, tiles=with_logins(tiles(ms), _info), looked=st.get("time"),
                    masters=two, carries=carries,
                    changed=[n for n in to_apply(ms, _info) if n != os.environ.get("KIWI_CONTROL_HOST")]
                            + [n for n in to_apply(ms, _info) if n == os.environ.get("KIWI_CONTROL_HOST")],
                    newer=to_update(ms, _info), stats=stats(ms, devs), wide=picture(ms, len(devs), 4, (_info or {}).get("linked")),
                    narrow=picture(ms, len(devs), 1, (_info or {}).get("linked")), silent=silent, now=time.time(),
                    error=st.get("error"), looking=control.looking, presets=setupmod.PRESETS, gone=control.gone(),
                    emergencies=control.emergencies(),
                    leftover=control.leftover_places())

    @app.get("/ack")
    def ack_page(request: Request, key: str = ""):
        """The link in an emergency message: Home, where the emergency has its "I have it" button."""
        return RedirectResponse("/#emergencies", status_code=303)

    @app.post("/ack")
    def ack_do(request: Request, key: str = Form(""), csrf: str = Form("")):
        who = posted(request, csrf)
        if not who:
            return login_page()
        try:
            control.ack(key, who)
        except KiwiError as e:
            return went(request, "/", error=e)
        return went(request, "/", "Acknowledged: no more messages about it.")

    @app.post("/api/v1/ack")
    async def api_ack(request: Request):
        """A computer or the app has it (kiwi-server control ack)."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            body = await request.json()
            await run_in_threadpool(control.ack, str(body.get("key") or ""), who)
        except (ValueError, AttributeError, KiwiError) as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return {"ok": True}

    def placed(rows=None):
        """The machines (machines()) and people's computers (`rows`: control.clients(), read here when
        None), each where it stands, worked out from where it reports from (machtable.where):
        (machines, status, fleet, desktops). The Machines page and the app's routes read the same."""
        ms, st, info = machines()
        if rows is None:
            try:
                rows = control.clients()
            except (KiwiError, OSError, ValueError):
                rows = []
        desks = machtable.desktops({r["name"]: {"kind": r.get("kind")} for r in rows}, {r["name"]: r for r in rows})
        machtable.where(ms, desks)
        return ms, st, info, desks

    def machines_table(q=""):
        """The Machines table as the page shows it, filtered by `q` (machtable.table): each site's machines,
        and its desktops under them. (machines, status, table)."""
        ms, st, info, desks = placed()
        try:
            titles = {m["name"]: m.get("title") for m in (control.schema() or {}).get("modules") or []}
        except (KiwiError, OSError, ValueError, KeyError):
            titles = {}
        ranges = machtable.mesh_of(machtable.masters_in_use(info))      # two masters in use: each with its range
        for m in ms:
            m["kind"] = KIND.get(m["role"], m["role"])
            m["mesh"] = ranges.get(m["name"], "")
            m["part_titles"] = [titles.get(n) or n for n in machtable.parts_first(m["modules"])]
            m["part_all"] = machtable.parts_first(m["modules"])    # its modules' names, each a chip, as in the app: as many as the width takes
        return ms, st, machtable.table(ms, q, titles, desks)

    @app.get("/machines")
    def machines_page(request: Request):
        if not user(request):
            return login_page()
        if not classic(request):
            return shared_machines(request)
        from . import setup as setupmod
        ms, st, t = machines_table(request.query_params.get("q") or "")
        try:            # is the router's address known? Else the two forms below ask for it
            import yaml
            router = setupmod.router_on_record(yaml.safe_load(util.read_text(os.path.realpath(control.fleet_path))) or {})
        except (OSError, ValueError, yaml.YAMLError):
            router = "?"
        return page("machines.html", request, "/machines", live=True, machines=ms, t=t, fresh=machtable.FRESH, router=router,
                    looked=st.get("time"), looking=control.looking,
                    presets=setupmod.PRESETS)

    @app.get("/services")
    def services_page(request: Request):
        """Every service, under its machine: to open, with its login and whether it answered."""
        if not user(request):
            return login_page()
        if not classic(request):
            return shared_services(request)
        ms, _st, info = machines()
        domain = "." + str((control.fleet_info() or {}).get("domain") or "home")
        state = control.health()
        rows = {s["site"]: s for s in state.get("services") or []}
        asked = {k: s["ok"] for k, s in rows.items()}
        now = time.time()
        try:
            hidden = control.onion()
        except KiwiError:               # the services are listed all the same
            hidden = {}
        by = {}
        for t in with_logins(tiles([m for m in ms if m["phase"] not in ("enroll", "build", "install", "invalid", "bare")]), info):
            t["public"] = not t["site"].endswith(domain)
            t["asked"], t["down"] = t["site"] in asked, asked.get(t["site"]) is False
            t["onion"] = hidden.get("%s.%s" % (t["site"].split(".", 1)[0], t["machine"]))
            t["bars"], t["uptime"] = healthmod.history(state, t["site"], now)
            t["ms"] = next((b["ms"] for b in reversed(t["bars"]) if b["ms"] is not None), None)
            t["since"] = (rows.get(t["site"]) or {}).get("since")
            by.setdefault(t["machine"], []).append(t)
        everything = [t for _m, ts in by.items() for t in ts]
        return page("services.html", request, "/services", live=True, by_machine=list(by.items()), everything=everything, now=now,
                    up=sum(1 for t in everything if t["asked"] and not t["down"]), down=sum(1 for t in everything if t["down"]),
                    public=sum(1 for t in everything if t["public"]), tor=sum(1 for t in everything if t["onion"]))

    def add_context():
        """What Add machine's steps depend on, for the page and the API alike: (fleet info, the master's name or "",
        the catalogue of roles and modules, the default gateway a machine of the network names: "" for none, "?"
        when the fleet file could not be read)."""
        from . import setup as setupmod
        info = control.fleet_info() or {}
        master = next((h["name"] for h in info.get("hosts") or [] if h.get("role") == "master" and not h.get("standby_of")), "")
        try:
            schema = control.schema() or {}
        except (KiwiError, OSError, ValueError):
            schema = {}
        try:
            import yaml
            router = setupmod.router_on_record(yaml.safe_load(util.read_text(os.path.realpath(control.fleet_path))) or {})
        except (OSError, ValueError, yaml.YAMLError):
            router = "?"
        return info, master, schema, router

    @app.get("/machines/add")
    def machines_add_page(request: Request):
        """Add machine: a step of kiwiserver.ui.add_machine_place (its choices and forms: addflow, as in Kiwi Server)."""
        if not user(request):
            return login_page()
        q = request.query_params
        info, master, schema, router = add_context()
        kind = q.get("kind") if q.get("kind") in [k for k, _t, _x in addflow.KINDS] else ""
        if kind == "desktop":           # (a desktop: Add device, at its desktop step; the API keeps the way)
            return RedirectResponse("/add?kind=pc&way=desktop", status_code=303)
        w = addflow.way(kind, q.get("way") or "", not master, master) if kind else None
        fields = way_fields(kind, w, router, addflow.starts(schema.get("roles")), (), "") if w else ()
        return shared_place(request, "/machines", uimod.add_machine_place(
            kind, w, not master, master, fields, schema.get("modules"), {k: q[k] for k in ("address", "name") if q.get(k)}),
            {"hoster": lambda p: slot_group(p, env.get_template("hoster.html").render(
                hosters={w["key"]: w["title"]}))})

    def add_one_page(request, **kw):
        """Add device: a step of kiwiserver.ui.add_device_place (addone), or with `made` its QR code, shown once."""
        if kw.get("made"):
            return page("addone.html", request, "/devices", android="Android" in (request.headers.get("user-agent") or ""), **kw)
        q = request.query_params
        kind = kw.get("kind") or (q.get("kind") if q.get("kind") in [k for k, _t, _x in addone.KINDS] else "")
        way = kw.get("way") or (q.get("way") if kind == "pc" and q.get("way") in [k for k, _t, _x in addone.PC_WAYS] else "")
        info = control.fleet_info() or {}
        return shared_place(request, "/devices", uimod.add_device_place(
            kind, way, control.group_choices() if way or kind == "phone" else [],
            kw.get("group") or info.get("default_group") or "",         # (with the admin pages for a network's first device only)
            kw.get("name") or "", addone.missing(way, info.get("hosts")) if way else "", alone()), error=kw.get("error"))

    @app.get("/add")
    def add_one_get(request: Request):
        if not user(request):
            return login_page()
        return add_one_page(request)

    @app.post("/add/{what}")
    @in_a_thread
    async def add_one_post(request: Request, what: str):
        """A smartphone (`phone`) or a PC with only its VPN (`vpn`), from Add a phone or computer. The desktops
        go to /devices/computer-add, as before."""
        form = await request.form()
        u = posted(request, str(form.get("csrf", "")))
        if not u:
            return login_page()
        if what not in ("phone", "vpn"):
            return went(request, "/add", error="Choose what to add.")
        kind, way = ("phone", "") if what == "phone" else ("pc", "vpn")
        name, group = str(form.get("name") or "").strip().lower(), str(form.get("group") or "")
        try:
            made = await run_in_threadpool(control.add_one, what, name, group, form.get("manage") == "yes",
                                           str(form.get("traffic") or "") or None, u, base_url(request),
                                           tunnel_choice=form.get("tunnel_choice") == "yes")
        except KiwiError as e:
            return add_one_page(request, kind=kind, way=way, error=str(e), name=name, group=group)
        if made.get("config") and wgconf.own_key(made["config"]):
            return devices_page(request, own=wgconf.OWN_KEY % made["name"])
        return add_one_page(request, kind=kind, way=way, made=made,
                            say=made.get("said"), qr=markupsafe.Markup(control.qr_svg(made.get("link") or made.get("config") or "")))

    def ticked(form):
        """The parts ticked in Add a machine's picker, those a node may run; None: the start's own
        (no picker on the form, or nothing ticked: a page without its script)."""
        if not form.get("parts_shown"):
            return None
        try:
            catalogue = (control.schema() or {}).get("modules")
        except (KiwiError, OSError, ValueError):
            catalogue = None
        return addflow.picked(form.getlist("modules"), catalogue) or None

    def back_to_add(request, kind, way, error):
        """To the step of Add a machine the form was on, with why it was not added."""
        return went(request, "/machines/add?" + urllib.parse.urlencode({"kind": kind, "way": way}), error=error)

    def added(request, name, said=(), at_boot=""):
        """To a new machine's page, which shows its next step. `said`: what else changed with it. `at_boot`: its At boot, when the
        form gave one (docs/design/unlock.md: settable wherever a machine is added), as the control node's job."""
        if at_boot in ("automatic", "planned", "on-demand"):
            try:
                control.start("at-boot", [name], user=user(request) or "admin", at=at_boot)
            except KiwiError as e:
                said = list(said) + ["At boot was not set: %s" % e]
        return went(request, "/hosts/" + name, " ".join(["%s is added: its next step is below." % name] + ["%s." % x for x in said]))

    @app.post("/machines/take-in")
    @in_a_thread
    async def machines_take_in(request: Request, address: str = Form(""), code: str = Form(""), preset: str = Form("cloud"),
                               name: str = Form(""), gateway: str = Form(""), at_boot: str = Form(""), csrf: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        modules = ticked(await request.form())
        try:
            jid = await run_in_threadpool(control.take_in, address, code, preset, name, user=u, gateway=gateway, modules=modules,
                                          at_boot=at_boot)
        except KiwiError as e:
            return back_to_add(request, "home", "stick", e)
        return RedirectResponse("/jobs/%s" % jid, status_code=303)

    @app.post("/machines/add")
    @in_a_thread
    async def machines_add(request: Request, preset: str = Form("cloud"), address: str = Form(""), name: str = Form(""),
                     target: str = Form("ucore"), gateway: str = Form(""), then: str = Form("media"), at_boot: str = Form(""), csrf: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        then = "media"
        modules = ticked(await request.form())
        try:
            made = await run_in_threadpool(control.add_machine, preset, address, name, target,
                                           user=u, gateway=gateway, modules=modules, at_boot=at_boot)
        except KiwiError as e:
            return back_to_add(request, "home", then, e)
        return added(request, made)

    @app.post("/machines/hoster")
    async def machines_hoster(request: Request):
        """"Add a master" at a hoster: the device login, for someone logged in (hoster_start)."""
        try:
            body = await request.json()
        except ValueError:
            body = {}
        u = posted(request, str(body.get("csrf") or ""))
        if not u:
            return JSONResponse({"error": "log in"}, status_code=401)
        try:
            handle = await run_in_threadpool(control.hoster_start, str(body.get("provider") or ""), "", address(request), u)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=403)
        return JSONResponse({"handle": handle}, headers={"Cache-Control": "no-store"})

    @app.get("/machines/hoster/{handle}")
    def machines_hoster_state(request: Request, handle: str):
        s = control.hoster_state(handle) if user(request) else None
        if s is None:
            return JSONResponse({"error": "no such sign-in"}, status_code=404)
        return JSONResponse(s, headers={"Cache-Control": "no-store"})

    @app.post("/machines/adopt")
    @in_a_thread
    async def machines_adopt(request: Request, address: str = Form(""), login: str = Form("root"), password: str = Form(""),
                             preset: str = Form("cloud"), name: str = Form(""), gateway: str = Form(""), kind: str = Form("home"),
                             plain: str = Form(""), at_boot: str = Form(""), csrf: str = Form("")):
        """It runs Debian already: taken over by a job with its key or a password given once (adopt_debian)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        modules = ticked(await request.form())
        kind = kind if kind in ("home", "board") else "home"
        try:
            _made, jid = await run_in_threadpool(control.adopt_debian, address, login, password, preset, name, user=u,
                                                 gateway=gateway, modules=modules, arch="arm64" if kind == "board" else "",
                                                 accept_plain=bool(plain), at_boot=at_boot)
        except KiwiError as e:
            return back_to_add(request, kind, "debian", e)
        return RedirectResponse("/jobs/%s" % jid, status_code=303)

    @app.post("/machines/board")
    @in_a_thread
    async def machines_board(request: Request, board: str = Form(""), preset: str = Form("cloud"), name: str = Form(""),
                             address: str = Form(""), gateway: str = Form(""), dns: str = Form(""), builder: str = Form(""),
                             plain: str = Form(""), at_boot: str = Form(""), csrf: str = Form("")):
        """A board: its encrypted Armbian image built on a machine of the network (`builder`), or Armbian's own with `plain`
        (its page's next steps: VPN, image, download, set-up)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        modules = ticked(await request.form())
        try:
            made = await run_in_threadpool(control.add_machine, preset, address, name, "armbian", user=u, gateway=gateway,
                                           modules=modules, board=board.strip().lower(), accept_plain=bool(plain), at_boot=at_boot,
                                           builder=builder.strip().lower(), dns=dns)
        except KiwiError as e:
            return back_to_add(request, "board", "image", e)
        return added(request, made)

    @app.post("/machines/router")
    def machines_router(request: Request, name: str = Form("router"), address: str = Form(""), password: str = Form(""),
                        full: str = Form(""), csrf: str = Form("")):
        """An OpenWrt router onto the VPN: its place there, then its script run on it by a job."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            _name, jid = control.router_apply(name, address, password, full=full == "yes", user=u)
        except KiwiError as e:
            return back_to_add(request, "router", "openwrt", e)
        return RedirectResponse("/jobs/%s" % jid, status_code=303)

    @app.post("/machines/standby")
    def machines_standby(request: Request, address: str = Form(""), name: str = Form(""), at_boot: str = Form(""), csrf: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            made = control.add_standby(address, name, user=u)
        except KiwiError as e:
            return back_to_add(request, "rented", "standby", e)
        return added(request, made, at_boot=at_boot)

    @app.post("/machines/bare")
    def machines_bare(request: Request, name: str = Form(""), target: str = Form("ucore"), at_boot: str = Form(""), csrf: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            made = control.add_bare(name, target, user=u)
        except KiwiError as e:
            return back_to_add(request, "home", "bare", e)
        return added(request, made, at_boot=at_boot)

    @app.post("/machines/add-master")
    def machines_add_master(request: Request, address: str = Form(""), name: str = Form(""), at_boot: str = Form(""), csrf: str = Form(""),
                            hoster: str = Form(""), provider_server: str = Form(""), way: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            made, _moved, said = control.add_master(address, name, user=u, hoster=hoster, server=provider_server, way=way or providersmod.DEFAULT)
        except KiwiError as e:
            return back_to_add(request, "rented", way if providersmod.supports(way, "servers") else "elsewhere", e)
        return added(request, made, said, at_boot=at_boot)

    MEDIA_GONE = "The install media of %s are deleted."

    @app.get("/hosts/{name}/media")
    def media(request: Request, name: str):
        if not user(request):
            return login_page()
        state = control.media_state(name, sha=True)
        if state["state"] != "ready":
            return RedirectResponse("/hosts/" + name, status_code=303)
        path = thin.find(os.path.join(control.media_dir(), name, state["file"])) or ""
        answer, _part = media_send(request, path, state["sha256"], MEDIA_TYPES[state["kind"]])
        if answer.status_code in (404, 409):
            return went(request, "/hosts/" + name, error=json.loads(answer.body)["error"], status=answer.status_code)
        if answer.status_code in (200, 206):
            control.audit(user(request), "install media fetched", hosts=[name], address=address(request))
        return answer

    @app.post("/hosts/{name}/media/{what}")
    def media_do(request: Request, name: str, what: str, csrf: str = Form(""), back: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        if what == "drop":
            control.drop_media(name, user=u)
            # (back to where it was asked: its setup step, or its Install media)
            return went(request, "/hosts/%s%s" % (name, "/install-media" if back == "media" else ""), MEDIA_GONE % name)
        try:
            jid = control.start("build", [name], user=u)
        except KiwiError as e:
            return went(request, "/hosts/" + name, error=e)
        return RedirectResponse("/jobs/" + jid, status_code=303)

    @app.get("/desktops/{name}/media")
    def desk_media_file(request: Request, name: str):
        if not user(request):
            return login_page()
        m = control.media(name)
        if not m:
            return RedirectResponse("/desktops/" + urllib.parse.quote(name), status_code=303)
        control.audit(user(request), "install media fetched", hosts=[name], address=address(request))
        return FileResponse(m[0], media_type="application/x-iso9660-image", filename=os.path.basename(m[0]),
                            headers={"Cache-Control": "no-store"})

    # ---- Add machine, install media and hosting providers for Kiwi (the Android app) -----------------------
    # The page's flow as JSON, on the page's own functions: the same steps (addflow), the same fields, the same
    # Control functions behind each form. A controller's token for what changes anything (audited under that
    # controller by those functions); the page's login reads too. Install media hold a machine's keys: only a
    # controller fetches them here, never kept by a browser or a proxy, each fetch in the audit log.
    def provider_of(w):
        """(id, name) of the hosting provider a way signs in at (the master's `netcup` way), or None."""
        if w.get("form") != "master" or w.get("key") == "elsewhere":
            return None
        p = providersmod.PROVIDERS.get(w["key"])
        return (p.id, p.name) if p else None

    def way_fields(kind, w, router, presets, groups, default_group):
        return addflow.fields(w["form"], router, presets, groups if kind == "desktop" else (), default_group, provider_of(w),
                              board=control.board_context() if w["form"] == "board" else None)

    def media_json(name, busy=None, sha=False, desktop=False):
        """{state, size, kind, file, sha256, url}: a machine's or desktop's install media for the API."""
        state = control.media_state(name, sha=sha, building=busy, desktop=desktop)
        if not sha:
            state.pop("install", None)
        return dict(state, url="/api/%s/%s/media" % ("desktops" if desktop else "machines", urllib.parse.quote(name)))

    def next_step(name, busy=None):
        """The machine's card under Setup steps (step_json), or None: what Kiwi shows after adding it."""
        m = next((x for x in machines()[0] if x["name"] == name), None)
        return step_json(m, busy) if m else None

    def checked(body, flds, catalogue):
        """(values, wrong) of a JSON body against a way's fields (addflow.fields): each value as its form sends it,
        a field left out its default; wrong: {field: why}."""
        by = {f["name"]: f for f in flds}
        values, wrong = {}, {}
        for k, v in body.items():
            if k in ("kind", "way"):
                continue
            f = by.get(k)
            if f is None:
                wrong[k] = "There is no such field here."
                continue
            if v is None:
                continue
            values_of = [c["value"] for c in f.get("choices") or []]
            if f["type"] == "check":
                if not isinstance(v, bool):
                    wrong[k] = "true or false."
                    continue
            elif f["type"] == "apps":
                if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                    wrong[k] = "A list of apps, by their module names."
                    continue
            elif isinstance(v, bool) and values_of == ["yes", "no"]:
                v = "yes" if v else "no"
            elif isinstance(v, bool) or not isinstance(v, (str, int)):
                wrong[k] = "A text."
                continue
            else:
                v = str(v).strip()
                if v and values_of and v not in values_of:
                    wrong[k] = "One of: %s." % ", ".join(values_of)
                    continue
            values[k] = v
        for f in flds:
            if f["name"] not in values and f.get("default") is not None:
                values[f["name"]] = f["default"]
            if f["required"] and values.get(f["name"]) in (None, "") and f["name"] not in wrong:
                wrong[f["name"]] = "%s is needed." % f["label"]
        if values.get("modules") is not None and "modules" not in wrong:
            ok = addflow.picked(values["modules"], catalogue)
            always = [m for m in values["modules"] if m == "mesh"]      # (every machine on the VPN has it)
            bad = [m for m in values["modules"] if m not in ok + always]
            if bad:
                wrong["modules"] = "Not an app a node runs here: %s." % ", ".join(bad)
            values["modules"] = ok if ok or always else None      # (the VPN alone: no other app, not the preset's)
        return values, wrong

    def add_by_way(kind, way, form, v, who, base):
        """What the page's form of this way does (addflow.ROUTES), with the values checked: {kind, name, job, next}
        (and `machine` for a machine, `join_code` for a desktop). KiwiError says why not."""
        def text(k):
            return str(v.get(k) or "").strip()
        jid, at_boot = None, text("at_boot")
        if form == "stick":
            jid = control.take_in(text("address"), text("code"), text("preset") or "cloud", text("name"), user=who,
                                  gateway=text("gateway"), modules=v.get("modules"), at_boot=at_boot)
            name = ((control.job(jid) or {}).get("hosts") or [""])[0]
        elif form == "media":
            name = control.add_machine(text("preset") or "cloud", text("address"), text("name"), text("target") or "ucore",
                                       user=who, gateway=text("gateway"), modules=v.get("modules"), at_boot=at_boot)
        elif form == "debian":
            name, jid = control.adopt_debian(text("address"), text("login") or "root", str(v.get("password") or ""),
                                             text("preset") or "cloud", text("name"), user=who, gateway=text("gateway"),
                                             modules=v.get("modules"), arch="arm64" if kind == "board" else "",
                                             accept_plain=v.get("plain") is True, at_boot=at_boot)
        elif form == "bare":
            name = control.add_bare(text("name"), text("target") or "ucore", user=who)
        elif form == "master":
            name, _moved, _said = control.add_master(text("address"), text("name"), user=who, hoster=text("hoster"),
                                                     server=text("provider_server"), way=way)
        elif form == "standby":
            name = control.add_standby(text("address"), text("name"), user=who)
        elif form == "board":
            name = control.add_machine(text("preset") or "cloud", text("address"), text("name"), "armbian", user=who,
                                       gateway=text("gateway"), modules=v.get("modules"), board=text("board").lower(),
                                       accept_plain=v.get("plain") is True, at_boot=at_boot, builder=text("builder").lower(),
                                       dns=text("dns"))
        elif form == "router":
            name, jid = control.router_apply(text("name") or "router", text("address"), str(v.get("password") or ""),
                                             full=text("full") == "yes", user=who)
            return {"kind": "device", "name": name, "job": jid, "next": None}
        elif form == "desktop":
            made = control.add_one("desktop", text("name"), text("group"), False, text("traffic") or None, who, base,
                                   vpn=v.get("vpn") is not False)
            return {"kind": "desktop", "name": made["name"], "join_code": made["join_code"], "job": None, "next": None}
        else:
            raise KiwiError("no such way")
        if at_boot and form in ("bare", "master", "standby"):
            # (as the page's forms: written by the control node's job, docs/design/unlock.md; it was taken and dropped here)
            control.start("at-boot", [name], user=who, at=at_boot)
        return {"kind": "machine", "name": name, "machine": name, "job": jid, "next": next_step(name)}

    # what refuses an add as things are (409): a name that is taken, a master that is there already or not yet
    TAKEN = ("already a machine called", "exists already", "has a master already", "manages the network already",
             "no master yet")

    async def add_answer(request, kind, way, body, who):
        """POST /api/machines/add and the routes of one way each: the checks, the page's function, the answer."""
        info, master, schema, router = await run_in_threadpool(add_context)
        w = addflow.way(kind, way, not master, master)
        if kind not in [k for k, _t, _x in addflow.KINDS]:
            why = "Which kind: %s." % ", ".join(k for k, _t, _x in addflow.KINDS)
            return JSONResponse({"error": why, "wrong": {"kind": why}}, status_code=400)
        if w is None:
            keys = [x["key"] for x in addflow.ways(kind, not master, master)]
            why = "%s: the install methods here are %s." % (next(t for k, t, _x in addflow.KINDS if k == kind), ", ".join(keys))
            return JSONResponse({"error": why, "wrong": {"way": why}}, status_code=400)
        groups = await run_in_threadpool(control.group_choices) if kind == "desktop" else []
        flds = way_fields(kind, w, router, addflow.starts(schema.get("roles")), groups, info.get("default_group") or "")
        values, wrong = checked(body, flds, schema.get("modules"))
        if wrong:
            return JSONResponse({"error": next(iter(wrong.values())), "wrong": wrong}, status_code=400)
        try:
            made = await run_in_threadpool(add_by_way, kind, way, w["form"], values, who, base_url(request))
        except KiwiError as e:
            field = addflow.wrong_field(e, [f["name"] for f in flds])
            return JSONResponse({"error": str(e), "wrong": {field: str(e)} if field else {}},
                                status_code=409 if util.named(e, ("device-exists", "computer-exists"), *TAKEN) else 400)
        return JSONResponse(made, headers={"Cache-Control": "no-store"})

    @app.get("/api/machines/add")
    def api_add_machine_choices(request: Request):
        """What Add machine offers, as its page asks it (addflow): `steps` (the three steps' words), `kinds` with their
        `ways`, each way with the `fields` of its form; `apps` (the picker's categories), `presets`, `boards`,
        `targets`, `providers` (with `login_kept`), `sites`, `groups`, `default_group`, `default_gateway`, `master`.
        Only reads, as /api/machines."""
        if not (bearer(request) or user(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        from . import config as configmod
        info, master, schema, router = add_context()
        presets = addflow.starts(schema.get("roles"))
        groups = control.group_choices()
        default_group = info.get("default_group") or ""
        kinds = [{"kind": k, "title": t, "text": x,
                  "ways": [{"way": w["key"], "title": w["title"], "text": w["text"], "form": w["form"],
                            "fields": way_fields(k, w, router, presets, groups, default_group)}
                           for w in addflow.ways(k, not master, master)]} for k, t, x in addflow.KINDS]
        sites = sorted({str(m.get("site") or "home") for m in placed([])[0] if m.get("role") and m["role"] != "master"})
        return {"steps": addflow.ASK, "kinds": kinds,
                "apps": [{"category": g, "apps": xs} for g, xs in addflow.parts(schema.get("modules"))],
                "presets": [{"preset": k, "title": t, "apps": ms} for k, t, ms in presets],
                "boards": list(addflow.BOARDS),
                "targets": [{"target": k, "text": x} for k, x in (schema.get("targets") or configmod.TARGETS).items()],
                "providers": [{"provider": p.id, "name": p.name,
                               "login_kept": os.path.isfile(os.path.join(control.fleet_dir, p.token_file()))}
                              for p in providersmod.hosters().values()],
                "sites": sites, "groups": groups, "default_group": default_group,
                "default_gateway": router if router != "?" else "", "master": master}

    @app.post("/api/machines/add")
    @in_a_thread
    async def api_add_machine(request: Request):
        """{kind, way, field: value…} -> {kind, name, machine, job, next}: what the page's form of that way does (a
        desktop: {kind, name, join_code}; a router: {kind: device, name, job}). 400 {error, wrong: {field: why}};
        409: the name is taken, or the network has a master already / none yet."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None:
            return JSONResponse({"error": "a JSON object: {kind, way, field: value…}", "wrong": {}}, status_code=400)
        return await add_answer(request, str(body.get("kind") or ""), str(body.get("way") or ""), body, who)

    @app.post("/api/machines/take-in")
    @in_a_thread
    async def api_take_in(request: Request):
        """{address, code, preset, modules, name, gateway} -> {machine, job, ...}: a machine the starter stick runs,
        adopted with the setup code on its screen (the page's "It runs the starter stick")."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None:
            return JSONResponse({"error": "a JSON object: {address, code, preset, name}", "wrong": {}}, status_code=400)
        return await add_answer(request, "home", "stick", body, who)

    @app.post("/api/machines/adopt")
    @in_a_thread
    async def api_adopt_machine(request: Request):
        """{kind: home, board or router, address, login, password, …} -> {kind, name, job, …}: a running machine
        adopted with its login's password, given once (the page's "It runs Debian already"), or an OpenWrt router
        onto the VPN with its root password (`full`: full tunnel). The password goes to the job's input only:
        never on a command line, in a file, a log or the audit log."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None:
            return JSONResponse({"error": "a JSON object: {kind, address, login, password}", "wrong": {}}, status_code=400)
        kind = str(body.get("kind") or "home")
        return await add_answer(request, kind, "openwrt" if kind == "router" else "debian", body, who)

    @app.post("/api/routers")
    @in_a_thread
    async def api_router(request: Request):
        """{name, address, password, full} -> {kind: device, name, job}: an OpenWrt router onto the VPN, its script run
        on it by a job with its root password given once (the page's Router). `full`: true or yes for a full tunnel."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None:
            return JSONResponse({"error": "a JSON object: {name, address, password, full}", "wrong": {}}, status_code=400)
        return await add_answer(request, "router", "openwrt", body, who)

    # a sign-in at a hosting provider, for a running network (the page's "Log in at netcup and pick it")
    @app.post("/api/hosters/{provider}/login")
    async def api_hoster_login(request: Request, provider: str):
        """-> {handle, url, user_code, state, error}: a sign-in at the hosting provider started on the control node;
        Kiwi opens `url`. GET /api/hosters/{provider}/login/{handle} then lists the account's servers."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        if not providersmod.supports(provider, "servers"):
            return JSONResponse({"error": "Kiwi Server signs in at %s." % " or ".join(providersmod.hosters())}, status_code=404)
        try:
            handle = await run_in_threadpool(control.hoster_start, provider, "", address(request), who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return await hoster_answer(handle)

    @app.get("/api/hosters/{provider}/login/{handle}")
    def api_hoster_login_state(request: Request, provider: str, handle: str):
        """{provider, state (starting, signing-in, listed, failed), url, user_code, error, servers: [{id, name, address}]}.
        To use a server: POST /api/machines/add {kind: rented, way, hoster: handle, provider_server: its id}."""
        if not (bearer(request) or user(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        s = control.hoster_state(handle)
        if s is None or s["provider"] != provider:
            return JSONResponse({"error": "no such sign-in"}, status_code=404)
        return JSONResponse({"provider": s["provider"], "state": s["state"], "url": s["url"], "user_code": s["user_code"],
                             "error": s["error"],
                             "servers": [{"id": r["id"], "name": r.get("name") or r.get("label") or "", "address": r["address"]}
                                         for r in s["rows"]]}, headers={"Cache-Control": "no-store"})

    # install media: a machine's ISO or disk image, a desktop's ISO
    def is_desktop(name):
        import yaml
        try:
            raw = (yaml.safe_load(util.read_text(os.path.realpath(control.fleet_path))) or {}).get("clients") or {}
        except (OSError, ValueError, yaml.YAMLError):
            return False
        return isinstance(raw, dict) and name in raw

    def is_machine(name):
        return any(h.get("name") == name for h in (control.fleet_info() or {}).get("hosts") or [])

    MEDIA_TYPES = {"iso": "application/x-iso9660-image", "img": "application/octet-stream", "img.xz": "application/x-xz"}

    async def media_get(request, name, desktop):
        """GET (and HEAD) …/media: the file, or with ?info=1 what it is. The file: a controller only, `Range` for a
        download that goes on where it broke off, its SHA-256 in X-Content-SHA256, no-store, audited."""
        who, u = bearer(request), user(request)
        info_only = request.query_params.get("info") not in (None, "", "0")
        if not (who or (u and info_only)):
            return JSONResponse({"error": "who?"}, status_code=401)
        if not info_only:               # (they hold the machine's keys)
            need(request, "secrets")
        name = name.strip().lower()
        if not (is_desktop(name) if desktop else is_machine(name)):
            return JSONResponse({"error": "there is no %s called %s" % ("desktop" if desktop else "machine", name)}, status_code=404)
        state = await run_in_threadpool(media_json, name, None, True, desktop)
        if info_only:
            return JSONResponse(state, headers={"Cache-Control": "no-store"})
        if state["state"] != "ready":
            if state["outdated"]:
                return JSONResponse(dict(state, error=installmod.MAKE_AGAIN), status_code=409, headers={"Cache-Control": "no-store"})
            why = "its install media are being made" if state["state"] == "building" else "it has no install media here"
            return JSONResponse(dict(state, error=why), status_code=409 if state["state"] == "building" else 404,
                                headers={"Cache-Control": "no-store"})
        path = thin.find(os.path.join(control.media_dir(), name, state["file"])) or ""
        answer, part = media_send(request, path, state["sha256"], MEDIA_TYPES[state["kind"]])
        if answer.status_code in (200, 206) and request.method != "HEAD":
            control.audit(who, "install media fetched", hosts=[name], address=address(request), **({"range": part} if part else {}))
        return answer

    def media_send(request, path, sha, kind):
        """(the answer with install media, whole or the range asked for; the range as it was asked, or ""). Read through
        thin.open_media: a thin file gives the whole image."""
        try:
            fh = installmod.checked_media(path, sha) if kind == MEDIA_TYPES["iso"] else thin.open_media(path)
        except KiwiError as e:
            return JSONResponse({"error": str(e), "state": "none"}, status_code=409), ""
        except OSError:
            return JSONResponse({"error": "it has no install media here", "state": "none"}, status_code=404), ""
        size = fh.seek(0, os.SEEK_END)      # a build may already have put another image under the same name
        span = media_range(request, size, sha)
        headers = {"Cache-Control": "no-store", "X-Content-SHA256": sha, "ETag": '"%s"' % sha,
                   "Accept-Ranges": "bytes", "Content-Disposition": 'attachment; filename="%s"' % thin.name_of(path)}
        if span is None:
            fh.close()
            return Response(status_code=416, headers=dict(headers, **{"Content-Range": "bytes */%d" % size})), ""
        start, end = span
        headers["Content-Length"] = str(end - start)
        if (start, end) != (0, size):
            headers["Content-Range"] = "bytes %d-%d/%d" % (start, end - 1, size)
        if request.method == "HEAD":
            fh.close()
            return Response(status_code=200 if (start, end) == (0, size) else 206, headers=headers, media_type=kind), ""
        said = request.headers.get("range")

        def chunks():
            with fh:
                fh.seek(start)
                left = end - start
                while left > 0:
                    data = fh.read(min(1 << 20, left))
                    if not data:
                        break
                    left -= len(data)
                    yield data
        return (StreamingResponse(chunks(), status_code=200 if (start, end) == (0, size) else 206, media_type=kind, headers=headers),
                said[:60] if said and (start, end) != (0, size) else "")

    def media_range(request, size, sha):
        """(start, end) of the file to send: all of it, or the one byte range asked for (`Range: bytes=A-B`, `A-`,
        `-N`), for a download that goes on where it broke off. None: a range outside the file (416). A range is
        sent only while `If-Range` names these media (their ETag, the SHA-256): media made anew come whole.
        Several ranges at once are not served: the whole file comes (RFC 9110 lets a server ignore Range)."""
        asked = (request.headers.get("range") or "").strip()
        if_range = (request.headers.get("if-range") or "").strip()
        m = re.fullmatch(r"bytes=(\d*)-(\d*)", asked.replace(" ", ""))
        if not m or (not m.group(1) and not m.group(2)) or (if_range and if_range.strip('"') != sha):
            return 0, size
        if m.group(1):
            start = int(m.group(1))
            end = min(int(m.group(2)) + 1, size) if m.group(2) else size
            if start >= size or end <= start:
                return None
            return start, end
        n = int(m.group(2))
        return (max(0, size - n), size) if n else None

    @app.api_route("/api/machines/{name}/media", methods=["GET", "HEAD"])
    @in_a_thread
    async def api_machine_media(request: Request, name: str):
        """A machine's install media (an ISO; a board's disk image), as its page's *Fetch install media*;
        ?info=1: {state (none, building, ready), size, kind (iso, img, img.xz), file, sha256, url}."""
        return await media_get(request, name, False)

    @app.api_route("/api/desktops/{name}/media", methods=["GET", "HEAD"])
    @in_a_thread
    async def api_desktop_media(request: Request, name: str):
        """A desktop's install media (an ISO), as its page's; ?info=1 as for a machine."""
        return await media_get(request, name, True)

    async def media_post(request, name, desktop):
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        what = str((body or {}).get("what") or "")
        if what not in ("make", "drop"):
            return JSONResponse({"error": "a JSON object: {what: make or drop}", "wrong": {"what": "make or drop"}}, status_code=400)
        name = name.strip().lower()
        if not (is_desktop(name) if desktop else is_machine(name)):
            return JSONResponse({"error": "there is no %s called %s" % ("desktop" if desktop else "machine", name)}, status_code=404)
        try:
            if what == "drop":
                await run_in_threadpool(control.drop_media, name, who)
                return {"job": None, "media": media_json(name, desktop=desktop)}
            jid = await run_in_threadpool(control.desk_media if desktop else (lambda n, user: control.start("build", [n], user=user)),
                                          name, who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return {"job": jid, "media": media_json(name, desktop=desktop)}

    @app.post("/api/machines/{name}/media")
    @in_a_thread
    async def api_machine_media_do(request: Request, name: str):
        """{what: make or drop} -> {job, media}: its install media made by a job (`build`), or removed from here."""
        return await media_post(request, name, False)

    @app.post("/api/desktops/{name}/media")
    @in_a_thread
    async def api_desktop_media_do(request: Request, name: str):
        """{what: make or drop} -> {job, media}: a desktop's install media made by a job (`desk-build`, with an enrolment
        code that works once within 14 days), or removed from here."""
        return await media_post(request, name, True)

    def install_json(name):
        """How a desktop is installed, every setting filled in; of its Wi-Fi only the name and whether a password is set."""
        from . import clientiso
        inst = dict(control.desk_install_now(name))
        wifi = inst.get("wifi") if isinstance(inst.get("wifi"), dict) else None
        inst["wifi"] = {"ssid": wifi.get("ssid") or "", "password_set": bool(wifi.get("password"))} if wifi else None
        return {"desktop": name, "install": inst, "systems": [{"value": k, "label": t} for k, t in clientiso.LABELS]}

    @app.get("/api/desktops/{name}/install")
    def api_desktop_install(request: Request, name: str):
        """{desktop, install: {system, keymap, timezone, lang, disk, disk_key, network, wifi, admin_key}, systems}: how its
        next install media install it, as its Settings' Installation shows it. A Wi-Fi's password is never in it."""
        if not (bearer(request) or user(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        name = name.strip().lower()
        if not is_desktop(name):
            return JSONResponse({"error": "there is no desktop called %s" % name}, status_code=404)
        return JSONResponse(install_json(name), headers={"Cache-Control": "no-store"})

    INSTALL_KEYS = ("system", "keymap", "timezone", "lang", "disk", "disk_key", "network", "wifi", "admin_key", "over_vpn")
    # machtable.desk_install's refusals, by the setting they are about
    INSTALL_WRONG = (("operating system", "system"), ("keyboard", "keymap"), ("time zone", "timezone"), ("language", "lang"),
                     ("luks password", "disk_key"), ("its disk", "disk"), ("dns servers", "network"), ("its network", "network"),
                     ("wi-fi", "wifi"), ("ssh key", "admin_key"))

    @app.put("/api/desktops/{name}/install")
    async def api_desktop_install_put(request: Request, name: str):
        """{system, keymap, timezone, lang, disk, disk_key, network, wifi, admin_key, over_vpn} -> as GET: saved as its Settings'
        Installation saves it. A key left out stays as it is, "" puts it back to its default; `network` is dhcp or
        {address, gateway, dns}; `wifi` {ssid, password} (an empty password keeps the one it has) or null for none."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None:
            return JSONResponse({"error": "a JSON object: {system, keymap, …}", "wrong": {}}, status_code=400)
        name = name.strip().lower()
        if not is_desktop(name):
            return JSONResponse({"error": "there is no desktop called %s" % name}, status_code=404)
        wrong = {k: "There is no such setting." for k in body if k not in INSTALL_KEYS}
        changes = {k: body[k] for k in INSTALL_KEYS if k in body}
        if "wifi" in changes and changes["wifi"] is None:
            changes["wifi"] = {}                # none: back to no Wi-Fi
        if wrong:
            return JSONResponse({"error": next(iter(wrong.values())), "wrong": wrong}, status_code=400)
        try:
            await run_in_threadpool(lambda: desk_install_put(name, who, **changes))
        except KiwiError as e:
            field = next((k for words, k in INSTALL_WRONG if words in str(e).lower()), None)
            return JSONResponse({"error": str(e), "wrong": {field: str(e)} if field else {}}, status_code=400)
        return JSONResponse(install_json(name), headers={"Cache-Control": "no-store"})

    def desk_settings_json(name):
        return dict(control.desk_settings_now(name), desktop=name)

    @app.get("/api/desktops/{name}/settings")
    def api_desktop_settings(request: Request, name: str):
        """{desktop, settings: {managed, tunnel, tunnel_choice, rings, apps, auto_connect}, rings}: a desktop's settings as its
        Settings show them (This desktop, Tunnel, Apps, Disk); `tunnel` is "" on a desktop that is not managed (its person
        picks it), `tunnel_choice` whether a managed one's person may change it, `auto_connect` true unless turned off, `rings` (outside) the network's Tang servers it can be bound to."""
        if not (bearer(request) or user(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        name = name.strip().lower()
        if not is_desktop(name):
            return JSONResponse({"error": "there is no desktop called %s" % name}, status_code=404)
        return JSONResponse(desk_settings_json(name), headers={"Cache-Control": "no-store"})

    DESK_KEYS = ("managed", "tunnel", "tunnel_choice", "rings", "apps", "auto_connect")

    @app.put("/api/desktops/{name}/settings")
    async def api_desktop_settings_put(request: Request, name: str):
        """{managed, tunnel, tunnel_choice, rings, apps, auto_connect} -> as GET: saved as its Settings save them (control.set_computer:
        the checks of machtable.desk_settings, the audit log under the controller). A key left out stays as it is; `managed` true
        or false; `tunnel` full, split or off and `tunnel_choice` true or false (its person may change it between full and
        split, and Auto-connect), on a managed desktop only; `rings` the Tang servers it is bound to, [] none; `apps` the Flatpak ids a managed desktop has; `auto_connect`
        true or false (two masters: its VPN follows where it is). Kiwi Server's Save and `desktop set` send it."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None:
            return JSONResponse({"error": "a JSON object: {managed, tunnel, tunnel_choice, rings, apps, auto_connect}", "wrong": {}}, status_code=400)
        name = name.strip().lower()
        if not is_desktop(name):
            return JSONResponse({"error": "there is no desktop called %s" % name}, status_code=404)
        wrong = {k: "There is no such setting." for k in body if k not in DESK_KEYS}
        if "managed" in body and not isinstance(body["managed"], bool):
            wrong["managed"] = "true or false"
        if "auto_connect" in body and not isinstance(body["auto_connect"], bool):
            wrong["auto_connect"] = "true or false"
        if "tunnel" in body and not isinstance(body["tunnel"], str):
            wrong["tunnel"] = "full, split or off"
        if "tunnel_choice" in body and not isinstance(body["tunnel_choice"], bool):
            wrong["tunnel_choice"] = "true or false"
        if "rings" in body and not (isinstance(body["rings"], list) and all(isinstance(r, str) for r in body["rings"])):
            wrong["rings"] = "a list of the network's Tang servers by name"
        if "apps" in body and not (isinstance(body["apps"], list) and all(isinstance(a, str) for a in body["apps"])):
            wrong["apps"] = "a list of Flatpak app ids, like org.mozilla.firefox"
        if wrong:
            return JSONResponse({"error": next(iter(wrong.values())), "wrong": wrong}, status_code=400)
        changes = {k: body[k] for k in ("managed", "rings", "apps") if k in body}
        if "tunnel" in body:
            changes["tunnel"] = body["tunnel"].strip()
        if "tunnel_choice" in body:
            changes["choice"] = body["tunnel_choice"]
        if "auto_connect" in body:
            changes["auto"] = body["auto_connect"]
        try:
            await run_in_threadpool(lambda: control.set_computer(name, user=who, **changes))
        except KiwiError as e:
            low = str(e).lower()
            field = "tunnel_choice" if "user choice" in low else "tunnel" if "tunnel" in low else "rings" if "tang server" in low else "apps" if "apps" in low else None
            return JSONResponse({"error": str(e), "wrong": {field: str(e)} if field else {}}, status_code=400)
        return JSONResponse(desk_settings_json(name), headers={"Cache-Control": "no-store"})

    def desk_install_put(name, u, wifi=None, **changes):
        """How a desktop is installed, saved as its Settings' Installation saves it (control.set_desk_install), for the
        page and the API: a Wi-Fi given with its name and an empty password keeps the password it has."""
        if wifi and wifi.get("ssid") and not wifi.get("password"):
            have = control.desk_install_now(name).get("wifi") or {}
            if have.get("ssid") == wifi["ssid"] and have.get("password"):
                wifi = dict(wifi, password=have["password"])
        control.set_desk_install(name, user=u, wifi=wifi, **changes)

    def desktop_page(request, name, **kw):
        """A person's computer, as a machine is shown: who it is and how it is, Overview, Settings,
        History, and its menu (Join code, Install media, Remove)."""
        import yaml
        try:
            raw = (yaml.safe_load(util.read_text(os.path.realpath(control.fleet_path))) or {}).get("clients") or {}
        except (OSError, ValueError, yaml.YAMLError):
            raw = {}
        if not isinstance(raw, dict) or name not in raw:
            return went(request, "/machines", kw.get("said"), kw.get("error") or "There is no desktop called %s." % name[:64], status=404)
        block = raw[name] if isinstance(raw[name], dict) else {}
        try:
            report = next((r for r in control.clients() if r["name"] == name), None)
        except (KiwiError, OSError, ValueError):
            report = None
        d = machtable.desktops({name: block}, {name: report} if report else None, "no report of it yet")[0]
        ms, _st, _info = machines()
        machtable.where(ms, [d])
        f = (report or {}).get("facts") or {}
        tab = request.query_params.get("tab", "overview")
        tab = tab if tab in ("overview", "settings", "history") else "overview"
        orders = list(reversed(control.orders(name)))[:40] if tab == "history" else []
        un = block.get("unlock") if isinstance(block.get("unlock"), dict) else {}
        try:
            whole = yaml.safe_load(util.read_text(os.path.realpath(control.fleet_path))) or {}
            rings_here, ring_gaps = machtable.rings_of(whole), machtable.ring_gaps(whole)
        except (OSError, ValueError, yaml.YAMLError):
            rings_here, ring_gaps = [], {}
        links = ", ".join(v.get("link") or "" for v in f.get("vpn") or [] if v.get("link"))
        conf = os.path.join(control.fleet_dir, "secrets", "devices", name + ".conf")
        agent = str(f.get("agent") or "0")
        from . import clientiso
        kw.setdefault("media", (control.media(name) or (None, 0))[1])
        kw.setdefault("media_old", control.media_outdated(name))
        inst = control.desk_install_now(name)
        sysname = dict(clientiso.LABELS).get(inst["system"], inst["system"])
        inst_words = "%s, keyboard %s, %s, %s%s" % (
            sysname.split(" (")[0], inst["keymap"], "every disk" if inst["disk"] == "all" else inst["disk"],
            "DHCP" if inst["network"] == "dhcp" else inst["network"]["address"],
            ", Wi-Fi %s" % inst["wifi"]["ssid"] if inst.get("wifi") else "")
        if not classic(request):            # Kiwi Server's desktop page (kiwiserver.ui.desktop_place)
            net = page_net()[0]
            v = {"name": name, "row": d, "report": report, "block": block, "rings": rings_here, "ring_gaps": ring_gaps, "on_vpn": os.path.isfile(conf),
                 "links": links, "added": machtable.added_mode(conf), "install": inst,
                 "exit": machtable.desk_exit(f, machtable.masters_in_use(_info)), "locked": control.locked(),
                 "masters": len(machtable.masters_in_use(_info)),
                 "orders": orders if tab == "history" else [], "media": kw.get("media") or 0, "media_old": kw["media_old"]}
            luks = control.desk_luks(name) if allowed(request, "secrets") else None
            v.update(luks=desk_shown(request, name, luks[0]) if luks and tab == "overview" else None, luks_waits=bool(luks) and not luks[1],
                     luks_kept=bool(luks and luks[0]))
            if tab == "settings" and v["on_vpn"]:     # its VPN groups, and the ones there are (vpn_group_form)
                v.update(vpn=next((r for r in control.device_rows() if r["name"] == name), None), groups=control.group_choices(),
                         exits=(control.fleet_info() or {}).get("group_exits"))
            place = uimod.desktop_place(v, tab)
            here = "/desktops/" + name
            ctx = PageCtx(request, net, {"said": lambda _p: markupsafe.Markup("".join(str(x) for x in (
                join_card(name, kw["join"]) if kw.get("join") else "", invite_card(name, kw["invite"]) if kw.get("invite") else "")))}, here)
            say = kw.get("said") or ("%s is ready to enrol." % name if kw.get("join") else "")
            body = (uihtml.hero(place["hero"]) + uihtml.view_switcher(place["tabs"], tab, lambda t: t["to"])
                    + markupsafe.Markup('<div class="adw-col adw-ov">%s</div>') % uihtml.draw(place["parts"], ctx))
            acts = markupsafe.Markup(uihtml.menu(place["menu"], ctx, "More for %s" % name).replace(
                'class="pm adw-menu" data-menu="row"', 'class="pm flat" data-menu="desktop-page"', 1))
            got = page("ui.html", request, "/machines", adw=True, place=place, body=body, acts_html=acts, say=say, error=kw.get("error"),
                       joining=name, join=kw.get("join"), invite=kw.get("invite"))
            if isinstance(v["luks"], str):          # (it shows a password: kept by no cache)
                got.headers["Cache-Control"] = "no-store"
            return got
        return page("desktop.html", request, "/machines", d=d, f=f, tab=tab, orders=orders,
                    exit_master=machtable.desk_exit(f, machtable.masters_in_use(_info)),
                    desk_systems=clientiso.LABELS, inst=inst, inst_words=inst_words,
                    luks_password=desk_shown(request, name, control.desk_password(name)) if tab == "overview" and allowed(request, "secrets") else None,
                    when=lambda at: util.at(int(at or 0), "%d %b %H:%M"),
                    seen=(time.time() - report["seen"]) if report and report.get("seen") else None, box_of=(report or {}).get("box_of"), enrol=bool((report or {}).get("enrol")),
                    takes=agent.isdigit() and int(agent) >= 2, managed=block.get("kind") == "managed",
                    vpn_place=("yes, as %s" % name) if os.path.isfile(conf) else ("its report shows the tunnel %s" % links) if links else "none",
                    desk_tunnel=clientagentmod.tunnel_shown(block) or ("", False),
                    ks_added=machtable.added_mode(conf),
                    rings=rings_here, desk_rings=[str(r) for r in un.get("rings") or []],
                    **kw)

    def regroup(name, form, who):
        """The VPN groups of a device or a desktop as its form sent them (kiwiserver.ui.vpn_groups_typed)."""
        row = next((d for d in control.device_rows() if d["name"] == name), None)
        got = control.set_device_groups(name, uimod.vpn_groups_typed({k: str(form.get(k) or "") for k in form.keys()}, row), who)
        if row and got.get("machines") and not got.get("waits"):
            got["waits"] = row.get("waits") or {"less": row.get("groups") or [row["reaches"]]}
        return got

    def in_groups(name, got):
        """What was done, and what is still to do: nothing counts before the Apply."""
        if got.get("waits"):
            return "%s — Waits for Apply. %s" % (name, uimod.groups_wait(got))
        return "The VPN groups of %s were saved." % name

    def ordered_words(name, what):
        """What a desktop was told to do: its machine agent takes it with its next report."""
        return {"update": "%s updates its OS within a minute.", "profile": "%s applies its profile within a minute.",
                "enforce": "%s enforces the kill switch within a minute."}.get(
            what, "%s restarts within a minute, or 5 minutes after a warning if somebody is logged in.") % name

    @app.get("/desktops/{name}")
    def desktop(request: Request, name: str):
        if not user(request):
            return login_page()
        return desktop_page(request, name)

    @app.post("/desktops/{name}/{what}")
    @in_a_thread
    async def desktop_do(request: Request, name: str, what: str, managed: str = Form(""), csrf: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        page_of = "/desktops/" + urllib.parse.quote(name)
        saved = "Saved: Apply profile brings it to %s." % name
        try:
            if what in ("update", "profile", "restart", "enforce"):
                control.order(name, what, user=u)
                return went(request, page_of, ordered_words(name, what))
            if what == "join":
                _command, _link, code = control.client_invite(name, u, both=True)
                return desktop_page(request, name, join=code)
            if what == "media":         # install media, made here from its settings (Fedora's installer, a join code)
                jid = await run_in_threadpool(control.desk_media, name, user=u)
                return RedirectResponse("/jobs/" + jid, status_code=303)
            if what == "install":       # how it is installed: what its next install media are made with
                form = await request.form()
                f = {k: str(form.get(k) or "").strip() for k in ("system", "keymap", "timezone", "lang", "disk", "disk_key",
                                                                 "net", "address", "gateway", "dns", "ssid", "wifi_pw", "admin_key")}
                wifi = {"ssid": f["ssid"], "password": f["wifi_pw"]} if f["ssid"] else {}
                desk_install_put(
                    name, u, system=f["system"], keymap=f["keymap"], timezone=f["timezone"], lang=f["lang"],
                    disk=f["disk"] if f["disk"] != "one" else str(form.get("disk_path") or "").strip(), disk_key=f["disk_key"],
                    network="dhcp" if f["net"] != "fixed" else {"address": f["address"], "gateway": f["gateway"], "dns": f["dns"]},
                    wifi=wifi, admin_key=f["admin_key"])
                return went(request, page_of + "?tab=settings&saved=1", saved)
            if what == "media-drop":
                control.drop_media(name, user=u)
                return went(request, page_of, MEDIA_GONE % name)
            if what == "managed":
                await run_in_threadpool(control.set_computer_kind, name, managed == "yes", user=u)
                return went(request, page_of + "?tab=settings", "%s is %s: Apply profile brings it there." % (
                    name, "a managed desktop now" if managed == "yes" else "no managed desktop any more"))
            if what == "settings":
                form = await request.form()
                changes = {"rings": [str(r) for r in form.getlist("rings")] if form.get("rings_shown") else None}
                if form.get("tunnel") is not None:
                    changes.update(tunnel=str(form.get("tunnel")), choice=form.get("tunnel_choice") is not None)
                await run_in_threadpool(control.set_computer, name, user=u, **changes)
                return went(request, page_of + "?tab=settings&saved=1", saved)
            if what == "remove":
                still = await run_in_threadpool(control.remove_computer, name, u)
                if still:               # (a master did not answer: Remove again, beside the words, as for a device)
                    return devices_page(request, error=still, again=name)
                return went(request, "/machines", "%s is removed: its reports are refused from now on." % name)
            if what == "group":         # its VPN groups (its Settings'): its address stays, the masters take the rules with their next apply
                got = await run_in_threadpool(regroup, name, await request.form(), u)
                return went(request, page_of + "?tab=settings", in_groups(name, got))
            if what == "save":          # its Settings as one form (kiwiserver.ui.desktop_settings): what changed, nothing else
                import yaml
                form = await request.form()
                typed = {k: str(form.get(k) or "") for k in form.keys()}
                full = yaml.safe_load(util.read_text(os.path.realpath(control.fleet_path))) or {}
                block = ((full.get("clients") or {}).get(name) or {})
                settings, install = uimod.desktop_changes(block, control.desk_install_now(name), typed, machtable.rings_of(full))
                if settings:
                    await run_in_threadpool(control.set_computer, name, user=u, **settings)
                if install:
                    desk_install_put(name, u, **install)
                if not settings and not install:
                    return went(request, page_of + "?tab=settings&saved=0", "Nothing was changed.")
                return went(request, page_of + "?tab=settings&saved=1", saved)
        except KiwiError as e:
            return desktop_page(request, name, error=str(e))
        return went(request, page_of, error="Nothing was done: this page has no action of that name.")

    @app.get("/hosts/{name}")
    def host(request: Request, name: str):
        if not user(request):
            return login_page()
        ms, _st, _info = machines()
        m = next((x for x in ms if x["name"] == name), None)
        if not m:
            # (one just added or just gone: what was said on the way here is said there)
            said = request.query_params.get("answer")
            return RedirectResponse("/" + ("?answer=" + urllib.parse.quote(said) if said else ""), status_code=303)
        tab = request.query_params.get("tab", "overview")
        tab = tab if tab in ("overview", "services", "history", "backups") else "overview"
        mine, jobs = history_sources(name)
        standby = standby_on(m) if tab == "services" else []
        starts = shown_starts(name) if tab == "services" and classic(request) else []
        own = control.own_history(name) if tab == "history" else None     # what the machine itself remembers
        show = request.query_params.get("show", "all")
        show = show if show in dict(timeline.FILTERS) else "all"
        days = timeline.by_day(timeline.keep(timeline.merge(own=own, jobs=jobs, log=mine), show)) if tab == "history" else []
        m["mesh"] = machtable.mesh_of(machtable.masters_in_use(_info)).get(name, "")     # two masters: a master's range
        shared = {}
        if not classic(request):            # Kiwi Server's hero, view switcher and Overview (kiwiserver.ui)
            net = page_net()[0]
            if tab == "overview":           # (its System fold's app chips say their titles when pointed at)
                net["titles"] = module_titles()
            for x in net["machines"]:       # its reinstall over the network in full: whether it can be, and why not
                if x["name"] == name and not net["locked"]:
                    try:
                        x["netboot"] = control.netboot_state(name)
                    except KiwiError:
                        pass
            if any(x["name"] == name for x in net["machines"]):
                place = uimod.machine_place(net, name, tab)
                if tab == "overview" and request.query_params.get("show") == "luks" and not net["locked"]:
                    # Show of its LUKS password: in its group now, once, and in the audit log
                    need(request, "secrets")
                    pws = control.machine_passwords(name)
                    if pws:
                        control.audit(user(request), "LUKS password shown", hosts=[name], address=address(request))
                        place = dict(place, parts=[uimod.group("LUKS password", [uimod.row(pw, loginsmod.PENDING if i else
                                                                                         "Each time is in the audit log",
                                                                                         copy=True, lines=0, password=True)
                                                                                for i, pw in enumerate(pws)],
                                                               info=uimod.MACHINE_LUKS_INFO)] + list(place["parts"]))
                to = {"overview": "/hosts/%s" % name, "settings": "/hosts/%s/settings" % name}
                marks = {k: lambda _p, k=k: markupsafe.Markup("<!--kiwi:%s-->" % k) for k in ("details", "extras")}
                marks["next-step"] = lambda p: slot_group(p, "<!--kiwi:next-step-->")
                marks["logins"] = lambda _p: markupsafe.Markup(env.get_template("logins.html").render(logins=logins_of(_info, name), m=m))
                if tab in ("services", "backups"):      # (what the tabs read besides the machine: Kiwi Server's the same)
                    net = dict(net, health=services_known(net), onion=onion_or_none() or {},
                               standby={name: standby_on(m)}, move_to={name: same_kind(m, ms)}, titles=module_titles())
                    place = uimod.machine_place(net, name, tab)
                if tab == "history":            # its audit log, as Kiwi Server's tab and the Activity area (kiwiserver.ui)
                    place = dict(place, parts=uimod.audit_log(timeline.merge(own=own, jobs=jobs, log=mine), show,
                                                              [] if own is not None else ["%s did not answer: what it remembers "
                                                                                          "itself is not here." % name], name)["parts"])
                # its ⋮ from the model too (Kiwi Server's machine_menu reads the same list), each entry as page_act says it
                menu_ctx = PageCtx(request, net, {}, "/hosts/" + name)
                acts = markupsafe.Markup(uihtml.menu(place["menu"], menu_ctx, "More for this machine").replace(
                    'class="pm adw-menu" data-menu="row"', 'class="pm flat" data-menu="machine"', 1))
                shared = dict(adw=True, place=place, ui_hero=uihtml.hero(place["hero"]), acts_html=acts,
                              ui_tabs=uihtml.view_switcher(place["tabs"], tab, lambda t: to.get(t["key"]) or "/hosts/%s?tab=%s" % (name, t["key"])),
                              ui_body=uihtml.draw(place["parts"], PageCtx(request, net, marks, "/hosts/%s?tab=%s" % (name, tab)
                                                                          if tab == "history" else "/hosts/" + name))
                              if tab in ("overview", "services", "backups", "history") else "")
        return page("host.html", request, "/machines", live=True, m=m, **shared, tiles=tiles([m]), logins=logins_of(_info, name), tab=tab,
                    chips=machine_chips(m, mine), history=mine[:60], jobs=jobs, standby=standby, starts=starts, own=own,
                    days=days, show=show, show_filters=timeline.FILTERS, badge=timeline.badge, clock=timeline.clock,
                    targets=same_kind(m, ms) if tab == "services" else [], fresh=machtable.FRESH,
                    pending=name in to_apply(ms, _info) or (bool(m.get("phase")) and m["phase"] not in ("applied",) + machtable.FRESH
                                                           and not (m.get("engine") or {}).get("whole")))

    def same_kind(m, ms):
        """The machines a part of this one can go to: set up, of its kind, not a standby master."""
        return [x["name"] for x in ms if x["name"] != m["name"] and x["role"] == m["role"] and not x["standby_of"]
                and x["phase"] not in machtable.FRESH]

    # the Services tab's move and keep-ready, one each for the page and the API (GET /api/hosts/NAME/move,
    # POST /api/hosts/NAME/keep-ready), so that the two can never differ
    def standby_on(m):
        """The parts of this machine another one keeps ready, with how old each copy is: [{part, on, ready_on, age}]."""
        return [l for l in control.standby() if l.get("on") == m["name"]] if m.get("keep_ready") else []

    def shown_starts(name):
        """The apps of a machine that does not answer which a person may start on their warm standby, or why not
        (partstandby.offers), with the question first: [{part, to, copied, heard, backup, can, why, line, ask}]."""
        m = next((x for x in page_net()[0]["machines"] if x["name"] == name), None) or {}
        return [dict({k: x[k] for k in ("part", "to", "copied", "heard", "backup", "can", "why")},
                     line=uimod.replica_line(x) if x["can"] else x["why"],
                     ask=uimod.start_there(x)["ask"][1] if x["can"] else "") for x in m.get("starts") or []]

    def plan_of(name, part, to, gone):
        """What moving a part of this machine to another would do (the Move page): what stands in its way
        is in `stops`, a plan that could not be made too."""
        try:
            return control.move_plan(part, name, to, gone=gone)
        except KiwiError as e:
            return {"part": part, "name": "", "steps": [], "notes": [], "stops": [str(e)]}

    def keep_ready(name, part, to, who):
        """Another machine keeps a part of this one ready: into the fleet file, then both are applied. The
        job's id; KiwiError when the part is not this machine's or the other machine is not one of its kind."""
        ms, _st, _info = machines()
        m = next((x for x in ms if x["name"] == name), None)
        if not m or to not in same_kind(m, ms) or part not in m["modules"]:
            raise KiwiError("which app of %s, in warm standby on which machine?" % name)
        control.save_settings(name, {"keep_ready": dict(m["keep_ready"], **{part: to})}, user=who)
        return control.start("apply", [name, to], user=who)

    @app.get("/hosts/{name}/move")
    def move_plan_page(request: Request, name: str, part: str = "", to: str = "", gone: str = ""):
        """What moving a part of this machine to another would do, before anything is done. `gone`: this
        machine is dead; the part comes from its newest backup."""
        if not user(request):
            return login_page()
        plan = plan_of(name, part, to, bool(gone))
        return page("move.html", request, "/machines", plan=plan, src=name, dst=to, gone=bool(gone))

    @app.post("/hosts/{name}/move")
    def move_do(request: Request, name: str, part: str = Form(""), to: str = Form(""), gone: str = Form(""), csrf: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            jid = control.start("move-gone" if gone else "move", [name, to], user=u, module=part)
        except KiwiError as e:
            return went(request, "/hosts/%s/move?part=%s&to=%s%s" % (name, urllib.parse.quote(part), urllib.parse.quote(to),
                                                                     "&gone=1" if gone else ""), error=e)
        return RedirectResponse("/jobs/" + jid, status_code=303)

    @app.post("/hosts/{name}/keep-ready")
    def keep_ready_do(request: Request, name: str, part: str = Form(""), to: str = Form(""), csrf: str = Form("")):
        """Another machine keeps a part of this one ready: into the fleet file, then both are applied."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            jid = keep_ready(name, part, to, u)
        except KiwiError as e:
            return went(request, "/hosts/%s/move?part=%s&to=%s" % (name, urllib.parse.quote(part), urllib.parse.quote(to)), error=e)
        return RedirectResponse("/jobs/" + jid, status_code=303)

    @app.get("/hosts/{name}/luks-new")
    def luks_new_page(request: Request, name: str):
        """New LUKS password for a machine's disk (kiwiserver.ui.luks_new_place): a place, for the page and Kiwi."""
        if not user(request):
            return login_page()
        m = next((x for x in page_net()[0]["machines"] if x["name"] == name), None) if HOST.fullmatch(name) else None
        if m is None or not m.get("luks_disk"):
            return RedirectResponse("/hosts/" + name if m else "/machines", status_code=303)
        return shared_place(request, "/machines", uimod.luks_new_place(m))

    @app.post("/hosts/{name}/luks-new")
    def luks_new_do(request: Request, name: str, new: str = Form(""), again: str = Form(""), csrf: str = Form("")):
        """New LUKS password: the one typed, or a generated one where nothing is typed (Control.luks_new)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        here = "/hosts/%s/luks-new" % name
        if new != again:
            return went(request, here, error="The two passwords are not the same.")
        try:
            jid = control.luks_new(name, new, u, address(request))
        except KiwiError as e:
            return went(request, here, error=e, status=404 if util.named(e, "no-such-machine") else 400)
        if not jid:
            return went(request, "/hosts/" + name, say="Saved: its first apply gives it to the disk." if new else
                        "None of your own: its first apply gives it a generated one.")
        return RedirectResponse("/jobs/" + jid, status_code=303)

    @app.get("/hosts/{name}/remove")
    def remove_page(request: Request, name: str):
        """Remove… of a machine: out of the network, or erased first (kiwiserver.ui.remove_place): a place, for the page and Kiwi."""
        if not user(request):
            return login_page()
        if not HOST.fullmatch(name) or not any(x["name"] == name for x in page_net()[0]["machines"]):
            return RedirectResponse("/machines", status_code=303)
        try:
            q = control.erase_asked(name)
        except KiwiError as e:
            return went(request, "/hosts/" + name, error=e)
        answer = shared_place(request, "/machines", uimod.remove_place(q or {"host": name, "asking": True}))
        if q is None:           # (asked in the background: this page looks again by itself)
            answer.headers["Refresh"] = "2;url=?auto=1"
        return answer

    @app.get("/api/hosts/{name}/erase")
    def api_erase_question(request: Request, name: str):
        """What a person reads before Remove and erase (wipe.question), asked now: every disk and what becomes of it, what no other
        place has, who counts on the machine. It asks the machines first, which can take a minute. Changes nothing."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        try:
            return JSONResponse(control.erase_question(name), headers={"Cache-Control": "no-store"})
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)

    @app.post("/hosts/{name}/remove")
    @in_a_thread
    async def remove_erase_do(request: Request, name: str):
        """Remove and erase: its name as it was typed, and the data that is only there, ticked (lose:APP)."""
        form = await request.form()
        u = posted(request, str(form.get("csrf") or ""))
        if not u:
            return login_page()
        try:
            jid = await run_in_threadpool(control.start, "remove-erase", [name], user=u, at=str(form.get("typed") or ""),
                                          module=",".join(sorted(k[len("lose:"):] for k in form if k.startswith("lose:")) + ["seen-" + str(form.get("seen") or "")]))
        except KiwiError as e:
            return went(request, "/hosts/%s/remove" % name, error=e)
        return RedirectResponse("/jobs/" + jid, status_code=303)

    @app.post("/hosts/{name}/netboot")
    def netboot_do(request: Request, name: str, restart: str = Form(""), csrf: str = Form("")):
        """Reinstall over the network…, asked with its switch (ui.netboot_ask): the API's control.netboot_request."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            jid = control.netboot_request(name, u, restart=restart in ("1", "on", "yes"))
        except KiwiError as e:
            return went(request, "/hosts/" + name, error=e, status=404 if util.named(e, "no-such-machine") else 400)
        return RedirectResponse("/jobs/" + jid, status_code=303)

    @app.post("/hosts/{name}/netboot/cancel")
    def netboot_cancel_do(request: Request, name: str, csrf: str = Form("")):
        """The banner's Cancel: it waits for no reinstall (control.netboot_cancel)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            jid = control.netboot_cancel(name, u)
        except KiwiError as e:
            return went(request, "/hosts/" + name, error=e, status=404 if util.named(e, "no-such-machine") else 400)
        return RedirectResponse("/jobs/" + jid, status_code=303)

    @app.post("/hosts/{name}/switch")
    def switch_do(request: Request, name: str, part: str = Form(""), gone: str = Form(""), csrf: str = Form("")):
        """An app over to its warm standby; `gone`: its machine does not answer, a person starts it there with the copy it has."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            jid = control.start("switch-gone" if gone else "switch", [name], user=u, module=part)
        except KiwiError as e:
            return went(request, "/hosts/%s?tab=services" % name, error=e)
        return RedirectResponse("/jobs/" + jid, status_code=303)

    @app.get("/api/hosts/{name}/logins")
    @app.get("/api/machines/{name}/logins")          # the word list of 8 Dec 2026; the old name stays
    def api_logins(request: Request, name: str):
        """A machine's logins with their passwords, for "Show password" on its page: the one
        place a page hands a password out. The audit says that it did, with the machine's
        name and nothing of what was shown. A controller (kiwi-app, with its token) may ask too: the
        audit then names the controller."""
        u = user(request) or bearer(request)
        if not u:
            return JSONResponse({"error": "log in"}, status_code=401)
        try:
            found = control.logins(name)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        control.audit(u, "logins shown", hosts=[name], address=address(request))
        return JSONResponse({"host": name, "logins": found}, headers={"Cache-Control": "no-store"})

    @app.get("/api/hosts/{name}/snapshots")
    @app.get("/api/machines/{name}/snapshots")          # the word list of 8 Dec 2026; the old name stays
    def api_snapshots(request: Request, name: str):
        """What a machine's backups hold, for "Bring something back" in the Android app: {host, parts: {part:
        [[time, [backup machines]]]}, missed}, newest first, as the page's Backups shows them; `missed`: the
        backup machines that did not answer. Asks the backup machines, so it takes a moment. A part is brought
        back to one of these times by a job: POST /api/jobs {action: restore, hosts: [name], module, at}."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        if not HOST.fullmatch(name or ""):
            return JSONResponse({"error": "not a machine's name: %s" % name[:64]}, status_code=400)
        info = control.fleet_info()
        if info is not None and name not in {h.get("name") for h in info.get("hosts") or []}:
            return JSONResponse({"error": "no such machine"}, status_code=404)
        try:
            got = control.snapshots(name)
        except subprocess.TimeoutExpired:
            return JSONResponse({"error": "its backup machines took too long to answer"}, status_code=504)
        except (KiwiError, OSError) as e:
            return JSONResponse({"error": str(e)}, status_code=404 if util.named(e, "no-such-machine") else 400)
        return JSONResponse({"host": name, "parts": got["parts"], "missed": got["missed"]}, headers={"Cache-Control": "no-store"})

    # ---- open a backup: what it holds, without the machine it is of (openbackup.py) ---------------------
    @app.post("/api/machines/{name}/backups/open")
    async def api_backups_open(request: Request, name: str):
        """What the backup servers keep of a machine: {backups: [{source, app, time, kind, id, roots}], apps, missed, next, place},
        newest first, 200 at a time (`cursor`: the last answer's next). A program sends JSON; the page a form, `csrf` and the
        JSON in `q`, and gets the page. Each one is a line in Activity before anything is read."""
        return await look_into(request, name, "open")

    @app.post("/api/machines/{name}/backups/ls")
    async def api_backups_ls(request: Request, name: str):
        """A folder of a backup: {entries: [{name, type, size, mtime, download}], next, place, …} for {source, app, id, root, path,
        sort, cursor}; `app` alone: the newest backup of it. The names in it go nowhere but into the answer: not into an
        address, a log or Activity."""
        return await look_into(request, name, "ls")

    @app.post("/api/machines/{name}/backups/download")
    async def api_backups_download(request: Request, name: str):
        """Files out of a backup, as they come from the backup server: {source, app, id, root, path, names, as}. One file as it is
        (as: "file"), several or a folder as one ZIP; names: what of the folder `path`, none for the folder itself. The answer
        is an attachment of a known length, and shorter where it broke off. The page's form: the ticks in `pick`."""
        return await look_into(request, name, "download")

    async def look_into(request, name, what):
        program = "application/json" in (request.headers.get("content-type") or "")
        picks, mark = [], ""
        if program:
            raw, csrf = await request.body(), request.headers.get("x-kiwi-csrf") or ""
        else:
            form = await request.form()
            picks, mark = [str(x) for x in form.getlist("pick")], str(form.get("mark") or "")
            raw, csrf = str(form.get("q") or "{}").encode("utf-8", "replace"), str(form.get("csrf") or "")
        gone, login = threading.Event(), None

        def valid():
            """The login which made the POST must still count, even if the request had two."""
            if control.locked() or control.charge.over is not None:
                return False
            if login is None:       # (answer() has not begun: every thread is busy. It looks itself who asks)
                return True
            who = asking(request)
            return login in who and all(
                (controller or not u.startswith("account:") or u[8:] not in control.barred()[1])
                and maymod.allows(control.role_of(u, controller=controller), "secrets") for u, controller in who)

        def answer():
            """In one of the page's threads (and one context: who a shared controller names counts for the audit too)."""
            nonlocal login
            login = posted_login(request, csrf)
            u = login[0]
            if not u:
                return JSONResponse({"error": "log in"}, status_code=401) if program else login_page()
            got, error, status, asked = None, "", 200, {}
            try:
                if len(raw) > openbackup.ASKED_MOST or not HOST.fullmatch(name):
                    raise openbackup.Refused(400, "The question is too long." if HOST.fullmatch(name) else "Not a machine's name.")
                try:
                    asked = json.loads(raw)
                except (ValueError, RecursionError):
                    raise openbackup.Refused(400, "The question is no JSON.") from None
                if not isinstance(asked, dict):
                    raise openbackup.Refused(400, "The question is no JSON.")
                if what == "download" and not program and "names" not in asked:      # (the bar's button: what is ticked)
                    try:
                        asked["names"] = [json.loads(x) for x in picks]
                    except (ValueError, RecursionError):
                        raise openbackup.Refused(400, "The question is no JSON.") from None
                    if not picks:
                        raise openbackup.Refused(400, "Nothing is ticked.")
                asked = openbackup.question(json.dumps(dict(asked, what=what)).encode())
                # which backup, by its server and ID: never a path or a name in it
                rid = pysecrets.token_hex(4)
                where = {"hosts": [name], "address": address(request), "request": rid}
                try:
                    if what == "open":
                        control.audit(u, "list of backups opened", **where)
                    elif what == "download":
                        control.audit(u, "files of a backup downloaded: %s on %s" % (asked["app"], asked["source"]), backup=asked["id"],
                                      chosen=len(asked["names"]) or 1, **where)
                    else:
                        control.audit(u, "folder of a backup opened: %s%s" % (asked["app"], " on " + asked["source"] if asked["source"] else ""),
                                      backup=asked["id"] or "newest", **where)
                except OSError:
                    raise openbackup.Refused(507, "Activity cannot be written, so nothing is opened. Is the disk full?") from None
                try:
                    if what == "download":
                        got = control.download_backup(name, asked, stop=gone)
                        try:
                            if gone.is_set():
                                got.close()
                                return Response(status_code=499)
                            if not valid():
                                raise openbackup.Refused(403, "This download is no longer allowed.")
                            return attached(got, mark, lambda pruned: control.audit(u, "download from a backup " + (
                                "stopped: the backups are being pruned" if pruned else "broke off"), **where))
                        except BaseException:
                            got.close()
                            got = None
                            raise
                    got = control.open_backup(name, asked, stop=gone)
                    if not valid():     # (it can take minutes: the page has locked meanwhile, or who asked may no more)
                        raise openbackup.Refused(403, "This is no longer allowed.")
                except (openbackup.Refused, KiwiError, OSError) as e:
                    with contextlib.suppress(OSError):
                        control.audit(u, "backup not opened", status=getattr(e, "status", 503), **where)
                    raise
            except openbackup.Refused as e:
                error, status = str(e), e.status
            except (KiwiError, OSError):
                error, status = "The backups of %s could not be opened." % name, 503
            head = {"Cache-Control": "no-store"}
            if program and error:
                return JSONResponse({"error": error}, status_code=status, headers=head)
            if not program and what != "download" and not valid():
                return RedirectResponse("/backups", 303, headers=head)     # (where the lock screen or the login is)
            if mark:                # (the page waits for the download in a frame that nobody sees, and says this)
                return HTMLResponse('<!doctype html><title>Download</title><p id="said">%s</p>' % markupsafe.escape(error), status_code=status, headers=head)
            titles = module_titles()
            place = (uimod.backup_apps_place if what == "open" else uimod.backup_files_place)(name, got, titles, error)
            if program:
                return JSONResponse(dict(got, place=place), headers=head)
            r = shared_place(request, "/backups", place, error=error or None, said="" if what == "download" else markupsafe.Markup(
                uihtml.files_js(request.url.path, raw.decode("utf-8", "replace") if len(raw) <= openbackup.ASKED_MOST else "{}")))
            r.status_code = status
            r.headers.update(head)
            return r
        def attached(got, mark, broke):
            """Always a file to keep, never something the browser shows: what is in a backup is somebody's, a page too."""
            plain = re.sub(r"[^A-Za-z0-9 ._()-]", "_", got.name)
            head = {"Content-Disposition": "attachment; filename=\"%s\"; filename*=UTF-8''%s" % (plain, urllib.parse.quote(got.name, safe="")),
                    "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "X-Accel-Buffering": "no"}
            if re.fullmatch(r"[0-9a-f]{16}", mark):       # (tells the page that the browser has it now)
                head["Set-Cookie"] = "kiwi-download=%s; Path=/; Max-Age=60; SameSite=Strict" % mark

            def said(pruned):
                with contextlib.suppress(OSError):
                    broke(pruned)
            return BackupFiles(got, head, said, valid)
        # Cancel, or a closed tab: restic on the backup server ends too. (The body is read, so the next message is the end of the
        # connection. request.is_disconnected() never sees it here: the middlewares between lose the message it peeks for)
        def discard(task):
            if not task.cancelled() and task.exception() is None and isinstance(task.result(), BackupFiles):
                task.result().close()

        download = what == "download"
        look = asyncio.ensure_future(asyncio.to_thread(answer) if download else run_in_threadpool(answer))
        left = asyncio.ensure_future(request.receive())
        try:
            if not await BackupFiles.wait(look, left, valid):
                if not program and not download:
                    return RedirectResponse("/backups", 303, headers={"Cache-Control": "no-store"})
                return JSONResponse({"error": "This %sis no longer allowed." % ("download " if download else "")}, status_code=403,
                                    headers={"Cache-Control": "no-store"})
            if left.done():
                return Response(status_code=499)
            response = look.result()
            look = None                     # the caller now owns the response
            return response
        finally:
            gone.set()
            left.cancel()
            if look is not None:
                look.add_done_callback(discard)

    # ---- the Services tab's move and keep-ready, for the Android app ------------------------------------
    STANDBY_SHOWN = ("part", "ready_on", "age")

    def services_machine(name, part, to=""):
        """(the machine as its page has it, every machine, None), or (None, None, the answer that says why
        not): a name that is no machine's name or a part that is no module's name (400), the fleet locked
        (503), a machine the fleet file does not name (404)."""
        if not HOST.fullmatch(name or ""):
            return None, None, JSONResponse({"error": "not a machine's name: %s" % name[:64]}, status_code=400)
        if part and not MODULE.fullmatch(part):
            return None, None, JSONResponse({"error": "not an app's name: %s" % part[:64]}, status_code=400)
        if to and not HOST.fullmatch(to):
            return None, None, JSONResponse({"error": "not a machine's name: %s" % to[:64]}, status_code=400)
        if control.locked():
            return None, None, JSONResponse({"error": "the secret store is closed: log in"}, status_code=503)
        ms, _st, info = machines()
        m = next((x for x in ms if x["name"] == name), None)
        if m is None or name not in {h.get("name") for h in (info or {}).get("hosts") or []}:
            return None, None, JSONResponse({"error": "there is no machine called %s" % name}, status_code=404)
        return m, ms, None

    @app.get("/api/hosts/{name}/move")
    @app.get("/api/machines/{name}/move")          # the word list of 8 Dec 2026; the old name stays
    def api_move(request: Request, name: str, part: str = "", to: str = "", gone: str = ""):
        """Move a part and Keep it ready, for the Android app's Services tab: what the page shows, from the
        same functions. Without `part`: {parts, targets, standby}: the machine's parts, the machines a part can
        go to (set up, of its kind), and its parts another machine keeps ready ({part, ready_on, age}: seconds,
        null while there is no copy). `starts`: while the machine does not answer, each of those and whether it may be
        started there with the copy it has: {part, to, copied, heard, backup (times), can, why, line, ask: the question
        that comes first}; the start: {action: switch-gone, hosts: [name], module: part}. With `part` and `to` (gone=1: the machine is dead, the part comes from
        its newest backup): the plan as the Move page shows it, {part, name, steps, notes, stops, targets,
        standby}; nothing is done. `stops` not empty: it cannot be done as things are. The move itself: POST
        /api/jobs {action: move or move-gone, hosts: [name, to], module: part}; the switch: {action: switch,
        hosts: [name], module: part}. Only reads: no line in the activity."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        m, ms, why = services_machine(name, part, to)
        if why:
            return why
        out = {"targets": same_kind(m, ms) if m["phase"] not in machtable.FRESH else [],      # the page offers none either
               "standby": [{k: l.get(k) for k in STANDBY_SHOWN} for l in standby_on(m)], "starts": shown_starts(name)}
        if not part:
            return dict(out, parts=[str(p) for p in m["modules"]])
        plan = plan_of(name, part, to, gone not in ("", "0", "false"))
        # what the Move page shows of a plan, and nothing more (not its pins, not what stays where)
        return dict({"part": str(plan.get("part") or part), "name": str(plan.get("name") or ""),
                     "steps": [str(x) for x in plan.get("steps") or []], "notes": [str(x) for x in plan.get("notes") or []],
                     "stops": [str(x) for x in plan.get("stops") or []]}, **out)

    @app.post("/api/hosts/{name}/keep-ready")
    @app.post("/api/machines/{name}/keep-ready")          # the word list of 8 Dec 2026; the old name stays
    async def api_keep_ready(request: Request, name: str):
        """Keep it ready, for the Android app: {part, to} -> {job}, the page's button: `to` keeps the part
        ready (keep_ready in the fleet file), then both machines are applied, in the activity under the
        computer asking."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "a JSON object: {part, to}"}, status_code=400)
        part, to = str(body.get("part") or ""), str(body.get("to") or "")
        if not part or not to:
            return JSONResponse({"error": "which app, in warm standby on which machine?"}, status_code=400)
        _m, _ms, why = await run_in_threadpool(services_machine, name, part, to)
        if why:
            return why
        try:
            jid = await run_in_threadpool(keep_ready, name, part, to, who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return {"job": jid}

    # ---- reinstall over the network (netboot.py), for Kiwi and the page: the CLI's checks, the control node's job --
    NETBOOT_SHOWN = ("state", "until", "node", "mac", "why", "at", "job", "can", "cant_why", "cant_line")

    def netboot_refused(e):
        """The answer to a KiwiError of control.netboot_*: 404 no such machine, 503 the store closed, 409 not as things
        are (the CLI's reason), 400 a wrong value."""
        if util.named(e, "no-such-machine"):
            return JSONResponse({"error": str(e)}, status_code=404)
        if control.locked():
            return JSONResponse({"error": str(e)}, status_code=503)
        return JSONResponse({"error": str(e)}, status_code=409 if util.named(e, ("cannot-netboot", "nothing-waits")) else 400)

    @app.get("/api/machines/{name}/netboot")
    @app.get("/api/hosts/{name}/netboot")
    def api_netboot(request: Request, name: str):
        """A machine's reinstall over the network: {state, until, node, mac, why, at, job, can, cant_why, cant_line}. `state`:
        none, waiting (its installer is being made by `job`, or waits on the control node), held (its netboot node
        holds it: its disk is wiped at its next network boot), fetched (it installs itself), failed (`why`). `until`
        (how long it waits) and `at`: seconds since 1970. `can`: a reinstall can be asked for as things are, else
        `cant_why`, the CLI's reason (`cant_line`: in few words). Only reads."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        try:
            st = control.netboot_state(name)
        except KiwiError as e:
            return netboot_refused(e)
        return JSONResponse({k: st.get(k) for k in NETBOOT_SHOWN}, headers={"Cache-Control": "no-store"})

    @app.post("/api/machines/{name}/netboot")
    @app.post("/api/hosts/{name}/netboot")
    async def api_netboot_start(request: Request, name: str):
        """{restart, hours} -> {job}: reinstall it over the network, as `kiwi-server netboot NETWORK NAME --yes`:
        its installer is made here and waits for its netboot node; its disk is wiped at its next network boot.
        `restart: true` restarts it once the netboot node holds the installer; `hours` (more than 0, at most 24,
        24 when left out): how long it waits. In the audit log under the controller asking. 409 with the CLI's reason
        when it cannot be (GET says `cant_why`), or while its installer is being made already."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        raw = (await request.body()).strip()
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            body = None
        if (not isinstance(body, dict) or set(body) - {"restart", "hours"} or not isinstance(body.get("restart", False), bool)
                or isinstance(body.get("hours"), bool)):
            return JSONResponse({"error": "a JSON object: {restart: true or false, hours}"}, status_code=400)
        try:
            jid = await run_in_threadpool(control.netboot_request, name, who, body.get("restart", False), body.get("hours"))
        except KiwiError as e:
            return netboot_refused(e)
        return {"job": jid}

    @app.delete("/api/machines/{name}/netboot")
    @app.delete("/api/hosts/{name}/netboot")
    def api_netboot_cancel(request: Request, name: str):
        """It waits for no reinstall: {job}, the job that tells its netboot node to drop the installer and takes a
        one-time network boot back, in the audit log under the controller asking. 409 when nothing waits."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            return {"job": control.netboot_cancel(name, who)}
        except KiwiError as e:
            return netboot_refused(e)

    # ---- settings: a machine's, and the defaults every machine inherits (form.py) -----------
    def settings_page(request, host, typed=None, wrong=None, error=None, touched=(), documents_error=None):
        rows = {h["name"]: h for h in (control.fleet_info() or {}).get("hosts") or []}
        if host is not None and host not in rows:
            return RedirectResponse("/", status_code=303)
        try:
            groups = control.settings(host)["groups"]
        except KiwiError as e:
            groups, error = [], error or str(e)
        # Apply reaches a machine that is set up; one that is not gets its settings with its first step
        running = [n for n, h in rows.items() if (h.get("phase") or "") not in FRESH and host in (None, n)]
        if not classic(request):
            return shared_settings(request, host, groups, typed, wrong, error, running, documents_error)
        return page("settings.html", request, "/machines" if host else "/settings", host=host, groups=groups, typed=typed or {}, wrong=wrong or {},
                    error=error, touched=list(touched), running=running, saved=request.query_params.get("saved"), follow=follows(running),
                    only=bool(host) and request.query_params.get("only") == "set",
                    open=[g["id"] for g in groups if any(f["name"] in touched for f in g["fields"])],
                    same="as inherited" if host else "the usual", documents_error=documents_error, warning=settings_warning(host))

    DOCUMENTS_INFO = "Drafts for your data protection officer, tax advisor or security officer, who fill in the blanks. No password, key or address inside."
    DOCUMENTS = ("Drafts of what an audit asks for, written from what the network knows: the technical and organisational "
                 "measures, the record of processing, the crypto and backup concepts, an outline of a Verfahrensdokumentation "
                 "(GoBD), and the machines with their apps. Your data protection officer, tax advisor or security officer "
                 "checks them and fills in the blanks. They hold no password, key or address.")

    def settings_warning(host):
        """A machine's first problem in its settings, as Kiwi Server's banner over its Settings (ui.page_warning:
        its maintenance window where a Tang server's machine restarts, say); "" for the defaults."""
        if host is None:
            return ""
        h = next((x for x in (control.fleet_info() or {}).get("hosts") or [] if x.get("name") == host), None) or {}
        return uimod.page_warning(h, installed=(h.get("phase") or "") not in FRESH)

    def shared_settings(request, host, groups, typed, wrong, error, running, documents_error):
        """Settings from kiwiserver.ui: Kiwi Server's sections beside the one looked at, in one form whose Save and Save
        and apply post to the same handler as before (settings_save); a machine's with its hero and view switcher."""
        net = page_net()[0]
        if host is not None and not any(x["name"] == host for x in net["machines"]):
            return RedirectResponse("/machines", status_code=303)
        play = ((control.fleet_info() or {}).get("play") or {}).get("site")
        place = uimod.settings(groups, host, only=bool(host) and request.query_params.get("only") == "set", typed=typed,
                               wrong=wrong, extras={"status": "/status", "games": "https://%s/play/" % play if play else ""})
        # (a section by the name it had before still opens: areas.SECTION_ALIASES)
        place["parts"][0]["at"] = place["parts"][0].get("at") or areasmod.section(request.query_params.get("section") or "")
        tok = markupsafe.Markup('<input type="hidden" name="csrf" value="%s">' % control.csrf(request.cookies.get(COOKIE)))

        def documents(_p):
            bad = ('<div class="adw-row"><span class="adw-ricon bad">%s</span><span class="adw-rt"><span class="title">%s</span></span></div>'
                   % (uihtml.theme_icon("dialog-warning-symbolic"), markupsafe.escape(documents_error))) if documents_error else ""
            return slot_group({"title": "Documents for audits"}, (
                '<div class="boxed-list">%s<div class="adw-row"><span class="adw-rt"><span class="subtitle">%s</span></span></div>'
                '<label class="adw-row adw-set"><span class="adw-rt"><span class="title">Language</span></span><span class="adw-rs">'
                '<select class="adw-combo" name="lang" form="ksdocs"><option value="de" selected>Deutsch</option><option value="en">English'
                '</option></select></span></label></div><div><button class="adw-btn pill" form="ksdocs">Download…</button></div>'
                % (bad, markupsafe.escape(DOCUMENTS))))
        said = [] if error else uimod.settings_saved(host, request.query_params.get("saved"), bool(running), settings_warning(host),
                                                    follows(running))
        if not groups:                      # (nothing could be read: what went wrong, and no empty form)
            place = dict(place, parts=[])
        ctx = PageCtx(request, net, {"documents": documents}, "/hosts/%s/settings" % host if host else "/settings")
        body = uihtml.draw(said + place["parts"], ctx) + markupsafe.Markup(
            '<form id="ksdocs" method="get" action="/settings/documents.zip"></form>' if host is None else "")
        if host:
            m = uimod.machine_place(net, host, "settings")
            to = {"overview": "/hosts/%s" % host, "settings": "/hosts/%s/settings" % host}
            body = uihtml.hero(m["hero"]) + uihtml.view_switcher(
                m["tabs"], "settings", lambda t: to.get(t["key"]) or "/hosts/%s?tab=%s" % (host, t["key"])) + body
            place = dict(place, title=host, sub=m["sub"], back=m["back"])
        # (what went wrong, or what was saved, in the place too: a controller draws it from there)
        return page("ui.html", request, "/machines" if host else "/settings", adw=True, place=dict(place, parts=said + place["parts"]),
                    body=body, error=error)

    def follows(names):
        """Do these machines fetch a saved change themselves (their agent runs the whole role its pieces bring)? Then a
        Save needs no apply for them (control.engine; ui.settings_saved says so)."""
        whole = {n for n, e in control.engine().items() if e.get("whole")}
        return bool(names) and all(n in whole for n in names)

    def settings_change(host, groups, typed, secrets, u, apply=False):
        """Values against the form's fields (form.changes): only what changed is written; with `apply`,
        this machine (or, for the defaults, every one) and every machine the change reaches are applied
        as a job. For the page's Save and Save & apply, and for a controller. -> {saved, wrong, error,
        job, touched}."""
        changes, wrong = formmod.changes(groups, dict(typed, **secrets))
        done = {"saved": 0, "wrong": wrong, "error": "", "job": "",
                "touched": set(wrong) | {".".join(path) for path in changes},
                "only": [".".join(p) for p in changes if uimod.apply_only(p)]}
        if wrong:
            return done
        try:
            done["saved"] = control.save_settings(host, changes, u)
        except KiwiError as e:
            done["error"] = "Not saved: %s" % e
            done["field"] = getattr(e, "field", "") or ""       # (the field a refusal of `validate` names)
            return done
        if apply:
            # this machine (or, for the defaults, every one) and every other machine the change
            # reaches: those whose role script is another now (`list`'s changed)
            info = control.fleet_info(fresh=True) or {}
            names = [h["name"] for h in info.get("hosts") or [] if h.get("phase") == "applied"]
            todo = ([host] if host else names) + [n for n in info.get("changed") or [] if n != host]
            # they fetch what changed by themselves, their whole role: no apply for them. Unless the change is one
            # only an apply carries out (APPLY_ONLY: the Clevis binding to its Tang servers, a warm standby's
            # link, the runbook, the SSH port): until those come with the pieces (docs/design/engine.md, "The steps
            # that needed SSH"), a Tang server changed on the page would never be bound (recovery audit, 9 Dec 2026)
            only = done["only"]
            follow = set() if only else {n for n, e in control.engine().items() if e.get("whole")}
            todo = [n for n in dict.fromkeys(todo) if n in names and n not in follow]
            if todo:
                try:
                    done["job"] = control.start("apply", todo, user=u)
                except KiwiError as e:
                    done["error"] = "Saved, not applied: %s" % e
        return done

    def settings_save(request, host, sent, u):
        """The posted form against what the form showed: only what was changed is written."""
        try:
            groups = control.settings(host)["groups"]
        except KiwiError as e:
            return settings_page(request, host, error=str(e))
        typed, secrets = {}, {}
        for g in groups:
            for f in g["fields"]:
                name = f["name"]
                if f["type"] == "modules":
                    if sent.get("shown:" + name):
                        typed[name] = [str(x) for x in sent.getlist("f:" + name)]
                elif f["secret"]:               # never shown again, not even after a mistake elsewhere
                    if sent.get("clear:" + name):
                        secrets[name] = None
                    elif str(sent.get("f:" + name) or "").strip():
                        secrets[name] = str(sent.get("f:" + name))
                elif sent.get("reset:" + name) and f["set"]:     # back to what every machine has
                    typed[name] = ""
                elif sent.get("multi:" + name):                  # (a switch each: the ones on, by name)
                    typed[name] = " ".join(str(x) for x in sent.getlist("f:" + name))
                elif "f:" + name in sent:
                    typed[name] = str(sent.get("f:" + name)).replace("\r\n", "\n")
        done = settings_change(host, groups, typed, secrets, u, apply=str(sent.get("then") or "") == "apply")
        # (one field set in place on its machine's page, ui.SET_HERE: back there with what was done, or why not)
        back = "/hosts/%s?details=1#details" % host if host and str(sent.get("back") or "") == "details" else ""
        if back and (done["wrong"] or done["error"]):
            return went(request, back, error="Not saved: %s" % next(iter(done["wrong"].values())) if done["wrong"] else done["error"])
        if back:
            phase = next((h.get("phase") for h in (control.fleet_info() or {}).get("hosts") or [] if h.get("name") == host), "")
            running = [host] if (phase or "") not in FRESH else []
            r = (uimod.settings_saved(host, "apply" if done["only"] else "1", bool(running), "", follows(running)) or [{"rows": [{}]}])[0]["rows"][0]
            said = ("%s: %s." % (r["title"], r["sub"]) if r.get("sub") else r.get("title") or "Saved.") if done["saved"] else "Nothing was changed."
            return went(request, back, said)
        if done["wrong"]:
            return settings_page(request, host, typed, done["wrong"], "Not saved: %s" % next(iter(done["wrong"].values())), done["touched"])
        if done["error"]:
            return settings_page(request, host, typed, None, done["error"], done["touched"])
        if done["job"]:
            return RedirectResponse("/jobs/" + done["job"], status_code=303)
        keys = done["saved"]
        where = "/hosts/%s/settings" % host if host else "/settings"
        # (?saved=apply: a setting only an apply carries out was among them: ui.settings_saved says what brings it)
        return went(request, where + "?saved=%s" % ("apply" if done["only"] else "1"), "Saved.", drawn=True) if keys \
            else went(request, where, "Nothing was changed.")

    async def settings_post(request, host):
        sent = await request.form()
        u = posted(request, str(sent.get("csrf") or ""))
        if not u:
            return login_page()
        return await run_in_threadpool(settings_save, request, host, sent, u)

    @app.get("/settings")
    def settings(request: Request):
        if not user(request):
            return login_page()
        return settings_page(request, None)

    @app.post("/settings")
    async def settings_do(request: Request):
        return await settings_post(request, None)

    @app.get("/settings/documents.zip")
    def audit_documents(request: Request, lang: str = "de"):
        """The documents for audits as a zip (compliance.py): drafts from this node's copy of the
        fleet, with no secret in them. Made in memory, nothing kept here."""
        u = user(request)
        if not u:
            return login_page()
        try:
            name, data = control.audit_documents(lang, u)
        except KiwiError as e:
            if wants_json(request) or "authorization" in request.headers:
                return JSONResponse({"error": str(e)}, status_code=400)
            return settings_page(request, None, documents_error="Nothing was written: %s" % e)
        name = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
        return Response(data, media_type="application/zip", headers={
            "Content-Disposition": 'attachment; filename="%s"' % name, "Cache-Control": "no-store"})

    @app.get("/hosts/{name}/disks")
    def host_disks(request: Request, name: str):
        """The disks a machine has: a filesystem that is not mounted becomes a data disk with one button."""
        if not user(request):
            return login_page()
        try:
            got, error = control.disks(name), None
        except KiwiError as e:
            got, error = {"disks": [], "mounts": []}, str(e)
        set_up = [m[0] for m in got.get("mounts") or []]
        if wants_json(request):         # (a controller draws it as a place: the page keeps its own template, the same buttons)
            return page("disks.html", request, "/machines", error=error, place=uimod.disks_place(
                name, dict(got, drives=got.get("drives") or []), added=came(request).get("disk") or "", free_info=datadisk.FREE_INFO))
        return page("disks.html", request, "/machines", name=name, disks=got.get("disks") or [], set_up=set_up, error=error,
                    drives=[d for d in got.get("drives") or [] if d.get("is") != "usb"], added=came(request).get("disk"),
                    free_info=datadisk.FREE_INFO)

    @app.get("/hosts/{name}/disks/use")
    def host_disk_use(request: Request, name: str, disk: str = ""):
        """Use for data… (datadisk.py): what becomes of this disk, said before anything is written. A disk with data:
        keep it as it is, or erase it, which takes the disk's name typed."""
        if not user(request):
            return login_page()
        try:
            got = control.disks(name)
        except KiwiError as e:
            return went(request, "/hosts/%s/disks" % name, error=e)
        d = next((x for x in got.get("drives") or [] if disk and disk == x.get("type_name") and x.get("ways")), None)
        if d is None:
            return went(request, "/hosts/%s/disks" % name, error="This disk cannot be used for data now.")
        if wants_json(request):
            return page("disk-use.html", request, "/machines", place=uimod.disk_use_place(name, d))
        return page("disk-use.html", request, "/machines", name=name, d=d, said=d.get("lines") or {})

    @app.post("/hosts/{name}/disks/use")
    def host_disk_use_do(request: Request, name: str, disk: str = Form(""), how: str = Form(""), typed: str = Form(""),
                         mark: str = Form(""), csrf: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:            # (mark: of what this page showed on the disk; nothing else is erased)
            line = control.use_disk(name, disk, how, typed.strip(), user=u, mark=mark)
        except KiwiError as e:
            return went(request, "/hosts/%s/disks/use?disk=%s" % (name, urllib.parse.quote(disk)), error=e)
        return went(request, "/hosts/%s/disks" % name, "%s is a data disk now: Apply mounts it." % line.split()[0], disk=line)

    @app.get("/api/machines/{name}/disks")
    async def api_disks(request: Request, name: str):
        """A machine's whole disks, asked of it now: {drives: [{id, type_name, title, model, serial, size, is, what,
        mark, ways, why, says, lines, at, plain}], mounts}. `ways`: what Use for data… can do with it (use, keep, erase), `says`
        what each would do, in a sentence, `lines` the same short ({text, info}); `type_name`: its name, and `mark`: of what
        is on it, both to give back."""
        if not bearer(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            got = await run_in_threadpool(control.disks, name)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409)
        return {"drives": got.get("drives") or [], "mounts": got.get("mounts") or []}

    @app.post("/api/machines/{name}/disks")
    async def api_disk_use(request: Request, name: str):
        """Use for data…: {disk, how, name, mark, format} -> {line}. `disk`: its type_name; `how`: use, keep or erase;
        for erase, `name`: the disk's name as the person typed it, and `mark`: the mark of what they were shown on it
        (GET gave it): the disk is erased at once, and only while it holds exactly that. `format`: xfs (default) or
        ext4. The line is in the machine's Data disks then; an apply does the rest."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "a JSON object: {disk, how, name, mark, format}"}, status_code=400)
        odd = sorted(str(k) for k in set(body) - {"disk", "how", "name", "mark", "format"})
        if odd:
            return JSONResponse({"error": "not a key of this call: %s (disk, how, name, mark, format)" % ", ".join(odd)}, status_code=400)
        try:
            line = await run_in_threadpool(control.use_disk, name, str(body.get("disk") or ""), str(body.get("how") or ""),
                                           str(body.get("name") or ""), str(body.get("format") or "xfs"), who,
                                           str(body.get("mark") or ""))
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return {"line": line}

    @app.post("/hosts/{name}/disks")
    def host_disks_do(request: Request, name: str, line: str = Form(""), csrf: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            control.add_data_disk(name, line, user=u)
        except KiwiError as e:
            return went(request, "/hosts/%s/disks" % name, error=e)
        return went(request, "/hosts/%s/disks" % name, "%s is a data disk now: Apply mounts it." % line.split()[0], disk=line)

    @app.get("/hosts/{name}/settings")
    def host_settings(request: Request, name: str):
        if not user(request):
            return login_page()
        return settings_page(request, name)

    @app.post("/hosts/{name}/settings")
    async def host_settings_do(request: Request, name: str):
        return await settings_post(request, name)

    def api_fields(groups, buttons=None):
        """The form's groups for a controller: a secret field says only whether it is set. `buttons`: {field: its buttons},
        given to a field that has some (field_buttons). A setting of the kind object (Tagged VLANs …) has, beside its
        `value` and `inherited`, their `text` and `inherited_text`: the YAML the page's form shows, which POST
        /api/settings takes back (form.to_text; backlog 596: Kiwi could show such a setting and not change it)."""
        out, buttons = [], buttons or {}
        for g in groups:
            g = dict(g)
            g["fields"] = [dict(f, value=None, inherited=None) if f.get("secret") else f for f in g.get("fields") or []]
            g["fields"] = [dict(f, text=formmod.to_text("object", f.get("value")),
                                inherited_text=formmod.to_text("object", f.get("inherited")))
                           if f.get("type") == "object" and not f.get("secret") else f for f in g["fields"]]
            g["fields"] = [dict(f, buttons=buttons[f["name"]]) if buttons.get(f["name"]) else f for f in g["fields"]]
            out.append(g)
        return out

    def field_buttons(request, host, groups):
        """{field: its buttons} as the settings place gives them (ui.settings: mounts' Disks it has…), each with its `act`
        as a place's JSON answers it (place_json): Kiwi draws Settings from /api/settings (backlog 527). One the page has
        no way for is left out, one the role may not use has a null act."""
        rows, act = [], []

        def walk(x):
            if isinstance(x, dict):
                if isinstance(x.get("field"), dict) and x.get("buttons"):
                    rows.append(x)
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)
        walk(uimod.settings(groups, host))

        def way(do):
            if not act:             # (the page's net once, and only for a form with buttons)
                act.append(page_act(page_net()[0], "/hosts/%s/settings" % host if host else "/settings", role(request)))
            return act[0](do)
        out = {}
        for r in rows:
            got = []
            for b in r["buttons"]:
                do = b.get("do") or ""
                if do and not no_way(do, way(do), act[0]):
                    got.append(dict(b, act=sent_act(do, way)))
            if got:
                out[r["field"]["name"]] = got
        return out

    @app.get("/api/settings")
    def api_settings(request: Request, host: str = ""):
        """The settings form of one machine (?host=NAME) or of the defaults: its groups and fields, as the
        page shows them (name, type, label, value, inherited, set, options, help …; `buttons`: a field's own, with their
        acts). Secrets never."""
        if not bearer(request) and not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            got = control.settings(host or None)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=404 if util.named(e, "no-such-machine", "no such", "not a host") else 409)
        return JSONResponse({"host": got["host"], "groups": api_fields(got["groups"], field_buttons(request, got["host"], got["groups"]))},
                            headers={"Cache-Control": "no-store"})

    @app.post("/api/secrets/keep")
    async def api_secrets_keep(request: Request):
        """{} -> {moved: ["MACHINE: module.key", …]}: the module passwords written in the network's data into its secret
        store and out of the data (`secrets keep` with a control node), audited under the controller."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            moved = await run_in_threadpool(control.secrets_keep, who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409)
        return {"moved": moved}

    @app.post("/api/settings")
    @in_a_thread
    async def api_settings_do(request: Request):
        """{host, values: {field: value}, clear: [secret fields], apply} -> {saved, job, error, said}, or 400 with
        {error, wrong: {field: why}}. `said`: the sentence the page shows after Save (ui.saved_said), or null. A value of "" puts a field back to what every machine has; a
        module list is a list of names. Only what changed is written, in the controller's name."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict) or not isinstance(body.get("values") or {}, dict):
            return JSONResponse({"error": "a JSON object: {host, values, clear, apply}"}, status_code=400)
        odd = sorted(str(k) for k in set(body) - {"host", "values", "clear", "apply"})
        if odd:         # a misspelt key was a 200 that had saved nothing (17 Dec 2026)
            return JSONResponse({"error": "not a key of this call: %s (host, values, clear, apply)" % ", ".join(odd)}, status_code=400)
        host = str(body.get("host") or "") or None
        try:
            groups = control.settings(host)["groups"]
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=404 if util.named(e, "no-such-machine", "no such", "not a host") else 409)
        typed, secrets, error, wrong = formmod.posted(groups, body.get("values") or {}, body.get("clear") or [])
        if wrong:
            return JSONResponse({"error": error, "wrong": wrong}, status_code=400)
        done = await run_in_threadpool(settings_change, host, groups, typed, secrets, who, body.get("apply") is True)
        if done["wrong"] or (done["error"] and not done["saved"]):
            # a refusal of `validate` on the field it names (form.named), so that a controller shows it there
            wrong = done["wrong"] or ({done["field"]: done["error"].replace("Not saved: ", "", 1)} if done.get("field") else {})
            return JSONResponse({"error": done["error"] or "Not saved: %s" % next(iter(done["wrong"].values())),
                                 "wrong": wrong}, status_code=400)
        # (what the page says after Save, from the same code: ui.settings_saved; a job instead: that job says it)
        rows = {h["name"]: h for h in (control.fleet_info() or {}).get("hosts") or []}
        running = [n for n, h in rows.items() if (h.get("phase") or "") not in FRESH and host in (None, n)]
        said = "" if done["job"] or not done["saved"] else uimod.saved_said(host, "apply" if done.get("only") else "1", bool(running),
                                                                            follows(running))
        return {"saved": done["saved"], "job": done["job"] or None, "error": done["error"] or None, "said": said or None}

    def quiet_warning(name, key, u, on=True):
        """A warning this machine leaves out from now on (its setting `quiet`), for the page's Mute and for a controller:
        written once, and gone from the pages at once (the next look says the same by itself). `on` False: Unmute, the
        key out of the list again; its note goes at once, the warning comes back with the next status check. -> the
        machine's quiet list. KiwiError: not a warning that can be left out, or no such machine."""
        from .facts import QUIETABLE
        if key not in QUIETABLE:
            raise KiwiError("%s is not a warning that can be left out (%s)" % (key or "nothing", ", ".join(sorted(QUIETABLE))))
        doc = formmod.Doc.parse(util.read_text(os.path.realpath(control.fleet_path)))
        info = control.fleet_info()
        if info is None:
            raise KiwiError("the secret store is closed")
        if name not in {h["name"] for h in info.get("hosts") or []}:
            raise KiwiError("there is no machine called %s" % name)
        now = list(doc.get(name, ("quiet",)) or [])
        if not on:
            if key in now:
                now.remove(key)
                control.save_settings(name, {("quiet",): now}, u)
            st = control.status() or {}
            for h in st.get("hosts") or []:
                if h.get("host") == name:
                    h["details"] = [d for d in h.get("details") or [] if d.get("quiet") != key]
            if st:
                control._put(os.path.join(control.run, "status.json"), json.dumps(st))
            return now
        if key not in now:
            control.save_settings(name, {("quiet",): now + [key]}, u)
            now.append(key)
        st = control.status() or {}
        for h in st.get("hosts") or []:
            if h.get("host") == name:
                gone = [p for p in h.get("problems") or [] if p.get("key") == key and p.get("level") == "warn"]
                h["problems"] = [p for p in h.get("problems") or [] if p not in gone]
                h["notes"] = list(h.get("notes") or []) + ["muted: " + p["text"] for p in gone]
                h["details"] = list(h.get("details") or []) + [uimod.muted(p) for p in gone]
                levels = {p.get("level") for p in h["problems"]}
                h["state"] = "bad" if "bad" in levels else "warn" if "warn" in levels else "ok"
        if st:
            control._put(os.path.join(control.run, "status.json"), json.dumps(st))
        if key == "no-backup":              # (Overview's row is from the listing, which the next look makes anew)
            for h in info.get("hosts") or []:
                if h["name"] == name:
                    h["unbacked"] = []
            control._put(os.path.join(control.run, "fleet.json"), json.dumps(info))
        return now

    @app.post("/hosts/{name}/quiet")
    def host_quiet(request: Request, name: str, key: str = Form(""), csrf: str = Form("")):
        """A warning this machine leaves out from now on (quiet_warning): it stays as a note."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            quiet_warning(name, key, u)
        except KiwiError as e:
            return went(request, "/hosts/" + name if HOST.match(name) else "/", error=e)
        if key == "no-backup":
            return went(request, "/", "%s stays without a backup: its setting Muted warnings brings the row back." % name)
        return went(request, "/hosts/" + name, "Muted: a note on %s from now on, no warning." % name)

    @app.post("/hosts/{name}/unquiet")
    def host_unquiet(request: Request, name: str, key: str = Form(""), csrf: str = Form("")):
        """Unmute: a warning this machine left out is shown again (quiet_warning, on=False)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            quiet_warning(name, key, u, on=False)
        except KiwiError as e:
            return went(request, "/hosts/" + name if HOST.match(name) else "/", error=e)
        return went(request, "/hosts/" + name, "Unmuted: the warning is back with the next status check of %s." % name)

    @app.post("/api/hosts/{name}/quiet")
    async def api_host_quiet(request: Request, name: str):
        """{key}: the warning a problem's Mute leaves out on this machine from now on (quiet_warning), as the page's
        Mute; {key, on: false}: Unmute, shown again. The audit log names the controller. {quiet: [...]}; 400 for a key
        that cannot be left out, 404 for no such machine."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            body = await request.json()
            key = str((body or {}).get("key") or "")
        except (ValueError, AttributeError):
            return JSONResponse({"error": "a JSON body with key"}, status_code=400)
        name = name.strip().lower()
        try:
            quiet = await run_in_threadpool(quiet_warning, name, key, who, (body or {}).get("on") is not False)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=404 if "no machine called" in str(e) else 400)
        return {"quiet": quiet}

    @app.post("/refresh")
    def refresh(request: Request, csrf: str = Form(""), back: str = Form("")):
        if not posted(request, csrf):
            return login_page()
        control.look()                          # in the background
        # back to the page the header bar's Check now was pressed on: one of this control page's own, never elsewhere
        local = re.fullmatch(r"/(?![/\\])[^\s\\]*", back or "") and not urllib.parse.urlsplit(back).netloc
        if control.locked():
            return went(request, back if local else "/", error="The secret store is closed: nothing can be checked.")
        return went(request, back if local else "/", "Every machine is being checked.")

    @app.post("/api/check")
    def api_check(request: Request):
        """The header bar's Check now for a controller (Kiwi): every machine checked in the background, as the page's
        /refresh; read /api/status or /api/home again for what it finds. {checking}: false while the store is closed."""
        if not bearer(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        control.look()
        return {"checking": bool(control.looking)}

    def refused(e):
        """A job that was not started, for a controller: {error}, and for a switch of a master's WireGuard key that somebody has not
        fetched (rotate.not_fetched) {reason: "switch-waits", waits: [{name, why}]}: at "switch-anyway" does it all the same."""
        waits = getattr(e, "waits", None)
        if not waits:
            return {"error": str(e)}
        return {"error": e.page, "reason": e.name, "waits": [{"name": n, "why": w} for n, w in waits]}

    @app.post("/run")
    def run(request: Request, action: str = Form(...), host: list[str] = Form([]), csrf: str = Form(""), at: str = Form(""),
            module: str = Form(""), only: str = Form(""), again: str = Form(""), confirmed: str = Form(""), peer_confirmed: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        hosts = list(dict.fromkeys(h for h in host if h))
        from_page = "/hosts/" + hosts[0] if len(hosts) == 1 and HOST.match(hosts[0]) else "/machines"
        if action in ("erase", "export"):
            from_page = "/accounts"
        if action not in ACTIONS:
            return went(request, from_page, error="unknown action")
        at, module = at.strip(), module.strip()         # (once, before the role is asked: " self" is "self" to the job)
        need_job(request, action, at)
        if action == "peer-remove" and peer_confirmed != "1":
            return went(request, from_page, error="Confirm removal of this VPN peer first.")
        if len(hosts) > 1 and action not in MANY:       # (the last one was taken alone, without a word: Kiwi's session, 20 Dec 2026)
            return went(request, from_page, error="%s takes one machine at a time, not %d" % (action, len(hosts)))
        if again not in ("", "1"):          # (the form's own value: any other is refused, never guessed)
            return went(request, from_page, error="\"again\" is 1 or empty: 1 installs a server again, which erases it")
        again = again == "1"
        why_not = not_taken(action, hosts, at, module, bool(only), again)
        if why_not:
            return went(request, from_page, error=why_not)
        try:
            if action == "export":
                got = control.export_person(at, module.split(",") if module else (), u)
                return accounts_page(request, shown={"title": "Zip password for %s" % at, "value": got["password"], "job": got["job"],
                                                     "text": "Shown once. Give it apart from the file.", "note": "7-Zip opens the file."})
            jid = control.start(action, hosts, user=u, at=at, module=module, only=bool(only), again=again, confirmed=confirmed)
        except KiwiError as e:
            if action == "backup":              # said where the button is
                return went(request, "/backups", error="No backup was made: %s" % e)
            if action == "rotate-wireguard":    # (its question there names who has not fetched the new key)
                return JSONResponse(refused(e), status_code=400) if wants_json(request) else went(
                    request, "/controllers/lost", error=refused(e)["error"])
            return went(request, from_page, error=e)
        return RedirectResponse("/jobs/" + jid, status_code=303)

    def order_and_back(request, name, what, u):
        """The order for the machine's agent, then its page with what comes of it, or why it could not be given."""
        if not HOST.match(name or ""):
            return went(request, "/", error="There is no machine of that name.", status=404)
        try:
            control.order(name, what, user=u)
        except KiwiError as e:
            return went(request, "/hosts/" + name, error=e)
        return went(request, "/hosts/" + name, {"held": "%s restarts what waits, within a minute.",
                                                "again": "%s tries it again within a minute."}[what] % name)

    @app.post("/updates/skip")
    def updates_skip(request: Request, machine: str = Form(""), on: str = Form(""), csrf: str = Form("")):
        who = posted(request, csrf)
        if not who:
            return login_page()
        if not HOST.fullmatch(machine) or on not in ("1", ""):
            return went(request, "/", error="Choose a machine and an action.", status=400)
        back = "/hosts/" + machine
        try:
            control.skip_updates(machine, on == "1", who)
        except (KiwiError, OSError) as e:
            return went(request, back, error=str(e))
        return went(request, back, ("The next update of %s is skipped." if on == "1" else "%s updates in its next window again.") % machine)

    @app.post("/api/updates/skip")
    async def api_updates_skip(request: Request):
        """{machine, on} -> {machine, until}. Zero ends the skip."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "Log in."}, status_code=401)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if (not isinstance(body, dict) or set(body) != {"machine", "on"} or not isinstance(body["machine"], str)
                or not HOST.fullmatch(body["machine"]) or not isinstance(body["on"], bool)):
            return JSONResponse({"error": "Give a machine name and set on to true or false."}, status_code=400)
        try:
            return await run_in_threadpool(control.skip_updates, body["machine"], body["on"], who)
        except (KiwiError, OSError) as e:
            return JSONResponse({"error": str(e)}, status_code=400)

    @app.post("/hosts/{name}/now")
    def host_now(request: Request, name: str, csrf: str = Form("")):
        """What waits for the machine's update window restarts now: an order for its agent (held)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        return order_and_back(request, name, "held", u)

    @app.post("/hosts/{name}/again")
    def host_again(request: Request, name: str, csrf: str = Form("")):
        """What did not apply on the machine is tried once more: an order for its agent (again)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        return order_and_back(request, name, "again", u)

    ORDERED_MANY = {"desk-update": "Within a minute, the OS is updated on %s.", "desk-profile": "Within a minute, the profile is applied on %s.",
                    "desk-restart": "Within a minute, or 5 minutes after a warning if somebody is logged in: a restart of %s."}

    ORDERED_SOME = {"desk-update": "OS update", "desk-profile": "Profile", "desk-restart": "Restart"}

    @app.post("/run-many")
    @in_a_thread
    async def run_many(request: Request):
        """One action on the ticked machines (after Foreman): check, preview, apply, update or reboot."""
        form = await request.form()
        u = posted(request, str(form.get("csrf") or ""))
        if not u:
            return login_page()
        action = str(form.get("action") or "")
        if action in ("desk-update", "desk-profile", "desk-restart"):      # the ticked desktops: an order for each one's agent
            need(request, maymod.order_needs(action.split("-", 1)[1]))
            desks = list(dict.fromkeys(str(h) for h in form.getlist("desk")))
            if len(desks) > HOSTS_MOST:
                return went(request, "/machines", error="more than %d desktops at once" % HOSTS_MOST)
            took, wrong = [], []            # wrong: "not for NAME: why"
            for name in desks:
                try:
                    control.order(name, action.split("-", 1)[1], user=u)
                    took.append(name)
                except KiwiError as e:
                    why_not = re.sub(r"[.!] (?=[A-Z])", "; ", plain(e)).rstrip(".")
                    wrong.append(why_not if why_not.startswith(name + " ") else "not for %s: %s" % (name, why_not))
            if not desks:
                return went(request, "/machines", error="Nothing was selected.")
            refused = "; ".join(wrong[:3] + (["%d more" % (len(wrong) - 3)] if len(wrong) > 3 else []))
            if not took:
                return went(request, "/machines", error="Nothing was ordered: %s." % refused)
            # (some took it: that is no failure, or the person orders it again; and it says for whom it was not done)
            return went(request, "/machines", "%s ordered for %s; %s." % (
                ORDERED_SOME[action], took[0] if len(took) == 1 else "%d desktops" % len(took), refused) if wrong else
                ORDERED_MANY[action] % facts.listed(took))
        hosts = list(dict.fromkeys(str(h) for h in form.getlist("host")))
        if action not in MANY or not hosts:
            return went(request, "/machines", error="Nothing was selected.")
        need_job(request, action)
        if len(hosts) > HOSTS_MOST:
            return went(request, "/machines", error="more than %d machines in one job" % HOSTS_MOST)
        try:
            # (Power on: Unlock it too is on unless its question's switch was turned off)
            at = "no-unlock" if action == "wake" and form.get("no-unlock") else ""
            jid = await run_in_threadpool(control.start, action, hosts, user=u, at=at)
        except KiwiError as e:
            return went(request, "/machines", error=e)
        return RedirectResponse("/jobs/" + jid, status_code=303)

    def export_file(request, j):
        """Only the admin who asked for it. A failed job can have a zip too: one app did not answer."""
        if not j or j["action"] != "export" or j["state"] not in ("ok", "failed") or not controlmod_job.fullmatch(j["id"]):
            return None
        if j["user"] != user(request) or not allowed(request, "accounts") or (j.get("person") or "") != control.person_of(j["user"]):
            return None
        path = os.path.join(control.dir, "exports", j["id"] + ".zip")
        if os.path.isfile(path) and not os.path.islink(path):
            return path

    def export_act(request, j):
        path = export_file(request, j)
        if path:
            url = "/api/jobs/%s/export.zip" % j["id"]
            with contextlib.suppress(FileNotFoundError):     # (taken while the job was being read)
                return act_type(file_act(url, "kiwi-export.zip", os.path.getsize(path), "", page=url))

    @app.get("/api/jobs/{jid}/export.zip")
    def job_export(request: Request, jid: str):
        import fcntl
        if not user(request):
            return JSONResponse({"error": "log in"}, status_code=401)
        path = export_file(request, control.job(jid))
        fh = None
        try:
            if path:
                fh = os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb")
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)    # one download, even with two clicks
                if not os.fstat(fh.fileno()).st_nlink:           # the first finished between open and flock
                    fh.close()
                    fh = None
        except OSError:
            if fh:
                fh.close()
            fh = None
        if not fh:
            return JSONResponse({"error": "no export here"}, status_code=404)
        control.audit(user(request), "a person's data downloaded", job=jid, address=address(request))

        def pieces():
            with fh:
                while data := fh.read(1 << 20):
                    yield data
                with contextlib.suppress(FileNotFoundError):     # (a broken download can start again)
                    os.remove(path)
        return StreamingResponse(pieces(), media_type="application/zip", headers={
            "Content-Disposition": 'attachment; filename="kiwi-export.zip"', "Cache-Control": "no-store",
            "Content-Length": str(os.fstat(fh.fileno()).st_size), "X-Accel-Buffering": "no"})

    @app.get("/jobs/{jid}")
    def job(request: Request, jid: str):
        if not user(request):
            return login_page()
        j = control.job(jid)
        if not j:
            return RedirectResponse("/activity", status_code=303)
        if j["action"] == "admin-login":
            return RedirectResponse("/controllers/accounts?job=" + jid, status_code=303)
        what = (", " if j["action"] == "wake" else " ").join(j["hosts"]) or "all machines"
        said = "netboot-cancel" if j["action"] == "netboot" and j.get("module") == "cancel" else j["action"]
        if j["action"] == "card" and len(j["hosts"]) == 2:          # (the board's image, the machine with the card reader)
            what = "%s in %s" % tuple(j["hosts"])
        title = "%s %s" % (VERB.get(said, said), what if j["action"] in ("card", "status", "plan", "apply", "save", "setup", "build", "desk-build", "restore", "unlock", "wake", "remove", "remove-erase", "start-new", "start-anyway", "prune", "service", "reboot", "poweroff", "firmware", "firmware-now", "netboot", "ai-load") else "")
        if j["action"] == "update" and j.get("network_update") is False:
            title = "Updating %s" % what
        say = {"waiting": "Waiting: %s." % j["waits"] if j.get("waits") else "Waiting for another job to finish…",
               "running": "Working… this can take a few minutes.",
               "ok": "Done.", "failed": uimod.job_failed(j),
               "restarted": "The control node restarted during this job: its own update. It is back.",
               "stopped": "Stopped. What it changed until then stays; Retry goes on with the machines left."}
        may_log = allowed(request, "jobs")      # (its log is asked for by who may read it; its state and summary by everyone)
        retry = may_retry(request, j)
        # SSH and sudo ask in the job, after Add machine has closed. Offer the field here, for that same machine only.
        adoption = None
        if j["action"] == "adopt-debian" and j["state"] == "failed" and j.get("error") in (adopt.SSH_PASSWORD, adopt.SUDO_PASSWORD) and allowed(request, "settings"):
            login, address = j["ask"]["at"].split("@")
            if control._not_adopted_yet(address, j["hosts"][0]):
                adoption = login, address
                say["failed"] = j["error"]
        goes_on = retry and (j["action"] != "setup" or (j.get("ask") or {}).get("only"))     # (of any other setup Retry is the set-up alone)
        if not goes_on:
            say["stopped"] = "Stopped. What it changed until then stays."
        # cut before its end (research, 13 Dec 2026: it read, in green, as its own update done)
        cut = j["action"] != "self-update" and j.get("state") == "restarted" and any(
            s.get("state") in ("waiting", "left", "running") for s in (j.get("summary") or {}).get("steps") or [])
        if j["action"] == "self-update":
            say["ok"] = say["restarted"] = "The control node updated itself. The network's update starts by itself when it is back."
            say["stopped"] = "Stopped. The network's update does not follow; Update network starts both again."
            say["failed"] = ("This maintenance window is left out. The update starts by itself in the next one." if j.get("left_out") else
                             "The control node did not update itself; the log says why. The network's update starts by itself in up to "
                             "%d minutes, on the release it has." % (selfupdate.FALLBACK // 60))
        elif cut:
            say["restarted"] = "The control node restarted before this job was through.%s" % (
                " Retry goes on with the machines left." if goes_on else "")
        if j.get("rc") == 75 and j.get("said"):
            say["stopped"] = j["said"] if retry else "Update unfinished."
        if j["action"] == "plan":
            say["ok"] = "Done. Nothing was changed; the lines below say what Apply would do."
        write_mtu = None
        if j["action"] == "mtu" and j.get("state") == "ok" and len(j["hosts"]) == 1:
            # the MTU it found, written for the node and its master with one button (the research of 13 Dec 2026: the
            # job ended "or run this again with --write")
            try:
                found = re.search(r": use (\d+): this node's path is permanent", "\n".join(control.log(jid, 0)[0].splitlines()[-40:]))
            except (OSError, ValueError, IndexError):
                found = None
            if found:
                write_mtu = int(found.group(1))
                say["ok"] = "Done. Its best MTU is %d. Write it sets it for %s and its master; then apply both." % (write_mtu, j["hosts"][0])
        if j["action"] == "mtu-write":
            say["ok"] = "Done. Apply %s and its master to use it." % (j["hosts"][0] if j["hosts"] else "it")
        if j["action"] == "ai-load":
            say["ok"] = "Done. It is loaded, and its machine loads it after every start."
        woke = None
        if j["action"] == "wake" and len(j["hosts"]) == 1 and j.get("state") in ("ok", "failed"):
            # how it came up, never "Done." for a packet alone; waiting for unlock: Unlock disk next (backlog 459)
            step = next(iter((j.get("summary") or {}).get("steps") or []), None) or {}
            line, nxt = uimod.power_on_ended(j["hosts"][0], step, j["state"] == "ok")
            if step.get("said") or str(step.get("error") or "").startswith(("did not", "not woken")):
                say[j["state"]] = line          # (another failure, before its packet: as every job says it)
            if nxt:
                woke = {"host": j["hosts"][0], "label": nxt["label"], "do": nxt["do"]}
        woken = None
        if j["action"] == "wake" and len(j["hosts"]) > 1 and j.get("state") in ("ok", "failed"):
            line, woken = uimod.power_on_several((j.get("summary") or {}).get("steps") or [], j["state"] == "ok")
            say[j["state"]] = line
        if j["action"] in ("build", "desk-build"):
            say["ok"] = "Done. Go back: the machine's page has the install media and says what to do with them."
            made = control.media(j["hosts"][0]) if j["action"] == "build" and len(j["hosts"]) == 1 else None
            if made and thin.name_of(made[0]).endswith((".img", ".img.xz")):     # a board's disk image (backlog 539)
                say["ok"] = "Done. Go back: its page has Image ready, with Download and what follows."
        if j["action"] == "card" and len(j["hosts"]) == 2:
            say["ok"] = "Done. Written and read back: take the SD card out of %s and put it into %s." % (j["hosts"][1], j["hosts"][0])
            say["failed"] = "Not written, or only in part: the lines below say which. Look at the card again, or write it here."
        if j["action"] == "setup":
            say["ok"] = "Done. Go back for the next step."
        if j.get("said"):           # a master that was not told (control._enroll_said): before the next step's word
            say["ok"] = j["said"] + (" Go back for the next step." if j["action"] == "setup" else "")
        if j["action"] == "remove-erase" and j.get("kept"):        # (wipe.not_erased: the machine is out, and not called erased)
            from . import wipe
            say["ok"] = "%s is out of the network. %s. Erase that disk yourself." % (what, wipe.not_erased(j["kept"]))
        if j["action"] == "remove-erase" and j.get("left"):
            from . import wipe
            say["ok"] = " ".join([say["ok"] if j.get("kept") else "%s is erased and out of the network." % what] + wipe.besides(j["left"]))
        if j["action"] == "erase":
            say["ok"] = "Done. The lines below say what was erased and what was kept."
            if j.get("waits"):
                say["ok"] = "Erased, but a login is not ended yet: %s. App access under Accounts shows when it is." % ", ".join(j["waits"])
            say["failed"] = "Not erased everywhere, so the account stays. The lines below say where; erase again when it answers."
        archive = export_act(request, j)
        if j["action"] == "export":
            say["ok"] = "The zip is ready." if archive else "The export finished. No file is available here."
            if archive and j["state"] == "failed":
                say["failed"] += " The zip is incomplete. README.txt says what is missing."
        if j["action"] in ("rotate", "rotate-seed", "rotate-ring", "rotate-machine-key"):      # a machine that is off is no failure: it waits
            say["failed"] = ("Not every machine could be changed. The ones that wait are listed under Controllers, Rotate keys; "
                             "the lines below say why.")
        back = ("/" if j["action"] in ("remove", "remove-erase") else "/backups" if j["action"] in ("save", "backup", "restore", "start-new", "start-anyway", "prune", "backup-to") else "/controllers" if j["action"] in ("rotate", "rotate-seed", "rotate-ring", "rotate-machine-key", "rotate-ca", "rotate-wireguard")
                else "/help" if j["action"] == "doctor"
                else "/accounts" if j["action"] in ("erase", "export")
                else "/desktops/" + j["hosts"][0] if j["action"] == "desk-build" and j["hosts"]
                else "/hosts/" + j["hosts"][0] if j["hosts"] else "/")
        return page("job.html", request, "/activity", job=j, title=title.strip(), say=say, back=back, cut=cut, write_mtu=write_mtu, woke=woke, woken=woken,
                    retry=retry, may_log=may_log, archive=archive, adoption=adoption)

    def may_retry(request, j):
        """What Retry of a job would do (control.retry); None for who may not start it."""
        return control.retry(j) if allowed(request, maymod.job_needs(j.get("action"), (j.get("ask") or {}).get("at") or "") or "jobs") else None

    def need_job_of(request, jid):
        """A job's Stop and Retry take what starting it takes."""
        j = control.job(jid or "")          # (as Control.stop and Control.again find it)
        if j:
            need_job(request, j.get("action"), (j.get("ask") or {}).get("at") or "")

    @app.post("/jobs/{jid}/stop")
    def job_stop(request: Request, jid: str, csrf: str = Form("")):
        """The job page's Stop (the research of 13 Dec 2026: a hung job could only be ended at a console)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        need_job_of(request, jid)
        if not control.stop(jid, user=u):
            return went(request, "/jobs/" + jid, error="Nothing was stopped: this job had ended.")
        return went(request, "/jobs/" + jid, "This job stops now: what it changed until now stays.")

    @app.post("/jobs/{jid}/again")
    def job_again(request: Request, jid: str, csrf: str = Form(""), skip: str = Form("")):
        """The job page's Retry and Skip: the same job, as it was asked (Control.again)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        need_job_of(request, jid)
        try:
            new = control.again(jid, user=u, skip=bool(skip))
        except KiwiError as e:
            return went(request, "/jobs/" + jid, error=e)
        return RedirectResponse("/jobs/" + new, status_code=303)

    @app.post("/api/jobs/{jid}/again")
    async def api_job_again(request: Request, jid: str):
        """{skip?}: a job that did not end well, run again as it was asked (its app, its snapshot), on the machines its `retry`
        names; with {"skip": true} only on those it did not reach. {job}, the new one's id; 400 {error} where it cannot."""
        who = user(request) or bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        need_job_of(request, jid)
        body = await api_body(request)
        try:
            return {"job": await run_in_threadpool(control.again, jid, who, (body or {}).get("skip") is True)}
        except KiwiError as e:
            return JSONResponse(refused(e), status_code=404 if str(e) == "no such job" else 400)

    @app.post("/api/jobs/{jid}/stop")
    def api_job_stop(request: Request, jid: str):
        """Stop a running job, for a controller (Kiwi, Kiwi Server): {stopped}."""
        who = user(request) or bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        need_job_of(request, jid)
        return {"stopped": control.stop(jid, user=who)}

    def hosts_error(hosts):
        if not isinstance(hosts, list) or len(hosts) > HOSTS_MOST:      # (cut to 50 without a word until 20 Dec 2026)
            return "hosts is a list of machine names, %d at most" % HOSTS_MOST
        return ""

    @app.post("/api/jobs")
    async def api_jobs(request: Request):
        """An action as a job, for a computer that manages the network (its key's token): the same
        actions as the page's buttons, so that the app on a computer sends its applies here instead
        of running them itself. {action, hosts, at, module} -> {job}; its log at /api/jobs/{job}/log."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "a JSON object: {action, hosts}"}, status_code=400)
        action = str(body.get("action") or "")
        hosts = body.get("hosts") or []
        error = hosts_error(hosts)
        if error:
            return JSONResponse({"error": error}, status_code=400)
        hosts = [str(h) for h in hosts]
        if action not in ACTIONS:
            return JSONResponse({"error": "unknown action"}, status_code=400)
        at, module = str(body.get("at") or "").strip(), str(body.get("module") or "").strip()     # (before the role is asked, as in /run)
        need_job(request, action, at)
        if action == "peer-remove" and body.get("confirmed") is not True:
            return JSONResponse({"error": "Confirm removal of this VPN peer first."}, status_code=400)
        if action in ("adopt-debian", "router"):        # only their own routes carry a login password
            route = "/api/routers" if action == "router" else "/api/machines/adopt"
            return JSONResponse({"error": "%s needs its password: POST %s" % (action, route)}, status_code=400)
        again = body.get("again", False)        # {"again": true}: Install at …, of one installed before too; false is no
        only = body.get("only", False)          # {"only": true}: set up, never install
        why_not = not_taken(action, hosts, at, module, only, again)
        if why_not:
            return JSONResponse({"error": why_not}, status_code=400)
        try:
            if action == "export":
                got = await run_in_threadpool(control.export_person, at, module.split(",") if module else (), who)
                return JSONResponse(got, headers={"Cache-Control": "no-store"})
            if action == "desk-build":      # a desktop's install media need its enrolment code: made as its page makes them
                if len(hosts) != 1:
                    raise KiwiError("which desktop?")
                return {"job": await run_in_threadpool(control.desk_media, hosts[0], who)}
            jid = await run_in_threadpool(control.start, action, hosts, user=who, at=at, module=module,
                                          only=only, again=again, confirmed=body.get("confirmed") or "")
        except KiwiError as e:
            return JSONResponse(refused(e), status_code=400)
        return {"job": jid}

    reporting = {}              # a machine's name -> [its reports' turn, how many hold or wait for it]

    @contextlib.asynccontextmanager
    async def in_order(name, prefix=""):
        """One machine's reports one after the other, in the order they came (asyncio.Lock: first come, first served). They
        run in threads now, and two at once could leave the older one's state over the newer's (backlog 547). Kept only while
        one is asked."""
        if not HOST.match(name or ""):          # (refused in report: no machine of that name)
            yield
            return
        name = prefix + name
        turn = reporting.setdefault(name, [asyncio.Lock(), 0])
        turn[1] += 1
        try:
            async with turn[0]:
                yield
        finally:
            turn[1] -= 1
            if not turn[1]:
                reporting.pop(name, None)

    @app.post("/api/report")
    @app.post("/api/machines/report")          # the word list of 8 Dec 2026; the old name stays
    async def agent_report(request: Request):
        """A machine's agent says how the machine is (machineagent.py). No login: the report is signed
        with the machine's own key, which only the seed gives."""
        body = await request.body()          # (machineagent.LIMIT bytes at most: BODY_LIMITS)
        async with in_order(request.headers.get("x-kiwi-host") or ""):
            return await agent_reported(request, body)

    async def agent_reported(request, body):
        if control.charge.holds():
            return JSONResponse({"error": "waiting for the control node"}, status_code=503)
        h = request.headers
        # (in a thread: what a report sets going may wait for the network's lock, and the page waits for nothing)
        why = await run_in_threadpool(control.report, h.get("x-kiwi-host") or "", h.get("x-kiwi-time") or "",
                                      h.get("x-kiwi-boot") or "", h.get("x-kiwi-sign") or "", body, stale=False)
        if why is None:
            control.reported_to(h.get("x-kiwi-host") or "", h.get("host"))
        if why:
            return JSONResponse({"error": why}, status_code=503 if "locked" in why else 403)
        if control.charge.holds():
            return JSONResponse({"error": "waiting for the control node"}, status_code=503)
        if h.get("x-kiwi-orders") == "1":       # an agent that takes orders: its orders, one line each
            name = h.get("x-kiwi-host") or ""
            try:
                keys = await run_in_threadpool(control._agent_keys)
            except (KiwiError, OSError, ValueError):
                return JSONResponse({"error": "waiting for the control node"}, status_code=503)
            if name not in keys:
                return JSONResponse({"error": "no such machine"}, status_code=403)
            lines = [] if why is False else await run_in_threadpool(control.answer, name, body)
            if lines is None:
                return JSONResponse({"error": "could not record the jobs. Try again."}, status_code=503)
            if why is None and h.get("x-kiwi-engine") == "1" and not body.startswith(b"kiwi-last "):
                # an agent that keeps its machine current: the pieces it should run (docs/design/engine.md)
                try:
                    want = await run_in_threadpool(control.want, h.get("x-kiwi-host") or "")
                except (KiwiError, OSError, ValueError):
                    want = None
                if want:
                    lines.append(want)
                # a master or a site's gateway: the network's zone, the third piece (zone.py)
                try:
                    names = await run_in_threadpool(control.names_line, h.get("x-kiwi-host") or "")
                except (KiwiError, OSError, ValueError):
                    names = None
                if names:
                    lines.append(names)
                # its neighbours and the masters at its site (near.py; `-`: none any more)
                try:
                    near = await run_in_threadpool(control.near_line, h.get("x-kiwi-host") or "")
                except (KiwiError, OSError, ValueError, KeyError):
                    near = None
                if near:
                    lines.append(near)
                # a machine whose disk this node opens at boot: it may restart for its updates while this comes
                try:
                    opens = await run_in_threadpool(control.opens_line, h.get("x-kiwi-host") or "")
                except (KiwiError, OSError, ValueError, KeyError):
                    opens = None
                if opens:
                    lines.append(opens)
                # a machine that runs Tang servers: whom they may answer for (tangkeys.py)
                try:
                    lines += await run_in_threadpool(control.tang_lines, h.get("x-kiwi-host") or "")
                except (KiwiError, OSError, ValueError, KeyError):
                    pass
            answer = "".join(line + "\n" for line in lines).encode()
            reply = machineagent.reply_signature(keys[name], name, (h.get("x-kiwi-sign") or "").strip().lower(), answer)
            return PlainTextResponse(answer, headers={"X-Kiwi-Reply": reply, "Cache-Control": "no-store"})
        return JSONResponse({"ok": True})

    @app.post("/api/agent/first-key")
    async def agent_first_key(request: Request):
        """A machine from bare install media asks for its own key (machineagent.first_key). No login: signed with the
        media's own key, which only the seed gives; taken once (Control.first_key)."""
        h = request.headers
        line, why = await run_in_threadpool(control.first_key, h.get("x-kiwi-host") or "", h.get("x-kiwi-time") or "",
                                            h.get("x-kiwi-boot") or "", h.get("x-kiwi-media") or "", h.get("x-kiwi-sign") or "",
                                            address(request))
        if line is None:
            return JSONResponse({"error": why}, status_code=503 if "locked" in why else 403)
        return PlainTextResponse(line + "\n")

    @app.get("/api/pieces/{kind}")
    @app.get("/api/bundle/{kind}")          # the word list of 8 Dec 2026; the old name stays
    async def agent_piece(request: Request, kind: str):
        """A machine fetches one of its two pieces (pieces.py). No login: the request is signed with the
        machine's own key, and the answer with it too."""
        h = request.headers
        got, why = await run_in_threadpool(control.piece, h.get("x-kiwi-host") or "", h.get("x-kiwi-time") or "",
                                           h.get("x-kiwi-sign") or "", kind)
        if got is None:
            return JSONResponse({"error": why}, status_code=503 if "locked" in why else 403)
        blob, sign = got
        return Response(content=blob, media_type="application/octet-stream", headers={"X-Kiwi-Sign": sign})

    @app.get("/api/netboot/{mac}")
    async def agent_netboot(request: Request, mac: str):
        """A netboot node fetches the installer of a machine that waits for its reinstall (netboot.py). No
        login: the request is signed with the netboot node's own key; the answer is sealed and signed with it."""
        h = request.headers
        got, why = await run_in_threadpool(control.netboot_fetch, h.get("x-kiwi-host") or "", h.get("x-kiwi-time") or "",
                                           h.get("x-kiwi-sign") or "", mac)
        if got is None:
            return JSONResponse({"error": why}, status_code=503 if why.endswith("store is closed") else
                                404 if why.startswith("no installer") else 403)
        blob, sign = got
        return Response(content=blob, media_type="application/octet-stream", headers={"X-Kiwi-Sign": sign})

    desktop_checks, desktop_turn, desktop_waits = {}, asyncio.Condition(), [0]

    async def desktop_check(request: Request):
        # Wait on the loop, without a page thread. A free place at one site can go to it while another still waits.
        who = address(request)
        try:
            await asyncio.wait_for(request.body(), DESKTOP_BODY)        # (kept for the handler)
        except asyncio.TimeoutError:
            raise HTTPException(408, "the report did not arrive: try again")
        if desktop_waits[0] >= DESKTOP_QUEUE:
            raise HTTPException(429, "too many at once: try again", headers={"Retry-After": "2"})
        async with desktop_turn:
            desktop_waits[0] += 1
            try:
                await asyncio.wait_for(desktop_turn.wait_for(lambda: desktop_checks.get(who, 0) < 4 and sum(desktop_checks.values()) < 12), DESKTOP_WAIT)
            except asyncio.TimeoutError:
                raise HTTPException(429, "too many at once: try again", headers={"Retry-After": "2"})
            finally:
                desktop_waits[0] -= 1
            desktop_checks[who] = desktop_checks.get(who, 0) + 1
        try:
            yield
        finally:
            async with desktop_turn:
                desktop_checks[who] -= 1
                if not desktop_checks[who]:
                    del desktop_checks[who]
                desktop_turn.notify_all()

    @app.post("/api/client/report", dependencies=[Depends(desktop_check)])
    @app.post("/api/desktops/report", dependencies=[Depends(desktop_check)])          # the word list of 8 Dec 2026; the old name stays
    @app.post("/api/client-report", dependencies=[Depends(desktop_check)])         # (2.329.0's name)
    async def client_report(request: Request):
        """A person's computer says how it is (clientagent.py). No login: signed with the client's
        own key, whose public half its enrolment brought. With X-Kiwi-Orders: which profile is its own, and its
        orders, one line each."""
        body = await request.body()          # (clientagent.LIMIT bytes at most: BODY_LIMITS)
        h = request.headers
        name = h.get("x-kiwi-client") or ""
        async with in_order(name, "client:"):
            return await client_reported(name, h, body)

    async def client_reported(name, h, body):
        if control.charge.holds():          # the other control node may have taken over while this one waited its turn
            return JSONResponse({"error": "waiting for the control node"}, status_code=503)
        held = h.get("x-kiwi-answers") or ""
        why = await run_in_threadpool(control.client_report, name, h.get("x-kiwi-time") or "", held, h.get("x-kiwi-sign") or "", body)
        if why:
            return JSONResponse({"error": why}, status_code=503 if "locked" in why else 403)
        await run_in_threadpool(control.client_at, name, h.get("host"))
        if control.charge.holds():
            return JSONResponse({"error": "waiting for the control node"}, status_code=503)
        if h.get("x-kiwi-orders") == "1":
            lines = await run_in_threadpool(control.client_answer, name, held, body)
            if lines is None:
                return JSONResponse({"error": "could not record the jobs. Try again."}, status_code=503)
            return await run_in_threadpool(desktop_reply, h, "report", "".join(line + "\n" for line in lines).encode())
        return JSONResponse({"ok": True})

    @app.post("/api/client/first-key", dependencies=[Depends(desktop_check)])
    async def client_first_key(request: Request):
        """A computer that was just enrolled registers the public half of the signing key it made. No login: signed with the
        one-time key its enrolment code brought (Control.client_enrol)."""
        body = await request.body()
        h = request.headers
        if not await run_in_threadpool(control.first_try, address(request), True):
            return PlainTextResponse("too many tries from here: again in a minute", status_code=429, headers={"Retry-After": "60"})
        why = await run_in_threadpool(control.client_enrol, h.get("x-kiwi-client") or "", body, h.get("x-kiwi-sign") or "")
        if why:
            return PlainTextResponse(why + "\n", status_code=410 if why == clientagentmod.CODE_USED else
                                     503 if "locked" in why or "now" in why else 400)
        return JSONResponse({"ok": True})

    @app.get("/api/client/ca")
    def client_ca(download: str = ""):
        """The network's CA certificate: public. A computer that joins by link checks it against the
        sum in the link before it trusts anything from here. `download`: as the file kiwiCA.pem (Devices' Download)."""
        ca = control.client_ca()
        if not ca:
            return JSONResponse({"error": "no CA yet"}, status_code=404)
        headers = {"Cache-Control": "no-store"}
        if download:
            headers["Content-Disposition"] = 'attachment; filename="kiwiCA.pem"'
        return PlainTextResponse(ca.decode(), headers=headers)

    @app.get("/api/client/join/{code}")
    @app.get("/api/desktops/enrol/{code}")          # the word list of 8 Dec 2026; the old name stays
    def client_join(code: str):
        """The agent for a computer that joins by its one-time command (no login: the code is the
        permission, once, for a day). The script carries a one-time key: it goes straight into
        `sudo sh` on that computer."""
        script = control.client_join(code[:64]) if re.fullmatch(r"[A-Za-z0-9_-]{16,64}", code or "") else None
        if script is None:
            return PlainTextResponse("kiwi-server: %s\n" % clientagentmod.CODE_USED, status_code=410)
        return PlainTextResponse(script, headers={"Cache-Control": "no-store"})

    @app.get("/api/client/code/{code_id}")
    def client_code(code_id: str):
        """The start of a join by code (no login): the network's CA, and its sum made with the join code.
        The computer that holds the code checks the sum and trusts the CA then; it asks with a sum of the
        code, never the code, because it cannot know this page yet."""
        got = control.client_code_ca(code_id)
        if not got:
            return JSONResponse({"error": "this enrolment code is used up, too old or unknown"}, status_code=404)
        return JSONResponse({"ca": got[0].decode(), "mac": got[1]}, headers={"Cache-Control": "no-store"})

    @app.post("/api/client/invite")
    async def client_invite_api(request: Request):
        """A computer's one-time join code (and its command and link), for a person who is logged in (or a key of the network)."""
        who = user(request) or bearer(request)
        if not who:
            return JSONResponse({"error": "log in"}, status_code=401)
        try:
            body = await request.json()
        except ValueError:
            body = None
        name = str((body or {}).get("name") or "") if isinstance(body, dict) else ""
        try:
            hours = int((body or {}).get("hours") or 0) if isinstance(body, dict) else 0
        except (TypeError, ValueError):
            hours = 0
        try:
            command, link, code = control.client_invite(name, user=who if isinstance(who, str) else "api", hours=hours or None, both=True)
            return {"command": command, "link": link, "code": code}
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)

    def desktop_reply(h, what, body, sign=None):
        # The request signature is fresh even for two reports in one second. Desktops fetching their first
        # update still check X-Kiwi-Sign, so the signature for this request travels beside it.
        headers = {"Cache-Control": "no-store"}
        if sign:
            headers["X-Kiwi-Sign"] = sign
        got, reply = control._signed_for(h.get("x-kiwi-answers"), what, h.get("x-kiwi-client"), body, h.get("x-kiwi-sign"))
        if got is None:
            return JSONResponse({"error": reply}, status_code=503)
        headers["X-Kiwi-Reply"] = reply
        return PlainTextResponse(body, headers=headers)

    @app.get("/api/client/agent", dependencies=[Depends(desktop_check)])
    def client_agent(request: Request):
        """The newest agent for a person's computer, asked for with its own key, signed with the key of its answers."""
        h = request.headers
        body, sig = control.client_agent(h.get("x-kiwi-client") or "", h.get("x-kiwi-time") or "", h.get("x-kiwi-answers") or "",
                                         h.get("x-kiwi-sign") or "")
        if body is None:
            return JSONResponse({"error": sig}, status_code=503 if "locked" in sig else 403)
        return desktop_reply(h, "agent", body, sig)

    @app.get("/api/client/profile", dependencies=[Depends(desktop_check)])
    def client_profile(request: Request):
        """A person's computer's profile (the network's CA, its VPN), asked for with its own key, no login; signed with the key
        of its answers."""
        h = request.headers
        name = h.get("x-kiwi-client") or ""
        body, sig = control.client_profile(name, h.get("x-kiwi-time") or "", h.get("x-kiwi-answers") or "", h.get("x-kiwi-sign") or "")
        if body is None:
            return JSONResponse({"error": sig}, status_code=503 if "locked" in sig else 403)
        return desktop_reply(h, "profile", body, sig)

    @app.get("/api/client/near", dependencies=[Depends(desktop_check)])
    def client_near(request: Request):
        """The nodes at the site a desktop is at (near.desk_lines), asked for with its own key, no login; signed with the key of
        its answers. It holds pre-shared keys: for this desktop only."""
        h = request.headers
        body, sig = control.client_near(h.get("x-kiwi-client") or "", h.get("x-kiwi-time") or "", h.get("x-kiwi-answers") or "",
                                        h.get("x-kiwi-sign") or "")
        if body is None:
            return JSONResponse({"error": sig}, status_code=503 if "locked" in sig else 404 if sig.startswith("no node") else 403)
        return desktop_reply(h, "near", body, sig)

    @app.get("/api/device/near")
    def device_near(request: Request):
        """The gateway nodes and the tickets for a phone at home (near.desk_lines, near.tickets), no login: signed with the pre-shared key
        of its WireGuard config, and so is the answer. No key is in it. Every refusal reads the same."""
        h = request.headers
        body, sig = control.device_near(*(h.get("x-kiwi-" + k) or "" for k in ("key", "time", "nonce", "sign")), address=address(request))
        if body is None:
            status, why = {"closed": (503, "the control node is locked"), "many": (429, "too many at once: try again")}.get(sig, (403, "refused"))
            return JSONResponse({"error": why}, status_code=status, headers={"Retry-After": "60"} if status == 429 else None)
        return PlainTextResponse(body.decode(), headers={"X-Kiwi-Sign": sig, "Cache-Control": "no-store"})

    def desktop_rows():
        """The desktops with their last reports, each with `where` it stands as the Machines page lists it (a site, or
        "elsewhere"): GET /api/desktops, and what is left after DELETE /api/desktops/{name}."""
        rows = control.clients()
        at = {d["name"]: d.get("site") or "" for d in placed(rows)[3]}
        return [dict(r, where=at.get(r["name"], "")) for r in rows]

    @app.get("/api/clients")
    @app.get("/api/desktops")          # the word list of 8 Dec 2026; the old name stays
    def api_clients(request: Request):
        """The network's clients (people's computers) and their last reports."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        try:
            return {"clients": desktop_rows()}
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)

    @app.delete("/api/desktops/{name}")
    def api_desktop_remove(request: Request, name: str):
        """Remove a desktop, as *Remove…* in its ⋮ on the page (control.remove_computer, `desktop remove`): its reports
        are refused from now on and it goes off the VPN; the audit log names the controller asking. {removed, desktops},
        `desktops` as GET /api/desktops lists them, and `still`: a master did not answer, so it is on the VPN there. 404: no
        desktop of that name; 400: the page's refusals, said."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        name = name.strip().lower()
        if not control.locked() and not is_desktop(name):      # (closed, the store says so itself)
            return JSONResponse({"error": "there is no desktop called %s" % name}, status_code=404)
        try:
            still = control.remove_computer(name, who)
            return dict({"removed": name, "desktops": desktop_rows()}, **({"still": still} if still else {}))
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)

    @app.post("/api/orders")
    async def api_order(request: Request):
        """An order for a machine's agent, for a computer that manages the network (its key's
        token): {host, what: restart|start|stop|update, target: a service} -> the order. Its agent
        takes it with its next report, within a minute; GET /api/orders says what came of it."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "a JSON object: {host, what, target}"}, status_code=400)
        need(request, maymod.order_needs(str(body.get("what") or "")) or "jobs")
        try:
            o = control.order(str(body.get("host") or ""), str(body.get("what") or ""), str(body.get("target") or ""), user=who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return o

    @app.get("/api/orders")
    def api_orders(request: Request, host: str = ""):
        """The orders of the last hours and what came of them."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        return {"orders": control.orders(host or None)}

    @app.get("/api/jobs/{jid}/log")
    def job_log(request: Request, jid: str, offset: int = 0, text: int = 0, download: int = 0, show: str = "all"):
        """A job's log: in pieces for the page that follows it, or whole as text (text=1), to read
        at any size or to keep (download=1); `show`: all, errors (its errors and warnings) or changes."""
        if not user(request) and not bearer(request):
            return JSONResponse({"error": "log in"}, status_code=401)
        j = control.job(jid)
        if not j:
            return JSONResponse({"error": "no such job"}, status_code=404)
        if text:
            from . import jobsummary
            whole, _off = control.log(jid, 0)
            if show in ("errors", "changes"):
                whole = "\n".join(jobsummary.shown(whole.splitlines(), show)) + "\n"
            head = {"Content-Disposition": 'attachment; filename="kiwi-%s.log"' % jid} if download else {}
            head["Cache-Control"] = "no-store"
            return PlainTextResponse(whole, headers=head)
        text, off = control.log(jid, offset)
        now = control.job(jid)
        return {"text": text, "offset": off, "state": now["state"], "rc": now.get("rc"), "waits": now.get("waits") if now["state"] == "waiting" else None}

    def shown_peers(h):
        # The full key goes back with Remove. Shorten a copy: an admin may ask for the same status next.
        peers = (h.get("facts") or {}).get("unknown_peers")
        return dict(h, facts=dict(h["facts"], unknown_peers=[dict(p, key=p["key"][:8], remove=False) for p in peers])) if peers else h

    def api_windows(request, info):
        windows = control.update_windows(info)
        if not allowed(request, "updates"):
            for row in windows.values():
                row["updates_allowed"] = False
        return windows

    @app.get("/api/status")
    @app.get("/api/v1/status")
    def api_status(request: Request):
        """The last look at the machines: for the page's login and for a controller (the Android app).
        Only reads, and is asked at every refresh: no line in the activity. With the emergencies nobody has yet (the
        app shows them with Acknowledge) and the services that do not answer on machines that do (`silent`: [{host,
        site, label, since}], Home's Services down). `down`: the machines down on purpose (control.down). A machine's
        `engine`: how one that keeps itself current stands to what the network says for it (control.engine)."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        st = control.status() or {}
        up = {h.get("host") for h in st.get("hosts") or [] if h.get("state") in ("ok", "warn", "bad")}
        silent = [{k: x.get(k) for k in ("host", "site", "label", "since")} for x in control.health().get("services") or []
                  if not x.get("ok") and x.get("host") in up]
        asking = set(control.asking())
        engine = {n: e for n, e in control.engine().items() if n not in asking}
        windows = api_windows(request, control.fleet_info())
        hosts = [dict(h, **windows.get(h.get("host"), {})) for h in st.get("hosts") or []]
        for h in hosts:
            if h.get("host") in engine:
                h["engine"] = engine[h["host"]]
        if not allowed(request, "settings"):      # Kiwi Server draws these rows from this answer
            hosts = [shown_peers(h) for h in hosts]
        return dict(st, hosts=hosts, emergencies=control.emergencies(), reset=reset_state(request), emergency_logins=emergency_seen(request), silent=silent, locked=control.locked(), down=control.down(),
                    unsaved=control.unsaved())

    def without_secrets(row):
        """A machine as `list --porcelain` has it, without what only who may see secrets gets: its game servers'
        passwords (the game page shows them to its group)."""
        if not row.get("games"):
            return row
        return dict(row, games=[dict(g, password="") for g in row["games"]])

    def games_shown(request, rows):
        """The game servers' passwords go out with the machines to who may see secrets: in the audit log, once for each
        who got them and again when one changed."""
        found = sorted((h.get("name") or "", g.get("name") or "", g["password"]) for h in rows for g in h.get("games") or [] if g.get("password"))
        who = found and allowed(request, "secrets") and (user(request) or bearer(request))
        if who:
            request.state.secret_shown = True
            control.shown(who, hashlib.sha256(json.dumps(found).encode()).hexdigest(), "game server passwords shown",
                          hosts=sorted({n for n, _g, _p in found}), address=address(request))

    @app.get("/api/machines")
    @app.get("/api/v1/machines")
    def api_machines(request: Request):
        """What the fleet file says of the machines (`list --porcelain`), without the paths on this
        machine that a phone has no use for. {} while the fleet is locked. Only reads, as /api/status."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        info = control.fleet_info()
        if info is None:
            return {} if control.restored() is None else {"restored": restored_now()}
        out = {k: v for k, v in info.items() if k not in ("fleet", "output_dir")}
        # beside its written `site`: the site it is shown at (`where`) and whether it was carried there
        # (`moved`), as the Machines page works them out (machtable.where)
        at = {m["name"]: m for m in placed([])[0]}
        busy = control.building()
        nb = control.netboot_states()       # a reinstall over the network under way: its state (none: left out)
        out["hosts"] = [dict({k: v for k, v in h.items() if k not in ("dir", "iso")},
                             where=str((at.get(h.get("name")) or {}).get("site") or h.get("site") or "home"),
                             moved=bool((at.get(h.get("name")) or {}).get("moved")),
                             media={k: v for k, v in control.media_state(h.get("name") or "", building=busy).items()
                                    if k in ("state", "size")},
                             **({"netboot": {k: nb[h["name"]][k] for k in ("state", "until", "node", "why", "job")}}
                                if h.get("name") in nb else {}))
                        for h in info.get("hosts") or []]
        windows = api_windows(request, info)
        for h in out["hosts"]:
            h.update(windows.get(h["name"], {}))
        if "module_sources" in out:
            out["module_sources"] = [{k: v for k, v in x.items() if k != "path"} for x in out["module_sources"] or []]
        games_shown(request, out["hosts"])
        if not allowed(request, "secrets"):
            out["hosts"] = [without_secrets(h) for h in out["hosts"]]
            out.pop("module_sources", None)     # (an address there may carry a token)
        # a network restored from a network backup that has not reached the machines yet: {at, made, controllers}, as Home's banner says
        out["restored"] = restored_now()
        out["release"] = control.release_state()
        # what waits, as Home says it (without the machines that keep themselves current): the one judge a
        # computer that manages the network shows too (`list` there, Kiwi Server's foot)
        ms = machines()[0]
        out["waiting"] = {"changed": to_apply(ms, info), "newer_release": to_update(ms, info),
                          "asking": [m["name"] for m in ms if m.get("asking")]}         # (not known of those yet)
        return out

    @app.post("/api/act")
    @in_a_thread
    async def api_act(request: Request):
        """{do, here?}: what a button of a place does, as the page does it (page_act), its `type` (act_type): {href} a place to GET (with Accept:
        application/json), {post, fields, confirm} a form to POST there with the token (its 303 Location: a job, or the
        place to show next), {copy} text to copy, {get} a page to fetch. 404 {error} for a `do` the page has no way for."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        do = str((body or {}).get("do") or "")
        if not do:
            return JSONResponse({"error": "a JSON object: {do, here}"}, status_code=400)
        net = (await run_in_threadpool(page_net))[0]
        act = page_act(net, str((body or {}).get("here") or "/"), role(request))
        got = act(do)
        if do in act.refused:
            raise Refused(act.refused[do], role(request))
        if not got:
            return JSONResponse({"error": "the page has no way for %s" % do}, status_code=404)
        return got

    @app.get("/api/store/open")
    def api_store_blob(request: Request):
        who = bearer(request)
        if not who:
            control._failed(address(request))
            return JSONResponse({"error": "who?"}, status_code=401)
        blob = control.open_blob(who, address(request))
        if not blob:
            return JSONResponse({"error": "This device cannot open the store."}, status_code=403)
        return JSONResponse(blob, headers={"Cache-Control": "no-store"})

    def emergency_said(row):
        """The emergency login an answer names, for a controller that has to say who it is (nothing where there was none)."""
        return {"emergency": dict({k: row[k] for k in ("id", "name", "known")}, **({} if row["name"] else {"reason": "person-missing"}))} if row else {}

    @app.post("/api/store/open")
    async def api_store_open(request: Request):
        """{password, person?}: the secret store opened with the network password by a controller (Kiwi, when the control node
        restarted and its store is closed), with the login's checks: five wrong ones from one address in ten
        minutes wait. {open: true}; 403 for a wrong password or while it waits. The audit log names the controller. With
        Emergency only on it is an emergency login (emergencylogin.py) of the controller's person: {open, emergency: {id, name, known}}.
        A controller without a person, or a shared one, says who it is in `person`; without it the store opens all the same, and
        `emergency` has reason: person-missing (then POST /api/emergency-logins/{id}/name)."""
        who = bearer(request)
        if not who:
            if control.network_mode() == "accounts":
                control._failed(address(request))
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if control.network_mode() == "accounts":
            if not await run_in_threadpool(control.open_with_key, who, (body or {}).get("gen"), (body or {}).get("key"), address(request)):
                return JSONResponse({"error": "The store did not open."}, status_code=403)
            return {"open": True}
        password = str((body or {}).get("password") or "")
        if not password:
            return JSONResponse({"error": "a JSON object: {password}"}, status_code=400)
        done, row = await run_in_threadpool(control.open_store_as, password, who, address(request), str((body or {}).get("person") or ""))
        if not done:
            return JSONResponse({"error": "the password did not open it (or too many tries: wait ten minutes)"},
                                status_code=403)
        return dict({"open": True}, **emergency_said(row))

    def restored_now():
        """The network backup that waits to be published (Control.restored), with whose key opens the secret store again; or None."""
        got = control.restored()
        return None if got is None else dict(got, controllers=control.restored_who())

    @app.post("/api/restored/publish")
    @app.post("/api/v1/restored/publish")
    async def api_restored_publish(request: Request):
        """{remove: [names]}: the restored network reaches the machines (Home's banner's Publish), after these controllers of the
        network backup, which were removed since, went again: {published}, false when nothing waited."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        remove = (await api_body(request) or {}).get("remove") or []
        if not isinstance(remove, list):
            return JSONResponse({"error": "remove: a list of controllers"}, status_code=400)
        if who in remove:
            return JSONResponse({"error": "that is the controller asking: remove it from another one"}, status_code=400)
        try:
            return {"published": await run_in_threadpool(control.publish_restored, who, [str(n) for n in remove])}
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)

    LOOK_FIRST = "First look whether these are your machines as they were last, and publish the restored network."
    LOST_WORDS = "It gets the name, the apps and the data of %s, from the backups. The lost machine must stay switched off from now on."
    LOST_ASK = "Set up this machine as %s now? The lost one must not come back onto the network. The control page moves to %s, on your VPN."
    MEDIA_OLD = "Its install media are outdated: they were made before its keys were rotated."
    OVER_VPN = "3. At its first start it comes onto the VPN by itself. A few minutes later:"
    # (Debian: installed with a one-time password. Fedora CoreOS and uCore get theirs with the first apply)
    OVER_VPN_KEY = ("3. At its first start its disk asks for a LUKS password: somebody types it at the machine. Then it comes onto the VPN by "
                    "itself. A few minutes later:")
    NOT_TAKEN_IN, AGAIN_WORDS = "It is not adopted yet: the last try failed.", "Leave it running as it is. Activity says what went wrong."
    REACH_ASK = ("Nothing on your VPN could open the control page then: it moves to %s, and nobody can log in from the local network "
                 "any more. Set it up anyway?")

    def without_media(m):
        if m.get("media_wrong"):
            return installmod.MAKE_AGAIN
        if m.get("media_old"):
            return MEDIA_OLD
        if m.get("installed") and m["installs_at"]:
            return "Its installation at %s was started before. Set up connects to it and erases nothing." % m["installs_at"]
        return "Its install media are not here any more (they are kept in memory only)."

    def reach_words(reach, to):
        """Why the first machine's set-up waits (Control.page_reach), as its card says it."""
        why = ("%s may open it, but has not connected yet: switch its VPN on." % " or ".join(reach["waiting"]) if reach["waiting"] else
               "No device that may open it is on the VPN yet. Add this one under Devices, in the group devices.")
        return "The control page moves to %s when this machine is set up, and opens on the VPN only.\n%s" % (to, why)

    def moving_words(m):
        """(title, text, stopped) of the first machine's card while it sets itself up and this page is about to move."""
        why = next((x.get("text") or "" for x in m["problems"] if x.get("key") == "role-failed"), "")
        if why:
            return "Its set-up stopped.", why, True
        return ("It sets itself up now. That takes about five minutes.",
                "Then this page moves to %s. Open it there with the VPN on, and log in again." % m["control_url"], False)

    def adopt_href(m):
        """Add machine's form for a machine that runs Debian, with this one's name and address filled in."""
        return "/machines/add?" + urllib.parse.urlencode({"kind": "home", "way": "debian", "address": str(m["address"]).split("/")[0],
                                                          "name": m["name"]})

    def install_ask(name):
        try:
            plan = installmod.saved(control.fleet_path, name, control.media_dir())
            return installmod.question(plan, loud=True), installmod.confirmed(plan)
        except (OSError, KiwiError) as e:
            return "Cannot check the install of %s. %s" % (name, e), ""

    env.globals.update(replacement=installmod.REPLACEMENT, board_build=addflow.board_build, board_steps=addflow.board_steps, media_info=lambda n: control.media_state(n),
                       board_words={"ready": addflow.IMAGE_READY, "build": addflow.BUILD_IMAGE})
    env.globals.update(adopt_href=adopt_href, adopted_words=uimod.ADOPTED_WORDS, not_adopted_words=uimod.NOT_ADOPTED_WORDS, page_reach=lambda: control.page_reach(), reach_words=reach_words, reach_ask=REACH_ASK, install_ask=install_ask, without_media=without_media, moving_words=moving_words,
                       media_old_words=MEDIA_OLD, over_vpn_words=OVER_VPN, over_vpn_key=OVER_VPN_KEY, not_taken_in=NOT_TAKEN_IN, again_words=AGAIN_WORDS, look_first=LOOK_FIRST, lost_words=LOST_WORDS, lost_ask=LOST_ASK, unpublished=lambda: control.restored() is not None)

    def step_json(m, busy=None):
        """A machine's card under "Still to set up" (the STEP macro) as JSON, branch by branch as the macro
        has them: its sentences as plain text (one line per paragraph), `links` the words in them that lead to where a
        setting is set ([{words, go}], 514 step 3), each button as the job POST /api/jobs
        takes for what the card's form posts to /run, or as a page to open, or as {do, post, fields} the act of a place
        (/api/act's), or a file to download (file_act). None: a machine with no card.
        `media`: its install media as GET /api/machines/{name}/media?info=1 gives them (the SHA-256 once it was
        taken: a build takes it); `busy`: control.building(), when asked for many cards."""
        name, ph, p = m["name"], m["phase"], m["installs_at"]

        def job(action, **more):
            return dict({"action": action, "hosts": [name]}, **more)
        settings = {"label": "Open settings", "href": "/hosts/%s/settings" % name}
        setup = {"label": "Set up", "job": job("setup", only=True)}
        # (Install at …: the one job that installs a rented server again; Set up and a job's Retry never do)
        install = []
        if p and ph in ("build", "install"):
            ask, confirmed = install_ask(name)
            install = [{"label": "Install at %s" % p, "job": job("setup", again=True, confirmed=confirmed), "confirm": ask}]
        if m["address"] == "dhcp" and m["role"] != "master" and not m.get("over_vpn"):       # the card's field "IP address" (its DHCP lease)
            setup.update(needs=["at"], ask={"at": {"label": "IP address", "help": "The router's page lists it under the "
                                                   "name %s." % name}})
        more = {}
        if m.get("moving"):
            title, text, stopped = moving_words(m)
            more["moves_to"] = m["control_url"]
            acts = [{"label": "Try again", "job": job("apply")}] if stopped else []
        elif ph == "invalid":
            title, text, acts = "Its settings are not complete", m["next"], [settings]
        elif ph == "bare":
            words = uimod.no_role_words(name)
            title, text, acts = "No role yet.", uimod.said_plain(words), [settings]
            more["links"] = uimod.said_links(words)
        elif m.get("again"):
            title, text = NOT_TAKEN_IN, AGAIN_WORDS
            acts = [{"label": "Adopt again", "job": job("adopt", at=str(m["address"]).split("/")[0])}]
        elif m.get("adopted"):
            title, text = uimod.ADOPTED_WORDS
            acts = [setup, {"label": "Adopt again", "href": adopt_href(m)}]
        elif ph == "enroll" and not m["master_ready"]:
            title, text, acts = "Its turn comes when the master is set up.", "", []
        elif m.get("adopts"):
            title, text = uimod.NOT_ADOPTED_WORDS
            acts = [{"label": "Adopt machine", "href": adopt_href(m)}]
        elif ph == "enroll":
            title, text = "First it goes onto the network's VPN.", ""
            # (only: another controller may have connected it since the card was drawn, and its next step may be an install)
            acts = [{"label": "Connect to VPN", "job": job("setup", only=True)}]
        elif ph == "build" and p:
            title = "It is a rented server at %s: the control node makes its install media and installs it there by itself." % p
            text = (m["ram_boot"] or "Everything on that server is erased.") + " The first time, the job shows a page of %s to log in at." % p
            acts = install
        elif ph == "build" and systems.get(m.get("target")).MEDIA == "board":
            title, text, info = addflow.board_build(m.get("builder"), m.get("kernel_build"))
            if info:
                more["info"] = info
            acts = [{"label": addflow.BUILD_IMAGE, "job": job("build")}]
        elif ph == "build":
            title, text = "Next: its install media, a file of about 1 GB.", "Making it takes a few minutes."
            acts = [{"label": "Make install media", "job": job("build")}]
        elif ph == "install" and m["here"] and m.get("lost") and control.restored() is not None:
            title, text, acts = "This machine can take the place of %s." % name, LOOK_FIRST, []
        elif ph == "install" and m["here"]:
            more["moves_to"] = to = m["control_url"]
            title = "It is the machine this page runs on: nothing is installed again."
            text = ("Setting it up takes a few minutes; it downloads what it runs.\nThe control page moves then. Like every service of "
                    "your network it opens on your VPN only, at %s: put the phone or PC you hold on the VPN first "
                    "(Devices), and log in there again when the machine is set up." % to)
            acts = [{"label": "Set up", "job": job("setup", only=True),
                     "confirm": "Set up %s now? The control page moves to %s, on your VPN." % (name, to)},
                    {"label": "Devices", "href": "/devices"}]
            if m.get("lost"):
                title = "This machine takes the place of %s." % name
                text = LOST_WORDS % name + "\n" + text.split("\n", 1)[1]
                acts[0]["confirm"] = LOST_ASK % (name, to)
            reach = control.page_reach()
            more["reach"] = reach
            if not reach["ok"]:         # nothing could open the page there: the way onto the VPN comes first
                title = "First put the phone or PC you hold on the VPN."
                text = reach_words(reach, to)
                acts = [acts[1], dict(acts[0], label="Set up anyway", confirm=REACH_ASK % to)]
        elif ph == "install" and m["media"] and systems.get(m.get("target")).MEDIA == "board":
            # Image ready (backlog 539): the file, its size and SHA-256, Download (Kiwi fetches media.url with its token), then
            # the three lines; never written to a card by the network unasked
            more["media_mb"] = int(round(m["media"] / 1048576))
            im = control.media_state(name)
            title = addflow.IMAGE_READY
            text = "\n".join(["%s, %d MB, SHA-256 %s" % (im.get("file") or name, more["media_mb"], im.get("sha256") or "")]
                              + addflow.board_steps(m.get("builder")))
            acts = [dict(file_act("/api/machines/%s/media" % name, im.get("file") or name, im.get("size"), im.get("sha256"),
                                  page="/hosts/%s/media" % name), label="Download", do="media-file:%s" % name),
                    # (Write card…: the card in this computer or in a machine of the network, its own place; backlog 542)
                    {"label": uimod.WRITE_CARD, "href": "/hosts/%s/card" % name},
                    # (removes it: the act media-drop:NAME of its Install media, POSTed with the token as /api/act gives it)
                    {"label": "Remove image", "do": "media-drop:%s" % name, "post": "/hosts/%s/media/drop" % name,
                     "fields": {"back": "media"}}, setup]
        elif ph == "install" and m["media"]:
            more["media_mb"] = mb = int(round(m["media"] / 1048576))
            master = m["role"] == "master"
            done = [m["ram_boot"]] if m["ram_boot"] else uimod.install_done_words(name, m["on_done"], "them" if master else "the USB stick")
            more["links"] = uimod.said_links(done)
            title = "1. Fetch its install media (%d MB) %s" % (mb, "and upload them as an ISO at your hosting provider (a master on "
                                                              "site: write them to a USB stick)." if master
                                                              else "and write them to a USB stick.")
            text = "\n".join([
                "Fedora Media Writer and balenaEtcher write sticks. The file holds this machine's secrets: delete it from your "
                "computer afterwards.",
                "2. " + uimod.said_plain(done),
                (OVER_VPN_KEY if m.get("luks_kept") else OVER_VPN) if m.get("over_vpn") else "3. When it is on again:"])
            # Remove install media: no route of the API drops them, so the machine's page, where the card has the button
            acts = [{"label": "Fetch install media", "href": "/hosts/%s/media" % name},
                    {"label": "Remove install media", "href": "/hosts/%s" % name}] + (
                [{"label": "Show LUKS password", "href": "/hosts/%s" % name}] if m.get("over_vpn") and m.get("luks_kept") else []) + [setup] + install
        elif ph == "install":
            title = without_media(m)
            text = "When the machine is installed and on:"
            acts = [setup, {"label": addflow.BUILD_IMAGE if systems.get(m.get("target")).MEDIA == "board" else "Make install media",
                            "job": job("build")}]     # /hosts/NAME/media/make: a build
            acts += install if systems.get(m.get("target")).MEDIA != "board" else []
        else:
            return None                             # set up, or a machine the fleet file no longer names
        if ph == "build" and m.get("media_wrong"):
            text = installmod.MAKE_AGAIN + " " + text
        return dict({"machine": name, "role": m["role"], "standby_of": m["standby_of"], "phase": ph, "title": title,
                     "text": text, "actions": acts, "here": m["here"], "media": media_json(name, busy)},
                    **({"provider": m["provider"]} if m["provider"] else {}), **more)

    @app.get("/api/steps")
    def api_steps(request: Request, machine: str = ""):
        """Home's "Setup steps" (step_json, one per card), for the Kiwi app after its own first run. With
        ?machine=NAME that machine's card as its page shows it; on one that is set up, the first install's steps
        again ("This machine is lost or was replaced", rebuild.html), marked `rebuild`. Only reads, as /api/machines."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        ms, busy = machines()[0], control.building()
        if not machine:
            return {"steps": [s for s in (step_json(m, busy) for m in ms) if s]}
        name = machine.strip().lower()
        m = next((x for x in ms if x["name"] == name), None)
        if m is None:
            return JSONResponse({"error": "there is no machine called %s" % name}, status_code=404)
        if m["phase"] == "applied":
            again = dict(m, phase="build" if m["installs_at"] or not m["media"] else "install")
            card, data = step_json(again, busy), uimod.rebuild_data_words(name, m["modules"], m["role"])
            # (what it gets back first, as the page's Rebuild… says it, its words that name a setting among the links)
            first = installmod.REPLACEMENT if m["installs_at"] else ""
            return {"steps": [dict(card, rebuild=True, text="\n".join(x for x in (first, uimod.said_plain(data), card["text"]) if x),
                                   links=uimod.said_links(data) + card.get("links", []))]}
        s = step_json(m, busy)
        return {"steps": [s] if s else []}

    @app.get("/api/hosts/{name}/firmware")
    @app.get("/api/machines/{name}/firmware")          # the word list of 8 Dec 2026; the old name stays
    @app.get("/api/v1/hosts/{name}/firmware")
    def api_host_firmware(request: Request, name: str):
        """{host, firmware}: the firmware updates fwupd offers on the machine, as its page shows them (firmware.offer):
        {list, count, only, restart, needs_restart, window, now, ask, ask_now}, or null when none is offered. To
        install: POST /api/jobs {action: firmware or firmware-now, hosts: [name], at: only}."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        name = name.strip().lower()
        m = next((x for x in machines()[0] if x["name"] == name), None)
        if m is None:
            return JSONResponse({"error": "there is no machine called %s" % name}, status_code=404)
        return {"host": name, "firmware": m.get("firmware")}

    @app.get("/api/machine-table")
    def api_machines_table(request: Request, q: str = ""):
        """The Machines table as the page shows it (/api/v1/machine-table?q=…): its counts, and the machines
        and desktops by site, filtered by `q` as the page's filter (machtable.table_json); per machine its second
        line (`tags`) and last backup, per desktop its kind and state words, as the page's rows (ui.machine_table_more);
        `add`: the page offers Add machine (action add:machine). Only reads."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        out = machtable.table_json(machines_table(q)[2])
        net = page_net()[0]
        try:
            rows = control.clients()
        except (KiwiError, OSError, ValueError):
            rows = []
        net["desktops"] = machtable.desktops({r["name"]: {"kind": r.get("kind")} for r in rows}, {r["name"]: r for r in rows})
        net["titles"] = module_titles()
        more = uimod.machine_table_more(net, q)
        for g in out["groups"]:
            for m in g["machines"]:
                m.update(more["machines"].get(m["name"]) or {"tags": [], "backup": {"text": "–", "level": "plain"}})
            for d in g["desktops"]:
                d.update(more["desktops"].get(d["name"]) or {})
        out["add"] = True
        return out

    @app.get("/api/areas")
    def api_areas(request: Request):
        """The menus as data (areas.py), for Kiwi to draw its More, its + and a machine's ⋮ from the node it talks to: a new
        area reaches the phone without a release of Kiwi. nav: areas.NAV in its order (Home, Machines, Services first);
        add: the + menu's kinds with their section; machine_menu: a machine's ⋮ (`installed`: not for one that is not
        installed yet)."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        who = role(request)             # (without what its role may not open, as the page's own menus)
        act = page_act({"machines": []}, "/", who)
        for k, _n, _l, _s in areasmod.MACHINE_MENU:
            act("machine:%s:machine" % k)
        return JSONResponse({
            "nav": [{"to": to, "title": title, "icon": pic, "group": group} for to, title, pic, group in areasmod.NAV
                    if not lacks(who, "GET", to)],
            "add": [{"key": k, "title": t, "line": ln, "icon": pic, "section": getattr(areasmod, "ADD_SECTION", {}).get(k, 3)}
                    for k, t, ln, pic in areasmod.ADD if not lacks(who, "GET", "/add")],
            "machine_menu": [{"key": k, "label": n, "line": ln, "section": sec, "installed": k in areasmod.MACHINE_MENU_INSTALLED}
                             for k, n, ln, sec in areasmod.MACHINE_MENU if "machine:%s:machine" % k not in act.refused]},
            headers={"Cache-Control": "no-store"})

    @app.get("/api/home")
    def api_home(request: Request):
        """Home as the page shows it, as data for Kiwi (ui.home_json): its first line, tiles, masters, services down,
        problems, Network card, shortcuts, and the phone-width network map's layout (`map`: picture.layout's
        {w, h, boxes, lines, zones}, each box with `to`, or null; with `lists=1` a box per site where there are many
        machines, and with `map=SITE` that site's machines). Only reads, as /api/status."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        net, ms, _st, info = page_net()
        opened = (request.query_params.get("map") or "") if request.query_params.get("lists") else None
        lay, _nets = picture_layout(ms, net.get("device_count") or 0, 1, (info or {}).get("linked"), opened)
        if lay is not None:
            for b in lay["boxes"]:
                b["to"] = picture_goes(b)
        return uimod.home_json(net, lay)

    @app.get("/api/services")
    def api_services(request: Request):
        """Services as the page shows them, as data for Kiwi (ui.services_json): tiles, each machine's services with
        what the control node knows of them, the note at the foot. Only reads, as /api/status."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        net = page_net()[0]
        net["health"], net["onion"] = services_known(net), onion_or_none() or {}
        return uimod.services_json(net, time.time())

    # ---- devices ------------------------------------------------------------------------
    def devices_page(request, **kw):
        if not classic(request):
            return shared_devices(request, **kw)
        info = control.fleet_info() or {}
        q = request.query_params.get("q") or "" if request.method == "GET" else ""
        try:
            clients = control.clients()
        except (KiwiError, OSError, ValueError):
            clients = []
        two = machtable.masters_in_use(info)
        for c in clients:           # two masters: the one that carries its Internet now, as its agent says
            c["exit_master"] = machtable.desk_exit(c.get("facts"), two)
        return page("devices.html", request, "/devices", devices=control.devices(), t=machtable.device_table(control.device_rows(), q),
                    leftover=control.leftover_places(), groups_words=uimod.groups_words, groups_wait=uimod.groups_wait,
                    groups=sorted(info.get("groups") or {}), default_group=info.get("default_group"), clients=clients,
                    now=time.time(), **kw)

    @app.get("/devices")
    def devices(request: Request):
        if not user(request):
            return login_page()
        return devices_page(request)

    @app.get("/devices/use")
    def devices_use(request: Request):
        """Use this network: kiwiserver.ui.use_network, the QR code for Kiwi's Use a network (agreed with its session, 20 Dec
        2026: https://STATUS PAGE/#use=MARK, which any other camera opens as the status page)."""
        if not user(request):
            return login_page()
        mark = ca_mark(control.ca_pem() or "")
        sites = [x["site"] for x in healthmod.public(control.health(), time.time())["services"]]
        link = uimod.use_link((control.fleet_info() or {}).get("domain"), sites, (request.headers.get("host") or "").split(",")[0].strip(), mark)
        return shared_place(request, "/devices", uimod.use_network({"mark": mark, "link": link}),
                            {"use-code": lambda _p: markupsafe.Markup('<div class="qr">%s</div>' % control.qr_svg(link))})

    @app.get("/devices/{name}/group")
    def device_group(request: Request, name: str):
        """A device's VPN group, a page of its own (its ⋮: VPN group…; kiwiserver.ui.vpn_group_place, Kiwi Server's too)."""
        if not user(request):
            return login_page()
        row = next((d for d in control.device_rows() if d["name"] == name.strip().lower()), None)
        if row is None:
            return RedirectResponse("/devices", status_code=303)
        return shared_place(request, "/devices", uimod.vpn_group_place(row["name"], row, control.group_choices(),
                                                                                (control.fleet_info() or {}).get("group_exits")))

    @app.post("/devices/{name}/group")
    @in_a_thread
    async def device_groups_do(request: Request, name: str):
        """Its VPN groups, as ticked there: back to that page with what was done and what waits for an Apply (a desktop: to its Settings)."""
        form = await request.form()
        u = posted(request, str(form.get("csrf") or ""))
        if not u:
            return login_page()
        name = name.strip().lower()
        here = "/devices/%s/group" % urllib.parse.quote(name)
        try:
            got = await run_in_threadpool(regroup, name, form, u)
        except KiwiError as e:
            return went(request, here, error=str(e))
        return went(request, here, in_groups(name, got))

    def accounts_view():
        """What the Accounts page shows, for the page and for a controller: the people, the invite
        codes (never a code itself: shown once when made), the requests, Jabber's; `error` when the
        accounts machine did not answer."""
        available, people, invites, requests, error = control.has_accounts(), [], [], [], None
        waits = control.accounts_wait() if available else ""
        if available and not waits:
            try:
                people = uimod.account_people(control.accounts_read("list") or [], PLAY_GROUP if PLAY_HOST else "")
                invites = control.accounts_read("invites") or []
                requests = control.accounts_read("requests") or []
            except KiwiError as e:
                error = str(e)
        jabber = None
        if control.has_jabber_join():
            try:
                jr = control.accounts_read("requests", "--jabber") or []
                jabber = {"waiting": [r for r in jr if r.get("state") == "waiting"], "invites": control.accounts_read("invites", "--jabber") or []}
            except KiwiError as e:
                error = error or str(e)
        public = None
        if control.has_public_accounts():
            public = {"people": [], "invites": [], "waiting": [], "error": None}
            wait = control.accounts_wait("accounts-public")
            try:
                if wait:                    # (nothing is asked of a machine that is not there yet)
                    raise KiwiError("%s is not installed yet" % wait)
                public.update(people=uimod.account_people(control.accounts_read("list", "--public") or []),
                              invites=control.accounts_read("invites", "--public") or [],
                              waiting=[r for r in control.accounts_read("requests", "--public") or [] if r.get("state") == "waiting"])
            except KiwiError as e:
                public["error"] = str(e)
        return {"available": available, "people": sorted(people, key=lambda p: p["name"]), "invites": invites,
                "waiting": [r for r in requests if r.get("state") == "waiting"], "jabber": jabber, "public": public, "error": error,
                "offboarding": control.offboarding().under_way(), "waits": waits, "access": control.people_access(),
                "mode": control.network_mode(), "emergency_only": control.password_emergency(), **control.recovery_warnings(people)}

    def accounts_page(request, **kw):
        shown = kw.get("shown") or {}
        if shown.get("job") and wants_json(request):
            return JSONResponse(uimod.once_of({"job": shown["job"]}, shown), headers={"Cache-Control": "no-store"})
        v = accounts_view()
        wrong = kw.pop("error", None)               # (why the last action was not done: at the page's top)
        info = control.fleet_info() or {}
        id_host = uimod.accounts_host(info)
        now = time.time()
        # each named by its module's title, as Kiwi Server names them; the control node's is its game page
        connectable = [{"host": h["name"], "module": m, "label": {"control": "Game page (play)", "control-page": "Control page"}.get(
                            m) or titlesmod.title(m),
                        "connected": os.path.isfile(os.path.join(control.fleet_dir, "secrets", "accounts", "%s-%s.json" % (h["name"], m)))}
                       for h in info.get("hosts") or [] for m in uimod.SSO_MODULES
                       if uimod.SSO_MODULE.get(m, m) in (h.get("modules") or [])]
        if v["public"]:
            v["public"].update(id_host=uimod.accounts_host(info, "accounts-public"), connectable=[
                {"host": h["name"], "module": m, "label": titlesmod.title(m), "connected": os.path.isfile(os.path.join(
                    control.fleet_dir, "secrets", "accounts", "%s-%s-public.json" % (h["name"], m)))}
                for h in info.get("hosts") or [] for m in uimod.PUBLIC_SSO if m in (h.get("modules") or [])])
        if not classic(request) or v["mode"] == "accounts":        # Accounts from kiwiserver.ui, as Kiwi Server draws it
            place = uimod.accounts(dict(v, id_host=id_host, play=bool(PLAY_HOST), connectable=connectable, export=True,
                                        shown=kw.get("shown")), now)
            place["confirmed"] = uimod.only_admin(v["people"])      # (whom its questions call the last admin: page_act)
            ctx = PageCtx(request, page_net()[0], {}, "/accounts", place["confirmed"])
            place = lists(request, "/accounts", place)
            body = uihtml.draw(place["parts"], ctx)
            resp = page("ui.html", request, "/accounts", adw=True, place=place, body=body, error=wrong,
                        acts_html=place_menu(place, ctx, "More for Accounts"))
            if kw.get("shown"):
                resp.headers["Cache-Control"] = "no-store"
            return resp
        return page("accounts.html", request, "/accounts", available=v["available"], connectable=connectable, jabber=v["jabber"],
                    people=v["people"], remove_admin=v.get("remove_admin", {}), play_group=PLAY_GROUP if PLAY_HOST else "",
                    invites=v["invites"], live=[i for i in v["invites"] if i.get("live")], waiting=v["waiting"],
                    id_host=id_host, now=now, error=wrong or v["error"], **kw)

    def desk_shown(request, name, password):
        """A desktop's LUKS password on its page: itself when asked for (?show=luks), and that in the audit log; else True
        (there is one). A controller asks for it at /api/hosts/NAME/luks-password."""
        if not password or wants_json(request) or request.query_params.get("show") != "luks":
            return bool(password)
        control.audit(user(request), "LUKS password shown", hosts=[name], address=address(request))
        return password

    @app.get("/api/hosts/{name}/luks-password")
    def luks_password_api(request: Request, name: str):
        """A machine's or a person's computer's LUKS password, for a controller to show once (its Show of the LUKS
        password). Each time is in the audit log."""
        who = user(request) or bearer(request)
        if not who:
            return JSONResponse({"error": "log in first"}, status_code=401)
        if not HOST.fullmatch(name or ""):
            return JSONResponse({"error": "no such machine"}, status_code=404)
        try:
            desk = control.desk_password(name)
            pws = [desk] if desk else control.machine_passwords(name)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=503)
        if not pws:
            return JSONResponse({"error": "%s has no LUKS password kept here" % name}, status_code=404)
        control.audit(who, "LUKS password shown", hosts=[name], address=address(request))
        return JSONResponse({"place": None, "said": "", "here": ("/desktops/%s" if desk else "/hosts/%s") % name, "acts": {},
                             "shown_once": [{"title": "%s: %s" % (name, "New LUKS password" if i else "LUKS password"),
                                             "text": loginsmod.PENDING if i else uimod.DESK_LUKS_INFO if desk else uimod.MACHINE_LUKS_INFO,
                                             "code": pw} for i, pw in enumerate(pws)]},
                            headers={"Cache-Control": "no-store"})

    @app.get("/accounts/new")
    def account_new_page(request: Request, public: str = ""):
        """New account, a page of its own (docs/design/look.md); its form posts to /accounts/create as before."""
        if not user(request):
            return login_page()
        return shared_place(request, "/accounts", uimod.account_new_place("public" if public else ""))

    @app.get("/accounts/invite")
    def invite_new_page(request: Request, xmpp: str = "", public: str = ""):
        if not user(request):
            return login_page()
        return shared_place(request, "/accounts", uimod.invite_place("xmpp" if xmpp else "public" if public else ""))

    @app.get("/accounts/import")
    def account_import_page(request: Request):
        if not user(request):
            return login_page()
        return shared_place(request, "/accounts", uimod.account_import_place())

    @app.post("/accounts/import")
    @in_a_thread
    async def account_import_do(request: Request, csv: str = Form(""), csrf: str = Form("")):
        """Import CSV: the accounts made, their reset links shown this once (never in a URL or a log)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            people = await run_in_threadpool(control.accounts_import, csv, u)
        except KiwiError as e:
            return shared_place(request, "/accounts", uimod.account_import_place(csv), error=str(e))
        r = shared_place(request, "/accounts", uimod.account_imported_place(people))
        r.headers["Cache-Control"] = "no-store"
        return r

    def scim_page(request, shown=None, error="", say=""):
        """SCIM token… (Accounts ⋮): kiwiserver.ui.scim_place; a new token shown once, kept by no browser."""
        place = uimod.scim_place({"url": scim_url(request), "made": control.scim_state(), "error": error}, shown)
        r = shared_place(request, "/accounts", place, say=say)
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.get("/accounts/scim")
    def account_scim_page(request: Request):
        if not user(request):
            return login_page()
        return scim_page(request)

    @app.post("/accounts/scim")
    def account_scim_make(request: Request, csrf: str = Form("")):
        """New token / Make token: the SCIM token, shown this once (it replaces the one before)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        tok = control.scim_token(u)
        return scim_page(request, {"title": "SCIM token", "text": "Shown once. Secret Token in Entra ID or Okta",
                                   "value": tok, "note": "The one before no longer works"})

    @app.post("/accounts/scim/drop")
    def account_scim_drop(request: Request, csrf: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        control.scim_drop(u)
        return scim_page(request, say="The SCIM token is deleted: your directory changes no accounts any more.")

    @app.get("/accounts/erase-deleted")
    def account_erase_page(request: Request):
        if not user(request):
            return login_page()
        return shared_place(request, "/accounts", uimod.account_erase_place())

    @app.get("/accounts")
    def accounts_get(request: Request):
        if not user(request):
            return login_page()
        return accounts_page(request)

    def erase_view(name):
        """Where a person has data (`accounts where`): the rows, how long the backups keep it, the parts
        that did not answer; `error` when it could not be asked."""
        from . import erase as erasemod
        name = (name or "").strip().lower()
        if not erasemod.NAME.match(name):       # (it is shown, and in the button's question)
            return {"name": "", "rows": [], "backups": {}, "failing": [], "anything": False,
                    "error": "An account's name is 2-32 lowercase letters, digits, - and _."}
        try:
            got = control.accounts("where", name) or {}
        except KiwiError as e:
            return {"name": name, "rows": [], "backups": {}, "failing": [], "anything": False, "error": str(e)}
        rows = [{k: v for k, v in r.items() if k != "ref"} for r in got.get("parts") or []]
        return {"name": name, "rows": sorted(rows, key=lambda r: r.get("found") is False),     # what knows them first
                "backups": got.get("backups") or {}, "error": None, "anything": any(r.get("found") or r.get("error") for r in rows),
                "failing": ["%s on %s" % (r["label"], r["machine"]) for r in rows if r.get("error") and r.get("blocks")]}

    def offboard_page(request, name, error=""):
        try:
            v = control.offboarding().view(name)
        except KiwiError as e:
            return accounts_page(request, error=str(e))
        return shared_place(request, "/accounts", dict(uimod.offboard_place(v), confirmed=name.strip().lower() if v.get("last_admin") else ""),
                            error=error)

    def offboard_begin(name, chosen, who, last=False):
        """Their access now; the keys out of the store and the first rotation with the look right after it (offboard.py)."""
        came = control.clock()
        with control.accounts_alone():
            last_admin_first(name.strip().lower(), who, last, came)
            control.offboarding().begin(name, chosen, who)
        control.offboarding().soon()

    @app.get("/accounts/offboard/{name}")
    def offboard_get(request: Request, name: str):
        """A person who managed the network leaves: what ends and what is made new, or how far it is."""
        if not user(request):
            return login_page()
        return offboard_page(request, name)

    @app.post("/accounts/offboard/{name}")
    @in_a_thread
    async def offboard_post(request: Request, name: str, csrf: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        form = await request.form()
        chosen = [k[7:] for k in form if k.startswith("rotate:")]
        place = "/accounts/offboard/%s" % urllib.parse.quote(name.strip().lower(), safe="")
        try:
            await run_in_threadpool(offboard_begin, name, chosen, u, form.get("last") == "1")
        except KiwiError as e:
            return went(request, place, error=str(e))
        return went(request, place, "%s is being offboarded: their access ends now." % name.strip().lower())

    @app.post("/accounts/offboard/{name}/{what}")
    def offboard_mark(request: Request, name: str, what: str, key: str = Form(""), csrf: str = Form("")):
        """Retry or Skip of one rotation, Done of what only a person changes."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        who = name.strip().lower()
        place = "/accounts/offboard/%s" % urllib.parse.quote(who, safe="")
        try:
            rec = control.offboarding().mark(name, key, what, u)
            control.offboarding().soon()
        except KiwiError as e:
            return went(request, place, error=str(e))
        title = next((x["title"] for x in rec["steps"] + rec["hand"] if x["key"] == key), "")
        said = "%s: %s." % (title, {"retry": "tried again now", "skip": "skipped"}.get(what, "done"))
        if not control.offboarding().under_way(who):        # the last line of it: back to the list
            return went(request, "/accounts", "%s Nothing is left: %s is offboarded." % (said, who))
        return went(request, place, said)

    @app.get("/api/accounts/offboard")
    def api_offboarding(request: Request):
        """{open: [...]}: who is being offboarded, each with its steps and what is left by hand."""
        if not bearer(request) and not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        return {"open": control.offboarding().under_way()}

    @app.post("/api/accounts/offboard/{name}")
    async def api_offboard(request: Request, name: str):
        """{} -> what offboarding this person does, or how far it is (Offboarding.view); {"rotate": [keys]} begins it;
        {"key", "what": "retry"|"skip"|"done"} is a person's word on one line. The answer is the view after it."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None or ("rotate" in body and not isinstance(body["rotate"], list)):
            return JSONResponse({"error": 'a JSON object: {}, {"rotate": [...]} or {"key", "what"}'}, status_code=400)

        def do():
            o = control.offboarding()
            if "rotate" in body:
                offboard_begin(name, body["rotate"], who, body.get("last") is True)
            elif body.get("what"):
                rec = o.mark(name, str(body.get("key") or ""), str(body["what"]), who)
                o.soon()
                if not o.under_way(rec["name"]):
                    return {"name": rec["name"], "record": None, "ended": True}
            return o.view(name)
        try:
            return JSONResponse(await run_in_threadpool(do), headers={"Cache-Control": "no-store"})
        except KiwiError as e:
            return JSONResponse(dict({"error": str(e)}, **({"reason": e.name} if getattr(e, "name", None) else {})),
                                status_code=404 if util.named(e, "no-such-account") else 400)

    @app.post("/accounts/erase/list")
    def accounts_erase_list(request: Request, name: str = Form(""), csrf: str = Form("")):
        """Erase everywhere: the list first, with what each part keeps, then the button. Posted, so the
        name stays out of the proxy's log and the browser's history; asking takes a while (a thread)."""
        if not posted(request, csrf):
            return login_page()
        warning = control.admins().get("remove_admin", {}).get(name.strip().lower(), "") if control.account_login() else ""
        return page("erase.html", request, "/accounts", warning=warning, **erase_view(name))

    @app.post("/accounts/erase")
    @in_a_thread
    async def accounts_erase_do(request: Request, name: str = Form(""), csrf: str = Form("")):
        """The ticked parts and the account, as a job; its page says what was done."""
        from . import erase as erasemod
        u = posted(request, csrf)
        if not u:
            return login_page()
        parts = [str(k) for k in (await request.form()).getlist("part")]
        name = name.strip().lower()
        try:
            jid = await run_in_threadpool(control.start, "erase", user=u, at=name, module=",".join(parts))
        except KiwiError as e:     # said as it is: the machines are not asked again for it
            return page("erase.html", request, "/accounts", name=name if erasemod.NAME.match(name) else "", rows=[],
                        backups={}, failing=[], anything=True, error=str(e))
        return RedirectResponse("/jobs/%s" % jid, status_code=303)

    def accounts_act(what, u, hint="", name="", note="", uses=1, days=14):
        """One of the Accounts page's buttons, for the page and for a controller: {} when done, or what
        to show once (a code, a link: title, value, text, note). KiwiError says why not."""
        if what.startswith("jabber-"):
            op = what[7:]
            if op == "invite":
                code = control.accounts("invite", "--jabber", "--uses", max(1, min(50, uses)), "--days", max(1, min(90, days)),
                                        "--note", note.strip()[:80], user=u)["code"]
                return {"title": "An XMPP invite code", "value": code,
                        "text": "Give it to %s. It makes %d XMPP address%s, for %d days:" % (
                            note.strip() or "the person", uses, "" if uses == 1 else "es", days),
                        "note": "Shown this once. They enter it at /join on the XMPP server's web address, with a name and a password."}
            if op in ("accept", "deny", "revoke"):
                control.accounts(op, hint.strip(), "--jabber", user=u)
                return {}
        public, pub = what.startswith("public-"), []        # the accounts for people from outside: the same, with --public
        if public:
            what, pub = what[7:], ["--public"]
            if what not in ("invite", "accept", "deny", "revoke", "create", "link", "delete", "disable", "enable", "connect"):
                raise KiwiError("not a thing to do here")
        if what == "invite":
            code = control.accounts("invite", *pub, "--uses", max(1, min(50, uses)), "--days", max(1, min(90, days)),
                                    "--note", note.strip()[:80], user=u)["code"]
            return {"title": "A public invite code" if public else "An invite code", "value": code,
                    "text": "Give it to %s. It makes %d %saccount%s, for %d days:" % (
                        note.strip() or "the person", uses, "public " if public else "", "" if uses == 1 else "s", days),
                    "note": "It is shown this once. They enter it at the sign-up page with a name of their choice."}
        if what in ("accept", "deny", "revoke"):
            control.accounts(what, hint.strip(), *pub, user=u)
            return {}
        if what in ("create", "link"):
            answer = control.accounts(what, name.strip().lower(), *pub, user=u)
            if not (answer or {}).get("link"):
                raise KiwiError("%s no reset link yet. Choose Reset link again in a minute." % (
                    "The account %s is made, but there is" % name.strip().lower() if what == "create" else "There is"))
            return {"title": ("The public account %s" if public else "The account %s") % answer["name"] if what == "create"
                    else "A reset link for %s" % answer["name"],
                    "value": answer["link"], "text": "Hand this reset link to its person: it sets the password or a passkey.",
                    "note": "It works for a day, once. Nobody else should see it.%s" % (
                        " " + uimod.used_text(answer["used"]) if answer.get("used") else "")}
        if what in ("delete", "disable", "enable"):
            control.accounts(what, name.strip().lower(), *pub, user=u)
            return {}
        if what == "admins":                        # the network's admins: Forgejo, Nextcloud, Immich
            control.accounts("member", "admins", name.strip().lower(), "off" if note.strip() == "off" else "on", user=u)
            return {}
        if what == "role":                          # the role on the control page (may.py): one, or none
            control.accounts("role", name.strip().lower(), note.strip(), user=u)
            return {}
        if what == "computers":                     # who logs in to the network's managed computers
            control.accounts("desktop", name.strip().lower(), "off" if note.strip() == "off" else "on", user=u)
            return {}
        if what in maymod.GROUPS and what != "admins":      # a role on the control page (may.py): an operator, a viewer
            control.accounts("member", what, name.strip().lower(), "off" if note.strip() == "off" else "on", user=u)
            return {}
        if what == "tech":                          # a terminal and KVM on the managed computers (desktop roles)
            control.accounts("member", "tech", name.strip().lower(), "off" if note.strip() == "off" else "on", user=u)
            return {}
        if what == "games" and PLAY_HOST:          # who may use the game page: its group
            control.accounts("member", PLAY_GROUP, name.strip().lower(), "off" if note.strip() == "off" else "on", user=u)
            return {}
        if what == "connect":
            labels = {"git": "Forgejo", "cloud": "Nextcloud", "paperless": "Paperless", "vault": "Vaultwarden", "immich": "Immich",
                      "control": "the game page", "control-page": "the control page"}
            module = note.strip() if note.strip() in labels else "git"
            label = labels[module]
            control.accounts("connect", name.strip(), module, *pub, user=u)
            if public:
                return {"title": "Single sign-on for %s on %s is enabled" % (label, name.strip()), "value": "",
                        "text": "Apply that machine now (Machines, %s, Apply): then its %s logs people in with the public accounts too." % (
                            name.strip(), label), "note": "They are users of their own there, apart from the network's accounts."}
            if module == "control-page":        # read by the control node itself: no apply (Controllers → Admins)
                return {"title": "Account login on", "value": "", "text": "Admins log in with their account and second factor."}
            return {"title": "Single sign-on for %s on %s is enabled" % (label, name.strip()), "value": "",
                    "text": "Apply that machine now (Machines, %s, Apply): then its %s logs people in with these accounts." % (name.strip(), label),
                    "note": "Nothing changes for people who already have a %s user of the same name: they are linked at their first login." % label}
        raise KiwiError("not a thing to do here")

    last_asked = {}                         # {(who, account): when it was told that this account is the last admin}

    def last_admin_first(name, who, sure, came):
        """Before `name` is no admin any more, in accounts_alone: when the accounts say now that nobody else is one, that is asked first.
        `sure`: the question of the page that was clicked said so. One that cannot say it (a controller's own screen, the classic page)
        says it by choosing the same again after the answer (`came`: when it chose). True: it is the last one."""
        control.accounts_anew("list")
        people = uimod.account_people(control.accounts_read("list") or [])
        if uimod.only_admin(people, control.barred()[1]) != name:
            return False
        asked = last_asked.pop((who, name), None)
        if sure or asked is not None and 0 < came - asked < 600:
            return True
        last_asked[who, name] = control.clock()
        mode = {"mode": control.network_mode(), "emergency_only": control.password_emergency()}
        raise util.NamedError("last-admin", "%s is the last admin now%s.%s Nothing was changed. Choose it again to go ahead." % (
            name, "" if mode["mode"] == "accounts" else ": " + uimod.last_admin(mode).partition(": ")[2],
            control.recovery_warnings(people).get("remove_admin", {}).get(name, "")))

    def accounts_done(what, u, name="", note="", last=False, **kw):
        """(what is shown once, else what to say) of one of its buttons. `last`: its question said that this is the last admin."""
        came, was = control.clock(), False
        ends = what in ("delete", "disable") or what == "admins" and note.strip() == "off" or what == "role" and note.strip() != "admin"
        with control.accounts_alone() if ends else contextlib.nullcontext():
            if ends:
                was = last_admin_first(name.strip().lower(), u, last, came)
            shown = accounts_act(what, u, name=name, note=note, **kw)
        said = "" if shown else accounts_said(what, name, note)
        if said and was:
            said += " No admin is left%s." % ("" if control.network_mode() == "accounts" else ": only the network password logs in now")
        return shown, said

    def accounts_said(what, name="", note=""):
        """What one of the Accounts page's buttons did, in one sentence, where nothing is shown once."""
        name, off = name.strip().lower(), note.strip() == "off"
        if what == "role":
            return ("%s has no role on the control page." % name if note.strip() == "none" else
                    "%s now has the %s role on the control page." % (name, note.strip()))
        if what in ("operators", "viewers"):
            return "%s is %s the %s group." % (name, "no longer in" if off else "now in", what)
        public = "public " if what.startswith("public-") else ""
        return {"accept": "The %saccount request is accepted." % public, "deny": "The %saccount request is declined." % public,
                "revoke": "The %sinvite code is revoked." % public, "jabber-accept": "The XMPP request is accepted.",
                "jabber-deny": "The XMPP request is declined.", "jabber-revoke": "The XMPP invite code is revoked.",
                "delete": "The %saccount %s is deleted." % (public, name),
                "disable": "The %saccount %s is disabled." % (public, name), "enable": "The %saccount %s is enabled." % (public, name),
                "admins": "%s is %s now." % (name, "no admin" if off else "an admin"),
                "computers": "%s %s the managed desktops now." % (name, "is refused on" if off else "logs in on"),
                "tech": "%s %s the role Tech now." % (name, "is without" if off else "has"),
                "games": "%s %s the game page now." % (name, "is without" if off else "has")}[what.removeprefix("public-")]

    @app.post("/accounts/{what}")
    def accounts_do(request: Request, what: str, hint: str = Form(""), name: str = Form(""), note: str = Form(""),
                    uses: int = Form(1), days: int = Form(14), last: str = Form(""), csrf: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            shown, said = accounts_done(what, u, name, note, last=last == "1", hint=hint, uses=uses, days=days)
        except KiwiError as e:
            return accounts_page(request, error=str(e))     # (drawn anew: its question names the last admin of now)
        return accounts_page(request, shown=shown) if shown else went(request, "/accounts", said)

    @app.get("/api/accounts")
    def api_accounts(request: Request):
        """The Accounts page for a controller (the Android app): people, invite codes, requests."""
        if not bearer(request) and not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        return accounts_view()

    @app.post("/api/accounts/where")
    async def api_accounts_where(request: Request):
        """{name} -> where a person has data, as Erase everywhere lists it: rows, backups, failing, error.
        Posted: the name is in no address."""
        if not bearer(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "a JSON object: {name}"}, status_code=400)
        return JSONResponse(await run_in_threadpool(erase_view, str(body.get("name") or "")), headers={"Cache-Control": "no-store"})

    @app.post("/api/accounts")
    @in_a_thread
    async def api_accounts_do(request: Request):
        """{op, name, hint, note, uses, days} -> {done, shown}: the Accounts page's buttons (invite, accept,
        deny, revoke, create, link, delete, role (`note`: admin, operator, viewer or none), admins, games, connect; jabber-invite, jabber-accept …).
        `shown` is a code or a password link, given this once; `said` what was done, where nothing is shown."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict) or not isinstance(body.get("op"), str):
            return JSONResponse({"error": "a JSON object: {op, name, hint, note, uses, days}"}, status_code=400)
        try:
            uses, days = int(body.get("uses") or 1), int(body.get("days") or 14)
        except (TypeError, ValueError):
            return JSONResponse({"error": "uses and days are numbers"}, status_code=400)
        if body["op"] == "import":          # {csv}: people from a CSV file; their links shown once
            try:
                people = await run_in_threadpool(control.accounts_import, str(body.get("csv") or ""), who)
            except KiwiError as e:
                return JSONResponse({"error": str(e)}, status_code=400)
            return JSONResponse({"done": "import", "people": people}, headers={"Cache-Control": "no-store"})
        if body["op"] == "erase":           # {name, parts}: Erase everywhere's button, as a job
            parts = body.get("parts") if isinstance(body.get("parts"), list) else []
            try:
                jid = await run_in_threadpool(control.start, "erase", user=who, at=str(body.get("name") or "").strip().lower(),
                                              module=",".join(str(k) for k in parts))
            except KiwiError as e:
                return JSONResponse({"error": str(e)}, status_code=400)
            return JSONResponse({"done": "erase", "job": jid})
        try:
            shown, said = accounts_done(body["op"], who, str(body.get("name") or ""), str(body.get("note") or ""),
                                        last=body.get("last") is True, hint=str(body.get("hint") or ""), uses=uses, days=days)
        except KiwiError as e:
            return JSONResponse(dict({"error": str(e)}, **({"reason": e.name} if getattr(e, "name", None) else {})), status_code=400)
        return JSONResponse({"done": body["op"], "shown": shown or None, "said": said}, headers={"Cache-Control": "no-store"})

    @app.post("/devices/{what}")
    def devices_do(request: Request, what: str, name: str = Form(""), group: str = Form(""), csrf: str = Form(""),
                   split: str = Form(""), vpn: str = Form(""), back: str = Form(""), traffic: str = Form(""),
                   managed: str = Form(""), manage: str = Form(""), way: str = Form(""), on: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        name = name.strip().lower()
        try:
            if what == "group" and group:
                got = control.set_device_groups(name, [] if group == "none" else [group], u)
                return went(request, "/devices", in_groups(name, got))
            if what == "computer-add" and back == "add":    # Add a phone or computer: a desktop, a managed desktop
                kind = "managed" if managed == "yes" else "desktop"
                try:
                    made = control.add_one(kind, name, group, manage == "yes", traffic or None, u, base_url(request),
                                           vpn=vpn == "yes")
                except KiwiError as e:
                    return add_one_page(request, kind="pc", way=kind, error=str(e), name=name, group=group)
                return desktop_page(request, name, join=made["join_code"], invite=made.get("invite"))
            if what == "computer-add":          # a person's computer: the command that puts its agent on it
                full = traffic != "network" if traffic else split == "full"
                _command, _link, code = control.add_computer(name, vpn=vpn == "yes", group=group, full=full, user=u)
                return devices_page(request, join=code, joining=name)
            if what == "computer-join":         # a new code for one that has not joined, or lost it
                _command, _link, code = control.client_invite(name, u, both=True)
                return devices_page(request, join=code, joining=name)
            if what in ("computer-update", "computer-profile", "computer-restart", "computer-enforce"):     # an order for a person's computer's agent
                control.order(name, what.split("-", 1)[1], user=u)
                return went(request, "/devices", ordered_words(name, what.split("-", 1)[1]))
            if what == "remove":
                try:
                    warned = control.remove_device(name, u)
                except KiwiError as e:      # a master kept its place (it did not answer): Remove again, beside the words
                    if util.named(e, "vpn-place-kept"):
                        return devices_page(request, error=str(e), again=name)
                    raise
                return went(request, "/devices", "%s is off the VPN: its WireGuard config no longer connects.%s" % (name, " " + warned if warned else ""))
            if what == "through":               # what goes through its VPN, the other way round
                row = next((d for d in control.device_rows() if d["name"] == name), None)
                if row is None:
                    raise KiwiError("There is no device called %s." % name)
                config = control.set_device_split(name, not row["split"], u)
                through = "VPN traffic of %s is now: %s" % (name, "Full tunnel" if row["split"] else "Split tunnel")
                if wgconf.own_key(config or ""):    # its key is on the phone: no code to scan, no file without it
                    return devices_page(request, own=wgconf.OWN_KEY % name, through=through)
                return devices_page(request, config=config, shown=name, qr=markupsafe.Markup(control.qr_svg(config or "")),
                                    dns_domains=split_domains(), through=through)
            if what == "tunnel-choice":            # may its person change its tunnel (a controller's own phone)
                control.set_tunnel_choice(name, on == "on", u)
                return went(request, "/devices", "%s: %s" % (name, "its person may change its tunnel now." if on == "on"
                                                              else "only an admin changes its tunnel now."))
            config = control.add_device(name, group, u, split=split == "yes") if what == "add" else control.device_config(name)
        except KiwiError as e:
            return devices_page(request, error=str(e))
        if not config:
            return devices_page(request, error="There is no device called %s." % name)
        if wgconf.own_key(config):              # QR code and download: its key is on the phone, the config here has none
            return devices_page(request, own=wgconf.OWN_KEY % name)
        if what != "add":                       # (its keys are in it: whoever sees it is named, as over /api/devices/NAME)
            control.audit(u, "VPN configuration shown", device=name, address=address(request))
        if what == "download":          # the file itself, as a download: works in every browser, no script
            safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in name) or "device"
            return Response(config, media_type="text/plain; charset=utf-8", headers={
                "Content-Disposition": 'attachment; filename="%s.conf"' % safe, "Cache-Control": "no-store"})
        return devices_page(request, config=config, shown=name, qr=markupsafe.Markup(control.qr_svg(config)),
                            dns_domains=split_domains(), say=control.device_said(name) if what == "add" else "")

    def split_domains():
        """The names a split config's computer asks the network for: its domain and the linked networks'
        (NetworkManager's ipv4.dns-search, `~` = only these)."""
        info = control.fleet_info() or {}
        domains = ["~" + str(info.get("domain") or "home")] + \
            ["~" + str(n["domain"]) for n in (info.get("linked") or []) if n.get("domain")]
        return ",".join(dict.fromkeys(domains))

    # the same for a computer that manages the network (its key's token): the Android app adds the phone
    # it runs on, the desktop app a laptop; one function with the page (control.add_device / remove_device)
    @app.get("/api/devices")
    def api_devices(request: Request):
        """The phones and laptops on the VPN, and the groups a new one may go into. Names only."""
        if not bearer(request) and not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        info = control.fleet_info() or {}
        return {"devices": control.devices(), "groups": sorted(info.get("groups") or {}),
                "default_group": info.get("default_group") or "",
                # one-time places whose time is up that no master could take off yet: a problem until done
                "leftover": control.leftover_places(),
                # what the Devices page shows of each: its address, group, master and that master's site
                "rows": [{k: r.get(k) for k in DEVICE_FIELDS} for r in control.device_rows()]}

    @app.post("/api/devices")
    @in_a_thread
    async def api_device_add(request: Request):
        """{name, group, split, public_key} -> {name, config, qr, dns_search, split, may_split, masters}: the new device's WireGuard config
        (its private key inside: shown once to the one who asked, never logged), its QR code as SVG, and for a
        split config the NetworkManager line's domains. With `public_key`, the key the phone made itself
        (docs/design/phone-vpn.md): the masters take that, the config's PrivateKey line is empty for the phone
        to fill in, and there is no QR code (a config without its key is of no use to scan). A phone's own place, as its
        code named it (control.add_own_device): also for who is no admin, within the hour after the join's yes;
        asked again with the same key it answers the same. `split` is then what an admin said, unless the person may
        change it: the answer says which it is. `masters`: [{name, ready}] in the config's order (control.device_ready): it answers
        once each master that answers has the key on its running VPN server; one with ready false gets it later, so a phone keeps
        its one-time place until then. When a master was not reached, `said` names it and says why."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return JSONResponse({"error": "a JSON object: {name, group, split, public_key}"}, status_code=400)
        name = str(body.get("name") or "").strip().lower()
        split = body.get("split") is True
        key = body.get("public_key")
        if key is not None and not wgconf.is_public_key(key):
            return JSONResponse({"error": "public_key is the phone's WireGuard public key: 44 letters and digits ending in ="},
                                status_code=400)
        try:
            admin, group = allowed(request, "settings"), str(body.get("group") or "")
            made = await run_in_threadpool(control.add_own_device, who, name, group, split, key or "", admin)
            if made is None and not admin:
                raise Refused("settings", role(request))
            config = made["config"] if made else await run_in_threadpool(control.add_device, name, group, who, split=split,
                                                                         public_key=key or "")
            split = made["split"] if made else split
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409 if util.named(e, "device-exists", "exists already") else 400)
        if not config:
            return JSONResponse({"error": "the master made no config for %s" % name}, status_code=502)
        if key:             # a phone that joined with its one QR code: its one-time place goes two minutes from now
            control.phone_has_its_place(who)
        out = {"name": name, "config": config, "qr": "" if key else control.qr_svg(config),
               "dns_search": split_domains() if split else "", "split": split, "may_split": control.may_split(who, name),
               "masters": control.device_ready(name)}
        said = control.device_said(name)
        if said:
            out["said"] = said
        return JSONResponse(out, headers={"Cache-Control": "no-store"})

    @app.get("/api/add")
    def api_add_kinds(request: Request):
        """What Add a phone or computer offers (addone.py): {kinds, pc_ways, groups: [{name, says, admin, default}],
        default_group, vpn}. `says`: what the group may reach, in the Access rules page's words; `admin`: it opens the
        admin pages (only such a group may manage the network); `vpn`: the network has a VPN (a master). A way's `missing`:
        what the network lacks for it, in words, or "" (a managed desktop needs the Accounts app)."""
        if not bearer(request) and not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        info = control.fleet_info() or {}
        return {"kinds": [{"kind": k, "title": t, "text": x} for k, t, x in addone.KINDS],
                "pc_ways": [{"kind": k, "title": t, "text": x, "missing": addone.missing(k, info.get("hosts"))} for k, t, x in addone.PC_WAYS],
                "groups": control.group_choices(), "default_group": info.get("default_group") or "", "vpn": control.has_vpn()}

    @app.post("/api/add")
    @in_a_thread
    async def api_add(request: Request):
        """{kind, name, group, manage, traffic, vpn, tunnel_choice} -> what Add a phone or computer gives (control.add_one):
        kind phone + manage: {link, qr, until, vpn}: the one QR code for the Kiwi app (addone.phone_link);
        kind phone or vpn: {config, qr, dns_search} (its private key inside: shown once); kind desktop or managed:
        {join_code}; with manage on vpn or desktop also {invite, invite_qr}. `traffic`: everything (the default;
        a desktop's: network) or network, a managed desktop's tunnel, which its person may change with `tunnel_choice`. 409: the name is taken; 400: anything else, said."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None:
            return JSONResponse({"error": "a JSON object: {kind, name, group, manage, traffic}"}, status_code=400)
        try:
            made = await run_in_threadpool(control.add_one, str(body.get("kind") or ""), str(body.get("name") or ""),
                                           str(body.get("group") or ""), body.get("manage") is True,
                                           str(body.get("traffic") or "") or None, who, base_url(request),
                                           vpn=body.get("vpn") is not False, tunnel_choice=body.get("tunnel_choice") is True)
        except KiwiError as e:
            taken = util.named(e, "device-exists", "exists already") or util.named(e, "computer-exists", "manages the network already")
            return JSONResponse({"error": str(e)}, status_code=409 if taken else 400)
        out = dict(made)
        if made.get("link"):
            out["qr"] = control.qr_svg(made["link"])
            out["app_link"] = addone.app_link(made["link"])     # kiwi://…: opens the Kiwi app on the phone itself
        elif made.get("config"):
            out["qr"] = "" if wgconf.own_key(made["config"]) else control.qr_svg(made["config"])
            out["dns_search"] = split_domains() if made.get("split") else ""
        if made.get("invite"):
            out["invite_qr"] = control.qr_svg(made["invite"])
        if made.get("link") or made.get("invite"):          # GET /api/controllers/waiting names it: "this is your code"
            out["id"] = control.invite_id(made.get("link") or made.get("invite"))
        return JSONResponse(out, headers={"Cache-Control": "no-store"})

    # the computers that manage the network, as the Computers page lists them: names and the page's words, no keys
    CONTROLLER_WORDS = areasmod.CONTROLLER_WORDS     # (the page's words, the same in Kiwi Server)

    def controller_rows(me=None):
        kinds, persons, admin_here = control.controller_kinds(), control.controller_persons(), control.admin_here()
        logins = control.controller_logins()
        accounts, out = control.network_mode() == "accounts", set(control.cred_reset().wait.out) | control.join_logins.out      # (their keys go next)
        return [dict({"name": n, "words": "Control node" if accounts and n == "control" else areasmod.controller_words(n, kinds.get(n)), "kind": kinds.get(n) or "", "me": n == me,
                      "removable": n not in areasmod.NOT_REMOVED and n != me},
                     **({} if n in areasmod.NOT_REMOVED else {"person": persons.get(n) or ""}),
                     **({"can": logins[n]["can"], "at": logins[n]["at"]} if n in logins else {}),
                     # a shared one: whether an account named there has its own role in full ("Admin here")
                     **({"admin_here": n in admin_here} if persons.get(n) == control.SHARED else {}))
                for n, _key in control.controllers() if n not in out]

    def own_rows(who):
        """Of the rows those of the one who asks and of their other devices that they may remove (Control.theirs)."""
        kept = control._persons_kept()
        return [r for r in controller_rows(who) if r["me"] or control.theirs(who, r["name"], kept)]

    def links_shown(request, admins):
        """The first admin's password link is on this place for its day: into the audit log, once for each who saw it."""
        for p in (admins or {}).get("people") or []:
            if p.get("link"):
                request.state.secret_shown = True
                control.shown(user(request) or bearer(request), hashlib.sha256(p["link"].encode()).hexdigest(), "password link shown",
                              name=p["name"], address=address(request))

    @app.get("/api/controllers")
    def api_controllers(request: Request):
        """{controllers: [{name, words, me, removable}], rotation}: as the Computers page lists them, for the app's "A
        computer was lost or stolen". `me`: the computer asking. `rotation`: the page's replacement of the keys and the
        secrets (machines still waiting, when each was last done, the unlock rings): names and dates only. A controller whose person is no
        admin gets {controllers, own: true}: that person's devices, nothing else (may.OWN)."""
        who = bearer(request)
        if not who and not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        if not allowed(request, "controllers"):
            return {"controllers": own_rows(who), "own": True}
        rot = control.rotation()        # the page's `rot`: names, dates and what waits, no keys
        try:
            admins = control.admins()
            links_shown(request, admins)
        except (KiwiError, OSError) as e:
            admins = {"state": "down", "why": str(e)[:80]}
        return {"controllers": controller_rows(who), "admins": admins,
                "rotation": {"pending": list(rot.get("pending") or []), "last": rot.get("last"),
                             "seed_pending": list(rot.get("seed_pending") or []), "seed_last": rot.get("seed_last"),
                             "machine_pending": list(rot.get("machine_pending") or []), "machine_last": rot.get("machine_last"),
                             "seed_desktops": list(rot.get("seed_desktops") or []), "seed_left": list(rot.get("seed_left") or []),
                             "seed_off": list(rot.get("seed_off") or []),
                             "rings": [{"name": r.get("name"), "pending": list(r.get("pending") or []),
                                        "under_way": bool(r.get("under_way")), "last": r.get("last")}
                                       for r in rot.get("rings") or []],
                             # the CA and the masters' WireGuard keys (rotate-ca-vpn.md): steps, who they wait for, when
                             # the control node takes them by itself (names and times, no key)
                             "ca": rot.get("ca"), "wireguard": list(rot.get("wireguard") or [])}}

    @app.post("/api/controllers/{name}/person")
    async def api_controller_person(request: Request, name: str):
        """{person}: whose a controller is, for the audit log: an account's name, "*" (shared: the account that is logged in
        there, which it says with each request as X-Kiwi-Person), "-" (nobody: its own name) or "" (not set)."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        try:
            await run_in_threadpool(control.set_person, name.strip().lower(), (body or {}).get("person"), who, True)
        except util.NamedError as e:
            return JSONResponse({"error": str(e)}, status_code=409 if e.name == "first-person" else 404)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return {"controllers": controller_rows(who)}

    @app.post("/api/controllers/{name}/admin-here")
    async def api_controller_admin_here(request: Request, name: str):
        """{on: bool}: "Admin here" of a shared controller. On: the account it names has its own role in full; off (as it
        starts): operator at most. Never by the controller it is for (409)."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        name = name.strip().lower()
        if not isinstance(body, dict) or not isinstance(body.get("on"), bool):
            return JSONResponse({"error": "a JSON object: {on: true or false}"}, status_code=400)
        try:
            await run_in_threadpool(control.set_admin_here, name, body["on"], who, who)
        except util.NamedError as e:
            return JSONResponse({"error": str(e)}, status_code=409 if e.name == "not-itself" else 404)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return {"controllers": controller_rows(who)}

    @app.delete("/api/controllers/{name}")
    def api_controller_remove(request: Request, name: str):
        """Remove a computer, as the page's Remove: its key leaves the store, audited under the computer asking.
        Not the computer asking (409: a phone would lock itself out), not this node's own key nor the recovery key. A person who is no admin:
        their own other devices that joined by a login (may.OWN), and the answer names theirs only."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        name = name.strip().lower()
        if name not in dict(control.controllers()):
            return JSONResponse({"error": "there is no computer called %s" % name}, status_code=404)
        if name == who:
            return JSONResponse({"error": "that is the computer asking: remove it from another one"}, status_code=409)
        if name in storemod.OWN_WAYS:
            return JSONResponse({"error": "%s is %s: it is not removed here" % (name, CONTROLLER_WORDS[name])}, status_code=400)
        own = not allowed(request, "controllers")
        try:
            still = control.cred_reset().remove(name, who, own=own)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return dict({"removed": name, "controllers": own_rows(who) if own else controller_rows(who)}, **({"warning": still + "."} if still else {}))

    @app.get("/api/devices/{name}/seen")
    def api_device_seen(request: Request, name: str):
        """{name, seen, masters}: when a device last shook hands with each master's VPN server (seconds since the
        epoch; 0: not yet), for the live row "waiting for NAME on the VPN" on the last step of adding it."""
        if not bearer(request) and not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        got = control.device_seen(name.strip().lower())
        if got is None:
            return JSONResponse({"error": "there is no device called %s, or its master does not answer" % name}, status_code=404)
        return JSONResponse(got, headers={"Cache-Control": "no-store"})

    @app.get("/api/devices/{name}")
    def api_device(request: Request, name: str):
        """{name, config, split, sum, vpn_next, address, vpn_subnet, masters, vpn_dns, may_split}: a device's WireGuard config, for the Kiwi app
        that carries the phone's VPN; `sum` changes with the config, so a look tells whether it has to be taken again. The
        fields: docs/control-reference.md (wgconf.described, Control.device_vpn_next)."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        got = control.device_info(name.strip().lower())
        if got is None:
            return JSONResponse({"error": "there is no device called %s" % name}, status_code=404)
        try:                            # (Kiwi carries this device: a master's switch waits until it was told the new key)
            control.note_phone(got["name"], got.get("vpn_next"))
        except OSError:
            pass
        control.shown(who, got["sum"], "VPN configuration shown", device=got["name"], address=address(request))
        return JSONResponse(dict(got, may_split=control.may_split(who, got["name"])), headers={"Cache-Control": "no-store"})

    @app.put("/api/devices/{name}")
    @in_a_thread
    async def api_device_change(request: Request, name: str):
        """{split}, {groups} or {tunnel_choice}, or more of them -> what GET gives (api_device): `tunnel_choice`, the person of
        a phone that is a controller may change its tunnel (an admin's to say). `split`, only the network through the device's VPN
        (true) or everything (false), as the Devices page's Split tunnel… and Full tunnel…; `groups`, its VPN groups, as its
        VPN groups page: what they give is added up, [] is none; its address and config stay, and the masters take it with their next
        apply (both given: the groups first, then the split). A desktop with a place on the VPN is changed the same way."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            body = await request.json()
        except ValueError:
            body = None
        if isinstance(body, dict) and "group" in body:
            if "groups" in body or not isinstance(body["group"], str):
                return JSONResponse({"error": "Give one group or a list of groups."}, status_code=400)
            group = body.pop("group")
            body["groups"] = [] if group == "none" else [group]
        if not isinstance(body, dict) or not ({"split", "groups", "tunnel_choice"} & set(body)) \
                or ("tunnel_choice" in body and not isinstance(body["tunnel_choice"], bool)) \
                or ("split" in body and not isinstance(body["split"], bool)) \
                or ("groups" in body and not (isinstance(body["groups"], list) and all(isinstance(g, str) for g in body["groups"]))):
            return JSONResponse({"error": "a JSON object: {split: true or false}, {groups: [its VPN groups]} or {tunnel_choice: true or false}"},
                                status_code=400)
        name = name.strip().lower()
        if not allowed(request, "settings") and set(body) != {"split"}:     # (its own phone: the tunnel and nothing else)
            raise Refused("settings", role(request))
        try:
            if "tunnel_choice" in body:
                await run_in_threadpool(control.set_tunnel_choice, name, body["tunnel_choice"], who)
            if "groups" in body:
                await run_in_threadpool(control.set_device_groups, name, body["groups"], who)
            if "split" in body:
                await run_in_threadpool(control.set_device_split, name, body["split"], who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=404 if util.named(e, "no-such-device", "no device called") else 400)
        return JSONResponse(dict(control.device_info(name) or {"name": name}, may_split=control.may_split(who, name)),
                            headers={"Cache-Control": "no-store"})

    @app.delete("/api/devices/{name}")
    def api_device_remove(request: Request, name: str):
        """A device off the VPN (a lost phone): the master forgets its key at once. A phone takes off its own one-time place
        (NAME-join) without an admin's role, and one that is gone already is no error for it."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            if control.may_own(who, "DELETE", "/api/devices/{name}", name.strip().lower()):
                control.drop_own_join(who, name.strip().lower())
                return {"removed": name.strip().lower()}
            warned = control.remove_device(name.strip().lower(), who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=404 if util.named(e, "no-such-device", "no device called") else 400)
        return dict({"removed": name.strip().lower()}, **({"warning": warned} if warned else {}))

    class NetworkDownload(StreamingResponse):
        async def __call__(self, scope, receive, send):
            # Uvicorn can advertise ASGI 2.4 and silently discard writes after a disconnect.
            # Use Starlette's disconnect listener for this stream so a partial copy never counts.
            asgi = dict(scope.get("asgi", {}), spec_version="2.3")
            await super().__call__(dict(scope, asgi=asgi), receive, send)

    @app.get("/backups/network.tar")
    def network_copy(request: Request):
        """A copy of the network as it is now, as a download: made in memory, nothing kept here."""
        u = user(request)
        if not u:
            return login_page()
        try:
            name, data = control.network_copy(u)
        except KiwiError as e:
            ms, _st, _info = machines()
            return shared_backups(request, error="No network backup was made: %s" % e) if not classic(request) else page("backups.html", request, "/backups", machines=ms, error="No network backup was made: %s" % e)
        name = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)

        async def pieces():         # a download counts for Recovery once all of it went out: one that breaks off ends here
            for i in range(0, len(data), 65536):
                yield data[i:i + 65536]
            await run_in_threadpool(control.network_copy_sent, data)
        return NetworkDownload(pieces(), media_type="application/x-tar", headers={
            "Content-Disposition": 'attachment; filename="%s"' % name, "Cache-Control": "no-store",
            "Content-Length": str(len(data)), "X-Accel-Buffering": "no"})       # (nginx would take it all at once)

    @app.get("/backups")
    def backups(request: Request):
        if not user(request):
            return login_page()
        if not classic(request):
            return shared_backups(request)
        ms, _st, _info = machines()
        return page("backups.html", request, "/backups", live=True, machines=ms)

    @app.get("/hosts/{name}/server")
    def server_page(request: Request, name: str):
        """A rented machine at its provider (kiwiserver.ui.server_place): its server snapshots and its rescue system.
        A place: the page draws it, Kiwi reads it (a controller's token, Accept: application/json)."""
        if not user(request):
            return login_page()
        if not HOST.fullmatch(name):
            return RedirectResponse("/machines", status_code=303)
        try:
            server = control.vps_server(name)
        except (KiwiError, OSError) as e:
            server = {"error": str(e)}
        if "provider" in server and not providersmod.allows(server["provider"], "server"):
            return JSONResponse({"error": "No server snapshots or rescue system here."}, status_code=404) if wants_json(request) else RedirectResponse("/hosts/" + name, status_code=303)
        shown = None
        if request.query_params.get("show") == "rescue" and server.get("rescue_password") and not wants_json(request):
            need(request, "secrets")
            shown = control.rescue_password(name)
            if shown:
                control.audit(user(request), "rescue password shown", hosts=[name], address=address(request))
        answer = shared_place(request, "/machines", uimod.server_place(name, server, shown))
        if server.get("waiting") and not shown:
            answer.headers["Refresh"] = "3;url=?auto=1"
        return answer

    @app.get("/hosts/{name}/install-media")
    def install_media_page(request: Request, name: str):
        """A machine's install media (its ⋮, Install media; kiwiserver.ui.media_place): made here by a job (`build`),
        kept in memory, fetched from here (/hosts/NAME/media, in the audit log). Kiwi Server makes them on the computer."""
        if not user(request):
            return login_page()
        row = next((h for h in (control.fleet_info() or {}).get("hosts") or [] if h.get("name") == name), None)
        if not HOST.fullmatch(name) or row is None:
            return RedirectResponse("/machines", status_code=303)
        job = next((j["id"] for j in control.jobs(40) if j.get("action") == "build" and name in (j.get("hosts") or [])
                    and j.get("state") in ("waiting", "running")), "")
        media = control.media_state(name, building={name} if job else set())
        return shared_place(request, "/machines", uimod.media_place(name, media, disk=str(row.get("disk") or ""),
                                                                    target=str(row.get("target") or ""), job=job,
                                                                    builder=str(row.get("builder") or ""), kernel_build=row.get("kernel_build")))

    @app.get("/hosts/{name}/card")
    def card_page(request: Request, name: str, on: str = "", drive: str = ""):
        """Write card… beside a board's Download (backlog 542; kiwiserver.ui.card_place): the SD cards and USB drives of the
        network's machines, as they last reported them, and what becomes of each; with `on` and `drive`, one of them before
        it is written (card_drive_place). Kiwi Server lists this computer's own as well."""
        if not user(request):
            return login_page()
        row = next((h for h in (control.fleet_info() or {}).get("hosts") or [] if h.get("name") == name), None)
        if not HOST.fullmatch(name) or row is None or systems.get(row.get("target")).MEDIA != "board":
            return RedirectResponse("/machines", status_code=303)
        image, machines = control.card_drives(name)
        if image is None:
            return went(request, "/hosts/%s/install-media" % name, error="%s has no disk image ready: build it first." % name)
        if on or drive:
            d = next((x for x in machines.get(on) or [] if x["id"] == drive), None)
            if d is None:
                return went(request, "/hosts/%s/card" % name, error="%s is not in %s any more, as it last reported." % (drive or "That drive", on or "it"))
            return shared_place(request, "/machines", uimod.card_drive_place(name, on, d, image))
        return shared_place(request, "/machines", uimod.card_place(name, image, machines=machines))

    @app.post("/hosts/{name}/card")
    def card_write(request: Request, name: str, on: str = Form(""), drive: str = Form(""), seen: str = Form(""),
                   typed: str = Form(""), csrf: str = Form("")):
        """Write on card_drive_place: the job `card`, which looks at the drive in `on` again and writes it as it was shown."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        need_job(request, "card", drive)
        typed = typed.strip()
        try:
            if not re.fullmatch(r"[a-z0-9]{0,32}", typed):
                raise KiwiError("Type the drive's name as shown. Nothing was written")
            jid = control.start("card", [name, on.strip()], user=u, at=drive.strip(),
                                module="seen-%s" % seen.strip() + (",typed-%s" % typed if typed else ""))
        except KiwiError as e:
            back = "/hosts/%s/card?%s" % (name, urllib.parse.urlencode({"on": on, "drive": drive}))
            return went(request, back, error=e)
        return RedirectResponse("/jobs/" + jid, status_code=303)

    @app.get("/hosts/{name}/inspect")
    def inspect_page(request: Request, name: str, show: str = "status"):
        """What kiwi-server makes of a machine's settings (its ⋮, Inspect; kiwiserver.ui.inspect_place): Full status as
        this node knows it, its Compose file and its role script rendered now with every secret masked (masking.py).
        A file shown is in the audit log."""
        who = user(request)
        if not who:
            return login_page()
        if not HOST.fullmatch(name) or not is_machine(name):
            return RedirectResponse("/machines", status_code=303)
        show = show if show in uimod.INSPECT_VIEWS else "status"
        if show == "status":
            got = control.full_status(name)
            said = got if isinstance(got, dict) and "host" not in got else {"status": got}       # ({locked}, {error})
        else:
            said = control.inspect(name, compose=show == "stack")
            if "text" in said:
                what = "Compose file" if show == "stack" else "role script"
                control.audit(who, "%s shown, secrets masked" % what, hosts=[name], address=address(request))
                said = {"code": said["text"]}
        resp = shared_place(request, "/machines", uimod.inspect_place(name, show, said))
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/api/hosts/{name}/rescue-password")
    def rescue_password_api(request: Request, name: str):
        """A rented machine's rescue system's root password while it is on, for a controller to show once."""
        who = user(request) or bearer(request)
        if not who:
            return JSONResponse({"error": "log in first"}, status_code=401)
        if not HOST.fullmatch(name or ""):
            return JSONResponse({"error": "no such machine"}, status_code=404)
        pw = control.rescue_password(name)
        if not pw:
            return JSONResponse({"error": "%s is not in its rescue system" % name}, status_code=404)
        control.audit(who, "rescue password shown", hosts=[name], address=address(request))
        return JSONResponse({"place": None, "said": "", "here": "/hosts/%s/server" % name, "acts": {},
                             "shown_once": [{"title": "%s: rescue system's root password" % name,
                                             "text": "root@ its address, in its provider's rescue system", "code": pw}]},
                            headers={"Cache-Control": "no-store"})

    @app.get("/hosts/{name}/master")
    def master_page(request: Request, name: str):
        """A standby master's Use as master…: what changes and what comes after (kiwiserver.ui.master_place). Changes nothing."""
        if not user(request):
            return login_page()
        if not HOST.fullmatch(name):
            return RedirectResponse("/machines", status_code=303)
        try:
            rep = control.master_preview(name)
        except (KiwiError, OSError, subprocess.TimeoutExpired) as e:
            rep = {"error": "It took too long to answer." if isinstance(e, subprocess.TimeoutExpired) else str(e)}
        return shared_place(request, "/machines", uimod.master_place(name, rep, uimod.first_away(page_net()[0], name)))

    @app.post("/hosts/{name}/master")
    def master_use_do(request: Request, name: str, csrf: str = Form("")):
        """The standby master put in use beside its first master (control.master_in_use). Applies nothing. Not while the
        first master is away (ui.first_away)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        away = uimod.first_away(page_net()[0], name)
        if away:
            return went(request, "/hosts/" + name, error=uimod.away_words(away, name)[1])
        try:
            done = control.master_in_use(name, user=u)
        except (KiwiError, OSError) as e:
            return went(request, "/hosts/%s" % name if HOST.fullmatch(name) else "/machines", error=e)
        first = done.get("first") or "the first one"
        return went(request, "/hosts/" + name, "%s stays a master beside %s: apply %s next" % (name, first, first) if done.get("stays") else
                    "%s is a master beside %s now: apply it next" % (name, first))

    @app.get("/hosts/{name}/master/standby")
    def master_standby_page(request: Request, name: str):
        """The second master's Use as standby…: what changes and what comes after (kiwiserver.ui.standby_place). Changes nothing."""
        if not user(request):
            return login_page()
        if not HOST.fullmatch(name):
            return RedirectResponse("/machines", status_code=303)
        try:
            rep = control.standby_preview(name)
        except (KiwiError, OSError, subprocess.TimeoutExpired) as e:
            rep = {"error": "It took too long to answer." if isinstance(e, subprocess.TimeoutExpired) else str(e)}
        return shared_place(request, "/machines", uimod.standby_place(name, rep))

    @app.post("/hosts/{name}/master/standby")
    def master_standby_do(request: Request, name: str, csrf: str = Form("")):
        """The second master a standby master again (control.master_standby), as far as it can go now. Applies nothing."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            done = control.master_standby(name, u)
        except (KiwiError, OSError, subprocess.TimeoutExpired) as e:
            return went(request, "/hosts/%s" % name if HOST.fullmatch(name) else "/machines",
                        error="It took too long: try again." if isinstance(e, subprocess.TimeoutExpired) else e)
        return went(request, "/hosts/" + name, uimod.standby_done(done))

    @app.post("/hosts/{name}/master/places")
    def master_places_do(request: Request, name: str, csrf: str = Form("")):
        """Every machine, desktop and device without a VPN address on this master in use gets it (control.master_places)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            got = control.master_places(name, u)
        except (KiwiError, OSError, subprocess.TimeoutExpired) as e:
            return went(request, "/hosts/%s" % name if HOST.fullmatch(name) else "/machines",
                        error="It took too long: try again." if isinstance(e, subprocess.TimeoutExpired) else e)
        failed = got.get("failed") or []
        if failed:
            return went(request, "/hosts/" + name, error="No address on %s yet: %s (%s)" % (
                name, facts.listed([x["name"] for x in failed], 60), failed[0].get("error") or ""))
        return went(request, "/hosts/" + name, "%d have a VPN address on %s now: apply the nodes next" % (len(got.get("done") or []), name))

    @app.get("/hosts/{name}/boot-key")
    def boot_key_page(request: Request, name: str):
        """A boot system that shows a key not on record (kiwiserver.ui.boot_key_place): its fingerprint, Accept…"""
        if not user(request):
            return login_page()
        if not HOST.fullmatch(name):
            return RedirectResponse("/machines", status_code=303)
        try:
            seen = control.boot_key(name)
        except (KiwiError, OSError, subprocess.TimeoutExpired) as e:
            seen = {"error": "It took too long to answer." if isinstance(e, subprocess.TimeoutExpired) else str(e)}
        return shared_place(request, "/machines", uimod.boot_key_place(name, seen))

    @app.get("/hosts/{name}/new-address")
    def new_address_page(request: Request, name: str):
        """A machine that waits at boot and dials from an address its masters do not know (ui.new_address_place): Allow once."""
        if not user(request):
            return login_page()
        if not HOST.fullmatch(name):
            return RedirectResponse("/machines", status_code=303)
        try:
            got = control.new_addresses(name)
        except (KiwiError, OSError, subprocess.TimeoutExpired) as e:
            got = {"error": "It took too long to answer." if isinstance(e, subprocess.TimeoutExpired) else str(e)}
        return shared_place(request, "/machines", uimod.new_address_place(name, got))

    @app.get("/backups/{name}/to")
    def back_up_to(request: Request, name: str):
        """Back up to… (a machine's ⋮ in a network of many): kiwiserver.ui.backup_to_place."""
        if not user(request):
            return login_page()
        net = page_net()[0]
        if not any(m["name"] == name for m in net["machines"]):
            raise HTTPException(404)
        return shared_place(request, "/backups", lists(request, "/backups/%s/to" % name, uimod.backup_to_place(net, name)))

    @app.get("/backups/{name}")
    def snapshots(request: Request, name: str):
        if not user(request):
            return login_page()
        try:
            titles = {m["name"]: m.get("title") for m in (control.schema() or {}).get("modules") or []}
        except (KiwiError, OSError, ValueError):
            titles = {}
        try:
            return page("snapshots.html", request, "/backups", host=name, snaps=control.snapshots(name), titles=titles, local_time=uimod.local_time)
        except (KiwiError, OSError, subprocess.TimeoutExpired) as e:
            said = "Its backup servers took too long to answer." if isinstance(e, subprocess.TimeoutExpired) else str(e)
            return page("snapshots.html", request, "/backups", host=name, snaps=None, error=said)

    def link_uses(partners):
        """({name: what that network shares with this one, None: it did not say}, {name: the VPN groups whose rules name it})."""
        try:
            return {n: control.link_opened(n) for n in partners}, {n: control.link_groups(n) for n in partners}
        except (KiwiError, OSError):
            return {}, {}

    def federation_page(request, **kw):
        unread = ""
        try:
            partners, cas = control.federation(), control.partner_cas()
        except KiwiError as e:
            partners, cas, unread = {}, {}, str(e)
        if not classic(request):        # Linked networks from kiwiserver.ui: one form, its empty state says what to do
            apply = kw.get("apply") or (control.linked_apply(partners) if kw.get("saved") else ())     # (Saved: who takes it)
            place = uimod.linked_networks(partners, cas, unread, bool(kw.get("saved")),
                                          kw.get("said") or (), kw.get("signed"), apply, *link_uses(partners), kw.get("ended") or "")
            body = uihtml.draw(place["parts"], PageCtx(request, page_net()[0], {}, "/federation"))
            return page("ui.html", request, "/federation", adw=True, place=place, body=body, error=kw.get("card_error") or kw.get("error"))
        return page("federation.html", request, "/federation", partners=partners, cas=cas, **dict(kw, error=kw.get("error") or unread))

    def shared_access(request, a, unread="", **kw):
        """Access rules from kiwiserver.ui: one form for the groups, the onion services and a new group, one Save."""
        hidden = None
        if a:
            try:
                hidden = control.onion()
            except KiwiError:           # not shown, and so not touched by a save
                hidden = None
        from . import access as accessmod
        loose = accessmod.loose_devices(a)
        place = uimod.access(a, hidden, loose, unread, kw.get("saved") or "",
                             follows([h["name"] for h in (control.fleet_info() or {}).get("hosts") or [] if h.get("phase") == "applied"]))
        ok = ["emblem-ok-symbolic", "ok", ""]
        said = []
        if kw.get("key"):               # a client authorization key, shown this once
            k = kw["key"]
            said.append(uimod.group("", [uimod.row("%s opens http://%s in Tor Browser and types this client authorization key when it "
                                                   "asks:" % (k["client"], k["address"]), icon=ok, lines=0),
                                         uimod.row(k["line"], copy=True, lines=0, buttons=[uimod.button("Copy", "copy:" + k["line"])])]))
        if kw.get("tor_saved"):
            said.append(uimod.group("", [uimod.row("Saved", "The machine gets it with the next Apply", icon=ok, lines=0,
                                                   buttons=[uimod.button("Update network", "update-all", "suggested")])]))
        place = lists(request, "/access", place)
        body = uihtml.draw(said + place["parts"], PageCtx(request, page_net()[0], {}, "/access"))
        resp = page("ui.html", request, "/access", adw=True, place=place, body=body, key=kw.get("key"),
                    error=kw.get("error"))
        if kw.get("key"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def access_page(request, **kw):
        try:
            a = control.access()
        except KiwiError as e:
            if not classic(request):
                return shared_access(request, None, str(e), **kw)
            return page("access.html", request, "/access", who=[], machines=[], loose=[], masters=[], error=str(e))
        if not classic(request):
            return shared_access(request, a, **kw)
        for w in a["who"]:          # what the ticks do not show: single ports, addresses, names of no machine
            w["extra"] = uimod.access_extra(w, a["machines"])
        from . import access as accessmod
        loose = accessmod.loose_devices(a)
        try:
            hidden = control.onion()
        except KiwiError:
            hidden = {}
        return page("access.html", request, "/access", who=a["who"], machines=a["machines"], loose=loose, hidden=hidden,
                    choices=uimod.ACCESS_CHOICES, block_info=uimod.BLOCK_INFO, port_info=uimod.PORT_INFO,
                    waits={n: uimod.groups_wait(d) for n, d in (a.get("devices") or {}).items() if d.get("waits")},
                    masters=a.get("masters") or [], **kw)

    @app.post("/onion")
    @in_a_thread
    async def onion_do(request: Request):
        form = dict(await request.form())
        u = posted(request, str(form.get("csrf", "")))
        if not u:
            return login_page()
        try:
            if form.get("new"):                         # its next address: the old one stops with the next apply
                what = str(form["new"])
                address = await run_in_threadpool(control.onion_new, what, user=u)
                return went(request, "/access?saved=1#tor", "Saved.", drawn=True, tor="%s, at its new address http://%s" % (what, address))
            if form.get("show"):                        # one person's key, shown once on the page
                what, _, client = str(form["show"]).partition(":")
                found = control.onion().get(what)
                if not found:
                    raise KiwiError("%s is no hidden service" % what)
                return access_page(request, key={"client": client, "address": found["address"],
                                                 "line": control.onion_key(what, client, user=u)})
            wanted, anyway = uimod.onion_wanted(control.access()["machines"], form)   # (anyway: not seen to work through Tor)
            done = await run_in_threadpool(control.save_onion, wanted, user=u, anyway=anyway)
        except KiwiError as e:
            return access_page(request, error=str(e))
        return went(request, "/access?saved=%d#tor" % bool(done), "Saved." if done else "Nothing was changed.", drawn=bool(done), tor=", ".join(done))

    @app.post("/api/onion")
    async def api_onion_do(request: Request):
        """{what, client, remove, anyway, new_address} -> {saved, address, clients, old}: one onion service
        (`what`: <service>.<machine>) changed as `kiwi-server onion` changes it, from what this network has: made, or
        one more authorized `client`; `remove` takes it away, or with `client` that client only; `new_address` gives it
        its next address (`old` stops answering with the next apply); `anyway` makes it although its pages were not
        seen to work through Tor. Its other clients stay as they are."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None or not isinstance(body.get("what"), str) or not isinstance(body.get("client") or "", str):
            return JSONResponse({"error": "a JSON object: {what, client, remove, anyway, new_address}"}, status_code=400)
        what, client = body["what"].strip(), (body.get("client") or "").strip()
        try:
            has = control.onion().get(what)
            clients = list((has or {}).get("clients") or [])
            if body.get("new_address") is True:
                if body.get("remove") or client:
                    raise KiwiError("new_address changes the address only: without remove or client")
                if not has:
                    raise KiwiError("%s is no onion service: it has no onion address to change" % what)
                address = await run_in_threadpool(control.onion_new, what, who)
                return {"saved": [what], "address": address, "clients": clients, "old": has.get("address", "")}
            if body.get("remove") is True:
                if not has:
                    raise KiwiError("%s is no onion service" % what)
                if client and client not in clients:
                    raise KiwiError("%s is not an authorized client of %s" % (client, what))
                wanted = [c for c in clients if c != client] if client else None
            else:
                wanted = clients + ([client] if client and client not in clients else [])
            done = await run_in_threadpool(control.save_onion, {what: wanted}, who, [what] if body.get("anyway") is True else [])
            now = control.onion().get(what) or {}
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return {"saved": done, "address": now.get("address", ""), "clients": now.get("clients") or [], "old": ""}

    @app.get("/access")
    def access(request: Request):
        if not user(request):
            return login_page()
        a = came(request)
        return access_page(request, saved=a.get("saved") or "", tor_saved=a.get("tor") or "")

    @app.post("/access")
    @in_a_thread
    async def access_do(request: Request):
        form = dict(await request.form())
        u = posted(request, str(form.get("csrf", "")))
        if not u:
            return login_page()
        try:
            a = control.access()
            changes = uimod.access_changes(a, form)     # (the same names on the page's both looks and in Kiwi Server)
            done = await run_in_threadpool(control.save_access, changes, new=str(form.get("new", "")).strip().lower(),
                                           new_lan=str(form.get("new_lan", "")).strip(),
                                           new_as=str(form.get("new_as", "nothing")), user=u)
            tor = []
            if form.get("tor"):         # the shared look's one form: its onion services too (shown only when read)
                wanted, anyway = uimod.onion_wanted(a["machines"], form)
                tor = await run_in_threadpool(control.save_onion, wanted, user=u, anyway=anyway)
        except KiwiError as e:
            return access_page(request, error=str(e))
        return went(request, "/access?saved=%d" % bool(done or tor), "Saved." if done or tor else "Nothing was changed.", drawn=bool(done or tor), saved=", ".join(done), tor=", ".join(tor))

    async def api_body(request):
        try:
            body = await request.json()
        except ValueError:
            return None
        return body if isinstance(body, dict) else None

    @app.get("/api/access")
    def api_access(request: Request):
        """Who may reach what, as the page shows it: {master, masters, who, machines} (`access --porcelain`).
        `masters`: the masters in use, the network's first first; a group's `exit` is the one of them its
        Internet goes through ("": the first)."""
        if not bearer(request) and not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            return control.access()
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409)

    @app.post("/api/access")
    async def api_access_do(request: Request):
        """{who: {name: {reach, peers, internet, admin, exit, subnet, block}}, new, new_as, new_lan, devices} -> {saved: [names]}. What a
        name leaves out stays as it is; `block`: what a VPN group refuses, in the words of `reach` and internet, peers, admin;
        `devices`: {name: [its VPN groups]}, [] for none; `reach` is a list (machines, services like cloud.papaya,
        ports like papaya:22, "apps", "all"); `exit`: with two masters in use, the one a group's Internet
        goes through; `subnet`: a LAN group's subnet on site; `new` makes a group starting with `new_as` (nothing, apps,
        all), or with its own rules when `who` names it too (what it reaches, the switches named: `access --new`); with
        `new_lan` (a subnet on site) it is a group of the local network."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None or not isinstance(body.get("who") or {}, dict):
            return JSONResponse({"error": "a JSON object: {who: {name: {reach, peers, internet, admin}}, new, new_as}"},
                                status_code=400)
        try:
            from . import access as accessmod
            made = "" if body.get("new") is None else body["new"]
            if not isinstance(made, str):
                raise KiwiError(accessmod.name_problem(made))
            made = made.strip().lower()
            new_lan = str(body.get("new_lan") or "").strip()
            changes = accessmod.api_changes(control.access(), body.get("who") or {}, made, new_lan)
            devices = body.get("devices") or {}
            if not isinstance(devices, dict) or not all(isinstance(v, list) and all(isinstance(g, str) for g in v) for v in devices.values()):
                raise KiwiError("devices: {name: [its VPN groups]}")
            for name in devices:
                accessmod.check_device(name)
            done = await run_in_threadpool(control.save_access, changes, made, str(body.get("new_as") or "nothing"), who, new_lan,
                                           **({"devices": devices} if devices else {}))
        except KiwiError as e:
            return JSONResponse(dict({"error": str(e)}, **({"wrong": e.wrong} if getattr(e, "wrong", None) else {})),
                                status_code=400)
        out = {"saved": list(done or [])}
        blocks = {n: c["block"] for n, c in changes.items() if "block" in c}
        if blocks:
            out["blocks"] = blocks
        waits = (await run_in_threadpool(control.fleet_info) or {}).get("groups_wait") or {}
        if waits:
            out["groups_wait"] = waits
        return out

    @app.post("/api/masters")
    async def api_masters_do(request: Request):
        """{name, in_use: true, vpn_subnet} -> what `kiwi-server masters NAME --in-use --porcelain` says: the standby master
        `name` becomes a second master in use (docs/design/two-masters.md, backlog 60) with its own range for phones (`subnet`:
        `vpn_subnet`, else the next free /16) and its own VPN server keys at its next apply; `address` its VPN address,
        `places` the machines, desktops and devices with no place on it yet, `mesh` the nodes without the mesh app,
        `warnings` validate's about two masters ({machine, text}). The applies are jobs (POST /api/jobs).
        {name, standby: true} -> what `--standby` says: the second master in use a standby master again, as far as it can go now
        (`stage`); 409 while somebody would lose the VPN by it. {name, places: true} -> {done, failed: [{name, error}]}:
        every machine, desktop and device with no place on that master in use gets one (masters --places)."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None or not isinstance(body.get("name"), str) or not isinstance(body.get("vpn_subnet") or "", str):
            return JSONResponse({"error": "a JSON object: {name, in_use: true, vpn_subnet}"}, status_code=400)
        if body.get("places") is True:          # every machine, desktop and device onto it (masters --places)
            try:
                return await run_in_threadpool(control.master_places, body["name"].strip().lower(), who)
            except KiwiError as e:
                return JSONResponse({"error": str(e)}, status_code=400)
        if body.get("standby") is True:         # the way back (masters --standby)
            try:
                return await run_in_threadpool(control.master_standby, body["name"].strip().lower(), who)
            except subprocess.TimeoutExpired:
                return JSONResponse({"error": "it took too long: try again"}, status_code=504)
            except KiwiError as e:
                return JSONResponse({"error": str(e)}, status_code=409 if getattr(e, "name", None) == "master-carries" else 400)
        if body.get("in_use") is not True:
            return JSONResponse({"error": "in_use: true makes a standby master a second master in use, standby: true a standby "
                                          "master again; places: true gives everything a place on a master in use"}, status_code=400)
        away = await run_in_threadpool(lambda: uimod.first_away(page_net()[0], body["name"].strip().lower()))
        if away:            # (as on the page: its standby master carries the VPN with that one's keys)
            return JSONResponse({"error": uimod.away_words(away, body["name"].strip().lower())[1]}, status_code=409)
        try:
            return await run_in_threadpool(control.master_in_use, body["name"].strip().lower(),
                                           str(body.get("vpn_subnet") or "").strip(), who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)

    FED_KEYS = ("domain", "mesh", "share", "from", "exit", "internet")

    def fed_rows():
        """{name: {domain, mesh, share, from, exit, internet, ca, ca_mark, ca_why, ca_since, ca_changed, ended, end_ask}}: the linked
        networks as Linked networks shows them; its CA (PEM) only when this network's devices may import it, else why
        not; since when it is this one where it said so over the link; whether it has another one that nothing proves. `ended`: the day
        that network ended the link, "" while it has not; `end_ask`: the question before it ends here, [title, text, button]."""
        cas, partners = control.partner_cas(), control.federation()
        opened, groups = link_uses(partners)
        return {n: dict({k: e.get(k) for k in FED_KEYS}, ca=cas[n]["pem"], ca_mark=cas[n]["mark"], ca_why=cas[n]["why"],
                        ca_since=cas[n]["since"], ca_changed=cas[n]["other"], ended=str(e.get("ended") or ""),
                        end_ask=uimod.link_end_ask(n, e, opened.get(n), groups.get(n) or ()))
                for n, e in partners.items()}

    @app.get("/api/federation")
    def api_federation(request: Request):
        """The linked networks: {name: {domain, mesh, share, from, exit, internet, ca, ca_mark, ca_why}}. Linking a
        new one by its link file: POST /api/federation/invite and /api/federation/accept."""
        if not bearer(request) and not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            return fed_rows()
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409)

    @app.post("/api/federation")
    @in_a_thread
    async def api_federation_do(request: Request):
        """{name: {share, from, exit, internet}} -> {saved: true, apply}: what this network opens to a linked
        one, which of its people this network lets in, and whether it leaves to the Internet through it. Left out: as now.
        `apply`: the machines whose Apply brings it to them (the master, the machines something is shared of, those
        whose Apply waits: POST /api/jobs {action: apply, hosts}; the page's Apply beside Saved), [] else."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None:
            return JSONResponse({"error": "a JSON object: {name: {share, from, exit, internet}}"}, status_code=400)
        try:
            had = control.federation()
            changes = {}
            for name, c in body.items():
                if name not in had:
                    raise KiwiError("no linked network called %s" % name)
                if not isinstance(c, dict) or any(not isinstance(c.get(k, []), list) for k in ("share", "from")):
                    raise KiwiError("%s: {share: [...], from: [...], exit, internet}" % name)
                changes[name] = {"share": [str(x) for x in c["share"]] if "share" in c else had[name].get("share") or [],
                                 "from": [str(x) for x in c["from"]] if "from" in c else had[name].get("from") or [],
                                 "exit": (([str(x) for x in c["exit"]] or False) if isinstance(c["exit"], list) else c["exit"] is True)
                                         if "exit" in c else (had[name].get("exit") or False),
                                 "internet": (c["internet"] is True) if "internet" in c else bool(had[name].get("internet"))}
            await run_in_threadpool(control.save_federation, changes, who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        try:
            apply = control.linked_apply()
        except KiwiError:
            apply = []
        return {"saved": True, "apply": apply}

    # Link a new network, as Linked networks does it: this network's link file for the other one, theirs taken here
    # (control.federation_card and control.take_card, `link --invite` and `link --accept`)
    @app.post("/api/federation/invite")
    async def api_federation_invite(request: Request):
        """{} -> {card, qr, until}: this network's link file, as *Download link file* gives it. `card` is the text the
        other network's admin pastes under *Link a new network*; `qr` the same as a QR code (SVG), "" when it is too
        long for one (a link file that carries the network's CA certificate is); `until` is null: a link file holds
        nothing secret and does not run out. Nothing changes. 409: this network cannot be linked as it is (no master,
        the secret store closed), said."""
        if not bearer(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request) if (await request.body()).strip() else {}      # (no body: as {})
        if body is None:
            return JSONResponse({"error": "a JSON object: {}", "wrong": {}}, status_code=400)
        if body:            # the page's link file has no fields: the other network names this one by its own name
            wrong = {k: "There is no such field: a link file has none." for k in body}
            return JSONResponse({"error": next(iter(wrong.values())), "wrong": wrong}, status_code=400)
        try:
            card = await run_in_threadpool(control.federation_card)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409)
        return JSONResponse({"card": card, "qr": control.qr_svg(card), "until": None}, headers={"Cache-Control": "no-store"})

    def card_of(text):
        """(the network's name, the link file as read) of a pasted link file, or of the certificates a linked
        network sent back (`by`); ("", {}) for anything else: taking it says what is wrong."""
        import yaml
        try:
            raw = yaml.safe_load(text)
        except yaml.YAMLError:
            raw = None
        if not isinstance(raw, dict):
            return "", {}
        return str(raw.get("by") if raw.get("federation-signed") == 1 else raw.get("name") or ""), raw

    @app.post("/api/federation/accept")
    @in_a_thread
    async def api_federation_accept(request: Request):
        """{card, again} -> {network, domain, mesh, share, from, exit, internet, ca, ca_mark, ca_why, said, again, apply}:
        the other network's link file taken, as *Link network* under *Link a new network* takes it, audited under the
        controller. `network` is the name it is linked under here, the rest its row as GET /api/federation gives it
        (nothing is shared with it yet), `said` the page's lines about it, in words (control.link_said: no file, no
        command); `apply` the machines whose Apply brings the link to them (the master, when it waits for one: POST
        /api/jobs {action: apply, hosts}; the page's Apply beside the line that says so), [] else. A network linked
        already: 409 with `network`, unless `again` is true, which takes its link file again (its new address, link key or CA, as the
        page does). 409 too when another linked network has its VPN subnet. 400 {error, wrong: {card}}: not a link
        file, or one that is not taken, said. The certificates a linked network sends back are taken the same way.
        `signed`: {file, text} where this network signed the names its devices give the other network's machines (it
        has this network's domain: translated at the link), the file to send back, shown once; else null."""
        from . import federation as fedmod
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None:
            return JSONResponse({"error": "a JSON object: {card}", "wrong": {"card": "Paste the other network's link file."}},
                                status_code=400)
        wrong = {k: "There is no such field." for k in body if k not in ("card", "again")}
        text = body.get("card")
        if not isinstance(text, str) or not text.strip():
            wrong["card"] = "Paste the other network's link file: its whole text."
        if wrong:
            return JSONResponse({"error": next(iter(wrong.values())), "wrong": wrong}, status_code=400)
        name, raw = card_of(text)
        try:
            had = control.federation()
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409)
        signed = raw.get("federation-signed") == 1
        linked = None if signed or not name else fedmod.linked_as(had, name, raw)
        if linked and body.get("again") is not True:
            return JSONResponse({"error": "%s is a linked network already: taking its link file again brings in what "
                                          "changed in it." % linked, "network": linked}, status_code=409)
        clash = not linked and not signed and any(x.get("mesh") == raw.get("mesh") for x in had.values())
        try:
            said, back, apply = await run_in_threadpool(control.take_card, text, who)
        except KiwiError as e:
            return JSONResponse({"error": str(e), "wrong": {"card": str(e)}}, status_code=409 if clash else 400)
        try:
            network = name if signed else fedmod.linked_as(control.federation(), name, raw) or name
            rows = fed_rows()
        except KiwiError:           # taken; its row comes with GET /api/federation
            network, rows = name, {}
        return JSONResponse(dict(rows.get(network) or {}, network=network, said=said, again=bool(linked), apply=apply,
                                 signed={"file": back["file"], "text": back["text"]} if back else None),
                            headers={"Cache-Control": "no-store"})

    @app.post("/api/federation/end")
    async def api_federation_end(request: Request):
        """{name} -> {ended, apply}: the link with that network ends here, as *End link…* on Linked networks does it, also one that the
        other network never joined. `apply`: the machines whose Apply takes it off them, the master first (POST /api/jobs {action:
        apply, hosts}); with the master's the other network is told, if it is online. 404: no linked network of that name."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        name = body.get("name") if body else None
        if not isinstance(name, str) or set(body) != {"name"}:
            return JSONResponse({"error": "a JSON object: {name}"}, status_code=400)
        try:
            if name not in control.federation():
                return JSONResponse({"error": "no linked network called %s" % name}, status_code=404)
            apply = await run_in_threadpool(control.end_link, name, who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409)
        return {"ended": name, "apply": apply}

    @app.get("/federation/{name}/ca.pem")
    def federation_ca(request: Request, name: str):
        """A linked network's CA, for a device to import; only one that can sign its own names only."""
        if not user(request):
            return login_page()
        try:
            c = control.partner_cas().get(name)
        except KiwiError as e:
            return PlainTextResponse(str(e), status_code=409)
        if not c or not c["offered"]:
            return PlainTextResponse("not offered: %s" % (c["why"] if c else "no linked network called " + name), status_code=404)
        return Response(c["pem"], media_type="application/x-pem-file",
                        headers={"Content-Disposition": 'attachment; filename="kiwiCA-%s.pem"' % re.sub(r"[^a-z0-9-]", "", name)})

    @app.get("/federation")
    def federation(request: Request):
        if not user(request):
            return login_page()
        return federation_page(request, saved=request.query_params.get("saved") == "1")

    @app.get("/federation/card.yaml")
    def federation_card(request: Request):
        """This network's card, to give to a network someone else runs."""
        if not user(request):
            return login_page()
        try:
            text = control.federation_card()
        except KiwiError as e:
            return federation_page(request, card_error=str(e))
        return PlainTextResponse(text, headers={"Content-Disposition": 'attachment; filename="network.card.yaml"'})

    @app.post("/federation/card")
    def federation_take(request: Request, card: str = Form(""), csrf: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            said, back, apply = control.take_card(card, user=u)
        except KiwiError as e:
            return federation_page(request, card_error=str(e))
        return federation_page(request, said=said, signed=back, apply=apply)

    @app.post("/federation")
    @in_a_thread
    async def federation_do(request: Request):
        form = dict(await request.form())
        u = posted(request, str(form.get("csrf", "")))
        if not u:
            return login_page()
        try:
            changes = uimod.federation_changes(control.federation(), form)    # (the same names in Kiwi Server)
            await run_in_threadpool(control.save_federation, changes, u)
        except KiwiError as e:
            return federation_page(request, error=str(e))
        return went(request, "/federation?saved=1", "Saved.", drawn=True)

    @app.post("/federation/end")
    def federation_end(request: Request, name: str = Form(""), csrf: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            apply = control.end_link(name, u)
        except KiwiError as e:
            return federation_page(request, error=str(e))
        return federation_page(request, ended=name, apply=apply)

    @app.get("/help")
    def help_page(request: Request):
        if not user(request):
            return login_page()
        if not classic(request):
            return shared_place(request, "/help", uimod.help_place(VERSION, control.auto_state()))
        return page("help.html", request, "/help", auto=control.auto_state())

    @app.get("/recovery")
    def recovery(request: Request):
        """Recovery: could the network be brought back, and what to do (recovery.py)."""
        if not user(request):
            return login_page()
        try:
            rep, error = control.recovery(), None
        except (KiwiError, OSError) as e:
            rep, error = None, "The report could not be made: %s" % e
        if not classic(request):
            return shared_place(request, "/recovery", lists(request, "/recovery", uimod.recovery(rep, error or "")))
        return page("breaks.html", request, "/recovery", rep=rep, error=error)

    def try_page(request, status=200, **kw):
        r = shared_place(request, "/recovery", uimod.recovery_try(**kw))
        r.status_code = status
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.get("/recovery/try")
    def recovery_try_get(request: Request):
        """The Recovery plan's Try… (kiwiserver.ui.recovery_try): is the recovery key somebody kept this network's?"""
        return try_page(request) if user(request) else login_page()

    WRONG_KEY = "That is not this network's recovery key. After five wrong tries, wait ten minutes."

    @app.post("/recovery/try")
    def recovery_try_do(request: Request, recovery: str = Form(""), csrf: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            good = control.try_recovery(recovery, u, address(request))
        except storeopen.Damaged:
            raise
        except KiwiError as e:              # (not looked at, or it could not be checked: never "not this network's")
            return try_page(request, error=str(e))
        if good:
            return try_page(request, good=True)
        time.sleep(1)
        return try_page(request, error=WRONG_KEY)

    @app.post("/api/recovery/try")
    async def api_recovery_try(request: Request):
        """{recovery} -> {good: true}: is it this network's recovery key? Compared only; the day is kept for the Recovery
        plan. It goes into no log and no answer. 400: it is not, or five wrong tries in ten minutes."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None or not isinstance(body.get("recovery"), str):
            return JSONResponse({"error": "a JSON object: {recovery}"}, status_code=400)
        try:
            good = await run_in_threadpool(control.try_recovery, body["recovery"], who, address(request))
        except storeopen.Damaged:
            raise
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        if good:
            return {"good": True}
        await run_in_threadpool(time.sleep, 1)
        return JSONResponse({"error": WRONG_KEY}, status_code=400)

    @app.get("/compliance/incident")
    def incident_page(request: Request):
        if not user(request):
            return login_page()
        return shared_place(request, "/compliance", uimod.incident_place())

    @app.get("/compliance/incident.md")
    def incident_file(request: Request, since: str = "", until: str = "", lang: str = "de"):
        """The incident report as a file (incident.py): from `since` until `until` (empty: now)."""
        from . import incident
        who = user(request) or bearer(request)
        if not who:
            return JSONResponse({"error": "log in"}, status_code=401)
        start, end = incident.parse_time(since), incident.parse_time(until) if until.strip() else time.time()
        if start is None or end is None or start > end:
            return shared_place(request, "/compliance", uimod.incident_place(), error="From and until: like 2026-12-12 20:00.")
        name, text = control.incident_report(start, end, lang if lang in ("de", "en") else "de", user=who)
        return PlainTextResponse(text, media_type="text/markdown; charset=utf-8",
                                 headers={"Content-Disposition": 'attachment; filename="%s"' % name, "Cache-Control": "no-store"})

    @app.get("/compliance")
    def compliance_page(request: Request):
        """Compliance at a glance (conformity.py): each measure the rules ask for, checked against the network."""
        if not user(request):
            return login_page()
        try:
            got = control.compliance_checks()
        except (KiwiError, OSError) as e:
            got = {"error": "The checks could not be made: %s" % e}
        return shared_place(request, "/compliance", uimod.conformity(got, request.query_params.get("rule") or ""))

    @app.get("/unlock")
    def unlock_page(request: Request):
        """Who opens whom (docs/design/unlock.md): read only, from the fleet."""
        if not user(request):
            return login_page()
        from . import unlock as unlockmod
        try:
            machines, error = control.unlock_picture(), None
        except (KiwiError, OSError) as e:
            machines, error = [], "Disk unlock could not be worked out: %s" % e
        said = unlockmod.summary(machines) if machines else None
        if not classic(request):
            # (each with its last report: about when it went down, "Restarted 04:12")
            listed = page_net()[0]["machines"]
            waiting = {m["name"]: m.get("last_seen") or 0 for m in listed if m["locked"]}
            # (and the one just saved from its row: a setting of Disk unlock waits for Apply, unlock_set)
            pending = {m["name"] for m in listed if m.get("pending") or m["name"] == request.query_params.get("saved")}
            groups = [] if error else control.unlock_groups_shown()
            return shared_place(request, "/unlock", lists(request, "/unlock", uimod.nbde(None if error else machines, said, error or "", waiting, pending,
                                                                                         groups)))
        return page("unlock.html", request, "/unlock", machines=machines, error=error, said=said)

    @app.post("/unlock/pause")
    def unlock_pause(request: Request, on: str = Form(""), csrf: str = Form("")):
        """Pause automatic unlock, the whole network's switch (docs/design/unlock.md): a job of the control node."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            control.start("unlock-pause", [], user=u, at="on" if on else "off")
        except KiwiError as e:
            return went(request, "/unlock", error=e)
        return went(request, "/unlock", "Automatic unlock is paused." if on else "Automatic unlock is on again.")

    @app.post("/unlock/group")
    def unlock_group(request: Request, group: str = Form(""), hours: str = Form(""), csrf: str = Form("")):
        """A VPN group's PCs and laptops are Automatic for `hours` (0: until switched off), or no longer (off): backlog 460."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            if hours != "off" and not re.fullmatch(r"\d{1,2}", hours, re.A):
                raise KiwiError("For how many hours?")
            got = control.unlock_group(group, 0 if hours == "off" else int(hours), user=u, stop=hours == "off")
        except (KiwiError, OSError) as e:
            return went(request, "/unlock", error=e)
        if hours == "off":
            return went(request, "/unlock", "%s: stopped." % group)
        return went(request, "/unlock", "%s: %s." % (group, uimod.unlock_group_until(got)))

    @app.post("/api/unlock/group")
    async def api_unlock_group(request: Request):
        """{group, hours: 1 to 24, or 0 until it is switched off} or {group, stop: true} -> {group: the group as GET /api/unlock has it}:
        the PCs and laptops of a VPN group are Automatic for so long, or no longer. At once, no job."""
        who = user(request) or bearer(request)
        if not who:
            return JSONResponse({"error": "log in"}, status_code=401)
        body = await api_body(request)
        group, hours, stop = ((body or {}).get(k) for k in ("group", "hours", "stop"))
        if not isinstance(group, str) or not group or stop not in (None, True, False) or (hours is None) != (stop is True) \
                or not (hours is None or isinstance(hours, int) and not isinstance(hours, bool)):
            return JSONResponse({"error": "a JSON object: {group, hours: 1 to 24, or 0 until it is switched off} or {group, stop: true}"}, status_code=400)
        try:
            return {"group": await run_in_threadpool(control.unlock_group, group, hours or 0, who, stop is True)}
        except (KiwiError, OSError) as e:
            return JSONResponse({"error": str(e)}, status_code=409)

    @app.post("/unlock/at-boot")
    def unlock_at_boot(request: Request, at: str = Form(""), name: str = Form(""), group: str = Form(""), csrf: str = Form("")):
        """At boot of one machine or PC, of a VPN group's PCs and laptops (`group`), or the network's (neither): Automatic, Planned
        restarts or On demand. Nothing on a disk changes: its Tang servers are told at once."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            if at not in ("automatic", "planned", "on-demand"):
                raise KiwiError("At boot: Automatic, Planned restarts or On demand?")
            control.start("at-boot", [name] if name else [], user=u, at=at, module=group)
        except KiwiError as e:
            return went(request, "/unlock", error=e)
        from . import unlock as unlockmod
        return went(request, "/unlock", "%s: %s." % (name or group or "Every machine", next(lab for v, lab, _l in unlockmod.AT_BOOT if v == at)))

    @app.post("/unlock/set")
    def unlock_set(request: Request, name: str = Form(""), what: str = Form(""), value: str = Form(""), csrf: str = Form("")):
        """A setting of a machine's row of Disk unlock (unlockset.py): typed into its Settings form and saved as Save there
        does it (settings_change: form.changes, then `validate`), refused in words before anything is saved. It waits for
        Apply, as every setting does."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            groups = control.settings(name)["groups"]
            row = next((m for m in control.unlock_picture() if m.get("name") == name), {})
            unlocksetmod.check(row, what, value)
            typed = unlocksetmod.typed(groups, name, what, value)
        except KiwiError as e:
            return went(request, "/unlock", error="Not saved: %s" % e)
        done = settings_change(name, groups, typed, {}, u)
        if done["wrong"] or done["error"]:
            return went(request, "/unlock", error=done["error"] or "Not saved: %s" % next(iter(done["wrong"].values())))
        if not done["saved"]:
            return went(request, "/unlock", "Nothing was changed.")
        return went(request, "/unlock?saved=%s" % urllib.parse.quote(name), unlocksetmod.SAVED % name)

    @app.post("/unlock/all")
    def unlock_all(request: Request, hosts: str = Form(""), csrf: str = Form("")):
        """Unlock all: these waiting machines, in the order they need each other (cli.unlock_order)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            names = [n for n in hosts.split(",") if n]
            if not names:
                raise KiwiError("which machines?")
            error = hosts_error(names)
            if error:
                raise KiwiError(error)
            jid = control.start("unlock", names, user=u)
        except KiwiError as e:
            return went(request, "/unlock", error=e)
        return RedirectResponse("/jobs/" + jid, status_code=303)

    @app.get("/api/unlock")
    def api_unlock(request: Request):
        """The same rows for a controller (the Android app, the app on a computer)."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        try:
            # (for who may allow one, POST /api/jobs {action: "address-allow", hosts: [machine], at: address}: the machines
            # that dial a master from an address it does not know, as the last look had it)
            out = dict({"machines": control.unlock_picture(), "groups": control.unlock_groups_shown()}, **(control.dials_seen() if allowed(request, "controllers") else {}))
            who = bearer(request)
            if who:                     # a controller: how its unlock kit stands (docs/design/unlock-kit.md)
                out["kit"] = control.unlock_kit_state(who)
            return out
        except (KiwiError, OSError) as e:
            return JSONResponse({"error": str(e)}, status_code=409)

    @app.post("/api/unlock/done")
    async def api_unlock_done(request: Request):
        """{unlocks: [{machine, at, how, way}]} -> {taken, ignored}: what this controller did at boot systems while the control
        node did not hear it, for the audit log and the machine's history. at: seconds since 1970, when it happened; how:
        opened, refused (a password sent and not taken), other-key (the boot system's SSH key is another one, nothing sent);
        way: lan, or the master it went through. 50 at most. The same one twice is one entry; after a 200 nothing of it need be
        sent again (control.unlocks_told). Agreed with Kiwi's session, 20 Dec 2026."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        items = (body or {}).get("unlocks")
        if not isinstance(items, list):
            return JSONResponse({"error": "a JSON object: {unlocks: [{machine, at, how, way}]}"}, status_code=400)
        taken, ignored = await run_in_threadpool(control.unlocks_told, who, items)
        return {"taken": taken, "ignored": ignored}

    @app.get("/api/unlock/{name}/tunnel")
    def api_unlock_tunnel(name: str, request: Request):
        """{safe, why}: asked by a controller right before it sends this machine's LUKS password to its boot name, through a
        master. safe true: the masters say that its tunnel comes from its own place, or from the address allowed once. Else
        `why`, a sentence without an address, and nothing may be sent there. ?master=NAME: the master the controller's VPN goes
        through, asked alone; without it all have to answer. It asks them live, up to a minute. Logged in or a controller's
        token only: it says which machines there are, and each call asks the masters (the outside review of 25 Dec 2026, 6.1)."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        master = request.query_params.get("master") or ""
        if not HOST.fullmatch(name or "") or (master and not HOST.fullmatch(master)):
            return JSONResponse({"error": "not a machine's name"}, status_code=400)
        info = control.fleet_info()
        if info is not None and not {name, master or name} <= {h.get("name") for h in info.get("hosts") or []}:
            return JSONResponse({"error": "no such machine"}, status_code=404)
        try:
            return JSONResponse(control.tunnel_doubt(name, master), headers={"Cache-Control": "no-store"})
        except (KiwiError, OSError, ValueError, subprocess.TimeoutExpired) as e:
            return JSONResponse({"error": str(e)}, status_code=409)

    @app.get("/api/unlock/kit")
    def api_unlock_kit(request: Request):
        """The unlock kit for the controller that asks: {kit: an age file for its key, base64; sum}. Inside, as JSON:
        {made, sum, machines: [{name, addresses, port, host_key, password, ready, dropbear, pq, boot}]}: what its phone needs to send a
        waiting machine its LUKS password over SSH when this control node is the one that waits
        (docs/design/unlock-kit.md). A controller's token only; every fetch is in the audit log."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            blob, total = control.unlock_kit(who, address(request))
        except (KiwiError, OSError) as e:
            return JSONResponse({"error": str(e)}, status_code=409)
        return JSONResponse({"kit": base64.b64encode(blob).decode(), "sum": total}, headers={"Cache-Control": "no-store"})

    @app.post("/api/unlock/key")
    async def api_unlock_key(request: Request):
        """{public: "ssh-ed25519 AAAA…"}: the asking controller's own SSH key for the boot systems (the command `unlock`
        only). This node writes it into each boot system as soon as its machine answers, behind this answer ({job: ""}: there is none
        to wait for); `GET /api/unlock` says `ready` per machine. {public: null} takes it away."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        try:
            await run_in_threadpool(control.set_unlock_key, who, (body or {}).get("public"))
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return {"job": ""}

    @app.get("/activity")
    def activity(request: Request):
        if not user(request):
            return login_page()
        show = request.query_params.get("show", "all")
        show = show if show in dict(timeline.FILTERS) else "all"
        if not classic(request):
            net, _ms, _st, _info = page_net()
            log = control.audit_tail(200, ssh="beside", addresses=allowed(request, "controllers"))
            place = lists(request, "/activity", uimod.audit_log(timeline.merge(jobs=control.jobs(40), log=log), show))
            body = uihtml.draw(place["parts"], PageCtx(request, net, {}, "/activity"))
            return page("ui.html", request, "/activity", live=True, adw=True, place=place, body=body)
        show, days = audit_days(show, allowed(request, "controllers"))
        return page("activity.html", request, "/activity", live=True, days=days, show=show, show_filters=timeline.FILTERS,
                    badge=timeline.badge, clock=timeline.clock)

    @app.get("/audit")
    def audit():
        return RedirectResponse("/activity", status_code=303)

    # ---- computers (design/controllers.md) -------------------------------------------------
    def base_url(request):
        return "%s://%s" % (request.url.scheme, page_host(request.headers.get("host") or request.url.netloc))

    def controllers_page(request, **kw):
        if not classic(request) or control.network_mode() == "accounts":
            return shared_controllers(request, **kw)
        return page("controllers.html", request, "/controllers", ways=control.controllers(), kinds=control.controller_kinds(), rot=control.rotation(),
                    remove_device=control.admins().get("remove_device", {}) if control.account_login() else {},
                    ca=control.sshca(), keys_pq=control.store.exists() and control.store.pq(),
                    old_store=bool(control.store.old_files()), invites=control.invites_out(), **kw)

    # ---- the places said once in kiwiserver.ui (Kiwi Server is the reference, the owner, 8 Dec 2026): every place and
    # Kiwi Server's frame around every page, drawn from the same definition as Kiwi Server's. The page's own templates
    # stay for now: KIWI_UI=classic (or ?look=classic for one page) draws them.
    def classic(request):
        if wants_json(request):             # a controller draws the shared places, never the old pages
            return False
        if request is not None and request.query_params.get("look") in ("shared", "classic"):
            return request.query_params.get("look") == "classic"
        return os.environ.get("KIWI_UI") == "classic"

    def page_net(full=False):
        """What the shared places read, from the control node's state: the same fields as Kiwi Server's."""
        ms, st, info = machines()
        said = {h.get("host"): h for h in st.get("hosts") or []}
        locked = control.locked()
        changed = set(to_apply(ms, info))
        try:
            reinstalls = control.netboot_states() if not locked else {}      # (a reinstall over the network under way)
        except (KiwiError, OSError, ValueError):
            reinstalls = {}
        out = []
        raw = {h.get("name"): h for h in (info or {}).get("hosts") or []}
        windows = control.update_windows(info)
        ranges = machtable.mesh_of(machtable.masters_in_use(info))     # (two masters in use: a master's range for phones)
        for m in ms:
            if not m.get("role"):
                continue                    # a look at a machine the fleet file no longer names
            listed = {k: m.get(k) for k in LISTED}
            listed["netboot"] = reinstalls.get(m["name"])
            listed["places"] = m.get("places")          # (two masters in use: its VPN address on each)
            # (its settings the System fold says, as the listing has them: ui.system_settings)
            listed.update({k: (raw.get(m["name"]) or {}).get(k) for k in ("target", "disk", "updates", "timezone", "updates_why", "updates_overlap", "vpn_open")})
            x = uimod.machine(m["name"], listed, said.get(m["name"]), changed=changed, last_seen=m.get("seen") or 0, locked=locked)
            x["mesh"] = ranges.get(m["name"], "")
            x.update(windows.get(m["name"], {}))
            x["firmware"], x["page"], x["waiting"], x["moving"] = m.get("firmware"), m, bool(m.get("waiting")), m.get("moving")
            x["sites"] = {site: healthmod.label(site) for site in m.get("sites") or []}
            x["logins"] = logins_of(info, m["name"])
            out.append(x)
        others = {x["name"]: x for x in out}
        for x in out:                       # (its apps that a person may start on their warm standby while it does not answer)
            x["starts"] = partstandby.offers(x, others)
        net = {"machines": out, "info": info or {}, "locked": locked, "checked": st.get("time") or 0, "polling": control.looking,
               "store": {"kind": "age", "open": not locked}, "here": {}, "emergencies": control.emergencies() or [],
               "release": control.release_state(),
               "device_count": len(control.devices())}
        up = {m["name"] for m in ms if m["state"] in ("ok", "warn", "bad")}
        net["silent"] = [x for x in control.health().get("services") or [] if not x["ok"] and x["host"] in up]
        net["side"] = "page"
        net["asking"] = [m["name"] for m in ms if m.get("asking")]
        if full:
            net["controllers"] = controller_rows()
            net["sshca"] = control.sshca()
            net["keys"] = "hybrid" if control.store.exists() and control.store.pq() else "classic"
            net["invites"] = control.invites_out()
            net["old_store"] = bool(control.store.old_files())
            rot = control.rotation()        # (the machines a rotation still waits for: Controllers shows it only then)
            net["rotation_waits"] = sorted(set(rot["pending"]) | set(rot["seed_pending"]) | set(rot.get("machine_pending") or [])
                                           | {x.split()[0] for x in rot.get("seed_left") or []}
                                           | {n for r in rot["rings"] for n in r["pending"]})
            net["rotation_under_way"] = rotatemod.under_way_words(control.fleet_dir)
            net["admins"] = control.admins()
        return net, ms, st, info

    def tang_off_ask(ring):
        """What turning a Tang server off does, with the machines' names; "" when they cannot be read now."""
        try:
            asked = next((r["switch"].get("ask") for r in uimod.tang_rows(control.unlock_picture()) if r.get("mark") == ("tang", ring)), None)
        except (KiwiError, OSError, TypeError, KeyError):
            return "Turn it off? The machines it unlocks then wait for Unlock disk after a restart."
        return " ".join(asked[:2]) if asked else ""

    ACT_FILES = re.compile(r"/backups/network\.tar|/federation/card\.yaml|/federation/[^/?]+/ca\.pem|/(hosts|desktops)/[^/?]+/media"
                           r"|/compliance/incident\.md")

    def file_act(get, name, size, sha256, page=""):
        """A file a controller downloads: {download: the path to GET with its token, name, size (bytes, 0 where made
        on request), sha256 (hex, "" where not known)}. Install media take Range (a phone goes on where a download
        broke off). `page`: the same file for the page's
        login, as its href (the browser saves it as `name`)."""
        return dict({"download": get, "name": name, "size": int(size or 0), "sha256": sha256 or ""}, **({"href": page} if page else {}))

    def media_file_act(host):
        """media-file:NAME, a machine's install media or a board's disk image (Image ready, backlog 539): file_act, or None while
        there is none ready. Its sum as the build job's end took it (a place is never kept waiting for one; "" before)."""
        m = control.media_state(host) if HOST.fullmatch(host or "") else {}
        if m.get("state") != "ready":
            return None
        return file_act("/api/machines/%s/media" % host, m["file"], m["size"], m["sha256"], page="/hosts/%s/media" % host)

    def ca_file_act(link):
        """Devices' and Rotate keys' Download of the network's CA certificate (/api/client/ca, public): file_act, or None
        before there is a CA."""
        ca = control.client_ca()
        if not ca:
            return None
        return file_act("/api/client/ca?download=1", "kiwiCA.pem", len(ca), hashlib.sha256(ca).hexdigest(), page=link)

    def act_type(got):
        """A button's `type`, for a controller that draws it: `page` a place to show, `download` a file, `copy` text, `job` a form
        whose answer is a job, `form` one whose answer is a place to show (or a job: its Location says). `confirm` beside any
        of them is the question that comes first."""
        if not got:
            return got
        where = got.get("href") or got.get("get") or ""
        return dict(got, type="copy" if "copy" in got else ("job" if got["post"] in ("/run", "/run-many") else "form") if "post" in got
                    else "download" if "download" in got or ACT_FILES.fullmatch(where.partition("?")[0]) else "page")

    def other_filter(here, show):
        """The place `here` with another `show`, in place of the one it has."""
        bare = re.sub(r"(?<=[?&])show=[^&]*&?", "", here).rstrip("?&")
        return "%s%sshow=%s" % (bare, "&" if "?" in bare else "?", show)

    def page_act(net, here="/", who=None, listed=None):
        """What a `do` of kiwiserver.ui is on this page: {href}, or {post, fields, confirm}, or None (Kiwi Server's own, or
        what the role `who` may not do: that one is in .refused, with the word of may.MAY it takes)."""
        by = {m["name"]: m for m in net["machines"]}
        servers = {}

        def act(do, label=""):
            if not do:
                return None
            if do.startswith("https://"):
                return {"href": do}
            if do.startswith("/"):
                where, _q, query = do.partition("?")
                q = dict(x.partition("=")[::2] for x in query.split("&") if x)
                bits = where.strip("/").split("/")
                keep = "&".join("%s=%s" % (k, v) for k, v in q.items() if k in ("section", "only"))
                if bits[0] == "hosts" and len(bits) == 2 and q.get("tab") == "settings":
                    return {"href": "/hosts/%s/settings%s" % (bits[1], "?" + keep if keep else "")}
                if bits == ["settings"]:
                    if q.get("section") == "base:Documents" and os.environ.get("KIWI_UI") == "classic":
                        return {"href": "/settings#documents"}
                    return {"href": "/settings%s" % ("?" + keep if keep else "")}
                if where == "/api/client/ca":       # a file, not a place: Kiwi downloads it (type download)
                    return ca_file_act(do)
                if do in SLOT_DATA["documents"]:
                    from . import compliance
                    return file_act(do, compliance.archive_name(q["lang"]), 0, "", page=do)
                return {"href": do}
            verb, _c, rest = do.partition(":")
            if verb == "copy":
                return {"copy": rest}
            if verb == "download":          # a file shown once (a linked network's certificates): saved by the browser
                name, _c, text = rest.partition(":")
                return {"href": "data:application/yaml;charset=utf-8," + urllib.parse.quote(text), "download": name}
            if verb in ("settings-save", "settings-apply"):     # (one form, its two buttons: then= says which)
                return {"post": "/hosts/%s/settings" % rest if rest else "/settings"}
            host = rest.split(":")[-1] if rest else ""
            action = rest.partition(":")[0] if verb in ("machine", "run") else verb
            if action.startswith("vps-") or action == "rescue":
                at = (by.get(host) or {}).get("provider") or providersmod.DEFAULT
                if not providersmod.allows(at, action.removeprefix("vps-")):
                    return None
            # (XMPP's sign-up or the public accounts, on Accounts: what `accounts_act` calls them)
            kind = {"xmpp": "jabber-", "public": "public-"}.get(uimod.account_kind(rest)[0] or rest if verb in ("invite-make", "account-new")
                                                                else uimod.account_kind(rest)[0], "")
            last = {"last": "1"} if listed and listed == host and not kind else {}      # (its question here says: the last admin)
            run = lambda action, h=host, **more: {"post": "/run", "fields": dict({"action": action, "host": h}, **more)}  # noqa: E731
            if action in ("vps-restart", "vps-revert", "vps-rescue", "vps-snapshot"):
                # Every snapshot button on this page is about the same server.
                if host not in servers:
                    try:
                        servers[host] = (listed, listed) if listed else providersmod.named(control.fleet_path, host)
                    except (OSError, KiwiError):        # (the job says why)
                        servers[host] = "", ""
                server, key = servers[host]
                machine = "%s (%s)" % (host, server) if server else host
                fields = dict(action=action, host=host, confirmed=key)
                if action == "vps-snapshot":
                    ask = "Take a snapshot of %s?" % machine
                elif action == "vps-restart":
                    ask = "Restart %s at its hosting provider? It is switched off and on: what it was doing stops, as with a power cut." % machine
                elif action == "vps-revert":
                    fields["at"] = rest.rsplit(":", 1)[0]
                    ask = "Put %s back to %s? What it wrote since is gone." % (machine, fields["at"])
                else:
                    fields["at"] = rest.split(":")[0]
                    ask = ("Restart %s into the rescue system? Its services are away until it is off again." % machine
                           if fields["at"] == "on" else "Restart %s into its own system?" % machine)
                return {"post": "/run", "fields": fields, "confirm": ask}
            if verb == "run":
                return run(rest.split(":")[0])
            if verb == "backup-get":
                return {"post": "/api/machines/%s/backups/download" % rest, "fields": {}}
            if verb in ("backup-open", "backup-files", "backup-ls"):     # (openbackup.py: what is asked goes in the form, never in an address)
                machine, _c, q = rest.partition(":")
                if verb == "backup-files":          # backup-files:APP:MACHINE, the app's files as its newest backup has them
                    machine, q = q, json.dumps({"app": machine})
                return {"post": "/api/machines/%s/backups/%s" % (machine, "open" if verb == "backup-open" else "ls"),
                        "fields": {"q": q or "{}"} if q or verb == "backup-open" else {}}
            if verb == "peer-remove":
                return run(verb, at=rest.partition(":")[0], peer_confirmed="")
            if verb == "rotate":            # Rotate keys' steps (kiwiserver.ui.rotate_job): /run as the page's buttons
                j = uimod.rotate_job(rest)
                return {"post": "/run", "fields": j["fields"]} if j else None
            if verb == "remove-erase":
                machine, _c, seen = rest.partition(":")
                return {"post": "/hosts/%s/remove" % machine, "fields": {"seen": seen}}
            if verb == "card-drive":        # card-drive:BOARD:MACHINE:BY-ID (a by-id name may hold ':'): the drive's own place
                board, machine, ident = (rest.split(":", 2) + ["", ""])[:3]
                return {"href": "/hosts/%s/card?%s" % (board, urllib.parse.urlencode({"on": machine, "drive": ident}))} if machine else None
            if verb == "card":              # card:BOARD:MACHINE:SEEN:BY-ID, written as shown (POST /hosts/BOARD/card: the job card)
                board, machine, seen, ident = (rest.split(":", 3) + ["", "", ""])[:4]
                return {"post": "/hosts/%s/card" % board, "fields": {"on": machine, "drive": ident, "seen": seen}} if machine else None
            if verb == "luks-new-save":
                return {"post": "/hosts/%s/luks-new" % host}
            if verb == "data-disk":         # data-disk:LINE:MACHINE, a filesystem not mounted: its line into Data disks (Disks)
                return {"post": "/hosts/%s/disks" % host, "fields": {"line": rest.rsplit(":", 1)[0]}}
            if verb == "disk-use":          # disk-use:WAY:MARK:DISK:MACHINE (DISK quoted): Use for data…'s form, the mark of what it showed
                way, mark, disk = (rest.split(":") + ["", "", ""])[:3]
                return {"post": "/hosts/%s/disks/use" % host, "fields": {"disk": urllib.parse.unquote(disk), "how": way, "mark": mark}}
            if verb == "machine":
                key = rest.split(":")[0]
                if key == "rebuild":
                    return {"href": "/hosts/%s#rebuild" % host}
                if key == "remove":         # two choices, one with its name typed: a place of its own
                    return {"href": "/hosts/%s/remove" % host}
                if key == "boot-key":       # a boot key not on record: its fingerprint, Accept… (a place of its own)
                    return {"href": "/hosts/%s/boot-key" % host}
                if key == "new-address":    # it dials from an address no master knows: Allow once (a place of its own)
                    return {"href": "/hosts/%s/new-address" % host}
                if key == "in-use":         # a standby master put in use: what changes first (a place of its own)
                    return {"href": "/hosts/%s/master" % host}
                if key == "standby":        # the way back, the same way
                    return {"href": "/hosts/%s/master/standby" % host}
                if key == "vps-server":     # its server snapshots and rescue system: a place of their own
                    return {"href": "/hosts/%s/server" % host}
                if key == "luks":           # shown on its page once, in the audit log
                    return {"href": ("/hosts/%s?show=luks" if host in by else "/desktops/%s?show=luks") % host}
                if key == "luks-new":       # one of a person's own, or a generated one: a form, so a page of its own
                    return {"href": "/hosts/%s/luks-new" % host}
                if key == "netboot":        # (the model's question, with its switch: restart=1)
                    return {"post": "/hosts/%s/netboot" % host}
                if key == "media":          # Kiwi Server's submenus: a place of their own each, with their entries
                    return {"href": "/hosts/%s/install-media" % host}
                if key == "inspect":
                    return {"href": "/hosts/%s/inspect" % host}
                m = (by.get(host) or {}).get("page") or {}
                if key == "reboot-self":
                    return dict(run("reboot", at="self"), confirm=power_ask(dict(m, name=host), "restart", True), verb="Reboot")
                ask = {"reboot": power_ask(dict(m, name=host), "restart"), "poweroff": power_ask(dict(m, name=host), "off"),
                       "apply": "Apply %s again? Apps that changed restart for a moment." % host,
                       "update": "Update %s? Its OS and apps to the newest; apps restart for a moment, and it reboots "
                                 "where an update needs it." % host}.get(key)
                return dict(run(key), confirm=ask) if ask else run(key)
            if verb == "boot-key-accept":   # boot-key-accept:SHA256:…:MACHINE, asked first
                fp = rest.rsplit(":", 1)[0]
                return {"post": "/run", "fields": {"action": "boot-key-accept", "host": host, "at": fp},
                        "confirm": "Accept this key for %s? Unlock disk then sends its disk's key to whoever answers there "
                                   "with it." % host}
            if verb == "address-allow":     # address-allow:ADDRESS:MACHINE, asked first
                at = rest.rsplit(":", 1)[0]
                return {"post": "/run", "fields": {"action": "address-allow", "host": host, "at": at},
                        "confirm": "Allow %s for %s?" % (at, host)}     # (its row's own question says the rest)
            if verb == "address-typed":     # one that its place does not list, out of its form (field `at`)
                return dict(run("address-allow"), confirm="Allow this address for %s? Its unlock tunnel only, 30 minutes at most." % host)
            if verb == "rescue" and HOST.fullmatch(rest or ""):    # its rescue password: shown on its place, logged
                return {"href": "/hosts/%s/server?show=rescue" % rest}
            if verb == "luks" and HOST.fullmatch(rest or ""):      # a machine's LUKS password: shown on its page, logged
                return {"href": "/hosts/%s?show=luks" % rest}
            if verb == "accounts":          # Accounts' pages of their own: New account, an invite code, erase someone
                return {"href": {"new": "/accounts/new", "invite": "/accounts/invite", "invite-xmpp": "/accounts/invite?xmpp=1",
                                 "new-public": "/accounts/new?public=1", "invite-public": "/accounts/invite?public=1",
                                 "erase": "/accounts/erase-deleted", "import": "/accounts/import", "scim": "/accounts/scim"}.get(rest, "/accounts")}
            if verb == "netboot-cancel":
                return {"post": "/hosts/%s/netboot/cancel" % host}
            if verb == "firmware":
                fw = (by.get(host) or {}).get("firmware")
                return dict(run("firmware", at=fw["only"]), confirm=fw.get("ask") or "") if fw else None
            if verb == "firmware-now":      # the same, and it reboots at once (D7: a shared row, Kiwi's too)
                fw = (by.get(host) or {}).get("firmware")
                return dict(run("firmware-now", at=fw["only"]), confirm=fw.get("ask_now") or "") if fw else None
            if verb == "set-here":          # one setting of a row, set in place (ui.SET_HERE): its Settings form's own path,
                got = uimod.set_here_parts(rest)    # and back to its System fold with what was done
                return {"post": "/hosts/%s/settings" % got[2], "fields": {"f:" + got[0]: got[1], "back": "details"}} if got else None
            if verb == "ai-load":           # its Model row: the model its form gives (field `at`), loaded and kept as ai.model
                return run("ai-load")
            if verb == "apply-at":          # over the IP address its form gives (field `at`)
                return dict(run("apply"), confirm="Apply %s over this IP address now? Apps that changed restart for a "
                                                  "moment." % host)
            def joins(what):                # NAME:FINGERPRINT, a device; NAME, an account
                name, _, fingerprint = rest.partition(":")
                return {"post": "/join-request/" + what, "fields": {"name": name, "fingerprint": fingerprint, "back": "/controllers" if here == "/controllers" else "/"}}

            def offboard(what):             # NAME:KEY, one line of an offboarding (ui.offboard_place)
                return {"post": "/accounts/offboard/%s/%s" % (rest.partition(":")[0], what), "fields": {"key": rest.partition(":")[2]}}
            table = {
                "check": ({"post": "/run", "fields": {"action": "status", "host": host}} if host
                          else {"post": "/refresh", "fields": {"back": here}}),
                "preview": run("plan"), "apply": dict(run("apply"), confirm="Apply to %s now? Apps that changed restart for a moment." % host),
                "mute": {"post": "/hosts/%s/quiet" % rest.split(":")[0], "fields": {"key": host}},
                "unmute": {"post": "/hosts/%s/unquiet" % rest.split(":")[0], "fields": {"key": host}},
                "ack": {"post": "/ack", "fields": {"key": rest}},
                "store": {"post": "/lock"} if not net.get("locked") else {"href": "/login"},
                "add-controller": {"post": "/controllers/invite"}, "invites": {"href": "/controllers?show=invites#invites"},
                "remove-controller": {"post": "/controllers/remove", "fields": {"name": rest}},
                "controller-person": {"href": "/controllers/%s/person" % rest},
                "controller-person-set": {"post": "/controllers/person", "fields": {"name": rest}},
                "controller-admin": {"post": "/controllers/admin-here", "fields": {"name": host, "on": rest.split(":")[0]}},
                "sshca-init": {"post": "/controllers/sshca-init"}, "update-all": {"post": "/run", "fields": {"action": "update"},
                                                                                   "confirm": "Update every machine now? A machine whose update needs it reboots."},
                "add-machine": {"post": addflow.ROUTES.get(rest.partition(":")[0]), "fields": dict(
                    [("way", host)] + ([("kind", rest.split(":")[1])] if rest.startswith("debian:") else []))},
                "add-device": {"post": addone.ROUTES.get(rest), "fields": {"back": "add", "managed": "yes" if rest == "managed" else ""}
                               if rest in ("desktop", "managed") else {}},
                "add": {"href": {"machine": "/machines/add", "desktop": "/add?kind=pc&way=desktop",
                                 "app": "/machines#add-app" if by else "/machines/add"}.get(rest, "/add")},
                "adopt": {"href": "/machines/add"},
                "backup-now": run("save") if host else {"post": "/run", "fields": {"action": "backup"}},
                "logins": {"href": "/hosts/%s?tab=services#logins" % host}, "move": {"href": "/hosts/%s?tab=backups#move" % host},
                "snapshots": {"href": "/backups/%s" % host}, "logout": {"post": "/logout"},
                "backup-file": {"href": "/backups/network.tar"}, "restore-all": run("restore"),
                "start-new": run("start-new"), "prune": run("prune"),
                "restore-app": run("restore", module=rest.split(":")[0]), "start-anyway": run("start-anyway", module=rest.split(":")[0]),
                "backup-to": {"post": "/run", "fields": {"action": "backup-to", "host": host, "module": rest.split(":")[0]}},
                "revoke-invite": {"post": "/controllers/withdraw", "fields": {"name": rest}}, "rekey": {"href": "/controllers/move"},
                "delete-old-store": {"post": "/controllers/delete-old"}, "lost": {"href": "/controllers/lost"}, "recovery-try": {"href": "/recovery/try"},
                "recovery-try-go": {"post": "/recovery/try"},
                # (reset-ask, reset-finish: a program that makes the recovery key itself, /api/credential-reset)
                "reset-stop": {"post": "/credential-reset/stop", "fields": {"by": rest.partition(":")[0], "at": rest.partition(":")[2]}},
                "reset-confirm": {"post": "/credential-reset/confirm", "fields": {"by": rest.partition(":")[0], "at": rest.partition(":")[2]}},
                **{"emergency-%s" % w: {"post": "/emergency-login/" + w, "fields": {"ident": rest}} for w in emergencylogin.ANSWERS},
                "join-allow": joins("allow"), "join-refuse": joins("refuse"), "join-not-me": joins("not-me"), "join-again": joins("again"),
                "reset-ask": None, "reset-finish": None, "page-password": {"post": "/controllers/password"},
                "rebuild": {"href": "/hosts/%s#rebuild" % host},
                "device-qr": {"post": "/devices/show", "fields": {"name": host}},
                "source-add": {"post": "/modules/add"}, "sources-check": {"href": "/modules?check=1"},
                "show": {"href": other_filter(here, rest)},
                "doctor": {"post": "/run", "fields": {"action": "doctor"}},
                "about": {"href": "/help#about"},
                "lock": {"post": "/lock", "confirm": "Close the secret store? Automation stops until the next login."},
                "source-update": {"post": "/modules/update", "fields": {"name": host}},
                "source-remove": {"post": "/modules/remove", "fields": {"name": host}},
                "device-choice": {"post": "/devices/tunnel-choice", "fields": {"name": host, "on": rest.split(":")[0]}},
                "device-tunnel": {"post": "/devices/through", "fields": {"name": host}},
                # its VPN group: a page of its own; its Move (a desktop's on its Settings, back there with what happened)
                "device-group": {"href": "/devices/%s/group" % host},
                "vpn-group": {"post": "/desktops/%s/group?tab=settings" % host} if here.startswith("/desktops/")
                else {"post": "/devices/%s/group" % host},
                "device-remove": {"post": "/devices/remove", "fields": {"name": host}},
                "desk-order": {"post": "/devices/computer-" + rest.split(":")[0], "fields": {"name": host}},
                "held-now": {"post": "/hosts/%s/now" % host}, "again": {"post": "/hosts/%s/again" % host},
                # the site it reports from into its settings (take-site:SITE:MACHINE): the settings form's own path
                "take-site": {"post": "/hosts/%s/settings" % host, "fields": {"f:network.site": rest.rpartition(":")[0]}},
                "desk-code": {"post": "/desktops/%s/join" % host} if here.startswith("/desktops/")
                else {"post": "/devices/computer-join", "fields": {"name": host}},
                "desk-remove": {"post": "/desktops/%s/remove" % host}, "move-gone": {"href": "/hosts/%s?tab=backups#move" % host},
                "desk-luks-new": run("rotate-luks"),
                "master-use": {"post": "/hosts/%s/master" % host}, "master-places": {"post": "/hosts/%s/master/places" % host},
                "standby-use": {"post": "/hosts/%s/master/standby" % host},
                "add-admin": {"href": "/controllers/admins"},
                "use-password": {"post": "/controllers/accounts", "fields": {"mode": "password"}},
                "admins-login": {"post": "/accounts/connect", "fields": {"name": os.environ.get("KIWI_CONTROL_HOST") or "", "note": "control-page"}},
                "controller-roles": {"post": "/controllers/roles", "fields": {"on": rest}},
                "password-emergency": {"post": "/controllers/password-mode", "fields": {"emergency_only": rest}},
                "spare-set": {"post": "/controllers/spare"}, "spare-gone": {"post": "/controllers/act-again"},
                "former-end": {"post": "/controllers/former-end", "fields": {"name": rest}},
                "spare-take": {"href": (control.spare_state().get("url") if verb == "spare-take" else "") or "/controllers"},
                "desk-save": {"post": "/desktops/%s/save" % host}, "desk-media": {"post": "/desktops/%s/media" % host},
                "desk-media-drop": {"post": "/desktops/%s/media-drop" % host},
                # a machine's install media (Install media): the file, fetched as its setup step does; removed from here
                "media-file": media_file_act(host) if verb == "media-file" else None,
                "media-drop": {"post": "/hosts/%s/media/drop" % host, "fields": {"back": "media"}},
                "move-plan": {"get": "/hosts/%s/move" % host},
                "switch": {"post": "/hosts/%s/switch" % host, "fields": {"part": rest.split(":")[0]}},
                "switch-gone": {"post": "/hosts/%s/switch" % host, "fields": {"part": rest.split(":")[0], "gone": "1"}},
                "container": {"post": "/run", "fields": {"action": "service", "host": host, "module": rest.split(":")[1] if ":" in rest else "",
                                                         "at": rest.split(":")[0]}},
                "updates-skip": {"post": "/updates/skip", "fields": {"machine": host, "on": "1" if rest.startswith("on:") else ""}},
                "unlock-pause": {"post": "/unlock/pause", "fields": {"on": "1" if rest == "on" else ""}},
                "at-boot": {"post": "/unlock/at-boot", "fields": {"at": rest.split(":")[0], "name": host if ":" in rest else ""}},
                "unlock-all": {"post": "/unlock/all", "fields": {"hosts": rest}},
                "unlock-group": {"post": "/unlock/group", "fields": {"hours": rest.partition(":")[0], "group": rest.partition(":")[2]}},
                "at-boot-group": {"post": "/unlock/at-boot", "fields": {"at": rest.partition(":")[0], "group": rest.partition(":")[2]}},
                # a machine's Tang servers, Required responses, Boot SSH … from its row (unlockset.py): its Settings tab's fields
                "unlock-set": {"post": "/unlock/set", "fields": dict(zip(("what", "value", "name"), unlocksetmod.parts(rest)))},
                "ring": dict({"post": "/run", "fields": {"action": "ring-" + rest.split(":")[0], "module": host}},
                             # (asked by the act too: Kiwi's switch knows no question of its own)
                             **({"confirm": tang_off_ask(host)} if rest.startswith("off:") else {})),
                "ticked": {"post": "/run-many", "fields": {"action": rest}},
                "tell-test": {"post": "/run", "fields": {"action": "tell-test"}}, "disks": {"href": "/hosts/%s/disks" % host},
                # Access rules, Linked networks: one form each; Accounts' buttons (accounts_do)
                "access-save": {"post": "/access"}, "federation-save": {"post": "/federation"},
                "onion-new": {"post": "/onion", "fields": {"new": rest}}, "onion-key": {"post": "/onion", "fields": {"show": rest}},
                "link-end": {"post": "/federation/end", "fields": {"name": host}},
                "apply-these": {"post": "/run-many", "fields": {"action": "apply", "host": host.split(",")}},
                "link": {"href": "/federation#link"}, "link-card": {"href": "/federation/card.yaml"}, "link-take": {"post": "/federation/card"},
                "partner-ca": {"href": "/federation/%s/ca.pem" % host},
                "signup-accept": {"post": "/accounts/%saccept" % kind, "fields": {"hint": host}},
                "signup-deny": {"post": "/accounts/%sdeny" % kind, "fields": {"hint": host}},
                "invite-revoke": {"post": "/accounts/%srevoke" % kind, "fields": {"hint": host}},
                "invite-make": {"post": "/accounts/%sinvite" % kind},
                "account-new": {"post": "/accounts/%screate" % kind}, "account-import": {"post": "/accounts/import"}, "account-link": {"post": "/accounts/%slink" % kind, "fields": {"name": host}},
                "account-disable": {"post": "/accounts/%sdisable" % kind, "fields": dict({"name": host}, **last)},
                "account-enable": {"post": "/accounts/%senable" % kind, "fields": {"name": host}},
                "scim-make": {"post": "/accounts/scim"}, "scim-drop": {"post": "/accounts/scim/drop"},
                "account-delete": {"post": "/accounts/%sdelete" % kind, "fields": dict({"name": host}, **last)},
                "account-offboard": {"href": "/accounts/offboard/%s" % host},
                "account-offboard-go": dict({"post": "/accounts/offboard/%s" % host}, **({"fields": last} if last else {})),
                "offboard-retry": offboard("retry"), "offboard-skip": offboard("skip"), "offboard-done": offboard("done"),
                "offboard-job": {"href": "/jobs/%s" % rest},
                "account-export": {"post": "/run", "fields": {"action": "export", "at": host}},
                "account-erase": {"post": "/accounts/erase/list", "fields": {"name": host} if host else {}},
                "account-group": dict({"post": "/accounts/" + rest.split(":")[0], "fields": dict({"name": host, "note": rest.split(":")[1] if ":" in rest else ""}, **last)},
                                      **({"confirm": "Make %s an admin? An admin of Forgejo, Nextcloud and Immich from the next login there." % host}
                                         if rest.startswith("admins:on:") else {})),
                "account-role": {"post": "/accounts/role", "fields": dict({"name": host, "note": rest.split(":")[0]}, **last)},
                "sso": {"post": "/accounts/connect", "fields": {"name": host, "note": rest.split(":")[0]}},
                "sso-public": {"post": "/accounts/public-connect", "fields": {"name": host, "note": rest.split(":")[0]}},
                "incident-make": {"get": "/compliance/incident.md"}}
            return table.get(verb)

        def allowed_act(do, *a, **kw):
            got = act_type(act(do, *a, **kw))
            word = lacks(who, "POST" if "post" in got else "GET", got.get("post") or got.get("href") or got.get("get"),
                         got.get("fields")) if got else ""
            if word:
                allowed_act.refused[do] = word
                return None
            return got
        allowed_act.refused = {}
        return allowed_act

    class PageCtx:
        def __init__(self, request, net, slots=None, here="/", listed=None):
            self.tok = markupsafe.Markup('<input type="hidden" name="csrf" value="%s">' % control.csrf(request.cookies.get(COOKIE)))
            self.act = page_act(net, here, role(request), listed)
            self.slots = slots or {}
            self.open_details = request.query_params.get("details") == "1"

        def slot(self, name, part):
            made = self.slots.get(name)
            return made(part) if made else ""

    def slot_group(part, inner):
        """A slot drawn by the page in a group's frame: its title and description as libadwaita's."""
        head = ('<div class="adw-gh"><div class="adw-gl"><h2 class="heading">%s</h2>%s</div></div>' % (
            markupsafe.escape(part.get("title") or ""), ('<p class="adw-desc dim">%s</p>' % markupsafe.escape(part["desc"]))
            if part.get("desc") else "")) if part.get("title") else ""
        return markupsafe.Markup('<section class="adw-group">%s%s</section>' % (head, inner))

    def lists(request, here, place):
        """The place with its long lists as they are looked at (uimod.long_lists): 50 rows, what is searched, what Show 50 more
        asked for. A controller gets every row, as before; with `lists=1` it gets what the page shows."""
        if wants_json(request) and not request.query_params.get("lists"):
            return place
        return uimod.long_lists(place, here, request.query_params if request.method == "GET" else None)

    map_orders = {}                         # {who looks: the order the sites' boxes had when they opened Overview}

    def map_order(request, ms):
        """The order of the network map's sites (picture.site_order): worked out anew when a person opens Overview; it stays at the
        page's own refresh (`auto`) and at a click in the map (`map`), so that no box moves under the pointer."""
        from . import picture as picmod
        who, stays = user(request), any(k in request.query_params for k in ("auto", "map"))
        first = next((m["name"] for m in ms if m["role"] == "master" and not m.get("standby_of")), "")      # (it stands above them)
        map_orders[who] = picmod.site_order([{"state": map_state(m), "site": m.get("site")} for m in ms if m["role"] and m["name"] != first
                                             and not (m["role"] == "master" and m.get("standby_of"))], map_orders.get(who, ()) if stays else ())
        return map_orders[who]

    def shared_home(request):
        net, ms, st, info = page_net()
        devs = control.devices()
        up = {m["name"] for m in ms if m["state"] in ("ok", "warn", "bad")}
        silent = [x for x in control.health().get("services") or [] if not x["ok"] and x["host"] in up]
        tok = markupsafe.Markup('<input type="hidden" name="csrf" value="%s">' % control.csrf(request.cookies.get(COOKIE)))
        changed = [n for n in to_apply(ms, info) if n != os.environ.get("KIWI_CONTROL_HOST")] \
            + [n for n in to_apply(ms, info) if n == os.environ.get("KIWI_CONTROL_HOST")]
        opened = request.query_params.get("map") or ""      # (the site whose box was opened)
        order = map_order(request, ms)
        wide = picture(ms, len(devs), 4, (info or {}).get("linked"), opened, order)
        narrow = picture(ms, len(devs), 1, (info or {}).get("linked"), opened, order)
        common = dict(machines=ms, tok=tok, gone=control.gone(), leftover=control.leftover_places(), silent=silent, now=time.time(),
                      emergencies=[], changed=changed, looking=control.looking, looked=st.get("time"), alone=alone(),
                      restored=restored_now(), persons_gone=control.persons_gone(),
                      roles_off=control.restored() is not None and control.has_accounts() and not control.roles_on())
        # (changes not applied yet: Home's own group now, for Kiwi too; not twice)
        slots = {"notices": lambda _p: markupsafe.Markup(env.get_template("notices.html").render(**dict(common, changed=[], shared_home=True))),
                 "next": lambda _p: markupsafe.Markup(env.get_template("steps.html").render(**common)),
                 "picture": lambda p: slot_group(p, '<div class="card pic" id="map"><div class="wide">%s</div><div class="narrow">%s</div></div>'
                                                 % (wide, narrow)) if wide else ""}
        place = uimod.home(dict(net, error=st.get("error"), reset=reset_state(request), unsaved=control.unsaved(),
                                mode=control.network_mode(), emergency_logins=emergency_seen(request), joining=joining(request)))
        place = lists(request, "/", place)
        body = uihtml.draw(place["parts"], PageCtx(request, net, slots, "/"))
        return page("ui.html", request, "/", live=True, adw=True, place=place, body=body)

    def shared_machines(request):
        """Machines from kiwiserver.ui (Kiwi Server's table): the same counts, filter, buttons, bar and rows."""
        net, _ms, st, _info = page_net()
        try:
            rows = control.clients()
        except (KiwiError, OSError, ValueError):
            rows = []
        net["desktops"] = machtable.desktops({r["name"]: {"kind": r.get("kind")} for r in rows}, {r["name"]: r for r in rows})
        try:
            net["titles"] = {m["name"]: m.get("title") or m["name"] for m in (control.schema() or {}).get("modules") or []}
        except (KiwiError, OSError, ValueError, KeyError):
            net["titles"] = {}
        place = lists(request, "/machines", uimod.machines(net, request.query_params.get("q") or ""))
        body = uihtml.draw(place["parts"], PageCtx(request, net, {}, "/machines"))
        return page("ui.html", request, "/machines", live=True, adw=True, place=place, body=body)

    def shared_services(request):
        """Services from kiwiserver.ui: Kiwi Server's groups by machine, with what the control node knows of each service
        (up or down, its 90 days, its availability and response time)."""
        net, _ms, _st, _info = page_net()
        net["health"], net["onion"] = services_known(net), onion_or_none() or {}
        place = lists(request, "/services", uimod.services(net, time.time()))
        body = uihtml.draw(place["parts"], PageCtx(request, net, {}, "/services"))
        return page("ui.html", request, "/services", live=True, adw=True, place=place, body=body)

    def services_known(net):
        """What the control node knows of each service (up or down, its 90 days, its availability and response time)."""
        state, now = control.health(), time.time()
        rows = {x["site"]: x for x in state.get("services") or []}
        known = {}
        for m in net["machines"]:
            for site in m["sites"]:
                bars, uptime = healthmod.history(state, site, now)
                known[site] = {"asked": site in rows, "down": (rows.get(site) or {}).get("ok") is False, "bars": bars, "uptime": uptime,
                               "ms": next((b["ms"] for b in reversed(bars) if b["ms"] is not None), None),
                               "since": (rows.get(site) or {}).get("since")}
        return known

    def onion_or_none():
        try:
            return control.onion()
        except KiwiError:               # the services are listed all the same
            return None

    def module_titles():
        try:
            return {m["name"]: m.get("title") or m["name"] for m in (control.schema() or {}).get("modules") or []}
        except (KiwiError, OSError, ValueError, KeyError):
            return {}

    def shared_backups(request, **kw):
        """Backups from kiwiserver.ui: the network backup, then each machine's, as Kiwi Server has them."""
        net, _ms, _st, _info = page_net()
        place = lists(request, "/backups", uimod.backups(net))
        body = uihtml.draw(place["parts"], PageCtx(request, net, {}, "/backups"))
        return page("ui.html", request, "/backups", live=True, adw=True, place=place, body=body, error=kw.get("error"))

    def shared_place(request, here, place, slots=None, **kw):
        """A place of kiwiserver.ui that needs nothing of the page's own but its frame (Recovery plan, Disk unlock …)."""
        net, _ms, _st, _info = page_net()
        ctx = PageCtx(request, net, slots or {}, here, place.get("confirmed"))
        body = uihtml.draw(place["parts"], ctx)
        return page("ui.html", request, here, adw=True, place=place, body=body, acts_html=place_menu(place, ctx), **kw)

    def place_menu(place, ctx, title="More"):
        """An area's ⋮ in the header bar, from its place's `menu` (docs/design/look.md: what is rare goes there)."""
        return markupsafe.Markup(uihtml.menu(place["menu"], ctx, title).replace(
            'class="pm adw-menu" data-menu="row"', 'class="pm flat" data-menu="area"', 1)) if place.get("menu") else ""

    def shared_devices(request, **kw):
        """Devices from kiwiserver.ui: Kiwi Server's groups as tables (devices on the VPN, desktops); what the page says
        after an action (a QR code, an enrolment code, an order) stays the page's own, above them."""
        net, _ms, _st, info = page_net()
        q = request.query_params.get("q") or "" if request.method == "GET" else ""
        try:
            clients = control.clients()
        except (KiwiError, OSError, ValueError):
            clients = []
        try:
            net["devices"] = control.device_rows()
        except DeviceError as e:
            net["devices"] = []
            kw.setdefault("error", str(e))
        net["desktops_seen"] = [{"name": c["name"], "kind": c.get("kind") or "", "report": c} for c in clients]
        place = lists(request, "/devices", uimod.devices(net, q))
        tok = markupsafe.Markup('<input type="hidden" name="csrf" value="%s">' % control.csrf(request.cookies.get(COOKIE)))
        warning = kw.pop("say", "")
        common = dict(kw, tok=tok, leftover=control.leftover_places(), alone=alone(), now=time.time())
        def said(_p):           # (its anchor alone is no message: nothing, and no gap above the tables)
            text = env.get_template("dev-said.html").render(**common)
            return markupsafe.Markup(text) if re.sub(r'<span id="add-computer"></span>|\s', "", text) else ""
        body = uihtml.draw(place["parts"], PageCtx(request, net, {"said": said}, "/devices"))
        new = ": scan its new QR code" if kw.get("config") else ""
        say = "%s%s." % (kw.get("through") or kw.get("moved"), new) if kw.get("through") or kw.get("moved") else \
            kw.get("own") or ("%s is ready to enrol." % kw["joining"] if kw.get("join") else
                              "The WireGuard config of %s is ready." % kw["shown"] if kw.get("config") else "")
        resp = page("ui.html", request, "/devices", adw=True, place=place, body=body, say=warning or say, caution=warning, error=kw.get("error"),
                    **{k: kw.get(k) for k in ("config", "shown", "qr", "join", "joining")})
        if kw.get("config") or kw.get("join"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def shared_controllers(request, **kw):
        net, _ms, _st, _info = page_net(full=True)
        links_shown(request, net.get("admins"))
        me = bearer(request)            # (Kiwi draws this place too: its phone is in with its own key, not the password)
        net["session"] = control.session(request.cookies.get(COOKIE)) or ""
        net["mode"] = control.network_mode()
        if me:
            net["viewer"] = me
            # what this Kiwi has a screen of its own for: words, separated by commas
            net["viewer_own"] = [w.strip() for w in request.headers.get("x-kiwi-own", "")[:500].split(",")]
            for c in net["controllers"]:
                c["me"] = c["name"] == me
        net["spare"], net["reset"], net["joining"] = control.spare_state(), reset_state(request), joining(request)
        place = lists(request, "/controllers", uimod.controllers(net))
        tok = markupsafe.Markup('<input type="hidden" name="csrf" value="%s">' % control.csrf(request.cookies.get(COOKIE)))
        common = dict(kw, tok=tok, ca=control.sshca(), old_store=bool(control.store.old_files()), invites=control.invites_out(),
                      show=request.query_params.get("show", ""))
        slots = {"sshca-sign": lambda p: slot_group(p, env.get_template("ctl-sign.html").render(**common))}
        body = uihtml.draw(place["parts"], PageCtx(request, net, slots, "/controllers"))
        say = ("The password is changed." if kw.get("changed") else
               "The controller invite works once, for 15 minutes." if kw.get("invite") else
               "The SSH key opens every machine for %d days." % kw["cert_days"] if kw.get("cert") else "")
        resp = page("ui.html", request, "/controllers", adw=True, place=place, body=body, say=say, error=kw.get("error"),
                    **{k: kw.get(k) for k in ("invite", "invite_qr", "cert")},
                    said=markupsafe.Markup(env.get_template("ctl-said.html").render(**common)))
        if kw.get("invite") or kw.get("cert"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.post("/api/controllers/password")
    async def api_password_mode(request: Request):
        """{emergency_only: bool}: the network password for emergencies only, or the daily login (Kiwi Server's Admins)."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            body = await request.json()
            await run_in_threadpool(control.set_password_emergency, bool((body or {}).get("emergency_only")), who)
        except (ValueError, KiwiError) as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return {"emergency_only": control.password_emergency()}

    @app.post("/controllers/password-mode")
    def password_mode(request: Request, emergency_only: str = Form(""), csrf: str = Form("")):
        """The network password for emergencies only, or the daily login (Controllers, Admins)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            control.set_password_emergency(emergency_only == "on", u)
        except KiwiError as e:
            return went(request, "/controllers", error=e)
        return went(request, "/controllers", "The network password is for emergencies only now." if emergency_only == "on"
                    else "The network password is a daily login now.")

    @app.post("/api/controllers/roles")
    async def api_controller_roles(request: Request):
        """{on: bool}: do roles count for the controllers (Controllers, Admins)? Off: every controller is an admin. They
        turn on with the first controller's person, and never off without this."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if not isinstance(body, dict) or not isinstance(body.get("on"), bool):
            return JSONResponse({"error": "a JSON object: {on: true or false}"}, status_code=400)
        try:
            await run_in_threadpool(control.set_roles, body["on"], who, True)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409 if util.error_name(e) == "first-person" else 400)
        return {"on": control.roles_on()}

    @app.post("/controllers/roles")
    def controller_roles(request: Request, on: str = Form(""), csrf: str = Form("")):
        """The controllers' roles on or off (Controllers, Admins)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            control.set_roles(on == "on", u, any(c for _w, c in asking(request)))
        except KiwiError as e:
            return went(request, "/controllers", error=e)
        return went(request, "/controllers", "Controller roles are on." if on == "on" else "Controller roles are off: every controller is an admin.")

    @app.post("/controllers/spare")
    def spare_set(request: Request, machine: str = Form(""), csrf: str = Form("")):
        """Which machine is the spare control node (Controllers, Spare control node)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            jid = control.set_spare(machine, u)
        except KiwiError as e:
            return controllers_page(request, error=str(e))
        if not jid:
            return went(request, "/controllers", "Nothing was changed.")
        return RedirectResponse("/jobs/" + jid, status_code=303)

    @app.post("/controllers/former-end")
    def former_end(request: Request, name: str = Form(""), csrf: str = Form("")):
        """A former name of this page ends (Controllers, Former address)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            control.end_former(name, u)
        except KiwiError as e:
            return controllers_page(request, error=str(e))
        return went(request, "/controllers", "%s ends with the control node's next apply." % name)

    @app.get("/api/control/former")
    def api_former(request: Request):
        """{former: [{name, desktops, controllers}]}: the names this page had before and is still served at, with who knows no other."""
        if not bearer(request) and not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        return {"former": control.former_names()}

    @app.post("/api/control/former")
    async def api_former_end(request: Request):
        """{remove: name}: it is served no more from the next apply on; GET's answer."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None or not isinstance(body.get("remove"), str):
            return JSONResponse({"error": "a JSON object: {remove}"}, status_code=400)
        try:
            await run_in_threadpool(control.end_former, body["remove"], who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return {"former": control.former_names()}

    @app.get("/api/charge")
    def api_charge(request: Request):
        """Public: {role, number, name, acts, unsent, url, version} of this machine (charge.py). Its spare asks before anything acts there
        again. `acts`: automatic jobs run here now. `url`: where the control node's page answers now: after a takeover the
        spare's address, and the control page's own once the masters' DNS servers lead there (Control.page_url). Another
        machine took over and this one's last jobs still end: the spare's answer already, and `ending` says what it still
        is, for the one that took over, which acts by itself only once this one stopped (charge.ask)."""
        charge, over = control.charge.now(), control.charge.over
        mine = {"role": charge["role"], "number": charge["number"], "name": charge["name"]}
        said = dict(mine, acts=not control.charge.holds(), unsent=[], version=VERSION)
        if over is None:
            return chargemod.with_url(said, control.page_url())
        if charge["role"] == chargemod.ACTING:
            said.update(role=chargemod.SPARE, number=over[0], name=over[1], ending=mine)
        return chargemod.with_url(said, chargemod.other(control.pages(), request.headers.get("host")))

    @app.post("/controllers/act-again")
    def act_again(request: Request, csrf: str = Form("")):
        """This is the control node, although another one took over or nobody confirms it (Control.act_again)."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        if not control.act_again(u):
            return went(request, "/controllers", "Nothing was changed: this is the control node.")
        return went(request, "/controllers", "This is the control node again.")

    @app.post("/api/charge/again")
    def api_act_again(request: Request):
        """The same for a controller: {again: true|false}."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        return {"again": control.act_again(who)}

    @app.get("/api/spare")
    def api_spare(request: Request):
        """The spare control node: {spare: false, machine, url, sent, words, why, choices}. The spare's own page answers
        at the same path with {spare: true, …}: where a controller asks when this page does not answer."""
        if not bearer(request) and not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        return control.spare_state()

    @app.post("/api/spare")
    @in_a_thread
    async def api_spare_set(request: Request):
        """{machine}: the spare control node from now on, "" for none; GET's answer, with the job that applies it."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None or not isinstance(body.get("machine"), str):
            return JSONResponse({"error": "a JSON object: {machine}"}, status_code=400)
        try:
            jid = await run_in_threadpool(control.set_spare, body["machine"], who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return dict(control.spare_state(), job=jid)

    def account_session(request):
        who = control.session(request.cookies.get(COOKIE)) if not getattr(request.state, "lan_only", False) else None
        return who if who and who.startswith("account:") else ""

    def fresh_account_login(request):
        """Who signed in at the accounts within the last ten minutes: an open page alone changes nobody's way in."""
        return control.account_fresh(request.cookies.get(COOKIE)) if account_session(request) else ""

    def login_checks_data(request, typed=""):
        switch = control.admin_login
        who = account_session(request)
        mode = control.network_mode()
        if mode == "password" or control.locked():
            checks = switch.rows(who, typed, address(request), signed_in=bool(fresh_account_login(request)))
        else:
            checks = [switch.account(who, bool(fresh_account_login(request)))]
        data = {"mode": mode, "checks": checks, "missing": adminlogin.missing(checks)}
        if who:
            data["csrf"] = control.csrf(request.cookies[COOKIE])
        return data

    @app.get("/api/controllers/accounts")
    def api_admin_login(request: Request):
        if not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        return JSONResponse(login_checks_data(request), headers={"Cache-Control": "no-store"})

    @app.post("/api/controllers/accounts")
    @in_a_thread
    async def api_admin_switch(request: Request):
        if not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        request.state.secret_shown = True
        token = request.cookies.get(COOKIE)
        if not account_session(request) or not util.same_mark(control.csrf(token), request.headers.get("x-kiwi-csrf", "")):
            return JSONResponse(dict(login_checks_data(request), error="Use your own admin session."), status_code=403)
        body = await api_body(request)
        if not body or any(not isinstance(body.get(k, ""), str) for k in ("mode", "recovery", "password", "again")):
            return JSONResponse({"error": "Send the login choice as JSON."}, status_code=400)
        mode = body.get("mode")
        data = login_checks_data(request, body.get("recovery", "") if mode in ("accounts", "check") else "")
        if mode == "check":
            return data
        if mode == "accounts" and any(r["key"] == "recovery" and r["state"] != "ok" for r in data["checks"]):
            return JSONResponse(dict(data, error="Check the recovery key."), status_code=400)
        try:
            job = control.admin_login.start(mode, fresh_account_login(request), token, address(request),
                                            body.get("recovery", ""), body.get("password", ""), body.get("again", ""))
        except KiwiError as e:
            return JSONResponse(dict(data, error=str(e)), status_code=400)
        return JSONResponse(dict(data, job=job), status_code=202)

    @app.get("/controllers/accounts")
    def admin_login_page(request: Request, poll: bool = False, job: str = "", change: bool = False):
        if not user(request):
            return login_page()
        if job:
            meta = control.job(job)
            if not meta or meta["action"] != "admin-login":
                raise HTTPException(404)
            place = uimod.admin_login_job(meta)
            ctx = PageCtx(request, {"machines": []}, {"progress": lambda p: "<script>setTimeout(kiwiReload, 1500)</script>"})
            return page("ui.html", request, "/controllers", adw=True, place=place, body=uihtml.draw(place["parts"], ctx))
        switch = control.admin_login
        if not control.locked() and control.network_mode() == "accounts":
            if poll:
                return {"mode": "accounts"}
            place = uimod.password_place(switch.account(account_session(request), bool(fresh_account_login(request))), change, MIN_PASSWORD)
            body = uihtml.draw(place["parts"], PageCtx(request, {"machines": []}))
            return page("ui.html", request, "/controllers", adw=True, place=place, body=body)
        checks = switch.rows(account_session(request), signed_in=bool(fresh_account_login(request)))
        place = uimod.admin_login_place(checks)
        needed = adminlogin.missing(checks)
        ctx = PageCtx(request, {"machines": []}, here="/controllers/accounts")
        ctx.slots = {
            "sentence": lambda p: markupsafe.Markup("<p style='margin:0'>The secret store then opens only with an admin's device or the recovery key, "
                                                    "no longer with a password.</p>"),
            "recovery": lambda r: env.get_template("admin-key.html").render(row=r),
            "switch": lambda p: env.get_template("admin-switch.html").render(tok=ctx.tok, missing=needed)}
        request.state.secret_shown = True
        if poll:
            return dict(mode=control.network_mode(), missing=needed, html=uihtml.draw([uimod.login_checks(checks)], ctx))
        body = uihtml.draw(place["parts"], ctx)
        return page("ui.html", request, "/controllers", adw=True, place=place, body=body)

    @app.post("/controllers/accounts")
    def admin_login_do(request: Request, csrf: str = Form(""), mode: str = Form(""), recovery: str = Form(""),
                       password: str = Form(""), again: str = Form("")):
        who = posted(request, csrf)
        if not who:
            return login_page()
        if mode == "check" and not control.locked():
            r = JSONResponse(control.admin_login.key(recovery, who, address(request)))
            r.headers["Cache-Control"] = "no-store"
            return r
        if not getattr(request.state, "posted", False):
            raise HTTPException(403, "Use your own admin session.")
        try:
            job = control.admin_login.start(mode, fresh_account_login(request), request.cookies.get(COOKIE), address(request),
                                            recovery, password, again)
        except KiwiError as e:
            return went(request, "/controllers/accounts?change=1" if mode == "password" else "/controllers/accounts", error=str(e))
        return went(request, "/controllers/accounts?job=" + job, "Checking admin access.", drawn=True)

    @app.get("/controllers/admins")
    def admins_add(request: Request):
        """Add admin: the accounts that are no admin yet (ui.admins_add_place)."""
        if not user(request):
            return login_page()
        a = control.admins()
        return shared_place(request, "/controllers", uimod.admins_add_place(a.get("all") or []))

    @app.get("/controllers/{name}/person")
    def controller_person(request: Request, name: str):
        """Whose a controller is, a page of its own (ui.controller_person_place, Kiwi Server's too)."""
        if not user(request):
            return login_page()
        c = next((c for c in controller_rows() if c["name"] == name.strip().lower() and "person" in c), None)
        if c is None:
            return RedirectResponse("/controllers", status_code=303)
        return shared_place(request, "/controllers", uimod.controller_person_place(
            c["name"], c["person"], control.admins().get("all") or [], phone=c["kind"] == "phone", admin_here=c.get("admin_here"),
            mine=c["name"] in [w for w, by_key in asking(request) if by_key]))

    @app.get("/controllers/recovery")
    def recovery_get(request: Request):
        if not user(request):
            return login_page()
        return recovery_page(request)

    def recovery_page(request, **kw):
        resp = page("recovery-new.html", request, "/controllers", accounts=control.network_mode() == "accounts", **kw)
        resp.headers["Cache-Control"] = "no-store"          # it shows a recovery key: kept by no cache
        return resp

    def keys_move_page(request, **kw):
        kw.setdefault("plan", control.keys_move_plan())
        resp = page("keysmove.html", request, "/controllers", accounts=control.network_mode() == "accounts", **kw)
        resp.headers["Cache-Control"] = "no-store"          # it may show a recovery key: kept by no cache
        return resp

    def sources_found(check=False):
        """The fleet's module sources (without paths on this machine); with `check`, each repository
        asked for its newest version tag: (sources, news)."""
        found = [{k: v for k, v in x.items() if k != "path"} for x in ((control.fleet_info() or {}).get("module_sources")) or []]
        news = {}
        if check:                               # each repository asked for its newest version tag
            from . import sources as sourcesmod
            for x in found:
                if x.get("url"):
                    try:
                        got = sourcesmod.latest(x["url"])
                        news[x["name"]] = {"tag": got[0], "commit": got[1]} if got else {"tag": "", "commit": x.get("commit")}
                    except KiwiError as e:
                        news[x["name"]] = {"error": str(e)}
        return found, news

    def sources_change(what, url, name, ref, u):
        """Add, update or remove a module source, for the page and a controller: what it said.
        KiwiError says why not."""
        from . import sources as sourcesmod
        url, name, ref = url.strip().rstrip("/"), name.strip(), ref.strip()
        # nothing typed here may pass for an option of the command
        if (name and not sourcesmod.NAME.match(name)) or (ref and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,99}", ref)):
            raise KiwiError("A name is lowercase letters, digits and dashes; a version is a tag or a branch.")
        if what == "add":
            if not url.startswith("https://") or not sourcesmod.URL.match(url):
                raise KiwiError("The repository URL is the https address of a git repository.")
            args = ["add", url] + (["--name", name] if name else []) + (["--ref", ref] if ref else [])
        elif what in ("update", "remove") and name:
            args = [what, name] + (["--ref", ref] if ref and what == "update" else [])
        else:
            raise KiwiError("Which module source?")
        ok, said = control.sources_run(args, u)
        if not ok:
            raise KiwiError(said)
        if what in ("add", "update") and not util.told(said, said, "source-unchanged", " already"):
            said += "\nThe machines that use its modules take the change with their next apply (Overview: Not applied yet)."
        return said

    @app.get("/modules")
    def sources_page(request: Request, check: int = 0, said: str = "", error: str = ""):
        """The module sources of the fleet: which, at what version, their modules; add, update, remove."""
        if not user(request):
            return login_page()
        found, news = sources_found(bool(check))
        if not classic(request):
            got = [dict(x, newest=news.get(x["name"]) or {}) for x in found]
            return shared_place(request, "/modules", uimod.module_sources(got, bool(check), said), error=error)
        return page("sources.html", request, "/modules", sources=found, news=news, checked=bool(check), said=said, error=error)

    @app.post("/modules/{what}")
    def sources_do(request: Request, what: str, csrf: str = Form(""), url: str = Form(""), name: str = Form(""),
                   ref: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        try:
            return sources_page(request, said=sources_change(what, url, name, ref, u))
        except KiwiError as e:
            return sources_page(request, error=str(e))

    @app.get("/api/modules")
    def api_sources(request: Request, check: int = 0):
        """The module sources: {sources, news}; ?check=1 asks each repository for its newest tag."""
        if not bearer(request) and not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        found, news = sources_found(bool(check))
        return {"sources": found, "news": news}

    @app.post("/api/modules")
    async def api_sources_do(request: Request):
        """{op: add|update|remove, url, name, ref} -> {said}: a module source, as on the page."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None:
            return JSONResponse({"error": "a JSON object: {op, url, name, ref}"}, status_code=400)
        try:
            said = await run_in_threadpool(sources_change, str(body.get("op") or ""), str(body.get("url") or ""),
                                           str(body.get("name") or ""), str(body.get("ref") or ""), who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return {"said": said}

    @app.get("/controllers")
    def controllers(request: Request):
        if not user(request):
            return login_page()
        return controllers_page(request, removed=came(request).get("removed") or "")

    @app.post("/restored/publish")
    @in_a_thread
    async def restored_publish(request: Request, csrf: str = Form("")):
        """The restored network reaches the machines (Control.publish_restored): Home's banner's button, and the controllers that
        were not ticked there go first."""
        u = posted(request, csrf)
        if not u:
            return login_page()
        form = await request.form()
        gone = [str(n) for n in form.getlist("asked") if n not in form.getlist("keep")]
        try:
            published = await run_in_threadpool(control.publish_restored, u, gone)
        except KiwiError as e:
            return went(request, "/", error=str(e))
        if not published:
            return went(request, "/", error="Nothing waits: the machines have this network already.")
        return went(request, "/", "The restored network goes to the machines now.")

    @app.get("/controllers/lost")
    def controllers_lost(request: Request):
        """Rotate keys (a lost or stolen controller): the rotations and the network password, Kiwi Server's dialog
        as a page."""
        if not user(request):
            return login_page()
        mode = control.network_mode()
        if classic(request) and mode == "password":
            return page("ctl-lost.html", request, "/controllers", rot=control.rotation())
        net, _ms, _st, _info = page_net()
        place = uimod.rotate_keys(dict(net, mode=mode), control.rotation())
        body = uihtml.draw(place["parts"], PageCtx(request, net, {}, "/controllers/lost"))
        return page("ui.html", request, "/controllers", adw=True, place=place, body=body)

    @app.get("/find")
    def find(request: Request, q: str = "", at: str = ""):
        """Find (Ctrl+K): kiwiserver.ui.find over the shared index, as Kiwi Server's sidebar finds."""
        if not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        net, _ms, _st, _info = page_net()
        try:
            schema = {x["name"]: x for x in (control.schema() or {}).get("modules") or []}
        except (KiwiError, OSError, ValueError, KeyError):
            schema = {}
        net["titles"] = {n: x.get("title") or n for n, x in schema.items()}
        here = at if any(m["name"] == at for m in net["machines"]) else "defaults"
        settings = uimod.settings_index(formmod.BASE_GROUPS, schema, net, here)
        act = page_act(net, who=role(request))
        found = []
        for kind, title, where, do in uimod.find(uimod.find_index(net, settings), q[:80]):
            a = act(do, title)
            if a is not None:
                found.append(dict(a, kind=kind, title=title, where=where))
        return {"found": found}

    @app.get("/controllers/move")
    def keys_move(request: Request):
        """A classic store to combined keys: what happens, then the new recovery key, then the move."""
        if not user(request):
            return login_page()
        return keys_move_page(request)

    @app.post("/login/finish")
    def finish_login(request: Request, proof: str = Form("")):
        """The one-time proof doubles as the form's CSRF token. Never take the action or its fields from this POST."""
        action = confirmations.take(request.cookies.get(COOKIE), proof)
        if not action or getattr(request.state, "lan_only", False):
            raise HTTPException(403, freshlogin.EXPIRED)
        request.state.posted = True
        return change_key(request, action.what, action.user, None, action.typed, action)

    def change_key(request, what, user, password, typed, fresh=None):
        show = recovery_page if what == "recovery" else keys_move_page
        change = control.recovery_set if what == "recovery" else control.keys_move
        accounts = control.network_mode() == "accounts"
        try:
            if accounts and not fresh:
                return fresh_login(request, what, typed)
            return show(request, done=change(password, user, address(request), typed=typed, fresh=fresh))
        except KiwiError as e:
            # Never show another session's pending key on the way back.
            key = None if accounts or fresh else control.recovery_pending() if what == "recovery" else control.keys_pending_key()
            return show(request, error=str(e), key=key)

    @app.post("/controllers/{what}")
    def controllers_do(request: Request, what: str, name: str = Form(""), csrf: str = Form(""),
                       old: str = Form(""), new: str = Form(""), again: str = Form(""), key: str = Form(""),
                       days: int = Form(30), password: str = Form(""), typed: str = Form(""), person: str = Form(""),
                       on: str = Form("")):
        u = posted(request, csrf)
        if not u:
            return login_page()
        if what in ("recovery", "move"):
            return change_key(request, what, u, password, typed)
        if what in ("recovery-key", "move-key"):
            show = recovery_page if what == "recovery-key" else keys_move_page
            make = control.recovery_key if what == "recovery-key" else control.keys_move_key
            try:
                return show(request, key=make())
            except KiwiError as e:
                return show(request, error=str(e))
        if what == "delete-old":
            try:
                gone = control.keys_delete_old(u)
            except KiwiError as e:
                return went(request, "/controllers", error=e)
            return went(request, "/controllers", "The old secret store is deleted." if gone else "There is no old secret store any more.")
        try:
            if what == "invite":
                link = control.new_invite(base_url(request), u)
                return controllers_page(request, invite=link, invite_qr=markupsafe.Markup(control.qr_svg(link)))
            if what == "remove":
                if name == bearer(request):       # also when the page's login is sent beside the controller's token
                    return went(request, "/controllers", error="That is the computer asking: remove it from another one.", status=409)
                still = control.cred_reset().remove(name, u)
                return went(request, "/controllers", "%s is removed.%s" % (name, " %s." % still if still else ""), removed=name)
            if what == "person":
                control.set_person(name, person, u, any(c for _w, c in asking(request)))    # (Kiwi posts the page's form with its token: a controller then)
                whose = str(person or "").strip().lower()
                return went(request, "/controllers", "%s: %s" % (name, {
                    "": "no person is set.", control.SHARED: "shared, each login under its account.", control.NOBODY: "nobody's."}.get(
                        whose, "%s's from now on." % whose)))
            if what == "admin-here":    # a shared controller's switch (its Person place)
                name = name.strip().lower()
                control.set_admin_here(name, on == "on", u, next((w for w, c in asking(request) if c), None))
                return went(request, "/controllers/%s/person" % urllib.parse.quote(name, safe=""), "Admin here is %s." % ("on" if on == "on" else "off"))
            if what == "withdraw":      # an invite that is out: void now (a phone's one-time place goes with it)
                control.withdraw_invite(name, u)
                return went(request, "/controllers#invites", "The controller invite is withdrawn.")
            if what == "sshca-sign":
                cert = control.sshca_sign(key, days, u)
                return controllers_page(request, cert=cert, cert_days=max(1, min(days, 365)))
            if what == "password":
                if new != again:
                    raise KiwiError("the two new passwords are not the same")
                # (a controller may be called admin: its token gets no login of the page)
                page = emergencylogin.by_password(u) and not any(c for _w, c in asking(request))
                token = control.change_password(old, new, u, page=page)
                if not page:
                    return controllers_page(request, changed=True)
                # the logins made with the old password ended, this one too: a new one for who changed it, and the
                # page anew (its forms carry the login's mark)
                r = went(request, "/controllers", "The password is changed.", who=(control.session(token), ""))
                secure = request.url.scheme == "https"
                logged_in(r, token, secure)
                return r
        except KiwiError as e:
            return controllers_page(request, error=str(e))
        return went(request, "/controllers", error="Nothing was done: this page has no action of that name.")

    @app.get("/api/ca")
    def api_ca():
        """Public: the fleet CA's certificate, the store's id and its keys' kind, for a computer that joins."""
        pem = control.ca_pem()
        if not pem:
            return JSONResponse({"error": "no CA yet"}, status_code=404)
        return {"ca": pem, "store": control.store.store_id(), "pq": control.store.pq()}

    @app.post("/api/store/move")
    @app.post("/api/store/rekey")          # the word list of 8 Dec 2026; the old name stays
    async def api_store_move(request: Request):
        """{id, password, key, recovery, copy_key} -> {dropped}: the store to combined keys, asked by a computer
        that keeps its way with its new key (`key`, public). Of the new recovery key the node gets the public
        half and the copy key only. `id` (32 hex digits, the computer's) is noted first: however the answer
        gets lost, GET /api/store/move/<id> says how it ended. 409: busy, or asked before; nothing changed."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None:
            return JSONResponse({"error": "a JSON object: {id, password, key, recovery, copy_key}"}, status_code=400)
        move_id = str(body.get("id") or "")
        if move_id:
            try:
                await run_in_threadpool(control.keys_move_begin, move_id, who)
            except KiwiError as e:
                return JSONResponse({"error": str(e)}, status_code=409 if util.error_name(e) else 400)
        try:
            got = await run_in_threadpool(control.keys_move, str(body.get("password") or ""), who, address(request),
                                          recovery=str(body.get("recovery") or ""), copy_key=str(body.get("copy_key") or ""),
                                          stay={who: str(body.get("key") or "")}, move_id=move_id or None)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409 if util.error_name(e) else 400)     # busy, or locked
        return {"dropped": got["dropped"]}

    @app.post("/api/store/recovery")
    async def api_store_recovery(request: Request):
        """{password, recovery, copy_key} -> {changed: true}: a new recovery key in place of the old one, made and kept at the
        controller that asks: the node gets its public half and its copy key, and the network password. `both` beside an error: the new one is in
        place, and the old one is still needed for a part of the network's data."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None:
            return JSONResponse({"error": "a JSON object: {password, recovery, copy_key}"}, status_code=400)
        try:
            await run_in_threadpool(control.recovery_take, str(body.get("password") or ""), str(body.get("recovery") or ""),
                                    str(body.get("copy_key") or ""), who, address(request))
        except KiwiError as e:
            return JSONResponse(dict({"error": str(e)}, **({"both": True} if util.error_name(e) == "recovery-not-sent" else {})), status_code=400)
        return {"changed": True}

    # ---- the network password and the recovery key both lost (credreset.py; docs/design/controllers.md) -----------------
    def emergency_asker(request):
        """(who asks, the account whose word it is, an admin by an account or a controller?, the controller) for emergencylogin.seen_by. A shared controller's
        person is what somebody named there, and an emergency login's name what somebody typed: neither confirms anything."""
        who = asking(request)
        if not who:
            return None, "", False, ""
        name, controller = who[-1]
        person = control.controller_persons().get(name) or "" if controller else name[8:] if name.startswith("account:") else ""
        return name, "" if person in (control.SHARED, control.NOBODY) else person, \
            role(request) == "admin" and (controller or not emergencylogin.by_password(name)), name if controller else ""

    def emergency_seen(request):
        """The emergency logins nobody confirmed, as who asks sees them: an admin all of them, anybody else the ones in their name."""
        name, person, admin, controller = emergency_asker(request)
        if not name:
            return []
        return [r for r in control.emergency_logins.seen_by(person, admin, controller) if role(request) == "admin" or r["can"]]

    def emergency_answer(request, ident, what):
        name, person, admin, controller = emergency_asker(request)
        control.emergency_logins.answer(ident, what, name, person, admin, controller, address(request))

    @app.get("/api/emergency-logins")
    def api_emergency_logins(request: Request):
        """{logins: [{id, name, known, why, text, at, address, controller, state: open | not-me, can: [mine, not-mine, dismiss, name]}]}: the
        emergency logins nobody confirmed yet. The person it names may deny it and, as an admin, confirm it with their own account
        or controller. Another admin can dismiss it. The controller that opened the store without a name can add one."""
        if not asking(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        return JSONResponse({"logins": emergency_seen(request)}, headers={"Cache-Control": "no-store"})

    @app.post("/api/emergency-logins/{ident}/name")
    async def api_emergency_name(request: Request, ident: str):
        """{person}: whose the emergency login is that this controller made without a name, once -> the list (GET). 409 {error, reason}:
        person-missing, or login-named: it has one already, or is another controller's."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        try:
            await run_in_threadpool(control.emergency_logins.give_name, ident, str((body or {}).get("person") or ""), who, address(request))
        except KiwiError as e:
            return JSONResponse({"error": str(e), "reason": util.error_name(e) or ""}, status_code=409, headers={"Cache-Control": "no-store"})
        return await run_in_threadpool(api_emergency_logins, request)

    @app.post("/api/emergency-logins/{ident}/{what}")
    def api_emergency_answer(request: Request, ident: str, what: str):
        """mine (That was me), not-mine or dismiss -> the list (GET). 409 {error, reason}: `reason` login-confirmed: somebody did already;
        not-yours: only the person it names."""
        if not asking(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        if what not in emergencylogin.ANSWERS:
            return JSONResponse({"error": "mine, not-mine or dismiss"}, status_code=404)
        try:
            emergency_answer(request, ident, what)
        except KiwiError as e:
            return JSONResponse({"error": str(e), "reason": util.error_name(e) or ""}, status_code=409, headers={"Cache-Control": "no-store"})
        return api_emergency_logins(request)

    @app.post("/emergency-login/{what}")
    def page_emergency_answer(request: Request, what: str, ident: str = Form(""), csrf: str = Form("")):
        """That was me, Not me and Dismiss on the Overview."""
        if not posted(request, csrf):
            return login_page()
        try:
            if what not in emergencylogin.ANSWERS:
                raise KiwiError("Nothing was done.")
            emergency_answer(request, ident, what)
        except KiwiError as e:
            return went(request, "/", error=e)
        return went(request, "/", {"mine": "The emergency login is confirmed.", "not-mine": "Denied, the other admins are told.",
                                   "dismiss": "The emergency login is dismissed."}[what])

    def reset_state(request):
        """The credential reset as who asks sees it (CredentialReset.state); None: nobody is logged in."""
        who = asking(request)
        if not who:
            return None
        name, controller = who[-1]
        return control.cred_reset().state(name, controller, admin=role(request) == "admin")

    def reset_do(request, what, who, body=None):
        """One step of it. `who`: (its name, a controller?). KiwiError says why not."""
        name, controller = who
        reset, at = control.cred_reset(), address(request)
        if what in ("stop", "confirm"):         # the request that was shown, and no other that came in its place
            try:
                which = str(body["by"]), int(body["at"])
            except (KeyError, TypeError, ValueError):
                raise KiwiError("which request? Its by and at, as GET /api/credential-reset gives them")
        if what == "stop":
            if not controller and role(request) != "admin":
                raise KiwiError("stopping it takes a controller, or an admin's login")
            if not reset.stop(name, which, at):
                raise KiwiError("no credential reset is under way")
            return
        if not controller:
            raise KiwiError("a controller does this with its own key: Kiwi Server")
        if what == "ask":
            reset.ask(name, at, str((body or {}).get("key") or ""))
        elif what == "confirm":
            reset.confirm(name, which, at)
        elif what == "finish":
            reset.finish(name, *[str((body or {}).get(k) or "") for k in ("password", "recovery", "copy_key", "key")], address=at)
        else:
            raise KiwiError("a credential reset is asked, confirmed, stopped or finished")

    @app.get("/api/credential-reset")
    def api_reset(request: Request):
        """{state: none | waiting | ready, can: [ask, confirm, stop, finish], closed, hours, last; under way also by, person, at,
        left (seconds), confirmed, mine, begun}: what `can` names, who asks may do now. `begun`: both are new, and the disk
        failed in the last step. For every controller and login."""
        got = reset_state(request)
        if got is None:
            return JSONResponse({"error": "who?"}, status_code=401)
        return JSONResponse(got, headers={"Cache-Control": "no-store"})

    @app.post("/api/credential-reset")
    @app.post("/api/credential-reset/{what}")
    async def api_reset_do(request: Request, what: str = "ask"):
        """The network password and the recovery key are both lost. {key?} asks for new ones (an admin controller; 24 hours), confirm
        {by, at}: a second admin controller ends the wait, stop {by, at}: every controller, and an admin's login. `by`, `at`: the
        request that was shown (GET); 409 when it is another by now. finish {password, recovery, copy_key, key?}: by the controller
        that asked; `recovery` is the public half of the recovery key it made. `key`: its own secret key, only when the store is
        `closed`. -> the state (GET). 409: not now; with `begun`: both are new, and the disk failed in the last step."""
        who = asking(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None and what == "finish":
            return JSONResponse({"error": "a JSON object: {password, recovery, copy_key}"}, status_code=400)
        try:
            await run_in_threadpool(reset_do, request, what, who[-1], body)
        except KiwiError as e:
            more = {"reset-closed": {"closed": True}, "swap-begun": {"begun": True}}.get(util.error_name(e), {})
            return JSONResponse(dict({"error": str(e)}, **more), status_code=409)
        return JSONResponse(await run_in_threadpool(reset_state, request), headers={"Cache-Control": "no-store"})

    @app.post("/credential-reset/{what}")
    def page_reset_do(request: Request, what: str, by: str = Form(""), at: str = Form(""), csrf: str = Form("")):
        """Stop and Confirm. Asking and finishing take a program that makes the recovery key itself: the API."""
        if not posted(request, csrf):
            return login_page()
        said = {"stop": "The credential reset is stopped.", "confirm": "The credential reset is confirmed."}
        try:
            reset_do(request, what if what in said else "", asking(request)[-1], {"by": by, "at": at})
        except KiwiError as e:
            return went(request, "/", error=e)
        return went(request, "/", said[what])

    @app.get("/api/store/move/{move_id}")
    @app.get("/api/store/rekey/{move_id}")          # the word list of 8 Dec 2026; the old name stays
    def api_store_move_state(request: Request, move_id: str):
        """How a computer's move ended, by its id: {state: running, done, failed, cancelled}. Asked by that
        computer, with its token (made with its key of before or its new one)."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        got = control.keys_move_state(move_id, who=who)
        if got is None:
            return JSONResponse({"error": "unknown"}, status_code=404)
        return got

    @app.post("/api/store/move/{move_id}/cancel")
    @app.post("/api/store/rekey/{move_id}/cancel")          # the word list of 8 Dec 2026; the old name stays
    async def api_store_move_cancel(request: Request, move_id: str):
        """{key} -> the move's state: an id this node does not know is answered from the store (is `key`
        one of its keys?), else given up for good (kept on disk), so that a request that comes late
        changes nothing. Only the computer itself, with its token."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request) or {}
        try:
            got = await run_in_threadpool(control.keys_move_state, move_id, str(body.get("key") or ""), who)
        except KiwiError as e:                  # (not known now: the computer asks again)
            return JSONResponse({"error": str(e)}, status_code=503)
        if got is None:
            return JSONResponse({"error": "unknown"}, status_code=404)
        return got

    @app.get("/api/store")
    def api_store(request: Request):
        """{keys: classic or combined, old: [files], can, why, join_again}: the store's kind, the files from before
        a move to combined keys that this node still keeps, and what *Rekey to hybrid* would do (keys_move_plan, as
        the page's Rekey to hybrid shows it): `can` it be done here, `why` not, the controllers that `join_again`
        after it. The controller asking is not among them: it keeps its access with its new key (POST /api/store/move)."""
        who = bearer(request)
        if not (who or user(request)):
            return JSONResponse({"error": "who?"}, status_code=401)
        plan = control.keys_move_plan()
        return {"keys": plan["keys"], "old": plan["old"], "can": plan["can"], "why": plan["why"],
                "join_again": [n for n in plan["join_again"] if n != who]}

    @app.post("/api/store/lock")
    @app.post("/api/store/close")          # the word list's verb (the secret store: open, close)
    def api_store_lock(request: Request):
        """-> {closed: true}: *Close store*, as the page's button (POST /lock): after the running job,
        audited under the controller asking. Automation stops until the next login."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        control.lock_store(who)
        return {"closed": True}

    # ---- Controllers' forms as JSON (Kiwi): the page's own functions, checks and words ------------------------
    @app.post("/api/control/password")
    async def api_control_password(request: Request):
        """{old, new, again?} -> {changed: true}: the network password, as Controllers' *Change password*
        (control.change_password: the same checks and words; `again`, when given, must be `new`). Audited under the
        controller asking; neither password goes into a log, the audit log or an answer."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None or not all(isinstance(body.get(k, ""), str) for k in ("old", "new", "again")):
            return JSONResponse({"error": "a JSON object: {old, new}"}, status_code=400)
        new = body.get("new") or ""
        if "again" in body and body["again"] != new:
            return JSONResponse({"error": "the two new passwords are not the same"}, status_code=400)
        if control.locked():
            return JSONResponse({"error": "the secret store is closed: log in"}, status_code=409)
        try:
            await run_in_threadpool(control.change_password, body.get("old") or "", new, who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return {"changed": True}

    @app.post("/api/recover")
    async def api_recover(request: Request):
        """{recovery, new, again?} -> {changed: true, emergency?}: a forgotten network password, as /recover does it (its checks, its
        words, its five tries), for a controller. The store may be closed: the recovery key opens it. Whose the controllers
        are is in the store too, so no role is asked: the recovery key is what counts. Neither goes into a log or an answer.
        `emergency` as in POST /api/store/open: it is an emergency login too where Emergency only is on."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None or not all(isinstance(body.get(k, ""), str) for k in ("recovery", "new", "again")):
            return JSONResponse({"error": "a JSON object: {recovery, new}"}, status_code=400)
        new = body.get("new") or ""
        if "again" in body and body["again"].strip() != new.strip():
            return JSONResponse({"error": "the two new passwords are not the same"}, status_code=400)
        if len(new.strip()) < 12:           # (said before the key is tried: a short password costs no try)
            return JSONResponse({"error": "the password needs 12 characters at least"}, status_code=400)
        try:
            changed = await run_in_threadpool(control.reset_password, body.get("recovery") or "", new, address(request), who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        if not changed:
            await run_in_threadpool(time.sleep, 1)
            return JSONResponse({"error": "that is not this network's recovery key; after five wrong tries, wait ten minutes"}, status_code=400)
        row = None
        if control.password_emergency():
            row = await run_in_threadpool(control.controller_emergency, "recovery-key", who, address(request))
        await run_in_threadpool(control.look)
        return dict({"changed": True}, **emergency_said(row))

    @app.get("/api/sshca")
    def api_sshca(request: Request):
        """{made, fingerprint}: the network's SSH CA, as Controllers shows it (`made` false while the store is closed)."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "who?"}, status_code=401)
        return control.sshca()

    @app.post("/api/sshca/sign")
    async def api_sshca_sign(request: Request):
        """{public_key, days} -> {certificate, days}: Controllers' *Sign SSH key* (control.sshca_sign): a certificate
        that lets the SSH key in on every machine as the network's admin user for `days` days (1 to 365, the page's
        30 when left out), audited under the controller asking. 400: not one line of a public SSH key, or `days`
        outside the form's 1 to 365. 409: the store is closed."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        body = await api_body(request)
        if body is None:
            return JSONResponse({"error": "a JSON object: {public_key, days}"}, status_code=400)
        days = body.get("days", 30)
        if isinstance(days, str) and days.strip().isdigit():
            days = int(days)
        if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 365:     # the form's min and max
            return JSONResponse({"error": "days: a whole number from 1 to 365"}, status_code=400)
        if control.locked():
            return JSONResponse({"error": "the secret store is closed: log in"}, status_code=409)
        key = body.get("public_key", body.get("key"))       # `key`: the page's field
        try:
            cert = await run_in_threadpool(control.sshca_sign, key if isinstance(key, str) else "", days, who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        return JSONResponse({"certificate": cert, "days": days}, headers={"Cache-Control": "no-store"})

    @app.post("/api/store/delete-old")
    def api_store_delete_old(request: Request):
        """-> {deleted: [files]}: the store as it was before the move to combined keys, deleted on this node."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            return {"deleted": control.keys_delete_old(who)}
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409)

    async def join_asked(request, body):
        """POST /api/join {name, key, client, "login": true}, without a code: the device's person logs in on the page `login`. With
        "session": true it is a shared computer: a login of the page for five minutes' asking, and no controller. With "replace": true
        the person's device of that name goes out once the new one was used. Without it a taken name gets a number and nothing goes."""
        try:
            a = await run_in_threadpool(control.join_logins.begin, str(body.get("name") or ""), str(body.get("key") or ""), address(request),
                                        str(body.get("client") or "")[:40], body.get("session") is True, body.get("replace") is True)
        except storemod.KindError as e:
            return JSONResponse({"error": str(e)}, status_code=403)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=429 if util.named(e, "too-many") else 409)
        if a is None:
            await asyncio.sleep(1)
            return JSONResponse({"error": "refused"}, status_code=403)
        return JSONResponse({"name": a.name, "waits": True, "fingerprint": a.fingerprint, "login": "/join/" + a.id}, headers={"Cache-Control": "no-store"})

    @app.post("/api/join/{ident}/recovery")
    async def join_recovery(request: Request, ident: str):
        """{recovery}: the recovery key as the yes to this request -> {good: true}. 400: it is not, or five wrong ones in ten minutes. 404: no such request."""
        body = await api_body(request)
        if body is None or not isinstance(body.get("recovery"), str):
            return JSONResponse({"error": "a JSON object: {recovery}"}, status_code=400)
        try:
            good = await run_in_threadpool(control.join_logins.recovery, ident, body["recovery"], address(request))
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409)
        if good:
            return {"good": True}
        await run_in_threadpool(time.sleep, 1)
        return JSONResponse({"error": "unknown"}, status_code=404) if good is None else JSONResponse({"error": WRONG_KEY}, status_code=400)

    @app.post("/api/join/{ident}/elsewhere")
    def join_elsewhere(ident: str):
        """Its person logs in on another device: the request stands under Controllers there -> {state: "elsewhere"}, or how it stands when
        somebody logged in meanwhile. 404: no such request."""
        state = control.join_logins.elsewhere(ident)
        return {"state": state} if state else JSONResponse({"error": "unknown"}, status_code=404)

    @app.post("/api/join/{ident}/cancel")
    def join_cancel(ident: str):
        """The device takes its request back -> {}. 404: no such request, or it is in already."""
        return {} if control.join_logins.cancel(ident) else JSONResponse({"error": "unknown"}, status_code=404)

    @app.post("/api/join")
    @app.post("/api/controller/join")          # the word list of 8 Dec 2026; the old name stays
    async def api_join(request: Request):
        try:
            body = await request.json()
        except ValueError:
            body = {}
        if isinstance(body, dict) and body.get("login") is True and not body.get("code"):
            return await join_asked(request, body)
        try:
            name = await run_in_threadpool(control.join, str(body.get("code") or ""), str(body.get("name") or ""),
                                           str(body.get("key") or ""), address(request), str(body.get("client") or ""))
        except storemod.KindError as e:     # a key of the other kind than the store's: said, so it can be fixed
            return JSONResponse({"error": str(e)}, status_code=403)
        if not name:
            await asyncio.sleep(1)
            return JSONResponse({"error": "refused"}, status_code=403)
        fp = control.waiting_fingerprint(name)
        if fp:                  # on hold until a device that is in says yes (docs/design/controllers.md)
            return {"name": name, "waits": True, "fingerprint": fp}
        return {"name": name}

    hellos = Hellos()

    @app.post("/api/controller/hello")
    async def api_hello(request: Request):
        try:
            body = await request.json()
        except ValueError:
            body = {}
        over = control.charge.over
        if over is not None and not (isinstance(body, dict) and body.get("again") is True):     # (again: to say that the other one is gone)
            return JSONResponse(chargemod.refusal(over[1], await run_in_threadpool(control.pages), request.headers.get("host")), status_code=409)
        who = address(request)
        if not await hellos.turn(who):
            return Hellos.refused()
        asked = str(body.get("name") or "") if isinstance(body, dict) else ""
        ident, own = body.get("join") if isinstance(body, dict) else None, None
        if isinstance(ident, str) and ident:        # (a device that joins by a login: how its request stands is for its id alone)
            said = await run_in_threadpool(control.join_logins.hello, ident, asked, who)
            if said and "challenge" in said:
                return JSONResponse(said, headers={"Cache-Control": "no-store"})
            if said:
                fp = said.pop("fingerprint")
                return JSONResponse({"error": "waits" if said["state"] in ("login", "elsewhere", "yes", "closed") else "refused", "fingerprint": fp, "join": said},
                                    status_code=403, headers={"Cache-Control": "no-store"})
            own = await run_in_threadpool(control.join_logins.came_in, ident, asked)
        state = control.join_state(asked)          # a joining device asks until a controller answered its request
        if state is not None:
            return JSONResponse({"error": state[0], "fingerprint": state[1]} if state[1] else {"error": state[0]}, status_code=403)
        with hellos.going(who):
            can = body.get("can") if isinstance(body, dict) else None
            if can:
                blob = await run_in_threadpool(control.challenge, asked, can)
            else:
                blob = await run_in_threadpool(control.challenge, asked)
        if blob is None:
            return JSONResponse({"error": "unknown"}, status_code=404)
        # (`page`: the control page's address by the network's settings. A controller keeps the one it joined at until it knows this)
        page = await run_in_threadpool(control.page_named) if over is None else ""
        return dict({"challenge": base64.b64encode(blob).decode()}, **({"page": page} if page else {}), **({"join": own} if own else {}))

    def bearer(request):
        auth = request.headers.get("authorization") or ""
        # the account logged in there: counts where that controller is shared (Control.person_of), for this request
        said = (request.headers.get("x-kiwi-person") or "").strip().lower()
        SAID_PERSON.set(said if PERSON.fullmatch(said) else "")
        who = control.controller(auth[7:]) if auth.startswith("Bearer ") else None
        request.state.controller = who          # (at which of the page's names: keep_session)
        # being offboarded: a shared controller, which names whoever says to be logged in there, is no way in for them.
        # (Only there: Kiwi Server sends this computer's login name from every controller, and that can be any word.)
        if who and said and said in control.barred()[1] and control.controller_persons().get(who) == control.SHARED:
            return None
        return who

    @app.get("/api/me")
    def api_me(request: Request):
        """{role, may, name, person}: who asks and what they can do. `role`: admin, operator, viewer or null (none: a
        controller that waits for its person, `may` is empty then); `may`: every word of may.MAY that role has, all that this person can do
        here (an app hides by it and keeps no table); `name`: the controller, or the page's login; `person`: the
        account behind it, or "". `why`: "store-closed" when there is no role because whose the controllers are is in the
        closed secret store and in no copy: POST /api/store/open first. `opens`: while the store is closed, whether this controller's
        own key opens it there. `csrf`: only for a login of the page, what its forms send
        along. 401 when nobody is logged in."""
        who = asking(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        mine = role(request)
        name, controller = who[-1]
        person = control.person_of(name) if controller else name[8:] if name.startswith("account:") else ""
        closed = not mine and controller and control.locked() and control.whose_unknown()
        # for an app's login and lock screens, which say what the page's say (docs/control-reference.md)
        why = control.password_now()
        by = "controller" if controller else "account" if name.startswith("account:") else "password"
        if by == "password" and control.network_mode() == "accounts":
            by = "recovery"
        shown = {"login": {"by": by,
                           "name": person or name, "emergency": not controller and emergencylogin.is_one(name)},
                 "account_login": bool(control.admin_client() and control.admin_back()),
                 "password": {"taken": bool(why), "why": why}, "lock_after": control.lock_after()}
        if controller and control.locked():
            shown["opens"] = control.opens_it(name)
        if not controller:              # (for a program that posts the page's forms with this login: Kiwi Server on a shared computer)
            shown["csrf"] = control.csrf(request.cookies.get(COOKIE))
        return JSONResponse(dict({"role": mine or None, "may": maymod.may(mine), "name": name, "person": person, **shown},
                                 **({"why": "store-closed"} if closed else {})),
                            headers={"Cache-Control": "no-store"})

    def joining(request):
        """The devices that wait for a yes, those that joined by a login lately and whose joins are stopped, each what is for who asks."""
        name, person, _by_key, controller = emergency_asker(request)
        ones, admin, theirs = control.join_logins, role(request) == "admin", bool(controller)
        # (one with a controller invite, Control.join_approval: any admin's controller answers it, the page shows it)
        invited = [dict(w, person="", kind="", can=["allow", "refuse"] if theirs else []) for w in control.joining()] if admin else []
        return {"waiting": sorted(invited + ones.waiting(name, theirs, person), key=lambda w: w["since"]),
                "joined": ones.joined(name, theirs, person, admin), "stopped": ones.stopped(person, admin)}

    def join_answer(request, what, name, fingerprint=""):
        """allow or refuse one that waits, not-me for one that joined, again for an account whose joins are stopped. KiwiError why not.
        False: allowed with a password alone, so the device waits for another yes (JoinLogins._theirs)."""
        who, person, _by_key, controller = emergency_asker(request)
        ones, admin, theirs = control.join_logins, role(request) == "admin", bool(controller)
        # ("Not me" goes on during a credential reset, but never from the controller that asked for the reset: the others can stop it)
        if control.cred_reset().waits() and what != "refuse" and (what != "not-me" or who == (control.cred_reset().wait.request or {}).get("name")):
            raise Frozen()
        if what == "not-me":
            ones.not_me(name, who, theirs, person, admin, address(request))
        elif what == "again":
            ones.again(name, who, person, admin)
        elif ones.asked(name) is None and admin and theirs:
            control.answer_join(name, what == "allow", who, fingerprint)
        else:
            return ones.answer(name, what == "allow", who, theirs, person, fingerprint)
        return True

    async def join_answered(request, what, name, body=None):
        if not asking(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            done = await run_in_threadpool(join_answer, request, what, name, str((body or {}).get("fingerprint") or ""))
        except storemod.KindError as e:
            return JSONResponse({"error": str(e)}, status_code=409)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=404 if "nobody asks" in str(e) else 403 if util.named(e, "not-yours") else 400)
        return {"name": name, "allowed": done and what in ("allow", "again")}

    @app.get("/api/controllers/waiting")
    def api_joining(request: Request):
        """{waiting: [{name, fingerprint, invite, since, from, again, person, kind, can: [allow, refuse], elsewhere?}], joined: [{name, person, at,
        from, kind, mine}], stopped: [{name, at, ends, can: [again]}]}: the devices that asked to manage the network and wait for a yes
        (docs/design/controllers.md, "A device that is in says yes"), those that joined by a login in the last seven days, and
        the accounts whose logins let no device in after "Not me". An admin sees all, anybody else their own. `elsewhere`: nobody
        logged in on it, and Allow makes it a device of who allows it."""
        if not asking(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        return JSONResponse(joining(request), headers={"Cache-Control": "no-store"})

    @app.post("/api/controllers/waiting/{name}")
    async def api_answer_join(request: Request, name: str):
        """{"allow": true|false, "fingerprint"}: a yes or no to a device that asked to manage the network. With the
        fingerprint it showed, only that key is let in. {name, allowed}: false after an allow by a login with a password alone, for
        a device marked `elsewhere`: it waits for another yes."""
        body = await api_body(request)
        if body is None or not isinstance(body.get("allow"), bool):
            return JSONResponse({"error": 'a JSON object: {"allow": true or false}'}, status_code=400)
        return await join_answered(request, "allow" if body["allow"] else "refuse", name, body)

    @app.post("/api/controllers/joined/{name}")
    async def api_not_me(request: Request, name: str):
        """{"mine": false}: "That was not me" to a device that joined by a login. It goes out, and no other joins by that account's login
        until its password changed or another admin allows it."""
        body = await api_body(request)
        if body is None or body.get("mine") is not False:
            return JSONResponse({"error": 'a JSON object: {"mine": false}'}, status_code=400)
        return await join_answered(request, "not-me", name)

    @app.post("/api/controllers/stopped/{person}")
    async def api_joins_again(request: Request, person: str):
        """{"allow": true}: another admin lets the logins of this account add devices again."""
        body = await api_body(request)
        if body is None or body.get("allow") is not True:
            return JSONResponse({"error": 'a JSON object: {"allow": true}'}, status_code=400)
        return await join_answered(request, "again", person)

    @app.post("/join-request/{what}")
    def page_join_answer(request: Request, what: str, name: str = Form(""), fingerprint: str = Form(""), back: str = Form("/"), csrf: str = Form("")):
        """Allow, Refuse, Not me and Allow again on the Overview and on Controllers."""
        if not posted(request, csrf):
            return login_page()
        back = back if back in ("/", "/controllers") else "/"
        try:
            if what not in uimod.JOIN_ANSWERS:
                raise KiwiError("Nothing was done.")
            done = join_answer(request, what, name, fingerprint)
        except KiwiError as e:
            return went(request, back, error=e)
        if what == "not-me" and not user(request):      # (their own logins ended with it)
            return login_view(request, "%s is out. Change the password now, then rotate the keys." % name)
        if not done:
            return went(request, back, "%s waits for a yes: on another device of yours, or from another admin." % name)
        return went(request, back, {"allow": "%s is in." % name, "refuse": "%s is refused." % name, "again": "Logins of %s can add devices again." % name,
                                    "not-me": "%s is out: change the password now, then rotate the keys." % name}[what])

    def waiting_now():
        """The machines that wait for their unlock now, with since when (control.waiting_since)."""
        from . import machtable
        net = page_net()[0]
        # (one that waits where no master lets it in yet is said too, `new_address`: its address is allowed first)
        new = {m["name"]: p["key"] for m in net.get("machines") or [] for p in m.get("problems") or [] if p.get("key") in uimod.NEW_ADDRESS}
        names = [m["name"] for m in net.get("machines") or [] if machtable.state(m) == "unlock" or m["name"] in new]
        return [dict({"name": n, "since": s}, **({"new_address": new[n]} if n in new else {}))
                for n, s in sorted(control.waiting_since(names).items())]

    @app.post("/api/watch")
    async def api_watch_make(request: Request):
        """{} -> {token}: a watch token for the controller asking, read-only: GET /api/watch with it (Authorization:
        Bearer TOKEN) and nothing else. It replaces this controller's one before; it ends when the controller is
        removed or its key changes, and with DELETE /api/watch. Shown once; only its sum is kept."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            tok = await run_in_threadpool(control.watch_token, who)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409)
        return JSONResponse({"token": tok}, headers={"Cache-Control": "no-store"})

    @app.delete("/api/watch")
    async def api_watch_drop(request: Request):
        """The controller's watch token withdrawn: {dropped: true|false}."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        return {"dropped": await run_in_threadpool(control.watch_drop, who)}

    @app.get("/api/watch")
    async def api_watch(request: Request):
        """With a watch token (Authorization: Bearer TOKEN) -> {waiting: [{name, since, new_address}], down, emergencies: [{key, text,
        since}], odd: [{key, text, at}], restarted: [{host, at, how}]}: the machines that wait for
        their unlock now, `since` when this node first saw that wait (a notification once per name and since), and those down
        on purpose (control.down), and those back from a restart nobody planned (control.restarted, a day). 401: the
        token is not (or no longer) valid; stop asking. From the VPN and from a controller LAN. ?device=NAME adds
        {vpn_next} of that device (null: none announced; left out: no such device)."""
        auth = request.headers.get("authorization") or ""
        who = control.watch_of(auth[7:]) if auth.startswith("Bearer ") else None
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        if not maymod.allows(control.role_of(who, controller=True, watch=True), "read"):
            # (a role that ran out, or none: a credential reset is said to every controller. One that waits for its person hears of its own
            # place on the VPN besides, never of the network's machines)
            out = {"waiting": [], "down": [], "emergencies": [], "odd": control.cred_reset().odd(who), "joining": [], "restarted": []}
            device = (request.query_params.get("device") or "").strip().lower()
            if device and may_watch(who) and (control.own_device(who) or {}).get("name") == device:
                await run_in_threadpool(vpn_said, out, who, device)
            return JSONResponse(out, headers={"Cache-Control": "no-store"})
        try:
            waiting = await run_in_threadpool(waiting_now)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409)
        # what a closed Kiwi says something for: an emergency nobody has taken yet, and what is odd (control.odd). Read on a
        # lock screen: no address in it
        bare = lambda t: re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|\b(?:[0-9a-f]{0,4}:){3,}[0-9a-f]{0,4}\b", "…", str(t))[:200]     # noqa: E731
        out = {"waiting": waiting, "down": control.down(),
               "emergencies": [{"key": e["key"], "text": bare(e["text"]), "since": e["since"]} for e in control.emergencies() if not e["by"]],
               "odd": await run_in_threadpool(control.odd, who),
               # the machines back from a restart nobody planned, unlocked without a person (told by push once; kept a day)
               "restarted": control.restarted(),
               # a device that asks to manage the network: somebody must say yes within fifteen minutes (read only here;
               # for who may answer it)
               "joining": [{k: j[k] for k in ("name", "fingerprint", "since")} for j in (
                   control.joining() if maymod.allows(control.role_of(who, controller=True, watch=True), "controllers") else [])
                   + [j for j in control.join_logins.waiting(who, True, control.controller_persons().get(who) or "") if not j.get("elsewhere")]]}
        # ?device=NAME: that device's vpn_next too (a master's next WireGuard key: addresses and public keys, as GET
        # /api/devices/NAME gives it), so Kiwi follows a key rotation while it is closed; noted like a fetch of it, so
        # a master's switch knows the phone was told (backlog 213, the Kiwi session's idea, 18 Dec 2026)
        device = (request.query_params.get("device") or "").strip().lower()
        if device:
            await run_in_threadpool(vpn_said, out, who, device)
        return JSONResponse(out, headers={"Cache-Control": "no-store"})

    def vpn_said(out, who, device):
        got = control.device_info(device)
        if got is None:
            return
        out["vpn_next"] = got.get("vpn_next")
        # (noted only for who may read a device's configuration: a master's switch goes by this note, and a
        # viewer's controller reading about somebody's phone says nothing of what that phone was told)
        if maymod.allows(control.role_of(who, controller=True, watch=True), "secrets") \
                or (control.own_device(who) or {}).get("name") == got["name"]:
            try:
                control.note_phone(got["name"], got.get("vpn_next"))
            except OSError:
                pass

    # ---- SCIM 2.0 (scim.py): Entra ID, Okta and HR tools change the accounts, through their agent inside the network --
    # (looked up at each call: the public pages' stand-in for the control node has neither)
    def before_scim_change():
        # A reset can begin while the directory waits its turn or reads the account it is about to change.
        if control.cred_reset().waits():
            raise scimmod.ScimError(423, credreset.FROZEN)

    scim_api = scimmod.Scim(lambda *argv: control.accounts(*argv, user="scim"), lambda *argv: control.accounts_read(*argv),
                            before_change=before_scim_change, anew=lambda: control.accounts_anew(), turn=getattr(control, "accounts_alone", None))

    def scim_url(request):
        """The tenant URL Entra ID and Okta are given: https://control.<domain>/scim/v2, by the page's name on the network."""
        try:
            name = control.where().get("name") or ""
        except (KiwiError, OSError, ValueError, AttributeError):
            name = ""
        return "https://%s/scim/v2" % (name or request.headers.get("host") or "control")

    def scim_answer(status, body, headers=None):
        headers = dict({"Cache-Control": "no-store"}, **(headers or {}))
        if body is None:
            return Response(status_code=status, headers=headers)
        return JSONResponse(body, status_code=status, media_type="application/scim+json", headers=headers)

    @app.api_route("/scim/v2", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    @app.api_route("/scim/v2/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def scim(request: Request, rest: str = ""):
        """SCIM 2.0 with the SCIM token (Authorization: Bearer TOKEN), and nothing else: no controller's token, no login.
        Users, Groups, ServiceProviderConfig, ResourceTypes, Schemas; answers and errors as application/scim+json."""
        auth = request.headers.get("authorization") or ""
        if not (auth[:7].lower() == "bearer " and control.scim_of(auth[7:].strip())):
            await asyncio.sleep(0.5)
            return scim_answer(401, scimmod.ScimError(401, "the SCIM token, as Authorization: Bearer TOKEN").body(),
                               {"WWW-Authenticate": 'Bearer realm="scim"'})
        if control.locked():
            return scim_answer(503, scimmod.ScimError(503, "the control node's secret store is closed").body())
        if request.method != "GET" and control.cred_reset().waits():    # SCIM changes the same accounts as the page
            return scim_answer(423, scimmod.ScimError(423, credreset.FROZEN).body())
        body = None
        if request.method in ("POST", "PUT", "PATCH"):
            raw = await request.body()
            if len(raw) > 1 << 20:
                return scim_answer(413, scimmod.ScimError(413, "the request is bigger than 1 MiB").body())
            try:
                body = json.loads(raw or b"null")
            except ValueError:
                return scim_answer(400, scimmod.ScimError(400, "the body is no JSON", "invalidSyntax").body())
        base = "%s://%s/scim/v2" % (request.url.scheme, page_host(request.headers.get("host") or request.url.netloc))
        status, out = await run_in_threadpool(scim_api.handle, request.method, rest, dict(request.query_params), body, base)
        return scim_answer(status, out)

    @app.get("/api/scim/token")
    def api_scim_state(request: Request):
        """{url, made: {made, by} or null}: the tenant URL and whether there is a SCIM token (never the token)."""
        if not bearer(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        return JSONResponse({"url": scim_url(request), "made": control.scim_state()}, headers={"Cache-Control": "no-store"})

    @app.post("/api/scim/token")
    def api_scim_make(request: Request):
        """{} -> {token, url}: a new SCIM token for Entra ID, Okta or an HR tool (it replaces the one before). Shown once;
        only its sum is kept; in the audit log."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        return JSONResponse({"token": control.scim_token(who), "url": scim_url(request)}, headers={"Cache-Control": "no-store"})

    @app.delete("/api/scim/token")
    def api_scim_drop(request: Request):
        """The SCIM token withdrawn: {dropped: true|false}."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        return {"dropped": control.scim_drop(who)}

    @app.get("/api/control/where")
    def control_where(request: Request):
        """Where a controller finds this control node: its name and its LAN addresses (Kiwi tries them when the name
        gives no connection; TLS keeps the name). The research of 13 Dec 2026, B6."""
        if not user(request):
            return JSONResponse({"error": "log in first"}, status_code=401)
        return JSONResponse(control.where(), headers={"Cache-Control": "no-store"})

    @app.post("/api/invite")
    def api_invite(request: Request):
        """A computer that manages the network already makes the link for one more: the same
        invite as the page's button, asked for with that computer's key instead of a login."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            link = control.new_invite(base_url(request), who)
            return {"link": link, "id": control.invite_id(link)}      # (id: GET /api/controllers/waiting names it)
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=409)

    @app.get("/api/invites")
    def api_invites(request: Request):
        """{invites: [{id, for, by, made, expires, phone}]}: the invites that are out, as Controllers lists them (never a
        code). `phone`: a phone's QR code, with its one-time place on the VPN."""
        if not bearer(request) and not user(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        return {"invites": control.invites_out()}

    @app.delete("/api/invites/{invite_id}")
    def api_invite_withdraw(request: Request, invite_id: str):
        """An invite that is out, void now, as the page's Withdraw (audited under the controller asking)."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            return {"withdrawn": control.withdraw_invite(invite_id, who), "invites": control.invites_out()}
        except KiwiError as e:
            return JSONResponse({"error": str(e)}, status_code=404)

    # (module: what a job is about where the action needs it, e.g. a netboot's "cancel" or reinstall; null otherwise)
    JOB_FIELDS = ("id", "action", "hosts", "user", "person", "state", "started", "ended", "rc", "module", "summary", "error", "restarts_control", "back", "unlocked",
                  # its place in the queue (docs/design/jobs.md): who it yields to, and while it waits how many are before it
                  "priority", "asked", "position", "waits")

    def job_fields(j):
        out = {k: j.get(k) for k in JOB_FIELDS}
        if j.get("action") == "admin-login":
            out.update(stage=j["stage"], mode=j["mode"])
        if "network_update" in j:
            out["network_update"] = j["network_update"]
        if j.get("self_job"):
            out["self_job"] = j["self_job"]
        if j.get("said"):
            out["said"] = j["said"]
        return out

    @app.get("/api/jobs")
    def api_jobs(request: Request):
        """The newest tasks (/api/v1/jobs): what each did, on which machines, how it ended. No output."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        return {"jobs": [job_fields(j) for j in control.jobs(50)], "queue": control.queue()}

    @app.get("/api/applying")
    def api_applying(request: Request, job: str = ""):
        """The bar of a running job as the page draws it (ui.applying, uihtml.bar): {html, bar, toast}. `job`: the one the
        page showed; once it ended well, `toast` says so (ui.bar_ended) and the bar is gone, or it is the next one's. No
        job: the machines that fetch a saved change, and a toast once all have it."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        b, toast = applying_now(job), ""
        if job and (b or {}).get("job") != job:
            j = control.job(job)
            if j and j.get("state") == "ok" and not uimod.bar_steps(j)[1]:
                toast = uimod.bar_ended(j)
        elif not job and b is None and not any(e.get("state") == "follows" for e in control.engine().values()):
            toast = "The machines took the change"
        return {"html": uihtml.bar(b), "bar": b, "toast": toast}

    @app.get("/api/jobs/{jid}")
    def api_job(request: Request, jid: str):
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        j = control.job(jid)
        if not j:
            return JSONResponse({"error": "no such job"}, status_code=404)
        answer = dict(job_fields(j), retry=may_retry(request, j))
        archive = export_act(request, j)
        if archive:
            answer["file"] = archive
        return answer

    @app.get("/api/machines/{name}")
    def api_machine(request: Request, name: str):
        """One machine (/api/v1/machines/NAME): what the fleet file says of it and how the last look saw it."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)
        info = control.fleet_info() or {}
        row = next((h for h in info.get("hosts") or [] if h.get("name") == name), None)
        if row is None:
            return JSONResponse({"error": "no such machine"}, status_code=404)
        row = dict(row, **api_windows(request, {"hosts": [row]}).get(name, {}))
        seen = next((h for h in (control.status() or {}).get("hosts") or [] if h.get("host") == name), None)
        if seen and not allowed(request, "settings"):
            seen = shown_peers(seen)
        games_shown(request, [row])
        if not allowed(request, "secrets"):
            row = without_secrets(row)
        return {"machine": {k: v for k, v in row.items() if k not in ("dir", "iso")}, "status": seen}

    @app.get("/api/activity")
    @app.get("/api/v1/activity")
    def api_activity(request: Request):
        """The Activity page for a computer that manages the network (`control activity`, the app's
        Activity…): the newest tasks and the log of who did what. Names and times; no output, no secret."""
        if not bearer(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        log = control.audit_tail(40, ssh="beside", addresses=allowed(request, "controllers"))
        return {"jobs": [job_fields(j) for j in control.jobs(15)], "entries": timeline.fold(log)}

    EVENT_QUIET = 20            # seconds: a comment then, so that no proxy closes a quiet stream

    # ---- a machine's History and the Audit log as JSON (Kiwi): the page's sources, timeline's merge and filters --
    def history_sources(name):
        """What a machine's History tab merges besides what the machine remembers itself: the audit log's lines
        about it and its newest jobs. One for the page and the API."""
        return ([e for e in control.audit_tail(600, ssh="beside") if name in (e.get("hosts") or [])],
                [j for j in control.jobs(40) if name in (j.get("hosts") or [])][:10])

    def merged_days(show, **sources):
        """(filter, [(day, entries)]): the sources merged (timeline), kept by the filter (another key: all), by day."""
        show = show if show in dict(timeline.FILTERS) else "all"
        return show, timeline.by_day(timeline.keep(timeline.merge(**sources), show))

    def audit_days(show, addresses=False):
        """The Activity page's days: the jobs and the audit log, merged. One for the page and the API."""
        return merged_days(show, jobs=control.jobs(40), log=control.audit_tail(200, ssh="beside", addresses=addresses))

    def days_json(show, days):
        """The days as the page draws them: each entry's words, how it ended (`badge`, the page's word or ""), its
        time of day (`clock`) and who; at most 150 a day, as the page."""
        return {"show": show, "filters": [list(f) for f in timeline.FILTERS],
                "days": [{"day": day, "items": [{"what": i["what"], "detail": i.get("detail") or "", "job": i.get("job") or "",
                                                  "state": i.get("state") or "", "badge": timeline.badge(i),
                                                  "clock": timeline.clock(i), "who": i.get("who") or "",
                                                  "hosts": list(i.get("hosts") or []), "time": i.get("time") or ""}
                                                 for i in items[:150]]} for day, items in days]}

    @app.get("/api/hosts/{name}/history")
    @app.get("/api/machines/{name}/history")
    def api_history(request: Request, name: str, show: str = "all"):
        """A machine's History tab: {show, filters: [[key, label]], days: [{day, items}], own_answered}. `own_answered`
        is false when the machine did not answer, and what it remembers itself is not in it (the page says so).
        It asks the machine, so it takes a moment. 409 while the secret store is closed."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "who?"}, status_code=401)
        if control.locked():
            return JSONResponse({"error": "the secret store is closed: log in"}, status_code=409)
        if not any(h.get("name") == name for h in (control.fleet_info() or {}).get("hosts") or []):
            return JSONResponse({"error": "no such machine"}, status_code=404)
        mine, jobs = history_sources(name)
        own = control.own_history(name)                 # what the machine itself remembers
        return dict(days_json(*merged_days(show, own=own, jobs=jobs, log=mine)), own_answered=own is not None)

    @app.get("/api/timeline")
    def api_timeline(request: Request, show: str = "all"):
        """The Activity page: {show, filters, days} as a machine's History has them, for the whole network."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "who?"}, status_code=401)
        return days_json(*audit_days(show, allowed(request, "controllers")))

    @app.get("/api/v1/events")
    async def api_events(request: Request):
        """Pushed changes (server-sent events): `change` with a mark at once and whenever something a
        page shows changed (control.changes); the page, the app and the phone then ask for what they
        show. `gone` when the login ended, or its role may read no more. `waiting` and `down` ({"down": [...]}, control.down,
        with `say`: {title, line} when this node itself goes): at once when there is one,
        and whenever that list changed, an empty one too. Does not keep a login alive."""
        if not (user(request) or bearer(request)):
            return JSONResponse({"error": "log in"}, status_code=401)

        def in_still():             # (the login ended, or the role that may read went)
            return bool(user(request) or bearer(request)) and allowed(request, "read")

        async def stream():
            last, quiet, waited, told, said = None, 0, [], [], None
            bar, tick = None, 0         # (the applying bar told last, and how often it is asked while one runs)
            while not await request.is_disconnected() and control.charge.over is None:
                if quiet >= EVENT_QUIET:
                    if not await run_in_threadpool(in_still):
                        yield "event: gone\ndata: {}\n\n"
                        return
                    yield ": still here\n\n"
                    quiet = 0
                # the machines that go down on purpose, before they do: this node itself waits a few seconds for it
                going = await run_in_threadpool(control.down)
                mark = await run_in_threadpool(control.changes)
                say = uimod.going(going, control.ending())
                if (going != told or say != said or mark != last) and not await run_in_threadpool(in_still):
                    yield "event: gone\ndata: {}\n\n"        # (asked before anything is said, not only when it is quiet)
                    return
                if going != told or say != said:
                    yield "event: down\ndata: %s\n\n" % json.dumps({"down": going, "say": say})
                    told, said, quiet = going, say, 0
                moved = mark != last
                if moved:
                    yield "event: change\ndata: %s\n\n" % json.dumps({"mark": mark})
                    last, quiet = mark, 0
                    # the machines that wait for their unlock, when that list changed: the page notifies (backlog 74)
                    try:
                        now = await run_in_threadpool(waiting_now)
                    except KiwiError:
                        now = waited
                    if now != waited:
                        yield "event: waiting\ndata: %s\n\n" % json.dumps({"waiting": now})
                        waited = now
                # the bar of a job on this node (ui.applying), whoever started it: when something changed, and every 3 s
                # while one runs, as the page asks /api/applying (Kiwi Server shows it beside its own jobs: 521 A)
                tick += 1
                if moved or (bar and tick >= 3):
                    tick = 0
                    try:
                        now_bar = await run_in_threadpool(applying_now)
                    except (KiwiError, OSError, ValueError):
                        now_bar = bar
                    if now_bar != bar and not await run_in_threadpool(in_still):
                        yield "event: gone\ndata: {}\n\n"
                        return
                    if now_bar != bar:
                        yield "event: applying\ndata: %s\n\n" % json.dumps({"bar": now_bar})
                        bar, quiet = now_bar, 0
                await asyncio.sleep(1)
                quiet += 1
        return StreamingResponse(stream(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    @app.get("/api/fleet/revision")
    def api_revision(request: Request, since: str = ""):
        """{revision, known}: whether this node had the revision `since`, a controller's last sync (controlsync.KNOWN)."""
        if not bearer(request):
            return JSONResponse({"error": "who?"}, status_code=401)
        from . import controlsync
        return {"revision": control.revision(), "known": bool(since) and since in controlsync.known(control.fleet_dir)}

    @app.get("/api/fleet")
    def api_fleet(request: Request):
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            revision, files = control.export()
        except util.NamedError as e:
            if e.name != "being-written":
                raise
            return JSONResponse({"error": str(e)}, status_code=503, headers={"Retry-After": "5", "Cache-Control": "no-store"})
        from . import controlsync
        controlsync.note_known(control.fleet_dir, revision)
        control.audit(who, "fetched the fleet", address=address(request))
        return {"revision": revision, "files": {n: base64.b64encode(b).decode() for n, b in files.items()}}

    @app.post("/api/v1/state")
    async def api_state(request: Request):
        """What the network remembers (fleetstate.py): a computer sends the changes it made, and
        gets the whole state back. This node keeps it; the steps carry names and times, no secret."""
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            body = await request.json()
            steps = body.get("steps") or []
            if not isinstance(steps, list) or len(steps) > 5000:
                raise ValueError("steps: a list")
        except (ValueError, AttributeError) as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        try:
            state = await run_in_threadpool(control.take_state, steps)
        except KiwiError as e:                  # (its own file is unreadable: said, and the controller keeps what it has)
            return JSONResponse({"error": str(e)}, status_code=503)
        return {"state": state}

    @app.put("/api/fleet")
    async def api_fleet_put(request: Request):
        who = bearer(request)
        if not who:
            return JSONResponse({"error": "who?"}, status_code=401)
        try:
            body = await request.json()
            files = {str(n): base64.b64decode(b) for n, b in (body.get("files") or {}).items()}
            new = await run_in_threadpool(control.replace, str(body.get("base") or ""), files, who, str(body.get("since") or ""))
        except util.LockBusy as e:          # (another controller's push over SSH is not finished: this one took nothing)
            return JSONResponse({"error": str(e)}, status_code=503, headers={"Retry-After": "5", "Cache-Control": "no-store"})
        except (ValueError, KiwiError) as e:
            if util.error_name(e) == "push-closed":
                return JSONResponse({"error": str(e), "closed": True, "why": "store-closed"}, status_code=423)
            return JSONResponse({"error": str(e)}, status_code=400)
        if new is None:
            return JSONResponse({"error": "the fleet here is another than the one you built on"}, status_code=409)
        # (`spare`: a rotation on that controller goes on once the spare control node has this too)
        return dict({"revision": new}, **({"spare": await run_in_threadpool(control.spare_knows)} if body.get("spare") is True else {}))

    if getattr(control, "public_only", False):
        # the public pages' own container (publicpages.py): the website, the status page for the
        # Internet and the public registry, and nothing else, whatever name is asked
        PUBLIC_PATHS = ("/start/public", "/status/public", "/api/registry/public", "/healthz")

        @app.middleware("http")
        async def public_only(request: Request, call_next):
            host = (request.headers.get("host") or "").split(":")[0].lower()
            path = request.url.path
            if request.method not in ("GET", "HEAD") or "/.." in path or "//" in path:
                return Response("Not here.", status_code=404, media_type="text/plain")
            if (SITE_HOST and host in sitemod.hosts(SITE_HOST)) or (SITE_CDN and host == SITE_CDN) or path in PUBLIC_PATHS:
                return await call_next(request)
            return Response("Not here.", status_code=404, media_type="text/plain")

    app.add_middleware(bodylimit.HostReadable)          # (the last one added is asked first)
    return app


def self_signed(folder):
    """A certificate of the page's own (key and certificate in `folder`, which is in RAM), for a page that
    has no proxy in front: the starter's first run, on the local network. Returns (key, cert, the
    SHA-256 fingerprint as the browser shows it)."""
    import subprocess
    os.makedirs(folder, mode=0o700, exist_ok=True)
    key, cert = os.path.join(folder, "page.key"), os.path.join(folder, "page.crt")
    r = subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-days", "90", "-subj", "/CN=kiwi.local", "-addext", "subjectAltName=DNS:kiwi.local",
                        "-keyout", key, "-out", cert], capture_output=True, text=True)
    if r.returncode != 0:
        raise KiwiError("no certificate for the page: %s" % (r.stderr.strip().splitlines() or ["openssl failed"])[-1])
    os.chmod(key, 0o600)
    return key, cert, fingerprint(cert)


def fingerprint(cert):
    """The SHA-256 of a certificate file as a browser shows it (AB:CD:…, 32 pairs): of the DER bytes the
    page sends in its handshake. The starter's screen shows the first 8 pairs; its QR code carries all."""
    import ssl
    der = ssl.PEM_cert_to_DER_cert(util.read_text(cert))
    return ":".join("%02X" % b for b in hashlib.sha256(der).digest())


def page_host(host, https_port=None):
    """A name or an IP address with an optional port. At first-run setup there is no list of names to choose from."""
    m = re.fullmatch(r"([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.?|\[[0-9a-fA-F:.]+(?:%[A-Za-z0-9_.-]+)?\])(?::([0-9]{1,5}))?", host)
    if not m or (m[2] and not 0 < int(m[2]) <= 65535):
        raise HTTPException(400, "Invalid host name or port.")
    if host.startswith("["):
        try:
            ipaddress.IPv6Address(m[1][1:-1])
        except ValueError:
            raise HTTPException(400, "Invalid IPv6 address.")
    return "%s:%d" % (m[1], https_port) if m[2] and https_port else host


def redirect_app(https_port):
    """Plain HTTP that only sends the browser to the HTTPS page: nothing typed there travels unencrypted."""
    from fastapi import FastAPI
    from fastapi.responses import RedirectResponse as Redirect
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.api_route("/{path:path}", methods=["GET", "HEAD", "POST"])
    def anywhere(request: Request, path: str):
        # asked on port 80 (no port in the name): HTTPS on 443, which leads to the page; else its own port
        target = "https://%s/%s" % (page_host(request.headers.get("host", "kiwi.local"), https_port), path)
        return Redirect(target, status_code=308)
    return app


def serve_public(folder, listen="0.0.0.0:8741"):
    """The public pages from FOLDER (publicpages.py): no loop, no fleet, nothing to look after."""
    import uvicorn
    from . import publicpages
    host, port = listen.rsplit(":", 1)
    uvicorn.run(make_app(publicpages.PublicControl(folder)), host=host.strip("[]"), port=int(port), log_level="warning",
                proxy_headers=bool(util.proxies()), forwarded_allow_ips=util.forwarded_allow())


LOOK_WAIT = 10      # seconds a request waits for a starting node's look whether another one took over (Control.looks_first)
STOP_WAIT = 3       # seconds a stopping page waits for open requests: a page's event stream never ends by itself


def serve(control: Control, listen="127.0.0.1:8740", https=None, tls_dir=None):
    """The pages on `listen`. With `https` (ADDR:PORT): the pages there, with a certificate of their own,
    and `listen` only sends the browser on to them."""
    import uvicorn
    host, port = listen.rsplit(":", 1)
    stop = threading.Event()
    control.forget_working()
    threading.Thread(target=control.loop, args=(stop,), daemon=True).start()
    threading.Thread(target=control.spare_loop, args=(stop,), daemon=True).start()
    try:
        if https:
            shost, sport = https.rsplit(":", 1)
            tls_dir = tls_dir or os.path.join(control.run, "tls")
            key, cert = os.path.join(tls_dir, "page.key"), os.path.join(tls_dir, "page.crt")
            if not (os.path.isfile(key) and os.path.isfile(cert)):     # made by the caller already, who said its fingerprint
                key, cert, _fp = self_signed(tls_dir)
            plain = uvicorn.Server(uvicorn.Config(redirect_app(int(sport)), host=host.strip("[]"), port=int(port),
                                                  log_level="warning", proxy_headers=False))
            threading.Thread(target=plain.run, daemon=True).start()
            uvicorn.run(make_app(control), host=shost.strip("[]"), port=int(sport), log_level="warning",
                        ssl_keyfile=key, ssl_certfile=cert, proxy_headers=bool(util.proxies()), forwarded_allow_ips=util.forwarded_allow(),
                        timeout_graceful_shutdown=STOP_WAIT)
        else:
            uvicorn.run(make_app(control), host=host.strip("[]"), port=int(port), log_level="warning",
                        proxy_headers=bool(util.proxies()), forwarded_allow_ips=util.forwarded_allow(), timeout_graceful_shutdown=STOP_WAIT)
    finally:
        stop.set()
        control.stop_downloads()
