"""The game page (the control module's `play_page`): people with an account of the network, in
one group, start, stop and wake the game servers and read their logs, without being admins.

It is served by the control node at play.<control node>, where nothing but /play/… answers. The
sign-in is the network's accounts (Kanidm, OpenID Connect with PKCE): `kiwi-server accounts
<fleet> connect <control node> control` makes the client, which only the group's members may
use, and its secret lands in secrets/accounts/<control node>-control.json. Each click is a job
of the control node (`kiwi-server service`), in the machine's History with the person's name.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets as pysecrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import util
from .util import KiwiError, same_mark

COOKIE = "kiwi_play"
STATE_COOKIE = "kiwi_play_state"
HOURS = 12                      # a sign-in lasts this long
STATE_SECONDS = 600             # and may take this long at the accounts
ACTIONS = ("start", "stop", "restart", "logs")
CONTAINER = re.compile(r"^k[nm]-[a-z0-9][a-z0-9-]{0,40}$")
NAME = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
GAME = re.compile(r"^k[nm]-game-([a-z0-9][a-z0-9-]{0,30})$")
PAUSE = 15                      # seconds between two clicks on one server


def settings():
    """(host name, group, [(machine, container)] more than the game servers) from the control
    module's settings, which reach the control part as its environment."""
    extra = []
    for word in os.environ.get("KIWI_PLAY_EXTRA", "").split():
        machine, _, container = word.partition("/")
        if machine and CONTAINER.match(container):
            extra.append((machine, container))
    group = os.environ.get("KIWI_PLAY_GROUP", "") or "games"
    return os.environ.get("KIWI_PLAY_HOST", ""), group if NAME.match(group) else "games", extra


def _key(session_key):
    # its own key: a game page's sign-in is never an admin's session, whatever the cookie is called
    return hmac.new(session_key, b"kiwi game page 1", hashlib.sha256).digest()


def token(session_key, name, now=None, hours=HOURS):
    now = int(now if now is not None else time.time())
    body = "%s|%d|%s" % (name, now + hours * 3600, pysecrets.token_hex(16))
    return "%s|%s" % (body, hmac.new(_key(session_key), body.encode(), hashlib.sha256).hexdigest())


def who(session_key, tok, now=None, ended=None):
    """The person a game page's token belongs to, or None. `ended(name)`: when their account was last disabled or deleted,
    or left the page's group; a token from before that is nobody's."""
    parts = (tok or "").split("|")
    if len(parts) != 4 or not NAME.match(parts[0]):
        return None
    good = hmac.new(_key(session_key), "|".join(parts[:-1]).encode(), hashlib.sha256).hexdigest()
    try:
        alive = int(parts[1]) > (now if now is not None else time.time())
    except ValueError:
        return None
    if not alive or not same_mark(good, parts[3]):
        return None
    return None if ended and int(parts[1]) - HOURS * 3600 <= ended(parts[0]) else parts[0]


def csrf(session_key, tok):
    return hmac.new(_key(session_key), ("csrf|%s" % (tok or "")).encode(), hashlib.sha256).hexdigest()


def begin(session_key, client, issuer_conf, back, scope="openid profile groups", fresh=False, about=""):
    """(where the browser goes to sign in, the state cookie that remembers it): PKCE S256, a
    state and a nonce, the verifier kept in the signed cookie for the way back. `fresh`: the accounts ask for the password again,
    also of somebody who is signed in there (signed_in's `since` checks it). `about`: kept in the cookie (begun)."""
    verifier = pysecrets.token_urlsafe(48)
    state = pysecrets.token_urlsafe(24)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    q = {"response_type": "code", "client_id": client, "redirect_uri": back, "scope": scope,
         "state": state, "nonce": pysecrets.token_urlsafe(16), "code_challenge": challenge, "code_challenge_method": "S256"}
    if fresh:
        q["prompt"] = "login"
    body = "%s|%s|%d" % (state, verifier, int(time.time()) + STATE_SECONDS)
    if about:
        body += "|" + about
    cookie = "%s|%s" % (body, hmac.new(_key(session_key), ("state|" + body).encode(), hashlib.sha256).hexdigest())
    return issuer_conf["authorization_endpoint"] + "?" + urllib.parse.urlencode(q), cookie


def verifier_of(session_key, cookie, state):
    """The PKCE verifier of a sign-in that this page began, for this state, not older than ten minutes."""
    return begun(session_key, cookie, state)[0]


def begun(session_key, cookie, state):
    """(the PKCE verifier, when it began, what it is about) of a sign-in that this page began, for this state; else three times None."""
    parts, none = (cookie or "").split("|"), (None, None, None)
    if len(parts) not in (4, 5):
        return none
    body = "|".join(parts[:-1])
    good = hmac.new(_key(session_key), ("state|" + body).encode(), hashlib.sha256).hexdigest()
    try:
        fresh = int(parts[2]) > time.time()
    except ValueError:
        return none
    if fresh and same_mark(good, parts[-1]) and same_mark(parts[0], state):
        return parts[1], int(parts[2]) - STATE_SECONDS, parts[3] if len(parts) == 5 else ""
    return none


def _context(ca):
    ctx = ssl.create_default_context()
    if ca and os.path.isfile(ca):
        ctx.load_verify_locations(ca)           # the network's own CA: id.<machine> on the VPN
    return ctx


def _get(url, ca, headers=None, data=None, opener=None):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with (opener or urllib.request.urlopen)(req, timeout=20, context=_context(ca)) as r:
            return json.loads(r.read(200000) or b"{}")
    except urllib.error.HTTPError as e:
        detail = "the accounts said no (%d) at %s" % (e.code, url.split("?")[0])
        if e.code not in (502, 503, 504):
            raise KiwiError(detail)
    except (urllib.error.URLError, OSError, ValueError) as e:
        detail = "the accounts do not answer at %s (%s)" % (url.split("?")[0], getattr(e, "reason", e))
    util.warn(detail)
    raise KiwiError("The accounts do not answer.")


def discover(issuer, ca, opener=None):
    conf = _get(issuer.rstrip("/") + "/.well-known/openid-configuration", ca, opener=opener)
    for k in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint"):
        if not str(conf.get(k, "")).startswith("https://"):
            raise KiwiError("the accounts' configuration has no %s" % k)
    return conf


def finish(conf, client, secret, code, verifier, back, ca, group, opener=None):
    """The person who signed in (signed_in), when a member of `group`: only such a one gets a name back (None: everyone)."""
    name, groups = signed_in(conf, client, secret, code, verifier, back, ca, opener=opener)
    if group is not None and group not in groups:
        raise KiwiError("%s is not in the account group %s: the people who run the network can add you" % (name, group))
    return name


def asked_since(token, issuer, client, since, now=None, max_age=None):
    """KiwiError unless the accounts asked for the password (and the second factor) after `since`: what their ID token says, read
    as it came from their token endpoint over TLS. Its times are all of the accounts' clock, so a clock that differs from this
    node's changes nothing: the login there must not be longer ago than `since` is here. `max_age`: nor than that many seconds, at
    the time they answered."""
    now = time.time() if now is None else now
    try:
        part = str(token).split(".")[1]
        c = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        aud = c.get("aud")
        if c.get("iss") != issuer or client not in (aud if isinstance(aud, list) else [aud]):
            raise ValueError("another issuer or client")
        ago, valid = int(c["iat"]) - int(c["auth_time"]), int(c["exp"]) - int(c["iat"])
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, OverflowError):
        raise KiwiError("The accounts did not say when you logged in.")
    if max_age is not None and ago > max_age:
        raise KiwiError("Log in again to confirm this change.")
    if valid <= 0 or not -2 <= ago <= now - since + 2:          # (whole seconds, rounded on both sides)
        raise KiwiError("The accounts did not ask for your password.")


def signed_in(conf, client, secret, code, verifier, back, ca, opener=None, since=None, max_age=None):
    """(the person who signed in, their groups), once the accounts gave the code back: the code traded for a
    token over TLS (the client's secret with it; a public client has none, PKCE stands for it), then the
    person's name and groups asked for. `since`: only a login at the accounts after that time counts (asked_since)."""
    auth = base64.b64encode(("%s:%s" % (urllib.parse.quote(client, safe=""), urllib.parse.quote(secret, safe=""))).encode()).decode()
    form = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code, "redirect_uri": back,
                                   "code_verifier": verifier, "client_id": client}).encode()
    head = {"Authorization": "Basic " + auth} if secret else {}
    tok = _get(conf["token_endpoint"], ca, dict(head, **{"Content-Type": "application/x-www-form-urlencoded"}), form, opener=opener)
    if not tok.get("access_token"):
        raise KiwiError("the accounts gave no token")
    if since is not None:
        asked_since(tok.get("id_token"), conf.get("_issuer") or conf.get("issuer"), client, since, max_age=max_age)
    me = _get(conf["userinfo_endpoint"], ca, {"Authorization": "Bearer " + tok["access_token"]}, opener=opener)
    name = str(me.get("preferred_username") or "").split("@")[0]
    groups = {str(g).split("@")[0] for g in me.get("groups") or []}
    if not NAME.match(name):
        raise KiwiError("the accounts named nobody")
    return name, groups


def servers(info, status, extra=()):
    """Every game server of the network and every container of `extra`: machine, container,
    what it is, where players connect, and how it is now (running, asleep, stopped, unknown)."""
    said = {h.get("host"): (h.get("facts") or {}) for h in (status or {}).get("hosts") or []}
    rows = []
    for h in (info or {}).get("hosts") or []:
        facts = said.get(h["name"]) or {}
        now = {s["name"]: s for s in facts.get("services") or []}
        wanted = [(g.get("container"), g) for g in h.get("games") or []]
        wanted += [(c, {}) for m, c in extra if m == h["name"] and c not in [w[0] for w in wanted]]
        for container, g in wanted:
            if not container or not CONTAINER.match(container):
                continue
            s = now.get(container)
            state = "unknown" if not s else "asleep" if s.get("asleep") else "running" if s.get("running") else "stopped"
            rows.append({"machine": h["name"], "container": container, "state": state,
                         "name": g.get("server") or container, "title": g.get("title") or "",
                         "address": g.get("address") or "", "game": bool(g), "health": (s or {}).get("health") or "",
                         "password": g.get("password") or ""})
    return rows


def allowed(info, extra, machine, container):
    return any(r["machine"] == machine and r["container"] == container for r in servers(info, {}, extra))
