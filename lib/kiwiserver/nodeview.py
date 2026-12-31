"""Kiwi Server on a shared computer: the control page's places, drawn by the app, with the login of whoever is there.

This computer keeps the control node's address, the network's CA certificate and the names that logged in here last. It keeps no
copy of the network and no key to it: everything is asked of the control node, which answers by the person's role. A login is one of
the control page's own (web.py), so its lock, its end after 30 minutes unused and Log out count here as in a browser."""
import http.client
import json
import os
import re
import ssl
import time
import urllib.parse

from . import addone, controlsync, store as storemod, util
from .util import KiwiError

COOKIE = "kiwi_session"
FILE, CA = "shared.json", "shared-ca.pem"
NAMES = 5               # how many of the names used last are kept
USED_EVERY = 15         # seconds between two words to the control node that somebody works here (as the page's script)
NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")


class Locked(KiwiError):
    """The control node locked this login: nothing is answered before the person logs in again."""


class Ended(KiwiError):
    """The login is over at the control node: logged out, unused for too long, or its role is gone."""


# ---- what this computer keeps -----------------------------------------------------------------------------------------
def kept(folder):
    """{url, address, people: [{name, at}]} of the network this shared computer is for; {} for none."""
    try:
        got = json.loads(util.read_text(os.path.join(folder, FILE)))
    except (OSError, ValueError):
        return {}
    if not isinstance(got, dict) or not isinstance(got.get("url"), str):
        return {}
    people = [p for p in got.get("people") or [] if isinstance(p, dict) and NAME.fullmatch(str(p.get("name") or ""))
              and isinstance(p.get("at"), (int, float))]
    return {"url": got["url"], "address": got.get("address") or None, "people": people[:NAMES]}


def _keep(folder, got):
    util.write_text(os.path.join(folder, FILE), json.dumps(got) + "\n", 0o600)


def set_up(folder, where, address=None):
    """This computer is shared from now on, for the network whose control page is at `where` (controlsync.by_address)."""
    url, about = controlsync.by_address(where, address)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    util.write_text(os.path.join(folder, CA), about["ca"], 0o644)
    _keep(folder, {"url": url, "address": address, "people": []})
    return url


def forget(folder):
    """No shared computer any more: the address, the CA certificate and the names go."""
    for name in (FILE, CA):
        try:
            os.remove(os.path.join(folder, name))
        except FileNotFoundError:
            pass


def note_person(folder, name, now=None):
    """`name` logged in here: first of the names used last."""
    got = kept(folder)
    if not got or not NAME.fullmatch(name or ""):
        return
    got["people"] = ([{"name": name, "at": int(now or time.time())}] + [p for p in got["people"] if p["name"] != name])[:NAMES]
    _keep(folder, got)


def forget_person(folder, name):
    got = kept(folder)
    if got:
        _keep(folder, dict(got, people=[p for p in got["people"] if p["name"] != name]))


def from_copy(folder, fleet_dir):
    """Somebody else logs in at an own computer (Switch user): the address and the CA come from its person's copy of the network,
    nothing else does."""
    r = controlsync.remote_of(fleet_dir)
    if not r:
        raise KiwiError("This network has no control node to log in at.")
    ca = controlsync.network_ca(fleet_dir, r["url"])
    os.makedirs(folder, mode=0o700, exist_ok=True)
    if os.path.isfile(ca):
        util.write_text(os.path.join(folder, CA), util.read_text(ca), 0o644)
    had = kept(folder)
    _keep(folder, {"url": r["url"], "address": r.get("address"), "people": had["people"] if had and had["url"] == r["url"] else []})


def unlocks(fleet_dir, password=None, recovery=None):
    """Does what was typed on the lock screen belong to this copy's network? Checked here, so also while the control node is away."""
    st = storemod.Store(fleet_dir)
    ways = dict(st.ways()) if st.exists() else {}
    try:
        if recovery is not None:
            key = "".join(recovery.split()).upper()
            return storemod.is_identity(key) and storemod.public_of(key) == ways.get("recovery")
        salt = util.read_text(os.path.join(fleet_dir, "control", "salt")).strip()
        password = (password or "").strip()             # (as the control node takes it: Control._password_key)
        return bool(password) and storemod.public_of(storemod.password_identity(password, salt, st.pq())) == ways.get("control")
    except (OSError, ValueError, KiwiError):
        return False


def api_of(folder):
    got = kept(folder)
    if not got:
        raise KiwiError("This computer is not set up as a shared one.")
    ca = os.path.join(folder, CA)
    if got["url"].startswith("https:") and not os.path.isfile(ca):      # (without it the system's CAs would count: network_ca)
        raise util.NamedError("no-ca", "The network's CA certificate is gone from this computer: set it up again.")
    return controlsync.Api(got["url"], ca if got["url"].startswith("https:") else None, got["address"])


# ---- a login --------------------------------------------------------------------------------------------------------------
class Asking:
    """One request for a login (controlsync.join_login with session). Its key is made for it alone and only in memory."""

    def __init__(self, api, computer):
        self.api, self._asked = api, controlsync.join_login(api, computer, session=True)
        self.page, self.name = self._asked["page"], self._asked["name"]

    def look(self):
        """(state, the Login or None): controlsync.join_state's states; "in" comes once, with the login."""
        got = controlsync.join_state(self.api, self._asked["name"], self._asked["id"], self._asked["key"])
        if got["state"] != "in":
            return got, None
        self._asked["key"] = ""
        if not got.get("token"):            # (a device was let in instead: this computer asked for none)
            raise KiwiError("%s did not answer like a control node. Nobody is logged in." % self.api.u.netloc)
        return got, Login(self.api, got["token"])

    def cancel(self):
        try:
            controlsync.join_cancel(self.api, self._asked["id"])
        except KiwiError:
            pass


class Login:
    """A person's login at the control page, kept in this process's memory until it is logged out."""

    def __init__(self, api, token):
        self.api, self._token, self.csrf, self._used = api, token, "", 0
        me = self.get("/api/me")
        self.person, self.role, self.csrf = str(me.get("person") or ""), str(me.get("role") or ""), str(me.get("csrf") or "")
        self.name = self.person or str((me.get("login") or {}).get("name") or "")
        if not self.name or not self.csrf:
            raise Ended("Nobody is logged in.")

    def _call(self, method, path, fields=None, accept="application/json"):
        """(status, headers, body) of one request with the page's cookie, which the control node may renew in its answer."""
        if not self._token:
            raise Ended("Nobody is logged in.")
        if not re.fullmatch(r"/(?![/\\])[^\s\\]*", path):
            raise KiwiError("That is no place of the control page.")
        api, sent = self.api, self._token
        headers = {"Host": api.u.netloc, "Accept": accept, "Cookie": "%s=%s" % (COOKIE, sent), "X-Kiwi-Can": "new-account"}
        data = None
        if method == "POST":
            data = urllib.parse.urlencode([(k, x) for k, v in dict(fields or {}, csrf=self.csrf).items() if v is not None
                                           for x in (v if isinstance(v, (list, tuple)) else [v])]).encode()
            headers.update({"Content-Type": "application/x-www-form-urlencoded", "X-Kiwi-Csrf": self.csrf})
        # Making the account and then the device can take as long here as in control add.
        adding = isinstance(fields, dict) and fields.get("person") == addone.NEW_ACCOUNT
        conn = api._connection(timeout=600) if adding else api._connection()
        try:
            conn.request(method, (api.u.path or "") + path.split("#", 1)[0], body=data, headers=headers)
            r = conn.getresponse()
            body = r.read()
        except (OSError, ssl.SSLError, http.client.HTTPException) as e:
            raise util.NamedError("control-node-silent", "The control node at %s does not answer: %s" % (api.u.netloc, e))
        finally:
            conn.close()
        for line in r.headers.get_all("set-cookie") or []:
            name, _is, value = line.split(";", 1)[0].partition("=")
            if name.strip() == COOKIE and controlsync.SESSION_TOKEN.fullmatch(value.strip()) and self._token == sent:
                self._token = value.strip()         # (an answer that comes after end() brings no login back)
        if r.status == 423:
            raise Locked("Locked at the control node.")
        if r.status == 401 or r.status in (302, 303) and (r.headers.get("location") or "").partition("?")[0] == "/login":
            raise Ended("The login ended.")
        return r.status, r.headers, body

    def get(self, path):
        status, _headers, body = self._call("GET", path)
        got = _json(body)
        if status != 200:
            raise KiwiError(_why(got, status))
        return got

    def place(self, path, by_itself=False):
        """A place of the control page as data (web.place_json): {place, said, error, acts, shown_once}. `by_itself`: the app's own
        reload, no use of the login. None for a page the app cannot draw."""
        if by_itself:
            path = path + ("&" if "?" in path else "?") + "auto=1"
        status, _headers, body = self._call("GET", path)
        got = _json(body)
        if status == 406:
            return None
        if not isinstance(got.get("place"), dict) and not got.get("shown_once"):
            raise KiwiError(_why(got, status))
        return got

    def post(self, path, fields=None):
        """A form as the page sends it. The place to show next (its address), or what came back at once."""
        status, headers, body = self._call("POST", path, fields)
        if status in (302, 303):
            where = headers.get("location") or "/"
            return where if re.fullmatch(r"/(?![/\\])[^\s\\]*", where) else "/"
        got = _json(body)
        # Add can return the form with the new account selected, even though its device failed.
        if status == 400 and (got.get("place") or {}).get("key") in ("add-device", "add-controller"):
            return got
        if status != 200:
            raise KiwiError(_why(got, status))
        return got

    def download(self, path):
        """(file name, its bytes)"""
        status, headers, body = self._call("GET", path, accept="*/*")
        if status != 200:
            raise KiwiError(_why(_json(body), status))
        name = os.path.basename((headers.get_filename() or path.partition("?")[0]).replace("\\", "/"))
        return name if name not in ("", ".", "..") else "download", body

    def used(self, now=None):
        """Somebody clicked or typed here: the control node counts its minutes from now (POST /page-used)."""
        now = now or time.monotonic()
        if self._used and now - self._used < USED_EVERY:
            return False
        self._used = now
        self._call("POST", "/page-used")
        return True

    def locked(self):
        return self.get("/page-lock?auto=1").get("state") == "locked"

    def lock(self):
        """This login answers nothing any more until its person logs in again. The one that comes then is another login: this one is
        logged out with end()."""
        try:
            self._call("POST", "/lock-page")
        except Locked:
            pass

    def end(self):
        """Logged out at the control node, and forgotten here also when it does not answer."""
        try:
            if self._token:
                self._call("POST", "/logout")
        except KiwiError:
            pass
        finally:
            self._token = self.csrf = ""


def _json(body):
    try:
        got = json.loads(body or b"{}")
    except ValueError:
        return {}
    return got if isinstance(got, dict) else {}


def _why(got, status):
    said = got.get("error")
    if said == "role":
        return "Your role does not allow this. It needs %s." % (got.get("needs") or "an admin")
    return said if isinstance(said, str) and said else "The control node refused (%d)." % status
