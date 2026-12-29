"""SCIM 2.0 (RFC 7643, RFC 7644) on the control node, under /scim/v2: Microsoft Entra ID and Okta, through their
on-premises provisioning agent inside the network, and HR tools make, change, disable and delete the network's accounts
(the accounts app, Kanidm) and their groups' members. The owner, 18 Dec 2026: the control node stays private; these
tools reach it through their agent inside the network, never over a public path.

The minimum Entra ID and Okta send, by their docs:

- Users: GET (filter `userName eq "x"`, startIndex, count), GET /Users/ID, POST, PUT, PATCH (active, displayName, name,
  emails), DELETE. `id` is the account's name. A userName that is no account name here is refused (400): the client's
  attribute mapping sends one (Entra: mailNickname or an expression; Okta: a username format). No name is made up from
  a UPN: the client looks the account up by the userName it sent, and a name changed here would never match it again.
- active false: the account's expiry set into the past (Kanidm's way to lock an account: no login anywhere); active
  true takes the expiry away.
- Groups: GET (filter `displayName eq "x"`, excludedAttributes=members), GET /Groups/ID, POST, PUT, PATCH (members add,
  remove, replace; displayName), DELETE. Kanidm's own groups (idm_*, system_*, domain_*) do not exist here; the
  network's own groups (admins, computers, tech, jabber) keep standing, only their members change. The last admin
  who can log in is not taken out, switched off or deleted by a directory (the owner, 28 Dec 2026): 400.
- Entra's older PATCH forms are taken too: `op` in any case ("Replace"), booleans as strings ("False"), members removed
  with a value list, several attributes in one value object without a path.

Each change is `kiwi-server accounts` (control.accounts, in the audit log as `scim`): accounts.sh on the machine with
the accounts app; what is read is its list (control.accounts_read, kept 30 s, asked anew after each change)."""
import contextlib
import datetime
import json
import re
import threading
import time

from . import util
from .util import KiwiError

NAME = re.compile(r"[a-z][a-z0-9_-]{1,31}")
OWN = re.compile(r"(idm|system|domain)_|kiwi_not_admin$")       # Kanidm's own groups (and names), and the one accounts.sh keeps: not through SCIM
RESERVED = {"admin", "idm_admin", "anonymous"}           # Kanidm's own accounts
STANDING = ("admins", "operators", "viewers", "computers", "tech", "jabber")      # the network's own groups: their members change, they stay
MOST = 200                                               # results in one answer at most (filter.maxResults)
MAIL = re.compile(r"[^@\s\"'<>,;]+@[^@\s\"'<>,;]+\.[^@\s\"'<>,;]+")

USER = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
CONFIG = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
RESOURCE_TYPE = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Schema"

NAME_RULE = "2-32 lowercase letters, digits, - and _, starting with a letter"


class ScimError(Exception):
    """An answer in SCIM's error form (RFC 7644 3.12): its status, what is wrong, and scimType where one fits."""

    def __init__(self, status, detail, kind=None):
        super().__init__(detail)
        self.status, self.detail, self.kind = status, detail, kind

    def body(self):
        out = {"schemas": [ERROR], "status": str(self.status), "detail": self.detail}
        if self.kind:
            out["scimType"] = self.kind
        return out


# ---- what Kanidm's lists hold -------------------------------------------------------------------------------------
def _attrs(entry):
    """An entry of accounts.sh's list or groups ({name: [..], ...}), with or without Kanidm's "attrs"."""
    if isinstance(entry, dict) and isinstance(entry.get("attrs"), dict):
        return entry["attrs"]
    return entry if isinstance(entry, dict) else {}


def _vals(v):
    return [v] if isinstance(v, str) else [str(x) for x in v or [] if x is not None]


def _first(a, key):
    return (_vals(a.get(key)) or [""])[0]


def _short(spn):
    """anna@id.papaya.example -> anna."""
    return str(spn).split("@", 1)[0]


def _when(text):
    """Seconds since 1970 of an RFC 3339 time as Kanidm writes it; None when it cannot be read."""
    try:
        t = datetime.datetime.fromisoformat(str(text).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=datetime.timezone.utc)
    return t.timestamp()


def active(a, now):
    """Can the account log in by its dates: no expiry or one still to come, and valid from now or before. An expiry
    that cannot be read counts as past."""
    exp = _first(a, "account_expire")
    if exp:
        t = _when(exp)
        if t is None or t <= now:
            return False
    since = _first(a, "account_valid_from")
    if since:
        t = _when(since)
        if t is not None and t > now:
            return False
    return True


def user_of(a, base, now):
    """A person of Kanidm's list as a SCIM User."""
    name = _first(a, "name")
    display = _first(a, "displayname") or name
    groups = sorted({_short(g) for g in _vals(a.get("memberof"))} - {""})
    return {"schemas": [USER], "id": name, "userName": name, "displayName": display, "name": {"formatted": display},
            "active": active(a, now),
            "emails": [{"value": m, "type": "work", "primary": i == 0} for i, m in enumerate(_vals(a.get("mail")))],
            "groups": [{"value": g, "display": g, "$ref": "%s/Groups/%s" % (base, g)} for g in groups if not OWN.match(g)],
            "meta": {"resourceType": "User", "location": "%s/Users/%s" % (base, name)}}


def group_of(a, base):
    """A group of Kanidm's list as a SCIM Group; its members by their names."""
    name = _first(a, "name")
    members = sorted({_short(m) for m in _vals(a.get("member"))} - {""})
    return {"schemas": [GROUP], "id": name, "displayName": name,
            "members": [{"value": m, "display": m} for m in members],
            "meta": {"resourceType": "Group", "location": "%s/Groups/%s" % (base, name)}}


# ---- what a client sends ------------------------------------------------------------------------------------------
def boolean(v, what="active"):
    """true/false, also as the strings Entra sends without its aadOptscim062020 flag ("True", "False")."""
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip().lower() in ("true", "false"):
        return v.strip().lower() == "true"
    raise ScimError(400, "%s is true or false, not %s" % (what, json.dumps(v)), "invalidValue")


def path_of(text):
    """An attribute's path as compared here: lowercase, spaces collapsed, the core schemas' prefix away
    ("urn:…:core:2.0:User:userName" -> "username", 'emails[type eq "work"].value')."""
    p = " ".join(str(text or "").split())
    for urn in (USER, GROUP):
        if p.lower().startswith(urn.lower() + ":"):
            p = p[len(urn) + 1:]
    return p.lower()


CLAUSE = re.compile(r'\s*([A-Za-z][\w:.$-]*(?:\[[^\]]*\])?(?:\.[\w$]+)?)\s+eq\s+("(?:[^"\\]|\\.)*"|true|false|null)\s*', re.I)
AND = re.compile(r"and\s+", re.I)
USER_FILTERS = ("userName", "id", "displayName", "active", "emails", "emails.value")
GROUP_FILTERS = ("displayName", "id", "members", "members.value")


def parse_filter(text, known):
    """[(path, value)] of a filter of `eq` comparisons joined by `and`: what Entra ID (eq, and) and Okta (eq) send.
    `known`: the paths that can be asked for ("emails[…].value" stands for emails.value)."""
    text = (text or "").strip()
    out, pos = [], 0
    while text:
        m = CLAUSE.match(text, pos)
        if not m:
            raise ScimError(400, 'filter: ATTRIBUTE eq "VALUE", several joined by and', "invalidFilter")
        raw = m.group(2)
        try:
            value = json.loads(raw) if raw.startswith('"') else {"true": True, "false": False, "null": None}[raw.lower()]
        except ValueError:
            raise ScimError(400, "filter: the value %s cannot be read" % raw, "invalidFilter")
        p = path_of(m.group(1))
        if (re.sub(r"\[[^\]]*\]", "", p) if p.startswith("emails[") else p) not in [k.lower() for k in known]:
            raise ScimError(400, "filter on %s only, not %s" % (", ".join(known), m.group(1)), "invalidFilter")
        out.append((p, value))
        pos = m.end()
        if pos >= len(text):
            break
        a = AND.match(text, pos)
        if not a:
            raise ScimError(400, 'filter: ATTRIBUTE eq "VALUE", several joined by and', "invalidFilter")
        pos = a.end()
    return out


def _same(value, want):
    return isinstance(value, str) and value.strip().lower() == want


def user_matches(u, flt):
    for p, v in flt:
        if p in ("username", "id"):
            ok = _same(v, u["id"])
        elif p == "displayname":
            ok = _same(v, u["displayName"].lower())
        elif p == "active":
            ok = u["active"] == boolean(v)
        else:                       # emails, emails.value, emails[type eq "work"].value
            ok = any(_same(v, e["value"].lower()) for e in u["emails"])
        if not ok:
            return False
    return True


def group_matches(g, flt):
    for p, v in flt:
        if p in ("displayname", "id"):
            ok = _same(v, g["id"])
        else:                       # members, members.value
            ok = any(_same(v, m["value"]) for m in g["members"])
        if not ok:
            return False
    return True


ALWAYS = ("schemas", "id", "meta")


def trim(resource, attributes=None, excluded=None):
    """A resource with only the attributes asked for (`attributes`), or without the ones left out (`excludedAttributes`,
    which Entra sends for a group's members); schemas, id and meta always."""
    def names(text):
        out = set()
        for x in str(text or "").split(","):
            x = x.strip()
            if x.lower().startswith("urn:") and ":" in x[4:]:
                x = x.rsplit(":", 1)[1]
            if x:
                out.add(x.split(".")[0].lower())
        return out
    want, drop = names(attributes), names(excluded)
    return {k: v for k, v in resource.items()
            if k.lower() in ALWAYS or ((not want or k.lower() in want) and k.lower() not in drop)}


def listing(resources, query):
    """A ListResponse of one page: startIndex counts from 1, count at most MOST."""
    def number(key, usual):
        try:
            return int(str(query.get(key)).strip()) if query.get(key) not in (None, "") else usual
        except ValueError:
            raise ScimError(400, "%s is a number" % key, "invalidValue")
    start, count = max(1, number("startIndex", 1)), max(0, min(MOST, number("count", MOST)))
    page = [trim(r, query.get("attributes"), query.get("excludedAttributes")) for r in resources[start - 1:start - 1 + count]]
    return {"schemas": [LIST], "totalResults": len(resources), "startIndex": start, "itemsPerPage": len(page), "Resources": page}


def text_of(v, what="displayName"):
    """A display name as Kanidm takes it: 1-100 characters, no control characters, not starting with -."""
    if not isinstance(v, str) or not v.strip() or len(v.strip()) > 100 or any(ord(c) < 32 for c in v) or v.strip().startswith("-"):
        raise ScimError(400, "%s: 1-100 characters, no control characters, not starting with -" % what, "invalidValue")
    return v.strip()


def display_of(b):
    """The display name a User body gives: displayName, else name.formatted, else givenName familyName; None: none."""
    d = b.get("displayName")
    if d in (None, ""):
        n = b.get("name") if isinstance(b.get("name"), dict) else {}
        d = n.get("formatted") or " ".join(str(x) for x in (n.get("givenName"), n.get("familyName")) if x) or None
    return None if d is None else text_of(d)


def _yes(v):
    return v is True or (isinstance(v, str) and v.strip().lower() == "true")


def mail_of(v):
    """The email address of `emails` (the primary one, else the work one, else the first) or of a path's string value;
    None when none is given."""
    if v is None:
        return None
    if isinstance(v, list):
        items = [x for x in v if isinstance(x, dict) and x.get("value")]
        if not items:
            return None
        v = next((x for x in items if _yes(x.get("primary"))), None) or \
            next((x for x in items if str(x.get("type") or "").lower() == "work"), None) or items[0]
    if isinstance(v, dict):
        v = v.get("value")
    m = str(v or "").strip()
    if not m:
        return None
    if len(m) > 254 or m.startswith("-") or not MAIL.fullmatch(m):
        raise ScimError(400, "emails: %s is no email address" % json.dumps(m), "invalidValue")
    return m


def user_name(v):
    """userName as the account's name: lowercase is taken (SCIM compares userName without case), anything else that
    is no account name is refused."""
    if not isinstance(v, str) or not v.strip():
        raise ScimError(400, "userName is missing", "invalidValue")
    n = v.strip().lower()
    if not NAME.fullmatch(n) or OWN.match(n) or n in RESERVED:
        raise ScimError(400, "userName %s is no account name here (%s). Send one through the attribute mapping: in Entra "
                             "ID mailNickname or an expression, in Okta a username format" % (json.dumps(v), NAME_RULE),
                        "invalidValue")
    return n


def group_name(v):
    if not isinstance(v, str) or not v.strip():
        raise ScimError(400, "displayName is missing", "invalidValue")
    n = v.strip().lower()
    if OWN.match(n):
        raise ScimError(400, "displayName %s: Kanidm's own groups (idm_*, system_*, domain_*) are not made or changed "
                             "through SCIM" % json.dumps(v), "invalidValue")
    if not NAME.fullmatch(n):
        raise ScimError(400, "displayName %s is no group name here (%s). Send one through the attribute mapping, or name "
                             "the group so" % (json.dumps(v), NAME_RULE), "invalidValue")
    return n


def member_names(v):
    """The account names of `members` ([{value}], also a single {value} or a bare name)."""
    if v is None:
        return []
    items = v if isinstance(v, list) else [v]
    out = []
    for x in items:
        n = x.get("value") if isinstance(x, dict) else x
        if not isinstance(n, str) or not NAME.fullmatch(n.strip().lower()):
            raise ScimError(400, "members: %s is no account here" % json.dumps(n), "invalidValue")
        out.append(n.strip().lower())
    return out


def operations(body):
    """[(op, path, value)] of a PATCH body; op in lowercase (Entra sends Add, Replace, Remove)."""
    if not isinstance(body, dict):
        raise ScimError(400, "a PatchOp: {schemas, Operations: [{op, path, value}]}", "invalidSyntax")
    ops = body.get("Operations", body.get("operations"))
    if not isinstance(ops, list) or not ops:
        raise ScimError(400, "a PatchOp: {schemas, Operations: [{op, path, value}]}", "invalidSyntax")
    out = []
    for o in ops:
        if not isinstance(o, dict):
            raise ScimError(400, "each operation is an object: {op, path, value}", "invalidSyntax")
        op = str(o.get("op") or o.get("Op") or "").strip().lower()
        if op not in ("add", "replace", "remove"):
            raise ScimError(400, "op is add, replace or remove, not %s" % json.dumps(o.get("op")), "invalidSyntax")
        path = o.get("path", o.get("Path"))
        value = o.get("value", o.get("Value"))
        if path in (None, ""):
            if op == "remove":
                raise ScimError(400, "remove needs a path", "noTarget")
            if not isinstance(value, dict):
                raise ScimError(400, "an operation without a path has an object as its value", "invalidSyntax")
            out += [(op, k, v) for k, v in value.items()]       # (Entra: several attributes in one value)
        else:
            out.append((op, str(path), value))
    return out


# ---- the endpoints ------------------------------------------------------------------------------------------------
def _attr(name, kind="string", multi=False, required=False, mutability="readWrite", unique="none", subs=None, refs=None,
          desc=""):
    a = {"name": name, "type": kind, "multiValued": multi, "description": desc, "required": required, "caseExact": False,
         "mutability": mutability, "returned": "default", "uniqueness": unique}
    if subs:
        a["subAttributes"] = subs
    if refs:
        a["referenceTypes"] = refs
    return a


def schemas(base):
    user = {"schemas": [SCHEMA], "id": USER, "name": "User", "description": "An account of the network (Kanidm)",
            "attributes": [
                _attr("userName", required=True, unique="server", desc="The account's name, its id: " + NAME_RULE),
                _attr("name", "complex", subs=[_attr("formatted"), _attr("givenName"), _attr("familyName")],
                      desc="Makes the display name when no displayName comes"),
                _attr("displayName"),
                _attr("active", "boolean", desc="false: no login anywhere"),
                _attr("emails", "complex", multi=True, subs=[_attr("value"), _attr("type"), _attr("primary", "boolean")],
                      desc="One address is kept: the primary, else the work one"),
                _attr("groups", "complex", multi=True, mutability="readOnly",
                      subs=[_attr("value", mutability="readOnly"), _attr("$ref", "reference", mutability="readOnly", refs=["Group"]),
                            _attr("display", mutability="readOnly")])],
            "meta": {"resourceType": "Schema", "location": "%s/Schemas/%s" % (base, USER)}}
    group = {"schemas": [SCHEMA], "id": GROUP, "name": "Group", "description": "A group of the network's accounts",
             "attributes": [
                 _attr("displayName", required=True, unique="server", desc="The group's name, its id: " + NAME_RULE),
                 _attr("members", "complex", multi=True, subs=[_attr("value"), _attr("display", mutability="readOnly")])],
             "meta": {"resourceType": "Schema", "location": "%s/Schemas/%s" % (base, GROUP)}}
    return [user, group]


def resource_types(base):
    return [{"schemas": [RESOURCE_TYPE], "id": n, "name": n, "endpoint": e, "description": d, "schema": s,
             "meta": {"resourceType": "ResourceType", "location": "%s/ResourceTypes/%s" % (base, n)}}
            for n, e, s, d in (("User", "/Users", USER, "The network's accounts"),
                               ("Group", "/Groups", GROUP, "Groups of the network's accounts"))]


def service_provider_config(base):
    return {"schemas": [CONFIG], "patch": {"supported": True},
            "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
            "filter": {"supported": True, "maxResults": MOST}, "changePassword": {"supported": False},
            "sort": {"supported": False}, "etag": {"supported": False},
            "authenticationSchemes": [{"type": "oauthbearertoken", "name": "SCIM token",
                                       "description": "The bearer token made under Accounts on the control page", "primary": True}],
            "meta": {"resourceType": "ServiceProviderConfig", "location": base + "/ServiceProviderConfig"}}


class Scim:
    """The SCIM API over the network's accounts. `run(*argv)`: a change (`kiwi-server accounts NETWORK …`), `read(*argv)`:
    a read of the same, kept a while. Requests run one at a time: each is a login of its own at Kanidm."""

    def __init__(self, run, read, clock=time.time, before_change=None, anew=None, turn=None):
        self.run, self.read, self.clock = run, read, clock
        self.before_change = before_change
        self.anew = anew or (lambda: None)      # what `read` kept is dropped: who is an admin is asked now
        self.gate = threading.Lock()
        self.turn = turn or contextlib.nullcontext      # (Control.accounts_alone: from the look at who is an admin until the change is made)

    WAIT = 30           # seconds a request waits for the one before it, as for another change of the accounts (Control.ACCOUNTS_WAIT)

    def handle(self, method, path, query=None, body=None, base=""):
        """(status, JSON body or None) of one request; `path`: what follows /scim/v2/ ("Users/anna")."""
        try:
            if not self.gate.acquire(timeout=self.WAIT):
                raise ScimError(503, "another request is still under way: try again in a moment")
            try:
                with contextlib.ExitStack() as self._held:
                    self._writing = self._alone = False
                    return self._handle(str(method).upper(), [p for p in str(path or "").split("/") if p], query or {}, body,
                                        base.rstrip("/"))
            finally:
                self.gate.release()
        except ScimError as e:
            return e.status, e.body()

    def _handle(self, method, parts, query, body, base):
        kind, rest = (parts[0].lower(), parts[1:]) if parts else ("", [])
        if kind in ("serviceproviderconfig", "resourcetypes", "schemas"):
            if method != "GET":
                raise ScimError(405, "%s is read only" % parts[0])
            if kind == "serviceproviderconfig" and not rest:
                return 200, service_provider_config(base)
            found = resource_types(base) if kind == "resourcetypes" else schemas(base)
            if not rest:
                return 200, {"schemas": [LIST], "totalResults": len(found), "startIndex": 1, "itemsPerPage": len(found),
                             "Resources": found}
            one = next((x for x in found if len(rest) == 1 and x["id"].lower() == rest[0].lower()), None)
            if one is None:
                raise ScimError(404, "no %s %s" % (parts[0], "/".join(rest)))
            return 200, one
        if kind == "users":
            return self.users(method, rest, query, body, base)
        if kind == "groups":
            return self.groups(method, rest, query, body, base)
        if kind in ("bulk", "me"):
            raise ScimError(501, "%s is not offered here" % parts[0])
        raise ScimError(404, "under /scim/v2: Users, Groups, ServiceProviderConfig, ResourceTypes, Schemas")

    def _an_admin_stays(self, off=(), out=()):
        """A directory never takes the network's last admin away: a wrong filter there would leave nobody who manages the
        network with an account. `off`: accounts that go or are switched off, `out`: accounts that leave the group. The control
        page can, asked first."""
        if not self._alone:
            try:
                self._held.enter_context(self.turn())
            except (KiwiError, util.Busy) as e:
                raise ScimError(503, str(e))
            self._alone = True
        self.anew()
        people, now = self.people(), self.clock()
        have = {_short(m) for m in _vals((self.all_groups().get("admins") or {}).get("member"))}
        left = {n for n in have if n in people and active(people[n], now)}
        if left and not left - set(off) - set(out):
            raise ScimError(400, "%s: make another one first, or do it on the control page"
                                 % (("%s is the network's last admin" if len(left) == 1 else "%s are the network's last admins")
                                    % ", ".join(sorted(left))), "mutability")

    # -- calls into the accounts --
    def _call(self, fn, *argv):
        if fn is self.run and self.before_change and not self._writing:
            # Check once, just before the first write. An inactive account takes create and disable together.
            self.before_change()
            self._writing = True
        try:
            return fn(*argv)
        except KiwiError as e:
            said = str(e)
            m = re.search(r"accounts: (.*)", said)
            detail = m.group(1) if m else said
            if "exists already" in said:
                raise ScimError(409, detail, "uniqueness")
            if "no account" in said:
                raise ScimError(404, detail)
            if "did not take" in said or "a name is" in said:
                raise ScimError(400, detail, "invalidValue")
            raise ScimError(503, "the accounts did not answer: %s" % detail)

    def people(self):
        got = self._call(self.read, "list")
        out = {}
        for e in got if isinstance(got, list) else []:
            a = _attrs(e)
            n = _first(a, "name")
            if NAME.fullmatch(n) and not OWN.match(n) and n not in RESERVED:
                out[n] = a
        return out

    def all_groups(self):
        got = self._call(self.read, "groups")
        out = {}
        for e in got if isinstance(got, list) else []:
            a = _attrs(e)
            n = _first(a, "name")
            if NAME.fullmatch(n) and not OWN.match(n):
                out[n] = a
        return out

    def person(self, uid):
        a = self.people().get(str(uid).lower())
        if a is None:
            raise ScimError(404, "no account %s" % uid)
        return a

    def group(self, gid):
        a = self.all_groups().get(str(gid).lower())
        if a is None:
            raise ScimError(404, "no group %s" % gid)
        return a

    # -- Users --
    def users(self, method, rest, query, body, base):
        if len(rest) > 1:
            raise ScimError(404, "no such resource")
        if not rest:
            if method == "GET":
                flt = parse_filter(query.get("filter"), USER_FILTERS)
                now = self.clock()
                found = [u for u in (user_of(a, base, now) for _n, a in sorted(self.people().items())) if user_matches(u, flt)]
                return 200, listing(found, query)
            if method == "POST":
                return 201, self.user_create(body, base)
            raise ScimError(405, "Users: GET or POST; one account at Users/ID")
        uid = rest[0]
        if method == "GET":
            return 200, trim(user_of(self.person(uid), base, self.clock()), query.get("attributes"), query.get("excludedAttributes"))
        if method == "PUT":
            return 200, self.user_put(uid, body, base)
        if method == "PATCH":
            return 200, self.user_patch(uid, body, base)
        if method == "DELETE":
            self.person(uid)
            self._an_admin_stays(off=[uid.lower()])
            self._call(self.run, "delete", uid.lower())
            return 204, None
        raise ScimError(405, "Users/ID: GET, PUT, PATCH or DELETE")

    def user_create(self, body, base):
        if not isinstance(body, dict):
            raise ScimError(400, "a User: {schemas, userName, displayName, emails, active}", "invalidSyntax")
        name = user_name(body.get("userName"))
        display = display_of(body) or name
        mail = mail_of(body.get("emails"))
        on = boolean(body["active"]) if body.get("active") is not None else True
        if name in self.people():
            raise ScimError(409, "userName %s is taken" % name, "uniqueness")
        # no reset link: one nobody reads stayed valid for a day (accounts 1.4.2; an older one makes it as before).
        # The person's own link: Reset link on the page.
        self._call(self.run, "create", name, display, mail or "", "--no-link", *([] if on else ["--disabled"]))
        if not on:
            try:
                off = not active(self.person(name), self.clock())
            except (ScimError, KiwiError):
                off = False
            if not off:             # (an accounts app from before 1.10.2 made it as before, or nobody can say)
                self._call(self.run, "disable", name)
        return user_of(self.person(name), base, self.clock())

    def _change(self, name, a, display=None, mail=None, on=None):
        """What differs from the account as it is: one update, and an enable or disable."""
        d = display if display is not None and display != (_first(a, "displayname") or name) else ""
        mails = [m.lower() for m in _vals(a.get("mail"))]
        m = mail if mail and mail.lower() != (mails[0] if mails else "") else ""
        changed = False
        if on is False and active(a, self.clock()):
            self._an_admin_stays(off=[name])            # (before anything is written)
        if d or m:
            self._call(self.run, "update", name, d, m)
            changed = True
        if on is not None and on != active(a, self.clock()):
            self._call(self.run, "enable" if on else "disable", name)
            changed = True
        return changed

    def user_put(self, uid, body, base):
        a = self.person(uid)
        name = _first(a, "name")
        if not isinstance(body, dict):
            raise ScimError(400, "a User: {schemas, userName, displayName, emails, active}", "invalidSyntax")
        if body.get("userName") is not None and not _same(body["userName"], name):
            raise self._renamed()
        self._change(name, a, display_of(body), mail_of(body.get("emails")),
                     boolean(body["active"]) if body.get("active") is not None else None)
        return user_of(self.person(name), base, self.clock())

    @staticmethod
    def _renamed():
        return ScimError(400, "userName is the account's name and its id: it does not change. Make a new account "
                              "instead, or send the same userName", "mutability")

    def user_patch(self, uid, body, base):
        a = self.person(uid)
        name = _first(a, "name")
        display = named = mail = on = None
        given = {}
        for op, path, value in operations(body):
            p = path_of(path)
            if op == "remove":
                if p == "displayname":
                    display = name
                continue                                # (nothing else is taken away here)
            if p in ("username", "id"):
                if not _same(value, name):
                    raise self._renamed()
            elif p == "active":
                on = boolean(value)
            elif p == "displayname":
                display = text_of(value)
            elif p == "name.formatted":
                named = text_of(value)
            elif p in ("name.givenname", "name.familyname"):
                given[p] = value
            elif p == "name" and isinstance(value, dict):
                named = display_of({"name": value}) or named
            elif p.startswith("emails"):
                mail = mail_of(value) or mail
            # (externalId, title, phone numbers, the enterprise extension …: not kept here)
        if display is None and named is None and given.get("name.givenname") and given.get("name.familyname"):
            named = text_of("%s %s" % (given["name.givenname"], given["name.familyname"]))
        if self._change(name, a, display if display is not None else named, mail, on):
            a = self.person(name)
        return user_of(a, base, self.clock())

    # -- Groups --
    def groups(self, method, rest, query, body, base):
        if len(rest) > 1:
            raise ScimError(404, "no such resource")
        if not rest:
            if method == "GET":
                flt = parse_filter(query.get("filter"), GROUP_FILTERS)
                found = [g for g in (group_of(a, base) for _n, a in sorted(self.all_groups().items())) if group_matches(g, flt)]
                return 200, listing(found, query)
            if method == "POST":
                return 201, self.group_create(body, base)
            raise ScimError(405, "Groups: GET or POST; one group at Groups/ID")
        gid = rest[0]
        if method == "GET":
            return 200, trim(group_of(self.group(gid), base), query.get("attributes"), query.get("excludedAttributes"))
        if method in ("PUT", "PATCH"):
            a = self.group(gid)
            name = _first(a, "name")
            have = {_short(m) for m in _vals(a.get("member"))}
            want = self._put_members(name, have, body) if method == "PUT" else self._patch_members(name, have, body)
            if name == "admins" and have - want:
                self.anew()
                people, now = self.people(), self.clock()
                if not any(n in people and active(people[n], now) for n in want - have):    # (they go in first)
                    self._an_admin_stays(out=have - want)
                else:                   # and only once they are really in, the others go
                    self._members(name, sorted(want - have), [])
                    self._an_admin_stays(out=have - want)
                    have |= want
            if self._members(name, sorted(want - have), sorted(have - want)):
                a = self.group(name)
            return 200, trim(group_of(a, base), query.get("attributes"), query.get("excludedAttributes"))
        if method == "DELETE":
            name = _first(self.group(gid), "name")
            if name in STANDING:
                raise ScimError(400, "%s is one of the network's own groups (%s): its members change, the group stays"
                                     % (name, ", ".join(STANDING)), "mutability")
            got = self._call(self.run, "group", name, "delete") or {}
            if got.get("exists"):
                raise ScimError(503, "Kanidm did not delete the group %s" % name)
            return 204, None
        raise ScimError(405, "Groups/ID: GET, PUT, PATCH or DELETE")

    def group_create(self, body, base):
        if not isinstance(body, dict):
            raise ScimError(400, "a Group: {schemas, displayName, members}", "invalidSyntax")
        name = group_name(body.get("displayName"))
        members = member_names(body.get("members"))
        if name in self.all_groups() or name in self.people() or name in RESERVED:
            raise ScimError(409, "displayName %s is taken" % name, "uniqueness")
        got = self._call(self.run, "group", name, "make") or {}
        if not got.get("exists"):
            raise ScimError(503, "Kanidm did not make the group %s" % name)
        self._members(name, sorted(set(members)), [])
        return group_of(self.group(name), base)

    def _renamed_group(self, value, name):
        if value is not None and not _same(value, name):
            raise ScimError(400, "displayName is the group's name and its id: it does not change. Make a new group "
                                 "instead, or send the same displayName", "mutability")

    def _put_members(self, name, have, body):
        if not isinstance(body, dict):
            raise ScimError(400, "a Group: {schemas, displayName, members}", "invalidSyntax")
        self._renamed_group(body.get("displayName"), name)
        return set(member_names(body.get("members"))) if "members" in body else set(have)

    def _patch_members(self, name, have, body):
        want = set(have)
        for op, path, value in operations(body):
            p = path_of(path)
            one = re.fullmatch(r'members\[value eq "([^"]*)"\]', p)
            if one:
                if op != "remove":
                    raise ScimError(400, "members[value eq …]: remove only", "invalidPath")
                want.discard(one.group(1))
            elif p in ("members", "members.value"):
                names = set(member_names(value))
                if op == "add":
                    want |= names
                elif op == "replace":
                    want = names
                else:                                   # remove: these (Entra without its flag), or all of them
                    want = want - names if value not in (None, [], "") else set()
            elif p == "displayname":
                if op != "remove":
                    self._renamed_group(value, name)
            # (externalId, id: not kept here)
        return want

    def _members(self, name, add, remove):
        """Accounts into and out of the group, a hundred to a call; True when anything was changed. Twenty where each becomes a
        Unix account as well (accounts.sh): that takes a second or two each, and the accounts wait for the call."""
        most = 20 if name in ("admins", "computers", "tech") else 100
        if add:
            people = self.people()
            unknown = [n for n in add if n not in people]
            if unknown:
                raise ScimError(400, "members: no account %s" % ", ".join(unknown[:10]), "invalidValue")
        for what, names in (("add", add), ("remove", remove)):
            for i in range(0, len(names), most):
                self._call(self.run, "group", name, what, *names[i:i + most])
        return bool(add or remove)
