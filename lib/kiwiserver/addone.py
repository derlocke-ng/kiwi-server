"""One "Add a phone or computer", the same on the control page, in the app and over the API (the
owner, 8 Dec 2026: "just add what it is, smartphone or pc/laptop (managed/unmanaged)"). What it is
comes first, then only what that kind needs:

    phone     a smartphone. *Controller* on: one QR code for the Kiwi app (`phone_link`)
              that puts the phone on the VPN and joins it as a controller (it may manage the network).
              Not ticked: its VPN config as a QR code (Kiwi's VPN, or the WireGuard app).
    desktop   a PC or laptop with the network's agent (Kiwi Agent): its join code, its install media.
    managed   the same as a managed desktop: a company's computer, its people log in with the network's
              accounts.
    vpn       a PC or laptop with only its VPN config; it may manage the network too (an invite link
              for Kiwi Server on it).

The phone's one QR code works with one scan from anywhere: before the phone has the VPN, the control
node is not reachable (it answers on the VPN, and at home on the LAN only). So the code carries a
one-time VPN config besides the invite: the Kiwi app starts the VPN with it, joins over it, makes its
own WireGuard key and its own place on the VPN (POST /api/devices with public_key), switches to it and
takes the one-time place off (DELETE /api/devices/NAME-join). The control node takes that place off by
itself as well: when the invite runs out unused, and an hour after the join (control.sweep_phone_codes).
"""
import base64
import re
import urllib.parse
import zlib

from . import may, scim
from .util import KiwiError

KINDS = (
    ("phone", "Smartphone", "VPN, or a controller"),
    ("pc", "PC or laptop", "Desktop or VPN only"),
)
TITLES = {"phone": "Add smartphone", "pc": "Add PC"}         # (three words at most)
KINDS_ALONE = (("phone", "Smartphone", "A controller, with the Kiwi app"), ("pc", "PC or laptop", "Desktop"))   # without a master: no VPN

PC_WAYS = (
    ("desktop", "Desktop", "Kiwi Agent; its person is admin"),
    ("managed", "Managed desktop", "Kiwi Agent; logins from Accounts"),
    ("vpn", "VPN only", "A WireGuard config"),
)

# a managed desktop without a machine that runs Accounts: it could be added, but nobody could log in to it, and its
# profile (clientagent.managed_of) failed every time without a word (16 Dec 2026)
NO_ACCOUNTS = "No Accounts app yet. Add it first: the logins come from it."


def missing(way, hosts):
    """What a way of adding needs and the network lacks, or "". `hosts`: the machines as `list --porcelain` has them;
    None (the list could not be read): nothing is claimed."""
    if way != "managed" or hosts is None or any("accounts" in (h.get("modules") or []) for h in hosts):
        return ""
    return NO_ACCOUNTS


# what each step asks
ASK = {"kind": "Kind", "way": "Management", "what": "Name and group"}

GROUP = "Group"
GROUP_INFO = "It decides what the device may reach: see Access rules. A pentest system gets a group of its own."
# a device that may manage the network is a controller (the owner, 8 Dec 2026: the project's word)
MANAGE = "Controller"
# (the switch picks the group, never the group the switch: the owner, 30 Dec 2026, on Kiwi's form)
MANAGE_SAYS, NO_ADMIN_GROUP = "This device may manage your network.", "No group opens the admin services."
MANAGE_INFO_PHONE = "With the Kiwi app. Switched on, it gets a group that opens the admin services."
MANAGE_INFO_PC = ("With Kiwi Server: its controller invite is shown next. Switched on, it gets a group that opens the admin "
                  "services.")
TRAFFIC = "VPN traffic"
TRAFFIC_CHOICES = (("everything", "Full tunnel"), ("network", "Split tunnel"))
TRAFFIC_INFO = ("Full tunnel: everything goes through the VPN, the Internet through a master. Split tunnel: only your "
                "network does.")
# a phone's: beside its choice, on the page and in Kiwi Server (tried with Kiwi, 22 Dec 2026)
TUNNEL_INFO_PHONE = ("Full: its Internet too. Split: only the network; with Android's Block connections without VPN it then has "
                     "no Internet.")
TUNNEL_LOCK = "With Android's Block connections without VPN it then has no Internet."      # ...and where a phone's is changed
# the admin decides whether who uses a phone may change its tunnel (the owner, 22 Dec 2026); the desktops' choice has the same words
TUNNEL_CHOICE, TUNNEL_CHOICE_SAYS = "User choice", "The person may change it"
TUNNEL_CHOICE_INFO = "On: they choose full or split tunnel in the Kiwi app. An admin always may."
ON_VPN_INFO = "Its machine agent sets up its VPN connection and keeps it."

# each form's button, what follows it, and where the page posts it
GO = {"phone": "Make QR code", "vpn": "Add device", "desktop": "Add desktop", "managed": "Add desktop"}
NEXT = {"desktop": "Next: its enrolment code.", "managed": "Next: its enrolment code."}
ROUTES = {"phone": "/add/phone", "vpn": "/add/vpn", "desktop": "/devices/computer-add", "managed": "/devices/computer-add"}


PERSON = "Person"
PERSON_INFO = "If this person leaves, this device is removed too."
PERSON_INFO_CONTROLLER = "Activity names this person. If they leave, this controller is removed too."
PERSON_RULE = "[a-z0-9][a-z0-9._-]{0,63}"           # (control.PERSON)


NEW_ACCOUNT = "+"       # outside both account and person names
ACCOUNT_ROLES = [(r, r.title()) for r in may.ROLES] + [("tech", "Tech")]
DISPLAY_HELP = "Leave Display name empty to use the account name."


def account_display(display):
    if not display.strip():
        return ""
    try:
        return scim.text_of(display)
    except scim.ScimError:
        raise KiwiError("Use up to 100 printable characters for the display name. Start with a character other than a dash.")


def create_args(name, display):
    """The same account rules and command in Accounts and Add, on the page and in Kiwi Server."""
    name = name.strip().lower()
    if not scim.NAME.fullmatch(name):
        raise KiwiError("Use 2 to 32 lowercase letters, digits, dashes or underscores. Start with a letter.")
    display = account_display(display)
    return ["create", name] + ([display] if display else [])


def person_args(values, controller):
    """The Person choice as arguments to control add or invite, omitting hidden fields."""
    person = values.get("person")
    if person != NEW_ACCOUNT:
        return ["--person", person] if person else []
    args = ["--new-account", values.get("new_account") or ""]
    if values.get("display"):
        args += ["--display", values["display"]]
    if controller and values.get("role"):
        args += ["--role", values["role"]]
    return args


def person_field(people, controller=False, there=False, managed=False):
    """Whose a new device or controller is (persons.Persons.choices): one of the accounts, or a name that is typed once and offered
    again. A device may stay without; at a controller it is asked. A list of dicts, empty where nobody is asked (`people` None).
    Accounts that are not up yet have nobody to choose: a new device is not asked then (one that is `there` has its page all the
    same), and a controller starts with its own name."""
    if not people:
        return []
    nobody = people["accounts"] and not people["names"]
    create = people["accounts"] and (people.get("new_account") or people.get("pending")) and not there
    if nobody and not controller and not there and not create:
        return []
    f = {"name": "person", "label": PERSON, "help": PERSON_INFO_CONTROLLER if controller else PERSON_INFO, "required": controller and people["accounts"] and not nobody,
         "default": people.get("mine") or ("-" if nobody else "") if controller else ""}
    if not people["accounts"]:
        return [dict(f, type="text", pattern=PERSON_RULE, most=64, suggestions=[n for n, _l in people["names"]])]
    first = [("", "Choose…")] * (not f["default"]) if controller else [("", "Nobody")]
    last = [("*", "Shared: whoever is logged in"), ("-", "Nobody: its own name")] if controller else []
    if create:
        last.append((NEW_ACCOUNT, "New account…"))
    out = [dict(f, type="choice", choices=[{"value": v, "label": label} for v, label in first + list(people["names"]) + last])]
    if create:
        out += [dict(name="new_account", label="Account name", type="text", pattern=scim.NAME.pattern,
                     required=True, default="", when="new_account", placeholder="carla"),
                dict(name="display", label="Display name", type="text", help=DISPLAY_HELP, required=False, default="", when="new_account",
                     placeholder="Carla Berg")]
        if not managed:
            out.append(dict(name="role", label="Role", type="choice", default="", required=True, when="new_controller",
                            help="Tech opens the terminal and KVM of managed desktops. On the control page Tech is a Viewer.",
                            choices=[{"value": v, "label": label} for v, label in [("", "Choose…")] + ACCOUNT_ROLES]))
    return out


def fields(way, groups=(), pick="", name="", alone=False, people=None):
    """The fields of a way's form (`phone`, or one of PC_WAYS), as addflow.fields has a machine's: the control page
    (ui.add_device_place), Kiwi Server (DeviceDialog) and Kiwi draw these. `groups`: groups(); `pick`: the group chosen
    first; `alone`: the network has no master, so a desktop is asked nothing about a VPN; `people`: whose it may be (person_field)."""
    f = lambda n, label, kind, help="", default=None, **more: dict(    # noqa: E731
        {"name": n, "label": label, "type": kind, "help": help, "required": False, "default": default}, **more)
    phone, agent = way == "phone", way in ("desktop", "managed")
    out = [f("name", "Name", "text", default=name, required=True, pattern="[a-z0-9][a-z0-9-]*",
             placeholder="annas-phone" if phone else "work-laptop" if way == "vpn" else "annas-laptop",
             **({"most": 28} if phone else {}))]
    whose = person_field(people, managed=way == "managed")
    out += [x for x in whose if x["name"] != "role"]
    if way != "managed":
        says, may = manage_says(groups)
        out.append(f("manage", MANAGE, "check", MANAGE_INFO_PHONE if phone else MANAGE_INFO_PC, phone and opens_admin(groups, pick),
                     sub=says, **({} if may else {"shut": True})))
        out += [x for x in whose if x["name"] == "role"]        # (shown while Controller is on: right under it)
    if agent and not alone:
        out.append(f("vpn", "On the VPN", "check", ON_VPN_INFO, True))
    if groups:
        out.append(f("group", GROUP, "choice", GROUP_INFO, pick or None, choices=[
            {"value": g["name"], "label": g["name"], "sub": g.get("says") or "", "admin": opens_admin(groups, g["name"])}
            for g in groups] + [{"value": "none", "label": "No group", "sub": "Reaches nothing until it is in one", "admin": False}]))
    if not (agent and alone):
        out.append(f("traffic", TRAFFIC, "choice", TUNNEL_INFO_PHONE if phone else TRAFFIC_INFO, traffic_default(way),
                     choices=[{"value": k, "label": t} for k, t in TRAFFIC_CHOICES]))
    if phone:           # (shown while Controller is on: the Kiwi app is what changes it)
        out.append(f("tunnel_choice", TUNNEL_CHOICE, "check", TUNNEL_CHOICE_INFO, False, sub=TUNNEL_CHOICE_SAYS))
    return out


# what a person does with a QR code (the owner, 8 Dec 2026: Kiwi carries the phone's VPN; the WireGuard
# app only for what has no Kiwi)
KIWI_JOIN = "Open the Kiwi app on the phone: Join as controller, and scan this."
KIWI_VPN = ("Open the Kiwi app on the phone: VPN on its start screen (or More → VPN), Scan a device's QR code, "
            "and scan this.")
WITHOUT_KIWI = ("A phone or PC without the Kiwi app (an iPhone, a laptop): the WireGuard app, +, Scan from QR code; "
                "on a laptop, import the WireGuard config.")

# Android's own VPN settings, in Android's words: Kiwi keeps its VPN on by itself (kiwi-app#58), so blocking is not
# asked for; what it costs is said
ANDROID_VPN = ("The Kiwi app keeps its VPN on automatically. Android's own Always-on VPN and Block connections without VPN are not "
               "needed: with Block connections without VPN the phone has no network at all while the VPN is down.")

# a phone's name is its name as a controller too: that name's rule
PHONE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,27}$")
JOIN_SUFFIX = "-join"


def bootstrap_name(name):
    """The one-time place on the VPN of a phone that joins: NAME-join."""
    return name + JOIN_SUFFIX


def traffic_split(traffic):
    """"network" -> only the network through the VPN (a split config); anything else: everything."""
    return str(traffic or "").strip().lower() in ("network", "split", "split tunnel", "only the network")


def traffic_default(kind):
    """What goes through a new device's VPN unless it is chosen: a desktop with the network's agent only the network, as it
    always was; a managed desktop, a phone and a computer with only its VPN everything."""
    return "network" if kind == "desktop" else "everything"


def groups(rows, names, default=""):
    """The groups a new device may go into, each with what it may reach in the Access rules page's words:
    [{name, says, admin, default}]. `rows`: the "group" rows of `kiwi-server access --porcelain` (who);
    `names`: the network's groups. A group the rows do not know keeps an empty `says` and `admin` None:
    not known."""
    from . import access
    by = {r.get("name"): r for r in rows or [] if r.get("kind") == "group"}
    out = []
    for n in sorted(names or by):
        r = by.get(n)
        out.append({"name": n, "says": access.group_words(r) if r else "", "admin": r.get("opens_admin", bool(r.get("admin"))) if r else None,
                    "no_admin": (r or {}).get("no_admin", access.blocks_admin(r or {})), "default": n == default})
    return out


def opens_admin(choices, group):
    """Is Controller ticked by itself for `group`: does a device in it open the admin pages (the control page
    among them)? Not known, or a network without groups: no."""
    got = next((c for c in choices or [] if c["name"] == group), None)
    return bool(got and got["admin"] is True and not got.get("no_admin"))


def manage_says(choices):
    """(the line at Controller, whether it can be switched on): not where no group opens the admin pages. Not known: it can, and
    manage_refused says why not."""
    shut = bool(choices) and all(c["admin"] is not None and not opens_admin(choices, c["name"]) for c in choices)
    return (NO_ADMIN_GROUP, False) if shut else (MANAGE_SAYS, True)


def controller_groups(choices, manage):
    """The names Group offers, in its order: a controller's only those that open the admin pages (none known: all of them)."""
    names = [c["name"] for c in choices or []] + ["none"]
    return manage and [n for n in names if opens_admin(choices, n)] or names


def manage_refused(choices, group):
    """Why a device in `group` (several: a list, or with commas) cannot be a controller, or "": over the VPN it reaches the control
    page only in a group that opens the admin pages, and in none that blocks them. Not known (the rules could not be read): refused. A network without groups:
    a device in none reaches what the plain mesh reaches, the admin pages among them."""
    names = [g for g in (group.split(",") if isinstance(group, str) else group or []) if g]
    mine = [c for c in choices or [] if c["name"] in names]
    shut = next((c["name"] for c in mine if c.get("no_admin")), "")
    if shut:
        return "The group %s blocks the admin services a controller needs, including the control page." % shut
    got = next((c for c in mine if c["admin"] is True), None) or next((c for c in mine if c["admin"] is None), None) or (mine or [None])[0]
    group = ", ".join(names)
    if not choices or (got is not None and got["admin"] is True):
        return ""
    if got is not None and got["admin"] is None:
        return "The admin permissions for %s could not be read." % group
    return "The group %s does not open the admin services a controller needs, including the control page." % (group or "(none)")


def phone_link(url, code, name, group="", config=""):
    """The one QR code of a phone that may manage the network: the invite (the control node's address and
    its one-time code, after the # that a browser never sends), the name the phone joins as, the group its
    own place on the VPN goes into, and, where the network has a VPN, the one-time VPN config that reaches the
    control node before the phone has its own (zlib, then base64url without padding):

        https://control.DOMAIN/#join=CODE&as=NAME&group=GROUP&vpn=CONFIG
    """
    parts = ["join=" + code, "as=" + urllib.parse.quote(name, safe="")]
    if group:
        parts.append("group=" + urllib.parse.quote(group, safe=""))
    if config:
        parts.append("vpn=" + base64.urlsafe_b64encode(zlib.compress(config.encode(), 9)).decode().rstrip("="))
    return "%s/#%s" % (url.rstrip("/"), "&".join(parts))


KIWI_PACKAGE = "io.github.derlocke_ng.kiwi"


def app_link(link, android=False):
    """The phone's code as a link that opens the Kiwi app (it registers kiwi://): the same text with the scheme
    kiwi:// in place of https://, so the app takes it straight into joining as a controller. `android`: for a browser on the
    phone itself, a link that names Kiwi's package: any app can register kiwi://, and the code is a controller's. An
    intent: link keeps the # for itself, so what stands after it comes as `f` (Kiwi reads it since 0.1.344)."""
    rest = str(link).split("://", 1)[-1]
    host, _, fragment = rest.partition("/#")
    if android and fragment:
        return "intent://%s/?f=%s#Intent;scheme=kiwi;package=%s;end" % (host, urllib.parse.quote(fragment, safe=""), KIWI_PACKAGE)
    return "kiwi://" + rest


def read_phone_link(link):
    """{url, code, name, group, config} of a phone's QR code (`phone_link`); a plain invite link
    (https://control.DOMAIN/#join=CODE) gives its url and code and the rest empty. ValueError: neither."""
    url, sep, frag = str(link or "").strip().partition("#")
    if not sep or not url.startswith(("https://", "http://")):
        raise ValueError("not a link of the control page")
    got = dict(p.partition("=")[::2] for p in frag.split("&") if p)
    if not got.get("join") or "." not in got["join"]:
        raise ValueError("no invite in it")
    config = ""
    if got.get("vpn"):
        raw = got["vpn"] + "=" * (-len(got["vpn"]) % 4)
        config = zlib.decompress(base64.urlsafe_b64decode(raw)).decode()
    return {"url": url.rstrip("/"), "code": got["join"], "name": urllib.parse.unquote(got.get("as", "")),
            "group": urllib.parse.unquote(got.get("group", "")), "config": config}
