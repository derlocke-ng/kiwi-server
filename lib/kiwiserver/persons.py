"""Whose a device is (backlog 742): the name of a person at a VPN device or a desktop, beside whose the controllers are
(secrets/controllers.json, Control.set_person). With the accounts app the name is an account's, without it one that
somebody typed once. It gives nobody a right: it says what goes with a person who leaves (offboard.py), and which list a
new device or controller is offered.

Kept as {"devices": {NAME: {"person": NAME, "id": the account's id}}} in the controllers' record, so it goes where that goes:
into the network backup, to the spare, to the other controllers, never outside the secret store but for its copy on the
control node. An entry goes with its device (Control.device_removed), so another one of that name starts without."""
from . import addone, util
from .util import KiwiError

NAME_RULE = "A person's name here is lowercase letters, digits, dots, - and _, up to 64."


def record(whose):
    """{device: its entry} of the controllers' record; what is no entry is left out (nobody's role hangs on it)."""
    got = (whose or {}).get("devices")
    return {str(n): e for n, e in got.items() if isinstance(e, dict) and isinstance(e.get("person"), str) and e["person"]} if isinstance(got, dict) else {}


def forget(whose, name):
    """The entry of a device that is gone, out of the record. Was there one?"""
    got = whose.get("devices")
    if not isinstance(got, dict) or name not in got:
        return False
    del got[name]
    if not got:
        del whose["devices"]
    return True


class Persons:
    """The persons at the devices of one control node (`control`: its Control)."""

    def __init__(self, control):
        self.c = control

    def _phones(self, whose):
        """{device: the controller it belongs to}: one of the same name, or the place on the VPN a phone made itself."""
        out = {}
        for n, _k in self.c.controllers():
            own = (whose["controllers"].get(n) or {}).get("device") or {}
            out[n] = n
            if own.get("key") and own.get("name"):
                out[own["name"]] = n
        return out

    def controller_of(self, device, whose=None):
        """The controller whose device this is, or "": its person is said there."""
        return self._phones(whose or self.c._whose() or {"controllers": {}}).get(device, "")

    def of_devices(self, whose=None):
        """{device: its person}: a controller's own by its controller, any other by its entry. One whose account is gone while
        another one has that name by now is nobody's."""
        whose = whose or self.c._whose() or {"controllers": {}}
        out = {n: e["person"] for n, e in record(whose).items() if not (e.get("id") and self.c._ids.get(e["person"], e["id"]) != e["id"])}
        said = self.c.controller_persons(whose)
        for device, controller in self._phones(whose).items():
            person = said.get(controller)
            if person and person not in (self.c.SHARED, self.c.NOBODY):
                out[device] = person
        return out

    def there(self):
        """The devices on the VPN and the desktops, by name."""
        found = {n for n in self.c.devices() if not n.endswith(addone.JOIN_SUFFIX)}
        try:
            return sorted(found | {d["name"] for d in self.c.clients()})
        except (KiwiError, OSError, ValueError, KeyError):
            return sorted(found)

    def named(self):
        """Every name that stands at a controller or a device."""
        gone = (self.c.SHARED, self.c.NOBODY)
        here, whose = set(self.there()), self.c._whose()
        return sorted({p for p in self.c.controller_persons(whose).values() if p not in gone} | {p for n, p in self.of_devices(whose).items() if n in here})

    def theirs(self, name):
        """{"controllers": [...], "devices": [...]} of this person."""
        whose, here = self.c._whose(), set(self.there())
        return {"controllers": sorted(n for n, p in self.c.controller_persons(whose).items() if p == name),
                "devices": sorted(n for n, p in self.of_devices(whose).items() if p == name and n in here)}

    def accounts(self):
        """The network's accounts ([ui.account_people]), None where nobody has one or they do not answer."""
        from . import ui
        if not self.c.has_accounts() or self.c.accounts_wait():
            return None
        try:
            listed = self.c.accounts_read("list")
            return ui.account_people(listed) if isinstance(listed, list) else None
        except (KiwiError, OSError):
            return None

    def check_new(self, name):
        """Check again inside accounts_alone. An open form may outlive Accounts or another submission."""
        self.c.accounts_anew("list")
        people = self.accounts()
        if people is None:
            raise KiwiError("Accounts is unavailable. Try again when it answers.")
        if any(p["name"] == name for p in people):
            raise util.NamedError("account-exists", "The account %s already exists." % name)

    def everybody(self):
        """[{name, account, display, controllers, devices}]: the accounts, and who else stands at a controller or a device."""
        people = {p["name"]: p for p in self.accounts() or []}
        out = []
        for n in sorted(set(people) | set(self.named())):
            out.append(dict({"name": n, "account": n in people, "display": (people.get(n) or {}).get("display") or n}, **self.theirs(n)))
        return out

    def asks(self):
        """Does Add ask whose it is (choices)? Without a look at the accounts: every page asks this for its buttons. A device that is gone asks nothing."""
        whose = self.c._whose() or {"controllers": {}}
        return self.c.has_accounts() or any(p not in (self.c.SHARED, self.c.NOBODY) for p in self.c.controller_persons(whose).values()) or (
            bool(record(whose)) and bool(self.named()))

    def choices(self, asks="", controller=False, create=False):
        """Who a form offers, or None where it does not ask (addone.fields): a network without accounts where nobody was named yet has
        one admin, and no new question. {accounts: a list to choose from, names: [(name, label)], mine: who asks}.
        `controller`: only who has a role, since a controller of anybody else could do nothing."""
        people, named = self.accounts(), self.named()
        if people is None and not self.c.has_accounts():
            return {"accounts": False, "names": [(n, n) for n in named], "mine": ""} if named else None
        create = create and people is not None and self.c.has_accounts()
        people = people or []
        have = [(p["name"], "%s (%s)" % (p["name"], p["display"]) if p.get("display") not in (None, "", p["name"]) else p["name"])
                for p in people if not p.get("off") and (p.get("role") or not controller)]
        known = {p["name"] for p in people}
        mine = str(asks)[8:] if str(asks).startswith("account:") else self.c.person_of(asks) if asks else ""
        return {"accounts": True, "names": have + ([] if controller and people else [(n, n) for n in named if n not in known]),
                **({"new_account": True} if create else {}),
                "mine": mine if mine in [n for n, _l in have] else ""}

    def checked(self, person, controller=False):
        """The name as it is kept, or KiwiError: no name at all, or one that is neither an account's nor in use here."""
        from .control import PERSON
        person = str(person or "").strip().lower()
        if controller and person in (self.c.SHARED, self.c.NOBODY):
            return person
        if not person:
            return ""
        if not PERSON.fullmatch(person):
            raise KiwiError(NAME_RULE)
        people = self.accounts()
        if people is not None and person not in self.named():
            one = next((p for p in people if p["name"] == person), None)
            if one is None:
                raise util.NamedError("no-such-account", "There is no account called %s." % person)
        if people is not None and controller and not next((p for p in people if p["name"] == person), {}).get("role"):
            raise KiwiError("%s has no role: give the account one under Accounts first." % person)
        return person

    def set(self, device, person, user="admin", by_controller=False, *, manual=True):
        """Whose a device or a desktop is from now on; "" takes the name off. A controller's own device is said at the controller."""
        device = str(device or "").strip().lower()
        if self.c.locked():
            raise KiwiError("the secret store is closed: log in")
        if device not in self.there():
            raise util.NamedError("no-such-device", "there is no device called %s" % device)
        person = self.checked(person)
        controller = self.controller_of(device)
        if controller:
            return self.c.set_person(controller, person, user, by_controller, manual=manual)
        with self.c.lock:
            now = (record(self.c._whose()).get(device) or {}).get("person") or ""
            entry = dict({"person": person}, **({"id": self.c._ids[person]} if self.c._ids.get(person) else {}))

            def change(got):
                if person:
                    got.setdefault("devices", {})[device] = entry
                else:
                    forget(got, device)
            if now == person and (not person or record(self.c._whose())[device] == entry):
                return
            self.c._whose_put(change)
        if now != person:
            self.c.audit(user, "the device %s: %s" % (device, "%s's" % person if person else "person not set"))

