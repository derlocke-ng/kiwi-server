"""The settings schema shared by roles and modules.

A setting is one user-facing value: its key, type, default, whether it is
required, and how to present it. The same list validates fleet.yaml and
builds the GUI form, so a new role or module needs no GUI code.
"""
import re

from .util import KiwiError

SETTING_TYPES = ("string", "text", "int", "bool", "enum", "file", "list", "map", "secret", "object")
_KEY = re.compile(r"^[a-z][a-z0-9_]*$")


class Setting:
    def __init__(self, owner, d):
        if not isinstance(d, dict) or not d.get("key"):
            raise KiwiError("%s: every setting needs a key" % owner)
        self.key = str(d["key"])
        if not _KEY.match(self.key):
            raise KiwiError("%s: setting key %r must be snake_case" % (owner, self.key))
        self.type = str(d.get("type") or "string")
        if self.type not in SETTING_TYPES:
            raise KiwiError("%s: setting %s has unknown type %s" % (owner, self.key, self.type))
        self.label = str(d.get("label") or self.key.replace("_", " "))
        self.help = str(d.get("help") or "")
        self.required = bool(d.get("required", False))
        self.required_unless = str(d.get("required_unless") or "")   # required while that key is empty
        self.options = [str(o) for o in (d.get("options") or [])]
        self.targets = [str(t) for t in (d.get("targets") or [])]
        self.placeholder = str(d.get("placeholder") or "")
        self.group = str(d.get("group") or "Settings")
        # a secret the renderer makes up when it is empty: derived from the
        # fleet's seed, so every render gives the same value (see config.Fleet.seed)
        self.generate = bool(d.get("generate", False)) and self.type == "secret"
        self.needed_when = str(d.get("needed_when") or "")   # when a machine without a seed must give this secret
        # how a generated secret takes a new value when the fleet's seed is replaced. "restart":
        # the containers read it at every start and keep it nowhere else, so new files and a
        # restart are all it takes. Empty: it lives somewhere (a database, an account), and
        # the fleet keeps the old value until the module has a step that changes it there.
        # A mapping says how it is changed where it lives, before the restart:
        #   rotate: { in: immich-db, run: "psql … PASSWORD '$NEW'" }
        # `in` is a container of the module (after the prefix; `name` instead for a container
        # with a name of its own), `run` a shell command in it with the new value in $NEW and the
        # one before in $OLD. It must work whatever the value is now, and twice. A list of such mappings runs in
        # order: all of them must work before the secret counts as changed.
        rot = d.get("rotate") if self.generate else None
        self.rotate_steps = []
        if isinstance(rot, (dict, list)):
            self.rotate = "exec"
            for step in (rot if isinstance(rot, list) else [rot]):
                ok = isinstance(step, dict) and not set(step) - {"in", "name", "run"}
                where = (str(step.get("in") or ""), str(step.get("name") or "")) if ok else ("", "")
                run = str(step.get("run") or "") if ok else ""
                if not ok or bool(where[0]) == bool(where[1]) or not re.search(r"\bNEW\b", run):
                    raise KiwiError("%s: setting %s: rotate needs in: or name: (a container) and run: (a command with $NEW)"
                                    % (owner, self.key))
                self.rotate_steps.append({"in": where[0], "name": where[1], "run": run})
        else:
            self.rotate = str(rot or "")
            if self.rotate not in ("", "restart"):
                raise KiwiError("%s: setting %s: rotate is %r, not restart or {in, run}" % (owner, self.key, self.rotate))
        first = self.rotate_steps[0] if self.rotate_steps else {"in": "", "run": ""}
        self.rotate_in, self.rotate_run = first["in"], first["run"]      # (kiwi-server 2.75 reads these)
        # a map of password hashes, one per value of the list setting `generate_each`, for
        # the secret each of those machines derives for itself as `generate_hash_of`
        # ("<module>/<key>"): what a server keeps of its clients' passwords. Without
        # `generate_hash_of`: one generated secret per key or value of `generate_each`
        self.generate_each = str(d.get("generate_each") or "") if self.type == "map" else ""
        self.generate_hash_of = str(d.get("generate_hash_of") or "")
        # a file setting that, left empty, is looked for at a conventional path
        # ({hostname} and {name} are filled in): what `kiwi-server enroll` writes
        self.fallback_file = str(d.get("fallback_file") or "") if self.type == "file" else ""
        if "default" in d:
            self.default = d["default"]
        else:
            self.default = {"int": 0, "bool": False, "list": [], "map": {}, "object": {}}.get(self.type, "")
        if self.type == "enum" and not self.options:
            raise KiwiError("%s: enum setting %s needs options" % (owner, self.key))
        # a regular expression a string value must match in full; the empty value always passes
        self.pattern = str(d.get("pattern") or "")
        # for a map: the pattern is for its values, this one for its keys
        self.key_pattern = str(d.get("key_pattern") or "")
        for pattern in (self.pattern, self.key_pattern):
            try:
                re.compile(pattern)
            except re.error as e:
                raise KiwiError("%s: setting %s has a bad pattern: %s" % (owner, self.key, e))

    def as_dict(self):
        return {"key": self.key, "type": self.type, "label": self.label, "help": self.help,
                "required": self.required, "options": self.options, "targets": self.targets,
                "default": self.default, "placeholder": self.placeholder, "group": self.group,
                "generate": self.generate, "rotate": self.rotate, "fallback_file": self.fallback_file, "pattern": self.pattern}


def coerce(setting, value, where):
    """Turn a YAML value into the setting's type, or raise a readable error.
    `where` names the host and block for the message."""
    t = setting.type
    if value is None:
        return None
    if t == "int":
        try:
            return int(value)
        except (TypeError, ValueError):
            raise KiwiError("%s.%s must be an integer" % (where, setting.key))
    if t == "bool":
        if isinstance(value, bool):
            return value
        if str(value).lower() in ("1", "true", "yes", "on"):
            return True
        if str(value).lower() in ("0", "false", "no", "off", ""):
            return False
        raise KiwiError("%s.%s must be true or false" % (where, setting.key))
    if t == "list":
        if isinstance(value, str):
            items = [v for v in value.split() if v]
        elif isinstance(value, list):
            items = [str(v) for v in value]
        else:
            raise KiwiError("%s.%s must be a list" % (where, setting.key))
        for v in items:
            if setting.pattern and not re.fullmatch(setting.pattern, v):
                raise KiwiError("%s.%s: %r is not a valid value" % (where, setting.key, v))
        return items
    if t == "map":
        if not isinstance(value, dict):
            raise KiwiError("%s.%s must be a mapping" % (where, setting.key))
        items = {str(k): "" if v is None else str(v) for k, v in value.items()}
        for k, v in items.items():
            if setting.key_pattern and not re.fullmatch(setting.key_pattern, k):
                raise KiwiError("%s.%s: %r is not a valid name" % (where, setting.key, k))
            if setting.pattern and not re.fullmatch(setting.pattern, v):
                raise KiwiError("%s.%s: %r is not a valid value" % (where, setting.key, v))
        return items
    if t == "object":
        if not isinstance(value, (dict, list)):
            raise KiwiError("%s.%s must be a mapping or a list" % (where, setting.key))
        return value
    if t == "enum":
        # YAML reads an unquoted off, on, no or yes as false or true: the option it was written as
        if isinstance(value, bool):
            value = next((o for o in (("on", "yes", "true") if value else ("off", "no", "false")) if o in setting.options), value)
        v = str(value)
        if v not in setting.options:
            raise KiwiError("%s.%s must be one of %s" % (where, setting.key, ", ".join(setting.options)))
        return v
    v = str(value)
    if setting.pattern and v and not re.fullmatch(setting.pattern, v):
        like = " (like %s)" % setting.placeholder if setting.placeholder else ""
        shown = "" if t == "secret" else " %r" % v      # a secret is never printed
        raise KiwiError("%s.%s:%s is not a valid value%s" % (where, setting.key, shown, like))
    return v


def is_empty(v):
    return v is None or v == "" or v == [] or v == {}


def load_settings(owner, raw_list):
    settings = [Setting(owner, s) for s in (raw_list or [])]
    keys = [s.key for s in settings]
    if len(keys) != len(set(keys)):
        raise KiwiError("%s: duplicate setting keys" % owner)
    return settings


LOGIN_KEYS = ("label", "site", "path", "address", "user", "password", "note", "when", "kind", "used_by", "sso")
LOGIN_KINDS = ("own", "shared", "program")      # and "emergency": a shared one where people sign in with their accounts


class Login:
    """One thing a person signs in to in a module (`logins:` in module.yaml): what it is,
    where it opens, the user name, and which setting holds the password.

        logins:
          - label: Files (Nextcloud)      # what it is, in plain words
            site: cloud                   # which of the module's sites (an nginx server's `site:`
                                          # name); without it the module's first site
            path: /admin                  # appended to the site
            address: "sftp://{{ hostname }}:{{ sftp_port }}"   # in place of site and path, for
                                          # what the reverse proxy does not serve
            user: admin                   # the user name; empty when there is none
            password: admin_password      # the secret setting that holds it; a list: the first
                                          # one that is set. Left out when there is no password
            note: "…"                     # one plain sentence
            when: jdownloader             # a setting or derived: value (or has_<module>): listed
                                          # only while it is set
            kind: shared                  # whose it is: own (each person's), shared (the admins') or program
                                          # (a device's or a script's). Left out: shared with a password, else own
            used_by: "{{ used_by }}"      # the program or device it is for, with kind: program
            sso: accounts_client          # a setting or derived: value: while it is set, people sign in here with
                                          # the network's accounts, and a shared login is for emergencies

    user, address, note and used_by are Jinja over the module's settings, like the templates."""

    def __init__(self, owner, d, settings=(), sites=(), derived=()):
        if not isinstance(d, dict):
            raise KiwiError("%s: every logins: entry is a mapping" % owner)
        unknown = sorted(str(k) for k in set(d) - set(LOGIN_KEYS))
        if unknown:
            raise KiwiError("%s: logins: unknown key(s): %s (known: %s)" % (owner, ", ".join(unknown), ", ".join(LOGIN_KEYS)))
        self.label = str(d.get("label") or "").strip()
        if not self.label:
            raise KiwiError("%s: every logins: entry needs a label" % owner)
        where = "%s: login %r" % (owner, self.label)
        self.site = str(d.get("site") or "")
        self.path = str(d.get("path") or "")
        self.address = str(d.get("address") or "")
        self.user = str(d.get("user") or "")
        self.note = str(d.get("note") or "")
        self.when = str(d.get("when") or "")
        pw = d.get("password") or []
        if not isinstance(pw, (str, list)):
            raise KiwiError("%s: password is the key of a setting, or a list of keys" % where)
        self.password = [str(k) for k in ([pw] if isinstance(pw, str) else pw)]
        secret = {s.key for s in settings if s.type == "secret"}
        for key in self.password:
            if key not in secret:
                raise KiwiError("%s: password names %r, which is not a secret setting of the module" % (where, key))
        self.kind = str(d.get("kind") or ("shared" if self.password else "own"))
        if self.kind not in LOGIN_KINDS:
            raise KiwiError("%s: kind is one of %s" % (where, ", ".join(LOGIN_KINDS)))
        self.used_by, self.sso = str(d.get("used_by") or ""), str(d.get("sso") or "")
        if self.used_by and self.kind != "program":
            raise KiwiError("%s: used_by goes with kind: program" % where)
        if self.sso and self.kind == "program":
            raise KiwiError("%s: sso is about people: not with kind: program" % where)
        if self.address and (self.site or self.path):
            raise KiwiError("%s: address stands in place of site and path" % where)
        if self.site and self.site not in sites:
            raise KiwiError("%s: site %r is not a site: of the module's nginx servers (have: %s)"
                            % (where, self.site, ", ".join(sites) or "none"))
        if self.path and not self.path.startswith("/"):
            raise KiwiError("%s: path starts with a /" % where)
        for word, value in (("when", self.when), ("sso", self.sso)):
            if value and value not in {s.key for s in settings} | set(derived) and not value.startswith("has_"):
                raise KiwiError("%s: %s names %r, which is not a setting or a derived: value of the module" % (where, word, value))

    def as_dict(self):
        return {"label": self.label, "site": self.site, "path": self.path, "address": self.address,
                "user": self.user, "password": list(self.password), "note": self.note, "when": self.when,
                "kind": self.kind, "used_by": self.used_by, "sso": self.sso}


def load_logins(owner, raw_list, settings=(), sites=(), derived=()):
    if raw_list is not None and not isinstance(raw_list, list):
        raise KiwiError("%s: logins: is a list" % owner)
    return [Login(owner, d, settings, sites, derived) for d in (raw_list or [])]
