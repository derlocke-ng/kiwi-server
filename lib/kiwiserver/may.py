"""What a person who manages the network may do (docs/design/controllers.md, Roles; backlog 184, step 2).

Three roles, each with all of the one before: a viewer reads, an operator starts jobs and updates as well, an admin does
everything. What a role may do is a list of words (MAY), the same the control page, Kiwi and Kiwi Server hide by
(`GET /api/me`). Every route of the control page has one rule here (ROUTES), every job its action's (JOBS), every order
for an agent its own (ORDERS): the one table the gate (web.py) refuses by. tests/test_may.py walks every route and
every action and fails for one without a rule, so a new one cannot be forgotten.

Plain data: nothing here reads a request or the network.
"""
import re

ROLES = ("viewer", "operator", "admin")         # each has what the one before it has

# what a person can do, in the order the pages name it, with the least role that may
MAY = (("read", "viewer"),            # see the network: machines, services, devices, jobs and how they ended, the audit log
       ("jobs", "operator"),          # start, stop and retry jobs that change no setting, and read their logs
       ("updates", "operator"),       # update machines, firmware and the control node
       ("settings", "admin"),         # change the network's data: settings, machines, devices, access rules, linked networks
       ("accounts", "admin"),         # the people: accounts, groups, invites, sign-ups, SCIM, erase
       ("controllers", "admin"),      # who manages the network: controllers, admins, the password, the secret store, rotation
       ("secrets", "admin"))          # see or take out a secret: passwords, logins, the network's data, install media, tokens
LEAST = dict(MAY)

# the groups of the network's accounts that give a role (the accounts app, Kanidm): the highest one counts
GROUPS = {"admins": "admin", "operators": "operator", "viewers": "viewer"}
# the most a shared controller has, whoever it names: what it names is its own word (X-Kiwi-Person)
SHARED_MOST = "operator"

# rules that are no word of MAY:
OPEN = "open"       # no role is asked: the route checks for itself (a machine's signature, a setup code, an invite, the
                    # SCIM token) or is for everyone (the login, the status page, the CA)
SELF = "self"       # whoever is logged in, also without a role: log out, ask what one may
WATCH = "watch"     # GET /api/watch: its watch token's controller may read
JOB = "job"         # by the job's action (JOBS); its Stop and Retry by the action it has
ORDER = "order"     # by the order (ORDERS)


def may(role):
    """The words of MAY a role has, in MAY's order; [] for no role."""
    if role not in ROLES:
        return []
    return [word for word, least in MAY if ROLES.index(role) >= ROLES.index(least)]


def allows(role, word):
    return word in may(role)


def needs(word):
    """The least role that may: what a refusal names."""
    return LEAST[word]


def least_of(roles):
    """The least of several roles ("" when one of them is none): two ways in with one request count as the weaker."""
    roles = list(roles)
    if not roles or any(r not in ROLES for r in roles):
        return ""
    return min(roles, key=ROLES.index)


def role_of_groups(groups):
    """The role a person's account groups give (names with or without @domain): the highest; "" for none."""
    mine = [GROUPS[g] for g in {str(g).split("@")[0] for g in groups or []} if g in GROUPS]
    return max(mine, key=ROLES.index) if mine else ""


# ---- jobs: what starting each action of control.ACTIONS takes. A dict: by the job's `at`; "" for none, and for every
# other where there is no "*" (any `at` that is not named) ---------------------------------------------------------------
JOBS = {
    "status": "jobs", "plan": "jobs", "check": "jobs", "watch": "jobs", "doctor": "jobs", "tell-test": "jobs",
    # an apply goes to the machine as the network's data names it; to an address the asker names instead: settings
    "apply": {"": "jobs", "*": "settings"},
    "backup": "jobs", "save": "jobs",                                   # back up now: the network's data, a machine
    # a reboot: with Self-unlock (`self`) or anything else named, settings; without "Unlock it too" it is the safer act, as before
    "unlock": "jobs", "wake": "jobs", "reboot": {"": "jobs", "no-unlock": "jobs", "*": "settings"}, "poweroff": "jobs", "vps-restart": "jobs", "vps-snapshot": "jobs",
    "mtu": "jobs",
    # a container restarted, stopped, started, its log; back to the image before an update, or that note let go
    # (start-anyway: an app that may run on its warm standby already)
    "service": {"": "jobs", "go-back": "updates", "forget": "updates", "start-anyway": "settings"},
    "update": "updates", "self-update": "updates", "firmware": "updates", "firmware-now": "updates",
    # what changes the network's data, or brings data back over what is there (a restore of the accounts app to a day
    # when one was an admin would make one again)
    "setup": "settings", "build": "settings", "remove": "settings", "remove-erase": "settings", "restore": "settings", "start-new": "settings",
    "start-anyway": "settings", "backup-to": "settings", "prune": "settings", "mtu-write": "settings",
    "vps-revert": "settings", "peer-remove": "settings",
    "adopt": "settings", "adopt-debian": "settings", "router": "settings", "netboot": "settings", "ai-load": "settings",
    "move": "settings", "move-gone": "settings", "switch": "settings", "switch-gone": "settings", "old-data": "settings", "remove-left": "settings",
    "desk-joined": "settings", "desk-build": "settings",
    # how disks open at boot
    "at-boot": "settings", "unlock-pause": "settings", "nbde-bind": "settings", "nbde-tang": "settings",
    "self-unlock-on": "settings", "self-unlock-off": "settings",       # (its TPM: Restart with self-unlock above is the same)
    "ring-off": "settings", "ring-on": "settings", "ring-public": "settings", "ring-private": "settings", "unlock-away": "settings",
    "erase": "accounts", "export": "accounts",
    "handover": "accounts",
    "rotate": "controllers", "rotate-seed": "controllers", "rotate-machine-key": "controllers", "rotate-ring": "controllers", "rotate-luks": "controllers",
    "rotate-ca": "controllers", "rotate-wireguard": "controllers", "boot-keys": "controllers", "boot-key-accept": "controllers",
    "address-allow": "controllers",     # past the gate that keeps a stolen machine out
    "vps-rescue": "secrets",            # its provider's rescue system: a root password of its own comes with it
    "card": "secrets",                  # a board's disk image (its secrets in it) onto an SD card: who may fetch the file
}

# ---- orders for a machine's agent and for Kiwi Agent (machineagent.ORDERS, clientagent.ORDERS) ------------------------
ORDERS = {"restart": "jobs", "start": "jobs", "stop": "jobs", "again": "jobs", "answer": "settings", "profile": "jobs", "enforce": "settings",
          "update": "updates", "held": "updates"}


def job_needs(action, at="", module=""):
    """The word of MAY a job takes; None for an action that is none (the route says so itself)."""
    if action == "admin-login":       # internal job, never launched through /run
        return "controllers"
    if action == "apply" and module:    # with a person's answer (applyask.py): without a backup, or on the data of one runtime
        return "settings"
    rule = JOBS.get(action)
    if isinstance(rule, dict):
        at = str(at or "")
        return rule[at] if at in rule else rule["*"] if at and "*" in rule else rule[""]
    return rule


def order_needs(what):
    return ORDERS.get(what)


# ---- routes: (method, the route's path as web.py declares it) -> its rule. HEAD is GET. A dict: by the path's {what},
# "" for every other. Where a route shows a secret only when asked to (?show=luks), the route's own check asks for
# `secrets` there: said beside it. ---------------------------------------------------------------------------------
def _routes(rule, *lines):
    out = {}
    for line in lines:
        for item in line.split():
            method, _, path = item.partition(":")
            out[(method, path)] = rule
    return out


ROUTES = {}
ROUTES.update(_routes(
    OPEN,
    # the login, the first run, a network brought back
    "GET:/login POST:/login GET:/login/account GET:/login/back GET:/login/help GET:/login/recovery POST:/login/recovery GET:/recover POST:/recover",
    # the lock screen: the login itself is looked at, also a locked one (pagelock.py)
    "GET:/page-lock POST:/page-used POST:/lock-page POST:/unlock-page",
    # who logs in with the network password in an emergency (emergencylogin.py): the page that was answered to the right password
    "POST:/login/who",
    "GET:/setup POST:/setup POST:/setup/fetch POST:/setup/offsite POST:/setup/hoster GET:/setup/hoster/{handle} POST:/setup/restore",
    "GET:/api/setup POST:/api/setup POST:/api/setup/code POST:/api/setup/restore POST:/api/setup/hoster GET:/api/setup/hoster/{handle}",
    "POST:/api/setup/fetch POST:/api/setup/offsite",
    "POST:/api/join-me POST:/api/adopt POST:/api/recover",
    # for everyone on the network, and for the Internet where the network says so
    "GET:/healthz GET:/status GET:/start GET:/status/public GET:/start/public GET:/api/registry GET:/api/registry/public",
    "GET:/api/ca GET:/api/client/ca GET:/ack GET:/audit",
    # which machine is the control node: its spare asks before anything acts there again (charge.py)
    "GET:/api/charge",
    # machines and desktops, signed with their own keys; a desktop's enrolment code
    # (client/first-key: a desktop's first contact, signed with the one-time key its enrolment code brought)
    "POST:/api/report POST:/api/machines/report POST:/api/agent/first-key GET:/api/pieces/{kind} GET:/api/bundle/{kind}",
    "GET:/api/netboot/{mac} POST:/api/client/report POST:/api/desktops/report POST:/api/client-report",
    "GET:/api/client/join/{code} GET:/api/desktops/enrol/{code} GET:/api/client/code/{code_id} GET:/api/client/agent",
    "GET:/api/client/profile GET:/api/client/disk GET:/api/client/near POST:/api/client/first-key",
    # a phone, signed with the pre-shared key of its WireGuard config
    "GET:/api/device/near",
    # a controller that joins or proves its key
    "POST:/api/controller/hello POST:/api/join POST:/api/controller/join",
    # a device that joins by its person's login (joinlogin.py): the page of its request, known by an id that only the device has
    "GET:/join/{ident} POST:/join/{ident}/add POST:/join/{ident}/password POST:/api/join/{ident}/recovery POST:/api/join/{ident}/cancel "
    "POST:/api/join/{ident}/elsewhere",
    # the game page: its own login and group
    "GET:/play/ GET:/play/signin GET:/play/back POST:/play/do GET:/play/log POST:/play/out",
    # SCIM: its own token
    "GET:/scim/v2 POST:/scim/v2 PUT:/scim/v2 PATCH:/scim/v2 DELETE:/scim/v2",
    "GET:/scim/v2/{rest:path} POST:/scim/v2/{rest:path} PUT:/scim/v2/{rest:path} PATCH:/scim/v2/{rest:path}",
    "DELETE:/scim/v2/{rest:path}"))
ROUTES.update(_routes(SELF, "POST:/logout GET:/api/me GET:/second-factor POST:/second-factor"))
# devices that wait for a yes, or that joined by a login: their person and the admins, each what is theirs (JoinLogins._can)
ROUTES.update(_routes(SELF, "GET:/api/controllers/waiting POST:/api/controllers/waiting/{name} POST:/api/controllers/joined/{name} POST:/join-request/{what}"))
# emergency logins: the person one names and the other admins, each what is theirs (EmergencyLogins.seen_by)
ROUTES.update(_routes(SELF, "GET:/api/emergency-logins POST:/api/emergency-logins/{ident}/name POST:/api/emergency-logins/{ident}/{what} POST:/emergency-login/{what}"))
ROUTES.update(_routes(WATCH, "GET:/api/watch"))
ROUTES.update(_routes(
    JOB,
    "POST:/run POST:/run-many POST:/api/jobs",
    "POST:/jobs/{jid}/again POST:/jobs/{jid}/stop POST:/api/jobs/{jid}/again POST:/api/jobs/{jid}/stop"))
ROUTES.update(_routes(ORDER, "POST:/api/orders"))
ROUTES.update(_routes(
    "read",
    # the places
    "GET:/ GET:/machines GET:/services GET:/devices GET:/devices/use GET:/access GET:/federation GET:/backups",
    "GET:/backups/{name} GET:/backups/{name}/to GET:/recovery GET:/unlock GET:/compliance GET:/compliance/incident GET:/compliance/incident.md",
    "GET:/settings/documents.zip GET:/activity GET:/help GET:/find GET:/federation/{name}/ca.pem",
    # a machine (?show=luks: secrets), what its settings make with every secret masked, its server at its hosting
    # provider (?show=rescue: secrets), its install media as a row (the file: secrets)
    "GET:/hosts/{name} GET:/hosts/{name}/inspect GET:/hosts/{name}/boot-key GET:/hosts/{name}/server",
    "GET:/hosts/{name}/install-media GET:/desktops/{name} GET:/jobs/{jid}",
    # the same as data
    "GET:/api/status GET:/api/v1/status GET:/api/home GET:/api/services GET:/api/steps GET:/api/areas",
    "GET:/api/machines GET:/api/v1/machines GET:/api/machines/{name} GET:/api/machine-table",
    "GET:/api/hosts/{name}/firmware GET:/api/machines/{name}/firmware GET:/api/v1/hosts/{name}/firmware",
    "GET:/api/hosts/{name}/history GET:/api/machines/{name}/history GET:/api/hosts/{name}/move GET:/api/machines/{name}/move",
    "GET:/api/hosts/{name}/netboot GET:/api/machines/{name}/netboot GET:/api/hosts/{name}/snapshots",
    "GET:/api/machines/{name}/snapshots GET:/api/clients GET:/api/desktops GET:/api/desktops/{name}/install",
    "GET:/api/desktops/{name}/settings GET:/api/devices GET:/api/devices/{name}/seen GET:/api/access GET:/api/federation",
    "GET:/api/jobs GET:/api/jobs/{jid} GET:/api/applying GET:/api/orders GET:/api/activity GET:/api/v1/activity",
    "GET:/api/timeline GET:/api/v1/events GET:/api/unlock GET:/api/sshca GET:/api/control/where GET:/api/fleet/revision",
    # the spare control node: which machine it is and what it was sent (a controller asks here when the page is away)
    "GET:/api/spare",
    # install media: what there is (?info=1); the file itself: secrets
    "GET:/api/machines/{name}/media GET:/api/desktops/{name}/media",
    # what a button does (it does nothing), a controller's own watch token, the store opened with the network password
    "POST:/api/act POST:/api/watch DELETE:/api/watch"))
ROUTES.update(_routes(
    "jobs", "POST:/refresh POST:/api/check POST:/ack POST:/api/v1/ack POST:/hosts/{name}/again",
    # Unlock all: what Unlock disk is for each of them (the job's own rule, JOBS["unlock"]; the outside review, 6.2)
    "POST:/unlock/all",
    # a VPN group's PCs and laptops unlock by themselves for some hours, and Stop: Unlock disk for each of them (backlog 460)
    "POST:/unlock/group POST:/api/unlock/group",
    # a job's log: what a machine printed (kept in memory only for that reason). Its state and summary: read
    "GET:/api/jobs/{jid}/log"))
ROUTES.update(_routes("updates", "POST:/hosts/{name}/now POST:/updates/skip POST:/api/updates/skip"))
ROUTES.update(_routes(
    "settings",
    # what an apply asked a person (applyask.py): which data an app goes on with, and the answer
    "GET:/hosts/{name}/data POST:/hosts/{name}/answer POST:/api/answer",
    # settings: the forms and their saves (a form shows what is written free-form, which may be a secret)
    "GET:/settings POST:/settings GET:/hosts/{name}/settings POST:/hosts/{name}/settings GET:/api/settings POST:/api/settings",
    "POST:/api/secrets/keep POST:/hosts/{name}/quiet POST:/hosts/{name}/unquiet POST:/api/hosts/{name}/quiet GET:/modules POST:/modules/{what}",
    "GET:/api/modules POST:/api/modules",
    # machines: added, adopted, reinstalled, their parts moved, their disks
    "GET:/machines/add POST:/machines/add POST:/machines/add-master POST:/machines/adopt POST:/machines/bare",
    "POST:/machines/board POST:/machines/hoster GET:/machines/hoster/{handle} POST:/machines/router POST:/machines/standby",
    "POST:/machines/take-in GET:/api/machines/add POST:/api/machines/add POST:/api/machines/adopt POST:/api/machines/take-in",
    "POST:/api/routers POST:/api/masters POST:/api/hosters/{provider}/login GET:/api/hosters/{provider}/login/{handle}",
    # (Use for data… can erase a disk; listing them logs in to the machine)
    "GET:/hosts/{name}/disks/use POST:/hosts/{name}/disks/use GET:/api/machines/{name}/disks POST:/api/machines/{name}/disks",
    "GET:/hosts/{name}/disks POST:/hosts/{name}/disks GET:/hosts/{name}/move POST:/hosts/{name}/move",
    "GET:/hosts/{name}/remove POST:/hosts/{name}/remove GET:/api/hosts/{name}/erase",
    "POST:/hosts/{name}/switch POST:/hosts/{name}/keep-ready POST:/api/hosts/{name}/keep-ready",
    "GET:/hosts/{name}/master POST:/hosts/{name}/master POST:/hosts/{name}/master/places",
    "GET:/hosts/{name}/master/standby POST:/hosts/{name}/master/standby",
    "POST:/api/machines/{name}/keep-ready POST:/hosts/{name}/netboot POST:/hosts/{name}/netboot/cancel",
    "POST:/api/hosts/{name}/netboot DELETE:/api/hosts/{name}/netboot POST:/api/machines/{name}/netboot",
    "DELETE:/api/machines/{name}/netboot POST:/hosts/{name}/media/{what} POST:/api/machines/{name}/media",
    "POST:/api/desktops/{name}/media POST:/unlock/pause POST:/unlock/at-boot POST:/unlock/away POST:/unlock/set",
    # devices and desktops (a new one's VPN configuration or enrolment code is shown once to who made it)
    "GET:/add POST:/add/{what} GET:/api/add POST:/api/add POST:/devices/{what} GET:/devices/{name}/group POST:/devices/{name}/group",
    "GET:/devices/{name}/person",
    "POST:/api/devices PUT:/api/devices/{name} DELETE:/api/devices/{name} DELETE:/api/desktops/{name}",
    "PUT:/api/desktops/{name}/install PUT:/api/desktops/{name}/settings POST:/api/client/invite",
    # access rules, hidden services, linked networks
    "POST:/access POST:/api/access POST:/onion POST:/api/onion POST:/federation POST:/federation/card",
    "POST:/federation/end POST:/api/federation/end",
    "GET:/federation/card.yaml POST:/api/federation POST:/api/federation/accept POST:/api/federation/invite",
    # the network's data as a whole: a controller's push, what the network remembers, a restored network published
    "PUT:/api/fleet POST:/api/v1/state POST:/restored/publish POST:/api/restored/publish POST:/api/v1/restored/publish"))
# a desktop's page: orders for Kiwi Agent, and its settings
ROUTES[("POST", "/desktops/{name}/{what}")] = {"update": "updates", "profile": "jobs", "restart": "jobs", "": "settings"}
ROUTES.update(_routes(
    "accounts",
    # people's names and addresses, invite codes and password links: the whole area
    "GET:/accounts GET:/accounts/new GET:/accounts/display/{name} GET:/accounts/link/{name} GET:/accounts/invite GET:/accounts/import POST:/accounts/import GET:/accounts/scim",
    "POST:/accounts/scim POST:/accounts/scim/drop GET:/accounts/erase-deleted POST:/accounts/erase POST:/accounts/erase/list",
    "GET:/accounts/sign-on/{host}/{app} POST:/accounts/sign-on/{host}/{app}",
    "GET:/api/accounts/sign-on/{host}/{app} POST:/api/accounts/sign-on/{host}/{app}",
    "POST:/accounts/{what} GET:/api/accounts POST:/api/accounts POST:/api/accounts/where GET:/api/jobs/{jid}/export.zip",
    "GET:/api/scim/token POST:/api/scim/token DELETE:/api/scim/token"))
ROUTES.update(_routes(
    "controllers",
    # (the list of admins carries the first admin's password link for a day: the whole area)
    "GET:/controllers/accounts POST:/controllers/accounts GET:/api/controllers/accounts POST:/api/controllers/accounts",
    "GET:/controllers POST:/login/finish GET:/controllers/admins GET:/controllers/lost GET:/controllers/move GET:/controllers/recovery",
    # the public address a home dials from: for who may allow it (the job address-allow)
    "GET:/hosts/{name}/new-address",
    "POST:/recovery-kept GET:/recovery/try POST:/recovery/try POST:/api/recovery/try",
    "GET:/hosts/{name}/luks-new POST:/hosts/{name}/luks-new",
    "GET:/controllers/{name}/person GET:/controllers/add GET:/api/persons POST:/controllers/{what} POST:/controllers/password-mode GET:/api/controllers",
    "POST:/controllers/roles POST:/api/controllers/roles",
    "POST:/api/controllers/password POST:/api/controllers/stopped/{person}",
    "DELETE:/api/controllers/{name} POST:/api/controllers/{name}/person POST:/api/controllers/{name}/admin-here",
    "POST:/api/control/password",
    # the network password and the recovery key both lost (credreset.py); its stop and its state: every controller, below
    "POST:/api/credential-reset",
    # the spare control node chosen, and "this is the control node" said again after another one took over
    "POST:/controllers/former-end GET:/api/control/former POST:/api/control/former",
    "POST:/controllers/spare POST:/api/spare POST:/controllers/act-again POST:/api/charge/again",
    "POST:/api/invite GET:/api/invites DELETE:/api/invites/{invite_id}",
    # a person who managed the network leaves: their controllers end and the keys are rotated (offboard.py)
    "GET:/accounts/offboard/{name} POST:/accounts/offboard/{name} POST:/accounts/offboard/{name}/{what}",
    "GET:/api/accounts/offboard POST:/api/accounts/offboard/{name}",
    # the secret store
    # An admin's own device. On a password network the password itself proves the admin on POST.
    "GET:/api/store/open POST:/api/store/open",
    "POST:/lock POST:/api/store/lock POST:/api/store/close GET:/api/store POST:/api/store/delete-old",
    "POST:/api/store/move GET:/api/store/move/{move_id} POST:/api/store/move/{move_id}/cancel POST:/api/store/rekey POST:/api/store/recovery",
    "GET:/api/store/rekey/{move_id} POST:/api/store/rekey/{move_id}/cancel"))
# (whoever is told of a credential reset may stop it: a controller of any role; the route asks for an admin's login)
ROUTES[("POST", "/api/credential-reset/{what}")] = {"stop": SELF, "": "controllers"}
ROUTES[("POST", "/credential-reset/{what}")] = {"stop": SELF, "": "controllers"}      # (the page: Stop and Confirm only)
ROUTES[("GET", "/api/credential-reset")] = SELF
ROUTES.update(_routes(
    "secrets",
    "GET:/api/fleet GET:/backups/network.tar GET:/hosts/{name}/media GET:/desktops/{name}/media",
    # Write card…: the drives a board's image may go to, and the write itself (its job's own rule, JOBS["card"])
    "GET:/hosts/{name}/card POST:/hosts/{name}/card",
    # a machine's logins: whose each is, and one password at a time
    "GET:/hosts/{name}/logins POST:/hosts/{name}/logins GET:/api/hosts/{name}/logins GET:/api/machines/{name}/logins",
    "GET:/api/hosts/{name}/logins/{key} GET:/api/machines/{name}/logins/{key}",
    "GET:/api/hosts/{name}/luks-password GET:/api/hosts/{name}/rescue-password GET:/api/unlock/kit GET:/api/unlock/{name}/tunnel POST:/api/unlock/key POST:/api/unlock/done",
    "POST:/api/sshca/sign",
    # what a backup holds (openbackup.py): other people's files and their names, deleted ones too
    "POST:/api/machines/{name}/backups/open POST:/api/machines/{name}/backups/ls POST:/api/machines/{name}/backups/download",
    # a device's VPN configuration (its keys are in it)
    "GET:/api/devices/{name}"))

# what a controller may do with its own phone without the role its rule asks for (Control.may_own): make the place on the
# VPN its code named, read its configuration, change its tunnel where an admin allowed it, take off its one-time place,
# and be told of that place and of a credential reset (GET /api/watch, never of the network's machines). And list and remove the devices of the same person that joined by a login (Control.theirs)
OWN = frozenset([("POST", "/api/devices"), ("GET", "/api/devices/{name}"), ("PUT", "/api/devices/{name}"),
                 ("DELETE", "/api/devices/{name}"), ("POST", "/api/watch"), ("DELETE", "/api/watch"), ("GET", "/api/watch"),
                 ("GET", "/api/controllers"), ("DELETE", "/api/controllers/{name}")])

# places that show more only when asked to: the word that takes (the route asks for it itself, too)
SHOWS = {"/hosts/{name}": {"luks": "secrets"}, "/desktops/{name}": {"luks": "secrets"},
         "/hosts/{name}/server": {"rescue": "secrets"}}
# folds of a place that lead to a change: a button to one is for who may make it
MARKS = {"rebuild": "settings", "remove": "settings", "move": "settings", "link": "settings"}

# ---- while a credential reset is under way (credreset.py): who manages the network, how it is told and the store stay as
# they are, or who asked for it could take everybody's say away meanwhile. What reads, runs jobs and updates goes on ------
FROZEN = ("settings", "accounts", "controllers")
# the reset's own steps: an admin by the role as last read, however long ago (Control.account_role)
KEPT = frozenset(["/api/credential-reset", "/api/credential-reset/{what}", "/credential-reset/{what}"])
# ...but the reset itself, what takes the network password or the recovery key (it ends the reset), removing the controller
# that asked (the route checks the name), and what is no change by a person
UNFROZEN = frozenset([("POST", "/api/credential-reset", ""), ("POST", "/api/credential-reset/{what}", ""), ("POST", "/credential-reset/{what}", ""),
                      ("POST", "/api/control/password", ""), ("POST", "/api/store/open", ""), ("POST", "/api/store/recovery", ""), ("POST", "/recovery-kept", ""),
                      ("POST", "/recovery/try", ""), ("POST", "/api/recovery/try", ""), ("DELETE", "/api/controllers/{name}", ""),
                      ("POST", "/api/v1/state", ""), ("POST", "/api/charge/again", ""), ("POST", "/controllers/act-again", "")]
                     + [("POST", "/controllers/{what}", w) for w in ("password", "recovery", "recovery-key", "remove")])


def frozen(method, path, params=None):
    """Is this route refused while a credential reset is under way? A job: by its action's word (JOBS), where it starts."""
    if method in ("GET", "HEAD") or route_rule(method, path, params) not in FROZEN:
        return False
    return not {(method, path, ""), (method, path, str((params or {}).get("what") or ""))} & UNFROZEN


WORDS = tuple(word for word, _least in MAY)
SPECIAL = (OPEN, SELF, WATCH, JOB, ORDER)


def route_rule(method, path, params=None):
    """A route's rule: a word of MAY or one of SPECIAL; None for a route this table does not know (the gate then asks
    for an admin). `path`: the route's path as declared; `params`: the request's path parameters."""
    rule = ROUTES.get(("GET" if method == "HEAD" else method, path))
    if isinstance(rule, dict):
        return rule.get(str((params or {}).get("what") or ""), rule[""])
    return rule


def takes(method, path, params=None, fields=None, query=None, mark="", job=""):
    """The word of MAY a link or a form of a place takes, by the same tables as the gate; "" for none (what is open, or
    asks for a login only). `path`, `params`: the route's; `fields`: the form's; `query`: of a link; `mark`: its #;
    `job`: the action of the job a path names. For the hiding: a page offers nobody what the gate refuses them."""
    rule, fields = route_rule(method, path, params), fields or {}
    if rule == JOB:
        action = str(fields.get("action") or job or "")
        if action in ("desk-update", "desk-profile", "desk-restart"):       # (the ticked desktops: /run-many)
            return order_needs(action.split("-", 1)[1]) or WORDS[-1]
        return job_needs(action, fields.get("at"), fields.get("module")) or "jobs"
    if rule == ORDER:
        return order_needs(str(fields.get("what") or "")) or "jobs"
    if rule in (OPEN, SELF):
        return ""
    if rule == WATCH:
        return "read"
    return (SHOWS.get(path) or {}).get((query or {}).get("show")) or MARKS.get(mark) or rule or WORDS[-1]


def problems(routes, actions, orders):
    """What is wrong with the tables, for the test that walks them: [words]. `routes`: every (method, path) the control
    page serves; `actions`: control.ACTIONS; `orders`: every order an agent takes."""
    out = []
    served = {("GET" if m == "HEAD" else m, p) for m, p in routes}
    out += ["no rule for %s %s" % k for k in sorted(served - set(ROUTES))]
    out += ["a rule for %s %s, which is no route" % k for k in sorted(set(ROUTES) - served)]
    for k, rule in sorted(ROUTES.items()):
        for r in (rule.values() if isinstance(rule, dict) else [rule]):
            if r not in WORDS + SPECIAL:
                out.append("%s %s: %r is no rule" % (k[0], k[1], r))
        if isinstance(rule, dict) and ("" not in rule or not re.search(r"\{what\}", k[1])):
            out.append("%s %s: a rule by {what} needs the path's {what} and a rule for every other" % k)
    out += ["no rule for the job %s" % a for a in sorted(set(actions) - set(JOBS))]
    out += ["a rule for the job %s, which is none" % a for a in sorted(set(JOBS) - set(actions))]
    for a, rule in sorted(JOBS.items()):
        for r in (rule.values() if isinstance(rule, dict) else [rule]):
            if r not in WORDS:
                out.append("the job %s: %r is no word of MAY" % (a, r))
        if isinstance(rule, dict) and "" not in rule:
            out.append("the job %s: a rule by its `at` needs one for every other" % a)
    out += ["no rule for the order %s" % o for o in sorted(set(orders) - set(ORDERS))]
    out += ["a rule for the order %s, which is none" % o for o in sorted(set(ORDERS) - set(orders))]
    out += ["the order %s: %r is no word of MAY" % (o, r) for o, r in sorted(ORDERS.items()) if r not in WORDS]
    return out
