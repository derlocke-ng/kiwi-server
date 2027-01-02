# Controllers (proposal, 13 November 2026)

Asked for by the owner: several controllers manage one network, they join through the control
node and are accepted, denied or removed there; the network data syncs between them without
the backup server; and what a removed one knew can be rotated. Builds on
[control-plane.md](control-plane.md) and [../control.md](../control.md).

## Words

- **Controller**: a computer that holds the network data and can act on the network. The admin's
  own PC or laptop with Kiwi Server, or a control node. Each has a name, a controller key (an age
  key; an admin's opens the secret store) and an SSH key (the machines let it in).
- **Main controller**: manages the masters, the CA and who is a controller. One per network.
- **Site controller**: manages the nodes of one site (a home, an office). Optional.
- **One acts**: every machine names the controller that applies to it and runs its timers
  (`controller:` on the machine, the main one unless set). The others may only read.

## Joining and removing

Built in 2.62.0, after the owner found the first version (a code, a command, an accept
step, a pull) far too much:

1. The control page's **Add controller** shows a controller invite: the control node's address
   and a one-time code after the `#` (a browser never sends that part). Fifteen minutes, once.
   A wrong code costs its sender a wait and voids nobody's invite (since 8 December 2026;
   before, three wrong guesses voided it).
2. In Kiwi Server on the new controller: **Join as controller**, paste. It makes its controller key
   (age, in its keyring), checks the network's CA against the code before sending anything, sends
   the public half, and fetches the network data. The code ends with the first 32 hex digits
   (128 bits) of the CA certificate's SHA-256. An older kiwi-server's invite ends with 8 (32 bits):
   whoever answered in the control node's place on the Wi-Fi could make a CA that matched in
   minutes and take the code. Such an invite is refused (found in a review, 9 December 2026).

The controller invite is the owner's yes: it was made by someone logged in. There is no waiting
list (until the decision below is built). A phone gets its controller invite and its VPN in one QR code (8 December 2026,
[phone-vpn.md](phone-vpn.md#one-qr-code)); several invites can be out at once.
**Remove** takes the controller key out again, re-encrypts the secret store and the fleet
file, and (later) opens a rotation (below) for what that controller could read.

### A device that is in says yes (decided 20 December 2026; the server side is built and off)

The security scan of 20 December 2026: whoever gets a phone's code first joins as a controller, and
nobody sees it before it reads the network data. Another app on the phone can register `kiwi://` and
take *Open in Kiwi*; a QR code on a screen can be photographed. The owner's word: the phone makes its
keys, and a device that is in says yes. As short as the owner wants joining to be (2.62.0). Agreed with
the Kiwi session on 22 December 2026:

1. Unchanged: the code, the CA in it, the phone's own controller key, the one-time VPN key in
   `kiwi-join` that reaches the control page only. The phone makes its own VPN peer only once allowed.
2. `POST /api/join` {code, name, key, client} with a right code answers 200
   `{"name", "waits": true, "fingerprint"}`: the new controller is on hold for the invite's fifteen
   minutes, no recipient of the secret store, and reads nothing. (An older Kiwi takes that for joined
   and fails at its login: acceptable.)
3. The joining device asks every few seconds with `POST /api/controller/hello` {name}: 403
   `{"error": "waits", "fingerprint"}` while it waits; 200 with the challenge, as today, once allowed;
   403 `{"error": "refused"}`; 404 `{"error": "unknown"}` after fifteen minutes, as for a name that never
   was. Kiwi recovers a lost join answer the same way already.
4. The same code a second time, while the first waits: a second waiting request beside the first, both
   marked "Tried a second time" and in the audit log; **Allow** on one refuses the other. That is the
   one clear sign of a code somebody else has. Kiwi shows its own fingerprint before it sends, and keeps
   it on screen when refused.
5. The fingerprint: SHA-256 over the UTF-8 bytes of the recipient string as sent (`age1…` or the hybrid
   one), its first 10 bytes in RFC 4648 base32, upper case, no padding, in groups of four with `-`. Test
   vector: `age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p` gives `Z57F-NARR-GFIG-QW7R`.
   Kiwi computes it itself and stops when the server's differs.
6. `GET /api/controllers/waiting`: [{name, fingerprint, invite (the invite's id as `/api/invites`
   shows it), since, from, again}]. The screen that showed a code replaces its QR code with the request
   of that invite; every controller's page and Kiwi list all of them under Controllers.
   **Allow** sends the fingerprint shown on screen to `POST /api/controllers/waiting/NAME` with `{"allow": true}`.
   **Refuse** sends `{"allow": false}` and needs no fingerprint.
7. A closed Kiwi: `joining` in `GET /api/watch`: [{name, fingerprint, since}], a notification that
   opens the request; a watch token only reads it. A request nobody answered in its fifteen minutes is
   "odd" afterwards.
8. In the audit log: who asked, from where, the fingerprint, who allowed or refused it.

The server side is `Control.join_approval`, off until a Kiwi that knows `waits` is out
(`KIWI_JOIN_APPROVAL=1` turns it on for a try). Still to build: the page's Allow and Refuse, Kiwi's side.
Kiwi Server's own **Join as controller** waits the same way. A network with no controller left uses its
recovery key, as now. Order: the server answers `waits` only once a Kiwi that understands it is out;
an older server never sends it, so a newer Kiwi changes nothing there.

The controller keys are the secret store's recipients (`secrets.recipients`), once roles count only the
admins' ([Only an admin's controller opens the secret store](#only-an-admins-controller-opens-the-secret-store)); the
others are in the store's `controllers.json`. So the list of
controllers travels with the network data and every change of it is in the audit log. Scopes will
need more than a name there.

### Joining is logging in (29 December 2026; the control node's half is built, Kiwi's is not)

A person has the role, a controller is a device of theirs. So a device joins by their login, without a code
(`lib/kiwiserver/joinlogin.py`). A code from *Add controller* works as before.

1. `POST /api/join` {name, key, client, "login": true} answers {name, waits: true, fingerprint, login: "/join/ID"}. ID has 256
   random bits, and only that device gets it. The request is an entry in the control node's memory: three for one address,
   fifteen minutes. Nobody is told of it before the login (but see 8).
2. `/join/ID` leads to the accounts, which always ask anew. Then it says *Add this phone?* with name and fingerprint. The page
   works only from the address the request came from, and gives that browser no login of the control page.
   After a wrong password Kanidm 1.12.4 forgets where the login came from: the right one then ends at its list of apps. The entry
   *Control page* there leads to the login page, which offers *Continue* for that device. Kiwi Server has *Open page again*.
3. With a second factor the login is the yes: *Require 2FA* is on for that person, and their account has one. Kanidm 1.12.4 goes
   on letting in an account that had a password alone before the rule was switched on, so the rule alone does not count
   (`accounts.sh login NAME`, tried on 29 December 2026). When it cannot be read, it does not count either.
4. Else the request waits for a yes: from a device of that person, another admin, or the recovery key typed on the new device. The
   person's own login of the control page can only refuse: it is the same password a second time. In a network with one password that
   password is the login. With accounts beside it, it is a yes only for an admin whom nobody else could let in.
5. The device gets its person and that person's role at once, also with *Controller roles* off (`login` in its record). An
   admin's key opens the secret store, any other opens nothing. An account without a role adds no device.
6. While the secret store is closed nobody joins. The recovery key opens it and says yes. The login still says who, and the
   emergency login gets that name.
7. *Not me* (*New devices*, for seven days) puts the device out at once and removes its key when no job runs. The account's
   logins to the control page end, too. No other device joins by a login of that account, and it logs in on no shared computer, until its password changed (Kanidm gives it a new id) or another admin allows it. The recovery key
   still lets one in. Until then the account brings in no device by another way either, on the page or in an app: it makes no controller
   invite, the ones it made are void, and it sets no controller's person. The answer is "Devices of mira are stopped since Not me. Change
   the password first." Its login, a new password, *Rotate keys* and another *Not me* stay possible. When the accounts did not answer at *Not me*, the
   control node asks them every minute which password the account has. A password that was changed before they answered counts as the
   old one: it takes one more change, another admin or the recovery key. For an account with a passkey and no password it takes another
   admin or the recovery key. The page says which.

8. *Log in on another device*, for an account with a passkey that the device cannot use: `POST /api/join/ID/elsewhere`. From then on, and
   never before, the request stands under Controllers for everybody who is there with an account or a device of their own and may
   let controllers in. It is not on the Overview, and nobody is notified. Allow is the login: the device belongs to the person who
   allows it, with their role, or a lower one when theirs is lowered later. On a device of theirs that is enough. A login of the
   page counts as in 3 and 4: with a second factor the device is in, with a password alone it waits for a yes. `/join/ID` goes
   on working. The first of the two counts, the other says that the request is over.
9. The same person's device joins again under the same name: it gets a number (`pixel-2`), and the old one stays. After the login,
   never before, hello says so: `join`: {"name": "pixel-2", "yours": {"name": "pixel", "last": TIME}}. `last` is when that device
   last came, 0 for never, and `yours` is null when the person has none of that name. With `"replace": true` in the request, the
   person's own choice, the key of the one in `yours` goes out once the new one was used. Only one that joined by a login. The
   device that said yes stays, and so does one that was used since the new one asked: that is another device of the same name. Of
   several devices with one name it is the one that has not come for longest, and never more than one.

`POST /api/controller/hello` with {name, "join": ID} says beside its answer how the request stands: `join`: {state: login, elsewhere,
yes, closed, refused or over, until, by, reason}. Without the ID, or with a wrong one, it says no more than for any waiting device.
A device that is in gets its challenge, and `join` with `name` and `yours` alone.

**A shared computer** asks with "session": true: a login, and no device. Five minutes, no waiting list, no key anywhere. hello then gives
{"challenge", "session": true} once, to the address that asked: the person's login of the control page, encrypted to the key of the
request.

Tried: `tests/drills/join-login-kanidm.sh`, with Kanidm 1.12.4 and Chromium. Tried on 31 December 2026 with an account that has a passkey only:
the phone's own web view offers none for a private domain, *Log in on another device* works. Not tried: a passkey on a real phone or key.

## Whose a controller is (22 December 2026)

The owner, 19 December 2026: a phone or a laptop usually has one person, a company's computer can have
several, and the audit log only said which controller it was. Each controller has a person, kept in the secret
store beside the controllers' keys (`secrets/controllers.json`: names, and the sum of the key each entry is about):

- an account of the network;
- `*`, shared: a computer says with each request who is logged in there (`X-Kiwi-Person`). The control node
  reads that for a shared controller only, and believes it as it believes the controller itself;
- `-`, nobody: its own name, as before. Not set: the same, and its row offers **Set person…**.

Since 30 December 2026 (backlog 742) also in a network without accounts, where the person is a typed name, and for devices:
`"devices": {NAME: {"person", "id"}}` in the same record (persons.py). A device's person gives no right; it is what Offboard goes
by, and it goes with its device. A controller's own device is its controller's person's. **Add controller…** asks for the person and the
invite carries it: that account's role counts for the new controller at once (`login` in its record), and *Controller roles* stay as they
were for the others. A network with one admin and no accounts is asked nothing until somebody was named.

An audit entry and a job keep both, `user` (the controller) and `person`; entries from before are not
changed. `GET /api/controllers` has `person` for each, `POST /api/controllers/NAME/person` {"person"} sets
it, `GET /api/jobs` has `person`, and `by` of a planned restart is the person where there is one. A
controller that is removed loses its person: another one that gets the name is asked about anew, also when the
first one left the store another way (an entry counts only for the key it was made for; a rekey takes it along).

A sync can bring a new key for the same controller. Its person and **Admin here** stay as they are, also for
another controller of that person. Another admin can change them on the control page. Set **Controller roles**
on the control page too. To retire the computer you are using, remove it from the control page with a page
login or from another controller.

With **Controller roles** on, the control node needs its secret store open to check a changed store before
it takes it. Changes to the network settings alone can still go through. If the store is closed, the changes
stay on the sending computer. Have an admin open the store on the control node, then use **Sync now**.

In the store, it goes where the controllers' keys go: into the network backup, to a restored control node, to the
other controllers. The control node keeps a copy in its own folder (`controller-persons.json`) for while the store
is closed. A record that cannot be read is never taken for "nobody has a person": no controller has a role then,
and the network password logs in.
Still to build in Kiwi: `person` of a job instead of its `user`.

## Roles (22 December 2026)

Backlog 184, step 2. The owner: admin accounts for logins and logging, several in a bigger company; an operator
starts jobs and updates, changes no settings and no accounts, sees no secrets; a viewer reads only, no secrets.

**What a role may do** is a list of words, said once in `may.py` (`MAY`). Each role has all of the one before.

| Word | What it is | viewer | operator | admin |
|---|---|---|---|---|
| `read` | See the network: machines, services, devices, jobs and how they ended, the audit log, backups, access rules, what a machine's settings make (secrets masked) | yes | yes | yes |
| `jobs` | Start, stop and retry jobs that change no setting, and read their logs: check, preview, apply, restart, power off, wake, unlock disk, back up now, a container's restart and log, acknowledge an emergency | | yes | yes |
| `updates` | Update machines, firmware and the control node; a container back to the image before an update | | yes | yes |
| `settings` | Change the network's data: settings, machines (add, rebuild, remove, restore, move apps), devices and desktops, access rules, linked networks, module sources, Tang servers | | | yes |
| `accounts` | The people: accounts, groups, invites, sign-ups, SCIM, erase. Reading them too (names, addresses, password links) | | | yes |
| `controllers` | Who manages the network: controllers and their persons, admins, the network password, the secret store, key rotation, the SSH CA | | | yes |
| `secrets` | See or take out a secret: LUKS and rescue passwords, logins, the network's data, the network backup, the unlock kit, install media, a device's VPN configuration, an SSH certificate | | | yes |

**Where each route falls** is one table, `may.ROUTES`: (method, path) to one of those words, or to `open` (the route
checks for itself: a machine's signature, a setup code, an invite, the SCIM token; or it is for everyone), `self`
(log out), `watch` (the watch token's controller may read), `job` or `order`. A job takes what its action takes
(`may.JOBS`, by its `at` for a container), its Stop and Retry the same; an order for an agent likewise
(`may.ORDERS`). A restore is `settings`: it brings older data back over what is there, the accounts of a day when
one was an admin too. An apply over an address the asker names is `settings`: a job goes where the network's data
says a machine is. A job's log is `jobs`: it is what a machine printed; its state and summary are `read`. A route that shows a secret only when asked (`?show=luks`, install media as a file) asks for
`secrets` there.

**The gate** is one dependency of the control page before every route (`web.py`, `gate`). It only refuses: a
request nobody is logged in for gets the route's own answer. It asks on every request, so a role that changed
counts at once. A request logged in two ways (the page's login and a controller's token) counts as the lesser
role. `tests/test_may.py` walks every route as every role in both directions, fails for a route, a job or an
order without a rule, and for a rule without a route.

**Who has which role.**

- The network password's login, and a network brought back with its recovery key: admin.
- An account: by its groups at the accounts app, the highest of `admins`, `operators`, `viewers`. In none of
  them, or disabled: no login.
- A controller: its person's role. An account without a role: none.
- A shared controller: the role of the account it names, operator at most. What it names is its own word
  (`X-Kiwi-Person`), so nobody becomes an admin at a shared computer by naming one. Admin work there: the control
  page, with one's own login; or **Admin here**.
- **Admin here**, a switch per shared controller (its Person place): on, the account it names has its own role in
  full. For a workstation that admins share: the admin who turns it on takes that computer's word for who sits
  there. Off when a controller becomes shared; set by an admin on the control page or from another controller,
  never by the controller it is for; in the audit log. Kept in the same record; gone when the controller gets another person or is removed. `GET /api/controllers` has
  `admin_here` for a shared one, `POST /api/controllers/NAME/admin-here` {"on": true|false} sets it (409 for the
  controller itself), `kiwi-server control controllers NETWORK --admin-here NAME=on|off` on the command line.
- A controller without a person (not set, or nobody): none, once roles count for the controllers.
- **Roles count for the controllers** from the first person on, in a network with the accounts app, and stay on
  whatever happens to the controllers with a person: `"roles": true` in the same record. **Controller roles** under
  Admins turns them off and on (`POST /api/controllers/roles` {"on"}, `kiwi-server control admins NETWORK --roles
  on|off`), an admin's, in the audit log. Off, or never on: every controller is an admin. A controller cannot turn
  them on when it would be no admin itself then (it would lock itself out): that is done on the control page. The first person a
  controller names is recorded and turns nothing on, so it is not refused either; the only controller may name itself once. A
  network without the accounts app has nothing that gives a role: a person set there is for the audit log only.
- The accounts do not answer: the roles as last read count (`control/roles.json`: names and roles), also after a
  restart; a viewer's and an operator's for twelve hours, an admin's for seven days. Read anew every ten minutes
  while a person is at work, every hour else, and at once after a change made here. Twelve hours, and no rule that
  keeps an operator from the accounts' machine: there are many ways to cut it off (its router, a master, its power),
  and an operator who may restart everything else is who mends it at night.
- The last admin: the network password logs in as an admin whenever no admin account could (none in `admins`,
  or the accounts do not answer), also with "emergency only" on. The accounts are asked before it is refused.

**A role that ends takes with it:** the controller invites of who is no admin any more (also when another role is
left: what joins with one could do everything), the page's logins when none is left, and the jobs that still wait:
a job asks for the role again when its turn comes, and once more when it holds the lock that a controller is removed
under. The steps of an offboarding go on without the admin who began it. The controllers of a deleted or erased account
are nobody's at once, so the next person of that name does not lend them a role. The record keeps the account's id beside
its name: an account of the same name with another id is somebody else, however the first one was deleted.

**For Kiwi and Kiwi Server** (agreed with Kiwi's session): `GET /api/me` answers `{"role", "may": [words]}`, all
that this person can do; an app hides by `may` and keeps no table. A refusal is 403 `{"error": "role", "needs":
the least role that may}`; a bare 403 or 401 is an ended login. A place's `acts` that the role may not do are null.

**Kiwi Server on a shared computer** (`lib/kiwiserver/nodeview.py`) is a client of the control page, no controller. It asks for a login
with `"session": true`, the person logs in in the browser, and the answer is a login of the page, sealed to a key made for that one
request. Key and login stay in the app's memory. The places come from the page as JSON and are drawn with the app's own parts;
every button is one of the place's `acts`, so the role is checked at the control node.

- On disk are the address, the CA certificate and up to five names last used (`~/.config/kiwi-server/shared`).
- Lock is `POST /lock-page`. Log out, Switch user and closing the app are `POST /logout`; the next login starts after the answer.
- A place without parts of its own opens in the browser: network settings, a machine's settings, the network map. Until these are drawn too,
  shared controllers with *Admin here* stay.
- A control node that does not answer cannot be told of a lock or a logout. The app forgets the login at once; the control node
  locks it after its minutes unused and ends it after twelve hours.

**Limits.**

- Kiwi Server on a computer holds the network's data, the secret store's key and the SSH key. A role limits what
  it asks of the control node, not what that computer does with its copy. Operators and viewers use the control
  page, Kiwi, or Kiwi Server on a shared computer (below), which holds none of it.
- What a controller read while its person was an admin, it knows, and a copy of the network's data from then opens with
  its key. After a role is taken away from somebody not trusted any more: *A controller was lost or stolen* under
  Recovery, as for a removed controller. An SSH certificate signed for it is good until it runs out.
- With *Admin here* on, a shared controller's key opens the secret store whoever sits there. The control node still
  answers by the account's role.
- A controller reaches the control page from a VPN group that opens the admin pages, so it reaches the other
  apps' admin pages too. Those ask for their own logins, which an operator or viewer is not shown.
- A job's log is what the machine printed. An app that prints a password into its log shows it to who reads logs.
- A role changed at the accounts app directly counts up to ten minutes late while that person is at work, up to an
  hour late when nobody was; while the accounts do not answer, a viewer or operator keeps it twelve hours at most
  and an admin seven days. After that the network password and the recovery key are the way in.
- Where admins have accounts there is no network password, and somebody who lost the recovery key too would get in nowhere. So
  after the seven days an admin's own controller that opens the secret store with its key counts as an admin's
  (`Control.stand_in`): it can read every secret anyway. The accounts are asked first. It is an emergency login (`own-device`):
  in the audit log, on Overview until its person confirms it, and the other admins are told. The role ends with the accounts' next answer, with
  *Not me*, and with a restart of the control node. Who may is what this node knew last: not a shared controller, not one
  whose person is offboarded, disabled or stopped, not a key that was replaced.
- The switch for the roles is part of the network's data. A network backup made before the first person was set says
  nothing about it, so a restore from one turns the roles on where the network has the accounts app: no controller has
  a role until its person is set again, with the network password. The control page and the audit log say so. A network
  that never used roles turns *Controller roles* off once after such a restore.
- Kiwi v0.1.407 or newer on every phone before roles are turned on: an older one takes a refusal by role for an ended
  login and locks itself.

### Only an admin's controller opens the secret store

The network's data (`secrets.age`, the fleet files) is encrypted for its recipients. While roles count for the
controllers, those are the control node's key, the recovery key and the controllers of admins: one whose person is an
admin, or a shared one with *Admin here* on. Every other controller's public key is in the record of whose the
controllers are. It proves the controller at each login, which needs no more than that, and opens nothing.

- **It follows the role.** A person set, *Admin here*, *Controller roles* on or off: at once. A role that changed at the
  accounts: within a minute of the control node reading it. Until then the gate refuses what the key would open. While
  roles are not known (the accounts never answered, or not for so long that an admin's role does not count any more)
  the recipients stay as they are.
- **Taken out**, the store and the fleet files are encrypted anew without its key, and its SSH key leaves the boot
  systems. **Made an admin's**, they are encrypted for it as well; nothing is joined again. Both are in the audit log.
- **A new controller** has no person, so it opens nothing until an admin sets one. Kiwi Server says so when it joins;
  `kiwi-server control pull` fetches the network's data then.
- **A power cut in the middle**: the record says first what is under way, and the next tick finishes it.
- **A rekey to hybrid keys**: the controllers that open nothing join again, as the others that did not ask for it.

What the phone of an operator or a viewer can still do: log in, read the places and the machines' state, keep its
watch token and be told of a machine that waits (one without a person yet hears only of a credential reset and of its own place on
the VPN); an operator's also starts the jobs of the table above, *Unlock* of a
waiting machine among them, which the control node does. It has no unlock kit, no key in the boot systems, no copy
of the network's data and no SSH certificate: with the control node away it cannot unlock a machine. Its own place on
the VPN it makes itself, as its QR code named it ([The phone's VPN](phone-vpn.md), `may.OWN`).
And it removes another device of the same person that joined by a login (`Control.theirs`): the phone they lost, or the old one right after the
login on the new one. A shared one has no owner, so nobody does it from there.

Built: the table, the gate and its test; the roles of the three groups (`Control.role_of`), the controllers' by
their person, `roles.json`, `/api/me`. An account gets its role under its ⋮ in Accounts (*Make admin…*, *Make operator*,
*Make viewer*, *Take role away*), with `kiwi-server accounts NETWORK role NAME admin|operator|viewer|none` or `POST
/api/accounts {"op": "role", "name", "note": the role}`: into that role's group first, then out of the others.
The control page's sign-in lets all three groups in (the accounts app 1.6.0; where it was connected
before: `kiwi-server accounts NETWORK connect MACHINE control-page` once more).

### What is not offered

The page offers nobody what the gate refuses them, by the same tables (`may.takes`, `lacks` in `web.py`): an area, the
+ menu, a button, a menu's entry, a link to a place that needs more. A switch shows how it is, a form its fields, neither
to be changed. As data a place's `acts` are null there, `GET /api/areas` leaves the area or entry out, and `POST /api/act`
answers as the button's target would (403 with the role it needs). A viewer's page of a job has its state and summary and
does not ask for its log; a job's `retry` is null for who may not start it. The event stream ends (`gone`) when the role
that may read goes. Kiwi Server on a computer draws the network's data, which only an admin's controller opens, so there
is nothing in it to leave out.

**Each secret shown or taken out is in the audit log**, with the account's name: a LUKS or rescue password, a machine's
logins, the network's data and its backup, the unlock kit, install media, an SSH certificate; a desktop's LUKS password
on its page now on *Show* only. What a controller reads again and again has one entry for each person and each new
secret since the control node started: a device's VPN configuration, the game servers' passwords in the list of
machines, the first admin's password link.

## Sync

The main control node holds the truth. A controller talks to its API over the VPN and
proves who it is with its controller key: the control node encrypts a token to that key, and only
its holder can read and return it. No controller gets a shell on the control node for syncing.
(Built in 2.61.0. The first version of this page had SSH signatures here; one controller key per
controller is simpler, and the machines' SSH access stays the network's shared admin SSH key until
rotation brings an SSH key per controller.)

- `control pull` and `control push` as today, by revision: a push must build on the
  revision the control node has, otherwise pull first. What travels is encrypted, as today.
- Two sides that both changed (2.76.0): every sync leaves the tree both sides held then as
  `control/base.age`. With it a push or pull tells per file who changed it, takes each file
  from the side that did, keeps the SSH host keys of both, and stops only when one file changed
  on both sides. The merging is done by the controller; the control node never needs to.
  A synced folder has a base of its own, `control/base-folder.age`. Without a base (a copy that
  never synced there) nothing counts as removed: both sides' content stays, and what only one
  side had is named.
- A base counts only while the other side comes after it. The control node keeps the revisions
  its controllers synced with (`control/revisions`, the newest 500), a synced folder keeps them in
  its manifest (`before`). A side that does not know this controller's last sync was put back to an
  older state: only what the base and that side have in common then counts as the base, and what
  only one side has stays and is named. The sync after one that was cut off between the files and
  the record (`.unfinished` beside the stamp) runs without a base.
- The list of keys (`secrets.recipients`) is merged key by key. It keeps a line for each key that
  was removed (`# removed: HASH TAG`; ` back` at its end once the key joined again), so a copy that
  still has the key is told apart from one where it just joined. The salt goes with the network
  password's key, the key that signs network backups with the recovery key. The recovery key and
  the network password's key are never taken out by a merge.
- Without a control node, or beside it: the same encrypted files in a folder that something
  else syncs (`control push --dir ~/Nextcloud/kiwi`, `pull --dir`). Nextcloud sees
  `fleet.yaml.age` and `secrets.age`, never a secret. Built in 2.72.0: a manifest written
  last says which files belong together (a folder caught mid-sync is refused); a computer
  asks to join as controller by leaving its public key in `requests/`, and a controller that can
  open the secret store accepts or denies it (`control join --dir`, `control requests|accept|deny`;
  Kiwi Server shows the request when it syncs). Each save there is signed ([signed-folder.md](signed-folder.md)).

## Rotation

Removing a controller key stops a controller from reading anything new. It does not forget what it
read. `kiwi-server rotate plan <controller>` lists what it could read, by its scope, and the
control page runs the list as jobs, each marked done:

| What | How | Cost |
|---|---|---|
| Its own access: controller key, SSH key | removed at once | none |
| The network password | `serve --set-password` | a new login |
| The admin SSH key the network shared | gone: every controller has its own SSH key | one apply per machine |
| Generated secrets (database, admin and API passwords; all derive from the seed) | a new seed epoch; each module gets a `rotate` step that changes the password where it lives (a database keeps the old one otherwise) | an apply per machine, apps restart |
| WireGuard keys of masters and nodes | new WireGuard keys, each machine put on the VPN again by the main controller | the VPN drops for a moment per machine |
| Leaf certificates | reissued | none |
| The CA key (a main controller only) | a new CA; every device and desktop imports it | high: the reason a site controller never holds it |
| LUKS passwords, Tang keys | the existing swap and Tang server rotation | a reboot window for Tang servers |
| Outside keys (Mullvad, the hosting provider's API token, the backup passphrase) | by hand, listed | varies |

Built in 2.73.0: the list (`kiwi-server rotate <fleet>`), the SSH keys (`rotate <fleet>
ssh`: a new admin key and SSH CA, the old ones kept as `.old` until every machine has
changed; the control page's **Rotate**) and the network password (on the control page). The
shared admin SSH key stays one SSH key for now: an SSH key per controller comes with scopes.

Built in 2.74.0: the seed (`rotate <fleet> seed`). A module marks a generated secret
`rotate: restart` when its containers read it at every start and keep it nowhere else;
those follow the new seed. Every other generated secret is pinned to the value it has
(`secrets/pins.json`, in the secret store) before the seed is replaced, so nothing a database or
an account knows changes under it. The bundle names the seed it replaced
(`KS_SEED_FROM`); a machine takes a changed seed from that one only. The module `rotate`
steps for the pinned ones (ALTER USER, the apps' own password commands, restic's key
change) come one module at a time: each removes pins.

Built in 2.75.0: the first module steps. `rotate: { in: <container>, run: <command with
$NEW> }` on a generated secret; `rotate seed` runs it on the machine before that machine's
apply (the new value on stdin, never on a command line), and only when it worked the pin
goes and the files follow. The databases of Immich and Paperless have one.

A rotation that is open shows on the control page until every line is done or skipped, with who
skipped it.

## Credential reset (24 December 2026)

The network password and the recovery key are both lost, and a controller is still there. Each of the two
replaces the other, so with both gone there was no way on. A controller that is an admin asks for both anew
with its own key (`credreset.py`; the waiting and stopping alone is `waitperiod.py`).

1. The control node notes who asked, by name and key, in `control/credential-reset.json` (no secret in it) and
   waits 24 hours.
2. Every notification channel, every controller (`GET /api/watch`) and Overview say so, again after 6 hours and
   3 hours before the end. A channel that fails is tried again every 10 minutes. `GET /api/watch` has the request
   itself, not a line of the audit log. Every controller, whatever its role, and an admin's login stop it with one
   click, at any time until it is finished.
3. A second admin controller that confirms ends the wait. Confirm and Stop name the request they were shown (who
   asked, when): another one that came in its place gets neither.
4. The controller that asked makes the new recovery key, shows it, has its last 8 characters typed back, and
   sends its public half, its copy key and the new network password. The page's logins end.

The time is what the control node ran, counted and written down each minute. It goes on after a restart and
while the secret store is closed. With a full disk it is counted in memory only. A finished wait stays open for 7 days. One request at a time; a stopped one
is told, and the next one waits 24 hours again. Using the network password or the recovery key to replace the
other ends a request.

**Roles.** An admin's role, as last read from the accounts, does not run out for the reset, nor while the store is
closed: nobody can read it anew then, and what helps after 7 days are the two that are lost.

**Closed store.** The controller sends its own secret key when it asks (the notification settings are in the
store, and are read in memory) and with the last step, for which the control node opens the store with it. The
key is kept nowhere. The control node that has the store open
already knows all that this key opens. If the control node's disk key does not open the pair that signs for the
desktops, that pair is lost with the old keys: a new one is made, and the desktops need an enrolment code each.

**Power cut.** All files of the change (the store, its list of keys, the network's settings, the salt, the
desktops' signing pair, the end of the request) are written beside the store first, then put in place in one
step (`Store.swap`). Before its list is written nothing has changed; after it the next start finishes it. A disk
error after it: the control node says that both count, closes the store and goes on with each look.

A client takes only the control node's own refusal for one. After any other answer it asks how the reset ended, and
says to keep the new recovery key when it cannot tell.

**Kiwi** shows the control page: Stop and Confirm. Asking and finishing are in Kiwi Server and the command line until
Kiwi makes the recovery key itself. A spare control node does not have the request: ask again there.

**A stolen controller** that is an admin's can ask, too. What it can do in the 24 hours:

- *Shut others out meanwhile:* no. While a request is under way the control node refuses changes to settings,
  accounts and controllers, a push, and closing the store (`may.FROZEN`). That holds for a restore and *Start anyway*,
  too: stop the reset first. Jobs, updates and reading go on.
- *Cut the way to the control page:* yes. Shutting down a machine and stopping the gateway are jobs, and stay
  possible. The control node counts on. The notification channels and the reminders are for that: have one that
  does not need the VPN.
- *Stop the owner's request again and again:* yes, one stop each time. The audit log and the message name the
  controller that stopped it. Remove it, then ask again. No request is under way then, so nothing is refused. With
  the store closed its key cannot leave it: a controller that asked or stopped a request is refused everywhere from
  then on (`Control.barred`), and removed when the store opens. The same holds the other way round: whoever removes
  the other one first stays.
- *Have its own request confirmed in place of the owner's:* no. A confirm names the request it was shown.
- *Fill the audit log so that phones do not hear of it:* no. They get the request itself.
- *Ask again and again to keep the refusal up:* no. The controller that asked can always be removed, which ends
  its request.
- *Close the store first, so that nobody is told:* no. Asking then takes its key, which opens the store for the
  notification settings.
- *Change the notification settings first, then ask:* yes. Overview and the other controllers say it all the same.
- *Move the clock:* no use. No clock time is compared, and time while the control node is off does not count.
- *Confirm itself:* not with the same key, and not with a controller it let in: one that confirms must have been a
  controller of an admin for 7 days when the reset was asked for, as this control node counted them. Giving an older
  controller an admin as its person starts the 7 days. Two stolen admin controllers that are both older can.
- *Remove the others first, then ask:* yes, as before: every admin controller can remove the others. The network
  password or the recovery key still logs in and stops it.
- *Go around it:* a controller's key opens the store, and the store holds the machines' SSH keys. Who uses them
  as root on the control node is past every rule of its page. Against that only removing the controller and
  rotating the keys helps (Rotation).

A network without a control node does not need this: there a controller makes a new recovery key at any time
(Secret store, *New…*), and there is no network password.

## Offboarding (22 December 2026)

The owner, 18 December 2026: remove an admin's account and controllers, and rotate what they could know. It is
`offboard.py`, on the control node:

- **What they could know is worked out.** A controller holds the network's data, so having had one means all of
  it: one set as theirs, one that is gone since (the audit log names them at it), a shared one they worked at.
  Without one it is what the audit log says was shown to them. The switches start out that way; the person who
  offboards decides. Controllers without a person are listed: one of them may be theirs.
- **Access ends with the record's write.** From then on the control node refuses their controllers (`Control.barred`:
  token, challenge, watch token) and their account's login, and their logins are over. The keys leave the store and
  the accounts disable them in a thread of their own: a key waits for the job that runs, and no click waits for
  that. The record's lock is never held over anything slow; a second lock lets one tick work at a time.
- **A rotation is done when a finished one exists that the control node had not seen when they left**, neither
  finished nor under way: the record keeps each rotation's marks at the beginning (`rotated`, `rotate.marks`).
  No time is compared: `rotation.json` is network data that the person could write until they left (planted
  stamps of 2099 made every step `ok` at once), and its stamps have no time zone. A job's `ok` says less. A rotation
  that was under way before is only finished by it, with keys from before: it is started once more. A CA and a
  WireGuard key are only begun by it: the step is `begun` until the control node finished them. One rotation job
  at a time, over all open offboardings; a rotation finished since both left does for both.
- **LUKS passwords.** A machine's is on its disk when the job ends well. One that waits from an earlier run when
  the offboarding begins is from before, whatever a file says: the step notes those machines (`anew`), and the job
  (`rotate luks --anew`) finishes that one, since the disk may have it, and makes another. A desktop's
  is only made by the job: its agent gives it to the disk with its next report and says which one the disk takes
  (`Control.desks_behind`). The step is `begun` until then, and fails with the desktop's name after 7 days without
  that report; Retry waits again and makes no third one.
- **No rotation that only looks like one.** A desktop's LUKS password is made from the seed, so who held the
  network's data works a new one out while the seed is the old one. Then the seed's step carries `with: luks`: the
  page and the app keep it on while LUKS passwords are, `begin` adds it to a request without it (the record's
  `also` names what was added), it runs first, LUKS passwords wait while it has not ended well, and it cannot be
  skipped before they are.
- **A new seed is one half.** A secret in an app's database that could not be changed there still is the one they
  knew: the step fails and names the machine and the app (`rotate.stuck`), or the machine whose apply is missing
  (`rotate.behind`; both: `rotate.lacking`). Retry is `rotate seed --again`, no second new seed. A machine that was skipped
  has all of its secrets from before: its report key from before is kept until it reports with the new one
  (`Control.seed_waits`). The step waits an hour for that report, then fails with the names; Retry applies these machines.
  LUKS passwords go on meanwhile.
- The state is `offboard.json` there: a step whose job the control node's own restart cut is started again,
  three times at most; a job a person stopped is not. A step that fails holds up no other. An account that was
  deleted meanwhile is done.
- **Only the machine that is the control node goes on with it** (`charge.holds()`,
  [control-twice.md](control-twice.md)). `offboard.json` goes to the spare, and in this order: their access ends, the spare
  has that, then a rotation begins (`Control.spare_first`; a spare that does not answer holds nothing up). It goes on after it
  took over: a rotation
  whose job ended with the machine before is started once more. The one that was replaced does nothing more with its
  record, and refuses a person's word on it. While nobody confirms a control node, only a person's click there counts.
- **Not oneself**, neither by login nor from one's own controller, for the beginning and for every word on a line;
  and nobody who is being offboarded offboards somebody else. Nobody sets whose their own controller is
  (`Control.set_person`): one that made itself somebody else's would not be its person's when they leave.
- **At a shared controller** the person is what the request says (`X-Kiwi-Person`): one who is being offboarded
  is refused there (`bearer`), and the invites they made there are void (an invite keeps its person).
- **A VPN device** of their controllers is taken off the masters' VPN servers before anything waits
  (`kiwi-server device cut`: only what is on the masters, no file of the network changes, so no job is waited
  for). Its removal from the network's data, the controllers' keys and the rotations wait for the job that runs.
  `wg0.conf` names it until then, so `cut-keys` beside it lists what the VPN server never loads, at a start or with
  a change: a line `ID KEY`, with the ID the peer has in the network's data. The same key added again has another
  ID and works. The standby masters get the same list. A master that did not answer, or was set up anew, gets it with
  the next look of the control node's loop. **Skip** puts the device back (`device cut --undo`), and the offboarding is
  over once every master has it again.
- **Who did it**: the removals and jobs carry the person who began it (`Control.done_for`), also from the control
  node's loop. The page's own users (`admin`, `account:…`) have no person, and no controller is called `admin`.
- **Who takes over** (backlog 742, `handover.py`). The view asks the apps what is theirs (`take`: a row for each app, `take_error`), kept two
  minutes; an app that does not answer is a row that says so. A choice is a step `over:APP@MACHINE` with `to`, a job
  `handover` before the rotations: `kiwi-server accounts FLEET handover NAME APP@MACHINE WHO`.
  - Access ends first. The step waits until the account's step is `ok`, and the command has the app end the access of a disabled or deleted
    account by its id before it moves anything (`people.ended`); an app that has not is an error. Without accounts a step
    `off:APP@MACHINE` of its own disables the app's user, in every app before the first hand-over; it cannot be skipped alone.
  - A record on the machine (`/var/lib/kiwi-server/hand-over/APP-LEAVER-NEWOWNER`, ids as hashes) lists by number what is to go. The step
    is `ok` when every number of it is the new owner's; what is gone from both is an error, and so is a list that nobody can check any
    more. With `.done` beside it the same command answers again what it did, after another
    look at the new owner's side. A record is kept for 90 days.
  - One hand-over per app and machine at a time (`flock`, and `APP.now` while it runs in the background). Who waited reads the list anew.
  - Nextcloud's own transfer runs as a unit of the machine (`kiwi-hand-over-cloud`): neither a cut connection nor a restarting control
    node stops it between the files and their shares, and whoever comes again waits for it.
  - Paperless' documents move in one transaction with the order for the search index: a queue that is down moves nothing.
  - An app that did not answer at the beginning is a failed `over:` step with `to: ""`. **Retry** asks it; then the step carries `people`,
    `has` and `user`, and `{"what": "give", "to": who}` chooses.
- API: `POST /api/accounts/offboard/NAME` with `{}` (what it would do, or how far it is), `{"rotate": [keys], "over": {"APP@MACHINE": who, or "-"}}`
  (begin; `"last": true` for the last admin) or `{"key", "what": "retry"|"skip"|"done"|"give", "to"}`; `GET /api/accounts/offboard` lists the open ones.
- **An app's own users at Enable single sign-on** (`handover.users`, `handover.join`). Who logs in with an account gets a new, empty
  user in Nextcloud, Immich and Paperless. The question's answer is kept in the network's state (`people.join`), because the app
  knows the accounts only after an apply; the end of that apply does it (`cli.joins_now`), and one that failed is tried again with the next.
  Paperless ties the account to the old user, Nextcloud's things go to the account's user, which is made before its first login.
  Afterwards the same place is *Own users…*, and a job does it at once. API: `GET` and `POST /api/accounts/sign-on/MACHINE/APP`, `{"join": {user: account}}`,
  with `"enable": false` only noted: `accounts join` of a controller goes this way.
- Not covered: sessions that are still open inside the apps, and what a person wrote down or copied by other
  means. The page says what is left to do by hand.

## SSH logins by person (22 December 2026)

Backlog 184, step 3. Every controller holds the network's SSH key, so sshd on a machine logged one key for
everybody, and the logins and sudo runs stayed in each machine's journal.

- **The machine tells.** Its agent (agent 8, `machineagent.py`, `logins`) reads the journal from a cursor it moves
  only when the control node took the report: `kiwi-login in TIME USER ADDRESS METHOD FINGERPRINT|- [ID]` and
  `kiwi-login sudo TIME PROGRAM USER ADDRESS METHOD FINGERPRINT|- [ID]`. sshd's and logind's lines count only with
  `_UID` 0 (any user writes entries that call themselves sshd). sudo writes with the user id of who called it (on a
  real machine never root's): its line belongs to a login through `_SYSTEMD_SESSION`, which journald sets from the
  process's cgroup. `-o json`, one object a line, so no text becomes a record or a cursor of its own; only a whole
  line counts (journalctl is stopped after 15 seconds). Only the machine's admin (`ADMIN` in the agent's conf) and
  root count; at most 100 lines a report, and the next report goes on after the last entry read. A program once
  per session, only at a terminal. Root logins with a forced command are left out. A cursor journalctl refuses is
  dropped: the agent begins from when it was written and says `kiwi-login lost TIME` until a report is taken. The
  test runs the agent against the real journalctl on a journal file made with systemd-journal-remote.
- **The certificate names.** Every network has an SSH CA from its first run (`setup.make`; `setup.trust` writes its
  `@cert-authority` line into the network's known_hosts), and nothing makes one later: Create…, `sshca init` and
  `POST /api/sshca` are gone.
  `sshca.own_certificate` signs the network's SSH key with it for one day, in RAM, with the identity
  `kiwi:CONTROLLER/ACCOUNT` (`kiwi:control` on the control node). Every ssh of a command carries it
  (`cli.ssh_configure`), and `kiwi-server ssh` gives a person's own shell the same.
- **The control node writes** (`sshlogins.py`, `Control.ssh_logins`): `ssh login` and `ssh sudo` with the machine, the
  address, `how`, the key's fingerprint and the identity. Before a report is left out as too soon: that one is
  answered as taken too, and the agent moves its cursor. A line is written whatever its shape (an address with a
  zone as sshd names a neighbour, `fe80::…%enp1s0`; other characters as `?`). Who, the first that fits: the
  certificate's controller with its person (the account in the identity counts only where the controller is shared;
  the audit log's own names, `admin` or `scim`, are no controller's); the name of an `admin.ssh_keys` key, unless
  it is the audit log's own, an account's, a controller's or a device's; for the network's own key the device at
  that VPN address; the network's SSH key; any other key; a password. A controller that is none any more is named
  as its certificate says, with no person. The same login (the key counts) once an hour by the logins' own times,
  60 entries per machine and hour by the control node's clock, then `ssh logins left out` once.
- **What is shown** (`timeline.fold`): one row per person, address, machine and hour for the logins, one for the
  sudo runs, with a count. `SSH key` is nobody's name: a row per key, its fingerprint in the row's detail.
  `Control.audit_tail(n, ssh="beside")` does not count these lines, so a list for people (Activity, a machine's
  History, `/api/activity`) loses no other entry to them. They have a bound of their own: per machine a quarter of `n`
  or 60, whichever is more, of all machines four times that; a line `ssh logins left out` stands where a machine's
  older ones begin. The looks for something else (`odd`,
  the last logins) read without them. The log keeps every entry.
- **Left out**: `kiwi:control`, the network's key without a certificate from the control node's own addresses (a
  machine that does not trust the SSH CA yet), and other users than the machine's admin and root.
- **Limits.** An entry is the machine's word. The SSH CA is every controller's: the name is what kiwi-server says of
  itself, no proof, and whoever holds the CA can sign `kiwi:control`. The address is the last thing to go by: a node
  with a VPN client container of its own forwards SSH to its VPN address there and masquerades it
  (`modules/vpn-client/post-rules.txt.j2`), so its sshd sees that container's address for everybody.

## Scopes: what a site controller holds

Not the network's secret store. Its own, with only its machines' secrets:

- **Generated secrets** derive from the seed over machine, module and key today, so whoever
  derives one machine's needs the seed and has everyone's. New: a seed per machine, derived from
  the network's (`derive(seed, "host", name)`); a site controller gets its machines' seeds. This
  changes every generated secret once, so it comes with the first seed rotation, not before.
- **Certificates**: an intermediate CA per site, name-constrained to its machines.
- **The VPN**: its nodes' WireGuard configs. The main controller puts them on the VPN (it
  holds the master); a site controller asks it through the API.

## Order

1. Controllers with their own controller keys; join, accept, deny, remove on the control page;
   sync through the API by revision. Every controller is a main one at first (full trust).
2. The folder transport (`--dir`).
3. `rotate`: access keys and the network password, then the seed epoch with the modules'
   rotate steps, then WireGuard.
4. Scopes: site controllers, their secret stores, per-machine seeds, intermediate CAs, one acting
   controller per machine.

## Not decided

- Whether a site controller may add devices by itself (it would need a slice of the
  master's WireGuard API).
- ~~Automated unlocking of a control node after a power cut~~: built as `unlock.control` and
  `control_threshold` (unlock.md).
